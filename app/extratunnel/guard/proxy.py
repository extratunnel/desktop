# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The local forward proxy. asyncio and the standard library only.

It handles ``CONNECT host:port`` (HTTPS and anything else tunnelled) and plain ``http://`` requests.
The decision is made on the host name alone. An allowed connection is relayed byte for byte:
no TLS is opened, nothing inside the connection is read.

The one exception is interception (extratunnel/intercept, off until the owner turns the Switch on):
a CONNECT from this computer to an AI host the tunnel can seal is handed to the interceptor, which
opens it on this device, seals the request and sends it on. Hosts that are not in the catalogue are
never handed over, and neither are hosts in the ``block`` class or connections from other devices.

Connections to AI hosts that are already open are looked at again every RECHECK seconds and closed
if they would now be refused (the extension stopped checking in, or an admin changed the rules). That
only happens while Guard refuses at all, which is under the stance Enforce (or an admin's own setting).
Pausing, resuming and changing the stance do not close open connections: work in flight is left alone.

The PAC file sends only catalogued AI hosts here. Anything else that arrives from this computer
is passed through untouched. From other devices (phones on the LAN) only catalogued hosts are
relayed, so the proxy cannot be used as an open relay into the network.
"""
from __future__ import annotations

import asyncio
import time
import ipaddress
import logging
import socket
from urllib.parse import urlsplit

from . import blockpage, catalogue
from .. import netcfg, team
from .events import EventLog

log = logging.getLogger("extratunnel.guard")
HEAD_LIMIT = 64 * 1024
HEAD_TIMEOUT = 20
CONNECT_TIMEOUT = 20
IDLE_TIMEOUT = 3600
MAX_CONNECTIONS = 1024
CHUNK = 64 * 1024
RECHECK = 15  # seconds between looks at the AI connections that are already open
DROP_HEADERS = {"proxy-connection", "proxy-authorization", "connection", "keep-alive"}
REMOTE_PORTS = {80, 443}


def is_loopback(addr) -> bool:
    try:
        ip = ipaddress.ip_address((addr or "").split("%")[0])
    except ValueError:
        return False
    return ip.is_loopback or bool(getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback)


def split_hostport(target, default_port):
    """'host:443', '[::1]:443' or 'host' -> (host, port). Raises ValueError on nonsense."""
    target = target.strip()
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif target.count(":") == 1:
        host, port = target.split(":")
    else:
        host, port = target, ""
    port = int(port) if port else default_port
    if not host or not 0 < port < 65536:
        raise ValueError(target)
    return host, port


def response(status, reason, body, content_type="text/plain; charset=utf-8", extra=()):
    body = body if isinstance(body, bytes) else body.encode("utf-8")
    lines = ["HTTP/1.1 %d %s" % (status, reason), "Content-Type: %s" % content_type, "Content-Length: %d" % len(body),
             "Connection: close", "Cache-Control: no-store", "X-Content-Type-Options: nosniff"]
    lines.extend(extra)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


class GuardProxy:
    def __init__(self, ctx, host="127.0.0.1", port=8788, fresh=None, gateway_url=None, events=None):
        self.ctx, self.host, self.port = ctx, host, port
        self.fresh = fresh or (lambda client: False)       # client address -> is the extension on for it?
        self.gateway_url = gateway_url or (lambda local=None: "http://localhost:8787")
        self.events = events or EventLog(ctx.store)
        self.server = None
        self._open = set()
        self._live = {}     # task relaying to a catalogued host -> (host, client address)
        self._flusher = None
        self.recheck = RECHECK
        self.interceptor = None    # set by start() when extratunnel.intercept is usable
        self._paused = (0.0, False)   # (read at, value): sealing is paused, so this computer's traffic passes through unread
        self._loop = None

    # ------------------------------------------------------------------ life cycle
    async def start(self):
        self.server = await asyncio.start_server(self._client, self.host, self.port, limit=HEAD_LIMIT, reuse_address=True)
        self.port = self.server.sockets[0].getsockname()[1]
        self._loop = asyncio.get_running_loop()
        self._flusher = asyncio.create_task(self._flush_loop())
        if self.interceptor is None:
            try:
                from .. import intercept
                self.interceptor = intercept.attach(self.ctx, self.port)
            except Exception:   # interception is optional; Guard must run without it
                log.exception("Guard proxy: interception is not available")
        return self

    async def stop(self):
        if self._flusher:
            self._flusher.cancel()
            self._flusher = None
        if self.server:
            self.server.close()
            for task in list(self._open):
                task.cancel()
            try:
                await asyncio.wait_for(self.server.wait_closed(), 5)
            except (asyncio.TimeoutError, OSError):
                pass
            self.server = None
        if self.interceptor is not None:
            try:
                from .. import intercept
                await intercept.detach(self.interceptor)
            except Exception:
                log.exception("Guard proxy: interception did not stop cleanly")
            self.interceptor = None
        self.events.flush(everything=True)

    # ------------------------------------------------------------------ hooks (phones.py's PhoneProxy changes these)
    def opens(self, client, host=None) -> bool:
        """May a connection from `client` to `host` be opened (sealed) here? On this computer's own proxy: this computer only."""
        return is_loopback(client)

    def relays_all(self, client) -> bool:
        """May `client` be relayed to hosts outside the catalogue (public addresses, web ports)?"""
        return False

    def enter(self, client):
        return None

    def leave(self, token):
        return None

    def relayed(self, client, decision):
        """A connection to `decision.host` is being relayed byte for byte (not opened)."""
        return None

    def served(self, client, host, result):
        """The interceptor finished with a connection: `result` False (not opened), "tls-failed", or anything else (opened)."""
        return None

    @property
    def running(self) -> bool:
        return bool(self.server and self.server.is_serving())

    async def _flush_loop(self):
        while True:
            await asyncio.sleep(self.recheck)
            try:
                self.recheck_open()
                self.events.flush()
            except Exception:
                log.exception("Guard proxy: the periodic check failed")

    def paused(self) -> bool:
        """True while the owner has paused sealing. The computer's settings still point here (so that Connect
        is instant and needs no app to be reopened), and everything from this computer is relayed unread."""
        at, value = self._paused
        if value is None or time.time() - at > 1.0:
            try:
                value = bool((self.ctx.store.get_setting("switch") or {}).get("paused"))
            except Exception:
                value = False
            self._paused = (time.time(), value)
        return value

    def rules_changed(self):
        """Sealing was paused or resumed, or the stance or a rule changed. Forget what was remembered, so the next
        connection (and the next request on an opened one) is handled the new way. Nothing that is open is closed."""
        self._paused = (0.0, None)
        if self.interceptor is not None:
            try:
                self.interceptor.refresh()
            except Exception:
                log.debug("Guard proxy: the interceptor could not be refreshed", exc_info=True)

    def mode_changed(self, drop=False):
        """As rules_changed(). With `drop`, connections to AI hosts that are already open are closed as well, so
        the app opens new ones under the new rule. Only the strict stance asks for that (sealing switched back on
        under Enforce): cutting a connection ends whatever was being streamed over it."""
        self.rules_changed()
        if not drop:
            return

        def cut():
            for task in list(self._live):
                task.cancel()
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(cut)
        else:
            cut()

    def recheck_open(self) -> int:
        """Close connections to AI hosts that were allowed when they opened and would be refused now:
        the extension stopped checking in, or an admin changed the rules. Returns how many were closed."""
        if not self._live or self.paused():
            return 0
        cat = catalogue.current(self.ctx.store)
        closed = 0
        for task, (host, client) in list(self._live.items()):
            decision = cat.decide(host, self.fresh(client))
            if decision.blocked:
                it = self.interceptor
                if it is not None and self.opens(client) and (it.spec_for(decision.host, decision.klass) or it.relays(decision.host, decision.klass)):
                    continue        # still being sealed on this device (or a helper host of a site that is)
                self.events.record(decision.host, decision.klass, decision.action)
                task.cancel()
                closed += 1
        return closed

    # ------------------------------------------------------------------ one connection
    async def _client(self, reader, writer):
        task = asyncio.current_task()
        self._open.add(task)
        try:
            if len(self._open) > MAX_CONNECTIONS:
                await self._send(writer, response(503, "Service Unavailable", "The Guard proxy is busy. Try again.\n"))
                return
            await self._handle(reader, writer)
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        except asyncio.CancelledError:
            pass
        except Exception:
            log.exception("Guard proxy: unexpected error")
        finally:
            self._open.discard(task)
            self._live.pop(task, None)
            await self._close(writer)

    async def _handle(self, reader, writer):
        peer = writer.get_extra_info("peername")
        client = peer[0] if peer else ""
        local = is_loopback(client)
        sock = writer.get_extra_info("sockname")
        here = sock[0] if sock else None    # this computer's address as the client sees it
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT)
        except (asyncio.TimeoutError, asyncio.LimitOverrunError, asyncio.IncompleteReadError):
            return
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            return await self._send(writer, response(400, "Bad Request", "The Guard proxy did not understand that request.\n"))
        method, target, version = parts
        headers = [line for line in lines[1:] if line]

        if method.upper() == "CONNECT":
            try:
                host, port = split_hostport(target, 443)
            except ValueError:
                return await self._send(writer, response(400, "Bad Request", "Not a host and port.\n"))
            decision = self._decide(host, client, record=False)
            it = self.interceptor
            passing = local and self.paused()
            if passing:        # sealing is paused: relay it unread, as if ExtraTunnel were not there
                decision = catalogue.Decision(decision.host, decision.klass, "pass", "paused", decision.pattern, decision.name)
            opens = it is not None and decision.klass and not passing and self.opens(client, decision.host)
            if opens:
                token = self.enter(client)          # a paired phone's connection is marked as that phone's (phones.py)
                try:
                    spec = it.wants(decision.host, decision.klass, True, allowed=not decision.blocked) if port == 443 else None
                    if spec is not None:
                        self.events.record(decision.host, decision.klass, "seal")
                        self._live[asyncio.current_task()] = (decision.host, client)
                        result = await it.serve(reader, writer, host, peer, spec)
                        self.served(client, decision.host, result)
                        if result is not False:
                            return
                finally:
                    self.leave(token)
                    self._live.pop(asyncio.current_task(), None)     # it could not be opened: relayed unread below
                if decision.blocked and it.relays(decision.host, decision.klass):
                    decision = catalogue.Decision(decision.host, decision.klass, "allow", "", decision.pattern, decision.name)
            if decision.klass:
                self.events.record(decision.host, decision.klass, decision.action)
            if decision.blocked:
                return await self._send(writer, response(403, "Forbidden", blockpage.reason_text(decision, self.gateway_url(here)),
                                                         extra=["X-ET-Guard: block; class=%s" % decision.klass]))
            upstream = await self._open_upstream(writer, host, port, decision, local, self.relays_all(client))
            if upstream:
                if decision.klass:
                    self._live[asyncio.current_task()] = (decision.host, client)
                    self.relayed(client, decision)
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await writer.drain()
                await self._relay(reader, writer, *upstream)
            return

        if target.lower().startswith("http://"):
            url = urlsplit(target)
            try:
                host, port = url.hostname or "", url.port or 80
            except ValueError:
                host = ""
            if not host:
                return await self._send(writer, response(400, "Bad Request", "Not a web address.\n"))
            decision = self._decide(host, client, record=not (local and self.paused()))
            if local and self.paused():
                decision = catalogue.Decision(decision.host, decision.klass, "pass", "paused", decision.pattern, decision.name)
            if decision.blocked:
                page = blockpage.render(decision.host, decision.klass, self.gateway_url(here))
                return await self._send(writer, response(
                    403, "Forbidden", page, "text/html; charset=utf-8",
                    ["X-ET-Guard: block; class=%s" % decision.klass,
                     "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
                     "Referrer-Policy: no-referrer"]))
            upstream = await self._open_upstream(writer, host, port, decision, local, self.relays_all(client))
            if upstream:
                if decision.klass:
                    self._live[asyncio.current_task()] = (decision.host, client)
                path = (url.path or "/") + ("?" + url.query if url.query else "")
                tokens = ",".join(h.split(":", 1)[1] for h in headers if h.lower().startswith("connection:")).lower()
                kept = [h for h in headers if h.split(":", 1)[0].strip().lower() not in DROP_HEADERS]
                kept.append("Connection: Upgrade" if "upgrade" in tokens else "Connection: close")
                upstream[1].write(("%s %s %s\r\n%s\r\n\r\n" % (method, path, version, "\r\n".join(kept))).encode("latin-1"))
                await upstream[1].drain()
                await self._relay(reader, writer, *upstream)
            return

        if target.startswith("/"):
            # Someone opened the proxy's own address in a browser, or a health check.
            return await self._send(writer, response(
                200, "OK", "ExtraTunnel Guard proxy is running. Use it through the PAC address, not directly.\n",
                extra=["X-ET-Guard: proxy"]))
        await self._send(writer, response(400, "Bad Request", "The Guard proxy handles CONNECT and http:// requests.\n"))

    # ------------------------------------------------------------------ helpers
    def _decide(self, host, client, record=True):
        cat = catalogue.current(self.ctx.store)
        decision = team.tool_decision(self.ctx, cat.decide(host, self.fresh(client)))
        if decision.klass and record:
            self.events.record(decision.host, decision.klass, decision.action)
        return decision

    async def _open_upstream(self, writer, host, port, decision, local, anywhere=False):
        """Connect to the destination. Other devices may reach catalogued hosts only, on web ports, at public addresses.
        `anywhere`: a paired phone, which may reach any host, still on web ports and at public addresses only."""
        try:
            if port == self.port and is_loopback(host if host != "localhost" else "127.0.0.1"):
                raise PermissionError("The Guard proxy does not connect to itself.")
            if local:
                return await asyncio.wait_for(self._dial(host, port), CONNECT_TIMEOUT)
            if (not decision.klass and not anywhere) or port not in REMOTE_PORTS:
                raise PermissionError("For other devices the Guard proxy relays catalogued AI hosts only. "
                                      "Set the device to use the PAC address, not a fixed proxy.")
            found = await asyncio.wait_for(self._resolve(host, port), CONNECT_TIMEOUT)
            addrs = [a for a in found if ipaddress.ip_address(a.split("%")[0]).is_global]
            if not addrs:
                raise PermissionError("That host does not resolve to a public address.")
            if netcfg.proxy_for(host):          # the company's proxy connects by name (netcfg.py)
                return await asyncio.wait_for(self._dial(host, port), CONNECT_TIMEOUT)
            last = None
            for addr in addrs[:4]:
                try:
                    return await asyncio.wait_for(self._dial(addr, port), CONNECT_TIMEOUT)
                except (OSError, asyncio.TimeoutError) as exc:
                    last = exc
            raise last or OSError("no address")
        except PermissionError as exc:
            await self._send(writer, response(403, "Forbidden", "%s\n" % exc, extra=["X-ET-Guard: refused"]))
        except (OSError, asyncio.TimeoutError, UnicodeError):
            await self._send(writer, response(502, "Bad Gateway", "The Guard proxy could not reach %s.\n" % catalogue.normalise(host),
                                              extra=["X-ET-Guard: unreachable"]))
        return None

    @staticmethod
    async def _dial(host, port):
        """Open the onward connection. Tries IPv6 and IPv4 side by side where the event loop can
        (asyncio can; uvloop, which uvicorn uses when installed, cannot and takes them in turn).
        With a company proxy set (netcfg.py), the connection is a CONNECT through it."""
        proxy = netcfg.proxy_for(host)
        if proxy:
            return await netcfg.open_tunnel(proxy, host, port, limit=CHUNK)
        try:
            return await asyncio.open_connection(host, port, limit=CHUNK, happy_eyeballs_delay=0.25)
        except TypeError:
            return await asyncio.open_connection(host, port, limit=CHUNK)

    @staticmethod
    async def _resolve(host, port):
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return [i[4][0] for i in infos]

    async def _relay(self, client_reader, client_writer, up_reader, up_writer):
        async def pump(src, dst):
            clean = False
            try:
                while True:
                    data = await asyncio.wait_for(src.read(CHUNK), IDLE_TIMEOUT)
                    if not data:
                        clean = True
                        break
                    dst.write(data)
                    await dst.drain()
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            if clean:
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except (OSError, RuntimeError):
                    clean = False
            return clean

        tasks = {asyncio.create_task(pump(client_reader, up_writer)), asyncio.create_task(pump(up_reader, client_writer))}
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if pending and all(t.result() for t in done):
                await asyncio.wait(pending)      # one side finished sending; let the other finish too
        finally:
            for t in tasks:
                t.cancel()
            await self._close(up_writer)

    @staticmethod
    async def _send(writer, data):
        try:
            writer.write(data)
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    @staticmethod
    async def _close(writer):
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (ConnectionError, OSError, asyncio.TimeoutError, asyncio.CancelledError):
            pass
