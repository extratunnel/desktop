# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The interception engine: open one CONNECT tunnel on this computer, seal what is inside, send it on.

The Guard proxy calls two things:

    spec = interceptor.wants(host, klass, local, allowed)   # at CONNECT time: should this tunnel be opened?
    await interceptor.serve(reader, writer, host, peer, spec)

serve() answers "200", finishes TLS with a certificate for that host signed by the device authority
(HTTP/1.1 only), and then handles each request on the connection:

    seal     read the body, hand it to the adapter, write the receipt, send the sealed body to the real
             host over a fresh, verified TLS connection, and unseal the reply (streamed replies stream)
    pass     forward the request and the reply without reading them (no prompt content in them)
    refuse   answer with a JSON error in the provider's own error format; nothing is sent upstream

Upstream connections are made by httpx with certificate verification on and the environment ignored
(so the tunnel never sends its own traffic back through itself).

What happens when a request cannot be handled depends on the stance (stance.py):

    enforce   it is refused, as described above: there is no path to the provider that skips the adapter
    protect   it is sent on exactly as the app wrote it, and written down (a "let through" row in the live
              feed, an event, a count in the status). Nothing gets a refusal from the tunnel.
    observe   every request is sent as written; for the ones an adapter knows, the receipt records what
              would have been swapped.

A connection that is already open is never cut because sealing was paused, a site was switched off or the
stance changed: each request on it is looked at afresh and passed untouched when sealing no longer applies.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import ssl
import time
from collections import deque

import h11
import httpx

from .. import netcfg
from .. import stance as stance_mod
from ..tunnel import Blocked
from . import adapters, learn as learn_mod, page, routes, sites, whoami
from .ca import Authority, CAError, constraint_names

log = logging.getLogger("extratunnel.intercept")
SETTING = "intercept"
HEAD_LIMIT = 256 * 1024
IDLE_TIMEOUT = 600
HANDSHAKE_TIMEOUT = 20
DRAIN_LIMIT = 128 * 1024 * 1024    # how much of a refused upload is read and dropped before giving up
HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate", "te", "trailer",
       "transfer-encoding", "upgrade"}
DEFAULTS = {"on": False, "learn": False, "apis": True, "sites": {name: False for name in sites.SITES}}


def _has_h2():
    try:
        import h2  # noqa: F401
        return True
    except ImportError:
        return False


def _phone_device():
    from .. import phones
    return phones.current_device()


def _from_here(peer):
    """Did this connection come from this computer (not from a paired phone)?"""
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(peer[0]).split("%")[0])
    except (ValueError, TypeError, IndexError):
        return True
    return ip.is_loopback or bool(getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback)


def all_names():
    """Every DNS subtree the device certificate must be valid for."""
    return constraint_names(routes.api_patterns() + sites.site_patterns())


def _chosen(saved):
    """The sites the owner has switched on or off by hand. Settings saved before this was kept wrote every site as
    off whenever anything else changed, so there only an "on" can be taken as a choice."""
    if isinstance(saved.get("chosen"), list):
        return [n for n in saved["chosen"] if n in sites.SITES]
    return [n for n, v in (saved.get("sites") or {}).items() if v and n in sites.SITES]


def read_settings(store):
    saved = store.get_setting(SETTING) or {}
    chosen, was = _chosen(saved), saved.get("sites") or {}
    # "apis": are provider APIs opened as well, or only the chat sites that are switched on? The Switch says no when
    # coding tools are pointed at the gateway by address (the default), so that nothing else is opened on the way.
    out = {"on": bool(saved.get("on")), "learn": bool(saved.get("learn")), "apis": bool(saved.get("apis", True)),
           "sites": {name: bool(was.get(name)) if name in chosen else bool(sites.SITES[name].get("default_on", False)) for name in sites.SITES}}
    return out


def write_settings(store, **changes):
    saved = store.get_setting(SETTING) or {}
    cur, chosen = read_settings(store), _chosen(saved)
    for key in ("on", "learn", "apis"):
        if key in changes and changes[key] is not None:
            cur[key] = bool(changes[key])
    for name, value in (changes.get("sites") or {}).items():
        if name not in sites.SITES:
            raise ValueError("Unknown site %r. Known: %s." % (name, ", ".join(sites.SITES)))
        cur["sites"][name] = bool(value)
        if name not in chosen:
            chosen.append(name)
    store.set_setting(SETTING, dict(cur, chosen=chosen))
    return cur


def body_shape(data):
    """The layout of a request body with every piece of text replaced by its length: enough to compare what an
    app sent with what the tunnel sent on, and nothing that could be read."""
    try:
        body = json.loads(data.decode("utf-8", "replace") if isinstance(data, (bytes, bytearray)) else data)
    except (ValueError, AttributeError):
        return {"json": False, "bytes": len(data or b"")}
    if not isinstance(body, dict):
        return {"json": True, "type": type(body).__name__}

    def block(b):
        if not isinstance(b, dict):
            return {"type": type(b).__name__, "len": len(str(b))}
        out = {"type": b.get("type"), "keys": sorted(k for k in b if k not in ("text", "content", "input", "source", "data"))}
        if "cache_control" in b:
            out["cache_control"] = b["cache_control"]
        if isinstance(b.get("text"), str):
            out["len"] = len(b["text"])
        return out

    system = body.get("system")
    tools = body.get("tools") if isinstance(body.get("tools"), list) else []
    messages = body.get("messages") if isinstance(body.get("messages"), list) else []
    marks = []
    for i, m in enumerate(messages):
        for j, b in enumerate(m.get("content") if isinstance(m, dict) and isinstance(m.get("content"), list) else []):
            if isinstance(b, dict) and "cache_control" in b:
                marks.append([i, j, b.get("type"), b["cache_control"]])
    def outline(v, depth=0):
        if isinstance(v, dict):
            return {k: outline(x, depth + 1) for k, x in list(v.items())[:12]} if depth < 3 else "{...}"
        if isinstance(v, list):
            return [outline(x, depth + 1) for x in v[:3]]
        if isinstance(v, str):
            return "str:%d:%s" % (len(v), hashlib.sha256(v.encode()).hexdigest()[:6]) if len(v) > 12 else v
        return v

    return {"keys": sorted(body), "model": body.get("model"), "stream": body.get("stream"),
            "thread": outline(body.get("thread")) if "thread" in body else None,
            "system": [block(b) for b in system] if isinstance(system, list) else ({"str": len(system)} if isinstance(system, str) else None),
            "tools": {"count": len(tools),
                      "marked": [[i, t.get("cache_control"), bool(t.get("defer_loading"))] for i, t in enumerate(tools)
                                 if isinstance(t, dict) and ("cache_control" in t or t.get("defer_loading"))][:40],
                      "types": sorted({str(t.get("type") or "custom") for t in tools if isinstance(t, dict)})},
            "messages": {"count": len(messages), "cache_marks": marks[:20]},
            "extras": {k: body[k] for k in ("thinking", "context_management", "output_config", "betas", "tool_choice", "metadata")
                       if k in body and k != "metadata"}}


class Interceptor:
    def __init__(self, ctx, authority=None, upstreams=None, verify=None, proxy_port=None):
        self.ctx = ctx
        self.authority = authority or Authority()
        self.proxy_port = proxy_port
        # tests only: send a host's upstream traffic to a local stand-in ("host" -> "127.0.0.1:port")
        self.upstreams = dict(upstreams or {})
        self.verify = verify
        if not self.upstreams and os.environ.get("EXTRATUNNEL_TEST_UPSTREAMS"):
            self._test_upstreams()
        self.scopes = adapters.Scopes(ctx.store)
        self.recorder = learn_mod.Recorder()
        self.pages = page.Pages(self)     # chat sites with no browser add-on: the page helper and the backstop (page.py)
        self.site_specs = {name: routes.Spec(entry, klass="web", adapters={}) for name, entry in sites.SITES.items()}
        self.totals = {"sealed": 0, "passed": 0, "refused": 0, "blocked": 0, "failed": 0, "let_through": 0, "observed": 0}
        self.by_host = {}                 # host -> {"sealed": n, "passed": n, "refused": n}
        self.last_rejected = None         # the shape (never the text) of the last request a provider turned down
        self.last_unrecognised = None     # the layout (never the text) of the last request no adapter could seal
        self.recent = deque(maxlen=60)    # what just happened, by path pattern only (never content)
        self.last_error = None
        self.started = time.time()
        self._client = None
        self._net_gen = -1
        self._settings = (0.0, None)
        self._stance = (0.0, None)
        self._noted = {}                  # (host, rule) -> when a "let through" event was last written
        self._owner = (0.0, None)
        self._latency = deque(maxlen=200)  # milliseconds this side added per sealed request, before the provider answered

    def _test_upstreams(self):
        try:
            mapping = json.loads(os.environ["EXTRATUNNEL_TEST_UPSTREAMS"])
        except ValueError:
            return
        for host, target in mapping.items():
            if str(target).split(":")[0] in ("127.0.0.1", "localhost"):      # only ever a stand-in on this computer
                self.upstreams[host] = target
        cafile = os.environ.get("EXTRATUNNEL_TEST_UPSTREAM_CA")
        if cafile and self.upstreams:
            import certifi
            ctx = ssl.create_default_context(cafile=certifi.where())
            ctx.load_verify_locations(cafile)
            self.verify = ctx

    # ------------------------------------------------------------------ settings and facts
    def settings(self):
        at, value = self._settings
        if value is None or time.time() - at > 1.0:
            value = read_settings(self.ctx.store)
            self._settings = (time.time(), value)
        if not value["on"] and _phone_device() and self.switch_on():
            # A paired phone (phones.py): its AI calls are opened whenever this computer's switch is on, even when this
            # computer's own tools are connected by address and nothing of this computer's is opened.
            return dict(value, on=True)
        return value

    def switch_on(self):
        """Is the computer's switch on and not paused? Read at most once a second."""
        at, value = getattr(self, "_switch", (0.0, None))
        if value is None or time.time() - at > 1.0:
            sw = self.ctx.store.get_setting("switch") or {}
            value = bool(sw.get("on")) and not sw.get("paused")
            self._switch = (time.time(), value)
        return value

    def refresh(self):
        self._settings = (0.0, None)
        self._switch = (0.0, None)
        self._stance = (0.0, None)
        self.pages.refresh()

    def stance(self):
        at, value = self._stance
        if value is None or time.time() - at > 1.0:
            value = stance_mod.read(self.ctx.store)
            resolver = getattr(self.ctx, "resolver", None)
            if resolver is not None:          # the policy of the person this computer belongs to (team.py)
                try:
                    value = resolver(self.owner()).stance or value
                except Exception:
                    pass
            self._stance = (time.time(), value)
        return value

    def strict(self) -> bool:
        """May the tunnel refuse or stop a request? Only under the stance Enforce."""
        return stance_mod.refuses(self.stance())

    def still_wanted(self, spec) -> bool:
        """Is this connection, opened a while ago, still one to seal? Not after sealing was paused, the site was
        switched off, or provider APIs were taken out. Its requests then pass untouched; it is not cut."""
        cfg = self.settings()
        if not cfg["on"]:
            return False
        if isinstance(spec, _LearnOnly):
            return bool(cfg["learn"])
        if spec.klass == "web":
            return bool(spec.site and cfg["sites"].get(spec.site))
        return bool(cfg.get("apis", True))

    def owner(self):
        """Whose receipts intercepted requests are: the admin who turned the switch on, else the first admin."""
        at, value = self._owner
        if time.time() - at > 30:
            store = self.ctx.store
            value = (store.get_setting("switch") or {}).get("by")
            if not value:
                row = store.one("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY created LIMIT 1")
                value = row["id"] if row else None
            self._owner = (time.time(), value)
        return value

    def spec_for(self, host, klass, allowed=False):
        """The rules for a host if its tunnel would be opened right now, else None."""
        cfg = self.settings()
        if not cfg["on"]:
            return None
        host = (host or "").lower().rstrip(".")
        if klass == "api":
            return routes.api_spec(host) if cfg.get("apis", True) else None
        if klass == "web":
            for name, spec in self.site_specs.items():
                if host in spec.hosts:
                    if cfg["sites"].get(name):
                        return spec
                    if cfg["learn"] and allowed:
                        return _LearnOnly(spec)
        return None

    def relays(self, host, klass):
        """Is this a helper host (static files, sign-in) of a chat site whose adapter is on? Such a host is let
        through unread even when the browser extension is not checking in."""
        if klass != "web":
            return False
        cfg = self.settings()
        if not cfg["on"]:
            return False
        host = (host or "").lower().rstrip(".")
        return any(cfg["sites"].get(name) and any(routes._matches(p, host) for p in entry.get("relay", []))
                   for name, entry in sites.SITES.items())

    def wants(self, host, klass, local=True, allowed=False):
        """Called for every CONNECT to a catalogued host. Returns the Spec when the tunnel is to be opened."""
        if not local or not klass:
            return None
        spec = self.spec_for(host, klass, allowed)
        if spec is None:
            return None
        try:
            if not self.authority.load():
                self.last_error = "There is no ExtraTunnel certificate yet, so nothing can be opened. Turn the switch on."
                return None
            if not self.authority.covers(host):
                self.last_error = ("The ExtraTunnel certificate is not valid for %s (it was made before that host could be sealed). "
                                   "Remove the certificate and turn the switch on again." % host)
                return None
        except CAError as exc:
            self.last_error = str(exc)
            return None
        return spec

    def status(self):
        cfg = self.settings()
        lat = sorted(self._latency)
        return {"available": True, "on": cfg["on"], "learn": cfg["learn"], "sites": dict(cfg["sites"]), "apis": cfg.get("apis", True),
                "stance": self.stance(), "requests": dict(self.totals),
                "hosts": {kind: sorted(h for h, c in self.by_host.items() if c.get(kind))
                          for kind in ("sealed", "passed", "refused", "let_through", "observed")},
                "by_host": {h: dict(c) for h, c in sorted(self.by_host.items())},
                "last_error": self.last_error, "since": int(self.started), "http2_upstream": _has_h2(),
                "added_ms": {"median": round(lat[len(lat) // 2], 1), "p90": round(lat[int(len(lat) * 0.9)], 1), "count": len(lat)} if lat else None,
                "recent": list(self.recent)[-20:], "last_rejected": self.last_rejected, "last_unrecognised": self.last_unrecognised, "learned": self.recorder.summary() if cfg["learn"] else None,
                "pages": self.pages.status()}

    def _count(self, host, kind, method="", path="", rule="", app=None):
        self.totals[kind] = self.totals.get(kind, 0) + 1
        slot = self.by_host.setdefault(host, {})
        slot[kind] = slot.get(kind, 0) + 1
        if len(self.by_host) > 500:
            self.by_host.clear()
        self.recent.append({"ts": int(time.time()), "host": host, "method": method, "path": learn_mod.path_pattern(path),
                            "action": kind, "rule": rule, "app": app})

    # ------------------------------------------------------------------ upstream
    def client(self):
        if self._client is not None and self._net_gen != netcfg.generation():
            old, self._client = self._client, None        # the company proxy or root changed: new connections
            asyncio.get_running_loop().create_task(old.aclose())
        if self._client is None:
            self._net_gen = netcfg.generation()
            self._client = netcfg.async_client(
                trust_env=False, http2=_has_h2(), follow_redirects=False,
                verify=self.verify if self.verify is not None else True,
                # No read limit: chat sites hold long-lived streams open (claude.ai's StreamTimeline sits
                # quiet for minutes between messages). A read limit cut them and the page said "offline".
                # The browser keeps its own timeouts; connecting still has one.
                timeout=httpx.Timeout(connect=netcfg.CONNECT_S, read=None, write=netcfg.FIRST_BYTE_S, pool=30),
                limits=httpx.Limits(max_connections=256, max_keepalive_connections=64, keepalive_expiry=90))
        return self._client

    async def aclose(self):
        client, self._client = self._client, None
        if client is not None:
            await client.aclose()
        self.recorder.flush()

    def _upstream_request(self, method, host, target, headers, content):
        stand_in = self.upstreams.get(host)
        url = "https://%s%s" % (stand_in or host, target)
        headers = [(k, v) for k, v in headers if k != "host"] + [("host", host)]
        return self.client().build_request(method, url, headers=headers, content=content,
                                           extensions={"sni_hostname": host} if stand_in else {})

    # ------------------------------------------------------------------ one tunnel
    async def serve(self, reader, writer, host, peer, spec):
        """Open one tunnel and handle what is inside. Returns False, with nothing written, when the tunnel could
        not be opened and the stance lets the proxy relay it unread instead."""
        host = host.lower().rstrip(".")
        try:
            tls = self.authority.context(host)
        except (CAError, ssl.SSLError, OSError) as exc:
            self.last_error = str(exc)
            if not self.strict():
                self._note_let_through(host, "", "", None, "could not be opened to seal (%s)" % type(exc).__name__, "not-opened")
                return False
            body = ("ExtraTunnel could not open this connection to seal it: %s\n" % exc).encode()
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n"
                         b"Connection: close\r\nX-ET-Guard: intercept-failed\r\n\r\n" % len(body) + body)
            await writer.drain()
            return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        # Only a connection from this computer can be traced to a process here; a phone's port means nothing on this machine.
        caller = whoami.start(peer, self.proxy_port) if _from_here(peer) else whoami.Caller()
        try:
            await asyncio.wait_for(_start_tls(writer, tls), HANDSHAKE_TIMEOUT + 5)
        except (ssl.SSLError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
            # The app did not accept the certificate (not trusted yet, pinned, or its own bundle). Nothing was sent.
            self.totals["failed"] += 1
            self.last_error = ("%s: the app did not accept the tunnel's certificate, so its request was not sent (%s). If this is "
                               "an app you use, see 'what breaks' in INTERCEPT.md." % (host, type(exc).__name__))
            self.recent.append({"ts": int(time.time()), "host": host, "method": "", "path": "", "action": "failed",
                                "rule": "tls", "app": caller.name()})
            return "tls-failed"
        await self._http(reader, writer, host, spec, caller)

    async def _http(self, reader, writer, host, spec, caller):
        conn = h11.Connection(h11.SERVER, max_incomplete_event_size=HEAD_LIMIT)

        async def next_event(timeout=IDLE_TIMEOUT):
            while True:
                event = conn.next_event()
                if event is h11.NEED_DATA:
                    data = await asyncio.wait_for(reader.read(65536), timeout)
                    conn.receive_data(data)
                    continue
                return event

        async def send(event):
            data = conn.send(event)
            if data:
                writer.write(data)
                await writer.drain()

        io = _IO(conn, next_event, send, reader, writer)
        while True:
            try:
                event = await next_event()
            except (asyncio.TimeoutError, h11.RemoteProtocolError, ConnectionError, OSError):
                return
            if type(event) is not h11.Request:
                return                                  # the app closed the connection (or sent nonsense)
            try:
                keep = await self._request(io, event, host, spec, caller)
            except (ConnectionError, OSError, asyncio.TimeoutError, h11.ProtocolError):
                return
            if not keep or conn.our_state is h11.MUST_CLOSE or conn.their_state is h11.MUST_CLOSE:
                return
            try:
                if conn.their_state is not h11.DONE:
                    await io.discard()
                conn.start_next_cycle()
            except (h11.ProtocolError, asyncio.TimeoutError, ConnectionError, OSError):
                return

    # ------------------------------------------------------------------ one request
    async def _request(self, io, event, host, spec, caller):
        method = event.method.decode("ascii", "replace").upper()
        target = event.target.decode("latin-1")
        if target.lower().startswith(("http://", "https://")):
            target = "/" + target.split("/", 3)[3] if target.count("/") >= 3 else "/"
        path, _, query = target.partition("?")
        headers = [(n.decode("latin-1").lower(), v.decode("latin-1")) for n, v in event.headers]
        get = dict(headers).get
        has_body = bool(get("transfer-encoding")) or (get("content-length") or "0").strip() not in ("0", "")
        agent = get("user-agent")
        app = caller.name(agent)
        upgrade = "upgrade" in (get("connection") or "").lower() and (get("upgrade") or "").lower() == "websocket"
        if getattr(spec, "site", None):
            self.pages.arrive(spec.site)
        if path.startswith(page.PREFIX):         # ExtraTunnel's own page helper: answered on this computer, never sent on
            return await self.pages.local(io, host, spec, method, path, headers, has_body)
        strict = self.strict()
        through = (io, host, spec, method, target, path, query, headers, has_body, app)
        if not self.still_wanted(spec):
            # Sealing stopped applying after this connection was opened (paused, or the site was switched off).
            # The connection is not cut: what is left on it passes exactly as the app sends it.
            if upgrade:
                self._count(host, "passed", method, path, "websocket", app)
                await self._websocket(io, event, host, target)
                return False
            return await self._pass(*through, routes.Plan("pass", rule="off"))
        plan = spec.classify(method, path, has_body)

        if upgrade:
            if spec.klass == "web" and plan.action != "refuse":
                self._count(host, "passed", method, path, "websocket", app)
                await self._websocket(io, event, host, target)
                return False
            if not strict:
                self._note_let_through(host, method, path, app, "a WebSocket connection, which ExtraTunnel does not seal", "websocket")
                await self._websocket(io, event, host, target)
                return False
            return await self._refuse(io, host, spec, method, path, app, 403,
                                      "ExtraTunnel does not seal WebSocket connections to this provider, so the connection was refused. "
                                      "Most tools fall back to ordinary requests.", "websocket")
        if plan.action == "refuse":
            if not strict:
                return await self._let_through(*through, plan.reason, plan.rule, quiet=plan.quiet)
            return await self._refuse(io, host, spec, method, path, app, 403, "ExtraTunnel did not send this request. " + plan.reason,
                                      plan.rule, quiet=plan.quiet)
        if plan.action == "pass":
            held = await self.pages.before_pass(io, host, spec, method, target, path, query, headers, has_body, strict)   # the backstop
            if held.refuse:
                return await self._refuse(io, host, spec, method, path, app, held.status, held.refuse, held.rule, quiet=held.quiet)
            return await self._pass(*through, plan, held.body, held.editor, lead=held.lead)
        why = self.pages.gate(host, spec, method, path, headers, strict)
        if why:
            if not strict:
                return await self._let_through(*through, why, "page")
            return await self._refuse(io, host, spec, method, path, app, 409, why, "page")
        if self.stance() == stance_mod.OBSERVE:
            return await self._observe(*through, plan, lambda: caller.name(agent))
        return await self._seal(io, host, spec, method, target, path, query, headers, app, plan, lambda: caller.name(agent))

    # ------------------------------------------------------------------ not refusing (stances Protect and Observe)
    def _note_let_through(self, host, method, path, app, why, rule, quiet=False):
        """Write down a request that could not be handled and was sent on as it came: a count, a row in the live
        feed, and an event (at most one a minute for the same host and reason, so a chatty app does not fill the list)."""
        self._count(host, "let_through", method, path, rule, app)
        if quiet:
            return
        now, key = time.time(), (host, rule)
        if now - self._noted.get(key, 0) < 60:
            return
        self._noted[key] = now
        if len(self._noted) > 2000:
            self._noted.clear()
        log.info("let through %s %s%s (%s)", method, host, learn_mod.path_pattern(path), rule)
        try:
            self.ctx.svc.note_refused(surface="intercept", host=host, app=app, user_id=self.owner(), verdict="let through",
                                      why="Sent as written, not sealed: %s" % why)
            self.ctx.store.event("let_through", None, host=host, rule=rule, path=learn_mod.path_pattern(path), stance=self.stance())
        except Exception:
            log.debug("could not write down a request that was let through", exc_info=True)

    async def _let_through(self, io, host, spec, method, target, path, query, headers, has_body, app, why, rule,
                           held=None, lead=None, quiet=False):
        """Send a request on exactly as the app wrote it, because it could not be sealed and nothing is refused."""
        self._note_let_through(host, method, path, app, why, rule, quiet)
        return await self._pass(io, host, spec, method, target, path, query, headers, has_body, app,
                                routes.Plan("pass", rule="let-through:" + rule), held, lead=lead, count=None)

    async def _observe(self, io, host, spec, method, target, path, query, headers, has_body, app, plan, who=None):
        """Stance Observe: work out what would have been swapped, write that in the receipt, send the request as written."""
        get = dict(headers).get
        try:
            length = int(get("content-length") or 0)
        except ValueError:
            length = 0
        body, lead = (None, None) if length > adapters.MAX_BODY else await io.body_or_lead(adapters.MAX_BODY)
        if body is not None:
            env = adapters.Env(self.ctx.svc, self.scopes, self.ctx.policy().get("images", "allow"), self.owner(), app)
            try:
                call = await asyncio.to_thread(plan.adapter.open, adapters.Request(host, method, path, query, headers, body), env)
                call.ob.meta["app"] = who() if who else app
                call.ob.finish(body)
            except Exception as exc:              # looking must never get in the way of the request
                log.debug("observe: %s %s could not be looked at (%s)", host, learn_mod.path_pattern(path), type(exc).__name__)
        self._count(host, "observed", method, path, plan.rule, app)
        return await self._pass(io, host, spec, method, target, path, query, headers, has_body, app,
                                routes.Plan("pass", rule="observe"), body, lead=lead, count=None)

    async def _refuse(self, io, host, spec, method, path, app, status, message, rule, quiet=False, code="extratunnel_refused"):
        self._count(host, "refused", method, path, rule, app)
        if not quiet:
            log.info("refused %s %s%s (%s)", method, host, learn_mod.path_pattern(path), rule)
        if not quiet and rule not in ("blocked", "unreachable"):     # those two already have a receipt, and so a feed row
            try:
                self.ctx.svc.note_refused(surface="intercept", host=host, app=app, user_id=self.owner(), why=message)
            except Exception:                                        # the feed is a courtesy; never let it change the answer
                log.debug("could not add a refused request to the live feed", exc_info=True)
        body = json.dumps(adapters.error_body(spec.api, status, message, code)).encode()
        waiting = io.conn.they_are_waiting_for_100_continue
        headers = [("content-type", "application/json"), ("content-length", str(len(body))), ("x-extratunnel", "refused"),
                   ("cache-control", "no-store")]
        if waiting:
            headers.append(("connection", "close"))
        await io.send(h11.Response(status_code=status, headers=headers))
        await io.send(h11.Data(data=body))
        await io.send(h11.EndOfMessage())
        # Read and drop whatever body the app is still sending, so it gets to read this answer instead of a broken pipe.
        drained = await io.discard()
        return drained and not waiting

    async def _seal(self, io, host, spec, method, target, path, query, headers, app, plan, who=None):
        started = time.perf_counter()
        get = dict(headers).get
        try:
            length = int(get("content-length") or 0)
        except ValueError:
            length = 0
        strict = self.strict()
        through = (io, host, spec, method, target, path, query, headers, True, app)
        if length > adapters.MAX_BODY:
            if not strict:
                return await self._let_through(*through, "larger than ExtraTunnel seals in one piece", "too-large")
            return await self._refuse(io, host, spec, method, path, app, 413, "This request is larger than ExtraTunnel seals in one piece "
                                      "(%d MB), so it was not sent." % (adapters.MAX_BODY // 2 ** 20), "too-large")
        body, lead = await io.body_or_lead(adapters.MAX_BODY)
        if body is None:
            if not strict:
                return await self._let_through(*through, "larger than ExtraTunnel seals in one piece", "too-large", lead=lead)
            return await self._refuse(io, host, spec, method, path, app, 413, "This request is larger than ExtraTunnel seals in one piece, "
                                      "so it was not sent.", "too-large")
        if spec.klass == "web" and self.settings()["learn"]:       # learn mode: the layout of requests that are sealed too
            try:
                get_ = dict(headers).get
                self.recorder.observe(host, method, path, query, headers, get_("content-type"), body[:learn_mod.MAX_SAMPLE], len(body),
                                      0, [], None, b"", 0)
            except Exception:
                log.exception("learn mode could not record a sealed request")
            if getattr(plan.adapter, "name", "") == "claude-web-rpc":   # its format is still being learned: send it as it is
                return await self._let_through(*through, "learn mode is on for this format", "learning:" + plan.adapter.name, held=body)
        req = adapters.Request(host, method, path, query, headers, body)
        env = adapters.Env(self.ctx.svc, self.scopes, self.ctx.policy().get("images", "allow"), self.owner(), app)
        try:
            call = await asyncio.to_thread(plan.adapter.open, req, env)
        except adapters.Refuse as exc:
            # Keep the layout (never the text) of what could not be sealed, so a site that changed can be supported again.
            try:
                self.last_unrecognised = {"ts": int(time.time()), "host": host, "path": learn_mod.path_pattern(path), "app": app,
                                          "adapter": plan.adapter.name, "why": str(exc.message)[:200],
                                          "layout": learn_mod.body_shape(get("content-type") or "", body)}
                self.ctx.store.event("layout_not_recognised", None, host=host, adapter=plan.adapter.name, path=learn_mod.path_pattern(path))
            except Exception:
                log.debug("could not note an unrecognised layout", exc_info=True)
            if not strict:
                try:
                    self.pages.unsealable(spec, exc.message)
                except Exception:
                    log.debug("could not count a message let through", exc_info=True)
                return await self._let_through(*through, str(exc.message), "unsealable:" + plan.adapter.name, held=body)
            return await self._refuse(io, host, spec, method, path, app, exc.status, exc.message, "unsealable:" + plan.adapter.name)
        except Exception:
            log.exception("sealing failed for %s %s", host, learn_mod.path_pattern(path))
            if not strict:
                return await self._let_through(*through, "an error while sealing (the reason is in the ExtraTunnel log)", "seal-error", held=body)
            return await self._refuse(io, host, spec, method, path, app, 500, "ExtraTunnel could not seal this request, so it was not sent. "
                                      "The reason is in the ExtraTunnel log.", "seal-error")
        call.ob.meta["app"] = caller_name = (who() if who else app)      # the process look-up may have finished by now
        call.ob.meta["seal_ms"] = round((time.perf_counter() - started) * 1000, 1)   # time this side added, for the AI screen
        try:
            receipt = call.finish()
        except Blocked as exc:
            self._count(host, "blocked", method, path, plan.rule, caller_name)
            return await self._refuse(io, host, spec, method, path, app, 422,
                                      "ExtraTunnel blocked this request before it left the device: %d item(s) did not pass the outbound "
                                      "check. Nothing was sent. Receipt %s." % (exc.count, exc.receipt["body"]["id"]), "blocked", code="extratunnel_blocked")
        rid = receipt["body"]["id"]
        why = self.pages.sealed(host, spec, call, receipt, get("content-type"), strict)
        if why:
            return await self._refuse(io, host, spec, method, path, app, 422, why, "backstop:sealed")
        tap = os.environ.get("EXTRATUNNEL_TAP_DIR")       # tests only: keep a copy of every byte that leaves
        if tap:
            os.makedirs(tap, exist_ok=True)
            with open(os.path.join(tap, "%s.json" % rid), "wb") as fh:
                fh.write(call.data)
        out = [(k, v) for k, v in headers if k not in HOP and k not in ("content-length", "content-encoding", "accept-encoding", "expect", "host")]
        if call.content_type:
            out = [(k, v) for k, v in out if k != "content-type"] + [("content-type", call.content_type)]
        out.append(("accept-encoding", "identity"))
        self._latency.append((time.perf_counter() - started) * 1000)
        try:
            resp = await self.client().send(self._upstream_request(method, host, target, out, call.data), stream=True)
        except httpx.HTTPError as exc:
            status, code, why = netcfg.upstream_failure(exc, host)
            self.last_error = why + " The sealed request was not delivered."
            self.ctx.store.event("upstream_unreachable", None, receipt=rid, error=type(exc).__name__, host=host)
            return await self._refuse(io, host, spec, method, path, app, status, self.last_error, "unreachable", code=code)
        self._count(host, "sealed", method, path, plan.rule, caller_name)
        dump = os.environ.get("EXTRATUNNEL_DEBUG_SHAPES")
        head = bytearray()
        try:
            ctype = resp.headers.get("content-type", "")
            encoding = resp.headers.get("content-encoding", "").strip().lower()
            base = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in resp.headers.raw]
            base = [(k, v) for k, v in base if k not in HOP and k != "content-length"] + [("x-extratunnel-receipt", rid)]
            if encoding not in ("", "identity", "gzip", "deflate"):
                # asked for plain, got something this side cannot open: hand it on untouched (placeholders stay placeholders)
                await io.send(h11.Response(status_code=resp.status_code, headers=base))
                async for chunk in resp.aiter_raw():
                    await io.send(h11.Data(data=chunk))
                await io.send(h11.EndOfMessage())
                return True
            base = [(k, v) for k, v in base if k != "content-encoding"]
            feeder = call.stream(ctype) if resp.status_code < 400 and call.streaming else None
            if feeder is not None:
                await io.send(h11.Response(status_code=resp.status_code, headers=base))
                async for chunk in resp.aiter_bytes():
                    if dump and len(head) < 6000:
                        head.extend(chunk[:6000 - len(head)])
                    piece = feeder.feed(chunk)
                    if piece:
                        await io.send(h11.Data(data=piece))
                tail = feeder.close() if hasattr(feeder, "close") else b""
                if tail:
                    await io.send(h11.Data(data=tail))
                await io.send(h11.EndOfMessage())
                return True
            raw = await resp.aread()
            if resp.status_code < 400:
                raw = await asyncio.to_thread(call.unseal_body, raw, ctype)
            elif resp.status_code in (400, 422):
                # The provider turned the sealed request down. Keep its shape (never its text) so the cause can be found.
                self._note_rejected(host, path, caller_name, resp.status_code, body, call.data, raw)
            await io.send(h11.Response(status_code=resp.status_code, headers=base + [("content-length", str(len(raw)))]))
            if raw and method != "HEAD":
                await io.send(h11.Data(data=raw))
            await io.send(h11.EndOfMessage())
            return True
        finally:
            await resp.aclose()
            if dump:
                try:
                    first = {}
                    for line in bytes(head).decode("utf-8", "replace").splitlines():
                        if line.startswith("data:") and '"message_start"' in line:
                            msg = json.loads(line[5:]).get("message") or {}
                            first = {k: (("str:%d:%s" % (len(v), hashlib.sha256(v.encode()).hexdigest()[:6])) if isinstance(v, str) and len(v) > 12 else
                                         (sorted(v) if isinstance(v, dict) else v if not isinstance(v, list) else len(v))) for k, v in msg.items()}
                            break
                    with open(dump, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"ok": resp.status_code, "path": learn_mod.path_pattern(path), "before": body_shape(body),
                                             "after": body_shape(call.data), "answer_start": first,
                                             "answer_headers": sorted(k for k in resp.headers if "thread" in k.lower() or "request-id" in k.lower())}) + "\n")
                except Exception:
                    log.debug("debug shape dump failed", exc_info=True)

    def _note_rejected(self, host, path, app, status, original, sealed, answer):
        try:
            note = {"ts": int(time.time()), "host": host, "path": learn_mod.path_pattern(path), "app": app, "status": status,
                    "before": body_shape(original), "after": body_shape(sealed)}
            try:
                err = json.loads(answer.decode("utf-8", "replace")).get("error") or {}
                note["error_type"] = str(err.get("type") or "")[:60]
            except (ValueError, AttributeError):
                err = {}
            self.last_rejected = note
            self.ctx.store.event("provider_rejected", None, host=host, status=status, error_type=note.get("error_type"))
            dump = os.environ.get("EXTRATUNNEL_DEBUG_SHAPES")      # development only: the provider's message is kept too
            if dump:
                with open(dump, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(dict(note, message=str(err.get("message") or "")[:600])) + "\n")
        except Exception:
            log.debug("could not note a rejected request", exc_info=True)

    async def _pass(self, io, host, spec, method, target, path, query, headers, has_body, app, plan, held=None, editor=None,
                    lead=None, count="passed"):
        """`held` is the body when it was already read (page.py's backstop); `lead` is its beginning when only that
        was read (the rest is still coming); `editor` changes the reply on its way back; `count` names the total
        this request adds to (None when the caller has counted it already)."""
        get = dict(headers).get
        learning = spec.klass == "web" and self.settings()["learn"]
        sample_in, total_in = bytearray(), [0]

        async def body():
            for chunk in lead or ():
                total_in[0] += len(chunk)
                yield chunk
            async for chunk in io.body_chunks():
                total_in[0] += len(chunk)
                if learning and len(sample_in) < learn_mod.MAX_SAMPLE:
                    sample_in.extend(chunk[:learn_mod.MAX_SAMPLE - len(sample_in)])
                yield chunk

        out = [(k, v) for k, v in headers if k not in HOP and k not in ("expect", "host")]
        if learning:
            out = [(k, v) for k, v in out if k != "accept-encoding"] + [("accept-encoding", "identity")]
        if editor is not None:
            out = editor.request_headers(out)
        if held is not None:
            content, total_in[0] = held, len(held)
            sample_in.extend(held[:learn_mod.MAX_SAMPLE])
        elif has_body or lead is not None:
            content = body()
        else:
            content = None
            await io.discard()
        try:
            resp = await self.client().send(self._upstream_request(method, host, target, out, content), stream=True)
        except httpx.HTTPError as exc:
            status, code, self.last_error = netcfg.upstream_failure(exc, host)
            self._count(host, "failed", method, path, "unreachable", app)
            if io.conn.our_state is not h11.SEND_RESPONSE:
                return False
            body_ = json.dumps(adapters.error_body(spec.api, status, self.last_error, code)).encode()
            await io.send(h11.Response(status_code=status, headers=[("content-type", "application/json"), ("content-length", str(len(body_))),
                                                                  ("connection", "close")]))
            await io.send(h11.Data(data=body_))
            await io.send(h11.EndOfMessage())
            return False
        if count:
            self._count(host, count, method, path, plan.rule, app)
        sample_out, total_out = bytearray(), 0
        try:
            base = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in resp.headers.raw]
            base = [(k, v) for k, v in base if k not in HOP]
            if resp.status_code in (204, 304) or method == "HEAD" or 100 <= resp.status_code < 200:
                base = [(k, v) for k, v in base if k != "content-length" or method == "HEAD"]
            if editor is not None:
                base = editor.start(resp.status_code, base)
            await io.send(h11.Response(status_code=resp.status_code, headers=base))
            async for chunk in resp.aiter_raw():
                total_out += len(chunk)
                if learning and len(sample_out) < learn_mod.MAX_SAMPLE:
                    sample_out.extend(chunk[:learn_mod.MAX_SAMPLE - len(sample_out)])
                if editor is not None:
                    chunk = editor.feed(chunk)
                if method != "HEAD" and chunk:
                    await io.send(h11.Data(data=chunk))
            tail = editor.close() if editor is not None else b""
            if tail:
                await io.send(h11.Data(data=tail))
            await io.send(h11.EndOfMessage())
        finally:
            await resp.aclose()
        if learning:
            try:
                self.recorder.observe(host, method, path, query, headers, get("content-type"), bytes(sample_in), total_in[0],
                                      resp.status_code, [(k.decode("latin-1"), "") for k, _ in resp.headers.raw],
                                      resp.headers.get("content-type"), bytes(sample_out), total_out)
            except Exception:
                log.exception("learn mode could not record an exchange")
        return True

    async def _websocket(self, io, event, host, target):
        """A chat site's WebSocket: connect to the real host and relay bytes both ways, unread."""
        stand_in = self.upstreams.get(host)
        if isinstance(self.verify, ssl.SSLContext):
            ctx = self.verify
        elif netcfg.ssl_context() is not None:
            ctx = netcfg.ssl_context()
        else:
            import certifi
            ctx = ssl.create_default_context(cafile=certifi.where())
        addr, port = (stand_in.rsplit(":", 1)[0], int(stand_in.rsplit(":", 1)[1])) if stand_in else (host, 443)
        try:
            proxy = netcfg.proxy_for(addr)
            if proxy:
                up_reader, up_writer = await netcfg.open_tunnel(proxy, addr, port)
                await asyncio.wait_for(up_writer.start_tls(ctx, server_hostname=host), 20)
            else:
                up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(addr, port, ssl=ctx, server_hostname=host), 20)
        except (OSError, asyncio.TimeoutError, ssl.SSLError):
            return
        head = b"%s %s HTTP/1.1\r\n" % (event.method, target.encode("latin-1"))
        head += b"".join(b"%s: %s\r\n" % (n, v) for n, v in event.headers.raw_items()) + b"\r\n"
        up_writer.write(head + io.conn.trailing_data[0])

        async def pump(src, dst):
            try:
                while True:
                    data = await src.read(65536)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
            except (ConnectionError, OSError):
                pass
        tasks = [asyncio.create_task(pump(io.reader, up_writer)), asyncio.create_task(pump(up_reader, io.writer))]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            try:
                up_writer.close()
            except (OSError, RuntimeError):
                pass


class _LearnOnly:
    """A chat site whose adapter is off, opened only to record shapes: every request passes untouched."""

    def __init__(self, spec):
        self.name, self.klass, self.hosts, self.api, self.site = spec.name, spec.klass, spec.hosts, spec.api, spec.site

    def classify(self, method, path, has_body=True):
        return routes.Plan("pass", rule="learn")


class _IO:
    """The app's side of one intercepted connection."""

    def __init__(self, conn, next_event, send, reader, writer):
        self.conn, self.next_event, self.send, self.reader, self.writer = conn, next_event, send, reader, writer

    async def _continue(self):
        if self.conn.they_are_waiting_for_100_continue:
            await self.send(h11.InformationalResponse(status_code=100, headers=[]))

    async def body(self, limit):
        """The whole request body, or None if it is larger than `limit`."""
        return (await self.body_or_lead(limit))[0]

    async def body_or_lead(self, limit):
        """(body, None), or (None, the pieces read so far) when the body is larger than `limit`. With the pieces
        in hand the request can still be sent on: the pieces, then whatever body_chunks() brings."""
        await self._continue()
        parts, size = [], 0
        while True:
            event = await self.next_event(120)
            if type(event) is h11.Data:
                size += len(event.data)
                parts.append(bytes(event.data))
                if size > limit:
                    return None, parts
            elif type(event) is h11.EndOfMessage:
                return b"".join(parts), None
            else:
                raise ConnectionError("the request ended early")

    async def body_chunks(self):
        await self._continue()
        while True:
            event = await self.next_event(120)
            if type(event) is h11.Data:
                yield bytes(event.data)
            elif type(event) is h11.EndOfMessage:
                return
            else:
                raise ConnectionError("the request ended early")

    async def discard(self, limit=DRAIN_LIMIT):
        """Read and drop what is left of the request so the connection can be used again. False if that is too much."""
        if self.conn.their_state is h11.DONE:
            return True
        if self.conn.their_state is not h11.SEND_BODY:
            return False
        size, deadline = 0, time.monotonic() + 60
        try:
            while time.monotonic() < deadline:
                event = await self.next_event(5)
                if type(event) is h11.Data:
                    size += len(event.data)
                    if size > limit:
                        return False
                elif type(event) is h11.EndOfMessage:
                    return True
                else:
                    return False
            return False
        except (asyncio.TimeoutError, h11.ProtocolError, ConnectionError, OSError):
            return False


async def _start_tls(writer, context):
    """Turn the app's plain connection into TLS, with this side as the server."""
    if hasattr(writer, "start_tls"):                       # Python 3.11+
        await writer.start_tls(context, ssl_handshake_timeout=HANDSHAKE_TIMEOUT)
        return
    loop = asyncio.get_running_loop()                      # Python 3.10
    protocol = writer.transport.get_protocol()
    transport = await loop.start_tls(writer.transport, protocol, context, server_side=True, ssl_handshake_timeout=HANDSHAKE_TIMEOUT)
    writer._transport = transport
    protocol._transport = transport
    protocol._over_ssl = True
