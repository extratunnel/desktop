# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The DNS shield: a small filtering resolver inside the gateway.

It listens on 127.0.0.1:15353 (UDP and TCP), answers names on the blocklist with 0.0.0.0 (or :: for IPv6) and passes
every other question to the network's own DNS servers. Port 5353 is not used because it is multicast DNS, which
macOS's mDNSResponder already holds.

Pointing the whole computer at it needs administrator rights, so it only happens after a click and the system's
password dialog (macOS):
  1. a pf redirect, in the anchor com.apple/250.ExtraTunnelDNS that the stock /etc/pf.conf already evaluates:
       rdr pass on lo0 inet proto { udp tcp } from any to 127.0.0.1 port 53 -> 127.0.0.1 port 15353
  2. every active network service's DNS set to "127.0.0.1" followed by the network's own DNS servers with
     networksetup: the servers that service had set by hand, or else the ones the network handed out (DHCP).
The servers after 127.0.0.1 are there on purpose: if ExtraTunnel is not running, nothing answers on 127.0.0.1 and
the system moves on to the network's own DNS, so quitting the app does not take the internet away (fail open) and
company DNS filtering and internal names keep working. If the network's DNS cannot be read, the shield is not
turned on. Turning it off puts back each service's earlier DNS setting exactly and empties the anchor.

While it runs, questions it does not block go to the network's own DNS servers too. A public resolver (1.1.1.1) is
used only when no network DNS server can be read at all.

What it cannot do: block by app (pf on macOS has no per-app rules), or see names that apps resolve themselves over
DNS-over-HTTPS (some browsers do). Both are said on the Network screen.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

from .run import run, run_admin

PORT = 15353
ANCHOR = "com.apple/250.ExtraTunnelDNS"
LAST_RESORT = "1.1.1.1"     # only while the shield runs and no network DNS server can be read; never written to settings
DATA = Path(__file__).resolve().parent / "data"
COALESCE = 60          # repeats of one blocked name within this many seconds share one receipt (with their count)


def load_bundled():
    out = {}
    try:
        for line in (DATA / "blocklist.txt").read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            cat, _, dom = line.partition(" ")
            if dom:
                out[dom.strip().lower().rstrip(".")] = cat
    except OSError:
        pass
    return out


class Blocklist:
    def __init__(self):
        self.domains = load_bundled()
        self.source = "bundled"
        self.allow = set()
        self.updated = None

    def merge(self, items, source):
        """items: [{"domain", "category"}] or ["domain"] from ExtraTunnel Cloud's /v1/intel/domains."""
        added = 0
        for it in items or []:
            dom = (it.get("domain") if isinstance(it, dict) else it) or ""
            dom = dom.strip().lower().rstrip(".")
            if dom and "." in dom and dom not in self.domains:
                self.domains[dom] = (it.get("category") if isinstance(it, dict) else None) or "threat"
                added += 1
        self.source, self.updated = source, int(time.time())
        return added

    def match(self, name):
        name = name.lower().rstrip(".")
        if name in self.allow:
            return None
        parts = name.split(".")
        for i in range(len(parts) - 1):
            cat = self.domains.get(".".join(parts[i:]))
            if cat:
                return cat
        return None

    def counts(self):
        out = {}
        for c in self.domains.values():
            out[c] = out.get(c, 0) + 1
        return out


# ------------------------------------------------------------------------------------------- the DNS wire format
def parse_question(data):
    """(id, name, qtype, end offset of the question) or None."""
    if len(data) < 12:
        return None
    qid, flags, qd = struct.unpack("!HHH", data[:6])
    if qd < 1 or flags & 0x8000:
        return None
    labels, i = [], 12
    while i < len(data):
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            return None
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if i + 4 > len(data):
        return None
    qtype = struct.unpack("!H", data[i:i + 2])[0]
    return qid, ".".join(labels), qtype, i + 4


def blocked_answer(data, end, qtype):
    """The question, answered with 0.0.0.0 (A) or :: (AAAA), or no answer for other types; TTL 60."""
    qid = data[:2]
    flags = struct.pack("!H", 0x8180 | (data[2] & 0x01) << 8)       # response, recursion available, keep RD
    question = data[12:end]
    if qtype in (1, 28):
        rdata = b"\x00" * (4 if qtype == 1 else 16)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(rdata)) + rdata
        return qid + flags + struct.pack("!HHHH", 1, 1, 0, 0) + question + answer
    return qid + flags + struct.pack("!HHHH", 1, 0, 0, 0) + question


QTYPES = {1: "A", 28: "AAAA", 5: "CNAME", 65: "HTTPS", 64: "SVCB", 15: "MX", 16: "TXT", 12: "PTR", 33: "SRV", 2: "NS", 6: "SOA"}


# ------------------------------------------------------------------------------------------- the resolver
def _usable(server):
    return bool(server) and server != "Empty" and not server.startswith("127.") and server not in ("::1", "0.0.0.0")


def dhcp_servers():
    """The DNS servers the network handed out (DHCP). Still readable while the system is pointed at the shield."""
    servers = []
    if sys.platform == "darwin":
        for iface in ("en0", "en1", "en5", "en6"):
            out = run(["/usr/sbin/ipconfig", "getoption", iface, "domain_name_server"], timeout=3).out.strip()
            for s in out.split():
                if s.count(".") == 3 and _usable(s) and s not in servers:
                    servers.append(s)
    return servers


def manual_servers(saved):
    """Servers the person had set by hand before the shield, from the saved settings {service: [servers]}."""
    out = []
    for servers in (saved or {}).values():
        for s in servers or []:
            if _usable(s) and s not in out:
                out.append(s)
    return out


def upstream_servers(folder=None, dhcp=None):
    """Where unblocked questions go: the network's own DNS (DHCP), then any servers set by hand before the shield.
    1.1.1.1 only when neither can be read."""
    servers = list(dhcp_servers() if dhcp is None else dhcp)
    saved = {}
    if folder is not None:
        try:
            saved = json.loads((Path(folder) / STATE_FILE).read_text(encoding="utf-8")).get("services") or {}
        except (OSError, ValueError):
            saved = {}
    for s in manual_servers(saved):
        if s not in servers:
            servers.append(s)
    return servers or [LAST_RESORT]


def fallback_plan(saved, dhcp):
    """{service: [servers after 127.0.0.1]}: what that service had set by hand, or else the network's DHCP servers."""
    out = {}
    for service, servers in (saved or {}).items():
        own = [s for s in servers or [] if _usable(s)]
        out[service] = own or list(dhcp)
    return out


class _UDP(asyncio.DatagramProtocol):
    def __init__(self, shield):
        self.shield = shield

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if not addr[0].startswith("127.") and addr[0] != "::1":
            return
        asyncio.ensure_future(self._answer(data, addr))

    async def _answer(self, data, addr):
        reply = await self.shield.answer(data)
        if reply:
            self.transport.sendto(reply, addr)


class Shield:
    def __init__(self, history=None, receipts=None, blocklist=None, folder=None):
        self.history, self.receipts = history, receipts
        self.folder = folder
        self.blocklist = blocklist or Blocklist()
        self.transport = self.tcp = None
        self.upstreams = [LAST_RESORT]
        self.dhcp = []                     # the network's own DNS servers, read again every two minutes
        self.upstreams_ts = 0
        self.queries = self.blocked = 0
        self.pending = []                  # rows for history.dns, written in batches
        self.recent = {}                   # name -> [first ts, count since last receipt]
        self.started = None
        self.error = None

    @property
    def listening(self):
        return self.transport is not None

    async def start(self, port=PORT):
        if self.transport is not None:
            return True
        loop = asyncio.get_running_loop()
        await self.refresh_upstreams()
        try:
            self.transport, _ = await loop.create_datagram_endpoint(lambda: _UDP(self), local_addr=("127.0.0.1", port))
            self.tcp = await asyncio.start_server(self._tcp_client, "127.0.0.1", port)
        except OSError as exc:
            self.error = "Port %d on 127.0.0.1 is taken: %s" % (port, exc)
            if self.transport:
                self.transport.close()
                self.transport = None
            return False
        self.started, self.error = time.time(), None
        self._flusher = asyncio.ensure_future(self._flush_loop())
        return True

    async def refresh_upstreams(self):
        """Read the network's DNS servers again (they change when the Mac moves to another network)."""
        try:
            self.dhcp = await asyncio.to_thread(dhcp_servers)
            self.upstreams = await asyncio.to_thread(upstream_servers, self.folder, self.dhcp)
        except Exception:
            pass
        self.upstreams_ts = time.time()

    async def stop(self):
        if self.transport:
            self.transport.close()
        if self.tcp:
            self.tcp.close()
        self.transport = self.tcp = None
        if getattr(self, "_flusher", None):
            self._flusher.cancel()
        await self._flush(force=True)

    async def answer(self, data):
        q = parse_question(data)
        if q is None:
            return None
        qid, name, qtype, end = q
        t = time.perf_counter()
        self.queries += 1
        cat = self.blocklist.match(name)
        if cat:
            self.blocked += 1
            self._note_block(name, cat)
            self.pending.append((int(time.time()), name.lower(), QTYPES.get(qtype, str(qtype)), 1, cat, 0.0))
            return blocked_answer(data, end, qtype)
        reply = await self._forward(data)
        self.pending.append((int(time.time()), name.lower(), QTYPES.get(qtype, str(qtype)), 0, None,
                             round((time.perf_counter() - t) * 1000, 1)))
        return reply

    async def _forward(self, data):
        loop = asyncio.get_running_loop()
        for server in self.upstreams:
            fut = loop.create_future()

            class Once(asyncio.DatagramProtocol):
                def datagram_received(self, d, a):
                    if not fut.done():
                        fut.set_result(d)

                def error_received(self, exc):
                    if not fut.done():
                        fut.set_exception(exc)
            try:
                tr, _ = await loop.create_datagram_endpoint(Once, remote_addr=(server, 53))
                try:
                    tr.sendto(data)
                    return await asyncio.wait_for(fut, 2.5)
                finally:
                    tr.close()
            except (OSError, asyncio.TimeoutError):
                continue
        return None

    async def _tcp_client(self, reader, writer):
        try:
            peer = writer.get_extra_info("peername") or ("?",)
            if not str(peer[0]).startswith("127."):
                return
            while True:
                head = await asyncio.wait_for(reader.readexactly(2), 10)
                data = await reader.readexactly(struct.unpack("!H", head)[0])
                q = parse_question(data)
                if q and self.blocklist.match(q[1]):
                    reply = await self.answer(data)
                else:
                    reply = await self._forward_tcp(data)
                if not reply:
                    return
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            pass
        finally:
            writer.close()

    async def _forward_tcp(self, data):
        for server in self.upstreams:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(server, 53), 3)
                w.write(struct.pack("!H", len(data)) + data)
                await w.drain()
                n = struct.unpack("!H", await asyncio.wait_for(r.readexactly(2), 3))[0]
                reply = await r.readexactly(n)
                w.close()
                return reply
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                continue
        return None

    # --- receipts and the feed
    def _note_block(self, name, cat):
        now = time.time()
        slot = self.recent.get(name)
        if slot and now - slot[0] < COALESCE:
            slot[1] += 1
            return
        if slot and slot[1]:                       # repeats from the window before: account for them too
            self._receipt(name, cat, slot[1], repeat=True)
        self.recent[name] = [now, 0]
        self._receipt(name, cat, 1)

    def _receipt(self, name, cat, count, repeat=False):
        def work():
            rid = None
            if self.receipts is not None:
                try:
                    rec = self.receipts.append(surface="dns_shield", verdict="blocked", app="DNS shield", host=name,
                                               category=cat, count=count, coalesced=repeat)
                    rid = rec["body"]["id"]
                except Exception:
                    rid = None
            if self.history is not None and not repeat:
                self.history.event("dns", "blocked", "Blocked %s" % name, "medium" if cat in ("malware", "phishing", "scam", "test", "threat") else "low",
                                   cat, domain=name, receipt=rid)
        threading.Thread(target=work, daemon=True).start()

    async def _flush_loop(self):
        while True:
            await asyncio.sleep(5)
            await self._flush()
            if time.time() - self.upstreams_ts > 120:
                await self.refresh_upstreams()

    async def _flush(self, force=False):
        now = time.time()
        for name, slot in list(self.recent.items()):
            if now - slot[0] >= COALESCE:
                if slot[1]:
                    self._receipt(name, self.blocklist.match(name) or "threat", slot[1], repeat=True)
                del self.recent[name]
        rows, self.pending = self.pending, []
        if rows and self.history is not None:
            await asyncio.to_thread(self.history.dns, rows)


# ------------------------------------------------------------------------------------------- pointing the system at it
STATE_FILE = "dns-shield.json"


def _services():
    """Enabled network services, e.g. ["Wi-Fi", "USB 10/100 LAN"]."""
    out = run(["/usr/sbin/networksetup", "-listallnetworkservices"]).out.splitlines()[1:]
    return [s for s in out if s and not s.startswith("*")]


def _current_dns(service):
    out = run(["/usr/sbin/networksetup", "-getdnsservers", service]).out.strip()
    if "aren't any" in out or not out:
        return ["Empty"]
    return out.split()


def fallback_stale(state, dhcp_now):
    """True when the shield is on with DHCP servers from another network as its fallback, so that quitting ExtraTunnel
    would leave lookups going to servers this network may not reach."""
    if not state.get("on") or not dhcp_now:
        return False
    used = state.get("dhcp") or []
    fb = state.get("fallback") or {}
    from_dhcp = any(set(v) == set(used) for v in fb.values()) if used else False
    return bool(from_dhcp and not set(used) & set(dhcp_now))


def system_state(folder):
    """{"on": bool, "services": {...}, "since": ts}: whether the system was pointed at the shield by us."""
    try:
        data = json.loads((Path(folder) / STATE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {"on": False}
    if sys.platform == "darwin" and data.get("on"):
        svc = next(iter(data.get("services") or {}), None)
        if svc and _current_dns(svc)[:1] != ["127.0.0.1"]:
            data["on"] = False
            data["drifted"] = True              # someone changed DNS since; the shield is not in the path any more
    return data


def plan_on(fallback):
    """fallback: {service: [the network's own DNS servers]} from fallback_plan."""
    rule = "rdr pass on lo0 inet proto { udp tcp } from any to 127.0.0.1 port 53 -> 127.0.0.1 port %d" % PORT
    cmds = ["echo %s | /sbin/pfctl -a %s -f - 2>/dev/null" % (json.dumps(rule), ANCHOR), "(/sbin/pfctl -E 2>/dev/null || true)"]
    for s, servers in fallback.items():
        cmds.append(["/usr/sbin/networksetup", "-setdnsservers", s, "127.0.0.1"] + list(servers))
    cmds += ["/usr/bin/dscacheutil -flushcache", "(/usr/bin/killall -HUP mDNSResponder || true)"]
    return cmds


def plan_off(saved):
    cmds = []
    for s, servers in (saved or {}).items():
        cmds.append(["/usr/sbin/networksetup", "-setdnsservers", s] + (servers or ["Empty"]))
    cmds += ["(/sbin/pfctl -a %s -F all 2>/dev/null || true)" % ANCHOR, "/usr/bin/dscacheutil -flushcache",
             "(/usr/bin/killall -HUP mDNSResponder || true)"]
    return cmds


def turn_on(folder):
    if sys.platform == "win32":
        return _win_set(True, folder)
    if sys.platform != "darwin":
        return False, "Only on macOS and Windows."
    services = _services()
    before = system_state(folder)
    if before.get("on") and before.get("services"):
        saved = before["services"]                # already on (turning on again refreshes the fallback): keep the originals
    else:
        saved = {s: _current_dns(s) for s in services}
    dhcp = dhcp_servers()
    fallback = fallback_plan(saved, dhcp)
    if not fallback or not all(fallback.values()):
        return False, ("ExtraTunnel could not read this network's own DNS servers, so the shield was not turned on. "
                       "Without them, quitting ExtraTunnel would leave this Mac without DNS.")
    ok, msg = run_admin(plan_on(fallback), "ExtraTunnel wants to point this Mac's DNS at its shield.")
    if ok:
        (Path(folder) / STATE_FILE).write_text(json.dumps({"on": True, "services": saved, "fallback": fallback, "dhcp": dhcp,
                                                           "since": int(time.time())}), encoding="utf-8")
        return True, "The DNS shield now answers for every app on this Mac. If ExtraTunnel stops, this Mac uses your network's own DNS."
    return False, msg


def turn_off(folder):
    if sys.platform == "win32":
        return _win_set(False, folder)
    state = system_state(folder)
    saved = state.get("services") or {s: ["Empty"] for s in _services()}
    ok, msg = run_admin(plan_off(saved), "ExtraTunnel wants to give this Mac its usual DNS back.")
    if ok:
        (Path(folder) / STATE_FILE).write_text(json.dumps({"on": False, "off_since": int(time.time())}), encoding="utf-8")
        return True, "DNS is back to the network's own servers."
    return False, msg


def _win_set(on, folder):
    """Windows (untested): point every connected adapter at 127.0.0.1 (where the shield listens on port 53 there,
    since Windows has no privileged ports) through an elevated PowerShell."""
    if on:
        # 127.0.0.1 first, then whatever the adapter already uses (the network's own DNS), as the fallback
        ps = ("Get-NetAdapter | Where-Object Status -eq Up | ForEach-Object { $i = $_.ifIndex; "
              "$cur = @((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses | Where-Object { $_ -ne '127.0.0.1' }); "
              "Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses (@('127.0.0.1') + $cur) }")
    else:
        ps = "Get-NetAdapter | Where-Object Status -eq Up | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }"
    res = run(["powershell", "-NoProfile", "-Command",
               "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-Command',\"%s\"" % ps.replace('"', '`"').replace("$", "`$")], timeout=180)
    if res.ok:
        (Path(folder) / STATE_FILE).write_text(json.dumps({"on": on, "since": int(time.time())}), encoding="utf-8")
    return res.ok, "Done." if res.ok else (res.err or "The change was not made.")[:200]


def probe(name, port=PORT, timeout=2.0):
    """Ask the shield one question directly (used by the self-test on the Network screen)."""
    qid = os.urandom(2)
    q = qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t = time.perf_counter()
        s.sendto(q, ("127.0.0.1", port))
        data, _ = s.recvfrom(2048)
        ms = (time.perf_counter() - t) * 1000
        ancount = struct.unpack("!H", data[6:8])[0]
        ip = None
        if ancount and data[-6:-4] == b"\x00\x04":
            ip = socket.inet_ntoa(data[-4:])
        return {"answered": True, "ip": ip, "ms": round(ms, 1)}
    except OSError as exc:
        return {"answered": False, "error": str(exc)}
    finally:
        s.close()
