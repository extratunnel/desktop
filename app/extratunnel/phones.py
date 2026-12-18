# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Phones: pair a phone with this computer and seal its AI calls here (app/PHONES.md has the whole contract).

A phone cannot run the gateway, so its app works like a VPN client: one switch points the phone's AI traffic
at this computer. Two listeners do the phone side, both on the network (0.0.0.0), both off until someone presses
"Add a phone" (or turns phones on):

    phone link   <guard port + 1>   (8789)  /phone/v1/...: pairing, status, the PAC file, the certificate
    phone proxy  <guard port + 2>   (8790)  the Guard proxy again, but it opens (seals) AI calls from a paired,
                                            connected phone the way the computer's own proxy does for this computer

A paired phone is known by the address it last asked for its status from (a lease that every status check
renews, kept LEASE seconds). Nothing else from the network is opened: other devices get what Guard gives
other devices (catalogued AI hosts relayed unread, nothing else).

What the phone sees is counts and names only: requests sealed, details kept, the app and host of each request.
No value, real or stand-in, ever goes to the phone.

Importing this module is cheap: tunnel.py imports it for current_device() on every request.
"""
from __future__ import annotations

import asyncio
import contextvars
import copy
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import socket
import sys
import threading
import time
from collections import deque
from urllib.parse import parse_qs, quote, urlsplit

log = logging.getLogger("extratunnel.phones")

SETTING = "phones"
LEASE = 300                 # seconds a status check keeps a phone's address trusted
CODE_TTL = 600              # a pairing code works once, for ten minutes
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LEN = 8
SKIP_FIRST = 120            # a phone that has never accepted the certificate: pass a host unread for two minutes
SKIP_PINNED = 24 * 3600     # a phone that has accepted it before: the app pins, pass that host unread for a day
EVENTS_KEPT = 50
EVENTS_SENT = 20
BODY_LIMIT = 64 * 1024
HEAD_TIMEOUT = 20
IDLE_TIMEOUT = 75
PHONE_API = 1
PLATFORMS = ("android", "ios")
NAME_MAX = 60

_DEVICE = contextvars.ContextVar("extratunnel_phone_device", default=None)


def current_device():
    """The id of the paired phone whose connection is being handled, or None (this computer)."""
    return _DEVICE.get()


# ---------------------------------------------------------------------------- state (memory)
class _State:
    def __init__(self):
        self.ctx = None
        self.link = None             # asyncio server for the phone link
        self.proxy = None            # PhoneProxy
        self.host = "0.0.0.0"
        self.api_port = None
        self.proxy_port = None
        self.error = None
        self.codes = {}              # code -> {"expires", "by"}
        self.leases = {}             # device id -> {"ip", "ts"}
        self.skips = {}              # (device id, host) -> until
        self.tally = {}              # device id -> counts and newest events
        self.seen = {}               # device id -> last status time (memory; written to the store now and then)
        self.seq = 0                 # numbers the events a phone is shown (its own count, so "after" works for relayed ones too)
        self.relayed = {}            # (device id, host) -> when a relayed connection was last shown
        self.lock = threading.Lock()


STATE = _State()


def _now():
    return time.time()


def _midnight(ts=None):
    t = time.localtime(ts or _now())
    return int(time.mktime(t[:3] + (0, 0, 0, 0, 0, -1)))


# ---------------------------------------------------------------------------- the store
def _read(store):
    saved = store.get_setting(SETTING) or {}
    return {"enabled": bool(saved.get("enabled")), "devices": dict(saved.get("devices") or {})}


def _write(store, data):
    store.set_setting(SETTING, data)


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def devices(store):
    return _read(store)["devices"]


def _device_by_token(store, token):
    if not token:
        return None, None
    want = _hash(token)
    for did, dev in devices(store).items():
        if hmac.compare_digest(str(dev.get("token_sha256") or ""), want):
            return did, dev
    return None, None


def _update_device(store, did, **changes):
    with STATE.lock:
        data = _read(store)
        dev = data["devices"].get(did)
        if dev is None:
            return None
        dev.update(changes)
        _write(store, data)
        return dev


# ---------------------------------------------------------------------------- names and addresses
_NAME = [0.0, None]


def computer_name():
    """What the phone calls this computer: "Alex's MacBook Pro" where the system has such a name. Looked up once a minute."""
    if _NAME[1] is None or time.time() - _NAME[0] > 60:
        _NAME[:] = [time.time(), _computer_name()]
    return _NAME[1]


def _computer_name():
    name = ""
    if sys.platform == "darwin":                 # the name in System Settings > General > Sharing, read without running anything
        try:
            import plistlib
            with open("/Library/Preferences/SystemConfiguration/preferences.plist", "rb") as f:
                name = str(plistlib.load(f).get("System", {}).get("System", {}).get("ComputerName") or "").strip()
        except (OSError, ValueError, AttributeError):
            name = ""
    elif sys.platform == "win32":
        name = os.environ.get("COMPUTERNAME", "")
    name = name or socket.gethostname().split(".")[0] or "This computer"
    return name[:NAME_MAX]


def lan_addresses():
    """This computer's addresses on the local network, the most likely one first. No packet is sent."""
    found = []
    for probe in ("192.168.0.1", "10.0.0.1", "8.8.8.8"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((probe, 9))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and ip not in found:
                found.append(ip)
        except OSError:
            pass
        finally:
            s.close()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in found:
                found.append(ip)
    except OSError:
        pass
    private = [ip for ip in found if ip.startswith(("10.", "192.168.")) or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip)]
    return private + [ip for ip in found if ip not in private]


def advertised():
    """The address phones are told to use, as the phone link reaches it: EXTRATUNNEL_PHONE_ADDRESS, else the LAN address."""
    return os.environ.get("EXTRATUNNEL_PHONE_ADDRESS") or (lan_addresses() or ["127.0.0.1"])[0]


def _ports(guard_port=None):
    from . import guard
    base = int(guard_port or (guard.STATE.port if guard.STATE.proxy else None) or guard.DEFAULT_PORT)
    api = int(os.environ.get("EXTRATUNNEL_PHONE_PORT") or base + 1)
    return api, api + 1


def base_url():
    if STATE.api_port is None:
        return None
    host = advertised()
    return "http://%s:%d" % ("[%s]" % host if ":" in host else host, STATE.api_port)


# ---------------------------------------------------------------------------- the certificate
def _authority():
    from . import intercept
    return intercept.authority()


def certificate(create=False):
    """{"pem", "sha256", "name"} of this computer's ExtraTunnel certificate, made first if `create`. None if there is none."""
    from cryptography.hazmat.primitives import serialization
    from .intercept import ca as ca_mod
    auth = _authority()
    if create:
        from . import intercept
        auth.ensure(intercept.names())
    root = auth.load()
    if not root:
        return None
    pem = root[1].public_bytes(serialization.Encoding.PEM).decode("ascii")
    return {"pem": pem, "sha256": auth.fingerprints()["sha256"].lower(), "name": ca_mod.SUBJECT}


def mobileconfig(cert):
    """An Apple profile holding only the certificate. The person turns on full trust for it themselves."""
    import base64
    import plistlib
    import uuid
    der = base64.b64decode("".join(line for line in cert["pem"].splitlines() if not line.startswith("-----")))
    ident = "ai.extratunnel.phone.certificate"
    payload = {"PayloadType": "com.apple.security.root", "PayloadVersion": 1, "PayloadIdentifier": ident + ".root",
               "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_URL, "extratunnel-ca-" + cert["sha256"])).upper(),
               "PayloadDisplayName": "ExtraTunnel certificate", "PayloadCertificateFileName": "extratunnel.cer",
               "PayloadContent": der}
    outer = {"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": ident,
             "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_URL, "extratunnel-profile-" + cert["sha256"])).upper(),
             "PayloadDisplayName": "ExtraTunnel", "PayloadOrganization": "ExtraTunnel",
             "PayloadDescription": "Lets ExtraTunnel on %s seal the AI calls this phone makes. It works only for AI host names." % computer_name(),
             "PayloadRemovalDisallowed": False, "PayloadContent": [payload]}
    return plistlib.dumps(outer)


# ---------------------------------------------------------------------------- pairing
def normalise_code(code):
    return re.sub(r"[\s-]", "", str(code or "")).upper()


def new_code(by=None):
    now = _now()
    with STATE.lock:
        for c, v in list(STATE.codes.items()):
            if v["expires"] < now:
                del STATE.codes[c]
        code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LEN))
        STATE.codes[code] = {"expires": now + CODE_TTL, "by": by}
    return code, int(now + CODE_TTL)


def pair_link(code, base=None, cert=None):
    base = base or base_url() or ""
    cert = cert if cert is not None else certificate()
    return "extratunnel://pair?v=1&gw=%s&code=%s&name=%s&fp=%s" % (
        quote(base, safe=""), code, quote(computer_name(), safe=""), (cert or {}).get("sha256", ""))


class PairError(Exception):
    def __init__(self, message, code, status=400):
        super().__init__(message)
        self.code, self.status = code, status


def claim(store, code, name, platform, model=""):
    """A phone presents a code. Returns (device id, token). The code is used up either way it goes."""
    code = normalise_code(code)
    with STATE.lock:
        entry = STATE.codes.pop(code, None) if code else None
    if entry is None:
        raise PairError("That code is not right, or it was used already. Make a new one with Add a phone.", "bad_code")
    if entry["expires"] < _now():
        raise PairError("That code ran out (codes last ten minutes). Make a new one with Add a phone.", "expired")
    platform = str(platform or "").lower()
    if platform not in PLATFORMS:
        platform = "phone"
    did = "ph_" + secrets.token_hex(6)
    token = secrets.token_urlsafe(32)
    dev = {"name": (str(name or "").strip() or "Phone")[:NAME_MAX], "platform": platform, "model": str(model or "")[:80],
           "token_sha256": _hash(token), "paired_at": int(_now()), "by": entry.get("by"), "connected": False, "since": None,
           "last_seen": None, "address": None, "seen_trusted": False}
    with STATE.lock:
        data = _read(store)
        data["devices"][did] = dev
        _write(store, data)
    store.event("phone_paired", entry.get("by"), device=did, name=dev["name"], platform=platform)
    return did, token


def unpair(store, did, by=None):
    with STATE.lock:
        data = _read(store)
        dev = data["devices"].pop(did, None)
        if dev is None:
            return False
        _write(store, data)
        STATE.leases.pop(did, None)
        STATE.tally.pop(did, None)
        for key in [k for k in STATE.skips if k[0] == did]:
            del STATE.skips[key]
    store.event("phone_removed", by, device=did, name=dev.get("name"))
    return True


# ---------------------------------------------------------------------------- connected phones
def set_connected(store, did, on, address=None):
    with STATE.lock:
        data = _read(store)
        dev = data["devices"].get(did)
        if dev is None:
            return None
        if on and not dev.get("connected"):
            dev["since"] = int(_now())
            STATE.tally[did] = _fresh_tally(STATE.tally.get(did))
            for key in [k for k in STATE.skips if k[0] == did]:      # a new connection tries every host again
                del STATE.skips[key]
        if not on:
            dev["since"] = None
            STATE.leases.pop(did, None)
        dev["connected"] = bool(on)
        if address:
            dev["address"] = address
        dev["last_seen"] = int(_now())
        _write(store, data)
    if on and address:
        renew(did, address)
    return dev


def renew(did, address):
    STATE.leases[did] = {"ip": address, "ts": _now()}
    STATE.seen[did] = _now()


def device_at(address, store=None):
    """The paired, connected phone whose lease is on this address, or None."""
    if not address:
        return None
    now = _now()
    for did, lease in list(STATE.leases.items()):
        if lease["ip"] == address and now - lease["ts"] < LEASE:
            return did
    return None


def skipped(did, host):
    until = STATE.skips.get((did, host))
    if until is None:
        return False
    if until < _now():
        STATE.skips.pop((did, host), None)
        return False
    return True


def handshake(did, host, ok):
    """The phone accepted the certificate for `host` (ok) or refused it."""
    store = STATE.ctx.store if STATE.ctx else None
    if ok:
        dev = (devices(store) or {}).get(did) if store else None
        if dev is not None and not dev.get("seen_trusted"):
            _update_device(store, did, seen_trusted=True)
        return
    dev = (devices(store) or {}).get(did) if store else None
    trusted_before = bool(dev and dev.get("seen_trusted"))
    STATE.skips[(did, host)] = _now() + (SKIP_PINNED if trusted_before else SKIP_FIRST)
    if len(STATE.skips) > 5000:
        for key, until in list(STATE.skips.items()):
            if until < _now():
                del STATE.skips[key]


# ---------------------------------------------------------------------------- counts
def _fresh_tally(old=None):
    t = {"day": _midnight(), "today": {"requests": 0, "kept": 0, "blocked": 0}, "session": {"requests": 0, "kept": 0, "blocked": 0, "passed": 0},
         "events": deque(maxlen=EVENTS_KEPT)}
    if old and old.get("day") == t["day"]:
        t["today"] = dict(old["today"])
    if old:
        t["events"].extend(old.get("events") or [])
    return t


VERDICTS = {"pass": "sealed", "let through": "passed"}


def tally(event):
    """tunnel.py hands every live event here; only those made for a paired phone are counted."""
    did = event.get("device")
    if not did:
        return
    t = STATE.tally.get(did)
    if t is None:
        t = STATE.tally[did] = _fresh_tally()
    elif t["day"] != _midnight():
        t["day"], t["today"] = _midnight(), {"requests": 0, "kept": 0, "blocked": 0}
    verdict = VERDICTS.get(event.get("verdict"), "stopped")
    kept = int(event.get("kept") or 0)
    for bucket in (t["today"], t["session"]):
        bucket["requests"] += 1
        bucket["kept"] += kept
        if verdict == "stopped":
            bucket["blocked"] += 1
    if verdict == "passed":
        t["session"]["passed"] += 1
    STATE.seq += 1
    t["events"].append({"n": STATE.seq, "ts": int(event.get("ts") or _now()), "app": event.get("app") or None,
                        "host": event.get("host") or None, "verdict": verdict, "kept": kept})


RELAY_SHOWN_EVERY = 60


def relayed(did, host):
    """A connected phone reached an AI host that was not opened (no chat site chosen for it, or the app refused the
    certificate): show it once a minute per host as passed unread, so the phone does not look idle when it is not."""
    key = (did, host)
    now = _now()
    if now - STATE.relayed.get(key, 0) < RELAY_SHOWN_EVERY:
        return
    STATE.relayed[key] = now
    t = STATE.tally.get(did)
    if t is None:
        t = STATE.tally[did] = _fresh_tally()
    t["session"]["passed"] += 1
    STATE.seq += 1
    t["events"].append({"n": STATE.seq, "ts": int(now), "app": None, "host": host, "verdict": "passed", "kept": 0})


def _counts(did):
    t = STATE.tally.get(did)
    if t is None or t["day"] != _midnight():
        today = {"requests": 0, "kept": 0, "blocked": 0}
    else:
        today = dict(t["today"])
    session = dict(t["session"]) if t else {"requests": 0, "kept": 0, "blocked": 0, "passed": 0}
    return session, today, list(t["events"]) if t else []


# ---------------------------------------------------------------------------- what the phone is told
def _sealing(ctx):
    """(on?, why not): is this computer opening AI calls at all, and are any chat sites or APIs chosen?"""
    try:
        from . import intercept
        from .intercept.engine import read_settings
    except ImportError:
        return False, "Sealing is not available in this copy of ExtraTunnel."
    if intercept.STATE.interceptor is None:
        return False, "ExtraTunnel on %s is running without its tunnel. Restart it." % computer_name()
    cfg = read_settings(ctx.store)
    sw = ctx.store.get_setting("switch") or {}
    if not cfg["on"] and not (sw.get("on") and not sw.get("paused")):
        return False, "ExtraTunnel is off on %s. Open it there and press Connect." % computer_name()
    if not any(cfg["sites"].values()) and not cfg.get("apis", True):
        return False, ("No AI apps are chosen on %s yet, so nothing from this phone is sealed. Choose them under Your apps "
                       "in ExtraTunnel there." % computer_name())
    return True, None


def status(ctx, did, after=0):
    from . import stance as stance_mod
    dev = devices(ctx.store).get(did) or {}
    stance = stance_mod.describe(ctx.store)
    session, today, events = _counts(did)
    cert = None
    try:
        cert = certificate()
    except Exception:
        cert = None
    connected = bool(dev.get("connected"))
    name = computer_name()
    skipped_now = [{"host": h, "why": "The app did not accept the certificate, so it is passed through unread."}
                   for (d, h), until in list(STATE.skips.items()) if d == did and until > _now()]
    if not connected:
        state, headline = "off", "Not connected"
        sub = "AI calls from this phone go straight to the providers."
    else:
        ok, why = _sealing(ctx)
        if not ok:
            state, headline, sub = "needs", "Needs you", why
        elif cert is None:
            state, headline = "needs", "Needs you"
            sub = "%s has no ExtraTunnel certificate yet. Press Connect in ExtraTunnel there." % name
        elif not dev.get("seen_trusted"):
            state, headline = "on", "Connected"
            sub = ("Connected to %s. Install the certificate on this phone if you have not: until it is installed, AI calls "
                   "are passed through unread." % name)
        elif stance.get("id") == "observe":
            state, headline = "on", "Connected"
            sub = "AI calls from this phone are watched by %s and sent as written." % name
        else:
            state, headline = "on", "Connected"
            sub = "AI calls from this phone are sealed by %s." % name
    sandbox = os.environ.get("EXTRATUNNEL_SWITCH_SYSTEM") == "sandbox"
    return {"connected": connected, "since": dev.get("since") if connected else None, "now": int(_now()), "state": state,
            "headline": headline, "sub": sub, "device": {"id": did, "name": dev.get("name"), "platform": dev.get("platform")},
            "gateway": {"name": name, "kind": "computer", "stance": stance.get("id"), "stance_name": stance.get("name"), "sandbox": sandbox},
            "certificate": {"sha256": (cert or {}).get("sha256"), "seen_trusted": bool(dev.get("seen_trusted"))},
            "session": session if connected else {"requests": 0, "kept": 0, "blocked": 0, "passed": 0}, "today": today,
            "events": [e for e in events if e["n"] > after][-EVENTS_SENT:], "last": events[-1]["n"] if events else 0,
            "skipped": skipped_now[:10]}


def pac_for(ctx, did):
    """The PAC file a phone fetches. A phone that is not paired or not connected gets DIRECT for everything."""
    from .guard import catalogue, pac
    dev = devices(ctx.store).get(did) if did else None
    if not dev or not dev.get("connected") or STATE.proxy_port is None:
        return pac.render(catalogue.current(ctx.store), "127.0.0.1:1", paused=True)
    cat = copy.copy(catalogue.current(ctx.store))
    if cat.mode == "off":                      # Guard's own setting is about blocking; for a phone the proxy is for sealing
        cat.mode = "monitor"
    host = advertised()
    return pac.render(cat, "%s:%d" % ("[%s]" % host if ":" in host else host, STATE.proxy_port))


# ---------------------------------------------------------------------------- the phone link (a small HTTP/1.1 server)
def _json(status, payload, extra=()):
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return status, [("Content-Type", "application/json; charset=utf-8"), *extra], body


def _err(status, message, code):
    return _json(status, {"error": message, "code": code})


async def _dispatch(method, target, headers, body, client):
    ctx = STATE.ctx
    url = urlsplit(target)
    path, query = url.path.rstrip("/") or "/", parse_qs(url.query)
    q = lambda k: (query.get(k) or [""])[0]   # noqa: E731
    if not path.startswith("/phone/v1"):
        return _err(404, "Not here. This is ExtraTunnel's phone link.", "not_found")
    route = path[len("/phone/v1"):] or "/"

    if route == "/hello" and method == "GET":
        from .config import VERSION
        return _json(200, {"ok": True, "name": computer_name(), "kind": "computer", "version": VERSION, "phone_api": PHONE_API})

    if route == "/ca.pem" and method == "GET":
        cert = await asyncio.to_thread(certificate)
        if cert is None:
            return _err(404, "There is no ExtraTunnel certificate on %s yet." % computer_name(), "no_certificate")
        return 200, [("Content-Type", "application/x-x509-ca-cert"),
                     ("Content-Disposition", 'attachment; filename="extratunnel.crt"')], cert["pem"].encode("ascii")

    if route == "/ca.mobileconfig" and method == "GET":
        cert = await asyncio.to_thread(certificate)
        if cert is None:
            return _err(404, "There is no ExtraTunnel certificate on %s yet." % computer_name(), "no_certificate")
        return 200, [("Content-Type", "application/x-apple-aspen-config"),
                     ("Content-Disposition", 'attachment; filename="ExtraTunnel.mobileconfig"')], mobileconfig(cert)

    if route == "/pair" and method == "POST":
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            data = None
        if not isinstance(data, dict):
            return _err(400, "Send the code as JSON.", "bad_request")
        try:
            did, token = await asyncio.to_thread(claim, ctx.store, data.get("code"), data.get("name"), data.get("platform"), data.get("model"))
            cert = await asyncio.to_thread(certificate, True)
        except PairError as exc:
            return _err(exc.status, str(exc), exc.code)
        base = base_url()
        host = advertised()
        return _json(200, {"device_id": did, "token": token, "gateway": {"name": computer_name(), "kind": "computer"},
                           "ca": {"pem": cert["pem"], "sha256": cert["sha256"], "name": cert["name"],
                                  "mobileconfig_url": base + "/phone/v1/ca.mobileconfig"},
                           "pac_url": base + "/phone/v1/proxy.pac?t=" + quote(token, safe=""),
                           "proxy": {"host": host, "port": STATE.proxy_port}})

    if route == "/proxy.pac" and method == "GET":
        did, _dev = _device_by_token(ctx.store, q("t"))
        text = await asyncio.to_thread(pac_for, ctx, did)
        return 200, [("Content-Type", "application/x-ns-proxy-autoconfig")], text.encode("utf-8")

    # everything below is for a paired phone
    auth = dict(headers).get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    did, dev = _device_by_token(ctx.store, token)
    if did is None:
        return _err(401, "%s does not know this phone any more. Pair it again." % computer_name(), "unpaired")

    if route in ("/connect", "/device") and method == "POST":
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            data = {}
        name = str((data or {}).get("name") or "").strip()[:NAME_MAX] if isinstance(data, dict) else ""
        if name and name != dev.get("name"):                  # the phone was renamed in its app
            await asyncio.to_thread(_update_device, ctx.store, did, name=name)
        if route == "/device":
            return _json(200, await asyncio.to_thread(status, ctx, did))
    if route == "/connect" and method == "POST":
        await asyncio.to_thread(set_connected, ctx.store, did, True, client)
        ctx.store.event("phone_connected", dev.get("by"), device=did)
        return _json(200, await asyncio.to_thread(status, ctx, did))
    if route == "/disconnect" and method == "POST":
        await asyncio.to_thread(set_connected, ctx.store, did, False, client)
        ctx.store.event("phone_disconnected", dev.get("by"), device=did)
        return _json(200, await asyncio.to_thread(status, ctx, did))
    if route == "/status" and method == "GET":
        if dev.get("connected"):
            renew(did, client)
            if dev.get("address") != client or _now() - (dev.get("last_seen") or 0) > 60:
                await asyncio.to_thread(_update_device, ctx.store, did, address=client, last_seen=int(_now()))
        try:
            after = int(q("after") or 0)
        except ValueError:
            after = 0
        return _json(200, await asyncio.to_thread(status, ctx, did, after))
    if route == "/device" and method == "DELETE":
        await asyncio.to_thread(unpair, ctx.store, did, dev.get("by"))
        return _json(200, {"ok": True})
    return _err(404, "No such route.", "not_found")


async def _link_client(reader, writer):
    import h11
    peer = writer.get_extra_info("peername")
    client = peer[0] if peer else ""
    conn = h11.Connection(h11.SERVER, max_incomplete_event_size=BODY_LIMIT)

    async def next_event(timeout):
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                data = await asyncio.wait_for(reader.read(65536), timeout)
                conn.receive_data(data)
                continue
            return event

    async def send(*events):
        for ev in events:
            data = conn.send(ev)
            if data:
                writer.write(data)
        await writer.drain()

    try:
        while True:
            event = await next_event(IDLE_TIMEOUT)
            if type(event) is not h11.Request:
                return
            body = bytearray()
            while True:
                part = await next_event(HEAD_TIMEOUT)
                if type(part) is h11.Data:
                    body += part.data
                    if len(body) > BODY_LIMIT:
                        await send(h11.Response(status_code=413, headers=[("Content-Length", "0"), ("Connection", "close")]), h11.EndOfMessage())
                        return
                elif type(part) is h11.EndOfMessage:
                    break
                else:
                    return
            method = event.method.decode("ascii", "replace").upper()
            target = event.target.decode("latin-1")
            hdrs = [(n.decode("latin-1").lower(), v.decode("latin-1")) for n, v in event.headers]
            try:
                code, extra, payload = await _dispatch(method, target, hdrs, bytes(body), client)
            except Exception:
                log.exception("phone link: %s %s failed", method, urlsplit(target).path)
                code, extra, payload = _err(500, "Something went wrong on the computer. The reason is in its log.", "error")
            out = [("Content-Length", str(len(payload))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), *extra]
            await send(h11.Response(status_code=code, headers=out), h11.Data(data=payload), h11.EndOfMessage())
            if conn.our_state is h11.MUST_CLOSE or conn.their_state is h11.MUST_CLOSE:
                return
            conn.start_next_cycle()
    except (asyncio.TimeoutError, ConnectionError, OSError, h11.ProtocolError, asyncio.IncompleteReadError):
        return
    finally:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------- the phone proxy
def _proxy_class():
    from .guard.proxy import GuardProxy

    class PhoneProxy(GuardProxy):
        """The Guard proxy, listening on the network for paired phones. A connected phone's AI calls are opened
        and sealed as this computer's own are; anything else it sends is relayed (public addresses, web ports)."""

        def opens(self, client, host=None):
            did = device_at(client)
            return did is not None and not (host and skipped(did, host))

        def relays_all(self, client):
            return device_at(client) is not None

        def enter(self, client):
            return _DEVICE.set(device_at(client))

        def leave(self, token):
            _DEVICE.reset(token)

        async def stop(self):
            if not getattr(self, "owns_interceptor", True):
                self.interceptor = None          # the computer's own proxy owns it; it stops with that one
            await super().stop()

        def relayed(self, client, decision):
            did = device_at(client)
            it = self.interceptor
            if did is None or not decision.klass or (it is not None and it.relays(decision.host, decision.klass)):
                return                     # a sealed chat site's own static files and sign-in pages are not news
            relayed(did, decision.host)

        def served(self, client, host, result):
            did = device_at(client)
            if did is None or result is False:
                return
            handshake(did, host, result != "tls-failed")

    return PhoneProxy


# ---------------------------------------------------------------------------- life cycle
def running():
    return STATE.link is not None


def info():
    if not running():
        return None
    host = advertised()
    return {"api": base_url(), "proxy": "%s:%d" % (host, STATE.proxy_port), "addresses": lan_addresses()}


async def start(ctx, guard_port=None, ports=None):
    """Open the phone link and the phone proxy. Returns True when both listen; False (with STATE.error) if not.
    `ports`: (link, proxy) instead of the guard port + 1 and + 2 (0 picks any free port; tests use that)."""
    STATE.ctx = ctx
    if running():
        return True
    from . import guard
    api_port, proxy_port = ports or _ports(guard_port)
    STATE.error = None
    try:
        link = await asyncio.start_server(_link_client, STATE.host, api_port, reuse_address=True, limit=BODY_LIMIT)
    except OSError as exc:
        STATE.error = "Could not listen for phones on port %d (%s)." % (api_port, exc.strerror or exc)
        log.error(STATE.error)
        return False
    Proxy = _proxy_class()
    proxy = Proxy(ctx, STATE.host, proxy_port, fresh=lambda client: device_at(client) is not None, gateway_url=guard.gateway_address)
    # share the computer's interceptor, so phones are sealed by the same rules, certificate and receipts
    if guard.STATE.proxy is not None and guard.STATE.proxy.interceptor is not None:
        proxy.interceptor = guard.STATE.proxy.interceptor
        proxy.owns_interceptor = False
    try:
        await proxy.start()
    except OSError as exc:
        link.close()
        STATE.error = "Could not listen for phones on port %d (%s)." % (proxy_port, exc.strerror or exc)
        log.error(STATE.error)
        return False
    STATE.link, STATE.proxy, STATE.api_port, STATE.proxy_port = link, proxy, link.sockets[0].getsockname()[1], proxy.port
    log.warning("Phones: listening on %s:%d (phone link) and %s:%d (phone proxy). Paired phones only are sealed here.",
                STATE.host, STATE.api_port, STATE.host, STATE.proxy_port)
    return True


async def stop():
    link, proxy = STATE.link, STATE.proxy
    STATE.link = STATE.proxy = None
    STATE.api_port = STATE.proxy_port = None
    if link is not None:
        link.close()
        try:
            await asyncio.wait_for(link.wait_closed(), 3)
        except (asyncio.TimeoutError, OSError):
            pass
    if proxy is not None:
        await proxy.stop()


def enabled(store):
    return _read(store)["enabled"]


def set_enabled(store, on):
    with STATE.lock:
        data = _read(store)
        data["enabled"] = bool(on)
        _write(store, data)


def computer_view(ctx):
    """What /api/phones shows on the computer."""
    out = []
    for did, dev in sorted(devices(ctx.store).items(), key=lambda kv: kv[1].get("paired_at") or 0):
        session, today, _events = _counts(did)
        lease = STATE.leases.get(did)
        reachable = bool(lease and _now() - lease["ts"] < LEASE)
        seen = STATE.seen.get(did) or dev.get("last_seen")
        out.append({"id": did, "name": dev.get("name"), "platform": dev.get("platform"), "model": dev.get("model"),
                    "paired_at": dev.get("paired_at"), "last_seen": int(seen) if seen else None,
                    "connected": bool(dev.get("connected")) and reachable, "switched_on": bool(dev.get("connected")),
                    "since": dev.get("since") if dev.get("connected") else None, "address": dev.get("address"),
                    "seen_trusted": bool(dev.get("seen_trusted")), "session": session, "today": today})
    return {"enabled": enabled(ctx.store), "listening": info(), "error": STATE.error, "computer": computer_name(), "devices": out}


def qr_svg(text):
    try:
        import segno
    except ImportError:
        return None
    import io
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="svg", scale=6, border=2, dark="#0c0c0d", light="#ffffff", xmldecl=False, svgns=True)
    return buf.getvalue().decode("utf-8")


def register(app, ctx):
    """/api/phones for the computer's own web app and desktop apps. Start the listeners if phones were left on."""
    from fastapi import HTTPException, Request
    from fastapi.responses import JSONResponse

    need_user, need_admin = getattr(app.state, "switch_auth", (None, None))
    STATE.ctx = ctx
    first = len(app.router.routes)

    def _user(request, admin=False):
        if need_user is None:
            raise HTTPException(503, "Phones need the switch, which did not load.")
        return need_admin(request) if admin else need_user(request)

    def _xet(request):
        if request.headers.get("x-et") != "1":
            raise HTTPException(403, "Missing the X-ET header.")

    async def get_phones(request: Request):
        _user(request)
        return await asyncio.to_thread(computer_view, ctx)

    async def post_enable(request: Request):
        user = _user(request, admin=True)
        _xet(request)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not isinstance(body.get("on"), bool):
            return JSONResponse({"error": 'Send {"on": true} or {"on": false}.'}, status_code=400)
        await asyncio.to_thread(set_enabled, ctx.store, body["on"])
        if body["on"]:
            ok = await start(ctx)
            if not ok:
                return JSONResponse({"ok": False, "error": STATE.error, **(await asyncio.to_thread(computer_view, ctx))}, status_code=409)
        else:
            await stop()
        ctx.store.event("phones_" + ("on" if body["on"] else "off"), user["id"] if user else None)
        return {"ok": True, **(await asyncio.to_thread(computer_view, ctx))}

    async def post_pair(request: Request):
        user = _user(request, admin=True)
        _xet(request)
        await asyncio.to_thread(set_enabled, ctx.store, True)
        if not await start(ctx):
            return JSONResponse({"ok": False, "error": STATE.error}, status_code=409)
        try:
            cert = await asyncio.to_thread(certificate, True)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": "The certificate could not be made: %s" % exc}, status_code=409)
        code, expires = new_code(user["id"] if user else None)
        link = pair_link(code, cert=cert)
        return {"ok": True, "code": code, "code_display": code[:4] + "-" + code[4:], "expires": expires, "link": link,
                "qr_svg": qr_svg(link), "address": base_url(), "computer": computer_name(), "fingerprint": cert["sha256"]}

    async def delete_phone(request: Request):
        user = _user(request, admin=True)
        _xet(request)
        did = request.path_params.get("did")
        if not await asyncio.to_thread(unpair, ctx.store, did, user["id"] if user else None):
            return JSONResponse({"error": "No such phone."}, status_code=404)
        return {"ok": True, **(await asyncio.to_thread(computer_view, ctx))}

    for path, fn, method in (("/api/phones", get_phones, "GET"), ("/api/phones/enable", post_enable, "POST"),
                             ("/api/phones/pair", post_pair, "POST"), ("/api/phones/{did}", delete_phone, "DELETE")):
        fn.__annotations__ = {"request": Request}
        app.add_api_route(path, fn, methods=[method])
    added = app.router.routes[first:]
    del app.router.routes[first:]
    app.router.routes[0:0] = added          # ahead of the web app's catch-all


__all__ = ["current_device", "register", "start", "stop", "running", "status", "tally", "claim", "unpair", "new_code",
           "pair_link", "device_at", "STATE"]


# ---------------------------------------------------------------------------- the command line: extratunnel phones ...
def register_cli(subparsers):
    from .config import DEFAULT_PORT
    p = subparsers.add_parser("phones", help="pair phones with this computer (Android and iPhone apps)")
    p.add_argument("--gateway", default="http://127.0.0.1:%d" % DEFAULT_PORT, help="where ExtraTunnel answers on this computer")
    sub = p.add_subparsers(dest="phones_cmd", required=True)
    sub.add_parser("pair", help="make a pairing code and show its QR code").set_defaults(fn=_cli_pair)
    sub.add_parser("list", help="the phones paired with this computer").set_defaults(fn=_cli_list)
    sub.add_parser("on", help="listen for phones on the network").set_defaults(fn=lambda a: _cli_enable(a, True))
    sub.add_parser("off", help="stop listening for phones (paired phones stay paired)").set_defaults(fn=lambda a: _cli_enable(a, False))


def _cli_call(args, path, body=None):
    from .switchcli import call
    status, out = call(args.gateway, path, body)
    if status is None:
        sys.exit("ExtraTunnel is not running at %s. Start it with:  extratunnel up" % args.gateway)
    if status >= 400:
        sys.exit(out.get("error") or out.get("detail") or "The server said %s." % status)
    return out


def _cli_pair(args):
    out = _cli_call(args, "/api/phones/pair", {})
    try:
        import segno
        segno.make(out["link"], error="m").terminal(compact=True)
    except ImportError:
        pass
    print("On the phone: open ExtraTunnel > Scan the QR code, or Type it in:")
    print("  Address  %s" % out["address"])
    print("  Code     %s   (works once, for ten minutes)" % out["code_display"])
    print("  Link     %s" % out["link"])


def _cli_list(args):
    out = _cli_call(args, "/api/phones")
    where = out.get("listening")
    print("Phones: %s" % (("listening at %s" % where["api"]) if where else "not listening (extratunnel phones on)"))
    for d in out["devices"]:
        state = "connected since %s" % time.strftime("%H:%M", time.localtime(d["since"])) if d["connected"] else (
            "switched on, not reachable" if d["switched_on"] else "not connected")
        print("  %-24s %-8s %-30s %d sealed today" % (d["name"][:24], d["platform"], state, d["today"]["requests"]))
    if not out["devices"]:
        print("  No phones yet. Pair one with:  extratunnel phones pair")


def _cli_enable(args, on):
    out = _cli_call(args, "/api/phones/enable", {"on": on})
    print("Phones: %s" % (("listening at %s" % out["listening"]["api"]) if out.get("listening") else "off"))
