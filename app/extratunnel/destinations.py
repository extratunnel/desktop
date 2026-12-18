# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Outbound events: send value-free activity, alerts and admin changes to the company's own tools.

A destination (setting "destinations", a list):
    {"id", "type": "webhook" | "splunk_hec" | "syslog" | "slack" | "teams", "name", "product", "url",
     "secret": <encrypted hex>, "events": ["activity", "alerts", "admin"], "enabled": bool}

Formats:
    webhook     POST of JSON {"source": "extratunnel", "type", "event": {...}}, signed:
                X-ExtraTunnel-Signature: sha256=<hex HMAC-SHA256 of the body with the secret>
    splunk_hec  Splunk HTTP Event Collector: Authorization: Splunk <token>, {"time", "event", "sourcetype": "extratunnel"}
    syslog      RFC 5424 line whose message is CEF. udp://host:514, tcp://host:601 or tls://host:6514
                (TCP and TLS use octet counting, RFC 6587). TLS trusts certifi plus the company root (netcfg.py).
    slack/teams an incoming-webhook message {"text": one short line}. Alerts only.

Events carry the same fields as the activity log (team.py): who (email), device, tool, host, counts per kind,
verdict, rule ids. Never the values themselves.

Delivery goes through a small queue table (outbox) so events survive a restart. Each row is retried with
backoff (30 s, 1, 2, 4 ... minutes, at most an hour apart) and dropped after MAX_ATTEMPTS; the last success and
the last error of each destination are kept for the Connectors page.
"""
from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import json
import re
import socket
import ssl
import threading
import time
import urllib.parse

from . import netcfg, team
from .config import VERSION
from .crypto import new_id

SETTING, STATUS = "destinations", "destination_status"
TYPES = ("webhook", "splunk_hec", "syslog", "slack", "teams")
TYPE_LABEL = {"webhook": "Webhook", "splunk_hec": "Splunk HEC", "syslog": "Syslog (CEF)", "slack": "Slack", "teams": "Microsoft Teams"}
EVENTS = ("activity", "alerts", "admin")
MAX_ATTEMPTS, MAX_QUEUE, BATCH = 10, 5000, 50
SCHEMA = """CREATE TABLE IF NOT EXISTS outbox(
  id INTEGER PRIMARY KEY AUTOINCREMENT, dest TEXT NOT NULL, body TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  next_try INTEGER NOT NULL, created INTEGER NOT NULL);"""
# Admin changes that are sent on (store.event kinds). Errors and switch housekeeping are not.
ADMIN_KINDS = {"signup", "login", "user_changed", "person_changed", "team_policy_changed", "policy_changed", "stance_changed",
               "protection_changed", "public_words_changed", "providers_changed", "invite_created", "invite_cancelled",
               "group_created", "group_deleted", "device_enrolled", "token_created", "guard_changed", "certificate_trusted",
               "certificate_created", "certificate_removed", "receipt_values_viewed", "switch_on", "switch_off",
               "switch_paused", "switch_resumed", "intercept_settings", "apps_chosen"}
ADMIN_PREFIXES = ("sso_", "scim_", "destination_", "network_", "deploy_")


def _is_local(host):
    return (host or "").strip("[]") in ("127.0.0.1", "localhost", "::1")


def check_url(kind, url):
    url = (url or "").strip()
    u = urllib.parse.urlsplit(url)
    if kind == "syslog":
        if u.scheme not in ("udp", "tcp", "tls") or not u.hostname:
            raise ValueError("A syslog address looks like tls://siem.example.com:6514 (or udp:// or tcp://).")
        return url
    if u.scheme == "https" and u.hostname:
        return url
    if u.scheme == "http" and _is_local(u.hostname):
        return url                       # a collector on this computer
    raise ValueError("The address must start with https://")


class Destinations:
    def __init__(self, store, keys):
        self.store, self.keys = store, keys
        store._db.executescript(SCHEMA)
        self._lock = threading.Lock()          # one delivery run at a time, whichever loop asks

    # ------------------------------------------------------------------ configuration
    def all(self):
        return list(self.store.get_setting(SETTING) or [])

    def get(self, did):
        return next((d for d in self.all() if d["id"] == did), None)

    def status(self):
        return self.store.get_setting(STATUS) or {}

    def public(self):
        st = self.status()
        queued = {r["dest"]: r["n"] for r in self.store.all("SELECT dest, COUNT(*) AS n FROM outbox GROUP BY dest")}
        out = []
        for d in self.all():
            p = {k: v for k, v in d.items() if k != "secret"}
            p.update(has_secret=bool(d.get("secret")), type_label=TYPE_LABEL[d["type"]], queued=queued.get(d["id"], 0),
                     status=st.get(d["id"], {}))
            u = urllib.parse.urlsplit(d["url"])           # an address can hold a key (Datadog, Slack): show the host only
            p["url_shown"] = "%s://%s%s" % (u.scheme, u.netloc.rsplit("@", 1)[-1], "/…" if u.path not in ("", "/") or u.query else "")
            p.pop("url")
            out.append(p)
        return out

    def save(self, body, did=None):
        now = self.get(did) if did else None
        if did and not now:
            raise KeyError(did)
        kind = body.get("type", now and now["type"])
        if kind not in TYPES:
            raise ValueError("Choose webhook, Splunk HEC, syslog, Slack or Teams.")
        url = check_url(kind, body["url"] if body.get("url") else (now or {}).get("url"))
        events = [e for e in (body.get("events") if "events" in body else (now or {}).get("events", list(EVENTS))) if e in EVENTS]
        if kind in ("slack", "teams"):
            events = ["alerts"]
        if not events:
            raise ValueError("Choose at least one kind of event to send.")
        d = {"id": did or new_id("dst_"), "type": kind, "url": url, "events": events,
             "name": str(body.get("name", (now or {}).get("name")) or TYPE_LABEL[kind]).strip()[:60],
             "product": str(body.get("product", (now or {}).get("product")) or "").strip()[:60],
             "enabled": bool(body.get("enabled", (now or {}).get("enabled", True))),
             "secret": (now or {}).get("secret", "")}
        if "secret" in body:
            d["secret"] = self.keys.encrypt(str(body["secret"])).hex() if body["secret"] else ""
        if kind == "splunk_hec" and not d["secret"]:
            raise ValueError("Splunk HEC needs its token.")
        rows = [x for x in self.all() if x["id"] != d["id"]] + [d]
        if len(rows) > 20:
            raise ValueError("At most 20 destinations.")
        self.store.set_setting(SETTING, rows)
        return d

    def delete(self, did):
        rows = self.all()
        if not any(d["id"] == did for d in rows):
            raise KeyError(did)
        self.store.set_setting(SETTING, [d for d in rows if d["id"] != did])
        self.store.run("DELETE FROM outbox WHERE dest=?", (did,))
        st = self.status()
        st.pop(did, None)
        self.store.set_setting(STATUS, st)

    def _secret(self, d):
        if not d.get("secret"):
            return ""
        try:
            return self.keys.decrypt(bytes.fromhex(d["secret"]))
        except Exception:
            return ""

    # ------------------------------------------------------------------ events in
    def _email(self, user_id):
        row = self.store.one("SELECT email FROM users WHERE id=?", (user_id,)) if user_id else None
        return row["email"] if row else None

    def activity(self, user_id, device, e, origin="local"):
        """Called for every activity row team.record() writes."""
        e = team.clean_event(e)
        ev = {"type": "alert" if e["alert"] else "activity", "ts": e["ts"], "user": self._email(user_id),
              "device": team._safe(device, 60), "tool": e["tool"], "host": e["host"], "kinds": e["kinds"],
              "verdict": e["verdict"], "rules": e["rules"], "alert": e["alert"], "origin": "this computer" if origin == "local" else "fleet"}
        self.enqueue(ev, "alerts" if e["alert"] else "activity")

    def admin(self, kind, user_id, detail):
        """Called for every store.event(); only admin changes are sent on."""
        if kind not in ADMIN_KINDS and not kind.startswith(ADMIN_PREFIXES):
            return
        safe = {}
        for k, v in (detail or {}).items():
            if isinstance(v, bool) or isinstance(v, int):
                safe[str(k)[:40]] = v
            elif isinstance(v, str) and k not in ("error", "password", "secret", "token"):
                safe[str(k)[:40]] = team._safe(v, 80)
        self.enqueue({"type": "admin", "ts": int(time.time()), "action": kind, "by": self._email(user_id), "detail": safe}, "admin")

    def enqueue(self, ev, which):
        """Queue the event for each enabled destination that wants it. An alert also goes to 'activity' ones."""
        wants = {which} | ({"activity"} if which == "alerts" else set())
        now = int(time.time())
        for d in self.all():
            if not d.get("enabled") or not wants & set(d.get("events", [])):
                continue
            if d["type"] in ("slack", "teams") and ev["type"] != "alert":
                continue
            self.store.run("INSERT INTO outbox(dest,body,next_try,created) VALUES(?,?,?,?)", (d["id"], json.dumps(ev), now, now))
            over = self.store.one("SELECT COUNT(*) AS n FROM outbox WHERE dest=?", (d["id"],))["n"] - MAX_QUEUE
            if over > 0:
                self.store.run("DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE dest=? ORDER BY id LIMIT ?)", (d["id"], over))

    # ------------------------------------------------------------------ delivery
    async def flush(self, now=None):
        """Send what is due. Returns how many were delivered."""
        if not self._lock.acquire(blocking=False):
            return 0
        try:
            return await self._flush(now)
        finally:
            self._lock.release()

    async def _flush(self, now=None):
        now = int(now or time.time())
        rows = self.store.all("SELECT * FROM outbox WHERE next_try<=? ORDER BY id LIMIT ?", (now, BATCH))
        if not rows:
            return 0
        dests = {d["id"]: d for d in self.all()}
        sent, failed = 0, set()
        async with netcfg.async_client(timeout=10, trust_env=False) as client:
            for r in rows:
                d = dests.get(r["dest"])
                if not d:
                    self.store.run("DELETE FROM outbox WHERE id=?", (r["id"],))
                    continue
                if d["id"] in failed:             # keep the order: after one failure, wait for the retry
                    continue
                try:
                    await self.deliver(d, json.loads(r["body"]), client)
                except Exception as exc:
                    failed.add(d["id"])
                    attempts = r["attempts"] + 1
                    self._note(d["id"], error=_why(exc))
                    if attempts >= MAX_ATTEMPTS:
                        self.store.run("DELETE FROM outbox WHERE id=?", (r["id"],))
                        self._note(d["id"], dropped=1)
                    else:
                        self.store.run("UPDATE outbox SET attempts=?, next_try=? WHERE id=?",
                                       (attempts, now + min(30 * 2 ** (attempts - 1), 3600), r["id"]))
                    continue
                self.store.run("DELETE FROM outbox WHERE id=?", (r["id"],))
                self._note(d["id"], ok=True)
                sent += 1
        return sent

    async def send_test(self, did):
        d = self.get(did)
        if not d:
            raise KeyError(did)
        ev = {"type": "alert" if d["type"] in ("slack", "teams") else "activity", "test": True, "ts": int(time.time()),
              "user": "test@example.com", "device": "test-device", "tool": "ExtraTunnel test", "host": "api.example.com",
              "kinds": {"SECRET": 1}, "verdict": "pass", "rules": {}, "alert": "rule" if d["type"] in ("slack", "teams") else None}
        try:
            async with netcfg.async_client(timeout=10, trust_env=False) as client:
                await self.deliver(d, ev, client)
        except Exception as exc:
            self._note(did, error=_why(exc))
            return {"ok": False, "error": _why(exc)}
        self._note(did, ok=True)
        return {"ok": True}

    def _note(self, did, ok=False, error=None, dropped=0):
        st = self.status()
        s = st.setdefault(did, {})
        if ok:
            s["last_ok"] = int(time.time())
            s["sent"] = s.get("sent", 0) + 1
        if error:
            s["last_error"], s["last_error_at"] = error[:200], int(time.time())
        if dropped:
            s["dropped"] = s.get("dropped", 0) + dropped
        self.store.set_setting(STATUS, st)

    async def deliver(self, d, ev, client):
        kind = d["type"]
        if kind == "syslog":
            return await send_syslog(d["url"], syslog_line(ev))
        body, headers = render(kind, ev, self._secret(d))
        r = await client.post(d["url"], content=body, headers=headers)
        if not 200 <= r.status_code < 300:
            raise DeliveryError("answered %d" % r.status_code)


class DeliveryError(Exception):
    pass


def _why(exc):
    if isinstance(exc, DeliveryError):
        return "The destination %s." % exc
    if isinstance(exc, ssl.SSLError):
        return "TLS failed (%s). If a company gateway inspects traffic, trust its root on the Connectors page." % (exc.reason or "certificate")
    return "Could not reach it (%s)." % type(exc).__name__


# ---------------------------------------------------------------------- formats
def signature(secret, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def summary_line(ev):
    """One short readable line for chat tools. Counts and names only."""
    kinds = ev.get("kinds") or {}
    swapped = ", ".join("%d %s" % (n, k.lower()) for k, n in sorted(kinds.items())) or "nothing swapped"
    why = {"rule": "a block rule matched", "block": "a request was stopped", "tool": "a blocked AI tool was used"}.get(ev.get("alert"), "alert")
    who = ev.get("user") or "someone"
    return "ExtraTunnel alert%s: %s. %s on %s (%s), %s; %s." % (
        " (test)" if ev.get("test") else "", why, ev.get("tool") or ev.get("host") or "an AI tool", ev.get("device") or "a device",
        who, ev.get("verdict"), swapped)


def render(kind, ev, secret=""):
    """(body bytes, headers) for an HTTP destination."""
    if kind == "webhook":
        body = json.dumps({"source": "extratunnel", "version": VERSION, "type": ev["type"], "event": ev}, sort_keys=True).encode()
        headers = {"content-type": "application/json", "user-agent": "ExtraTunnel/%s" % VERSION,
                   "x-extratunnel-event": ev["type"]}
        if secret:
            headers["x-extratunnel-signature"] = signature(secret, body)
        return body, headers
    if kind == "splunk_hec":
        body = json.dumps({"time": ev["ts"], "host": ev.get("device") or socket.gethostname()[:60], "source": "extratunnel",
                           "sourcetype": "extratunnel", "event": ev}, sort_keys=True).encode()
        return body, {"content-type": "application/json", "authorization": "Splunk %s" % secret}
    if kind in ("slack", "teams"):
        return json.dumps({"text": summary_line(ev)}).encode(), {"content-type": "application/json"}
    raise ValueError(kind)


def _cef_head(s):
    return str(s).replace("\\", "\\\\").replace("|", "\\|")


def _cef_val(s):
    return str(s).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


def cef(ev):
    t = ev["type"]
    sig, name, sev = {"alert": ("alert", "AI request alert", 7), "admin": ("admin", "Admin change", 5)}.get(t, ("activity", "AI request", 3))
    ext = [("rt", int(ev.get("ts", time.time())) * 1000)]
    if t == "admin":
        ext += [("act", ev.get("action")), ("suser", ev.get("by") or ""),
                ("cs1Label", "detail"), ("cs1", json.dumps(ev.get("detail") or {}, sort_keys=True))]
    else:
        kinds = ev.get("kinds") or {}
        ext += [("suser", ev.get("user") or ""), ("dvchost", ev.get("device") or ""), ("dhost", ev.get("host") or ""),
                ("act", ev.get("verdict")), ("cnt", sum(kinds.values())),
                ("cs1Label", "tool"), ("cs1", ev.get("tool") or ""),
                ("cs2Label", "kinds"), ("cs2", ",".join("%s:%d" % kv for kv in sorted(kinds.items()))),
                ("cs3Label", "rules"), ("cs3", ",".join(sorted(ev.get("rules") or {})))]
        if ev.get("alert"):
            ext.append(("reason", ev["alert"]))
    return "CEF:0|ExtraTunnel|ExtraTunnel|%s|%s|%s|%d|%s" % (
        _cef_head(VERSION), sig, _cef_head(name), sev, " ".join("%s=%s" % (k, _cef_val(v)) for k, v in ext if v != ""))


def syslog_line(ev, hostname=None):
    """RFC 5424: <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG. Facility 13 (log audit)."""
    sev = 4 if ev["type"] == "alert" else 5 if ev["type"] == "admin" else 6
    ts = datetime.datetime.fromtimestamp(int(ev.get("ts", time.time())), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = re.sub(r"[^\x21-\x7e]", "", hostname or socket.gethostname())[:255] or "-"
    return "<%d>1 %s %s extratunnel - %s - %s" % (13 * 8 + sev, ts, host, ev["type"], cef(ev))


async def send_syslog(url, line):
    u = urllib.parse.urlsplit(url)
    data = line.encode("utf-8")
    if u.scheme == "udp":
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, remote_addr=(u.hostname, u.port or 514))
        try:
            transport.sendto(data)
        finally:
            transport.close()
        return
    ctx = None
    if u.scheme == "tls":
        ctx = netcfg.ssl_context()
        if ctx is None:
            import certifi
            ctx = ssl.create_default_context(cafile=certifi.where())
    _, writer = await asyncio.wait_for(asyncio.open_connection(
        u.hostname, u.port or (6514 if ctx else 601), ssl=ctx, server_hostname=u.hostname if ctx else None), 10)
    try:
        writer.write(b"%d %s" % (len(data), data))          # octet counting (RFC 6587)
        await writer.drain()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass
