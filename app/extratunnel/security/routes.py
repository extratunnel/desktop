# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""HTTP for the Security screens.

    /security/...        the screens (web/security/index.html for every path under it)
    /api/sec/...         their API

Answers only requests from this computer (127.0.0.1 / ::1). Every POST needs the X-ET: 1 header, which a web page
on another site cannot send without the browser asking this server first (and it says no), so no other site can
press a button here. Nothing in here changes a system setting unless a POST names the change, and the screens
only send one when a person clicks."""
from __future__ import annotations

import asyncio
import json
import logging
import sys
import threading
import time
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

from ..config import VERSION, home, package_dir
from . import checks as C
from . import aifeed, cloud, dnsshield, insights
from . import history as history_mod
from .engine import Engine

log = logging.getLogger("extratunnel.security")
LOOPBACK = {"127.0.0.1", "::1", "localhost", "testclient"}
MAC, WIN = sys.platform == "darwin", sys.platform == "win32"


class Security:
    """What the gateway holds for the Security side: the engine, the DNS shield and the account state."""

    def __init__(self, ctx, folder=None):
        self.ctx = ctx
        self.folder = Path(folder or home())
        self.engine = Engine(self.folder, receipts=ctx.receipts, store=ctx.store)
        self.shield = dnsshield.Shield(self.engine.history, ctx.receipts, folder=self.folder)
        self.engine.shield = self.shield
        self.tasks = []

    @property
    def history(self):
        return self.engine.history

    def account(self):
        acc = self.history.get("account") or {}
        tok = cloud.get_token() if acc.get("mode") == "cloud" else None
        if acc.get("mode") == "cloud" and not tok:
            acc = dict(acc, mode="signed_out")
        return acc

    async def start(self):
        import os
        if os.environ.get("EXTRATUNNEL_SECURITY") == "0" or ("pytest" in sys.modules and os.environ.get("EXTRATUNNEL_SECURITY") != "1"):
            return                    # tests of the rest of the gateway must not ping the network or read the system
        try:
            await self.shield.start(53 if WIN else dnsshield.PORT)
        except Exception as exc:
            log.warning("DNS shield did not start: %s", exc)
        intel = self.history.get("intel_cache")
        if intel and intel.get("items"):
            self.shield.blocklist.merge(intel["items"], "cloud")
        for d in self.history.get("dns_allow") or []:
            self.shield.blocklist.allow.add(d)
        self.engine.start()
        self.tasks.append(asyncio.ensure_future(self._cloud_loop()))

    async def stop(self):
        self.engine.stop()
        for t in self.tasks:
            t.cancel()
        await self.shield.stop()

    def prefs(self):
        return dict(PREFS_DEFAULT, **(self.history.get("prefs") or {}))

    def may_share_posture(self):
        """Pass or fail per check goes to the account only when the person turned sharing on (off by default)."""
        acc = self.account()
        return bool(self.prefs().get("posture")) and acc.get("mode") == "cloud" and bool(acc.get("device_id"))

    async def _cloud_loop(self):
        """The threat list twice a day (public, no sign-in needed; switched off in Settings), and this computer's
        pass or fail per check every 30 minutes, only when signed in and sharing is on in Settings."""
        await asyncio.sleep(20)
        while True:
            prefs = self.prefs()
            if prefs.get("intel", True) and time.time() - (self.history.get("intel_ts") or 0) > 12 * 3600:
                await asyncio.to_thread(self.refresh_intel)
            if self.may_share_posture() and time.time() - (self.history.get("posture_ts") or 0) > 1800:
                await asyncio.to_thread(self.report_posture)
            await asyncio.sleep(300)

    def refresh_intel(self):
        cache = self.history.get("intel_cache") or {}
        try:
            etag, items = cloud.intel_domains(cache.get("etag"))
            if items is not None:
                self.history.put("intel_cache", {"etag": etag, "items": items[:400000], "ts": int(time.time())})
                self.shield.blocklist.merge(items, "cloud")
            self.history.put("intel_ts", int(time.time()))
            self.history.put("intel_error", None)
        except cloud.CloudError as exc:
            self.history.put("intel_ts", int(time.time()) - 11 * 3600)        # try again in an hour
            self.history.put("intel_error", exc.message)

    def report_posture(self):
        if not self.may_share_posture():
            return
        acc = self.account()
        try:
            s = self.engine.summary()
            cloud.report_posture(acc["device_id"], s["checks"], s["score"])
            self.history.put("posture_ts", int(time.time()))
        except cloud.CloudError as exc:
            log.info("posture not sent: %s", exc.message)

    def register_device(self):
        acc = self.history.get("account") or {}
        install = acc.get("install_id") or cloud.new_install_id()
        info = dict(self.engine.facts().get("os") or {})
        if not self.prefs().get("device_name"):
            info["name"] = cloud.generic_label(info)          # "MacBook Pro", not "Alex's MacBook Pro"
        dev = cloud.register_device(install, info)
        acc.update(install_id=install, device_id=dev.get("id"))
        self.history.put("account", acc)
        return dev


def register(app, ctx):
    sec = Security(ctx)
    app.state.security = sec
    web = package_dir() / "web" / "security"

    def local(request: Request):
        if not request.client or request.client.host not in LOOPBACK:
            raise HTTPException(403, "The Security screens answer only this computer.")

    async def body_of(request: Request):
        local(request)
        if request.headers.get("x-et") != "1":
            raise HTTPException(403, "Missing the X-ET header.")
        try:
            data = await request.json()
        except Exception:
            data = {}
        return data if isinstance(data, dict) else {}

    def cloud_error(exc):
        return JSONResponse({"error": exc.message, "code": exc.code, **exc.extra}, status_code=exc.status if exc.status >= 400 else 503)

    # ------------------------------------------------------------------ overview
    @app.get("/api/sec/summary")
    async def summary(request: Request):
        local(request)
        s = sec.engine.summary()
        facts = sec.engine.facts()
        s["device"] = facts.get("os") or {}
        s["account"] = public_account(sec.account())
        s["setup_done"] = bool(sec.history.get("setup_done"))
        s["version"] = VERSION
        s["shield"] = shield_view()
        return s

    def public_account(acc):
        return {"mode": acc.get("mode") or "none", "user": acc.get("user"), "device_id": acc.get("device_id"),
                "storage": cloud.storage(), "cloud": cloud.base_url()}

    @app.get("/api/sec/facts")
    async def facts(request: Request, part: str = "all"):
        local(request)
        f = sec.engine.facts()
        keys = {"network": ("lan", "listeners", "wifi", "dns_servers", "proxy", "dns_probe"),
                "apps": ("apps", "persistence", "extensions", "listeners"),
                "identity": ("secrets",)}.get(part)
        out = {k: f.get(k) for k in keys} if keys else f
        if part in ("network", "all"):
            tls = next((c for c in sec.engine.checks() if c["id"] == "tls_integrity"), None)
            out["tls"] = (tls or {}).get("data")
        if part in ("identity", "all"):
            out["breach"] = sec.history.get("breach")
        out["parts"] = sec.engine.status()
        return out

    @app.post("/api/sec/scan")
    async def scan(request: Request):
        data = await body_of(request)
        parts = [data.get("part")] if data.get("part") in sec.engine.PARTS else list(sec.engine.PARTS)
        if MAC and (data.get("part") in (None, "system")) and data.get("updates"):
            from . import mac
            mac.refresh_updates(force=True)
        for p in parts:
            sec.engine.run_async(p)
        return {"started": parts}

    @app.get("/api/sec/feed")
    async def feed(request: Request, after: int = 0, limit: int = 60):
        local(request)
        rows = sec.history.all("SELECT * FROM events WHERE id>? ORDER BY id DESC LIMIT ?", (after, min(limit, 500)))
        return {"events": rows}

    # ------------------------------------------------------------------ fixing things (only ever from a click)
    @app.post("/api/sec/fix")
    async def fix(request: Request):
        data = await body_of(request)
        action, arg = str(data.get("action") or ""), data.get("arg")
        ok, msg = False, "Unknown action."
        if action == "dns_shield_on":
            ok, msg = await asyncio.to_thread(dnsshield.turn_on, sec.folder)
            if ok:
                sec.history.state("dns_shield", True)
        elif action == "dns_shield_off":
            ok, msg = await asyncio.to_thread(dnsshield.turn_off, sec.folder)
            if ok:
                sec.history.state("dns_shield", False)
        elif action == "trust_gateway":
            ok, msg = True, "Noted: this router is yours."
        elif action in ("block_app", "allow_app") and arg and isinstance(arg, str) and arg.startswith(("/", "C:\\")):
            plat = _plat()
            ok, msg = await asyncio.to_thread(plat.fix, action, arg)
            if ok and action == "block_app":
                rec = await asyncio.to_thread(ctx.receipts.append, surface="firewall", verdict="blocked", app=Path(arg).name,
                                              host=None, path=arg, direction="inbound", by="app firewall")
                sec.history.event("firewall", "blocked", "Blocked incoming connections to %s" % Path(arg).stem, "medium",
                                  arg, app=Path(arg).stem, receipt=rec["body"]["id"])
        else:
            plat = _plat()
            if plat is not None and hasattr(plat, "fix"):
                ok, msg = await asyncio.to_thread(plat.fix, action, arg)
        if ok:
            if action not in ("block_app", "allow_app"):
                sec.history.event("device", "fixed", msg, "info", action)
            sec.engine.refresh_cheap()
            sec.engine.run_async("system")
            if action == "trust_gateway":
                sec.engine.run_async("lan")
        cancelled = msg == "cancelled"
        return JSONResponse({"ok": ok, "message": "You cancelled, so nothing was changed." if cancelled else msg,
                             "cancelled": cancelled}, status_code=200 if ok or cancelled else 400)

    def _plat():
        if MAC:
            from . import mac
            return mac
        if WIN:
            from . import win
            return win
        return None

    @app.post("/api/sec/open")
    async def open_pane(request: Request):
        data = await body_of(request)
        url = str(data.get("url") or "")
        allowed = set(C.MAC_PANES.values()) | set(C.WIN_PANES.values())
        if url not in allowed:
            raise HTTPException(400, "Only System Settings pages can be opened from here.")
        from .run import open_url
        return {"ok": await asyncio.to_thread(open_url, url)}

    @app.post("/api/sec/devices/trust")
    async def trust_device(request: Request):
        data = await body_of(request)
        mac_ = str(data.get("mac") or "").lower()
        sec.history.run("UPDATE devices SET trusted=? WHERE mac=?", (1 if data.get("trusted", True) else 0, mac_))
        sec.engine.run_async("lan")
        return {"ok": True}

    # ------------------------------------------------------------------ firewall and DNS shield
    @app.get("/api/sec/firewall")
    async def firewall(request: Request):
        local(request)
        fw = next((c for c in sec.engine.checks() if c["id"] == "firewall"), None)
        return {"check": fw, "limits": FIREWALL_LIMITS}

    def shield_view():
        st = dnsshield.system_state(sec.folder)
        bl = sec.shield.blocklist
        return {"listening": sec.shield.listening, "port": dnsshield.PORT if not WIN else 53, "system_on": bool(st.get("on")),
                "since": st.get("since"), "queries": sec.shield.queries, "blocked": sec.shield.blocked,
                "upstreams": sec.shield.upstreams, "list_size": len(bl.domains), "list_source": bl.source,
                "list_counts": bl.counts(), "allow": sorted(bl.allow), "error": sec.shield.error,
                "intel_error": sec.history.get("intel_error"), "drifted": bool(st.get("drifted"))}

    @app.get("/api/sec/dns")
    async def dns(request: Request):
        local(request)
        out = shield_view()
        out["top_blocked"] = sec.history.all("SELECT domain, category, COUNT(*) AS n FROM dns WHERE blocked=1 AND ts>? "
                                             "GROUP BY domain ORDER BY n DESC LIMIT 12", (int(time.time()) - 7 * 86400,))
        out["recent"] = sec.history.all("SELECT ts, domain, qtype, blocked, category FROM dns ORDER BY ts DESC LIMIT 40")
        out["limits"] = DNS_LIMITS
        out["history_days"] = history_mod.DNS_KEEP_DAYS
        out["history_rows"] = sec.history.one("SELECT COUNT(*) AS n FROM dns")["n"]
        return out

    @app.post("/api/sec/dns/clear")
    async def dns_clear(request: Request):
        await body_of(request)
        return {"cleared": await asyncio.to_thread(sec.history.clear_dns)}

    @app.post("/api/sec/dns/test")
    async def dns_test(request: Request):
        data = await body_of(request)
        name = str(data.get("domain") or "blocked.extratunnel.test").strip().lower()[:200]
        res = await asyncio.to_thread(dnsshield.probe, name, 53 if WIN else dnsshield.PORT)
        res["domain"] = name
        res["blocked"] = res.get("ip") == "0.0.0.0"
        return res

    @app.post("/api/sec/dns/allow")
    async def dns_allow(request: Request):
        data = await body_of(request)
        dom = str(data.get("domain") or "").strip().lower()
        allow = set(sec.history.get("dns_allow") or [])
        if data.get("allow", True):
            allow.add(dom)
            sec.shield.blocklist.allow.add(dom)
        else:
            allow.discard(dom)
            sec.shield.blocklist.allow.discard(dom)
        sec.history.put("dns_allow", sorted(allow))
        return {"allow": sorted(allow)}

    # ------------------------------------------------------------------ compliance, insights, receipts
    @app.get("/api/sec/compliance")
    async def compliance_(request: Request):
        local(request)
        return sec.engine.compliance()

    @app.get("/api/sec/insights")
    async def insights_(request: Request):
        local(request)
        return await asyncio.to_thread(insights.build, sec, ctx)

    @app.get("/api/sec/receipts")
    async def receipts(request: Request, limit: int = 80, surface: str = ""):
        local(request)
        sql, args = "SELECT seq, body, hash, sig FROM receipts", []
        if surface == "security":
            sql += " WHERE surface IN ('dns_shield','firewall')"
        elif surface:
            sql += " WHERE surface=?"
            args.append(surface)
        sql += " ORDER BY seq DESC LIMIT ?"
        args.append(min(int(limit), 500))
        rows = [{"seq": r["seq"], "body": json.loads(r["body"]), "hash": r["hash"], "sig": r["sig"]} for r in ctx.store.all(sql, args)]
        total = ctx.store.one("SELECT COUNT(*) AS n FROM receipts")["n"]
        by = ctx.store.all("SELECT surface, verdict, COUNT(*) AS n FROM receipts GROUP BY surface, verdict")
        return {"receipts": rows, "total": total, "by": by, "key_id": ctx.keys.key_id, "public_key": ctx.keys.public_key_b64}

    @app.post("/api/sec/receipts/verify")
    async def verify(request: Request):
        await body_of(request)
        from ..receipts import verify_chain

        def work():
            recs = ctx.receipts.export()
            ok, problems = verify_chain(recs, ctx.keys.public_key_b64)
            return {"ok": ok, "checked": len(recs), "problems": problems[:20]}
        return await asyncio.to_thread(work)

    # ------------------------------------------------------------------ sign-in (cloud/AUTH.md), first run, settings
    @app.get("/api/sec/account")
    async def account(request: Request):
        local(request)
        return public_account(sec.account())

    async def cloud_step(fn, *args):
        try:
            return await asyncio.to_thread(fn, *args)
        except cloud.CloudError as exc:
            raise _Cloud(exc)

    class _Cloud(Exception):
        def __init__(self, exc):
            self.exc = exc

    @app.exception_handler(_Cloud)
    async def _cloud_handler(request, exc):
        return cloud_error(exc.exc)

    @app.post("/api/sec/auth/phone/start")
    async def phone_start(request: Request):
        data = await body_of(request)
        return await cloud_step(cloud.phone_start, str(data.get("phone") or "").replace(" ", ""))

    @app.post("/api/sec/auth/phone/verify")
    async def phone_verify(request: Request):
        data = await body_of(request)
        res = await cloud_step(cloud.phone_verify, str(data.get("challenge_id") or ""), str(data.get("code") or ""))
        acc = sec.history.get("account") or {}
        acc.update(mode="cloud", user=res.get("user"), since=int(time.time()))
        sec.history.put("account", acc)
        if not res.get("needs_profile"):
            await _after_sign_in()
        return res

    async def _after_sign_in():
        try:
            await asyncio.to_thread(sec.register_device)
            threading.Thread(target=sec.report_posture, daemon=True).start()
        except cloud.CloudError as exc:
            log.info("device not registered: %s", exc.message)

    @app.post("/api/sec/auth/profile")
    async def profile(request: Request):
        data = await body_of(request)
        res = await cloud_step(cloud.profile, str(data.get("name") or "").strip(), str(data.get("email") or "").strip())
        acc = sec.history.get("account") or {}
        acc["user"] = dict(acc.get("user") or {}, name=str(data.get("name") or "").strip())
        sec.history.put("account", acc)
        if res.get("email_verified"):
            await _after_sign_in()
        return res

    @app.post("/api/sec/auth/email/verify")
    async def email_verify(request: Request):
        data = await body_of(request)
        res = await cloud_step(cloud.email_verify, str(data.get("code") or ""))
        acc = sec.history.get("account") or {}
        acc.update(mode="cloud", user=res.get("user") or acc.get("user"))
        sec.history.put("account", acc)
        await _after_sign_in()
        return res

    @app.post("/api/sec/auth/email/resend")
    async def email_resend(request: Request):
        await body_of(request)
        return await cloud_step(cloud.email_resend)

    @app.post("/api/sec/auth/skip")
    async def skip(request: Request):
        await body_of(request)
        acc = sec.history.get("account") or {}
        acc.update(mode="offline")
        sec.history.put("account", acc)
        return public_account(acc)

    @app.post("/api/sec/auth/logout")
    async def logout(request: Request):
        await body_of(request)
        await asyncio.to_thread(cloud.logout)
        sec.history.put("account", {"mode": "none", "install_id": (sec.history.get("account") or {}).get("install_id")})
        return {"ok": True}

    @app.post("/api/sec/breach/check")
    async def breach(request: Request):
        await body_of(request)
        res = await cloud_step(cloud.breach_check)
        sec.history.put("breach", res)
        sec.engine.breach = res
        sec.engine.refresh_cheap()
        if res.get("breached"):
            sec.history.event("identity", "flagged", "Your email is in %d known breach%s" % (res["count"], "es" * (res["count"] != 1)), "high")
        return res

    @app.get("/api/sec/setup")
    async def setup(request: Request):
        local(request)
        facts = sec.engine.facts()
        wifi = facts.get("wifi") or {}
        ext = facts.get("extensions") or {}
        return {"done": bool(sec.history.get("setup_done")), "platform": "macos" if MAC else "windows" if WIN else sys.platform,
                "full_disk": _full_disk_access(), "location": not wifi.get("ssid_hidden_by_os") if wifi else None,
                "wifi_connected": bool(wifi.get("connected")), "browsers_blocked": ext.get("needs_access") or [],
                "dns_shield": shield_view()["system_on"], "panes": {k: C.MAC_PANES[k] for k in ("full_disk", "location")} if MAC else {}}

    @app.post("/api/sec/setup/done")
    async def setup_done(request: Request):
        await body_of(request)
        sec.history.put("setup_done", int(time.time()))
        return {"ok": True}

    @app.get("/api/sec/prefs")
    async def prefs(request: Request):
        local(request)
        return sec.prefs()

    @app.post("/api/sec/prefs")
    async def set_prefs(request: Request):
        data = await body_of(request)
        before = sec.prefs()
        cur = dict(before)
        for k in PREFS_DEFAULT:
            if k in data:
                cur[k] = bool(data[k])
        sec.history.put("prefs", cur)
        signed = sec.account().get("mode") == "cloud"
        if cur["posture"] and not before["posture"] and signed:
            threading.Thread(target=sec.report_posture, daemon=True).start()
        if cur["device_name"] != before["device_name"] and signed:
            threading.Thread(target=_register_quietly, daemon=True).start()
        if cur["lan_scan"] != before["lan_scan"]:
            sec.engine.run_async("lan")
        return cur

    def _register_quietly():
        try:
            sec.register_device()
        except cloud.CloudError as exc:
            log.info("device not updated: %s", exc.message)

    # ------------------------------------------------------------------ AI: every call, the ones that skipped the tunnel, the pad
    def _phone_names():
        try:
            from .. import phones
            return {k: v.get("name") for k, v in phones.devices(ctx.store).items()}
        except Exception:
            return {}

    def _ai_rows(limit=400, since=None):
        live = list(getattr(getattr(ctx, "svc", None), "live", None) or [])
        rows = aifeed.calls(ctx.store, live, limit=limit, since=since, phone_names=_phone_names())
        return rows, live

    def _switch_on():
        try:
            from .. import switch as sw
            return bool(sw.Switch(ctx.store).setting().get("on"))
        except Exception:
            return False

    @app.get("/api/sec/ai/calls")
    async def ai_calls(request: Request, limit: int = 80):
        local(request)

        def work():
            rows, _ = _ai_rows(min(max(int(limit), 1), 500))
            if not rows:
                return {"sample": True, "calls": aifeed.sample()[:limit]}
            return {"sample": False, "calls": rows}
        return await asyncio.to_thread(work)

    @app.get("/api/sec/ai/summary")
    async def ai_summary(request: Request):
        local(request)

        def work():
            now = int(time.time())
            rows, live = _ai_rows(5000, since=now - 30 * 86400)
            sample = not rows and not ctx.store.one("SELECT 1 AS x FROM receipts WHERE surface NOT IN (%s) LIMIT 1"
                                                    % ",".join("?" * len(aifeed.NOT_AI)), aifeed.NOT_AI)
            if sample:
                rows = aifeed.sample(now, 120)
            on = _switch_on()
            dns_on = bool(dnsshield.system_state(sec.folder).get("on")) if hasattr(dnsshield, "system_state") else False
            day = now - 86400
            dns_rows = sec.history.all("SELECT domain, COUNT(*) AS n, MAX(ts) AS last FROM dns WHERE ts>? GROUP BY domain", (day,))
            recent = [r for r in rows if (r["ts"] or 0) >= day]
            return {"sample": sample, "switch_on": on, "dns_shield_on": dns_on, "totals": aifeed.totals(rows, now),
                    "uncovered": [] if sample else aifeed.uncovered(dns_rows, recent, on, live=[e for e in live if (e.get("ts") or 0) >= day]),
                    "ts": now}
        return await asyncio.to_thread(work)

    PAD_SCOPE = "pad:this-computer"

    @app.post("/api/sec/ai/seal")
    async def ai_seal(request: Request):
        data = await body_of(request)
        text = str(data.get("text") or "")[:200_000]
        from ..config import PROFILES
        from ..tunnel import CLOSE, OPEN, Outbound

        def work():
            ob = Outbound(ctx.svc, PAD_SCOPE, dict(PROFILES["strict-agent"]), "pad", None, app="Seal pad")
            sealed = ob.text(text, "user") if text else ""
            standins = ctx.svc.standins(PAD_SCOPE) if hasattr(ctx.svc, "standins") else None
            seen, items = set(), []
            for handle, original in ob.items:
                if handle in seen:
                    continue
                seen.add(handle)
                sent = (getattr(standins, "by_handle", {}).get(handle) if standins else None) or OPEN + handle + CLOSE
                items.append({"type": handle.rsplit("_", 1)[0], "original": original, "sent": sent})
            return {"text": sealed, "items": items, "counts": dict(ob.counts)}
        return await asyncio.to_thread(work)

    @app.post("/api/sec/ai/restore")
    async def ai_restore(request: Request):
        data = await body_of(request)
        text = str(data.get("text") or "")[:400_000]

        def work():
            out, rep = ctx.svc.unseal(PAD_SCOPE, text)
            return {"text": out, "restored": rep.restored, "unknown": rep.unknown_handles}
        return await asyncio.to_thread(work)

    # ------------------------------------------------------------------ phones, for the AI screen (same rules as /api/phones)
    @app.get("/api/sec/phones")
    async def sec_phones(request: Request):
        local(request)
        from .. import phones
        return await asyncio.to_thread(phones.computer_view, ctx)

    @app.post("/api/sec/phones/pair")
    async def sec_phones_pair(request: Request):
        await body_of(request)
        from .. import phones
        await asyncio.to_thread(phones.set_enabled, ctx.store, True)
        if not await phones.start(ctx):
            return JSONResponse({"ok": False, "error": phones.STATE.error or "Phones could not start listening."}, status_code=409)
        try:
            cert = await asyncio.to_thread(phones.certificate, True)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": "The certificate could not be made: %s" % exc}, status_code=409)
        code, expires = phones.new_code(None)
        link = phones.pair_link(code, cert=cert)
        return {"ok": True, "code_display": code[:4] + "-" + code[4:], "expires": expires, "link": link,
                "qr_svg": phones.qr_svg(link), "address": phones.base_url(), "computer": phones.computer_name()}

    # ------------------------------------------------------------------ this computer: model, serial, build, battery, ...
    def _device_view(refresh=False):
        from . import device
        f = sec.engine.facts()
        return device.build(VERSION, home=str(home()), os_facts=f.get("os"), wifi=f.get("wifi"), refresh=refresh)

    @app.get("/api/sec/device")
    async def device_(request: Request, refresh: int = 0):
        local(request)
        return await asyncio.to_thread(_device_view, bool(refresh))

    @app.post("/api/sec/device/export")
    async def device_export(request: Request):
        await body_of(request)
        from . import device

        def work():
            text = device.as_text(_device_view())
            folder = Path.home() / "Downloads"
            if not folder.is_dir():
                folder = home()
            path = folder / ("This computer %s.txt" % time.strftime("%Y-%m-%d %H%M"))
            path.write_text(text, encoding="utf-8")
            if MAC:
                from .run import run as run_
                run_(["/usr/bin/open", "-R", str(path)], timeout=10)
            return {"ok": True, "path": str(path)}
        return await asyncio.to_thread(work)

    # ------------------------------------------------------------------ the screens
    @app.get("/security", include_in_schema=False)
    @app.get("/security/{path:path}", include_in_schema=False)
    async def screens(request: Request, path: str = ""):
        local(request)
        target = (web / path).resolve() if path else web / "index.html"
        if path and web.resolve() in target.parents and target.is_file():
            import mimetypes
            ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
            if target.suffix == ".mjs":
                ctype = "text/javascript"
            cache = "no-cache" if target.suffix in (".html", ".js", ".css", ".mjs") else "public, max-age=86400"
            return FileResponse(target, media_type=ctype, headers={"Cache-Control": cache})
        return FileResponse(web / "index.html", media_type="text/html", headers={"Cache-Control": "no-cache"})

    return sec


def _full_disk_access():
    """True when this process can read a folder macOS keeps for apps with Full Disk Access."""
    if not MAC:
        return None
    probe = Path.home() / "Library" / "Safari"
    try:
        list(probe.iterdir())
        return True
    except PermissionError:
        return False
    except OSError:
        return None


# What the person chose in Settings. Everything that sends or scans beyond this Mac starts off.
PREFS_DEFAULT = {
    "intel": True,            # download the public threat list (nothing about this Mac is sent)
    "posture": False,         # send pass or fail per check to the signed-in account
    "device_name": False,     # send this Mac's own name instead of a generic label such as "MacBook Pro"
    "lan_scan": False,        # look for other devices on this network every 15 minutes
    "sample_layers": False,
}

FIREWALL_LIMITS = [
    "The macOS application firewall controls incoming connections only, app by app. It cannot stop an app from "
    "connecting out.",
    "pf, the packet filter in macOS, works on addresses and ports and has no idea which app sent a packet, so "
    "ExtraTunnel does not pretend to block outgoing traffic per app.",
    "Outgoing protection comes from the DNS shield (every app, by domain) and the AI shield (AI tools, by content).",
]
DNS_LIMITS = [
    "Apps that look names up themselves over encrypted DNS (DNS-over-HTTPS in some browsers) do not ask the system, "
    "so the shield does not see those lookups.",
    "It blocks by domain name, not by app: a blocked domain is blocked for every app on this computer.",
    "If ExtraTunnel stops, this Mac uses your network's own DNS again, and nothing is filtered until it runs again. "
    "Turning the shield off puts back the DNS settings you had.",
    "It keeps the names it answered for 7 days, on this Mac only, for the charts. You can clear them in Settings.",
]
