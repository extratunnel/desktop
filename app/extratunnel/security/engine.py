# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Runs the checks on a schedule, keeps the latest answer of each, and writes history.

    every 5 minutes     the operating system's settings, listening ports, Wi-Fi, proxies          (under a second)
    every 15 minutes    the router's identity; with the network scan on in Settings (off by default), also
                        a ping sweep, ARP and Bonjour names                                       (5 to 15 seconds)
    every 30 minutes    DNS and secure-connection interception tests                               (1 to 3 seconds)
    every hour          apps, start-up items, browser extensions, loose secrets                    (10 to 20 seconds)
    every 6 hours       pending system updates (softwareupdate -l asks Apple and is slow)

Each part runs in its own thread so a slow one never holds up the others, and the screens always get the latest
complete answer at once."""
from __future__ import annotations

import logging
import sys
import threading
import time

from . import checks as C
from . import compliance, history, net

log = logging.getLogger("extratunnel.security")
MAC, WIN = sys.platform == "darwin", sys.platform == "win32"
if MAC:
    from . import mac as plat
elif WIN:
    from . import win as plat
else:
    plat = None
from . import inventory

EVERY = {"system": 300, "lan": 900, "probes": 1800, "inventory": 3600}


class Engine:
    def __init__(self, folder, receipts=None, store=None):
        from pathlib import Path
        self.folder = Path(folder)
        self.history = history.History(self.folder / "security.db")
        self.receipts, self.store = receipts, store
        self.parts = {}                 # name -> {"ts", "checks": [...], "facts": {...}, "running", "error"}
        self.lock = threading.RLock()
        self.stop_flag = threading.Event()
        self.thread = None
        self.shield = None              # dnsshield.Shield, set by routes when the gateway starts
        self.breach = self.history.get("breach")
        self.last_score_ts = 0
        cached = self.history.get("updates_cache")
        if MAC and cached:
            plat._updates.update(ts=cached.get("ts", 0), items=cached.get("items"))

    # ------------------------------------------------------------------ the parts
    def _system(self):
        if plat is None:
            return [], {"os": {"platform": sys.platform, "os": sys.platform}}
        out = []
        if MAC:
            for fn in (plat.disk_encryption, plat.firewall, plat.sip, plat.gatekeeper, plat.os_updates, plat.auto_updates,
                       plat.screen_lock, plat.login_window, plat.airdrop):
                try:
                    r = fn()
                    out += r if isinstance(r, list) else [r]
                except Exception as exc:
                    log.warning("check %s failed: %s", fn.__name__, exc)
            self.history.put("updates_cache", plat.updates_cache())
        else:
            for fn in (plat.disk_encryption, plat.antivirus, plat.firewall, plat.os_updates, plat.screen_lock):
                try:
                    r = fn()
                    out += r if isinstance(r, list) else [r]
                except Exception as exc:
                    log.warning("check %s failed: %s", fn.__name__, exc)
        listeners = plat.listeners()
        out += plat.sharing_from_ports(listeners)
        out.append(net.ports_check(listeners))
        facts = {"os": plat.os_info(), "listeners": listeners}
        if MAC:
            w = plat.wifi()
            out.append(net.wifi_check(w))
            facts.update(wifi=w, dns_servers=plat.dns_servers(), proxy=plat.proxies_and_vpn())
        out.append(self._ai_check())
        out.append(self._shield_check())
        out.append(self._breach_check())
        fw = next((c for c in out if c["id"] == "firewall"), None)
        if fw:
            self.history.state("firewall", fw["state"] == "pass")
        return out, facts

    def lan_scan_on(self):
        """The network scan sends pings and Bonjour queries to every address on the subnet. Company networks may flag
        that as reconnaissance, so it is off until the person turns it on in Settings."""
        return bool((self.history.get("prefs") or {}).get("lan_scan"))

    def _lan(self):
        if not self.lan_scan_on():
            # Off: read only the router entry the system already keeps (no packets sent), so a router that changes
            # its hardware address is still noticed.
            lan = net.scan_lan(self.history, sweep=False, active=False)
            return [net.gateway_check(self.history, lan), net.lan_off_check()], {"lan": lan}
        lan = net.scan_lan(self.history)
        return [net.gateway_check(self.history, lan), net.lan_check(lan)], {"lan": lan}

    def _probes(self):
        dns, dns_data = net.dns_check()
        return [dns, net.tls_check(self.history)], {"dns_probe": dns_data}

    def _inventory(self):
        items = inventory.persistence() if MAC else (plat.persistence() if WIN else [])
        for i in items:
            if str(i.get("label", "")).startswith("ai.extratunnel"):
                i["verdict"] = "ours" if i.get("verdict") in ("adhoc", "unsigned") else i["verdict"]
                i["note"] = "ExtraTunnel's own helper (signed ad hoc until the Developer ID is set up)."
        apps = inventory.apps()
        for a in apps:
            if (a.get("bundle") or "").startswith("ai.extratunnel") and a["verdict"] == "adhoc":
                a["verdict"], a["note"] = "ours", "ExtraTunnel itself (signed ad hoc until the Developer ID is set up)."
        ext = inventory.extensions()
        sec = inventory.secrets()
        out = [inventory.persistence_check(items), inventory.apps_check(apps), inventory.extensions_check(ext), inventory.secrets_check(sec)]
        return out, {"persistence": items, "apps": apps, "extensions": ext, "secrets": sec}

    def _ai_check(self):
        try:
            from .. import switch as sw
            setting = sw.Switch(self.store).setting() if self.store is not None else {}
        except Exception:
            setting = {}
        on = bool(setting.get("on"))
        counts = {}
        if self.store is not None:
            row = self.store.one("SELECT COUNT(*) AS n, SUM(verdict!='pass') AS b FROM receipts WHERE ts>=? AND surface!='dns_shield'",
                                 (int(time.time()) - 86400,))
            counts = {"requests": row["n"] or 0, "blocked": row["b"] or 0} if row else {}
        return C.make("ai_shield", "pass" if on else "fail", "Connected" if on else "Not connected",
                      "Private details are sealed before AI providers see them." if on else "AI tools send what you type as it is.",
                      None if on else {"kind": "link", "page": "ai", "label": "Connect"}, counts)

    def _shield_check(self):
        from . import dnsshield
        st = dnsshield.system_state(self.folder)
        listening = bool(self.shield and self.shield.listening)
        if st.get("on") and listening and dnsshield.fallback_stale(st, getattr(self.shield, "dhcp", None)):
            return C.make("dns_shield", "warn", "On, fallback from another network",
                          "If ExtraTunnel stopped now, this Mac would ask the DNS servers of the network it was on when the "
                          "shield was turned on. Update it for this network.", C.action_fix("dns_shield_on", "Update fallback"), st)
        if st.get("on") and listening:
            return C.make("dns_shield", "pass", "On", "%d domains on the list." % len(self.shield.blocklist.domains), None, st)
        if st.get("on"):
            return C.make("dns_shield", "warn", "On, not answering", "The system points at the shield but it is not running.",
                          C.action_fix("dns_shield_off", "Turn off"), st)
        return C.make("dns_shield", "fail", "Off", "Blocks malware, phishing and trackers for every app.",
                      C.action_fix("dns_shield_on", "Turn on DNS shield"), st)

    def _breach_check(self):
        b = self.breach
        if not b or not b.get("available"):
            return C.make("breach", "unknown", "Not checked", "Sign in and confirm your email to check it against known breaches.",
                          {"kind": "link", "page": "identity", "label": "Check now"}, b)
        if b.get("breached"):
            return C.make("breach", "fail", "In %d breach%s" % (b["count"], "es" * (b["count"] != 1)),
                          ", ".join(x.get("name") or x.get("title") or "" for x in (b.get("breaches") or [])[:3]),
                          {"kind": "link", "page": "identity", "label": "See breaches"}, b)
        return C.make("breach", "pass", "Not found", "", None, b)

    PARTS = {"system": "_system", "lan": "_lan", "probes": "_probes", "inventory": "_inventory"}

    def run_part(self, name):
        with self.lock:
            slot = self.parts.setdefault(name, {"ts": 0, "checks": [], "facts": {}, "running": False, "error": None})
            if slot["running"]:
                return False
            slot["running"] = True
        t = time.time()
        try:
            chk, facts = getattr(self, self.PARTS[name])()
            with self.lock:
                slot.update(ts=int(time.time()), checks=chk, facts=facts, error=None, took=round(time.time() - t, 2))
        except Exception as exc:
            log.exception("security part %s failed", name)
            with self.lock:
                slot["error"] = str(exc)[:200]
        finally:
            with self.lock:
                slot["running"] = False
        self._maybe_record()
        return True

    def run_async(self, name):
        threading.Thread(target=self.run_part, args=(name,), name="sec-" + name, daemon=True).start()

    def refresh_cheap(self):
        """Re-read the checks that change on a click (shield, AI, breach) without a full system pass."""
        with self.lock:
            slot = self.parts.get("system")
            if not slot:
                return
            fresh = {c["id"]: c for c in (self._ai_check(), self._shield_check(), self._breach_check())}
            slot["checks"] = [fresh.get(c["id"], c) for c in slot["checks"]]

    # ------------------------------------------------------------------ the whole picture
    def checks(self):
        with self.lock:
            out = []
            for name in ("system", "lan", "probes", "inventory"):
                out += self.parts.get(name, {}).get("checks", [])
            return list(out)

    def facts(self):
        with self.lock:
            out = {}
            for slot in self.parts.values():
                out.update(slot.get("facts") or {})
            return out

    def status(self):
        with self.lock:
            return {n: {k: s.get(k) for k in ("ts", "running", "error", "took")} for n, s in self.parts.items()}

    def summary(self):
        chk = self.checks()
        score, by_cat = C.score(chk)
        ready = all(self.parts.get(n, {}).get("ts") for n in ("system",))
        return {"score": score, "by_category": by_cat, "categories": C.CATEGORIES, "checks": chk, "fix_next": C.fix_next(chk),
                "counts": {s: sum(1 for c in chk if c["state"] == s) for s in ("pass", "warn", "fail", "unknown", "na")},
                "ready": ready, "parts": self.status(), "ts": int(time.time())}

    def compliance(self):
        return compliance.evaluate(self.checks())

    def _maybe_record(self):
        if not self.parts.get("system", {}).get("ts"):
            return
        if time.time() - self.last_score_ts < 240:
            return
        chk = self.checks()
        score, by_cat = C.score(chk)
        self.history.record_scan(score, chk, by_cat)
        self.last_score_ts = time.time()

    # ------------------------------------------------------------------ the schedule
    def start(self):
        if self.thread is not None:
            return
        try:
            self.history.prune()                  # drop DNS lookups older than a week before anything else
        except Exception as exc:
            log.warning("history prune failed: %s", exc)
        self.thread = threading.Thread(target=self._loop, name="security-engine", daemon=True)
        self.thread.start()

    def _loop(self):
        order = ["system", "probes", "lan", "inventory"]
        for name in order:                        # the first pass, quickest first
            if self.stop_flag.is_set():
                return
            self.run_async(name)
            time.sleep(0.5)
        while not self.stop_flag.wait(15):
            now = time.time()
            for name, every in EVERY.items():
                slot = self.parts.get(name) or {}
                if not slot.get("running") and now - (slot.get("ts") or 0) >= every:
                    self.run_async(name)
            if int(now) % 3600 < 15:
                self.history.prune()

    def stop(self):
        self.stop_flag.set()
