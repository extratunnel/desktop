# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The AI screen: every AI call this computer made through ExtraTunnel, and the ones that went around it.

Calls come from the receipt log (one signed record per request; it holds counts and names, never text) and from the
tunnel's live list for requests that have no receipt (sent as written because they could not be sealed, or refused
before anything was read). Calls that skipped the tunnel are spotted in the DNS shield's log: a known AI service
that this computer looked up while no call to it went through the tunnel. That is a sign, not proof (a page can be
opened without a message being sent), and the screen says so.

Where this computer has no AI calls at all yet, `sample` is true and the rows are an example, labelled on screen."""
from __future__ import annotations

import json
import random
import time
from collections import Counter, defaultdict

NOT_AI = ("dns_shield", "firewall", "security", "pad")
SURFACE_APP = {"extension": "Browser", "chat": "ExtraTunnel chat", "mcp": "MCP tool", "pad": "Seal pad"}
SURFACE_SERVICE = {"gateway-anthropic": "Anthropic API", "intercept-anthropic": "Anthropic API", "gateway-openai": "OpenAI API",
                   "intercept-openai": "OpenAI API", "intercept-chatgpt": "ChatGPT", "intercept-claude": "Claude",
                   "intercept-gemini": "Gemini", "gateway-gemini": "Google Gemini API"}
APP_NAMES = {"claude": "Claude Code", "claude code": "Claude Code", "claude-code": "Claude Code", "cursor": "Cursor",
             "cursor helper": "Cursor", "cursor helper (plugin)": "Cursor", "code helper": "VS Code", "code helper (plugin)": "VS Code",
             "code": "VS Code", "codex": "Codex", "copilot": "GitHub Copilot", "chatgpt": "ChatGPT", "windsurf": "Windsurf",
             "google chrome": "Chrome", "google chrome helper": "Chrome", "safari": "Safari", "firefox": "Firefox",
             "arc": "Arc", "dia": "Dia", "browser": "Browser", "node": "Node.js", "python3": "Python", "python": "Python"}
VERDICT_WORD = {"sealed": "Sealed", "allowed": "Allowed", "blocked": "Blocked", "watched": "Watched", "not_sealed": "Not sealed"}


def _catalogue():
    try:
        from ..guard import catalogue
        return catalogue.build()
    except Exception:
        return None


def service_for(host, surface="", model="", cat=None):
    """The AI service a call went to, by the name the catalogue gives its host ("Anthropic API", "ChatGPT")."""
    if host:
        cat = cat or _catalogue()
        rule = cat.match(host) if cat else None
        if rule and rule.name:
            return rule.name
    if surface in SURFACE_SERVICE:
        return SURFACE_SERVICE[surface]
    m = (model or "").lower()
    if "claude" in m:
        return "Claude"
    if m.startswith(("gpt", "o1", "o3", "o4")):
        return "OpenAI API"
    if "gemini" in m:
        return "Gemini"
    return host or "AI service"


def app_name(app, surface=""):
    a = str(app or "").strip()
    if not a:
        return SURFACE_APP.get(surface) or ("API gateway" if surface.startswith("gateway") else "An app")
    return APP_NAMES.get(a.lower(), a)


def _sum(d):
    return sum(v for v in (d or {}).values() if isinstance(v, (int, float))) if isinstance(d, dict) else 0


def call_from_receipt(body, cat=None, device=None):
    surface = body.get("surface") or ""
    sealed = body.get("sealed") if isinstance(body.get("sealed"), dict) else {}
    would = body.get("would_seal") if isinstance(body.get("would_seal"), dict) else {}
    if body.get("verdict") != "pass":
        verdict = "blocked"
    elif body.get("stance") == "observe":
        verdict = "watched"
    elif _sum(sealed):
        verdict = "sealed"
    else:
        verdict = "allowed"
    return {"key": body.get("id"), "receipt": body.get("id"), "n": body.get("n"), "ts": body.get("ts"),
            "app": app_name(body.get("app"), surface), "service": service_for(body.get("host"), surface, body.get("model"), cat),
            "host": body.get("host"), "model": body.get("model") or None, "verdict": verdict,
            "sealed": {k: v for k, v in sealed.items() if v} if verdict != "watched" else {k: v for k, v in would.items() if v},
            "kept": _sum(sealed), "seal_ms": body.get("seal_ms"), "bytes": body.get("bytes_out"), "surface": surface,
            "stance": body.get("stance"), "notes": list(body.get("notes") or [])[:3], "device": device}


def call_from_live(e, cat=None):
    """A request with no receipt: let through as written, or refused before anything was read."""
    verdict = "not_sealed" if e.get("verdict") == "let through" else "blocked"
    return {"key": "l%s" % e.get("n"), "receipt": None, "n": None, "ts": e.get("ts"), "app": app_name(e.get("app"), e.get("surface") or ""),
            "service": service_for(e.get("host"), e.get("surface") or "", "", cat), "host": e.get("host"), "model": None,
            "verdict": verdict, "sealed": {}, "kept": 0, "seal_ms": None, "bytes": 0, "surface": e.get("surface"),
            "stance": None, "notes": [e["why"]] if e.get("why") else [], "device": e.get("device_name")}


def calls(store, live=(), limit=200, since=None, cat=None, phone_names=None):
    """The newest AI calls, newest first, from receipts and the live list (requests with no receipt)."""
    cat = cat or _catalogue()
    sql = "SELECT body FROM receipts WHERE surface NOT IN (%s)" % ",".join("?" * len(NOT_AI))
    args = list(NOT_AI)
    if since:
        sql += " AND ts>=?"
        args.append(int(since))
    sql += " ORDER BY seq DESC LIMIT ?"
    args.append(int(limit))
    devices = {}
    for e in live or ():
        if e.get("receipt") and e.get("device"):
            devices[e["receipt"]] = (phone_names or {}).get(e["device"]) or "a phone"
    out = [call_from_receipt(json.loads(r["body"]), cat, None) for r in store.all(sql, args)]
    for c in out:
        c["device"] = devices.get(c["receipt"])
    for e in live or ():
        if not e.get("receipt") and e.get("verdict") in ("let through", "refused") and (not since or (e.get("ts") or 0) >= since):
            out.append(call_from_live(e, cat))
    out.sort(key=lambda c: c["ts"] or 0, reverse=True)
    return out[:limit]


def _day(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def totals(rows, now=None):
    """Per service and per app (today, 7 and 30 days), sealed kinds (30 days), and the series for the chart."""
    now = int(now or time.time())
    lt = time.localtime(now)
    midnight = int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
    week = now - 7 * 86400
    month = now - 30 * 86400
    by_service, by_app = defaultdict(lambda: [0, 0, 0, 0, 0]), defaultdict(lambda: [0, 0, 0, 0, 0])   # today, 7 d, 30 d, items 30 d, open 30 d
    kinds, kinds_today = Counter(), Counter()
    today = {"calls": 0, "sealed_calls": 0, "items": 0, "blocked": 0, "open": 0}
    week_t = {"calls": 0, "items": 0, "blocked": 0, "open": 0}
    hours = {(now // 3600 - i) * 3600: [0, 0, 0] for i in range(23, -1, -1)}          # allowed, sealed, blocked or open
    days30 = [_day(now - i * 86400) for i in range(29, -1, -1)]
    days = {d: [0, 0, 0] for d in days30}
    ms = []
    for c in rows:
        ts = c["ts"] or 0
        col = 1 if c["verdict"] == "sealed" else 2 if c["verdict"] in ("blocked", "not_sealed") else 0
        hr = ts // 3600 * 3600
        if hr in hours:
            hours[hr][col] += 1
        d = _day(ts)
        if d in days:
            days[d][col] += 1
        if ts < month:
            continue
        open_ = c["verdict"] == "not_sealed"
        for key, table in ((c["service"], by_service), (c["app"], by_app)):
            t = table[key]
            t[2] += 1
            t[3] += c["kept"]
            t[4] += open_
            t[1] += ts >= week
            t[0] += ts >= midnight
        for k, n in (c["sealed"] or {}).items():
            if c["verdict"] != "watched":
                kinds[k] += n
        if ts < week:
            continue
        week_t["calls"] += 1
        week_t["items"] += c["kept"]
        week_t["blocked"] += c["verdict"] == "blocked"
        week_t["open"] += open_
        if c.get("seal_ms") is not None:
            ms.append(c["seal_ms"])
        if ts >= midnight:
            today["calls"] += 1
            today["sealed_calls"] += c["verdict"] == "sealed"
            today["items"] += c["kept"]
            today["blocked"] += c["verdict"] == "blocked"
            today["open"] += open_
            for k, n in (c["sealed"] or {}).items():
                if c["verdict"] != "watched":
                    kinds_today[k] += n
    rank = lambda table: [{"name": k, "today": v[0], "week": v[1], "month": v[2], "items": v[3], "open": v[4]}
                          for k, v in sorted(table.items(), key=lambda kv: (-kv[1][1], -kv[1][2], kv[0]))]
    ms.sort()
    return {"today": today, "week": week_t, "services": rank(by_service), "apps": rank(by_app),
            "kinds": kinds.most_common(12), "kinds_today": kinds_today.most_common(12),
            "hours": [[t * 1000] + v for t, v in hours.items()], "days": [[d] + days[d] for d in days30],
            "seal_ms": {"median": ms[len(ms) // 2] if ms else None, "n": len(ms)}}


def uncovered(dns_rows, rows, switch_on, cat=None, live=()):
    """AI services this computer looked up (DNS shield log) with no call through the tunnel in the same window.

    dns_rows: [{domain, n, last}] for the window. rows: the calls in the same window. Returns one entry per service:
    {service, hosts, lookups, last, klass, reason, fix}."""
    cat = cat or _catalogue()
    if cat is None:
        return []
    seen = {c["service"] for c in rows if c["verdict"] != "not_sealed"}
    hosts_seen = {(c.get("host") or "").lower() for c in rows if c["verdict"] != "not_sealed"}
    out = {}
    for r in dns_rows:
        rule = cat.match(r["domain"])
        if not rule or not rule.klass or not rule.name:
            continue
        if rule.name in seen or r["domain"].lower() in hosts_seen:
            continue
        e = out.setdefault(rule.name, {"service": rule.name, "hosts": [], "lookups": 0, "last": 0, "klass": rule.klass})
        if r["domain"] not in e["hosts"] and len(e["hosts"]) < 4:
            e["hosts"].append(r["domain"])
        e["lookups"] += r["n"]
        e["last"] = max(e["last"], r["last"])
    for e in out.values():
        if not switch_on:
            e["reason"] = "The AI shield is off, so calls to it leave as typed."
            e["fix"] = "connect"
        elif e["klass"] == "block":
            e["reason"] = "ExtraTunnel does not seal this service yet."
            e["fix"] = "tools"
        else:
            e["reason"] = "Looked up, but no call went through the AI shield. The app may skip the system proxy."
            e["fix"] = "tools"
    for e in live or ():          # sent as written: in the tunnel's hands, not sealed
        if e.get("verdict") == "let through":
            name = service_for(e.get("host"), e.get("surface") or "", "", cat)
            x = out.setdefault(name, {"service": name, "hosts": [], "lookups": 0, "last": 0, "klass": "api", "reason": "", "fix": "tools"})
            x["sent_as_written"] = x.get("sent_as_written", 0) + 1
            x["last"] = max(x["last"], e.get("ts") or 0)
            if e.get("host") and e["host"] not in x["hosts"] and len(x["hosts"]) < 4:
                x["hosts"].append(e["host"])
            x["reason"] = "Sent as written: %s" % str(e.get("why") or "it could not be sealed").replace("Sent as written, not sealed: ", "")
    return sorted(out.values(), key=lambda e: -e["last"])


# ------------------------------------------------------------------------------------------------ example data
SAMPLE_CALLS = [
    ("Claude Code", "api.anthropic.com", "claude-opus-5-5", "sealed", {"NAME": 3, "EMAIL": 2}, 14),
    ("Cursor", "api.openai.com", "gpt-5.1", "sealed", {"SECRET": 1, "URL": 1}, 11),
    ("Chrome", "chatgpt.com", "auto", "sealed", {"EMAIL": 2, "CARD": 1}, 9),
    ("Claude Code", "api.anthropic.com", "claude-haiku-5-5", "allowed", {}, 6),
    ("Dia", "claude.ai", None, "sealed", {"NAME": 4, "PHONE": 1}, 12),
    ("GitHub Copilot", "api.githubcopilot.com", None, "not_sealed", {}, None),
    ("Cursor", "api.anthropic.com", "claude-sonnet-5", "sealed", {"CODE": 2, "SECRET": 1}, 15),
    ("Chrome", "gemini.google.com", None, "blocked", {"ID": 1}, 8),
]


def sample(now=None, n=60):
    now = int(now or time.time())
    rng = random.Random(17)
    cat = _catalogue()
    rows = []
    t = now - 90
    for i in range(n):
        app, host, model, verdict, sealed, ms = SAMPLE_CALLS[i % len(SAMPLE_CALLS)] if i < 16 else SAMPLE_CALLS[rng.randrange(len(SAMPLE_CALLS))]
        rows.append({"key": "s%d" % i, "receipt": None, "n": None, "ts": t, "app": app, "service": service_for(host, "", model, cat),
                     "host": host, "model": model, "verdict": verdict, "sealed": dict(sealed), "kept": sum(sealed.values()),
                     "seal_ms": ms, "bytes": rng.randrange(900, 24000), "surface": "sample", "stance": "protect",
                     "notes": [], "device": None})
        t -= int(rng.uniform(120, 9000))
    return rows


__all__ = ["calls", "totals", "uncovered", "sample", "service_for", "app_name", "call_from_receipt", "call_from_live", "VERDICT_WORD"]
