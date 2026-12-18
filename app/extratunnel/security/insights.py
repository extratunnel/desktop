# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The numbers behind the Insights screen, from what this computer actually recorded: scores over time, the DNS
shield's answers, the feed of events, AI receipts. Where there is no history yet a series is filled with a
"sample" layer instead, and the series says so (`sample: true`) so the screen can label it."""
from __future__ import annotations

import json
import math
import random
import time
from collections import Counter, defaultdict

# Where the AI providers' API hosts are (the companies' headquarters' countries, for the destinations map).
PROVIDER_COUNTRY = {"openai.com": "US", "anthropic.com": "US", "googleapis.com": "US", "google.com": "US", "gemini": "US",
                    "mistral.ai": "FR", "cohere": "CA", "deepseek.com": "CN", "x.ai": "US", "perplexity.ai": "US",
                    "groq.com": "US", "together": "US", "githubcopilot.com": "US", "github.com": "US", "cursor": "US",
                    "huggingface.co": "US", "moonshot": "CN", "dashscope": "CN", "azure.com": "US", "amazonaws.com": "US"}


def _country(host):
    host = (host or "").lower()
    for k, v in PROVIDER_COUNTRY.items():
        if k in host:
            return v
    return None


def _day(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def _sample_rng(seed):
    return random.Random(seed)


def build(sec, ctx):
    h = sec.history
    now = int(time.time())
    out = {"ts": now}

    # --- score over time (line), by category (multi-line), state changes (step)
    scores = h.all("SELECT ts, score, by_cat FROM scores WHERE ts>? ORDER BY ts", (now - 90 * 86400,))
    if len(scores) >= 3:
        out["score_history"] = {"sample": False, "points": [[s["ts"] * 1000, s["score"]] for s in scores],
                                "by_cat": [[s["ts"] * 1000, json.loads(s["by_cat"] or "{}")] for s in scores]}
    else:
        r = _sample_rng(7)
        cur = scores[-1]["score"] if scores else 70
        pts, cats = [], []
        for i in range(30, -1, -1):
            v = max(20, min(100, cur - i * 0.6 + r.uniform(-4, 4))) if i else cur
            t = (now - i * 86400) * 1000
            pts.append([t, round(v)])
            cats.append([t, {c: max(10, min(100, round(v + r.uniform(-15, 15)))) for c in ("device", "network", "apps", "identity", "ai")}])
        out["score_history"] = {"sample": True, "points": pts, "by_cat": cats,
                                "real": [[s["ts"] * 1000, s["score"]] for s in scores]}
    states = h.all("SELECT ts, name, on_ FROM states ORDER BY ts")
    out["states"] = {"sample": False, "rows": [[s["ts"] * 1000, s["name"], s["on_"]] for s in states]}

    # --- check history: how many passed per scan (sparkline) and per check over the last 14 days (heatmap)
    chk = h.all("SELECT ts, SUM(state='pass') AS p, SUM(state IN ('fail','warn')) AS f FROM checks WHERE ts>? GROUP BY ts ORDER BY ts",
                (now - 14 * 86400,))
    out["check_runs"] = {"sample": len(chk) < 2, "rows": [[c["ts"] * 1000, c["p"], c["f"]] for c in chk]}

    # --- DNS shield (multi-line by hour, top blocked, categories, latency histogram, funnel)
    dns_rows = h.all("SELECT ts/3600*3600 AS hr, COUNT(*) AS n, SUM(blocked) AS b FROM dns WHERE ts>? GROUP BY hr ORDER BY hr",
                     (now - 48 * 3600,))
    if dns_rows:
        out["dns_hourly"] = {"sample": False, "rows": [[r["hr"] * 1000, r["n"], r["b"] or 0] for r in dns_rows]}
    else:
        r = _sample_rng(11)
        rows = []
        for i in range(47, -1, -1):
            hr = (now // 3600 - i) * 3600
            lh = time.localtime(hr).tm_hour
            base = 40 + 260 * math.exp(-((lh - 14) ** 2) / 30)
            n = int(base * r.uniform(0.7, 1.2))
            rows.append([hr * 1000, n, int(n * r.uniform(0.04, 0.11))])
        out["dns_hourly"] = {"sample": True, "rows": rows}
    cats = h.all("SELECT category, COUNT(*) AS n FROM dns WHERE blocked=1 GROUP BY category ORDER BY n DESC")
    top = h.all("SELECT domain, category, COUNT(*) AS n FROM dns WHERE blocked=1 GROUP BY domain ORDER BY n DESC LIMIT 10")
    if top:
        out["dns_blocked"] = {"sample": False, "top": top, "categories": cats}
    else:
        out["dns_blocked"] = {"sample": True, "categories": [{"category": c, "n": n} for c, n in
                                                             (("tracking", 412), ("telemetry", 96), ("scam", 14), ("mining", 6), ("test", 3))],
                              "top": [{"domain": d, "category": c, "n": n} for d, c, n in (
                                  ("doubleclick.net", "tracking", 131), ("google-analytics.com", "tracking", 96), ("app-measurement.com", "tracking", 61),
                                  ("telemetry.microsoft.com", "telemetry", 44), ("hotjar.com", "tracking", 39), ("criteo.com", "tracking", 31),
                                  ("scorecardresearch.com", "tracking", 22), ("iplogger.org", "scam", 9), ("coinhive.com", "mining", 6),
                                  ("internetbadguys.com", "test", 3))]}
    rows = h.all("SELECT ts, ms FROM dns WHERE blocked=0 AND ms>0 ORDER BY ts DESC LIMIT 2000")
    lat = [r["ms"] for r in rows]
    probe = (sec.engine.facts().get("dns_probe") or {}).get("rows") or []
    groups = {}
    if len(lat) >= 20:
        for r in rows:
            hr = time.localtime(r["ts"]).tm_hour
            name = "Night" if hr < 6 else "Morning" if hr < 12 else "Afternoon" if hr < 18 else "Evening"
            groups.setdefault(name, []).append(r["ms"])
        groups = {k: groups[k] for k in ("Night", "Morning", "Afternoon", "Evening") if k in groups}
    else:
        lat += [r["ms"] for r in probe if r.get("ms")]
        for r in probe:
            if r.get("ms"):
                groups.setdefault("Well-known sites" if "expected" in r else "Content networks", []).append(r["ms"])
    out["dns_latency"] = {"sample": False, "ms": lat, "groups": groups, "source": "shield" if len(rows) >= 20 else "probe"}
    q = h.one("SELECT COUNT(*) AS n, SUM(blocked) AS b, COUNT(DISTINCT domain) AS d FROM dns WHERE ts>?", (now - 7 * 86400,)) or {}
    flagged_events = h.one("SELECT COUNT(*) AS n FROM events WHERE kind IN ('flagged','blocked') AND ts>?", (now - 7 * 86400,)) or {}
    out["funnel"] = {"sample": not q.get("n"), "rows": [
        ["Questions asked", q.get("n") or 18450], ["Different names", q.get("d") or 2210],
        ["On a threat list", q.get("b") or 531], ["Blocked", q.get("b") or 531],
        ["Needed you", flagged_events.get("n") or 0]]}

    # --- events: by shield per day (stacked area / stream), timeline, calendar
    ev = h.all("SELECT ts, shield, kind, severity, title FROM events WHERE ts>? ORDER BY ts", (now - 365 * 86400,))
    rec = ctx.store.all("SELECT ts, surface, verdict, body FROM receipts WHERE ts>? ORDER BY ts", (now - 365 * 86400,))
    by_day_shield = defaultdict(Counter)
    for e in ev:
        by_day_shield[_day(e["ts"])][e["shield"]] += 1
    for r in rec:
        shield = "dns" if r["surface"] == "dns_shield" else "firewall" if r["surface"] == "firewall" else "ai"
        if shield == "ai":
            by_day_shield[_day(r["ts"])]["ai"] += 1
    days30 = [_day(now - i * 86400) for i in range(29, -1, -1)]
    shields = ["ai", "dns", "network", "device", "firewall", "identity"]
    real_days = sum(1 for d in days30 if by_day_shield.get(d))
    if real_days >= 3:
        out["shield_days"] = {"sample": False, "days": days30, "series": {s: [by_day_shield[d][s] for d in days30] for s in shields}}
    else:
        r = _sample_rng(3)
        out["shield_days"] = {"sample": True, "days": days30, "series": {
            s: [max(0, int((base + r.uniform(-base / 2, base / 2)) * (1.3 if i % 7 in (1, 2, 3) else 0.8))) for i in range(30)]
            for s, base in (("ai", 40), ("dns", 70), ("network", 6), ("device", 3), ("firewall", 4), ("identity", 1))}}
    cal = Counter()
    for e in ev:
        cal[_day(e["ts"])] += 1
    for r in rec:
        cal[_day(r["ts"])] += 1
    for row in h.all("SELECT ts/86400*86400 AS d, COUNT(*) AS n FROM dns GROUP BY d"):
        cal[_day(row["d"] + 43200)] += row["n"]
    if len(cal) >= 7:
        out["calendar"] = {"sample": False, "rows": sorted(cal.items())}
    else:
        r = _sample_rng(5)
        rows = []
        for i in range(364, -1, -1):
            d = now - i * 86400
            wd = time.localtime(d).tm_wday
            rows.append([_day(d), int(r.uniform(5, 60) * (0.4 if wd >= 5 else 1))])
        out["calendar"] = {"sample": True, "rows": rows, "real": sorted(cal.items())}
    tl = h.all("SELECT ts, shield, kind, severity, title FROM events ORDER BY ts DESC LIMIT 60")
    out["timeline"] = {"sample": not tl, "rows": tl or [
        {"ts": now - 3600 * k, "shield": s, "kind": kd, "severity": sv, "title": t} for k, s, kd, sv, t in (
            (2, "dns", "blocked", "medium", "Blocked iplogger.org"), (5, "network", "flagged", "low", "New device: Living-room TV"),
            (9, "ai", "sealed", "low", "Sealed 3 details sent to Claude"), (20, "device", "fixed", "info", "Firewall turned on"),
            (30, "identity", "flagged", "high", "Email found in a 2024 breach"), (44, "firewall", "blocked", "medium", "Blocked incoming to python3"))]}

    # --- AI shield: by day (area), hour x weekday (heatmap), tool -> provider -> verdict (sankey), sealed kinds
    ai = [r for r in rec if r["surface"] not in ("dns_shield", "firewall")]
    ai_day = defaultdict(lambda: [0, 0, 0])
    hw = Counter()
    flows = Counter()
    kinds = Counter()
    countries = Counter()
    for r in ai:
        body = json.loads(r["body"])
        d = ai_day[_day(r["ts"])]
        d[0] += 1
        sealed = sum((body.get("sealed") or {}).values()) if isinstance(body.get("sealed"), dict) else 0
        d[1] += sealed
        d[2] += r["verdict"] != "pass"
        lt = time.localtime(r["ts"])
        hw[(lt.tm_wday, lt.tm_hour)] += 1
        tool = str(body.get("app") or r["surface"] or "tool")[:24]
        host = str(body.get("host") or body.get("provider") or "provider")[:40]
        flows[(tool, host, "blocked" if r["verdict"] != "pass" else "sealed" if sealed else "passed")] += 1
        for k, n in (body.get("sealed") or {}).items() if isinstance(body.get("sealed"), dict) else ():
            kinds[k] += n
        c = _country(host)
        if c:
            countries[c] += 1
    if len(ai) >= 5:
        out["ai_days"] = {"sample": False, "days": days30, "rows": [ai_day.get(d, [0, 0, 0]) for d in days30]}
        out["ai_heat"] = {"sample": False, "cells": [[hr, wd, n] for (wd, hr), n in hw.items()]}
        out["ai_flows"] = {"sample": False, "rows": [[a, b, c, n] for (a, b, c), n in flows.most_common(30)]}
        out["ai_kinds"] = {"sample": not kinds, "rows": kinds.most_common(12) or [("email", 12), ("person", 9), ("phone", 4)]}
        out["destinations"] = {"sample": not countries, "rows": countries.most_common() or [("US", 1)]}
    else:
        r = _sample_rng(9)
        out["ai_days"] = {"sample": True, "days": days30, "rows": [[n, int(n * r.uniform(1.2, 2.5)), int(n * 0.03)] for n in
                                                                   (int(r.uniform(10, 60)) for _ in days30)]}
        out["ai_heat"] = {"sample": True, "cells": [[hr, wd, int(max(0, 30 * math.exp(-((hr - 14) ** 2) / 18) * (0.3 if wd >= 5 else 1) + r.uniform(0, 4)))]
                                                    for wd in range(7) for hr in range(24)]}
        out["ai_flows"] = {"sample": True, "rows": [["Claude Code", "api.anthropic.com", "sealed", 220], ["Cursor", "api.openai.com", "sealed", 140],
                                                    ["ChatGPT (browser)", "chatgpt.com", "sealed", 90], ["Cursor", "api.anthropic.com", "passed", 60],
                                                    ["Claude Code", "api.anthropic.com", "passed", 80], ["ChatGPT (browser)", "chatgpt.com", "blocked", 6]]}
        out["ai_kinds"] = {"sample": True, "rows": [["email", 120], ["person", 96], ["phone", 40], ["card", 6], ["address", 28], ["id number", 12]]}
        out["destinations"] = {"sample": True, "rows": [["US", 420], ["FR", 30], ["CA", 12]]}
    out["ai_total"] = {"requests": len(ai), "sealed": sum(v[1] for v in ai_day.values()), "blocked": sum(v[2] for v in ai_day.values())}
    out["receipt_total"] = len(rec)
    return out
