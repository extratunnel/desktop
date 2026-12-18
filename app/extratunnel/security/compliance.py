# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Readiness of this computer against each privacy law's security expectations (compliance_map.json, which mirrors
the Android app's LawControls.kt). This is not legal compliance and is never called that: a computer cannot make an
organisation compliant. Each control is met when every desktop check standing in for it passes."""
from __future__ import annotations

import json
from pathlib import Path

MAP = Path(__file__).resolve().parent / "compliance_map.json"
_map = None


def load():
    global _map
    if _map is None:
        _map = json.loads(MAP.read_text(encoding="utf-8"))
    return _map


def evaluate(checks):
    """checks: the latest list from the engine. Returns {"about", "laws": [...]} with a readiness 0..100 and a mark
    (tick, partial, cross) per law, and per control the checks behind it with their state."""
    m = load()
    by_id = {c["id"]: c for c in checks}
    eq = m["desktop_equivalents"]
    laws = []
    for law in m["laws"]:
        controls, met_w, all_w = [], 0.0, 0.0
        for ctl in law["controls"]:
            ids = []
            for aid in ctl["checks"]:
                for did in eq.get(aid, []):
                    if did in by_id and by_id[did]["state"] != "na" and did not in ids:
                        ids.append(did)
            rows = [{"id": i, "title": by_id[i]["title"], "state": by_id[i]["state"], "value": by_id[i]["value"],
                     "why": by_id[i]["why"], "fix": by_id[i]["fix"]} for i in ids]
            known = [r for r in rows if r["state"] != "unknown"]
            if not rows:
                state = "na"
            elif all(r["state"] == "pass" for r in rows):
                state = "pass"
            elif any(r["state"] == "pass" for r in rows) or all(r["state"] in ("warn", "unknown") for r in rows):
                state = "partial"
            else:
                state = "fail"
            if not known and rows:
                state = "unknown"
            if state != "na":
                all_w += 1
                met_w += 1 if state == "pass" else 0.5 if state == "partial" else 0
            controls.append({"title": ctl["title"], "citation": ctl["citation"], "state": state, "checks": rows,
                             "android": ctl["checks"]})
        ready = round(100 * met_w / all_w) if all_w else 0
        mark = "tick" if ready >= 85 else "partial" if ready >= 50 else "cross"
        laws.append({k: law[k] for k in ("id", "name", "short", "jurisdiction", "flag", "lat", "lon", "global")} |
                    {"readiness": ready, "mark": mark, "controls": controls,
                     "met": sum(1 for c in controls if c["state"] == "pass"), "total": sum(1 for c in controls if c["state"] != "na")})
    return {"about": m["about"], "source": m["source"], "laws": laws}
