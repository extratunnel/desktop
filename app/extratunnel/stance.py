# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""How firmly ExtraTunnel acts: Observe, Protect or Enforce. One choice for the whole installation.

    observe   Look, and change nothing. Detection runs and every receipt records what WOULD have been swapped
              (a count per kind), but each request is sent exactly as the tool wrote it and nothing is refused.
    protect   (the default) Swap private values according to the protection level (protection.py). Nothing is
              refused. When something cannot be handled (a request shape nobody taught the tunnel, an error while
              sealing, a page that cannot show answers, a failed outbound check) the request still goes, in the
              most protected form there is, and the receipt or the event list says what happened.
    enforce   The strict way: swap, refuse what Guard's rules refuse, and stop a request that fails a check.

The word "mode" already means three other things in this code base (how the Switch connects tools, what Guard
does, how text is sealed), so this setting is called the stance in code and in the API. People see the three
names: Observe, Protect, Enforce.

The setting is one record: {"stance": <id>}. Guard follows it unless an admin has set Guard's own mode:
observe and protect make Guard watch (record what it would refuse, refuse nothing), enforce makes it refuse.
"""
from __future__ import annotations

import os

SETTING = "stance"
OBSERVE, PROTECT, ENFORCE = "observe", "protect", "enforce"
STANCES = (
    (OBSERVE, "Observe", "Watch only. Every request is sent exactly as it was written and nothing is refused. Receipts record "
                         "what would have been swapped."),
    (PROTECT, "Protect", "Swap private values before they leave. Nothing is refused: when something cannot be handled it is let "
                         "through and written down, so no tool stops working."),
    (ENFORCE, "Enforce", "Swap private values, refuse AI traffic that skips the tunnel, and stop a request that fails a check. "
                         "The strict setting; expect some tools and sites to be turned away."),
)
STANCE_IDS = tuple(s[0] for s in STANCES)
DEFAULT = PROTECT


def default_stance() -> str:
    """The stance used until an admin chooses one. EXTRATUNNEL_STANCE sets it for a whole installation."""
    env = (os.environ.get("EXTRATUNNEL_STANCE") or "").strip().lower()
    return env if env in STANCE_IDS else DEFAULT


def read(store) -> str:
    """The stance in force now."""
    saved = (store.get_setting(SETTING) if store else None) or {}
    value = saved.get("stance") if isinstance(saved, dict) else None
    return value if value in STANCE_IDS else default_stance()


def write(store, value) -> str:
    value = str(value or "").strip().lower()
    if value not in STANCE_IDS:
        raise ValueError("Choose one of: %s." % ", ".join(STANCE_IDS))
    store.set_setting(SETTING, {"stance": value})
    return value


def describe(store) -> dict:
    """Everything a screen needs to show the choice and offer the others."""
    now = read(store)
    return {"id": now, "name": dict((s[0], s[1]) for s in STANCES)[now], "default": DEFAULT,
            "summary": dict((s[0], s[2]) for s in STANCES)[now],
            "choices": [{"id": sid, "name": name, "summary": summary, "on": sid == now} for sid, name, summary in STANCES]}


def guard_mode(stance) -> str:
    """What Guard does under a stance when no admin has set Guard's own mode."""
    return "enforce" if stance == ENFORCE else "monitor"


def refuses(stance) -> bool:
    """May anything be turned away or stopped under this stance? Only under Enforce."""
    return stance == ENFORCE
