# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""What gets swapped before a request leaves, chosen by the owner.

Swapping everything is the safest setting and the least useful one: an AI that cannot see a web address, a
date or a project's name guesses, and people's day-to-day work breaks. So the default is the short list of
things that do real harm in the wrong hands (passwords and keys, card and bank numbers, identity numbers),
and each further kind is a choice. A person or a company moves the level up, or picks kinds one by one.

The setting is one record: {"level": <id>, "types": [...]}. `types` is only read when level is "custom".
"""
from __future__ import annotations

import os
import re

SETTING = "protection"

# kind of detail -> (what a person calls it, an example, the first level that protects it)
KINDS = (
    ("SECRET", "Passwords, keys and tokens", "sk-live-9fK2…  ·  Tiger#2291", "essentials"),
    ("CARD", "Card numbers", "4111 1111 1111 1111", "essentials"),
    ("ID", "Identity and account numbers", "passport, tax, bank account numbers", "essentials"),
    ("EMAIL", "Email addresses", "priya.raman@northwind.example", "personal"),
    ("PHONE", "Phone numbers", "415-555-0199", "personal"),
    ("NAME", "People's names", "Priya Raman", "personal"),
    ("ADDR", "Street addresses", "221B Baker Street", "personal"),
    ("IP", "Network addresses", "10.4.0.17", "personal"),
    ("AMT", "Money amounts", "$18,250.75", "business"),
    ("DATE", "Dates", "14 March 2026", "business"),
    ("URL", "Web addresses", "intranet.northwind.com/q3", "business"),
    ("TERM", "Company, customer and project names", "Northwind, Project Kestrel", "business"),
    ("CODE", "Codes, file and folder names", "INV-20418, ledger_q3.xlsx", "everything"),
    ("NUM", "Other numbers", "quantities, counts, measurements", "everything"),
)
ALL_TYPES = tuple(k[0] for k in KINDS)

LEVELS = (
    ("essentials", "Essentials", "Only what does real harm in the wrong hands: passwords and keys, card numbers, identity and "
                                 "account numbers, and only when their format or label says that is what they are. Everything "
                                 "else, code included, is sent as you wrote it, so the AI works as usual."),
    ("personal", "Personal details", "Also people's names, email addresses, phone numbers and addresses."),
    ("business", "Business details", "Also money amounts, dates, web addresses, and company, customer and project names."),
    ("everything", "Everything", "Anything that is not an ordinary word. The safest setting; the AI sees the least, so expect "
                                 "more guessing and more requests stopped."),
)
LEVEL_IDS = tuple(level[0] for level in LEVELS)
DEFAULT_LEVEL = "essentials"

# A web address is let through below the "business" level, unless it carries a login or a key inside it.
# A slot where one would go ({token}, ${KEY}, <password>, %s) is not a login or a key.
_URL_SECRET = re.compile(r"://[^/\s:@]+:([^/\s@]+)@|[?&#;](?:[\w.-]*(?:token|secret|password|passwd|pwd|signature|sig|apikey|api_key|"
                         r"access_key|auth|session|sid|key)[\w.-]*)=([^&\s#]{6,})", re.I)
_URL_SLOT = re.compile(r"[{}<>]|\$\{?[A-Za-z_(]|%[sd(]|^(?:x+|\*+|\.+)$", re.I)


def url_has_secret(text) -> bool:
    """Does this web address carry a real login or key (not a template slot for one)?"""
    for m in _URL_SECRET.finditer(text or ""):
        if not _URL_SLOT.search(m.group(1) or m.group(2) or ""):
            return True
    return False


def types_for(level) -> tuple:
    """The kinds of detail a level protects, in the order of KINDS."""
    if level not in LEVEL_IDS:
        raise ValueError("Unknown level %r. Known: %s, or custom." % (level, ", ".join(LEVEL_IDS)))
    upto = LEVEL_IDS.index(level)
    return tuple(k[0] for k in KINDS if LEVEL_IDS.index(k[3]) <= upto)


def default_level() -> str:
    """The level used until the owner chooses one. EXTRATUNNEL_PROTECTION sets it for a whole installation."""
    env = (os.environ.get("EXTRATUNNEL_PROTECTION") or "").strip().lower()
    return env if env in LEVEL_IDS else DEFAULT_LEVEL


def read(store) -> dict:
    """{"level", "types"}: what is in force now."""
    saved = (store.get_setting(SETTING) if store else None) or {}
    level = saved.get("level")
    if level == "custom":
        chosen = [t for t in ALL_TYPES if t in (saved.get("types") or [])]
        return {"level": "custom", "types": chosen}
    if level not in LEVEL_IDS:
        level = default_level()
    return {"level": level, "types": list(types_for(level))}


def write(store, level=None, types=None) -> dict:
    """Choose a level, or a set of kinds. A set that is exactly a level is saved as that level."""
    if types is not None:
        if isinstance(types, dict):
            types = [t for t, on in types.items() if on]
        unknown = [t for t in types if t not in ALL_TYPES]
        if unknown:
            raise ValueError("Unknown kind of detail: %s. Known: %s." % (", ".join(map(str, unknown)), ", ".join(ALL_TYPES)))
        chosen = [t for t in ALL_TYPES if t in types]
        match = next((lv for lv in LEVEL_IDS if list(types_for(lv)) == chosen), None)
        record = {"level": match} if match else {"level": "custom", "types": chosen}
    elif level in LEVEL_IDS:
        record = {"level": level}
    else:
        raise ValueError("Choose a level (%s) or a list of kinds." % ", ".join(LEVEL_IDS))
    store.set_setting(SETTING, record)
    return read(store)


def describe(store) -> dict:
    """Everything a screen needs to show the choice and offer the others."""
    now = read(store)
    return {"level": now["level"], "types": now["types"], "custom": now["level"] == "custom",
            "name": dict((lv[0], lv[1]) for lv in LEVELS).get(now["level"], "Your own choice"),
            "levels": [{"id": lid, "name": name, "summary": summary, "types": list(types_for(lid))} for lid, name, summary in LEVELS],
            "kinds": [{"type": t, "name": name, "example": example, "level": level, "on": t in now["types"]}
                      for t, name, example, level in KINDS]}


def keeps(types, kind, text="") -> bool:
    """Should a detail of this kind stay swapped? `types` None means everything does."""
    if types is None or kind in types:
        return True
    if kind == "URL" and "SECRET" in types and url_has_secret(text):
        return True                    # a link with a login or a key in it is a secret, whatever the level
    return False
