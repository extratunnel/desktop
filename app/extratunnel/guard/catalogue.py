# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The host catalogue: which internet names are AI, and what Guard does with each.

The built-in list is hosts.json. An admin's changes live in the settings table under
the key ``guard_hosts`` and are merged on top:

    {"v": 2,
     "mode": "follow",                                    follow | off | monitor | enforce
     "classes": {"web": "block"},                         allow | block | require-extension, only the ones chosen
     "hosts": {"intranet-llm.example.com": "api",          add or re-class a pattern
               "*.deepl.com": "ignore"},                   or take one out of the catalogue
     "advertise": "10.0.0.5:8788"}                         proxy address written into the PAC (optional)

What Guard does when nothing is chosen follows the installation's stance (stance.py):

    stance Observe or Protect   mode "monitor": record what would be refused, refuse nothing; chat sites allowed
    stance Enforce              mode "enforce": refuse; chat sites open only while the browser extension checks in

An admin who sets ``mode`` to off, monitor or enforce, or sets a class, has made a choice of their own, and it
holds whatever the stance. Settings saved by an earlier version wrote the old defaults out in full, where they
cannot be told from a choice; in such a record "enforce" and the old class defaults are read as "not chosen".

Decisions are made on the host name only. Nothing here ever sees a path, a query or a body.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .. import stance as stance_mod

SETTING = "guard_hosts"
CLASSES = ("web", "api", "block")
CLASS_MODES = ("allow", "block", "require-extension")
MODES = ("off", "monitor", "enforce")
FOLLOW = "follow"                 # the saved mode when no admin has chosen one: do what the stance says
IGNORE = "ignore"
DEFAULT_MODE = FOLLOW
STRICT_CLASS_MODES = {"web": "require-extension", "api": "block", "block": "block"}     # while Guard refuses
WATCH_CLASS_MODES = {"web": "allow", "api": "block", "block": "block"}                  # while Guard only watches
DEFAULT_CLASS_MODES = STRICT_CLASS_MODES      # a Catalogue made by hand, with nothing said, is the strict one
HEARTBEAT_FRESH = 90  # seconds an extension heartbeat counts as "the extension is on"
MAX_OVERRIDES = 2000

_LABEL = r"[a-z0-9*_]([a-z0-9*_-]*[a-z0-9*_])?"
_PATTERN = re.compile(r"^(?=.{3,253}$)%s(\.%s)+$" % (_LABEL, _LABEL))
_ADVERTISE = re.compile(r"^(\[[0-9a-f:]+\]|[a-z0-9]([a-z0-9.-]*[a-z0-9])?):([0-9]{1,5})$")

REASONS = {
    "api": "AI provider APIs are reached through the ExtraTunnel gateway. Point this app at the gateway address instead.",
    "web": "This AI site opens only while the ExtraTunnel browser extension is on. Turn it on and reload.",
    "block": "This AI service is not covered by ExtraTunnel yet, so it is blocked. Use the ExtraTunnel chat or a covered site.",
}


def normalise(host) -> str:
    """Lower-case, no trailing dot, no IPv6 brackets, punycode for non-ASCII names."""
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host and not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return host


def valid_pattern(pattern) -> bool:
    """An exact host, '*.suffix', or a name with '*' inside a label. The last two labels must be literal."""
    if not isinstance(pattern, str) or not _PATTERN.match(pattern) or pattern.count("*") > 3:
        return False
    labels = pattern.split(".")
    return "*" not in labels[-1] and "*" not in labels[-2]


@dataclass(frozen=True)
class Rule:
    pattern: str
    klass: str | None      # None means "ignore": treat matching hosts as not catalogued
    name: str = ""
    origin: str = "builtin"  # builtin | override

    @property
    def literal(self) -> int:
        return len(self.pattern) - self.pattern.count("*")


@dataclass(frozen=True)
class Decision:
    host: str
    klass: str | None      # None: not a catalogued host
    action: str            # pass | allow | block | monitor
    reason: str = ""
    pattern: str = ""
    name: str = ""

    @property
    def blocked(self) -> bool:
        return self.action == "block"


def glob_regex(pattern) -> str:
    """Regex source for a pattern that is not a plain '*.suffix'. Valid in Python and in JavaScript."""
    head, rest = ("", pattern)
    if pattern.startswith("*."):
        head, rest = r"(?:[a-z0-9_-]+\.)+", pattern[2:]
    return "^" + head + r"[a-z0-9_-]+".join(re.escape(p).replace(r"\-", "-") for p in rest.split("*")) + "$"


class Catalogue:
    def __init__(self, rules, mode="enforce", class_modes=None, advertise=None, builtin=None, overrides=None,
                 mode_setting=None, class_overrides=None):
        """`mode` and `class_modes` are what is in force. `mode_setting` is what was saved ("follow" when the
        stance decides) and `class_overrides` the classes an admin chose."""
        self.mode = mode if mode in MODES else "enforce"
        self.class_modes = {**DEFAULT_CLASS_MODES, **(class_modes or {})}
        self.mode_setting = mode_setting or self.mode
        self.class_overrides = dict(class_overrides if class_overrides is not None else (class_modes or {}))
        self.advertise = advertise
        self.builtin = builtin or {}
        self.overrides = dict(overrides or {})
        self.exact, self.suffix, self.globs = {}, {}, []
        for rule in rules:
            p = rule.pattern
            if "*" not in p:
                self.exact[p] = rule
            elif p.startswith("*.") and "*" not in p[2:]:
                self.suffix[p[1:]] = rule          # ".example.com"
            else:
                self.globs.append((re.compile(glob_regex(p)), rule))
        self.globs.sort(key=lambda g: -g[1].literal)

    @property
    def rules(self):
        return list(self.exact.values()) + list(self.suffix.values()) + [g[1] for g in self.globs]

    def rule_for(self, host) -> Rule | None:
        """The most specific rule that covers this host (an 'ignore' rule included), or None."""
        host = normalise(host)
        if host in self.exact:
            return self.exact[host]
        best = None
        labels = host.split(".")
        for i in range(1, len(labels)):
            hit = self.suffix.get("." + ".".join(labels[i:]))
            if hit:
                best = hit
                break
        for regex, rule in self.globs:
            if (best is None or rule.literal > best.literal) and regex.match(host):
                best = rule
                break
        return best

    def match(self, host) -> Rule | None:
        rule = self.rule_for(host)
        return rule if rule and rule.klass else None

    def decide(self, host, extension_fresh=False) -> Decision:
        host = normalise(host)
        if self.mode == "off":
            return Decision(host, None, "pass")
        rule = self.match(host)
        if not rule:
            return Decision(host, None, "pass")
        how = self.class_modes.get(rule.klass, "block")
        stop = how == "block" or (how == "require-extension" and not extension_fresh)
        if not stop:
            return Decision(host, rule.klass, "allow", "", rule.pattern, rule.name)
        action = "block" if self.mode == "enforce" else "monitor"
        return Decision(host, rule.klass, action, REASONS[rule.klass], rule.pattern, rule.name)

    def counts(self):
        out = {k: 0 for k in CLASSES}
        for rule in self.rules:
            if rule.klass:
                out[rule.klass] += 1
        return out


# ---------------------------------------------------------------------------- loading
@lru_cache(maxsize=1)
def builtin() -> dict:
    with open(Path(__file__).with_name("hosts.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    for entry in data["entries"]:
        if entry["class"] not in CLASSES:
            raise ValueError("hosts.json: unknown class in %r" % entry["name"])
        for host in entry["hosts"]:
            if not valid_pattern(host):
                raise ValueError("hosts.json: bad host pattern %r" % host)
    return data


def clean(raw):
    """Validate an admin's settings. Returns (settings, problems); bad parts are dropped and reported."""
    raw = raw if isinstance(raw, dict) else {}
    problems = []
    old = raw.get("v") != 2             # saved before choices were kept apart from defaults (see the top of this file)
    cfg = {"v": 2, "mode": FOLLOW, "classes": {}, "hosts": {}, "advertise": None}
    if "mode" in raw:
        if raw["mode"] in MODES or raw["mode"] == FOLLOW:
            cfg["mode"] = FOLLOW if (old and raw["mode"] == "enforce") else raw["mode"]
        else:
            problems.append("mode must be one of: %s, or %s." % (", ".join(MODES), FOLLOW))
    classes = raw.get("classes") or {}
    if not isinstance(classes, dict):
        problems.append("classes must be an object such as {\"web\": \"require-extension\"}.")
        classes = {}
    for klass, how in classes.items():
        if klass in CLASSES and how in CLASS_MODES:
            if not (old and STRICT_CLASS_MODES.get(klass) == how):
                cfg["classes"][klass] = how
        elif klass in CLASSES and how in (None, FOLLOW, "default"):
            continue                    # back to whatever the stance gives
        else:
            problems.append("classes: %r cannot be set to %r." % (klass, how))
    hosts = raw.get("hosts") or {}
    if not isinstance(hosts, dict):
        problems.append("hosts must be an object such as {\"llm.example.com\": \"api\"}.")
        hosts = {}
    if len(hosts) > MAX_OVERRIDES:
        problems.append("At most %d host overrides are kept." % MAX_OVERRIDES)
    for pattern, klass in list(hosts.items())[:MAX_OVERRIDES]:
        p = normalise(pattern) if isinstance(pattern, str) else ""
        if not valid_pattern(p):
            problems.append("%r is not a host name or a wildcard such as *.example.com." % (pattern,))
        elif klass not in CLASSES and klass != IGNORE:
            problems.append("%s: class must be web, api, block or ignore." % p)
        else:
            cfg["hosts"][p] = klass
    adv = raw.get("advertise")
    if adv:
        m = _ADVERTISE.match(adv.strip().lower()) if isinstance(adv, str) else None
        if m and 0 < int(m.group(3)) < 65536:
            cfg["advertise"] = adv.strip().lower()
        else:
            problems.append("advertise must look like 10.0.0.5:8788.")
    return cfg, problems


def in_force(cfg, stance=None):
    """(mode, class modes) that apply: the admin's own choices where there are any, else what the stance gives."""
    stance = stance if stance in stance_mod.STANCE_IDS else stance_mod.default_stance()
    mode = cfg["mode"] if cfg.get("mode") in MODES else stance_mod.guard_mode(stance)
    base = STRICT_CLASS_MODES if mode == "enforce" else WATCH_CLASS_MODES
    return mode, {**base, **(cfg.get("classes") or {})}


def build(raw=None, stance=None) -> Catalogue:
    """The catalogue for these saved settings under this stance (default: the installation's starting stance)."""
    data = builtin()
    cfg, _ = clean(raw)
    mode, class_modes = in_force(cfg, stance)
    rules = {}
    for entry in data["entries"]:
        for host in entry["hosts"]:
            rules[host] = Rule(host, entry["class"], entry["name"])
    for pattern, klass in cfg["hosts"].items():
        base = rules.get(pattern)
        rules[pattern] = Rule(pattern, None if klass == IGNORE else klass, base.name if base else "", "override")
    return Catalogue(rules.values(), mode, class_modes, cfg["advertise"], data, cfg["hosts"],
                     mode_setting=cfg["mode"], class_overrides=cfg["classes"])


_cached = {"raw": None, "cat": None}


def current(store) -> Catalogue:
    """The catalogue with the admin's current settings and the stance in force. Rebuilt only when one of the
    two changes, so a change made in the app or with the command line takes effect on the next connection."""
    row = store.one("SELECT value FROM settings WHERE key=?", (SETTING,))
    raw = row["value"] if row else ""
    stance = stance_mod.read(store)
    key = (raw, stance)
    if _cached["cat"] is None or _cached["raw"] != key:
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError:
            parsed = {}
        _cached["raw"], _cached["cat"] = key, build(parsed, stance)
    return _cached["cat"]


def settings(store) -> dict:
    return clean(store.get_setting(SETTING) or {})[0]


def save(store, cfg) -> dict:
    """Save settings chosen now: whatever they name is a choice, also where it equals an old default."""
    cfg, problems = clean({**cfg, "v": 2} if isinstance(cfg, dict) else cfg)
    if problems:
        raise ValueError(" ".join(problems))
    store.set_setting(SETTING, cfg)
    return cfg
