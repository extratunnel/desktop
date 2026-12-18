# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Teams: roles, groups, a policy per group, value-free activity and the rules lab.

Roles (stored value -> what people see):
    admin    "Owner": everything, including AI provider keys and install-wide settings.
    manager  "Manager": the people, activity and policies of the groups they manage; can invite into them.
    member   "Member": their own activity and a read-only view of the rules that apply to them.

A person is in at most one group. Whoever has no group gets the "Company default" policy, which is the
install-wide settings (stance, protection, images) plus the company's own rules and AI tool choices.

A policy:
    {"stance": "observe" | "protect" | "enforce",
     "kinds": ["SECRET", ...],                       what is swapped (protection.py kinds)
     "rules": [{"id", "match", "type": "word" | "phrase" | "regex", "action": "swap" | "block" | "allow"}],
     "tools": {"ChatGPT": "allow", "class:api": "block", ...},   catalogue entry names or classes
     "images": "allow" | "strip"}

Activity rows hold no values: who, device, tool, host, how many of each kind, the verdict, which rules matched
(by rule id) and when.
"""
from __future__ import annotations

import functools
import json
import re
import socket
import threading
import time
import uuid
from pathlib import Path

from . import protection
from . import stance as stance_mod

OWNER, MANAGER, MEMBER = "admin", "manager", "member"
ROLES = (OWNER, MANAGER, MEMBER)
ROLE_LABEL = {OWNER: "Owner", MANAGER: "Manager", MEMBER: "Member"}

CATEGORIES = (
    ("secrets", "Passwords and keys", ("SECRET",)),
    ("cards", "Card and bank numbers", ("CARD",)),
    ("ids", "Government IDs", ("ID",)),
    ("contact", "Email and phone", ("EMAIL", "PHONE")),
    ("names", "Names", ("NAME",)),
    ("places", "Addresses and IPs", ("ADDR", "IP")),
    ("money", "Money amounts", ("AMT",)),
    ("dates", "Dates", ("DATE",)),
    ("links", "Links", ("URL",)),
    ("terms", "Business terms", ("TERM",)),
    ("code", "Code and numbers", ("CODE", "NUM")),
)
RULE_TYPES = ("word", "phrase", "regex")
PATTERN_MAX = 200           # a custom pattern longer than this is refused
RULE_ACTIONS = ("swap", "block", "allow")
COMPANY = "company"
INHERIT = object()          # "use what the tunnel service has" (the install-wide setting)

SCHEMA = """
CREATE TABLE IF NOT EXISTS groups(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, managers TEXT NOT NULL DEFAULT '[]', policy TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS activity(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user_id TEXT, device TEXT NOT NULL, tool TEXT, host TEXT,
  kinds TEXT NOT NULL, verdict TEXT NOT NULL, rules TEXT NOT NULL, alert TEXT, origin TEXT NOT NULL DEFAULT 'local',
  pushed INTEGER NOT NULL DEFAULT 0, receipt TEXT, reason TEXT);
CREATE INDEX IF NOT EXISTS activity_user ON activity(user_id, id);
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, user_id TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, created INTEGER NOT NULL,
  last_seen INTEGER, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS enroll_codes(
  code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_by TEXT NOT NULL, created INTEGER NOT NULL, used_by TEXT);
"""

_gen = [0]
_gen_lock = threading.Lock()


def changed():
    """A policy, a group or a membership changed: resolved policies are worked out again."""
    with _gen_lock:
        _gen[0] += 1


def setup(store):
    """Create the tables (and the columns older databases lack). Safe to call more than once."""
    store._db.executescript(SCHEMA)
    for table, col, decl in (("users", "group_id", "TEXT"), ("invites", "group_id", "TEXT"),
                             ("activity", "receipt", "TEXT"), ("activity", "reason", "TEXT")):
        cols = {r["name"] for r in store.all("PRAGMA table_info(%s)" % table)}
        if col not in cols:
            store.run("ALTER TABLE %s ADD COLUMN %s %s" % (table, col, decl))


def role_label(role):
    return ROLE_LABEL.get(role, "Member")


def local_device():
    try:
        return socket.gethostname()[:60] or "This computer"
    except OSError:
        return "This computer"


# ------------------------------------------------------------------ groups and scope
def groups(store):
    out = []
    for g in store.all("SELECT * FROM groups ORDER BY created"):
        g["managers"] = json.loads(g["managers"] or "[]")
        g["policy"] = json.loads(g["policy"])
        out.append(g)
    return out


def group(store, gid):
    g = store.one("SELECT * FROM groups WHERE id=?", (gid,))
    if g:
        g["managers"] = json.loads(g["managers"] or "[]")
        g["policy"] = json.loads(g["policy"])
    return g


def lead_group(store, uid, role, gid):
    """Someone who joins as a manager of a group (invite, company sign-in) manages that group from then on."""
    if role != MANAGER or not gid:
        return
    g = group(store, gid)
    if g and uid not in g["managers"]:
        store.run("UPDATE groups SET managers=? WHERE id=?", (json.dumps(g["managers"] + [uid]), gid))
        changed()


def managed_groups(store, user):
    if user["role"] == OWNER:
        return [g["id"] for g in groups(store)]
    if user["role"] != MANAGER:
        return []
    return [g["id"] for g in groups(store) if user["id"] in g["managers"]]


def visible_users(store, user):
    """The ids of the people whose activity this person may see. None means everyone."""
    if user["role"] == OWNER:
        return None
    ids = {user["id"]}
    if user["role"] == MANAGER:
        gids = managed_groups(store, user)
        if gids:
            marks = ",".join("?" * len(gids))
            ids |= {r["id"] for r in store.all("SELECT id FROM users WHERE group_id IN (%s)" % marks, tuple(gids))}
    return ids


def may_manage_group(store, user, gid):
    return user["role"] == OWNER or (user["role"] == MANAGER and gid in managed_groups(store, user))


def may_manage_user(store, user, target_id):
    if user["role"] == OWNER:
        return True
    if user["role"] != MANAGER:
        return False
    row = store.one("SELECT group_id FROM users WHERE id=?", (target_id,))
    return bool(row and row["group_id"] and row["group_id"] in managed_groups(store, user))


# ------------------------------------------------------------------ policies
def default_policy():
    return {"stance": stance_mod.DEFAULT, "kinds": list(protection.types_for(protection.DEFAULT_LEVEL)), "rules": [],
            "tools": {}, "images": "allow"}


def company_policy(store, images=None):
    extra = store.get_setting("company_policy") or {}
    if images is None:
        images = ({**{"images": "allow"}, **(store.get_setting("policy") or {})}).get("images", "allow")
    return {"stance": stance_mod.read(store), "kinds": protection.read(store)["types"], "rules": extra.get("rules") or [],
            "tools": extra.get("tools") or {}, "images": "strip" if images == "block" else "allow"}


def clean_policy(raw, base=None):
    """Check a policy sent by a screen. Unknown fields are dropped; a bad value raises ValueError."""
    raw = raw if isinstance(raw, dict) else {}
    out = dict(base or default_policy())
    if "stance" in raw:
        if raw["stance"] not in stance_mod.STANCE_IDS:
            raise ValueError("Choose Observe, Protect or Enforce.")
        out["stance"] = raw["stance"]
    if "kinds" in raw:
        kinds = raw["kinds"]
        if isinstance(kinds, dict):
            kinds = [k for k, on in kinds.items() if on]
        if not isinstance(kinds, list) or any(k not in protection.ALL_TYPES for k in kinds):
            raise ValueError("Unknown kind of detail.")
        out["kinds"] = [k for k in protection.ALL_TYPES if k in kinds]
    if "categories" in raw and isinstance(raw["categories"], dict):
        kinds = set(out["kinds"])
        for cid, _name, types in CATEGORIES:
            if cid in raw["categories"]:
                (kinds.update if raw["categories"][cid] else kinds.difference_update)(types)
        out["kinds"] = [k for k in protection.ALL_TYPES if k in kinds]
    if "rules" in raw:
        if not isinstance(raw["rules"], list) or len(raw["rules"]) > 200:
            raise ValueError("Rules must be a list of at most 200.")
        rules = []
        for r in raw["rules"]:
            if not isinstance(r, dict):
                raise ValueError("Each rule needs a match and an action.")
            match = str(r.get("match") or "").strip()
            typ = r.get("type") or "word"
            action = r.get("action") or "swap"
            if not match or len(match) > 200:
                raise ValueError("Each rule needs a match of up to 200 characters.")
            if typ not in RULE_TYPES or action not in RULE_ACTIONS:
                raise ValueError("A rule is a word, a phrase or a pattern, and its action is swap, block or allow.")
            if typ == "regex":
                why = pattern_problem(match)
                if why:
                    raise ValueError(why)
            rid = re.sub(r"[^a-z0-9]", "", str(r.get("id") or ""))[:12] or uuid.uuid4().hex[:8]
            rules.append({"id": rid, "match": match, "type": typ, "action": action})
        out["rules"] = rules
    if "tools" in raw:
        if not isinstance(raw["tools"], dict):
            raise ValueError("AI tools must be a map of name to allow or block.")
        out["tools"] = {str(k)[:80]: v for k, v in list(raw["tools"].items())[:400] if v in ("allow", "block")}
    if "images" in raw:
        if raw["images"] not in ("allow", "strip"):
            raise ValueError("Images are allowed or stripped.")
        out["images"] = raw["images"]
    return out


def write_company(store, pol):
    stance_mod.write(store, pol["stance"])
    protection.write(store, types=pol["kinds"])
    saved = {**(store.get_setting("policy") or {}), "images": "block" if pol["images"] == "strip" else "allow"}
    store.set_setting("policy", saved)
    store.set_setting("company_policy", {"rules": pol["rules"], "tools": pol["tools"]})
    changed()


def summary(pol):
    """What a policy does, for people and screens."""
    kinds = set(pol.get("kinds") or [])
    return {"stance": pol.get("stance"),
            "stance_name": dict((s[0], s[1]) for s in stance_mod.STANCES).get(pol.get("stance"), ""),
            "categories": [{"id": cid, "name": name, "on": all(t in kinds for t in types), "types": list(types)}
                           for cid, name, types in CATEGORIES],
            "rules": pol.get("rules") or [], "tools": pol.get("tools") or {}, "images": pol.get("images", "allow")}


try:                                    # the parser Python's own re module uses (3.11+), else its older name
    from re import _parser as _sre_parse, _constants as _sre_c
except ImportError:                     # pragma: no cover
    import sre_parse as _sre_parse, sre_constants as _sre_c

_REPEATS = {_sre_c.MAX_REPEAT, _sre_c.MIN_REPEAT} | ({_sre_c.POSSESSIVE_REPEAT} if hasattr(_sre_c, "POSSESSIVE_REPEAT") else set())


def _risky(items, inside_repeat=False):
    """Does this parsed pattern have a shape that can take exponential time (nested repeats, a repeated choice,
    a back-reference)? The safe subset: anything else, which Python's matcher runs in reasonable time."""
    for op, av in items:
        if op in _REPEATS:
            lo, hi, sub = av
            if inside_repeat and hi != 1:
                return True
            if _risky(sub, inside_repeat or hi != 1):
                return True
        elif op is _sre_c.SUBPATTERN:
            if _risky(av[-1], inside_repeat):
                return True
        elif op is _sre_c.BRANCH:
            if inside_repeat:
                return True
            if any(_risky(b, inside_repeat) for b in av[1]):
                return True
        elif op in (_sre_c.ASSERT, _sre_c.ASSERT_NOT):
            if _risky(av[1], inside_repeat):
                return True
        elif op in (_sre_c.GROUPREF, getattr(_sre_c, "GROUPREF_EXISTS", None)):
            return True
    return False


def pattern_problem(match):
    """None if a custom pattern may be used, else why not, in plain words. Patterns are limited to PATTERN_MAX
    characters and to a safe subset: no repeat inside a repeat such as (a+)+, no repeated choice such as (a|b)*,
    no back-reference. Those are the shapes that can make a pattern take minutes on one line of text."""
    if len(match) > PATTERN_MAX:
        return "A pattern can be at most %d characters." % PATTERN_MAX
    try:
        re.compile(match)
        parsed = _sre_parse.parse(match)
    except (re.error, RecursionError, OverflowError) as exc:
        return "That pattern does not work: %s" % exc
    if _risky(list(parsed)):
        return ("That pattern could take too long on some text (a repeat inside a repeat, a repeated choice, or a "
                "back-reference). Write it without nesting, for example [a-z]+ instead of ([a-z]+)+.")
    return None


class Rule:
    def __init__(self, spec):
        self.id, self.action, self.type, self.match = spec["id"], spec["action"], spec["type"], spec["match"]
        if self.type == "regex":
            if pattern_problem(self.match):        # one saved before these limits: not used
                raise re.error("unsafe pattern")
            self.regex = re.compile(self.match)
        elif self.type == "word":
            self.regex = re.compile(r"(?<!\w)" + re.escape(self.match) + r"(?!\w)", re.I)
        else:
            self.regex = re.compile(re.escape(self.match), re.I)


class Resolved:
    """A policy ready to use on a request."""

    def __init__(self, pol, source, name, inherit=False):
        self.raw, self.source, self.name = pol, source, name
        self.stance = None if inherit else pol["stance"]
        if inherit:
            self.protect = INHERIT
        else:
            kinds = frozenset(pol.get("kinds") or [])
            self.protect = None if kinds >= frozenset(protection.ALL_TYPES) else kinds
        self.level = "custom" if not inherit else None
        self.rules = []
        for spec in pol.get("rules") or []:
            try:
                self.rules.append(Rule(spec))
            except (re.error, KeyError):
                pass
        self.tools = dict(pol.get("tools") or {})
        self.images = pol.get("images", "allow")

    def concrete_stance(self, store):
        return self.stance or stance_mod.read(store)

    def tool(self, name, klass):
        """'allow', 'block' or None for a catalogue entry (by its product, then its own name) or its class."""
        product = product_of(name)
        return ((self.tools.get(product) if product != name else None) or self.tools.get(name or "")
                or self.tools.get("class:%s" % klass if klass else ""))


@functools.lru_cache(maxsize=1)
def _products():
    try:
        data = json.loads((Path(__file__).parent / "guard" / "hosts.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {e["name"]: e["product"] for e in data.get("entries", []) if e.get("name") and e.get("product")}


def product_of(name):
    """The product a catalogue entry belongs to (hosts.json 'product'), else the entry's own name."""
    return _products().get(name or "", name or "")


class Resolver:
    """user -> group -> company default. Answers are remembered until something changes."""

    def __init__(self, store):
        self.store = store
        self._cache = {}

    def __call__(self, user_id):
        key = (_gen[0], user_id)
        hit = self._cache.get(key)
        if hit is not None and hit[0] > time.time() - 30:
            return hit[1]
        res = self._resolve(user_id)
        if len(self._cache) > 2000:
            self._cache.clear()
        self._cache[key] = (time.time(), res)
        return res

    def _resolve(self, user_id):
        joined = self.store.get_setting("fleet") or {}
        if joined.get("policy"):                        # this laptop follows a company console
            pol = joined["policy"]
            return Resolved(clean_policy(pol, default_policy()), "console", joined.get("policy_name") or "Company console")
        if user_id:
            row = self.store.one("SELECT group_id FROM users WHERE id=?", (user_id,))
            if row and row.get("group_id"):
                g = group(self.store, row["group_id"])
                if g:
                    return Resolved(g["policy"], "group:" + g["id"], g["name"])
        return Resolved(company_policy(self.store), COMPANY, "Company default", inherit=True)

    def for_group(self, gid):
        if gid in (None, "", COMPANY):
            return Resolved(company_policy(self.store), COMPANY, "Company default")
        g = group(self.store, gid)
        return Resolved(g["policy"], "group:" + g["id"], g["name"]) if g else None


# ------------------------------------------------------------------ custom rules on a sealed text
def apply_rules(vault, sealed, rules, open_, close, handle_re, sealed_cls):
    """Run custom rules on a text the tunnel already sealed. Returns (sealed, hits).

    allow: a swapped value the rule matches is put back as written.
    swap / block: what the rule matches in the text left as written is swapped too.
    hits: [(rule id, action)], one per match, no values."""
    if not rules:
        return sealed, []
    hits = []
    allow = [r for r in rules if r.action == "allow"]
    take = [r for r in rules if r.action in ("swap", "block")]
    restored = set()

    def put_back(m):
        entry = vault.get(m.group(1))
        if entry is None:
            return m.group(0)
        for r in allow:
            if r.regex.search(entry.text):
                hits.append((r.id, "allow"))
                restored.add(m.group(1))
                return entry.text
        for r in take:
            if r.action == "block" and r.regex.search(entry.text):
                hits.append((r.id, "block"))
        return m.group(0)
    text = handle_re.sub(put_back, sealed.text)
    items = [(h, o) for h, o in sealed.items if h not in restored]
    if take:
        pieces, last = [], 0
        for m in handle_re.finditer(text):
            pieces.append((text[last:m.start()], True))
            pieces.append((m.group(0), False))
            last = m.end()
        pieces.append((text[last:], True))
        out = []
        for chunk, plain in pieces:
            if plain and chunk:
                for r in take:
                    def swap(m, r=r):
                        if any(a.regex.fullmatch(m.group(0)) or a.regex.search(m.group(0)) for a in allow):
                            hits.append((r.id, "allow"))
                            return m.group(0)
                        hits.append((r.id, r.action))
                        handle = vault.put("TERM", m.group(0))
                        items.append((handle, m.group(0)))
                        return open_ + handle + close
                    chunk = _sub_outside(r.regex, swap, chunk, handle_re)
            out.append(chunk)
        text = "".join(out)
    return sealed_cls(text, items, sealed.mode, sealed.violations, sealed.exact), hits


def _sub_outside(regex, fn, text, handle_re):
    """regex.sub, leaving handles made by an earlier rule alone."""
    parts, last = [], 0
    for m in handle_re.finditer(text):
        parts.append(regex.sub(fn, text[last:m.start()]))
        parts.append(m.group(0))
        last = m.end()
    parts.append(regex.sub(fn, text[last:]))
    return "".join(parts)


# ------------------------------------------------------------------ activity (value-free)
EVENT_KEYS = ("ts", "user", "device", "tool", "host", "kinds", "verdict", "rules", "alert")
_SAFE = re.compile(r"^[\w .:/@()+,'-]{0,120}$")


def _safe(s, n=120):
    s = str(s or "")[:n]
    return s if _SAFE.match(s) else re.sub(r"[^\w .:/@()+,'-]", "", s)


def clean_event(e):
    """Keep only value-free fields: names of tools and hosts, counts per kind, the verdict and rule ids."""
    kinds = {}
    for k, v in (e.get("kinds") or {}).items() if isinstance(e.get("kinds"), dict) else []:
        if k in protection.ALL_TYPES or k == "RULE":
            try:
                kinds[k] = max(0, min(int(v), 100000))
            except (TypeError, ValueError):
                pass
    rules = {}
    for k, v in (e.get("rules") or {}).items() if isinstance(e.get("rules"), dict) else []:
        if re.fullmatch(r"[a-z0-9]{1,12}", str(k)):
            try:
                rules[str(k)] = max(0, min(int(v), 100000))
            except (TypeError, ValueError):
                pass
    verdict = e.get("verdict") if e.get("verdict") in ("pass", "blocked", "refused", "let through", "observed",
                                                       "alert", "tool blocked") else "pass"
    alert = e.get("alert") if e.get("alert") in ("rule", "block", "tool") else None
    try:
        ts = int(e.get("ts") or time.time())
    except (TypeError, ValueError):
        ts = int(time.time())
    return {"ts": ts, "tool": _safe(e.get("tool"), 80), "host": re.sub(r"[^A-Za-z0-9.:\[\]-]", "", str(e.get("host") or ""))[:120], "kinds": kinds,
            "verdict": verdict, "rules": rules, "alert": alert}


def record(store, user_id, device, e, origin="local"):
    # This device's own events also keep their receipt id and the device's own words for why a request was let
    # through or turned away (fixed wording, never typed text). Pushed events cannot carry either.
    receipt = e.get("receipt") if origin == "local" and re.fullmatch(r"r_[A-Za-z0-9_-]{1,64}", str(e.get("receipt") or "")) else None
    reason = _safe(e.get("reason"), 200) if origin == "local" and e.get("reason") else None
    e = clean_event(e)
    store.run("INSERT INTO activity(ts,user_id,device,tool,host,kinds,verdict,rules,alert,origin,receipt,reason) "
              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
              (e["ts"], user_id, _safe(device, 60) or "device", e["tool"], e["host"], json.dumps(e["kinds"]), e["verdict"],
               json.dumps(e["rules"]), e["alert"], origin, receipt, reason))
    hook = getattr(store, "on_record", None)          # outbound events (destinations.py)
    if hook is not None:
        try:
            hook(user_id, device, e, origin)
        except Exception:
            pass


def _rows(store, sql, args):
    out = []
    for r in store.all(sql, args):
        r["kinds"] = json.loads(r["kinds"])
        r["rules"] = json.loads(r["rules"])
        r.pop("pushed", None)
        out.append(r)
    return out


def activity(store, viewer, after=0, limit=200, alerts=False, since=0):
    ids = visible_users(store, viewer)
    where, args = ["a.id > ?"], [after]
    if since:
        where.append("a.ts >= ?")
        args.append(int(since))
    if ids is not None:
        where.append("a.user_id IN (%s)" % ",".join("?" * len(ids)))
        args += sorted(ids)
    if alerts:
        where.append("a.alert IS NOT NULL")
    sql = ("SELECT a.*, u.email AS email, u.name AS name FROM activity a LEFT JOIN users u ON u.id=a.user_id WHERE %s "
           "ORDER BY a.id DESC LIMIT ?" % " AND ".join(where))
    return list(reversed(_rows(store, sql, tuple(args) + (min(max(limit, 1), 1000),))))


def today_totals(store, viewer):
    start = int(time.mktime(time.localtime()[:3] + (0, 0, 0, 0, 0, -1)))
    rows = [r for r in activity(store, viewer, 0, 1000) if r["ts"] >= start]
    per = {}
    for r in rows:
        p = per.setdefault(r["user_id"] or "", {"user_id": r["user_id"], "name": r.get("name"), "email": r.get("email"),
                                                "requests": 0, "swapped": 0, "alerts": 0, "devices": set()})
        p["requests"] += 1
        p["swapped"] += sum(r["kinds"].values())
        p["alerts"] += 1 if r["alert"] else 0
        p["devices"].add(r["device"])
    for p in per.values():
        p["devices"] = sorted(p["devices"])
    return list(per.values())


def unpushed(store, limit=200):
    return _rows(store, "SELECT * FROM activity WHERE origin='local' AND pushed=0 ORDER BY id LIMIT ?", (limit,))


def mark_pushed(store, ids):
    if ids:
        store.run("UPDATE activity SET pushed=1 WHERE id IN (%s)" % ",".join("?" * len(ids)), tuple(ids))


# ------------------------------------------------------------------ AI tools allowed (Guard and the interceptor)
def device_owner(store):
    """The person this computer's intercepted traffic belongs to: who connected it, else the first owner."""
    value = (store.get_setting("switch") or {}).get("by")
    if not value:
        row = store.one("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY created LIMIT 1")
        value = row["id"] if row else None
    return value


_tool_noted = {}


def tool_decision(ctx, decision):
    """Apply the owner's policy on AI tools to a Guard decision. An explicit block holds under Protect and Enforce;
    under Observe it is only recorded. An explicit allow lets the tool through."""
    resolver = getattr(ctx, "resolver", None)
    if resolver is None or not getattr(decision, "klass", None):
        return decision
    import dataclasses
    try:
        uid = device_owner(ctx.store)
        res = resolver(uid)
    except Exception:
        return decision
    choice = res.tool(decision.name, decision.klass)
    if choice == "allow" and decision.action in ("block", "monitor"):
        return dataclasses.replace(decision, action="allow", reason="")
    if choice == "block":
        stance = res.stance or getattr(ctx.svc, "stance", None) or stance_mod.read(ctx.store)
        action = "monitor" if stance == stance_mod.OBSERVE else "block"
        key = (decision.host, action)
        if time.time() - _tool_noted.get(key, 0) > 60:
            _tool_noted[key] = time.time()
            try:
                record(ctx.store, uid, local_device(), {"tool": decision.name, "host": decision.host,
                                                        "verdict": "tool blocked" if action == "block" else "observed",
                                                        "alert": "tool"})
            except Exception:
                pass
        return dataclasses.replace(decision, action=action, reason="Your company's rules do not allow this AI tool.")
    return decision
