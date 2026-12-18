# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The tunnel service: seal on the way out, unseal on the way back, prove it.

Everything else (the chat app, the API gateway, the browser extension, the MCP
server) is a thin surface over this module.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal

from .engine import sealer as _sealer_mod
from .engine.certify import violations
from .engine.detect import exact as _exact
from .engine.lexicon import get_lexicon
from .engine.sealer import CLOSE, HANDLE_RE, HANDLE_TYPES, OPEN, Entry, Policy, Sealer, Vault
from .engine.unsealer import StreamUnsealer, UnsealReport, leftover_handles, unseal
from . import protection as _protection
from . import team as _team
from . import shield

_NAMEISH = ("NAME", "TERM", "EMAIL", "URL")


def _phone():
    """The paired phone this request came from (phones.py), or None for this computer."""
    from . import phones
    return phones.current_device()


def _tally(event):
    if event.get("device"):
        from . import phones
        phones.tally(event)


class Blocked(Exception):
    """The independent check found something that may not leave. Nothing was sent."""

    def __init__(self, count, receipt=None, rule=False):
        super().__init__("blocked before sending: %d item(s) failed the outbound check" % count)
        self.count, self.receipt, self.rule = count, receipt, rule

    @classmethod
    def keyed(cls, why):
        """Stopped by the ExtraTunnel Dongle (unplugged, locked, kill switch). Nothing was signed, so there is no receipt."""
        exc = cls(0, {"body": {"id": "", "n": 0}})
        exc._why = why
        return exc

    @property
    def why(self):
        """One plain sentence for the person: a company block rule, or the independent check."""
        if getattr(self, "_why", None):
            return self._why
        if self.rule:
            return "Nothing was sent. It mentions something your company's rules block (see Your rules)."
        return "Nothing was sent. %d item(s) did not pass the outbound check." % self.count


# --------------------------------------------------------------------------- vault
def _default_key(typ, text):
    return (typ, text.lower() if typ in _NAMEISH else text)


_key_for = getattr(Vault, "key_for", None) or _default_key


class PersistentVault(Vault):
    """The Codebook for one conversation, encrypted at rest."""

    def __init__(self, store, keys, scope):
        super().__init__()
        self._store, self._keys_box, self.scope = store, keys, scope
        self.lock = threading.RLock()
        for row in store.all("SELECT handle,type,body FROM vault WHERE scope=? ORDER BY created, handle", (scope,)):
            data = json.loads(keys.decrypt(row["body"], aad=("%s:%s" % (scope, row["handle"])).encode()))
            value = data.get("value")
            if isinstance(value, dict) and "dec" in value:
                value = Decimal(value["dec"])
            elif isinstance(value, dict) and "date" in value:
                value = date.fromisoformat(value["date"])
            entry = Entry(row["handle"], row["type"], data["text"], value, data.get("currency"), data.get("note"))
            self.entries[entry.handle] = entry
            self._keys[_key_for(entry.type, entry.text)] = entry.handle
            n = int(entry.handle.rsplit("_", 1)[1])
            self._count[entry.type] = max(self._count.get(entry.type, 0), n)

    def put(self, typ, text, value=None, currency=None, note=None):
        with self.lock:
            before = len(self.entries)
            handle = super().put(typ, text, value, currency, note)
            if len(self.entries) > before:
                entry = self.entries[handle]
                stored = entry.value
                if isinstance(stored, Decimal):
                    stored = {"dec": str(stored)}
                elif isinstance(stored, date):
                    stored = {"date": stored.isoformat()}
                elif stored is not None and not isinstance(stored, (str, int, float, bool)):
                    stored = None
                body = json.dumps({"text": entry.text, "value": stored, "currency": entry.currency, "note": entry.note})
                self._store.run(
                    "INSERT OR REPLACE INTO vault(scope,handle,type,body,created) VALUES(?,?,?,?,?)",
                    (self.scope, handle, entry.type,
                     self._keys_box.encrypt(body, aad=("%s:%s" % (self.scope, handle)).encode()), time.time_ns()))
            return handle


# --------------------------------------------------------------------------- results
@dataclass
class Sealed:
    text: str
    items: list = field(default_factory=list)     # (handle, original), in order of appearance
    mode: str = "strict"
    violations: int = 0                            # what the independent check still objects to
    exact: frozenset = frozenset()                 # values an exact rule confirmed (engine/detect/exact.py)

    @property
    def counts(self):
        out = {}
        for handle, _ in self.items:
            typ = handle.rsplit("_", 1)[0]
            out[typ] = out.get(typ, 0) + 1
        return out


def _smart_supported():
    """Does the engine have a real detector-based mode, or does 'smart' fall back to word rules?"""
    try:
        out = Sealer(Policy(mode="smart"), Vault()).seal("call getUserById in the qwzrtx module").text
        return "getUserById" in out and "qwzrtx" in out
    except Exception:
        return False


_INHERIT = _team.INHERIT


class TunnelService:
    CACHE_CHARS = 64 * 1024 * 1024

    def __init__(self, store, keys, receipts):
        self.store, self.keys, self.receipts = store, keys, receipts
        self._vaults = OrderedDict()
        self._vault_lock = threading.Lock()
        self._cache = OrderedDict()
        self._cache_chars = 0
        self._cache_lock = threading.Lock()
        self._standins = {}
        self._swapped = set()            # conversations in which something has been swapped since the server started
        self.live = deque(maxlen=1000)   # what just happened, for this device's own screen; memory only
        self.live_seq = int(time.time() * 1000)   # keeps counting up across restarts
        self._names = {}          # folder and file names already sealed, so a path always looks the same
        self.policy_for = None    # user id -> team.Resolved (set by the server); None: the install-wide choice
        self.on_activity = None   # called with each value-free activity event (set by the server)
        self.smart_native = _smart_supported()
        get_lexicon()

    # --- vaults ---------------------------------------------------------------
    def vault(self, scope) -> PersistentVault:
        with self._vault_lock:
            vault = self._vaults.get(scope)
            if vault is None:
                vault = self._vaults[scope] = PersistentVault(self.store, self.keys, scope)
                while len(self._vaults) > 256:
                    self._vaults.popitem(last=False)
            else:
                self._vaults.move_to_end(scope)
            return vault

    def standins(self, scope) -> "shield.StandIns":
        """The made-up values shown to the AI in place of this conversation's sealed names and numbers."""
        with self._vault_lock:
            got = self._standins.get(scope)
        if got is None:
            got = shield.StandIns(self.store, self.keys, scope, self.vault(scope))
            with self._vault_lock:
                self._standins[scope] = got
                while len(self._standins) > 256:
                    self._standins.pop(next(iter(self._standins)))
        return got

    def _note_swapped(self, scope):
        if scope not in self._swapped:
            if len(self._swapped) > 50000:
                self._swapped.clear()
            self._swapped.add(scope)

    def swapped(self, scope) -> bool:
        """Has anything been swapped in this conversation since the server started (so it holds a stand-in or handle)?"""
        return scope in self._swapped

    def forget(self, scope):
        """Delete a conversation's Codebook. Old replies can no longer be restored."""
        with self._vault_lock:
            self._vaults.pop(scope, None)
            self._standins.pop(scope, None)
        self.store.run("DELETE FROM vault WHERE scope IN (?, ?)", (scope, scope + "#standins"))
        with self._cache_lock:
            for key in [k for k in self._cache if k[0] == scope]:
                self._cache_chars -= len(self._cache.pop(key).text)

    # --- sealing --------------------------------------------------------------
    # --- which kinds of detail are swapped (the owner's choice; see protection.py) --------------
    protect = None                    # None: every kind (the strictest). Otherwise the set of kinds to swap.
    protect_level = "everything"

    # --- how firmly the tunnel acts (the admin's choice; see stance.py) ---------------------------
    stance = "enforce"                # used directly (tests, tools) it is the strict one; the server applies the setting

    def set_stance(self, value):
        self.stance = value

    def set_protection(self, level, types):
        """Apply the owner's choice from now on. Earlier results are forgotten, since they were made under another one."""
        everything = level == "everything"
        self.protect = None if everything else frozenset(types)
        self.protect_level = level
        with self._cache_lock:
            self._cache.clear()
            self._cache_chars = 0

    EXACT_KINDS = ("SECRET", "CARD", "ID")

    @staticmethod
    def _only(vault, sealed, protect):
        """Put back every swapped detail whose kind the owner did not ask to protect.

        A password, key, card number or identity number stays swapped only when an exact rule confirmed it
        (engine/detect/exact.py), here or earlier in the same conversation. One the ordinary detector merely
        guessed at (`grace.period`, the year in "member 2024") counts as a code, which only a level that
        protects codes swaps. So below "Everything" code and data are left as they were written."""
        keep = {}
        confirmed = getattr(vault, "_exact", None)
        if confirmed is None:
            confirmed = set()
            try:
                vault._exact = confirmed
            except AttributeError:
                pass

        def stays(kind, text):
            if kind in TunnelService.EXACT_KINDS:
                if text in confirmed or _exact.confirms(sealed.exact, text):
                    confirmed.add(text)
                else:
                    kind = "CODE"
            return _protection.keeps(protect, kind, text)

        def sub(m):
            handle = m.group(1)
            entry = vault.get(handle)
            if entry is None:
                return m.group(0)
            if handle not in keep:
                keep[handle] = stays(entry.type, entry.text)
            return m.group(0) if keep[handle] else entry.text
        text = HANDLE_RE.sub(sub, sealed.text)
        items = [(h, o) for h, o in sealed.items if (keep[h] if h in keep else stays(h.rsplit("_", 1)[0], o))]
        return Sealed(text, items, sealed.mode, sealed.violations, sealed.exact)

    def seal(self, scope, text, mode="strict", standins=False, protect=_INHERIT, rules=None, hits=None) -> Sealed:
        """`protect` and `rules` come from the policy of the person sending (team.py); by default the install-wide
        choice. `hits` collects (rule id, action) for every custom rule that matched."""
        if mode == "off" or not text or not text.strip():
            return Sealed(text or "", [], mode)
        protect = self.protect if protect is _INHERIT else protect
        if protect is not None and mode == "strict":
            mode = "smart"            # "swap anything unfamiliar" only makes sense when every kind is protected
        key = (scope, mode + ("+s" if standins else "") + ("" if protect is None else "|" + ",".join(sorted(protect))),
               hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest())
        with self._cache_lock:
            hit = None if rules else self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                if hit.items:
                    self._note_swapped(scope)
                return hit
        vault = self.vault(scope)
        with vault.lock:
            result = self._seal_uncached(vault, text, mode)
            if protect is not None:
                result = self._only(vault, result, protect)
            if rules:
                result, found = _team.apply_rules(vault, result, rules, OPEN, CLOSE, HANDLE_RE, Sealed)
                if hits is not None:
                    hits.extend(found)
            if result.items:
                self._note_swapped(scope)
            if standins:
                result = Sealed(self.standins(scope).render(result.text), result.items, result.mode, result.violations)
        if rules:
            return result
        with self._cache_lock:
            self._cache[key] = result
            self._cache_chars += len(result.text)
            while self._cache_chars > self.CACHE_CHARS and self._cache:
                _, old = self._cache.popitem(last=False)
                self._cache_chars -= len(old.text)
        return result

    BLOCK = 3000      # long texts are sealed in blocks of about this many characters

    def _seal_uncached(self, vault, text, mode) -> Sealed:
        """Seal one text. Long texts are cut at line ends into blocks that are sealed (and remembered)
        one by one: the work grows in step with the length, and when a long prompt changes a little
        between two requests only the changed blocks are done again."""
        if len(text) <= self.BLOCK * 2 or (mode == "smart" and self.smart_native and shield.find_table(text)):
            return self._seal_block(vault, text, mode)
        blocks, cur, size = [], [], 0
        for line in text.split("\n"):
            if size + len(line) > self.BLOCK and cur and (not line.strip() or size > self.BLOCK * 1.5 or not line[:1].isspace()):
                blocks.append("\n".join(cur))
                cur, size = [], 0
            cur.append(line)
            size += len(line) + 1
        blocks.append("\n".join(cur))
        out, items, bad, exact = [], [], 0, set()
        scope = getattr(vault, "scope", None)
        for block in blocks:
            key = (scope, "block:" + mode, hashlib.sha256(block.encode("utf-8", "surrogatepass")).digest())
            with self._cache_lock:
                hit = self._cache.get(key) if scope is not None else None
            if hit is None:
                hit = self._seal_block(vault, block, mode) if block.strip() else Sealed(block, [], mode)
                if scope is not None:
                    with self._cache_lock:
                        self._cache[key] = hit
                        self._cache_chars += len(hit.text)
            out.append(hit.text)
            items += hit.items
            bad += hit.violations
            exact |= hit.exact
        return Sealed("\n".join(out), items, mode, bad, frozenset(exact))

    def _seal_block(self, vault, text, mode) -> Sealed:
        result = self._seal_one(vault, text, mode)
        if self.protect is not None:              # below "Everything": note which values an exact rule confirms
            result.exact = _exact.values(text)
        return result

    def _seal_one(self, vault, text, mode) -> Sealed:
        engine_mode = mode if (mode != "smart" or self.smart_native) else "strict"
        policy = Policy(mode=engine_mode)
        table = None
        if mode == "smart" and self.smart_native:
            # delimited data is sealed column by column: one private column means every cell in it
            def seal_cell(cell):
                r = Sealer(policy, vault).seal(cell)
                return r.text, list(r.sealed)
            table = shield.seal_table(text, vault, seal_cell)
        if table:
            out, items = table
        elif mode == "smart" and self.smart_native and "/" in text and shield.PATH_RE.search(text):
            # File paths are sealed one folder name at a time so a path looks the same wherever it
            # appears. The rest of the text is sealed in one pass with the paths held aside.
            paths, items, masked = [], [], []
            for is_path, piece in shield.split_paths(text):
                if not is_path:
                    masked.append(piece)
                    continue
                parts = []
                for k, name in enumerate(piece.split("/")):
                    if k:
                        parts.append("/")
                    if not name or shield.plain_name(name):
                        parts.append(name)
                        continue
                    key = (getattr(vault, "scope", id(vault)), name)
                    hit = self._names.get(key)
                    if hit is None:
                        r = Sealer(policy, vault).seal(name)
                        hit = self._names[key] = (r.text, list(r.sealed))
                        if len(self._names) > 50000:
                            self._names.clear()
                    parts.append(hit[0])
                    items += hit[1]
                masked.append(shield.slot(len(paths)))
                paths.append("".join(parts))
            res = Sealer(policy, vault).seal("".join(masked))
            out = res.text
            items += [(h, o) for h, o in res.sealed if not shield.SLOT_RE.fullmatch(o)]
            for handle, original in res.sealed:           # a slot the detector mistook for something private
                if shield.SLOT_RE.fullmatch(original):
                    out = out.replace(OPEN + handle + CLOSE, original)
            out = shield.SLOT_RE.sub(lambda m: paths[shield.slot_index(m.group())] if shield.slot_index(m.group()) < len(paths) else m.group(), out)
        else:
            res = Sealer(policy, vault).seal(text)
            out, items = res.text, list(res.sealed)
        if mode == "smart" and self.smart_native:
            out, more = shield.seal_labelled_numbers(out, vault)
            items += more
            out, more = shield.seal_known(out, vault)
            items += more
        if mode == "smart" and not self.smart_native:
            out, items = self._relax(vault, out, items)
            return Sealed(out, items, mode, 0)
        bad = violations(out, policy)
        if bad:
            out, extra = self._repair(vault, out, bad)
            items += extra
            bad = violations(out, policy)
        return Sealed(out, items, mode, len(bad))

    @staticmethod
    def _relax(vault, sealed_text, items):
        """Interim smart mode: keep identifiers and listed names sealed, restore ordinary tokens."""
        lex = get_lexicon()
        keep = {}

        def sub(m):
            handle = m.group(1)
            entry = vault.get(handle)
            if entry is None:
                return m.group(0)
            if handle not in keep:
                if entry.type in ("TERM", "CODE", "NUM"):
                    keep[handle] = False
                elif entry.type == "NAME":
                    keep[handle] = lex.is_name(entry.text.lower())
                else:
                    keep[handle] = True
            return m.group(0) if keep[handle] else entry.text

        out = HANDLE_RE.sub(sub, sealed_text)
        return out, [(h, o) for h, o in items if keep.get(h, True)]

    @staticmethod
    def _repair(vault, sealed_text, bad):
        """Fail closed without failing the user: seal whatever the checker objected to."""
        extra, parts = [], HANDLE_RE.split(sealed_text)   # even = clear text, odd = handle names
        cleaned, kinds = set(), {}
        for token in bad:
            # the detector-based check reports "kind:value"; the fail-closed check reports the bare token
            if re.match(r"^[a-z][a-z0-9_]*:.", token):
                kind, token = token.split(":", 1)
                if kind.upper() in HANDLE_TYPES:
                    kinds[token] = kind.upper()
            cleaned.add(token)
        for token in sorted((t for t in cleaned if t), key=len, reverse=True):
            plain = token.isalpha()
            guard = (r"(?<!\d)%s(?!\d)" if token.isdigit() else r"(?<![^\W\d_])%s(?![^\W\d_])" if plain else r"%s") % re.escape(token)
            rx, handle = re.compile(guard), None
            for i in range(0, len(parts), 2):
                if rx.search(parts[i]):
                    handle = handle or vault.put(kinds.get(token) or ("TERM" if plain else "ID"), token)
                    parts[i] = rx.sub("\x00%s\x01" % handle, parts[i])
            if handle:
                extra.append((handle, token))
        out = []
        for i, part in enumerate(parts):
            out.append(OPEN + part + CLOSE if i % 2 else part.replace("\x00", OPEN).replace("\x01", CLOSE))
        return "".join(out), extra

    # --- unsealing ------------------------------------------------------------
    def unseal(self, scope, text, report=None):
        return unseal(self.standins(scope).restore(text), self.vault(scope), report)

    def stream_unsealer(self, scope):
        return shield.StandInStream(self.standins(scope), StreamUnsealer(self.vault(scope)))

    def unseal_json(self, scope, obj, report=None):
        """Put real values back into every string inside a JSON value (tool arguments)."""
        report = report if report is not None else UnsealReport()
        vault, standins = self.vault(scope), self.standins(scope)

        def walk(x):
            if isinstance(x, str):
                x = standins.restore(x)
                return unseal(x, vault, report)[0] if (OPEN in x or "_" in x) else x
            if isinstance(x, list):
                return [walk(i) for i in x]
            if isinstance(x, dict):
                return {k: walk(v) for k, v in x.items()}
            return x

        return walk(obj), report

    def note(self, ob, receipt, observed=False):
        """Add one finished request to the live feed (shown only on this device, never stored on disk).
        `observed`: the request was sent as written (stance Observe), so nothing was kept here; the counts are
        what would have been swapped."""
        seen, examples = set(), []
        standins = self._standins.get(ob.scope)
        for handle, original in ([] if observed else ob.items):
            if handle in seen or len(examples) >= 6:
                continue
            seen.add(handle)
            sent = (standins.by_handle.get(handle) if standins else None) or OPEN + handle + CLOSE
            examples.append({"type": handle.rsplit("_", 1)[0], "real": original[:60], "sent": sent[:60]})
        self.live_seq += 1
        body = receipt["body"]
        from . import dongle as _dg                  # show it on the Dongle's live tunnel
        d = _dg.get()
        if d is not None and examples and body["verdict"] == "pass":
            d.event(ob.meta.get("app") or ob.surface, examples[0]["real"], examples[0]["sent"], len(seen),
                    receipt_n=body["n"], kind=examples[0]["type"])
        self.live.append({"n": self.live_seq, "ts": body["ts"], "surface": ob.surface, "verdict": body["verdict"],
                          "app": ob.meta.get("app"), "host": ob.meta.get("host"), "model": ob.meta.get("model"),
                          "kept": 0 if observed else sum(ob.counts.values()), "by_type": {} if observed else dict(ob.counts),
                          "would": dict(ob.counts) if observed else {}, "removed": dict(ob.removed),
                          "bytes_out": body["bytes_out"], "receipt": body["id"], "receipt_n": body["n"],
                          "user": ob.user_id, "examples": examples, "notes": list(body.get("notes") or []),
                          "rules": ob.rule_counts() if hasattr(ob, "rule_counts") else {}, "device": _phone()})
        _tally(self.live[-1])
        self._activity(self.live[-1], getattr(ob, "hits", []))

    def note_refused(self, *, surface, host=None, app=None, user_id=None, why="", verdict="refused"):
        """Add a request that was turned away before anything was read or sent (an upload, say). It has no receipt.
        With verdict "let through" it is one that could not be handled and was sent on as it came."""
        self.live_seq += 1
        self.live.append({"n": self.live_seq, "ts": int(time.time()), "surface": surface, "verdict": verdict, "app": app,
                          "host": host, "model": None, "kept": 0, "by_type": {}, "removed": {}, "bytes_out": 0, "receipt": None,
                          "receipt_n": None, "user": user_id, "examples": [], "why": str(why)[:300], "device": _phone()})
        _tally(self.live[-1])
        self._activity(self.live[-1], [])

    def _activity(self, live_event, hits):
        """Hand a value-free copy of a live event to the server, which keeps it (team.py)."""
        if not self.on_activity:
            return
        e = live_event
        alert = "block" if e["verdict"] in ("blocked", "refused") else ("rule" if any(a == "block" for _r, a in hits) else None)
        try:
            self.on_activity({"ts": e["ts"], "user": e.get("user"), "tool": e.get("app") or e.get("surface"),
                              "host": e.get("host"), "kinds": e.get("by_type") or e.get("would") or {},
                              "verdict": e["verdict"], "rules": e.get("rules") or {}, "alert": alert,
                              "receipt": e.get("receipt"), "reason": e.get("why") or None})
        except Exception:
            pass

    # --- which words a request used, so its receipt can show them on this device ----------------
    def remember_kept(self, receipt_id, scope, items, limit=600):
        """Note which placeholders this request used. Only their labels are written, never a value, next to the
        receipt and outside it: the signed receipt stays free of text, and the real values stay in the Codebook."""
        seen, handles = set(), []
        for handle, _original in items:
            if handle not in seen:
                seen.add(handle)
                handles.append(handle)
                if len(handles) >= limit:
                    break
        try:
            self.store.run("INSERT OR REPLACE INTO receipt_items(receipt_id,scope,handles) VALUES(?,?,?)",
                           (receipt_id, scope, json.dumps(handles)))
        except Exception:                      # showing them later is a convenience; it must never stop a request
            pass

    def kept_for(self, receipt_id):
        """What one request kept on this device: {"recorded", "items": [{type, handle, real, sent}], "missing"}.
        Read from the Codebook on this device at the moment it is asked for; nothing here is in the receipt."""
        row = self.store.one("SELECT scope, handles FROM receipt_items WHERE receipt_id=?", (receipt_id,))
        if not row:
            return {"recorded": False, "items": [], "missing": 0}
        try:
            handles = json.loads(row["handles"])
        except ValueError:
            handles = []
        words = {e["handle"]: e for e in self.codebook(row["scope"])}
        standins = self.standins(row["scope"]).by_handle
        items, missing = [], 0
        for handle in handles:
            entry = words.get(handle)
            if entry is None:
                missing += 1                   # the conversation's Codebook was cleared since
                continue
            items.append({"type": entry["type"], "handle": handle, "real": entry["text"],
                          "sent": standins.get(handle) or OPEN + handle + CLOSE})
        return {"recorded": True, "items": items, "missing": missing}

    def codebook(self, scope):
        """The Codebook for one conversation, for display on the owner's own screen."""
        return [{"handle": e.handle, "type": e.type, "text": e.text}
                for e in self.vault(scope).entries.values()]


# --------------------------------------------------------------------------- one outbound request
class Outbound:
    """Collects everything one request sends, then proves it and writes the receipt."""

    def __init__(self, svc: TunnelService, scope, modes, surface, user_id=None, **meta):
        self.svc, self.scope, self.modes, self.surface, self.user_id = svc, scope, modes, surface, user_id
        self.meta = meta
        self.counts, self.static, self.violations, self.parts, self.removed = {}, [], 0, 0, {}
        self.chars_in = self.chars_out = 0
        self.items = []
        self.notes = []                 # what could not be handled on the way, in plain words, for the receipt
        self.guided = False             # was the language guide added to this request? (only when something was swapped)
        self.hits = []                  # (rule id, action) for each custom rule that matched; no values
        pol = None
        if svc is not None and getattr(svc, "policy_for", None):
            try:
                pol = svc.policy_for(user_id)
            except Exception:
                pol = None
        self.policy = pol
        self._protect = pol.protect if pol is not None else _INHERIT
        self._rules = pol.rules if pol is not None else None

    @property
    def stance(self):
        """The stance for this request: the sender's policy, else the install-wide one."""
        return (self.policy.stance if self.policy is not None and self.policy.stance else None) \
            or getattr(self.svc, "stance", "enforce")

    def remark(self, text):
        """Write down something that went differently from plan (kept in the receipt; never holds a value)."""
        if text and text not in self.notes:
            self.notes.append(str(text)[:300])

    def text(self, text, role="user"):
        if not isinstance(text, str) or not text:
            return text
        if self._rules or self._protect is not _INHERIT:
            sealed = self.svc.seal(self.scope, text, self.modes.get(role, "strict"), bool(self.modes.get("standins")),
                                   protect=self._protect, rules=self._rules, hits=self.hits)
        else:
            sealed = self.svc.seal(self.scope, text, self.modes.get(role, "strict"), bool(self.modes.get("standins")))
        if sealed.mode == "off":
            self.pin(text)
            return text
        self.parts += 1
        self.violations += sealed.violations
        self.chars_in += len(text)
        self.chars_out += len(sealed.text)
        for typ, n in sealed.counts.items():
            self.counts[typ] = self.counts.get(typ, 0) + n
        self.items += sealed.items
        return sealed.text

    def checked(self, text):
        """Text built on this side that must leave as it is (a table's shape): scanned, never rewritten."""
        if text:
            self.parts += 1
            self.violations += len(violations(text, Policy(mode="strict")))
            self.chars_out += len(text)
        return text

    def leaves(self, obj, role="tool"):
        """Seal every string inside a JSON value (tool arguments, structured tool results)."""
        if isinstance(obj, str):
            return self.text(obj, role)
        if isinstance(obj, list):
            return [self.leaves(i, role) for i in obj]
        if isinstance(obj, dict):
            return {k: self.leaves(v, role) for k, v in obj.items()}
        return obj

    def pin(self, static_text):
        """Fixed application text (tool definitions and the like): recorded by hash, not scanned."""
        if static_text:
            data = static_text if isinstance(static_text, str) else json.dumps(static_text, sort_keys=True)
            self.static.append(hashlib.sha256(data.encode("utf-8", "surrogatepass")).hexdigest())

    def drop(self, kind):
        self.removed[kind] = self.removed.get(kind, 0) + 1

    @property
    def observed(self) -> bool:
        """Stance Observe: the request leaves as written and the receipt says what would have been swapped."""
        return self.stance == "observe"

    def rule_counts(self):
        out = {}
        for rid, _action in self.hits:
            out[rid] = out.get(rid, 0) + 1
        return out

    def finish(self, payload) -> dict:
        """Write the receipt for the exact bytes about to leave.

        What a failed outbound check does depends on the stance (stance.py). Enforce: the receipt says "blocked"
        and Blocked is raised, so nothing is sent. Protect: the request still goes, in the form it was sealed to,
        and the receipt carries a note. Observe: `payload` is the request as written; the receipt records what
        would have been swapped and nothing is ever stopped."""
        data = payload if isinstance(payload, (bytes, str)) else json.dumps(payload, sort_keys=True, ensure_ascii=False)
        if isinstance(data, str):
            data = data.encode("utf-8", "surrogatepass")
        stance = self.stance
        observed = stance == "observe"
        blocks = sum(1 for _r, a in self.hits if a == "block")
        stopped = (bool(self.violations) or bool(blocks)) and stance == "enforce"
        notes = list(self.notes)
        refused = self._dongle_gate()           # the hardware key: plugged in, unlocked, not killed, and a yes if needed
        if refused:
            stopped = True
            notes.append(refused)
        if blocks and not stopped:
            notes.append("A blocked word or pattern was found and swapped. Under Enforce this request would be stopped.")
        if self.violations and not stopped and not observed:
            notes.append("%d item(s) did not pass the outbound check. The request was sent in its sealed form, because "
                         "ExtraTunnel is set to Protect, where nothing is stopped." % self.violations)
        extra = {"protection": self.svc.protect_level if self._protect is _INHERIT else "custom", "stance": stance, **self.meta}
        if self.policy is not None and self.policy.source != "company":
            extra["policy"] = self.policy.source
        if self.hits:
            extra["rule_hits"] = self.rule_counts()
        if observed:
            extra["would_seal"] = dict(self.counts)
        if notes:
            extra["notes"] = notes
        receipt = self.svc.receipts.append(
            surface=self.surface, verdict="blocked" if stopped else "pass", user_id=self.user_id,
            payload_sha256=hashlib.sha256(data).hexdigest(), bytes_out=len(data),
            static_sha256=sorted(set(self.static)), sealed={} if observed else self.counts, parts=self.parts,
            violations=self.violations, removed={} if observed else self.removed, modes=self.modes,
            lexicon=get_lexicon().version, **extra)
        if not observed:
            self.svc.remember_kept(receipt["body"]["id"], self.scope, self.items)
        self.svc.note(self, receipt, observed)
        if stopped:
            if refused:
                exc = Blocked(0, receipt)
                exc._why = "Nothing was sent. " + refused
                raise exc
            raise Blocked(self.violations or blocks, receipt, rule=not self.violations)
        return receipt

    def _dongle_gate(self):
        """With the Dongle switched on: raise Blocked.keyed when it cannot sign (unplugged, locked, killed); ask a
        person on the Dongle when this request needs a yes. Returns the reason it was refused, or None."""
        from . import dongle as _dg
        d = _dg.get()
        if d is None:
            return None
        if d.killed or not d.ready:
            raise Blocked.keyed(d.why_not())
        app = self.meta.get("app") or self.surface
        kept = 0 if self.observed else sum(self.counts.values())
        why = _dg.needs_ask(app, kept)
        if not why:
            return None
        if why == "new app":
            ok, how = d.ask("Let %s use the tunnel?" % app, "First request from this app on this laptop.", agent=app)
        else:
            ok, how = d.ask("Send %d private values?" % kept, "%d values become stand-ins before it leaves." % kept, agent=app)
        if ok:
            if why == "new app":
                _dg.remember_app(app)
            return None
        return "Refused on the ExtraTunnel key (%s)." % (how or "no")


__all__ = ["TunnelService", "Outbound", "Sealed", "Blocked", "PersistentVault", "leftover_handles",
           "UnsealReport", "StreamUnsealer", "OPEN", "CLOSE", "HANDLE_RE", "_sealer_mod"]
