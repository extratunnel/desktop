# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Two layers on top of the engine, for agent and tool traffic.

Tables    When an agent reads delimited data (CSV and the like), privacy is decided per column, not
          per cell. A column called `full_name`, `ssn` or `balance` is sealed from top to bottom, so
          an unusual name or a bare number cannot slip through because a detector did not know it.

Stand-ins Sealed names, email addresses, phone numbers and identifiers can be shown to the AI as
          realistic made-up values of the same shape ("Dana Whitlock", "418-22-7310") instead of
          placeholders. The AI reads natural-looking data and its tools keep working; the real
          values never leave, and the made-up ones are swapped back on the way in.
"""
from __future__ import annotations

import csv
import difflib
import hashlib
import io
import json
import random
import re
import string
import time
from datetime import date
from decimal import Decimal, InvalidOperation
from functools import lru_cache

from .config import package_dir
from .engine.sealer import CLOSE, HANDLE_RE, HANDLE_TYPES, OPEN

# --------------------------------------------------------------------------- tables
_LINE_NO = re.compile(r"^(\s*\d+(?:\t|→|\s*\|\s))")       # line numbers some tools put in front
_HEADER_CELL = re.compile(r"^[A-Za-z][A-Za-z0-9 _./#()%-]{0,40}$")
_COLUMNS = [                                                 # first match wins
    ("EMAIL", r"e-?mail"),
    ("PHONE", r"phone|mobile|\btel\b|telephone|fax|whatsapp"),
    ("SECRET", r"pass(word|code|phrase)?$|secret|token|api_?key|\bpin\b|otp|cvv"),
    ("CARD", r"card"),
    ("ID", r"ssn|\bsin\b|social|passport|licen[cs]e|aadhaa?r|\bpan\b|iban|swift|routing|account|acct|tax_?id|"
           r"national|nino|\bein\b|\bitin\b|(^|_)id$|_no$|number$|\bnum$|\bref\b|reference|invoice"),
    ("AMT", r"balance|amount|salary|income|price|total|debit|credit|\bfee|payment|paid|revenue|cost|limit|loan|"
            r"principal|wage|bonus|value|worth|usd|eur|gbp|inr|rent|due$"),
    ("DATE", r"dob|birth|date|_at$|_on$|expir|joined|since"),
    ("ADDR", r"address|street|city|town|zip|postal|postcode"),
    ("NAME", r"name|customer|client|borrower|owner|contact|employee|person|vendor|merchant|payee|beneficiary|"
             r"company|employer|manager|user|holder|patient|member|guarantor"),
]
_COLUMNS = [(t, re.compile(rx, re.I)) for t, rx in _COLUMNS]
_CURRENCY = {"$": "USD", "usd": "USD", "€": "EUR", "eur": "EUR", "£": "GBP", "gbp": "GBP", "₹": "INR", "inr": "INR"}
_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_DMY = re.compile(r"^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$")
_NUMBER = re.compile(r"^[^\d-]{0,4}(-?\d[\d,]*(?:\.\d+)?)\s*[A-Za-z%]{0,4}$")
_WORD = re.compile(r"[^\W\d_]+", re.UNICODE)


def _type(name):
    return name if name in HANDLE_TYPES else {"CARD": "ID", "ADDR": "TERM", "IP": "ID"}.get(name, "TERM")


def column_kind(header):
    for kind, rx in _COLUMNS:
        if rx.search(header.strip()):
            return kind
    return None


def _parse_rows(lines, delim):
    rows = []
    for line in lines:
        try:
            rows.append(next(csv.reader([line], delimiter=delim)))
        except (csv.Error, StopIteration):
            return None
    return rows


def find_table(text):
    """Return (prefixes, rows, delimiter, blank line positions) when `text` is delimited data with a header."""
    lines = text.split("\n")
    body = [(i, l) for i, l in enumerate(lines) if l.strip()]
    if len(body) < 3 or len(text) > 2_000_000:
        return None
    prefixes = [""] * len(body)
    if all(_LINE_NO.match(l) for _, l in body):
        prefixes = [_LINE_NO.match(l).group(1) for _, l in body]
        keep = [k for k, ((_, l), p) in enumerate(zip(body, prefixes)) if l[len(p):].strip()]   # numbered blank lines
        body, prefixes = [body[k] for k in keep], [prefixes[k] for k in keep]
        if len(body) < 3:
            return None
    stripped = [l[len(p):] for (_, l), p in zip(body, prefixes)]
    for delim in (",", "\t", ";", "|"):
        if stripped[0].count(delim) < 1:
            continue
        rows = _parse_rows(stripped, delim)
        if not rows:
            continue
        width = len(rows[0])
        if width < 2 or sum(len(r) == width for r in rows) < 0.9 * len(rows):
            continue
        if not all(_HEADER_CELL.match(c.strip()) for c in rows[0]):
            continue
        return prefixes, rows, delim, [i for i, _ in body], len(lines)
    return None


def seal_table(text, vault, seal_cell):
    """Seal delimited data column by column. Returns (text, items) or None when it is not a table."""
    found = find_table(text)
    if not found:
        return None
    prefixes, rows, delim, positions, total = found
    header = [c.strip() for c in rows[0]]
    kinds = [column_kind(h) for h in header]
    if not any(kinds):
        return None                      # nothing recognisable: let the ordinary detector handle it
    items = []

    def put(kind, cell, value=None, currency=None):
        handle = vault.put(_type(kind), cell, value, currency)
        items.append((handle, cell))
        return OPEN + handle + CLOSE

    def seal(kind, raw, column):
        cell = raw.strip()
        if not cell:
            return raw
        lead, trail = raw[:len(raw) - len(raw.lstrip())], raw[len(raw.rstrip()):]
        if kind == "NAME":
            out = _WORD.sub(lambda m: put("NAME", m.group()), cell)
        elif kind == "AMT":
            m = _NUMBER.match(cell)
            try:
                value = Decimal(m.group(1).replace(",", "")) if m else None
            except InvalidOperation:
                value = None
            if value is None:
                sealed = seal_cell(cell)
                items.extend(sealed[1])
                out = sealed[0]
            else:
                currency = next((c for k, c in _CURRENCY.items() if k in cell.lower() or k in column.lower()), None)
                out = put("AMT", cell, value, currency)
        elif kind == "DATE":
            value = None
            m = _ISO.match(cell)
            d = _DMY.match(cell)
            try:
                if m:
                    value = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                elif d and int(d.group(2)) <= 12:
                    value = date(int(d.group(3)), int(d.group(2)), int(d.group(1)))
            except ValueError:
                value = None
            out = put("DATE", cell, value)
        elif kind is None:
            sealed = seal_cell(cell)
            items.extend(sealed[1])
            out = sealed[0]
        else:
            out = put(kind, cell)
        return lead + out + trail

    out_rows = [rows[0]]
    for row in rows[1:]:
        out_rows.append([seal(kinds[i] if i < len(kinds) else None, c, header[i] if i < len(header) else "")
                         for i, c in enumerate(row)])
    lines = text.split("\n")
    for prefix, row, pos in zip(prefixes, out_rows, positions):
        buf = io.StringIO()
        csv.writer(buf, delimiter=delim, lineterminator="", quoting=csv.QUOTE_MINIMAL).writerow(row)
        lines[pos] = prefix + buf.getvalue()
    return "\n".join(lines), items


# --------------------------------------------------------------------------- numbers that follow a label
_CUED = re.compile(
    r"\b(invoice|inv|order|ticket|case|claim|policy|ref(?:erence)?|account|acct|a/c|customer|client|member|employee|"
    r"patient|booking|receipt|tracking|po|loan|file|contract)(\s*(?:no\.?|number|num|id|#)?\s*[:#-]?\s*)"
    r"([A-Z]{0,4}-?\d[\dA-Z-]{3,})\b", re.I)


_PERSONAL_CUES = frozenset(("account", "acct", "a/c", "customer", "client", "member", "employee", "patient", "policy", "claim", "loan"))


_MONEY_CUE = re.compile(
    r"\b(owes?|owed|owing|balance|paid|pays?|payment|amount|total|salary|income|fee|price|cost|debt|loan|refund|"
    r"deposit|withdraw\w*|transfer\w*|invoice[d]?|charged?|due|worth|budget|revenue|profit|loss)\b"
    r"([^\n\d;.:!?()\x00\x01]{0,18}?)(?<![\w.$€£₹])(\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d{4,9}\.\d{2}|\d{5,9})"
    r"(?![\w.,]*\d)(?!\s*(?:ms|s|sec|secs|seconds?|minutes?|hours?|days?|px|kb|mb|gb|%|items?|rows?|lines?|times?|bytes?|tokens?)\b)", re.I)


def seal_labelled_numbers(sealed_text, vault):
    """"invoice 88231", "ticket #40912": a number that follows a label is an identifier. Returns (text, items)."""
    items, parts = [], HANDLE_RE.split(sealed_text)      # even = clear text, odd = handle names

    def sub(m):
        value = m.group(3)
        if sum(c.isdigit() for c in value) < 4:
            return m.group(0)
        # An account, member or policy number belongs to a person (an identity number). An invoice, order or ticket
        # number names a document: a code, which only the stricter levels protect.
        handle = vault.put("ID" if m.group(1).lower() in _PERSONAL_CUES else "CODE", value)
        items.append((handle, value))
        return m.group(1) + m.group(2) + "\x00" + handle + "\x01"
    def money(m):
        # "owes 18250.75", "balance of 1,204,500": an amount with no currency sign, named as money by the word before it
        value = m.group(3)
        try:
            number = Decimal(value.replace(",", ""))
        except InvalidOperation:
            return m.group(0)
        handle = vault.put("AMT", value, number, None)
        items.append((handle, value))
        return m.group(1) + m.group(2) + "\x00" + handle + "\x01"
    out = []
    for i, part in enumerate(parts):
        if i % 2:
            out.append(OPEN + part + CLOSE)
        else:
            part = _MONEY_CUE.sub(money, _CUED.sub(sub, part))
            out.append(part.replace("\x00", OPEN).replace("\x01", CLOSE))
    return "".join(out), items


# --------------------------------------------------------------------------- once private, always private
_ANY_NUMBER = re.compile(r"(?<![\w.,])[A-Za-z]{0,3}-?\d[\d ,.\-]*\d(?![\w]|[.,]\d)|(?<![\w.,])\d(?![\w]|[.,]\d)")
_ANY_WORD = re.compile(r"[^\W\d_]{4,}")


def seal_known(sealed_text, vault):
    """A value this conversation has already sealed is sealed wherever it turns up again, even where the
    detector would not have noticed it on its own: a balance repeated in a sum, a surname in a file name.
    Returns (text, items)."""
    known = getattr(vault, "_known", None)
    if known is None:
        known = {"seen": 0, "numbers": {}, "words": {}}
        try:
            vault._known = known
        except AttributeError:
            pass
    if known["seen"] != len(vault.entries):                 # learn only the entries added since last time
        from .engine.lexicon import get_lexicon
        lex = get_lexicon()
        for entry in list(vault.entries.values())[known["seen"]:]:
            text = entry.text
            if entry.type in ("AMT", "NUM") and isinstance(entry.value, Decimal):
                plain = format(entry.value.normalize(), "f")
                whole, _, frac = plain.partition(".")
                if len(whole.lstrip("-")) >= 4:
                    for w in {whole, "{:,}".format(int(whole))}:
                        for form in ({w + "." + frac, w + "." + frac.ljust(2, "0")} if frac else {w, w + ".00", w + ".0"}):
                            known["numbers"].setdefault(form, entry)
            elif entry.type in ("ID", "CARD", "PHONE") and sum(c.isdigit() for c in text) >= 4 and len(text) >= 5:
                known["numbers"].setdefault(text, entry)
            elif entry.type == "NAME" and len(text) >= 4 and text.isalpha() and not lex.is_public(text.lower()):
                known["words"].setdefault(text, entry)
        known["seen"] = len(vault.entries)
    numbers, words = known["numbers"], known["words"]
    if not numbers and not words:
        return sealed_text, []
    items = []

    def hit(table):
        def sub(m):
            entry = table.get(m.group(0))
            if entry is None:
                return m.group(0)
            # the same value written another way gets its own entry, so it comes back exactly as written
            handle = vault.put(entry.type, m.group(0), entry.value, entry.currency, entry.note)
            items.append((handle, m.group(0)))
            return "\x00" + handle + "\x01"
        return sub
    out = []
    for i, part in enumerate(HANDLE_RE.split(sealed_text)):
        if i % 2:
            out.append(OPEN + part + CLOSE)
            continue
        if numbers:
            part = _ANY_NUMBER.sub(hit(numbers), part)
        if words:
            part = _ANY_WORD.sub(hit(words), part)
        out.append(part.replace("\x00", OPEN).replace("\x01", CLOSE))
    return "".join(out), items


# --------------------------------------------------------------------------- file paths
# A path has to look the same to the AI wherever it turns up (a folder listing, a file it read, its own
# tool call), or the agent thinks it is looking at different files. So a path is sealed one folder name
# at a time, each on its own, which gives the same result in every context.
PATH_RE = re.compile(r"(?<![\w:/.~@-])(?:~|\.{1,2}|[A-Za-z]:)?(?:/[\w.@+~-]+){2,}/?|(?<![\w:/.~@-])(?:~|\.{1,2})/[\w.@+~-]+")


def split_paths(text):
    """Cut text into (is_path, piece) runs."""
    out, pos = [], 0
    for m in PATH_RE.finditer(text):
        if m.start() > pos:
            out.append((False, text[pos:m.start()]))
        out.append((True, m.group()))
        pos = m.end()
    if pos < len(text):
        out.append((False, text[pos:]))
    return out


_PIECE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
SLOT_RE = re.compile(r"zqslot[a-z]{4}zq")


def slot(n):
    """A neutral token that stands where a path was while the rest of the text is sealed."""
    letters = ""
    for _ in range(4):
        letters = chr(97 + n % 26) + letters
        n //= 26
    return "zqslot" + letters + "zq"


def slot_index(token):
    n = 0
    for ch in token[6:10]:
        n = n * 26 + ord(ch) - 97
    return n


def plain_name(name):
    """A folder or file name made only of ordinary words and short numbers needs no sealing."""
    if name in (".", "..", "~") or name.isdigit() and len(name) <= 4:
        return True
    from .engine.lexicon import get_lexicon
    lex = get_lexicon()
    pieces = _PIECE.findall(name)
    if not pieces or sum(len(p) for p in pieces) < len(re.sub(r"[\W_]", "", name)):
        return False
    for piece in pieces:
        if piece.isdigit():
            if len(piece) > 4:
                return False
        elif len(piece) > 3 and not lex.is_public(piece.lower()):
            return False
        elif lex.is_name(piece.lower()) and not lex.is_public(piece.lower()):
            return False
    return True


# --------------------------------------------------------------------------- stand-ins
STAND_IN_TYPES = ("NAME", "EMAIL", "PHONE", "ID", "CARD", "SECRET", "IP", "URL")


@lru_cache(maxsize=1)
def _pools():
    data = package_dir() / "data"

    def read(name):
        try:
            words = (w.strip() for w in (data / name).read_text(encoding="utf-8", errors="ignore").splitlines())
            return [w.title() for w in words if w.isalpha() and w.isascii() and 4 <= len(w) <= 9]
        except OSError:
            return []
    first, last = read("first_names.txt"), read("surnames.txt")
    return (first or ["Dana", "Robin", "Morgan", "Casey", "Jordan"]), (last or ["Whitlock", "Marsh", "Ellery", "Vance"])


def _like(rng, original, keep=0):
    out = []
    for i, ch in enumerate(original):
        if i < keep:
            out.append(ch)
        elif ch.isdigit():
            out.append(rng.choice(string.digits))
        elif ch.isalpha() and ch.isascii():
            out.append(rng.choice(string.ascii_uppercase if ch.isupper() else string.ascii_lowercase))
        else:
            out.append(ch)
    return "".join(out)


class StandIns:
    """The made-up values for one conversation: a two-way map between handles and stand-ins."""

    def __init__(self, store, keys, scope, vault):
        self.store, self.keys, self.scope, self.vault = store, keys, scope, vault
        self.key = scope + "#standins"
        self.by_handle, self.by_text, self._rx, self.longest = {}, {}, None, 0
        for row in store.all("SELECT handle, body FROM vault WHERE scope=?", (self.key,)):
            text = json.loads(keys.decrypt(row["body"], aad=("%s:%s" % (self.key, row["handle"])).encode()))["s"]
            self._remember(row["handle"], text)

    def _remember(self, handle, text):
        self.by_handle[handle] = text
        self.by_text[text.lower()] = handle
        self.longest = max(self.longest, len(text))
        self._rx = None

    def _taken(self, text):
        """A stand-in may not be, contain, or sit inside any real value of this conversation."""
        low = text.lower()
        if low in self.by_text:
            return True
        for entry in self.vault.entries.values():
            real = entry.text.lower()
            if real == low or (len(real) >= 4 and real in low) or (len(low) >= 4 and low in real):
                return True
            # a made-up name must not look like the real one ("Margret" for "Margaret")
            if entry.type == "NAME" and low.isalpha() and (
                    low[:3] == real[:3] or difflib.SequenceMatcher(None, low, real).ratio() > 0.6):
                return True
        return False

    def _make(self, handle, entry, after_name):
        seed = hashlib.sha256(("%s|%s|%s" % (self.keys.key_id, self.scope, handle)).encode()).digest()
        rng = random.Random(seed)             # depends on the handle only, never on the real value
        first, last = _pools()
        original = entry.text
        for _ in range(40):
            kind = entry.type
            if kind == "NAME":
                word = rng.choice(last if after_name else first)
                text = word.lower() if original.islower() else word.upper() if original.isupper() and len(original) > 1 else word
            elif kind == "EMAIL":
                text = "%s.%s@example.com" % (rng.choice(first).lower(), rng.choice(last).lower())
            elif kind == "IP":
                text = "10.%d.%d.%d" % (rng.randrange(256), rng.randrange(256), rng.randrange(1, 255))
            elif kind == "URL":
                tail = "".join(rng.choice(string.ascii_lowercase) for _ in range(8))
                text = ("https://example.com/" + tail) if "://" in original or original.startswith("www.") else tail + ".example.com"
            elif kind == "SECRET":
                head = max((i + 1 for i, ch in enumerate(original[:12]) if ch in "_-"), default=0)
                text = _like(rng, original, head)
            elif kind == "PHONE":
                head = len(re.match(r"\+\d{1,3}", original).group()) if original.startswith("+") and re.match(r"\+\d{1,3}", original) else 0
                text = _like(rng, original, head)
            else:
                text = _like(rng, original)
            if text and text != original and not self._taken(text):
                return text
        return None

    def render(self, sealed_text):
        """Show stand-ins where the text has handles of the types that have a natural shape."""
        last_end, last_name = -9, False

        def sub(m):
            nonlocal last_end, last_name
            handle = m.group(1)
            entry = self.vault.get(handle)
            adjacent = last_name and sealed_text[last_end:m.start()].strip(" \t") == "" and m.start() - last_end <= 2
            last_end, last_name = m.end(), bool(entry and entry.type == "NAME")
            if entry is None or entry.type not in STAND_IN_TYPES:
                return m.group(0)
            text = self.by_handle.get(handle)
            if text is None:
                text = self._make(handle, entry, adjacent)
                if text is None:
                    return m.group(0)
                self._remember(handle, text)
                self.store.run("INSERT OR REPLACE INTO vault(scope,handle,type,body,created) VALUES(?,?,?,?,?)",
                               (self.key, handle, "STANDIN", self.keys.encrypt(
                                   json.dumps({"s": text}), aad=("%s:%s" % (self.key, handle)).encode()), time.time_ns()))
            return text
        return HANDLE_RE.sub(sub, sealed_text)

    def pattern(self):
        if self._rx is None and self.by_text:
            alts = sorted((re.escape(t) for t in self.by_text), key=len, reverse=True)
            self._rx = re.compile(r"(?<![A-Za-z0-9_])(?:%s)(?![A-Za-z0-9_])" % "|".join(alts), re.I)
        return self._rx

    def restore(self, text):
        """Turn stand-ins in the AI's reply back into handles, ready for ordinary unsealing."""
        rx = self.pattern()
        if not rx or not text:
            return text
        return rx.sub(lambda m: OPEN + self.by_text[m.group(0).lower()] + CLOSE, text)


class StandInStream:
    """Restores stand-ins in a streamed reply, holding back only enough text to never cut one in half."""

    def __init__(self, standins: StandIns, inner):
        self.standins, self.inner, self.report, self._buf = standins, inner, inner.report, ""

    def feed(self, chunk):
        rx = self.standins.pattern()
        if not rx:
            return self.inner.feed(chunk)
        self._buf += chunk
        cut = len(self._buf) - (self.standins.longest + 1)
        if cut <= 0:
            return ""
        for m in rx.finditer(self._buf):
            if m.start() < cut < m.end():
                cut = m.start()
                break
        ready, self._buf = self._buf[:cut], self._buf[cut:]
        return self.inner.feed(self.standins.restore(ready))

    def close(self):
        rest, self._buf = self._buf, ""
        return self.inner.feed(self.standins.restore(rest)) + self.inner.close()
