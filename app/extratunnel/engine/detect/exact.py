# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The exact detectors: only values whose format says, on its own, that they are a real secret or identity number.

The ordinary detectors are tuned to miss little, so they also pick up things that merely look private. In a
letter that costs nothing. In source code it does damage: `clientId={clientId}`, `grace.period` or the year in
"member 2024" get swapped for random look-alikes and the AI is left editing code that no longer means anything.

So below the "Everything" protection level a password, key, card number or identity number stays swapped only
when one of the rules here confirms it:

    SECRET   a published key format (sk-ant-…, ghp_…, AKIA…, a JWT, a private-key block), the password inside
             scheme://user:password@host, a key in a web address, an Authorization value, or a literal assigned
             to (or stated after) a name that ends in password, token, secret, key and the like. Never a
             placeholder, a template slot or an expression: {token}, ${TOKEN}, <your key>, os.environ[...].
    CARD     13 to 19 digits written the way a card is, that pass the card check digit.
    ID       a national or bank number in its real format with its check digits (IBAN, SSN written with its
             dashes, Aadhaar in its groups, PAN, NINO, CPF, CNPJ, NIR, Codice Fiscale, DNI, NIE, NRIC, a VAT
             number, a UPI address), or a number that directly follows a label naming it ("account number
             12345678", "passport X1234567", "ssn: 078051120"), or a cell in a table column with such a heading.

Not here, on purpose: long random-looking strings with no label (hashes, build ids, encoded pictures), user names
made of two words joined by a dot, numbers after loose words such as "member" or "order", bank codes that name a
bank rather than a person, wallet addresses. Those are still swapped at the "Everything" level.

`values(text)` returns the set of exact values found in `text`.
"""
from __future__ import annotations

import re

from . import patterns as _patterns
from . import secrets as _secrets
from . import structure as _structure
from . import validators as V

# ----------------------------------------------------------------------------- secrets
_KEY_FORMATS = {name for name, _ in _secrets._KEYS} - {"generic_sk"} | {"pem_private_key"}
_SLOT = re.compile(r"[{}<>]|\$\{?[A-Za-z_(]|%[sd(]|^[*x.•_-]+$|\.\.\.|…", re.I)
_PLACEHOLDER = ("your", "example", "placeholder", "changeme", "change_me", "change-me", "replace", "dummy", "redacted",
                "xxxx", "****", "insert", "todo", "secret_here", "key_here", "token_here", "password_here")
_STAND_IN_WORDS = {"password", "passwd", "pass", "pwd", "secret", "token", "key", "apikey", "api_key", "user", "username"}
_SYMBOLS = set("!@#$%^&+~")
_NUMBER_CUE = re.compile(r"(?:pass(?:word|wd|code|phrase)?|pwd|m?pin|tpin|cvv2?|cvc|t?otp)[\"']?\s*(?:is|was|=>|:=|=|:)?\s*[\"']?$", re.I)
# A name the way programs write names: CONSTANT_CASE, snake_case, camelCase, PascalCase.
_NAMEISH = re.compile(r"^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z]+(?:_[a-z0-9]+)+|[a-z]+(?:[A-Z][a-z0-9]*)+|(?:[A-Z][a-z0-9]+){2,})$")
# What an expression has and a typed secret does not: a call, an index, a member, a null check, an arrow.
_EXPRESSION = re.compile(r"[()\[\]]|\?\.|\?\?|=>|::|[A-Za-z_$][\w$]*\.[A-Za-z_$]")
# name=value with nothing else on the line, as a settings file writes it (.env, INI, YAML, a shell export), or a
# command-line flag. In program code the same words name a variable: `const token = error51 ?? fallback`.
_SETTING_LINE = re.compile(r"^\s*(?:export\s+|set\s+|-\s+)?[\"']?[A-Za-z0-9_.\-]+[\"']?(?:=|:\s+)$")
_FLAG = re.compile(r"(?:^|\s)--?[A-Za-z][\w-]*(?:=|\s+)$")
_IS = re.compile(r"\b(?:is|was)\s+[\"']?$|[:=]\s*[\"']?$", re.I)


def _slot(value) -> bool:
    """A placeholder, a template slot or a stand-in word: text that marks where a secret goes, not a secret."""
    low = value.lower()
    return bool(_SLOT.search(value)) or any(word in low for word in _PLACEHOLDER) or low in _secrets._NOT_A_VALUE \
        or low in _STAND_IN_WORDS


def _left(text, start, window=64):
    seg = text[max(0, start - window):start]
    return seg[seg.rfind("\n") + 1:]


def _line(text, start, end):
    """(what is on the line before a value, what is on it after)."""
    a = text.rfind("\n", 0, start) + 1
    b = text.find("\n", end)
    return text[a:start], text[end:len(text) if b < 0 else b]


def _strong(value) -> bool:
    """Has a digit or a sign in it, as a typed password or key nearly always does."""
    return len(value) >= 6 and (any(c.isdigit() for c in value) or any(c in _SYMBOLS for c in value))


def _literal(text, start, end, value, stated=False) -> bool:
    """Does a value assigned to (or stated after) a secret-looking name read like a real password or key someone
    typed, and not like a piece of program text?"""
    value = value.strip("*_`")                              # emphasis marks around a word in notes
    if len(value) < 4 or len(value.split()) > 3:
        return False
    before, after = _line(text, start, end)
    if value.isdigit():
        return 4 <= len(value) <= 12 and bool(_NUMBER_CUE.search(before[-64:]))
    if stated:                                              # prose with no separator: "password is hunter2"
        return _strong(value) and not _EXPRESSION.search(value) and (any(c.isdigit() for c in value) or bool(_IS.search(before)))
    quoted = start > 0 and text[start - 1] in "\"'`" and text[end:end + 1] == text[start - 1]
    if quoted:                                              # "key": "MediaTrackPrevious" names a thing; it is not a key
        return _strong(value) or (_secrets.looks_random(value, 20) and not _NAMEISH.match(value))
    if _EXPRESSION.search(value):
        return False
    if _FLAG.search(before):                                # --password=Tiger#2291
        return _strong(value)
    if _SETTING_LINE.match(before) and (not after.strip() or after.lstrip().startswith("#")):      # NAME=value, alone on its line
        return _strong(value) or (_secrets.looks_random(value, 16) and not _NAMEISH.match(value))
    return False


def _secret(text, start, end, name) -> bool:
    if name in _KEY_FORMATS:
        return True
    value = text[start:end]
    if _slot(value):
        return False
    digit = any(c.isdigit() for c in value)
    if name == "generic_sk":
        return digit and _secrets.looks_random(value, 12)
    if name == "connection_password":
        return len(value) >= 4
    if name == "url_secret":
        return (digit and len(value) >= 8) or _secrets.looks_random(value, 16)
    if name == "auth_header":
        return digit and any(c.isalpha() for c in value)
    if name in ("assigned_secret", "stated_secret"):
        return _literal(text, start, end, value, stated=name == "stated_secret")
    return False                    # an unlabelled random-looking string, and anything this file does not know


# ----------------------------------------------------------------------------- identity and account numbers
_N = r"(?:[\s_-]?(?:no|number|num|nr))"
_LABELS = (r"ssn|social[\s_-]?security" + _N + r"?|national[\s_-]?insurance" + _N + r"?|nino|aadhaa?r" + _N + r"?|"
           r"passport" + _N + r"?|tax[\s_-]?(?:id|file)" + _N + r"?|itin|ein|tfn|abn|medicare" + _N + r"?|nhs" + _N + r"?|steuer-?id|"
           r"driver'?s?[\s_-]?licen[cs]e" + _N + r"?|driving[\s_-]?licen[cs]e" + _N + r"?|iban|routing" + _N + r"?|aba|"
           r"sort[\s_-]?code|bsb|(?:bank[\s_-]?)?(?:account|acct)" + _N + r"?|a/c(?:\s?(?:no|number))?|(?:sin|pan|tin)" + _N)
_SEP = r"[\"']?\s*(?:#|is|was|=>|:=|=|:|-)?\s*[\"'(\[]?\s*"
_LABEL_BEFORE = re.compile(r"(?<![A-Za-z])(%s)%s$" % (_LABELS, _SEP), re.I)
_LABELLED = re.compile(r"(?<![A-Za-z])(?i:(%s)%s)([A-Z]{0,4}\d[\dA-Z]*(?:[ -]\d[\dA-Z]*){0,6})(?![\w@])" % (_LABELS, _SEP))
_ALWAYS = {"us_itin", "au_medicare", "br_cpf", "br_cnpj", "fr_nir", "iban", "in_gstin", "it_cf", "eu_vat", "in_upi"}
_AS_WRITTEN = {"in_pan", "uk_nino", "es_dni", "es_nie", "sg_nric"}        # counted only when written in capitals
_NEEDS_LABEL = {"ca_sin", "au_tfn", "uk_nhs", "au_abn", "us_ein", "de_steuerid", "aba"}
_HEADER_ID = {"ssn", "nino", "aadhaar", "aadhar", "passport", "iban", "routing", "itin", "ein", "tfn", "cpf", "cnpj", "nric",
              "dni", "nie", "medicare", "nhs"}


def _label(text, start):
    """The label that leads straight up to a value ("account number: "), in lower case, or None."""
    hit = _LABEL_BEFORE.search(_left(text, start))
    return hit.group(1).lower() if hit else None


def _enough(label, value) -> bool:
    """Is a labelled number long enough to be the thing its label names? A bare "account" needs more than a year."""
    digits = sum(c.isdigit() for c in value)
    if label in ("account", "bank account", "bank_account", "bankaccount"):
        return digits >= 8
    if label.startswith(("passport", "driver", "driving")):
        return digits >= 5
    return digits >= 6


def _identity(text, start, end, name) -> bool:
    value = text[start:end]
    if name in _ALWAYS:
        return True
    if name in _AS_WRITTEN:
        return value == value.upper()
    if name == "us_ssn":                       # written with its dashes, or named by a label
        return not value.isdigit() or _label(text, start) is not None
    if name == "in_aadhaar":
        return not value.isdigit() or _label(text, start) is not None
    if name in _NEEDS_LABEL:
        return _label(text, start) is not None
    return False


_NUMBERISH = re.compile(r"^[A-Z]{0,4}[\d][\dA-Z \-./]*$")       # digits, perhaps with a short prefix and separators


def _header_kind(header):
    """SECRET, CARD or ID for a table heading that names such a column outright, else None."""
    kind, _ = _structure.classify_key(header)
    if kind in ("SECRET", "CARD"):
        return kind
    if kind != "ID":
        return None
    pieces = _structure.pieces(header)
    have = set(pieces)
    if have & _HEADER_ID or pieces in (["account"], ["acct"]):
        return "ID"
    if have & {"account", "acct", "passport", "license", "licence"} and have & {"number", "no", "num", "nr"}:
        return "ID"
    if have & {"tax", "national"} and have & {"id", "number", "no", "num"}:
        return "ID"
    return None


def _cells(text, out):
    if "\n" not in text:
        return
    for table in _structure.tables(text):
        if not table.get("kinds"):
            continue
        heads = [_header_kind(text[s:e]) for s, e in table.get("head", [])] if table.get("head") else None
        if heads is None:
            continue
        for row in table["rows"]:
            for (s, e), kind in zip(row, heads):
                value = text[s:e].strip()
                if not kind or not value:
                    continue
                if kind == "CARD" and V.card(value):
                    out.add(value)
                elif kind == "SECRET" and not _slot(value) and not _EXPRESSION.search(value) and not _NAMEISH.match(value) \
                        and (_strong(value) or (value.isdigit() and len(value) >= 4)):
                    out.add(value)
                elif kind == "ID" and sum(c.isdigit() for c in value) >= 5 and _NUMBERISH.match(value):
                    out.add(value)


def values(text) -> frozenset:
    """Every value in `text` that an exact rule confirms as a secret, a card number or an identity number."""
    out = set()
    if not text:
        return frozenset()
    for start, end, kind, name in _secrets.scan(text, True):
        if kind == "SECRET" and _secret(text, start, end, name):
            out.add(text[start:end])
    found = []
    _patterns._numeric(text, True, found)
    _patterns._alnum(text, found)
    for m in _patterns._RE_IBAN_SPACED.finditer(text):
        if V.iban(m.group()):
            found.append((m.start(), m.end(), "ID", "iban"))
    for m in _patterns._RE_NINO_SPACED.finditer(text):
        if " " in m.group() and V.uk_nino(m.group()) and m.group()[:2].isupper():
            found.append((m.start(), m.end(), "ID", "uk_nino"))
    if "@" in text:
        for m in _patterns._RE_UPI.finditer(text):
            found.append((m.start(), m.end(), "ID", "in_upi"))
    for start, end, kind, name in found:
        if kind == "CARD":
            if name == "card" and V.card(text[start:end]):          # the check digit, also when a label named it a card
                out.add(text[start:end])
        elif kind == "ID" and _identity(text, start, end, name):
            out.add(text[start:end])
    for m in _LABELLED.finditer(text):
        value = m.group(2).rstrip(" -")
        if _enough(m.group(1).lower(), value):
            out.add(value)
    _cells(text, out)
    return frozenset(v for v in out if v.strip())


def confirms(exact, value) -> bool:
    """Is `value`, as the ordinary detector cut it out, one of the exact values (or a wider or narrower cut of one)?"""
    if not value or not exact:
        return False
    if value in exact:
        return True
    for known in exact:
        if known in value or (len(value) >= 6 and value in known and len(value) * 10 >= len(known) * 6):
            return True
    return False
