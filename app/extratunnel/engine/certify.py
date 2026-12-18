# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Proof log: an independent check of an outbound payload, plus a signed record.

This is deliberately separate from the sealer and much simpler, so an auditor
can read it. It imports the word lists and nothing else from the engine: no
detector code, no validators. If the sealer has a bug, this refuses to let the
request leave.

Two rules, by mode:

  strict / balanced   With handles removed, every remaining word must be in the
                      public vocabulary and every remaining number must be
                      small. In strict mode a capitalised word in mid-sentence
                      also fails. Identifiers are read piece by piece
                      (getUserById -> get, User, By, Id).

  smart               Unknown tokens are allowed to pass in this mode, so the
                      check is a re-scan: the payload must contain no e-mail
                      address, payment card, bank or government identifier,
                      phone number in international form, credential, or word
                      that is only ever a personal name. The patterns below are
                      written here on their own, not shared with the sealer.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time

from .lexicon import CODE_PROPER, FILE_EXTS, ORG_CUES, PUBLIC_PROPER, get_lexicon
from .sealer import HANDLE_RE, Policy

_LETTERS = re.compile(r"[^\W\d_]+")
_DIGITS = re.compile(r"\d+")
_YEAR = re.compile(r"(?:19|20)\d{2}")
_CAMEL = re.compile(r"[a-z][A-Z]|[A-Z]{2}[a-z]")
_CAMEL_PIECES = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_ALNUM_AROUND = re.compile(r"[A-Za-z0-9]+")


def _starts_sentence(text, pos):
    i = pos - 1
    while i >= 0 and text[i] in " \t\"'“‘([*_#>•–—-\ue000":
        i -= 1
    return i < 0 or text[i] in ".!?\n:;|"


def _strict(clear, policy, lex):
    bad = []
    n = len(clear)
    for m in _LETTERS.finditer(clear):
        token = m.group()
        s, e = m.span()
        if not token.isascii():
            if len(token) == 1 and ord(token) <= 0x24F:
                continue                              # a single Latin letter (French "à", Italian "è") is public
            bad.append(token)
            continue
        before = clear[s - 1] if s else " "
        after = clear[e] if e < n else " "
        if before.isdigit() or after.isdigit():       # IPv4, sha256: a listed technical word with digits in it
            a, b = s, e
            while a > 0 and clear[a - 1].isalnum() and clear[a - 1].isascii():
                a -= 1
            while b < n and clear[b].isalnum() and clear[b].isascii():
                b += 1
            if clear[a:b].lower() in lex.code_words:
                continue
        if token in PUBLIC_PROPER or token in CODE_PROPER:
            continue                                  # IDs, EMIs, KYC: on the public list as written
        if _CAMEL.search(token):                      # getUserById: judged piece by piece
            if not all(lex.is_clear(p) or lex.is_public(p.lower()) for p in _CAMEL_PIECES.findall(token)):
                bad.append(token)
            elif policy.mode == "strict" and token[0].isupper() and before not in "._/\\\ue000" and after not in "([<._/\\:\ue000" \
                    and not before.isdigit() and not after.isdigit():
                bad.append(token)                     # GreenTech standing alone in a sentence may be a name
            continue
        if before == "." and not after.isalnum() and token.lower() in FILE_EXTS:
            continue                                  # report.csv
        if not lex.is_clear(token):
            bad.append(token)
            continue
        in_identifier = before in "_/\\\ue000" or after in "_/\\\ue000" or before.isdigit() or after.isdigit()
        if policy.mode == "strict" and len(token) > 1 and token[0].isupper() and not token.isupper() \
                and token not in PUBLIC_PROPER and token not in ORG_CUES and token not in CODE_PROPER \
                and not in_identifier and not _starts_sentence(clear, s):
            bad.append(token)      # a capitalised word in mid-sentence may be a name
    for m in _DIGITS.finditer(clear):
        run = m.group()
        if len(run) <= policy.small_digits:
            continue
        if policy.allow_years and _YEAR.fullmatch(run):
            continue
        # sha256, utf8, int64: a listed technical word that happens to contain digits
        a = m.start()
        while a > 0 and clear[a - 1].isalnum() and clear[a - 1].isascii():
            a -= 1
        b = m.end()
        while b < n and clear[b].isalnum() and clear[b].isascii():
            b += 1
        if (a, b) != m.span() and clear[a:b].lower() in lex.code_words:
            continue
        bad.append(run)
    return bad


# ----------------------------------------------------------------- smart mode
def _luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_card(text):
    d = "".join(c for c in text if c.isdigit())
    return 13 <= len(d) <= 19 and d.isascii() and d[0] in "23456" and len(set(d)) > 1 and _luhn(d)


def _is_iban(text):
    a = "".join(c for c in text if c.isalnum()).upper()
    if not 15 <= len(a) <= 34:
        return False
    moved = a[4:] + a[:4]
    try:
        return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1
    except ValueError:
        return False


def _is_ssn(text):
    d = "".join(c for c in text if c.isdigit())
    return len(d) == 9 and d[:3] not in ("000", "666") and d[0] != "9" and d[3:5] != "00" and d[5:] != "0000"


_D = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
      (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
      (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
      (9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
_P = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
      (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
      (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8))


def _is_aadhaar(text):
    d = "".join(c for c in text if c.isdigit())
    if len(d) != 12 or d[0] in "01":
        return False
    c = 0
    for i, ch in enumerate(reversed(d)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def _is_phone(text):
    return 8 <= sum(c.isdigit() for c in text) <= 15


# (label, pattern, extra check or None). Kept short on purpose.
_SMART_PATTERNS = [
    ("email", re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,24}(?![\w-])"), None),
    ("card", re.compile(r"(?<!\w)(?<!\d[.,])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{1,4}(?:\1\d{1,3})?|\d{4}([ -])\d{6}\2\d{4,5})(?!\w)"), _is_card),
    ("us_ssn", re.compile(r"(?<!\w)(?<!\d[.,])\d{3}-\d{2}-\d{4}(?!\w)(?!-\d)"), _is_ssn),
    ("iban", re.compile(r"(?<![\w@./\\-])[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}(?![\w@-])"), _is_iban),
    ("aadhaar", re.compile(r"(?<!\w)(?<!\d[.,])\d{4}([ -])\d{4}\1\d{4}(?!\w)(?![ -]\d)"), _is_aadhaar),
    ("phone", re.compile(r"(?<![\w.,])\+\d{1,3}[ -]?\(?\d{1,4}\)?(?:[ -]?\d{2,5}){2,4}(?!\w)"), _is_phone),
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY"), None),
    ("key", re.compile(r"(?<![A-Za-z0-9_-])(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}"
                       r"|xox[abeoprs]-[A-Za-z0-9-]{10,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|sk-ant-[A-Za-z0-9_-]{20,}"
                       r"|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|hf_[A-Za-z0-9]{30,}|npm_[A-Za-z0-9]{36}"
                       r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])"), None),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), None),
    ("url_password", re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,30}://[^\s:/@\"'<>⟦⟧]{1,128}:[^\s/@\"'<>⟦⟧]{3,256}@"), None),
    ("bearer", re.compile(r"(?<![A-Za-z])Bearer\s+[A-Za-z0-9._~+/=-]{16,}(?![A-Za-z0-9])"), None),
    ("password", re.compile(r"(?<![A-Za-z0-9])(?:password|passwd|pwd|passphrase)[\"']?\s*[:=]\s*[\"'][^\"'\s⟦⟧]{6,}[\"']", re.I), None),
]


def _smart(payload, clear, policy, lex):
    bad = []
    for label, rx, check in _SMART_PATTERNS:
        for m in rx.finditer(clear):
            if check is None or check(m.group()):
                bad.append("%s:%s" % (label, m.group()[:40]))
    for m in _LETTERS.finditer(clear):
        token = m.group()
        if not token.isascii() and any(ord(c) > 0x24F and not 0x1E00 <= ord(c) <= 0x1EFF for c in token):
            bad.append(token)          # another script: cannot be judged, must be sealed
            continue
        if len(token) < 3 or token in PUBLIC_PROPER or token in CODE_PROPER:
            continue
        if token.isascii() and _CAMEL.search(token):
            continue
        if lex.smart_name(token.lower()):
            bad.append(token)          # a word that is only ever a personal name
    return bad


def violations(payload, policy=None):
    """Everything in `payload` that is not allowed to leave in the clear."""
    policy = policy or Policy()
    lex = get_lexicon()
    if policy.mode == "smart":
        # a handle becomes a character no pattern accepts, so nothing is matched across one
        return _smart(payload, HANDLE_RE.sub("\ue000", payload), policy, lex)
    # a word touching a handle ("Stream⟦TERM_3⟧") is the readable part of a partly sealed identifier
    return _strict(HANDLE_RE.sub("\ue000", payload), policy, lex)


def certificate(payload, audit_key, static_parts=(), policy=None):
    """Signed record that `payload` passed the check.

    `static_parts` are fixed, publicly known texts sent with it (the language
    guide, task templates); they are pinned by hash instead of scanned.
    """
    policy = policy or Policy()
    bad = violations(payload, policy)
    record = {
        "ts": int(time.time()),
        "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
        "static_sha256": [hashlib.sha256(p.encode()).hexdigest() for p in static_parts],
        "lexicon": get_lexicon().version,
        "policy": {"mode": policy.mode, "small_digits": policy.small_digits, "allow_years": policy.allow_years},
        "handles": len(HANDLE_RE.findall(payload)),
        "violations": len(bad),
        "verdict": "pass" if not bad else "blocked",
    }
    body = json.dumps(record, sort_keys=True).encode()
    record["sig"] = hmac.new(audit_key, body, hashlib.sha256).hexdigest()
    return record, bad


def check_signature(record, audit_key):
    body = {k: v for k, v in record.items() if k != "sig"}
    want = hmac.new(audit_key, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, record.get("sig", ""))
