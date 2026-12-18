# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Sealing: replace every private particular with a typed handle, on-device.

Three modes (Policy.mode):

  strict    fail-closed, the default for chat and business text. A token leaves
            in the clear only if it is a public word, a small number, or an
            identifier built from public words. Everything else becomes a handle.
  balanced  strict without the "capitalised word in mid-sentence" rule.
  smart     for source code and agent/tool traffic. Seals what the detectors
            find (identifiers, secrets, names, money, personal dates and
            numbers) and lets ordinary unknown tokens such as code identifiers
            pass so the model can still work.

The pipeline, in order of who claims a piece of text first:
secrets, structure (table columns and key/value pairs), identifier patterns,
dates, amounts, web addresses, then token-by-token judgement, then names
(word rules, name lists and the on-device name model).

A handle always stands for exactly the substring it replaced, so a model can
write a handle back into a tool argument and the device restores the original.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, InvalidOperation

from .detect import patterns as _patterns
from .detect import secrets as _secrets
from .detect import structure as _structure
from .lexicon import (CODE_PROPER, FILE_EXTS, HONORIFICS, LEGAL_SUFFIXES, ORG_CUES, ORG_CUES_LOWER, ORG_KEEP,
                      PUBLIC_PROPER, get_lexicon)

OPEN, CLOSE = "⟦", "⟧"
HANDLE_TYPES = ("NAME", "TERM", "CODE", "SECRET", "ID", "EMAIL", "PHONE", "URL", "AMT", "NUM", "DATE", "CARD", "IP", "ADDR")
HANDLE_RE = re.compile(OPEN + r"([A-Z]+_\d+)" + CLOSE)
BARE_HANDLE_RE = re.compile(r"\b((?:" + "|".join(HANDLE_TYPES) + r")_\d+)\b")


@dataclass
class Entry:
    handle: str
    type: str
    text: str
    value: object = None
    currency: str = None
    note: str = None


@dataclass
class Policy:
    mode: str = "strict"     # strict | balanced | smart (see the module docstring)
    small_digits: int = 2    # numbers with at most this many digits may pass
    allow_years: bool = True  # standalone years 1900-2099 may pass
    detector: str = "auto"   # name model: auto | accurate | fast | off
    detector_budget_ms: int = 60    # auto: the accurate model is used only when its nominal time fits in this
                                    # (about 180 tokens, a typed chat message); otherwise the fast model
    detector_max_ms: int = 4000     # hard latency guard for the name model on one seal() call
    detector_full_chars: int = 2000  # texts up to this length are read whole by the name model; in longer
                                     # texts (documents, code, tool output) only sentences holding a possible
                                     # ordinary-word name are read, with the fast model


class Vault:
    """handle <-> real value. Lives only on the customer's side."""

    def __init__(self):
        self.entries = {}
        self._keys = {}
        self._count = {}

    @staticmethod
    def key_for(typ, text):
        """The dedupe key: the same (type, text) always gets the same handle.
        The text is compared exactly, letter case included, so that a handle always restores
        precisely what it replaced ("Rajesh" and "RAJESH" are two handles)."""
        return (typ, text)

    def put(self, typ, text, value=None, currency=None, note=None):
        key = self.key_for(typ, text)
        if key in self._keys:
            return self._keys[key]
        n = self._count.get(typ, 0) + 1
        self._count[typ] = n
        handle = "%s_%d" % (typ, n)
        self.entries[handle] = Entry(handle, typ, text, value, currency, note)
        self._keys[key] = handle
        return handle

    def get(self, handle):
        return self.entries.get(handle)


@dataclass
class SealResult:
    text: str
    words: int = 0
    sealed_words: int = 0
    sealed: list = field(default_factory=list)   # (handle, original) in order of appearance
    spans: list = field(default_factory=list)    # (start, end, handle): offsets into the input text
    detector: str = "off"                        # off | absent | accurate | fast | partial:<tier>
    detector_ms: float = 0.0


_MONTH = (r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|"
          r"Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)")
_MONTH_IDX = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}
_NUM = r"\d+(?:,\d+)*(?:\.\d+)?"
_SCALE = r"(?:lakhs?|lacs?|crores?|cr|k|K|mn|m|million|bn|billion|thousand)"
_SCALE_VAL = {"lakh": 10 ** 5, "lac": 10 ** 5, "crore": 10 ** 7, "cr": 10 ** 7, "k": 10 ** 3,
              "thousand": 10 ** 3, "mn": 10 ** 6, "m": 10 ** 6, "million": 10 ** 6,
              "bn": 10 ** 9, "billion": 10 ** 9}
_CUR = {"₹": "INR", "rs": "INR", "rs.": "INR", "inr": "INR", "rupees": "INR", "rupee": "INR",
        "$": "USD", "us$": "USD", "usd": "USD", "dollars": "USD",
        "€": "EUR", "eur": "EUR", "euros": "EUR", "£": "GBP", "gbp": "GBP", "pounds": "GBP",
        "a$": "AUD", "aud": "AUD", "c$": "CAD", "cad": "CAD", "s$": "SGD", "sgd": "SGD", "aed": "AED",
        "chf": "CHF", "¥": "JPY", "jpy": "JPY", "r$": "BRL", "brl": "BRL", "cny": "CNY"}
_NUMWORD = (r"(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|"
            r"fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|"
            r"eighty|ninety|hundred|thousand|lakhs?|crores?|million|billion|and|a)")

RE_URL = re.compile(r"(?:https?://|wss?://|ftp://|www\.)[^\s<>\"')\]]+")
RE_EMAIL = _patterns.RE_EMAIL
RE_DOMAIN = re.compile(r"(?<![\w@.-])(?:[a-z0-9-]+\.)+(?:com|org|net|in|io|ai|co|gov|edu|bank|info|biz|dev|app|uk|de|fr)"
                       r"(?:\.[a-z]{2})?\b(?![(\[=])(?:/[^\s<>\"')\]]*)?", re.I)
RE_ID_CUE = re.compile(
    r"\b(user[ \t]?id|user[ \t]?name|login[ \t]?id|customer[ \t]?id|client[ \t]?id)\b"
    r"([ \t]*[:=][ \t]*|[ \t]+is[ \t]+|[ \t]+)(\S+)", re.I)
RE_ACCOUNT_CUE = re.compile(r"\b(?:account|acct|a/c)(?:[ \t]+(?:no\.?|number))?[ \t]*[:#-]?[ \t]*(\d{6,18})\b", re.I)
RE_DATES = [
    ("dmy_text", re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)?\s+(" + _MONTH + r")\.?,?\s+(\d{4})\b", re.I)),
    ("mdy_text", re.compile(r"\b(" + _MONTH + r")\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b", re.I)),
    ("dmy_text", re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)?\s+day\s+of\s+(" + _MONTH + r"),?\s+(\d{4})\b", re.I)),
    ("isotime", re.compile(r"\b(\d{4})-(\d{2})-(\d{2})[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?(?![\w])")),
    ("iso", re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")),
    ("dmy_num", re.compile(r"\b(\d{1,2})[/.-](\d{1,2})[/.-](\d{4}|\d{2})\b")),
    ("raw", re.compile(r"\b\d{1,2}(?:st|nd|rd|th)?\s+" + _MONTH + r"\b", re.I)),
    ("month", re.compile(r"\b(" + _MONTH + r")\s+(\d{4})\b", re.I)),
    ("raw", re.compile(r"\b" + _MONTH + r"[/-](?:\d{4}|\d{2})\b", re.I)),
    ("raw", re.compile(r"\b(?:0[1-9]|1[0-2])/\d{2}\b")),
]
_DATE_CUE = re.compile(r"(?:dob|d\.o\.b\.?|date\s+of\s+birth|birth\s?date|birthday|born(?:\s+on)?|expir\w*|exp\.?|"
                       r"valid\s+(?:until|thru|through|till)|geboren|n[ée]e?\s+le|nacid[oa])(?:\s+(?:is|was|on|date))?\W{0,12}$", re.I)
_CURSYM = r"(?:₹|Rs\.?|INR|USD|US\$|A\$|C\$|S\$|R\$|\$|€|EUR|£|GBP|AUD|CAD|SGD|AED|CHF|JPY|BRL|¥)"
RE_AMT_PRE = re.compile(r"(?<![A-Za-z0-9\\$])(" + _CURSYM + r")\s?(" + _NUM + r")(?:\s?(" + _SCALE + r")\b)?", re.I)
RE_AMT_POST = re.compile(r"\b(" + _NUM + r")(?:\s?(" + _SCALE + r"))?\s?(rupees|dollars|euros|pounds|INR|USD|EUR|GBP|AUD|CAD|SGD|AED|CHF|JPY|BRL)\b", re.I)
RE_AMT_SCALE = re.compile(r"\b(" + _NUM + r")\s?(lakhs?|lacs?|crores?|million|billion)\b", re.I)
RE_AMT_WORDS = re.compile(r"\b(?:" + _NUMWORD + r"\s+){1,8}(?:rupees|dollars|euros|pounds|lakhs?|crores?)\b", re.I)
RE_GROUPED = re.compile(r"(?<![\w-])(?:\d{4}(?: \d{4}){2,4}|\d{2,6}(?:-\d{2,6}){1,5})(?![\w-])")
RE_THOUSANDS = re.compile(r"(?<![\w.,])\d{1,3}(?:,\d{2,3})+(?:\.\d+)?(?![\w,]|\.\d)")
RE_WORD = re.compile(r"[A-Za-z]+")
_USER_BRACKETS = re.compile(OPEN + r"[^" + OPEN + CLOSE + r"\n]{0,120}" + CLOSE + "|[" + OPEN + CLOSE + "]")
_INVISIBLE_CHAR = re.compile(r"[\u200b-\u200f\u2060-\u2064\ufeff\u00ad\u202a-\u202e]")
_AMT_WORDS_GATE = re.compile(r"rupees|dollars|euros|pounds|lakhs?|crores?", re.I)

# One "atom" is a run with no whitespace and none of the structural characters
# that separate values in code, CSV, JSON and logs.
RE_ATOM = re.compile(r"[^\s,;|=:()\[\]{}<>\"'`“”‘’]+")
_LEAD = "*#-–—•.!?/\\~^&+@$%"
_TRAIL = ".!?*-–—/\\~^&+%#@$…"
_GLUE = set("@#$%^&*+~!?")
_RUNS = re.compile(r"([^\W\d_]+)|(\d+(?:\.\d+)?)|(.)", re.S)
_CAMEL = re.compile(r"[a-z][A-Z]|[A-Z]{2}[a-z]")
_CAMEL_PIECES = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_PLAIN_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_WORD_RUN = re.compile(r"[^\W\d_]+")
_INNER_GLUE = re.compile(r"[A-Za-z0-9][!@#$^~?]+[A-Za-z0-9]")
_MIXED_CASE_DIGIT = re.compile(r"(?=[A-Za-z0-9]*[a-z])(?=[A-Za-z0-9]*[A-Z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{6,}")
_DOTTED_LOWER = re.compile(r"[a-z]+(?:[._][a-z]+){1,3}")
_YEAR = re.compile(r"(?:19|20)\d{2}")
_SENTENCE_SPLIT = re.compile(r"((?<=[.!?;])\s+|\n+)")
_STOP = {"of", "the", "and", "for", "in", "at", "on", "to", "a", "an", "by", "with", "from", "de", "la", "le", "van",
         "von", "der", "den", "del", "di", "da", "du", "al", "el", "bin", "ibn", "y", "e", "und", "et"}
_NAME_STOP = {"of", "the", "and", "for", "in", "at", "on", "to", "a", "an", "by", "with", "from"}
_PUBLIC_HOSTS = set("""github.com gitlab.com bitbucket.org pypi.org npmjs.com npmjs.org yarnpkg.com googleapis.com google.com
gstatic.com microsoft.com apple.com stackoverflow.com wikipedia.org python.org mozilla.org w3.org schema.org example.com
example.org example.net anthropic.com openai.com huggingface.co docker.io docker.com kubernetes.io k8s.io nodejs.org
rust-lang.org golang.org go.dev readthedocs.io readthedocs.org cloudflare.com jsdelivr.net unpkg.com debian.org ubuntu.com
apache.org gnu.org json-schema.org crates.io maven.org nuget.org rubygems.org packagist.org githubusercontent.com
amazon.com aws.amazon.com azure.com oracle.com ietf.org iso.org unicode.org jquery.com reactjs.org react.dev vuejs.org
angular.io djangoproject.com palletsprojects.com fastapi.tiangolo.com sqlite.org postgresql.org mysql.com mongodb.com
redis.io elastic.co hashicorp.com terraform.io pytorch.org tensorflow.org numpy.org scipy.org pandas.pydata.org
stripe.com twilio.com sendgrid.com slack.com atlassian.com sentry.io datadoghq.com grafana.com prometheus.io
openapis.org swagger.io letsencrypt.org localhost""".split())
_PASSWORDISH = re.compile(r"(?=[^\s]*[a-z])(?=[^\s]*[A-Z])(?=[^\s]*\d)(?=[^\s]*[!@#$%^&*+~?])[^\s/\\]{8,64}")


def _mkdate(y, m, d):
    try:
        return date(int(y), int(m), int(d))
    except ValueError:
        return None


def _parse_date(kind, m):
    if kind == "dmy_text":
        return _mkdate(m.group(3), _MONTH_IDX[m.group(2)[:3].lower()], m.group(1))
    if kind == "mdy_text":
        return _mkdate(m.group(3), _MONTH_IDX[m.group(1)[:3].lower()], m.group(2))
    if kind in ("iso", "isotime"):
        return _mkdate(m.group(1), m.group(2), m.group(3))
    if kind == "dmy_num":
        y = int(m.group(3))
        return _mkdate(y + 2000 if y < 100 else y, m.group(2), m.group(1))
    if kind == "month":
        return _mkdate(m.group(2), _MONTH_IDX[m.group(1)[:3].lower()], 1)
    return None


def _date_of(text):
    """Parse a whole string as a date if it is one (for table cells)."""
    for kind, rx in RE_DATES:
        m = rx.fullmatch(text.strip())
        if m:
            return _parse_date(kind, m)
    return None


def _amount(num, scale):
    value = Decimal(num.replace(",", ""))
    if scale:
        key = scale.lower().rstrip("s") if scale.lower() not in _SCALE_VAL else scale.lower()
        value *= _SCALE_VAL.get(key, 1)
    return value


def _decimal(s):
    try:
        return Decimal(s.replace(",", ""))
    except (InvalidOperation, ValueError):
        return None


def _host_of(url):
    rest = url.split("://", 1)[-1]
    host = re.split(r"[/?#]", rest, 1)[0].rsplit("@", 1)[-1].split(":")[0].lower()
    return host[4:] if host.startswith("www.") else host


def _public_host(host):
    if host in _PUBLIC_HOSTS or host in ("127.0.0.1", "0.0.0.0", "::1"):
        return True
    parts = host.split(".")
    return any(".".join(parts[i:]) in _PUBLIC_HOSTS for i in range(1, len(parts) - 1))


class Sealer:
    """Seals text into handles. One Sealer wraps one vault; `seal` may be called
    for many blocks of the same conversation and from several threads as long as
    each thread uses its own vault."""

    def __init__(self, policy=None, vault=None, detector=None):
        self.policy = policy or Policy()
        self.vault = vault or Vault()
        self.lex = get_lexicon()
        self._detector = detector
        self._memo = {}

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _mask(text, spans):
        if not spans:
            return text
        out, pos = [], 0
        for s, e, *_ in sorted(spans):
            if s < pos:
                continue
            out.append(text[pos:s])
            seg = text[s:e]
            out.append(" " * (e - s) if "\n" not in seg else re.sub(r"[^\n]", " ", seg))
            pos = e
        out.append(text[pos:])
        return "".join(out)

    @staticmethod
    def _sentence_start(text, pos):
        i = pos - 1
        while i >= 0 and text[i] in " \t\"'“‘([*_#>•–—-":
            i -= 1
        return i < 0 or text[i] in ".!?\n:;|"

    def _detector_for(self):
        if self.policy.detector == "off":
            return None
        if self._detector is None:
            from .detect.names import get_detector
            self._detector = get_detector()
        return self._detector

    def _small(self, num):
        """Is this numeric literal small enough to leave in the clear?"""
        whole, _, frac = num.partition(".")
        if frac and not whole.strip("0"):
            whole = ""                 # 0.02 counts as "02"
        return len(whole) + len(frac) <= self.policy.small_digits

    # --------------------------------------------------------------------- seal
    def seal(self, text):
        policy, lex = self.policy, self.lex
        smart = policy.mode == "smart"
        n = len(text)
        claimed = bytearray(n)
        spans = []   # (start, end, type, value, currency, note)

        def add(s, e, typ, value=None, currency=None, note=None):
            if e <= s or claimed.find(1, s, e) != -1:
                return False
            claimed[s:e] = b"\x01" * (e - s)
            spans.append((s, e, typ, value, currency, note))
            return True

        def trimmed(s, e):
            while e > s and text[e - 1] in ".,;:!?)]}\"'":
                e -= 1
            return s, e

        # 0. Bracket characters typed by the user would read as handles. They are sealed themselves
        #    (so nobody can forge a handle and the text still restores exactly).
        if OPEN in text or CLOSE in text:
            for m in _USER_BRACKETS.finditer(text):
                add(*m.span(), "CODE")

        # 0b. Invisible characters inside a token are an evasion trick: seal the whole token.
        for m in _INVISIBLE_CHAR.finditer(text):
            a, b = m.start(), m.end()
            while a > 0 and not text[a - 1].isspace():
                a -= 1
            while b < n and not text[b].isspace():
                b += 1
            add(a, b, "CODE")

        # 1. Secrets.
        for s, e, typ, _kind in _secrets.scan(text, smart):
            add(s, e, typ)

        # 2. Structure: what a column header or a key says about its values.
        name_regions = []           # (start, end, hard): words inside are names
        tables = _structure.tables(text) if ("\n" in text) else []
        csv_lines = []
        for tb in tables:
            if tb["delim"] == ",":
                for row in tb["rows"]:
                    if row:
                        csv_lines.append((row[0][0], row[-1][1]))
            if not tb["kinds"]:
                continue
            for row in tb["rows"]:
                for (cs, ce), (kind, extra) in zip(row, tb["kinds"]):
                    if kind and ce > cs:
                        self._claim_value(text, cs, ce, kind, extra, True, add, name_regions, smart)
        for kind, extra, vs, ve, quoted in _structure.key_values(text):
            if kind != "SECRET":
                self._claim_value(text, vs, ve, kind, extra, quoted, add, name_regions, smart)
        for s, e in _structure.path_users(text):
            add(s, e, "NAME")

        # 3. Identifier patterns (check digits where they exist), contact details, addresses.
        for s, e, typ, _kind in _patterns.scan(text, smart):
            add(s, e, typ)
        for m in RE_ID_CUE.finditer(text):
            s, e = trimmed(*m.span(3))
            value = text[s:e]
            explicit = m.group(2).strip() != ""
            if value and any(c.isalnum() for c in value) and (explicit or not value.isalpha()) \
                    and not (smart and lex.is_public(value.lower())):
                add(s, e, "ID")
        for m in RE_ACCOUNT_CUE.finditer(text):
            add(*m.span(1), "ID")

        # 4. Dates.
        for kind, rx in RE_DATES:
            for m in rx.finditer(text):
                if kind == "isotime" and (smart or _mkdate(m.group(1), m.group(2), m.group(3)) is None):
                    if not (smart and _DATE_CUE.search(text, max(0, m.start() - 32), m.start())):
                        continue
                if smart and kind not in ("dmy_text", "mdy_text", "isotime"):
                    slashed = kind == "dmy_num" and len(m.group(3)) == 4 and "-" not in m.group()
                    if not slashed and not _DATE_CUE.search(text, max(0, m.start() - 32), m.start()):
                        continue
                add(*m.span(), "DATE", _parse_date(kind, m), None, "month" if kind == "month" else None)

        # 5. Money.
        for m in RE_AMT_PRE.finditer(text):
            sym = m.group(1).lower()
            if smart and sym == "$" and not m.group(3) and "." not in m.group(2) and len(m.group(2).replace(",", "")) < 3:
                continue        # $1, $2 in shell and regex text
            add(*m.span(), "AMT", _amount(m.group(2), m.group(3)), _CUR.get(sym))
        for m in RE_AMT_POST.finditer(text):
            add(*m.span(), "AMT", _amount(m.group(1), m.group(2)), _CUR.get(m.group(3).lower()))
        for m in RE_AMT_SCALE.finditer(text):
            if smart and m.group(2).lower().startswith(("million", "billion")):
                continue
            add(*m.span(), "AMT", _amount(m.group(1), m.group(2)), None)
        if _AMT_WORDS_GATE.search(text):
            for m in RE_AMT_WORDS.finditer(text):
                add(*m.span(), "AMT")

        # 6. Web addresses.
        if "://" in text or "www." in text:
            for m in RE_URL.finditer(text):
                s, e = trimmed(*m.span())
                if smart and _public_host(_host_of(text[s:e])):
                    continue
                if not add(s, e, "URL"):
                    # part of it (a password, a host) is already sealed: seal the pieces around it
                    self._claim_gaps(text, s, e, claimed, add)
        if "." in text:
            for m in RE_DOMAIN.finditer(text):
                s, e = trimmed(*m.span())
                host = _host_of(text[s:e])
                if smart and (_public_host(host) or host.rsplit(".", 1)[-1] in ("in", "co", "ai", "io", "app", "dev", "de", "fr", "uk", "info", "biz")
                              and not text[s:e].islower() or self._codeish_domain(text, s, e)):
                    continue
                if not smart and host.rsplit(".", 1)[-1] in FILE_EXTS and "/" not in text[s:e]:
                    continue        # config.py, notes.md: a file name, judged as a token below
                add(s, e, "URL")

        # 7. Grouped digit runs (strict keeps them as one handle).
        if not smart:
            for m in RE_GROUPED.finditer(text):
                digits = sum(c.isdigit() for c in m.group())
                if digits >= 8 and not re.fullmatch(r"(?:19|20)\d{2}-(?:19|20)\d{2}", m.group()):
                    add(*m.span(), "ID")
            for m in RE_THOUSANDS.finditer(text):
                if any(a <= m.start() < b for a, b in csv_lines):
                    continue
                add(*m.span(), "NUM", _decimal(m.group()))

        # 8. Token by token.
        masked = self._mask(text, spans)
        words, numbers = [], []
        self._atoms(text, masked, smart, add, words, numbers)
        self._numbers(text, numbers, smart, add)

        # 9. Names.
        status, det_ms = self._names(text, words, name_regions, tables, smart)
        n_sealed_words = 0
        for w in words:
            if w["seal"]:
                if add(w["s"], w["e"], w["seal"]):
                    n_sealed_words += 1
        if not smart and numbers:
            # "1995 Andrea Ranch", "Philipsteeg 27": a short number touching a sealed name is most
            # likely a house or unit number, so it is sealed with it.
            for s, e, num in numbers:
                if claimed[s] or "." in num or len(num) > 4:
                    continue
                after_name = s >= 2 and text[s - 1] == " " and claimed[s - 2] and text[s - 2].isalpha()
                before_name = e + 1 < n and text[e] == " " and claimed[e + 1] and text[e + 1].isupper()
                if (after_name or before_name) and not (after_name and e < n and text[e:e + 1] == "%"):
                    add(s, e, "NUM", _decimal(num))

        spans.sort()
        out, pos, sealed, located = [], 0, [], []
        put = self.vault.put
        for s, e, typ, value, currency, note in spans:
            original = text[s:e]
            handle = put(typ, original, value, currency, note)
            sealed.append((handle, original))
            located.append((s, e, handle))
            out.append(text[pos:s])
            out.append(OPEN + handle + CLOSE)
            pos = e
        out.append(text[pos:])
        return SealResult("".join(out), len(words), n_sealed_words, sealed, located, status, det_ms)

    # ------------------------------------------------------------ stage helpers
    @staticmethod
    def _codeish_domain(text, s, e):
        """`self.co`, `obj.in`, `item.info` inside code are attribute access, not domains."""
        return (s > 0 and text[s - 1] in "._") or (e < len(text) and text[e:e + 1] in "(=[") or "_" in text[s:e]

    @staticmethod
    def _claim_gaps(text, s, e, claimed, add):
        i = s
        while i < e:
            if claimed[i]:
                i += 1
                continue
            j = i
            while j < e and not claimed[j]:
                j += 1
            a, b = i, j
            while a < b and text[a] in ":/@.?&=#":
                a += 1
            while b > a and text[b - 1] in ":/@.?&=#":
                b -= 1
            piece = text[a:b]
            if b - a >= 3 and not re.fullmatch(r"[a-z+]{2,10}", piece) and not re.fullmatch(r"\d{1,5}(?:/\w*)?", piece):
                add(a, b, "URL")
            i = j

    def _claim_value(self, text, s, e, kind, extra, quoted, add, name_regions, smart):
        """Seal the value of a typed column or key."""
        value = text[s:e]
        if not value.strip():
            return
        lex = self.lex
        if kind in ("NAME", "NAME?"):
            name_regions.append((s, e, kind == "NAME", quoted))
            return
        if not quoted:
            # an unquoted value runs to the end of the cell or the line: keep the leading token
            m = re.match(r"[^\s,;]+(?:[ ](?:[A-Za-z0-9()+\-]*\d[A-Za-z0-9()\-]*|[A-Z]{1,2}(?![A-Za-z]))){0,%d}"
                         % (9 if kind in ("PHONE", "CARD", "ID") else 0), value)
            if kind == "ADDR":
                # an address has commas in it: read on to the end of the line or sentence
                m = re.match(r"[^\n|]{1,160}?(?=\s{2,}|\s\|\s|\.\s+[A-Z]|\.?\s*$|\n|\Z)", text[s:s + 200], re.M)
            if not m:
                return
            e = s + m.end()
            value = text[s:e]
        has_digit = any(c.isdigit() for c in value)
        if kind == "AMT" or kind == "AMT?":
            if not quoted:      # the value stopped at the first comma: read the whole number
                mm = re.match(r"\(?-?\s?(?:" + _CURSYM + r")?\s?" + _NUM + r"\)?", text[s:s + 48], re.I)
                if not mm:
                    return
                e = s + mm.end()
                value = text[s:e]
            m = re.fullmatch(r"\(?-?\s?(?:" + _CURSYM + r")?\s?(" + _NUM + r")\)?", value.strip(), re.I)
            if not m:
                return
            num = m.group(1)
            if kind == "AMT?" and "." not in num:
                return
            if self._small(num) and "." not in num:
                return
            add(s, e, "AMT", _decimal(num), extra)
        elif kind == "DATE":
            if has_digit:
                add(s, e, "DATE", _date_of(value))
        elif kind == "PHONE":
            if has_digit and sum(c.isdigit() for c in value) >= 6:
                add(s, e, "PHONE")
        elif kind == "CARD":
            if sum(c.isdigit() for c in value) >= 8 or "*" in value or "x" in value.lower() and has_digit:
                add(s, e, "CARD")
        elif kind == "ID":
            if has_digit and len(value) >= 4:
                add(s, e, "ID")
        elif kind == "ADDR":
            if has_digit and any(c.isalpha() for c in value):
                add(s, e, "ADDR")
            elif len(value) >= 4 and has_digit:
                add(s, e, "ADDR")
        elif kind == "EMAIL":
            if "@" in value:
                add(s, e, "EMAIL")
        elif kind == "IP":
            if has_digit and ("." in value or ":" in value) and value not in ("127.0.0.1", "0.0.0.0", "::1"):
                add(s, e, "IP")
        elif kind == "USER":
            tok = value.split()[0] if value.split() else ""
            if len(tok) >= 3 and not lex.is_public(tok.lower()) and not lex.is_tech(tok.lower()) and tok not in CODE_PROPER \
                    and not re.search(r"[(\[{$<]", tok):
                add(s, s + len(tok), "ID")
        elif kind == "SECRET":
            if len(value) >= 3:
                add(s, e, "SECRET")

    # ------------------------------------------------------------------- atoms
    def _piece_ok(self, piece, smart):
        """May this alphabetic piece of an identifier leave in the clear?"""
        if len(piece) == 1:
            return True
        lw = piece.lower()
        lex = self.lex
        if smart:
            return not lex.smart_name(lw)
        return lex.is_public(lw) or piece in PUBLIC_PROPER or piece in CODE_PROPER

    def _judge(self, core, smart, ident=False):
        """Decide a compound token (letters with digits, symbols or separators).

        Returns ("pass", None), ("seal", type) for the whole token, or
        ("pieces", [(rel_start, rel_end, kind)]) where kind is "word" (apply the
        word rules), "num" (apply the number rule) or a handle type."""
        key = (core, smart, ident)
        hit = self._memo.get(key)
        if hit is not None:
            return hit
        lex, policy = self.lex, self.policy
        runs = []      # (kind, start, end, text)  kind: a=letters d=number s=separator
        for m in _RUNS.finditer(core):
            runs.append(("a" if m.group(1) else "d" if m.group(2) else "s", m.start(), m.end(), m.group()))
        has_alpha = any(k == "a" for k, *_ in runs)
        has_digit = any(k == "d" for k, *_ in runs)
        seps = {t for k, _, _, t in runs if k == "s"}
        glued = bool(seps & _GLUE)
        result = None

        if _PASSWORDISH.fullmatch(core) and not core.startswith(("http", "$", "#", "@")):
            result = ("seal", "SECRET")
        elif any(not t.isascii() for k, _, _, t in runs if k == "a") and (has_digit or glued):
            result = ("seal", "CODE")
        elif smart and _DOTTED_LOWER.fullmatch(core) and "." in core and core.rsplit(".", 1)[-1] not in FILE_EXTS \
                and any(lex.smart_name(t) or (lex.is_name(t) and t in lex.first_names and len(t) >= 4 and not lex.is_tech(t))
                        for k, _, _, t in runs if k == "a") \
                and not any(t in lex.code_words for k, _, _, t in runs if k == "a"):
            result = ("seal", "ID")
        elif smart:
            pieces = []
            for i, (k, s, e, t) in enumerate(runs):
                if k != "a":
                    continue
                ident = bool(_CAMEL.search(t)) or (s > 0 and core[s - 1] in "_0123456789") or (e < len(core) and core[e] in "_0123456789")
                if ident:
                    if not _CAMEL.search(t) and lex.smart_name(t.lower()):
                        pieces.append((s, e, "NAME"))
                else:
                    pieces.append((s, e, "word"))
            result = ("pieces", pieces) if pieces else ("pass", None)
        elif _INNER_GLUE.search(core) and has_alpha:
            result = ("seal", "CODE")          # Sunset!Mountain: a symbol inside a word is not prose
        elif has_alpha and has_digit and _MIXED_CASE_DIGIT.search(core) and core.lower() not in lex.code_words:
            result = ("seal", "CODE")          # Ocean99, Sakura2019: the commonest password shape
        elif has_alpha and (has_digit or glued):
            # all-or-nothing: readable only if every part is public
            ok = True
            for seg in re.split(r"[_.\-/\\]", core):
                if not seg or seg.lower() in lex.code_words:
                    continue
                for m in _RUNS.finditer(seg):
                    if m.group(1):
                        t = m.group(1)
                        camel = bool(_CAMEL.search(t))
                        parts = _CAMEL_PIECES.findall(t) if camel else [t]
                        if not all(self._piece_ok(p, False) for p in parts):
                            ok = False
                        elif policy.mode == "strict" and len(t) > 1 and t[0].isupper() and not t.isupper() \
                                and t not in PUBLIC_PROPER and t not in CODE_PROPER and t not in ORG_CUES:
                            a0, b0 = m.start(1), m.end(1)
                            near = (seg[a0 - 1] if a0 else "") + (seg[b0] if b0 < len(seg) else "")
                            if not any(c.isdigit() for c in near) and "_" not in core and not (camel and not t[0].isupper()):
                                ok = False       # Policies&department: a capitalised word glued to something
                    if not ok:
                        break
                if not ok:
                    break
            for k, _, _, t in runs:          # numbers are read with their decimals: report_11.25.txt
                if k == "d" and ok and not (self._small(t) or (policy.allow_years and _YEAR.fullmatch(t))):
                    seg_ok = any(seg.lower() in lex.code_words and t.split(".")[0] in seg for seg in re.split(r"[_.\-/\\]", core) if seg)
                    if not seg_ok:
                        ok = False
            if ok:
                result = ("pass", None)
            else:
                digits = sum(c.isdigit() for c in core)
                result = ("seal", "ID" if digits >= 6 and sum(c.isalpha() for c in core) <= 2 and not glued else "CODE")
        elif has_alpha and _DOTTED_LOWER.fullmatch(core) and core.rsplit(".", 1)[-1] not in FILE_EXTS \
                and "." in core and any(lex.is_name(t) and not (lex.is_public(t) and lex.rank.get(t, 10 ** 9) <= 3000)
                                        for k, _, _, t in runs if k == "a" and len(t) > 1) \
                and not any(t in lex.code_words for k, _, _, t in runs if k == "a"):
            result = ("seal", "ID")            # ruth.hill, t.perez: a user name built from a personal name
        elif has_alpha:
            pieces = []
            for i, (k, s, e, t) in enumerate(runs):
                if k != "a":
                    continue
                camel = bool(_CAMEL.search(t))
                snake = (s > 0 and core[s - 1] in "_/\\") or (e < len(core) and core[e] in "_/\\")
                ext = s > 0 and core[s - 1] == "." and e == len(core) and t.lower() in FILE_EXTS
                if ext:
                    continue
                nxt_ch = core[e] if e < len(core) else " "
                prv_ch = core[s - 1] if s else " "
                if camel and not ident and t[0].isupper() and prv_ch not in "._/\\" and nxt_ch not in "([<._/\\":
                    pieces.append((s, e, "camelword"))
                elif camel:
                    off = s
                    for p in _CAMEL_PIECES.finditer(t):
                        if not self._piece_ok(p.group(), False):
                            pieces.append((s + p.start(), s + p.end(), "TERM"))
                    if not _CAMEL_PIECES.search(t):
                        pieces.append((s, e, "TERM"))
                elif snake:
                    if not self._piece_ok(t, False):
                        pieces.append((s, e, "TERM"))
                else:
                    pieces.append((s, e, "word"))
            result = ("pieces", pieces) if pieces else ("pass", None)
        elif has_digit:
            digits = sum(c.isdigit() for c in core)
            if digits >= 6 and seps and seps <= set("-/. ") and len([1 for k, *_ in runs if k == "d"]) >= 2:
                result = ("seal", "ID")
            else:
                result = ("pieces", [(s, e, "num") for k, s, e, t in runs if k == "d"])
        else:
            result = ("pass", None)
        if len(self._memo) < 50000:
            self._memo[key] = result
        return result

    def _atoms(self, text, masked, smart, add, words, numbers):
        lex = self.lex
        memo_word = {}
        strict_like = not smart
        for m in RE_ATOM.finditer(masked):
            s, e = m.span()
            core = m.group()
            if len(core) >= 8 and not core.isalnum() and _PASSWORDISH.fullmatch(core.rstrip(".,")) \
                    and not core.startswith(("http", "$", "#", "@", "/", ".")) and "/" not in core:
                add(s, s + len(core.rstrip(".,")), "SECRET")       # Ocean99$  Tr!ckyP@ss#2026
                continue
            if core[0] in _LEAD or core[-1] in _TRAIL:
                while s < e and masked[s] in _LEAD:
                    s += 1
                while e > s and masked[e - 1] in _TRAIL:
                    e -= 1
                if e <= s:
                    continue
                core = masked[s:e]
            if not core.isascii() and _nonlatin(core):
                add(s, e, "TERM")      # another script: nothing here can judge it, so it is sealed whole
                continue
            if core.isalpha():
                before = masked[s - 1] if s else " "
                after = masked[e] if e < len(masked) else " "
                if core.isascii() and _CAMEL.search(core):
                    # getUserById is an identifier. GreenTech standing alone in a sentence is a name.
                    if core[0].isupper() and before not in "._/\\" and after not in "([<._/\\" \
                            and not (after == ":" and before in " \t"):
                        words.append({"s": s, "e": e, "t": core, "camel": True})
                        continue
                    verdict, data = self._judge(core, smart, True)
                    if verdict == "pieces":
                        for a, b, kind in data:
                            if kind == "word":
                                words.append({"s": s + a, "e": s + b, "t": core[a:b]})
                            else:
                                add(s + a, s + b, kind)
                    continue
                if (before in "/\\_" or after in "/\\_") and (before == "_" or after == "_" or _pathish(text, s, e)):
                    # a path segment or identifier piece: capitals mean nothing here
                    if not self._piece_ok(core, smart):
                        add(s, e, "NAME" if smart else "TERM")
                    continue
                words.append({"s": s, "e": e, "t": core})
                continue
            if _PLAIN_NUMBER.fullmatch(core):
                numbers.append((s, e, core))
                continue
            verdict, data = self._judge(core, smart)
            if verdict == "pass":
                continue
            if verdict == "seal":
                add(s, e, data)
                continue
            if not smart and ("/" in core or "\\" in core) and not _pathish(text, s, e):
                # "SMITH/JAMES" is two words, not a path: judge every piece as a word
                for mm in _WORD_RUN.finditer(core):
                    words.append({"s": s + mm.start(), "e": s + mm.end(), "t": mm.group()})
                for mm in _PLAIN_NUMBER.finditer(core):
                    numbers.append((s + mm.start(), s + mm.end(), mm.group()))
                continue
            for a, b, kind in data:
                if kind == "word":
                    words.append({"s": s + a, "e": s + b, "t": core[a:b]})
                elif kind == "camelword":
                    words.append({"s": s + a, "e": s + b, "t": core[a:b], "camel": True})
                elif kind == "num":
                    numbers.append((s + a, s + b, core[a:b]))
                else:
                    add(s + a, s + b, kind)

    def _numbers(self, text, numbers, smart, add):
        policy = self.policy
        prose = None
        for i, (s, e, num) in enumerate(numbers):
            if self._small(num):
                continue
            digits = sum(c.isdigit() for c in num)
            if smart:
                # long digit runs are sealed only in running text; in code, logs and data they are
                # ids, sizes and timestamps the model needs
                if digits >= 8 and "." not in num and self._prose_line(text, s):
                    add(s, e, "ID")
                continue
            if policy.allow_years and _YEAR.fullmatch(num):
                prev_end = numbers[i - 1][1] if i else -10
                next_start = numbers[i + 1][0] if i + 1 < len(numbers) else -10
                if not (abs(s - prev_end) <= 1 or abs(next_start - e) <= 1):
                    continue
            if digits >= 6 and "." not in num:
                add(s, e, "ID")
            else:
                add(s, e, "NUM", _decimal(num))

    @staticmethod
    def _line_at(text, pos):
        a = text.rfind("\n", 0, pos) + 1
        b = text.find("\n", pos)
        return a, (len(text) if b < 0 else b)

    def _prose_line(self, text, pos):
        a, b = self._line_at(text, pos)
        return _is_prose(text[a:b], 0.6, 4)

    # ------------------------------------------------------------------- names
    def _names(self, text, words, name_regions, tables, smart):
        lex, policy = self.lex, self.policy
        strict = policy.mode == "strict"
        for w in words:
            w["seal"] = None
        if not words:
            return ("off" if policy.detector == "off" else "absent"), 0.0

        if smart:
            self._decide_words_smart(text, words)
        else:
            self._decide_words(text, words)

        # Name model.
        status, det_ms = "off", 0.0
        det = self._detector_for()
        if det is not None:
            tiers = det.available()
            if not tiers:
                status = "absent"
            else:
                regions = _prose_regions(text, 0.6 if smart else 0.4, 3 if smart else 2)
                tier = policy.detector if policy.detector in ("accurate", "fast") else "auto"
                long_text = len(text) > policy.detector_full_chars
                if long_text or len(words) < 4:
                    # documents, code and tool output: read only the sentences that hold a possible
                    # ordinary-word name; single cells and short fragments likewise
                    regions = self._gated(text, regions, smart)
                    if long_text and tier == "auto" and "fast" in tiers:
                        tier = "fast"
                if regions:
                    res = det.detect(text, budget_ms=policy.detector_budget_ms, tier=tier, regions=regions,
                                     max_ms=policy.detector_max_ms)
                    det_ms = res.ms
                    status = (res.tier or "absent") if res.complete else "partial:%s" % res.tier
                    if res.spans:
                        self._apply_model(text, words, res.spans, smart)
                else:
                    status = tier if tier in tiers else tiers[0]

        # Name columns and "name": values.
        if name_regions:
            self._apply_regions(text, words, name_regions)
        if tables:
            self._infer_name_columns(text, words, tables)

        # A single capital between or beside sealed names is an initial ("Jann N. Butte").
        for i, w in enumerate(words):
            t = w["t"]
            if w["seal"] or len(t) != 1 or not t.isupper() or t in ("I", "A"):
                continue
            left = i and words[i - 1]["seal"] == "NAME" and words[i - 1]["t"][0].isupper() and text[words[i - 1]["e"]:w["s"]] in (" ", ". ")
            right = i + 1 < len(words) and words[i + 1]["seal"] == "NAME" and words[i + 1]["t"][0].isupper() \
                and text[w["e"]:words[i + 1]["s"]] in (" ", ". ", ".")
            if (left and right) or (right and text[w["e"]:w["e"] + 1] == ".") or (left and text[w["e"]:w["e"] + 1] == "."
                                                                                  and not text[w["e"] + 1:w["e"] + 2].strip()):
                w["seal"] = "NAME"

        # A lowercase name-list word next to a sealed lowercase name belongs to it ("rajesh rose").
        for i, w in enumerate(words):
            if w["seal"] or w["t"][0].isupper() or not lex.is_name(w["t"].lower()) or len(w["t"]) < 3:
                continue
            for j in (i - 1, i + 1):
                if 0 <= j < len(words) and words[j]["seal"] == "NAME" and not words[j]["t"][0].isupper():
                    a, b = (words[j], w) if j < i else (w, words[j])
                    if text[a["e"]:b["s"]] == " " and lex.rank.get(w["t"].lower(), 10 ** 9) > 300:
                        w["seal"] = "NAME"
        return status, det_ms

    def _gate_words(self, smart):
        """Lowercase words that are both ordinary words and given names (mark, rose, grace ...)."""
        key = "_gate_smart" if smart else "_gate_strict"
        g = getattr(self.lex, key, None)
        if g is None:
            lex = self.lex
            g = {w for w in lex.first_names if len(w) >= 3 and lex.rank.get(w, 10 ** 9) > 300 and not lex.is_tech(w)
                 and (lex.in_dictionary(w) if smart else lex.is_public(w))}
            setattr(lex, key, g)
        return g

    def _gated(self, text, regions, smart):
        """Of the prose regions, the sentences worth giving to the name model: those with a
        given-name word, two neighbouring name-list words, an honorific, or (smart mode, where
        capitalised dictionary words are not sealed by rule) two neighbouring capitalised words."""
        lex = self.lex
        gate = self._gate_words(smart)
        names, rank, heads = lex.names, lex.rank, lex.heads
        out = []
        for a, b in regions:
            pos = a
            for piece in _SENTENCE_SPLIT.split(text[a:b]):
                start, end = pos, pos + len(piece)
                pos = end
                if len(piece) < 6 or piece.isspace():
                    continue
                hit = False
                prev = prev_l = None
                prev_end = -9
                for m in RE_WORD.finditer(piece):
                    w = m.group()
                    lw = w.lower()
                    if lw in gate or lw in HONORIFICS and len(lw) > 2:
                        hit = True
                        break
                    if smart and m.start() > 0 and len(w) > 2 and w[0].isupper() and w[1:].islower() and w not in PUBLIC_PROPER \
                            and lw in heads and lw in names and rank.get(lw, 10 ** 9) > 300 and lw not in lex.tech \
                            and piece[m.start() - 1] == " " and piece[max(0, m.start() - 2)] not in ".!?:":
                        hit = True          # a capitalised name-list word in mid-sentence: smart mode has no rule for it
                        break
                    if prev is not None and m.start() - prev_end == 1 and piece[prev_end] == " ":
                        if len(lw) >= 3 and len(prev_l) >= 3 and lw in names and prev_l in names and lw in heads and prev_l in heads \
                                and (rank.get(lw, 10 ** 9) > 300 or rank.get(prev_l, 10 ** 9) > 300) \
                                and rank.get(lw, 10 ** 9) > 60 and rank.get(prev_l, 10 ** 9) > 60:
                            hit = True
                            break
                        if smart and w[0].isupper() and prev[0].isupper() and len(w) > 2 and len(prev) > 2 and w[1:].islower() \
                                and prev[1:].islower() and w not in PUBLIC_PROPER and prev not in PUBLIC_PROPER and prev_start > 0:
                            hit = True
                            break
                    prev, prev_l, prev_end, prev_start = w, lw, m.end(), m.start()
                if hit:
                    if out and start - out[-1][1] <= 2:
                        out[-1] = (out[-1][0], end)
                    else:
                        out.append((start, end))
        return out

    def _apply_model(self, text, words, spans, smart):
        lex = self.lex
        k = 0
        nspans = len(spans)
        for w in words:
            while k < nspans and spans[k][1] <= w["s"]:
                k += 1
            if k >= nspans:
                break
            s, e, kind = spans[k]
            if w["seal"] or s >= w["e"]:
                continue
            # the model must cover most of the word, not graze it
            if min(e, w["e"]) - max(s, w["s"]) < max(1, (w["e"] - w["s"]) // 2):
                continue
            t = w["t"]
            lw = t.lower()
            if len(t) == 1 or lw in _NAME_STOP:
                continue
            if kind != "PER":
                if lw in ORG_KEEP or t in CODE_PROPER or (t in PUBLIC_PROPER and t not in ORG_CUES):
                    continue
                if smart and lex.is_tech(lw):
                    continue
            elif t in PUBLIC_PROPER and t in HONORIFIC_TITLES:
                continue
            w["seal"] = "NAME"

    def _apply_regions(self, text, words, regions):
        lex = self.lex
        import bisect
        starts = [w["s"] for w in words]
        for s, e, hard, quoted in sorted(regions):
            inside = [w for w in words[bisect.bisect_left(starts, s):bisect.bisect_left(starts, e)] if w["e"] <= e]
            if not inside:
                continue
            value = text[s:e]
            if not quoted:
                # unquoted "Name: John Smith called today": keep the leading words only
                kept = []
                for w in inside:
                    if kept and (w["s"] - kept[-1]["e"] > 2 or len(kept) >= 5):
                        break
                    lw = w["t"].lower()
                    if kept and not w["t"][0].isupper() and lex.rank.get(lw, 10 ** 9) <= 300:
                        break
                    kept.append(w)
                inside = kept
            if not hard:
                # a bare "name" key is often not a person: require a name-looking value
                alpha_words = [w for w in inside]
                plain = re.fullmatch(r"[^\W\d_]+(?:[ .'’-]+[^\W\d_]+){0,4}\.?", value.strip()) is not None
                looks = len(alpha_words) >= 2 or any(
                    lex.is_name(w["t"].lower()) or (w["t"][0].isupper() and not lex.is_public(w["t"].lower()))
                    for w in alpha_words)
                if not plain or not looks or (len(alpha_words) == 1 and lex.is_tech(alpha_words[0]["t"].lower())):
                    continue
                if len(alpha_words) >= 2 and not any(w["t"][0].isupper() or lex.is_name(w["t"].lower()) for w in alpha_words):
                    continue        # "name": "billing worker"
            for w in inside:
                lw = w["t"].lower()
                if lw in _NAME_STOP or lw in LEGAL_SUFFIXES or (len(w["t"]) == 1 and not w["t"].isupper()):
                    continue
                w["seal"] = "NAME"

    def _infer_name_columns(self, text, words, tables):
        """A column without a telling header is a name column when names keep turning up in it."""
        if not words:
            return
        starts = [w["s"] for w in words]
        import bisect
        for tb in tables:
            rows = tb["rows"]
            if len(rows) < 2:
                continue
            ncols = max(len(r) for r in rows)
            for c in range(ncols):
                if tb["kinds"] and c < len(tb["kinds"]) and tb["kinds"][c][0]:
                    continue
                cells, hits = [], 0
                for r in rows:
                    if c >= len(r):
                        continue
                    cs, ce = r[c]
                    value = text[cs:ce].strip()
                    if not value or not re.fullmatch(r"[^\W\d_]+(?:[ .'’-]+[^\W\d_]+){0,3}", value):
                        continue
                    lo = bisect.bisect_left(starts, cs)
                    hi = bisect.bisect_left(starts, ce)
                    ws = words[lo:hi]
                    cells.append(ws)
                    hits += any(w["seal"] == "NAME" for w in ws)
                if hits >= 2 and hits * 2 >= len(cells):
                    for ws in cells:
                        for w in ws:
                            if w["t"].lower() not in _NAME_STOP:
                                w["seal"] = "NAME"

    def _decide_words_smart(self, text, words):
        lex = self.lex

        def adjacent(a, b):
            return text[a["e"]:b["s"]] in (" ", "-", " & ", ". ")

        for i, w in enumerate(words):
            t = w["t"]
            lw = t.lower()
            w["cap"] = t[0].isupper()
            w["start"] = False
            if len(t) == 1 or t in PUBLIC_PROPER or t in CODE_PROPER or w.get("camel"):
                continue
            prev = words[i - 1] if i else None
            if lex.smart_name(lw):
                w["seal"] = "NAME"
            elif prev and prev["t"].lower() in HONORIFICS and adjacent(prev, w) and w["cap"]:
                w["seal"] = "NAME"
            elif not t.isascii():
                if w["cap"]:
                    w["seal"] = "NAME"
            elif w["cap"] and len(t) >= 3 and t[1:].islower() and not lex.is_public(lw) and not lex.is_tech(lw) \
                    and not lex.in_dictionary(lw):
                nxt = text[w["e"]:w["e"] + 1]
                if nxt not in ("(", ".", "_", "[") or text[w["e"]:w["e"] + 2] in (". ", ".\n", "."):
                    w["seal"] = "NAME"      # an unknown capitalised word is most likely a proper name

        # legal suffixes and organisation cues, as in strict mode
        self._org_rules(text, words, adjacent, smart=True)

        # a capitalised word touching a sealed capitalised name is part of it (one hop)
        sealed_before = [w["seal"] == "NAME" and w["cap"] for w in words]
        for i, w in enumerate(words):
            t = w["t"]
            if w["seal"] or not w["cap"] or len(t) < 2 or not t[1:].islower() or t in PUBLIC_PROPER or t in CODE_PROPER \
                    or t in ORG_CUES or lex.is_tech(t.lower()):
                continue
            if lex.rank.get(t.lower(), 10 ** 9) <= 300 and lex.is_public(t.lower()):
                continue
            left = i and sealed_before[i - 1] and text[words[i - 1]["e"]:w["s"]] == " "
            right = i + 1 < len(words) and sealed_before[i + 1] and text[w["e"]:words[i + 1]["s"]] == " "
            if (left or right) and (lex.is_name(t.lower()) or not lex.is_public(t.lower())):
                w["seal"] = "NAME"

    def _org_rules(self, text, words, adjacent, smart=False):
        lex = self.lex

        def function_word(t):
            return lex.rank.get(t.lower(), 10 ** 9) <= 300 and lex.is_public(t.lower())

        def is_cue(w):
            t = w["t"]
            return t in ORG_CUES or (len(t) > 1 and t.isupper() and t.lower() in ORG_CUES_LOWER)

        if not smart:
            # A capitalised run that ends in an organisation word is an organisation name.
            for i, w in enumerate(words):
                if is_cue(w):
                    j, hops = i - 1, 0
                    while j >= 0 and hops < 4 and words[j]["cap"] and adjacent(words[j], words[j + 1]):
                        cand = words[j]
                        if function_word(cand["t"]):
                            break
                        if not is_cue(cand) and cand["t"] not in PUBLIC_PROPER and not cand["seal"]:
                            cand["seal"] = "NAME"
                            hops += 1
                        j -= 1
            # "Sunrise Textiles", "Green Valley Bank": the industry word is part of the name.
            # Company-form words (Ltd, Inc, Pvt) stay readable.
            for i, w in enumerate(words):
                if is_cue(w) and not w["seal"] and w["t"].lower() not in ORG_KEEP and i \
                        and words[i - 1]["seal"] == "NAME" and words[i - 1]["cap"] and adjacent(words[i - 1], w):
                    w["seal"] = "NAME"

        # A legal suffix (ltd, pvt, inc ...) marks a company name in any letter case.
        for i, w in enumerate(words):
            if w["t"].lower() in LEGAL_SUFFIXES and (not smart or w["t"][0].isupper() or w["t"].lower() in ("ltd", "pvt", "llc", "llp", "inc")):
                if smart and not (i and adjacent(words[i - 1], w)):
                    continue
                j, hops = i - 1, 0
                while j >= 0 and hops < 4 and adjacent(words[j], words[j + 1]):
                    cand = words[j]
                    lw = cand["t"].lower()
                    if lw not in LEGAL_SUFFIXES and lw not in ORG_CUES_LOWER:
                        if function_word(cand["t"]):
                            break
                        if not cand["seal"]:
                            cand["seal"] = "NAME" if cand["cap"] else "TERM"
                        hops += 1
                    j -= 1
        return function_word, is_cue

    def _decide_words(self, text, words):
        lex, strict = self.lex, self.policy.mode == "strict"

        def adjacent(a, b):
            return text[a["e"]:b["s"]] in (" ", "-", " & ", ". ")

        for i, w in enumerate(words):
            t = w["t"]
            lw = t.lower()
            w["cap"] = t[0].isupper()
            w["start"] = False
            if t in PUBLIC_PROPER or t in CODE_PROPER or len(t) == 1:
                continue
            if not t.isascii() or w.get("camel"):
                w["seal"] = "NAME" if w["cap"] else "TERM"
                continue
            prev = words[i - 1] if i else None
            after_honorific = bool(prev and prev["t"].lower() in HONORIFICS and adjacent(prev, w))
            public = lex.is_public(lw)
            if not public:
                w["seal"] = "NAME" if w["cap"] else "TERM"
            elif after_honorific:
                w["seal"] = "NAME"
            elif not w["cap"] or t in ORG_CUES:
                continue
            else:
                is_name = lex.is_name(lw)
                common = lex.rank.get(lw, 10 ** 9) <= 300
                if t.isupper() and len(t) > 1:
                    if is_name and not common:
                        w["seal"] = "NAME"
                else:
                    w["start"] = self._sentence_start(text, w["s"])
                    if w["start"]:
                        nxt = words[i + 1] if i + 1 < len(words) else None
                        next_is_proper = bool(nxt and adjacent(w, nxt) and nxt["t"][0].isupper()
                                              and nxt["t"] not in PUBLIC_PROPER and nxt["t"] not in ORG_CUES
                                              and nxt["t"] not in CODE_PROPER)
                        rare = lex.rank.get(lw, 10 ** 9) > 3000
                        if next_is_proper and ((is_name and not common) or rare):
                            w["seal"] = "NAME"
                    elif strict or is_name:
                        w["seal"] = "NAME"

        function_word, is_cue = self._org_rules(text, words, adjacent)

        # A capitalised word touching a sealed name is treated as part of it (one hop).
        sealed_before = [w["seal"] == "NAME" for w in words]
        for i, w in enumerate(words):
            t = w["t"]
            if w["seal"] or not w["cap"] or len(t) == 1 or t in PUBLIC_PROPER or t in CODE_PROPER:
                continue
            if w["start"] or (t.isupper() and self._sentence_start(text, w["s"])):
                continue
            if is_cue(w) or function_word(w["t"]):
                continue
            left = i and sealed_before[i - 1] and adjacent(words[i - 1], w)
            right = i + 1 < len(words) and sealed_before[i + 1] and adjacent(w, words[i + 1])
            if left or right:
                w["seal"] = "NAME"


_PATH_START = re.compile(r"(?:[A-Za-z]:[\\/]|[\\/~]|\.{1,2}[\\/]|[\w.-]+[\\/][\w.-]+[\\/])")
_PATH_END = re.compile(r"\.([A-Za-z0-9]{1,6})$")


def _pathish(text, s, e):
    """Is the whitespace-free chunk around text[s:e] a file path (as opposed to "and/or", "SMITH/JAMES")?"""
    n = len(text)
    a = s
    while a > 0 and s - a < 200 and not text[a - 1].isspace() and text[a - 1] not in "\"'`(,;=<>":
        a -= 1
    b = e
    while b < n and b - e < 200 and not text[b].isspace() and text[b] not in "\"'`),;<>":
        b += 1
    chunk = text[a:b]
    if "://" in chunk:
        return True
    m = _PATH_END.search(chunk.rstrip(".,:"))
    if m and m.group(1).lower() in FILE_EXTS:
        return True
    if _PATH_START.match(chunk) and (chunk.count("/") + chunk.count("\\")) >= 2:
        return chunk[:1] in "/\\~." or chunk[1:2] == ":" or chunk.islower()
    return False


def _nonlatin(core):
    """Does the token contain letters or marks outside the Latin script?"""
    for ch in core:
        o = ord(ch)
        if o > 0x24F and not 0x1E00 <= o <= 0x1EFF and not 0x2000 <= o <= 0x20CF and not 0xFF10 <= o <= 0xFF19 \
                and (ch.isalpha() or 0x300 <= o <= 0x36F or 0x900 <= o <= 0x1FFF or o >= 0x2E80):
            return True
    return False


HONORIFIC_TITLES = {"Mr", "Mrs", "Ms", "Miss", "Dr", "Prof", "Sir", "Madam", "Shri", "Smt", "Mx"}
_TOKEN_STRIP = ".,;:!?\"'()[]“”‘’*-–—"


def _is_prose(line, ratio, min_tokens):
    toks = line.split()
    if not toks:
        return False
    if len(toks) < min_tokens:
        return len(toks) <= 3 and all(t.strip(_TOKEN_STRIP).isalpha() for t in toks) and len(line) >= 5
    alpha = 0
    for t in toks:
        c = t.strip(_TOKEN_STRIP)
        if c and (c.isalpha() or (c.replace("-", "").replace("'", "").replace("’", "").isalpha())):
            alpha += 1
    return alpha >= ratio * len(toks)


def _prose_regions(text, ratio, min_tokens, max_chars=6000):
    """Stretches of text that read like language: where the name model is worth running."""
    regions, pos, cur = [], 0, None
    for line in text.split("\n"):
        end = pos + len(line)
        if _is_prose(line, ratio, min_tokens):
            if cur is not None and pos - cur[1] <= 2 and end - cur[0] <= max_chars:
                cur[1] = end
            else:
                if cur is not None:
                    regions.append((cur[0], cur[1]))
                cur = [pos, end]
        pos = end + 1
    if cur is not None:
        regions.append((cur[0], cur[1]))
    return regions
