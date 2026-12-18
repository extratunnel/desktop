# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Pattern detectors for identifiers, contact details, network and wallet
addresses, postal addresses and obfuscated forms.

`scan(text)` returns a list of (start, end, type, kind). Types are handle
types (ID, CARD, PHONE, EMAIL, IP, ADDR); `kind` names the detector for
debugging and for the benchmark. Where a check digit exists the validator in
validators.py decides, so a random nine-digit number is not called an SSN.

Speed: instead of running forty regexes over the whole text, two cheap passes
collect candidates (digit groups, and short letter+digit tokens) and each
candidate is classified with anchored matches.
"""
from __future__ import annotations

import re

from . import validators as V

# ------------------------------------------------------------------ cue words
# A cue up to 48 characters before a number decides what the number is.
_CUES = [
    ("CARD", "card", r"(?:credit|debit|payment|bank)?\s?card(?:\s?(?:no|number|num|#))?|amex|visa|mastercard|cc(?:\s?(?:no|number|num|#))"),
    ("PHONE", "phone", r"phone|mobile|cell(?:phone)?|tel(?:ephone)?|fax|whatsapp|contact\s(?:no|number)|call(?:\sme)?(?:\son|\sat)?|text(?:\sme)?(?:\son|\sat)|ph|mob|t[ée]l[ée]phone|telefon[o]?|handy"),
    ("ID", "account", r"account|acct|a/c|acc(?:\s?(?:no|number|num|#))|iban|sort\s?code|bsb|routing|aba|rtn|swift|bic|ifsc|micr|konto|compte|cuenta|conto"),
    ("ID", "gov_id", r"ssn|social\s?security|social|sin|tfn|tax\s?file|abn|acn|medicare|aadhaa?r|uidai|pan|gstin|gst|nhs|national\s?insurance|nino|ni\s?number|"
                     r"steuer(?:-?id|nummer)?|tin|itin|ein|tax\s?id|vat|cpf|cnpj|nric|fin|dni|nie|nif|curp|rfc|codice\s?fiscale|"
                     r"s[ée]curit[ée]\s?sociale|nir|insee|personnummer|bsn|pesel|national\s?id|id\s?card|identity\s?(?:card|number)|voter\s?id|ration\s?card"),
    ("ID", "passport", r"passport|passeport|pasaporte|reisepass"),
    ("ID", "licence", r"driver'?s?\s?licen[cs]e|driving\s?licen[cs]e|licen[cs]e\s?(?:no|number|num|#)|dl\s?(?:no|number|#)|permis"),
    ("ID", "customer", r"customer\s?(?:no|number|id|#)|client\s?(?:no|number|id|#)|member(?:ship)?\s?(?:no|number|id|#)|policy\s?(?:no|number|id|#)|"
                       r"employee\s?(?:no|number|id|#)|patient\s?(?:no|number|id|#)|mrn|claim\s?(?:no|number|id|#)|loan\s?(?:no|number|id|#)|"
                       r"folio|cif|crn|ucc|registration\s?(?:no|number)|reg\s?(?:no|number)|vin|imei|serial\s?(?:no|number)"),
]
_CUE_RX = re.compile(r"(?<![A-Za-z])(?:" + "|".join("(?P<c%d>%s)" % (i, rx) for i, (_, _, rx) in enumerate(_CUES))
                     + r")(?![A-Za-z])", re.I)
_CUE_TAIL = re.compile(r"(?:\s?(?:no|number|num|nr|nbr|id|code|#))?\.?\s*(?:is|was|=|:|-|–|#|of)?\s*[\"'(\[]?\s*$", re.I)


def cue_before(text, pos, window=48):
    """(type, kind) of the nearest cue that ends just before `pos`, else None."""
    lo = max(0, pos - window)
    seg = text[lo:pos]
    nl = seg.rfind("\n")
    if nl >= 0:
        seg = seg[nl + 1:]
    best = None
    for m in _CUE_RX.finditer(seg):
        rest = seg[m.end():]
        # the cue must lead up to the value with nothing but filler words between
        if _CUE_TAIL.fullmatch(rest) or re.fullmatch(r"[\s\w'’.,]{0,24}?(?:is|was|:|=|-)\s*[\"'(\[]?\s*", rest):
            best = m
    if best is None:
        return None
    idx = int(best.lastgroup[1:])
    return _CUES[idx][0], _CUES[idx][1]


_CUE_AFTER = re.compile(r"[\"')\]]?\s*,?\s*(?:as|is|for|was)\s+(?:(?:a|an|the|his|her|my|their|our|your)\s+)?(?:valid\s+|new\s+|old\s+)?(?:"
                        + "|".join("(?P<c%d>%s)" % (i, rx) for i, (_, _, rx) in enumerate(_CUES)) + r")(?![A-Za-z])", re.I)


def cue_after(text, end):
    """A cue that follows the value: "I entered X as the passport number", "is X a valid IBAN"."""
    m = _CUE_AFTER.match(text, end, min(len(text), end + 64))
    if not m:
        return None
    idx = int(m.lastgroup[1:])
    return _CUES[idx][0], _CUES[idx][1]


def cue_near(text, start, end):
    return cue_before(text, start) or cue_after(text, end)


# --------------------------------------------------------- numeric candidates
_EXT = r"(?:\s?(?:x|ext\.?|extension)\s?\d{1,6})?"
_NUM_CAND = re.compile(r"(?<![\w])(?<!\d[.,])\+?\(?\d[\d()\-. /]{3,44}\d" + _EXT + r"(?![\w])|(?<![\w])(?<!\d[.,])\d{5,}(?![\w])", re.I)
_EXT_TAIL = re.compile(r"\s?(?:x|ext\.?|extension)\s?\d{1,6}$", re.I)
_TOKEN = re.compile(r"\+?\(?\d[\d().\-]*")
_LOCAL_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255", "255.255.255.0", "255.255.0.0", "255.0.0.0"}
_SHAPES_SSN = {"ddd-dd-dddd", "ddd dd dddd", "ddd.dd.dddd"}
_SHAPES_333 = {"ddd-ddd-ddd", "ddd ddd ddd", "ddd.ddd.ddd"}
_SHAPES_US_PHONE = {"ddd-ddd-dddd", "ddd.ddd.dddd", "ddd ddd dddd", "(ddd) ddd-dddd", "(ddd)ddd-dddd", "(ddd) ddd dddd",
                    "(ddd) ddd.dddd", "d-ddd-ddd-dddd", "d ddd ddd dddd", "d (ddd) ddd-dddd", "ddd-dddd", "ddd dddd"}
_SHAPES_PHONE = {"ddddd ddddd", "ddddd-ddddd", "dddd dddddd", "ddddd dddddd", "dddd ddd dddd", "ddd dddd dddd", "dddd ddd ddd",
                 "dd dd dd dd dd", "dd.dd.dd.dd.dd", "dddd-dddd", "dddd dddd", "ddd-dddd-dddd", "dd-dddd-dddd",
                 "(dd) dddd-dddd", "(dd) ddddd-dddd", "ddd ddd ddd ddd", "dd dddd dddd", "ddd dddd ddd", "dddd dddd dddd"}


def _shape(raw):
    return "".join("d" if c.isdigit() else c for c in raw)


def _classify_number(raw, text, start, smart):
    """Return (type, kind) for one numeric candidate, or None."""
    ext = _EXT_TAIL.search(raw)
    if ext:                                   # 626-213-0319x14495: a phone number with an extension
        hit = _classify_number(raw[:ext.start()], text, start, smart)
        return hit if hit and hit[0] == "PHONE" else None
    d = V.digits_of(raw)
    n = len(d)
    shape = _shape(raw)
    seps = {c for c in raw if not c.isdigit()}
    plus = raw.startswith("+")

    if shape in ("d.d.d.d", ) or re.fullmatch(r"d{1,3}\.d{1,3}\.d{1,3}\.d{1,3}", shape):
        if V.ipv4(raw):
            return None if raw in _LOCAL_IPS else ("IP", "ipv4")
    if plus and 8 <= n <= 15 and not (seps - set("+ -().")):
        return "PHONE", "phone_intl"

    groups = [g for g in re.split(r"[ \-.]", raw.strip("()+")) if g]
    lens = [len(g) for g in groups]
    one_sep = len(seps) <= 1
    single_digits = len(groups) >= 7 and all(l == 1 for l in lens)

    if 13 <= n <= 19 and one_sep and all(g.isdigit() for g in groups) and V.card(d):
        cardish = (len(groups) == 1 or single_digits or lens in ([4, 6, 5], [4, 6, 4], [4, 4, 5])
                   or (len(groups) >= 3 and all(l == 4 for l in lens[:-1]) and 1 <= lens[-1] <= 4))
        if cardish:
            return "CARD", "card"
    if n == 12 and one_sep and (lens == [4, 4, 4] or len(groups) == 1) and V.in_aadhaar(d):
        return "ID", "in_aadhaar"
    if shape in _SHAPES_SSN:
        if V.us_itin(d):
            return "ID", "us_itin"
        if V.us_ssn(d):
            return "ID", "us_ssn"
    if shape in _SHAPES_333:
        if V.ca_sin(d):
            return "ID", "ca_sin"
        if V.au_tfn(d):
            return "ID", "au_tfn"
    if shape == "ddd ddd dddd" and V.uk_nhs(d):
        return "ID", "uk_nhs"
    if shape in ("dd ddd ddd ddd", "ddddddddddd") and V.au_abn(d):
        return "ID", "au_abn"
    if shape in ("dddd ddddd d", "dddd ddddd d d", "dddd ddddd d-d") and V.au_medicare(d):
        return "ID", "au_medicare"
    if shape == "ddd.ddd.ddd-dd" and V.br_cpf(d):
        return "ID", "br_cpf"
    if shape == "dd.ddd.ddd/dddd-dd" and V.br_cnpj(d):
        return "ID", "br_cnpj"
    if n == 15 and shape in ("ddddddddddddddd", "d dd dd dd ddd ddd dd") and V.fr_nir(d):
        return "ID", "fr_nir"
    if shape == "dd-ddddddd":
        return "ID", "us_ein"
    if n == 11 and len(groups) == 1 and V.de_steuerid(d):
        return "ID", "de_steuerid"
    if single_digits:
        return ("PHONE", "phone_spaced") if n == 10 else ("ID", "spaced_digits")

    cue = cue_near(text, start, start + len(raw))
    if cue and n >= 4 and not (seps - set(" -.()/+")):
        typ, kind = cue
        if typ == "CARD" and n < 12:
            return ("ID", "card_part") if n >= 4 else None
        if typ == "PHONE" and not 6 <= n <= 15:
            return None
        if kind == "gov_id" and n == 9 and V.us_ssn(d):
            kind = "us_ssn"
        if kind == "account" and n == 9 and V.aba(d):
            kind = "aba"
        return typ, kind

    if shape in _SHAPES_US_PHONE and n >= 10:
        return "PHONE", "phone"
    if shape in _SHAPES_PHONE and (raw[0] == "0" or n >= 10):
        return "PHONE", "phone"
    if n == 10 and len(groups) == 1 and d[0] in "6789" and not smart:
        return "PHONE", "phone_in"
    if n == 10 and len(groups) == 1 and d[0] in "6789" and smart and len(set(d)) > 3:
        # bare ten-digit numbers in tool output are usually ids or epoch seconds (which start with 1)
        return "PHONE", "phone_in"
    if n == 11 and len(groups) == 1 and d[:2] == "07":
        return "PHONE", "phone_uk"
    return None


def _numeric(text, smart, out):
    for m in _NUM_CAND.finditer(text):
        raw, base = m.group(), m.start()
        if raw[0] == "(" and ")" not in raw:          # "(529-33-8001)": the bracket is not part of the number
            raw, base = raw[1:], base + 1
        hit = _classify_number(raw, text, base, smart)
        if hit:
            out.append((base, m.end(), hit[0], hit[1]))
            continue
        toks = list(_TOKEN.finditer(raw))
        if len(toks) < 2 and not (toks and len(toks[0].group()) < len(raw)):
            continue
        # try shorter windows of whole tokens, longest first
        taken = [False] * len(toks)
        for size in range(len(toks) - 1 if len(toks) > 1 else 1, 0, -1):
            for i in range(0, len(toks) - size + 1):
                if any(taken[i:i + size]):
                    continue
                s, e = toks[i].start(), toks[i + size - 1].end()
                sub = raw[s:e].rstrip(".-/(")
                if sub[:1] == "(" and ")" not in sub:
                    sub, s = sub[1:], s + 1
                if sum(c.isdigit() for c in sub) < 6:
                    continue
                hit = _classify_number(sub, text, base + s, smart)
                if hit:
                    out.append((base + s, base + s + len(sub), hit[0], hit[1]))
                    for k in range(i, i + size):
                        taken[k] = True


# ------------------------------------------------------ alphanumeric candidates
_ALNUM_CAND = re.compile(r"(?<![\w@./\\-])(?=[A-Za-z0-9]{0,33}\d)(?=\d{0,33}[A-Za-z])[A-Za-z0-9]{8,34}(?![\w@-])")
_RX_PAN = re.compile(r"[A-Z]{5}\d{4}[A-Z]")
_RX_IFSC = re.compile(r"[A-Z]{4}0[A-Z0-9]{6}")
_RX_GSTIN = re.compile(r"\d{2}[A-Z]{5}\d{4}[A-Z][0-9A-Z]Z[0-9A-Z]")
_RX_IBAN = re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}")
_RX_NINO = re.compile(r"[A-Z]{2}\d{6}[A-D]")
_RX_DNI = re.compile(r"\d{8}[A-Z]")
_RX_NIE = re.compile(r"[XYZ]\d{7}[A-Z]")
_RX_CF = re.compile(r"[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]")
_RX_NRIC = re.compile(r"[STFGM]\d{7}[A-Z]")
_RX_VAT = re.compile(r"(?:AT|BE|BG|CY|CZ|DE|DK|EE|EL|ES|FI|FR|GB|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK)[A-Z0-9]{7,12}")
_RX_BIC = re.compile(r"[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?")


def _classify_alnum(tok, text, start):
    up = tok.upper()
    n = len(up)
    if n == 10 and _RX_PAN.fullmatch(up) and V.in_pan(up):
        return "ID", "in_pan"
    if n == 11 and _RX_IFSC.fullmatch(up) and tok == up:
        return "ID", "in_ifsc"
    if n == 15 and _RX_GSTIN.fullmatch(up) and V.in_gstin(up):
        return "ID", "in_gstin"
    if n >= 15 and _RX_IBAN.fullmatch(up) and V.iban(up):
        return "ID", "iban"
    if n == 9:
        if _RX_NINO.fullmatch(up) and V.uk_nino(up):
            return "ID", "uk_nino"
        if _RX_DNI.fullmatch(up) and V.es_dni(up):
            return "ID", "es_dni"
        if _RX_NIE.fullmatch(up) and V.es_nie(up):
            return "ID", "es_nie"
        if _RX_NRIC.fullmatch(up) and V.sg_nric(up):
            return "ID", "sg_nric"
    if n == 16 and _RX_CF.fullmatch(up) and V.it_cf(up):
        return "ID", "it_cf"
    if _RX_VAT.fullmatch(up) and tok == up and V.eu_vat(up):
        return "ID", "eu_vat"
    cue = cue_near(text, start, start + len(tok))
    if cue and cue[0] in ("ID", "CARD"):
        if cue[1] == "account" and n in (8, 11) and _RX_BIC.fullmatch(up) and V.bic(up):
            return "ID", "bic"
        return "ID", cue[1]
    if n in (8, 11) and tok == up and _RX_BIC.fullmatch(up) and V.bic(up) and sum(c.isdigit() for c in up) <= 3 \
            and up[6:8] in ("2L", "22", "33", "FF", "MM", "BB", "PP", "SG", "XX", "HH", "KK", "LL", "JT", "3N", "3M", "6S"):
        return "ID", "bic"
    return None


def _alnum(text, out):
    for m in _ALNUM_CAND.finditer(text):
        hit = _classify_alnum(m.group(), text, m.start())
        if hit:
            out.append((m.start(), m.end(), hit[0], hit[1]))


# ---------------------------------------------------- whole-text patterns
RE_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,24}(?![\w-])")
_RE_IBAN_SPACED = re.compile(r"(?<![\w])[A-Za-z]{2}\d{2}(?:[ -][A-Za-z0-9]{4}){2,7}(?:[ -][A-Za-z0-9]{1,4})?(?![\w])")
_RE_NINO_SPACED = re.compile(r"(?<![\w])[A-Za-z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-Da-d](?![\w])")
_RE_MAC = re.compile(r"(?<![\w:-])[0-9A-Fa-f]{2}(?:([:-])[0-9A-Fa-f]{2})(?:\1[0-9A-Fa-f]{2}){4}(?![\w:-])")
_RE_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{1,4}:){2,7}(?::?[0-9A-Fa-f]{1,4}){0,6}(?:::[0-9A-Fa-f]{1,4})?(?![\w:])"
                      r"|(?<![\w:.])::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}(?![\w:])")
_RE_ETH = re.compile(r"(?<![\w])0x[0-9a-fA-F]{40}(?![\w])")
_RE_BTC = re.compile(r"(?<![\w])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![\w])")
_RE_BECH32 = re.compile(r"(?<![\w])(?:bc1|tb1|ltc1)[02-9ac-hj-np-z]{11,71}(?![\w])")
_UPI_PSP = ("okaxis|okhdfcbank|oksbi|okicici|ybl|paytm|upi|ibl|axl|apl|icici|sbi|hdfcbank|axisbank|kotak|yesbank|"
            "idfcbank|pnb|barodampay|aubank|indus|federal|jupiteraxis|fam|slice|ptyes|ptsbi|pthdfc|ptaxis|airtel|"
            "freecharge|dbs|rbl|timecosmos|waaxis|wahdfcbank|wasbi|waicici|abfspay|naviaxis|yapl|rapl|pingpay|ikwik")
_RE_UPI = re.compile(r"(?<![\w.@-])[A-Za-z0-9][A-Za-z0-9._-]{1,63}@(?:" + _UPI_PSP + r")(?![\w.-])", re.I)
_RE_HANDLE_CUE = re.compile(r"(?:\bupi(?:\s?id)?|\bvpa)\s*(?:is|:|=|-)?\s*([A-Za-z0-9][A-Za-z0-9._-]{1,63}@[A-Za-z][A-Za-z0-9]{1,30})(?![\w.-])", re.I)

# obfuscated e-mail addresses
_AT = r"(?:\[\s?at\s?\]|\(\s?at\s?\)|\{\s?at\s?\}|<\s?at\s?>|\s@\s)"
_DOT = r"(?:\[\s?dot\s?\]|\(\s?dot\s?\)|\{\s?dot\s?\}|\s\.\s|\.)"
_RE_EMAIL_OBF = re.compile(r"(?<![\w.])[A-Za-z0-9][\w+-]*(?:\s?" + _DOT + r"\s?[\w+-]+)*\s?" + _AT + r"\s?[A-Za-z0-9-]+(?:\s?" + _DOT
                           + r"\s?[A-Za-z0-9-]+)+", re.I)
_RE_EMAIL_SPELLED = re.compile(r"(?<![\w])[a-z0-9]+(?:\s(?:dot|underscore|dash|hyphen)\s[a-z0-9]+)*\sat\s[a-z0-9-]+"
                               r"(?:\sdot\s[a-z0-9-]+)*\sdot\s(?:com|org|net|in|io|co|uk|de|fr|edu|gov|me|ai|us|ca|au)(?![\w])", re.I)
_DIGIT_WORD = r"(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|double|triple)"
_RE_DIGIT_WORDS = re.compile(r"(?<![\w])(?:" + _DIGIT_WORD + r"[\s,-]+){5,}" + _DIGIT_WORD + r"(?![\w])", re.I)

_RE_BIC_CUE = re.compile(r"(?<![A-Za-z])(?i:swift|bic)(?i:\s?(?:code|number|no))?\.?(?:\s*(?i:is|was|:|=|-|#)\s*|\s+)[\"'(]?([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)(?![\w-])"
                         r"|(?<![\w-])([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)(?=[\"')\]]?\s*,?\s*(?:as|is|for|was)\s+(?:(?:a|an|the|his|her|my|their|our|your)\s+)?(?:valid\s+)?(?i:swift|bic)(?![A-Za-z]))")

# cue + letter/digit document numbers (passports, licences) that have no checksum
_RE_DOC_CUE = re.compile(
    r"(?<![A-Za-z])(?:passport|passeport|pasaporte|reisepass|driver'?s?\s?licen[cs]e|driving\s?licen[cs]e|licen[cs]e|"
    r"national\s?id|id\s?card|identity\s?card|voter\s?id|permit|visa)(?:\s?(?:no|number|num|nr|#))?\.?"
    r"(?:\s*(?:is|was|:|=|-|#)\s*|\s+)[\"'(]?([A-Z0-9][A-Z0-9-]{4,19})(?![\w-])", re.I)

# ------------------------------------------------------------------ addresses
_ST_STRONG = (r"(?:main|cross)\sroad|street|st\.|avenue|ave\.?|road|rd\.?|boulevard|blvd\.?|lane|ln\.?|highway|hwy\.?|parkway|pkwy\.?|"
              r"motorway|expressway|turnpike|crescent|terrace")
_ST_WEAK = r"st|drive|dr\.?|court|ct\.?|way|place|pl\.?|close|square|sq\.?|circle|cir\.?|trail|row|walk|gardens|grove|mews|rise|hill|park|nagar|marg|chowk"
_UNIT = r"(?:,?\s(?:apt|apartment|suite|ste|unit|flat|floor|fl|#)\.?\s?#?\w{1,6})?"
_TAIL = (r"(?:,\s?[A-Z][a-z.'-]+(?:\s[A-Z][a-z.'-]+){0,2})?"         # city
         r"(?:,?\s[A-Z]{2}\s\d{5}(?:-\d{4})?|,?\s[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}|,?\s\d{5,6})?")
_RE_ADDR_EN = re.compile(
    r"(?<![\w])(?:(?i:flat|apt|unit|no\.?|plot|house|door)\s?#?\d+[A-Za-z]?,\s)?\d{1,5}[A-Za-z]?(?:\s(?:[NSEW]\.?|north|south|east|west))?"
    r"(?:\s(?:\d{1,3}(?:st|nd|rd|th)|[A-Z][A-Za-z'’.-]*)){1,4}?\s(?i:" + _ST_STRONG + "|" + _ST_WEAK + r")(?![A-Za-z])" + _UNIT + _TAIL)
_RE_ADDR_EN_LOWER = re.compile(
    r"(?<![\w])\d{1,5}[a-z]?(?:\s[a-z'’.-]+){1,3}?\s(?:" + _ST_STRONG + r")(?![A-Za-z])" + _UNIT, re.I)
_RE_ADDR_DE = re.compile(r"(?<![\w])[A-ZÄÖÜ][\wäöüß.-]*(?:stra(?:ß|ss)e|str\.|weg|platz|allee|gasse|ring|damm|ufer)\s\d{1,4}[a-z]?"
                         r"(?:,\s\d{5}\s[A-ZÄÖÜ][\wäöüß-]+)?")
_RE_ADDR_NL = re.compile(r"(?<![\w])[A-Z][\w.-]*(?:straat|laan|plein|gracht|kade|singel|dreef)\s\d{1,4}[a-z]?(?:,\s\d{4}\s?[A-Z]{2}\s[A-Z][\w-]+)?")
_RE_ADDR_ROMANCE = re.compile(
    r"(?<![\w])(?:\d{1,4}(?:\s?bis|\s?ter)?,?\s)?(?:rue|avenue|boulevard|bd|chemin|all[ée]e|impasse|quai|place|calle|avenida|avda\.?|paseo|"
    r"plaza|carrer|via|viale|piazza|corso|rua|travessa|largo)\s(?:d[eu]l?|de\sla|de\slos|des|du|della|di|do|da|dos|das|la|le|les|el)?\s?"
    r"[A-ZÀ-Ý][\wÀ-ÿ'’.-]*(?:\s[A-ZÀ-Ýa-z][\wÀ-ÿ'’.-]*){0,3}(?:,?\s(?:n[º°o]?\.?\s?)?\d{1,4}(?!\d))?(?:,\s\d{4,5}\s[A-ZÀ-Ý][\wÀ-ÿ-]+)?", re.U)
_RE_ADDR_ORDINAL = re.compile(r"(?<![\w])(?:\d{1,5}\s)?(?:(?:North|South|East|West|N|S|E|W)\.?\s)?\d{1,3}(?:st|nd|rd|th)\s"
                              r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Place|Pl|Court|Ct)\b\.?")
_RE_ADDR_ROUTE = re.compile(r"(?<![\w])(?:\d{1,5}\s)?(?:(?:County|State|Farm|Township|Rural)\s(?:Road|Route|Highway|Rd|Rte|Hwy)|Highway|Hwy|Route|Interstate)"
                            r"\s\d{1,4}[A-Z]?(?![\w])")
_RE_PHONE_PAREN = re.compile(r"(?<![\w])\(\d{2,4}\)[ -]?\d{3,5}[ .-]?\d{3,5}(?![\w])")
_RE_POBOX = re.compile(r"(?<![\w])P\.?\s?O\.?\s?Box\s\d{1,7}" + _TAIL, re.I)
_RE_UK_POSTCODE = re.compile(r"(?<![\w])(?:GIR 0AA|[A-PR-UWYZ][A-HK-Y]?\d[A-HJKPS-UW\d]?\s?\d[ABD-HJLNP-UW-Z]{2})(?![\w])")
_RE_CA_POSTCODE = re.compile(r"(?<![\w])[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z]\s\d[ABCEGHJ-NPRSTV-Z]\d(?![\w])")
_RE_US_ZIP = re.compile(r"(?<![\w])(?:[A-Z]{2}\s)?\d{5}-\d{4}(?![\w])|(?<![\w])(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|"
                        r"MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\s\d{5}(?![\w-])")
_RE_NL_POSTCODE = re.compile(r"(?<![\w])[1-9]\d{3}\s[A-Z]{2}(?![\w])")
_RE_POSTAL_CUE = re.compile(r"(?<![A-Za-z])(?:zip(?:\s?code)?|post(?:al)?\s?code|postcode|pin\s?code|pincode|plz|cep|code\spostal|c[óo]digo\spostal|cap)"
                            r"\s*(?:is|:|=|-)?\s*[\"'(]?([A-Z0-9][A-Z0-9 -]{2,9}[A-Z0-9])(?![\w])", re.I)


# Cheap tests that decide whether an expensive pattern can match at all, and on which lines.
_GATE_AT = re.compile(r"[\[({<]\s?at\s?[\])}>]|\s@\s", re.I)
_GATE_DOT = re.compile(r"\sdot\s", re.I)
_GATE_DIGIT_WORDS = re.compile(r"(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)[\s,-]+(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)"
                               r"[\s,-]+(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|double|triple)", re.I)
_GATE_IPV6 = re.compile(r"[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]|::[0-9A-Fa-f]")


def _lines_with(text, gate):
    out, last = [], -1
    for g in gate.finditer(text):
        if g.start() < last:
            continue
        a = text.rfind("\n", 0, g.start()) + 1
        b = text.find("\n", g.end())
        b = len(text) if b < 0 else b
        out.append((a, b))
        last = b
    return out


def _trim(text, s, e):
    while e > s and text[e - 1] in " ,.;:":
        e -= 1
    return s, e


def scan(text, smart=False):
    """All pattern hits in `text` as (start, end, type, kind). May overlap; the caller resolves."""
    out = []
    if "@" in text:
        for m in RE_EMAIL.finditer(text):
            out.append((m.start(), m.end(), "EMAIL", "email"))
        for m in _RE_UPI.finditer(text):
            out.append((m.start(), m.end(), "ID", "in_upi"))
        for m in _RE_HANDLE_CUE.finditer(text):
            out.append((m.start(1), m.end(1), "ID", "in_upi"))
    if _GATE_AT.search(text):
        for a, b in _lines_with(text, _GATE_AT):
            for m in _RE_EMAIL_OBF.finditer(text, a, b):
                out.append((m.start(), m.end(), "EMAIL", "email_obfuscated"))
    if _GATE_DOT.search(text):
        for a, b in _lines_with(text, _GATE_DOT):
            for m in _RE_EMAIL_SPELLED.finditer(text, a, b):
                out.append((m.start(), m.end(), "EMAIL", "email_spelled"))
    if _GATE_DIGIT_WORDS.search(text):
        for a, b in _lines_with(text, _GATE_DIGIT_WORDS):
            for m in _RE_DIGIT_WORDS.finditer(text, a, b):
                out.append((m.start(), m.end(), "PHONE", "digit_words"))
    for m in _RE_IBAN_SPACED.finditer(text):
        if V.iban(m.group()):
            out.append((m.start(), m.end(), "ID", "iban"))
    for m in _RE_NINO_SPACED.finditer(text):
        if " " in m.group() and V.uk_nino(m.group()) and m.group()[:2].isupper():
            out.append((m.start(), m.end(), "ID", "uk_nino"))
    if ":" in text or "-" in text:
        for m in _RE_MAC.finditer(text):
            out.append((m.start(), m.end(), "IP", "mac"))
    if _GATE_IPV6.search(text):
        for m in _RE_IPV6.finditer(text):
            if V.ipv6(m.group()) and m.group() not in ("::1", "::"):
                out.append((m.start(), m.end(), "IP", "ipv6"))
    if "0x" in text:
        for m in _RE_ETH.finditer(text):
            out.append((m.start(), m.end(), "ID", "eth_wallet"))
    for m in _RE_BTC.finditer(text):
        if V.btc_base58(m.group()):
            out.append((m.start(), m.end(), "ID", "btc_wallet"))
    if "1" in text:
        for m in _RE_BECH32.finditer(text):
            out.append((m.start(), m.end(), "ID", "btc_wallet"))
    if "SWIFT" in text or "BIC" in text or "swift" in text or "Swift" in text or "bic" in text:
        for m in _RE_BIC_CUE.finditer(text):
            g = 1 if m.group(1) else 2
            if V.bic(m.group(g)):
                out.append((m.start(g), m.end(g), "ID", "bic"))
    for m in _RE_DOC_CUE.finditer(text):
        v = m.group(1)
        if any(c.isdigit() for c in v) and (v.upper() == v or v.isdigit()):
            out.append((m.start(1), m.end(1), "ID", "passport" if "pass" in m.group().lower()[:10] else "licence"))
    _numeric(text, smart, out)
    _alnum(text, out)

    if "(" in text:
        for m in _RE_PHONE_PAREN.finditer(text):
            if 8 <= sum(c.isdigit() for c in m.group()) <= 13:
                out.append((m.start(), m.end(), "PHONE", "phone"))
    for rx, kind in ((_RE_ADDR_EN, "address"), (_RE_ADDR_DE, "address"), (_RE_ADDR_NL, "address"),
                     (_RE_ADDR_ROMANCE, "address"), (_RE_POBOX, "address"), (_RE_ADDR_ORDINAL, "address"),
                     (_RE_ADDR_ROUTE, "address")):
        for m in rx.finditer(text):
            s, e = _trim(text, m.start(), m.end())
            if kind == "address" and rx is _RE_ADDR_ROMANCE and not any(c.isdigit() for c in text[s:e]) and smart:
                continue        # "via", "place" without a number are too common in tool output
            out.append((s, e, "ADDR", kind))
    for m in _RE_ADDR_EN_LOWER.finditer(text):
        out.append((*_trim(text, m.start(), m.end()), "ADDR", "address"))
    for rx in (_RE_UK_POSTCODE, _RE_CA_POSTCODE, _RE_US_ZIP):
        for m in rx.finditer(text):
            out.append((m.start(), m.end(), "ADDR", "postcode"))
    if not smart:
        for m in _RE_NL_POSTCODE.finditer(text):
            out.append((m.start(), m.end(), "ADDR", "postcode"))
    for m in _RE_POSTAL_CUE.finditer(text):
        v = m.group(1)
        if any(c.isdigit() for c in v):
            out.append((m.start(1), m.end(1), "ADDR", "postcode"))
    return out
