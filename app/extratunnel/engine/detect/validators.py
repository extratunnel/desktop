# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Check-digit validators for identifiers. Pure functions on strings.

Each takes the matched text (separators allowed) and returns True when the
value is structurally valid. They exist to cut false positives: a nine-digit
number is an ABA routing number only if its checksum says so.
"""
from __future__ import annotations

import hashlib
import unicodedata


def digits_of(s):
    """ASCII digits of `s` (full-width and other Unicode digits are folded)."""
    out = []
    for ch in s:
        if ch.isdigit():
            try:
                out.append(str(unicodedata.digit(ch)))
            except (TypeError, ValueError):
                pass
    return "".join(out)


def alnum_of(s):
    return "".join(ch for ch in s if ch.isalnum()).upper()


# ------------------------------------------------------------------- generic
def luhn(s):
    d = digits_of(s)
    if len(d) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = ord(ch) - 48
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_VD = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
       (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
       (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
       (9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
_VP = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
       (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
       (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8))


def verhoeff(s):
    d = digits_of(s)
    c = 0
    for i, ch in enumerate(reversed(d)):
        c = _VD[c][_VP[i % 8][ord(ch) - 48]]
    return bool(d) and c == 0


def mod97(s):
    """ISO 7064 MOD 97-10 as used by IBAN: letters become 10..35."""
    try:
        return int("".join(str(int(ch, 36)) for ch in s)) % 97
    except ValueError:
        return -1


# ---------------------------------------------------------------- payment
def card(s):
    d = digits_of(s)
    return 13 <= len(d) <= 19 and d[0] in "23456" and len(set(d)) > 1 and luhn(d)


_IBAN_LEN = {"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29,
             "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29,
             "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28,
             "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
             "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
             "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29,
             "RO": 24, "RS": 22, "SA": 24, "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TN": 24, "TR": 26,
             "UA": 29, "VA": 22, "VG": 24, "XK": 20}


def iban(s):
    a = alnum_of(s)
    if len(a) < 15 or not a[:2].isalpha() or not a[2:4].isdigit():
        return False
    want = _IBAN_LEN.get(a[:2])
    if want is not None and len(a) != want:
        return False
    return mod97(a[4:] + a[:4]) == 1


_COUNTRIES = set("""AD AE AF AG AL AM AO AR AT AU AZ BA BB BD BE BF BG BH BI BJ BM BN BO BR BS BT BW BY BZ CA CD CF CG
CH CI CL CM CN CO CR CU CV CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FR GA GB GD GE GH GI GM GN GQ GR GT GW GY
HK HN HR HT HU ID IE IL IN IQ IR IS IT JM JO JP KE KG KH KM KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME
MG MK ML MM MN MO MR MT MU MV MW MX MY MZ NA NE NG NI NL NO NP NZ OM PA PE PG PH PK PL PS PT PY QA RO RS RU RW SA SB
SC SD SE SG SI SK SL SM SN SO SR SV SY SZ TD TG TH TJ TM TN TO TR TT TW TZ UA UG US UY UZ VA VE VG VN YE ZA ZM ZW
XK""".split())


def bic(s):
    a = alnum_of(s)
    return len(a) in (8, 11) and a[:4].isalpha() and a[4:6] in _COUNTRIES


def aba(s):
    d = digits_of(s)
    if len(d) != 9:
        return False
    p = int(d[:2])
    if not (1 <= p <= 12 or 21 <= p <= 32 or 61 <= p <= 72 or p == 80):
        return False
    n = [ord(c) - 48 for c in d]
    return (3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5] + n[8])) % 10 == 0


# --------------------------------------------------------------------- US
def us_ssn(s):
    d = digits_of(s)
    if len(d) != 9:
        return False
    area, group, serial = int(d[:3]), int(d[3:5]), int(d[5:])
    return area not in (0, 666) and area < 900 and group != 0 and serial != 0


def us_itin(s):
    d = digits_of(s)
    if len(d) != 9 or d[0] != "9":
        return False
    g = int(d[3:5])
    return 50 <= g <= 65 or 70 <= g <= 88 or 90 <= g <= 92 or 94 <= g <= 99


# --------------------------------------------------------------------- UK
def uk_nino(s):
    a = alnum_of(s)
    if len(a) != 9 or not a[:2].isalpha() or not a[2:8].isdigit() or a[8] not in "ABCD":
        return False
    if a[0] in "DFIQUV" or a[1] in "DFIOQUV":
        return False
    return a[:2] not in ("BG", "GB", "NK", "KN", "TN", "NT", "ZZ")


def uk_nhs(s):
    d = digits_of(s)
    if len(d) != 10:
        return False
    check = 11 - sum((ord(c) - 48) * w for c, w in zip(d[:9], range(10, 1, -1))) % 11
    if check == 11:
        check = 0
    return check != 10 and check == ord(d[9]) - 48


# ----------------------------------------------------------- Canada, Australia
def ca_sin(s):
    d = digits_of(s)
    return len(d) == 9 and d[0] != "8" and len(set(d)) > 1 and luhn(d)


def au_tfn(s):
    d = digits_of(s)
    return len(d) == 9 and sum((ord(c) - 48) * w for c, w in zip(d, (1, 4, 3, 7, 5, 8, 6, 9, 10))) % 11 == 0


def au_abn(s):
    d = digits_of(s)
    if len(d) != 11:
        return False
    n = [ord(c) - 48 for c in d]
    n[0] -= 1
    return sum(a * b for a, b in zip(n, (10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19))) % 89 == 0


def au_medicare(s):
    d = digits_of(s)
    if len(d) not in (10, 11) or d[0] not in "23456":
        return False
    return sum((ord(c) - 48) * w for c, w in zip(d[:8], (1, 3, 7, 9, 1, 3, 7, 9))) % 10 == ord(d[8]) - 48


# ------------------------------------------------------------------ India
def in_aadhaar(s):
    d = digits_of(s)
    return len(d) == 12 and d[0] in "23456789" and verhoeff(d)


def in_pan(s):
    a = alnum_of(s)
    return len(a) == 10 and a[:5].isalpha() and a[5:9].isdigit() and a[9].isalpha() and a[3] in "PCHFATBLJG"


_B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def in_gstin(s):
    a = alnum_of(s)
    if len(a) != 15 or not a[:2].isdigit() or not 1 <= int(a[:2]) <= 38 or a[13] != "Z":
        return False
    total = 0
    for i, ch in enumerate(a[:14]):
        prod = _B36.index(ch) * (2 if i % 2 else 1)
        total += prod // 36 + prod % 36
    return _B36[(36 - total % 36) % 36] == a[14]


# --------------------------------------------------------------------- EU
def de_steuerid(s):
    d = digits_of(s)
    if len(d) != 11 or d[0] == "0":
        return False
    counts = sorted(d[:10].count(c) for c in set(d[:10]))
    if counts[-1] not in (2, 3) or counts.count(1) < 7:
        return False
    product = 10
    for ch in d[:10]:
        t = (ord(ch) - 48 + product) % 10 or 10
        product = (t * 2) % 11
    check = 11 - product
    return (0 if check == 10 else check) == ord(d[10]) - 48


def fr_nir(s):
    a = alnum_of(s)
    if len(a) != 15 or a[0] not in "12378":
        return False
    body = a[:13].replace("2A", "19").replace("2B", "18")
    if not body.isdigit() or not a[13:].isdigit():
        return False
    if not 1 <= int(a[3:5]) <= 12 and not 20 <= int(a[3:5]) <= 42 and not 50 <= int(a[3:5]) <= 99:
        return False
    return 97 - int(body) % 97 == int(a[13:])


_DNI = "TRWAGMYFPDXBNJZSQVHLCKE"


def es_dni(s):
    a = alnum_of(s)
    return len(a) == 9 and a[:8].isdigit() and _DNI[int(a[:8]) % 23] == a[8]


def es_nie(s):
    a = alnum_of(s)
    return len(a) == 9 and a[0] in "XYZ" and a[1:8].isdigit() and _DNI[int(str("XYZ".index(a[0])) + a[1:8]) % 23] == a[8]


_CF_ODD = {}
for _i, _v in enumerate((1, 0, 5, 7, 9, 13, 15, 17, 19, 21)):
    _CF_ODD[str(_i)] = _v
for _c, _v in zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14,
                                                  16, 10, 22, 25, 24, 23)):
    _CF_ODD[_c] = _v


def it_cf(s):
    a = alnum_of(s)
    if len(a) != 16 or not a[:6].isalpha() or not a[15].isalpha() or a[8] not in "ABCDEHLMPRST":
        return False
    total = 0
    for i, ch in enumerate(a[:15]):
        if i % 2 == 0:
            total += _CF_ODD[ch]
        else:
            total += ord(ch) - 48 if ch.isdigit() else ord(ch) - 65
    return chr(65 + total % 26) == a[15]


_VAT_RULES = {
    "AT": lambda b: len(b) == 9 and b[0] == "U" and b[1:].isdigit(),
    "BE": lambda b: len(b) == 10 and b.isdigit() and 97 - int(b[:8]) % 97 == int(b[8:]),
    "BG": lambda b: len(b) in (9, 10) and b.isdigit(),
    "CY": lambda b: len(b) == 9 and b[:8].isdigit() and b[8].isalpha(),
    "CZ": lambda b: len(b) in (8, 9, 10) and b.isdigit(),
    "DE": lambda b: len(b) == 9 and b.isdigit() and b[0] != "0",
    "DK": lambda b: len(b) == 8 and b.isdigit(),
    "EE": lambda b: len(b) == 9 and b.isdigit(),
    "EL": lambda b: len(b) == 9 and b.isdigit(),
    "ES": lambda b: len(b) == 9 and b[1:8].isdigit() and (b[0].isalpha() or b[8].isalpha()),
    "FI": lambda b: len(b) == 8 and b.isdigit(),
    "FR": lambda b: len(b) == 11 and b[2:].isdigit() and (not b[:2].isdigit() or (12 + 3 * (int(b[2:]) % 97)) % 97 == int(b[:2])),
    "GB": lambda b: len(b) in (9, 12) and b.isdigit(),
    "HR": lambda b: len(b) == 11 and b.isdigit(),
    "HU": lambda b: len(b) == 8 and b.isdigit(),
    "IE": lambda b: len(b) in (8, 9) and b[0].isdigit() and b[-1].isalpha() and sum(c.isdigit() for c in b) >= 6,
    "IT": lambda b: len(b) == 11 and b.isdigit() and luhn(b),
    "LT": lambda b: len(b) in (9, 12) and b.isdigit(),
    "LU": lambda b: len(b) == 8 and b.isdigit(),
    "LV": lambda b: len(b) == 11 and b.isdigit(),
    "MT": lambda b: len(b) == 8 and b.isdigit(),
    "NL": lambda b: len(b) == 12 and b[:9].isdigit() and b[9] == "B" and b[10:].isdigit(),
    "PL": lambda b: len(b) == 10 and b.isdigit(),
    "PT": lambda b: len(b) == 9 and b.isdigit(),
    "RO": lambda b: 2 <= len(b) <= 10 and b.isdigit(),
    "SE": lambda b: len(b) == 12 and b.isdigit(),
    "SI": lambda b: len(b) == 8 and b.isdigit(),
    "SK": lambda b: len(b) == 10 and b.isdigit(),
}


def eu_vat(s):
    a = alnum_of(s)
    rule = _VAT_RULES.get(a[:2])
    return bool(rule) and len(a) > 4 and rule(a[2:])


# ------------------------------------------------------------------ Brazil
def br_cpf(s):
    d = digits_of(s)
    if len(d) != 11 or len(set(d)) == 1:
        return False
    n = [ord(c) - 48 for c in d]
    for k in (9, 10):
        if (sum(v * w for v, w in zip(n[:k], range(k + 1, 1, -1))) * 10 % 11) % 10 != n[k]:
            return False
    return True


def br_cnpj(s):
    d = digits_of(s)
    if len(d) != 14 or len(set(d)) == 1:
        return False
    n = [ord(c) - 48 for c in d]
    for k, w in ((12, (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)), (13, (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))):
        r = sum(a * b for a, b in zip(n[:k], w)) % 11
        if (0 if r < 2 else 11 - r) != n[k]:
            return False
    return True


# --------------------------------------------------------------- Singapore
def sg_nric(s):
    a = alnum_of(s)
    if len(a) != 9 or a[0] not in "STFGM" or not a[1:8].isdigit():
        return False
    total = sum((ord(c) - 48) * w for c, w in zip(a[1:8], (2, 7, 6, 5, 4, 3, 2)))
    total += {"S": 0, "T": 4, "F": 0, "G": 4, "M": 3}[a[0]]
    table = "JZIHGFEDCBA" if a[0] in "ST" else "XWUTRQPNMLK" if a[0] in "FG" else "KLJNPQRTUWX"
    idx = total % 11
    return table[idx if a[0] != "M" else 10 - idx] == a[8]


# ----------------------------------------------------------- network / crypto
def ipv4(s):
    parts = s.split(".")
    return len(parts) == 4 and all(p.isdigit() and len(p) <= 3 and int(p) <= 255 and (p == "0" or p[0] != "0")
                                   for p in parts)


def ipv6(s):
    s = s.split("%")[0]
    if s.count("::") > 1 or ":::" in s:
        return False
    parts = s.split(":")
    if "." in parts[-1]:
        if not ipv4(parts[-1]):
            return False
        parts = parts[:-1] + ["0", "0"]
    if "::" in s:
        if len([p for p in parts if p]) > 7:
            return False
    elif len(parts) != 8:
        return False
    hexes = [p for p in parts if p]
    return len(hexes) >= 2 and all(len(p) <= 4 and all(c in "0123456789abcdefABCDEF" for c in p) for p in hexes)


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def btc_base58(s):
    if not 26 <= len(s) <= 35 or s[0] not in "13":
        return False
    n = 0
    for ch in s:
        k = _B58.find(ch)
        if k < 0:
            return False
        n = n * 58 + k
    try:
        raw = n.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def shannon(s):
    """Bits of entropy per character."""
    from math import log2
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum(c / n * log2(c / n) for c in counts.values())
