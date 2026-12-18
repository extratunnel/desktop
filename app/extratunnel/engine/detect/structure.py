# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Structure-aware detection for tool output: delimited tables, key/value
pairs (JSON, YAML, .env, "Name: value" forms) and user names inside paths.

The header of a column, or the key of a pair, says what the values are. A
column called full_name holds names whether or not any word in it is on a
name list; a column called balance_usd holds money even when the cells are
bare decimals.
"""
from __future__ import annotations

import re

_PIECE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")

_NAME_QUAL = set("first last full middle given family sur maiden legal customer client employee contact holder owner "
                 "beneficiary payee payer patient member person company org organisation organization business vendor "
                 "supplier merchant bank branch father mother spouse nominee guardian manager author sender recipient "
                 "cardholder account billing shipping display user staff agent rep student teacher doctor tenant "
                 "landlord borrower lender guarantor applicant insured driver passenger emergency partner director "
                 "signatory reviewer assignee creator approver buyer seller".split())
_NAME_WORDS = set("surname firstname lastname fullname forename givenname familyname customer client employee beneficiary "
                  "payee payer patient cardholder holder owner nominee guardian signatory borrower lender guarantor "
                  "author sender recipient assignee reviewer manager employer company organisation organization vendor "
                  "supplier merchant city town village suburb locality applicant insured tenant landlord approver "
                  "buyer seller contact director promoter".split())
_MONEY_WORDS = set("balance amount amt salary wage wages income revenue payment fee fees price cost subtotal debit "
                   "deposit withdrawal principal emi premium outstanding tax bonus ctc compensation earnings turnover "
                   "refund arrears payout networth paid owed overdue invoice_amount mrp rent".split())
_MONEY_WITH_CUR = set("total credit limit value sum charge charges due net gross loan".split())
_CUR_CODES = {"usd": "USD", "inr": "INR", "eur": "EUR", "gbp": "GBP", "aud": "AUD", "cad": "CAD", "sgd": "SGD",
              "jpy": "JPY", "aed": "AED", "brl": "BRL", "chf": "CHF", "cny": "CNY", "rupees": "INR", "dollars": "USD",
              "euros": "EUR", "pounds": "GBP", "rs": "INR"}
_ID_WORDS = set("ssn sin nino pan aadhaar aadhar passport license licence iban routing swift bic ifsc tin itin ein vat "
                "gstin gst nhs medicare tfn abn cpf cnpj nric dni nie imei vin mrn upi vpa micr bsb curp rfc pesel bsn "
                "nif cif crn insurance".split())
_ID_QUAL = set("account acct card policy member tax national customer client employee patient passport license licence "
               "voter ration claim loan folio registration".split())
_PHONE_WORDS = set("phone mobile tel telephone fax cell cellphone msisdn whatsapp".split())
_ADDR_WORDS = set("address addr street zip zipcode postcode postal pincode".split())
_SECRET_WORDS = set("password passwd pwd passphrase passcode secret token apikey pin mpin tpin cvv cvc otp".split())
_DOB_WORDS = set("dob birth birthday birthdate born".split())
_USER_WORDS = set("username login userid handle uid".split())


def pieces(name):
    return [p.lower() for p in _PIECE.findall(name)]


def classify_key(name):
    """What a header or key says about its values.

    Returns (kind, extra) with kind in: NAME, NAME?, AMT, AMT?, ID, CARD, PHONE,
    EMAIL, ADDR, DATE, SECRET, USER, IP or None. "NAME?" is the bare word
    "name" (often not a person); "AMT?" needs a money-looking value.
    """
    ps = pieces(name)
    if not ps or len(ps) > 6:
        return None, None
    S = set(ps)
    joined = "".join(ps)
    cur = next((_CUR_CODES[p] for p in ps if p in _CUR_CODES), None)
    if S & _SECRET_WORDS or joined in ("apikey", "accesskey", "secretkey", "privatekey", "clientsecret"):
        return "SECRET", None
    if S & {"email", "mail"} or joined == "emailaddress":
        return "EMAIL", None
    if S & _PHONE_WORDS:
        return "PHONE", None
    if S & _DOB_WORDS:
        return "DATE", None
    if "card" in S and (S & {"number", "no", "num", "pan"} or ps == ["card"] or joined in ("creditcard", "debitcard", "cardnumber")):
        return "CARD", None
    if S & _ID_WORDS and not S & {"type", "kind", "status", "enabled", "required", "valid", "verified", "rate", "percent"}:
        return "ID", None
    if S & _ID_QUAL and S & {"number", "no", "num", "nr"}:
        return "ID", None
    if ps in (["account"], ["acct"], ["a", "c"]):
        return "ID", None
    if S & _ADDR_WORDS and not S & {"ip", "mac", "email", "mail", "web", "url", "wallet", "memory", "bus", "host"}:
        return "ADDR", None
    if "ip" in S or joined in ("ipaddress", "ipaddr", "remoteaddr", "clientip"):
        return "IP", None
    if S & _USER_WORDS or joined in ("username", "userid", "loginid"):
        return "USER", None
    if "name" in S or "names" in S:
        if S & _NAME_QUAL and not S & {"file", "host", "domain", "table", "column", "field", "class", "method", "function",
                                       "event", "queue", "bucket", "service", "image", "container", "package", "module",
                                       "db", "database", "schema", "index", "key", "tag", "repo", "branch", "project",
                                       "product", "item", "plan", "role", "group", "type", "kind", "app", "env", "job",
                                       "task", "topic", "stream", "cluster", "node", "pod", "resource", "metric", "test"}:
            if S & {"user", "account", "display"} and not S & (_NAME_QUAL - {"user", "account", "display"}):
                return ("USER", None) if "user" in S else ("NAME?", None)
            return "NAME", None
        if ps in (["name"], ["names"]):
            return "NAME?", None
        return None, None
    if S & _NAME_WORDS and len(ps) <= 2 and not S & {"id", "ids", "no", "number", "num", "count", "type", "status", "code",
                                                     "key", "ref", "segment", "tier", "since", "at", "date"}:
        return "NAME", None
    if S & _MONEY_WORDS and not S & {"id", "type", "status", "method", "mode", "date", "count", "code", "ref", "terms",
                                     "rate", "percent", "pct", "schedule", "day", "days", "currency", "gateway", "plan"}:
        return "AMT", cur
    if cur and (S & _MONEY_WITH_CUR or len(ps) <= 2):
        return "AMT", cur
    if S & _MONEY_WITH_CUR and S & {"amount", "credit", "loan", "invoice", "order", "bill"} and len(S) >= 2:
        return "AMT?", cur
    return None, None


# ------------------------------------------------------------------- tables
_SEP_LINE = re.compile(r"^[\s|+:=-]*-{2,}[\s|+:=-]*$")
_HEADER_CELL = re.compile(r"[A-Za-z][A-Za-z0-9_ .#/()%-]{0,40}")


def _split_cells(line, base, delim):
    """Cells of one line as (start, end) offsets into the whole text, trimmed of spaces and quotes."""
    cells, i, n, start, in_q = [], 0, len(line), 0, False
    while i <= n:
        ch = line[i] if i < n else None
        if ch == '"' and delim == ",":
            in_q = not in_q
        if ch is None or (ch == delim and not in_q):
            s, e = start, i
            while s < e and line[s] in " \t":
                s += 1
            while e > s and line[e - 1] in " \t\r":
                e -= 1
            if e - s >= 2 and line[s] == line[e - 1] and line[s] in "\"'":
                s, e = s + 1, e - 1
            cells.append((base + s, base + e))
            start = i + 1
        i += 1
    return cells


def _count(line, delim):
    if delim != ",":
        return line.count(delim)
    n, in_q = 0, False
    for ch in line:
        if ch == '"':
            in_q = not in_q
        elif ch == "," and not in_q:
            n += 1
    return n


def tables(text):
    """Delimited blocks. Each: {"kinds": [(kind, extra) per column] or None, "rows": [[(s, e), ...], ...],
    "header": bool}. `rows` excludes the header row; with a header, "head" holds its cells."""
    out = []
    lines, pos = [], 0
    for line in text.split("\n"):
        lines.append((pos, line))
        pos += len(line) + 1
    i, n = 0, len(lines)
    while i < n:
        base, line = lines[i]
        best = None
        if len(line) >= 3:
            for delim, need in (("\t", 1), ("|", 2), (",", 2), (";", 2)):
                c = _count(line, delim)
                if c >= need and (best is None or c > best[1]):
                    best = (delim, c)
        if best is None:
            i += 1
            continue
        delim, c = best
        j = i + 1
        block = [i]
        while j < n:
            lj = lines[j][1]
            if _count(lj, delim) == c and lj.strip():
                block.append(j)
            elif _SEP_LINE.match(lj) and lj.strip() and delim == "|":
                pass
            else:
                break
            j += 1
        if len(block) >= 2:
            rows = [_split_cells(lines[k][1], lines[k][0], delim) for k in block]
            if delim == "|":       # markdown rows start and end with a pipe: drop the empty edge cells
                rows = [[cell for cell in r] for r in rows]
            head = rows[0]
            texts = [text[s:e] for s, e in head]
            simple = sum(1 for t in texts if t == "" or (_HEADER_CELL.fullmatch(t) and len(t.split()) <= 4))
            kinds = [classify_key(t) for t in texts]
            is_header = simple == len(texts) and sum(1 for t in texts if t and not any(ch.isdigit() for ch in t)) >= max(2, len(texts) - 1)
            if is_header and any(k for k, _ in kinds):
                out.append({"kinds": kinds, "rows": rows[1:], "header": True, "delim": delim, "head": head})
            else:
                out.append({"kinds": None, "rows": rows, "header": False, "delim": delim})
            i = j
        else:
            i += 1
    return out


# --------------------------------------------------------------- key / value
RE_KV = re.compile(
    r"(?:(?<=^)|(?<=[\s{,(\[;|*]))([\"']?)([A-Za-z_][A-Za-z0-9_.\-]{0,48}|[A-Z][A-Za-z']{0,20}(?: (?:of |de )?[A-Za-z][A-Za-z']{0,20}){0,3})\1"
    r"\*{0,2}[ \t]*(?:=>|:=|=|:)\*{0,2}[ \t]*"
    r"(?:\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'|([^\s,;{}\[\]\"'|*][^,;\n{}\[\]|]*))", re.M)


def key_values(text):
    """(kind, extra, value_start, value_end, quoted) for pairs whose key says something."""
    out = []
    for m in RE_KV.finditer(text):
        kind, extra = classify_key(m.group(2))
        if not kind:
            continue
        for g in (3, 4, 5):
            if m.group(g) is not None:
                s, e = m.span(g)
                break
        else:
            continue
        while e > s and text[e - 1] in " \t\r":
            e -= 1
        if e > s:
            out.append((kind, extra, s, e, g != 5))
    return out


# ------------------------------------------------------------ user names in paths
RE_PATH_USER = re.compile(r"(?:(?<![\w])/(?:Users|home|export/home)/|(?<![\w])[A-Za-z]:[\\/]{1,2}Users[\\/]{1,2}|\\\\Users\\\\|(?<=\s)~)"
                          r"([^/\\\s:\"'<>|*?,;)(]{1,64})", re.I)
_SYSTEM_USERS = set("shared public default root ubuntu ec2-user runner admin administrator user username users me you "
                    "app node vscode circleci docker git jenkins www-data www nobody guest all default.migrated "
                    "runneradmin codespace gitpod build ci deploy vagrant pi opc centos debian azureuser "
                    "<user> <username> $user %username% ${user} name yourname your_name".split()) | {"all users"}


def path_users(text):
    out = []
    for m in RE_PATH_USER.finditer(text):
        seg = m.group(1)
        if seg.lower() in _SYSTEM_USERS or seg.startswith(("$", "%", "<", "{", ".")) or not any(c.isalpha() for c in seg):
            continue
        out.append((m.start(1), m.end(1)))
    return out
