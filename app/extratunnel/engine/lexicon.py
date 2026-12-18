# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The public vocabulary: the only words that may leave the device in the clear.

A word is public when it is a lowercase entry of an open spell-check
dictionary (including its regular word forms) and is not primarily a personal
name. Proper nouns are capitalised in those dictionaries, so they are excluded
by construction. Everything else is sealed by default.
"""
from __future__ import annotations

import hashlib
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
PROPERNAMES = "/usr/share/dict/propernames"

# A name-like word that is also a very common ordinary word (mark, will, may,
# rose ...) stays public in lowercase. Rarer ones are always treated as names.
COMMON_RANK = 5000

# Modern, business and banking words the dictionaries miss, plus the fragments
# left behind when contractions are split at the apostrophe.
SUPPLEMENT = set("""
email emails internet online offline website websites web app apps software hardware
login logins logout username usernames signup laptop laptops smartphone smartphones
database databases spreadsheet spreadsheets dashboard dashboards workflow workflows
netbanking fintech blockchain crypto startup startups onboarding offboarding
okay ok hi hello hey thanks please sorry yeah yes no
anymore anytime meantime paperwork lifestyle makeup cellphone tv
vs etc eg ie aka asap fyi
st nd rd th
t s d m ll re ve don isn doesn didn wasn weren hasn haven hadn wouldn couldn shouldn aren ain won shan mustn needn
repayment repayments prepayment overdraft overdrafts chargeback chargebacks
disbursal disbursals instalment instalments emi emis tenor
kyc aml lakh lakhs lac lacs crore crores paise
passbook chequebook checkbook
json csv pdf api url html xml sql dataset datasets
ssn dob usd eur gbp inr aud cad sgd iban vat nino itin ein upi ifsc gstin pan aadhaar cvv cvc otp pin
am pm id ids ok vs faq hr ceo cfo cto
""".split())

# File extensions that may follow a dot in the clear ("config.py", "report.csv").
FILE_EXTS = set("""
py pyi ipynb js jsx mjs cjs ts tsx json jsonl yaml yml toml ini cfg conf env xml html htm css scss less md rst txt csv tsv
log sql sh bash zsh ps1 bat cmd c h cc cpp hpp cs java kt kts scala go rs rb php pl swift m mm r jl lua dart ex exs erl hs
vue svelte lock sum mod gradle tf tfvars hcl proto graphql gql pdf doc docx xls xlsx ppt pptx odt ods png jpg jpeg gif svg
webp ico bmp tiff mp3 mp4 wav mov avi mkv zip tar gz tgz bz2 xz rar jar war whl egg deb rpm dmg exe dll so dylib bin dat db
sqlite parquet avro orc pkl npy npz onnx pt pth ckpt safetensors bak tmp swp pem crt cer key pub csr map min test spec
""".split())

# Code tokens that are never names: the three constants every language has, and upper-case
# keywords. Exact case, public in every mode. Kept short: "Long", "Path" or "Process" can be names.
CODE_PROPER = set("""
None True False Null NULL Nil NaN
SELECT FROM WHERE AND OR NOT IN IS AS ON JOIN LEFT RIGHT INNER OUTER FULL CROSS GROUP BY ORDER HAVING LIMIT OFFSET UNION ALL
DISTINCT INSERT INTO VALUES UPDATE SET DELETE CREATE TABLE INDEX VIEW DROP ALTER ADD COLUMN PRIMARY FOREIGN KEY REFERENCES
DEFAULT CONSTRAINT UNIQUE CHECK IF EXISTS BEGIN COMMIT ROLLBACK CASE WHEN THEN ELSE END COUNT SUM AVG MIN MAX ASC DESC LIKE
BETWEEN TRUE FALSE INTEGER TEXT VARCHAR BOOLEAN TIMESTAMP TIMESTAMPTZ BIGINT BIGSERIAL SERIAL JSONB NUMERIC INTERVAL NOW
GET POST PUT PATCH HEAD OPTIONS HTTP HTTPS TCP UDP DNS TLS SSL SSH URI UUID UTF ASCII README TODO FIXME NOTE WARNING INFO
DEBUG WARN ERROR FATAL TRACE CRITICAL EOF OK FAIL PASS PASSED FAILED SKIPPED RUN CMD COPY WORKDIR EXPOSE ENV ARG ENTRYPOINT
""".split())


# Exact-case tokens that are always public: calendar words, honorifics, public
# countries / languages, and industry acronyms. A tenant extends this list.
PUBLIC_PROPER = set("""
I
Monday Tuesday Wednesday Thursday Friday Saturday Sunday
Mon Tue Tues Wed Thu Thur Thurs Fri Sat Sun
January February March April May June July August September October November December
Jan Feb Mar Apr Jun Jul Aug Sep Sept Oct Nov Dec
Mr Mrs Ms Miss Dr Prof Sir Madam Shri Smt Mx
India Indian English Hindi American European British US USA UK EU
RBI SEBI IRDAI GDPR DPDP KYC AML EMI EMIs GST TDS PAN Aadhaar UPI NEFT RTGS IMPS IFSC OTP CVV PIN
ATM NPA FOIR IBAN SWIFT ACH FD RD NBFC MSME SME FY ROI APR
CEO CFO COO CTO HR IT AI PDF CSV JSON XML SQL API URL FAQ ID IDs OK TBD ASAP FYI PS NB
AM PM IST UTC GMT INR USD EUR GBP Rs
Ltd Pvt Inc LLP LLC Corp Co
Q1 Q2 Q3 Q4 H1 H2
Subject Re Dear Regards Sincerely Thanks Thank Hi Hello Note Attention Date Ref Reference
Branch Manager Director Officer Executive Head Team Department Customer Client Account Loan
Payment Reminder Invoice Receipt Statement Policy Agreement Schedule Clause Section Annexure
Appendix Borrower Lender Guarantor Party Parties Bank Company Board Committee Government Court
Act Rule Rules Regulation Regulations Terms Conditions Total Amount Balance Due Interest
Principal Fee Fees Tax Name Address Phone Email Mobile Number No Yes Signature Signed
SSN DOB ITIN EIN NHS NINO VAT TIN CPF CNPJ NRIC BIC ABA CVC IP MAC DL NI SIN TFN ABN GSTIN PIN ZIP
CEO CFO VP SVP EVP MD GM PO PR QA UI UX
""".split())

HONORIFICS = {"mr", "mrs", "ms", "miss", "dr", "prof", "sir", "madam", "shri", "smt", "mx"}

# Words that end an organisation name. A capitalised run before one is sealed.
ORG_CUES = set("""
Ltd Limited Pvt Private Inc Incorporated LLP LLC Corp Corporation Co Company Bank
Industries Enterprises Traders Associates Group Holdings Solutions Technologies
Services Textiles Motors Foods Finance Capital Ventures Partners Trust Foundation
University College School Hospital Hotel Stores Agencies Exports Imports
""".split())
ORG_CUES_LOWER = {c.lower() for c in ORG_CUES}

# Company-form words that stay readable even inside a sealed company name.
ORG_KEEP = {"ltd", "limited", "pvt", "private", "inc", "incorporated", "llp", "llc", "corp", "corporation", "co",
            "company", "gmbh", "plc", "sa", "ag", "bv", "nv", "srl", "pty"}

# Legal suffixes that mark a company name however the text is typed.
LEGAL_SUFFIXES = {"ltd", "pvt", "inc", "llp", "llc", "corp"}

# Words that are overwhelmingly names even though a dictionary lists them, and
# common names the bundled (Western) name lists miss. A production build ships
# large multi-locale gazetteers instead of this short list.
EXTRA_NAMES = set("""
john jack harry jerry peter tony jimmy josh ken lee dan ted tom ben sam jim joe
raj khan singh patel anil sunil ram shyam ravi kiran gita sita mohan rani raja
amit ajay vijay sanjay deep jai dev om hari bala mani moti lal das sen roy rao nair
jain bose gill sahib begum baba devi kumar sharma verma gupta mehta shah iyer reddy sheikh
""".split())


def _read_lines(path):
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return [line.strip() for line in fh if line.strip()]


def _read_words(name):
    """Whitespace-separated words of a data file; lines starting with # are comments."""
    path = os.path.join(DATA, name)
    if not os.path.exists(path):
        return set()
    words = set()
    for line in _read_lines(path):
        if not line.startswith("#"):
            words.update(w.lower() for w in line.split())
    return words


def _plain(word):
    return word.isalpha() and word.isascii() and word == word.lower()


def _expand_dictionary(name):
    """All lowercase word forms a Hunspell dictionary accepts (stems + affix rules)."""
    rules = {"PFX": {}, "SFX": {}}
    for line in _read_lines(os.path.join(DATA, name + ".aff")):
        parts = line.split()
        if not parts or parts[0] not in rules or len(parts) < 4:
            continue
        kind, flag = parts[0], parts[1]
        if len(parts) == 4 and parts[2] in "YN" and parts[3].isdigit():
            rules[kind][flag] = (parts[2] == "Y", [])
            continue
        if flag not in rules[kind]:
            continue
        strip = "" if parts[2] == "0" else parts[2]
        add = parts[3].split("/")[0]
        add = "" if add == "0" else add
        cond = parts[4] if len(parts) > 4 else "."
        try:
            rx = re.compile(cond + "$" if kind == "SFX" else "^" + cond)
        except re.error:
            continue
        rules[kind][flag][1].append((strip, add, rx))

    words = set()
    for line in _read_lines(os.path.join(DATA, name + ".dic"))[1:]:
        entry = line.split()[0]
        stem, _, flags = entry.partition("/")
        if not _plain(stem):
            continue
        forms, suffixed = [stem], []
        for flag in flags:
            cross, table = rules["SFX"].get(flag, (False, []))
            for strip, add, rx in table:
                if stem.endswith(strip) and rx.search(stem):
                    suffixed.append((stem[:len(stem) - len(strip)] + add, cross))
        forms += [f for f, _ in suffixed]
        for flag in flags:
            cross, table = rules["PFX"].get(flag, (False, []))
            for strip, add, rx in table:
                if stem.startswith(strip) and rx.search(stem):
                    forms.append(add + stem[len(strip):])
                    if cross:
                        forms += [add + f[len(strip):] for f, fcross in suffixed if fcross]
        words.update(f for f in forms if _plain(f))
    return words


class Lexicon:
    def __init__(self):
        self.heads = _expand_dictionary("en_US") | _expand_dictionary("en_GB")
        self.rank = {}
        for i, line in enumerate(_read_lines(os.path.join(DATA, "en_50k.txt"))):
            word = line.split()[0]
            if word.isalpha() and word.isascii():
                self.rank.setdefault(word.lower(), i)

        names = set(EXTRA_NAMES)
        for fname in ("first_names.txt", "surnames.txt"):
            names.update(w.lower() for w in _read_lines(os.path.join(DATA, fname)))
        self.first_names = {w.lower() for w in _read_lines(os.path.join(DATA, "first_names.txt"))}
        names.update(_read_words("names_global.txt"))
        if os.path.exists(PROPERNAMES):
            names.update(w.lower() for w in _read_lines(PROPERNAMES))
        self.names = names
        self.code_words = _read_words("code_words.txt")       # public in every mode
        self.tech = _read_words("tech_names.txt") | self.code_words    # also public in smart mode
        self._cache = {}
        self._smart_cache = {}
        digest = hashlib.sha256()
        for part in (self.heads, names, SUPPLEMENT, PUBLIC_PROPER, EXTRA_NAMES, self.code_words, self.tech,
                     FILE_EXTS, CODE_PROPER):
            digest.update("\n".join(sorted(part)).encode())
        self.version = digest.hexdigest()[:16]

    def _compute(self, w):
        if w in EXTRA_NAMES:
            return False
        if w in SUPPLEMENT or w in self.code_words or (len(w) == 1 and w.isascii() and w.isalpha()):
            return True
        if w not in self.heads:
            return False
        if w in self.names and self.rank.get(w, 10 ** 9) > COMMON_RANK:
            return False
        return True

    def is_public(self, lower_word):
        hit = self._cache.get(lower_word)
        if hit is None:
            hit = self._cache[lower_word] = self._compute(lower_word)
        return hit

    def is_name(self, lower_word):
        return lower_word in self.names

    def is_tech(self, lower_word):
        return lower_word in self.tech

    def in_dictionary(self, lower_word):
        return lower_word in self.heads

    def smart_name(self, lower_word):
        """Smart mode: is this lowercase word, on its own, enough evidence of a name?
        Only words that are on a name list, are not dictionary or technical words, and
        are long enough not to collide with short identifiers."""
        hit = self._smart_cache.get(lower_word)
        if hit is None:
            hit = self._smart_cache[lower_word] = lower_word not in self.tech and (
                (len(lower_word) >= 3 and lower_word in EXTRA_NAMES)
                or (len(lower_word) >= 4 and lower_word in self.names and lower_word not in self.heads
                    and lower_word not in SUPPLEMENT))
        return hit

    def is_clear(self, token):
        """Verifier rule: may this exact token appear outbound in the clear?"""
        return token in PUBLIC_PROPER or token in CODE_PROPER or self.is_public(token.lower())


_LEX = None


def get_lexicon():
    global _LEX
    if _LEX is None:
        _LEX = Lexicon()
    return _LEX
