# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Credential detectors: known key formats, private-key blocks, connection
strings, bearer tokens, values assigned to secret-looking names, and
high-entropy strings.

`scan(text, smart)` returns (start, end, type, kind) with type SECRET, or ID
for the user-name part of a connection string.
"""
from __future__ import annotations

import re

from .validators import shannon

# Published key shapes. Prefix + body; the value is opaque either way.
_KEYS = [
    ("aws_access_key", r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9]{20,255}"),
    ("github_fine_pat", r"github_pat_[A-Za-z0-9_]{22,255}"),
    ("gitlab_token", r"gl(?:pat|dt|rt|cbt|ptt|ft|soat|imt|agent)-[A-Za-z0-9_-]{20,}"),
    ("slack_token", r"xox[abeoprs]-[A-Za-z0-9-]{10,}"),
    ("slack_app_token", r"xapp-\d-[A-Za-z0-9-]{10,}"),
    ("stripe_key", r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}"),
    ("stripe_webhook", r"whsec_[A-Za-z0-9]{16,}"),
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("openai_key", r"sk-(?:proj|svcacct|admin|None)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}"),
    ("generic_sk", r"(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}"),
    ("google_api_key", r"AIza[0-9A-Za-z_-]{35}"),
    ("google_oauth", r"ya29\.[0-9A-Za-z_-]{20,}"),
    ("gcp_service_key_id", r"\"private_key_id\"\s*:\s*\"[0-9a-f]{40}\""),
    ("sendgrid_key", r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
    ("twilio_key", r"(?:SK|AC)[0-9a-f]{32}"),
    ("npm_token", r"npm_[A-Za-z0-9]{36}"),
    ("pypi_token", r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}"),
    ("huggingface_token", r"hf_[A-Za-z0-9]{30,}"),
    ("digitalocean_token", r"do[opr]_v1_[a-f0-9]{64}"),
    ("shopify_token", r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"),
    ("mailgun_key", r"key-[0-9a-f]{32}"),
    ("telegram_bot", r"\d{8,10}:AA[A-Za-z0-9_-]{33}"),
    ("square_token", r"sq0(?:atp|csp)-[A-Za-z0-9_-]{22,}"),
    ("databricks_token", r"dapi[0-9a-f]{32}"),
    ("linear_key", r"lin_api_[A-Za-z0-9]{40}"),
    ("age_secret_key", r"AGE-SECRET-KEY-1[0-9A-Z]{58}"),
    ("jwt", r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
]
RE_KEYS = re.compile(r"(?<![A-Za-z0-9_-])(?:" + "|".join("(?P<%s>%s)" % (n, rx) for n, rx in _KEYS) + r")(?![A-Za-z0-9_-])")
# The combined pattern is slow on large inputs (every alternative is tried at every position),
# so the scan first asks, with plain substring tests, which key families can be present at all.
_KEY_GATES = [(("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA"), "aws_access_key"),
              (("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), "github_token"), (("github_pat_",), "github_fine_pat"),
              (("glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glft-", "glsoat-", "glimt-", "glagent-"), "gitlab_token"),
              (("xox",), "slack_token"), (("xapp-",), "slack_app_token"),
              (("sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_"), "stripe_key"), (("whsec_",), "stripe_webhook"),
              (("sk-ant-",), "anthropic_key"), (("sk-",), "openai_key"), (("sk-", "pk-", "rk-"), "generic_sk"),
              (("AIza",), "google_api_key"), (("ya29.",), "google_oauth"), (("private_key_id",), "gcp_service_key_id"),
              (("SG.",), "sendgrid_key"), (("SK", "AC"), "twilio_key"), (("npm_",), "npm_token"), (("pypi-",), "pypi_token"),
              (("hf_",), "huggingface_token"), (("dop_v1_", "doo_v1_", "dor_v1_"), "digitalocean_token"),
              (("shpat_", "shpca_", "shppa_", "shpss_"), "shopify_token"), (("key-",), "mailgun_key"), ((":AA",), "telegram_bot"),
              (("sq0",), "square_token"), (("dapi",), "databricks_token"), (("lin_api_",), "linear_key"),
              (("AGE-SECRET-KEY-",), "age_secret_key"), (("eyJ",), "jwt")]
_KEY_RX = {n: re.compile(r"(?<![A-Za-z0-9_-])(?:%s)(?![A-Za-z0-9_-])" % rx) for n, rx in _KEYS}
_SECRET_GATE = re.compile(r"pass|pwd|secret|token|key|auth|credential|bearer|cookie|session|pin|cvv|cvc|otp", re.I)
RE_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)
# scheme://user:password@host — the classic place a password hides
RE_CONN = re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,30})://([^\s:/@\"'<>]{1,128}):([^\s/@\"'<>]{1,256})@([A-Za-z0-9.\-_\[\]:]+)")
# Key=value;Key=value connection strings (ADO.NET, Azure storage). The key must sit next to a semicolon,
# so that `password = body.get("password")` in source code is not mistaken for one.
RE_AZURE_CONN = re.compile(r"(?:(?<=;)|(?<=; ))(?:AccountKey|SharedAccessKey|SharedAccessSignature|Password|Pwd|PWD|password|pwd)=([^;\s\"']{6,})"
                           r"|(?<![A-Za-z0-9_])(?:AccountKey|SharedAccessKey|SharedAccessSignature|Password|Pwd|PWD)=([^;\s\"']{6,})(?=;)")
RE_AUTH_HEADER = re.compile(r"(?<![A-Za-z])(?:Bearer|Basic|Token|Digest)\s+([A-Za-z0-9._~+/=-]{16,})(?![A-Za-z0-9])")
RE_URL_SECRET = re.compile(r"[?&](?:api[_-]?key|apikey|key|token|access[_-]?token|auth|secret|signature|sig|password|pwd)=([^&\s\"'#<>]{6,})", re.I)

_SECRET_WORD = (r"pass(?:word|wd|phrase|code)?|pwd|secret|token|api[_ -]?key|apikey|access[_ -]?key|private[_ -]?key|signing[_ -]?key|"
                r"encryption[_ -]?key|master[_ -]?key|client[_ -]?secret|auth(?:orization)?|credential|credentials|bearer|cookie|session[_ -]?id|"
                r"pin|mpin|tpin|cvv|cvc|cvv2|otp|totp|passkey|recovery[_ -]?code|license[_ -]?key|licence[_ -]?key|key")
# name [:=] value  — in code, config and JSON. The name must END in a secret word.
RE_ASSIGN = re.compile(
    r"(?<![A-Za-z0-9])([\"']?)((?:[A-Za-z0-9]+[_.\- ]){0,5}?(?:" + _SECRET_WORD + r")(?:[_ ](?:id|value|hint|string|str|b64|hex))?)\1"
    r"(\s*(?:=>|:=|=|:)\s*)"
    r"(?:\"((?:[^\"\\\n]|\\.){1,4096})\"|'((?:[^'\\\n]|\\.){1,4096})'|`([^`\n]{1,4096})`|([^\s,;\"'`)\]}]{1,4096}))", re.I)
# "password is hunter2", "pin 4821" — prose without a separator
RE_PROSE = re.compile(r"(?<![A-Za-z0-9_])(password|passcode|passphrase|pwd|pin|mpin|tpin|cvv|cvc|otp|secret|api[ _-]?key|token)"
                      r"(?:\s+(?:hint|code|number))?(\s+(?:is|was)\s+|\s+)([^\s,;\"'=:]+)", re.I)
_NOT_A_VALUE = {"none", "null", "nil", "true", "false", "undefined", "required", "optional", "string", "str", "int", "bool",
                "changeme", "redacted", "hidden", "xxx", "xxxx", "xxxxx", "todo", "tbd", "yes", "no", "self", "this", "env", "os"}
_CODEY = re.compile(r"^(?:[A-Za-z_][\w]*\s*[(\[.]|\$\{?[A-Za-z_]|\{\{|<[A-Za-z_ -]+>$|%\(|process\.env|os\.environ|getenv|env\(|vault:|secretsmanager|\*{3,}|x{4,}$)")
_HIGH_ENTROPY = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,512}={0,2}(?![A-Za-z0-9+/_-])")
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")


_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


_UUID_INSIDE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _wordy(value) -> bool:
    """A long name built from words (a tool's name such as mcp__mail__send_message_draft, a slug, a folder path
    flattened with dashes) is an identifier, not a random string. Swapping it for a made-up one breaks the app that
    sent it. A record id on its own (a UUID) is the same: a secret only when something calls it one, and the
    labelled-secret rules above catch that."""
    value = _UUID_INSIDE.sub("", value)                 # a slug that ends in a record id is still a slug
    parts = [p for p in re.split(r"[_\-./:]+", value) if p]
    if len(parts) < 3:
        return False
    words = sum(len(p) for p in parts if len(p) >= 2 and p.isalpha() and (p.islower() or p.istitle() or p.isupper()))
    return words >= 0.6 * sum(len(p) for p in parts)


def looks_random(value, min_len=20):
    """True for strings that look machine-generated (keys, tokens)."""
    if len(value) < min_len or " " in value:
        return False
    classes = sum((any(c.islower() for c in value), any(c.isupper() for c in value), any(c.isdigit() for c in value)))
    if _HEX_ONLY.fullmatch(value):
        return False            # hashes and commit ids; sealed only when a cue names them a secret
    return classes >= 2 and shannon(value) >= 3.6


def _value_ok(value, quoted, name, smart):
    v = value.strip()
    if len(v) < 3 or v.lower() in _NOT_A_VALUE:
        return False
    if not quoted and _CODEY.match(v):
        return False
    if smart and not quoted and v.replace("_", "").isalpha() and v.islower() and "_" in v:
        return False            # password = user_input
    return True


def scan(text, smart=False):
    out = []
    if "-----BEGIN" in text:
        for m in RE_PEM.finditer(text):
            out.append((m.start(), m.end(), "SECRET", "pem_private_key"))
    for literals, name in _KEY_GATES:
        if any(lit in text for lit in literals):
            for m in _KEY_RX[name].finditer(text):
                out.append((m.start(), m.end(), "SECRET", name))
    if "://" in text:
        for m in RE_CONN.finditer(text):
            if m.group(1).lower() in ("http", "https") and len(m.group(3)) < 3:
                continue
            out.append((m.start(3), m.end(3), "SECRET", "connection_password"))
            if m.group(2).lower() not in ("user", "username", "root", "admin", "postgres", "git", "deploy", "oauth2", "x-access-token"):
                out.append((m.start(2), m.end(2), "ID", "connection_user"))
            host = m.group(4).split(":")[0]
            if "." in host and host not in ("127.0.0.1", "0.0.0.0") and not host.endswith((".example.com", ".example.org", ".local")):
                out.append((m.start(4), m.start(4) + len(host), "URL", "connection_host"))
        for m in RE_URL_SECRET.finditer(text):
            out.append((m.start(1), m.end(1), "SECRET", "url_secret"))
    if ";" in text:
        for m in RE_AZURE_CONN.finditer(text):
            g = 1 if m.group(1) is not None else 2
            if not _CODEY.match(m.group(g)) and m.group(g).lower() not in _NOT_A_VALUE:
                out.append((m.start(g), m.end(g), "SECRET", "connection_password"))
    for m in RE_AUTH_HEADER.finditer(text):
        out.append((m.start(1), m.end(1), "SECRET", "auth_header"))
    # only lines that mention a secret-like word are worth the expensive patterns
    lines, last = [], -1
    for g in _SECRET_GATE.finditer(text):
        if g.start() < last:
            continue
        a = text.rfind("\n", 0, g.start()) + 1
        b = text.find("\n", g.end())
        b = len(text) if b < 0 else b
        lines.append((a, b))
        last = b
    for m in (mm for a, b in lines for mm in RE_ASSIGN.finditer(text, a, b)):
        name = m.group(2).lower().strip()
        for g in (4, 5, 6, 7):
            if m.group(g) is not None:
                value, s, e = m.group(g), m.start(g), m.end(g)
                break
        else:
            continue
        quoted = g != 7
        if not quoted:
            while e > s and text[e - 1] in ".,;:)]}":
                e -= 1
            value = text[s:e]
        last = re.split(r"[_.\- ]", name)[-1]
        if last in ("id", "hint", "value", "string", "str", "b64", "hex"):
            last = re.split(r"[_.\- ]", name)[-2] if len(re.split(r"[_.\- ]", name)) > 1 else last
        if last == "key" and not re.search(r"(?:api|access|private|secret|signing|encryption|master|license|licence|auth|stripe|aws|ssh|gpg|pgp)", name):
            if not (looks_random(value, 12) or (len(value) >= 12 and any(c.isdigit() for c in value) and any(c.isalpha() for c in value))):
                continue
        if last in ("auth", "authorization", "cookie", "bearer", "credential", "credentials") and not quoted and " " in m.group(3) and not looks_random(value, 8):
            if not any(c.isdigit() for c in value):
                continue
        if not _value_ok(value, quoted, name, smart):
            continue
        if quoted and value.startswith(("Bearer ", "Basic ", "Token ")):
            s += value.index(" ") + 1
        out.append((s, e, "SECRET", "assigned_secret"))
    for m in (mm for a, b in lines for mm in RE_PROSE.finditer(text, a, b)):
        s, e = m.span(3)
        while e > s and text[e - 1] in ".,;:?)]}\"'":
            e -= 1
        value = text[s:e]
        explicit = m.group(2).strip() != ""
        if not value or value.lower() in _NOT_A_VALUE or _CODEY.match(value):
            continue
        if explicit or not value.isalpha():
            out.append((s, e, "SECRET", "stated_secret"))
    for m in _HIGH_ENTROPY.finditer(text):
        v = m.group()
        if looks_random(v, 24) and not v.startswith(("sha256-", "sha384-", "sha512-", "sha1-")) \
                and text[max(0, m.start() - 7):m.start()].lower() not in ("sha256-", "sha384-", "sha512-") \
                and text[max(0, m.start() - 5):m.start()].lower() != "sha1-":
            digits = sum(c.isdigit() for c in v)
            pathish = v.count("/") >= 2 and digits < 6
            if digits >= 2 and not pathish and not _UUID.match(v) and not _wordy(v):
                out.append((m.start(), m.end(), "SECRET", "high_entropy"))
    return out
