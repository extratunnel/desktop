# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""ExtraTunnel Cloud for the desktop app: sign-in by phone and email codes, this computer as a device, its
posture, the threat-intel blocklist and the breach check. The contract is cloud/AUTH.md.

The session token (ets_...) lives in the operating system's keychain through `keyring` (macOS Keychain,
Windows Credential Manager), never in a file. Without keyring the token is kept in memory only, so the person
signs in again after a restart rather than having it written to disk.

Everything here is optional: "Skip for now" keeps the whole local product working, and every call fails soft."""
from __future__ import annotations

import gzip
import os
import platform
import sys
import uuid

import httpx

from ..config import VERSION

SERVICE = "ai.extratunnel.desktop"
ACCOUNT = "cloud-session"
DEFAULT_URL = "https://api.extratunnel.ai"
_memory = {}


def base_url():
    return (os.environ.get("EXTRATUNNEL_CLOUD_URL") or DEFAULT_URL).rstrip("/")


# ------------------------------------------------------------------------------------------- the keychain
def _keyring():
    try:
        import keyring
        return keyring
    except Exception:
        return None


def get_token():
    kr = _keyring()
    if kr is not None:
        try:
            return kr.get_password(SERVICE, ACCOUNT)
        except Exception:
            pass
    return _memory.get(ACCOUNT)


def set_token(token):
    kr = _keyring()
    if kr is not None:
        try:
            if token:
                kr.set_password(SERVICE, ACCOUNT, token)
            else:
                try:
                    kr.delete_password(SERVICE, ACCOUNT)
                except Exception:
                    pass
            _memory.pop(ACCOUNT, None)
            return "keychain"
        except Exception:
            pass
    if token:
        _memory[ACCOUNT] = token
    else:
        _memory.pop(ACCOUNT, None)
    return "memory"


def storage():
    return "keychain" if _keyring() is not None else "memory"


# ------------------------------------------------------------------------------------------- calls
class CloudError(Exception):
    def __init__(self, status, code, message, extra=None):
        super().__init__(message)
        self.status, self.code, self.message, self.extra = status, code, message, extra or {}


def _client():
    return httpx.Client(base_url=base_url(), timeout=20, headers={"user-agent": "ExtraTunnel-Desktop/%s" % VERSION})


def call(method, path, body=None, auth=True, raw=False):
    headers = {}
    if auth:
        tok = get_token()
        if not tok:
            raise CloudError(401, "signed_out", "Sign in to ExtraTunnel first.")
        headers["authorization"] = "Bearer " + tok
    try:
        with _client() as c:
            r = c.request(method, path, json=body if body is not None else None, headers=headers)
    except httpx.HTTPError as exc:
        raise CloudError(0, "offline", "ExtraTunnel Cloud could not be reached (%s)." % exc.__class__.__name__)
    if raw:
        return r
    try:
        data = r.json()
    except ValueError:
        data = {}
    if r.status_code >= 400:
        err = data.get("error") if isinstance(data.get("error"), dict) else {}
        code = err.get("code") or "http_%d" % r.status_code
        msg = err.get("message") or "ExtraTunnel Cloud answered %d." % r.status_code
        if r.status_code == 404 and code == "not_found" and "No route" in msg:
            msg = "This part of ExtraTunnel Cloud is not live yet. Use ExtraTunnel offline for now."
            code = "not_deployed"
        if r.status_code == 401 and auth:
            set_token(None)
        raise CloudError(r.status_code, code, msg, {k: v for k, v in err.items() if k not in ("code", "message")})
    return data


# --- sign-in, step by step (AUTH.md)
def phone_start(phone):
    return call("POST", "/v1/auth/phone/start", {"phone": phone}, auth=False)


def phone_verify(challenge_id, code):
    data = call("POST", "/v1/auth/phone/verify", {"challenge_id": challenge_id, "code": code}, auth=False)
    if data.get("token"):
        set_token(data["token"])
    return {k: v for k, v in data.items() if k != "token"}


def profile(name, email):
    return call("POST", "/v1/auth/profile", {"name": name, "email": email})


def email_verify(code):
    return call("POST", "/v1/auth/email/verify", {"code": code})


def email_resend():
    return call("POST", "/v1/auth/email/resend", {})


def me():
    return call("GET", "/v1/me")


def logout():
    try:
        call("POST", "/v1/auth/logout", {})
    except CloudError:
        pass
    set_token(None)


# --- this computer
_FAMILIES = (("macbookpro", "MacBook Pro"), ("macbookair", "MacBook Air"), ("macbook", "MacBook"), ("macmini", "Mac mini"),
             ("macpro", "Mac Pro"), ("imac", "iMac"))


def generic_label(info):
    """A name for this computer that says what it is, not whose it is: "MacBook Pro" from "MacBookPro18,3"."""
    model = "".join(ch for ch in str(info.get("model") or "") if ch.isalpha()).lower()
    for key, label in _FAMILIES:
        if model.startswith(key):
            return label
    if sys.platform == "win32":
        return "Windows PC"
    return "Mac" if sys.platform == "darwin" or model.startswith("mac") else "Computer"


def register_device(install_id, info):
    return call("POST", "/v1/devices", {
        "platform": "macos" if sys.platform == "darwin" else "windows" if sys.platform == "win32" else "linux",
        "model": (info.get("model") or platform.machine())[:80], "os": (info.get("os") or platform.platform())[:80],
        "app_version": VERSION, "name": (info.get("name") or platform.node())[:80], "install_id": install_id})


# Desktop checks -> the ids the cloud accepts (cloud/src/devices.ts CHECKS).
POSTURE_IDS = {
    "disk_encryption": ("encryption", "filevault" if sys.platform == "darwin" else "bitlocker"),
    "firewall": ("firewall_on", "firewall_os"), "gatekeeper": ("gatekeeper",), "sip": ("sip",), "os_updates": ("patch_recent", "os_updates"),
    "antivirus": ("defender",), "screen_lock": ("screen_lock",), "wifi_security": ("wifi_secure",), "dns_integrity": ("private_dns",),
    "dns_shield": ("dns_shield_on",), "tls_integrity": ("tls_not_intercepted",), "open_ports": ("no_open_ports",),
    "lan_unknown": ("lan_no_unknown",), "unsigned_apps": ("no_risky_apps",), "screen_sharing": ("no_screen_share_running",),
    "breach": ("breach_clear",), "secrets_on_disk": ("password_safe",), "ai_shield": ("ai_shield_on",),
}


def posture_body(checks, score):
    out = {}
    for c in checks:
        st = {"pass": "pass", "fail": "fail", "warn": "fail", "unknown": "unknown", "na": "n_a"}.get(c["state"], "unknown")
        for cid in POSTURE_IDS.get(c["id"], ()):
            out[cid] = st
    return {"checks": out, "score": score, "app_version": VERSION}


def report_posture(device_id, checks, score):
    return call("POST", "/v1/devices/%s/posture" % device_id, posture_body(checks, score))


# --- intel and breaches
def intel_domains(etag=None):
    """(etag, [(domain, category)]) or (etag, None) when unchanged. The list is public: no sign-in needed."""
    headers = {"user-agent": "ExtraTunnel-Desktop/%s" % VERSION}
    if etag:
        headers["if-none-match"] = '"%s"' % etag
    try:
        with httpx.Client(base_url=base_url(), timeout=60) as c:
            r = c.get("/v1/intel/domains", headers=headers)
    except httpx.HTTPError as exc:
        raise CloudError(0, "offline", "ExtraTunnel Cloud could not be reached (%s)." % exc.__class__.__name__)
    if r.status_code == 304:
        return etag, None
    if r.status_code != 200:
        raise CloudError(r.status_code, "intel_unavailable", "The threat list is not available (%d)." % r.status_code)
    body = r.content
    try:
        body = gzip.decompress(body)
    except OSError:
        pass
    items = []
    for line in body.decode("utf-8", "replace").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        items.append({"domain": parts[0], "category": parts[1] if len(parts) > 1 else "threat"})
    return r.headers.get("x-intel-version") or (r.headers.get("etag") or "").strip('"'), items


def breach_check():
    return call("POST", "/v1/breach/email", {})


def new_install_id():
    return uuid.uuid4().hex
