# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Apple configuration profiles (.mobileconfig) that point a device at the Guard PAC file.

Unsigned. Three kinds:

    global  com.apple.proxy.http.global    one proxy setting for the whole device, every network.
                                           iPhone and iPad accept it only when supervised; a Mac does not need that.
    wifi    com.apple.wifi.managed         the proxy setting of one named Wi-Fi network. Works on any iPhone or iPad,
                                           but mobile data and other Wi-Fi networks are not covered.
    mac     com.apple.SystemConfiguration  the macOS "Network Proxy Configuration" payload.

Key names and defaults were checked against Apple's device-management schema on 24 Nov 2026
(github.com/apple/device-management, mdm/profiles). Not installed on a real device yet.
"""
from __future__ import annotations

import plistlib
import re
import uuid

KINDS = ("global", "wifi", "mac")
ENCRYPTION = ("WEP", "WPA", "WPA2", "WPA3", "Any", "None")
CONTENT_TYPE = "application/x-apple-aspen-config"
_NAMESPACE = uuid.UUID("6f0f3b0e-6c1d-5a53-9d0e-2b6b7f5d6a11")
_PAC = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._~/\-]*)?$")


def build(pac_url, kind="global", fallback=False, ssid=None, encryption="Any", password=None, organisation=None) -> bytes:
    """``fallback`` is whether the device may connect directly when the PAC file cannot be fetched.
    False for enforce mode (AI hosts and everything else wait for the PAC), True for monitor mode."""
    if kind not in KINDS:
        raise ValueError("kind must be one of: %s." % ", ".join(KINDS))
    if not _PAC.match(pac_url or ""):
        raise ValueError("The PAC address must start with http:// or https://")
    ident = "ai.extratunnel.guard.%s" % kind
    if kind == "wifi":
        ssid = (ssid or "").strip()
        if not ssid or len(ssid.encode("utf-8")) > 32:
            raise ValueError("A Wi-Fi profile needs the network name (SSID), at most 32 bytes.")
        if encryption not in ENCRYPTION:
            raise ValueError("encryption must be one of: %s." % ", ".join(ENCRYPTION))
        inner = {"PayloadType": "com.apple.wifi.managed", "PayloadDisplayName": "Wi-Fi proxy for %s" % ssid,
                 "SSID_STR": ssid, "HIDDEN_NETWORK": False, "AutoJoin": True, "EncryptionType": encryption,
                 "ProxyType": "Auto", "ProxyPACURL": pac_url, "ProxyPACFallbackAllowed": bool(fallback)}
        if password:
            inner["Password"] = password
        ident += "." + uuid.uuid5(_NAMESPACE, ssid).hex[:8]
    elif kind == "global":
        inner = {"PayloadType": "com.apple.proxy.http.global", "PayloadDisplayName": "Global HTTP proxy",
                 "ProxyType": "Auto", "ProxyPACURL": pac_url, "ProxyPACFallbackAllowed": bool(fallback),
                 "ProxyCaptiveLoginAllowed": True}
    else:
        inner = {"PayloadType": "com.apple.SystemConfiguration", "PayloadDisplayName": "Network proxy configuration",
                 "Proxies": {"ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": pac_url,
                             "FallBackAllowed": 1 if fallback else 0, "ProxyCaptiveLoginAllowed": 1}}
    inner.update({"PayloadIdentifier": ident + ".payload", "PayloadVersion": 1,
                  "PayloadUUID": str(uuid.uuid5(_NAMESPACE, ident + "|payload|" + pac_url)).upper()})
    top = {
        "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": ident,
        "PayloadUUID": str(uuid.uuid5(_NAMESPACE, ident + "|" + pac_url)).upper(),
        "PayloadDisplayName": "ExtraTunnel Guard",
        "PayloadDescription": ("Sends connections to known AI services through the ExtraTunnel Guard proxy, which allows "
                               "or blocks them by address. Other connections are not changed. Proxy rules: %s" % pac_url),
        "PayloadContent": [inner],
    }
    if organisation:
        top["PayloadOrganization"] = organisation
    if kind == "mac":
        top["PayloadScope"] = "System"
    return plistlib.dumps(top, fmt=plistlib.FMT_XML, sort_keys=True)


def filename(kind="global") -> str:
    return "extratunnel-guard-%s.mobileconfig" % kind
