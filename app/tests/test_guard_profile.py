# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Apple configuration profiles for phones and managed Macs. Checked for shape only; not installed anywhere."""
import plistlib
import shutil
import subprocess
import uuid

import pytest

from extratunnel.guard import profile

PAC = "http://192.168.1.20:8787/proxy.pac"


def load(**kw):
    top = plistlib.loads(profile.build(PAC, **kw))
    return top, top["PayloadContent"][0]


def test_top_level_keys_apple_requires():
    top, inner = load()
    assert top["PayloadType"] == "Configuration" and top["PayloadVersion"] == 1
    assert top["PayloadIdentifier"] == "ai.extratunnel.guard.global"
    assert uuid.UUID(top["PayloadUUID"]) and uuid.UUID(inner["PayloadUUID"]) and top["PayloadUUID"] != inner["PayloadUUID"]
    assert len(top["PayloadContent"]) == 1 and inner["PayloadVersion"] == 1 and inner["PayloadIdentifier"]
    assert top["PayloadDisplayName"] == "ExtraTunnel Guard" and PAC in top["PayloadDescription"]
    assert "PayloadRemovalDisallowed" not in top                 # an unsigned, hand-installed profile stays removable


def test_global_proxy_payload():
    _, inner = load(kind="global")
    assert inner["PayloadType"] == "com.apple.proxy.http.global"
    assert inner["ProxyType"] == "Auto" and inner["ProxyPACURL"] == PAC
    assert inner["ProxyPACFallbackAllowed"] is False and inner["ProxyCaptiveLoginAllowed"] is True
    assert load(kind="global", fallback=True)[1]["ProxyPACFallbackAllowed"] is True


def test_wifi_payload():
    top, inner = load(kind="wifi", ssid="Office WiFi", encryption="WPA2")
    assert inner["PayloadType"] == "com.apple.wifi.managed"
    assert inner["SSID_STR"] == "Office WiFi" and inner["EncryptionType"] == "WPA2" and inner["AutoJoin"] is True
    assert inner["ProxyType"] == "Auto" and inner["ProxyPACURL"] == PAC and inner["ProxyPACFallbackAllowed"] is False
    assert "Password" not in inner
    assert load(kind="wifi", ssid="Office WiFi", password="hunter22")[1]["Password"] == "hunter22"
    # one profile per network: a second network gets its own identifier and does not replace the first
    assert load(kind="wifi", ssid="Branch")[0]["PayloadIdentifier"] != top["PayloadIdentifier"]
    for bad in ({"ssid": ""}, {"ssid": None}, {"ssid": "x" * 33}, {"ssid": "ok", "encryption": "WPA9"}):
        with pytest.raises(ValueError):
            profile.build(PAC, kind="wifi", **bad)


def test_mac_payload():
    top, inner = load(kind="mac")
    assert inner["PayloadType"] == "com.apple.SystemConfiguration" and top["PayloadScope"] == "System"
    assert inner["Proxies"] == {"ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": PAC, "FallBackAllowed": 0,
                                "ProxyCaptiveLoginAllowed": 1}
    assert load(kind="mac", fallback=True)[1]["Proxies"]["FallBackAllowed"] == 1


def test_same_input_gives_the_same_profile_so_reinstalling_replaces_it():
    assert profile.build(PAC) == profile.build(PAC)
    assert plistlib.loads(profile.build(PAC))["PayloadUUID"] != plistlib.loads(profile.build(PAC.replace("20", "21")))["PayloadUUID"]


def test_bad_input():
    for bad in ("", None, "ftp://x/proxy.pac", "http://x/proxy.pac?<script>", "javascript:alert(1)"):
        with pytest.raises(ValueError):
            profile.build(bad)
    with pytest.raises(ValueError):
        profile.build(PAC, kind="android")
    assert profile.filename("wifi") == "extratunnel-guard-wifi.mobileconfig"


@pytest.mark.skipif(not shutil.which("plutil"), reason="plutil is a macOS tool")
@pytest.mark.parametrize("kw", [{"kind": "global"}, {"kind": "wifi", "ssid": "Office"}, {"kind": "mac"}])
def test_macos_accepts_the_file_as_a_property_list(tmp_path, kw):
    """plutil only reads the file. Nothing is installed."""
    path = tmp_path / "p.mobileconfig"
    path.write_bytes(profile.build(PAC, **kw))
    done = subprocess.run(["plutil", "-lint", str(path)], capture_output=True, text=True)
    assert done.returncode == 0 and "OK" in done.stdout
