# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The AI calls screen (security/aifeed.py), the Seal text pad and "This computer" (security/device.py).

Device parsers are fed output captured on a Mac (macOS 27, December 2026) with serial numbers, UUIDs and MAC addresses
replaced. No test runs a real system command: the one that reads "this computer" end to end swaps run.RUNNER."""
import json
import time

import pytest

from extratunnel.security import aifeed, device
from extratunnel.security import run as runmod

# --------------------------------------------------------------------------------------------- captured on macOS
HW = json.dumps({"SPHardwareDataType": [{
    "_name": "hardware_overview", "activation_lock_status": "activation_lock_disabled", "boot_rom_version": "20457.1.29",
    "chip_type": "Apple M2", "machine_model": "Mac14,2", "machine_name": "MacBook Air", "model_number": "MC7X4HN/A",
    "number_processors": "proc 8:0:4:4", "os_loader_version": "20457.1.29", "physical_memory": "16 GB",
    "platform_UUID": "00000000-1111-2222-3333-444444444444", "provisioning_UDID": "00008112-000000000000001E",
    "serial_number": "C02TEST123"}]})
SW = json.dumps({"SPSoftwareDataType": [{
    "_name": "os_overview", "boot_mode": "normal_boot", "boot_volume": "Macintosh HD", "kernel_version": "Darwin 27.0.0",
    "local_host_name": "Test's MacBook Air", "os_version": "macOS 27.0 (26A428)", "secure_vm": "secure_vm_enabled",
    "system_integrity": "integrity_enabled", "uptime": "up 28:9:14:46", "user_name": "Test Person (tester)"}]})
POWER = json.dumps({"SPPowerDataType": [
    {"_name": "spbattery_information",
     "sppower_battery_charge_info": {"sppower_battery_is_charging": "FALSE", "sppower_battery_state_of_charge": 66},
     "sppower_battery_health_info": {"sppower_battery_cycle_count": 109, "sppower_battery_health": "Good",
                                     "sppower_battery_health_maximum_capacity": "99%"}},
    {"_name": "sppower_ac_charger_information", "sppower_battery_charger_connected": "FALSE", "sppower_battery_is_charging": "FALSE"}]})
DISPLAYS = json.dumps({"SPDisplaysDataType": [{
    "_name": "Apple M2", "sppci_cores": "8", "sppci_model": "Apple M2",
    "spdisplays_ndrvs": [{"_name": "Color LCD", "_spdisplays_pixels": "2940 x 1912", "_spdisplays_resolution": "1470 x 956 @ 60.00Hz",
                          "spdisplays_connection_type": "spdisplays_internal", "spdisplays_main": "spdisplays_yes"}]}]})
IBRIDGE = json.dumps({"SPiBridgeDataType": [{"ibridge_build": "mBoot-20457.1.29", "ibridge_sb_sip": "Enabled",
                                             "ibridge_secure_boot": "Full Security"}]})
PORTS = """Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 36:2b:1d:05:30:80

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 7c:00:00:00:00:04
"""
IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 7c:00:00:00:00:04
\tinet6 fe80::1005:cc35:1f6e:ab97%en0 prefixlen 64 secured scopeid 0xb
\tinet6 2001:db8::824:cc28:dd5f:f54e prefixlen 64 autoconf secured
\tinet6 2001:db8::11af:aeb0:e1c0:4429 prefixlen 64 deprecated autoconf temporary
\tinet 192.168.1.2 netmask 0xffffff00 broadcast 192.168.1.255
\tstatus: active
awdl0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 3a:00:00:00:00:01
\tstatus: active
en3: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 32:00:00:00:00:8f
\tstatus: inactive
"""
DF = """Filesystem     1024-blocks      Used Available Capacity iused     ifree %iused  Mounted on
/dev/disk3s1s1   239362496  13338680  23728580    36%  484014 237285800    0%   /
"""
PMSET = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=7340131)\t66%; discharging; 2:24 remaining present: true\n"
SW_VERS = "ProductName:\t\tmacOS\nProductVersion:\t\t27.0\nBuildVersion:\t\t26A428\n"


def test_hardware_and_software():
    hw = device.hardware(device.profiler_json(HW, "SPHardwareDataType"))
    assert hw["name"] == "MacBook Air" and hw["identifier"] == "Mac14,2" and hw["chip"] == "Apple M2"
    assert hw["cores"] == {"total": 8, "performance": 4, "efficiency": 4}
    assert hw["serial"] == "C02TEST123" and hw["firmware"] == "20457.1.29" and hw["activation_lock"] == "Off"
    sw = device.software(device.profiler_json(SW, "SPSoftwareDataType"))
    assert sw["uptime"] == 28 * 86400 + 9 * 3600 + 14 * 60 + 46 and sw["sip"] is True and sw["boot_mode"] == "Normal"
    assert device.profiler_json("not json", "X") == [] and device.hardware([])["name"] is None


def test_battery_displays_secure_boot():
    p = device.power(device.profiler_json(POWER, "SPPowerDataType"))
    assert p == {"present": True, "cycles": 109, "condition": "Good", "capacity": "99%", "charge": 66, "charging": False, "on_power": False}
    assert device.power([]) is None                      # a desktop Mac
    assert device.pmset_batt(PMSET)["charge"] == 66 and device.pmset_batt("No batteries") is None
    d = device.displays(device.profiler_json(DISPLAYS, "SPDisplaysDataType"))
    assert d == [{"name": "Color LCD", "pixels": "2940 x 1912", "resolution": "1470 x 956 @ 60.00Hz", "builtin": True, "main": True,
                  "gpu": "Apple M2", "gpu_cores": "8"}]
    assert device.secure_boot(device.profiler_json(IBRIDGE, "SPiBridgeDataType")) == "Full security"
    assert device.secure_boot([]) is None


def test_network_disk_boot():
    assert device.hardware_ports(PORTS) == {"bridge0": "Thunderbolt Bridge", "en0": "Wi-Fi"}
    nets = device.ifconfig(IFCONFIG)
    assert [n["name"] for n in nets] == ["en0"]          # loopback, AWDL and an unplugged port are left out
    en0 = nets[0]
    assert en0["ipv4"] == ["192.168.1.2"] and en0["mac"] == "7c:00:00:00:00:04"
    assert en0["ipv6"] == ["fe80::1005:cc35:1f6e:ab97", "2001:db8::824:cc28:dd5f:f54e"]    # temporary and deprecated dropped
    assert device.df_root(DF) == {"total": 239362496 * 1024, "free": 23728580 * 1024}
    assert device.df_root("") is None
    assert device.boottime("{ sec = 1795064297, usec = 536022 } Thu Nov 19 10:28:17 2026") == 1795064297


def test_windows_shape():
    text = json.dumps({"cs": {"Name": "DESK-1", "Manufacturer": "Dell Inc.", "Model": "XPS 13 9340", "TotalPhysicalMemory": 17179869184},
                       "bios": {"SerialNumber": "ABC1234", "SMBIOSBIOSVersion": "2.4.0"},
                       "os": {"Caption": "Microsoft Windows 11 Pro", "Version": "10.0.26100", "BuildNumber": "26100"},
                       "cpu": {"Name": "Intel(R) Core(TM) Ultra 7 155H", "NumberOfCores": 16, "NumberOfLogicalProcessors": 22},
                       "battery": {"EstimatedChargeRemaining": 80, "BatteryStatus": 2}, "disk": {"Size": 512000000000, "FreeSpace": 200000000000},
                       "uuid": "4C4C4544-0000-0000-0000-000000000000", "secureboot": True,
                       "net": [{"InterfaceAlias": "Wi-Fi", "Description": "Intel Wi-Fi 7", "MACAddress": "AA-BB-CC-DD-EE-FF", "IPv4": ["10.0.0.5"], "IPv6": []}],
                       "user": "tester", "boot": 1795064297})
    w = device.windows(text)
    assert w["hardware"]["name"] == "Dell Inc. XPS 13 9340" and w["hardware"]["memory"] == "16 GB" and w["hardware"]["serial"] == "ABC1234"
    assert w["software"]["build"] == "26100" and w["secure_boot"] == "On" and w["battery"]["charging"] is True
    assert w["net"][0]["mac"] == "aa:bb:cc:dd:ee:ff"
    v = device.view(dict(w, platform="windows", names={"ComputerName": "DESK-1"}), "0.9.2", now=1795064297 + 3600)
    rows = {r["label"]: r for s in v["sections"] for r in s["rows"]}
    assert rows["Processor"]["value"].startswith("Intel") and rows["Serial number"]["private"] and rows["Build"]["value"] == "26100"
    assert device.windows("") ["hardware"]["name"] is None       # PowerShell gave nothing: no crash


def fake_runner(cmd, timeout=15, input=None):
    joined = " ".join(cmd)
    table = {"SPHardwareDataType": HW, "SPSoftwareDataType": SW, "SPPowerDataType": POWER, "SPDisplaysDataType": DISPLAYS,
             "SPiBridgeDataType": IBRIDGE, "-listallhardwareports": PORTS, "/sbin/ifconfig": IFCONFIG, "/bin/df": DF, "sw_vers": SW_VERS,
             "kern.boottime": "{ sec = 1795064297, usec = 0 }", "ComputerName": "Test's MacBook Air", "LocalHostName": "Tests-MacBook-Air",
             "id -F": "Test Person", "csrutil": "System Integrity Protection status: enabled.", "fdesetup": "FileVault is Off.",
             "getglobalstate": "Firewall is enabled. (State = 1)", "spctl": "assessments enabled"}
    for k, v in table.items():
        if k in joined:
            return runmod.Result(0, v, "")
    return runmod.Result(127, "", "", missing=True)


def test_this_mac_end_to_end_without_running_anything(monkeypatch):
    calls = []
    monkeypatch.setattr(runmod, "RUNNER", lambda cmd, timeout=15, input=None: (calls.append(cmd), fake_runner(cmd, timeout))[1])
    monkeypatch.setattr(device, "MAC", True)
    monkeypatch.setattr(device, "WIN", False)
    device.clear_cache()
    try:
        f = device._mac_facts()
        n = len(calls)
        device._mac_facts()
        assert len(calls) - n < n                         # the system_profiler reads were cached
        v = device.view(dict(f, home="/x", platform="macos"), "0.9.2", wifi={"connected": True, "ssid": None, "security": "WPA2 Personal", "band": "5 GHz"},
                        now=1795064297 + 2 * 86400 + 3 * 3600)
    finally:
        device.clear_cache()
    assert v["title"] == "MacBook Air" and "build 26A428" in v["subtitle"]
    rows = {r["label"]: r for s in v["sections"] for r in s["rows"]}
    assert rows["Operating system"]["value"] == "macOS 27.0" and rows["Build"]["value"] == "26A428" and rows["Build"]["copy"]
    assert rows["Serial number"]["private"] and rows["Hardware UUID"]["private"] and rows["Wi-Fi (en0) MAC"]["private"]
    assert rows["Wi-Fi (en0) IPv4"]["value"] == "192.168.1.2" and not rows["Wi-Fi (en0) IPv4"]["private"]
    assert rows["Wi-Fi"]["value"] == "Connected (the name is hidden by macOS)"
    assert rows["Firewall"]["value"] == "On" and rows["Firewall"]["state"] == "ok" and rows["FileVault"]["state"] == "need"
    assert rows["Secure boot"]["value"] == "Full security" and rows["Cycle count"]["value"] == "109"
    assert rows["Up for"]["value"] == "2 d 3 h" and rows["Free"]["value"].endswith("(90% used)") and rows["Free"]["state"] == "need"
    assert all(r["value"] not in (None, "", "None") for r in rows.values())
    text = device.as_text(v)
    assert "Serial number" in text and "C02TEST123" in text and text.startswith("ExtraTunnel: this computer")


# --------------------------------------------------------------------------------------------- AI calls
def body(**kw):
    b = {"id": "r_1", "n": 1, "ts": int(time.time()), "surface": "intercept-anthropic", "verdict": "pass", "app": "claude",
         "host": "api.anthropic.com", "model": "claude-opus-5-5", "sealed": {"EMAIL": 2, "CARD": 1}, "stance": "protect", "bytes_out": 900, "seal_ms": 12.5}
    b.update(kw)
    return b


def test_call_from_receipt_names_and_verdicts():
    c = aifeed.call_from_receipt(body())
    assert (c["app"], c["service"], c["verdict"], c["kept"], c["seal_ms"]) == ("Claude Code", "Anthropic API", "sealed", 3, 12.5)
    assert aifeed.call_from_receipt(body(sealed={}))["verdict"] == "allowed"
    assert aifeed.call_from_receipt(body(verdict="blocked"))["verdict"] == "blocked"
    w = aifeed.call_from_receipt(body(stance="observe", sealed={}, would_seal={"NAME": 4}))
    assert w["verdict"] == "watched" and w["sealed"] == {"NAME": 4} and w["kept"] == 0
    assert aifeed.call_from_receipt(body(host="chatgpt.com", app="Dia", surface="intercept-chatgpt"))["service"] == "ChatGPT"
    assert aifeed.call_from_receipt(body(host=None, app=None, surface="extension"))["app"] == "Browser"
    assert aifeed.service_for(None, "gateway-anthropic") == "Anthropic API"
    assert aifeed.service_for(None, "chat", "claude-cli/haiku") == "Claude"
    live = aifeed.call_from_live({"n": 7, "ts": 5, "verdict": "let through", "app": "Cursor", "host": "api.openai.com", "why": "too large"})
    assert live["verdict"] == "not_sealed" and live["service"] == "OpenAI API" and live["key"] == "l7"


def test_totals_and_series():
    now = int(time.mktime(time.strptime("2026-12-10 12:00", "%Y-%m-%d %H:%M")))    # noon, so "today" holds the first two
    rows = [aifeed.call_from_receipt(body(id="a", ts=now - 60)), aifeed.call_from_receipt(body(id="b", ts=now - 3 * 86400, sealed={})),
            aifeed.call_from_receipt(body(id="c", ts=now - 20 * 86400, app="Cursor", host="api.openai.com", sealed={"SECRET": 1})),
            aifeed.call_from_live({"n": 1, "ts": now - 30, "verdict": "let through", "app": "Cursor", "host": "api.openai.com"})]
    t = aifeed.totals(rows, now)
    assert t["today"]["calls"] == 2 and t["today"]["items"] == 3 and t["today"]["open"] == 1
    assert t["week"]["calls"] == 3
    svc = {s["name"]: s for s in t["services"]}
    assert svc["Anthropic API"]["week"] == 2 and svc["OpenAI API"]["month"] == 2 and svc["OpenAI API"]["open"] == 1
    assert dict(t["kinds"]) == {"EMAIL": 2, "CARD": 1, "SECRET": 1}
    assert len(t["hours"]) == 24 and len(t["days"]) == 30 and sum(sum(r[1:]) for r in t["days"]) == 4
    assert t["seal_ms"]["n"] == 2                       # the last 7 days


def test_uncovered_from_dns():
    now = int(time.time())
    dns = [{"domain": "api.openai.com", "n": 14, "last": now - 100}, {"domain": "chat.deepseek.com", "n": 3, "last": now - 50},
           {"domain": "example.com", "n": 99, "last": now}, {"domain": "api.anthropic.com", "n": 40, "last": now}]
    rows = [aifeed.call_from_receipt(body(ts=now - 200))]          # Anthropic went through the tunnel
    off = {u["service"]: u for u in aifeed.uncovered(dns, rows, switch_on=False)}
    assert set(off) == {"OpenAI API", "DeepSeek chat"}
    assert off["OpenAI API"]["fix"] == "connect" and off["OpenAI API"]["lookups"] == 14
    on = {u["service"]: u for u in aifeed.uncovered(dns, rows, switch_on=True)}
    assert on["DeepSeek chat"]["reason"].startswith("ExtraTunnel does not seal") and on["OpenAI API"]["fix"] == "tools"
    sent = aifeed.uncovered([], [], True, live=[{"verdict": "let through", "host": "api.openai.com", "ts": now, "why": "Sent as written, not sealed: too large"}])
    assert sent[0]["service"] == "OpenAI API" and sent[0]["sent_as_written"] == 1 and sent[0]["reason"] == "Sent as written: too large"


def test_sample_is_labelled_and_stable():
    a, b = aifeed.sample(1797500000, 20), aifeed.sample(1797500000, 20)
    assert a == b and len(a) == 20 and all(r["surface"] == "sample" for r in a)


# --------------------------------------------------------------------------------------------- the routes
def test_ai_routes_pad_and_feed(client, token):
    s = client.get("/api/sec/ai/summary").json()
    assert s["sample"] is True and s["uncovered"] == []          # nothing yet: the screen shows an example
    assert client.get("/api/sec/ai/calls").json()["sample"] is True
    t = token()
    r = client.post("/api/x/seal", json={"text": "Mail jane.doe@acme.io now", "site": "chatgpt.com"}, headers={"Authorization": "Bearer " + t})
    assert r.status_code == 200
    calls = client.get("/api/sec/ai/calls").json()
    assert calls["sample"] is False and calls["calls"][0]["service"] == "ChatGPT" and calls["calls"][0]["sealed"].get("EMAIL") == 1
    s = client.get("/api/sec/ai/summary").json()
    assert s["sample"] is False and s["totals"]["today"]["calls"] == 1

    sealed = client.post("/api/sec/ai/seal", json={"text": "Write to priya.raman@northwind.com about card 4111 1111 1111 1111"}).json()
    assert "priya.raman@northwind.com" not in sealed["text"] and {i["type"] for i in sealed["items"]} >= {"EMAIL", "CARD"}
    standin = next(i["sent"] for i in sealed["items"] if i["type"] == "EMAIL")
    back = client.post("/api/sec/ai/restore", json={"text": "Done, I wrote to " + standin + "."}).json()
    assert back["text"] == "Done, I wrote to priya.raman@northwind.com." and back["restored"] >= 1
    # the pad writes no receipt: it is not an AI call
    assert client.get("/api/sec/ai/summary").json()["totals"]["today"]["calls"] == 1
    assert client.post("/api/sec/ai/seal", json={"text": "x"}, headers={"X-ET": ""}).status_code == 403


def test_device_route_and_export(client, monkeypatch, tmp_path):
    monkeypatch.setattr(runmod, "RUNNER", fake_runner)
    monkeypatch.setattr(device, "MAC", True)
    monkeypatch.setattr(device, "WIN", False)
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    (tmp_path / "Downloads").mkdir()
    device.clear_cache()
    try:
        v = client.get("/api/sec/device").json()
        assert v["title"] == "MacBook Air" and any(s["id"] == "extratunnel" for s in v["sections"])
        r = client.post("/api/sec/device/export").json()
        assert r["ok"] and "C02TEST123" in open(r["path"], encoding="utf-8").read() and r["path"].startswith(str(tmp_path / "Downloads"))
    finally:
        device.clear_cache()
    assert client.get("/api/sec/phones").json()["devices"] == []


@pytest.mark.parametrize("path", ["/api/sec/ai/summary", "/api/sec/device", "/api/sec/phones"])
def test_only_this_computer(app, path):
    from fastapi.testclient import TestClient
    with TestClient(app, client=("203.0.113.9", 5000)) as c:
        assert c.get(path).status_code == 403
