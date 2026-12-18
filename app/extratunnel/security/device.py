# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""This computer: the details a person looks up when IT, a repair shop or a form asks (model, chip, memory, macOS
version and build, serial number, battery health, network addresses and so on). Read with stock commands, no
administrator rights. The slow ones (system_profiler) are cached.

Everything returned is a list of sections, each a list of rows {label, value, copy?, private?, state?}. A row that
identifies this exact machine or person on a network (serial number, hardware UUID, MAC address, the public IPv6
address) is marked private: the screen blurs it until it is clicked. Nothing here leaves the computer.

Windows: read with one PowerShell call (CIM classes). UNTESTED on a real Windows computer, like the rest of win.py;
the parser is tested with sample output."""
from __future__ import annotations

import getpass
import json
import os
import platform
import re
import sys
import threading
import time

from . import parse
from .run import run

MAC, WIN = sys.platform == "darwin", sys.platform == "win32"
SLOW_TTL = 3600         # system_profiler hardware/displays: changes only with a reboot or a new screen
POWER_TTL = 300         # the battery
VIEW_TTL = 30           # the whole page, so a refresh storm runs nothing
_cache = {}
_lock = threading.Lock()


def cached(key, ttl, fn):
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    value = fn()
    with _lock:
        _cache[key] = (now, value)
    return value


def clear_cache():
    with _lock:
        _cache.clear()


# ---------------------------------------------------------------------------------------------- parsers (pure)
def profiler_json(text, key):
    """`system_profiler <key> -json` -> its list of items ([] when the output is not what was expected)."""
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return []
    items = data.get(key) if isinstance(data, dict) else None
    return items if isinstance(items, list) else []


def hardware(items):
    """SPHardwareDataType items -> model, chip, cores, memory, serial, UUID, firmware."""
    hw = items[0] if items else {}
    cores = None
    m = re.match(r"proc (\d+)(?::(\d+))?(?::(\d+))?(?::(\d+))?", str(hw.get("number_processors") or ""))
    if m:                                   # "proc 8:0:4:4" = total : super : performance : efficiency
        total, a, b, c = (int(x) if x else 0 for x in m.groups())
        perf, eff = (b, c) if a == 0 and len(m.groups()) == 4 and c else (a, b)
        cores = {"total": total, "performance": perf or None, "efficiency": eff or None}
    elif str(hw.get("number_processors") or "").isdigit():
        cores = {"total": int(hw["number_processors"]), "performance": None, "efficiency": None}
    return {"name": hw.get("machine_name"), "identifier": hw.get("machine_model"), "model_number": hw.get("model_number"),
            "chip": hw.get("chip_type") or hw.get("cpu_type"), "speed": hw.get("current_processor_speed"),
            "cores": cores, "memory": hw.get("physical_memory"), "serial": hw.get("serial_number"),
            "uuid": hw.get("platform_UUID"), "firmware": hw.get("boot_rom_version"), "os_loader": hw.get("os_loader_version"),
            "activation_lock": {"activation_lock_enabled": "On", "activation_lock_disabled": "Off"}.get(hw.get("activation_lock_status"))}


def software(items):
    sw = items[0] if items else {}
    up = None
    m = re.match(r"up (\d+):(\d+):(\d+):(\d+)", str(sw.get("uptime") or ""))
    if m:
        d, hh, mm, ss = (int(x) for x in m.groups())
        up = d * 86400 + hh * 3600 + mm * 60 + ss
    return {"os": sw.get("os_version"), "kernel": sw.get("kernel_version"), "boot_volume": sw.get("boot_volume"),
            "boot_mode": {"normal_boot": "Normal", "safe_boot": "Safe mode"}.get(sw.get("boot_mode"), sw.get("boot_mode")),
            "sip": {"integrity_enabled": True, "integrity_disabled": False}.get(sw.get("system_integrity")),
            "user": sw.get("user_name"), "uptime": up, "computer_name": sw.get("local_host_name")}


def power(items):
    """SPPowerDataType -> {present, cycles, condition, capacity, charge, charging, on_power} (None when no battery)."""
    bat = next((i for i in items if i.get("_name") == "spbattery_information"), None)
    if not bat:
        return None
    health = bat.get("sppower_battery_health_info") or {}
    charge = bat.get("sppower_battery_charge_info") or {}
    charger = next((i for i in items if i.get("_name") == "sppower_ac_charger_information"), {})
    cap = health.get("sppower_battery_health_maximum_capacity")
    return {"present": True, "cycles": health.get("sppower_battery_cycle_count"), "condition": health.get("sppower_battery_health"),
            "capacity": cap, "charge": charge.get("sppower_battery_state_of_charge"),
            "charging": str(charge.get("sppower_battery_is_charging")).upper() == "TRUE",
            "on_power": str(charger.get("sppower_battery_charger_connected")).upper() == "TRUE"}


def pmset_batt(text):
    """`pmset -g batt` -> {charge, charging, on_power} (the fast fallback when system_profiler gives nothing)."""
    m = re.search(r"(\d+)%;\s*([a-z ]+);", text or "")
    if not m:
        return None
    return {"present": True, "charge": int(m.group(1)), "charging": m.group(2).strip() == "charging",
            "on_power": "AC Power" in (text or ""), "cycles": None, "condition": None, "capacity": None}


def displays(items):
    out = []
    for gpu in items:
        for d in gpu.get("spdisplays_ndrvs") or []:
            kind = str(d.get("spdisplays_connection_type") or "")
            out.append({"name": d.get("_name") or "Display", "pixels": d.get("_spdisplays_pixels"),
                        "resolution": d.get("_spdisplays_resolution"), "builtin": kind.endswith("internal"),
                        "main": d.get("spdisplays_main") == "spdisplays_yes", "gpu": gpu.get("sppci_model") or gpu.get("_name"),
                        "gpu_cores": gpu.get("sppci_cores")})
    return out


def secure_boot(items):
    """SPiBridgeDataType (Intel Macs with a T2 chip) -> "Full Security" etc. Apple silicon does not show it here."""
    for i in items:
        for k, v in i.items():
            if "secure_boot" in k.lower() or "secureboot" in k.lower():
                return str(v).replace("ibridge_secure_boot_", "").replace("_", " ").capitalize()
    return None


def hardware_ports(text):
    """`networksetup -listallhardwareports` -> {device: port name}."""
    out, port = {}, None
    for line in (text or "").splitlines():
        if line.startswith("Hardware Port:"):
            port = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and port:
            out[line.split(":", 1)[1].strip()] = port
    return out


def ifconfig(text):
    """`ifconfig` -> [{name, mac, ipv4: [...], ipv6: [...], active}] for interfaces that have an address."""
    out, cur = [], None
    for line in (text or "").splitlines():
        m = re.match(r"^([a-zA-Z0-9]+): flags=", line)
        if m:
            cur = {"name": m.group(1), "mac": None, "ipv4": [], "ipv6": [], "active": None}
            out.append(cur)
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("ether "):
            cur["mac"] = s.split()[1]
        elif s.startswith("inet "):
            cur["ipv4"].append(s.split()[1])
        elif s.startswith("inet6 "):
            addr = s.split()[1].split("%")[0]
            if "temporary" not in s and "deprecated" not in s:
                cur["ipv6"].append(addr)
        elif s.startswith("status:"):
            cur["active"] = s.split(":", 1)[1].strip() == "active"
    skip = ("lo", "awdl", "llw", "utun", "gif", "stf", "anpi", "ap", "bridge")
    return [i for i in out if not i["name"].startswith(skip) and (i["ipv4"] or (i["mac"] and i["active"]))]


def df_root(text):
    """`df -k /` -> {total, free} in bytes."""
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    cols = lines[1].split()
    try:
        return {"total": int(cols[1]) * 1024, "free": int(cols[3]) * 1024}
    except (IndexError, ValueError):
        return None


def boottime(text):
    m = re.search(r"sec = (\d+)", text or "")
    return int(m.group(1)) if m else None


def windows(text):
    """The one PowerShell call's JSON (see win_info) -> the same shape as the macOS facts."""
    d = parse.ps_json(text)
    d = d[0] if isinstance(d, list) and d else d if isinstance(d, dict) else {}
    cs, bios, os_, cpu = (d.get(k) or {} for k in ("cs", "bios", "os", "cpu"))
    bat = d.get("battery") or None
    if isinstance(bat, list):
        bat = bat[0] if bat else None
    nets = d.get("net") or []
    if isinstance(nets, dict):
        nets = [nets]
    disk = d.get("disk") or {}
    mem = cs.get("TotalPhysicalMemory")
    return {
        "hardware": {"name": " ".join(x for x in (cs.get("Manufacturer"), cs.get("Model")) if x) or None, "identifier": cs.get("SystemSKUNumber"),
                     "chip": (cpu.get("Name") or "").strip() or None, "cores": {"total": cpu.get("NumberOfLogicalProcessors"),
                     "performance": cpu.get("NumberOfCores"), "efficiency": None},
                     "memory": "%d GB" % round(int(mem) / 2 ** 30) if str(mem or "").isdigit() else None,
                     "serial": bios.get("SerialNumber"), "uuid": d.get("uuid"), "firmware": bios.get("SMBIOSBIOSVersion"),
                     "model_number": None, "os_loader": None, "activation_lock": None, "speed": None},
        "software": {"os": os_.get("Caption"), "version": os_.get("Version"), "build": os_.get("BuildNumber"),
                     "kernel": os_.get("Version"), "boot_mode": None, "user": d.get("user"), "computer_name": cs.get("Name")},
        "battery": {"present": True, "charge": bat.get("EstimatedChargeRemaining"), "charging": bat.get("BatteryStatus") == 2,
                    "on_power": bat.get("BatteryStatus") in (2, 6, 7, 8, 9), "cycles": None, "condition": None, "capacity": None} if bat else None,
        "disk": {"total": disk.get("Size"), "free": disk.get("FreeSpace")} if disk.get("Size") else None,
        "secure_boot": {True: "On", False: "Off"}.get(d.get("secureboot")),
        "net": [{"name": n.get("InterfaceAlias") or n.get("Description"), "mac": (n.get("MACAddress") or "").replace("-", ":").lower() or None,
                 "ipv4": [a for a in (n.get("IPv4") or []) if a], "ipv6": [a for a in (n.get("IPv6") or []) if a], "active": True, "port": n.get("Description")}
                for n in nets],
        "boot": d.get("boot"),
    }


# ---------------------------------------------------------------------------------------------- reading this computer
def _mac_facts():
    hw = cached("hw", SLOW_TTL, lambda: hardware(profiler_json(run(["/usr/sbin/system_profiler", "SPHardwareDataType", "-json"], timeout=30).out, "SPHardwareDataType")))
    sw = cached("sw", SLOW_TTL, lambda: software(profiler_json(run(["/usr/sbin/system_profiler", "SPSoftwareDataType", "-json"], timeout=30).out, "SPSoftwareDataType")))
    disp = cached("disp", SLOW_TTL, lambda: displays(profiler_json(run(["/usr/sbin/system_profiler", "SPDisplaysDataType", "-json"], timeout=30).out, "SPDisplaysDataType")))
    sboot = cached("sboot", SLOW_TTL, lambda: secure_boot(profiler_json(run(["/usr/sbin/system_profiler", "SPiBridgeDataType", "-json"], timeout=30).out, "SPiBridgeDataType")))

    def _power():
        p = power(profiler_json(run(["/usr/sbin/system_profiler", "SPPowerDataType", "-json"], timeout=30).out, "SPPowerDataType"))
        return p or pmset_batt(run(["/usr/bin/pmset", "-g", "batt"]).out)
    bat = cached("power", POWER_TTL, _power)
    v = parse.sw_vers(run(["/usr/bin/sw_vers"]).out)
    ports = hardware_ports(run(["/usr/sbin/networksetup", "-listallhardwareports"]).out)
    nets = ifconfig(run(["/sbin/ifconfig"]).out)
    for n in nets:
        n["port"] = ports.get(n["name"])
    names = {k: run(["/usr/sbin/scutil", "--get", k]).out.strip() for k in ("ComputerName", "LocalHostName")}
    return {
        "hardware": hw, "software": dict(sw, version=v["version"], build=v["build"], name=v["name"],
                                         kernel=(sw.get("kernel") or "Darwin " + platform.release())),
        "battery": bat, "displays": disp, "secure_boot": sboot,
        "disk": df_root(run(["/bin/df", "-k", "/"]).out),
        "boot": boottime(run(["/usr/sbin/sysctl", "-n", "kern.boottime"]).out),
        "net": nets, "names": names,
        "full_name": run(["/usr/bin/id", "-F"]).out.strip() or None,
        "sip": parse.sip(run(["/usr/bin/csrutil", "status"]).text),
        "filevault": parse.filevault(run(["/usr/bin/fdesetup", "status"]).text),
        "firewall": parse.firewall_state(run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]).text),
        "gatekeeper": parse.gatekeeper(run(["/usr/sbin/spctl", "--status"]).text),
    }


WIN_SCRIPT = (
    "$cs=Get-CimInstance Win32_ComputerSystem|Select-Object Name,Manufacturer,Model,SystemSKUNumber,TotalPhysicalMemory;"
    "$bios=Get-CimInstance Win32_BIOS|Select-Object SerialNumber,SMBIOSBIOSVersion;"
    "$os=Get-CimInstance Win32_OperatingSystem|Select-Object Caption,Version,BuildNumber,LastBootUpTime;"
    "$cpu=Get-CimInstance Win32_Processor|Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors;"
    "$bat=Get-CimInstance Win32_Battery|Select-Object EstimatedChargeRemaining,BatteryStatus;"
    "$disk=Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='$env:SystemDrive'\"|Select-Object Size,FreeSpace;"
    "$uuid=(Get-CimInstance Win32_ComputerSystemProduct).UUID;"
    "$sb=$null;try{$sb=Confirm-SecureBootUEFI}catch{};"
    "$net=Get-NetAdapter -Physical|Where-Object Status -eq 'Up'|ForEach-Object{$i=$_.ifIndex;[pscustomobject]@{InterfaceAlias=$_.Name;"
    "Description=$_.InterfaceDescription;MACAddress=$_.MacAddress;"
    "IPv4=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue|ForEach-Object IPAddress);"
    "IPv6=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv6 -ErrorAction SilentlyContinue|Where-Object PrefixOrigin -ne 'WellKnown'|ForEach-Object IPAddress)}};"
    "[pscustomobject]@{cs=$cs;bios=$bios;os=$os;cpu=$cpu;battery=$bat;disk=$disk;uuid=$uuid;secureboot=$sb;net=@($net);"
    "user=$env:USERNAME;boot=[int][double]::Parse((Get-Date $os.LastBootUpTime -UFormat %s))}|ConvertTo-Json -Depth 4 -Compress")


def _win_facts():
    from .win import ps
    d = cached("win", SLOW_TTL, lambda: windows(ps(WIN_SCRIPT, timeout=40).out))
    return dict(d, names={"ComputerName": platform.node()}, full_name=None, displays=[])


def _other_facts():
    return {"hardware": {"name": platform.node(), "chip": platform.processor() or platform.machine(),
                         "cores": {"total": os.cpu_count(), "performance": None, "efficiency": None}},
            "software": {"os": "%s %s" % (platform.system(), platform.release()), "kernel": platform.version(),
                         "version": platform.release(), "build": None},
            "names": {"ComputerName": platform.node()}, "net": [], "displays": []}


def facts():
    """The raw facts for this computer (cached: system_profiler is slow and these hardly change)."""
    return cached("facts", VIEW_TTL, _mac_facts if MAC else _win_facts if WIN else _other_facts)


# ---------------------------------------------------------------------------------------------- the page
def _size(n):
    if not n:
        return None
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return ("%.0f %s" if n >= 100 or unit == "B" else "%.1f %s") % (n, unit)
        n /= 1000
    return None


def _uptime(sec):
    if not sec:
        return None
    d, rem = divmod(int(sec), 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return ("%d d %d h" % (d, h)) if d else ("%d h %d min" % (h, m)) if h else "%d min" % m


def _onoff(v, on="On", off="Off"):
    return None if v is None else on if v else off


def row(label, value, copy=False, private=False, state=None, mono=False):
    return {"label": label, "value": value, "copy": copy, "private": private, "state": state, "mono": mono}


def view(f, version, os_facts=None, wifi=None, now=None):
    """The facts -> sections for the screen. Rows with no value are left out, so nothing reads "None"."""
    now = now or time.time()
    hw, sw = f.get("hardware") or {}, f.get("software") or {}
    plat = "macos" if MAC else "windows" if WIN else sys.platform
    if f.get("platform"):
        plat = f["platform"]
    cores = hw.get("cores") or {}
    core_text = None
    if cores.get("total"):
        core_text = "%s cores" % cores["total"]
        if cores.get("performance") and cores.get("efficiency"):
            core_text += " (%s performance, %s efficiency)" % (cores["performance"], cores["efficiency"])
    os_name = sw.get("os") or ("%s %s" % (sw.get("name") or "", sw.get("version") or "")).strip()
    if plat == "macos" and sw.get("version"):
        os_name = "%s %s" % (sw.get("name") or "macOS", sw["version"])
    boot = f.get("boot")
    up = (now - boot) if boot else sw.get("uptime")
    disk = f.get("disk") or {}
    used_pct = round(100 * (disk["total"] - disk["free"]) / disk["total"]) if disk.get("total") and disk.get("free") is not None else None
    bat = f.get("battery")
    names = f.get("names") or {}
    user = f.get("user") or getpass.getuser()

    sections = [
        {"id": "hardware", "title": "Hardware", "icon": "cpu", "rows": [
            row("Model", hw.get("name")),
            row("Model identifier", hw.get("identifier"), copy=True, mono=True),
            row("Model number", hw.get("model_number"), copy=True, mono=True),
            row("Chip" if plat == "macos" else "Processor", hw.get("chip")),
            row("Cores", core_text),
            row("Memory", hw.get("memory")),
            row("Serial number", hw.get("serial"), copy=True, private=True, mono=True),
            row("Hardware UUID", hw.get("uuid"), copy=True, private=True, mono=True),
        ]},
        {"id": "software", "title": "Software", "icon": "laptop", "rows": [
            row("Operating system", os_name),
            row("Build", sw.get("build"), copy=True, mono=True),
            row("Kernel", sw.get("kernel"), mono=True),
            row("Firmware", hw.get("firmware"), copy=True, mono=True),
            row("OS loader", hw.get("os_loader") if hw.get("os_loader") != hw.get("firmware") else None, mono=True),
            row("Boot mode", sw.get("boot_mode")),
            row("Up for", _uptime(up)),
            row("Last started", time.strftime("%d %b %Y, %H:%M", time.localtime(boot)) if boot else None),
        ]},
        {"id": "security", "title": "Security", "icon": "shield", "rows": [
            row("System Integrity Protection", _onoff(f.get("sip") if f.get("sip") is not None else sw.get("sip")),
                state="ok" if (f.get("sip") if f.get("sip") is not None else sw.get("sip")) else "need" if (f.get("sip") is False) else None),
            row("FileVault" if plat == "macos" else "Disk encryption", _onoff(f.get("filevault")),
                state=None if f.get("filevault") is None else "ok" if f["filevault"] else "need"),
            row("Firewall", None if f.get("firewall") is None else "On" if f["firewall"] else "Off",
                state=None if f.get("firewall") is None else "ok" if f["firewall"] else "need"),
            row("Gatekeeper", _onoff(f.get("gatekeeper")), state=None if f.get("gatekeeper") is None else "ok" if f["gatekeeper"] else "need"),
            row("Secure boot", f.get("secure_boot") or ("Set by Apple silicon, not readable without your password" if plat == "macos" and "Apple" in str(hw.get("chip") or "") else None)),
            row("Activation Lock", hw.get("activation_lock")),
        ]},
        {"id": "storage", "title": "Storage and battery", "icon": "battery", "rows": [
            row("Startup disk", sw.get("boot_volume")),
            row("Capacity", _size(disk.get("total"))),
            row("Free", ("%s (%d%% used)" % (_size(disk.get("free")), used_pct)) if used_pct is not None else None,
                state="need" if used_pct is not None and used_pct >= 90 else None),
            row("Battery", ("%s%%%s" % (bat.get("charge"), ", charging" if bat.get("charging") else ", on power" if bat.get("on_power") else ""))
                if bat and bat.get("charge") is not None else ("No battery" if bat is None and plat == "macos" and hw.get("name") and "Book" not in hw["name"] else None)),
            row("Battery condition", (bat or {}).get("condition"), state=None if not bat or not bat.get("condition") else "ok" if bat["condition"] in ("Good", "Normal") else "need"),
            row("Maximum capacity", (bat or {}).get("capacity")),
            row("Cycle count", str(bat["cycles"]) if bat and bat.get("cycles") is not None else None),
        ]},
        {"id": "displays", "title": "Displays", "icon": "tv", "rows": [
            row(d.get("name") or "Display", ", ".join(x for x in (d.get("pixels"), (d.get("resolution") or "").replace(" @ ", " at "),
                                                              "built in" if d.get("builtin") else None, "main" if d.get("main") else None) if x))
            for d in f.get("displays") or []] + ([row("Graphics", "%s, %s cores" % (f["displays"][0]["gpu"], f["displays"][0]["gpu_cores"])
                                                   if f["displays"][0].get("gpu_cores") else f["displays"][0].get("gpu"))] if f.get("displays") else [])},
        {"id": "network", "title": "Network", "icon": "network", "rows": []},
        {"id": "identity", "title": "Names and people", "icon": "user", "rows": [
            row("Computer name", names.get("ComputerName") or sw.get("computer_name"), copy=True),
            row("Local hostname", (names.get("LocalHostName") + ".local") if names.get("LocalHostName") else platform.node(), copy=True, mono=True),
            row("Logged-in user", sw.get("user") if sw.get("user") and plat == "macos" else
                ("%s (%s)" % (f["full_name"], user)) if f.get("full_name") else user, copy=True),
        ]},
        {"id": "extratunnel", "title": "ExtraTunnel", "icon": "shieldai", "rows": [
            row("Version", version, copy=True, mono=True),
            row("Python", platform.python_version(), mono=True),
            row("Folder", str(f.get("home") or ""), copy=True, mono=True),
        ]},
    ]
    net_rows = sections[5]["rows"]
    if wifi:
        net_rows.append(row("Wi-Fi", wifi.get("ssid") or ("Connected (the name is hidden by macOS)" if wifi.get("connected") else "Not connected"),
                            copy=bool(wifi.get("ssid"))))
        if wifi.get("security"):
            net_rows.append(row("Wi-Fi security", wifi["security"] + (", " + wifi["band"] if wifi.get("band") else "")))
    for n in f.get("net") or []:
        label = n.get("port") or n.get("name")
        if label and n.get("name") and label != n["name"]:
            label = "%s (%s)" % (label, n["name"])
        if n.get("ipv4"):
            net_rows.append(row(label + " IPv4", ", ".join(n["ipv4"]), copy=True, mono=True))
        public6 = [a for a in n.get("ipv6") or [] if not a.lower().startswith("fe80")]
        if public6:
            net_rows.append(row(label + " IPv6", public6[0], copy=True, private=True, mono=True))
        if n.get("mac") and (n.get("ipv4") or n.get("active")):
            net_rows.append(row(label + " MAC", n["mac"], copy=True, private=True, mono=True))
    for s in sections:
        s["rows"] = [r for r in s["rows"] if r["value"] not in (None, "", "None")]
    sections = [s for s in sections if s["rows"]]
    title = hw.get("name") or (os_facts or {}).get("model") or platform.node()
    sub = [x for x in (hw.get("chip"), hw.get("memory"), os_name, ("build " + sw["build"]) if sw.get("build") else None) if x]
    return {"platform": plat, "title": title, "subtitle": " · ".join(sub), "sections": sections, "ts": int(now)}


def as_text(v):
    """The page as plain text, for Copy and Save. Private values are included: it is the person's own export."""
    lines = ["ExtraTunnel: this computer", v["title"], v["subtitle"], time.strftime("Read %d %b %Y, %H:%M", time.localtime(v["ts"])), ""]
    for s in v["sections"]:
        lines.append(s["title"])
        w = max(len(r["label"]) for r in s["rows"])
        for r in s["rows"]:
            lines.append("  %s  %s" % (r["label"].ljust(w), r["value"]))
        lines.append("")
    return "\n".join(lines)


def build(version, home=None, os_facts=None, wifi=None, refresh=False):
    if refresh:
        clear_cache()
    f = dict(facts())
    f["home"] = home
    return view(f, version, os_facts, wifi)


__all__ = ["build", "as_text", "facts", "view", "hardware", "software", "power", "pmset_batt", "displays", "ifconfig",
           "hardware_ports", "df_root", "boottime", "windows", "profiler_json", "secure_boot", "clear_cache"]
