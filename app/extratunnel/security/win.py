# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Windows checks: BitLocker, Defender, Windows Firewall, listening ports (netstat -abno), Run keys and scheduled
tasks, screen lock and Windows Update. Same catalogue and states as mac.py.

UNTESTED: written from Microsoft's documented commands and output formats, and the parsers are tested with sample
output, but none of this has run on a Windows computer yet (see desktop/SECURITY_STATUS.md). Commands that need
administrator rights to read (manage-bde, netstat -b) fall back to what a normal user can see."""
from __future__ import annotations

import os
import platform

from . import parse
from .checks import make, settings_fix
from .run import run

PS = ["powershell", "-NoProfile", "-NonInteractive", "-Command"]


def ps(script, timeout=25):
    return run(PS + [script], timeout=timeout)


def os_info():
    return {"platform": "windows", "os": "Windows %s" % platform.release(), "build": platform.version(),
            "model": platform.machine(), "chip": platform.processor(), "name": platform.node()}


def disk_encryption():
    res = run(["manage-bde", "-status", os.environ.get("SystemDrive", "C:")])
    on = parse.bitlocker(res.out)
    if on is None:          # manage-bde needs administrator rights; the shell's own property does not
        r2 = ps("(New-Object -ComObject Shell.Application).NameSpace('%s').Self.ExtendedProperty('System.Volume.BitLockerProtection')"
                % os.environ.get("SystemDrive", "C:"))
        val = r2.out.strip()
        on = True if val in ("1", "3", "5") else False if val in ("0", "2") else None
    if on is None:
        return make("disk_encryption", "unknown", "Unknown", "", settings_fix("bitlocker", platform="win32"))
    return make("disk_encryption", "pass" if on else "fail", "BitLocker on" if on else "BitLocker off", "",
                None if on else settings_fix("bitlocker", "Turn on device encryption", "win32"))


def antivirus():
    d = parse.defender(ps("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json").out)
    if d is None:
        return make("antivirus", "unknown", "Unknown", "Defender's status could not be read; another antivirus may be in charge.",
                    settings_fix("defender", platform="win32"))
    if d["enabled"] and d["realtime"]:
        age = d.get("signature_age")
        if isinstance(age, int) and age > 7:
            return make("antivirus", "warn", "Signatures %d days old" % age, "", settings_fix("defender", "Update", "win32"), d)
        return make("antivirus", "pass", "Defender on", "", None, d)
    return make("antivirus", "fail", "Real-time protection off", "", settings_fix("defender", "Turn on", "win32"), d)


def firewall():
    profiles = parse.win_firewall(ps("Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json").out)
    if not profiles:
        return [make("firewall", "unknown", "Unknown", "", settings_fix("firewall", platform="win32"))]
    off = [n for n, on in profiles.items() if not on]
    if off:
        return [make("firewall", "fail", "Off for %s" % ", ".join(off), "", settings_fix("firewall", "Turn on firewall", "win32"), profiles)]
    return [make("firewall", "pass", "On (all profiles)", "", None, profiles)]


def os_updates():
    res = ps("$s=New-Object -ComObject Microsoft.Update.Session; $r=$s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0');"
             " $r.Updates | Select-Object Title,MsrcSeverity | ConvertTo-Json", timeout=120)
    items = parse.ps_json(res.out)
    if res.timed_out:
        return make("os_updates", "unknown", "Checking…", "", settings_fix("updates", platform="win32"))
    if items:
        crit = [i for i in items if (i.get("MsrcSeverity") or "") in ("Critical", "Important")]
        return make("os_updates", "fail" if crit else "warn", "%d waiting" % len(items), ", ".join(i.get("Title", "")[:40] for i in items[:3]),
                    settings_fix("updates", "Open Windows Update", "win32"), {"items": [{"title": i.get("Title")} for i in items]})
    return make("os_updates", "pass", "Up to date", "", None, {"items": []})


def screen_lock():
    res = run(["reg", "query", r"HKCU\Control Panel\Desktop", "/v", "ScreenSaverIsSecure"])
    secure = "0x1" in res.out
    to = run(["reg", "query", r"HKCU\Control Panel\Desktop", "/v", "ScreenSaveTimeOut"])
    if secure:
        return make("screen_lock", "pass", "On", "", None)
    return make("screen_lock", "warn" if "ScreenSaveTimeOut" in to.out else "fail", "No password on resume", "",
                settings_fix("lock", "Open lock screen settings", "win32"))


def listeners():
    res = run(["netstat", "-abno"], timeout=30)
    rows = parse.netstat_abno(res.out)
    if not rows or all(r["process"] == "?" for r in rows):          # -b needs administrator rights
        rows = parse.netstat_abno(run(["netstat", "-ano"], timeout=30).out)
        names = {}
        for r in parse.ps_json(ps("Get-Process | Select-Object Id,ProcessName | ConvertTo-Json -Compress").out):
            names[r.get("Id")] = (r.get("ProcessName") or "") + ".exe"
        for r in rows:
            r["process"] = names.get(r["pid"], r["process"])
    for r in rows:
        r["exposure"] = parse.exposure(r["address"])
    return sorted(rows, key=lambda r: (r["exposure"] == "loopback", r["port"]))


def sharing_from_ports(listeners_):
    ports = {l["port"] for l in listeners_ if l["exposure"] != "loopback"}
    rdp = 3389 in ports
    smb = 445 in ports
    return [make("remote_login", "fail" if rdp else "pass", "Remote Desktop on" if rdp else "Off", "",
                 settings_fix("sharing", platform="win32") if rdp else None),
            make("screen_sharing", "fail" if rdp else "pass", "On" if rdp else "Off", ""),
            make("file_sharing", "warn" if smb else "pass", "On" if smb else "Off", "")]


def persistence():
    items = []
    for hive in (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                 r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"):
        for r in parse.reg_run(run(["reg", "query", hive]).out):
            items.append({"label": r["name"], "program": r["command"], "kind": "run key", "scope": "system" if hive.startswith("HKLM") else "user"})
    for t in parse.schtasks_csv(run(["schtasks", "/query", "/fo", "csv", "/v"], timeout=60).out)[:200]:
        items.append({"label": t["name"], "program": t["run"], "kind": "scheduled task", "scope": "system"})
    for it in items:
        exe = it["program"].strip('"').split('" ')[0].split(".exe")[0] + ".exe" if ".exe" in it["program"].lower() else None
        sig = ps("(Get-AuthenticodeSignature -FilePath '%s').Status" % exe.replace("'", "''")).out.strip() if exe else ""
        it["signed"] = sig == "Valid"
        it["verdict"] = "signed" if sig == "Valid" else "unsigned" if sig in ("NotSigned", "HashMismatch") else "unknown"
    return items


def fix(action, arg=None):
    if action == "firewall_on":
        res = run(PS + ["Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-Command','Set-NetFirewallProfile -All -Enabled True'"], timeout=120)
        return res.ok, "Windows Firewall is on." if res.ok else "The change was not made."
    if action == "block_app" and arg:
        rule = "New-NetFirewallRule -DisplayName 'ExtraTunnel block %s' -Direction Inbound -Program '%s' -Action Block" % (os.path.basename(arg), arg.replace("'", "''"))
        res = run(PS + ["Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-Command',\"%s\"" % rule], timeout=120)
        return res.ok, "Blocked." if res.ok else "The change was not made."
    return False, "Not available on Windows yet."
