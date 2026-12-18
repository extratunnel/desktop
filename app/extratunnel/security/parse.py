# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Pure parsers: command output in, plain data out. No command is run here, so every function is tested
with output captured on real machines (tests/test_security_parse.py)."""
from __future__ import annotations

import ipaddress
import re

# ----------------------------------------------------------------------------------------------- macOS


def filevault(text):
    """`fdesetup status` -> True (on), False (off) or None (unknown). 'Encryption in progress' counts as on."""
    t = text.lower()
    if "filevault is on" in t or "encryption in progress" in t:
        return True
    if "filevault is off" in t or "decryption in progress" in t:
        return False
    return None


def firewall_state(text):
    """`socketfilterfw --getglobalstate` -> 0 off, 1 on, 2 on and blocking everything incoming; None unknown."""
    m = re.search(r"State\s*=\s*(\d)", text)
    if m:
        return int(m.group(1))
    t = text.lower()
    if "firewall is enabled" in t:
        return 1
    if "firewall is disabled" in t:
        return 0
    return None


def stealth(text):
    t = text.lower()
    if "stealth mode enabled" in t or "stealth mode is on" in t:
        return True
    if "stealth mode disabled" in t or "stealth mode is off" in t:
        return False
    return None


def firewall_apps(text):
    """`socketfilterfw --listapps` -> [{"path", "allow"}]."""
    apps, current = [], None
    for line in text.splitlines():
        m = re.match(r"\s*\d+\s*:\s*(.+?)\s*$", line)
        if m:
            current = {"path": m.group(1), "allow": None}
            apps.append(current)
            continue
        if current is not None and "(" in line:
            low = line.lower()
            current["allow"] = False if "block" in low else True if "allow" in low else None
    return apps


def sip(text):
    t = text.lower()
    if "status: enabled" in t:
        return True
    if "status: disabled" in t:
        return False
    if "unknown" in t or "custom configuration" in t:
        return False
    return None


def gatekeeper(text):
    t = text.strip().lower()
    if t.startswith("assessments enabled"):
        return True
    if t.startswith("assessments disabled"):
        return False
    return None


def sw_vers(text):
    out = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return {"name": out.get("ProductName", "macOS"), "version": out.get("ProductVersion", ""), "build": out.get("BuildVersion", "")}


def softwareupdate_list(text):
    """`softwareupdate -l` -> [{"label", "title", "version", "recommended", "restart", "security"}]. Empty when up to date."""
    items, current = [], None
    for line in text.splitlines():
        m = re.match(r"\s*\*\s*Label:\s*(.+)$", line)
        if m:
            current = {"label": m.group(1).strip(), "title": m.group(1).strip(), "version": "", "recommended": False,
                       "restart": False}
            items.append(current)
            continue
        if current is not None and "Title:" in line:
            fields = dict((k.strip().lower(), v.strip()) for k, v in re.findall(r"(\w[\w ]*?):\s*([^,]*)", line))
            current["title"] = fields.get("title", current["title"])
            current["version"] = fields.get("version", "")
            current["recommended"] = fields.get("recommended", "").upper() == "YES"
            current["restart"] = "restart" in fields.get("action", "").lower()
    for it in items:
        low = it["title"].lower()
        it["security"] = "security" in low or "rapid security" in low or low.startswith("macos") or "xprotect" in low
    return items


def defaults_bool(text):
    """`defaults read ... key` -> True / False / None (key missing)."""
    t = text.strip()
    if "does not exist" in t or not t:
        return None
    return t in ("1", "YES", "true", "TRUE")


def screen_lock(text):
    """`sysadminctl -screenLock status` (written to stderr) -> seconds before a password is asked, 0 immediate,
    -1 off, None unknown."""
    t = text.lower()
    if "screenlock is off" in t or "screen lock is off" in t:
        return -1
    if "immediate" in t:
        return 0
    m = re.search(r"screenlock delay is (\d+) seconds", t)
    if m:
        return int(m.group(1))
    return None


def airdrop_mode(text):
    t = text.strip()
    if not t or "does not exist" in t:
        return None
    return t                                    # "Everyone", "Contacts Only", "Off"


def scutil_dns(text):
    """`scutil --dns` -> the nameservers of the default resolvers, in order, without duplicates."""
    servers, in_scoped = [], False
    for line in text.splitlines():
        if line.startswith("DNS configuration (for scoped queries)"):
            in_scoped = True
        m = re.match(r"\s*nameserver\[\d+\]\s*:\s*(\S+)", line)
        if m and m.group(1) not in servers and not in_scoped:
            servers.append(m.group(1))
    return servers


def scutil_proxy(text):
    """`scutil --proxy` -> {"http", "https", "socks", "pac", "pac_url"}."""
    vals = dict(re.findall(r"^\s*(\w+)\s*:\s*(.+?)\s*$", text, re.M))

    def on(k):
        return vals.get(k) == "1"
    return {
        "http": "%s:%s" % (vals.get("HTTPProxy"), vals.get("HTTPPort")) if on("HTTPEnable") else None,
        "https": "%s:%s" % (vals.get("HTTPSProxy"), vals.get("HTTPSPort")) if on("HTTPSEnable") else None,
        "socks": "%s:%s" % (vals.get("SOCKSProxy"), vals.get("SOCKSPort")) if on("SOCKSEnable") else None,
        "pac": on("ProxyAutoConfigEnable"),
        "pac_url": vals.get("ProxyAutoConfigURLString") if on("ProxyAutoConfigEnable") else None,
    }


def scutil_nc(text):
    """`scutil --nc list` -> [{"name", "connected", "kind"}] VPN services."""
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*\*?\s*\((\w+)\)\s+\S+\s+(\S+)\s+\S*\s*\"(.+?)\"\s*\[(.+?)\]", line)
        if m:
            out.append({"name": m.group(3), "connected": m.group(1) == "Connected", "kind": m.group(4)})
    return out


def default_route(text):
    """`route -n get default` -> {"gateway", "interface"}."""
    gw = re.search(r"gateway:\s*(\S+)", text)
    iface = re.search(r"interface:\s*(\S+)", text)
    return {"gateway": gw.group(1) if gw else None, "interface": iface.group(1) if iface else None}


def norm_mac(mac):
    """'fe:86:2e:84:b:8a' -> 'fe:86:2e:84:0b:8a'."""
    parts = re.split(r"[:-]", mac.strip().lower())
    if len(parts) != 6:
        return None
    try:
        return ":".join("%02x" % int(p, 16) for p in parts)
    except ValueError:
        return None


def arp_table(text):
    """`arp -an` (macOS) -> [{"ip", "mac", "iface", "permanent"}], without broadcast and multicast entries."""
    out = []
    for line in text.splitlines():
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at (\S+) on (\S+)", line)
        if not m or m.group(2) in ("(incomplete)", "incomplete"):
            continue
        mac = norm_mac(m.group(2))
        ip = m.group(1)
        if not mac or mac == "ff:ff:ff:ff:ff:ff" or ip.endswith(".255") or ipaddress.ip_address(ip).is_multicast:
            continue
        out.append({"ip": ip, "mac": mac, "iface": m.group(3), "permanent": "permanent" in line})
    return out


def locally_administered(mac):
    """A private ('randomised') Wi-Fi address: the second-lowest bit of the first byte is set."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, AttributeError, IndexError):
        return False


def lsof_listen(text):
    """`lsof -nP -iTCP -sTCP:LISTEN` -> [{"process", "pid", "user", "address", "port"}] (one per address and port)."""
    out, seen = [], set()
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 9 or "(LISTEN)" not in line:
            continue
        name = cols[-2] if cols[-1] == "(LISTEN)" else cols[-1]
        addr, _, port = name.rpartition(":")
        if not port.isdigit():
            continue
        proc = cols[0].replace("\\x20", " ")
        key = (cols[1], addr, port)
        if key in seen:
            continue
        seen.add(key)
        out.append({"process": proc, "pid": int(cols[1]), "user": cols[2], "address": addr.strip("[]"), "port": int(port)})
    return out


def netstat_listen_mac(text):
    """`netstat -anv -p tcp` (macOS) -> [{"process", "pid", "address", "port", "family"}] for LISTEN sockets.
    Unlike lsof it shows every process, including the system's own, without administrator rights."""
    out, seen = [], set()
    for line in text.splitlines():
        if "LISTEN" not in line:
            continue
        cols = line.split()
        if len(cols) < 6 or not cols[0].startswith("tcp"):
            continue
        local = cols[3]
        addr, _, port = local.rpartition(".")
        if not port.isdigit():
            continue
        m = re.search(r"LISTEN\s+(?:\d+\s+){4}(.+?):(\d+)\s+[0-9a-f]{5}\s", line)
        proc, pid = (m.group(1).strip(), int(m.group(2))) if m else ("?", 0)
        addr = "*" if addr == "*" else addr
        key = (addr, int(port), pid, cols[0])
        if key in seen:
            continue
        seen.add(key)
        out.append({"process": proc, "pid": pid, "address": addr, "port": int(port), "family": cols[0]})
    return out


def exposure(address):
    """'loopback' (only this computer), 'any' (every network the computer is on) or 'lan' (one address)."""
    a = address.strip("[]")
    if a in ("*", "0.0.0.0", "::", "*.*"):
        return "any"
    if a.startswith("127.") or a in ("::1", "localhost") or a.startswith("::ffff:127."):
        return "loopback"
    return "lan"


def airport(text):
    """`system_profiler SPAirPortDataType` -> {"connected", "ssid", "security", "phy", "channel", "signal", "noise",
    "nearby": [{"ssid", "security", "channel", "band", "signal"}]}."""
    out = {"connected": False, "ssid": None, "security": None, "phy": None, "channel": None, "signal": None, "noise": None,
           "nearby": [], "country": None}
    section, current = None, None
    lines = text.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("Status:"):
            out["connected"] = "Connected" in s
        if s.startswith("Current Network Information:"):
            section = "current"
            continue
        if s.startswith("Other Local Wi-Fi Networks:"):
            section = "nearby"
            continue
        if section and s.endswith(":") and not any(s.startswith(k) for k in ("PHY Mode", "Channel", "Security", "Signal")):
            indent = len(line) - len(line.lstrip())
            if indent <= 8 and section:                      # a new top-level block
                section = None
                continue
            name = s[:-1]
            current = {"ssid": None if name == "<redacted>" else name, "security": None, "channel": None, "band": None,
                       "signal": None, "phy": None}
            if section == "current":
                out["ssid"] = current["ssid"]
                out["_current"] = current
            else:
                out["nearby"].append(current)
            continue
        if s.startswith("Country Code:") and section is None and out["country"] is None:
            out["country"] = s.split(":", 1)[1].strip()
        if current is None or section is None:
            continue
        if s.startswith("Security:"):
            current["security"] = s.split(":", 1)[1].strip()
        elif s.startswith("PHY Mode:"):
            current["phy"] = s.split(":", 1)[1].strip()
        elif s.startswith("Channel:"):
            m = re.match(r"Channel:\s*(\d+)\s*\((\d)GHz", s)
            if m:
                current["channel"], current["band"] = int(m.group(1)), m.group(2) + " GHz"
        elif s.startswith("Signal / Noise:"):
            m = re.findall(r"(-?\d+)\s*dBm", s)
            if m:
                current["signal"] = int(m[0])
                if len(m) > 1 and section == "current":
                    out["noise"] = int(m[1])
    cur = out.pop("_current", None)
    if cur:
        out.update({"security": cur["security"], "phy": cur["phy"], "channel": cur["channel"], "band": cur["band"],
                    "signal": cur["signal"]})
    return out


def wifi_security_grade(security):
    """'strong' (WPA3), 'ok' (WPA2), 'weak' (WEP, WPA, TKIP), 'open' (none), None unknown."""
    if not security:
        return None
    s = security.lower()
    if "none" in s or s == "open" or "open" in s:
        return "open"
    if "wep" in s:
        return "weak"
    if "wpa3" in s:
        return "strong"
    if "wpa2" in s:
        return "ok"
    if "wpa" in s:
        return "weak"
    return None


def codesign(text, code):
    """`codesign -dv --verbose=2 <path>` (stderr) -> {"signed", "adhoc", "team", "authority", "identifier"}."""
    if code != 0 or "not signed" in text:
        return {"signed": False, "adhoc": False, "team": None, "authority": None, "identifier": None}
    team = re.search(r"TeamIdentifier=(.+)", text)
    auth = re.findall(r"Authority=(.+)", text)
    ident = re.search(r"Identifier=(\S+)", text)
    adhoc = "Signature=adhoc" in text or (team and team.group(1).strip() == "not set" and not auth)
    team_id = team.group(1).strip() if team else None
    return {"signed": True, "adhoc": bool(adhoc), "team": team_id if team_id and team_id != "not set" else None,
            "authority": auth[0].strip() if auth else None, "identifier": ident.group(1) if ident else None}


def spctl_assess(text, code):
    """`spctl -a -vv -t exec <app>` -> {"accepted", "source"}."""
    src = re.search(r"source=(.+)", text)
    return {"accepted": code == 0 and "accepted" in text, "source": src.group(1).strip() if src else None}


def dns_sd_browse(text):
    """`dns-sd -B <type> local.` -> [instance names]."""
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*\d+:\d+:\d+\.\d+\s+Add\s+\d+\s+\d+\s+\S+\s+(\S+)\s+(.+?)\s*$", line)
        if m and m.group(2) not in out:
            out.append(m.group(2))
    return out


def ping_rtts(text):
    """`ping` output -> list of round-trip times in milliseconds."""
    return [float(x) for x in re.findall(r"time[=<]([\d.]+)\s*ms", text)]


def ifconfig_utun(text):
    """`ifconfig` -> names of tunnel interfaces that carry an IPv4 address (a VPN is usually one of these)."""
    out, name = [], None
    for line in text.splitlines():
        m = re.match(r"^(\w+):", line)
        if m:
            name = m.group(1)
            continue
        if name and (name.startswith(("utun", "ipsec", "ppp", "tun", "wg"))) and line.strip().startswith("inet "):
            if name not in out:
                out.append(name)
    return out


# ----------------------------------------------------------------------------------------------- Windows
# Written from Microsoft's documented output formats. Not yet run on a Windows computer: see SECURITY_STATUS.md.

def bitlocker(text):
    """`manage-bde -status C:` -> True (protection on), False, None."""
    m = re.search(r"Protection Status:\s*(.+)", text)
    if not m:
        return None
    return "on" in m.group(1).lower() and "off" not in m.group(1).lower()


def ps_json(text):
    """PowerShell `ConvertTo-Json` output -> a list of dicts (a single object becomes a list of one)."""
    import json
    t = text.strip()
    if not t:
        return []
    try:
        data = json.loads(t)
    except ValueError:
        return []
    return data if isinstance(data, list) else [data]


def defender(text):
    """Get-MpComputerStatus | Select AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json"""
    rows = ps_json(text)
    if not rows:
        return None
    r = rows[0]
    return {"enabled": bool(r.get("AntivirusEnabled")), "realtime": bool(r.get("RealTimeProtectionEnabled")),
            "signature_age": r.get("AntivirusSignatureAge")}


def win_firewall(text):
    """Get-NetFirewallProfile | Select Name,Enabled | ConvertTo-Json -> {"Domain": True, ...}"""
    return {r.get("Name"): bool(r.get("Enabled")) for r in ps_json(text) if r.get("Name")}


def netstat_abno(text):
    """`netstat -abno` -> [{"process", "pid", "address", "port"}] for LISTENING TCP sockets. The executable name
    is on the line after the socket, in square brackets, when the command runs with administrator rights."""
    out, last = [], None
    for line in text.splitlines():
        cols = line.split()
        if len(cols) >= 5 and cols[0] == "TCP" and cols[3] == "LISTENING":
            addr, _, port = cols[1].rpartition(":")
            last = {"process": "?", "pid": int(cols[4]) if cols[4].isdigit() else 0, "address": addr.strip("[]"),
                    "port": int(port) if port.isdigit() else 0}
            out.append(last)
            continue
        m = re.match(r"\s*\[(.+)\]\s*$", line)
        if m and last is not None and last["process"] == "?":
            last["process"] = m.group(1)
            continue
        if cols and cols[0] in ("TCP", "UDP"):
            last = None
    return out


def reg_run(text):
    """`reg query HKLM\\...\\Run` -> [{"name", "command"}]."""
    out = []
    for line in text.splitlines():
        m = re.match(r"\s{4}(\S.*?)\s{4}REG_(?:SZ|EXPAND_SZ)\s{4}(.+)$", line)
        if m:
            out.append({"name": m.group(1), "command": m.group(2).strip()})
    return out


def schtasks_csv(text):
    """`schtasks /query /fo csv /v` -> [{"name", "run", "author", "status"}] without Microsoft's own tasks."""
    import csv
    import io
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return []
    head = rows[0]
    idx = {k: i for i, k in enumerate(head)}
    out = []
    for r in rows[1:]:
        if r == head or len(r) < len(head):
            continue
        name = r[idx.get("TaskName", 1)]
        if name.startswith("\\Microsoft\\"):
            continue
        out.append({"name": name, "run": r[idx["Task To Run"]] if "Task To Run" in idx else "",
                    "author": r[idx["Author"]] if "Author" in idx else "", "status": r[idx["Status"]] if "Status" in idx else ""})
    return out


def arp_windows(text):
    """`arp -a` (Windows) -> [{"ip", "mac", "iface", "permanent"}] dynamic entries only."""
    out, iface = [], None
    for line in text.splitlines():
        m = re.match(r"Interface:\s*(\S+)", line)
        if m:
            iface = m.group(1)
            continue
        m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)", line)
        if m and m.group(3).lower() == "dynamic":
            mac = norm_mac(m.group(2))
            if mac and mac != "ff:ff:ff:ff:ff:ff":
                out.append({"ip": m.group(1), "mac": mac, "iface": iface, "permanent": False})
    return out
