# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel contributors
"""The security check parsers, fed with command output captured on a real Mac (macOS 27, December 2026).
Names, addresses and hardware identifiers in the captures were replaced; the layout is exactly as printed.
The Windows samples follow Microsoft's documented formats and have not come from a Windows computer yet."""
from extratunnel.security import parse as P
from extratunnel.security import checks as C

# --------------------------------------------------------------------------------------------- captured on macOS

LISTAPPS = """Total number of apps = 3
1 : /usr/local/libexec/remotepairingdeviced
             (Allow incoming connections)
2 : /usr/bin/python3
             (Allow incoming connections)
3 : /Applications/Example.app
             (Block incoming connections)
"""

SWU = """Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: Command Line Tools for Xcode 27.3-27.3
\tTitle: Command Line Tools for Xcode 27.3, Version: 27.3, Size: 525423KiB, Recommended: YES,
* Label: macOS 27.3-26C62
\tTitle: macOS 27.3, Version: 27.3, Size: 7201473KiB, Recommended: YES, Action: restart,
"""

SCUTIL_DNS = """DNS configuration

resolver #1
  nameserver[0] : fe80::1%en0
  nameserver[1] : 192.168.1.1
  if_index : 11 (en0)
  flags    : Request A records, Request AAAA records

resolver #2
  domain   : local
  options  : mdns

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 10.9.9.9
  if_index : 11 (en0)
"""

SCUTIL_PROXY = """<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  FTPPassive : 1
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:8787/proxy.pac
}
"""

ARP = """? (192.168.1.1) at c0:2e:1d:71:99:70 on en0 ifscope [ethernet]
? (192.168.1.2) at 52:58:43:b0:9d:31 on en0 ifscope permanent [ethernet]
? (192.168.1.4) at fe:86:2e:84:b:8a on en0 ifscope [ethernet]
? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
"""

LSOF = """COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    433 alex   11u  IPv4 0xff80cd084583eccd      0t0  TCP *:54762 (LISTEN)
rapportd    433 alex   12u  IPv6 0x81ae80f60a5dbe8f      0t0  TCP *:54762 (LISTEN)
ControlCe   541 alex    9u  IPv4 0x86512b64283a95ce      0t0  TCP *:7000 (LISTEN)
node      9001 alex   23u  IPv4 0x1111111111111111      0t0  TCP 127.0.0.1:8796 (LISTEN)
Code\\x20H 7777 alex   40u  IPv6 0x2222222222222222      0t0  TCP [::1]:6010 (LISTEN)
"""

NETSTAT = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rxbytes      txbytes  rhiwat  shiwat    process:pid   state   options           gencnt    flags   flags1 usscnt rtncnt fltrs
tcp4       0      0  127.0.0.1.58631        *.*                    LISTEN                 0            0  131072  131072             java:70718  00000 00000006 00000000025d90a6 00000000 00000800      2      0 000000
tcp6       0      0  *.54762                *.*                    LISTEN                 0            0  131072  131072         rapportd:433    00100 00000006 00000000025c0d4b 00000001 00000800      1      0 000000
tcp4       0      0  192.168.1.2.60123      17.57.146.1.443        ESTABLISHED       4567         8910  131072  131072         apsd:300    00102 00000000 00000000025c0d4c 00000001 00000800      1      0 000000
"""

AIRPORT = """Wi-Fi:

      Interfaces:
        en0:
          Card Type: Wi-Fi  (0x14E4, 0x4387)
          Country Code: IN
          Supported PHY Modes: 802.11 a/b/g/n/ac/ax
          Status: Connected
          Current Network Information:
            <redacted>:
              PHY Mode: 802.11ax
              Channel: 60 (5GHz, 80MHz)
              Country Code: IN
              Network Type: Infrastructure
              Security: WPA2 Personal
              Signal / Noise: -57 dBm / -89 dBm
              Transmit Rate: 720
          Other Local Wi-Fi Networks:
            <redacted>:
              PHY Mode: 802.11a/n/ac
              Channel: 44 (5GHz, 80MHz)
              Network Type: Infrastructure
              Security: WPA2 Personal
              Signal / Noise: -71 dBm / -92 dBm
            Cafe Guest:
              PHY Mode: 802.11b/g/n
              Channel: 6 (2GHz, 20MHz)
              Network Type: Infrastructure
              Security: None
              Signal / Noise: -80 dBm / -95 dBm
        awdl0:
          MAC Address: 00:00:00:00:00:00
"""

CODESIGN_DEV = """Executable=/Applications/Arc.app/Contents/MacOS/Arc
Identifier=company.thebrowser.Browser
Format=app bundle with Mach-O universal (x86_64 arm64)
Authority=Developer ID Application: The Browser Company of New York Inc. (S6N382Y83G)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=S6N382Y83G
"""
CODESIGN_ADHOC = """Executable=/Users/alex/Applications/Tool.app/Contents/MacOS/Tool
Identifier=tool-55554944
Format=app bundle with Mach-O thin (arm64)
Signature=adhoc
TeamIdentifier=not set
"""
CODESIGN_APPLE = """Executable=/Applications/Safari.app/Contents/MacOS/Safari
Identifier=com.apple.Safari
Authority=Software Signing
Authority=Apple Code Signing Certification Authority
Authority=Apple Root CA
TeamIdentifier=not set
"""


def test_filevault_firewall_sip_gatekeeper():
    assert P.filevault("FileVault is Off.\n") is False
    assert P.filevault("FileVault is On.\n") is True
    assert P.filevault("Encryption in progress: Percent completed = 12.3\n") is True
    assert P.filevault("") is None
    assert P.firewall_state("Firewall is disabled. (State = 0)\n") == 0
    assert P.firewall_state("Firewall is enabled. (State = 1)\n") == 1
    assert P.firewall_state("Firewall is blocking all non-essential incoming connections. (State = 2)") == 2
    assert P.stealth("Firewall stealth mode is off\n") is False
    assert P.stealth("Firewall stealth mode is on\n") is True
    assert P.sip("System Integrity Protection status: enabled.\n") is True
    assert P.sip("System Integrity Protection status: disabled.\n") is False
    assert P.gatekeeper("assessments enabled\n") is True
    assert P.gatekeeper("assessments disabled\n") is False


def test_firewall_apps():
    apps = P.firewall_apps(LISTAPPS)
    assert [a["path"] for a in apps] == ["/usr/local/libexec/remotepairingdeviced", "/usr/bin/python3", "/Applications/Example.app"]
    assert [a["allow"] for a in apps] == [True, True, False]


def test_versions_and_updates():
    assert P.sw_vers("ProductName:\t\tmacOS\nProductVersion:\t\t27.0\nBuildVersion:\t\t26A428\n") == {"name": "macOS", "version": "27.0", "build": "26A428"}
    items = P.softwareupdate_list(SWU)
    assert [i["title"] for i in items] == ["Command Line Tools for Xcode 27.3", "macOS 27.3"]
    assert items[1]["restart"] and items[1]["recommended"] and items[1]["security"]
    assert not items[0]["restart"] and not items[0]["security"]
    assert P.softwareupdate_list("Software Update Tool\n\nFinding available software\nNo new software available.\n") == []


def test_defaults_screen_lock_airdrop():
    assert P.defaults_bool("1\n") is True
    assert P.defaults_bool("0\n") is False
    assert P.defaults_bool("The domain/default pair of (x, y) does not exist") is None
    assert P.screen_lock("screenLock delay is 300 seconds\n") == 300
    assert P.screen_lock("screenLock delay is immediate\n") == 0
    assert P.screen_lock("screenLock is off\n") == -1
    assert P.airdrop_mode("Everyone\n") == "Everyone"
    assert P.airdrop_mode("") is None


def test_dns_proxy_route():
    assert P.scutil_dns(SCUTIL_DNS) == ["fe80::1%en0", "192.168.1.1"]          # scoped resolvers are left out
    px = P.scutil_proxy(SCUTIL_PROXY)
    assert px["pac"] and px["pac_url"] == "http://127.0.0.1:8787/proxy.pac" and px["http"] is None
    assert P.default_route("   route to: default\ndestination: default\n    gateway: 192.168.1.1\n  interface: en0\n") == {"gateway": "192.168.1.1", "interface": "en0"}
    vpn = P.scutil_nc('Available network connection services in the current set (*=enabled):\n* (Connected)      7A1B2C3D-0000 VPN (com.cloudflare.1dot1dot1dot1.macos) "Cloudflare WARP"  [VPN:com.cloudflare.1dot1dot1dot1.macos]\n')
    assert vpn == [{"name": "Cloudflare WARP", "connected": True, "kind": "VPN:com.cloudflare.1dot1dot1dot1.macos"}]


def test_arp_and_macs():
    rows = P.arp_table(ARP)
    assert [r["ip"] for r in rows] == ["192.168.1.1", "192.168.1.2", "192.168.1.4"]
    assert rows[2]["mac"] == "fe:86:2e:84:0b:8a"                                 # padded
    assert rows[1]["permanent"] and not rows[0]["permanent"]
    assert P.norm_mac("A4-83-E7-1-2-3") == "a4:83:e7:01:02:03"
    assert P.norm_mac("nonsense") is None
    assert P.locally_administered("fe:86:2e:84:0b:8a") is True                   # a private Wi-Fi address
    assert P.locally_administered("c0:2e:1d:71:99:70") is False


def test_listeners():
    rows = P.lsof_listen(LSOF)
    assert [(r["process"], r["port"], r["address"]) for r in rows] == [
        ("rapportd", 54762, "*"), ("ControlCe", 7000, "*"), ("node", 8796, "127.0.0.1"), ("Code H", 6010, "::1")]
    ns = P.netstat_listen_mac(NETSTAT)
    assert [(r["process"], r["pid"], r["address"], r["port"], r["family"]) for r in ns] == [
        ("java", 70718, "127.0.0.1", 58631, "tcp4"), ("rapportd", 433, "*", 54762, "tcp6")]
    assert P.exposure("*") == "any" and P.exposure("0.0.0.0") == "any" and P.exposure("[::]") == "any"
    assert P.exposure("127.0.0.1") == "loopback" and P.exposure("::1") == "loopback"
    assert P.exposure("192.168.1.2") == "lan"


def test_wifi():
    w = P.airport(AIRPORT)
    assert w["connected"] and w["ssid"] is None                                   # macOS hides the name without Location
    assert (w["security"], w["phy"], w["channel"], w["band"], w["signal"], w["noise"]) == ("WPA2 Personal", "802.11ax", 60, "5 GHz", -57, -89)
    assert [(n["ssid"], n["security"], n["channel"]) for n in w["nearby"]] == [(None, "WPA2 Personal", 44), ("Cafe Guest", "None", 6)]
    assert w["country"] == "IN"
    assert P.wifi_security_grade("WPA3 Personal") == "strong"
    assert P.wifi_security_grade("WPA2 Personal") == "ok"
    assert P.wifi_security_grade("WPA2/WPA3 Personal") == "strong"
    assert P.wifi_security_grade("WEP") == "weak"
    assert P.wifi_security_grade("None") == "open"
    assert P.wifi_security_grade(None) is None


def test_codesign_and_spctl():
    dev = P.codesign(CODESIGN_DEV, 0)
    assert dev["signed"] and not dev["adhoc"] and dev["team"] == "S6N382Y83G" and dev["authority"].startswith("Developer ID Application")
    adhoc = P.codesign(CODESIGN_ADHOC, 0)
    assert adhoc["signed"] and adhoc["adhoc"] and adhoc["team"] is None
    apple = P.codesign(CODESIGN_APPLE, 0)
    assert apple["signed"] and not apple["adhoc"] and apple["team"] is None and "Software Signing" in apple["authority"]
    assert P.codesign("/tmp/x: code object is not signed at all\n", 1)["signed"] is False
    assert P.spctl_assess("/Applications/Arc.app: accepted\nsource=Notarized Developer ID\n", 0) == {"accepted": True, "source": "Notarized Developer ID"}
    assert P.spctl_assess("/Applications/Tool.app: rejected\n", 3)["accepted"] is False


def test_bonjour_ping_tunnels():
    browse = """Browsing for _airplay._tcp.local.
DATE: ---Wed 17 Dec 2026---
16:41:10.123  ...STARTING...
Timestamp     A/R    Flags  if Domain               Service Type         Instance Name
16:41:10.456  Add        3  11 local.               _airplay._tcp.       Living Room TV
16:41:10.457  Add        2  11 local.               _airplay._tcp.       Alex's MacBook Air
16:41:10.458  Add        2  11 local.               _airplay._tcp.       Living Room TV
"""
    assert P.dns_sd_browse(browse) == ["Living Room TV", "Alex's MacBook Air"]
    assert P.ping_rtts("64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=4.721 ms\n64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=3.2 ms\n") == [4.721, 3.2]
    ifc = "lo0: flags=8049<UP>\n\tinet 127.0.0.1 netmask 0xff000000\nutun3: flags=8051<UP>\n\tinet 172.16.0.2 --> 172.16.0.2 netmask 0xffffffff\nutun0: flags=8051<UP>\n\tinet6 fe80::1%utun0 prefixlen 64\n"
    assert P.ifconfig_utun(ifc) == ["utun3"]


# --------------------------------------------------------------------------------------------- Windows (documented formats)

def test_windows_parsers():
    assert P.bitlocker("Volume C: [OS]\n    Conversion Status:    Fully Encrypted\n    Protection Status:    Protection On\n") is True
    assert P.bitlocker("    Protection Status:    Protection Off\n") is False
    assert P.bitlocker("ERROR: An attempt to access a required resource was denied.") is None
    assert P.defender('{"AntivirusEnabled": true, "RealTimeProtectionEnabled": false, "AntivirusSignatureAge": 2}') == {"enabled": True, "realtime": False, "signature_age": 2}
    assert P.win_firewall('[{"Name":"Domain","Enabled":true},{"Name":"Private","Enabled":true},{"Name":"Public","Enabled":false}]') == {"Domain": True, "Private": True, "Public": False}
    netstat = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1032
  RpcSs
 [svchost.exe]
  TCP    127.0.0.1:8787         0.0.0.0:0              LISTENING       4410
 [ExtraTunnel.exe]
  TCP    192.168.1.20:50211     20.42.65.84:443        ESTABLISHED     5120
 [msedge.exe]
  TCP    [::]:445               [::]:0                 LISTENING       4
 Can not obtain ownership information
"""
    rows = P.netstat_abno(netstat)
    assert [(r["process"], r["pid"], r["address"], r["port"]) for r in rows] == [
        ("svchost.exe", 1032, "0.0.0.0", 135), ("ExtraTunnel.exe", 4410, "127.0.0.1", 8787), ("?", 4, "::", 445)]
    run = "\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n    OneDrive    REG_SZ    \"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background\n    Updater    REG_EXPAND_SZ    %LOCALAPPDATA%\\Updater\\up.exe\n"
    assert P.reg_run(run) == [{"name": "OneDrive", "command": '"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background'},
                              {"name": "Updater", "command": "%LOCALAPPDATA%\\Updater\\up.exe"}]
    tasks = '"HostName","TaskName","Next Run Time","Status","Author","Task To Run"\n' \
            '"PC","\\Microsoft\\Windows\\Defrag\\ScheduledDefrag","N/A","Ready","Microsoft Corporation","%windir%\\system32\\defrag.exe"\n' \
            '"PC","\\GoogleUpdateTaskMachineUA","12/18/2026 10:00:00","Ready","Google","C:\\Program Files\\Google\\Update\\GoogleUpdate.exe /ua"\n'
    assert P.schtasks_csv(tasks) == [{"name": "\\GoogleUpdateTaskMachineUA", "run": "C:\\Program Files\\Google\\Update\\GoogleUpdate.exe /ua", "author": "Google", "status": "Ready"}]
    arp = "\nInterface: 192.168.1.20 --- 0xb\n  Internet Address      Physical Address      Type\n  192.168.1.1           c0-2e-1d-71-99-70     dynamic\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
    assert P.arp_windows(arp) == [{"ip": "192.168.1.1", "mac": "c0:2e:1d:71:99:70", "iface": "192.168.1.20", "permanent": False}]


# --------------------------------------------------------------------------------------------- scoring

def test_score_and_fix_next():
    rows = [C.make("disk_encryption", "fail", "Off"), C.make("firewall", "pass", "On"), C.make("sip", "pass", "On"),
            C.make("os_updates", "warn", "1 waiting"), C.make("breach", "unknown", "Not checked")]
    score, by_cat = C.score(rows)
    assert 0 < score < 100 and "device" in by_cat
    assert C.score([C.make("firewall", "pass", "On")])[0] == 100
    nxt = C.fix_next(rows)
    assert nxt and nxt[0]["id"] == "disk_encryption"                             # the heaviest failure comes first
