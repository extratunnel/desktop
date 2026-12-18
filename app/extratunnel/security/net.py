# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The network around this computer: devices on the local network, the router, DNS answers and whether secure
connections reach the real servers. macOS first; the Windows branches use the same parsers where they can."""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import ipaddress
import json
import socket
import ssl
import sys
import time
import uuid
from pathlib import Path

from . import parse
from .checks import make, settings_fix
from .run import run

DATA = Path(__file__).resolve().parent / "data"
_oui = None
# Services worth browsing for with Bonjour, and what a device that offers one probably is.
MDNS_TYPES = {
    "_airplay._tcp": "tv", "_raop._tcp": "speaker", "_googlecast._tcp": "tv", "_ipp._tcp": "printer",
    "_printer._tcp": "printer", "_pdl-datastream._tcp": "printer", "_companion-link._tcp": "phone", "_hap._tcp": "smart home",
    "_homekit._tcp": "smart home", "_smb._tcp": "computer", "_ssh._tcp": "computer", "_spotify-connect._tcp": "speaker",
    "_sonos._tcp": "speaker", "_rfb._tcp": "computer", "_device-info._tcp": None, "_matter._tcp": "smart home",
    "_amzn-wplay._tcp": "tv", "_androidtvremote2._tcp": "tv", "_workstation._tcp": "computer",
}
VENDOR_KIND = {"Apple": "computer", "Samsung": "phone", "Google": "smart home", "Amazon": "smart home", "Sonos": "speaker",
               "Roku": "tv", "HP": "printer", "Brother": "printer", "Canon": "printer", "Epson": "printer", "Espressif": "iot",
               "Tuya": "iot", "Raspberry Pi": "computer", "Nest": "smart home", "Ring": "camera", "Hikvision": "camera",
               "Dahua": "camera", "Philips Hue": "smart home", "Synology": "storage", "QNAP": "storage", "Nintendo": "console",
               "Sony": "tv", "LG": "tv", "TP-Link": "router", "Netgear": "router", "Ubiquiti": "router", "Eero": "router",
               "Arlo": "camera", "Wyze": "camera", "Reolink": "camera", "Ezviz": "camera", "Intel": "computer", "Dell": "computer",
               "Lenovo": "computer", "Microsoft": "computer", "Xiaomi": "phone", "OnePlus": "phone", "OPPO": "phone", "vivo": "phone"}
# Hosts with fixed, well-known addresses: any resolver must give these, so a different answer means tampering.
STABLE = {"one.one.one.one": {"1.1.1.1", "1.0.0.1"}, "dns.google": {"8.8.8.8", "8.8.4.4"}, "dns.quad9.net": {"9.9.9.9", "149.112.112.112"}}
CDN_SAMPLE = ["www.apple.com", "www.google.com", "github.com", "www.wikipedia.org", "www.microsoft.com", "www.cloudflare.com",
              "login.microsoftonline.com", "accounts.google.com", "www.paypal.com", "www.amazon.com", "slack.com", "zoom.us"]
# Sites checked for interception. None of them is an AI provider, which ExtraTunnel itself opens on purpose when connected.
TLS_HOSTS = ["www.apple.com", "www.wikipedia.org", "github.com", "www.cloudflare.com"]


def oui():
    global _oui
    if _oui is None:
        try:
            _oui = json.loads((DATA / "oui.json").read_text(encoding="utf-8"))["oui"]
        except (OSError, ValueError, KeyError):
            _oui = {}
    return _oui


def vendor(mac):
    if not mac:
        return None
    if parse.locally_administered(mac):
        return None
    return oui().get(mac.replace(":", "")[:6].upper())


# ------------------------------------------------------------------------------------------- where we are
def default_route():
    if sys.platform == "darwin":
        return parse.default_route(run(["/sbin/route", "-n", "get", "default"]).out)
    if sys.platform == "win32":
        res = run(["powershell", "-NoProfile", "-Command",
                   "Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1 NextHop,InterfaceAlias | ConvertTo-Json"])
        rows = parse.ps_json(res.out)
        return {"gateway": rows[0].get("NextHop") if rows else None, "interface": rows[0].get("InterfaceAlias") if rows else None}
    return {"gateway": None, "interface": None}


def local_network(route=None):
    """(own ip, network as ipaddress.IPv4Network) for the interface the default route uses."""
    route = route or default_route()
    own = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((route.get("gateway") or "192.0.2.1", 9))
        own = s.getsockname()[0]
        s.close()
    except OSError:
        pass
    mask = "255.255.255.0"
    if sys.platform == "darwin" and route.get("interface"):
        m = run(["/usr/sbin/ipconfig", "getoption", route["interface"], "subnet_mask"]).out.strip()
        if m.count(".") == 3:
            mask = m
    if not own:
        return None, None
    net = ipaddress.ip_network("%s/%s" % (own, mask), strict=False)
    return own, net


# ------------------------------------------------------------------------------------------- the local network
def _ping(ip):
    if sys.platform == "win32":
        res = run(["ping", "-n", "1", "-w", "400", ip], timeout=3)
    else:
        res = run(["/sbin/ping", "-c", "1", "-W", "500", ip], timeout=3)
    return ip, parse.ping_rtts(res.out)


def _bonjour():
    """{ip: [(instance name, kind)]} from a 3-second Bonjour browse of common service types (dns-sd ships with macOS)."""
    if sys.platform != "darwin":
        return {}
    found = {}

    def browse(stype):
        res = run(["/usr/bin/dns-sd", "-B", stype, "local."], timeout=3)
        return stype, parse.dns_sd_browse(res.out)

    def resolve(item):
        stype, name = item
        res = run(["/usr/bin/dns-sd", "-L", name, stype, "local."], timeout=2.5)
        host = None
        for line in res.out.splitlines():
            if "can be reached at" in line:
                host = line.split("can be reached at", 1)[1].strip().split(":")[0].rstrip(".")
                break
        if not host:
            return None
        try:
            return socket.gethostbyname(host), name, MDNS_TYPES.get(stype), host
        except OSError:
            return None

    with cf.ThreadPoolExecutor(12) as pool:
        instances = [(t, n) for t, names in pool.map(browse, MDNS_TYPES) for n in names][:40]
        for hit in pool.map(resolve, instances):
            if hit:
                ip, name, kind, host = hit
                found.setdefault(ip, []).append((name, kind, host))
    return found


def _reverse(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
        return None if name == ip else name
    except (OSError, UnicodeError):
        return None


NAME_KIND = (("iphone", "phone"), ("android", "phone"), ("galaxy", "phone"), ("pixel", "phone"), ("ipad", "tablet"),
             ("macbook", "computer"), ("imac", "computer"), ("mac mini", "computer"), ("mac-mini", "computer"), ("mac studio", "computer"),
             ("desktop", "computer"), ("laptop", "computer"), ("-pc", "computer"), ("thinkpad", "computer"),
             ("homepod", "speaker"), ("sonos", "speaker"), ("echo", "speaker"), ("apple tv", "tv"), ("appletv", "tv"), ("tv", "tv"),
             ("chromecast", "tv"), ("roku", "tv"), ("printer", "printer"), ("laserjet", "printer"), ("officejet", "printer"),
             ("epson", "printer"), ("brother", "printer"), ("canon", "printer"), ("camera", "camera"), ("cam", "camera"),
             ("watch", "watch"), ("nas", "storage"), ("synology", "storage"), ("hue", "smart home"), ("nest", "smart home"))


def kind_from_name(name):
    low = (name or "").lower()
    for k, v in NAME_KIND:
        if k in low:
            return v
    return None


def arp():
    if sys.platform == "win32":
        return parse.arp_windows(run(["arp", "-a"]).out)
    return parse.arp_table(run(["/usr/sbin/arp", "-an"]).out)


def scan_lan(history=None, sweep=True, active=True):
    """Devices on this network: the ARP table after a ping sweep of the subnet (only when it is a /22 or smaller),
    names from Bonjour and reverse DNS, vendors from the IEEE OUI list. Takes 5 to 15 seconds.

    active=False sends nothing: no sweep, no Bonjour, no reverse lookups. It reads only the router's entry in the
    table the system already keeps, so a router that changes its hardware address is still noticed."""
    sweep = sweep and active
    started = time.time()
    route = default_route()
    own, net = local_network(route)
    rtts = {}
    if sweep and net is not None and net.num_addresses <= 1024 and not net.is_loopback:
        with cf.ThreadPoolExecutor(64) as pool:
            for ip, times in pool.map(_ping, [str(h) for h in net.hosts()]):
                if times:
                    rtts[ip] = times
    bonjour = _bonjour() if active else {}
    table = [a for a in arp() if net is None or ipaddress.ip_address(a["ip"]) in net]
    if not active:
        table = [a for a in table if a["ip"] in (route.get("gateway"), own)]
    arp_hidden = not table and bool(rtts)
    if arp_hidden:
        # macOS hides the neighbour table from apps without Local Network access (and from some unsigned builds):
        # fall back to who answered the ping sweep, without hardware addresses.
        table = [{"ip": ip, "mac": None, "iface": route.get("interface"), "permanent": False} for ip in rtts]
        table += [{"ip": ip, "mac": None, "iface": route.get("interface"), "permanent": False} for ip in bonjour if ip not in rtts
                  and net is not None and ipaddress.ip_address(ip) in net]
    if active:
        with cf.ThreadPoolExecutor(16) as pool:
            names = dict(zip([a["ip"] for a in table], pool.map(_reverse, [a["ip"] for a in table])))
    else:
        names = {}
    network_id = network_key(route, table)
    devices = []
    for a in table:
        ip, mac = a["ip"], a["mac"]
        ven = vendor(mac)
        bj = bonjour.get(ip, [])
        name = bj[0][0] if bj else names.get(ip)
        kind = kind_from_name(name) or next((k for _, k, _ in bj if k), None) or VENDOR_KIND.get(ven or "", None)
        is_gw = ip == route.get("gateway")
        is_me = ip == own
        if is_gw:
            kind = "router"
        if is_me:
            kind, name = "this computer", name or socket.gethostname()
        key = mac or "ip:" + ip
        new = history.seen_device(key, ip, ven, name, kind, network_id) if history is not None and not is_me else False
        row = history.one("SELECT first_seen, trusted FROM devices WHERE mac=?", (key,)) if history is not None else None
        if name and "@" in name:                          # AirPlay speakers are "<hardware id>@<name>"
            name = name.split("@", 1)[1]
        if is_gw and (not name or name in ("unit", "router", "gateway")):
            name = "Router"
        devices.append({"ip": ip, "mac": mac, "vendor": ven, "name": name, "kind": kind or "unknown",
                        "private_mac": parse.locally_administered(mac), "gateway": is_gw, "me": is_me,
                        "rtt": rtts.get(ip, []), "services": sorted({k for _, k, _ in bj if k}), "new": bool(new),
                        "first_seen": row["first_seen"] if row else None, "trusted": bool(row and row["trusted"])})
    if own and not any(d["me"] for d in devices):
        devices.append({"ip": own, "mac": None, "vendor": None, "name": socket.gethostname(), "kind": "this computer",
                        "private_mac": False, "gateway": False, "me": True, "rtt": [], "services": [], "new": False,
                        "first_seen": None, "trusted": True})
    devices.sort(key=lambda d: tuple(int(x) for x in d["ip"].split(".")))
    return {"devices": devices, "network": str(net) if net else None, "own_ip": own, "gateway": route.get("gateway"),
            "interface": route.get("interface"), "network_id": network_id, "took": round(time.time() - started, 1),
            "swept": bool(rtts) or sweep, "arp_hidden": arp_hidden, "scan": bool(active), "ts": int(time.time())}


def network_key(route, table):
    """Names the network without its Wi-Fi name (which macOS hides without Location): the gateway's address and
    the subnet. Two networks with the same router address and different routers are told apart by the MAC check."""
    return "%s via %s" % (route.get("interface") or "?", route.get("gateway") or "?")


def gateway_check(history, lan):
    gw = next((d for d in lan["devices"] if d["gateway"]), None)
    if gw and not gw["mac"] and lan.get("arp_hidden"):
        return make("gateway_stable", "unknown", "Needs Local Network access", "macOS hides the router's hardware address "
                    "until ExtraTunnel may see the local network.", settings_fix("local_network", "Allow Local Network"))
    if not gw or not gw["mac"]:
        return make("gateway_stable", "unknown", "No router seen", "")
    before = history.seen_gateway(lan["network_id"], gw["ip"], gw["mac"]) if history is not None else []
    if before:
        history.event("network", "flagged", "Router hardware address changed", "high",
                      "%s was %s, now %s" % (gw["ip"], before[-1], gw["mac"]))
        return make("gateway_stable", "fail", "Changed", "%s answered as %s before and %s now. A new router explains this; "
                    "if nothing changed, someone may be impersonating it." % (gw["ip"], before[-1], gw["mac"]),
                    {"kind": "action", "action": "trust_gateway", "label": "It's my new router", "admin": False},
                    {"ip": gw["ip"], "mac": gw["mac"], "before": before})
    return make("gateway_stable", "pass", "Unchanged", "%s · %s%s" % (gw["ip"], gw["mac"], " · " + gw["vendor"] if gw["vendor"] else ""),
                None, {"ip": gw["ip"], "mac": gw["mac"], "vendor": gw["vendor"]})


def lan_off_check():
    return make("lan_unknown", "na", "Scan off", "Turn on the network scan in Settings to look for other devices on this "
                "network. Company networks may flag it.", {"kind": "link", "page": "settings", "label": "Open Settings"}, {"count": 0})


def lan_check(lan):
    others = [d for d in lan["devices"] if not d["me"] and not d["gateway"]]
    unknown = [d for d in others if not d["trusted"] and d["new"]]
    if not others:
        return make("lan_unknown", "pass", "Only you", "", None, {"count": 0})
    if unknown:
        return make("lan_unknown", "warn", "%d new" % len(unknown), ", ".join(d["name"] or d["vendor"] or d["ip"] for d in unknown[:4]),
                    {"kind": "link", "page": "network", "label": "Review devices"}, {"count": len(others), "new": len(unknown)})
    return make("lan_unknown", "pass", "%d known" % len(others), "", None, {"count": len(others)})


# ------------------------------------------------------------------------------------------- DNS
def doh(name, rtype="A", timeout=4.0):
    """Ask Cloudflare's resolver directly over HTTPS, by IP address, so the system's DNS is not involved."""
    import httpx
    try:
        with httpx.Client(timeout=timeout, trust_env=False, verify=_certifi_ctx()) as c:
            r = c.get("https://1.1.1.1/dns-query", params={"name": name, "type": rtype}, headers={"accept": "application/dns-json"})
            data = r.json()
        return {"status": data.get("Status"), "ips": sorted({a["data"] for a in data.get("Answer", []) if a.get("type") in (1, 28)})}
    except Exception as exc:              # offline, or 1.1.1.1 blocked
        return {"status": None, "ips": [], "error": str(exc)[:120]}


def system_resolve(name):
    t = time.perf_counter()
    try:
        infos = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
        ips = sorted({i[4][0] for i in infos})
    except socket.gaierror:
        ips = []
    return ips, round((time.perf_counter() - t) * 1000, 1)


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_unspecified or a.is_reserved
    except ValueError:
        return False


def dns_check():
    """Three tests: a name that does not exist must not resolve (no NXDOMAIN rewriting); names with fixed addresses
    must resolve to them; popular sites must not resolve to private addresses. Plus the lookup times for the chart."""
    findings, rows = [], []
    bogus = "et-%s.example.com" % uuid.uuid4().hex[:12]
    ips, ms = system_resolve(bogus)
    if ips:
        findings.append("A name that does not exist resolved to %s: your DNS rewrites errors (often adverts)." % ips[0])
    for host, expect in STABLE.items():
        ips, ms = system_resolve(host)
        rows.append({"host": host, "system": ips, "ms": ms, "expected": sorted(expect)})
        if ips and not set(ips) & expect:
            findings.append("%s resolved to %s instead of %s." % (host, ips[0], sorted(expect)[0]))
    with cf.ThreadPoolExecutor(8) as pool:
        sys_answers = list(pool.map(system_resolve, CDN_SAMPLE))
        doh_answers = list(pool.map(doh, CDN_SAMPLE[:6]))
    for host, (ips, ms) in zip(CDN_SAMPLE, sys_answers):
        rows.append({"host": host, "system": ips, "ms": ms})
        bad = [i for i in ips if _private(i)]
        if bad and not ips == ["0.0.0.0"]:
            findings.append("%s resolved to a private address %s." % (host, bad[0]))
    agree = 0
    for host, d in zip(CDN_SAMPLE[:6], doh_answers):
        mine = next(r for r in rows if r["host"] == host)
        mine["doh"] = d["ips"]
        if d["ips"] and set(d["ips"]) & set(mine["system"]):
            agree += 1
        elif d["ips"] and mine["system"]:
            mine["note"] = "Different addresses from 1.1.1.1; normal for sites behind content networks."
    doh_ok = any(d["ips"] for d in doh_answers)
    data = {"rows": rows, "doh_reachable": doh_ok, "agree": agree, "compared": len(doh_answers), "nx_test": bogus}
    if findings:
        return make("dns_integrity", "fail", "Tampered", findings[0], settings_fix("network", "Check DNS settings"), data), data
    return make("dns_integrity", "pass", "Clean", "Fixed-address names, missing names and %d sites resolved as they should." % len(CDN_SAMPLE),
                None, data), data


# ------------------------------------------------------------------------------------------- TLS
def _certifi_ctx():
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _peer(host, ctx, timeout=5):
    with socket.create_connection((host, 443), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
            cert = s.getpeercert() or {}
            return der, cert


def _spki_sha256(der):
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        c = x509.load_der_x509_certificate(der)
        spki = c.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        issuer = c.issuer.rfc4514_string()
        org = next((a.value for a in c.issuer if a.oid.dotted_string == "2.5.4.10"), None)
        return hashlib.sha256(spki).hexdigest(), issuer, org
    except Exception:
        return hashlib.sha256(der).hexdigest(), None, None


def tls_check(history=None):
    """Fetch each site's certificate twice: once trusting only Mozilla's public roots (certifi), once trusting this
    computer's own store. A certificate that only this computer trusts is a proxy, antivirus or someone else reading
    encrypted traffic. The public-key hash is remembered per site (trust on first use) and a change is shown."""
    rows, intercepted = [], []
    pins = (history.get("tls_pins", {}) if history is not None else {}) or {}
    public = _certifi_ctx()
    for host in TLS_HOSTS:
        row = {"host": host}
        try:
            der, _ = _peer(host, public)
            spki, issuer, org = _spki_sha256(der)
            row.update(ok=True, issuer=org or issuer, spki=spki[:16])
            prev = pins.get(host)
            row["pin"] = "same" if prev == spki else "first" if not prev else "changed"
            pins[host] = spki
        except ssl.SSLCertVerificationError as exc:
            row.update(ok=False, error="Not signed by a public authority: %s" % exc.verify_message)
            try:
                der, _ = _peer(host, ssl.create_default_context())
                _, issuer, org = _spki_sha256(der)
                row["issuer"] = org or issuer
            except Exception:
                pass
            intercepted.append(row)
        except OSError as exc:
            row.update(ok=None, error=str(exc)[:100])
        rows.append(row)
    if history is not None:
        history.put("tls_pins", pins)
    reached = [r for r in rows if r.get("ok") is not None]
    data = {"rows": rows}
    if intercepted:
        r = intercepted[0]
        return make("tls_integrity", "fail", "Intercepted", "%s was answered with a certificate from %s, which only this "
                    "computer trusts." % (r["host"], r.get("issuer") or "an unknown issuer"), None, data)
    if not reached:
        return make("tls_integrity", "unknown", "Offline", "None of the test sites could be reached.", None, data)
    return make("tls_integrity", "pass", "Not intercepted", "%d sites presented certificates from public authorities." % len(reached),
                None, data)


# ------------------------------------------------------------------------------------------- Wi-Fi and ports
def wifi_check(info):
    if not info or not info.get("connected"):
        return make("wifi_security", "na", "Not on Wi-Fi", "", None, info)
    grade = parse.wifi_security_grade(info.get("security"))
    sec = info.get("security") or "Unknown"
    if grade in ("strong", "ok"):
        return make("wifi_security", "pass", sec, "", None, info)
    if grade == "weak":
        return make("wifi_security", "fail", sec, "This encryption can be broken in minutes. Use WPA2 or WPA3.", settings_fix("wifi"), info)
    if grade == "open":
        return make("wifi_security", "fail", "Open network", "Anyone nearby can see unencrypted traffic. Turn on a VPN or the AI shield.",
                    settings_fix("wifi"), info)
    return make("wifi_security", "unknown", sec, "", None, info)


KNOWN_SERVICE_PORTS = {22: "Remote login", 445: "File sharing", 548: "File sharing (AFP)", 5900: "Screen sharing",
                       3283: "Remote management", 5000: "AirPlay receiver", 7000: "AirPlay receiver", 88: "Kerberos",
                       3389: "Remote desktop", 139: "NetBIOS", 135: "RPC", 5357: "Network discovery"}
EXPECTED_OPEN = {"rapportd", "ControlCenter", "ControlCe", "sharingd", "launchd", "ExtraTunnel", "ExtraTunn", "remoted",
                 "mDNSResponder", "AirPlayXPCHelper", "svchost.exe", "System", "lsass.exe", "wininit.exe", "services.exe",
                 "spoolsv.exe"}


def ports_check(listeners):
    exposed = [l for l in listeners if l["exposure"] != "loopback"]
    unexpected = [l for l in exposed if l["process"] not in EXPECTED_OPEN and l["port"] not in (5000, 7000)]
    data = {"listeners": listeners, "exposed": len(exposed), "unexpected": len(unexpected)}
    if not exposed:
        return make("open_ports", "pass", "None", "Every listening program answers only this computer.", None, data)
    names = sorted({"%s:%d" % (l["process"], l["port"]) for l in unexpected})
    if unexpected:
        return make("open_ports", "warn", "%d open" % len(unexpected), ", ".join(names[:4]) + (" and more" if len(names) > 4 else ""),
                    {"kind": "link", "page": "network", "label": "Review ports"}, data)
    return make("open_ports", "pass", "System only", "Only the system's own services (AirPlay, Handoff) listen on the network.", None, data)
