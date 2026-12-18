# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""macOS checks. Each reads the system with a stock command (no administrator rights, no osquery needed) and
returns one check from the catalogue. Fixes that need administrator rights only run from a click, through the
system's own password dialog (run.run_admin)."""
from __future__ import annotations

import os
import threading
import time

from . import parse
from .checks import action_fix, make, settings_fix
from .run import run, run_admin

SFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"
UPDATES_EVERY = 6 * 3600
_updates = {"ts": 0, "items": None, "running": False, "error": None}
_updates_lock = threading.Lock()


def os_info():
    v = parse.sw_vers(run(["/usr/bin/sw_vers"]).out)
    model = run(["/usr/sbin/sysctl", "-n", "hw.model"]).out.strip()
    chip = run(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"]).out.strip()
    host = run(["/usr/sbin/scutil", "--get", "ComputerName"]).out.strip() or os.uname().nodename
    return {"platform": "macos", "os": "%s %s" % (v["name"], v["version"]), "build": v["build"], "model": model,
            "chip": chip, "name": host}


def disk_encryption():
    on = parse.filevault(run(["/usr/bin/fdesetup", "status"]).text)
    if on is None:
        return make("disk_encryption", "unknown", "Unknown", "fdesetup gave no answer.", settings_fix("filevault"))
    return make("disk_encryption", "pass" if on else "fail", "FileVault on" if on else "FileVault off",
                "" if on else "Turning it on takes a few minutes and runs in the background.",
                None if on else settings_fix("filevault", "Turn on FileVault"))


def firewall():
    st = parse.firewall_state(run([SFW, "--getglobalstate"]).text)
    apps = parse.firewall_apps(run([SFW, "--listapps"]).text)
    stealth = parse.stealth(run([SFW, "--getstealthmode"]).text)
    data = {"state": st, "apps": apps, "stealth": stealth}
    if st is None:
        fw = make("firewall", "unknown", "Unknown", "", settings_fix("firewall"), data)
    else:
        fw = make("firewall", "pass" if st else "fail", {0: "Off", 1: "On", 2: "On, blocking all incoming"}.get(st, "On"),
                  "%d apps have a rule." % len(apps), None if st else action_fix("firewall_on", "Turn on firewall"), data)
    if stealth is None:
        sm = make("firewall_stealth", "unknown", "Unknown")
    else:
        sm = make("firewall_stealth", "pass" if stealth else "warn", "On" if stealth else "Off", "",
                  None if stealth else action_fix("stealth_on", "Turn on stealth mode"))
    return [fw, sm]


def sip():
    on = parse.sip(run(["/usr/bin/csrutil", "status"]).text)
    if on is None:
        return make("sip", "unknown", "Unknown")
    return make("sip", "pass" if on else "fail", "On" if on else "Off",
                "" if on else "Only changeable from Recovery: restart holding the power button, then Utilities > Terminal > csrutil enable.")


def gatekeeper():
    on = parse.gatekeeper(run(["/usr/sbin/spctl", "--status"]).text)
    if on is None:
        return make("gatekeeper", "unknown", "Unknown")
    return make("gatekeeper", "pass" if on else "fail", "On" if on else "Off", "",
                None if on else settings_fix("privacy", "Open Privacy & Security"))


def refresh_updates(force=False):
    """`softwareupdate -l` takes 10 to 60 seconds and asks Apple's servers, so it runs in the background at most
    every six hours, and the last answer is kept."""
    with _updates_lock:
        if _updates["running"] or (not force and time.time() - _updates["ts"] < UPDATES_EVERY and _updates["items"] is not None):
            return False
        _updates["running"] = True

    def work():
        try:
            res = run(["/usr/sbin/softwareupdate", "-l"], timeout=180)
            items = parse.softwareupdate_list(res.text)
            if res.timed_out:
                _updates["error"] = "Apple's update server did not answer in time."
            else:
                _updates.update(items=items, error=None)
            _updates["ts"] = time.time()
        finally:
            _updates["running"] = False
    threading.Thread(target=work, name="softwareupdate", daemon=True).start()
    return True


def os_updates(cached=None):
    if cached is not None:
        _updates.update(cached)
    refresh_updates()
    items = _updates["items"]
    if items is None:
        return make("os_updates", "unknown", "Checking…" if _updates["running"] else "Not checked yet",
                    "Asking Apple for updates takes up to a minute; this runs in the background.", settings_fix("updates"),
                    {"items": [], "checked": _updates["ts"], "running": _updates["running"]})
    sys_items = [i for i in items if i.get("security") or i.get("restart")]
    data = {"items": items, "checked": _updates["ts"], "running": _updates["running"]}
    if sys_items:
        return make("os_updates", "fail", "%d waiting" % len(items), ", ".join(i["title"] for i in items[:3]),
                    settings_fix("updates", "Install updates"), data)
    if items:
        return make("os_updates", "warn", "%d app update%s" % (len(items), "s" * (len(items) != 1)),
                    ", ".join(i["title"] for i in items[:3]), settings_fix("updates", "Install updates"), data)
    return make("os_updates", "pass", "Up to date", "", None, data)


def updates_cache():
    return {k: _updates[k] for k in ("ts", "items")}


def auto_updates():
    rd = lambda dom, key: parse.defaults_bool(run(["/usr/bin/defaults", "read", dom, key]).text)   # noqa: E731
    su = "/Library/Preferences/com.apple.SoftwareUpdate"
    vals = {"check": rd(su, "AutomaticCheckEnabled"), "download": rd(su, "AutomaticDownload"),
            "macos": rd(su, "AutomaticallyInstallMacOSUpdates"), "critical": rd(su, "CriticalUpdateInstall"),
            "config": rd(su, "ConfigDataInstall"), "apps": rd("/Library/Preferences/com.apple.commerce", "AutoUpdate")}
    # A key that is missing means the system default, which is on for checking, security responses and data files.
    security_on = vals["critical"] is not False and vals["config"] is not False
    install_on = bool(vals["macos"])
    if security_on and install_on:
        return make("auto_updates", "pass", "On", "", None, vals)
    if security_on:
        return make("auto_updates", "warn", "Security only", "macOS updates are downloaded but not installed by themselves.",
                    settings_fix("updates", "Turn on automatic install"), vals)
    return make("auto_updates", "fail", "Off", "", settings_fix("updates", "Turn on automatic updates"), vals)


def screen_lock():
    res = run(["/usr/sbin/sysadminctl", "-screenLock", "status"])
    delay = parse.screen_lock(res.text)
    if delay is None:
        return make("screen_lock", "unknown", "Unknown", "", settings_fix("lock"))
    if delay < 0:
        return make("screen_lock", "fail", "No password after sleep", "", settings_fix("lock", "Ask for password"), {"delay": delay})
    if delay <= 300:
        word = "Immediately" if delay == 0 else "After %d min" % max(1, delay // 60) if delay >= 60 else "After %d s" % delay
        return make("screen_lock", "pass", word, "Password needed after the screen saver or sleep.", None, {"delay": delay})
    return make("screen_lock", "warn", "After %d min" % (delay // 60), "Five minutes or less is the usual expectation.",
                settings_fix("lock", "Shorten the delay"), {"delay": delay})


def login_window():
    lw = "/Library/Preferences/com.apple.loginwindow"
    auto = run(["/usr/bin/defaults", "read", lw, "autoLoginUser"])
    auto_user = auto.out.strip() if auto.ok and auto.out.strip() else None
    guest = parse.defaults_bool(run(["/usr/bin/defaults", "read", lw, "GuestEnabled"]).text)
    return [
        make("auto_login", "fail" if auto_user else "pass", "On for %s" % auto_user if auto_user else "Off", "",
             settings_fix("users", "Turn off automatic login") if auto_user else None),
        make("guest_account", "warn" if guest else "pass", "On" if guest else "Off", "",
             settings_fix("users", "Turn off guest") if guest else None),
    ]


def airdrop():
    mode = parse.airdrop_mode(run(["/usr/bin/defaults", "read", "com.apple.sharingd", "DiscoverableMode"]).text)
    if mode is None:
        return make("airdrop", "pass", "Contacts only (default)", "")
    if mode.lower().startswith("everyone"):
        return make("airdrop", "warn", "Everyone", "Anyone nearby can see this Mac and send it files.",
                    action_fix("airdrop_contacts", "Set to Contacts Only", admin=False), {"mode": mode})
    return make("airdrop", "pass", mode, "", None, {"mode": mode})


def sharing_from_ports(listeners):
    """Remote login, screen sharing and file sharing, read from what is listening (launchd holds their ports even
    when idle). Reading `systemsetup -getremotelogin` needs administrator rights; this does not."""
    ports = {l["port"] for l in listeners if parse.exposure(l["address"]) != "loopback"}
    out = []
    ssh = 22 in ports
    out.append(make("remote_login", "fail" if ssh else "pass", "On" if ssh else "Off", "Port 22 is open." if ssh else "",
                    settings_fix("sharing", "Turn off Remote Login") if ssh else None))
    vnc = 5900 in ports or 3283 in ports
    out.append(make("screen_sharing", "fail" if vnc else "pass", "On" if vnc else "Off",
                    ("Remote Management (3283)" if 3283 in ports else "Screen Sharing (5900)") if vnc else "",
                    settings_fix("sharing", "Turn off Screen Sharing") if vnc else None))
    smb = 445 in ports or 548 in ports
    out.append(make("file_sharing", "warn" if smb else "pass", "On" if smb else "Off", "", settings_fix("sharing") if smb else None))
    return out


def listeners():
    """Every listening TCP socket with its process. netstat sees all of them; lsof adds the user name for ours."""
    rows = parse.netstat_listen_mac(run(["/usr/sbin/netstat", "-anv"]).out)   # not "-p tcp": prints nothing under some Pythons
    if not rows:
        rows = parse.lsof_listen(run(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]).out)
    merged = {}
    for r in rows:
        r["exposure"] = parse.exposure(r["address"])
        key = (r["pid"], r["port"])
        if key in merged:
            if r["exposure"] == "any":
                merged[key]["exposure"] = "any"
            continue
        merged[key] = r
    paths = {}
    for line in run(["/bin/ps", "-axo", "pid=,comm="]).out.splitlines():
        pid, _, comm = line.strip().partition(" ")
        if pid.isdigit():
            paths[int(pid)] = comm.strip()
    for r in merged.values():
        path = paths.get(r["pid"], "")
        r["path"] = path if path.startswith("/") else None
        app = path.split(".app/")[0] + ".app" if ".app/" in path else None
        r["app"] = app
        if r["process"] in ("?", "") or len(r["process"]) == 9:          # lsof cuts names at 9 characters
            base = (app.rsplit("/", 1)[-1][:-4] if app else path.rsplit("/", 1)[-1]) if path else ""
            if base and base.lower().startswith(r["process"].lower()[:6]):
                r["process"] = base
    return sorted(merged.values(), key=lambda r: (r["exposure"] == "loopback", r["port"]))


def proxies_and_vpn():
    proxy = parse.scutil_proxy(run(["/usr/sbin/scutil", "--proxy"]).out)
    vpns = parse.scutil_nc(run(["/usr/sbin/scutil", "--nc", "list"]).out)
    tunnels = parse.ifconfig_utun(run(["/sbin/ifconfig"]).out)
    return {"proxy": proxy, "vpns": vpns, "tunnels": tunnels,
            "vpn_on": any(v["connected"] for v in vpns) or bool(tunnels),
            "ours": bool(proxy.get("pac_url") and "127.0.0.1" in (proxy.get("pac_url") or ""))}


def dns_servers():
    return parse.scutil_dns(run(["/usr/sbin/scutil", "--dns"]).out)


def wifi():
    data = parse.airport(run(["/usr/sbin/system_profiler", "SPAirPortDataType"], timeout=30).out)
    data["ssid_hidden_by_os"] = data.get("connected") and not data.get("ssid")
    return data


# ------------------------------------------------------------------------------------------- fixes (one click each)
def fix(action, arg=None):
    """Returns (ok, message). Every one of these is started by a person pressing a button."""
    if action == "firewall_on":
        return run_admin([[SFW, "--setglobalstate", "on"]], "ExtraTunnel wants to turn on the macOS firewall.")
    if action == "firewall_off":
        return run_admin([[SFW, "--setglobalstate", "off"]], "ExtraTunnel wants to turn off the macOS firewall.")
    if action == "stealth_on":
        return run_admin([[SFW, "--setstealthmode", "on"]], "ExtraTunnel wants to turn on stealth mode.")
    if action == "stealth_off":
        return run_admin([[SFW, "--setstealthmode", "off"]], "ExtraTunnel wants to turn off stealth mode.")
    if action == "block_app" and arg:
        return run_admin([[SFW, "--add", arg], [SFW, "--blockapp", arg]], "ExtraTunnel wants to block incoming connections to an app.")
    if action == "allow_app" and arg:
        return run_admin([[SFW, "--unblockapp", arg]], "ExtraTunnel wants to allow incoming connections to an app.")
    if action == "airdrop_contacts":
        res = run(["/usr/bin/defaults", "write", "com.apple.sharingd", "DiscoverableMode", "-string", "Contacts Only"])
        run(["/usr/bin/killall", "sharingd"])
        return res.ok, "AirDrop is set to Contacts Only." if res.ok else res.err.strip()
    if action == "airdrop_everyone":          # the undo of the above, so a demo can put it back
        res = run(["/usr/bin/defaults", "write", "com.apple.sharingd", "DiscoverableMode", "-string", "Everyone"])
        run(["/usr/bin/killall", "sharingd"])
        return res.ok, "AirDrop is set back to Everyone." if res.ok else res.err.strip()
    return False, "Unknown action."
