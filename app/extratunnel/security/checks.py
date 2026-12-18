# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The catalogue of checks: what each one is called, why it matters (one line), how much it weighs in the score,
and how it is fixed. The platform modules (mac.py, win.py, net.py, inventory.py) only decide the state.

States: pass, fail, warn (worth a look, not a hole), unknown (could not be read), na (does not apply here).
`shared` is the id the Android app uses for the same idea (mobile/android/insights CheckIds.kt), so a person
with both apps sees one set of names."""
from __future__ import annotations

MAC_PANES = {
    "filevault": "x-apple.systempreferences:com.apple.preference.security?FileVault",
    "firewall": "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall",
    "privacy": "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension",
    "updates": "x-apple.systempreferences:com.apple.Software-Update-Settings.extension",
    "lock": "x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension",
    "sharing": "x-apple.systempreferences:com.apple.Sharing-Settings.extension",
    "airdrop": "x-apple.systempreferences:com.apple.AirDrop-Handoff-Settings.extension",
    "login_items": "x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
    "users": "x-apple.systempreferences:com.apple.Users-Groups-Settings.extension",
    "wifi": "x-apple.systempreferences:com.apple.wifi-settings-extension",
    "network": "x-apple.systempreferences:com.apple.Network-Settings.extension",
    "full_disk": "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
    "location": "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices",
    "local_network": "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork",
    "vpn": "x-apple.systempreferences:com.apple.NetworkExtensionSettingsUI.NESettingsUIExtension",
}
WIN_PANES = {
    "bitlocker": "ms-settings:deviceencryption",
    "defender": "windowsdefender://threat",
    "firewall": "windowsdefender://network",
    "updates": "ms-settings:windowsupdate",
    "lock": "ms-settings:lockscreen",
    "sharing": "ms-settings:network-advancedsettings",
    "apps": "ms-settings:startupapps",
    "wifi": "ms-settings:network-wifi",
    "network": "ms-settings:network-status",
    "privacy": "ms-settings:privacy",
}

# id: (title, category, weight, why, shared android id or None)
CATALOGUE = {
    "disk_encryption": ("Disk encryption", "device", 10, "A lost or stolen laptop gives up every file if the disk is not encrypted.", "encryption"),
    "firewall": ("Firewall", "network", 8, "Stops other computers on the network from connecting to services on this one.", "firewall_on"),
    "firewall_stealth": ("Stealth mode", "network", 3, "This computer does not answer probes, so it is harder to find on public Wi-Fi.", None),
    "sip": ("System Integrity Protection", "device", 8, "Keeps malware, even with your password, from changing the system itself.", None),
    "gatekeeper": ("Gatekeeper", "device", 7, "Only lets apps from identified developers open without a warning.", None),
    "os_updates": ("System updates", "device", 9, "Most break-ins use holes that already have a fix waiting to be installed.", "patch_recent"),
    "auto_updates": ("Automatic updates", "device", 5, "Security fixes arrive without anyone remembering to install them.", None),
    "screen_lock": ("Screen lock", "device", 7, "Someone walking past cannot use the computer while you are away.", "screen_lock"),
    "auto_login": ("Automatic login off", "device", 6, "With automatic login, anyone who opens the lid is you.", None),
    "guest_account": ("Guest account off", "device", 2, "A guest account is a way in that needs no password.", None),
    "remote_login": ("Remote login (SSH) off", "network", 6, "An SSH server lets anyone who has or guesses a password type commands here.", None),
    "screen_sharing": ("Screen sharing off", "network", 6, "Screen sharing lets another computer see and control this one.", "no_screen_share_running"),
    "file_sharing": ("File sharing off", "network", 4, "Shared folders can be read by others on the same network.", None),
    "airdrop": ("AirDrop limited", "network", 3, "'Everyone' lets strangers nearby send you files and see your name.", None),
    "wifi_security": ("Wi-Fi encryption", "network", 7, "On open or old Wi-Fi, people nearby can read what is not encrypted.", "wifi_secure"),
    "dns_integrity": ("DNS not tampered with", "network", 8, "Tampered DNS sends you to look-alike sites even when you type the right address.", "private_dns"),
    "tls_integrity": ("Secure connections not intercepted", "network", 9, "Something between you and websites could read encrypted traffic.", "tls_not_intercepted"),
    "gateway_stable": ("Router identity unchanged", "network", 5, "A router that changes its hardware address can mean someone is impersonating it.", None),
    "open_ports": ("No services open to the network", "network", 6, "Programs listening on every network can be reached by anyone on your Wi-Fi.", "no_open_ports"),
    "lan_unknown": ("No unknown devices on the network", "network", 3, "New devices on your network you do not recognise are worth a look.", "lan_no_unknown"),
    "dns_shield": ("DNS shield", "network", 5, "Blocks known malware, phishing and tracking domains for every app.", "dns_shield_on"),
    "unsigned_persistence": ("Start-up items all signed", "apps", 7, "Malware keeps itself running with unsigned launch agents and daemons.", None),
    "unsigned_apps": ("Apps all signed", "apps", 4, "Unsigned or ad-hoc signed apps were not checked by anyone.", "no_risky_apps"),
    "browser_extensions": ("Browser extensions", "apps", 5, "An extension that can read every site sees your passwords and mail.", None),
    "secrets_on_disk": ("No loose secrets in your home folder", "identity", 5, "Cloud keys and unprotected private keys on disk are stolen first.", "password_safe"),
    "breach": ("Email not in known breaches", "identity", 6, "Passwords from breached sites are tried everywhere else.", "breach_clear"),
    "ai_shield": ("AI shield", "ai", 6, "Private details are sealed before they reach AI providers.", "ai_shield_on"),
    "antivirus": ("Antivirus", "device", 9, "Real-time protection catches known malware as it arrives.", None),
}

CATEGORIES = {
    "device": "Device",
    "network": "Network",
    "apps": "Apps and files",
    "identity": "Identity",
    "ai": "AI",
}


def make(cid, state, value="", detail="", fix=None, data=None, weight=None):
    title, cat, w, why, shared = CATALOGUE[cid]
    return {"id": cid, "title": title, "category": cat, "weight": weight or w, "why": why, "shared": shared,
            "state": state, "value": value, "detail": detail, "fix": fix, "data": data}


def settings_fix(pane, label="Open Settings", platform="darwin"):
    url = (MAC_PANES if platform == "darwin" else WIN_PANES).get(pane)
    return {"kind": "settings", "pane": pane, "url": url, "label": label} if url else None


def action_fix(action, label, admin=True):
    return {"kind": "action", "action": action, "label": label, "admin": admin}


def score(checks):
    """0..100: the weighted share of checks that pass. 'warn' counts half; unknown and n/a are left out."""
    total = got = 0.0
    by_cat = {}
    for c in checks:
        if c["state"] in ("unknown", "na"):
            continue
        w = float(c["weight"])
        g = w if c["state"] == "pass" else w * 0.5 if c["state"] == "warn" else 0.0
        total += w
        got += g
        slot = by_cat.setdefault(c["category"], [0.0, 0.0])
        slot[0] += g
        slot[1] += w
    return (round(100 * got / total) if total else 0), {k: round(100 * a / b) if b else 0 for k, (a, b) in by_cat.items()}


def fix_next(checks, limit=5):
    """The failing checks that would raise the score most, fixable ones first."""
    open_ = [c for c in checks if c["state"] in ("fail", "warn")]
    open_.sort(key=lambda c: (-(c["weight"] * (1.0 if c["state"] == "fail" else 0.5)), c["fix"] is None))
    return open_[:limit]
