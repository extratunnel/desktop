# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""What is installed and what starts by itself: apps, launch agents and daemons, browser extensions, and loose
secrets in the home folder. File names and signatures only; no file's content leaves this module except the
fields of a browser extension's manifest (its name and the permissions it asks for)."""
from __future__ import annotations

import concurrent.futures as cf
import json
import os
import plistlib
import re
import sys
import time
from pathlib import Path

from . import parse
from .checks import make, settings_fix
from .run import run

HOME = Path.home()
_sig_cache = {}            # path -> (mtime, result)

PERSIST_DIRS = [("/Library/LaunchDaemons", "daemon", "system"), ("/Library/LaunchAgents", "agent", "system"),
                (str(HOME / "Library/LaunchAgents"), "agent", "user")]
CHROMIUM = {
    "Chrome": "Google/Chrome", "Edge": "Microsoft Edge", "Brave": "BraveSoftware/Brave-Browser", "Arc": "Arc/User Data",
    "Dia": "Dia/User Data", "Vivaldi": "Vivaldi", "Opera": "com.operasoftware.Opera", "Chromium": "Chromium",
}
WIN_CHROMIUM = {"Chrome": r"Google\Chrome\User Data", "Edge": r"Microsoft\Edge\User Data", "Brave": r"BraveSoftware\Brave-Browser\User Data"}
BROAD_HOSTS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "file:///*"}
RISKY_PERMS = {"webRequest", "webRequestBlocking", "declarativeNetRequestWithHostAccess", "cookies", "history", "tabs",
               "clipboardRead", "nativeMessaging", "debugger", "proxy", "management", "privacy", "downloads", "scripting",
               "desktopCapture", "tabCapture", "webNavigation"}
SECRET_FILES = [
    (".aws/credentials", "AWS access keys"), (".config/gcloud/application_default_credentials.json", "Google Cloud credentials"),
    (".azure/accessTokens.json", "Azure tokens"), (".kube/config", "Kubernetes credentials"), (".docker/config.json", "Docker registry login"),
    (".npmrc", "npm token"), (".pypirc", "PyPI token"), (".netrc", "Saved logins (.netrc)"), (".git-credentials", "Git passwords in plain text"),
    (".config/gh/hosts.yml", "GitHub CLI token"), (".env", "Environment file in home folder"),
]
TOKEN_RE = re.compile(r"(_authToken=|password|aws_secret_access_key|oauth_token|refresh_token|_password|token:)", re.I)
# Files that hold a credential by being there at all: they are not opened.
PRESENCE_ONLY = {".aws/credentials", ".git-credentials", ".config/gcloud/application_default_credentials.json"}
MARKERS = {".docker/config.json": re.compile(r'"auth"'), ".kube/config": re.compile(r"token:|client-key-data")}


def _holds(path, pattern, limit=20000, chunk=2048):
    """Whether `pattern` shows up in the first `limit` characters. Reads a little at a time, stops at the first match
    and keeps nothing it read."""
    tail = ""
    seen = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        while seen < limit:
            part = fh.read(min(chunk, limit - seen))
            if not part:
                return False
            if pattern.search(tail + part):
                return True
            seen += len(part)
            tail = part[-64:]                     # a marker split across two reads is still found
    return False


def signature(path):
    """codesign for one file or bundle, cached by modification time."""
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        return {"signed": False, "adhoc": False, "team": None, "authority": None, "identifier": None, "missing": True}
    hit = _sig_cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    res = run(["/usr/bin/codesign", "-dv", "--verbose=2", path], timeout=10)
    info = parse.codesign(res.err + res.out, res.code)
    if info["signed"] and not info["adhoc"] and path.endswith(".app"):
        v = run(["/usr/bin/codesign", "--verify", "--deep", "--strict", path], timeout=20)
        info["valid"] = v.ok
    _sig_cache[path] = (mtime, info)
    return info


def _program_of(plist):
    prog = plist.get("Program")
    args = plist.get("ProgramArguments") or []
    if not prog and args:
        prog = args[0]
    return prog


def persistence():
    """Launch agents and daemons: what starts by itself, and whether its program is signed by a known developer."""
    if sys.platform != "darwin":
        return []
    items = []
    for folder, kind, scope in PERSIST_DIRS:
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            if not name.endswith(".plist"):
                continue
            path = os.path.join(folder, name)
            try:
                with open(path, "rb") as fh:
                    pl = plistlib.load(fh)
            except Exception:
                pl = {}
            prog = _program_of(pl)
            items.append({"label": pl.get("Label") or name[:-6], "plist": path, "program": prog, "kind": kind, "scope": scope,
                          "run_at_load": bool(pl.get("RunAtLoad")), "keep_alive": bool(pl.get("KeepAlive"))})

    def sign(item):
        prog = item["program"]
        if prog and prog.startswith("/"):
            bundle = prog.split(".app/")[0] + ".app" if ".app/" in prog else prog
            s = signature(bundle if os.path.exists(bundle) else prog)
        else:
            s = {"signed": False, "adhoc": False, "team": None, "authority": None, "missing": not prog}
        item.update(signed=s["signed"], adhoc=s.get("adhoc"), team=s.get("team"), authority=s.get("authority"),
                    missing=bool(s.get("missing")))
        item["verdict"] = ("missing" if item["missing"] else "unsigned" if not s["signed"] else "adhoc" if s.get("adhoc")
                           else "apple" if "Software Signing" in (s.get("authority") or "") else "signed")
        return item
    with cf.ThreadPoolExecutor(8) as pool:
        return list(pool.map(sign, items))


def persistence_check(items):
    bad = [i for i in items if i["verdict"] in ("unsigned", "adhoc")]
    stale = [i for i in items if i["verdict"] == "missing"]
    data = {"items": items}
    if bad:
        return make("unsigned_persistence", "fail", "%d unsigned" % len(bad), ", ".join(i["label"] for i in bad[:3]),
                    settings_fix("login_items", "Review login items"), data)
    if stale:
        return make("unsigned_persistence", "warn", "%d broken" % len(stale), "Start-up items whose program is gone: %s" %
                    ", ".join(i["label"] for i in stale[:3]), settings_fix("login_items", "Review login items"), data)
    return make("unsigned_persistence", "pass", "%d all signed" % len(items), "", None, data)


def _app_info(path):
    info_plist = os.path.join(path, "Contents", "Info.plist")
    meta = {}
    try:
        with open(info_plist, "rb") as fh:
            meta = plistlib.load(fh)
    except Exception:
        pass
    stamps = []
    for p in (path, info_plist, os.path.join(path, "Contents")):
        try:
            stamps.append(os.stat(p).st_mtime)
        except OSError:
            pass
    newest = max(stamps) if stamps else 0
    age_days = int((time.time() - newest) / 86400) if newest > 946684800 else None    # 1 Jan 2000: older is a reset date
    s = signature(path)
    return {"name": os.path.basename(path)[:-4], "path": path, "bundle": meta.get("CFBundleIdentifier"),
            "version": meta.get("CFBundleShortVersionString"), "signed": s["signed"], "adhoc": s.get("adhoc"),
            "team": s.get("team"), "authority": s.get("authority"), "valid": s.get("valid", s["signed"]),
            "age_days": age_days, "size_mb": None,
            "verdict": "unsigned" if not s["signed"] else "adhoc" if s.get("adhoc") else
                       "apple" if "Software Signing" in (s.get("authority") or "") else
                       "appstore" if "Apple Mac OS Application Signing" in (s.get("authority") or "") else
                       "broken" if s.get("valid") is False else "developer"}


def du_mb(path):
    res = run(["/usr/bin/du", "-skL" if os.path.islink(path) else "-sk", path], timeout=20)
    try:
        return round(int(res.out.split()[0]) / 1024, 1)
    except (ValueError, IndexError):
        return None


def apps(sizes=True):
    if sys.platform != "darwin":
        return []
    paths = []
    for root in ("/Applications", str(HOME / "Applications")):
        try:
            for n in sorted(os.listdir(root)):
                if n.endswith(".app"):
                    paths.append(os.path.join(root, n))
        except OSError:
            pass
    with cf.ThreadPoolExecutor(8) as pool:
        out = list(pool.map(_app_info, paths))
        if sizes:
            for a, mb in zip(out, pool.map(du_mb, paths)):
                a["size_mb"] = mb
    return out


def apps_check(items):
    bad = [a for a in items if a["verdict"] in ("unsigned", "adhoc", "broken")]
    data = {"items": items}
    if bad:
        return make("unsigned_apps", "warn", "%d unchecked" % len(bad), ", ".join(a["name"] for a in bad[:4]),
                    {"kind": "link", "page": "apps", "label": "Review apps"}, data)
    return make("unsigned_apps", "pass", "%d all signed" % len(items), "", None, data)


# ------------------------------------------------------------------------------------------- browser extensions
def _chromium_roots():
    if sys.platform == "darwin":
        base = HOME / "Library" / "Application Support"
        return {b: base / p for b, p in CHROMIUM.items()}
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", ""))
        return {b: base / p for b, p in WIN_CHROMIUM.items()}
    return {}


def _localized(name, ext_dir):
    if not isinstance(name, str) or not name.startswith("__MSG_"):
        return name
    key = name[6:-2]
    for loc in ("en", "en_US", "en_GB"):
        try:
            msgs = json.loads((ext_dir / "_locales" / loc / "messages.json").read_text(encoding="utf-8"))
            for k, v in msgs.items():
                if k.lower() == key.lower():
                    return v.get("message", name)
        except (OSError, ValueError):
            continue
    return key


def extensions():
    """Every extension in every profile of the Chromium browsers and Firefox found, with the permissions it asks
    for. Browsers whose folders macOS protects show as 'needs Full Disk Access'."""
    out, blocked = [], []
    for browser, root in _chromium_roots().items():
        if not root.exists():
            continue
        try:
            profiles = [p for p in root.iterdir() if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile "))]
        except PermissionError:
            blocked.append(browser)
            continue
        for prof in profiles:
            ext_root = prof / "Extensions"
            try:
                ids = [d for d in ext_root.iterdir() if d.is_dir() and d.name != "Temp"]
            except FileNotFoundError:
                continue
            except PermissionError:
                blocked.append(browser)
                break
            for ext in ids:
                try:
                    version = sorted([v for v in ext.iterdir() if v.is_dir()], key=lambda p: p.stat().st_mtime)[-1]
                    man = json.loads((version / "manifest.json").read_text(encoding="utf-8-sig"))
                except (OSError, ValueError, IndexError):
                    continue
                perms = [p for p in (man.get("permissions") or []) if isinstance(p, str)]
                hosts = [p for p in (man.get("host_permissions") or []) if isinstance(p, str)]
                hosts += [p for p in perms if "://" in p or p == "<all_urls>"]
                for cs in man.get("content_scripts") or []:
                    hosts += [m for m in cs.get("matches", []) if isinstance(m, str)]
                broad = any(h in BROAD_HOSTS or h.startswith("*://*/") or h.startswith("https://*/") for h in hosts)
                risky = sorted(set(perms) & RISKY_PERMS)
                level = "high" if broad and risky else "medium" if broad or len(risky) >= 2 else "low"
                out.append({"browser": browser, "profile": prof.name, "id": ext.name,
                            "name": _localized(man.get("name"), version) or ext.name, "version": man.get("version"),
                            "mv": man.get("manifest_version"), "permissions": perms[:30], "broad": broad, "risky": risky,
                            "risk": level, "all_sites": broad})
    ff = (HOME / "Library/Application Support/Firefox/Profiles") if sys.platform == "darwin" else \
        Path(os.environ.get("APPDATA", "")) / "Mozilla/Firefox/Profiles"
    try:
        for prof in ff.iterdir():
            try:
                data = json.loads((prof / "extensions.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            for a in data.get("addons", []):
                if a.get("location") != "app-profile" or a.get("type") != "extension":
                    continue
                perms = (a.get("userPermissions") or {}).get("permissions", []) or []
                origins = (a.get("userPermissions") or {}).get("origins", []) or []
                broad = any(o in BROAD_HOSTS for o in origins)
                risky = sorted(set(perms) & RISKY_PERMS)
                out.append({"browser": "Firefox", "profile": prof.name, "id": a.get("id"),
                            "name": (a.get("defaultLocale") or {}).get("name") or a.get("id"), "version": a.get("version"),
                            "mv": None, "permissions": perms[:30], "broad": broad, "risky": risky,
                            "risk": "high" if broad and risky else "medium" if broad else "low", "all_sites": broad})
    except OSError:
        pass
    return {"items": out, "needs_access": sorted(set(blocked))}


def extensions_check(ext):
    items = ext["items"]
    high = [e for e in items if e["risk"] == "high"]
    data = ext
    note = (" %s could not be read without Full Disk Access." % ", ".join(ext["needs_access"])) if ext["needs_access"] else ""
    if high:
        return make("browser_extensions", "warn", "%d can read every site" % len(high),
                    ", ".join(sorted({e["name"] for e in high})[:3]) + "." + note,
                    {"kind": "link", "page": "apps", "label": "Review extensions"}, data)
    if not items and ext["needs_access"]:
        return make("browser_extensions", "unknown", "Needs access", note.strip(), settings_fix("full_disk", "Grant Full Disk Access"), data)
    return make("browser_extensions", "pass", "%d reviewed" % len(items), note.strip(), None, data)


# ------------------------------------------------------------------------------------------- secrets on disk
def secrets():
    """Well-known credential files in the home folder, and SSH private keys without a passphrase. Reports names
    and a yes/no per file. Files that hold a key by existing are not opened; the others are read only until a key
    marker shows up, and SSH keys only as far as their header (the first 512 characters). Nothing read is kept."""
    found = []
    for rel, what in SECRET_FILES:
        p = HOME / rel
        try:
            if not p.is_file():
                continue
            has_secret = rel in PRESENCE_ONLY or _holds(p, MARKERS.get(rel, TOKEN_RE))
        except OSError:
            continue
        if has_secret:
            mode = oct(p.stat().st_mode & 0o777)
            found.append({"path": "~/" + rel, "what": what, "mode": mode, "world_readable": bool(p.stat().st_mode & 0o004)})
    ssh = HOME / ".ssh"
    try:
        for p in ssh.iterdir():
            if not p.is_file() or p.suffix == ".pub" or p.name in ("known_hosts", "config", "authorized_keys", "known_hosts.old"):
                continue
            try:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    head = fh.read(512)            # the header and the start of the body say whether it is encrypted
            except OSError:
                continue
            if "PRIVATE KEY" not in head:
                continue
            if "OPENSSH PRIVATE KEY" in head:
                import base64
                body = "".join(l for l in head.splitlines() if l and "-----" not in l)
                try:
                    raw = base64.b64decode(body[:400] + "=" * (-len(body[:400]) % 4))
                    encrypted = b"bcrypt" in raw[:120] or b"aes" in raw[:120]
                except ValueError:
                    encrypted = True
            else:
                encrypted = "ENCRYPTED" in head
            if not encrypted:
                found.append({"path": "~/.ssh/" + p.name, "what": "SSH private key without a passphrase",
                              "mode": oct(p.stat().st_mode & 0o777), "world_readable": bool(p.stat().st_mode & 0o004)})
    except OSError:
        pass
    return found


def secrets_check(found):
    if not found:
        return make("secrets_on_disk", "pass", "None found", "Checked cloud CLIs, package managers, Git and SSH.", None, {"items": []})
    return make("secrets_on_disk", "warn", "%d found" % len(found), ", ".join(f["path"] for f in found[:3]) +
                (" and more" if len(found) > 3 else ""), {"kind": "link", "page": "identity", "label": "See where"}, {"items": found})
