# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The operating system's "automatic proxy configuration" setting: read it, point it at the PAC, put it back.

    macOS    networksetup -setautoproxyurl / -setautoproxystate, for every enabled network service
    Windows  HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\AutoConfigURL, then the WinINet refresh
    Linux    GNOME gsettings (org.gnome.system.proxy) when present; otherwise manual steps are printed

Each backend has read() -> a plain dict that restore() can put back exactly, apply(url), and
plan_apply(url) / plan_restore(saved) which list what would be done without doing it.
Nothing in this module runs at import time.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time

STATE_FILE = "guard-os-proxy.json"
INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_OPTION_REFRESH = 37
INTERNET_OPTION_SETTINGS_CHANGED = 39


def same_pac(have, want):
    """Is `have` the PAC address `want`, ignoring the `?v=` the Switch adds so browsers fetch the rules again?"""
    if not have or not want:
        return have == want
    return have.split("?", 1)[0] == want.split("?", 1)[0]


def versioned(url, n):
    """The PAC address with a changing query. Browsers keep the rules they fetched for an address until it changes,
    so a new address makes them fetch the new rules at once (the server ignores the query)."""
    base = url.split("?", 1)[0]
    return "%s?v=%d" % (base, n) if n else base


class SystemError_(RuntimeError):
    """The operating system refused or did not understand a command."""


def _run(args, timeout=20):
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SystemError_("Could not run %s: %s" % (args[0], exc))
    if done.returncode != 0:
        raise SystemError_("%s failed: %s" % (" ".join(args), (done.stderr or done.stdout or "").strip()[:300]))
    return done.stdout


# ---------------------------------------------------------------------------- macOS
class MacOS:
    name = "macOS"
    tool = "networksetup"

    def services(self):
        out = _run([self.tool, "-listallnetworkservices"])
        names = []
        for line in out.splitlines():
            line = line.strip()
            if not line or "asterisk" in line.lower() or line.startswith("*"):
                continue  # the explanatory first line, and services that are switched off
            names.append(line)
        return names

    def read(self):
        state = {}
        for svc in self.services():
            url, enabled = None, False
            for line in _run([self.tool, "-getautoproxyurl", svc]).splitlines():
                key, _, value = line.partition(":")
                value = value.strip()
                if key.strip() == "URL":
                    url = None if value in ("", "(null)") else value
                elif key.strip() == "Enabled":
                    enabled = value.lower() == "yes"
            state[svc] = {"url": url, "enabled": enabled}
        return state

    def plan_apply(self, url):
        cmds = []
        for svc in self.services():
            cmds.append([self.tool, "-setautoproxyurl", svc, url])
            cmds.append([self.tool, "-setautoproxystate", svc, "on"])
        return cmds

    def plan_restore(self, saved):
        cmds = []
        for svc, old in saved.items():
            # -setautoproxyurl also switches the setting on, so the state is always set afterwards.
            # A single space is how networksetup is given "no address".
            cmds.append([self.tool, "-setautoproxyurl", svc, old.get("url") or " "])
            cmds.append([self.tool, "-setautoproxystate", svc, "on" if old.get("enabled") else "off"])
        return cmds

    def apply(self, url):
        return self._do(self.plan_apply(url))

    def restore(self, saved):
        return self._do(self.plan_restore(saved))

    @staticmethod
    def _do(cmds):
        problems = []
        for cmd in cmds:
            try:
                _run(cmd)
            except SystemError_ as exc:
                problems.append(str(exc))
        return problems

    def points_at(self, state, url):
        on = [s for s in state.values() if s["enabled"]]
        return bool(state) and len(on) == len(state) and all(same_pac(s["url"], url) for s in on)

    def describe(self, state):
        return ["%s: %s" % (svc, (s["url"] or "no address") + (" (on)" if s["enabled"] else " (off)")) for svc, s in state.items()] \
            or ["no enabled network service found"]


# ---------------------------------------------------------------------------- Windows
class Windows:
    name = "Windows"

    def _winreg(self):
        import winreg
        return winreg

    def read(self):
        winreg = self._winreg()
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_READ) as key:
            try:
                value, _ = winreg.QueryValueEx(key, "AutoConfigURL")
            except FileNotFoundError:
                value = None
        return {"AutoConfigURL": value}

    def plan_apply(self, url):
        return [["reg", "add", "HKCU\\" + INTERNET_SETTINGS, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", url, "/f"],
                ["(refresh WinINet: InternetSetOption SETTINGS_CHANGED, REFRESH)"]]

    def plan_restore(self, saved):
        old = saved.get("AutoConfigURL")
        first = (["reg", "add", "HKCU\\" + INTERNET_SETTINGS, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", old, "/f"] if old
                 else ["reg", "delete", "HKCU\\" + INTERNET_SETTINGS, "/v", "AutoConfigURL", "/f"])
        return [first, ["(refresh WinINet: InternetSetOption SETTINGS_CHANGED, REFRESH)"]]

    def apply(self, url):
        return self._set(url)

    def restore(self, saved):
        return self._set(saved.get("AutoConfigURL"))

    def _set(self, url):
        winreg = self._winreg()
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE) as key:
                if url:
                    winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, url)
                else:
                    try:
                        winreg.DeleteValue(key, "AutoConfigURL")
                    except FileNotFoundError:
                        pass
        except OSError as exc:
            return ["Could not write the Internet Settings registry key: %s" % exc]
        return self.refresh()

    def refresh(self):
        """Tell WinINet (and so Edge, Chrome and other apps that follow it) to read the setting again."""
        try:
            import ctypes
            wininet = ctypes.windll.wininet
            ok1 = wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
            ok2 = wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
        except (AttributeError, OSError) as exc:
            return ["The setting was written, but Windows could not be told to re-read it (%s). Sign out and in again." % exc]
        return [] if ok1 and ok2 else ["The setting was written, but the WinINet refresh call reported a failure."]

    def points_at(self, state, url):
        return same_pac(state.get("AutoConfigURL"), url)

    def describe(self, state):
        return ["AutoConfigURL: %s" % (state.get("AutoConfigURL") or "not set")]


# ---------------------------------------------------------------------------- Linux (GNOME)
class Gnome:
    name = "Linux (GNOME)"
    schema = "org.gnome.system.proxy"

    @staticmethod
    def _unquote(text):
        text = text.strip()
        return text[1:-1] if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"" else text

    def read(self):
        return {"mode": self._unquote(_run(["gsettings", "get", self.schema, "mode"])),
                "autoconfig-url": self._unquote(_run(["gsettings", "get", self.schema, "autoconfig-url"]))}

    def plan_apply(self, url):
        return [["gsettings", "set", self.schema, "autoconfig-url", url], ["gsettings", "set", self.schema, "mode", "auto"]]

    def plan_restore(self, saved):
        return [["gsettings", "set", self.schema, "mode", saved.get("mode") or "none"],
                ["gsettings", "set", self.schema, "autoconfig-url", saved.get("autoconfig-url") or ""]]

    def apply(self, url):
        return MacOS._do(self.plan_apply(url))

    def restore(self, saved):
        return MacOS._do(self.plan_restore(saved))

    def points_at(self, state, url):
        return state.get("mode") == "auto" and same_pac(state.get("autoconfig-url"), url)

    def describe(self, state):
        return ["mode: %s, autoconfig-url: %s" % (state.get("mode"), state.get("autoconfig-url") or "not set")]


class Manual:
    """No supported way to change the setting on this system. Guard prints what to do by hand."""
    name = "this system"
    manual = True

    def steps(self, url):
        return [
            "Guard cannot change the proxy setting on this system by itself. Set it by hand:",
            "  KDE Plasma:  System Settings > Network > Proxy > \"Use proxy auto configuration URL\" = %s" % url,
            "  Firefox:     Settings > Network Settings > \"Automatic proxy configuration URL\" = %s" % url,
            "  Chrome/Edge: start with  --proxy-pac-url=%s  (or set the ProxySettings policy, see GUARD.md)" % url,
            "  Other desktops: look for \"automatic proxy configuration\" or \"PAC\" in the network settings.",
            "To undo, clear the same field.",
        ]

    def read(self):
        return {}

    def points_at(self, state, url):
        return False

    def describe(self, state):
        return ["not readable on this system (set by hand)"]


def backend(platform=None):
    platform = platform or sys.platform
    if platform == "darwin":
        return MacOS()
    if platform in ("win32", "cygwin"):
        return Windows()
    if shutil.which("gsettings"):
        try:
            _run(["gsettings", "get", Gnome.schema, "mode"])
            return Gnome()
        except SystemError_:
            pass
    return Manual()


# ---------------------------------------------------------------------------- what Guard changed, so it can be undone
def state_path():
    from ..config import home
    return home() / STATE_FILE


def load_saved():
    try:
        return json.loads(state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save_previous(be, previous, pac_url):
    """Keep the setting as it was before Guard first touched it. A second ``guard on`` must not overwrite
    that with Guard's own address, so entries already saved are kept."""
    saved = load_saved() or {}
    old = saved.get("previous") if saved.get("backend") == be.name else None
    if old:
        previous = {**previous, **old}
    data = {"backend": be.name, "pac_url": pac_url, "previous": previous, "saved_at": int(time.time())}
    state_path().write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


def forget_saved():
    try:
        state_path().unlink()
    except OSError:
        pass
