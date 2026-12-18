# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Open at login.

macOS    a LaunchAgent: ~/Library/LaunchAgents/ai.extratunnel.desktop.plist. The file is written when the
         setting is turned on and deleted when it is turned off. Nothing is written before that.
Windows  one value under HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run. The installer's
         "Start ExtraTunnel when I sign in" box writes the same value, so the two always agree.

The app is started with --background, which shows the menu-bar item or tray icon and no window.
"""
from __future__ import annotations

import os
import plistlib
import sys
from pathlib import Path

from .core import APP_NAME, BUNDLE_ID, self_command, frozen

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def app_command():
    """The command that opens the app (not its console twin)."""
    if frozen():
        return [sys.executable]
    return self_command()


class LoginItem:
    def __init__(self, platform=None, environ=None, command=None, folder=None, winreg=None):
        environ = os.environ if environ is None else environ
        self.platform = platform or sys.platform
        self.command = list(command or app_command()) + ["--background"]
        self.folder = Path(folder or environ.get("EXTRATUNNEL_DESKTOP_LAUNCHAGENTS") or Path.home() / "Library" / "LaunchAgents")
        self._winreg = winreg

    def available(self):
        return self.platform in ("darwin", "win32")

    # --- macOS ---------------------------------------------------------------
    @property
    def plist_path(self):
        return self.folder / (BUNDLE_ID + ".plist")

    def plist(self):
        return {"Label": BUNDLE_ID, "ProgramArguments": self.command, "RunAtLoad": True,
                "ProcessType": "Interactive", "LimitLoadToSessionType": "Aqua"}

    def _read_plist(self):
        try:
            with open(self.plist_path, "rb") as fh:
                return plistlib.load(fh)
        except (OSError, ValueError, plistlib.InvalidFileException):
            return None

    # --- Windows -------------------------------------------------------------
    def winreg(self):
        if self._winreg is not None:
            return self._winreg
        import winreg
        return winreg

    def run_value(self):
        import subprocess
        return subprocess.list2cmdline(self.command)

    # --- the setting ---------------------------------------------------------
    def enabled(self):
        if self.platform == "darwin":
            return self._read_plist() is not None
        if self.platform == "win32":
            reg = self.winreg()
            try:
                with reg.OpenKey(reg.HKEY_CURRENT_USER, RUN_KEY) as key:
                    return bool(reg.QueryValueEx(key, APP_NAME)[0])
            except OSError:
                return False
        return False

    def set(self, on):
        if self.platform == "darwin":
            if on:
                self.folder.mkdir(parents=True, exist_ok=True)
                with open(self.plist_path, "wb") as fh:
                    plistlib.dump(self.plist(), fh)
            else:
                self.plist_path.unlink(missing_ok=True)
        elif self.platform == "win32":
            reg = self.winreg()
            with reg.CreateKey(reg.HKEY_CURRENT_USER, RUN_KEY) as key:
                if on:
                    reg.SetValueEx(key, APP_NAME, 0, reg.REG_SZ, self.run_value())
                else:
                    try:
                        reg.DeleteValue(key, APP_NAME)
                    except OSError:
                        pass
        return self.enabled()

    def refresh_path(self):
        """The app was moved or updated: keep an existing setting pointing at where it is now."""
        try:
            if self.platform == "darwin":
                current = self._read_plist()
                if current is not None and current.get("ProgramArguments") != self.command:
                    self.set(True)
                    return True
            elif self.platform == "win32" and self.enabled():
                reg = self.winreg()
                with reg.OpenKey(reg.HKEY_CURRENT_USER, RUN_KEY) as key:
                    if reg.QueryValueEx(key, APP_NAME)[0] != self.run_value():
                        self.set(True)
                        return True
        except OSError:
            pass
        return False
