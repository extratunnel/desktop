# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Two things the app carries for you: the browser add-on, and the `extratunnel` command.

The browser add-on's files are inside the app. Browsers load an add-on from a folder, so the app tells the
gateway where that folder is (EXTRATUNNEL_EXTENSION_DIR) and the Tunnel screen shows the real path, and the
menu has "Show browser add-on folder".

The command line is the app's own program started with arguments. Nobody wants to type
/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel, so "Install command-line tool" writes a three-line
launcher to ~/.local/bin/extratunnel that starts it. The file is written only when asked for, is never put
over a file this app did not write, and "Remove command-line tool" deletes it again.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from .core import frozen

MARK = "ExtraTunnel command-line launcher"            # how the app recognises a launcher it wrote
SKIP = (".git", ".github", "node_modules", "test", ".tmp", "test-results", "playwright-report", ".DS_Store")   # not shipped with the add-on


def extension_folder(environ=None):
    """The add-on's folder: inside a frozen app, or the `extension` folder of the source tree. None if absent."""
    environ = os.environ if environ is None else environ
    places = []
    if environ.get("EXTRATUNNEL_EXTENSION_DIR"):
        places.append(Path(environ["EXTRATUNNEL_EXTENSION_DIR"]))
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        places.append(Path(bundle) / "extension")
    places.append(Path(__file__).resolve().parents[2] / "extension")
    for place in places:
        if (place / "manifest.json").is_file():
            return str(place.resolve())           # on macOS this is …/ExtraTunnel.app/Contents/Resources/extension
    return None


class CommandLineTool:
    """The launcher in ~/.local/bin (Windows: %USERPROFILE%\\.local\\bin\\extratunnel.cmd)."""

    def __init__(self, platform=None, environ=None, folder=None, program=None):
        environ = os.environ if environ is None else environ
        self.platform = platform or sys.platform
        self.environ = environ
        self.folder = Path(folder or environ.get("EXTRATUNNEL_DESKTOP_BIN") or Path.home() / ".local" / "bin")
        self.program = program

    @property
    def path(self):
        return self.folder / ("extratunnel.cmd" if self.platform == "win32" else "extratunnel")

    def target(self):
        """The command the launcher starts: the app's program, or this Python when run from source."""
        if self.program:
            return list(self.program)
        if frozen():
            exe = Path(sys.executable)
            cli = exe.with_name("extratunnel-cli.exe")
            return [str(cli if self.platform == "win32" and cli.is_file() else exe)]
        return [sys.executable, str(Path(__file__).resolve().parents[1] / "launcher.py")]

    def text(self):
        if self.platform == "win32":
            return "@echo off\r\nrem %s. Written by the ExtraTunnel app; delete this file to remove it.\r\n%s %%*\r\n" % (
                MARK, " ".join('"%s"' % part for part in self.target()))
        quoted = " ".join("'%s'" % part.replace("'", "'\\''") for part in self.target())
        return "#!/bin/sh\n# %s. Written by the ExtraTunnel app; delete this file to remove it.\nexec %s \"$@\"\n" % (MARK, quoted)

    def _read(self):
        try:
            return self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def state(self):
        """"absent", "ours" (this app wrote it), "stale" (ours, but it starts an app that has moved), or
        "foreign" (some other `extratunnel` is there, for example one installed with pip)."""
        text = self._read()
        if text is None:
            return "absent"
        if MARK not in text:
            return "foreign"
        return "ours" if text == self.text() else "stale"

    def installed(self):
        return self.state() in ("ours", "stale")

    def on_path(self):
        parts = [os.path.normcase(os.path.abspath(os.path.expanduser(p))) for p in (self.environ.get("PATH") or "").split(os.pathsep) if p]
        return os.path.normcase(str(self.folder.resolve())) in parts or os.path.normcase(str(self.folder)) in parts

    def install(self):
        """Write the launcher. Returns the sentence to show. Never replaces a file this app did not write."""
        if self.state() == "foreign":
            return False, ("There is already another `extratunnel` at %s, and it was not written by this app, so it was left alone. "
                           "Remove or rename it first if you want this one." % self.path)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.path.write_text(self.text(), encoding="utf-8", newline="")
        if self.platform != "win32":
            self.path.chmod(0o755)
        note = "Open a new terminal window and type:  extratunnel switch status"
        if self.platform == "win32":
            note = ("Type it with its folder:  %s switch status\nTo type just `extratunnel`, add %s to your PATH "
                    "(Settings > System > About > Advanced system settings > Environment Variables)." % (self.path, self.folder))
        elif not self.on_path():
            shown = str(self.folder).replace(str(Path.home()), "$HOME", 1)
            note += ("\n\nIf the terminal says the command is not found, add this line to ~/.zshrc and open a new window:\n"
                     "export PATH=\"%s:$PATH\"" % shown)
        return True, "The `extratunnel` command is installed at %s.\n\n%s" % (self.path, note)

    def remove(self):
        if self.state() == "foreign":
            return False, "The `extratunnel` at %s was not written by this app, so it was left alone." % self.path
        self.path.unlink(missing_ok=True)
        return True, "The `extratunnel` command was removed from %s." % self.folder

    def refresh(self):
        """The app was moved: keep an installed launcher pointing at where it is now."""
        if self.state() == "stale":
            self.install()
            return True
        return False
