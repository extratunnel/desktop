# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Running system commands for the security checks: always with a time limit, never through a shell,
never raising. Tests swap `RUNNER` for a fake that returns captured output."""
from __future__ import annotations

import os
import shlex
import subprocess
import sys

ADMIN_CANCELLED = "cancelled"


class Result:
    __slots__ = ("code", "out", "err", "missing", "timed_out")

    def __init__(self, code=0, out="", err="", missing=False, timed_out=False):
        self.code, self.out, self.err, self.missing, self.timed_out = code, out, err, missing, timed_out

    @property
    def ok(self):
        return self.code == 0 and not self.missing and not self.timed_out

    @property
    def text(self):
        return (self.out or "") + ("\n" + self.err if self.err else "")

    def __repr__(self):
        return "Result(code=%r, out=%r)" % (self.code, (self.out or "")[:60])


def _env():
    env = dict(os.environ)
    env["LC_ALL"] = env["LANG"] = "C"            # parse English output whatever the person's language
    env.pop("PYTHONPATH", None)
    return env


def real_run(cmd, timeout=15, input=None):
    try:
        flags = 0x08000000 if sys.platform == "win32" else 0          # CREATE_NO_WINDOW: no console flashes
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, input=input, env=_env(), creationflags=flags,
                              stdin=None if input is not None else subprocess.DEVNULL)
        return Result(proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"))
    except FileNotFoundError:
        return Result(127, "", "", missing=True)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else ""
        return Result(124, out, "", timed_out=True)
    except OSError as exc:
        return Result(126, "", str(exc))


RUNNER = real_run


def run(cmd, timeout=15, input=None):
    return RUNNER(list(cmd), timeout=timeout, input=input)


def applescript_quote(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def run_admin(commands, prompt="ExtraTunnel needs your password to change a security setting.", timeout=180):
    """macOS: run shell commands as root after the system password dialog. Only ever called from a click.
    Returns (ok, message). A cancelled dialog is (False, ADMIN_CANCELLED)."""
    if sys.platform != "darwin":
        return False, "Only available on macOS."
    script = " && ".join(shlex.join(c) if isinstance(c, (list, tuple)) else c for c in commands)
    source = "do shell script %s with prompt %s with administrator privileges" % (applescript_quote(script), applescript_quote(prompt))
    res = run(["/usr/bin/osascript", "-e", source], timeout=timeout)
    if res.ok:
        return True, res.out.strip()
    if "-128" in res.err or "User canceled" in res.err or "cancel" in res.err.lower():
        return False, ADMIN_CANCELLED
    return False, (res.err or res.out).strip()[:300] or "The command failed."


def open_url(url):
    """Open a System Settings pane (x-apple.systempreferences:...) or a Windows settings page (ms-settings:...)."""
    if sys.platform == "darwin":
        return run(["/usr/bin/open", url], timeout=10).ok
    if sys.platform == "win32":
        try:
            os.startfile(url)        # noqa: S606 - a fixed list of settings pages
            return True
        except OSError:
            return False
    return False
