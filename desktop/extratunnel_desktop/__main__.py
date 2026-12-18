# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""What this process is.

The app is one program that is started in several roles, because a frozen app has no separate `python`:

    ExtraTunnel                       the desktop app: window, menu-bar item or tray icon, gateway child
    ExtraTunnel --background          the same with no window (how "Open at login" starts it)
    ExtraTunnel --quit                ask the running app to quit (used by the Windows uninstaller)
    ExtraTunnel --smoke               start, sign up, read the switch, quit; exit code 0 when all of it worked
    ExtraTunnel serve --guard ...     any `extratunnel` command: this is how the app starts its own gateway,
    ExtraTunnel switch status         and how the bundled program doubles as the command-line tool:
    ExtraTunnel switch on | off         switch status, switch on, switch off, switch remove-certificate, up, down, dry …
    ExtraTunnel switch remove-certificate
    ExtraTunnel -m extratunnel ...    what parts of ExtraTunnel that expect a Python interpreter run
    ExtraTunnel -I -B <runner.py>     the engine's table runner, a script inside the app

Run from source it is `python -m extratunnel_desktop` with the same arguments.
"""
from __future__ import annotations

import os
import sys
import time

FLAGS = ("--background", "--quit", "--smoke", "--version", "--help", "-h")
PYTHON_SWITCHES = ("-I", "-B", "-E", "-s", "-u", "-S")


GATEWAY_COMMANDS = {"switch": ("on", "off", "status", "certificate", "remove-certificate", "sites", "learn"), "down": None, "menubar": None}


def with_gateway(argv, folder=None):
    """`extratunnel switch status` assumes the gateway is on port 8787. The app may have had to take another
    port (it records which in desktop.json), so when the command names no gateway, name the app's own."""
    if not argv or argv[0] not in GATEWAY_COMMANDS or "--gateway" in argv or any(a.startswith("--gateway=") for a in argv):
        return list(argv)
    subcommands = GATEWAY_COMMANDS[argv[0]]
    if subcommands is not None and (len(argv) < 2 or argv[1] not in subcommands):
        return list(argv)
    from extratunnel.config import DEFAULT_PORT, home

    from . import core
    port = core.read_state(folder or home()).get("port")
    if not isinstance(port, int) or port == DEFAULT_PORT:
        return list(argv)
    return list(argv) + ["--gateway", "http://127.0.0.1:%d" % port]


def run_cli(argv):
    """An `extratunnel` command. The gateway child also arrives here, and watches the app that started it."""
    from . import core
    core.fix_streams()
    argv = with_gateway(argv)
    for stream in (sys.stdout, sys.stderr):          # into a log file: write each line as it comes, so none is lost
        try:
            stream.reconfigure(line_buffering=True)
        except (AttributeError, ValueError):
            pass
    parent = os.environ.get(core.PARENT_VAR)
    if argv[:1] == ["serve"] and parent and parent.isdigit():
        core.watch_parent(int(parent))
    sys.argv = ["extratunnel"] + list(argv)
    from extratunnel import cli
    cli.main(argv)
    return 0


def run_module(name, argv):
    import runpy
    from . import core
    core.fix_streams()
    if name == "extratunnel":
        return run_cli(argv)
    sys.argv = [name] + list(argv)
    runpy.run_module(name, run_name="__main__", alter_sys=True)
    return 0


def own_folders():
    """The folders a frozen app's own files are in. On macOS the files live in Contents/Resources and
    are linked from Contents/Frameworks, so both count."""
    bundle = getattr(sys, "_MEIPASS", None)
    if not bundle:
        return []
    roots = [os.path.realpath(bundle)]
    resources = os.path.join(os.path.dirname(roots[0]), "Resources")
    if os.path.basename(roots[0]) == "Frameworks" and os.path.isdir(resources):
        roots.append(os.path.realpath(resources))
    return roots


def run_script(path, argv):
    """`python -I -B script.py`, for the one script the engine starts this way. A frozen app only runs
    scripts that are inside the app itself."""
    import runpy
    path = os.path.realpath(path)
    roots = own_folders()
    if roots and not any(os.path.commonpath([root, path]) == root for root in roots):
        print("This program only runs its own scripts.", file=sys.stderr)
        return 2
    sys.argv = [path] + list(argv)
    runpy.run_path(path, run_name="__main__")
    return 0


def role(argv):
    """("app" | "cli" | "module" | "script" | "smoke" | "quit" | "version" | "help", the rest)."""
    argv = [a for a in argv if not a.startswith("-psn_")]            # an argument old versions of macOS add
    rest = list(argv)
    while rest and rest[0] in PYTHON_SWITCHES:
        rest.pop(0)
    if rest != argv or argv[:1] == ["-m"]:
        if rest[:1] == ["-m"] and len(rest) >= 2:
            return "module", rest[1:]
        if rest and not rest[0].startswith("-"):
            return "script", rest
        return "help", []
    if not argv:
        return "app", []
    if argv[0] in ("--version",):
        return "version", []
    if argv[0] in ("--help", "-h"):
        return "help", []
    if argv[0] == "--smoke":
        return "smoke", argv[1:]
    if argv[0] == "--quit":
        return "quit", argv[1:]
    if argv[0] == "--background":
        return "app", argv
    if not argv[0].startswith("-"):
        return "cli", argv
    return "help", argv


def run_app(argv, started):
    from . import core
    core.fix_streams()
    core.setup_logging()
    background = "--background" in argv
    try:
        if sys.platform == "darwin":
            from . import mac
            return mac.main(background=background, started=started)
        if sys.platform == "win32":
            from . import win
            return win.main(background=background, started=started)
    except core.DesktopError as exc:
        core.log.error("%s", exc)
        print(str(exc), file=sys.stderr)
        return 1
    except Exception:
        core.log.exception("the app stopped unexpectedly")
        raise
    print("The desktop app is for macOS and Windows. On this system run:  extratunnel up", file=sys.stderr)
    return 1


def ask_running_app_to_quit():
    """Leave a note for the running app. Returns 0 at once when none is running."""
    from extratunnel.config import home

    from . import core
    instance = core.SingleInstance(home())
    if instance.acquire():
        instance.release()
        return 0
    instance.leave_note(core.QUIT_FILE)
    for _ in range(100):                                             # up to 20 seconds for it to stop its gateway
        time.sleep(0.2)
        if instance.acquire():
            instance.release()
            return 0
    return 1


def main(argv=None, started=None):
    started = started or time.time()
    argv = list(sys.argv[1:] if argv is None else argv)
    what, rest = role(argv)
    if what == "cli":
        return run_cli(rest)
    if what == "module":
        return run_module(rest[0], rest[1:])
    if what == "script":
        return run_script(rest[0], rest[1:])
    if what == "smoke":
        from . import smoke
        return smoke.main(rest)
    if what == "quit":
        return ask_running_app_to_quit()
    if what == "version":
        from extratunnel.config import VERSION
        from . import core
        core.fix_streams()
        print("ExtraTunnel %s" % VERSION)
        return 0
    if what == "help":
        from . import core
        core.fix_streams()
        print(__doc__)
        return 0 if argv[:1] in (["--help"], ["-h"]) else 2
    return run_app(rest, started)


if __name__ == "__main__":
    sys.exit(main())
