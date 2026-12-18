# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""What the desktop app does that has no user interface in it.

    log_dir, open_log        where the logs go
    choose_ports             a fixed port when it is free, the next free pair when it is not
    Gateway                  the bundled gateway as a child process: start, wait, stop, restart
    SingleInstance           one running copy per data folder; a second launch asks the first to show itself
    desktop_menu             what the menu says (Connected / Not connected / Needs you, Connect, counts)
    DesktopController        polls the local server and runs the menu's actions
    Session                  the order of things: start, become ready, keep going, quit

The window and the menu are drawn by mac.py or win.py. They hand a small object to Session with
show_window(), navigate(url), ask(...), tell(...) and finish(); nothing here imports a user-interface library.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

APP_NAME = "ExtraTunnel"
BUNDLE_ID = "ai.extratunnel.desktop"
PORT_STEP, PORT_TRIES = 10, 12
STATE_FILE, LOCK_FILE, SHOW_FILE, QUIT_FILE = "desktop.json", "desktop.lock", "desktop.show", "desktop.quit"
FLIP_TIMEOUT = 240                           # the first Connect waits for the operating system's password dialog (up to 3 minutes)
CANCELLED = "You cancelled, so nothing was changed."
CANCELLED_SHOWN = 90                         # seconds that message stays in the menu
DISCONNECTING = "Disconnecting…"
LOG_LIMIT = 2 * 1024 * 1024
RESTARTS, RESTART_WINDOW = 3, 600            # at most this many restarts of a crashed gateway in this many seconds
CREATE_NO_WINDOW = 0x08000000
PARENT_VAR = "EXTRATUNNEL_DESKTOP_PARENT"
log = logging.getLogger("extratunnel.desktop")


class DesktopError(RuntimeError):
    """Something the person at the computer should be told, in their words."""


def frozen():
    return bool(getattr(sys, "frozen", False))


# ---------------------------------------------------------------------------- logs
def log_dir(platform=None, environ=None, create=True):
    environ = os.environ if environ is None else environ
    platform = platform or sys.platform
    if environ.get("EXTRATUNNEL_DESKTOP_LOGS"):
        path = Path(environ["EXTRATUNNEL_DESKTOP_LOGS"]).expanduser()
    elif platform == "darwin":
        path = Path.home() / "Library" / "Logs" / APP_NAME
    elif platform == "win32":
        path = Path(environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / APP_NAME / "Logs"
    else:
        path = Path(environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "extratunnel" / "logs"
    if create:
        path.mkdir(parents=True, exist_ok=True)
    return path


def open_log(name, folder=None):
    """An append handle on a log file. A file over the size limit is kept once as <name>.1 and started again."""
    path = (folder or log_dir()) / name
    try:
        if path.stat().st_size > LOG_LIMIT:
            os.replace(path, path.with_name(name + ".1"))
    except OSError:
        pass
    return open(path, "ab", buffering=0)


def setup_logging(folder=None):
    handler = logging.StreamHandler(_TextLog(open_log("desktop.log", folder)))
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    root = logging.getLogger("extratunnel")
    root.handlers[:] = [handler]
    root.setLevel(logging.INFO)
    return handler


class _TextLog:
    def __init__(self, raw):
        self.raw = raw

    def write(self, text):
        self.raw.write(text.encode("utf-8", "replace"))

    def flush(self):
        pass


def fix_streams():
    """A windowed program on Windows has no standard output at all, and uvicorn asks it whether it is a
    terminal. Give such a process somewhere harmless to write."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))
    if sys.stdin is None:
        sys.stdin = open(os.devnull, encoding="utf-8")


# ---------------------------------------------------------------------------- this program, as a command
def self_command():
    """The command that starts this same program again (for the gateway child and for `Open at login`)."""
    if frozen():
        exe = Path(sys.executable)
        if sys.platform == "win32":                      # the console twin has real input and output
            cli = exe.with_name("extratunnel-cli.exe")
            if cli.is_file():
                return [str(cli)]
        return [str(exe)]
    return [sys.executable, "-m", "extratunnel_desktop"]


def child_env(environ=None, parent=None):
    """The environment for the gateway child: without the switch's own variables (so the gateway never calls
    itself), able to import this package when run from source, and told which process started it, so it
    can stop when that process is gone."""
    from extratunnel import switchcli
    env = switchcli.clean_env(environ)
    if not frozen():
        roots = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parents[2] / "app")]
        env["PYTHONPATH"] = os.pathsep.join(roots + [p for p in (env.get("PYTHONPATH") or "").split(os.pathsep) if p])
    env[PARENT_VAR] = str(parent or os.getpid())
    env["PYTHONUNBUFFERED"] = "1"
    return env


def kill_tree(proc):
    """Kill a child and whatever it started. On Windows a Python in a virtual environment is a launcher that starts the
    real interpreter as its own child, so killing the launcher alone would leave the gateway running."""
    _taskkill(proc)
    if proc.poll() is None:
        proc.kill()


def _taskkill(proc):
    """Windows: end a real child process and everything it started. Only for a process this app started."""
    if sys.platform == "win32" and isinstance(proc, subprocess.Popen) and proc.poll() is None:
        try:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=10,
                           creationflags=CREATE_NO_WINDOW)
        except (OSError, subprocess.SubprocessError):
            pass


def pid_alive(pid):
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = ctypes.c_void_p
        handle = kernel32.OpenProcess(0x1000, False, int(pid))          # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = ctypes.c_ulong(0)
        ok = kernel32.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(code))
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return bool(ok) and code.value == 259                            # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def watch_parent(parent, alive=pid_alive, every=2.0, stop=None, wait=time.sleep):
    """Run in the gateway child. When the app that started it is gone (crashed, force-quit), stop too,
    so no gateway is left running with nothing on screen to show for it."""
    def default_stop():
        import signal
        if sys.platform == "win32":
            os._exit(0)
        os.kill(os.getpid(), signal.SIGTERM)            # uvicorn shuts down cleanly on this
        time.sleep(6)
        os._exit(0)

    def loop():
        while alive(parent) and (sys.platform == "win32" or os.getppid() == parent):
            wait(every)
        (stop or default_stop)()

    thread = threading.Thread(target=loop, name="parent-watch", daemon=True)
    thread.start()
    return thread


# ---------------------------------------------------------------------------- the small record in the data folder
def read_state(folder):
    try:
        data = json.loads((Path(folder) / STATE_FILE).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(folder, **values):
    path = Path(folder) / STATE_FILE
    data = {**read_state(folder), **values}
    tmp = path.with_name(path.name + ".part")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return data


# ---------------------------------------------------------------------------- ports
def port_free(port, host="127.0.0.1"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if sys.platform != "win32":                      # as uvicorn binds; on Windows this option means something else
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _standby_holds(port):
    """True when ExtraTunnel's standby (extratunnel/standby.py) is what holds this port."""
    try:
        from extratunnel import standby
        import urllib.request
        req = urllib.request.Request("http://127.0.0.1:%d/__extratunnel/standby/ping" % int(port))
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=1) as r:
            return r.read().strip() == b"extratunnel-standby"
    except Exception:
        return False


def is_our_gateway(port):
    """True when an ExtraTunnel server already answers on this port and accepts this data folder's local key,
    which means it is the same installation (for example one started with `extratunnel up`)."""
    from extratunnel import switch, switchcli
    url = "http://127.0.0.1:%d" % port
    if not switchcli.running(url, timeout=2) or not switch.local_key(create=False):
        return False
    return switchcli.call(url, "/api/switch", timeout=6)[0] == 200


def choose_ports(folder, environ=None, free=port_free, ours=is_our_gateway, default=None):
    """(port, guard_port, adopted). The port stays the same from one launch to the next when it can, because
    turning the switch on writes the gateway's address into this computer's settings.
    `adopted` means a gateway for this same data folder is already running there and is used as it is."""
    from extratunnel.config import DEFAULT_PORT
    environ = os.environ if environ is None else environ
    fixed = environ.get("EXTRATUNNEL_DESKTOP_PORT")
    if fixed:
        candidates = [int(fixed)]
    else:
        first = default or DEFAULT_PORT
        remembered = read_state(folder).get("port")
        candidates = ([int(remembered)] if isinstance(remembered, int) else []) + \
                     [first + n * PORT_STEP for n in range(PORT_TRIES)]
    seen = set()
    for port in candidates:
        if port in seen:
            continue
        seen.add(port)
        if free(port) and not free(port + 1) and _standby_holds(port + 1):
            return port, port + 1, False             # our own standby keeps Guard's port while the app is closed; Guard takes it back
        if free(port) and free(port + 1):
            return port, port + 1, False
        if not free(port) and ours(port):
            return port, port + 1, True
    if fixed:
        raise DesktopError("Port %s is being used by another program, so ExtraTunnel could not start there." % fixed)
    raise DesktopError("No free port was found between %d and %d." % (candidates[0], candidates[-1] + 1))


# ---------------------------------------------------------------------------- the gateway child
class Gateway:
    """The gateway (with Guard) as a child of the app. `adopted` means it was already running and is not ours
    to stop."""

    def __init__(self, port, guard_port, adopted=False, command=None, popen=subprocess.Popen, healthy=None, log_folder=None,
                 extra_env=None):
        self.port, self.guard_port, self.adopted = port, guard_port, adopted
        self.command, self.popen, self._healthy, self.log_folder = command, popen, healthy, log_folder
        self.extra_env = dict(extra_env or {})
        self.proc, self.log_file, self.starts = None, None, []
        self.url = "http://127.0.0.1:%d" % port

    def start(self):
        if self.adopted:
            return
        from extratunnel.config import home
        cmd = (self.command or self_command()) + ["serve", "--guard", "--port", str(self.port), "--guard-port", str(self.guard_port)]
        if self.log_file is None:
            self.log_file = open_log("gateway.log", self.log_folder)
        extra = {"creationflags": CREATE_NO_WINDOW} if sys.platform == "win32" else {}
        self.proc = self.popen(cmd, stdin=subprocess.DEVNULL, stdout=self.log_file, stderr=subprocess.STDOUT,
                               env={**child_env(), **self.extra_env}, cwd=str(home()), **extra)
        self.starts.append(time.time())
        log.info("gateway started: pid %s, port %s, Guard port %s", getattr(self.proc, "pid", "?"), self.port, self.guard_port)

    def healthy(self, timeout=2):
        if self._healthy:
            return self._healthy(self.url)
        from extratunnel import switchcli
        return switchcli.running(self.url, timeout=timeout)

    def exited(self):
        return not self.adopted and self.proc is not None and self.proc.poll() is not None

    def wait_healthy(self, timeout=60, pause=0.1, clock=time.time, sleep=time.sleep):
        deadline = clock() + timeout
        while clock() < deadline:
            if self.healthy(timeout=1):
                return True
            if self.exited():
                return False
            sleep(pause)
        return False

    def may_restart(self, now=None):
        now = time.time() if now is None else now
        return len([t for t in self.starts if now - t < RESTART_WINDOW]) <= RESTARTS

    def stop(self, grace=12, timeout=4):
        """Ask it to stop and wait; ask again (the server then stops waiting for open connections to end);
        then insist. Returns how it went, for the log.
        The first wait is long on purpose: while stopping, the gateway takes its settings off this computer so
        that nothing is left pointing at a tunnel that is gone, and a second request would cut that short."""
        if self.adopted or self.proc is None:
            return "not ours"
        proc, how = self.proc, "already gone"
        if sys.platform == "win32" and proc.poll() is None:
            # On Windows terminate() is TerminateProcess: no chance to take the proxy setting back off this computer.
            # Ask the gateway to stop itself first, the way a signal does on macOS.
            asked = False
            try:
                from extratunnel import switchcli
                asked = switchcli.call(self.url, "/api/shutdown", {}, timeout=3)[0] == 200
                if asked:
                    proc.wait(timeout=grace)
                    how = "stopped"
            except subprocess.TimeoutExpired:
                pass
            except Exception:
                log.exception("the gateway could not be asked to stop")
            if asked and proc.poll() is None:
                how = "killed (it did not stop when asked)"
                kill_tree(proc)
            # not asked (an older gateway, or no answer): the steps below, as before
        if proc.poll() is None:
            how = "stopped"
            _taskkill(proc)                                # on Windows terminate() ends the launcher only, not what it started
            proc.terminate()
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                how = "stopped at the second request"
                proc.terminate()
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    how = "killed after %g seconds" % (grace + timeout)
                    kill_tree(proc)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        how = "would not stop"
        self.proc = None
        log.info("gateway %s", how)
        return how

    def tail(self, lines=6):
        try:
            text = (self.log_folder or log_dir()).joinpath("gateway.log").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return "\n".join(text.strip().splitlines()[-lines:])


def gateway_for(folder, environ=None, addon=None):
    """The gateway this data folder should use: one on a chosen port, told where the browser add-on is, or
    the one that is already running there."""
    port, guard_port, adopted = choose_ports(folder, environ)
    return Gateway(port, guard_port, adopted, extra_env={"EXTRATUNNEL_EXTENSION_DIR": addon} if addon else None)


# ---------------------------------------------------------------------------- one copy at a time
class SingleInstance:
    """One running app per data folder. The lock is held by the operating system for as long as the process
    lives, so a crash never leaves it stuck. A second launch leaves a note asking the first to show itself."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.handle = None

    def acquire(self):
        handle = open(self.folder / LOCK_FILE, "a+")
        try:
            if sys.platform == "win32":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            return False
        self.handle = handle
        for name in (SHOW_FILE, QUIT_FILE):              # notes left for a copy that is no longer running
            (self.folder / name).unlink(missing_ok=True)
        return True

    def leave_note(self, name=SHOW_FILE):
        (self.folder / name).write_text(str(int(time.time())), encoding="utf-8")

    def note(self, name=SHOW_FILE):
        """True once for each note left by another launch."""
        path = self.folder / name
        if not path.exists():
            return False
        path.unlink(missing_ok=True)
        return True

    def release(self):
        if self.handle is not None:
            self.handle.close()                           # closing the handle gives the lock back
            self.handle = None


# ---------------------------------------------------------------------------- what the menu says
def _line(text):
    return {"text": text, "action": None}


def _do(text, action, **more):
    return {"text": text, "action": action, **more}


def _gaps(st):
    """What needs the person, by name: the surfaces that are not on, and the certificate when it is not trusted."""
    from extratunnel.menubar import gaps
    # An app the person chose that has one thing left to do is a real gap; one that is watched only or not covered
    # by design (Cursor, Gemini CLI) is said on its own line and is not.
    apps = [a.get("name") for a in ((st or {}).get("apps") or {}).get("apps") or [] if a.get("chosen") and a.get("state") == "needs you"]
    return gaps(st) + [n for n in apps if n]


def clock(seconds):
    """A running time as every ExtraTunnel surface shows it: 4:07 under an hour, 1:04:07 after."""
    seconds = max(0, int(seconds or 0))
    h, rest = divmod(seconds, 3600)
    m, s = divmod(rest, 60)
    return "%d:%02d:%02d" % (h, m, s) if h else "%d:%02d" % (m, s)


def for_words(seconds):
    """A running time in words, for places that are not redrawn every second (menus, tooltips): "2h 14m", "5m"."""
    seconds = max(0, int(seconds or 0))
    if seconds < 60:
        return "less than a minute"
    days, rest = divmod(seconds, 86400)
    h, m = rest // 3600, rest % 3600 // 60
    if days:
        return "%dd %dh" % (days, h)
    return "%dh %02dm" % (h, m) if h else "%dm" % m


def connected_since(snapshot):
    """When the tunnel was switched on (seconds since 1970), or None when it is not on."""
    st = (snapshot or {}).get("status") or {}
    since = st.get("since")
    return int(since) if st.get("on") and isinstance(since, (int, float)) and since > 0 else None


def phone_rows(snapshot, now=None):
    """The paired phones, as the menu and the panel show them."""
    now = time.time() if now is None else now
    out = []
    for d in ((snapshot or {}).get("phones") or {}).get("devices") or []:
        on = bool(d.get("connected"))
        since = d.get("since") if on else None
        state = ("Connected · " + for_words(now - since)) if on and since else "Connected" if on else (
            "Can't reach it" if d.get("switched_on") else "Not connected")
        out.append({"id": d.get("id"), "name": str(d.get("name") or "Phone")[:28], "platform": d.get("platform"),
                    "on": on, "since": since, "state": state, "requests": int(((d.get("today") or {}).get("requests")) or 0)})
    return out


def headline(snapshot, extra=None):
    """One of: Connected, Not connected, Needs you, Starting, Could not start."""
    extra = extra or {}
    st = (snapshot or {}).get("status")
    if extra.get("failed"):
        return "Could not start"
    if not snapshot or not snapshot.get("reachable"):
        return "Starting"
    if not st or snapshot.get("setup_needed"):
        return "Needs you"
    if st.get("state") == "on" and not _gaps(st):           # on, everything covered, and the certificate trusted
        return "Connected"
    return "Needs you" if st.get("on") else "Not connected"


def desktop_menu(snapshot, busy=None, problem=None, extra=None):
    """The menu as data: {"icon", "state", "tooltip", "items": [{"text", "action", "checked"?} or "-"]}.
    `busy` is the words to show while a change is being made; nothing can be clicked to change the tunnel
    until it is done. `extra` carries what only the app knows:
    {"failed": why the gateway did not start, "model": a progress line, "model_retry": bool, "login": bool or None,
     "adopted": the address of a gateway this app did not start, "addon": bool, "cli": bool or None}."""
    from extratunnel.menubar import plural
    extra = extra or {}
    st = (snapshot or {}).get("status")
    state = headline(snapshot, extra)
    icon = {"Connected": "on", "Needs you": "alert", "Could not start": "alert"}.get(state, "off")
    items = []
    if state == "Could not start":
        items += [_line("ExtraTunnel could not start"), _line("   " + str(extra["failed"])[:140]), "-",
                  _do("Try again", "restart"), _do("Show the logs", "logs")]
    elif state == "Starting":
        items += [_line("ExtraTunnel is starting…")]
    elif not st:
        items += [_line("Needs you"), _line("   " + str(snapshot.get("error") or "The gateway gave no answer.")[:140]), "-",
                  _do("Show the logs", "logs")]
    else:
        gaps = _gaps(st)
        since = connected_since(snapshot)
        items.append(_line(state + (" for " + for_words(time.time() - since) if since and state == "Connected" else "")))
        if snapshot.get("setup_needed"):
            items.append(_line("   Create the first account to begin"))
        elif st.get("on") and gaps:
            items += [_line("   " + name) for name in gaps[:6]]
        if st.get("sandbox"):
            items.append(_line("   Test mode: this computer is not changed"))
        if extra.get("adopted"):
            items.append(_line("   Using a gateway that was already running (%s)" % extra["adopted"]))
        items.append("-")
        if busy:
            items.append(_line(busy))
        elif snapshot.get("setup_needed"):
            items.append(_do("Create your account…", "open"))
        elif st.get("can_flip", True):
            items.append(_do("Disconnect" if st.get("on") else "Connect", "toggle"))
        t = st.get("today") or {}
        items += ["-", _line("Today"),
                  _line("   " + plural(t.get("requests", 0), "request") + " sealed"),
                  _line("   " + plural(t.get("kept", 0), "detail") + " kept on this device"),
                  _line("   " + format(t.get("blocked", 0), ",") + " blocked")]
    if extra.get("model"):
        items += ["-", _line(extra["model"])]
        if extra.get("model_retry"):
            items.append(_do("Try the download again", "models"))
    if st and not snapshot.get("setup_needed") and state not in ("Starting", "Could not start"):
        phones = phone_rows(snapshot)
        items += ["-", _line("Phones")] + [_line("   %s · %s" % (p["name"], p["state"])) for p in phones]
        items.append(_do("Add a phone…", "phones"))
    if problem:
        items += ["-", _line(problem if problem == CANCELLED else "Not done: " + problem[:150])]
    items += ["-", _do("Open ExtraTunnel", "open")]
    if extra.get("addon"):
        items.append(_do("Show browser add-on folder", "addon"))
    if extra.get("cli") is not None:
        items.append(_do("Remove command-line tool" if extra["cli"] else "Install command-line tool…", "cli"))
    if extra.get("login") is not None:
        items.append(_do("Open at login", "login", checked=bool(extra["login"])))
    items += ["-", _do("Quit ExtraTunnel", "quit")]
    since = connected_since(snapshot) if state == "Connected" else None
    tip = "ExtraTunnel: " + state + (" · " + for_words(time.time() - since) if since else "")
    return {"icon": icon, "state": state, "tooltip": tip, "items": items}


def summary_line(snapshot, extra=None, busy=None):
    """One line for the window's title bar: the state and today's counts, always in view. While a change is
    being made it says that instead (the wait for the operating system's password dialog can be minutes)."""
    from extratunnel.menubar import certificate_gap, plural
    extra = extra or {}
    state = headline(snapshot, extra)
    st = (snapshot or {}).get("status") or {}
    since = connected_since(snapshot) if state == "Connected" else None
    parts = [state + ("…" if state == "Starting" else "") + (" for " + for_words(time.time() - since) if since else "")]
    if state in ("Connected", "Needs you") and st.get("on"):
        t = st.get("today") or {}
        if certificate_gap(st):
            parts.append("certificate not trusted")
        parts += [plural(t.get("requests", 0), "request") + " sealed today", plural(t.get("kept", 0), "detail") + " kept on this device"]
    if busy:
        parts = [busy]
    if extra.get("adopted"):
        parts.append("using the gateway already running at %s, not this app's own" % extra["adopted"])
    if extra.get("model"):
        parts.append(extra["model"])
    return " · ".join(parts)


# ---------------------------------------------------------------------------- what the panel shows
PANEL_BINS, PANEL_BIN_SECONDS, PANEL_EVENTS = 30, 60, 6
SUBLINES = {"Connected": "AI calls are sealed, then sent.",
            "Not connected": "Nothing is sealed right now.",
            "Starting": "The gateway on this Mac is starting.",
            "Could not start": "The gateway on this Mac did not start."}
SURFACE_NAMES = {"web": "Browser chats", "terminal": "Coding tools", "sdk": "API apps",       # short enough to sit two to a row
                 "desktop": "Desktop apps", "everything": "Everything else"}
APP_NAMES = {"claude-code": "Claude Code", "claude": "Claude", "codex": "Codex", "cursor": "Cursor", "copilot": "Copilot",
             "chatgpt": "ChatGPT", "gemini": "Gemini", "gemini-cli": "Gemini CLI", "windsurf": "Windsurf"}
HOST_NAMES = (("anthropic", "Claude"), ("claude", "Claude"), ("openai", "OpenAI"), ("chatgpt", "ChatGPT"),
              ("googleapis", "Gemini"), ("gemini", "Gemini"), ("cursor", "Cursor"), ("copilot", "Copilot"), ("github", "Copilot"))
SURFACE_WORDS = {"web": "Browser", "extension": "Browser", "terminal": "Terminal", "gateway": "An app", "sdk": "An app",
                 "intercept": "An app", "mcp": "MCP tools", "chat": "ExtraTunnel chat"}


def short_label(label):
    """A surface's label in the room the panel has. A long one with a caveat in brackets is shown as the
    caveat ("Sealed (experimental)" becomes "Experimental"), so the part that matters is the part kept."""
    label = str(label or "")
    if len(label) > 12 and "(" in label and label.rstrip().endswith(")"):
        inside = label[label.index("(") + 1:label.rindex(")")].strip()
        if inside:
            return inside[:1].upper() + inside[1:]
    return label


def who(event):
    """A short name for what made a request: the app when it said so, else the provider it called, else the surface.
    A paired phone's request says which phone: "Chrome on Pixel 9"."""
    name = _who(event)
    phone = str(event.get("device_name") or "").strip() if event.get("device") else ""
    return (name + " on " + phone[:16]) if phone else name


def _who(event):
    app = str(event.get("app") or "").strip()
    if app:
        return APP_NAMES.get(app.lower(), app[:22])
    host = str(event.get("host") or "").lower()
    for part, name in HOST_NAMES:
        if part in host:
            return name
    return SURFACE_WORDS.get(str(event.get("surface") or "").lower(), "An app")


# The web app's "Your apps" states, in the panel's own state words (its dots are drawn by these).
APP_STATES = {"protected": "on", "watched": "watched", "needs you": "needs you", "off": "off", "uncovered": "not covered"}


def _your_apps(st):
    """The apps the person chose, with the same names and states as the home screen's "Your apps" (apps.py).
    Empty when the server is older and sends no list, so the panel falls back to its surfaces."""
    chosen = [a for a in ((st.get("apps") or {}).get("apps") or []) if a.get("chosen")]
    return [{"id": a.get("id"), "name": a.get("name"), "label": a.get("label"), "state": APP_STATES.get(a.get("state"), "off"),
             **({"hint": a["hint"]} if a.get("hint") else {})} for a in chosen]


def panel_model(snapshot, busy=None, problem=None, extra=None, activity=(), now=None, platform=None):
    """Everything the menu-bar panel draws, as data a page can be handed. It says the same things as
    desktop_menu, plus what the menu had no room for: each surface's state, the last half hour as a row of
    per-minute counts, and the newest requests. `activity` is the feed from /api/switch/activity, oldest
    first; it holds counts and names only, so nothing private can reach the panel."""
    extra = extra or {}
    now = time.time() if now is None else now
    st = (snapshot or {}).get("status") or {}
    state = headline(snapshot, extra)
    gaps = _gaps(st) if st else []
    setup = bool((snapshot or {}).get("setup_needed"))
    if state == "Needs you":
        sub = ("Create the first account to begin." if setup else
               str((snapshot or {}).get("error") or "The gateway gave no answer.")[:140] if not st else
               "Needs a look: %s." % ", ".join(gaps[:3]) if gaps else "Something needs a look. Open ExtraTunnel to see what.")
    else:
        sub = SUBLINES[state]
        if state == "Connected" and (st.get("stance") or {}).get("id") == "observe":
            sub = "AI calls are watched and sent as written."
        hint = next((a["hint"] for a in _your_apps(st) if a.get("hint")), None) if st.get("on") else None
        if hint:                                    # a chat site is on but nothing from it arrives: the browser kept old rules
            sub = hint
    if (platform or sys.platform) != "darwin":
        sub = sub.replace("this Mac", "this computer")
    notes = []
    if extra.get("adopted"):
        notes.append("Using a gateway that was already running (%s)" % extra["adopted"])
    t = st.get("today") or {}
    bins = [0] * PANEL_BINS
    for e in activity:
        age = int((now - (e.get("ts") or 0)) // PANEL_BIN_SECONDS)
        if 0 <= age < PANEL_BINS:
            bins[PANEL_BINS - 1 - age] += 1
    # "passed": a request that could not be sealed and was sent as written (nothing is stopped unless ExtraTunnel is set to
    # Enforce). "seen": private details counted in a request that was sent as written (the Observe setting).
    events = [{"n": e.get("n"), "ts": e.get("ts"), "who": who(e), "kept": int(e.get("kept") or 0),
               "verdict": {"pass": "sealed", "let through": "passed"}.get(e.get("verdict"), "stopped"),
               **({"seen": sum((e.get("would") or {}).values())} if e.get("would") else {})} for e in list(activity)[-PANEL_EVENTS:]]
    since = connected_since(snapshot)
    return {"state": state, "icon": {"Connected": "on", "Needs you": "alert", "Could not start": "alert"}.get(state, "off"),
            "since": since, "now": int(now), "phones": phone_rows(snapshot, now),
            "phones_listening": bool(((snapshot or {}).get("phones") or {}).get("listening")),
            "on": bool(st.get("on")), "busy": busy or None, "can_flip": bool(st) and not setup and bool(st.get("can_flip", True)),
            "setup": setup, "sub": sub, "notes": notes, "sandbox": bool(st.get("sandbox")), "failed": str(extra["failed"])[:200] if extra.get("failed") else None,
            "problem": (problem if problem == CANCELLED else "Not done: " + problem[:150]) if problem else None,
            "today": {"requests": int(t.get("requests") or 0), "kept": int(t.get("kept") or 0), "blocked": int(t.get("blocked") or 0)},
            "surfaces": _your_apps(st) or [{"id": s.get("id"), "name": SURFACE_NAMES.get(s.get("id"), s.get("name")),
                                            "label": short_label(s.get("label")), "state": s.get("state")}
                                           for s in st.get("surfaces") or [] if s.get("id") != "phones"],
            "bins": bins, "events": events, "last": events[-1]["n"] if events else 0,
            "model": extra.get("model") or None, "model_retry": bool(extra.get("model_retry")),
            "login": extra.get("login"), "cli": extra.get("cli"), "addon": bool(extra.get("addon"))}


# ---------------------------------------------------------------------------- polling and actions
class DesktopController:
    """Asks the local server how things are and runs what the menu asks for. The same idea as
    menubar.Controller, with the app's own actions (show the window, open at login, quit)."""

    POLL = 3
    WATCH = 1                    # seconds between looks at the activity feed while the panel is open
    ACTIVITY_KEPT = 400

    def __init__(self, gateway, session, fetch=None, call=None):
        self.gateway, self.session = gateway.rstrip("/"), session
        self.snapshot, self.busy, self.problem = None, None, None
        self._drawn, self._stop, self._problem_at = None, threading.Event(), 0.0
        self._fetch, self._call = fetch, call
        self.activity, self.watching, self._after, self._no_feed = [], False, 0, False

    # the two ways of talking to the server, replaceable in tests
    def fetch(self):
        if self._fetch:
            return self._fetch(self.gateway)
        from extratunnel import menubar
        return menubar.fetch(self.gateway)

    def call(self, path, body=None, timeout=60):
        if self._call:
            return self._call(self.gateway, path, body, timeout)
        from extratunnel import switchcli
        return switchcli.call(self.gateway, path, body, timeout=timeout)

    def start(self):
        threading.Thread(target=self._poll, name="poll", daemon=True).start()

    def stop(self):
        self._stop.set()

    def _poll(self):
        due = 0.0
        while not self._stop.is_set():
            try:
                if time.time() >= due:
                    due = time.time() + self.POLL
                    self.refresh()
                elif self.watching:                        # the panel is open: follow the feed more closely than the state
                    self.refresh_activity()
            except Exception:                              # the menu must outlive any one bad answer
                log.exception("could not read the gateway's state")
            self._stop.wait(self.WATCH if self.watching else self.POLL)

    def refresh(self):
        snap = self.fetch()
        if snap.get("reachable"):
            code, body = self.call("/api/state", timeout=4)
            snap["setup_needed"] = code == 200 and bool(body.get("setup_needed"))
        if snap.get("reachable"):
            try:                                           # phones paired with this computer (app/PHONES.md)
                code, body = self.call("/api/phones", timeout=4)
                if code == 200 and isinstance(body, dict):
                    snap["phones"] = body
            except Exception:
                log.exception("could not read the paired phones")
        self.snapshot = snap
        if snap.get("reachable"):
            try:
                self.refresh_activity()
            except Exception:                              # the feed is an extra: the state above is already in place
                log.exception("could not read the activity feed")
        return snap

    def refresh_activity(self):
        """Add what went through the tunnel since the last look. The gateway numbers requests upwards even across
        its own restarts, so "after" never needs resetting. A gateway without the feed (an older one that was
        already running) is asked once and then left alone."""
        if self._no_feed:
            return
        code, body = self.call("/api/switch/activity?after=%d" % self._after, timeout=4)
        if code == 404:
            self._no_feed = True
        if code != 200 or not isinstance(body, dict):
            return
        fresh = [e for e in body.get("events") or [] if isinstance(e, dict) and isinstance(e.get("n"), int) and e["n"] > self._after]
        if fresh:
            self.activity = (self.activity + fresh)[-self.ACTIVITY_KEPT:]
            self._after = fresh[-1]["n"]

    def panel(self):
        return panel_model(self.snapshot, self.busy, self.problem, self.session.menu_extra(), self.activity)

    def connected(self):
        return bool(((self.snapshot or {}).get("status") or {}).get("on"))

    def model(self):
        if self.problem == CANCELLED and time.time() - self._problem_at > CANCELLED_SHOWN:
            self.problem = None                              # a short message: it has been read by now
        return desktop_menu(self.snapshot, self.busy, self.problem, self.session.menu_extra())

    def changed(self):
        model = self.model()
        if model == self._drawn:
            return None
        self._drawn = model
        return model

    def act(self, action, source="menu"):
        """`source` says where the click came from ("menu" for the menu-bar item, "panel" for the panel), and is
        kept on the switch event so an unexpected switch-off can be traced."""
        log.info("%s: %s", source, action)
        if action == "open":
            self.session.ui.show_window()
        elif action == "phones":                          # Add a phone: the web app's Devices screen, with its QR code
            gateway = getattr(self.session, "gateway", None)
            if gateway is not None and getattr(gateway, "url", None):
                self.session.ui.navigate(gateway.url + "/devices?add=1")
            self.session.ui.show_window()
        elif action == "toggle":
            if not self.busy:                              # a second click while one is pending does nothing
                on = not self.connected()
                self.busy, self.problem = self.busy_words(on), None
                threading.Thread(target=self._flip, args=(on, source), name="flip", daemon=True).start()
        elif action == "quit":
            self.session.request_quit()
        elif action == "login":
            self.session.toggle_login()
        elif action == "models":
            self.session.models.start()
        elif action == "restart":
            self.session.restart_gateway()
        elif action == "logs":
            self.session.ui.reveal(str(log_dir()))
        elif action == "addon":
            self.session.show_addon()
        elif action == "cli":
            self.session.toggle_cli()

    def busy_words(self, on):
        """What the menu says while the switch is being flipped. The first Connect on a computer makes the
        operating system ask for a password, and can sit there for minutes: say whose move it is."""
        from extratunnel.menubar import needs_permission, permission_words
        if not on:
            return DISCONNECTING
        return permission_words() if needs_permission((self.snapshot or {}).get("status")) else "Connecting…"

    def flip(self, on, source="other"):
        """Turn the switch on or off and wait for the answer. (ok, why not). `source` is who asked (see switch.SOURCES)."""
        try:
            code, body = self.call("/api/switch", {"on": bool(on), "source": source}, timeout=FLIP_TIMEOUT)
        except Exception as exc:
            return False, str(exc) or type(exc).__name__
        if code == 200:
            return True, None
        if code is None:
            return False, "The gateway did not answer in time. Look at the Tunnel screen to see what state it is in."
        return False, (body or {}).get("error") or "The gateway refused (code %s)." % code

    def _flip(self, on, source="menu"):
        from extratunnel.menubar import was_cancelled
        ok, why = self.flip(on, source)
        if not ok:
            self.problem, self._problem_at = (CANCELLED if on and was_cancelled(why) else why), time.time()
            log.info("switch %s not done: %s", "on" if on else "off", why)
        try:
            self.refresh()
        except Exception:
            pass
        self.busy = None


# ---------------------------------------------------------------------------- the page shown while starting
PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="theme-color" content="#09090a">
<style>html,body{height:100%%;margin:0;background:#09090a;color:#f4f3ef;font:15px -apple-system,system-ui,sans-serif}
main{height:100%%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;text-align:center;padding:0 32px}
p{margin:0;max-width:520px;line-height:1.5}.dim{color:#9b9a95;font-size:13px}code{font:12px ui-monospace,Menlo,monospace;color:#9b9a95}
svg{width:56px;height:56px}@keyframes b{50%%{opacity:.35}}.go rect:last-child{animation:b 1.6s ease-in-out infinite}</style></head>
<body><main><svg class="%(cls)s" viewBox="0 0 32 32"><path d="M12 7.5H6v17h6M20 7.5h6v17h-6" fill="none" stroke="#f4f3ef" stroke-width="3"/>
<rect x="13" y="13" width="6" height="6" fill="#ff5a1f"/></svg><p>%(title)s</p><p class="dim">%(detail)s</p></main></body></html>"""


def page(title, detail="", moving=False):
    """The page the window shows before the gateway is up, or when it could not start. `detail` is markup."""
    import html
    return PAGE % {"cls": "go" if moving else "", "title": html.escape(title), "detail": detail}


# ---------------------------------------------------------------------------- a scripted run, for tests of the real app
class Script:
    """Steps for a run with nobody at the keyboard: [{"at": seconds after start, ...}, ...]. What each step
    does is up to the user interface; this class only keeps time and writes the log the test reads."""

    def __init__(self, path=None, log_path=None, clock=time.time):
        self.steps, self.clock, self.started, self.log_path = [], clock, clock(), log_path
        if path:
            self.steps = sorted(json.loads(Path(path).read_text(encoding="utf-8")), key=lambda s: s.get("at", 0))

    def __bool__(self):
        return bool(self.steps)

    def due(self):
        age = self.clock() - self.started
        while self.steps and age >= self.steps[0].get("at", 0):
            yield self.steps.pop(0)

    def note(self, text):
        line = "%7.2f  %s" % (self.clock() - self.started, text)
        log.info("script: %s", text)
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")


# ---------------------------------------------------------------------------- the order of things
QUIT_QUESTION = ("ExtraTunnel is connected",
                 "While ExtraTunnel is closed, nothing is sealed. On quitting it takes its settings off this computer, and it "
                 "puts them back by itself when it is opened again. Terminals that are open right now keep the old setting, "
                 "so their tools cannot reach the internet until ExtraTunnel is open again. "
                 "Stay Connected means it comes back connected; Disconnect means it comes back paused.",
                 ["Disconnect and Quit", "Quit and Stay Connected", "Cancel"])


class Session:
    """Start-up, the steady state, and quitting. One per running app.

    `ui` must offer: show_window(), navigate(url), failed(text), ask(title, detail, buttons) -> index,
    tell(title, detail), reveal(path), finish()."""

    def __init__(self, ui, background=False, started=None, environ=None, folder=None, script=None,
                 gateway=None, instance=None, models=None, login=None, controller=None, cli=None):
        from extratunnel.config import home
        self.ui, self.background = ui, background
        self.environ = os.environ if environ is None else environ
        self.folder = Path(folder) if folder else home()
        self.started = started or time.time()
        self.instance = instance or SingleInstance(self.folder)
        self.gateway, self.controller, self.models, self.login = gateway, controller, models, login
        self.script = script if script is not None else Script(self.environ.get("EXTRATUNNEL_DESKTOP_SCRIPT"),
                                                               self.environ.get("EXTRATUNNEL_DESKTOP_SCRIPT_LOG"))
        self.ready, self.failed, self.quitting, self._shown_ready = False, None, False, False
        self.addon, self.cli = None, cli
        self._pending_quit, self._lock = None, threading.Lock()

    # --- start ---------------------------------------------------------------
    def claim(self, note=SHOW_FILE):
        """False when another copy is already running for this data folder; it has been asked to show itself."""
        if self.instance.acquire():
            return True
        self.instance.leave_note(note)
        return False

    def start(self):
        from . import tools
        self.addon = tools.extension_folder(self.environ)
        if self.gateway is None:
            self.gateway = gateway_for(self.folder, self.environ, self.addon)
        if self.cli is None:
            self.cli = tools.CommandLineTool(environ=self.environ)
        self.cli.refresh()
        if self.controller is None:
            self.controller = DesktopController(self.gateway.url, self)
        if self.models is None:
            from . import models
            self.models = models.ModelFetch(environ=self.environ)
        if self.login is None:
            from . import login
            self.login = login.LoginItem(environ=self.environ)
        self.login.refresh_path()
        write_state(self.folder, pid=os.getpid(), port=self.gateway.port, guard_port=self.gateway.guard_port,
                    adopted=self.gateway.adopted, started=int(self.started))
        log.info("app started: pid %s, data folder %s, gateway %s%s", os.getpid(), self.folder, self.gateway.url,
                 " (ALREADY RUNNING: this app did not start it and will not stop it)" if self.gateway.adopted else "")
        log.info("browser add-on folder: %s", self.addon or "not found")
        threading.Thread(target=self._bring_up, name="bring-up", daemon=True).start()

    def _bring_up(self):
        try:
            self.gateway.start()
            ok = self.gateway.wait_healthy()
        except Exception as exc:
            log.exception("the gateway could not be started")
            ok, self.failed = False, str(exc) or type(exc).__name__
        if ok:
            write_state(self.folder, gateway_pid=getattr(self.gateway.proc, "pid", None))
            try:
                self.controller.refresh()
            except Exception:
                log.exception("first look at the gateway failed")
            self.controller.start()
            self.failed, self.ready = None, True
            log.info("gateway ready %.1f s after launch", time.time() - self.started)
            self.models.start_if_needed()
        elif not self.quitting:
            self.failed = self.failed or ("The gateway stopped while starting. " + (self.gateway.tail(2) or "See the log."))
            log.error("gateway not ready: %s", self.failed)

    def restart_gateway(self):
        if self.gateway.adopted:
            return
        self.failed, self.ready, self._shown_ready = None, False, False
        self.gateway.stop()
        threading.Thread(target=self._bring_up, name="bring-up", daemon=True).start()

    # --- steady state: call from the user interface's own thread, about once a second --------------
    def tick(self):
        if self.quitting:
            return
        if self.instance.note(QUIT_FILE):
            log.info("another launch asked this one to quit")
            self.request_quit(ask=False)
            return
        if self.instance.note(SHOW_FILE):
            log.info("another launch asked this one to show its window")
            self.ui.show_window()
        if self.ready and not self._shown_ready:
            self._shown_ready = True
            # The security screens are home; the AI switch, activity and receipts stay one click away from them.
            self.ui.navigate(self.gateway.url + "/security/")
        if self.failed and not self._shown_ready:
            self._shown_ready = True
            self.ui.failed(self.failed)
        if self.ready and self.gateway.exited():                 # the gateway died under us
            code = self.gateway.proc.returncode
            self.ready = False
            if self.gateway.may_restart():
                log.warning("the gateway stopped (exit code %s); starting it again", code)
                self.restart_gateway()
            else:
                self.failed = "The gateway keeps stopping (exit code %s)." % code
                self._shown_ready = True
                self.ui.failed(self.failed)
        if self._pending_quit is not None:
            ok, why = self._pending_quit
            self._pending_quit = None
            self.controller.busy = None
            if ok:
                self._finish()
            else:
                index = self.ui.ask("ExtraTunnel could not disconnect", why or "The gateway did not answer.", ["Quit Anyway", "Cancel"])
                if index == 0:
                    self._finish()

    def menu_extra(self):
        extra = {"failed": self.failed, "login": self.login.enabled() if self.login and self.login.available() else None,
                 "addon": bool(self.addon), "cli": self.cli.installed() if self.cli is not None else None,
                 "adopted": self.gateway.url.split("//")[-1] if self.gateway is not None and self.gateway.adopted else None}
        if self.models is not None:
            extra["model"], extra["model_retry"] = self.models.line(), self.models.state == "failed"
        return extra

    def show_addon(self):
        if self.addon:
            self.ui.reveal(self.addon, select=True)

    def toggle_cli(self):
        """Install or remove the `extratunnel` launcher, and say what happened and where."""
        try:
            ok, text = self.cli.remove() if self.cli.installed() else self.cli.install()
        except OSError as exc:
            ok, text = False, "The command-line tool could not be changed: %s" % exc
        log.info("command-line tool: %s", text.splitlines()[0])
        self.ui.tell("Command-line tool" if ok else "Command-line tool: nothing was changed", text)

    def toggle_login(self):
        try:
            self.login.set(not self.login.enabled())
        except OSError as exc:
            self.controller.problem = "Open at login could not be changed: %s" % exc

    # --- quit ----------------------------------------------------------------
    def request_quit(self, ask=True):
        """Quit, asking first whether to disconnect when the tunnel is connected."""
        if self.quitting:
            return
        if self.controller is None:                       # asked to quit before anything was started
            return self._finish()
        if self.controller.busy == DISCONNECTING:
            return
        if ask and self.controller.busy:                  # a Connect is waiting on the operating system's dialog
            self.ui.tell("ExtraTunnel is still connecting",
                         "It is waiting for an answer in the password dialog. Enter your password or press Cancel there, then quit.")
            return
        if ask and self.ready and self.controller.connected():
            index = self.ui.ask(*QUIT_QUESTION)
            if index == 2 or index is None:
                return
            if index == 0:
                self.controller.busy = DISCONNECTING
                threading.Thread(target=self._disconnect_then_quit, name="disconnect", daemon=True).start()
                return
        self._finish()

    def _disconnect_then_quit(self):
        self._pending_quit = self.controller.flip(False, "quit")

    def _finish(self):
        self.quitting = True
        self.ui.finish()

    def shutdown(self):
        """Stop everything this app started. Safe to call twice."""
        with self._lock:
            self.quitting = True
            if self.controller is not None:
                self.controller.stop()
            if self.models is not None:
                self.models.cancel()
            how = self.gateway.stop() if self.gateway is not None else "never started"
            write_state(self.folder, pid=None, gateway_pid=None)
            self.instance.release()
            log.info("app stopped (gateway: %s)", how)
            return how
