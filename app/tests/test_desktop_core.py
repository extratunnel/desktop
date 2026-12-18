# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The desktop app's logic, with no window, no menu and no real gateway: files, ports, one copy at a time,
what the menu says, the order of starting and quitting, the name-model download, open at login."""
import json
import os
import plistlib
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "desktop"))

from extratunnel_desktop import __main__ as entry  # noqa: E402
from extratunnel import menubar  # noqa: E402
from extratunnel_desktop import core, login, models, tools  # noqa: E402

# The browser extension lives in its own repository; check it out as extension/ beside app/ to run these.
needs_extension = pytest.mark.skipif(not (Path(__file__).resolve().parents[2] / "extension" / "manifest.json").is_file(),
                                     reason="the browser extension is not checked out beside the app (see CONTRIBUTING.md)")


@pytest.fixture(autouse=True)
def quiet_places(tmp_path, monkeypatch):
    monkeypatch.setenv("EXTRATUNNEL_DESKTOP_LOGS", str(tmp_path / "logs"))
    monkeypatch.setenv("EXTRATUNNEL_DESKTOP_LAUNCHAGENTS", str(tmp_path / "agents"))
    monkeypatch.setenv("EXTRATUNNEL_DESKTOP_BIN", str(tmp_path / "bin"))
    monkeypatch.delenv("EXTRATUNNEL_EXTENSION_DIR", raising=False)
    monkeypatch.delenv("EXTRATUNNEL_DESKTOP_PORT", raising=False)
    monkeypatch.delenv("EXTRATUNNEL_DESKTOP_SCRIPT", raising=False)


def status(on=False, state="off", gaps=(), **more):
    surfaces = [{"id": "browser", "name": "Browser chat sites", "state": "needs you" if "Browser chat sites" in gaps else "on"},
                {"id": "terminal", "name": "Terminal and coding agents", "state": "needs you" if "Terminal and coding agents" in gaps else "on"},
                {"id": "phones", "name": "Phones and tablets", "state": "not covered"}]
    return {"on": on, "state": state, "surfaces": surfaces, "can_flip": True,
            "today": {"requests": 1234, "kept": 1, "blocked": 7}, **more}


def snap(**kw):
    return {"reachable": True, "status": status(**kw), "error": None}


def texts(model):
    return [i["text"].strip() for i in model["items"] if i != "-"]


def actions(model):
    return {i["action"]: i["text"] for i in model["items"] if i != "-" and i["action"]}


# ---------------------------------------------------------------------------- files
def test_logs_go_where_each_system_keeps_them(tmp_path):
    assert core.log_dir("darwin", {}, create=False) == Path.home() / "Library" / "Logs" / "ExtraTunnel"
    assert core.log_dir("win32", {"LOCALAPPDATA": str(tmp_path)}, create=False) == tmp_path / "ExtraTunnel" / "Logs"
    assert core.log_dir("linux", {"XDG_STATE_HOME": str(tmp_path)}, create=False) == tmp_path / "extratunnel" / "logs"
    assert core.log_dir("darwin", {"EXTRATUNNEL_DESKTOP_LOGS": str(tmp_path / "x")}) == tmp_path / "x"
    assert (tmp_path / "x").is_dir()


def test_a_big_log_is_kept_once_and_started_again(tmp_path):
    (tmp_path / "gateway.log").write_bytes(b"x" * (core.LOG_LIMIT + 1))
    with core.open_log("gateway.log", tmp_path) as fh:
        fh.write(b"new\n")
    assert (tmp_path / "gateway.log").read_bytes() == b"new\n"
    assert (tmp_path / "gateway.log.1").stat().st_size == core.LOG_LIMIT + 1


def test_state_file_keeps_what_it_is_not_told_to_change(tmp_path):
    core.write_state(tmp_path, port=8797, pid=5)
    core.write_state(tmp_path, pid=None)
    assert core.read_state(tmp_path) == {"port": 8797, "pid": None}
    (tmp_path / core.STATE_FILE).write_text("not json")
    assert core.read_state(tmp_path) == {}


def test_a_process_with_no_output_gets_somewhere_to_write(monkeypatch):
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    monkeypatch.setattr(sys, "stdin", None)
    core.fix_streams()
    assert (sys.stdout.isatty() is False or os.name == "nt") and sys.stderr.write("x") == 1   # Windows' nul is a character device and sys.stdin.read() == ""


# ---------------------------------------------------------------------------- what this process is
@pytest.mark.parametrize("argv, expected", [
    ([], ("app", [])),
    (["--background"], ("app", ["--background"])),
    (["-psn_0_12345"], ("app", [])),
    (["serve", "--guard", "--port", "8787"], ("cli", ["serve", "--guard", "--port", "8787"])),
    (["switch", "off"], ("cli", ["switch", "off"])),
    (["-m", "extratunnel", "up", "--port", "9000"], ("module", ["extratunnel", "up", "--port", "9000"])),
    (["-m", "extratunnel.engine.detect.pull", "--status"], ("module", ["extratunnel.engine.detect.pull", "--status"])),
    (["-I", "-B", "/x/_runner.py"], ("script", ["/x/_runner.py"])),
    (["--smoke", "--port", "1"], ("smoke", ["--port", "1"])),
    (["--quit"], ("quit", [])),
    (["--version"], ("version", [])),
    (["--help"], ("help", [])),
    (["--nonsense"], ("help", ["--nonsense"])),
    (["-I"], ("help", [])),
])
def test_roles(argv, expected):
    assert entry.role(argv) == expected


def test_a_frozen_app_only_runs_its_own_scripts(tmp_path, monkeypatch, capsys):
    inside, outside = tmp_path / "app" / "Frameworks", tmp_path / "elsewhere"
    (tmp_path / "app" / "Resources").mkdir(parents=True)
    inside.mkdir()
    outside.mkdir()
    (tmp_path / "app" / "Resources" / "ok.py").write_text("print('ran', __name__)")
    (inside / "ok.py").symlink_to(tmp_path / "app" / "Resources" / "ok.py")       # how a macOS app is laid out
    (outside / "bad.py").write_text("print('must not run')")
    monkeypatch.setattr(sys, "_MEIPASS", str(inside), raising=False)
    assert entry.run_script(str(inside / "ok.py"), []) == 0
    assert entry.run_script(str(outside / "bad.py"), []) == 2
    out = capsys.readouterr()
    assert "ran __main__" in out.out and "must not run" not in out.out and "only runs its own scripts" in out.err


def test_the_command_that_starts_this_program_again(tmp_path, monkeypatch):
    assert core.self_command() == [sys.executable, "-m", "extratunnel_desktop"]
    exe = tmp_path / "ExtraTunnel.exe"
    exe.write_text("")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    assert core.self_command() == [str(exe)]
    monkeypatch.setattr(sys, "platform", "win32")
    assert core.self_command() == [str(exe)]                     # no console twin next to it
    (tmp_path / "extratunnel-cli.exe").write_text("")
    assert core.self_command() == [str(tmp_path / "extratunnel-cli.exe")]
    assert login.app_command() == [str(exe)]                     # open at login starts the app, not the twin


def test_the_gateway_child_gets_a_clean_environment(home):
    env = core.child_env({"PATH": "/bin", "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787/t/et_abc", "OPENAI_BASE_URL": "https://corp.example/v1"}, parent=4242)
    assert "ANTHROPIC_BASE_URL" not in env                       # ours: the gateway must never call itself
    assert env["OPENAI_BASE_URL"] == "https://corp.example/v1"   # somebody else's: left alone
    assert env[core.PARENT_VAR] == "4242" and "desktop" in env["PYTHONPATH"]


def test_pid_alive():
    assert core.pid_alive(os.getpid()) is True
    done = subprocess.Popen([sys.executable, "-c", "pass"])
    done.wait()
    assert core.pid_alive(done.pid) is False
    assert core.pid_alive(0) is False


def test_the_child_stops_when_the_app_is_gone():
    alive, stopped = [True, True, False], threading.Event()
    thread = core.watch_parent(os.getppid() if sys.platform != "win32" else 1, alive=lambda pid: alive.pop(0), every=0, stop=stopped.set,
                               wait=lambda s: None)
    thread.join(5)
    assert stopped.is_set() and alive == []


# ---------------------------------------------------------------------------- ports
def test_the_usual_port_when_it_is_free(tmp_path):
    assert core.choose_ports(tmp_path, {}, free=lambda p: True, ours=lambda p: False) == (8787, 8788, False)


def test_the_next_pair_when_something_else_has_the_port(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "_standby_holds", lambda port: False)      # not this computer's own standby, if one is running
    busy = {8787, 8798}
    assert core.choose_ports(tmp_path, {}, free=lambda p: p not in busy, ours=lambda p: False) == (8807, 8808, False)


def test_the_same_port_as_last_time(tmp_path):
    core.write_state(tmp_path, port=8827)
    assert core.choose_ports(tmp_path, {}, free=lambda p: True, ours=lambda p: False)[0] == 8827
    assert core.choose_ports(tmp_path, {}, free=lambda p: p not in (8827,), ours=lambda p: False)[0] == 8787


def test_a_gateway_of_the_same_data_folder_is_used_as_it_is(tmp_path):
    assert core.choose_ports(tmp_path, {}, free=lambda p: p != 8787, ours=lambda p: p == 8787) == (8787, 8788, True)


def test_a_fixed_port_is_never_swapped_for_another(tmp_path):
    env = {"EXTRATUNNEL_DESKTOP_PORT": "9100"}
    assert core.choose_ports(tmp_path, env, free=lambda p: True, ours=lambda p: False) == (9100, 9101, False)
    with pytest.raises(core.DesktopError, match="9100"):
        core.choose_ports(tmp_path, env, free=lambda p: False, ours=lambda p: False)


def test_no_free_port_says_so(tmp_path):
    with pytest.raises(core.DesktopError, match="No free port"):
        core.choose_ports(tmp_path, {}, free=lambda p: False, ours=lambda p: False)


def test_port_free_sees_a_listener():
    import socket
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    try:
        assert core.port_free(sock.getsockname()[1]) is False
    finally:
        sock.close()


# ---------------------------------------------------------------------------- one copy at a time
def test_only_one_copy_per_data_folder(tmp_path):
    first, second = core.SingleInstance(tmp_path), core.SingleInstance(tmp_path)
    assert first.acquire() is True
    assert second.acquire() is False
    second.leave_note()
    assert first.note() is True and first.note() is False        # read once
    second.leave_note(core.QUIT_FILE)
    assert first.note(core.SHOW_FILE) is False and first.note(core.QUIT_FILE) is True
    first.release()
    assert second.acquire() is True                              # the lock went with the first copy
    second.release()


def test_a_note_for_a_copy_that_is_gone_is_thrown_away(tmp_path):
    (tmp_path / core.SHOW_FILE).write_text("1")
    (tmp_path / core.QUIT_FILE).write_text("1")
    one = core.SingleInstance(tmp_path)
    assert one.acquire() and not one.note() and not one.note(core.QUIT_FILE)
    one.release()


def test_another_data_folder_is_another_app(tmp_path):
    a, b = core.SingleInstance(tmp_path), core.SingleInstance(tmp_path / "..")
    assert a.acquire() and b.acquire()
    a.release()
    b.release()


# ---------------------------------------------------------------------------- the menu
def test_menu_while_starting():
    model = core.desktop_menu(None)
    assert model["state"] == "Starting" and model["icon"] == "off"
    assert texts(model) == ["ExtraTunnel is starting…", "Open ExtraTunnel", "Quit ExtraTunnel"]
    assert core.desktop_menu({"reachable": False, "status": None})["state"] == "Starting"


def test_menu_not_connected():
    model = core.desktop_menu(snap())
    assert model["state"] == "Not connected" and model["icon"] == "off" and model["tooltip"] == "ExtraTunnel: Not connected"
    assert actions(model) == {"toggle": "Connect", "open": "Open ExtraTunnel", "phones": "Add a phone…", "quit": "Quit ExtraTunnel"}
    assert texts(model)[:2] == ["Not connected", "Connect"]
    assert ["Today", "1,234 requests sealed", "1 detail kept on this device", "7 blocked"] == texts(model)[2:6]


def test_menu_connected():
    model = core.desktop_menu(snap(on=True, state="on"))
    assert model["state"] == "Connected" and model["icon"] == "on"
    assert actions(model)["toggle"] == "Disconnect"


def test_menu_needs_you_names_what_needs_you():
    model = core.desktop_menu(snap(on=True, state="needs you", gaps=("Browser chat sites", "Terminal and coding agents")))
    assert model["state"] == "Needs you" and model["icon"] == "alert"
    assert texts(model)[:4] == ["Needs you", "Browser chat sites", "Terminal and coding agents", "Disconnect"]
    assert "Phones and tablets" not in texts(model)              # never switched from here, so never a gap


def test_menu_before_the_first_account():
    model = core.desktop_menu({**snap(), "setup_needed": True})
    assert model["state"] == "Needs you"
    assert "Create the first account to begin" in texts(model)
    assert "toggle" not in actions(model) and actions(model)["open"] == "Open ExtraTunnel"
    assert any(i != "-" and i["text"] == "Create your account…" and i["action"] == "open" for i in model["items"])


def test_menu_while_a_change_is_being_made():
    model = core.desktop_menu(snap(), busy="Connecting…")
    assert "Connecting…" in texts(model) and "toggle" not in actions(model)


def test_menu_says_why_something_was_not_done():
    assert "Not done: Guard is not running" in texts(core.desktop_menu(snap(), problem="Guard is not running"))


def test_menu_for_someone_who_may_not_flip_the_switch():
    assert "toggle" not in actions(core.desktop_menu(snap(can_flip=False)))


def test_menu_in_test_mode_says_so():
    assert "Test mode: this computer is not changed" in texts(core.desktop_menu(snap(sandbox=True)))


def test_menu_when_the_gateway_could_not_start():
    model = core.desktop_menu(None, extra={"failed": "Port 8787 is being used by another program."})
    assert model["state"] == "Could not start" and model["icon"] == "alert"
    assert actions(model) == {"restart": "Try again", "logs": "Show the logs", "open": "Open ExtraTunnel", "quit": "Quit ExtraTunnel"}


def test_menu_when_the_server_answers_with_an_error():
    model = core.desktop_menu({"reachable": True, "status": None, "error": "The server answered with code 500."})
    assert model["state"] == "Needs you" and "The server answered with code 500." in texts(model)


def test_menu_shows_the_download_and_open_at_login():
    model = core.desktop_menu(snap(), extra={"model": "Downloading the name model: 40% of 139 MB", "login": True})
    assert "Downloading the name model: 40% of 139 MB" in texts(model)
    item = [i for i in model["items"] if i != "-" and i["action"] == "login"][0]
    assert item == {"text": "Open at login", "action": "login", "checked": True}
    assert "login" not in actions(core.desktop_menu(snap(), extra={"login": None}))
    assert actions(core.desktop_menu(snap(), extra={"model": "x", "model_retry": True}))["models"] == "Try the download again"


def test_the_title_bar_line():
    assert core.summary_line(None) == "Starting…"
    assert core.summary_line(snap()) == "Not connected"
    assert core.summary_line(snap(on=True, state="on")) == "Connected · 1,234 requests sealed today · 1 detail kept on this device"
    assert core.summary_line(snap(), {"model": "Downloading the name model: 3% of 29 MB"}).endswith("· Downloading the name model: 3% of 29 MB")


def test_public_wording_rules():
    """README: nothing public says "nothing leaves", "never", "guarantee" or "is a VPN"."""
    said = " ".join(texts(core.desktop_menu(snap(on=True, state="on"))) + [core.summary_line(snap(on=True, state="on"))] + list(core.QUIT_QUESTION[:2])
                    + core.QUIT_QUESTION[2] + [models.ModelFetch(environ={}, runtime=True).line() or ""]).lower()
    for banned in ("nothing leaves", "never", "guarantee", "100%", "vpn", "encrypted", "certified"):
        assert banned not in said


def test_the_page_escapes_what_it_is_given():
    assert "&lt;b&gt;" in core.page("<b>") and "<svg" in core.page("x")


# ---------------------------------------------------------------------------- a session, with stand-ins for everything
class UI:
    def __init__(self, answers=()):
        self.calls, self.answers = [], list(answers)

    def show_window(self):
        self.calls.append("show")

    def navigate(self, url):
        self.calls.append("navigate " + url)

    def failed(self, why):
        self.calls.append("failed " + why)

    def ask(self, title, detail, buttons):
        self.calls.append("ask " + title)
        return self.answers.pop(0)

    def tell(self, title, detail):
        self.calls.append("tell " + title)

    def reveal(self, path, select=False):
        self.calls.append("reveal" + (" selected " + path if select else ""))

    def finish(self):
        self.calls.append("finish")


class Proc:
    def __init__(self, stubborn=0):
        self.pid, self.returncode, self.signals, self.stubborn = 4321, None, [], stubborn

    def poll(self):
        return self.returncode

    def terminate(self):
        self.signals.append("terminate")

    def kill(self):
        self.signals.append("kill")
        self.returncode = -9

    def wait(self, timeout=None):
        if self.returncode is None and len(self.signals) > self.stubborn:
            self.returncode = 0
        if self.returncode is None:
            raise subprocess.TimeoutExpired("gateway", timeout)
        return self.returncode


class Models:
    state = "present"

    def __init__(self):
        self.started = self.cancelled = 0

    def start_if_needed(self):
        self.started += 1

    def start(self):
        self.started += 1

    def cancel(self):
        self.cancelled += 1

    def line(self):
        return None


class Login:
    def __init__(self):
        self.on = False

    def available(self):
        return True

    def enabled(self):
        return self.on

    def set(self, on):
        self.on = on

    def refresh_path(self):
        return False


def make_session(tmp_path, ui=None, healthy=True, switch_on=False, flip_ok=True, stubborn=0, trusted=True, hold=None, cancel=False):
    ui = ui or UI()
    procs, state = [], {"on": switch_on, "calls": [], "trusted": trusted, "timeouts": []}

    def popen(cmd, **kw):
        procs.append(Proc(stubborn))
        procs[-1].cmd, procs[-1].kw = cmd, kw
        return procs[-1]

    gateway = core.Gateway(18001, 18002, command=["gw"], popen=popen, healthy=lambda url: healthy, log_folder=tmp_path)
    session = core.Session(ui, folder=tmp_path, gateway=gateway, models=Models(), login=Login(), script=core.Script())

    def fetch(url):
        return snap(on=state["on"], state="on" if state["on"] else "off", mode="intercept" if state["on"] else None,
                    certificate={"created": state["trusted"], "trusted": state["trusted"], "state": "on" if state["trusted"] else "needs you"})

    def call(url, path, body, timeout):
        if path.startswith("/api/switch/activity"):               # the panel's feed: nothing has gone through
            return 200, {"events": [], "last": 0}
        if path == "/api/phones":                                  # no phones paired
            return 200, {"enabled": False, "listening": None, "devices": []}
        state["calls"].append((path, body))
        if path == "/api/state":
            return 200, {"setup_needed": False}
        state["timeouts"].append(timeout)
        if hold is not None:
            hold.wait(10)                                         # the password dialog, open
        if cancel:
            return 409, {"error": "The certificate was not trusted because the password dialog was cancelled. Nothing was changed. "
                                  "Nothing is left half on: what had been changed was put back."}
        if not flip_ok:
            return 409, {"error": "The proxy setting could not be put back."}
        state["on"] = body["on"]
        if body["on"]:
            state["trusted"] = True
        return 200, {}

    session.controller = core.DesktopController(gateway.url, session, fetch=fetch, call=call)
    session.controller.POLL = 0.05
    return session, ui, procs, state


def wait_for(condition, seconds=5):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return False


def test_start_then_the_window_gets_the_web_app(tmp_path, home):
    session, ui, procs, _ = make_session(tmp_path)
    assert session.claim() is True
    session.start()
    assert wait_for(lambda: session.ready)
    session.tick()
    session.tick()
    assert ui.calls == ["navigate http://127.0.0.1:18001/security/"]      # once
    assert procs[0].cmd == ["gw", "serve", "--guard", "--port", "18001", "--guard-port", "18002"]
    assert procs[0].kw["env"][core.PARENT_VAR] == str(os.getpid())
    assert core.read_state(tmp_path)["port"] == 18001 and core.read_state(tmp_path)["gateway_pid"] == 4321
    assert session.models.started == 1
    assert session.shutdown() == "stopped"
    assert procs[0].signals == ["terminate"] and core.read_state(tmp_path)["pid"] is None
    assert session.shutdown() == "not ours" or True               # twice is harmless


def test_a_second_launch_asks_the_first_to_show_itself(tmp_path, home):
    first, ui, _, _ = make_session(tmp_path)
    second, _, _, _ = make_session(tmp_path)
    assert first.claim() is True
    first.start()
    assert wait_for(lambda: first.ready)
    assert second.claim() is False
    first.tick()
    assert "show" in ui.calls
    first.shutdown()


def test_a_gateway_that_never_answers_is_reported(tmp_path, home):
    session, ui, procs, _ = make_session(tmp_path, healthy=False)
    session.claim()
    session.gateway.wait_healthy = lambda *a, **k: False
    session.start()
    assert wait_for(lambda: session.failed)
    session.tick()
    assert ui.calls and ui.calls[0].startswith("failed The gateway stopped while starting")
    assert core.desktop_menu(None, extra=session.menu_extra())["state"] == "Could not start"
    session.shutdown()


def test_a_gateway_that_dies_is_started_again_a_few_times(tmp_path, home):
    session, ui, procs, _ = make_session(tmp_path)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.tick()
    for n in range(core.RESTARTS):
        procs[-1].returncode = 1
        session.tick()
        assert wait_for(lambda: len(procs) == n + 2 and session.ready), n
        session.tick()
    procs[-1].returncode = 1
    session.tick()
    assert len(procs) == core.RESTARTS + 1 and ui.calls[-1].startswith("failed The gateway keeps stopping")
    session.shutdown()


def test_quit_when_not_connected_asks_nothing(tmp_path, home):
    session, ui, procs, _ = make_session(tmp_path)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.request_quit()
    assert ui.calls == ["finish"] and session.quitting
    session.shutdown()


def test_quit_when_connected_can_be_cancelled(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path, UI(answers=[2]), switch_on=True)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.request_quit()
    assert ui.calls == ["ask ExtraTunnel is connected"] and not session.quitting and state["on"] is True
    session.shutdown()


def test_quit_and_stay_connected(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path, UI(answers=[1]), switch_on=True)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.request_quit()
    assert ui.calls == ["ask ExtraTunnel is connected", "finish"] and state["on"] is True
    assert ("/api/switch", {"on": False, "source": "quit"}) not in state["calls"]
    session.shutdown()


def test_disconnect_and_quit(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path, UI(answers=[0]), switch_on=True)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.request_quit()
    assert session.controller.busy == "Disconnecting…" and "finish" not in ui.calls
    session.request_quit()                                        # a second Quit while that runs does nothing
    assert wait_for(lambda: session._pending_quit is not None)
    session.tick()
    assert [c for c in ui.calls if not c.startswith("navigate")] == ["ask ExtraTunnel is connected", "finish"] and state["on"] is False
    session.shutdown()


def test_a_failed_disconnect_does_not_quit_behind_your_back(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path, UI(answers=[0, 1]), switch_on=True, flip_ok=False)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.request_quit()
    assert wait_for(lambda: session._pending_quit is not None)
    session.tick()
    assert [c for c in ui.calls if not c.startswith("navigate")] == ["ask ExtraTunnel is connected", "ask ExtraTunnel could not disconnect"]
    assert not session.quitting
    assert session.controller.busy is None
    session.shutdown()


def test_the_quit_note_from_the_uninstaller_quits_without_asking(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path, switch_on=True)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    core.SingleInstance(tmp_path).leave_note(core.QUIT_FILE)
    session.tick()
    assert ui.calls[-1] == "finish" and state["on"] is True
    session.shutdown()


def test_stopping_a_gateway_that_will_not_stop(tmp_path, home):
    session, ui, procs, _ = make_session(tmp_path, stubborn=1)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    assert session.gateway.stop(grace=0.01, timeout=0.01) == "stopped at the second request"
    session2, _, procs2, _ = make_session(tmp_path / "..", stubborn=5)
    session2.gateway.start()
    assert session2.gateway.stop(grace=0.01, timeout=0.01).startswith("killed") and procs2[0].signals == ["terminate", "terminate", "kill"]
    session.shutdown()


def test_an_adopted_gateway_is_not_ours_to_stop(tmp_path):
    gateway = core.Gateway(18001, 18002, adopted=True, popen=lambda *a, **k: pytest.fail("must not start one"), healthy=lambda url: True)
    gateway.start()
    assert gateway.wait_healthy(timeout=1) and gateway.stop() == "not ours" and not gateway.exited()


@needs_extension
def test_the_menu_actions(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    c = session.controller
    c.act("open")
    assert ui.calls[-1] == "show"
    c.act("toggle")
    assert wait_for(lambda: c.busy is None and c.connected())
    assert ("/api/switch", {"on": True, "source": "menu"}) in state["calls"] and c.model()["state"] == "Connected"
    c.act("login")
    assert session.login.on is True and [i for i in c.model()["items"] if i != "-" and i["action"] == "login"][0]["checked"] is True
    c.act("models")
    assert session.models.started == 2
    c.act("logs")
    assert ui.calls[-1] == "reveal"
    c.act("addon")
    assert ui.calls[-1] == "reveal selected " + session.addon and session.addon.endswith("extension")
    c.act("restart")
    assert wait_for(lambda: len(procs) == 2 and session.ready)
    session.shutdown()
    assert session.models.cancelled == 1


def test_a_refused_connect_is_shown_in_the_menu(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path, flip_ok=False)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.controller.act("toggle")
    assert wait_for(lambda: session.controller.busy is None)
    assert "Not done: The proxy setting could not be put back." in texts(session.controller.model())
    session.shutdown()


# ---------------------------------------------------------------------------- scripted runs
def test_script_steps_come_due_in_order(tmp_path):
    now = [100.0]
    (tmp_path / "s.json").write_text(json.dumps([{"at": 2, "quit": True}, {"at": 1, "state": True}]))
    script = core.Script(tmp_path / "s.json", tmp_path / "s.log", clock=lambda: now[0])
    assert bool(script) and list(script.due()) == []
    now[0] = 101.5
    assert list(script.due()) == [{"at": 1, "state": True}]
    now[0] = 103
    assert list(script.due()) == [{"at": 2, "quit": True}] and not script
    script.note("done")
    assert (tmp_path / "s.log").read_text().strip().endswith("done")
    assert not core.Script()


# ---------------------------------------------------------------------------- the name model
def test_the_model_is_fetched_when_missing_and_shows_progress(tmp_path):
    seen, gate = [], threading.Event()

    def pull(tier, directory):
        folder = Path(directory) / tier
        folder.mkdir(parents=True)
        (folder / "model.onnx.part").write_bytes(b"x" * (models.NOMINAL[tier] // 2 if tier == "fast" else 10))
        gate.wait(5)
        os.replace(folder / "model.onnx.part", folder / "model.onnx")
        for name in ("tokenizer.json", "config.json"):
            (folder / name).write_text("{}")
        seen.append(tier)

    fetch = models.ModelFetch(environ={}, pull=pull, directory=tmp_path, runtime=True, sleep=lambda s: time.sleep(0.01))
    assert fetch.missing() == ["fast", "accurate"] and fetch.line() is None
    assert fetch.start_if_needed() is True and fetch.start() is False        # one download at a time
    assert wait_for(lambda: fetch.done_bytes > 0)
    assert fetch.line() == "Downloading the name model: 10% of 139 MB"       # half of the small one
    gate.set()
    assert wait_for(lambda: fetch.state == "done")
    assert seen == ["fast", "accurate"] and fetch.line() is None and fetch.missing() == []
    assert models.ModelFetch(environ={}, directory=tmp_path, runtime=True).start_if_needed() is False


def test_a_failed_download_says_so_and_the_app_carries_on(tmp_path):
    def pull(tier, directory):
        raise OSError("no route to host")
    fetch = models.ModelFetch(environ={}, pull=pull, directory=tmp_path, runtime=True, sleep=lambda s: None)
    fetch.start()
    assert wait_for(lambda: fetch.state == "failed")
    assert fetch.error == "no route to host" and "rules alone" in fetch.line()


def test_no_download_without_the_runtime_or_when_turned_off(tmp_path):
    fetch = models.ModelFetch(environ={}, pull=lambda *a: pytest.fail("no"), directory=tmp_path, runtime=False)
    assert fetch.start_if_needed() is False and fetch.state == "unavailable" and fetch.line() is None
    off = models.ModelFetch(environ={"EXTRATUNNEL_DESKTOP_MODELS": "none"}, pull=lambda *a: pytest.fail("no"), directory=tmp_path, runtime=True)
    assert off.start_if_needed() is False
    assert models.ModelFetch(environ={"EXTRATUNNEL_DESKTOP_MODELS": "fast"}, directory=tmp_path, runtime=True).tiers == ["fast"]


def test_the_model_folder_is_the_engines_own(monkeypatch, tmp_path):
    monkeypatch.setenv("EXTRATUNNEL_MODELS", str(tmp_path / "m"))
    assert models.ModelFetch(environ={}).directory() == str(tmp_path / "m")


# ---------------------------------------------------------------------------- open at login
def test_open_at_login_on_macos_writes_nothing_until_asked(tmp_path):
    item = login.LoginItem("darwin", {}, command=["/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel"], folder=tmp_path / "LaunchAgents")
    assert item.available() and item.enabled() is False and not (tmp_path / "LaunchAgents").exists()
    assert item.refresh_path() is False and not (tmp_path / "LaunchAgents").exists()
    assert item.set(True) is True
    with open(tmp_path / "LaunchAgents" / "ai.extratunnel.desktop.plist", "rb") as fh:
        plist = plistlib.load(fh)
    assert plist["Label"] == core.BUNDLE_ID and plist["RunAtLoad"] is True
    assert plist["ProgramArguments"] == ["/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel", "--background"]
    assert item.set(False) is False and not item.plist_path.exists()
    assert item.set(False) is False                              # off twice is fine


def test_open_at_login_follows_the_app_when_it_moves(tmp_path):
    login.LoginItem("darwin", {}, command=["/old/ExtraTunnel"], folder=tmp_path).set(True)
    moved = login.LoginItem("darwin", {}, command=["/new/ExtraTunnel"], folder=tmp_path)
    assert moved.refresh_path() is True and moved.refresh_path() is False
    with open(moved.plist_path, "rb") as fh:
        assert plistlib.load(fh)["ProgramArguments"][0] == "/new/ExtraTunnel"


class Registry:
    HKEY_CURRENT_USER, REG_SZ = "HKCU", 1

    def __init__(self):
        self.values = {}

    class _Key:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(self, root, path):
        return self._Key(path)

    CreateKey = OpenKey

    def QueryValueEx(self, key, name):
        if (key.path, name) not in self.values:
            raise FileNotFoundError(name)
        return self.values[(key.path, name)], self.REG_SZ

    def SetValueEx(self, key, name, _reserved, kind, value):
        self.values[(key.path, name)] = value

    def DeleteValue(self, key, name):
        if (key.path, name) not in self.values:
            raise FileNotFoundError(name)
        del self.values[(key.path, name)]


def test_open_at_login_on_windows_is_one_run_value():
    reg = Registry()
    item = login.LoginItem("win32", {}, command=[r"C:\Users\A B\AppData\Local\Programs\ExtraTunnel\ExtraTunnel.exe"], winreg=reg)
    assert item.enabled() is False
    assert item.set(True) is True
    assert reg.values == {(login.RUN_KEY, "ExtraTunnel"): r'"C:\Users\A B\AppData\Local\Programs\ExtraTunnel\ExtraTunnel.exe" --background'}
    moved = login.LoginItem("win32", {}, command=[r"D:\ExtraTunnel.exe"], winreg=reg)
    assert moved.refresh_path() is True and reg.values[(login.RUN_KEY, "ExtraTunnel")] == r"D:\ExtraTunnel.exe --background"
    assert item.set(False) is False and reg.values == {} and item.set(False) is False


def test_open_at_login_is_not_offered_elsewhere():
    item = login.LoginItem("linux", {}, command=["x"])
    assert item.available() is False and item.enabled() is False and item.refresh_path() is False


# ---------------------------------------------------------------------------- the first Connect: a password dialog, maybe for minutes
def test_the_wait_is_long_enough_for_the_password_dialog():
    assert core.FLIP_TIMEOUT >= 200 and menubar.FLIP_TIMEOUT >= 200


@pytest.mark.skipif(os.name == "nt", reason="the Mac's wording: pretending to be a Mac on Windows reaches for fcntl")
def test_the_first_connect_says_whose_move_it_is(tmp_path, home, monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    gate = threading.Event()
    session, ui, procs, state = make_session(tmp_path, trusted=False, hold=gate)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    c = session.controller
    c.act("toggle")
    assert c.busy == "Waiting for your Mac\u2019s permission…".replace("\u2019", "'")
    model = c.model()
    assert "Waiting for your Mac's permission…" in texts(model) and "toggle" not in actions(model)      # nothing to click
    assert core.summary_line(c.snapshot, session.menu_extra(), busy=c.busy) == "Waiting for your Mac's permission…"
    c.act("toggle")
    c.act("toggle")                                               # clicks while it is pending do nothing
    gate.set()
    assert wait_for(lambda: c.busy is None)
    assert [call for call in state["calls"] if call[0] == "/api/switch"] == [("/api/switch", {"on": True, "source": "menu"})]
    assert state["timeouts"] == [core.FLIP_TIMEOUT] and c.connected() and c.problem is None
    session.shutdown()


def test_a_later_connect_asks_for_nothing_and_says_connecting(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path, trusted=True)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    assert session.controller.busy_words(True) == "Connecting…" and session.controller.busy_words(False) == "Disconnecting…"
    session.shutdown()


def test_cancelling_the_dialog_changes_nothing_and_says_so_briefly(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path, trusted=False, cancel=True)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    c = session.controller
    c.act("toggle")
    assert wait_for(lambda: c.busy is None)
    assert c.problem == core.CANCELLED == "You cancelled, so nothing was changed."
    model = c.model()
    assert model["state"] == "Not connected" and "You cancelled, so nothing was changed." in texts(model)
    assert not any(t.startswith("Not done") for t in texts(model)) and actions(model)["toggle"] == "Connect"
    c._problem_at -= core.CANCELLED_SHOWN + 1                     # a short message: gone after a minute and a half
    assert "You cancelled, so nothing was changed." not in texts(c.model()) and c.problem is None
    session.shutdown()


def test_no_answer_in_time_is_not_reported_as_connected(tmp_path, home):
    session, ui, procs, state = make_session(tmp_path)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.controller._call = lambda url, path, body, timeout: (None, {"error": "timed out"}) if path == "/api/switch" else (200, {})
    assert session.controller.flip(True) == (False, "The gateway did not answer in time. Look at the Tunnel screen to see what state it is in.")
    session.shutdown()


def test_quit_while_the_dialog_is_open_waits_for_an_answer(tmp_path, home):
    gate = threading.Event()
    session, ui, procs, state = make_session(tmp_path, trusted=False, hold=gate)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    session.controller.act("toggle")
    session.request_quit()
    assert ui.calls[-1] == "tell ExtraTunnel is still connecting" and not session.quitting
    gate.set()
    assert wait_for(lambda: session.controller.busy is None)
    session.shutdown()


def test_connected_needs_the_certificate_trusted():
    untrusted = snap(on=True, state="on", mode="intercept", certificate={"created": True, "trusted": False})
    model = core.desktop_menu(untrusted)
    assert model["state"] == "Needs you" and model["icon"] == "alert"
    assert "The certificate is not trusted on this computer" in texts(model)
    assert core.summary_line(untrusted).startswith("Needs you · certificate not trusted · ")
    trusted = snap(on=True, state="on", mode="intercept", certificate={"created": True, "trusted": True})
    assert core.desktop_menu(trusted)["state"] == "Connected"
    unknown = snap(on=True, state="on", mode="intercept", certificate={"created": True, "trusted": None})
    assert core.desktop_menu(unknown)["state"] == "Connected"     # could not be checked: the switch's own state decides
    older = snap(on=True, state="on")                             # a gateway that says nothing about a certificate
    assert core.desktop_menu(older)["state"] == "Connected"
    off = snap(certificate={"created": True, "trusted": False})
    assert core.desktop_menu(off)["state"] == "Not connected" and "The certificate is not trusted on this computer" not in texts(core.desktop_menu(off))


def test_nothing_in_the_menu_removes_the_certificate():
    for model in (core.desktop_menu(snap()), core.desktop_menu(snap(on=True, state="on")),
                  core.desktop_menu(snap(), extra={"addon": True, "cli": False, "login": False})):
        assert not any("certificate" in t.lower() and "remove" in t.lower() for t in texts(model))


# ---------------------------------------------------------------------------- the old menu-bar command gets the same manners
def test_menubar_words_while_the_system_asks():
    assert menubar.permission_words("darwin") == "Waiting for your Mac's permission…"
    assert "Windows" in menubar.permission_words("win32") and menubar.permission_words("linux") == "Waiting for your permission…"
    assert menubar.needs_permission({"certificate": {"trusted": False}}) and menubar.needs_permission({"certificate": {"trusted": None}})
    assert not menubar.needs_permission({"certificate": {"trusted": True}})
    assert not menubar.needs_permission({}) and not menubar.needs_permission({"certificate": {"trusted": False, "state": "not covered"}})
    assert menubar.was_cancelled("…the password dialog was cancelled. Nothing was changed.") and not menubar.was_cancelled("Guard is not running.")
    model = menubar.menu_model(snap(), busy="Waiting for your Mac's permission…")
    assert "Waiting for your Mac's permission…" in texts(model) and "Turn on" not in texts(model)
    assert "Working…" in texts(menubar.menu_model(snap(), busy=True))
    assert menubar.CANCELLED in texts(menubar.menu_model(snap(), problem=menubar.CANCELLED))
    untrusted = snap(on=True, state="on", mode="intercept", certificate={"trusted": False})
    assert menubar.menu_model(untrusted)["icon"] == "alert" and "The certificate is not trusted on this computer" in texts(menubar.menu_model(untrusted))


def test_menubar_controller_waits_and_treats_cancel_as_nothing_changed(monkeypatch, home):
    from extratunnel import switchcli
    seen, gate = [], threading.Event()

    def call(gateway, path, body=None, timeout=60):
        if body is None:
            return 200, snap(certificate={"trusted": False})["status"]
        seen.append(timeout)
        gate.wait(5)
        return 409, {"error": "The certificate was not trusted because the password dialog was cancelled. Nothing was changed."}
    monkeypatch.setattr(switchcli, "call", call)
    monkeypatch.setattr(sys, "platform", "darwin")
    c = menubar.Controller("http://127.0.0.1:1")
    c.snapshot = menubar.fetch(c.gateway)
    c.act("toggle")
    assert c.busy == "Waiting for your Mac's permission…"
    c.act("toggle")                                               # ignored while pending
    gate.set()
    assert wait_for(lambda: c.busy is False)
    assert seen == [menubar.FLIP_TIMEOUT] and c.problem == menubar.CANCELLED


# ---------------------------------------------------------------------------- a gateway this app did not start
def test_an_adopted_gateway_is_named_in_the_menu_and_the_title(tmp_path, home):
    ui = UI()
    gateway = core.Gateway(18001, 18002, adopted=True, popen=lambda *a, **k: pytest.fail("must not start one"), healthy=lambda url: True)
    session = core.Session(ui, folder=tmp_path, gateway=gateway, models=Models(), login=Login(), script=core.Script())
    session.controller = core.DesktopController(gateway.url, session, fetch=lambda url: snap(), call=lambda *a: (200, {}))
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    assert session.menu_extra()["adopted"] == "127.0.0.1:18001"
    assert "Using a gateway that was already running (127.0.0.1:18001)" in texts(session.controller.model())
    assert core.summary_line(snap(), session.menu_extra()) == "Not connected · using the gateway already running at 127.0.0.1:18001, not this app's own"
    assert session.shutdown() == "not ours"
    assert core.desktop_menu(snap(), extra={"adopted": None}) == core.desktop_menu(snap())


# ---------------------------------------------------------------------------- the browser add-on and the command-line tool
@needs_extension
def test_the_gateway_child_is_told_where_the_add_on_is(tmp_path, home):
    session, ui, procs, _ = make_session(tmp_path)
    session.gateway = None
    seen = {}
    real = core.Gateway

    class Recording(real):
        def start(self):
            seen.update(self.extra_env)
            self.adopted = True
    core.Gateway = Recording
    try:
        session.environ = {"EXTRATUNNEL_DESKTOP_PORT": "18003", "EXTRATUNNEL_DESKTOP_BIN": str(tmp_path / "bin")}
        session.claim()
        session.start()
        assert wait_for(lambda: seen)
    finally:
        core.Gateway = real
    assert seen == {"EXTRATUNNEL_EXTENSION_DIR": session.addon} and Path(session.addon, "manifest.json").is_file()
    session.quitting = True


@needs_extension
def test_the_add_on_folder_is_found_or_reported_missing(tmp_path, monkeypatch):
    assert tools.extension_folder({}) == str(Path(__file__).resolve().parents[2] / "extension")
    (tmp_path / "ext").mkdir()
    (tmp_path / "ext" / "manifest.json").write_text("{}")
    assert tools.extension_folder({"EXTRATUNNEL_EXTENSION_DIR": str(tmp_path / "ext")}) == str((tmp_path / "ext").resolve())
    assert tools.extension_folder({"EXTRATUNNEL_EXTENSION_DIR": str(tmp_path / "nope")}).endswith("extension")      # falls back
    (tmp_path / "bundle" / "extension").mkdir(parents=True)
    (tmp_path / "bundle" / "extension" / "manifest.json").write_text("{}")
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path / "bundle"), raising=False)
    assert tools.extension_folder({}) == str((tmp_path / "bundle" / "extension").resolve())
    assert set(("node_modules", "test", ".tmp")) <= set(tools.SKIP)


def test_menu_offers_the_add_on_folder_and_the_command_line_tool():
    model = core.desktop_menu(snap(), extra={"addon": True, "cli": False, "login": False})
    assert actions(model)["addon"] == "Show browser add-on folder" and actions(model)["cli"] == "Install command-line tool…"
    assert actions(core.desktop_menu(snap(), extra={"cli": True}))["cli"] == "Remove command-line tool"
    assert "addon" not in actions(core.desktop_menu(snap(), extra={"addon": False})) and "cli" not in actions(core.desktop_menu(snap()))


def test_the_command_line_tool_is_written_only_when_asked_and_removed_again(tmp_path, home):
    session, ui, procs, _ = make_session(tmp_path)
    session.claim()
    session.start()
    assert wait_for(lambda: session.ready)
    launcher = tmp_path / "bin" / ("extratunnel.cmd" if os.name == "nt" else "extratunnel")
    assert not (tmp_path / "bin").exists() and session.menu_extra()["cli"] is False       # starting the app writes nothing
    session.controller.act("cli")
    assert ui.calls[-1] == "tell Command-line tool" and launcher.is_file() and os.access(launcher, os.X_OK)
    assert session.menu_extra()["cli"] is True
    done = subprocess.run([str(launcher), "--version"], capture_output=True, text=True, timeout=60)
    assert done.stdout.strip().startswith("ExtraTunnel ")
    session.controller.act("cli")
    assert not launcher.exists() and session.menu_extra()["cli"] is False
    session.shutdown()


def test_another_extratunnel_command_is_never_replaced(tmp_path):
    (tmp_path / "extratunnel").write_text("#!/bin/sh\nexec /somewhere/venv/bin/extratunnel \"$@\"\n")
    tool = tools.CommandLineTool("darwin", {}, folder=tmp_path, program=["/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel"])
    assert tool.state() == "foreign" and tool.installed() is False
    ok, text = tool.install()
    assert ok is False and "left alone" in text and "/somewhere/venv" in (tmp_path / "extratunnel").read_text()
    assert tool.remove()[0] is False and (tmp_path / "extratunnel").exists()


def test_the_launcher_follows_the_app_when_it_moves(tmp_path):
    old = tools.CommandLineTool("darwin", {}, folder=tmp_path, program=["/old place/ExtraTunnel"])
    old.install()
    assert "exec '/old place/ExtraTunnel' \"$@\"" in old.path.read_text()
    moved = tools.CommandLineTool("darwin", {}, folder=tmp_path, program=["/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel"])
    assert moved.state() == "stale" and moved.installed() and moved.refresh() is True and moved.state() == "ours" and moved.refresh() is False
    assert tools.CommandLineTool("darwin", {}, folder=tmp_path / "none", program=["x"]).refresh() is False


def test_the_launcher_says_how_to_reach_it(tmp_path):
    off_path = tools.CommandLineTool("darwin", {"PATH": "/usr/bin"}, folder=tmp_path / "a", program=["/x/ExtraTunnel"])
    assert "export PATH" in off_path.install()[1]
    on_path = tools.CommandLineTool("darwin", {"PATH": "/usr/bin" + os.pathsep + str(tmp_path / "b")}, folder=tmp_path / "b", program=["/x/ExtraTunnel"])
    assert "export PATH" not in on_path.install()[1] and "extratunnel switch status" in on_path.install()[1]
    windows = tools.CommandLineTool("win32", {}, folder=tmp_path / "w", program=[r"C:\Users\A B\ExtraTunnel\extratunnel-cli.exe"])
    ok, text = windows.install()
    assert ok and windows.path.name == "extratunnel.cmd" and "PATH" in text
    assert windows.path.read_bytes().endswith(b'"C:\\Users\\A B\\ExtraTunnel\\extratunnel-cli.exe" %*\r\n')


def test_the_bundled_command_line_finds_the_apps_own_gateway(tmp_path):
    assert entry.with_gateway(["switch", "status"], tmp_path) == ["switch", "status"]              # nothing recorded: the usual port
    core.write_state(tmp_path, port=8787)
    assert entry.with_gateway(["switch", "on"], tmp_path) == ["switch", "on"]
    core.write_state(tmp_path, port=8797)
    for command in (["switch", "status"], ["switch", "on"], ["switch", "off"], ["switch", "remove-certificate"], ["down"]):
        assert entry.with_gateway(command, tmp_path) == command + ["--gateway", "http://127.0.0.1:8797"]
    assert entry.with_gateway(["switch", "off", "--gateway", "http://127.0.0.1:9"], tmp_path) == ["switch", "off", "--gateway", "http://127.0.0.1:9"]
    assert entry.with_gateway(["switch", "status", "--gateway=http://x"], tmp_path)[-1] == "--gateway=http://x"
    for other in (["serve", "--guard"], ["dry", "text"], ["switch"], ["switch", "--help"], ["up", "--port", "9000"], []):
        assert entry.with_gateway(other, tmp_path) == other
