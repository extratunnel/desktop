# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The Windows shell, tested without Windows: the tray's behaviour and the app's flow against stand-ins for
the Win32 calls, the registry and pywebview. The one test at the end that makes real calls runs only on Windows."""
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "desktop"))

from extratunnel_desktop import core, win  # noqa: E402


@pytest.fixture(autouse=True)
def quiet_places(tmp_path, monkeypatch):
    monkeypatch.setenv("EXTRATUNNEL_DESKTOP_LOGS", str(tmp_path / "logs"))


class Api:
    """Records what the tray asks Windows to do."""

    def __init__(self, choose=0, box=win.IDCANCEL):
        self.calls, self.choose, self.box, self.handler, self.loops = [], choose, box, None, 0

    def create_window(self, handler):
        self.handler = handler
        self.calls.append(("window",))
        return 77

    def taskbar_created(self):
        return 0xC123

    def make_icon(self, png, size):
        assert png[:8] == b"\x89PNG\r\n\x1a\n" and size == 32
        self.calls.append(("make_icon", len(png)))
        return 1000 + len([c for c in self.calls if c[0] == "make_icon"])

    def add_icon(self, hwnd, icon, tip):
        self.calls.append(("add", hwnd, icon, tip))

    def update_icon(self, hwnd, icon, tip):
        self.calls.append(("update", hwnd, icon, tip))

    def remove_icon(self, hwnd):
        self.calls.append(("remove", hwnd))

    def popup(self, hwnd, entries):
        self.calls.append(("popup", entries))
        return self.choose(entries) if callable(self.choose) else self.choose

    def set_timer(self, hwnd, ms):
        self.calls.append(("timer", ms))

    def post(self, hwnd, message):
        self.calls.append(("post", message))
        if message == win.WM_CLOSE and self.handler:
            self.handler(win.WM_CLOSE, 0, 0)

    def destroy(self, hwnd):
        self.calls.append(("destroy", hwnd))

    def loop(self):
        self.loops += 1

    def message_box(self, text, title, flags):
        self.calls.append(("box", text, flags))
        return self.box

    def named(self, name):
        return [c for c in self.calls if c[0] == name]


MODEL = {"icon": "off", "state": "Not connected", "tooltip": "ExtraTunnel: Not connected", "items": [
    {"text": "Not connected", "action": None}, "-", {"text": "Connect", "action": "toggle"}, "-",
    {"text": "Open ExtraTunnel", "action": "open"}, {"text": "Open at login", "action": "login", "checked": True},
    "-", {"text": "Quit ExtraTunnel", "action": "quit"}]}


def test_menu_entries_carry_grey_and_ticked():
    entries, actions = win.menu_entries(MODEL)
    assert entries[0] == (1, "Not connected", win.MF_STRING | win.MF_GRAYED)
    assert entries[1] is None
    assert entries[2] == (3, "Connect", win.MF_STRING)
    assert entries[5] == (6, "Open at login", win.MF_STRING | win.MF_CHECKED)
    assert actions == {3: "toggle", 5: "open", 6: "login", 8: "quit"}


def make_tray(api, model=None):
    state = {"model": dict(model or MODEL), "acted": [], "ticks": 0}

    def tick():
        state["ticks"] += 1
    tray = win.Tray(api, lambda: state["model"], state["acted"].append, tick)
    return tray, state


def test_the_icon_appears_with_the_state_as_its_tip():
    api = Api()
    tray, _ = make_tray(api)
    tray.run()
    assert api.calls[0] == ("window",) and api.named("add") == [("add", 77, 1001, "ExtraTunnel: Not connected")]
    assert api.named("timer") == [("timer", 500)] and api.loops == 1


def test_the_icon_changes_only_when_the_state_does():
    api = Api()
    tray, state = make_tray(api)
    tray.start()
    assert tray.on_message(win.WM_TIMER, 1, 0) == 0 and state["ticks"] == 1 and api.named("update") == []
    state["model"] = {**MODEL, "icon": "on", "tooltip": "ExtraTunnel: Connected"}
    tray.on_message(win.WM_TIMER, 1, 0)
    tray.on_message(win.WM_TIMER, 1, 0)
    assert api.named("update") == [("update", 77, 1002, "ExtraTunnel: Connected")]
    state["model"] = dict(MODEL)
    tray.on_message(win.WM_TIMER, 1, 0)
    assert api.named("update")[-1] == ("update", 77, 1001, "ExtraTunnel: Not connected") and len(api.named("make_icon")) == 2   # pictures are reused


@pytest.mark.parametrize("event", [win.WM_RBUTTONUP, win.WM_CONTEXTMENU])
def test_a_right_click_opens_the_menu_and_runs_what_is_chosen(event):
    api = Api(choose=3)
    tray, state = make_tray(api)
    tray.start()
    assert tray.on_message(win.WM_TRAY, 1, event) == 0
    assert state["acted"] == ["toggle"] and len(api.named("popup")) == 1


def test_clicking_away_from_the_menu_does_nothing():
    api = Api(choose=0)
    tray, state = make_tray(api)
    tray.start()
    tray.on_message(win.WM_TRAY, 1, win.WM_RBUTTONUP)
    assert state["acted"] == []
    api.choose = 1                                               # a line of text has no action
    tray.on_message(win.WM_TRAY, 1, win.WM_RBUTTONUP)
    assert state["acted"] == []


def test_a_left_click_opens_the_window():
    api = Api()
    tray, state = make_tray(api)
    tray.start()
    tray.on_message(win.WM_TRAY, 1, win.WM_LBUTTONUP)
    assert state["acted"] == ["open"] and api.named("popup") == []


def test_the_icon_comes_back_when_explorer_restarts():
    api = Api()
    tray, _ = make_tray(api)
    tray.start()
    assert tray.on_message(0xC123, 0, 0) == 0 and len(api.named("add")) == 2


def test_other_messages_are_left_to_windows():
    api = Api()
    tray, _ = make_tray(api)
    tray.start()
    assert tray.on_message(0x0001, 0, 0) is None


def test_finish_takes_the_icon_away_once():
    api = Api()
    tray, _ = make_tray(api)
    tray.finish()                                                # before it started: nothing to do
    assert api.calls == []
    tray.start()
    tray.finish()
    tray.finish()
    assert api.named("remove") == [("remove", 77)] and api.named("destroy") == [("destroy", 77)]
    assert tray.on_message(win.WM_TIMER, 1, 0) == 0 and api.named("update") == []     # a late timer does not touch a removed icon


# ---------------------------------------------------------------------------- is there a web view
class Registry:
    HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER = "HKLM", "HKCU"

    def __init__(self, values):
        self.values = values

    class _Key:
        def __init__(self, name):
            self.name = name

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(self, root, path):
        name = root + "\\" + path
        if name not in self.values:
            raise FileNotFoundError(name)
        return self._Key(name)

    def QueryValueEx(self, key, value):
        return self.values[key.name], 1


def test_webview2_is_found_per_machine_or_per_user():
    client = win.WEBVIEW2_CLIENT
    assert win.webview2_installed(Registry({})) is False
    assert win.webview2_installed(Registry({"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\" + client: "131.0.2903.70"})) is True
    assert win.webview2_installed(Registry({"HKCU\\Software\\Microsoft\\EdgeUpdate\\Clients\\" + client: "131.0.2903.70"})) is True
    assert win.webview2_installed(Registry({"HKLM\\SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\" + client: "0.0.0.0"})) is False
    assert win.webview2_installed(Registry({"HKLM\\SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\" + client: ""})) is False


def test_the_sign_in_store_is_per_data_folder(tmp_path):
    env = {"LOCALAPPDATA": str(tmp_path)}
    usual = win.storage_folder(env, Path("~/.extratunnel").expanduser())
    other = win.storage_folder(env, tmp_path / "another")
    assert usual == tmp_path / "ExtraTunnel" / "WebView"
    assert other.parent == usual.parent and other.name.startswith("WebView-") and other != win.storage_folder(env, tmp_path / "third")


# ---------------------------------------------------------------------------- the app
class Session:
    def __init__(self, background=False, folder=None):
        self.background, self.folder, self.controller, self.log = background, folder, None, []

    def start(self):
        self.log.append("start")

    def tick(self):
        self.log.append("tick")

    def request_quit(self, ask=True):
        self.log.append("quit ask=%s" % ask)

    def shutdown(self):
        self.log.append("shutdown")


class Events:
    def __init__(self):
        self.closing = []

    class _List(list):
        def __iadd__(self, fn):
            self.append(fn)
            return self


class Window:
    def __init__(self, **kw):
        self.kw, self.log = kw, []
        self.events = type("E", (), {"closing": Events._List()})()

    def show(self):
        self.log.append("show")

    def restore(self):
        self.log.append("restore")

    def hide(self):
        self.log.append("hide")

    def destroy(self):
        self.log.append("destroy")

    def load_url(self, url):
        self.log.append("url " + url)

    def load_html(self, html):
        self.log.append("html")


class Webview:
    def __init__(self, on_start=None, fail=False):
        self.settings, self.windows, self.started, self.on_start, self.fail = {"ALLOW_DOWNLOADS": False}, [], None, on_start, fail

    def create_window(self, title, **kw):
        self.windows.append(Window(title=title, **kw))
        return self.windows[-1]

    def start(self, **kw):
        self.started = kw
        if self.fail:
            raise RuntimeError("no .NET")
        if self.on_start:
            self.on_start()


REG_WITH_WEBVIEW2 = Registry({"HKLM\\SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\" + win.WEBVIEW2_CLIENT: "131.0.2903.70"})


def make_shell(tmp_path, api=None, webview=None, registry=None, background=False, env=None):
    opened = []
    session = Session(background, tmp_path / "home")
    shell = win.WinShell(environ={"LOCALAPPDATA": str(tmp_path), **(env or {})}, api=api or Api(), webview=webview, registry=registry,
                         opener=opened.append, session=session)
    session.ui = shell
    return shell, session, opened


def test_with_webview2_the_app_has_its_own_window(tmp_path):
    view = Webview()
    shell, session, opened = make_shell(tmp_path, webview=view, registry=REG_WITH_WEBVIEW2)
    view.on_start = lambda: (shell.navigate("http://127.0.0.1:8787/"), shell.show_window(), setattr(shell, "done", True))
    assert shell.run() == 0
    window = view.windows[0]
    assert window.kw["title"] == "ExtraTunnel" and window.kw["hidden"] is False and "Starting ExtraTunnel" in window.kw["html"]
    assert view.settings["ALLOW_DOWNLOADS"] is True               # exporting the receipts is a download
    assert view.started["gui"] == "edgechromium" and view.started["private_mode"] is False     # or the sign-in is forgotten at every start
    assert Path(view.started["storage_path"]).is_dir() and "WebView-" in view.started["storage_path"]
    assert window.log == ["url http://127.0.0.1:8787/", "show", "restore"] and opened == []
    assert session.log[0] == "start" and session.log[-1] == "shutdown"


def test_closing_the_window_hides_it_and_keeps_the_app(tmp_path):
    view = Webview()
    shell, session, _ = make_shell(tmp_path, webview=view, registry=REG_WITH_WEBVIEW2)
    shell.make_window()
    window = view.windows[0]
    assert window.events.closing == [shell.on_closing]
    assert shell.on_closing() is False and window.log == ["hide"]                # pywebview cancels the close on False
    shell.tray = win.Tray(shell.api, shell.model, shell.act)
    shell.finish()
    assert shell.on_closing() is True and window.log == ["hide", "destroy"]


def test_a_window_destroyed_some_other_way_still_shuts_everything_down(tmp_path):
    view = Webview()
    shell, session, _ = make_shell(tmp_path, webview=view, registry=REG_WITH_WEBVIEW2)
    shell.run()
    assert "quit ask=False" in session.log and session.log[-1] == "shutdown"


def test_started_at_login_the_window_stays_hidden(tmp_path):
    view = Webview()
    shell, session, opened = make_shell(tmp_path, webview=view, registry=REG_WITH_WEBVIEW2, background=True)
    view.on_start = lambda: shell.navigate("http://127.0.0.1:8787/")
    shell.run()
    assert view.windows[0].kw["hidden"] is True and opened == []


def test_without_webview2_the_browser_is_used(tmp_path):
    api = Api()
    shell, session, opened = make_shell(tmp_path, api=api, webview=Webview(), registry=Registry({}))
    assert shell.window_mode() == "browser"
    assert shell.run() == 0 and api.loops == 1 and shell.window is None           # the tray is the whole app
    shell.navigate("http://127.0.0.1:8787/")
    shell.navigate("http://127.0.0.1:8787/")
    assert opened == ["http://127.0.0.1:8787/"]                                   # opened once by itself
    shell.show_window()
    assert opened == ["http://127.0.0.1:8787/"] * 2                               # and again when asked
    assert session.log[-1] == "shutdown"


def test_the_browser_can_be_asked_for(tmp_path):
    shell, _, _ = make_shell(tmp_path, webview=Webview(), registry=REG_WITH_WEBVIEW2, env={"EXTRATUNNEL_DESKTOP_WINDOW": "browser"})
    assert shell.window_mode() == "browser"


def test_started_at_login_no_browser_opens_by_itself(tmp_path):
    shell, _, opened = make_shell(tmp_path, registry=Registry({}), webview=Webview(), background=True)
    shell.run()
    shell.navigate("http://127.0.0.1:8787/")
    assert opened == []
    shell.show_window()
    assert opened == ["http://127.0.0.1:8787/"]


def test_a_window_that_cannot_start_falls_back_to_the_browser(tmp_path):
    api = Api()
    view = Webview(fail=True)
    shell, session, opened = make_shell(tmp_path, api=api, webview=view, registry=REG_WITH_WEBVIEW2)
    shell.url = "http://127.0.0.1:8787/"
    real_run = win.Tray.run

    def run_then_end(self):                                       # a tray loop that ends when told to
        self.start()
        threading.Event().wait(0.05)
    win.Tray.run = run_then_end
    try:
        assert shell.run() == 0
    finally:
        win.Tray.run = real_run
    assert shell.window is None and opened == ["http://127.0.0.1:8787/"] and session.log[-1] == "shutdown"


def test_questions_say_what_yes_and_no_mean(tmp_path):
    api = Api(box=win.IDYES)
    shell, _, _ = make_shell(tmp_path, api=api)
    assert shell.ask(*core.QUIT_QUESTION) == 0
    kind, text, flags = api.named("box")[0]
    assert "Yes: Disconnect and Quit" in text and "No: Quit and Stay Connected" in text and flags & win.MB_YESNOCANCEL == win.MB_YESNOCANCEL
    api.box = win.IDNO
    assert shell.ask(*core.QUIT_QUESTION) == 1
    api.box = win.IDCANCEL
    assert shell.ask(*core.QUIT_QUESTION) == 2
    api.box = win.IDOK
    assert shell.ask("Could not disconnect", "why", ["Quit Anyway", "Cancel"]) == 0
    api.box = win.IDCANCEL
    assert shell.ask("Could not disconnect", "why", ["Quit Anyway", "Cancel"]) == 1
    shell.tell("Title", "Detail")
    assert api.named("box")[-1][1] == "Title\n\nDetail"


def test_a_failed_start_is_told_in_the_window_or_in_a_box(tmp_path):
    api = Api()
    shell, _, _ = make_shell(tmp_path, api=api)
    shell.failed("Port 8787 is being used by another program.")
    assert "Port 8787" in api.named("box")[0][1]
    shell.window = Window()
    shell.failed("again")
    assert shell.window.log == ["html"]


def test_menu_and_actions_before_the_gateway_is_up(tmp_path):
    shell, session, _ = make_shell(tmp_path)
    assert shell.model()["state"] == "Starting"
    shell.act("quit")
    shell.act("toggle")                                           # nothing to toggle yet
    assert session.log == ["quit ask=True"]


@pytest.mark.skipif(sys.platform != "win32", reason="makes real Win32 calls")
def test_the_real_calls_on_windows():
    from extratunnel import menubar
    api = win.Win32()
    seen = []
    hwnd = api.create_window(lambda m, w, l: seen.append(m))
    assert hwnd
    icon = api.make_icon(menubar.tray_png("on", 32), 32)
    assert icon
    assert api.add_icon(hwnd, icon, "ExtraTunnel: test") in (True, False)       # False on a machine with no taskbar
    api.update_icon(hwnd, icon, "ExtraTunnel: test 2")
    api.remove_icon(hwnd)
    assert api.taskbar_created() > 0
    api.destroy(hwnd)
    assert win.WM_DESTROY in seen


def test_show_the_add_on_folder_selects_it_in_explorer(tmp_path, monkeypatch):
    import subprocess
    started = []
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: started.append(cmd))
    shell, _, _ = make_shell(tmp_path)
    shell.reveal(r"C:\Users\me\AppData\Local\Programs\ExtraTunnel\_internal\extension", select=True)
    assert started == [["explorer.exe", "/select,", r"C:\Users\me\AppData\Local\Programs\ExtraTunnel\_internal\extension"]]


def test_the_tray_menu_carries_the_new_items():
    model = core.desktop_menu({"reachable": True, "status": {"on": False, "state": "off", "surfaces": [], "today": {}}},
                              extra={"addon": True, "cli": False, "login": False})
    entries, actions = win.menu_entries(model)
    assert set(actions.values()) >= {"toggle", "open", "addon", "cli", "login", "quit"}
