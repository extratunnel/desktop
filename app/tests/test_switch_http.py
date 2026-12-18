# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import os
"""The Switch over HTTP (the real FastAPI app), from the command line, and in the menu-bar item's logic.
The machine is a SandboxSystem; nothing real changes."""
import json
import zlib

import pytest
from fastapi.testclient import TestClient

from extratunnel import cli, menubar, switch, switchcli
from extratunnel.guard import system as guard_system

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")


PW = "correct horse battery"


@pytest.fixture(autouse=True)
def nothing_real(monkeypatch, home, tmp_path):
    def refuse(args, **kw):
        raise AssertionError("a test tried to run a real command: %r" % (args,))
    monkeypatch.setattr(switch.subprocess, "run", refuse)
    monkeypatch.setattr(guard_system.subprocess, "run", refuse)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "user"))       # Windows finds the home folder here
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.setenv("EXTRATUNNEL_SWITCH_SYSTEM", "sandbox")
    monkeypatch.setattr(switch, "find_tool", lambda cmd: None)
    (tmp_path / "user").mkdir()


@pytest.fixture()
def sapp(home, monkeypatch):
    from extratunnel.server import create_app
    app = create_app(allowed_hosts=["*"])
    app.state.guard_up = True
    real = switch.live_from_ctx

    def live(ctx, client=None):                      # the proxy is not started in these tests; say whether it "runs"
        out = real(ctx, client)
        out.guard_running = app.state.guard_up
        return out
    monkeypatch.setattr(switch, "live_from_ctx", live)
    return app


@pytest.fixture()
def admin(sapp):
    with TestClient(sapp) as c:
        c.headers.update({"X-ET": "1"})
        assert c.post("/api/auth/signup", json={"email": "owner@example.com", "name": "Owner", "password": PW}).status_code == 200
        yield c


@pytest.fixture()
def member(admin, sapp):
    code = admin.post("/api/admin/invites", json={"email": "m@example.com"}).json()["code"]
    c = TestClient(sapp)
    c.headers.update({"X-ET": "1"})
    assert c.post("/api/auth/signup", json={"email": "m@example.com", "password": "another long pass", "invite": code}).status_code == 200
    return c


def states(body):
    return {s["id"]: s["state"] for s in body["surfaces"]}


# ---------------------------------------------------------------------------- routes
def test_routes_sit_before_the_web_apps_catch_all_and_register_twice_is_harmless(sapp):
    first = sapp.state.switch
    assert switch.register(sapp, sapp.state.ctx) is first
    paths = [getattr(r, "path", "") for r in sapp.router.routes]
    assert paths.count("/api/switch") == 2 and paths.count("/api/switch/setup") == 1
    assert paths.index("/api/switch") < paths.index("/{path:path}")
    assert isinstance(first.system, switch.SandboxSystem)


def test_status_needs_a_signed_in_user(sapp, admin):
    assert TestClient(sapp).get("/api/switch").status_code == 401
    assert TestClient(sapp).get("/api/switch/setup").status_code == 401
    assert TestClient(sapp).post("/api/switch", json={"on": True}, headers={"X-ET": "1"}).status_code == 401
    body = admin.get("/api/switch").json()
    assert body["on"] is False and body["headline"] == "Off" and body["can_flip"] is True and body["sandbox"] is True
    assert states(body)["phones"] == "not covered"


def test_admin_flips_it_on_and_off(sapp, admin):
    r = admin.post("/api/switch", json={"on": True})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] and body["status"]["on"] is True and states(body["status"])["everything"] == "on"
    machine = sapp.state.switch.system.load()
    assert machine["env"]["ANTHROPIC_BASE_URL"].startswith("http://testserver/t/et_")
    assert machine["pac"] == {"url": "http://testserver/proxy.pac", "enabled": True}
    setup = admin.get("/api/switch/setup").json()
    assert setup["gateway"] == "http://testserver" and setup["browser_token"].startswith("et_")
    assert setup["env"] == machine["env"] and "export ANTHROPIC_BASE_URL=" in setup["env_lines"]["sh"]
    events = [e["kind"] for e in admin.get("/api/admin/events").json()["events"]]
    assert "switch_on" in events
    assert "PROXY" in admin.get("/proxy.pac").text
    r = admin.post("/api/switch", json={"on": False, "source": "web"})                                       # Disconnect: sealing stops, off means off
    assert r.status_code == 200 and r.json()["status"]["on"] is False and r.json()["status"]["paused"] is True
    paused = [e for e in admin.get("/api/admin/events").json()["events"] if e["kind"] == "switch_paused"]
    assert paused and json.dumps(paused[0]).count('"web"') == 1                             # who switched it off is kept
    # Only the AI tools' own address is left (the gateway hands their requests on untouched while disconnected), and the
    # proxy rules send nothing to ExtraTunnel at all.
    assert set(sapp.state.switch.system.load()["env"]) == set(switch.BASE_VARS)
    assert "PROXY" not in admin.get("/proxy.pac").text and 'return "DIRECT"' in admin.get("/proxy.pac").text
    r = admin.post("/api/switch", json={"on": False, "remove": True})                       # Remove from this computer: everything back
    assert r.status_code == 200 and r.json()["status"]["on"] is False and r.json()["status"]["paused"] is False
    assert sapp.state.switch.system.load()["env"] == {} and sapp.state.switch.system.load()["pac"]["enabled"] is False
    assert admin.get("/api/switch/setup").json()["browser_token"].startswith("et_")         # tokens stay


def test_a_member_sees_the_state_but_cannot_flip_it_or_read_the_tokens(sapp, admin, member):
    admin.post("/api/switch", json={"on": True})
    assert member.post("/api/switch", json={"on": False}).status_code == 403
    body = member.get("/api/switch").json()
    assert body["on"] is True and body["can_flip"] is False
    raw = sapp.state.switch.tokens()
    assert raw["chat"] not in json.dumps(body) and raw["agent"] not in json.dumps(body)
    setup = member.get("/api/switch/setup").json()
    assert setup["browser_token"] is None and setup["env"] is None and setup["gateway"] == "http://testserver"
    assert sapp.state.switch.system.load()["pac"]["enabled"] is True                         # still on


def test_flip_needs_the_header_and_a_boolean(sapp, admin):
    assert admin.post("/api/switch", json={"on": True}, headers={"X-ET": "0"}).status_code == 403
    assert admin.post("/api/switch", json={"on": "yes"}).status_code == 400
    assert admin.post("/api/switch", content=b"not json", headers={"content-type": "application/json"}).status_code == 400
    assert sapp.state.switch.system.load() == {}


def test_on_without_guard_is_refused_with_the_reason_and_the_status(sapp, admin):
    sapp.state.guard_up = False
    r = admin.post("/api/switch", json={"on": True})
    assert r.status_code == 409
    body = r.json()
    assert "without Guard" in body["error"] and "extratunnel up" in body["error"] and body["status"]["on"] is False
    assert sapp.state.switch.system.load() == {} and sapp.state.switch.tokens() == {}


def test_dry_run_over_http_changes_nothing(sapp, admin):
    r = admin.post("/api/switch", json={"on": True, "dry_run": True})
    assert r.status_code == 200 and r.json()["dry_run"] is True and len(r.json()["plan"]) >= 8
    assert sapp.state.switch.system.load() == {} and r.json()["status"]["on"] is False


def test_a_real_extension_check_in_turns_the_browser_surface_on(sapp, admin):
    admin.post("/api/switch", json={"on": True})
    body = admin.get("/api/switch").json()
    assert states(body)["browser"] == "needs you"
    token = next(s for s in body["surfaces"] if s["id"] == "browser")["steps"][2]["copy"]
    assert TestClient(sapp).get("/api/x/status", headers={"X-ExtraTunnel-Token": token}).status_code == 200
    body = admin.get("/api/switch").json()
    assert states(body)["browser"] == "on" and states(body)["desktop"] == "not covered"


def test_the_local_key_works_from_this_computer_only(sapp, admin, home):
    key = (home / "switch-local.key").read_text()
    here = TestClient(sapp, client=("127.0.0.1", 50000))
    assert here.get("/api/switch", headers={"X-ET-Local": key}).status_code == 200
    assert here.get("/api/switch", headers={"X-ET-Local": "wrong"}).status_code == 401
    assert here.get("/api/switch").status_code == 401
    elsewhere = TestClient(sapp, client=("192.168.1.50", 50000))
    assert elsewhere.get("/api/switch", headers={"X-ET-Local": key}).status_code == 401
    r = here.post("/api/switch", json={"on": True}, headers={"X-ET-Local": key, "X-ET": "1"})
    assert r.status_code == 200 and r.json()["status"]["on"] is True and r.json()["status"]["local"] is True
    assert here.post("/api/switch", json={"on": False}, headers={"X-ET-Local": key}).status_code == 403    # X-ET missing
    assert sapp.state.switch.store.one("SELECT user_id FROM tokens LIMIT 1")["user_id"].startswith("u_")


def test_someone_on_another_device_is_told_which_computer_the_switch_belongs_to(sapp, admin):
    assert admin.get("/api/switch").json()["local"] is False              # the test client is not this computer


# ---------------------------------------------------------------------------- command line
@pytest.fixture()
def wired(sapp, admin, home, monkeypatch):
    """The command line talking to the app in-process instead of over a socket."""
    here = TestClient(sapp, client=("127.0.0.1", 50001))
    state = {"up": True}

    def call(gateway, path, body=None, timeout=60):
        if not state["up"]:
            return None, {"error": "connection refused"}
        headers = {"X-ET": "1", "X-ET-Local": switch.local_key(create=False) or ""}
        r = here.post(path, json=body, headers=headers) if body is not None else here.get(path, headers=headers)
        return r.status_code, r.json()
    monkeypatch.setattr(switchcli, "call", call)
    return state


def run(argv):
    with pytest.raises(SystemExit) as done:
        cli.main(argv)
    return done.value.code


def test_cli_on_status_off(wired, sapp, capsys):
    assert run(["switch", "on", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "Would change" in out and "setenv ANTHROPIC_BASE_URL" in out and sapp.state.switch.system.load() == {}
    assert run(["switch", "on"]) == 0
    out = capsys.readouterr().out
    assert "The switch is on." in out and "Browser chat sites" in out and "NEEDS YOU" in out and "One switch cannot cover everything" in out
    assert sapp.state.switch.system.load()["pac"]["enabled"] is True
    assert run(["switch", "status"]) == 3                                 # on, with something that needs a person
    assert "On, but not everything is covered yet" in capsys.readouterr().out
    assert run(["switch", "status", "--json"]) == 3
    assert json.loads(capsys.readouterr().out)["on"] is True
    assert run(["down", "--dry-run"]) == 0
    assert "Would put back" in capsys.readouterr().out and sapp.state.switch.system.load()["pac"]["enabled"] is True
    assert run(["down"]) == 0
    assert "The switch is off." in capsys.readouterr().out and sapp.state.switch.system.load()["env"] == {}
    assert run(["switch", "status"]) == 0


def test_cli_on_says_what_to_start_when_the_server_is_down(wired, capsys):
    wired["up"] = False
    assert run(["switch", "on"]) == 1
    err = capsys.readouterr().err
    assert "not answering" in err and "Nothing was changed" in err and "extratunnel up" in err
    assert run(["switch", "on", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "what turning the switch on would change" in out and "Point the automatic proxy setting at Guard" in out


def test_cli_off_and_status_work_without_the_server(wired, sapp, capsys):
    """A stopped server must never leave the switch stuck on."""
    assert run(["switch", "on"]) == 0
    capsys.readouterr()
    wired["up"] = False
    assert run(["switch", "status"]) == 3
    out = capsys.readouterr().out
    assert "ExtraTunnel is not answering" in out and "not running" in out
    assert run(["switch", "off"]) == 0
    assert "The switch is off." in capsys.readouterr().out
    machine = switch.SandboxSystem().load()
    assert machine["env"] == {} and machine["pac"]["enabled"] is False
    assert run(["switch", "off"]) == 0
    assert "already off" in capsys.readouterr().out


def test_cli_refusal_is_printed(wired, sapp, capsys):
    sapp.state.guard_up = False
    assert run(["switch", "on"]) == 1
    assert "without Guard" in capsys.readouterr().err


def test_up_starts_the_server_with_guard_and_a_clean_environment(wired, home, monkeypatch, capsys):
    wired["up"] = False
    assert run(["up", "--dry-run", "--port", "8866"]) == 0
    out = capsys.readouterr().out
    assert "Would start ExtraTunnel with Guard" in out and "serve --guard --port 8866 --guard-port 8867" in out
    started = {}

    class Proc:
        pid = 4242

        def poll(self):
            return None

    def popen(cmd, **kw):
        started.update(cmd=cmd, env=kw["env"], detached=kw.get("start_new_session"))
        wired["up"] = True
        return Proc()
    import subprocess
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:8787/t/et_fromanearlierswitch")
    assert run(["up", "--port", "8866"]) == 0
    out = capsys.readouterr().out
    assert "started in the background" in out and "The switch is on." in out
    assert started["cmd"][1:] == ["-m", "extratunnel", "serve", "--guard", "--port", "8866", "--guard-port", "8867"]
    assert "ANTHROPIC_BASE_URL" not in started["env"] and (started["detached"] is True or os.name == "nt")   # Windows detaches by flags
    assert json.loads((home / "server.pid").read_text())["pid"] == 4242


def test_the_commands_are_registered(capsys):
    assert run(["switch"]) == 2
    assert "on" in capsys.readouterr().out
    for argv in (["up", "--help"], ["down", "--help"], ["menubar", "--help"], ["switch", "on", "--help"]):
        assert run(argv) == 0
    assert "--terminal-proxy" in capsys.readouterr().out


# ---------------------------------------------------------------------------- menu-bar item
def texts(model):
    return [i["text"].strip() for i in model["items"] if i != "-"]


def test_menu_when_the_server_is_not_running():
    model = menubar.menu_model({"reachable": False, "status": None})
    assert model["icon"] == "off" and texts(model)[:2] == ["ExtraTunnel is not running", "Start ExtraTunnel and turn on"]
    assert [i["action"] for i in model["items"] if i != "-"] == [None, "start", "open", "quit"]
    assert "Starting…" in texts(menubar.menu_model({"reachable": False}, busy=True))


def test_menu_follows_the_status(sapp, admin):
    snap = {"reachable": True, "status": admin.get("/api/switch").json(), "error": None}
    model = menubar.menu_model(snap)
    assert model["icon"] == "off" and texts(model)[:2] == ["ExtraTunnel: Off", "Turn on"]
    assert texts(model)[2:6] == ["Today", "0 requests sealed", "0 details kept here", "0 blocked"]
    snap["status"] = admin.post("/api/switch", json={"on": True}).json()["status"]
    model = menubar.menu_model(snap)
    assert model["icon"] == "alert" and texts(model)[0] == "ExtraTunnel: On, 1 thing needs you"
    assert texts(model)[1:3] == ["Browser chat sites", "Turn off"]
    snap["status"]["state"] = "on"
    for s in snap["status"]["surfaces"]:
        s["state"] = "on"
    model = menubar.menu_model(snap)
    assert model["icon"] == "on" and texts(model)[:2] == ["ExtraTunnel: On", "Turn off"]
    assert "Working…" in texts(menubar.menu_model(snap, busy=True))
    assert any(t.startswith("Not done: no Guard") for t in texts(menubar.menu_model(snap, problem="no Guard")))
    snap["status"]["can_flip"] = False
    assert "Turn off" not in texts(menubar.menu_model(snap))


def test_the_controller_flips_through_the_api(monkeypatch):
    calls = []

    def call(gateway, path, body=None, timeout=60):
        calls.append((gateway, path, body))
        return (200, {"on": True, "state": "off", "surfaces": [], "today": {}}) if body is None else (409, {"error": "Guard is not running."})
    monkeypatch.setattr(switchcli, "call", call)
    c = menubar.Controller("http://127.0.0.1:8787/")
    c.snapshot = menubar.fetch(c.gateway)
    c._flip("toggle")
    assert ("http://127.0.0.1:8787", "/api/switch", {"on": False, "source": "menu"}) in calls
    assert c.problem == "Guard is not running." and c.busy is False
    assert c.changed() is not None and c.changed() is None                 # redrawn once, then only when something changes


def test_the_mark_is_a_real_png_and_differs_by_state():
    seen = set()
    for state in ("on", "off", "alert"):
        png = menubar.mark_png(state)
        assert png[:8] == b"\x89PNG\r\n\x1a\n" and png[12:16] == b"IHDR"
        assert int.from_bytes(png[16:20], "big") == 36 and int.from_bytes(png[20:24], "big") == 26
        size = int.from_bytes(png[33:37], "big")
        assert png[37:41] == b"IDAT" and len(zlib.decompress(png[41:41 + size])) == 26 * (1 + 36 * 4)
        seen.add(png)
    assert len(seen) == 3
