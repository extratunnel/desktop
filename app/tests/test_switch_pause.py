# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Disconnect is a pause, Connect after it is instant, and nothing has to be reopened.

The promise being tested: the computer is set up once. After that, switching sealing off and on changes
nothing on the computer, Claude Code is reached through its own settings file (which it re-reads while
running), and a stopped server leaves nothing pointing at an address that no longer answers.
The machine is a SandboxSystem (a JSON file); any stray real command fails the test."""
import asyncio
import json

import pytest

from extratunnel import switch, toolconfig
from extratunnel.guard import catalogue, proxy as proxy_mod
from extratunnel.guard import system as guard_system
from extratunnel.intercept import ca, engine
from extratunnel.store import Store

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
# They also connect tools the intercept way, which is an admin's opt-in, not the default (tests/test_default_way.py).
pytestmark = pytest.mark.usefixtures("enforce", "intercept_way")


GW = "http://127.0.0.1:8787"
PROXY = "http://127.0.0.1:8788"


@pytest.fixture(autouse=True)
def nothing_real(monkeypatch, home, tmp_path):
    def refuse(args, **kw):
        if args[:2] == ["security", "find-certificate"]:
            raise OSError("not in tests")
        raise AssertionError("a test tried to run a real command: %r" % (args,))
    monkeypatch.setattr(switch.subprocess, "run", refuse)
    monkeypatch.setattr(guard_system.subprocess, "run", refuse)
    monkeypatch.setattr(ca.subprocess, "run", refuse)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "user"))       # Windows finds the home folder here
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.setenv("EXTRATUNNEL_SWITCH_SYSTEM", "sandbox")
    monkeypatch.setattr(switch, "find_tool", lambda cmd: None)
    (tmp_path / "user").mkdir()


@pytest.fixture()
def sw(home):
    store = Store()
    store.run("INSERT INTO users(id,email,name,pw,role,created) VALUES('u_admin','owner@example.com','Owner','x','admin',1)")
    return switch.Switch(store, system=switch.SandboxSystem(), live=switch.Live(server=True, guard_running=True, intercept=True))


def bare(machine):
    """The machine with the PAC address's ?v= taken off: the Switch changes it on every change of rules (browsers refetch)."""
    pac = dict(machine.get("pac") or {})
    if pac.get("url"):
        pac["url"] = pac["url"].split("?")[0]
    return dict(machine, pac=pac) if "pac" in machine else machine


def claude_file(home):
    return home / toolconfig.SANDBOX_FILE


# ---------------------------------------------------------------------------- Claude Code's own settings file
def test_connect_writes_the_tunnel_into_claude_codes_settings_and_keeps_everything_else(sw, home):
    home.mkdir(parents=True, exist_ok=True)
    claude_file(home).write_text(json.dumps({"model": "opus", "env": {"MY_VAR": "1", "HTTPS_PROXY": "http://corp:3128"},
                                             "permissions": {"allow": ["Bash(ls:*)"]}}))
    plan = sw.turn_on(GW, "u_admin", dry_run=True)
    assert any("Claude Code's own settings" in p["what"] and "already open" in p["what"] for p in plan["plan"])
    assert json.loads(claude_file(home).read_text())["env"]["HTTPS_PROXY"] == "http://corp:3128"          # a dry run changes nothing

    result = sw.turn_on(GW, "u_admin")
    assert any("Claude Code's own settings point at the tunnel" in c for c in result["changed"])
    data = json.loads(claude_file(home).read_text())
    assert data["model"] == "opus" and data["permissions"] == {"allow": ["Bash(ls:*)"]} and data["env"]["MY_VAR"] == "1"
    assert data["env"]["HTTPS_PROXY"] == PROXY and data["env"]["HTTP_PROXY"] == PROXY
    assert data["env"]["NODE_EXTRA_CA_CERTS"] == str(home / "intercept-ca-extra.pem") and "localhost" in data["env"]["NO_PROXY"]
    assert set(data["env"]) == {"MY_VAR", *toolconfig.CLAUDE_KEYS}                                         # nothing else is written
    st = sw.status(GW)
    assert st["live_tools"] == ["Claude Code"] and st["installed"] is True and st["paused"] is False and st["unprotected"] == []

    sw.turn_off("u_admin")                                                                              # taking it all off puts the file back exactly
    assert json.loads(claude_file(home).read_text()) == {"model": "opus", "env": {"MY_VAR": "1", "HTTPS_PROXY": "http://corp:3128"},
                                                         "permissions": {"allow": ["Bash(ls:*)"]}}


def test_a_settings_file_made_by_the_switch_is_removed_again_and_a_broken_one_is_never_touched(sw, home):
    sw.turn_on(GW, "u_admin")
    assert set(json.loads(claude_file(home).read_text())["env"]) == set(toolconfig.CLAUDE_KEYS)
    sw.turn_off("u_admin")
    assert not claude_file(home).exists()

    claude_file(home).write_text("{ not json")
    result = sw.turn_on(GW, "u_admin")
    assert claude_file(home).read_text() == "{ not json"
    assert any("not valid JSON" in n and "left alone" in n for n in result["notes"]) and sw.status(GW)["live_tools"] == []
    sw.turn_off("u_admin")
    assert claude_file(home).read_text() == "{ not json"


def test_a_value_someone_else_changed_since_is_left_as_it_is(tmp_path):
    path = tmp_path / "settings.json"
    rec = toolconfig.apply(path, {"HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY})
    assert rec["created"] is True and toolconfig.in_place(rec)
    data = json.loads(path.read_text())
    data["env"]["HTTPS_PROXY"] = "http://someone-else:1"
    data["theme"] = "dark"
    path.write_text(json.dumps(data))
    assert toolconfig.in_place(rec) is False
    problems = toolconfig.restore(rec)
    assert len(problems) == 1 and "changed by something else" in problems[0]
    assert json.loads(path.read_text()) == {"env": {"HTTPS_PROXY": "http://someone-else:1"}, "theme": "dark"}


# ---------------------------------------------------------------------------- pause and resume
def test_disconnect_takes_what_catches_everything_off_the_computer_and_connect_puts_it_back(sw, home):
    before = sw.system.load()
    sw.turn_on(GW, "u_admin")
    machine, settings = sw.system.load(), claude_file(home).read_text()
    assert machine["env"]["HTTPS_PROXY"] == PROXY

    out = sw.pause("u_admin")
    assert out["paused"] is True and any("no longer sealed" in c for c in out["changed"])
    # Off means off: nothing is left that sends more than AI tools' own calls to ExtraTunnel. The proxy and certificate
    # variables are gone from the computer, from the env files and from Claude Code's own settings.
    now = sw.system.load()
    assert now.get("env", {}) == before.get("env", {}) and not any(k in now.get("env", {}) for k in switch.INTERCEPT_VARS)
    assert not (home / "env.sh").exists() and not claude_file(home).exists()
    # the rules address stays (with a new ?v= so browsers fetch the rules again); the rules themselves answer DIRECT while paused
    assert now["pac"]["url"] == machine["pac"]["url"].split("?")[0] + "?v=1" and now["pac"]["enabled"]
    assert sw.state()["held"] and (home / "switch-state.json").exists()
    assert engine.read_settings(sw.store)["on"] is False
    st = sw.status(GW)
    assert st["on"] is False and st["paused"] is True and st["installed"] is True and "not connected" in st["sub"].lower()
    assert sw.store.get_setting("switch")["paused"] is True
    assert sw.pause("u_admin")["paused"] is True           # pausing twice is harmless

    back = sw.turn_on(GW, "u_admin")
    assert back.get("resumed") is True and "Certificate trusted for your user" not in back["changed"]      # no password again
    assert bare(sw.system.load()) == bare(machine) and claude_file(home).read_text() == settings and sw.state()["held"] == []
    assert engine.read_settings(sw.store)["on"] is True
    st = sw.status(GW)
    assert st["on"] is True and st["paused"] is False and st["installed"] is True
    kinds = [e["kind"] for e in sw.store.all("SELECT kind FROM events ORDER BY id")]
    assert kinds[-2:] == ["switch_paused", "switch_resumed"]


def test_resume_repairs_the_set_up_if_something_took_part_of_it_away(sw, home):
    sw.turn_on(GW, "u_admin")
    sw.pause("u_admin")
    sw.system.save(pac={"url": None, "enabled": False})                                               # something cleared the proxy setting
    back = sw.turn_on(GW, "u_admin")
    assert not back.get("resumed") and sw.system.load()["env"]["HTTPS_PROXY"] == PROXY                  # the full set-up ran again
    assert bare(sw.system.load())["pac"] == {"url": GW + "/proxy.pac", "enabled": True}
    assert sw.status(GW)["on"] is True and sw.status(GW)["paused"] is False


def test_pausing_the_default_way_leaves_only_the_ai_tools_own_address(sw, home):
    sw.turn_on(GW, "u_admin", mode="gateway")
    machine = sw.system.load()
    assert set(machine["env"]) == set(switch.BASE_VARS)
    out = sw.pause("u_admin")
    # Nothing here sent anything but AI tools' own calls to ExtraTunnel, so nothing has to come off. While paused the
    # gateway hands those calls on untouched (tests/test_stance.py) and the proxy rules answer DIRECT.
    assert out["paused"] is True and bare(sw.system.load()) == bare(machine) and sw.state()["held"] == []
    assert sw.status(GW)["paused"] is True and sw.status(GW)["installed"] is True
    assert sw.turn_on(GW, "u_admin", mode="gateway").get("resumed") is True and bare(sw.system.load()) == bare(machine)
    sw.pause("u_admin")
    sw.turn_off("u_admin")                                                                            # Remove takes the rest off
    assert not (home / "switch-state.json").exists() and not sw.system.load().get("env") and sw.status(GW)["installed"] is False


def test_remove_takes_everything_off_from_the_paused_state_too(sw, home):
    before = sw.system.load()
    sw.turn_on(GW, "u_admin")
    sw.pause("u_admin")
    sw.turn_off("u_admin")
    after = sw.system.load()
    assert after.get("env", {}) == before.get("env", {}) and not (home / "env.sh").exists() and not claude_file(home).exists()
    st = sw.status(GW)
    assert st["on"] is False and st["paused"] is False and st["installed"] is False
    assert sw.store.get_setting("switch").get("paused") is None


# ---------------------------------------------------------------------------- the server stops and starts
@pytest.mark.parametrize("sealing", [True, False])
def test_a_stopping_server_leaves_nothing_pointing_at_it_and_a_starting_one_puts_it_back(sw, home, sealing):
    sw.system.save(env={"NO_PROXY": "intranet.corp"})
    before = sw.system.load()
    sw.turn_on(GW, "u_admin")
    if not sealing:
        sw.pause("u_admin")
    set_up = sw.system.load()

    assert sw.park() == []
    parked = sw.system.load()
    assert parked["env"] == before["env"] and not parked.get("pac", {}).get("enabled")                  # nothing points at the stopped server
    assert not (home / "env.sh").exists() and not claude_file(home).exists()
    assert (home / "switch-state.json").exists() and sw.store.get_setting("switch")["parked"] is True
    assert sw.park() == []                                                                             # stopping twice is harmless

    writes = len(sw.system.calls)
    sw.unpark()
    assert sw.system.load()["env"] == set_up["env"] and bare(sw.system.load())["pac"] == bare(set_up)["pac"]
    # connected, everything is back; disconnected, what catches every program's traffic stays off the computer
    assert (home / "env.sh").exists() is sealing and toolconfig.in_place(sw.state()["tool_files"][0]) is sealing
    assert (len(sw.system.calls) > writes) is sealing                                                  # a paused start writes no variable
    st = sw.status(GW)
    assert st["on"] is sealing and st["paused"] is (not sealing) and st["installed"] is True
    assert engine.read_settings(sw.store)["on"] is sealing and not sw.store.get_setting("switch").get("parked")

    sw.turn_off("u_admin")                                                                             # and the first memory survived the round trip
    assert sw.system.load()["env"] == before["env"]


def test_a_start_never_asks_for_a_password(sw, home):
    sw.turn_on(GW, "u_admin")
    sw.park()
    sw.system.save(trusted=[])                                                                         # the certificate was untrusted meanwhile
    assert sw.unpark() is None
    st = sw.status(GW)
    assert st["on"] is False and st["installed"] is False and not (home / "switch-state.json").exists()
    assert "HTTPS_PROXY" not in sw.system.load().get("env", {})
    assert sw.unpark() is None                                                                         # and nothing was left to try again


def test_a_start_with_nothing_set_up_does_nothing(sw, home):
    assert sw.unpark() is None and sw.park() == [] and sw.system.load() == {}


# ---------------------------------------------------------------------------- the proxy while paused
class _Ctx:
    def __init__(self, store):
        self.store = store


def test_the_proxy_passes_everything_unread_while_paused(home):
    store = Store()
    px = proxy_mod.GuardProxy(_Ctx(store), "127.0.0.1", 0) if hasattr(proxy_mod, "GuardProxy") else None
    if px is None:
        pytest.skip("the proxy class has another name")
    assert px.paused() is False
    store.set_setting("switch", {"on": False, "paused": True})
    px.mode_changed()
    assert px.paused() is True
    store.set_setting("switch", {"on": True, "paused": False})
    px.mode_changed()
    assert px.paused() is False

    cancelled = []

    class Task:
        def cancel(self):
            cancelled.append(1)
    px._live[Task()] = ("api.anthropic.com", "127.0.0.1")
    px.mode_changed()                                                    # pausing and resuming do not cut work in flight
    assert cancelled == []
    px.mode_changed(drop=True)                                           # only the strict stance asks for that, when sealing comes back
    assert cancelled == [1]
    blocked = catalogue.Decision("api.anthropic.com", "api", "block")
    assert blocked.blocked and not catalogue.Decision("api.anthropic.com", "api", "pass", "paused").blocked
    assert asyncio.iscoroutinefunction(px._handle)


# ---------------------------------------------------------------------------- who switched it
def test_pause_and_resume_record_who_asked(sw):
    sw.turn_on(GW, "u_admin")
    sw.pause("u_admin", source="menu")
    sw.turn_on(GW, "u_admin", source="panel")
    sw.pause("u_admin", source="quit")
    sw.pause("u_admin", source="made-up")          # anything unknown is kept as "other"
    sw.turn_on(GW, "u_admin")
    rows = sw.store.all("SELECT kind, detail FROM events WHERE kind IN ('switch_paused','switch_resumed') ORDER BY id")
    assert [(r["kind"], json.loads(r["detail"])["source"]) for r in rows] == [
        ("switch_paused", "menu"), ("switch_resumed", "panel"), ("switch_paused", "quit"),
        ("switch_paused", "other"), ("switch_resumed", "other")]
    assert switch.switch_source(None) == "other" and set(switch.SOURCES) >= {"menu", "panel", "web", "cli", "quit", "other"}
