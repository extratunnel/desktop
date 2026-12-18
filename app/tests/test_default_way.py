# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Off means off, and a closed ExtraTunnel must not break the network (switch.py).

    * Connect, by default, points only the AI tools at ExtraTunnel, by address. No proxy variable and no certificate
      variable goes into any shell, so git, npm, pip and curl do not depend on ExtraTunnel running.
    * Opening AI traffic for every program (proxy and certificate variables) is an admin's explicit choice.
    * Disconnect leaves nothing on the machine that sends more than AI tools' own calls to ExtraTunnel, the gateway
      hands those calls on untouched, and nothing that is open is cut.
    * A start puts back what a stop took off and writes nothing that is already right.
    * A chat site is opened for browsers only once the owner switches it on.

The machine is the sandbox (a JSON file); nothing real is changed, and every provider is a recorder in the test.
"""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from extratunnel import stance, switch, toolconfig
from extratunnel.guard import system as guard_system
from extratunnel.intercept import ca, engine
from extratunnel.store import Store

GW = "http://127.0.0.1:8787"
PROXY = "http://127.0.0.1:8788"
CATCH_ALL = set(switch.INTERCEPT_VARS)          # variables that send every program's traffic, or its trust, to ExtraTunnel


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


def surface(status, sid):
    return next(s for s in status["surfaces"] if s["id"] == sid)


def claude_file(home):
    return home / toolconfig.SANDBOX_FILE


# ----------------------------------------------------------------------------- Connect, by default
def test_connect_points_only_the_ai_tools_at_extratunnel(sw, home):
    plan = [p["what"] for p in sw.turn_on(GW, "u_admin", dry_run=True)["plan"]]
    assert not any("certificate" in w.lower() or "HTTPS_PROXY" in w or "Claude Code" in w for w in plan)
    result = sw.turn_on(GW, "u_admin")
    machine = sw.system.load()
    assert set(machine["env"]) == set(switch.BASE_VARS) and not (set(machine["env"]) & CATCH_ALL)
    assert all(v.startswith(GW + "/t/et_") for v in machine["env"].values())
    assert machine["pac"] == {"url": GW + "/proxy.pac", "enabled": True}
    text = (home / "env.sh").read_text()
    assert "ANTHROPIC_BASE_URL" in text and not any(name in text for name in CATCH_ALL)
    assert not (home / "intercept-ca.pem").exists() and not machine.get("trusted")          # no certificate, no password dialog
    assert not claude_file(home).exists()                                                    # Claude Code's own settings are not touched
    assert not (home.parent / "user" / ".zshrc").exists()                                    # nor the shell profile
    assert engine.read_settings(sw.store)["on"] is False                                     # nothing is opened on this device
    assert sw.state()["mode"] == "gateway" and sw.state()["opening"] is False
    assert not any("Certificate" in c for c in result["changed"])


def test_the_status_under_the_default_asks_for_nothing(sw, home):
    sw.turn_on(GW, "u_admin")
    st = sw.status(GW)
    assert st["on"] is True and st["state"] == "on" and st["mode"] == "gateway" and st["way"] == "gateway"
    assert st["stance"]["id"] == "protect" and st["headline"] == "On: your AI tools go through ExtraTunnel"
    assert "Nothing is refused" in st["sub"]
    states = {s["id"]: (s["state"], s["label"]) for s in st["surfaces"]}
    assert states["terminal"][0] == "on" and states["sdk"][0] == "on"
    assert states["everything"] == ("on", "Watching") and "not refusing" in surface(st, "everything")["sentence"]
    assert states["browser"] == ("off", "Left alone") and "not opened" in surface(st, "browser")["sentence"]
    assert states["desktop"] == ("not covered", "Left alone")
    assert not any(state == "needs you" for state, _ in states.values())                     # nothing nags
    choices = surface(st, "browser")["choices"]                                              # every chat site: off, and offered
    assert [(c["id"], c["on"]) for c in choices] == [("chatgpt", False), ("claude", False), ("gemini", False)]
    assert "nothing is refused" in st["not_covered"]
    # Observe says so on every surface; Enforce asks for what it needs
    stance.write(sw.store, "observe")
    sw._cache.clear()
    st = sw.status(GW)
    assert st["headline"] == "On: watching only" and surface(st, "terminal")["label"] == "Watching"
    assert "sent exactly as written" in surface(st, "terminal")["sentence"]
    stance.write(sw.store, "enforce")
    sw._cache.clear()
    st = sw.status(GW)
    assert st["state"] == "needs you" and surface(st, "browser")["state"] == "needs you" and surface(st, "everything")["label"] == "Blocking"


# ----------------------------------------------------------------------------- the other way is an explicit choice
def test_opening_traffic_for_every_program_is_an_explicit_choice_that_is_remembered(sw, home, monkeypatch):
    assert sw.way() == "gateway"
    sw.turn_on(GW, "u_admin", mode="intercept")
    env = sw.system.load()["env"]
    assert env["HTTPS_PROXY"] == PROXY and CATCH_ALL <= set(env) and not (set(env) & set(switch.BASE_VARS))
    assert (home / "intercept-ca.pem").exists() and sw.system.load()["trusted"] and claude_file(home).exists()
    assert engine.read_settings(sw.store) == {**engine.read_settings(sw.store), "on": True, "apis": True}
    assert sw.way() == "intercept" and sw.status(GW)["mode"] == "intercept"
    sw.turn_off("u_admin")
    sw.turn_on(GW, "u_admin")                                                                # "auto": the way last chosen by name
    assert sw.system.load()["env"]["HTTPS_PROXY"] == PROXY
    sw.turn_on(GW, "u_admin", mode="gateway")                                                # and chosen back
    env = sw.system.load()["env"]
    assert set(env) == set(switch.BASE_VARS) and not claude_file(home).exists() and engine.read_settings(sw.store)["on"] is False
    assert sw.way() == "gateway"
    sw.turn_off("u_admin")
    assert not sw.system.load().get("env")

    sw.store.set_setting(switch.WAY_SETTING, {})                                             # nobody has chosen here ...
    monkeypatch.setenv("EXTRATUNNEL_WAY", "intercept")                                       # ... but whoever installed it did
    assert sw.way() == "intercept"
    sw.turn_on(GW, "u_admin", dry_run=True)
    assert sw.way() == "intercept" and not sw.store.get_setting(switch.WAY_SETTING)          # a dry run chooses nothing


def test_a_set_up_made_by_an_earlier_version_is_connected_by_address_at_the_next_start(sw, home):
    before = sw.system.load()
    sw.turn_on(GW, "u_admin", mode="intercept")
    # An earlier version opened traffic for every terminal on a plain Connect. Its record says "intercept", and nobody chose that.
    sw.store.set_setting(switch.WAY_SETTING, {})
    state = sw.state()
    state.pop("opening"), state.pop("held")
    (home / "switch-state.json").write_text(json.dumps(state))
    assert sw.park() == [] and sw.system.load().get("env", {}) == before.get("env", {})

    sw.unpark()
    env = sw.system.load()["env"]
    assert set(env) == set(switch.BASE_VARS) and not (set(env) & CATCH_ALL)                  # no proxy variable comes back
    assert not claude_file(home).exists() and engine.read_settings(sw.store)["on"] is False
    st = sw.status(GW)
    assert st["on"] is True and st["mode"] == "gateway" and st["installed"] is True
    sw.turn_off("u_admin")
    assert sw.system.load().get("env", {}) == before.get("env", {})                          # and the first memory survived


# ----------------------------------------------------------------------------- Disconnect, stop, start
def test_a_start_writes_nothing_that_is_already_right(sw, home):
    assert sw.unpark() is None and sw.system.calls == []                                     # nothing set up: nothing done
    sw.turn_on(GW, "u_admin")
    machine = sw.system.load()
    calls = len(sw.system.calls)
    # The server went away without its stop routine (a crash): the settings were never taken off, and a start finds them right.
    assert sw.unpark() is None and len(sw.system.calls) == calls and sw.system.load() == machine

    sw.park()                                                                                # an orderly stop takes everything off
    assert not sw.system.load().get("env") and not sw.system.load()["pac"]["enabled"] and not (home / "env.sh").exists()
    sw.system.save(env={"ANTHROPIC_BASE_URL": machine["env"]["ANTHROPIC_BASE_URL"]})         # one setting is already as it should be
    calls = len(sw.system.calls)
    out = sw.unpark()
    assert sw.system.load()["env"] == machine["env"] and sw.system.load()["pac"] == machine["pac"]
    written = [name for name, _ in sw.system.calls[calls:]]
    assert sorted(written) == ["OPENAI_API_BASE", "OPENAI_BASE_URL"] and "ANTHROPIC_BASE_URL" not in out["changed"]
    kinds = [e["kind"] for e in sw.store.all("SELECT kind FROM events ORDER BY id")]
    assert kinds.count("switch_on") == 1 and kinds[-1] == "switch_unparked"                  # a start is not a second Connect
    assert sw.status(GW)["on"] is True


def test_a_start_that_comes_back_disconnected_never_passes_through_connected(sw, home):
    sw.turn_on(GW, "u_admin", mode="intercept")
    sw.pause("u_admin")
    sw.park()
    seen = []
    real = sw._set_intercept
    sw._set_intercept = lambda on, apis=None: (seen.append(bool(on)), real(on, apis))[1]
    sw.unpark()
    assert seen == [False]                                                                   # sealing was not switched on for a moment
    st = sw.status(GW)
    assert st["on"] is False and st["paused"] is True and not (set(sw.system.load().get("env", {})) & CATCH_ALL)
    kinds = [e["kind"] for e in sw.store.all("SELECT kind FROM events ORDER BY id")]
    assert kinds.count("switch_on") == 1 and kinds.count("switch_paused") == 1


# ----------------------------------------------------------------------------- over HTTP: the gateway while disconnected
@pytest.fixture()
def admin(home, monkeypatch):
    from extratunnel.server import create_app
    app = create_app(allowed_hosts=["*"])
    real = switch.live_from_ctx

    def live(ctx, client=None):
        out = real(ctx, client)
        out.guard_running, out.intercept = True, True
        return out
    monkeypatch.setattr(switch, "live_from_ctx", live)
    with TestClient(app) as c:
        c.headers.update({"X-ET": "1"})
        assert c.post("/api/auth/signup", json={"email": "owner@example.com", "name": "Owner", "password": "correct horse battery"}).status_code == 200
        c.app_ = app
        yield c


@pytest.fixture()
def upstream(admin):
    state = {"requests": []}

    def handler(request: httpx.Request):
        state["requests"].append({"url": str(request.url), "headers": dict(request.headers), "body": request.content})
        return httpx.Response(200, json={"id": "msg_1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}]})
    admin.app_.state.ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return state


SECRET = 'Deploy with password = "Tiger#2291" please.'


def test_while_disconnected_a_tool_that_still_has_the_address_is_handed_on_untouched(admin, upstream):
    assert admin.post("/api/switch", json={"on": True}).status_code == 200
    base = admin.app_.state.switch.system.load()["env"]["ANTHROPIC_BASE_URL"]               # what a tool opened now is given
    path = base[len("http://testserver"):] + "/v1/messages"
    body = {"model": "claude-x", "max_tokens": 9, "messages": [{"role": "user", "content": SECRET}]}
    headers = {"x-api-key": "sk-ant-own-key", "anthropic-version": "2023-06-01"}

    r = admin.post(path, json=body, headers=headers)                                         # connected: sealed, with a receipt
    assert r.status_code == 200 and "Tiger#2291" not in upstream["requests"][-1]["body"].decode() and r.headers["x-extratunnel-receipt"]

    assert admin.post("/api/switch", json={"on": False}).json()["paused"] is True            # Disconnect
    raw = json.dumps(body).encode()
    r = admin.post(path, content=raw, headers={**headers, "content-type": "application/json"})
    assert r.status_code == 200 and upstream["requests"][-1]["body"] == raw                  # off means off: as written
    assert upstream["requests"][-1]["url"] == "https://api.anthropic.com/v1/messages"
    assert "x-extratunnel-receipt" not in r.headers
    assert admin.post(path + "/count_tokens", json=body, headers=headers).status_code == 200
    assert admin.post(path.replace("/v1/messages", "/api/event_logging/batch"), json={}, headers=headers).status_code == 200
    receipts = admin.get("/api/receipts").json()["receipts"]
    assert len(receipts) == 1                                                                # and nothing is written down about it
    assert admin.app_.state.ctx.gateway["off"] == 3

    # a token someone made by hand on the Connect page is not the Switch's: whoever points a tool at it asked for sealing
    own = admin.post("/api/tokens", json={"name": "mine", "profile": "agent"}).json()["token"]
    r = admin.post("/t/%s/v1/messages" % own, json=body, headers=headers)
    assert "Tiger#2291" not in upstream["requests"][-1]["body"].decode() and r.headers["x-extratunnel-receipt"]

    assert admin.post("/api/switch", json={"on": True}).json()["resumed"] is True            # Connect again: sealed again
    r = admin.post(path, json=body, headers=headers)
    assert "Tiger#2291" not in upstream["requests"][-1]["body"].decode() and r.headers["x-extratunnel-receipt"]

    admin.post("/api/switch/remove", json={})                                                # taken off this computer: still untouched
    r = admin.post(path, content=raw, headers={**headers, "content-type": "application/json"})
    assert r.status_code == 200 and upstream["requests"][-1]["body"] == raw


@pytest.fixture()
def running(home):
    """The whole server with its proxy on a loopback port (and so the part that opens traffic), still on the sandbox machine."""
    from extratunnel.server import create_app
    app = create_app(allowed_hosts=["*"], guard=("127.0.0.1", 0))
    with TestClient(app) as c:
        c.headers.update({"X-ET": "1"})
        assert c.post("/api/auth/signup", json={"email": "owner@example.com", "name": "Owner", "password": "correct horse battery"}).status_code == 200
        c.app_ = app
        yield c


def test_a_chat_site_is_opened_only_once_the_owner_switches_it_on(running, home):
    admin = running
    app = admin.app_
    st = admin.post("/api/switch", json={"on": True}).json()["status"]
    assert st["mode"] == "gateway" and st["intercept"]["on"] is False and st["certificate"]["created"] is False
    assert st["intercept"]["sites"] == {"chatgpt": False, "claude": False, "gemini": False}

    r = admin.post("/api/intercept", json={"sites": {"chatgpt": True}})                      # the owner switches one on
    assert r.status_code == 200, r.text
    got = r.json()
    assert got["intercept"]["on"] is True and got["intercept"]["sites"]["chatgpt"] is True and got["certificate"]["trusted"] is True
    assert engine.read_settings(app.state.ctx.store)["apis"] is False                        # provider APIs are still not opened
    env = app.state.switch.system.load()["env"]
    assert set(env) == set(switch.BASE_VARS)                                                 # and nothing new went into any shell
    st = admin.get("/api/switch").json()
    browser = next(s for s in st["surfaces"] if s["id"] == "browser")
    assert browser["state"] == "on" and "ChatGPT" in browser["sentence"] and "sent as typed" in browser["sentence"]
    assert [c["on"] for c in browser["choices"]][:2] == [True, False]                        # the site, and its signed-in part (off)
    assert st["mode"] == "gateway" and st["state"] == "on"

    paused = admin.post("/api/switch", json={"on": False}).json()                            # Disconnect and Connect keep the choice
    assert paused["status"]["intercept"]["on"] is False
    again = admin.post("/api/switch", json={"on": True}).json()
    assert again["resumed"] is True and again["status"]["intercept"]["on"] is True and engine.read_settings(app.state.ctx.store)["apis"] is False

    r = admin.post("/api/intercept", json={"sites": {"chatgpt": False}})                     # switched off again: nothing is opened
    assert r.json()["intercept"]["on"] is False and app.state.switch.state()["opening"] is False


def test_a_site_stays_off_when_the_certificate_cannot_be_trusted(running, home):
    admin = running
    app = admin.app_
    admin.post("/api/switch", json={"on": True})
    app.state.switch.system.save(fail_trust=True)                                            # the person cancels the password dialog
    r = admin.post("/api/intercept", json={"sites": {"claude": True}})
    assert r.status_code == 409 and "cancelled" in r.json()["error"]
    assert engine.read_settings(app.state.ctx.store)["sites"]["claude"] is False             # nothing is left on that cannot work
    assert engine.read_settings(app.state.ctx.store)["on"] is False and admin.get("/api/switch").json()["on"] is True
