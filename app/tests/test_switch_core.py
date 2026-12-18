# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The Switch itself: on, off, and the status. The machine is a SandboxSystem (a JSON file), so nothing real
changes; a guard fixture makes any stray real command fail the test instead of running."""
import json
import os
import stat

import pytest

from extratunnel import switch
from extratunnel.guard import catalogue
from extratunnel.guard import system as guard_system
from extratunnel.store import Store

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")


GW = "http://127.0.0.1:8787"
CORP = "https://llm.corp.example/anthropic"
WPAD = {"url": "http://corp.example/wpad.dat", "enabled": True}


@pytest.fixture(autouse=True)
def nothing_real(monkeypatch, home, tmp_path):
    def refuse(args, **kw):
        raise AssertionError("a test tried to run a real command: %r" % (args,))
    monkeypatch.setattr(switch.subprocess, "run", refuse)
    monkeypatch.setattr(guard_system.subprocess, "run", refuse)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))          # no test may see or edit a real shell profile
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "user"))       # Windows finds the home folder here
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.delenv("EXTRATUNNEL_SWITCH_SYSTEM", raising=False)
    monkeypatch.setattr(switch, "find_tool", lambda cmd: None)  # tools on the developer's own PATH do not count
    (tmp_path / "user").mkdir()


@pytest.fixture()
def sw(home):
    store = Store()
    store.run("INSERT INTO users(id,email,name,pw,role,created) VALUES('u_admin','owner@example.com','Owner','x','admin',1)")
    return switch.Switch(store, system=switch.SandboxSystem(), live=switch.Live(server=True, guard_running=True))


def surface(status, sid):
    return next(s for s in status["surfaces"] if s["id"] == sid)


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


# ---------------------------------------------------------------------------- on
def test_on_makes_two_tokens_sets_the_variables_and_turns_guard_on(sw, home):
    result = sw.turn_on(GW, "u_admin")
    assert result["ok"] and not result.get("dry_run")
    rows = sw.store.all("SELECT name, profile, user_id FROM tokens ORDER BY profile")
    assert [(r["profile"], r["user_id"]) for r in rows] == [("agent", "u_admin"), ("chat", "u_admin")]
    tokens = sw.tokens()
    base = "%s/t/%s" % (GW, tokens["agent"])
    machine = sw.system.load()
    assert machine["env"] == {"ANTHROPIC_BASE_URL": base, "OPENAI_BASE_URL": base + "/v1", "OPENAI_API_BASE": base + "/v1"}
    assert machine["pac"] == {"url": GW + "/proxy.pac", "enabled": True}
    for name in ("switch-tokens.json", "switch-state.json", "env.sh", "env.ps1", "env.fish"):
        assert mode(home / name) == (0o600 if os.name != "nt" else 0o666), name                       # they hold the raw token
    assert "export ANTHROPIC_BASE_URL='%s'" % base in (home / "env.sh").read_text()
    assert "$env:OPENAI_BASE_URL = '%s/v1'" % base in (home / "env.ps1").read_text()
    assert "set -gx OPENAI_API_BASE '%s/v1'" % base in (home / "env.fish").read_text()
    setting = sw.store.get_setting("switch")
    assert setting["on"] is True and setting["gateway"] == GW and setting["vars"] == list(switch.BASE_VARS)
    kinds = [e["kind"] for e in sw.store.all("SELECT kind FROM events ORDER BY id")]
    assert kinds.count("token_created") == 2 and kinds[-1] == "switch_on"
    assert tokens["agent"] not in json.dumps(result["plan"])           # a plan never prints a whole token


def test_the_tokens_really_open_the_gateway(home, monkeypatch):
    from fastapi.testclient import TestClient
    from extratunnel.server import create_app
    app = create_app()
    s = app.state.switch
    s.system, s.live = switch.SandboxSystem(), switch.Live(server=True, guard_running=True)
    with TestClient(app) as c:
        c.headers.update({"X-ET": "1"})
        assert c.post("/api/auth/signup", json={"email": "owner@example.com", "name": "O", "password": "correct horse battery"}).status_code == 200
        s.turn_on("http://testserver")
        env = s.system.load()["env"]
        assert TestClient(app).get(env["ANTHROPIC_BASE_URL"].replace("http://testserver", "") + "/v1/models").status_code == 200
        assert TestClient(app).get(env["OPENAI_BASE_URL"].replace("http://testserver", "") + "/models").status_code == 200
        assert TestClient(app).get("/t/et_wrong/v1/models").status_code == 401
        assert c.get("/api/x/status", headers={"X-ExtraTunnel-Token": s.tokens()["chat"]}).json()["mode"] == "strict"


def test_off_puts_back_exactly_what_was_there_and_keeps_the_tokens(sw, home):
    sw.system.save(env={"ANTHROPIC_BASE_URL": CORP, "UNRELATED": "stays"}, pac=dict(WPAD))
    before = sw.system.load()
    sw.turn_on(GW, "u_admin")
    assert sw.system.load()["env"]["ANTHROPIC_BASE_URL"].startswith(GW)
    tokens = sw.tokens()
    result = sw.turn_off("u_admin")
    assert result["ok"] and "Automatic proxy setting put back" in result["changed"]
    assert sw.system.load() == before                                   # the old address is back, nothing else moved
    assert not any((home / n).exists() for n in ("env.sh", "env.ps1", "env.fish", "switch-state.json", "guard-os-proxy.json"))
    assert sw.tokens() == tokens and (home / "switch-tokens.json").exists()
    assert sw.store.get_setting("switch")["on"] is False
    assert sw.store.one("SELECT kind FROM events ORDER BY id DESC LIMIT 1")["kind"] == "switch_off"


def test_a_second_on_does_not_forget_what_was_there_before_the_first(sw):
    sw.system.save(env={"OPENAI_BASE_URL": "https://old.example/v1"}, pac=dict(WPAD))
    sw.turn_on(GW)
    sw.turn_on(GW)
    sw.turn_on("http://127.0.0.1:9000")                                  # the gateway moved to another port
    assert sw.system.load()["env"]["OPENAI_BASE_URL"].startswith("http://127.0.0.1:9000/t/et_")
    sw.turn_off()
    assert sw.system.load()["env"] == {"OPENAI_BASE_URL": "https://old.example/v1"}
    assert sw.system.load()["pac"] == WPAD


def test_on_is_refused_without_guard_and_changes_nothing(sw, home):
    sw.live = switch.Live(server=True, guard_running=False, guard_error="Could not listen on 127.0.0.1:8788 (Address already in use).")
    with pytest.raises(switch.SwitchError) as err:
        sw.turn_on(GW)
    assert "without Guard" in str(err.value) and "Address already in use" in str(err.value) and "extratunnel up" in str(err.value)
    sw.live = switch.Live(server=False)
    with pytest.raises(switch.SwitchError, match="not running"):
        sw.turn_on(GW)
    assert sw.system.load() == {} and sw.tokens() == {} and not (home / "env.sh").exists()
    assert sw.store.one("SELECT COUNT(*) AS n FROM tokens")["n"] == 0
    assert not (sw.store.get_setting("switch") or {}).get("on")


def test_on_needs_an_account(home):
    s = switch.Switch(Store(), system=switch.SandboxSystem(), live=switch.Live(server=True, guard_running=True))
    with pytest.raises(switch.SwitchError, match="create the first account"):
        s.turn_on(GW)
    assert s.system.load() == {}


@pytest.mark.parametrize("fault", [{"fail_guard": True}, {"fail_env": ["OPENAI_API_BASE"]}])
def test_a_failure_half_way_is_rolled_back(sw, home, fault):
    sw.system.save(env={"ANTHROPIC_BASE_URL": CORP}, pac=dict(WPAD), **fault)
    with pytest.raises(switch.SwitchError) as err:
        sw.turn_on(GW)
    assert "Nothing is left half on" in str(err.value)
    machine = sw.system.load()
    assert machine["env"] == {"ANTHROPIC_BASE_URL": CORP} and machine["pac"] == WPAD
    assert not any((home / n).exists() for n in ("env.sh", "env.ps1", "env.fish", "switch-state.json"))
    assert not (sw.store.get_setting("switch") or {}).get("on")
    assert sw.status(GW)["state"] == "off"


def test_off_leaves_alone_a_variable_someone_else_changed(sw):
    sw.turn_on(GW)
    env = sw.system.load()["env"]
    sw.system.save(env={**env, "OPENAI_BASE_URL": "https://mine.example/v1"})
    result = sw.turn_off()
    assert sw.system.load()["env"] == {"OPENAI_BASE_URL": "https://mine.example/v1"}
    assert any("OPENAI_BASE_URL was changed by something else" in n for n in result["notes"])


def test_off_with_nothing_saved_changes_nothing(sw):
    sw.system.save(env={"ANTHROPIC_BASE_URL": CORP}, pac=dict(WPAD))
    result = sw.turn_off()
    assert result["changed"] == [] and "nothing saved" in result["notes"][0]
    assert sw.system.load()["env"] == {"ANTHROPIC_BASE_URL": CORP} and sw.system.load()["pac"] == WPAD


def test_off_does_not_undo_a_guard_that_was_turned_on_by_hand(sw, home):
    """`extratunnel guard on` keeps its own record. The switch only undoes a Guard it turned on."""
    be = sw.system.guard_backend()
    guard_system.save_previous(be, be.read(), GW + "/proxy.pac")
    be.apply(GW + "/proxy.pac")
    sw.turn_off()
    assert sw.system.load()["pac"]["enabled"] is True and (home / "guard-os-proxy.json").exists()


def test_dry_run_changes_nothing(sw, home):
    plan = sw.turn_on(GW, dry_run=True, install_shell=True)
    assert plan["dry_run"] and sw.system.load() == {} and sw.tokens() == {}
    assert sw.store.one("SELECT COUNT(*) AS n FROM tokens")["n"] == 0 and not (home / "env.sh").exists()
    what = [p["what"] for p in plan["plan"]]
    assert any("Create a gateway token" in w for w in what) and any(".zshrc" in w for w in what)
    assert ["(sandbox)", "set-auto-proxy", GW + "/proxy.pac"] in [p.get("cmd") for p in plan["plan"]]
    sw.turn_on(GW)
    machine = sw.system.load()
    plan = sw.turn_off(dry_run=True)
    assert plan["dry_run"] and sw.system.load() == machine and (home / "env.sh").exists()
    assert sw.store.get_setting("switch")["on"] is True
    assert [p["what"] for p in plan["plan"]][-1] == "Record that the switch is off"


# ---------------------------------------------------------------------------- shell profile: only when asked
def test_the_shell_profile_is_only_touched_with_install_shell_and_restored_exactly(sw, tmp_path, home):
    rc = tmp_path / "user" / ".zshrc"
    original = "export PATH=$HOME/bin:$PATH\nalias ll='ls -l'"                 # no newline at the end, on purpose
    rc.write_text(original)
    sw.turn_on(GW)
    assert rc.read_text() == original
    sw.turn_off()
    sw.turn_on(GW, install_shell=True)
    text = rc.read_text()
    assert text.startswith(original) and switch.PROFILE_BEGIN in text and str(home / "env.sh") in text
    sw.turn_on(GW, install_shell=True)                                         # again: the line is not added twice
    assert rc.read_text().count(switch.PROFILE_BEGIN) == 1
    sw.turn_off()
    assert rc.read_text() == original


def test_fish_gets_its_own_line(monkeypatch, tmp_path, home):
    monkeypatch.setenv("SHELL", "/opt/homebrew/bin/fish")
    path, kind = switch.shell_profiles()[0]
    assert path == tmp_path / "user" / ".config" / "fish" / "config.fish" and kind == "fish"
    assert switch.shell_line("fish") == 'test -f "%s"; and source "%s"' % (home / "env.fish", home / "env.fish")


# ---------------------------------------------------------------------------- the optional terminal proxy
def test_terminal_proxy_is_opt_in_and_undone(sw):
    sw.live.proxy_address = "127.0.0.1:8788"
    sw.turn_on(GW)
    assert "HTTPS_PROXY" not in sw.system.load()["env"]
    sw.turn_on(GW, terminal_proxy=True)
    env = sw.system.load()["env"]
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:8788" and env["NO_PROXY"] == "localhost,127.0.0.1,::1" and env["NODE_USE_ENV_PROXY"] == "1"
    assert sw.status(GW)["terminal_proxy"] is True
    sw.turn_on(GW)                                                           # on again without it: the proxy variables go
    assert "HTTPS_PROXY" not in sw.system.load()["env"] and sw.status(GW)["terminal_proxy"] is False
    sw.turn_on(GW, terminal_proxy=True)
    sw.turn_off()
    assert sw.system.load()["env"] == {}


def test_terminal_proxy_does_not_replace_a_proxy_that_is_already_there(sw):
    sw.system.save(env={"HTTPS_PROXY": "http://proxy.corp.example:3128"})
    result = sw.turn_on(GW, terminal_proxy=True)
    assert sw.system.load()["env"]["HTTPS_PROXY"] == "http://proxy.corp.example:3128"
    assert any("already sends terminals through a proxy" in n for n in result["notes"])
    assert sw.status(GW)["terminal_proxy"] is False
    sw.turn_off()
    assert sw.system.load()["env"] == {"HTTPS_PROXY": "http://proxy.corp.example:3128"}


# ---------------------------------------------------------------------------- tokens
def test_a_revoked_token_is_replaced_and_the_other_kept(sw):
    first = sw.ensure_tokens("u_admin")
    assert sw.ensure_tokens("u_admin") == first
    sw.store.run("UPDATE tokens SET revoked=1 WHERE profile='agent'")
    assert set(sw.tokens()) == {"chat"}
    second = sw.ensure_tokens("u_admin")
    assert second["chat"] == first["chat"] and second["agent"] != first["agent"]
    sw.store.run("UPDATE users SET disabled=1")
    assert sw.tokens() == {}


# ---------------------------------------------------------------------------- status: never better than the truth
def test_status_off(sw):
    st = sw.status(GW)
    assert st["on"] is False and st["state"] == "off" and st["headline"] == "Off"
    assert {s["id"]: s["state"] for s in st["surfaces"]} == {"browser": "off", "terminal": "off", "sdk": "off", "desktop": "off",
                                                              "everything": "off", "phones": "not covered"}
    assert st["today"] == {"requests": 0, "kept": 0, "stopped": 0, "refused": 0, "blocked": 0}


def test_status_on_without_the_extension(sw):
    sw.turn_on(GW)
    st = sw.status(GW)
    assert st["on"] and st["state"] == "needs you" and st["headline"].startswith("On, but")
    browser = surface(st, "browser")
    assert browser["state"] == "needs you" and "Guard keeps ChatGPT, Claude and Gemini closed" in browser["sentence"]
    assert [s.get("copy") for s in browser["steps"]][1:] == [GW, sw.tokens()["chat"]]
    assert surface(st, "terminal")["state"] == "on" and surface(st, "sdk")["state"] == "on"
    desktop = surface(st, "desktop")
    assert (desktop["state"], desktop["label"]) == ("on", "Blocked") and "cannot be sealed" in desktop["sentence"]
    assert (surface(st, "everything")["state"], surface(st, "everything")["label"]) == ("on", "Blocking")
    assert surface(st, "phones")["state"] == "not covered"


def test_status_is_fully_on_only_when_every_surface_is(sw):
    sw.store.set_setting(catalogue.SETTING, {"mode": "enforce", "classes": {"web": "block", "api": "block", "block": "block"}, "hosts": {}})
    sw.turn_on(GW)
    sw.live.extension_age = 5.0
    st = sw.status(GW)
    assert [s["state"] for s in st["surfaces"] if s["id"] != "phones"] == ["on"] * 5
    assert st["state"] == "on" and st["headline"] == "On: AI on this computer goes through ExtraTunnel"


def test_with_the_extension_on_the_desktop_apps_are_reported_as_not_covered(sw):
    sw.turn_on(GW)
    sw.live.extension_age = 12.0
    st = sw.status(GW)
    assert surface(st, "browser")["state"] == "on" and "steps" not in surface(st, "browser")
    desktop = surface(st, "desktop")
    assert desktop["state"] == "not covered" and "unsealed" in desktop["sentence"] and "Copilot is blocked" in desktop["sentence"]
    assert st["state"] == "needs you" and "Desktop AI apps" in st["sub"]
    sw.live.extension_age = 500.0                                             # a stale check-in does not count
    assert surface(sw.status(GW), "browser")["state"] == "needs you"


def test_a_member_sees_the_state_but_not_the_tokens(sw):
    sw.turn_on(GW)
    st = sw.status(GW, user={"id": "u_m", "role": "member"})
    assert st["can_flip"] is False
    assert sw.tokens()["chat"] not in json.dumps(st) and sw.tokens()["agent"] not in json.dumps(st)
    assert surface(st, "browser")["steps"][2]["copy"] is None
    setup = sw.setup(GW, secrets_ok=False)
    assert setup["browser_token"] is None and setup["env"] is None and "admin" in setup["note"]
    assert sw.setup(GW)["env"]["OPENAI_BASE_URL"] == "%s/t/%s/v1" % (GW, sw.tokens()["agent"])


def test_status_notices_when_the_setting_is_gone_after_a_restart(sw):
    sw.turn_on(GW)
    sw.system.save(env={})                                                    # what a logout does to launchd's environment
    sw._cache.clear()
    st = sw.status(GW)
    term = surface(st, "terminal")
    assert term["state"] == "needs you" and "lost when you log out or restart" in term["sentence"] and term["tools"] == []
    assert surface(st, "sdk")["state"] == "needs you" and st["state"] == "needs you"


def test_status_notices_guard_that_is_not_in_place(sw):
    sw.turn_on(GW)
    sw.system.save(pac={"url": None, "enabled": False})                      # someone cleared the proxy setting by hand
    sw._cache.clear()
    st = sw.status(GW)
    assert surface(st, "everything")["state"] == "needs you" and "does not point at Guard" in surface(st, "everything")["sentence"]
    assert surface(st, "desktop")["state"] == "needs you" and "nothing is blocking them" in surface(st, "desktop")["sentence"]
    assert "Nothing is closing these sites" in surface(st, "browser")["sentence"]
    sw.system.save(pac={"url": GW + "/proxy.pac", "enabled": True})
    sw.store.set_setting(catalogue.SETTING, {"mode": "monitor", "classes": {}, "hosts": {}})
    sw._cache.clear()
    assert "monitor" in surface(sw.status(GW), "everything")["sentence"]
    sw.store.set_setting(catalogue.SETTING, {})
    sw.live = switch.Live(server=True, guard_running=False)
    sw._cache.clear()
    assert "running without Guard" in surface(sw.status(GW), "everything")["sentence"]
    sw.live = switch.Live(server=False)
    st = sw.status(GW)
    assert "not running" in surface(st, "everything")["sentence"] and surface(st, "browser")["state"] == "needs you"


def test_today_counts_receipts_and_guard_blocks_since_midnight(sw):
    import time
    now = int(time.time())
    for n, (verdict, ts, sealed) in enumerate([("pass", now, {"NAME": 2, "ID": 1}), ("blocked", now, {}), ("pass", now - 3 * 86400, {"NAME": 9})]):
        sw.store.run("INSERT INTO receipts(id,ts,user_id,surface,verdict,body,hash,sig) VALUES(?,?,?,?,?,?,?,?)",
                     ("r%d" % n, ts, "u_admin" if n else "u_other", "chat", verdict, json.dumps({"sealed": sealed}), "h", "s"))
    sw.store.event("guard", None, host="api.openai.com", klass="api", action="block", count=4)
    sw.store.event("guard", None, host="x.example", klass="api", action="monitor", count=7)
    assert sw.today() == {"requests": 2, "kept": 3, "stopped": 1, "refused": 4, "blocked": 5}
    assert sw.today("u_admin")["requests"] == 1


# ---------------------------------------------------------------------------- coding tools
def tools_with(sw, monkeypatch, found, proxied=False):
    monkeypatch.setattr(switch, "find_tool", lambda cmd: "/usr/local/bin/" + cmd if cmd in found else None)
    sw.turn_on(GW, terminal_proxy=proxied)
    sw._cache.clear()
    term = surface(sw.status(GW), "terminal")
    return term, {t["cmd"]: t for t in term["tools"]}


def test_tools_that_follow_the_setting(sw, monkeypatch):
    term, tools = tools_with(sw, monkeypatch, {"claude", "aider"})
    assert term["state"] == "on" and term["label"] == "Sealed"
    assert tools["claude"]["state"] == "on" and "ANTHROPIC_BASE_URL" in tools["claude"]["sentence"]
    assert tools["aider"]["state"] == "on" and "OPENAI_API_BASE" in tools["aider"]["sentence"]


def test_no_tool_is_called_sealed_while_the_switch_is_off(sw, monkeypatch):
    monkeypatch.setattr(switch, "find_tool", lambda cmd: "/usr/local/bin/" + cmd)
    sw.ensure_tokens("u_admin")
    assert surface(sw.status(GW), "terminal")["tools"] == []
    sw.turn_on(GW)
    sw.turn_off()
    assert surface(sw.status(GW), "terminal")["tools"] == []


def test_codex_needs_its_own_settings_line(sw, monkeypatch, tmp_path):
    term, tools = tools_with(sw, monkeypatch, {"claude", "codex"})
    line = 'openai_base_url = "%s/t/%s/v1"' % (GW, sw.tokens()["agent"])
    assert term["state"] == "needs you" and term["label"] == "Partly covered" and "Not sealed yet: Codex" in term["sentence"]
    assert tools["codex"]["state"] == "needs you" and tools["codex"]["steps"][0]["copy"] == line
    cfg = tmp_path / "user" / ".codex"
    cfg.mkdir()
    (cfg / "config.toml").write_text('model = "gpt-5"\n' + line + "\n")
    sw._cache.clear()
    term = surface(sw.status(GW), "terminal")
    assert term["state"] == "on" and {t["cmd"]: t["state"] for t in term["tools"]} == {"claude": "on", "codex": "on"}


def test_tools_that_cannot_be_sealed_are_not_called_covered(sw, monkeypatch):
    term, tools = tools_with(sw, monkeypatch, {"gemini", "cursor-agent"})
    assert term["state"] == "needs you" and term["label"] == "Needs you"
    assert tools["gemini"]["state"] == "not covered" and tools["cursor-agent"]["state"] == "not covered"
    assert term["steps"][0]["copy"] == "extratunnel switch on --terminal-proxy"


def test_with_the_terminal_proxy_cursor_is_blocked_and_gemini_stays_unconfirmed(sw, monkeypatch):
    term, tools = tools_with(sw, monkeypatch, {"gemini", "cursor-agent"}, proxied=True)
    assert (tools["cursor-agent"]["state"], tools["cursor-agent"]["label"]) == ("on", "Blocked")
    assert tools["gemini"]["state"] == "not covered" and "does not say" in tools["gemini"]["sentence"]
    assert term["state"] == "needs you" and "steps" not in term


def test_a_claude_settings_file_that_overrides_the_address_is_reported(sw, monkeypatch, tmp_path):
    folder = tmp_path / "user" / ".claude"
    folder.mkdir()
    (folder / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://other.example"}}))
    term, tools = tools_with(sw, monkeypatch, {"claude"})
    assert tools["claude"]["state"] == "needs you" and "settings file wins" in tools["claude"]["sentence"]
    assert tools["claude"]["steps"][0]["copy"] == "%s/t/%s" % (GW, sw.tokens()["agent"])
    (folder / "settings.json").write_text(json.dumps({"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}))
    sw._cache.clear()
    claude = surface(sw.status(GW), "terminal")["tools"][0]
    assert claude["state"] == "not covered" and "CLAUDE_CODE_USE_BEDROCK" in claude["sentence"]
    (folder / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "%s/t/%s" % (GW, sw.tokens()["agent"])}}))
    sw._cache.clear()
    assert surface(sw.status(GW), "terminal")["tools"][0]["state"] == "on"


# ---------------------------------------------------------------------------- small pieces
def test_mask_and_env_values():
    assert switch.mask("http://x/t/et_abcdefghijklmnop/v1") == "http://x/t/et_abcdef…/v1"
    assert switch.env_values("http://h:1/", "et_t") == {"ANTHROPIC_BASE_URL": "http://h:1/t/et_t", "OPENAI_BASE_URL": "http://h:1/t/et_t/v1",
                                                         "OPENAI_API_BASE": "http://h:1/t/et_t/v1"}


def test_a_server_never_keeps_the_switchs_own_variables(sw, home):
    env = {"ANTHROPIC_BASE_URL": "http://127.0.0.1:8787/t/et_abc", "OPENAI_BASE_URL": "http://localhost:8787/t/et_abc/v1",
           "OPENAI_API_BASE": "https://api.corp.example/v1", "HTTPS_PROXY": "http://proxy.corp.example:3128", "PATH": "/bin"}
    assert switch.scrub_own_environment(env) == ["ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"]
    assert env == {"OPENAI_API_BASE": "https://api.corp.example/v1", "HTTPS_PROXY": "http://proxy.corp.example:3128", "PATH": "/bin"}
    sw.live.proxy_address = "127.0.0.1:8788"
    sw.turn_on(GW, terminal_proxy=True)
    env = {"HTTPS_PROXY": "http://127.0.0.1:8788", "NODE_USE_ENV_PROXY": "1", "PATH": "/bin"}
    switch.scrub_own_environment(env)
    assert env == {"PATH": "/bin"}


def test_local_key_is_private_and_stable(home):
    key = switch.local_key()
    assert len(key) > 30 and switch.local_key() == key and mode(home / "switch-local.key") == (0o600 if os.name != "nt" else 0o666)
