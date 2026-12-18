# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Turned on but silently not sealing: the per-provider edge cases (docs/beta-test-report.md, "Per-provider edge cases").

Each test is one way a person could believe an app is protected while its traffic is sent unsealed or never reaches
the tunnel: a second switch (ChatGPT's signed-in part), a browser keeping old proxy rules, a tool that skips its
address setting (Codex signed in with ChatGPT), and the headline saying "Needs you" for a choice made by design.
The machine is a SandboxSystem (a JSON file); any stray real command fails the test."""
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from extratunnel import apps, switch
from extratunnel.guard import system as guard_system
from extratunnel.intercept import ca, page, sites
from extratunnel.intercept import engine as intercept_engine
from extratunnel.store import Store

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "desktop"))
from extratunnel_desktop import core  # noqa: E402

GW = "http://127.0.0.1:8787"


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
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "user" / ".codex"))
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.setenv("EXTRATUNNEL_SWITCH_SYSTEM", "sandbox")
    monkeypatch.setattr(switch, "find_tool", lambda cmd: None)
    monkeypatch.setattr(apps, "_app_present", lambda name: False)
    (tmp_path / "user").mkdir()


@pytest.fixture()
def sw(home):
    store = Store()
    store.run("INSERT INTO users(id,email,name,pw,role,created) VALUES('u_admin','owner@example.com','Owner','x','admin',1)")
    return switch.Switch(store, system=switch.SandboxSystem(), live=switch.Live(server=True, guard_running=True, intercept=True))


# ----------------------------------------------------------------------------- the signed-in part follows the choice
def test_choosing_chatgpt_turns_its_signed_in_part_on_even_when_the_site_was_already_on():
    out = apps.plan(["chatgpt"], sites_now={"chatgpt": True}, signed_in_now={"chatgpt": False})
    assert out["sites"] == {} and out["signed_in"] == {"chatgpt": True}
    assert apps.plan(["chatgpt"], {"chatgpt": True}, None, {"chatgpt": True})["signed_in"] == {}
    assert apps.plan([], {"chatgpt": True}, None, {"chatgpt": True}) ["signed_in"] == {"chatgpt": False}


def test_claude_and_gemini_have_no_second_switch_and_say_signed_in_is_not_checked():
    out = apps.plan(["claude", "gemini"], {}, None, {})
    assert out["sites"] == {"claude": True, "gemini": True} and out["signed_in"] == {}
    assert not sites.SITES["claude"].get("signed_in") and not sites.SITES["gemini"].get("signed_in")
    status = {"on": True, "intercept": {"running": True, "sites": {"claude": True, "gemini": True}, "pages": {}}}
    for app_id, name in (("claude", "Claude"), ("gemini", "Gemini")):
        tile = apps.one(apps.BY_ID[app_id], status)
        assert tile["state"] == apps.PROTECTED
        assert "Sealing for signed-in %s is not checked on the real site yet" % name in tile["caveat"]
    assert "not sealed" in apps.one(apps.BY_ID["gemini"], status)["caveat"]         # uploads go to an uncatalogued host


def test_post_apps_sets_the_signed_in_part_for_a_site_that_was_already_on(client):
    store = client.app.state.ctx.store
    intercept_engine.write_settings(store, sites={"chatgpt": True})
    assert page.read_options(store)["signed_in"]["chatgpt"] is False
    r = client.post("/api/apps", json={"chosen": ["chatgpt"]})
    assert r.status_code == 200, r.text
    assert r.json()["plan"]["signed_in"] == {"chatgpt": True}
    assert page.read_options(store)["signed_in"]["chatgpt"] is True
    client.post("/api/apps", json={"chosen": []})
    assert page.read_options(store)["signed_in"]["chatgpt"] is False


def test_a_signed_in_chatgpt_left_unsealed_is_a_real_needs_you_with_the_line_that_fixes_it():
    status = {"on": True, "intercept": {"running": True, "sites": {"chatgpt": True},
                                        "pages": {"chatgpt": {"signed_in": False}}}}
    tile = apps.one(apps.BY_ID["chatgpt"], status)
    assert tile["state"] == apps.NEEDS and "unsealed" in tile["sentence"]
    assert tile["todo"]["copy"] == "extratunnel switch sites --signed-in chatgpt"


# ----------------------------------------------------------------------------- turned on, but nothing arrives
class _It:
    def __init__(self, store, on=True):
        self.ctx, self.cfg = SimpleNamespace(store=store), {"on": on, "sites": {"chatgpt": True}}

    def settings(self):
        return self.cfg


def test_a_site_on_for_a_minute_with_nothing_arriving_is_said(home, monkeypatch):
    pages = page.Pages(_It(Store()))
    t = [1000.0]
    monkeypatch.setattr(page.time, "time", lambda: t[0])
    assert pages.status()["chatgpt"]["nothing_arrived"] is False                      # just turned on
    t[0] += page.QUIET_AFTER + 1
    first = pages.status()["chatgpt"]
    assert first["nothing_arrived"] is True and first["last_request"] is None
    pages.arrive("chatgpt")
    assert pages.status()["chatgpt"]["nothing_arrived"] is False                      # a request reached the tunnel
    pages.it.cfg["on"] = False                                                        # off and on again: the clock starts over
    pages.status()
    pages.it.cfg["on"] = True
    t[0] += 1
    assert pages.status()["chatgpt"]["nothing_arrived"] is False


def test_the_home_tile_and_the_panel_say_reload_the_browser():
    status = {"on": True, "state": "on", "stance": {"id": "protect"}, "surfaces": [],
              "intercept": {"running": True, "sites": {"chatgpt": True}, "pages": {"chatgpt": {"signed_in": True, "nothing_arrived": True}}}}
    tile = apps.one(apps.BY_ID["chatgpt"], status)
    assert tile["state"] == apps.PROTECTED
    assert tile["hint"] == "Reload or restart your browser so ChatGPT goes through ExtraTunnel."
    status["apps"] = {"apps": [dict(tile, chosen=True)]}
    model = core.panel_model({"reachable": True, "status": status})
    assert model["state"] == "Connected" and model["sub"] == tile["hint"]
    # a page opened before ExtraTunnel was ready has its messages let through: reload that page
    status["intercept"]["pages"]["chatgpt"] = {"signed_in": True, "let_through": 2, "page_fresh": False}
    assert "Reload the ChatGPT page" in apps.one(apps.BY_ID["chatgpt"], status)["hint"]


# ----------------------------------------------------------------------------- the PAC address changes with the rules
def test_pac_helpers_ignore_the_version():
    assert guard_system.versioned(GW + "/proxy.pac", 3) == GW + "/proxy.pac?v=3"
    assert guard_system.versioned(GW + "/proxy.pac?v=3", 0) == GW + "/proxy.pac"
    assert guard_system.same_pac(GW + "/proxy.pac?v=9", GW + "/proxy.pac")
    assert not guard_system.same_pac("http://other/proxy.pac", GW + "/proxy.pac")
    mac = guard_system.MacOS()
    assert mac.points_at({"Wi-Fi": {"url": GW + "/proxy.pac?v=2", "enabled": True}}, GW + "/proxy.pac")
    assert guard_system.Windows().points_at({"AutoConfigURL": GW + "/proxy.pac?v=2"}, GW + "/proxy.pac")


def test_every_change_of_rules_repoints_the_setting_so_browsers_fetch_them(sw):
    sw.turn_on(GW, "u_admin")
    assert sw.system.load()["pac"]["url"] == GW + "/proxy.pac"                       # a fresh address: browsers fetch it
    sw.pause("u_admin")                                                              # the rules now answer DIRECT
    assert sw.system.load()["pac"] == {"url": GW + "/proxy.pac?v=1", "enabled": True}
    sw.turn_on(GW, "u_admin")                                                        # connect again, no password
    assert sw.system.load()["pac"]["url"] == GW + "/proxy.pac?v=2"
    sw._proxy_mode_changed()                                                         # nothing changed: not touched
    assert sw.system.load()["pac"]["url"] == GW + "/proxy.pac?v=2"
    assert sw.status(GW)["pac_refresh"]["stale"] is False


def test_when_the_setting_cannot_be_changed_the_status_says_reload_instead(sw):
    sw.turn_on(GW, "u_admin")
    data = sw.system.load()
    data["fail_guard"] = True
    sw.system.path.write_text(json.dumps(data), encoding="utf-8")
    sw.pause("u_admin")
    assert sw.system.load()["pac"]["url"] == GW + "/proxy.pac"                       # refused; no password is asked
    st = sw.status(GW)
    assert st["pac_refresh"]["stale"] is True
    st.update(on=True, intercept={"running": True, "sites": {"chatgpt": True}, "pages": {"chatgpt": {"signed_in": True}}})
    assert apps.one(apps.BY_ID["chatgpt"], st)["hint"].startswith("Reload or restart your browser")


# ----------------------------------------------------------------------------- tools that skip their address setting
VALUES = {"ANTHROPIC_BASE_URL": GW + "/x", "OPENAI_BASE_URL": GW + "/x/v1"}


def test_codex_signed_in_with_chatgpt_is_said_not_covered(tmp_path):
    root = tmp_path / "user" / ".codex"
    root.mkdir(parents=True)
    (root / "config.toml").write_text('openai_base_url = "%s"\n' % VALUES["OPENAI_BASE_URL"], encoding="utf-8")
    (root / "auth.json").write_text(json.dumps({"OPENAI_API_KEY": "sk-test", "tokens": None}), encoding="utf-8")
    assert switch.tool_report("codex", "Codex", "/x/codex", VALUES, True, False)["state"] == switch.ON
    (root / "auth.json").write_text(json.dumps({"OPENAI_API_KEY": None, "tokens": {"id_token": "x"}}), encoding="utf-8")
    out = switch.tool_report("codex", "Codex", "/x/codex", VALUES, True, False)
    assert out["state"] == switch.NOT_COVERED and "chatgpt.com" in out["sentence"] and "API key" in out["sentence"]
    through = switch.tool_report("codex", "Codex", "/x/codex", VALUES, True, True, chat_sites={"chatgpt": True})
    assert through["state"] == switch.ON                                               # terminal proxy + ChatGPT sealing


# ----------------------------------------------------------------------------- the headline rule
def _terminal(sw):
    return next(s for s in sw.status(GW)["surfaces"] if s["id"] == "terminal")


def test_tools_not_covered_by_design_do_not_make_the_terminal_need_you(sw, monkeypatch):
    monkeypatch.setattr(switch, "find_tool", lambda cmd: "/usr/local/bin/" + cmd if cmd in ("claude", "gemini", "cursor-agent") else None)
    sw.turn_on(GW, "u_admin")
    term = _terminal(sw)
    assert term["state"] == switch.ON and term["label"] == "Partly covered" and "Gemini CLI" in term["sentence"]
    monkeypatch.setenv("EXTRATUNNEL_STANCE", "enforce")                               # under Enforce they are a real gap
    sw._cache.clear()
    assert _terminal(sw)["state"] == switch.NEEDS


def test_desktop_headline_needs_you_only_for_real_problems():
    base = {"on": True, "state": "on", "stance": {"id": "protect"}, "surfaces": []}
    watched = dict(base, apps={"apps": [{"name": "Cursor", "chosen": True, "state": "watched"},
                                        {"name": "Gemini CLI", "chosen": True, "state": "uncovered"}]})
    assert core.headline({"reachable": True, "status": watched}) == "Connected"
    needs = dict(base, apps={"apps": [{"name": "ChatGPT", "chosen": True, "state": "needs you"}]})
    assert core.headline({"reachable": True, "status": needs}) == "Needs you"
    assert "ChatGPT" in core.panel_model({"reachable": True, "status": needs})["sub"]
