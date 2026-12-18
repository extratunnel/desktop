# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Stage 3: one-step setup (your apps -> what is switched on), the mode menu's role rules, safe custom patterns,
and the gateway deciding "refuse or pass" by the person's own policy."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from extratunnel import apps, switch, team
from extratunnel.guard import system as guard_system
from extratunnel.intercept import engine as intercept_engine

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
    monkeypatch.setattr(switch, "find_tool", lambda cmd: "/usr/local/bin/" + cmd if cmd in ("claude", "codex") else None)
    monkeypatch.setattr(apps, "_app_present", lambda name: False)
    (tmp_path / "user").mkdir()


def join_as(app, owner, email, role="member", group_id=None):
    code = owner.post("/api/team/invites", json={"email": email, "role": role, "group_id": group_id}).json()["code"]
    c = TestClient(app)
    c.headers.update({"X-ET": "1"})
    assert c.post("/api/auth/signup", json={"email": email, "name": email.split("@")[0], "password": PW, "invite": code}).status_code == 200
    return c


# ----------------------------------------------------------------------------- which do you use?
def test_detected_tools_are_ticked_and_chat_sites_never_are(client):
    body = client.get("/api/apps").json()
    assert body["detected"] == ["claude-code", "codex"] and body["chosen"] == ["claude-code", "codex"]
    assert [a["id"] for a in body["catalogue"]] == [a["id"] for a in apps.CATALOGUE]
    says = {a["id"]: a["today"] for a in body["catalogue"]}
    assert says["cursor"] == "watched" and says["gemini-cli"] == "uncovered" and says["chatgpt"] == "sealed"
    assert body["can_change"] is True and body["done"] is False


def test_choosing_coding_tools_switches_no_site_on(client):
    r = client.post("/api/apps", json={"chosen": ["claude-code", "codex", "sdk"], "done": True})
    assert r.status_code == 200, r.text
    assert r.json()["plan"] == {"sites": {}, "signed_in": {}, "certificate": False, "lines": [
        "Coding tools and apps get ExtraTunnel's address in their settings when you turn it on."]}
    assert not any(intercept_engine.read_settings(client.app.state.ctx.store)["sites"].values())
    again = client.get("/api/apps").json()
    assert again["chosen"] == ["claude-code", "codex", "sdk"] and again["done"] is True


def test_choosing_a_chat_site_turns_its_sealing_on_and_says_the_password_is_asked_once(client):
    dry = client.post("/api/apps", json={"chosen": ["claude-code", "chatgpt"], "dry_run": True}).json()["plan"]
    assert dry["sites"] == {"chatgpt": True} and dry["certificate"] is True
    assert any("password once" in line for line in dry["lines"])
    assert not intercept_engine.read_settings(client.app.state.ctx.store)["sites"]["chatgpt"]          # dry run: nothing changed
    assert client.post("/api/apps", json={"chosen": ["claude-code", "chatgpt"]}).status_code == 200
    sites = intercept_engine.read_settings(client.app.state.ctx.store)["sites"]
    assert sites["chatgpt"] is True and sites["claude"] is False and sites["gemini"] is False
    # and taking it off the list switches its sealing off again
    assert client.post("/api/apps", json={"chosen": ["claude-code"]}).json()["plan"]["sites"] == {"chatgpt": False}
    assert intercept_engine.read_settings(client.app.state.ctx.store)["sites"]["chatgpt"] is False


def test_apps_route_checks_input_and_role(client, app):
    assert client.post("/api/apps", json={"chosen": ["nope"]}).status_code == 400
    assert client.post("/api/apps", json={"chosen": "claude-code"}).status_code == 400
    member = join_as(app, client, "sam@example.com")
    assert member.get("/api/apps").status_code == 200 and member.get("/api/apps").json()["can_change"] is False
    assert member.post("/api/apps", json={"chosen": []}).status_code == 403
    assert TestClient(app).get("/api/apps").status_code == 401


def test_app_states_follow_the_switch_and_the_mode():
    found = ["claude-code"]
    off = {"on": False, "surfaces": []}
    assert apps.one(apps.BY_ID["claude-code"], off, found)["state"] == apps.OFF
    on = {"on": True, "stance": {"id": "protect"}, "intercept": {"sites": {"chatgpt": True}, "running": True},
          "surfaces": [{"id": "terminal", "state": "on", "tools": [
              {"cmd": "claude", "state": "on", "label": "Sealed"},
              {"cmd": "codex", "state": "needs you", "label": "Needs you", "steps": [{"text": "Line for ~/.codex/config.toml", "copy": 'openai_base_url = "x"'}]}]},
              {"id": "sdk", "state": "on"}, {"id": "everything", "state": "on"}]}
    got = {a["id"]: a for a in (dict(apps.one(x, on, found)) for x in apps.CATALOGUE)}
    assert got["claude-code"]["state"] == apps.PROTECTED and got["claude-code"]["label"] == "Protected"
    assert got["codex"]["state"] == apps.NEEDS and got["codex"]["todo"]["copy"] == 'openai_base_url = "x"'
    assert got["cursor"]["state"] == apps.WATCHED and got["chatgpt"]["state"] == apps.PROTECTED and got["claude"]["state"] == apps.OFF
    assert got["sdk"]["state"] == apps.PROTECTED
    watching = dict(on, stance={"id": "observe"})
    assert apps.one(apps.BY_ID["claude-code"], watching, found)["state"] == apps.WATCHED


# ----------------------------------------------------------------------------- the mode menu
def test_mode_menu_owner_changes_the_install_manager_their_group_member_nothing(client, app):
    sales = client.post("/api/team/groups", json={"name": "Sales"}).json()["group"]["id"]
    manager = join_as(app, client, "mia@example.com", "manager", sales)
    mid = manager.get("/api/me").json()["user"]["id"]
    client.patch("/api/team/groups/" + sales, json={"managers": [mid]})
    member = join_as(app, client, "sam@example.com", "member", sales)
    assert client.put("/api/settings/stance", json={"stance": "observe"}).status_code == 200
    assert manager.put("/api/settings/stance", json={"stance": "enforce"}).status_code == 403
    assert manager.put("/api/policies/" + sales, json={"stance": "enforce"}).status_code == 200
    assert member.put("/api/settings/stance", json={"stance": "enforce"}).status_code == 403
    assert member.put("/api/policies/" + sales, json={"stance": "observe"}).status_code == 403
    assert member.get("/api/policy/mine").json()["policy"]["stance"] == "enforce"           # read-only, but shown
    assert client.get("/api/switch").json()["stance"]["id"] == "observe"


# ----------------------------------------------------------------------------- custom patterns
@pytest.mark.parametrize("pattern", ["(a+)+", "(a*)*b", "(\\w+)\\1", "(x|xy)*z", "x" * 201, "(unclosed"])
def test_unsafe_or_long_patterns_are_refused(pattern):
    assert team.pattern_problem(pattern)
    with pytest.raises(ValueError):
        team.clean_policy({"rules": [{"match": pattern, "type": "regex"}]}, team.default_policy() if hasattr(team, "default_policy") else {})


@pytest.mark.parametrize("pattern", ["ACME-\\d{4}", "[A-Z]{2}-\\d+", "(foo|bar)-\\d+", "(?:\\d{3}-)?\\d{4}", "x" * 200])
def test_ordinary_patterns_are_fine(pattern):
    assert team.pattern_problem(pattern) is None


def test_a_saved_unsafe_pattern_is_not_used():
    res = team.Resolved({"stance": "protect", "kinds": [], "rules": [{"id": "r1", "match": "(a+)+$", "type": "regex", "action": "swap"},
                                                                    {"id": "r2", "match": "ACME", "type": "word", "action": "swap"}]},
                        "g", "G")
    assert [r.id for r in res.rules] == ["r2"]


def test_the_policy_route_refuses_a_catastrophic_pattern(client):
    r = client.put("/api/policies/company", json={"rules": [{"match": "(a+)+$", "type": "regex", "action": "block"}]})
    assert r.status_code == 400 and "too long" in r.json()["error"]


# ----------------------------------------------------------------------------- refuse or pass: the person's own policy
@pytest.fixture()
def upstream(client):
    state = {"requests": []}

    def handler(request: httpx.Request):
        state["requests"].append(str(request.url))
        return httpx.Response(200, json={"data": []})
    client.app.state.ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return state


def test_an_enforce_group_is_strict_on_an_install_set_to_protect(client, app, upstream):
    strict = client.post("/api/team/groups", json={"name": "Legal"}).json()["group"]["id"]
    assert client.put("/api/policies/" + strict, json={"stance": "enforce"}).status_code == 200
    legal = join_as(app, client, "lee@example.com", "member", strict)
    tok_owner = client.post("/api/tokens", json={"name": "t", "profile": "agent"}).json()["token"]
    tok_legal = legal.post("/api/tokens", json={"name": "t", "profile": "agent"}).json()["token"]
    own = {"authorization": "Bearer sk-own-openai"}
    payload = json.dumps({"model": "text-embedding-3-small", "input": "x"})
    hdr = {**own, "content-type": "application/json"}
    assert client.post("/t/%s/v1/embeddings" % tok_owner, content=payload, headers=hdr).status_code == 200      # Protect: handed on
    assert client.post("/t/%s/v1/embeddings" % tok_legal, content=payload, headers=hdr).status_code == 501      # their Enforce: refused
    assert len(upstream["requests"]) == 1


# ----------------------------------------------------------------------------- the desktop panel says the same as "Your apps"
def test_the_desktop_panel_lists_your_apps_with_the_same_names_and_states():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "desktop"))
    from extratunnel_desktop import core
    st = {"on": True, "state": "on", "surfaces": [{"id": "terminal", "name": "Terminal", "state": "on", "label": "Sealed"}],
          "apps": {"apps": [{"id": "claude-code", "name": "Claude Code", "state": "protected", "label": "Protected", "chosen": True},
                            {"id": "cursor", "name": "Cursor", "state": "watched", "label": "Watched only", "chosen": True},
                            {"id": "gemini", "name": "Gemini", "state": "off", "label": "Off", "chosen": False}]}}
    m = core.panel_model({"status": st})
    assert [(s["name"], s["state"], s["label"]) for s in m["surfaces"]] == [("Claude Code", "on", "Protected"), ("Cursor", "watched", "Watched only")]
    del st["apps"]
    assert [s["id"] for s in core.panel_model({"status": st})["surfaces"]] == ["terminal"]          # an older server: its surfaces
