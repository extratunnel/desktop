# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Stage 2: roles, groups, a policy per group, the rules lab, value-free activity and the fleet link."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

PW = "correct horse battery"
SECRET_TEXT = "Mail ann.lee@example.org about Kestrel and Bluebird, call 415-555-0199"
REAL = ("ann.lee@example.org", "Kestrel", "Bluebird", "415-555-0199")


def join_as(app, owner, email, role="member", group_id=None):
    code = owner.post("/api/team/invites", json={"email": email, "role": role, "group_id": group_id}).json()["code"]
    c = TestClient(app)
    c.headers.update({"X-ET": "1"})
    r = c.post("/api/auth/signup", json={"email": email, "name": email.split("@")[0], "password": PW, "invite": code})
    assert r.status_code == 200, r.text
    return c


@pytest.fixture()
def org(client, app):
    sales = client.post("/api/team/groups", json={"name": "Sales"}).json()["group"]
    other = client.post("/api/team/groups", json={"name": "Legal"}).json()["group"]
    manager = join_as(app, client, "mia@example.com", "manager")
    mid = manager.get("/api/me").json()["user"]["id"]
    assert client.patch("/api/team/groups/" + sales["id"], json={"managers": [mid]}).status_code == 200
    member = join_as(app, client, "sam@example.com", "member", sales["id"])
    outsider = join_as(app, client, "olga@example.com", "member", other["id"])
    return {"owner": client, "manager": manager, "member": member, "outsider": outsider, "sales": sales["id"],
            "legal": other["id"], "app": app}


def token_for(c):
    return c.post("/api/tokens", json={"name": "t", "profile": "chat"}).json()["token"]


def seal(c, tok, text, conv="c1"):
    return c.post("/api/x/seal", json={"text": text, "conversation": conv}, headers={"Authorization": "Bearer " + tok})


def test_roles_and_labels(org):
    me = org["owner"].get("/api/me").json()["user"]
    assert me["role"] == "admin" and me["role_label"] == "Owner"
    assert org["manager"].get("/api/me").json()["user"]["role_label"] == "Manager"
    team = org["owner"].get("/api/team").json()
    sam = next(p for p in team["people"] if p["email"] == "sam@example.com")
    assert sam["group_id"] == org["sales"] and sam["role_label"] == "Member"


def test_manager_sees_only_their_groups(org):
    view = org["manager"].get("/api/team").json()
    emails = {p["email"] for p in view["people"]}
    assert emails == {"mia@example.com", "sam@example.com"}
    assert [g["id"] for g in view["groups"]] == [org["sales"]]
    ids = [p["id"] for p in org["manager"].get("/api/policies").json()["policies"]]
    assert ids == ["company", org["sales"]]


NEW_ROUTES = [
    ("get", "/api/team", None), ("post", "/api/team/groups", {"name": "x"}), ("patch", "/api/team/groups/{legal}", {"name": "y"}),
    ("delete", "/api/team/groups/{legal}", None), ("patch", "/api/team/people/{outsider_id}", {"group_id": None}),
    ("post", "/api/team/invites", {"email": "a@b.co", "group_id": "{legal}"}), ("get", "/api/policies", None),
    ("put", "/api/policies/company", {"stance": "observe"}), ("put", "/api/policies/{legal}", {"stance": "observe"}),
    ("post", "/api/policy/test", {"text": "x", "group": "{legal}"}), ("post", "/api/fleet/codes", {"user_id": "{outsider_id}"}),
    ("get", "/api/fleet/devices", None), ("post", "/api/fleet/join", {"url": "http://x", "code": "y"}),
    ("post", "/api/fleet/leave", {}), ("post", "/api/fleet/sync", {}),
]
MANAGER_DENIED = {"/api/team/groups", "/api/team/groups/{legal}", "/api/team/people/{outsider_id}", "/api/team/invites",
                  "/api/policies/company", "/api/policies/{legal}", "/api/policy/test", "/api/fleet/codes",
                  "/api/fleet/join", "/api/fleet/leave", "/api/fleet/sync"}


def call(c, method, path, body, org):
    oid = org["outsider"].get("/api/me").json()["user"]["id"]
    path = path.format(legal=org["legal"], outsider_id=oid)
    if isinstance(body, dict):
        body = json.loads(json.dumps(body).replace("{legal}", org["legal"]).replace("{outsider_id}", oid))
    return getattr(c, method)(path, **({"json": body} if body is not None and method != "get" and method != "delete" else {}))


def test_every_new_route_checks_the_role(org):
    anon = TestClient(org["app"])
    for method, path, body in NEW_ROUTES:
        assert call(anon, method, path, body, org).status_code == 401, path
        assert call(org["member"], method, path, body, org).status_code == 403, (path, "member")
        if path in MANAGER_DENIED or (path, method) == ("/api/team/groups/{legal}", "delete"):
            assert call(org["manager"], method, path, body, org).status_code in (403, 404), (path, "manager")
    # managers cannot touch provider keys or install-wide settings
    for path, body in (("/api/settings/providers", {"providers": []}), ("/api/settings/stance", {"stance": "observe"}),
                       ("/api/settings/protection", {"level": "essentials"}), ("/api/admin/users", None)):
        r = org["manager"].get(path) if body is None else org["manager"].put(path, json=body)
        assert r.status_code == 403, path
    assert org["manager"].post("/api/team/invites", json={"email": "x@y.co", "role": "manager", "group_id": org["sales"]}).status_code == 403
    assert org["manager"].patch("/api/team/groups/" + org["sales"], json={"managers": []}).status_code == 403
    # what a manager may do in their own group
    assert org["manager"].post("/api/team/invites", json={"email": "new@y.co", "group_id": org["sales"]}).status_code == 200
    assert org["manager"].put("/api/policies/" + org["sales"], json={"stance": "observe"}).status_code == 200
    assert org["manager"].post("/api/fleet/codes", json={}).status_code == 200


def test_member_sees_their_rules_read_only(org):
    org["owner"].put("/api/policies/" + org["sales"], json={"rules": [{"match": "Kestrel", "action": "swap"}]})
    mine = org["member"].get("/api/policy/mine").json()
    assert mine["name"] == "Sales" and mine["policy"]["rules"][0]["match"] == "Kestrel"
    assert {c["name"] for c in mine["summary"]["categories"]} >= {"Passwords and keys", "Names", "Code and numbers"}


def test_group_policy_is_applied_to_its_people(org):
    owner = org["owner"]
    assert owner.put("/api/policies/" + org["sales"], json={
        "stance": "protect", "kinds": ["EMAIL"],
        "rules": [{"match": "Kestrel", "action": "swap"}, {"match": "Bluebird", "action": "block"}]}).status_code == 200
    tok = token_for(org["member"])
    body = seal(org["member"], tok, SECRET_TEXT).json()
    assert "ann.lee@example.org" not in body["text"] and "Kestrel" not in body["text"] and "Bluebird" not in body["text"]
    assert "415-555-0199" in body["text"]                      # phones are not in this group's kinds
    # the outsider (Legal, a copy of the company default: everything) gets the phone swapped too
    other = seal(org["outsider"], token_for(org["outsider"]), SECRET_TEXT).json()
    assert "415-555-0199" not in other["text"]
    # enforce stops a request with a blocked word
    owner.put("/api/policies/" + org["sales"], json={"stance": "enforce"})
    assert seal(org["member"], tok, "About Bluebird", "c2").status_code == 422
    assert seal(org["member"], tok, "About lunch", "c3").status_code == 200
    # allow: never touched
    owner.put("/api/policies/" + org["sales"], json={"stance": "protect", "rules": [{"match": r"ann\.lee@example\.org", "type": "regex", "action": "allow"}]})
    assert "ann.lee@example.org" in seal(org["member"], tok, SECRET_TEXT, "c4").json()["text"]
    alerts = owner.get("/api/team/alerts").json()["alerts"]
    assert any(a["alert"] == "rule" for a in alerts)


def test_company_default_applies_to_people_without_a_group(org):
    owner = org["owner"]
    assert owner.put("/api/policies/company", json={"rules": [{"match": "Kestrel", "action": "swap"}], "kinds": ["SECRET"]}).status_code == 200
    body = seal(owner, token_for(owner), SECRET_TEXT).json()
    assert "Kestrel" not in body["text"] and "ann.lee@example.org" in body["text"]
    assert owner.get("/api/settings").json()["protection"]["types"] == ["SECRET"]


def test_rules_lab(org):
    org["owner"].put("/api/policies/" + org["sales"], json={
        "kinds": ["EMAIL"], "rules": [{"match": "Bluebird", "action": "block"}, {"match": "Kestrel", "action": "allow"}]})
    out = org["manager"].post("/api/policy/test", json={"text": SECRET_TEXT, "group": org["sales"]}).json()
    acts = {(p.get("kind"), p.get("action")) for p in out["pieces"] if p.get("action")}
    assert ("EMAIL", "swap") in acts and (None, "block") in acts and (None, "allow") in acts
    assert "".join(p["text"] for p in out["pieces"]) == SECRET_TEXT
    assert "ann.lee" not in out["ai_sees"] and "Kestrel" in out["ai_sees"] and "Bluebird" not in out["ai_sees"]
    draft = org["manager"].post("/api/policy/test", json={"text": SECRET_TEXT, "group": org["sales"], "policy": {"stance": "enforce"}}).json()
    assert draft["stopped"] is True and draft["ai_sees"] is None
    assert org["member"].post("/api/policy/test", json={"text": "hi"}).status_code == 200      # their own rules


def test_activity_is_value_free_and_scoped(org):
    org["owner"].put("/api/policies/" + org["sales"], json={"rules": [{"match": "Kestrel", "action": "block"}]})
    seal(org["member"], token_for(org["member"]), SECRET_TEXT)
    seal(org["outsider"], token_for(org["outsider"]), SECRET_TEXT)
    for who in ("owner", "manager"):
        for path in ("/api/team/activity", "/api/team/alerts", "/api/team/today", "/api/team/stream?wait=0", "/api/team"):
            text = org[who].get(path).text
            assert not any(v in text for v in REAL), (who, path)
    mgr = org["manager"].get("/api/team/activity").json()["events"]
    assert {e["email"] for e in mgr} == {"sam@example.com"} and mgr[0]["rules"] and mgr[0]["kinds"]
    assert {e["email"] for e in org["member"].get("/api/team/activity").json()["events"]} == {"sam@example.com"}
    # the device's own live feed: the owner sees no examples from other people's requests; a person sees their own
    live = org["owner"].get("/api/live?wait=0").text
    assert "ann.lee@example.org" not in live
    assert "ann.lee@example.org" in org["member"].get("/api/live?wait=0").text


def test_tool_policy_changes_guard_decisions(org):
    from extratunnel import team
    from extratunnel.guard.catalogue import Decision
    ctx = org["app"].state.ctx
    d = Decision("chat.deepseek.com", "web", "allow", "", "chat.deepseek.com", "DeepSeek")
    assert team.tool_decision(ctx, d).action == "allow"
    org["owner"].put("/api/policies/company", json={"tools": {"DeepSeek": "block", "class:api": "allow"}})
    assert team.tool_decision(ctx, d).action == "block"
    assert team.tool_decision(ctx, Decision("api.x.com", "api", "block", "r", "api.x.com", "X API")).action == "allow"
    org["owner"].put("/api/policies/company", json={"stance": "observe"})
    assert team.tool_decision(ctx, d).action == "monitor"
    assert any(a["alert"] == "tool" for a in org["owner"].get("/api/team/alerts").json()["alerts"])


def test_fleet_two_installs(org, tmp_path, monkeypatch):
    from extratunnel import fleet
    from extratunnel.server import create_app
    console = TestClient(org["app"])                              # no cookies: what a laptop looks like to the console
    sid = org["member"].get("/api/me").json()["user"]["id"]
    org["owner"].put("/api/policies/" + org["sales"], json={"kinds": ["EMAIL"], "rules": [{"match": "Kestrel", "action": "block"}]})
    assert org["outsider"].post("/api/fleet/codes", json={"user_id": sid}).status_code == 403
    code = org["manager"].post("/api/fleet/codes", json={"user_id": sid}).json()["code"]

    monkeypatch.setenv("EXTRATUNNEL_HOME", str(tmp_path / "laptop"))
    laptop_app = create_app()
    lctx = laptop_app.state.ctx
    laptop = TestClient(laptop_app)
    laptop.headers.update({"X-ET": "1"})
    assert laptop.post("/api/auth/signup", json={"email": "sam@example.com", "password": PW}).status_code == 200
    out = fleet.join(lctx.store, lctx.keys, "http://testserver", code, "Sam's laptop", client=console)
    assert out["joined"] and out["user"]["email"] == "sam@example.com"
    with pytest.raises(ValueError):
        fleet.join(lctx.store, lctx.keys, "http://testserver", code, "again", client=console)     # one use

    tok = token_for(laptop)
    body = seal(laptop, tok, SECRET_TEXT).json()
    assert "Kestrel" not in body["text"] and "415-555-0199" in body["text"]     # the console's policy, on the laptop
    state = fleet.sync_once(lctx.store, lctx.keys, client=console)
    assert state["last_error"] is None and state["last_push"]
    ev = org["manager"].get("/api/team/activity").json()["events"]
    pushed = [e for e in ev if e["device"] == "Sam's laptop"]
    assert pushed and pushed[0]["alert"] == "rule" and pushed[0]["origin"].startswith("d_")
    for who in ("owner", "manager"):
        for path in ("/api/team/activity", "/api/team", "/api/fleet/devices", "/api/team/alerts"):
            assert not any(v in org[who].get(path).text for v in REAL), path
    assert any(d["name"] == "Sam's laptop" for p in org["manager"].get("/api/team").json()["people"] for d in p["devices"])

    # a policy change on the console reaches the laptop at the next pull
    org["manager"].put("/api/policies/" + org["sales"], json={"rules": []})
    fleet.sync_once(lctx.store, lctx.keys, client=console)
    assert "Kestrel" in seal(laptop, tok, "About Kestrel", "c9").json()["text"]

    # offline: the last policy stays in force
    def down(request):
        raise httpx.ConnectError("down")
    offline = httpx.Client(transport=httpx.MockTransport(down))
    org["manager"].put("/api/policies/" + org["sales"], json={"rules": [{"match": "Kestrel", "action": "swap"}]})
    state = fleet.sync_once(lctx.store, lctx.keys, client=offline)
    assert "Could not reach" in state["last_error"]
    assert "Kestrel" in seal(laptop, tok, "About Kestrel", "c10").json()["text"]

    # a bad or revoked device token is refused; a pushed event cannot smuggle a value in
    assert console.get("/api/fleet/policy", headers={"authorization": "Bearer etd_nope"}).status_code == 401
    token = lctx.keys.decrypt(bytes.fromhex(fleet.state(lctx.store)["token"]))
    console.post("/api/fleet/events", headers={"authorization": "Bearer " + token, "x-et": "1"}, json={"events": [
        {"tool": "x", "host": "ann.lee@example.org", "real": "Kestrel", "kinds": {"EMAIL": 1, "Bluebird": 2}, "verdict": "pass"}]})
    assert not any(v in org["owner"].get("/api/team/activity").text for v in ("ann.lee@example.org", "Kestrel", "Bluebird"))
    did = fleet.state(lctx.store)["device_id"]
    assert org["manager"].delete("/api/fleet/devices/" + did).status_code == 200
    assert console.get("/api/fleet/policy", headers={"authorization": "Bearer " + token}).status_code == 401
