# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Stage 5: what the simulated beta (owner, manager, two members) found, kept from coming back."""
import json
import re
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

PW = "correct horse battery"
KEY = "sk-ant-api03-Zq3vT8xLm2Np9Rk4Wb7Yc1Hd6Jf0Gs5Ua2Ei8Ko3Lt7Mx9Pv4Qw1Rz6Sy0Tb5Uc2Vd8We3Xf-AbCdEfAA"


@pytest.fixture(autouse=True)
def default_level(monkeypatch):
    monkeypatch.delenv("EXTRATUNNEL_PROTECTION", raising=False)     # the product's own default: keys, cards, IDs


def join_as(app, owner, email, role="member", group_id=None):
    code = owner.post("/api/team/invites", json={"email": email, "role": role, "group_id": group_id}).json()["code"]
    c = TestClient(app)
    c.headers.update({"X-ET": "1"})
    assert c.post("/api/auth/signup", json={"email": email, "name": email.split("@")[0], "password": PW, "invite": code}).status_code == 200
    return c


def test_rules_lab_swaps_a_real_key_card_and_id_at_the_default_level(client):
    """The lab said a real key, a Luhn-valid card and an SSN would go as written, while the wire swapped them."""
    text = "key %s card 4539 1488 0343 6467 SSN 123-45-6789" % KEY
    res = client.post("/api/policy/test", json={"text": text, "group": "company"}).json()
    sees = res["ai_sees"]
    assert KEY not in sees and "4539 1488 0343 6467" not in sees and "123-45-6789" not in sees
    assert {p["kind"] for p in res["pieces"] if p.get("action") == "swap"} >= {"SECRET", "CARD", "ID"}


def test_rules_lab_still_leaves_ordinary_code_alone(client):
    res = client.post("/api/policy/test", json={"text": "function add(a, b) { return a + b; }", "group": "company"}).json()
    assert res["ai_sees"] == "function add(a, b) { return a + b; }"


def test_a_manager_invited_into_a_group_manages_it(client, app):
    gid = client.post("/api/team/groups", json={"name": "Engineering"}).json()["group"]["id"]
    other = client.post("/api/team/groups", json={"name": "Finance"}).json()["group"]["id"]
    raj = join_as(app, client, "raj@example.com", "manager", gid)
    join_as(app, client, "ana@example.com", "member", gid)
    join_as(app, client, "leo@example.com", "member", other)
    team = raj.get("/api/team").json()
    assert [g["name"] for g in team["groups"]] == ["Engineering"]
    assert sorted(p["email"] for p in team["people"]) == ["ana@example.com", "raj@example.com"]
    assert raj.put("/api/policies/" + gid, json={"stance": "enforce"}).status_code == 200
    assert raj.put("/api/policies/" + other, json={"stance": "observe"}).status_code == 403


def test_a_member_invited_into_a_group_manages_nothing(client, app):
    gid = client.post("/api/team/groups", json={"name": "Engineering"}).json()["group"]["id"]
    join_as(app, client, "ana@example.com", "member", gid)
    assert client.get("/api/team").json()["groups"][0]["managers"] == []


def test_a_request_stopped_by_a_company_block_rule_says_so(client, token):
    client.put("/api/policies/company", json={"stance": "enforce", "rules": [{"match": "Project Falcon", "type": "phrase", "action": "block"}]})
    sent = []
    client.app.state.ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200, json={})))
    tok = token("chat")
    r = client.post("/t/%s/v1/chat/completions" % tok, json={"model": "gpt-4o", "messages": [{"role": "user", "content": "Project Falcon numbers"}]},
                    headers={"authorization": "Bearer sk-own"})
    assert r.status_code == 422 and not sent
    assert "company's rules block" in r.json()["error"]["message"]


def test_the_sidebar_groups_and_who_sees_them():
    src = (Path(__file__).resolve().parents[1] / "extratunnel/web/assets/js/main.js").read_text()
    block = src[src.index("const NAV = ["):src.index("const FLAT")]
    groups = re.findall(r'\{ group: "([^"]+)"(, roles: LEAD)?', block)
    assert [g[0] for g in groups] == ["Overview", "Team", "Integrations", "Records"] and dict(groups)["Team"] == ", roles: LEAD"
    items = re.findall(r'\{ path: "([^"]+)", view: "\w+",(?: hash: "\w+",)? label: "([^"]+)", icon: "\w+"(, roles: [^}]+)?', block)
    labels = [i[1] for i in items]
    assert labels == ["Home", "Devices", "Activity", "Live", "Your rules", "People", "Policies", "Rules lab", "Connectors", "Deploy", "Connect a tool",
                      "Receipts", "Language", "Files", "Chat", "Benchmarks", "Guide", "Settings"]
    roles = {i[1]: i[2] for i in items}
    assert '"member"' in roles["Your rules"] and "LEAD" in roles["Connectors"] and "LEAD" in roles["Deploy"]
    assert not roles["Home"] and not roles["Activity"] and not roles["Live"] and not roles["Settings"]
    for path in ("/settings", "/receipts", "/language", "/files", "/chat", "/benchmarks", "/team", "/policies", "/live", "/connect"):
        assert '"%s"' % path in block
    assert "aria-current" in src and '"Escape"' in src


# ------------------------------------------------------------------ beta fixes, round two


def test_deepseek_is_one_choice_and_blocking_it_blocks_the_api_and_the_chat(client):
    """DeepSeek API and DeepSeek chat were two rows: blocking one left the other open."""
    from extratunnel import team
    from extratunnel.guard import catalogue
    from extratunnel.teamroutes import _catalogue_tools
    tools = _catalogue_tools()
    names = [t["name"] for t in tools]
    assert len(names) == len(set(names))
    assert not [n for n in names if n.startswith("DeepSeek") and n != "DeepSeek"]
    deepseek = next(t for t in tools if t["name"] == "DeepSeek")
    assert sorted(deepseek["covers"]) == ["DeepSeek API", "DeepSeek chat"]
    # no other vendor is left with its API and its chat site as two separate rows
    for vendor in ("Perplexity", "Mistral", "Grok", "ElevenLabs", "Stability", "Kimi", "Qwen", "Zhipu", "MiniMax", "Doubao", "Baidu"):
        assert len([n for n in names if vendor.lower() in n.lower()]) == 1, vendor
    ctx = client.app.state.ctx
    client.put("/api/policies/company", json={"stance": "enforce", "tools": {"DeepSeek": "block"}})
    cat = catalogue.build()
    for host in ("api.deepseek.com", "chat.deepseek.com"):
        assert team.tool_decision(ctx, cat.decide(host)).action == "block", host
    client.put("/api/policies/company", json={"tools": {"DeepSeek": "allow"}})
    for host in ("api.deepseek.com", "chat.deepseek.com"):
        assert team.tool_decision(ctx, cat.decide(host)).action == "allow", host


def test_a_provider_that_never_answers_is_let_go_with_a_clear_error(client, token):
    """A provider that took the connection and said nothing held the request for 10 minutes."""
    from extratunnel import netcfg
    ctx = client.app.state.ctx
    ctx._http = None
    t = ctx.http.timeout
    assert (t.connect, t.read) == (30, 120)                 # first byte within 2 minutes; no cap on a stream that keeps going
    assert netcfg.UPSTREAM_TIMEOUT.read == 120 and netcfg.UPSTREAM_TIMEOUT.connect == 30

    def hang(request):
        raise httpx.ReadTimeout("no answer", request=request)
    ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(hang))
    tok = token("chat")
    r = client.post("/t/%s/v1/chat/completions" % tok, json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
                    headers={"authorization": "Bearer sk-own"})
    assert r.status_code == 504
    err = r.json()["error"]
    assert err["code"] == "extratunnel_upstream_timeout"
    assert "did not answer within 120 seconds" in err["message"]

    def refuse(request):
        raise httpx.ConnectTimeout("no connection", request=request)
    ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(refuse))
    r = client.post("/t/%s/v1/chat/completions" % tok, json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
                    headers={"authorization": "Bearer sk-own"})
    assert r.status_code == 504 and "within 30 seconds" in r.json()["error"]["message"]


def test_managers_do_not_see_how_sso_scim_and_destinations_are_set_up(client, app):
    gid = client.post("/api/team/groups", json={"name": "Engineering"}).json()["group"]["id"]
    raj = join_as(app, client, "raj@example.com", "manager", gid)
    seen = raj.get("/api/connectors")
    assert seen.status_code == 200
    body = seen.json()
    assert "mechanisms" not in body and "destinations" not in body and body["can_edit"] is False
    assert body["products"]
    for p in body["products"]:
        assert "scim_connected" not in p
        if p["form"] in ("destination", "sso", "network") and p["status"] != "Planned":
            assert p["status"] == "Set up by an owner", p["name"]
    owner = client.get("/api/connectors").json()
    assert "scim" in owner["mechanisms"] and "sso" in owner["mechanisms"]
    assert any("scim_connected" in p for p in owner["products"])


def test_team_role_dropdowns_are_wide_enough_for_their_names():
    """At desktop width the role names in the Team page dropdowns were cut off."""
    css = (Path(__file__).resolve().parents[1] / "extratunnel" / "web" / "assets").rglob("*.css")
    text = "\n".join(p.read_text(encoding="utf-8") for p in css)
    assert re.search(r"\.role-select[^{]*\{[^}]*min-width", text)
