# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The stance: Observe, Protect (the default) or Enforce, one choice for the whole installation (stance.py).

    observe   detection runs and the receipt records what would have been swapped; the request leaves as written
    protect   values are swapped; nothing is refused: what cannot be handled is sent on and written down
    enforce   the strict way (covered by the other test files, which ask for the `enforce` fixture)

Here: the setting itself and who may change it, what Guard and the proxy rules do under each stance, and what
the gateway does with requests it cannot seal. The interceptor's side is in tests/test_stance_intercept.py.
Every provider is a recorder inside the test; nothing leaves the machine.
"""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from extratunnel import stance, switch
from extratunnel.guard import catalogue, pac
from extratunnel.store import Store

USER_TEXT = "Customer SSN 512-44-9087, card 4532 0151 1283 0366. Draft a reminder."
PRIVATE = ("512-44-9087", "4532 0151 1283 0366")


@pytest.fixture(autouse=True)
def pretend_machine(monkeypatch):
    """The status reads the machine's settings; here that is the sandbox (a JSON file), never this computer."""
    monkeypatch.setenv("EXTRATUNNEL_SWITCH_SYSTEM", "sandbox")


@pytest.fixture()
def store(home):
    return Store()


@pytest.fixture()
def upstream(client):
    state = {"requests": [], "reply": lambda req: httpx.Response(200, json={"id": "msg_1", "type": "message", "role": "assistant",
                                                                            "content": [{"type": "text", "text": "ok"}]})}

    def handler(request: httpx.Request):
        state["requests"].append({"method": request.method, "url": str(request.url), "headers": dict(request.headers), "body": request.content})
        return state["reply"](request)
    client.app.state.ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return state


def body(**extra):
    return {"model": "claude-x", "max_tokens": 100, "messages": [{"role": "user", "content": USER_TEXT}], **extra}


OWN = {"x-api-key": "sk-ant-own-key", "anthropic-version": "2023-06-01"}


# ----------------------------------------------------------------------------- the setting
def test_protect_is_the_default_and_an_installation_can_start_elsewhere(store, monkeypatch):
    assert stance.DEFAULT == "protect" and stance.read(store) == "protect" and stance.STANCE_IDS == ("observe", "protect", "enforce")
    monkeypatch.setenv("EXTRATUNNEL_STANCE", "enforce")
    assert stance.read(store) == "enforce"
    assert stance.write(store, "Observe") == "observe" and stance.read(store) == "observe"      # a saved choice wins over the starting one
    with pytest.raises(ValueError):
        stance.write(store, "strict")
    shown = stance.describe(store)
    assert shown["id"] == "observe" and shown["name"] == "Observe" and [c["name"] for c in shown["choices"]] == ["Observe", "Protect", "Enforce"]
    assert [stance.guard_mode(s) for s in stance.STANCE_IDS] == ["monitor", "monitor", "enforce"]
    assert [stance.refuses(s) for s in stance.STANCE_IDS] == [False, False, True]


def test_an_admin_changes_it_and_everyone_can_see_it(client):
    seen = client.get("/api/settings").json()["stance"]
    assert seen["id"] == "protect" and seen["default"] == "protect" and len(seen["choices"]) == 3
    assert client.get("/api/switch").json()["stance"]["id"] == "protect"
    r = client.put("/api/settings/stance", json={"stance": "enforce"})
    assert r.status_code == 200 and r.json()["stance"]["id"] == "enforce"
    assert client.app.state.ctx.svc.stance == "enforce"                         # in force from the next request, no restart
    assert client.get("/api/switch").json()["stance"] == {"id": "enforce", "name": "Enforce", "summary": stance.STANCES[2][2]}
    assert client.get("/api/guard/status").json()["mode"] == "enforce"         # Guard follows
    assert client.put("/api/settings/stance", json={"mode": "observe"}).json()["stance"]["id"] == "observe"       # "mode" is read too
    assert client.put("/api/settings/stance", json={"stance": "paranoid"}).status_code == 400
    assert client.get("/api/settings").json()["stance"]["id"] == "observe"
    events = [e for e in client.get("/api/admin/events").json()["events"] if e["kind"] == "stance_changed"]
    assert [e["detail"]["stance"] for e in events] == ["observe", "enforce"]

    client.post("/api/admin/invites", json={})
    code = client.post("/api/admin/invites", json={"email": "m@example.com"}).json()["code"]
    member = TestClient(client.app)
    member.headers.update({"X-ET": "1"})
    assert member.post("/api/auth/signup", json={"email": "m@example.com", "password": "correct horse battery", "invite": code}).status_code == 200
    assert member.put("/api/settings/stance", json={"stance": "enforce"}).status_code == 403
    assert member.post("/api/switch/stance", json={"stance": "enforce"}).status_code == 403
    assert member.get("/api/settings").json()["stance"]["id"] == "observe"      # a member sees it


def test_the_command_line_sets_it_with_the_local_key(client):
    key = switch.local_key(create=False)
    anyone = TestClient(client.app, client=("127.0.0.1", 50000))                  # a program on this computer
    assert anyone.post("/api/switch/stance", json={"stance": "enforce"}, headers={"X-ET": "1"}).status_code == 401
    elsewhere = TestClient(client.app, client=("192.168.1.50", 50000))
    assert elsewhere.post("/api/switch/stance", json={"stance": "enforce"}, headers={"X-ET": "1", "X-ET-Local": key}).status_code == 401
    r = anyone.post("/api/switch/stance", json={"stance": "enforce"}, headers={"X-ET": "1", "X-ET-Local": key})
    assert r.status_code == 200 and r.json()["stance"]["id"] == "enforce" and client.app.state.ctx.svc.stance == "enforce"
    assert anyone.post("/api/switch/stance", json={"stance": "x"}, headers={"X-ET": "1", "X-ET-Local": key}).status_code == 400


def test_the_command_line_shows_it_and_sets_it(client, monkeypatch, capsys):
    from extratunnel import cli, switchcli
    here = TestClient(client.app, client=("127.0.0.1", 50001))

    def call(gateway, path, body=None, timeout=60):                              # the command line, talking to the app in-process
        headers = {"X-ET": "1", "X-ET-Local": switch.local_key(create=False) or ""}
        r = here.post(path, json=body, headers=headers) if body is not None else here.get(path, headers=headers)
        return r.status_code, r.json()
    monkeypatch.setattr(switchcli, "call", call)

    def run(argv):
        with pytest.raises(SystemExit) as done:
            cli.main(argv)
        return done.value.code, capsys.readouterr().out
    code, out = run(["switch", "mode"])
    assert code == 0 and "ExtraTunnel is set to: Protect" in out and "Nothing is refused" in out
    code, out = run(["switch", "mode", "enforce"])
    assert code == 0 and "ExtraTunnel is set to: Enforce" in out and client.app.state.ctx.svc.stance == "enforce"
    code, out = run(["switch", "stance", "observe"])                             # the name the code and the API use works too
    assert code == 0 and "Observe" in out and stance.read(client.app.state.ctx.store) == "observe"


# ----------------------------------------------------------------------------- Guard follows the stance
def test_guard_watches_under_observe_and_protect_and_refuses_under_enforce(store):
    cat = catalogue.current(store)
    assert cat.mode == "monitor" and cat.mode_setting == "follow" and cat.class_modes == {"web": "allow", "api": "block", "block": "block"}
    assert cat.decide("api.openai.com").action == "monitor" and not cat.decide("api.openai.com").blocked     # written down, not refused
    assert cat.decide("claude.ai").action == "allow" and cat.decide("chatgpt.com").action == "allow"         # chat sites are left alone
    assert cat.decide("cursor.com").action == "monitor" and cat.decide("example.com").action == "pass"
    stance.write(store, "observe")
    assert catalogue.current(store).mode == "monitor"
    stance.write(store, "enforce")
    cat = catalogue.current(store)
    assert cat.mode == "enforce" and cat.class_modes["web"] == "require-extension"
    assert cat.decide("api.openai.com").blocked and cat.decide("claude.ai").blocked and not cat.decide("claude.ai", extension_fresh=True).blocked


def test_an_admins_own_guard_setting_holds_whatever_the_stance(store):
    catalogue.save(store, {"mode": "enforce"})                                  # an admin pins Guard to refusing, under Protect
    cat = catalogue.current(store)
    assert cat.mode == "enforce" and cat.mode_setting == "enforce" and cat.decide("api.openai.com").blocked
    stance.write(store, "enforce")
    catalogue.save(store, {"mode": "monitor", "classes": {"web": "block"}})     # and to watching, under Enforce
    cat = catalogue.current(store)
    assert cat.mode == "monitor" and cat.class_modes["web"] == "block" and cat.class_overrides == {"web": "block"}
    assert not cat.decide("api.openai.com").blocked
    catalogue.save(store, {"mode": "follow", "hosts": {"llm.corp.example": "api"}})        # back to following
    cat = catalogue.current(store)
    assert cat.mode == "enforce" and cat.decide("llm.corp.example").blocked
    with pytest.raises(ValueError):
        catalogue.save(store, {"mode": "sometimes"})


def test_settings_saved_by_an_earlier_version_do_not_pin_the_old_defaults(store):
    # An earlier version wrote its defaults out in full on every save, where they cannot be told from a choice.
    store.set_setting(catalogue.SETTING, {"mode": "enforce", "classes": {"web": "require-extension", "api": "block", "block": "block"},
                                          "hosts": {"llm.corp.example": "api"}, "advertise": None})
    cat = catalogue.current(store)
    assert cat.mode == "monitor" and cat.mode_setting == "follow" and cat.class_modes["web"] == "allow"
    assert cat.overrides == {"llm.corp.example": "api"}                         # what was plainly a choice is kept
    store.set_setting(catalogue.SETTING, {"mode": "monitor", "classes": {"web": "block", "api": "block", "block": "block"}, "hosts": {}})
    cat = catalogue.current(store)
    assert cat.mode_setting == "monitor" and cat.class_overrides == {"web": "block"}


def test_the_proxy_rules_fall_back_to_direct_unless_guard_refuses_and_send_nothing_while_disconnected(store):
    watching = pac.render(catalogue.current(store), "127.0.0.1:8788")
    assert 'var P = "PROXY 127.0.0.1:8788; DIRECT";' in watching               # a stopped or crashed ExtraTunnel cuts nothing off
    stance.write(store, "enforce")
    strict = pac.render(catalogue.current(store), "127.0.0.1:8788")
    assert 'var P = "PROXY 127.0.0.1:8788";' in strict
    for cat in (catalogue.current(store), catalogue.build({}, "protect")):
        paused = pac.render(cat, "127.0.0.1:8788", paused=True)
        assert "PROXY" not in paused and 'return "DIRECT"' in paused and "var E" not in paused       # off means off


def test_the_rules_file_route_follows_the_stance_and_the_pause(client):
    assert "PROXY 127.0.0.1:8788; DIRECT" in client.get("/proxy.pac").text
    client.put("/api/settings/stance", json={"stance": "enforce"})
    text = client.get("/proxy.pac").text
    assert '"PROXY 127.0.0.1:8788"' in text and "; DIRECT" not in text
    client.app.state.ctx.store.set_setting("switch", {"on": False, "paused": True})
    assert "PROXY" not in client.get("/proxy.pac").text


# ----------------------------------------------------------------------------- the gateway: protect
def test_under_protect_a_failed_outbound_check_does_not_stop_the_request(client, token, upstream, monkeypatch):
    import extratunnel.tunnel as t
    monkeypatch.setattr(t.TunnelService, "_repair", staticmethod(lambda vault, text, bad: (text, [])))
    monkeypatch.setattr(t, "violations", lambda payload, policy=None: ["something"])
    r = client.post("/t/%s/v1/messages" % token("agent"), json=body(), headers=OWN)
    assert r.status_code == 200 and len(upstream["requests"]) == 1               # sent, in the form it was sealed to
    sent = upstream["requests"][0]["body"].decode()
    assert not any(p in sent for p in PRIVATE)
    receipt = client.get("/api/receipts/%s" % r.headers["x-extratunnel-receipt"]).json()["body"]
    assert receipt["verdict"] == "pass" and receipt["violations"] >= 1 and receipt["stance"] == "protect"
    assert "did not pass the outbound check" in receipt["notes"][0]             # and it is written down
    assert client.get("/api/receipts?verdict=blocked").json()["receipts"] == []


def test_under_protect_an_address_the_gateway_does_not_seal_is_handed_on_and_written_down(client, token, upstream):
    upstream["reply"] = lambda req: httpx.Response(200, json={"data": [{"embedding": [0.1]}]})
    tok = token("agent")
    raw = json.dumps({"model": "text-embedding-3-small", "input": USER_TEXT}).encode()
    r = client.post("/t/%s/v1/embeddings?x=1" % tok, content=raw, headers={"authorization": "Bearer sk-own-openai", "content-type": "application/json"})
    assert r.status_code == 200 and r.json() == {"data": [{"embedding": [0.1]}]}
    sent = upstream["requests"][0]
    assert sent["url"] == "https://api.openai.com/v1/embeddings?x=1" and sent["body"] == raw and sent["method"] == "POST"
    assert sent["headers"]["authorization"] == "Bearer sk-own-openai"
    # Claude Code's own calls beside the prompt (usage reporting, feature flags) reach Anthropic as they were sent
    r = client.post("/t/%s/api/event_logging/batch" % tok, json={"events": [1, 2]}, headers={"authorization": "Bearer sk-ant-oat-own", "anthropic-version": "2023-06-01"})
    assert r.status_code == 200 and upstream["requests"][1]["url"] == "https://api.anthropic.com/api/event_logging/batch"
    assert client.get("/t/%s/api/hello" % tok, headers=OWN).status_code == 200 and upstream["requests"][2]["method"] == "GET"
    assert all("et_" not in json.dumps(req["headers"]) and "extratunnel" not in json.dumps(req["headers"]).lower() for req in upstream["requests"])
    kinds = [(e["kind"], e["detail"]["path"]) for e in client.get("/api/admin/events").json()["events"] if e["kind"] == "let_through"]
    assert ("let_through", "/v1/embeddings") in kinds and ("let_through", "/api/event_logging/batch") in kinds
    assert client.app.state.ctx.gateway["let_through"] == 3
    feed = [e for e in client.app.state.ctx.svc.live if e["verdict"] == "let through"]
    assert feed and "not sealed" in feed[0]["why"]
    # without a key of the tool's own there is nothing to hand it on with: the old answers stand
    assert client.post("/t/%s/v1/embeddings" % tok, json={"input": "x"}).status_code == 501
    assert client.get("/t/%s/api/hello" % tok).status_code == 404


def test_under_protect_a_request_that_cannot_be_read_is_handed_on_as_written(client, token, upstream):
    tok = token("agent")
    r = client.post("/t/%s/v1/messages" % tok, json={"model": "claude-x", "messages": "not a list"}, headers=OWN)
    assert r.status_code == 200 and json.loads(upstream["requests"][0]["body"]) == {"model": "claude-x", "messages": "not a list"}
    r = client.post("/t/%s/v1/messages" % tok, content=b"{not json", headers={**OWN, "content-type": "application/json"})
    assert r.status_code == 200 and upstream["requests"][1]["body"] == b"{not json"
    r = client.post("/t/%s/v1/chat/completions" % tok, content=b"[1, 2]", headers={"authorization": "Bearer sk-own", "content-type": "application/json"})
    assert r.status_code == 200 and upstream["requests"][2]["url"] == "https://api.openai.com/v1/chat/completions"


def test_under_enforce_the_same_requests_are_turned_away(enforce, client, token, upstream):
    tok = token("agent")
    assert client.post("/t/%s/v1/embeddings" % tok, json={"input": "x"}, headers={"authorization": "Bearer sk-own-openai"}).status_code == 501
    assert client.post("/t/%s/api/event_logging/batch" % tok, json={}, headers=OWN).status_code == 404
    r = client.post("/t/%s/v1/messages" % tok, json={"model": "claude-x", "messages": "not a list"}, headers=OWN)
    assert r.status_code == 422 and "not sent" in r.json()["error"]["message"]
    r = client.post("/t/%s/v1/messages" % tok, content=b"{not json", headers={**OWN, "content-type": "application/json"})
    assert r.status_code == 400
    assert upstream["requests"] == []


# ----------------------------------------------------------------------------- the gateway: observe
def test_under_observe_the_request_leaves_as_written_and_the_receipt_says_what_would_have_been_swapped(client, token, upstream):
    client.put("/api/settings/stance", json={"stance": "observe"})
    upstream["reply"] = lambda req: httpx.Response(200, json={"id": "msg_1", "type": "message", "role": "assistant", "content": [
        {"type": "text", "text": "The SSN 512-44-9087 and a handle ⟦ID_1⟧ as the provider wrote them."}]})
    raw = json.dumps(body(), indent=2).encode()
    r = client.post("/t/%s/v1/messages" % token("agent"), content=raw, headers={**OWN, "content-type": "application/json"})
    assert r.status_code == 200 and upstream["requests"][0]["body"] == raw       # byte for byte, private values included
    assert r.json()["content"][0]["text"] == "The SSN 512-44-9087 and a handle ⟦ID_1⟧ as the provider wrote them."      # the reply too
    receipt = client.get("/api/receipts/%s" % r.headers["x-extratunnel-receipt"]).json()["body"]
    assert receipt["stance"] == "observe" and receipt["verdict"] == "pass" and receipt["sealed"] == {}
    assert receipt["would_seal"] == {"ID": 1, "CARD": 1}                         # a count per kind, never a value
    assert not any(p in json.dumps(receipt) for p in PRIVATE)
    live = client.app.state.ctx.svc.live[-1]
    assert live["kept"] == 0 and live["would"] == {"ID": 1, "CARD": 1} and live["examples"] == []
    assert client.get("/api/receipts/%s/kept" % receipt["id"]).json()["items"] == []
    # the other formats, a failed check, and an address the gateway does not know: all sent, none refused
    chat = {"model": "gpt-x", "messages": [{"role": "user", "content": USER_TEXT}]}
    client.post("/t/%s/v1/chat/completions" % token("agent"), json=chat, headers={"authorization": "Bearer sk-own"})
    assert json.loads(upstream["requests"][-1]["body"]) == chat
    assert client.post("/t/%s/v1/embeddings" % token("agent"), json={"input": USER_TEXT}, headers={"authorization": "Bearer sk-own"}).status_code == 200


def test_under_observe_the_browser_extension_gets_its_text_back_as_typed(client, token):
    client.put("/api/settings/stance", json={"stance": "observe"})
    r = client.post("/api/x/seal", json={"text": USER_TEXT, "site": "chatgpt.com"}, headers={"x-extratunnel-token": token("chat")})
    out = r.json()
    assert r.status_code == 200 and out["text"] == USER_TEXT and out["items"] == [] and out["counts"] == {} and out["would"]
    client.put("/api/settings/stance", json={"stance": "protect"})
    out = client.post("/api/x/seal", json={"text": USER_TEXT, "site": "chatgpt.com"}, headers={"x-extratunnel-token": token("chat")}).json()
    assert not any(p in out["text"] for p in PRIVATE) and out["items"] and out["would"] == {}


def test_the_built_in_chat_follows_the_stance(client, monkeypatch):
    from extratunnel import providers
    sent = []

    async def fake_stream(cfg, system, msgs, model):
        sent.append((system, msgs))
        yield "Noted ⟦ID_1⟧."
    monkeypatch.setattr(providers, "stream_chat", fake_stream)
    cid = client.post("/api/conversations", json={}).json()["conversation"]["id"]
    client.post("/api/conversations/%s/messages" % cid, json={"text": USER_TEXT})
    system, msgs = sent[-1]
    assert "privacy tunnel" in system and not any(p in msgs[-1]["content"] for p in PRIVATE)        # protect: sealed, with the guide
    client.put("/api/settings/stance", json={"stance": "observe"})
    cid = client.post("/api/conversations", json={}).json()["conversation"]["id"]
    r = client.post("/api/conversations/%s/messages" % cid, json={"text": USER_TEXT})
    system, msgs = sent[-1]
    assert msgs[-1]["content"] == USER_TEXT and "privacy tunnel" not in system                        # observe: as typed, no guide
    assert "Noted ⟦ID_1⟧." in r.text
    client.put("/api/settings/stance", json={"stance": "protect"})
    cid = client.post("/api/conversations", json={}).json()["conversation"]["id"]
    client.post("/api/conversations/%s/messages" % cid, json={"text": "What is two plus two?"})
    assert "privacy tunnel" not in sent[-1][0] and sent[-1][1][-1]["content"] == "What is two plus two?"            # nothing swapped: no guide
