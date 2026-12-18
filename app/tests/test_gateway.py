# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The API gateway: what an app or agent sends is sealed in the provider's own wire format,
and the reply (plain or streamed, text or tool call) comes back with real values."""
import json

import httpx
import pytest

PRIVATE = ["Margaret", "Oyelaran", "m.oyelaran@fernhill-logistics.com", "512-44-9087", "18,250.75", "4532 0151 1283 0366"]
USER_TEXT = ("Customer Margaret Oyelaran (m.oyelaran@fernhill-logistics.com, SSN 512-44-9087, card 4532 0151 1283 0366) "
             "owes $18,250.75. Draft a reminder and work out a 2% late fee.")


def sse(*events):
    out = b""
    for name, data in events:
        out += (("event: %s\n" % name) if name else "").encode() + b"data: " + json.dumps(data).encode() + b"\n\n"
    return out


class Drip(httpx.AsyncByteStream):
    """A streamed provider reply, cut into awkward 37-byte pieces like a real network would."""

    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        for i in range(0, len(self.data), 37):
            yield self.data[i:i + 37]


def stream_reply(data):
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=Drip(data))


@pytest.fixture()
def upstream(client):
    """Replace the internet with a recorder. `reply` decides what the provider answers."""
    state = {"requests": [], "reply": None}

    def handler(request: httpx.Request):
        state["requests"].append({"url": str(request.url), "headers": dict(request.headers), "body": request.content.decode()})
        return state["reply"](request)
    client.app.state.ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return state


def assert_nothing_private(state):
    for req in state["requests"]:
        for private in PRIVATE:
            assert private not in req["body"], "%r left the device" % private


# ----------------------------------------------------------------------------- Anthropic Messages
def anthropic_body(**extra):
    return {"model": "claude-x", "max_tokens": 500, "system": "You help the collections team.",
            "messages": [{"role": "user", "content": USER_TEXT}], **extra}


def test_anthropic_plain_reply(client, token, upstream):
    upstream["reply"] = lambda req: httpx.Response(200, json={
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-x", "stop_reason": "tool_use",
        "content": [{"type": "thinking", "thinking": "plan for ⟦NAME_1⟧", "signature": "sig"},
                    {"type": "text", "text": "Dear ⟦NAME_1⟧ ⟦NAME_2⟧, a late fee of ⟦= AMT_1 * 2 / 100⟧ applies."},
                    {"type": "tool_use", "id": "tu_1", "name": "send_email",
                     "input": {"to": "⟦EMAIL_1⟧", "subject": "Reminder for ⟦NAME_1⟧", "amount": "⟦= AMT_1 * 102 / 100⟧"}}]})
    r = client.post("/t/%s/v1/messages" % token("chat"), json=anthropic_body(), headers={"x-api-key": "sk-ant-own-key"})
    assert r.status_code == 200 and r.headers["x-extratunnel-receipt"].startswith("r_")
    assert_nothing_private(upstream)
    sent = json.loads(upstream["requests"][0]["body"])
    assert upstream["requests"][0]["url"] == "https://api.anthropic.com/v1/messages"
    assert upstream["requests"][0]["headers"]["x-api-key"] == "sk-ant-own-key"      # the caller's own key is passed on
    assert "privacy tunnel" in sent["system"][-1]["text"]                            # the language guide was added
    content = r.json()["content"]
    assert content[0] == {"type": "thinking", "thinking": "plan for ⟦NAME_1⟧", "signature": "sig"}   # signed: untouched
    assert content[1]["text"] == "Dear Margaret Oyelaran, a late fee of $365.02 applies."
    assert content[2]["input"] == {"to": "m.oyelaran@fernhill-logistics.com", "subject": "Reminder for Margaret", "amount": "$18,615.77"}


def test_anthropic_streamed_reply_with_split_handles_and_tool_call(client, token, upstream):
    upstream["reply"] = lambda req: stream_reply(sse(
        ("message_start", {"type": "message_start", "message": {"id": "m", "role": "assistant", "content": []}}),
        ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Dear ⟦NA"}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ME_1⟧, fee ⟦= AMT_1 "}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "* 2 / 100⟧"}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ("content_block_start", {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "tu", "name": "grep", "input": {}}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"pattern\": \"⟦NAM"}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "E_2⟧\"}"}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}}),
        ("message_stop", {"type": "message_stop"})))
    with client.stream("POST", "/t/%s/v1/messages" % token("chat"), json=anthropic_body(stream=True),
                       headers={"authorization": "Bearer own-oauth-token"}) as r:
        raw = b"".join(r.iter_bytes()).decode()
    assert_nothing_private(upstream)
    assert upstream["requests"][0]["headers"]["authorization"] == "Bearer own-oauth-token"
    events = [json.loads(line[6:]) for line in raw.split("\n") if line.startswith("data: ")]
    text = "".join(e["delta"]["text"] for e in events if e.get("delta", {}).get("type") == "text_delta")
    assert text == "Dear Margaret, fee $365.02"
    for e in events:                                           # no half handle ever reaches the app
        piece = e.get("delta", {}).get("text", "")
        assert piece.count("⟦") == piece.count("⟧") == 0
    args = "".join(e["delta"]["partial_json"] for e in events if e.get("delta", {}).get("type") == "input_json_delta")
    assert json.loads(args) == {"pattern": "Oyelaran"}
    assert [e["type"] for e in events][-1] == "message_stop"


def test_agent_history_tool_results_and_images(client, token, upstream):
    upstream["reply"] = lambda req: httpx.Response(200, json={"id": "m", "type": "message", "role": "assistant",
                                                              "content": [{"type": "text", "text": "ok"}]})
    body = anthropic_body(messages=[
        {"role": "user", "content": USER_TEXT},
        {"role": "assistant", "content": [{"type": "text", "text": "I will look up Margaret Oyelaran."},
                                          {"type": "tool_use", "id": "t1", "name": "read", "input": {"path": "crm/Oyelaran.txt"}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "Margaret Oyelaran, SSN 512-44-9087, balance $18,250.75"}]},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8="}}]}],
        tools=[{"name": "read", "description": "Read a file", "input_schema": {"type": "object"}}])
    tok = token("chat")
    client.put("/api/settings/policy", json={"images": "block"})             # an admin chose to keep pictures back (the default sends them)
    r = client.post("/t/%s/v1/messages" % tok, json=body, headers={"x-api-key": "sk-ant-own-key"})
    assert r.status_code == 200
    assert_nothing_private(upstream)
    sent = json.loads(upstream["requests"][0]["body"])
    assert "aGVsbG8=" not in upstream["requests"][0]["body"]                 # the image did not leave
    assert sent["tools"] == body["tools"]                                    # tool definitions are fixed app text
    first = sent["messages"][0]["content"]
    again = sent["messages"][2]["content"][0]["content"][0]["text"]
    name = first.split("Customer ")[1].split(" (")[0]
    assert name in again                                                     # same person, same handles, everywhere
    receipt = client.get("/api/receipts/%s" % r.headers["x-extratunnel-receipt"]).json()["body"]
    assert receipt["removed"] == {"image": 1} and receipt["verdict"] == "pass" and len(receipt["static_sha256"]) == 2
    # the next request of the same conversation keeps the same handles
    client.post("/t/%s/v1/messages" % tok, json=body, headers={"x-api-key": "sk-ant-own-key"})
    assert json.loads(upstream["requests"][1]["body"])["messages"] == sent["messages"]


def test_blocked_request_never_reaches_the_provider(enforce, client, token, upstream, monkeypatch):      # the stance Enforce
    import extratunnel.tunnel as t
    monkeypatch.setattr(t.TunnelService, "_repair", staticmethod(lambda vault, text, bad: (text, [])))
    monkeypatch.setattr(t, "violations", lambda payload, policy=None: ["something"])
    r = client.post("/t/%s/v1/messages" % token("chat"), json=anthropic_body(), headers={"x-api-key": "sk-ant-own-key"})
    assert r.status_code == 422 and "Nothing was sent" in r.json()["error"]["message"]
    assert upstream["requests"] == []
    assert client.get("/api/receipts?verdict=blocked").json()["receipts"][0]["body"]["verdict"] == "blocked"


def test_gateway_needs_a_token_and_refuses_unknown_endpoints(client, token, upstream):
    assert client.post("/v1/messages", json=anthropic_body(), headers={"x-api-key": "sk-ant-own-key"}).status_code == 401
    assert client.post("/t/et_nope/v1/messages", json=anthropic_body()).status_code == 401
    assert client.post("/t/%s/v1/embeddings" % token("chat"), json={"input": USER_TEXT}).status_code == 501
    assert client.post("/t/%s/v1/responses" % token("chat"), json={"input": USER_TEXT}).status_code == 400   # no key anywhere
    assert upstream["requests"] == []


def test_server_side_key_replaces_the_callers(client, token, upstream):
    client.put("/api/settings/providers", json={"providers": [
        {"id": "anthropic", "kind": "anthropic", "label": "Anthropic", "models": ["claude-x"], "api_key": "sk-ant-company"}]})
    upstream["reply"] = lambda req: httpx.Response(200, json={"id": "m", "type": "message", "role": "assistant",
                                                              "content": [{"type": "text", "text": "Hi ⟦NAME_1⟧"}]})
    tok = token("chat")
    r = client.post("/v1/messages", json=anthropic_body(), headers={"x-api-key": tok})   # the app only knows the tunnel token
    assert r.json()["content"][0]["text"] == "Hi Margaret"
    assert upstream["requests"][0]["headers"]["x-api-key"] == "sk-ant-company"
    assert tok not in json.dumps(upstream["requests"][0]["headers"])
    assert_nothing_private(upstream)


# ----------------------------------------------------------------------------- OpenAI Chat Completions
def openai_body(**extra):
    return {"model": "gpt-x", "messages": [{"role": "system", "content": "You help the collections team."},
                                           {"role": "user", "content": USER_TEXT}], **extra}


def test_openai_plain_reply_and_tool_call(client, token, upstream):
    upstream["reply"] = lambda req: httpx.Response(200, json={"id": "c", "object": "chat.completion", "choices": [{
        "index": 0, "finish_reason": "tool_calls", "message": {"role": "assistant", "content": "Writing to ⟦NAME_1⟧ ⟦NAME_2⟧.",
        "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "send_email",
                        "arguments": json.dumps({"to": "⟦EMAIL_1⟧", "fee": "⟦= AMT_1 * 2 / 100⟧"})}}]}}]})
    r = client.post("/t/%s/v1/chat/completions" % token("chat"), json=openai_body(), headers={"authorization": "Bearer sk-own"})
    assert r.status_code == 200
    assert_nothing_private(upstream)
    sent = json.loads(upstream["requests"][0]["body"])
    assert upstream["requests"][0]["url"] == "https://api.openai.com/v1/chat/completions"
    assert [m["role"] for m in sent["messages"]] == ["system", "system", "user"] and "privacy tunnel" in sent["messages"][1]["content"]
    msg = r.json()["choices"][0]["message"]
    assert msg["content"] == "Writing to Margaret Oyelaran."
    assert json.loads(msg["tool_calls"][0]["function"]["arguments"]) == {"to": "m.oyelaran@fernhill-logistics.com", "fee": "$365.02"}


def test_openai_streamed_reply(client, token, upstream):
    def chunk(delta, finish=None):
        return (None, {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    upstream["reply"] = lambda req: stream_reply(sse(
        chunk({"role": "assistant", "content": "Dear ⟦NAME"}), chunk({"content": "_1⟧, total ⟦= AMT_1"}), chunk({"content": " * 102 / 100⟧"}),
        chunk({"tool_calls": [{"index": 0, "id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": ""}}]}),
        chunk({"tool_calls": [{"index": 0, "function": {"arguments": "{\"email\": \"⟦EMA"}}]}),
        chunk({"tool_calls": [{"index": 0, "function": {"arguments": "IL_1⟧\"}"}}]}),
        chunk({}, "tool_calls")) + b"data: [DONE]\n\n")
    with client.stream("POST", "/t/%s/v1/chat/completions" % token("chat"), json=openai_body(stream=True),
                       headers={"authorization": "Bearer sk-own"}) as r:
        raw = b"".join(r.iter_bytes()).decode()
    assert_nothing_private(upstream)
    assert raw.rstrip().endswith("data: [DONE]")
    chunks = [json.loads(line[6:]) for line in raw.split("\n") if line.startswith("data: {")]
    text = "".join(c["choices"][0]["delta"].get("content") or "" for c in chunks)
    assert text == "Dear Margaret, total $18,615.77"
    args = "".join(tc["function"].get("arguments", "") for c in chunks for tc in c["choices"][0]["delta"].get("tool_calls", []))
    assert json.loads(args) == {"email": "m.oyelaran@fernhill-logistics.com"}
    assert chunks[-1]["choices"][0]["finish_reason"] == "tool_calls"


def test_without_any_key_the_local_sign_in_answers(client, token, monkeypatch):
    from extratunnel import providers
    seen = []

    async def fake(cfg, system, messages, model):
        seen.append((system, messages, model))
        yield "Hello ⟦NAME_1⟧ ⟦NAME_2⟧"
    monkeypatch.setitem(providers._KINDS, "claude-cli", fake)
    tok = token("chat")
    r = client.post("/v1/chat/completions", json=openai_body(), headers={"authorization": "Bearer " + tok})
    assert r.json()["choices"][0]["message"]["content"] == "Hello Margaret Oyelaran"
    r = client.post("/v1/messages", json=anthropic_body(model="claude-haiku-x"), headers={"x-api-key": tok})
    assert r.json()["content"][0]["text"] == "Hello Margaret Oyelaran" and seen[-1][2] == "haiku"
    for private in PRIVATE:
        assert private not in json.dumps(seen, ensure_ascii=False)


# ----------------------------------------------------------------------------- OpenAI Responses
def test_responses_api_plain_and_follow_up_keeps_the_codebook(client, token, upstream):
    upstream["reply"] = lambda req: httpx.Response(200, json={"id": "resp_1", "object": "response", "output": [
        {"type": "reasoning", "id": "rs_1", "summary": []},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Dear ⟦NAME_1⟧ ⟦NAME_2⟧, fee ⟦= AMT_1 * 2 / 100⟧."}]},
        {"type": "function_call", "call_id": "c1", "name": "send_email", "arguments": json.dumps({"to": "⟦EMAIL_1⟧"})}]})
    tok = token("chat")
    body = {"model": "gpt-x", "instructions": "You help the collections team.", "input": USER_TEXT}
    r = client.post("/t/%s/v1/responses" % tok, json=body, headers={"authorization": "Bearer sk-own"})
    assert r.status_code == 200
    assert_nothing_private(upstream)
    sent = json.loads(upstream["requests"][0]["body"])
    assert upstream["requests"][0]["url"] == "https://api.openai.com/v1/responses" and "privacy tunnel" in sent["instructions"]
    out = r.json()["output"]
    assert out[1]["content"][0]["text"] == "Dear Margaret Oyelaran, fee $365.02."
    assert json.loads(out[2]["arguments"]) == {"to": "m.oyelaran@fernhill-logistics.com"}
    # a follow-up that only carries the new turn still resolves the earlier handles
    upstream["reply"] = lambda req: httpx.Response(200, json={"id": "resp_2", "object": "response", "output": [
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Sent to ⟦EMAIL_1⟧."}]}]})
    follow = {"model": "gpt-x", "previous_response_id": "resp_1", "input": [
        {"type": "function_call_output", "call_id": "c1", "output": "delivered to m.oyelaran@fernhill-logistics.com"}]}
    r = client.post("/t/%s/v1/responses" % tok, json=follow, headers={"authorization": "Bearer sk-own"})
    assert r.json()["output"][0]["content"][0]["text"] == "Sent to m.oyelaran@fernhill-logistics.com."
    assert_nothing_private(upstream)


def test_responses_api_streamed(client, token, upstream):
    def ev(kind, **fields):
        return (kind, {"type": kind, **fields})
    final = {"id": "resp_9", "output": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": "Dear ⟦NAME_1⟧, total ⟦= AMT_1 * 102 / 100⟧"}]},
        {"type": "function_call", "call_id": "c1", "name": "lookup", "arguments": "{\"email\": \"⟦EMAIL_1⟧\"}"}]}
    upstream["reply"] = lambda req: stream_reply(sse(
        ev("response.created", response={"id": "resp_9"}),
        ev("response.output_text.delta", item_id="m1", output_index=0, content_index=0, delta="Dear ⟦NA"),
        ev("response.output_text.delta", item_id="m1", output_index=0, content_index=0, delta="ME_1⟧, total ⟦= AMT_1 * 102"),
        ev("response.output_text.delta", item_id="m1", output_index=0, content_index=0, delta=" / 100⟧"),
        ev("response.output_text.done", item_id="m1", output_index=0, content_index=0, text="Dear ⟦NAME_1⟧, total ⟦= AMT_1 * 102 / 100⟧"),
        ev("response.function_call_arguments.delta", item_id="f1", output_index=1, delta="{\"email\": \"⟦EMA"),
        ev("response.function_call_arguments.delta", item_id="f1", output_index=1, delta="IL_1⟧\"}"),
        ev("response.function_call_arguments.done", item_id="f1", output_index=1, arguments="{\"email\": \"⟦EMAIL_1⟧\"}"),
        ev("response.completed", response=final)))
    with client.stream("POST", "/t/%s/v1/responses" % token("chat"), json={"model": "gpt-x", "input": USER_TEXT, "stream": True},
                       headers={"authorization": "Bearer sk-own"}) as r:
        raw = b"".join(r.iter_bytes()).decode()
    assert_nothing_private(upstream)
    events = [json.loads(line[6:]) for line in raw.split("\n") if line.startswith("data: ")]
    text = "".join(e["delta"] for e in events if e["type"] == "response.output_text.delta")
    assert text == "Dear Margaret, total $18,615.77"
    assert [e for e in events if e["type"] == "response.output_text.done"][0]["text"] == text
    args = "".join(e["delta"] for e in events if e["type"] == "response.function_call_arguments.delta")
    assert json.loads(args) == {"email": "m.oyelaran@fernhill-logistics.com"}
    done = events[-1]["response"]["output"]
    assert done[0]["content"][0]["text"] == text and json.loads(done[1]["arguments"]) == {"email": "m.oyelaran@fernhill-logistics.com"}
    assert "⟦" not in raw
