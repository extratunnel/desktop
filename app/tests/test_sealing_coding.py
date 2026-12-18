# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Sealing must not damage coding work at the default level ("Essentials").

    * only exact, validated formats of real secrets and identity numbers are swapped: never a code identifier, a
      property path, a template slot, a version string or a year
    * the language guide is added only to a request in which something was swapped
    * pictures are sent on unless an admin chooses to have them taken out
    * a value gets the same stand-in on every turn of a conversation, and what was sent before is sent again byte
      for byte, so a provider's prompt cache keeps matching
    * when nothing was swapped the reply is handed on as it arrives, tool-call arguments included

Every provider here is a recorder inside the test; nothing leaves the machine.
"""
import json

import httpx
import pytest

from extratunnel import gateway
from extratunnel.config import PROFILES
from extratunnel.engine.detect import exact
from extratunnel.tunnel import Outbound


@pytest.fixture(autouse=True)
def essentials(every_kind_protected, monkeypatch):
    """The product's default level, not the strictest one the other test files use."""
    monkeypatch.setenv("EXTRATUNNEL_PROTECTION", "essentials")


@pytest.fixture()
def svc(home):
    from extratunnel.server import Ctx
    ctx = Ctx()
    assert ctx.svc.protect_level == "essentials" and ctx.svc.protect == frozenset({"SECRET", "CARD", "ID"})
    return ctx.svc


def seal(svc, text, scope="g:test:one", role="user"):
    ob = Outbound(svc, scope, dict(PROFILES["agent"]), "test")
    return ob.text(text, role), ob


# ----------------------------------------------------------------------------- what must never be touched
REACT = '''import { useEffect } from "react";

export function OAuthButton({ clientId, redirectUri }) {
  // member 2024 cohort keeps the legacy flow; see CHANGELOG 3.2.1
  const user = props.userId ? users[props.userId] : null;
  useEffect(() => { if (grace.period > 0) jack.connect(); }, [grace.period]);
  return <Provider clientId={clientId} redirect={redirectUri} token={token} key={user.id} />;
}
'''
PYTHON = '''import os

API_KEY = os.environ["OPENAI_API_KEY"]
password = getpass.getpass()
token = request.headers.get("Authorization")
DATABASE_URL = f"postgres://{user}:{password}@{host}:5432/app"
headers = {"Authorization": f"Bearer {token}", "X-Api-Key": "${API_KEY}"}
url = f"https://api.example.com/v1/users/{user_id}?api_key={api_key}"
session_id = 1048576
account_id = 42
max_tokens: int = 4096
version = "2.14.0"
released = 2024
order_no, invoice = 88231, "INV-2024-0042"
SECRET_KEY = "<your-secret-key>"
password: str = Field(..., min_length=8)
commit = "9f2c1e7a4b6d8f0a1c3e5b7d9f1a3c5e7b9d1f3a"
integrity = "sha512-Zx9Kq2Lm8Pv4Rt6Yw1Bn3Cd5Fg7Hj9Kl0Mn2Pq4Rs6Tu8Vw0Xy2Za4Bc6De8Fg0Hi2Jk4Lm6No8Pq0Rs2Tu4A=="
build_id = "kJ8xLq2ZpR4tVw7yBn3mCd6fGh9jKs1e"
'''
SHELL = '''$ git log --oneline | head -3
a1b2c3d Bump version to 1.2.3 (2024)
$ npm ls react
app@0.9.0 /Users/dev/app
`-- react@18.3.1
$ curl -s https://example.com/api?token=$TOKEN -H "Authorization: Bearer $(cat ~/.token)"
$ ls -la
-rw-r--r--  1 dev  staff  20241126 Nov 26 10:15 report_2024_final.csv
'''
TABLE = '''id,user_id,order_no,amount,status
1,1042,88231,19.99,paid
2,1043,88232,5.00,open
3,1044,88233,12.50,paid
'''


@pytest.mark.parametrize("text", [REACT, PYTHON, SHELL, TABLE], ids=["react", "python", "shell", "table"])
def test_ordinary_code_and_data_leave_exactly_as_written(svc, text):
    out, ob = seal(svc, text)
    assert out == text, [o for _, o in ob.items]
    assert ob.counts == {} and ob.items == []


@pytest.mark.parametrize("snippet", [
    "clientId={clientId}", "props.userId", "grace.period", "jack.connect", "member 2024", "ruth.hill", "v1.2.3", "2024-11-26",
    "order 88231", "ticket #40912", "customer 2024", "user_id=1042", "{token}", "${API_KEY}", "process.env.SECRET_KEY",
    "password = body.get('password')", 'type="password"', "token: string", "apiKey: <your key>", "pin 13", "token 1024",
    "license MIT-0", "License: GPL-3", "192.168.100", "0x52908400098527886E0F7030069857D2E4169EE7", "sk-learn-pipeline",
    "Basic authentication/authorization", "the token is invalid", "password is required", "1732612345678901", "account_id = 42",
    "sessionId: capturedTransport?.sessionId,", "const token = error51 ?? this.fallback;", '"key": "MediaTrackPrevious"',
    "**Password dialog**", "postgres://user:password@localhost:5432/app", "this._sessionId = opts?.sessionId;",
    "token = tokens[0]", "secret: config.secret", "api_key=os.getenv('API_KEY')",
])
def test_things_that_only_look_private_are_never_swapped(svc, snippet):
    for text in (snippet, "    x = call(%s)  # see docs\n    return x\n" % snippet, "Please fix this: %s in the handler." % snippet):
        out, ob = seal(svc, text)
        assert out == text, (snippet, ob.items)


# ----------------------------------------------------------------------------- what must still be swapped
@pytest.mark.parametrize("text,secret", [
    ("export OPENAI_API_KEY=sk-proj-abcdEFGH1234ijklMNOP5678qrstUVWX9012", "sk-proj-abcdEFGH1234ijklMNOP5678qrstUVWX9012"),
    ('ANTHROPIC_API_KEY = "sk-ant-api03-Zx9Kq2Lm8Pv4Rt6Yw1Bn3Cd5Fg7Hj9Kl"', "sk-ant-api03-Zx9Kq2Lm8Pv4Rt6Yw1Bn3Cd5Fg7Hj9Kl"),
    ("token: ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
    ("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ('password = "Tiger#2291"', "Tiger#2291"),
    ("DB_PASSWORD=hunter2hunter", "hunter2hunter"),
    ("db:\n  user: app\n  password: Sup3rS3cret!\n  port: 5432", "Sup3rS3cret!"),
    ("mysql -u root --password=Tiger#2291 app < dump.sql", "Tiger#2291"),
    ("export STRIPE_KEY=sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc", "sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc"),
    ('"client_secret": "9f8e7d6c5b4a39281706f5e4d3c2b1a0"', "9f8e7d6c5b4a39281706f5e4d3c2b1a0"),
    ("postgres://app:Xk29fLq8Tz@db.internal.example:5432/app", "Xk29fLq8Tz"),
    ("Authorization: Bearer abc123def456ghi789jkl012", "abc123def456ghi789jkl012"),
    ("the password is Tr0ub4dor&3", "Tr0ub4dor&3"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Zx9Kq2Lm8Pv4Rt6Yw1Bn3Cd5Fg7Hj9K\n-----END RSA PRIVATE KEY-----",
     "MIIEowIBAAKCAQEA0Zx9Kq2Lm8Pv4Rt6Yw1Bn3Cd5Fg7Hj9K"),
    ("card 4111 1111 1111 1111 exp 12/27", "4111 1111 1111 1111"),
    ("charge 4532015112830366 now", "4532015112830366"),
    ("SSN 078-05-1120 on file", "078-05-1120"),
    ("ssn: 078051120", "078051120"),
    ("IBAN GB82 WEST 1234 5698 7654 32", "GB82 WEST 1234 5698 7654 32"),
    ("iban=DE89370400440532013000", "DE89370400440532013000"),
    ("account number: 4471009822", "4471009822"),
    ("routing 021000021", "021000021"),
    ("passport X1234567 expires soon", "X1234567"),
    ("CPF 111.444.777-35", "111.444.777-35"),
])
def test_real_secrets_cards_and_identity_numbers_are_still_swapped(svc, text, secret):
    for wrapped in (text, "# config\n%s\nprint('done')\n" % text):
        out, ob = seal(svc, wrapped)
        assert secret not in out, (text, out)
        assert ob.counts and set(ob.counts) <= {"SECRET", "CARD", "ID"}
        back = svc.unseal("g:test:one", out)[0]
        assert back == wrapped                                           # and the reply side puts it back exactly


def test_this_products_own_source_code_leaves_as_written(svc):
    """A code base full of the words password, token, key, secret, proxy and certificate, and of none of the things."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "extratunnel"
    for name in ("switch.py", "server.py", "gateway.py", "toolconfig.py", "guard/proxy.py", "intercept/engine.py", "intercept/ca.py",
                 "web/assets/js/views/switch.js", "web/assets/js/wording.js"):
        text = (root / name).read_text(encoding="utf-8")
        out, ob = seal(svc, text, scope="g:test:" + name)
        assert out == text, (name, sorted({o for _, o in ob.items})[:10])


def test_a_table_column_that_names_an_identity_number_is_swapped_and_an_id_column_is_not(svc):
    text = "id,full_name,ssn,card_number,password\n1,Dana Whitlock,078051120,4111111111111111,Tiger#2291\n2,Robin Marsh,219099999,4532015112830366,hunter22\n"
    out, ob = seal(svc, text)
    for private in ("078051120", "219099999", "4111111111111111", "4532015112830366", "Tiger#2291", "hunter22"):
        assert private not in out
    assert out.startswith("id,full_name,ssn,card_number,password\n1,Dana Whitlock,") and "\n2,Robin Marsh," in out      # ids and names stay


def test_a_luhn_failing_number_and_a_made_up_ssn_are_left(svc):
    for text in ("card 4111 1111 1111 1112", "ref 000-00-0000", "build 123-45-0000"):
        assert seal(svc, text)[0] == text


def test_the_exact_rules_on_their_own():
    found = exact.values('password = "Tiger#2291"\nclientId={clientId}\nmember 2024\naccount number 12345678\n')
    assert found == {"Tiger#2291", "12345678"}
    assert exact.confirms(found, "Tiger#2291") and not exact.confirms(found, "{clientId") and not exact.confirms(found, "2024")
    assert exact.values("") == frozenset() and exact.values("nothing private here") == frozenset()


def test_a_web_address_with_a_template_slot_is_not_a_secret(svc):
    for text in ("fetch(`https://api.example.com/items?token=${token}&page=2`)", "GET https://example.com/cb?api_key={api_key}",
                 "postgres://${DB_USER}:${DB_PASS}@localhost/app", "https://user:<password>@host.example/x"):
        assert seal(svc, text)[0] == text


def test_the_stricter_levels_still_swap_more(home, monkeypatch):
    monkeypatch.setenv("EXTRATUNNEL_PROTECTION", "everything")
    from extratunnel.server import Ctx
    svc = Ctx().svc
    out, ob = seal(svc, "member 2024 logged in as ruth.hill")
    assert "ruth.hill" not in out and ob.counts                         # "Everything" is unchanged: anything unfamiliar is swapped


# ----------------------------------------------------------------------------- the guide, pictures, the provider's cache
@pytest.fixture()
def upstream(client):
    state = {"requests": [], "reply": None}

    def handler(request: httpx.Request):
        state["requests"].append({"url": str(request.url), "headers": dict(request.headers), "body": request.content})
        return state["reply"](request)
    client.app.state.ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return state


def ok(_req):
    return httpx.Response(200, json={"id": "msg_1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}]})


CLAUDE_CODE_SYSTEM = [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1; cc_entrypoint=cli"},
                      {"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude.", "cache_control": {"type": "ephemeral", "scope": "global"}},
                      {"type": "text", "text": "Working directory: /Users/dev/app\nIs a git repo: yes", "cache_control": {"type": "ephemeral"}}]
TOOLS = [{"name": "Read", "description": "Read a file", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}]


def agent_body(*messages, **extra):
    return {"model": "claude-x", "max_tokens": 500, "stream": False, "system": CLAUDE_CODE_SYSTEM, "tools": TOOLS,
            "messages": list(messages), **extra}


def test_a_request_with_nothing_private_leaves_byte_for_byte_and_gets_no_guide(client, token, upstream):
    upstream["reply"] = ok
    body = agent_body({"role": "user", "content": [{"type": "text", "text": "Fix the OAuth button.\n\n" + REACT}]},
                      {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {"path": "src/OAuthButton.jsx"}}]},
                      {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": PYTHON},
                                                   {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8="}}]})
    raw = json.dumps(body, indent=1).encode()                                # an app's own formatting, kept
    r = client.post("/t/%s/v1/messages" % token("agent"), content=raw,
                    headers={"authorization": "Bearer sk-ant-oat-own", "anthropic-version": "2023-06-01", "content-type": "application/json"})
    assert r.status_code == 200 and r.json()["content"][0]["text"] == "ok"
    sent = upstream["requests"][0]["body"]
    assert sent == raw                                                      # nothing added, nothing rewritten, the picture included
    assert b"privacy tunnel" not in sent
    receipt = client.get("/api/receipts/%s" % r.headers["x-extratunnel-receipt"]).json()["body"]
    assert receipt["sealed"] == {} and receipt["removed"] == {"image_sent": 1} and receipt["stance"] == "protect"


def test_the_guide_goes_only_into_a_request_that_holds_a_stand_in_and_sits_where_the_first_one_is(client, token, upstream):
    upstream["reply"] = ok
    tok = token("agent")
    headers = {"x-api-key": "sk-ant-own-key", "anthropic-version": "2023-06-01"}
    first = {"role": "user", "content": [{"type": "text", "text": "Look at the config loader."}]}
    turn1 = agent_body(first)
    client.post("/t/%s/v1/messages" % tok, json=turn1, headers=headers)
    sent1 = json.loads(upstream["requests"][-1]["body"])
    assert sent1 == turn1                                                    # nothing swapped: nothing added

    key = "sk-proj-abcdEFGH1234ijklMNOP5678qrstUVWX9012"
    rest = [{"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {"path": ".env"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "OPENAI_API_KEY=%s\nDEBUG=1\n" % key}]}]
    turn2 = agent_body(first, *rest)
    client.post("/t/%s/v1/messages" % tok, json=turn2, headers=headers)
    sent2 = json.loads(upstream["requests"][-1]["body"])
    assert key not in json.dumps(sent2)
    assert sent2["system"] == CLAUDE_CODE_SYSTEM                             # an app's own system text is never added to
    assert sent2["messages"][0] == first and sent2["messages"][1] == rest[0]     # everything before the first stand-in is as it was
    guided = sent2["messages"][2]["content"]
    assert guided[0]["type"] == "tool_result" and "privacy tunnel" in guided[-1]["text"]      # the guide rides in that message, after the result
    standin = guided[0]["content"].split("=", 1)[1].split("\n")[0]
    assert standin != key and standin.startswith("sk-proj-")

    # the next turn: the same stand-in, the guide in the same place, and everything sent before is sent again unchanged
    # (the tool was handed the reply with the real key put back, so its copy of the conversation holds the real key)
    more = [{"role": "assistant", "content": [{"type": "text", "text": "The key %s is read in config.py." % key}]},
            {"role": "user", "content": [{"type": "text", "text": "Rotate it and keep 2024 in the footer."}]}]
    turn3 = agent_body(first, *rest, *more)
    client.post("/t/%s/v1/messages" % tok, json=turn3, headers=headers)
    sent3 = json.loads(upstream["requests"][-1]["body"])
    assert sent3["messages"][:3] == sent2["messages"] and sent3["system"] == sent2["system"]
    assert sent3["messages"][3]["content"][0]["text"] == "The key %s is read in config.py." % standin
    assert sum("privacy tunnel" in json.dumps(m) for m in sent3["messages"]) == 1            # one guide, not one per turn
    prefix = json.dumps(sent2["messages"], ensure_ascii=False)[:-1]
    assert json.dumps(sent3["messages"], ensure_ascii=False).startswith(prefix)              # what a prompt cache matches on


def test_stand_ins_survive_a_restart_of_the_server(home, monkeypatch):
    from extratunnel.server import Ctx
    text = "OPENAI_API_KEY=sk-proj-abcdEFGH1234ijklMNOP5678qrstUVWX9012 and card 4111 1111 1111 1111"
    before, _ = seal(Ctx().svc, text, scope="g:t:conv")
    after, _ = seal(Ctx().svc, text, scope="g:t:conv")                       # a new process reads the same Codebook from disk
    assert before == after and "sk-proj-abcd" not in before
    other, _ = seal(Ctx().svc, text, scope="g:t:another")
    assert other != before                                                   # another conversation gets its own stand-ins


def test_openai_and_responses_requests_get_the_guide_only_when_something_was_swapped(client, token, upstream):
    upstream["reply"] = lambda req: httpx.Response(200, json={"id": "x", "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                                                                                     "finish_reason": "stop"}], "output": []})
    tok, headers = token("agent"), {"authorization": "Bearer sk-own-key-123"}
    plain = {"model": "gpt-x", "messages": [{"role": "system", "content": "You are terse."}, {"role": "user", "content": REACT}]}
    raw = json.dumps(plain, separators=(",", ":")).encode()
    client.post("/t/%s/v1/chat/completions" % tok, content=raw, headers={**headers, "content-type": "application/json"})
    assert upstream["requests"][-1]["body"] == raw
    secret = {"model": "gpt-x", "messages": [{"role": "system", "content": "You are terse."}, {"role": "user", "content": 'password = "Tiger#2291"'}]}
    client.post("/t/%s/v1/chat/completions" % tok, json=secret, headers=headers)
    sent = json.loads(upstream["requests"][-1]["body"])
    assert [m["role"] for m in sent["messages"]] == ["system", "system", "user"] and "privacy tunnel" in sent["messages"][1]["content"]
    assert "Tiger#2291" not in json.dumps(sent)

    plain = {"model": "gpt-x", "instructions": "Be brief.", "input": "What does grace.period do in " + REACT}
    client.post("/t/%s/v1/responses" % tok, json=plain, headers=headers)
    assert json.loads(upstream["requests"][-1]["body"]) == plain
    client.post("/t/%s/v1/responses" % tok, json={"model": "gpt-x", "input": "my card is 4111 1111 1111 1111"}, headers=headers)
    sent = json.loads(upstream["requests"][-1]["body"])
    assert "privacy tunnel" in sent["instructions"] and "4111 1111" not in sent["input"]


def test_pictures_are_sent_unless_an_admin_takes_them_out(client, token, upstream):
    upstream["reply"] = ok
    assert client.get("/api/settings").json()["policy"]["images"] == "allow"
    picture = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8="}}
    body = {"model": "claude-x", "max_tokens": 10, "messages": [{"role": "user", "content": [{"type": "text", "text": "what is this?"}, picture]}]}
    client.post("/t/%s/v1/messages" % token("agent"), json=body, headers={"x-api-key": "sk-ant-own-key"})
    assert json.loads(upstream["requests"][-1]["body"]) == body
    client.put("/api/settings/policy", json={"images": "block"})
    client.post("/t/%s/v1/messages" % token("agent"), json=body, headers={"x-api-key": "sk-ant-own-key"})
    sent = json.loads(upstream["requests"][-1]["body"])
    assert "aGVsbG8=" not in json.dumps(sent) and "image was attached" in sent["messages"][0]["content"][1]["text"]


# ----------------------------------------------------------------------------- streamed replies
def sse(*events):
    return [(("event: %s\n" % name) if name else "").encode() + b"data: " + json.dumps(data).encode() + b"\n\n" for name, data in events]


TOOL_CALL = sse(
    ("message_start", {"type": "message_start", "message": {"id": "msg_9", "content": []}}),
    ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "Write", "input": {}}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": '{"path": "src/a'}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": 'pp.py", "text": "x"}'}}),
    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
    ("message_stop", {"type": "message_stop"}))


def test_tool_call_arguments_are_handed_on_as_they_arrive_when_nothing_was_swapped(svc):
    seen = []
    plain = gateway.AnthropicStream(svc, "g:t:plain", on_id=seen.append, plain=True)
    for piece in TOOL_CALL:
        assert plain.feed(piece) == piece                                    # each piece out the moment it comes in, untouched
    assert seen == ["msg_9"]                                                 # the reply's id is still noted
    held = gateway.AnthropicStream(svc, "g:t:held")
    out = [held.feed(piece) for piece in TOOL_CALL]
    assert out[2] == b"" and out[3] == b"" and b'"partial_json"' in out[4]   # with stand-ins about, arguments wait for the block to end

    chat = gateway.OpenAIStream(svc, "g:t:plain", plain=True)
    piece = b'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\\"a\\":"}}]}}]}\n\n'
    assert chat.feed(piece) == piece
    responses = gateway.ResponsesStream(svc, "g:t:plain", on_id=seen.append, plain=True)
    piece = b'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","delta":"{\\"a\\""}\n\n'
    assert responses.feed(b'data: {"type":"response.created","response":{"id":"resp_7"}}\n\n') and responses.feed(piece) == piece
    assert seen == ["msg_9", "resp_7"]


def test_through_the_gateway_a_streamed_tool_call_is_untouched_without_stand_ins_and_restored_with_them(client, token, upstream):
    class Pieces(httpx.AsyncByteStream):
        def __init__(self, parts):
            self.parts = parts

        async def __aiter__(self):
            for part in self.parts:
                yield part
    upstream["reply"] = lambda req: httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=Pieces(TOOL_CALL))
    tok, headers = token("agent"), {"x-api-key": "sk-ant-own-key"}
    body = {"model": "claude-x", "max_tokens": 50, "stream": True, "tools": TOOLS, "messages": [{"role": "user", "content": "Write src/app.py"}]}
    r = client.post("/t/%s/v1/messages" % tok, json=body, headers=headers)
    assert r.content == b"".join(TOOL_CALL)                                  # byte for byte

    key = "sk-proj-abcdEFGH1234ijklMNOP5678qrstUVWX9012"
    body["messages"] = [{"role": "user", "content": "Put OPENAI_API_KEY=%s into .env" % key}]
    seen = {}

    def reply(req):
        standin = json.loads(req.content)["messages"][0]["content"].split("=", 1)[1].split(" ")[0]
        seen["standin"] = standin
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=Pieces(sse(
            ("message_start", {"type": "message_start", "message": {"id": "msg_10", "content": []}}),
            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "Write", "input": {}}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": '{"text": "OPENAI_API_KEY=' + standin[:9]}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": standin[9:] + '"}'}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}), ("message_stop", {"type": "message_stop"}))))
    upstream["reply"] = reply
    r = client.post("/t/%s/v1/messages" % tok, json=body, headers=headers)
    assert seen["standin"] != key and seen["standin"] not in r.text
    args = "".join(json.loads(line[6:])["delta"]["partial_json"] for line in r.text.split("\n") if line.startswith("data: ") and "partial_json" in line)
    assert json.loads(args) == {"text": "OPENAI_API_KEY=" + key}             # the tool is handed the real key
