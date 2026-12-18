# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The parts of interception that need no network: the Gemini adapter, the treatment table, the chat-site
stream parsers, learn mode's skeletons and the "which app" look-up."""
import json
import struct
from concurrent.futures import Future

import pytest

from extratunnel import gateway
from extratunnel.intercept import adapters, gemini, learn, routes, sites, whoami

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")


NAME = "Margaret Oyelaran"
TEXT = "Call %s on +1 415 555 0142 about invoice 88231." % NAME


@pytest.fixture()
def env(home):
    from extratunnel.server import Ctx
    ctx = Ctx()
    return adapters.Env(ctx.svc, adapters.Scopes(ctx.store), "block", None, "test app")


def req(host, path, body, query="", method="POST", headers=()):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return adapters.Request(host, method, path, query, list(headers), raw)


# ---------------------------------------------------------------------------- Gemini
def test_gemini_seals_every_kind_of_part_in_both_spellings(env):
    body = {"contents": [
        {"role": "user", "parts": [{"text": TEXT}, {"inline_data": {"mime_type": "application/pdf", "data": "AAAA"}},
                                   {"fileData": {"fileUri": "https://files.example/secret.pdf", "mimeType": "application/pdf"}}]},
        {"role": "model", "parts": [{"functionCall": {"name": "find", "args": {"who": NAME, "n": 3}}}, {"executableCode": {"language": "PYTHON", "code": "print('%s')" % NAME}}]},
        {"role": "user", "parts": [{"function_response": {"name": "find", "response": {"rows": [{"name": NAME}]}}},
                                   {"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": NAME}}]}],
        "system_instruction": {"parts": [{"text": "Help " + NAME}]}, "tools": [{"functionDeclarations": [{"name": "find"}]}],
        "generationConfig": {"temperature": 0.1, "responseSchema": {"type": "OBJECT"}}}
    call = routes.ADAPTERS["gemini"].open(req("generativelanguage.googleapis.com", "/v1beta/models/gemini-x:generateContent", body), env)
    sent = json.loads(call.data)
    assert "Oyelaran" not in call.data.decode() and "415 555 0142" not in call.data.decode() and "secret.pdf" not in call.data.decode()
    assert "system_instruction" in sent and "systemInstruction" not in sent and sent["system_instruction"]["parts"][-1]["text"] == gateway.FULL_GUIDE
    assert sent["contents"][0]["parts"][1] == {"text": gateway.FILE_NOTE} and sent["contents"][0]["parts"][2] == {"text": gateway.FILE_NOTE}
    assert sent["contents"][1]["parts"][0]["functionCall"]["args"]["n"] == 3 and sent["generationConfig"] == body["generationConfig"]
    assert call.ob.removed == {"file": 1, "file_ref": 1} and call.model == "gemini-x" and not call.streaming
    # the reply: text and function-call arguments come back with real values
    echo = {"candidates": [{"content": {"role": "model", "parts": [{"text": sent["contents"][0]["parts"][0]["text"]},
                                                                  {"functionCall": {"name": "find", "args": sent["contents"][1]["parts"][0]["functionCall"]["args"]}}]}}]}
    back = json.loads(call.unseal_body(json.dumps(echo).encode(), "application/json"))
    assert back["candidates"][0]["content"]["parts"][0]["text"] == TEXT and back["candidates"][0]["content"]["parts"][1]["functionCall"]["args"]["who"] == NAME
    call.finish()


def test_gemini_images_follow_the_images_policy_and_bad_shapes_are_refused(env):
    part = {"inlineData": {"mimeType": "image/png", "data": "QUJD"}}
    env.images = "allow"
    call = routes.ADAPTERS["gemini"].open(req("generativelanguage.googleapis.com", "/v1/models/m:generateContent", {"contents": [{"parts": [part]}]}), env)
    assert json.loads(call.data)["contents"][0]["parts"][0] == part and call.ob.removed == {"image_sent": 1}
    for bad in ({"contents": "just text"}, {"prompt": "x"}, {"contents": [{"parts": ["text"]}]}, {"contents": [{"parts": []}], "systemInstruction": 5}):
        with pytest.raises(adapters.Refuse) as exc:
            routes.ADAPTERS["gemini"].open(req("generativelanguage.googleapis.com", "/v1/models/m:generateContent", bad), env)
        assert "not sent" in exc.value.message
    with pytest.raises(adapters.Refuse):
        routes.ADAPTERS["gemini"].open(req("generativelanguage.googleapis.com", "/v1/models/m:generateContent", b"not json"), env)
    count = routes.ADAPTERS["gemini-count"].open(req("generativelanguage.googleapis.com", "/v1/models/m:countTokens",
                                                     {"generateContentRequest": {"model": "models/m", "contents": [{"parts": [{"text": TEXT}]}]}}), env)
    assert "Oyelaran" not in count.data.decode() and "systemInstruction" in json.loads(count.data)["generateContentRequest"]
    plain = routes.ADAPTERS["gemini-count"].open(req("generativelanguage.googleapis.com", "/v1/models/m:countTokens", {"contents": [{"parts": [{"text": TEXT}]}]}), env)
    assert list(json.loads(plain.data)) == ["contents"]


def _sealed(env, scope, text):
    return env.svc.seal(scope, text, "smart", True).text


@pytest.mark.parametrize("size", [1, 3, 11, 400])
def test_gemini_streams_restore_handles_cut_anywhere(env, size):
    scope = "g:test"
    sealed = _sealed(env, scope, TEXT)
    assert NAME not in sealed
    thought = {"candidates": [{"content": {"role": "model", "parts": [{"text": "thinking about " + sealed[:20], "thought": True}]}, "index": 0}]}
    chunks = [thought] + [{"candidates": [{"content": {"role": "model", "parts": [{"text": sealed[i:i + size]}]}, "index": 0}]} for i in range(0, len(sealed), size)]
    chunks[-1]["candidates"][0]["finishReason"] = "STOP"
    chunks.append({"usageMetadata": {"totalTokenCount": 9}})
    # server-sent events
    s = adapters.LineEndings(gemini.GeminiStream(env.svc, scope, sse=True))      # as the engine runs it
    wire = b"".join(("data: " + json.dumps(c) + "\r\n\r\n").encode() for c in chunks)
    out = b"".join(s.feed(wire[i:i + 13]) for i in range(0, len(wire), 13)) + s.close()
    events = [json.loads(b[6:]) for b in out.decode().split("\r\n\r\n") if b.startswith("data: ")]
    parts = [p for e in events for c in e.get("candidates", []) for p in c["content"]["parts"]]
    assert "".join(p["text"] for p in parts if not p.get("thought")) == TEXT
    assert events[-1] == {"usageMetadata": {"totalTokenCount": 9}} and any(c.get("finishReason") == "STOP" for e in events for c in e.get("candidates", []))
    # the JSON-array form, pretty-printed the way Google sends it, cut at awkward places (inside strings, inside escapes)
    s = adapters.LineEndings(gemini.GeminiStream(env.svc, scope, sse=False))
    wire = ("[" + "\n,\r\n".join(json.dumps(c, indent=2, ensure_ascii=False) for c in chunks) + "\n]").encode()
    out = b"".join(s.feed(wire[i:i + 7]) for i in range(0, len(wire), 7)) + s.close()
    items = json.loads(out)
    assert "".join(p["text"] for i in items for c in i.get("candidates", []) for p in c["content"]["parts"] if not p.get("thought")) == TEXT
    assert len(items) == len(chunks)


def test_gemini_stream_odd_endings(env):
    scope = "g:odd"
    sealed = _sealed(env, scope, TEXT)
    s = gemini.GeminiStream(env.svc, scope, sse=True)                    # the stream ends with no finishReason: nothing is lost
    out = s.feed(("data: " + json.dumps({"candidates": [{"content": {"parts": [{"text": sealed}]}}]}) + "\n\n").encode()) + s.close()
    assert "".join(p["text"] for b in out.decode().split("\r\n\r\n") if b.startswith("data: ")
                   for p in json.loads(b[6:])["candidates"][0]["content"]["parts"]) == TEXT
    s = gemini.GeminiStream(env.svc, scope, sse=False)                   # not an array after all (an error object): handed on whole
    assert s.feed(b'{"error": {"code": 400, ') == b"" and json.loads(s.feed(b'"message": "bad"}}') + s.close()) == {"error": {"code": 400, "message": "bad"}}
    s = gemini.GeminiStream(env.svc, scope, sse=False)
    assert s.feed(b"[]") + s.close() == b"[]"
    s = gemini.GeminiStream(env.svc, scope, sse=False)                   # brackets and quotes inside text do not confuse the splitter
    tricky = [{"candidates": [{"content": {"parts": [{"text": 'a "quoted" ] } \\ [ { text'}]}}]}]
    back = json.loads(s.feed(json.dumps(tricky).encode()) + s.close())
    assert "".join(p["text"] for i in back for p in i["candidates"][0]["content"]["parts"]) == 'a "quoted" ] } \\ [ { text'


# ---------------------------------------------------------------------------- the treatment table
def test_treatment_table():
    def plan(host, method, path, body=True):
        return routes.api_spec(host).classify(method, path, body)
    assert plan("api.anthropic.com", "POST", "/v1/messages").adapter.name == "anthropic"
    assert plan("api.anthropic.com", "POST", "/v1/messages/count_tokens").adapter.name == "anthropic-count"
    assert plan("api.anthropic.com", "POST", "/v1/messages/batches").action == "refuse"
    assert plan("api.anthropic.com", "POST", "/api/event_logging/v2/batch").quiet
    assert plan("api.anthropic.com", "POST", "/v1/oauth/token").action == "pass"
    assert plan("api.anthropic.com", "GET", "/v1/files", False).action == "pass" and plan("api.anthropic.com", "POST", "/v1/files").action == "refuse"
    assert plan("api.openai.com", "POST", "/v1/responses").adapter.name == "openai-responses"
    assert plan("api.openai.com", "POST", "/v1/responses/compact").adapter.name == "openai-responses"
    assert plan("api.openai.com", "POST", "/v1/completions").action == "refuse" and plan("api.openai.com", "DELETE", "/v1/responses/resp_1", False).action == "pass"
    assert plan("api.openai.com", "PUT", "/v1/anything").action == "refuse" and plan("api.openai.com", "PATCH", "/v1/x").rule == "unknown"
    assert plan("generativelanguage.googleapis.com", "POST", "/v1beta/models/g:streamGenerateContent").adapter.name == "gemini-stream"
    assert plan("generativelanguage.googleapis.com", "POST", "/v1beta/tunedModels/t:generateContent").adapter.name == "gemini"
    assert plan("generativelanguage.googleapis.com", "POST", "/upload/v1beta/files").action == "refuse"
    assert plan("api.mistral.ai", "POST", "/v1/chat/completions").action == "seal" and plan("api.mistral.ai", "POST", "/v1/fim/completions").action == "refuse"
    assert plan("api.cohere.com", "POST", "/v2/chat").action == "refuse" and plan("api.cohere.ai", "POST", "/compatibility/v1/chat/completions").action == "seal"
    assert plan("api.perplexity.ai", "POST", "/v1/sonar").action == "refuse" and plan("api.perplexity.ai", "POST", "/chat/completions").action == "seal"
    assert plan("res.services.ai.azure.com", "POST", "/anthropic/v1/messages").adapter.name == "anthropic"
    assert routes.api_spec("example.com") is None and routes.api_spec("azure.com") is None and routes.api_spec("evil-api.openai.com") is None
    for entry in routes.table():                                       # every entry says where its paths were read
        assert entry["src"].startswith(("docs:", "known:")) and entry["sealed"], entry["name"]
    from extratunnel.guard import catalogue
    cat = catalogue.build()
    for pattern in routes.api_patterns():                              # only hosts Guard already calls an AI API are ever opened
        rule = cat.rule_for(pattern.replace("*", "x"))
        assert rule is not None and rule.klass == "api", pattern
    for pattern in sites.site_patterns():
        assert cat.rule_for(pattern).klass == "web", pattern


def test_anthropic_and_openai_extras_the_gateway_leaves_alone(env):
    body = {"model": "m", "max_tokens": 5, "messages": [{"role": "user", "content": [
        {"type": "search_result", "source": "https://x", "title": "About " + NAME, "content": [{"type": "text", "text": TEXT}]},
        {"type": "tool_result", "tool_use_id": "t", "content": [{"type": "search_result", "source": "s", "title": NAME, "content": [{"type": "text", "text": TEXT}]}]}]}]}
    call = routes.ADAPTERS["anthropic"].open(req("api.anthropic.com", "/v1/messages", body), env)
    assert "Oyelaran" not in call.data.decode()
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": None, "function_call": {"name": "f", "arguments": json.dumps({"who": NAME})}}],
            "prediction": {"type": "content", "content": "def greet():\n    return 'Hello %s'" % NAME}}
    call = routes.ADAPTERS["openai-chat"].open(req("api.openai.com", "/v1/chat/completions", body), env)
    assert "Oyelaran" not in call.data.decode()
    with pytest.raises(adapters.Refuse, match="functions"):
        routes.ADAPTERS["openai-chat"].open(req("api.openai.com", "/v1/chat/completions", {**body, "stream": True}), env)
    with pytest.raises(adapters.Refuse):
        routes.ADAPTERS["openai-responses"].open(req("api.openai.com", "/v1/responses", {"model": "m", "input": {"not": "known"}}), env)
    for api, key in (("anthropic", "type"), ("openai", "error"), ("gemini", "error"), ("site", "detail")):
        assert key in adapters.error_body(api, 403, "no")


# ---------------------------------------------------------------------------- chat-site streams
def test_chatgpt_stream_older_whole_message_form(env):
    scope = "g:cg"
    sealed = _sealed(env, scope, TEXT)
    seen = []
    s = sites.ChatGPTStream(env.svc, scope, seen.append)
    wire = b"".join(("data: " + json.dumps({"message": {"author": {"role": "assistant"}, "content": {"content_type": "text", "parts": [sealed[:n]]}},
                                            "conversation_id": "c-9"}) + "\n\n").encode() for n in (10, len(sealed))) + b"data: [DONE]\n\n"
    out = s.feed(wire).decode()
    last = json.loads(out.split("\n\n")[1][6:])
    assert last["message"]["content"]["parts"] == [TEXT] and "c-9" in seen and out.rstrip().endswith("data: [DONE]")


def test_gemini_web_frames_split_anywhere_and_unknown_framing_passes(env):
    scope = "g:gw"
    sealed = _sealed(env, scope, TEXT)
    doc = json.dumps([None, ["c_1", "r_1"], None, None, [["rc_1", [sealed + " \u00e9\U0001F600"]]]], ensure_ascii=False)
    line = json.dumps([["wrb.fr", None, doc]], ensure_ascii=False)
    wire = (")]}'\n\n%d\n%s\n25\n[[\"e\",4,null,null,131]]\n" % (len(line.encode("utf-16-le")) // 2 + 2, line)).encode()
    seen = []
    s = sites.GeminiWebStream(env.svc, scope, seen.append)
    out = (b"".join(s.feed(wire[i:i + 5]) for i in range(0, len(wire), 5)) + s.close()).decode()
    lines = out.split("\n")
    assert lines[0] == ")]}'" and seen == ["c_1"]
    restored = json.loads(json.loads(lines[3])[0][2])[4][0][1][0]
    assert restored == TEXT + " \u00e9\U0001F600" and int(lines[2]) == len(lines[3].encode("utf-16-le")) // 2 + 2
    assert lines[4:6] == ["25", '[["e",4,null,null,131]]']                 # a frame with nothing to restore is passed on byte for byte
    s = sites.GeminiWebStream(env.svc, scope)
    assert s.feed(b")]}'\nsomething else entirely\n") + s.close() == b")]}'\nsomething else entirely\n"


# ---------------------------------------------------------------------------- learn mode
def test_shapes_hold_structure_and_never_values():
    assert learn.path_pattern("/api/organizations/0b0f0a2e-1111-4222-8333-444455556666/chat_conversations/123/x") == "/api/organizations/{uuid}/chat_conversations/{n}/x"
    assert learn.path_pattern("/f/deadbeefdeadbeefdeadbeef/abc123def456ghi789jkl0") == "/f/{hex}/{id}"
    got = learn.shape({"name": NAME, "n": 4, "ok": True, "x": None, "f": 1.5, "My secret key with spaces": 1, "0b0f0a2e-1111-4222-8333-444455556666": {"a": "b"}})
    assert got == {"name": "str:17", "n": "int", "ok": "bool", "x": None, "f": "float", "<key:25>": "int", "<id>": {"a": "str:1"}}
    sse = b'event: delta\ndata: {"v": "Margaret"}\n\nevent: delta\ndata: {"v": "Oyelaran"}\n\ndata: [DONE]\n\n'
    got = learn.body_shape("text/event-stream", sse)
    assert got["events"] == [{"event": "delta", "data": {"v": "str:8"}, "seen": 2}, {"event": None, "data": "str:6", "seen": 1}]
    form = learn.body_shape("application/x-www-form-urlencoded", b"f.req=%5Bnull%2C%22hello%22%5D&at=TOKEN123")
    assert form["form"] == {"f.req": {"str": 14, "json": {"list": 2, "items": [None, "str:5"]}}, "at": "str:8"}
    assert "Margaret" not in json.dumps([got, form]) and "TOKEN" not in json.dumps(form)
    assert learn.body_shape("image/png", b"\x89PNG\xff\xfe") == {"type": "image/png", "bytes": 6}


# ---------------------------------------------------------------------------- which app
def test_friendly_names_and_user_agents():
    f = whoami.friendly
    assert f("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper") == "Google Chrome"
    assert f("/Applications/ChatGPT.app/Contents/MacOS/ChatGPT") == "ChatGPT app" and f("/Users/x/.local/bin/claude") == "Claude Code"
    assert f("/opt/homebrew/bin/node", "node /opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js exec hi") == "Codex"
    assert f("/usr/bin/python3", "python3 -m thing") == "python3 (thing)" and f("/usr/bin/node", "node") == "node" and f("/usr/bin/python3.12", "python3.12 /tmp/job.py --x") == "python3.12 (job.py)"
    assert f("C:\\Program Files\\Git\\mingw64\\bin\\curl.exe") == "curl" and f("") == "unknown app"
    ua = whoami.from_user_agent
    assert ua("claude-cli/2.1.0 (external, cli)") == "Claude Code" and ua("curl/8.7.1") == "curl" and ua("python-httpx/0.28.1") == "Python (httpx)"
    assert ua("Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/131.0 Safari/537.36") == "Chrome"
    assert ua("Mozilla/5.0 Chrome/131.0 Safari/537.36 Edg/131.0") == "Microsoft Edge" and ua(None) == "unknown app" and ua("MyTool/1.0 (x)") == "MyTool"


def test_the_lookup_never_blocks_a_request(monkeypatch):
    pending = Future()
    caller = whoami.Caller(pending)
    assert caller.name("curl/8") == "curl"                     # not ready yet: the User-Agent answers at once
    pending.set_result("Claude Code")
    assert caller.name("curl/8") == "Claude Code"
    failed = Future()
    failed.set_exception(OSError("lsof is missing"))
    assert whoami.Caller(failed).name("node") == "Node" and whoami.Caller().name(None) == "unknown app"
    assert whoami.start(None).name("x/1") == "x"
    got = whoami.start(("127.0.0.1", 50123), 8788, finder=lambda port, proxy: "found %d via %d" % (port, proxy))
    assert got._future.result(5) == "found 50123 via 8788"


def test_unix_and_windows_lookups_parse_what_the_system_says(monkeypatch):
    class Done:
        def __init__(self, out):
            self.stdout, self.returncode = out, 0

    def run(args, **kw):
        if args[0] == "lsof":
            assert args[1:4] == ["-nP", "-iTCP:50123", "-sTCP:ESTABLISHED"]
            return Done("p%d\ncpython3.12\np4242\ncclaude\n" % whoami.os.getpid())
        return Done("/Users/x/.local/bin/claude\n" if "comm=" in args else "claude -p hi\n")
    monkeypatch.setattr(whoami.subprocess, "run", run)
    whoami._names.clear()
    assert whoami.lookup(50123, 8788, platform="darwin") == "Claude Code"
    monkeypatch.setattr(whoami.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("no lsof")))
    assert whoami.lookup(50124, 8788, platform="linux") is None
    net = lambda port: struct.unpack("<H", struct.pack(">H", port))[0]
    rows = [(5, 0x0100007F, net(8788), 0x0100007F, net(50123), 999), (5, 0x0100007F, net(50123), 0x0100007F, net(8788), 4242)]
    table = struct.pack("<I", len(rows)) + b"".join(struct.pack("<6I", *r) for r in rows)
    assert whoami.parse_tcp_table(table, 50123, 8788, me=999) == 4242 and whoami.parse_tcp_table(table, 50999, 8788) is None
    assert whoami.parse_tcp_table(b"", 1) is None
