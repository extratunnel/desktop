# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Interception, run for real: the Guard proxy on a loopback port, a real TLS client behind it, and a
local stand-in for the AI providers in front of it. Nothing leaves the machine and nothing on the machine
is changed: the device certificate lives in the test's own folder and is trusted only by the test client.
"""
import os
import asyncio
import gzip
import json
import ssl
import time
from urllib.parse import parse_qsl, urlencode

import httpx
import pytest

from extratunnel.engine.guide import GUIDE
from extratunnel.guard import catalogue
from extratunnel.guard.proxy import GuardProxy
from extratunnel.intercept import ca, engine, routes

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = [pytest.mark.filterwarnings("ignore:Overriding the .event_loop_policy. fixture:pytest.PytestDeprecationWarning"),
              pytest.mark.usefixtures("enforce")]
NAME, EMAIL, CARD = "Margaret Oyelaran", "m.oyelaran@fernhill-logistics.com", "4532 0151 1283 0366"
SECRET = "My customer %s (%s) paid with card %s." % (NAME, EMAIL, CARD)
PLANTED = ("Oyelaran", "fernhill", "4532 0151", "1283 0366")


def _loops():
    policies = [asyncio.DefaultEventLoopPolicy()]
    try:
        import uvloop
        policies.append(uvloop.EventLoopPolicy())
    except ImportError:
        pass
    return policies


@pytest.fixture(params=_loops(), ids=lambda p: type(p).__module__.split(".")[0])
def event_loop_policy(request):
    return request.param


def pieces(text, n=7):
    return [text[i:i + n] for i in range(0, len(text), n)]


def sse(obj, event=None):
    return ((("event: %s\n" % event) if event else "") + "data: " + (obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)) + "\n\n").encode()


class Upstream:
    """A stand-in for every provider: one TLS server that answers in each provider's format and echoes the
    (sealed) text it was sent, so a test can see both what left and what came back."""

    def __init__(self, folder):
        self.public = ca.Authority(folder / "public-ca")           # plays the part of a public certificate authority
        self.public.folder.mkdir()
        self.public.create(["test"] + engine.all_names())
        self.seen, self.gate, self.server, self.port = [], None, None, 0
        self.contexts = {}

    def client_context(self):
        ctx = ssl.create_default_context(cafile=str(self.public.cert_path))
        return ctx

    def _sni(self, sock, name, _ctx):
        if name:
            sock.context = self.public.context(name)

    async def start(self):
        base = self.public.context("api.openai.com")
        base.sni_callback = self._sni
        self.server = await asyncio.start_server(self._client, "127.0.0.1", 0, ssl=base)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        self.server.close()

    def bodies(self):
        return b"\n".join(s["body"] for s in self.seen).decode("utf-8", "replace")

    async def _client(self, reader, writer):
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                method, target, _ = lines[0].split(" ")
                headers = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:] if ":" in line)}
                body = await reader.readexactly(int(headers.get("content-length") or 0))
                self.seen.append({"method": method, "target": target, "headers": headers, "body": body})
                if headers.get("upgrade") == "websocket":
                    writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    while True:
                        data = await reader.read(100)
                        if not data:
                            return
                        writer.write(b"echo:" + data)
                        await writer.drain()
                await self._answer(writer, method, target, headers, body)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def _send(self, writer, body, ctype="application/json", status=200, extra=()):
        body = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        writer.write(("HTTP/1.1 %d OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n%s\r\n" % (
            status, ctype, len(body), "".join("%s: %s\r\n" % h for h in extra))).encode() + body)
        await writer.drain()

    async def _stream(self, writer, chunks, ctype="text/event-stream"):
        writer.write(("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\n\r\n" % ctype).encode())
        for i, chunk in enumerate(chunks):
            writer.write(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
            await writer.drain()
            if i == 0 and self.gate is not None:
                await asyncio.wait_for(self.gate.wait(), 5)        # hold the rest back until the test has the first piece
            await asyncio.sleep(0)
        writer.write(b"0\r\n\r\n")
        await writer.drain()

    async def _answer(self, writer, method, target, headers, raw):
        path, _, query = target.partition("?")
        if method == "GET":
            data = json.dumps({"object": "list", "data": [{"id": "model-a"}], "path": path}).encode()
            if "gzip" in headers.get("accept-encoding", ""):
                return await self._send(writer, gzip.compress(data), extra=[("Content-Encoding", "gzip"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])
            return await self._send(writer, data, extra=[("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])
        if path.endswith("/PerformAction"):
            return await self._send(writer, b"\x08\x01\x12\x03abc", "application/proto")
        if path.endswith("/StreamTimeline"):            # echo the last message sent, in two frames (cut before a placeholder:
            #                                             one cut between two frames is not restored, see ConnectRestore)
            from extratunnel.intercept import protowire as pw
            last = [s["body"] for s in self.seen if s["target"].endswith("/PerformAction")][-1]
            said = "You wrote: " + max((f.value for _, f in pw.decode(last).strings()), key=len).split("\n\n")[-1]
            cut = said.find("\u27e6") if "\u27e6" in said else len(said) // 2
            frames = [pw.frame(0, pw.field_bytes(1, pw.field_bytes(2, part))) for part in (said[:cut], said[cut:])]
            wire = b"".join(frames) + pw.frame(2, b"{}")
            return await self._stream(writer, [wire[:3], wire[3:11], wire[11:]], "application/connect+proto")
        if path.endswith("StreamGenerate"):
            inner = json.loads(json.loads(dict(parse_qsl(raw.decode()))["f.req"])[1])
            said, frames = "You wrote: " + inner[0][0].split("\n\n")[-1], [b")]}'\n\n"]
            for upto in (len(said) // 2, len(said)):
                doc = json.dumps([None, ["c_abc123", "r_1"], None, None, [["rc_1", [said[:upto]]]]], ensure_ascii=False, separators=(",", ":"))
                line = json.dumps([["wrb.fr", None, doc]], ensure_ascii=False, separators=(",", ":"))
                frames.append(("%d\n%s\n" % (len(line.encode("utf-16-le")) // 2 + 2, line)).encode())
            return await self._stream(writer, frames, "application/json; charset=utf-8")
        body = json.loads(raw)
        if path.endswith("/chat/completions"):
            said = "You wrote: " + [m for m in body["messages"] if m["role"] == "user"][-1]["content"]
            if body.get("tools"):
                call = {"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": json.dumps({"q": said})}}
                return await self._send(writer, {"choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [call]}, "finish_reason": "tool_calls"}]})
            if body.get("stream"):
                chunks = [sse({"choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}]}) for p in pieces(said)]
                chunks += [sse({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}), sse("[DONE]")]
                return await self._stream(writer, chunks)
            return await self._send(writer, {"id": "chatcmpl-1", "choices": [{"index": 0, "message": {"role": "assistant", "content": said}, "finish_reason": "stop"}]})
        if path.endswith("/responses"):
            data = body.get("input")
            text = data if isinstance(data, str) else [i for i in data if i.get("role") == "user"][-1]["content"]
            said = "You wrote: " + (text if isinstance(text, str) else text[0]["text"])
            if body.get("stream"):
                chunks = [sse({"type": "response.created", "response": {"id": "resp_1"}}, "response.created")]
                chunks += [sse({"type": "response.output_text.delta", "item_id": "m1", "content_index": 0, "delta": p}, "response.output_text.delta") for p in pieces(said)]
                chunks.append(sse({"type": "response.output_text.done", "item_id": "m1", "content_index": 0, "text": said}, "response.output_text.done"))
                return await self._stream(writer, chunks)
            return await self._send(writer, {"id": "resp_1", "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": said}]}]})
        if "/v1/messages" in path:
            if path.endswith("count_tokens"):
                return await self._send(writer, {"input_tokens": 42})
            last = body["messages"][-1]["content"]
            said = "You wrote: " + (last if isinstance(last, str) else last[0]["text"])
            if body.get("stream"):
                chunks = [sse({"type": "message_start", "message": {"id": "msg_1", "content": []}}, "message_start"),
                          sse({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}, "content_block_start")]
                chunks += [sse({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p}}, "content_block_delta") for p in pieces(said)]
                chunks += [sse({"type": "content_block_stop", "index": 0}, "content_block_stop"), sse({"type": "message_stop"}, "message_stop")]
                return await self._stream(writer, chunks)
            return await self._send(writer, {"id": "msg_1", "type": "message", "role": "assistant", "content": [
                {"type": "text", "text": said}, {"type": "tool_use", "id": "tu_1", "name": "lookup", "input": {"q": said}}]})
        if ":countTokens" in path:
            return await self._send(writer, {"totalTokens": 7})
        if "GenerateContent" in path or "generateContent" in path:
            said = "You wrote: " + [c for c in body["contents"] if c.get("role", "user") == "user"][-1]["parts"][0]["text"]
            def reply(text, **more):
                return {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "index": 0, **more}], "modelVersion": "gemini-test"}
            if ":streamGenerateContent" in path:
                parts = pieces(said)
                items = [reply(p) for p in parts[:-1]] + [reply(parts[-1], finishReason="STOP")]
                if "alt=sse" in query:
                    return await self._stream(writer, [("data: " + json.dumps(i, ensure_ascii=False) + "\r\n\r\n").encode() for i in items])
                text = "[" + "\n,\r\n".join(json.dumps(i, ensure_ascii=False, indent=2) for i in items) + "\n]"
                return await self._stream(writer, [c.encode() for c in pieces(text, 23)], "application/json; charset=UTF-8")
            return await self._send(writer, {"candidates": [{"content": {"role": "model", "parts": [
                {"text": said}, {"functionCall": {"name": "lookup", "args": {"q": said}}}]}, "finishReason": "STOP", "index": 0}]})
        if path.startswith("/backend-api/") and path.endswith("conversation"):
            said = "You wrote: " + body["messages"][-1]["content"]["parts"][0].split("\n\n")[-1]
            parts = pieces(said)
            chunks = [sse('"v1"', "delta_encoding"),
                      sse({"p": "", "o": "add", "v": {"message": {"id": "m1", "author": {"role": "assistant"}, "content": {"content_type": "text", "parts": [""]}},
                                                     "conversation_id": "conv-123"}, "c": 0}, "delta"),
                      sse({"p": "/message/content/parts/0", "o": "append", "v": parts[0]}, "delta")]
            chunks += [sse({"v": p}, "delta") for p in parts[1:-1]]
            chunks += [sse({"p": "", "o": "patch", "v": [{"p": "/message/content/parts/0", "o": "append", "v": parts[-1]},
                                                         {"p": "/message/status", "o": "replace", "v": "finished_successfully"}]}, "delta"),
                       sse({"type": "message_stream_complete", "conversation_id": "conv-123"}), sse("[DONE]")]
            return await self._stream(writer, chunks)
        if path.endswith("/completion"):
            said = "You wrote: " + body["prompt"].split("\n\n")[-1]
            chunks = [sse({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}, "content_block_start")]
            chunks += [sse({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p}}, "content_block_delta") for p in pieces(said)]
            chunks += [sse({"type": "content_block_stop", "index": 0}, "content_block_stop"), sse({"type": "message_stop"}, "message_stop")]
            return await self._stream(writer, chunks)
        if path.endswith("/title"):
            return await self._send(writer, {"title": "About " + body["message_content"][:60]})
        await self._send(writer, {"ok": True, "echo": body})


class Rig:
    def __init__(self, ctx, proxy, upstream, tmp_path):
        self.ctx, self.proxy, self.up, self.it = ctx, proxy, upstream, proxy.interceptor
        trust = ssl.create_default_context(cafile=str(self.it.authority.cert_path))
        self.trust = trust
        self.url = "http://127.0.0.1:%d" % proxy.port

    def client(self, verify=None, **kw):
        return httpx.AsyncClient(proxy=self.url, verify=verify or self.trust, trust_env=False, timeout=20, **kw)

    async def post(self, url, body, **kw):
        async with self.client() as c:
            return await c.post(url, json=body, **kw)

    def receipts(self):
        return [json.loads(r["body"]) for r in self.ctx.store.all("SELECT body FROM receipts ORDER BY seq")]

    def set(self, **cfg):
        engine.write_settings(self.ctx.store, **cfg)
        self.it.refresh()

    async def connect(self, host, port=443):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        writer.write(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (host, port, host, port)).encode())
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        return head, reader, writer


@pytest.fixture()
async def rig(home, tmp_path, monkeypatch):
    from extratunnel.server import Ctx
    monkeypatch.setitem(catalogue._cached, "cat", None)
    ctx = Ctx()
    ctx.store.run("INSERT INTO users(id,email,name,pw,role,created) VALUES('u_owner','owner@example.com','Owner','x','admin',1)")
    upstream = await Upstream(tmp_path).start()
    ctx.heartbeats = {}
    proxy = GuardProxy(ctx, "127.0.0.1", 0, fresh=lambda client: bool(ctx.heartbeats))
    await proxy.start()
    it = proxy.interceptor
    it.authority.ensure(engine.all_names())
    it.verify = upstream.client_context()
    it.upstreams = {h: "127.0.0.1:%d" % upstream.port for h in
                    ("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.groq.com", "openrouter.ai",
                     "foo.openai.azure.com", "chatgpt.com", "claude.ai", "gemini.google.com", "api.deepseek.com")}
    engine.write_settings(ctx.store, on=True)
    r = Rig(ctx, proxy, upstream, tmp_path)
    yield r
    await proxy.stop()
    await upstream.stop()
    await ctx.http.aclose()


def clean(text):
    return not any(p.lower() in text.lower() for p in PLANTED)


# ---------------------------------------------------------------------------- sealed: the public API formats
async def test_openai_chat_is_sealed_on_the_way_out_and_restored_on_the_way_back(rig):
    r = await rig.post("https://api.openai.com/v1/chat/completions", {"model": "gpt-test", "messages": [
        {"role": "system", "content": "You are terse."}, {"role": "user", "content": SECRET}]}, headers={"authorization": "Bearer sk-test", "user-agent": "OpenAI/Python 1.99"})
    assert r.status_code == 200, r.text
    sent = rig.up.seen[-1]
    assert sent["target"] == "/v1/chat/completions" and sent["headers"]["authorization"] == "Bearer sk-test"      # the app's own key passes through
    assert sent["headers"]["host"] == "api.openai.com"
    body = json.loads(sent["body"])
    assert clean(sent["body"].decode()), "a planted value left the machine"
    assert any(m["role"] == "system" and "privacy tunnel" in m["content"] for m in body["messages"])               # the language guide
    assert r.json()["choices"][0]["message"]["content"] == "You wrote: " + SECRET                                    # real values are back
    receipt = rig.receipts()[-1]
    assert receipt["surface"] == "intercept-openai" and receipt["verdict"] == "pass" and receipt["host"] == "api.openai.com"
    assert receipt["user"] == "u_owner" and receipt["model"] == "gpt-test" and receipt["app"]
    assert r.headers["x-extratunnel-receipt"] == receipt["id"]
    assert rig.it.totals["sealed"] == 1 and rig.it.status()["hosts"]["sealed"] == ["api.openai.com"]


async def test_streamed_replies_stream_and_handles_cut_across_chunks_are_restored(rig):
    rig.up.gate = asyncio.Event()
    got, first_at = [], None
    async with rig.client() as c:
        async with c.stream("POST", "https://api.openai.com/v1/chat/completions",
                            json={"model": "gpt-test", "stream": True, "messages": [{"role": "user", "content": SECRET}]}) as r:
            assert r.status_code == 200 and "event-stream" in r.headers["content-type"]
            async for chunk in r.aiter_raw():
                if first_at is None:
                    first_at = time.time()
                    assert not rig.up.gate.is_set()       # the first piece arrived while the provider was still holding the rest
                    rig.up.gate.set()
                got.append(chunk)
    text = "".join(json.loads(line[6:])["choices"][0]["delta"].get("content") or ""
                   for line in b"".join(got).decode().split("\n\n") if line.startswith("data: {"))
    assert text == "You wrote: " + SECRET and b"data: [DONE]" in b"".join(got)
    assert clean(rig.up.bodies())


async def test_tool_call_arguments_are_restored(rig):
    r = await rig.post("https://api.openai.com/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": SECRET}],
                                                                     "tools": [{"type": "function", "function": {"name": "lookup"}}]})
    args = json.loads(r.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
    assert args == {"q": "You wrote: " + SECRET}


async def test_openai_responses_plain_streamed_and_a_follow_up_uses_the_same_codebook(rig):
    r = await rig.post("https://api.openai.com/v1/responses", {"model": "m", "input": SECRET, "instructions": "Be brief."})
    assert r.json()["output"][0]["content"][0]["text"] == "You wrote: " + SECRET
    first = json.loads(rig.up.seen[-1]["body"])
    assert "privacy tunnel" in first["instructions"] and clean(rig.up.bodies())
    r = await rig.post("https://api.openai.com/v1/responses", {"model": "m", "input": "And again: " + NAME, "previous_response_id": "resp_1"})
    second = json.loads(rig.up.seen[-1]["body"])
    assert r.json()["output"][0]["content"][0]["text"] == "You wrote: And again: " + NAME
    assert second["input"].split(": ")[1] in first["input"]            # the same stand-in for the same name: one Codebook
    async with rig.client() as c:
        r = await c.post("https://api.openai.com/v1/responses", json={"model": "m", "stream": True, "input": [{"role": "user", "content": SECRET}]})
    deltas = "".join(json.loads(b.split("data: ", 1)[1])["delta"] for b in r.text.split("\n\n") if "output_text.delta" in b.split("\n")[0])
    assert deltas == "You wrote: " + SECRET


async def test_anthropic_messages_plain_streamed_and_count(rig):
    r = await rig.post("https://api.anthropic.com/v1/messages", {"model": "claude-test", "max_tokens": 50, "system": "Be terse.",
                                                                 "messages": [{"role": "user", "content": SECRET}]}, headers={"x-api-key": "sk-ant-test"})
    data = r.json()
    assert data["content"][0]["text"] == "You wrote: " + SECRET and data["content"][1]["input"] == {"q": "You wrote: " + SECRET}
    sent = json.loads(rig.up.seen[-1]["body"])
    assert rig.up.seen[-1]["headers"]["x-api-key"] == "sk-ant-test" and sent["system"][-1]["text"].startswith("You are working behind a privacy tunnel")
    async with rig.client() as c:
        r = await c.post("https://api.anthropic.com/v1/messages", json={"model": "claude-test", "max_tokens": 50, "stream": True,
                                                                        "messages": [{"role": "user", "content": SECRET}]})
        text = "".join(json.loads(b.split("data: ", 1)[1])["delta"]["text"] for b in r.text.split("\n\n") if b.startswith("event: content_block_delta"))
        assert text == "You wrote: " + SECRET
        r = await c.post("https://api.anthropic.com/v1/messages/count_tokens", json={"model": "claude-test", "messages": [{"role": "user", "content": SECRET}]})
        assert r.json() == {"input_tokens": 42}
    assert clean(rig.up.bodies())
    assert [x["surface"] for x in rig.receipts()] == ["intercept-anthropic", "intercept-anthropic", "intercept-anthropic-count"]


async def test_gemini_native_plain_sse_json_array_and_count(rig):
    rig.ctx.store.set_setting("policy", {"images": "block"})      # an admin chose to keep pictures back (the default sends them)
    base = "https://generativelanguage.googleapis.com/v1beta/models/gemini-test"
    body = {"contents": [{"role": "user", "parts": [{"text": SECRET}, {"inlineData": {"mimeType": "image/png", "data": "QUJD"}}]}],
            "systemInstruction": {"parts": [{"text": "Be terse."}]}}
    r = await rig.post(base + ":generateContent?key=AIza-test", body)
    parts = r.json()["candidates"][0]["content"]["parts"]
    assert parts[0]["text"] == "You wrote: " + SECRET and parts[1]["functionCall"]["args"] == {"q": "You wrote: " + SECRET}
    sent = json.loads(rig.up.seen[-1]["body"])
    assert rig.up.seen[-1]["target"] == "/v1beta/models/gemini-test:generateContent?key=AIza-test"
    assert [p["text"][:9] for p in sent["systemInstruction"]["parts"]] == ["Be terse.", "You are w"]      # the guide rides in systemInstruction
    assert "inlineData" not in json.dumps(sent) and "image was attached" in sent["contents"][0]["parts"][1]["text"]
    receipt = rig.receipts()[-1]
    assert receipt["surface"] == "intercept-gemini" and receipt["model"] == "gemini-test" and receipt["removed"] == {"image": 1}

    async with rig.client() as c:
        r = await c.post(base + ":streamGenerateContent?alt=sse", json=body)
        text = "".join(p.get("text", "") for b in r.text.split("\r\n\r\n") if b.startswith("data: ")
                       for p in json.loads(b[6:])["candidates"][0]["content"]["parts"])
        assert text == "You wrote: " + SECRET
        r = await c.post(base + ":streamGenerateContent", json=body)
        items = r.json()                                            # still one valid JSON array after unsealing piece by piece
        assert "".join(p.get("text", "") for i in items for p in i["candidates"][0]["content"]["parts"]) == "You wrote: " + SECRET
        assert items[-1]["candidates"][0]["finishReason"] == "STOP"
        r = await c.post(base + ":countTokens", json={"contents": body["contents"]})
        assert r.json() == {"totalTokens": 7}
    assert clean(rig.up.bodies())


async def test_openai_compatible_hosts_with_other_path_prefixes(rig):
    for url in ("https://api.groq.com/openai/v1/chat/completions", "https://openrouter.ai/api/v1/chat/completions",
                "https://foo.openai.azure.com/openai/deployments/gpt/chat/completions?api-version=2024-06-01",
                "https://api.deepseek.com/chat/completions", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"):
        r = await rig.post(url, {"model": "m", "messages": [{"role": "user", "content": SECRET}]})
        assert r.status_code == 200 and r.json()["choices"][0]["message"]["content"] == "You wrote: " + SECRET, url
    r = await rig.post("https://api.deepseek.com/anthropic/v1/messages", {"model": "m", "max_tokens": 5, "messages": [{"role": "user", "content": SECRET}]})
    assert r.json()["content"][0]["text"] == "You wrote: " + SECRET
    assert clean(rig.up.bodies()) and len(rig.up.seen) == 6


async def test_a_gzipped_request_body_is_opened_and_sealed_and_an_unreadable_one_is_refused(rig):
    raw = gzip.compress(json.dumps({"model": "m", "messages": [{"role": "user", "content": SECRET}]}).encode())
    async with rig.client() as c:
        r = await c.post("https://api.openai.com/v1/chat/completions", content=raw, headers={"content-type": "application/json", "content-encoding": "gzip"})
        assert r.json()["choices"][0]["message"]["content"] == "You wrote: " + SECRET and clean(rig.up.bodies())
        assert "content-encoding" not in rig.up.seen[-1]["headers"]
        before = len(rig.up.seen)
        r = await c.post("https://api.openai.com/v1/chat/completions", content=b"\x28\xb5\x2f\xfd....", headers={"content-encoding": "zstd"})
        try:
            from compression import zstd  # noqa: F401
            assert r.status_code == 400
        except ImportError:
            assert r.status_code == 415
        assert "not sent" in r.json()["error"]["message"] and len(rig.up.seen) == before


# ---------------------------------------------------------------------------- passed, refused, never touched
async def test_requests_without_prompt_content_pass_through_untouched(rig):
    async with rig.client() as c:
        r = await c.get("https://api.openai.com/v1/models?limit=2", headers={"authorization": "Bearer sk-test", "accept-encoding": "gzip"})
        assert r.status_code == 200 and r.json()["path"] == "/v1/models" and r.headers.get_list("set-cookie") == ["a=1", "b=2"]
        assert r.headers["content-encoding"] == "gzip"                    # the reply's bytes were not re-encoded
        r2 = await c.get("https://api.openai.com/v1/models")              # the same connection again
        assert r2.status_code == 200
    assert rig.up.seen[0]["target"] == "/v1/models?limit=2" and rig.up.seen[0]["headers"]["authorization"] == "Bearer sk-test"
    assert rig.it.totals["passed"] == 2 and rig.receipts() == []


async def test_content_that_cannot_be_sealed_is_refused_and_nothing_is_sent(rig):
    async with rig.client() as c:
        for url, body, word in (("https://api.openai.com/v1/embeddings", {"input": SECRET}, "embedded"),
                                ("https://api.openai.com/v1/audio/transcriptions", {"file": "x"}, "audio"),
                                ("https://api.openai.com/v1/files", {"file": "x"}, "file"),
                                ("https://api.openai.com/v1/some/new/endpoint", {"prompt": SECRET}, "does not know this endpoint"),
                                ("https://api.anthropic.com/v1/messages/batches", {"requests": []}, "batch"),
                                ("https://generativelanguage.googleapis.com/v1beta/models/embed:embedContent", {"content": {}}, "embedded"),
                                ("https://api.openai.com/v1/chat/completions", {"prompt": "no messages here"}, "does not recognise")):
            r = await c.post(url, json=body)
            assert r.status_code in (403, 422), (url, r.status_code)
            text = json.dumps(r.json())
            assert word in text and "not sent" in text, (url, text)
        r = await c.post("https://api.openai.com/v1/files", content=b"x" * 3_000_000, headers={"expect": "100-continue"})
        assert r.status_code == 403
    assert rig.up.seen == [] and rig.receipts() == []
    assert rig.it.totals["refused"] == 8 and rig.it.status()["hosts"]["refused"] == ["api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com"]
    assert r.json()["error"]["code"] == "extratunnel_refused"            # OpenAI's error shape for an OpenAI host
    assert all(not any(p in json.dumps(x) for p in PLANTED) for x in rig.it.status()["recent"])     # the status never holds content
    feed = [e for e in rig.ctx.svc.live if e["verdict"] == "refused"]          # each one also shows on the owner's live feed
    assert len(feed) == 8 and all(e["receipt"] is None and e["host"] and e["why"] for e in feed)
    assert not any(p in json.dumps(feed) for p in PLANTED)


async def test_a_host_that_is_not_in_the_catalogue_is_never_opened(rig, monkeypatch):
    async def echo(reader, writer):
        writer.write(b"raw:" + await reader.read(100))
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def dial(host, _port):
        return await asyncio.open_connection("127.0.0.1", port)
    monkeypatch.setattr(rig.proxy, "_dial", dial)
    head, reader, writer = await rig.connect("example.com")
    assert b" 200 " in head
    writer.write(b"\x16\x03\x01 not really TLS")
    assert await asyncio.wait_for(reader.read(100), 5) == b"raw:\x16\x03\x01 not really TLS"     # relayed byte for byte, unread
    writer.close()
    server.close()
    assert rig.it.totals == {"sealed": 0, "passed": 0, "refused": 0, "blocked": 0, "failed": 0, "let_through": 0, "observed": 0}


async def test_blocked_and_unsealable_hosts_stay_refused_by_name(rig):
    for host in ("api.githubcopilot.com", "perplexity.ai", "bedrock-runtime.us-east-1.amazonaws.com", "us-central1-aiplatform.googleapis.com",
                 "api.elevenlabs.io"):
        head, _, writer = await rig.connect(host)
        assert b" 403 " in head and b"X-ET-Guard: block" in head, host
        writer.close()
    head, _, writer = await rig.connect("api.openai.com", 8443)           # only port 443 is opened; anything else keeps the old rule
    assert b" 403 " in head
    writer.close()
    assert routes.api_spec("bedrock-runtime.us-east-1.amazonaws.com") is None and routes.api_spec("foo.openai.azure.com") is not None


async def test_with_interception_off_everything_is_as_it_was(rig):
    rig.set(on=False)
    head, _, writer = await rig.connect("api.openai.com")
    assert b" 403 " in head and b"class=api" in head
    writer.close()
    assert rig.it.wants("api.openai.com", "api", True) is None
    rig.set(on=True)
    assert rig.it.wants("api.openai.com", "api", True) is not None
    assert rig.it.wants("api.openai.com", "api", local=False) is None      # another device on the network is never opened


async def test_an_app_that_does_not_trust_the_certificate_fails_closed(rig):
    async with rig.client(verify=ssl.create_default_context()) as c:      # the ordinary public roots, without the device certificate
        with pytest.raises(httpx.ConnectError):
            await c.post("https://api.openai.com/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": SECRET}]})
    await asyncio.sleep(0.05)
    assert rig.up.seen == [] and rig.it.totals["failed"] == 1 and "did not accept" in rig.it.last_error


async def test_an_unreachable_provider_means_the_request_is_not_delivered(rig):
    rig.it.upstreams["api.openai.com"] = "127.0.0.1:1"
    r = await rig.post("https://api.openai.com/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": SECRET}]})
    assert r.status_code == 502 and r.json()["error"]["code"] == "extratunnel_upstream_unreachable"


async def test_turning_interception_off_closes_connections_that_are_open(rig):
    async with rig.client() as c:
        assert (await c.get("https://api.openai.com/v1/models")).status_code == 200
        assert rig.proxy.recheck_open() == 0                               # still sealed: stays open
        rig.set(on=False)
        assert rig.proxy.recheck_open() == 1


async def test_websockets_refused_on_api_hosts(rig):
    async with rig.client() as c:
        r = await c.get("https://api.openai.com/v1/realtime?model=x", headers={"connection": "Upgrade", "upgrade": "websocket"})
    assert r.status_code == 403 and "WebSocket" in r.json()["error"]["message"] and rig.up.seen == []


# ---------------------------------------------------------------------------- chat sites (experimental, off by default)
async def _tls(rig, host):
    head, reader, writer = await rig.connect(host)
    assert b" 200 " in head, head
    await writer.start_tls(rig.trust, server_hostname=host)
    return reader, writer


async def test_chat_sites_keep_the_old_rule_until_their_adapter_is_switched_on(rig, monkeypatch):
    assert rig.it.settings()["sites"] == {"chatgpt": False, "claude": False, "gemini": False}  # every site is off until switched on
    # switched off, and with the stance Enforce (this file's fixture), a site follows Guard's rule for chat sites
    head, _, writer = await rig.connect("chatgpt.com")
    assert b" 403 " in head and b"class=web" in head                       # no extension, no adapter: closed
    writer.close()
    assert rig.it.wants("claude.ai", "web", True, allowed=True) is None     # extension on, adapter off: relayed unread, not opened
    rig.set(sites={"claude": True})
    assert rig.it.wants("claude.ai", "web", True) is not None and rig.it.wants("chatgpt.com", "web", True) is None
    assert rig.it.relays("x.claudeusercontent.com", "web") and not rig.it.relays("files.oaiusercontent.com", "web")
    with pytest.raises(ValueError):
        rig.set(sites={"nosuch": True})


async def test_chatgpt_site_adapter_seals_the_message_and_restores_the_patched_stream(rig):
    rig.set(sites={"chatgpt": True})
    body = {"action": "next", "model": "auto", "parent_message_id": "p1",
            "messages": [{"id": "u1", "author": {"role": "user"}, "content": {"content_type": "text", "parts": [SECRET]}}]}
    r = await rig.post("https://chatgpt.com/backend-api/f/conversation", body, headers={"cookie": "session=abc"})
    assert r.status_code == 200, r.text
    sent = json.loads(rig.up.seen[-1]["body"])
    part = sent["messages"][0]["content"]["parts"][0]
    assert part.startswith(GUIDE) and clean(part) and rig.up.seen[-1]["headers"]["cookie"] == "session=abc"
    text = ""
    for block in r.text.split("\n\n"):
        data = block.split("data: ", 1)[1] if "data: " in block else ""
        if data.startswith("{"):
            d = json.loads(data)
            ops = d["v"] if isinstance(d.get("v"), list) else [d]
            text += "".join(o["v"] for o in ops if isinstance(o.get("v"), str) and o.get("p", "/message/content/parts/0") == "/message/content/parts/0")
    assert text == "You wrote: " + SECRET
    assert rig.receipts()[-1]["surface"] == "intercept-chatgpt"
    # the follow-up carries the conversation id the site gave; it must land in the same Codebook, with no second guide
    body["conversation_id"], body["messages"][0]["content"]["parts"] = "conv-123", ["Again: " + NAME]
    await rig.post("https://chatgpt.com/backend-api/f/conversation", body)
    again = json.loads(rig.up.seen[-1]["body"])["messages"][0]["content"]["parts"][0]
    assert not again.startswith(GUIDE) and clean(again)
    # uploads are refused, other requests on the site pass
    async with rig.client() as c:
        assert (await c.post("https://chatgpt.com/backend-api/files", json={"file_name": "a.pdf"})).status_code == 403
        assert (await c.post("https://chatgpt.com/backend-api/settings", json={"theme": "dark"})).json()["echo"] == {"theme": "dark"}
        r = await c.post("https://chatgpt.com/backend-api/conversation", json={"messages": [{"content": {"wrong": 1}}]})
        assert r.status_code == 422 and "not sent" in r.json()["error"]         # the message is not where it is expected: refused


async def test_claude_site_adapter(rig):
    rig.set(sites={"claude": True})
    url = "https://claude.ai/api/organizations/org-1/chat_conversations/0b0f0a2e-1111-4222-8333-444455556666"
    r = await rig.post(url + "/completion", {"prompt": SECRET, "parent_message_uuid": "00000000-0000-4000-8000-000000000000",
                                             "attachments": [{"file_name": "notes.txt", "extracted_content": "Card " + CARD}], "files": []})
    sent = json.loads(rig.up.seen[-1]["body"])
    assert sent["prompt"].startswith(GUIDE) and clean(rig.up.bodies())
    text = "".join(json.loads(b.split("data: ", 1)[1])["delta"]["text"] for b in r.text.split("\n\n") if b.startswith("event: content_block_delta"))
    assert text == "You wrote: " + SECRET
    r = await rig.post(url + "/title", {"message_content": SECRET, "recent_titles": []})
    assert r.json()["title"].startswith("About My customer " + NAME) and clean(rig.up.bodies())
    rig.ctx.store.set_setting("policy", {"images": "block"})      # an admin chose to keep pictures and files back
    r = await rig.post(url + "/completion", {"prompt": "x", "files": ["file-uuid"]})
    assert r.status_code == 422 and "upload" in r.json()["error"]
    assert (await rig.post("https://claude.ai/api/organizations/org-1/upload", {})).status_code == 403


async def test_claude_rpc_transport(rig, monkeypatch):
    from extratunnel.intercept import protowire as pw
    rig.set(sites={"claude": True})
    rpc = "https://claude.ai/claudeai-rpc/0b0f0a2e-1111-4222-8333-444455556666/"
    body = pw.field_bytes(1, "0b0f0a2e-1111-4222-8333-444455556666") + pw.field_bytes(3, pw.field_bytes(1, SECRET) + pw.field_varint(2, 1))
    async with rig.client() as c:
        r = await c.post(rpc + "PerformAction", content=body, headers={"content-type": "application/proto"})
        assert r.status_code == 200 and r.content == b"\x08\x01\x12\x03abc"
        sent = rig.up.seen[-1]["body"]
        assert clean(sent.decode("utf-8", "replace")) and pw.decode(sent).fields[0].raw == pw.decode(body).fields[0].raw
        r = await c.post(rpc + "StreamTimeline", content=pw.frame(0, pw.field_bytes(1, b"x")), headers={"content-type": "application/connect+proto"})
        reader = pw.FrameReader()
        frames = reader.feed(r.content)
        assert "".join(f.value for flags, p in frames if not flags for _, f in pw.decode(p).strings()) == "You wrote: " + SECRET
        assert frames[-1] == (2, b"{}") and "connect-accept-encoding" not in rig.up.seen[-1]["headers"]
        # a message that is not protobuf: refused under Enforce, sent on as it came under Protect
        r = await c.post(rpc + "PerformAction", content=b"\xff\xfe" + SECRET.encode(), headers={"content-type": "application/proto"})
        assert r.status_code == 422 and "not sent" in r.json()["error"]
        monkeypatch.setenv("EXTRATUNNEL_STANCE", "protect")
        rig.it.refresh()
        r = await c.post(rpc + "PerformAction", content=b"\xff\xfe" + SECRET.encode(), headers={"content-type": "application/proto"})
        assert r.status_code == 200 and rig.up.seen[-1]["body"] == b"\xff\xfe" + SECRET.encode()


async def test_gemini_site_adapter(rig):
    rig.set(sites={"gemini": True})
    inner = [[SECRET, 0, None, None, None, None, 0], ["en"], ["", "", ""], None, None, None, [1]]
    form = urlencode({"f.req": json.dumps([None, json.dumps(inner)]), "at": "token:1"})
    async with rig.client() as c:
        r = await c.post("https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?bl=x",
                         content=form, headers={"content-type": "application/x-www-form-urlencoded;charset=UTF-8"})
    sent = dict(parse_qsl(rig.up.seen[-1]["body"].decode()))
    message = json.loads(json.loads(sent["f.req"])[1])[0][0]
    assert sent["at"] == "token:1" and message.startswith(GUIDE) and clean(message)
    assert r.text.startswith(")]}'")
    lines = r.text.split("\n")
    frames = [(int(lines[i]), lines[i + 1]) for i in range(len(lines) - 1) if lines[i].isdigit() and lines[i + 1].startswith("[[")]
    assert len(frames) == 2
    for size, line in frames:
        assert size == len(line.encode("utf-16-le")) // 2 + 2             # the length in front of each frame was counted again
    last = json.loads(json.loads(frames[-1][1])[0][2])
    assert last[4][0][1][0] == "You wrote: " + SECRET


async def test_websocket_on_a_chat_site_is_relayed_unread(rig):
    rig.set(sites={"chatgpt": True})
    reader, writer = await _tls(rig, "chatgpt.com")
    writer.write(b"GET /ws HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n")
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    assert head.startswith(b"HTTP/1.1 101")
    writer.write(b"\x81\x05hello")
    assert await asyncio.wait_for(reader.read(100), 5) == b"echo:\x81\x05hello"
    writer.close()
    assert rig.up.seen[-1]["headers"]["sec-websocket-key"] == "abc"


async def test_learn_mode_records_shapes_and_never_content(rig):
    rig.set(sites={"chatgpt": True}, learn=True)
    await rig.post("https://chatgpt.com/backend-api/conversation/0b0f0a2e-1111-4222-8333-444455556666/notes?token=SECRETTOKEN",
                   {"note": SECRET, "nested": {"count": 3, "tags": [NAME, "b"]}, "blob": json.dumps({"inner": EMAIL})},
                   headers={"authorization": "Bearer SECRETTOKEN", "cookie": "s=SECRETTOKEN"})
    rig.it.recorder.flush()
    text = rig.it.recorder.path.read_text()
    assert clean(text) and "SECRETTOKEN" not in text and "0b0f0a2e" not in text
    data = json.loads(text)
    (key, slot), = data.items()
    assert key == "POST chatgpt.com/backend-api/conversation/{uuid}/notes" and slot["count"] == 1
    seen = slot["shapes"][0]
    assert seen["query_keys"] == ["token"] and "authorization" in seen["request_headers"] and "cookie" in seen["request_headers"]
    assert seen["request"]["json"] == {"note": "str:%d" % len(SECRET), "nested": {"count": "int", "tags": {"list": 2, "items": ["str:17", "str:1"]}},
                                       "blob": {"str": len(json.dumps({"inner": EMAIL})), "json": {"inner": "str:%d" % len(EMAIL)}}}
    # that request carried a name, an email and a card to an address with no adapter: since the backstop (page.py)
    # it is stopped, not passed. Its shape is still kept, which is what repairing an adapter needs.
    assert seen["status"] is None and rig.up.seen == []
    await rig.post("https://chatgpt.com/backend-api/settings", {"theme": "dark"})
    rig.it.recorder.flush()
    passed = json.loads(rig.it.recorder.path.read_text())["POST chatgpt.com/backend-api/settings"]["shapes"][0]
    assert passed["status"] == 200 and passed["response"]["json"]["ok"] == "bool"
    assert (rig.it.recorder.path.stat().st_mode & 0o777) == (0o600 if os.name != "nt" else 0o666)
    # learn mode without the adapter only opens the site while Guard would let it through anyway
    rig.set(sites={"chatgpt": False})
    assert rig.it.wants("chatgpt.com", "web", True, allowed=False) is None
    spec = rig.it.wants("chatgpt.com", "web", True, allowed=True)
    assert spec.classify("POST", "/backend-api/conversation").action == "pass"
