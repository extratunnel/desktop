# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Adapters: how one kind of request is sealed and its reply unsealed.

An adapter takes the request an app really sent (method, path, headers, body bytes) and returns a Call:
the bytes that may leave instead, the receipt-writer for them, and how to turn the provider's reply
(whole or streamed) back into real values. If the body is not the shape the adapter knows, it raises
Refuse. Under the stance Enforce nothing is then sent; under Protect and Observe the caller sends the request
on exactly as the app wrote it and writes that down (engine.py, server.py).

A request in which sealing changed nothing leaves as the very bytes the app sent, with no guide added, and its
reply is handed back as it arrives. The gateway (server.py) uses the Anthropic adapter here for the requests
tools send to it directly, so Claude Code is treated the same way whichever way it is connected.

    AnthropicAdapter    POST /v1/messages, /v1/messages/count_tokens        (gateway.seal_anthropic)
    ChatAdapter         POST .../chat/completions                           (gateway.seal_openai)
    ResponsesAdapter    POST .../responses, /responses/compact, /responses/input_tokens (gateway.seal_responses)
    GeminiAdapter       POST ...:generateContent, :streamGenerateContent, :countTokens  (intercept.gemini)

The chat websites have their own adapters in sites.py, built on the same two classes.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import time
import re
import zlib
from collections import OrderedDict

from .. import gateway
from ..config import PROFILES
from ..tunnel import Outbound
from . import gemini

MAX_BODY = 64 * 1024 * 1024
SCOPES_SETTING = "intercept_scopes"


class Refuse(Exception):
    """This request cannot be sealed, so it is not sent. `status` and `message` go back to the app."""

    def __init__(self, message, status=422):
        super().__init__(message)
        self.message, self.status = message, status


class Request:
    def __init__(self, host, method, path, query, headers, body=b"", parsed=None):
        self.host, self.method, self.path, self.query, self.body = host, method, path, query, body
        self.headers = headers                       # [(lower-case name, value)]
        self._json = parsed                          # the body as JSON once it has been read (adapters do not change it)

    def header(self, name, default=""):
        for key, value in self.headers:
            if key == name:
                return value
        return default

    def data(self):
        """The body with any Content-Encoding taken off."""
        encoding = self.header("content-encoding").strip().lower()
        try:
            if encoding in ("", "identity"):
                return self.body
            if encoding in ("gzip", "x-gzip"):
                return gzip.decompress(self.body)
            if encoding == "deflate":
                try:
                    return zlib.decompress(self.body)
                except zlib.error:
                    return zlib.decompress(self.body, -zlib.MAX_WBITS)
            if encoding == "zstd":
                try:
                    from compression import zstd            # Python 3.14+
                    return zstd.decompress(self.body)
                except ImportError:
                    pass
        except (OSError, zlib.error, EOFError, ValueError):
            raise Refuse("ExtraTunnel could not read this request's compressed body, so it was not sent.", 400)
        raise Refuse("This request's body is compressed with %s, which ExtraTunnel cannot open to seal. It was not sent." % encoding, 415)

    def json(self):
        if self._json is not None:
            return self._json
        try:
            body = json.loads(self.data())
        except (ValueError, UnicodeDecodeError):
            raise Refuse("The request body is not valid JSON, so it could not be sealed and was not sent.", 400)
        if not isinstance(body, dict):
            raise Refuse("The request body is not a JSON object, so it could not be sealed and was not sent.", 400)
        self._json = body
        return body


class Scopes:
    """Which Codebook a follow-up request belongs to, when the request itself only carries an id.
    Responses API ids are kept in memory; chat-site conversation ids are few and are kept on disk."""

    def __init__(self, store=None):
        self.store = store
        self.responses = OrderedDict()
        self._sites = None
        self._pruned = 0

    def response(self, response_id):
        return self.responses.get(response_id) if response_id else None

    def remember_response(self, response_id, scope):
        if response_id:
            self.responses[response_id] = scope
            while len(self.responses) > 5000:
                self.responses.popitem(last=False)

    # --- conversations the provider stores ("threads"): a follow-up names only the reply it continues ---
    def _thread_get(self, key):
        if not self.store or not key:
            return None
        row = self.store.one("SELECT value FROM threads WHERE key=?", (key,))
        try:
            return json.loads(row["value"]) if row else None
        except ValueError:
            return None

    def _thread_put(self, key, value):
        if not self.store or not key:
            return
        now = int(time.time())
        self.store.run("INSERT INTO threads(key,value,ts) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, ts=excluded.ts",
                       (key, json.dumps(value), now))
        if now - self._pruned > 3600:                       # forget conversations untouched for a month
            self._pruned = now
            self.store.run("DELETE FROM threads WHERE ts<?", (now - 30 * 86400,))

    def thread(self, message_id):
        """{"scope", "raw"} for the conversation a reply belongs to, or None when the tunnel never saw it."""
        return self._thread_get("m:%s" % message_id) if message_id else None

    def remember_thread(self, message_id, scope, raw=False):
        if message_id:
            self._thread_put("m:%s" % message_id, {"scope": scope, "raw": bool(raw)})

    def guided(self, scope) -> bool:
        return bool(self._thread_get("g:%s" % scope))

    def mark_guided(self, scope):
        self._thread_put("g:%s" % scope, {"guided": True})

    def frozen_system(self, scope, original):
        """The sealed form of this system text that this conversation was sent before, or None."""
        got = self._thread_get("s:%s:%s" % (scope, hashlib.sha256(original.encode("utf-8", "surrogatepass")).hexdigest()[:32]))
        return got.get("sealed") if isinstance(got, dict) else None

    def freeze_system(self, scope, original, sealed):
        self._thread_put("s:%s:%s" % (scope, hashlib.sha256(original.encode("utf-8", "surrogatepass")).hexdigest()[:32]), {"sealed": sealed})

    def _load(self):
        if self._sites is None:
            saved = (self.store.get_setting(SCOPES_SETTING) if self.store else None) or {}
            self._sites = OrderedDict(saved if isinstance(saved, dict) else {})
        return self._sites

    def site(self, site, conversation):
        return self._load().get("%s:%s" % (site, conversation)) if conversation else None

    def remember_site(self, site, conversation, scope):
        if not conversation:
            return
        sites, key = self._load(), "%s:%s" % (site, conversation)
        if sites.get(key) == scope:
            return
        sites[key] = scope
        while len(sites) > 500:
            sites.popitem(last=False)
        if self.store:
            self.store.set_setting(SCOPES_SETTING, dict(sites))


class Env:
    """What an adapter needs from the running tunnel for one request.

    The gateway uses the same adapters for requests a tool sends to it directly. It then says whose Codebooks
    these are (`owner`, a token id), which name the caller gave the conversation (`explicit`), and what the
    receipt should call the surface and the sealing profile (`surface`, `modes`, `meta`)."""

    def __init__(self, svc, scopes, images="allow", user_id=None, app=None, owner=None, explicit=None, surface=None,
                 modes=None, meta=None):
        self.svc, self.scopes, self.images, self.user_id, self.app = svc, scopes, images, user_id, app
        self.owner, self.explicit, self.surface, self.modes, self.meta = owner, explicit, surface, modes, dict(meta or {})

    def root(self, req):
        return self.owner or "i:" + req.host

    def scope(self, req, messages):
        """The Codebook for the conversation these messages begin."""
        return gateway.conversation_scope(self.root(req), messages, self.explicit)

    def outbound(self, scope, adapter, req, model=""):
        modes = dict(self.modes) if self.modes else dict(PROFILES[adapter.profile])
        return Outbound(self.svc, scope, modes, self.surface or adapter.surface, self.user_id,
                        model=str(model or "")[:80], host=req.host, app=self.app, **self.meta)


class Call:
    """One sealed request on its way out."""
    streaming = False

    def __init__(self, adapter, scope, ob, data, model=""):
        self.adapter, self.scope, self.ob, self.data, self.model = adapter, scope, ob, data, model
        self.content_type = None          # set to replace the request's Content-Type

    def finish(self):
        """Write the receipt for the exact bytes about to leave. Raises tunnel.Blocked."""
        return self.ob.finish(self.data)

    def unseal_body(self, raw, content_type):
        return raw

    def stream(self, content_type):
        """An object with feed(bytes) -> bytes (and optionally close() -> bytes), or None for "not a stream"."""
        return None


class JsonCall(Call):
    def __init__(self, adapter, scope, ob, sealed, model="", streaming=False, unseal=None, stream=None, plain=False, req=None):
        """`plain`: nothing in the request was swapped, so the reply has nothing to put back and is handed on
        byte for byte (the reply is still read for the ids a stored conversation is found by).
        `req`: the request as it arrived. When sealing changed nothing in it at all, its own bytes are sent on,
        not a rewritten copy: a request with nothing private in it leaves exactly as the app wrote it."""
        data = None
        if req is not None:
            try:
                if req.json() == sealed:
                    data = req.data()
            except Exception:
                data = None
        self.untouched = data is not None
        super().__init__(adapter, scope, ob, data if data is not None else json.dumps(sealed, ensure_ascii=False).encode("utf-8", "surrogatepass"), model)
        self.streaming, self._unseal, self._stream, self.plain = streaming, unseal, stream, plain
        self.body = sealed

    def redo(self):
        """The caller changed `body` (the gateway names its own model): make the bytes again."""
        self.data, self.untouched = json.dumps(self.body, ensure_ascii=False).encode("utf-8", "surrogatepass"), False

    def unseal_body(self, raw, content_type):
        if not self._unseal or "json" not in (content_type or ""):
            return raw
        try:
            out = json.dumps(self._unseal(json.loads(raw)), ensure_ascii=False).encode("utf-8", "surrogatepass")
        except (ValueError, UnicodeDecodeError):
            return raw
        return raw if self.plain else out

    def stream(self, content_type):
        feeder = self._stream(content_type) if self._stream else None
        if feeder is None:
            return None
        return feeder if self.plain else LineEndings(feeder)


class Plain:
    """A reply stream that needs nothing done to it."""

    def feed(self, chunk):
        return chunk


class LineEndings:
    """Hands a stream parser LF line ends only. gateway.SSEReader turns CRLF into LF chunk by chunk, so it misses
    the end of an event when a chunk happens to stop between the CR and the LF (Google's streams use CRLF)."""

    def __init__(self, inner):
        self.inner, self._held = inner, False

    def feed(self, chunk):
        if self._held:
            chunk, self._held = b"\r" + chunk, False
        if chunk.endswith(b"\r"):
            chunk, self._held = chunk[:-1], True
        return self.inner.feed(chunk.replace(b"\r\n", b"\n")) if chunk else b""

    def close(self):
        tail = self.inner.feed(b"\r") if self._held else b""
        return tail + (self.inner.close() if hasattr(self.inner, "close") else b"")


class Adapter:
    name = ""
    api = "openai"              # which error-body style the app expects
    surface = "intercept"
    profile = "agent"           # config.PROFILES entry used for sealing

    def open(self, req: Request, env: Env) -> Call:
        raise NotImplementedError


def _shape(what):
    return Refuse("ExtraTunnel does not recognise this request (%s), so it could not be sealed and was not sent." % what, 422)


# ---------------------------------------------------------------------------- Anthropic Messages
def _seal_search_results(blocks, ob):
    """search_result blocks hold text the app supplied; gateway.seal_anthropic leaves unknown block types alone."""
    if not isinstance(blocks, list):
        return blocks
    out = []
    for block in blocks:
        if isinstance(block, dict) and block.get("type") == "search_result":
            block = dict(block)
            if isinstance(block.get("title"), str):
                block["title"] = ob.text(block["title"], "tool")
            if isinstance(block.get("content"), list):
                block["content"] = [{**b, "text": ob.text(b.get("text", ""), "tool")} if isinstance(b, dict) and b.get("type") == "text" else b
                                    for b in block["content"]]
        elif isinstance(block, dict) and block.get("type") == "tool_result" and isinstance(block.get("content"), list):
            block = {**block, "content": _seal_search_results(block["content"], ob)}
        out.append(block)
    return out


class AnthropicAdapter(Adapter):
    name, api, surface = "anthropic", "anthropic", "intercept-anthropic"

    def __init__(self, count=False):
        self.count = count
        if count:
            self.name, self.surface = "anthropic-count", "intercept-anthropic-count"

    def open(self, req, env):
        body = req.json()
        if not isinstance(body.get("messages"), list):
            raise _shape("no messages list")
        thread = body.get("thread") if isinstance(body.get("thread"), dict) else None
        previous = thread.get("previous_message_id") if thread else None
        known = env.scopes.thread(previous) if previous else None
        raw = False
        if known:                                   # a follow-up in a conversation this tunnel has been sealing
            scope, raw = known["scope"], bool(known.get("raw"))
        elif previous:                              # a conversation that began before the tunnel was switched on:
            raw = True                              # the provider holds its system text as first sent, so it stays as sent
            scope = "g:%s:t:%s" % (env.root(req), hashlib.sha256(str(previous).encode()).hexdigest()[:20])
        else:
            scope = env.scope(req, body["messages"])
        ob = env.outbound(scope, self, req, body.get("model"))
        follow_up = bool(previous)
        guided_before = follow_up and env.scopes.guided(scope)
        if gateway.app_owns_system(body):
            # An app such as Claude Code: its system text is checked by the provider and must be the same on every
            # turn of a stored conversation, so nothing is added to it and what is sealed in it is sealed one way, for good.
            def frozen(original, sealed_now):
                before = env.scopes.frozen_system(scope, original)
                if before is None:
                    env.scopes.freeze_system(scope, original, sealed_now)
                return before
            guide_in = None if guided_before else "message"
            sealed = gateway.seal_anthropic(body, ob, env.images, system_mode="raw" if raw else "app", guide_in=guide_in,
                                            frozen=None if raw else frozen)
            if ob.guided and not self.count:
                env.scopes.mark_guided(scope)
        else:
            sealed = gateway.seal_anthropic(body, ob, env.images)
        # Nothing swapped in this request, and no earlier turn kept by the provider that held a stand-in: the reply
        # has nothing to put back, so it is handed on as it arrives.
        plain = not ob.counts and not guided_before
        sealed["messages"] = [{**m, "content": _seal_search_results(m["content"], ob)} if isinstance(m, dict) and isinstance(m.get("content"), list) else m
                              for m in sealed["messages"]]
        streaming = bool(body.get("stream")) and not self.count

        def remember(message_id):
            if thread is not None:
                env.scopes.remember_thread(message_id, scope, raw)

        def unseal(data):
            if isinstance(data, dict):
                remember(data.get("id"))
            return gateway.unseal_anthropic(env.svc, scope, data)
        return JsonCall(self, scope, ob, sealed, body.get("model"), streaming, unseal=None if self.count else unseal,
                        stream=(lambda ctype: gateway.AnthropicStream(env.svc, scope, on_id=remember, plain=plain)
                                if "event-stream" in (ctype or "") else None) if streaming else None, plain=plain, req=req)


# ---------------------------------------------------------------------------- OpenAI Chat Completions
class ChatAdapter(Adapter):
    name, api, surface = "openai-chat", "openai", "intercept-openai"

    def open(self, req, env):
        body = req.json()
        if not isinstance(body.get("messages"), list) or not all(isinstance(m, dict) for m in body["messages"]):
            raise _shape("no messages list")
        streaming = bool(body.get("stream"))
        if streaming and (body.get("functions") or any(m.get("function_call") for m in body["messages"])):
            raise Refuse("ExtraTunnel does not unseal the old `functions` call format in a streamed reply. Use `tools`, "
                         "or turn streaming off. Nothing was sent.", 422)
        scope = env.scope(req, body["messages"])
        ob = env.outbound(scope, self, req, body.get("model"))
        sealed = gateway.seal_openai(body, ob, env.images)
        for m in sealed["messages"]:                              # the old single-function form
            call = m.get("function_call")
            if isinstance(call, dict) and isinstance(call.get("arguments"), str) and call["arguments"]:
                try:
                    args = json.dumps(ob.leaves(json.loads(call["arguments"]), "tool"), ensure_ascii=False)
                except ValueError:
                    args = ob.text(call["arguments"], "tool")
                m["function_call"] = {**call, "arguments": args}
        prediction = body.get("prediction")                       # "predicted outputs": the file being edited, as text
        if isinstance(prediction, dict):
            content = prediction.get("content")
            if isinstance(content, str):
                sealed["prediction"] = {**prediction, "content": ob.text(content, "user")}
            elif isinstance(content, list):
                sealed["prediction"] = {**prediction, "content": [
                    {**p, "text": ob.text(p.get("text", ""), "user")} if isinstance(p, dict) and isinstance(p.get("text"), str) else p for p in content]}

        def unseal(data):
            data = gateway.unseal_openai(env.svc, scope, data)
            if isinstance(data, dict) and isinstance(data.get("choices"), list):
                for choice in data["choices"]:
                    call = (choice.get("message") or {}).get("function_call") if isinstance(choice, dict) else None
                    if isinstance(call, dict):
                        call["arguments"] = gateway._unseal_args(env.svc, scope, call.get("arguments"))
            return data
        plain = not ob.counts
        return JsonCall(self, scope, ob, sealed, body.get("model"), streaming, unseal=unseal, plain=plain, req=req,
                        stream=(lambda ctype: gateway.OpenAIStream(env.svc, scope, plain=plain) if "event-stream" in (ctype or "") else None)
                        if streaming else None)


# ---------------------------------------------------------------------------- OpenAI Responses
class ResponsesAdapter(Adapter):
    name, api, surface = "openai-responses", "openai", "intercept-responses"

    def open(self, req, env):
        body = req.json()
        data = body.get("input")
        if data is not None and not isinstance(data, (str, list)):
            raise _shape("input is neither text nor a list")
        if data is None and not (body.get("previous_response_id") or body.get("conversation") or body.get("prompt") or body.get("instructions")):
            raise _shape("no input")
        scope = env.scopes.response(body.get("previous_response_id")) or env.scope(req, gateway.responses_messages(body))
        ob = env.outbound(scope, self, req, body.get("model"))
        # a conversation the provider keeps: its earlier turns are not in this request, and may hold stand-ins
        continues = gateway.continues_stored(body) and env.svc.swapped(scope)
        sealed = gateway.seal_responses(body, ob, env.images, continues=continues)
        streaming = bool(body.get("stream"))
        plain = not ob.counts and not continues

        def unseal(payload):
            if isinstance(payload, dict):
                env.scopes.remember_response(payload.get("id"), scope)
            return gateway.unseal_responses(env.svc, scope, payload)

        def stream(ctype):
            if "event-stream" not in (ctype or ""):
                return None
            return gateway.ResponsesStream(env.svc, scope, lambda rid: env.scopes.remember_response(rid, scope), plain=plain)
        return JsonCall(self, scope, ob, sealed, body.get("model"), streaming, unseal=unseal, stream=stream if streaming else None, plain=plain, req=req)


# ---------------------------------------------------------------------------- Google Gemini (native)
_GEMINI_MODEL = re.compile(r"/(?:models|tunedModels)/([^/:]+):")


class GeminiAdapter(Adapter):
    name, api, surface = "gemini", "gemini", "intercept-gemini"

    def __init__(self, kind="generate"):
        self.kind = kind                              # generate | stream | count
        if kind != "generate":
            self.name, self.surface = "gemini-" + kind, "intercept-gemini" + ("-count" if kind == "count" else "")

    def open(self, req, env):
        body = req.json()
        hit = _GEMINI_MODEL.search(req.path)
        model = hit.group(1) if hit else body.get("model")
        scope = env.scope(req, gemini.first_user_text(body))
        ob = env.outbound(scope, self, req, model)
        try:
            sealed = gemini.seal_count(body, ob, env.images) if self.kind == "count" else gemini.seal(body, ob, env.images)
        except gemini.Unsealable as exc:
            raise _shape(str(exc))
        if self.kind == "count":
            return JsonCall(self, scope, ob, sealed, model)
        plain = not ob.counts
        if self.kind == "stream":
            sse = "alt=sse" in (req.query or "").lower().split("&")

            def stream(ctype):
                ctype = ctype or ""
                if plain:
                    return Plain()
                if "event-stream" in ctype:
                    return gemini.GeminiStream(env.svc, scope, sse=True)
                if "json" in ctype:
                    return gemini.GeminiStream(env.svc, scope, sse=False)
                return None
            call = JsonCall(self, scope, ob, sealed, model, True, unseal=lambda data: gemini.unseal(env.svc, scope, data), stream=stream, plain=plain, req=req)
            call.sse = sse
            return call
        return JsonCall(self, scope, ob, sealed, model, False, unseal=lambda data: gemini.unseal(env.svc, scope, data), plain=plain, req=req)


def error_body(api, status, message, code="extratunnel_refused"):
    """A refusal in the shape the app's SDK knows how to show."""
    if api == "anthropic":
        return {"type": "error", "error": {"type": "invalid_request_error" if status < 500 else "api_error", "message": message}}
    if api == "gemini":
        return {"error": {"code": status, "message": message, "status": "FAILED_PRECONDITION" if status < 500 else "UNAVAILABLE"}}
    if api == "site":
        return {"error": message, "detail": message, "message": message, "extratunnel": code}
    return {"error": {"message": message, "type": "invalid_request_error" if status < 500 else "api_error", "code": code}}
