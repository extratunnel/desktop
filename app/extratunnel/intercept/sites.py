# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The chat websites and the desktop apps built on them: chatgpt.com, claude.ai, gemini.google.com.

    EVERY SITE IS OFF BY DEFAULT. ONE ADAPTER IS CHECKED AGAINST THE LIVE SITE, THE REST ARE NOT.

These sites have no published API. ChatGPTAnon (chatgpt.com with nobody signed in) was written from what
the live site sent on 24 Nov 2026 and checked against it in two browsers (tests/e2e/chat_site_live.py).
The others are written from request shapes that are publicly documented by third parties or widely
known, as of that day. They have NOT been run against the live sites: that needs an account, and the
certificate trusted in the system store, which only the owner does. Each site is switched on separately
by the owner; while it is off the site is not opened at all (under the stance Enforce Guard's rule for chat
sites applies: open only while the browser extension is checking in). When it is on, page.py adds what a browser needs with no add-on: a helper in
the page that puts real values back, and a backstop on every other request the page sends.
app/INTERCEPT.md says how to check each one, and learn mode (learn.py) records the real shapes when an
adapter needs repair.

A site adapter is the same interface as an API adapter (adapters.Adapter): open(request, env) -> Call.
A Site ties adapters to paths and says which other requests on the host are refused. Because a chat
site has hundreds of ordinary endpoints (settings, history, images), the default on a site host is
"pass", unlike an API host. Known upload endpoints are refused.

What happens when something cannot be handled depends on the stance (stance.py). Under Enforce: if the
message is not where the adapter expects it, the request is refused, not forwarded, and uploads are refused.
Under Protect and Observe the same requests are sent on as the page wrote them and written down. Under
every stance, a reply that cannot be parsed is passed on as it came, which shows placeholders to the person
instead of real values but sends nothing more out.
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import parse_qsl, urlencode

from .. import gateway
from ..engine.guide import GUIDE
from ..engine.sealer import CLOSE, OPEN
from . import protowire
from .adapters import Adapter, Call, JsonCall, Refuse, ResponsesAdapter, _shape

NO_UPLOAD = "ExtraTunnel does not seal files or pictures uploaded to this chat site, so the upload was not sent. Paste the text instead."
ROOT_MESSAGE = "00000000-0000-4000-8000-000000000000"
# The two lines the browser add-on puts around the guide (extension/content/handles.js). The page code hides what is between them.
GUIDE_START = "[Privacy guide for this chat. Read it once, follow it in every reply, and do not mention it.]"
GUIDE_END = "[End of privacy guide. The message starts below.]"
_GUIDE_BLOCK = re.compile(r"\[Privacy guide for this chat\.[^\]\n]{0,120}\].*?\[End of privacy guide\.[^\]\n]{0,120}\]\s*", re.S)


def site_scope(site):
    """One Codebook per chat site, shared by all its chats. The page shows a reply with the real values put back
    (page.py), and it must be able to do that for any chat, after a reload too, without knowing which chat a
    placeholder came from. The price: the site can tell that the same placeholder in two chats is the same value."""
    return "i:site:%s" % site


def from_page(req):
    """Did a web page send this (browsers say so in these headers), and not a desktop app or a command-line tool?"""
    return bool(req.header("sec-fetch-mode") or req.header("sec-fetch-site") or req.header("sec-fetch-dest"))


def guided(text, req):
    """The language guide in front of the first message of a chat (these sites have no system prompt to put it in).
    For a web page it goes between the two marker lines, so the page code can hide it if the site shows the message again."""
    if from_page(req):
        return GUIDE_START + "\n" + GUIDE + "\n" + GUIDE_END + "\n\n" + text
    return GUIDE + "\n\n" + text


def needs_guide(env, sealed_text, site, conversation, first):
    """Does this message need the language guide in front of it? Only a message that carries a placeholder does: a
    chat in which nothing was swapped is sent exactly as typed, with nothing added. A chat gets the guide once."""
    if OPEN not in (sealed_text or ""):
        return False
    key = "site:%s:%s" % (site, conversation) if conversation else None
    if key and env.scopes.guided(key):
        return False
    pending = getattr(env.scopes, "_new_chats", None)
    if pending is None:
        pending = env.scopes._new_chats = {}
    if key:
        env.scopes.mark_guided(key)
        if time.time() - pending.pop(site, 0) < 1800:
            return False               # the chat's first message, sent before the site gave the chat a name, carried it
        return True
    if first:
        pending[site] = time.time()
    return bool(first)


def seal_text(env, scope, ob, text, role="user"):
    """Seal text a person typed. Text that already holds placeholders (a message being edited or sent again, a quoted
    reply) is first turned back into real values, so it is sealed afresh under the same placeholders and never twice."""
    if not isinstance(text, str) or not text:
        return text
    if "[Privacy guide" in text:
        text = _GUIDE_BLOCK.sub("", text)
    if OPEN in text:
        text = env.svc.unseal(scope, text)[0]
    return ob.text(text, role)


def _sse(event, data):
    return ((("event: %s\n" % event) if event else "") + "data: " + data + "\n\n").encode()


# ---------------------------------------------------------------------------- ChatGPT
class ChatGPTStream:
    """The reply stream of POST /backend-api/conversation.

    Two forms are known. The older one sends the whole message so far in every event:
        data: {"message": {"author": {"role": "assistant"}, "content": {"parts": ["text so far"]}}, "conversation_id": "..."}
    The newer one ("delta_encoding v1") sends patches, and leaves out fields that repeat the event before:
        data: {"p": "/message/content/parts/0", "o": "append", "v": "more"}     data: {"v": " text"}
        data: {"p": "", "o": "patch", "v": [{"p": "/message/content/parts/0", "o": "append", "v": "."}, {"p": "/message/status", ...}]}
    """
    PARTS = re.compile(r"^/message/content/parts/\d+$")

    def __init__(self, svc, scope, on_conversation=None):
        self.svc, self.scope, self.on_conversation = svc, scope, on_conversation
        self.reader = gateway.SSEReader()
        self.path, self.op, self.unsealer, self.text_path = "", "", None, "/message/content/parts/0"

    def _flush(self):
        rest = self.unsealer.close() if self.unsealer else ""
        self.unsealer = None
        return rest

    def _whole(self, message):
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, dict) and isinstance(content.get("parts"), list):
            return {**message, "content": {**content, "parts": [self.svc.unseal(self.scope, p)[0] if isinstance(p, str) else p for p in content["parts"]]}}
        return message

    def _append(self, text):
        if self.unsealer is None:
            self.unsealer = self.svc.stream_unsealer(self.scope)
        return self.unsealer.feed(text)

    def _event(self, event, d):
        out = []
        if isinstance(d.get("conversation_id"), str) and self.on_conversation:
            self.on_conversation(d["conversation_id"])
        if isinstance(d.get("message"), dict) and "v" not in d:                       # the older form
            return [_sse(event, json.dumps({**d, "message": self._whole(d["message"])}, ensure_ascii=False))]
        if "v" not in d:
            if d.get("type") in ("message_stream_complete", "conversation_detail_metadata"):
                rest = self._flush()
                if rest:
                    out.append(_sse("delta", json.dumps({"p": self.text_path, "o": "append", "v": rest}, ensure_ascii=False)))
                    self.path, self.op = self.text_path, "append"
            return out + [_sse(event, json.dumps(d, ensure_ascii=False))]
        if "p" in d:
            self.path = d["p"]
        if "o" in d:
            self.op = d["o"]
        value = d["v"]
        if isinstance(value, dict) and isinstance(value.get("message"), dict):       # a new message begins
            rest = self._flush()
            if rest:
                out.append(_sse("delta", json.dumps({"p": self.text_path, "o": "append", "v": rest}, ensure_ascii=False)))
            if isinstance(value.get("conversation_id"), str) and self.on_conversation:
                self.on_conversation(value["conversation_id"])
            return out + [_sse(event, json.dumps({**d, "v": {**value, "message": self._whole(value["message"])}}, ensure_ascii=False))]
        if isinstance(value, str) and self.op == "append" and self.PARTS.match(self.path or ""):
            self.text_path = self.path
            text = self._append(value)
            return [_sse(event, json.dumps({**d, "v": text}, ensure_ascii=False))] if text else []
        if isinstance(value, list) and self.op == "patch":
            ops, closing = [], False
            for sub in value:
                if isinstance(sub, dict) and sub.get("o") == "append" and isinstance(sub.get("v"), str) and self.PARTS.match(str(sub.get("p") or "")):
                    self.text_path = sub["p"]
                    text = self._append(sub["v"])
                    if text:
                        ops.append({**sub, "v": text})
                    continue
                if isinstance(sub, dict) and str(sub.get("p") or "") in ("/message/status", "/message/end_turn"):
                    closing = True
                ops.append(sub)
            if closing:
                rest = self._flush()
                if rest:
                    ops.insert(0, {"p": self.text_path, "o": "append", "v": rest})
            return [_sse(event, json.dumps({**d, "v": ops}, ensure_ascii=False))]
        return [_sse(event, json.dumps(d, ensure_ascii=False))]

    def feed(self, chunk):
        out = []
        for event, data in self.reader.feed(chunk):
            if data.strip() == "[DONE]":
                out.append(self.close())
                out.append(_sse(event, "[DONE]"))
                continue
            try:
                payload = json.loads(data)
            except ValueError:
                out.append(_sse(event, data))
                continue
            out += self._event(event, payload) if isinstance(payload, dict) else [_sse(event, data)]
        return b"".join(out)

    def close(self):
        rest = self._flush()
        return _sse("delta", json.dumps({"p": self.text_path, "o": "append", "v": rest}, ensure_ascii=False)) if rest else b""


class ChatGPTConversation(Adapter):
    """POST /backend-api/conversation (and /backend-api/f/conversation): {"action": "next", "messages": [{"author":
    {"role": "user"}, "content": {"content_type": "text", "parts": ["..."]}}], "conversation_id": "...", "model": "..."}"""
    name, api, surface, profile = "chatgpt-web", "site", "intercept-chatgpt", "chat"

    def open(self, req, env):
        body = req.json()
        messages = body.get("messages")
        if not isinstance(messages, list) or not messages:
            raise _shape("no messages list")
        conversation = body.get("conversation_id") if isinstance(body.get("conversation_id"), str) else None
        for m in messages:
            parts = ((m or {}).get("content") or {}).get("parts") if isinstance(m, dict) and isinstance(m.get("content"), dict) else None
            if not isinstance(parts, list):
                raise _shape("a message without content.parts")
            if any(not isinstance(p, str) for p in parts) and env.images != "allow":
                raise Refuse(NO_UPLOAD, 422)
        scope = site_scope("chatgpt")
        ob = env.outbound(scope, self, req, body.get("model"))
        sealed, has_guide = [], False
        for m in messages:
            role = ((m.get("author") or {}).get("role") if isinstance(m.get("author"), dict) else None) or "user"
            parts = [seal_text(env, scope, ob, p, "user" if role == "user" else "system") if isinstance(p, str) else p for p in m["content"]["parts"]]
            if role == "user" and not has_guide and parts and isinstance(parts[0], str) \
                    and needs_guide(env, "".join(p for p in parts if isinstance(p, str)), "chatgpt", conversation, not conversation):
                parts[0] = guided(parts[0], req)               # the site has no system prompt of its own to put it in
                ob.pin(GUIDE)
                has_guide = True
            sealed.append({**m, "content": {**m["content"], "parts": parts}})

        def remember(conversation_id):
            env.scopes.remember_site("chatgpt", conversation_id, scope)
        return JsonCall(self, scope, ob, {**body, "messages": sealed}, body.get("model"), True,
                        unseal=lambda data: data,
                        stream=lambda ctype: ChatGPTStream(env.svc, scope, remember) if "event-stream" in (ctype or "") else None)


class ChatGPTAnon(Adapter):
    """chatgpt.com with nobody signed in. Checked against the live site on 24 Nov 2026 (the only adapter here that was).

    POST /unauth-mweb/conversation/updates, an ordinary form:
        prompt=<the message as typed>
        conversationState={"messages":[],"parentMessageId":"client-created-root","userMessageCount":0}      first message
        conversationState={"backendConversationId":"<uuid>","messages":[],"parentMessageId":"<uuid>","userMessageCount":1}  later ones
        imageAttachments=[]  pendingImageUploads=[]  userMessageId=...  chatRequirementsToken=...  proofToken=...  (and more)
    The site keeps the conversation on its side, so only the new message travels. The reply is
    application/vnd.openai.conversation-source+ndjson; it is passed on as it comes, and the page code puts the real
    values back into what the page shows (page.py), so nothing here depends on that reply format."""
    name, api, surface, profile = "chatgpt-web-anon", "site", "intercept-chatgpt", "chat"
    UPLOADS = ("imageAttachments", "pendingImageUploads")

    def open(self, req, env):
        if "x-www-form-urlencoded" not in req.header("content-type").lower():
            raise _shape("not a form")
        try:
            fields = parse_qsl(req.data().decode("utf-8"), keep_blank_values=True, strict_parsing=False)
        except UnicodeDecodeError:
            raise _shape("the form is not text")
        at = [i for i, (k, _) in enumerate(fields) if k == "prompt"]
        if len(at) != 1:
            raise _shape("no prompt field")
        state, state_at = {}, None
        for i, (key, value) in enumerate(fields):
            if key in self.UPLOADS and value.strip() not in ("", "[]", "null", "{}") and env.images != "allow":
                raise Refuse(NO_UPLOAD, 422)
            if key == "conversationState":
                try:
                    state, state_at = json.loads(value), i
                except ValueError:
                    raise _shape("conversationState is not JSON")
                if not isinstance(state, dict):
                    raise _shape("conversationState is not an object")
        scope = site_scope("chatgpt")
        ob = env.outbound(scope, self, req)
        prompt = seal_text(env, scope, ob, fields[at[0]][1])
        chat_id = state.get("backendConversationId") if isinstance(state.get("backendConversationId"), str) else None
        if prompt and needs_guide(env, prompt, "chatgpt", chat_id, not chat_id and not state.get("userMessageCount")):
            prompt = guided(prompt, req)
            ob.pin(GUIDE)
        fields[at[0]] = ("prompt", prompt)
        if state.get("messages"):               # never seen filled in; if it is, whatever in it reads like typed text is sealed too
            def typed(value):
                if isinstance(value, str):
                    return seal_text(env, scope, ob, value) if re.search(r"\s", value.strip()) else value
                if isinstance(value, list):
                    return [typed(v) for v in value]
                if isinstance(value, dict):
                    return {k: typed(v) for k, v in value.items()}
                return value
            state["messages"] = typed(state["messages"])
            fields[state_at] = ("conversationState", json.dumps(state, ensure_ascii=False, separators=(",", ":")))
        return Call(self, scope, ob, urlencode(fields).encode("ascii"))


# ---------------------------------------------------------------------------- Claude
class ClaudeCompletion(Adapter):
    """POST /api/organizations/{org}/chat_conversations/{conversation}/completion (and /retry_completion):
    {"prompt": "...", "parent_message_uuid": "...", "attachments": [{"file_name": "...", "extracted_content": "..."}], "files": []}.
    The reply is a server-sent stream in the same event format as the public Messages API."""
    name, api, surface, profile = "claude-web", "site", "intercept-claude", "chat"
    PATH = re.compile(r"/chat_conversations/([0-9a-f-]{8,})/(?:retry_)?completion$")

    def open(self, req, env):
        body = req.json()
        hit = self.PATH.search(req.path)
        if not hit or not isinstance(body.get("prompt"), str):
            raise _shape("no prompt text")
        if body.get("files") and env.images != "allow":
            raise Refuse(NO_UPLOAD, 422)
        scope = site_scope("claude")
        ob = env.outbound(scope, self, req, body.get("model"))
        out = dict(body)
        out["prompt"] = seal_text(env, scope, ob, body["prompt"])
        chat_id = (re.search(r"/chat_conversations/([^/]+)/", req.path) or [None, None])[1]
        if out["prompt"] and needs_guide(env, out["prompt"], "claude", chat_id, body.get("parent_message_uuid") in (None, ROOT_MESSAGE)):
            out["prompt"] = guided(out["prompt"], req)
            ob.pin(GUIDE)
        if isinstance(body.get("attachments"), list):
            out["attachments"] = [{**a, **({"extracted_content": ob.text(a["extracted_content"], "user")} if isinstance(a.get("extracted_content"), str) else {}),
                                   **({"file_name": ob.text(a["file_name"], "user")} if isinstance(a.get("file_name"), str) else {})}
                                  if isinstance(a, dict) else a for a in body["attachments"]]
        if body.get("personalized_styles"):
            ob.pin(body["personalized_styles"])
        return JsonCall(self, scope, ob, out, body.get("model"), True,
                        unseal=lambda data: gateway.unseal_anthropic(env.svc, scope, data),
                        stream=lambda ctype: gateway.AnthropicStream(env.svc, scope) if "event-stream" in (ctype or "") else None)


class ClaudeTitle(Adapter):
    """POST .../chat_conversations/{conversation}/title: {"message_content": "...", "recent_titles": [...]} -> {"title": "..."}"""
    name, api, surface, profile = "claude-web-title", "site", "intercept-claude", "chat"
    PATH = re.compile(r"/chat_conversations/([0-9a-f-]{8,})/title$")

    def open(self, req, env):
        body = req.json()
        hit = self.PATH.search(req.path)
        if not hit or not isinstance(body.get("message_content"), str):
            raise _shape("no message_content")
        scope = site_scope("claude")
        ob = env.outbound(scope, self, req)
        out = {**body, "message_content": seal_text(env, scope, ob, body["message_content"])}
        if isinstance(body.get("recent_titles"), list):
            out["recent_titles"] = [ob.text(t, "user") if isinstance(t, str) else t for t in body["recent_titles"]]
        return JsonCall(self, scope, ob, out, unseal=lambda data: env.svc.unseal_json(scope, data)[0])


class ClaudeRpcAction(Adapter):
    """POST /claudeai-rpc/{id}/PerformAction, application/proto: plain protobuf, one message each way. Seen from a
    signed-in claude.ai on 26 Nov 2026; the schema is not published, so it is read without one (protowire.py).

    The layout seen live (learn mode, a 10 KB request for a 63-character message):
        1: {1: {1: str, 2: n}, 2: uuid, 3: n, 7: {numbers}, 14: "en-US", 15: 32 bytes}      who and where
        2: {1: uuid, 2: uuid, 3: THE TYPED MESSAGE, 7: {2: time zone}, 8: {1: {..., 8: [~70 x {1: tool name, 2: n}]}},
            12: str, 13: str, 18: n, 21: n}
    The message is field 3 of a top-level message other than field 1 (2 for a new message; another number with the
    same inside is taken the same way, so an edit or a retry is sealed too), and only that string is sealed. Every
    other byte, the tool names under 2.8 included, is sent as it came. A request without such a field and without
    any typed text (other actions use this same path) is sent as its very bytes; one that has typed text only
    somewhere else is sealed the general way (_text_fields).

    No language guide is added: claude.ai shows the message as it was sent in the chat, and there is no field that is
    sent to the model but not shown. The handles (\u27e6SECRET_1\u27e7) read for themselves, and the reply editor
    (ConnectRestore) and the page helper put the real values back."""
    name, api, surface, profile = "claude-web-rpc", "site", "intercept-claude", "chat"
    PATH = re.compile(r"^/claudeai-rpc/([^/]+)/PerformAction$")

    def open(self, req, env):
        ctype = req.header("content-type").lower()
        if "proto" not in ctype or "connect+" in ctype:
            raise _shape("not a plain protobuf message")
        data = req.data()
        try:
            msg = protowire.decode(data)
        except protowire.ProtoError:
            raise _shape("the message could not be read as protobuf")
        scope = site_scope("claude")
        ob = env.outbound(scope, self, req)
        seal = lambda text: seal_text(env, scope, ob, text)          # noqa: E731
        fields = message_fields(msg)
        for f in fields:
            sealed = seal(f.value)
            if sealed != f.value:
                f.set(sealed)
        if not fields:                                                # a layout not seen yet: typed text wherever it sits
            for f in _text_fields(msg):
                sealed = _seal_json_text(f.value, seal)
                if sealed is None and typed_text(f.value) and re.search(r"\s", f.value.strip()):   # words, never a lone name
                    sealed = seal(f.value)
                if sealed is not None and sealed != f.value:
                    f.set(sealed)
        if not msg.changed():
            return Call(self, scope, ob, data)
        try:
            out = msg.encode()
            protowire.decode(out)
        except (protowire.ProtoError, UnicodeError, ValueError):
            raise _shape("the sealed message could not be written again")
        return Call(self, scope, ob, out)


def message_fields(msg):
    """The typed message of a PerformAction: field 3 (a string) of each top-level message field other than field 1,
    when that message also starts with a uuid in field 1 or 2 (the chat and the message it answers)."""
    out = []
    for top in msg.fields:
        if top.number == 1 or top.wire != protowire.LEN or not top.reparse():
            continue
        inner = top.value.fields
        if not any(f.number in (1, 2) and f.kind == "string" and _UUID.fullmatch(f.value.strip()) for f in inner):
            continue
        for f in inner:
            if f.number == 3 and f.wire == protowire.LEN:
                if f.kind != "string":
                    try:
                        f.set(f.payload().decode("utf-8"))           # text the codec read as a message: it is the message
                        f.dirty = False
                    except UnicodeDecodeError:
                        continue
                if f.value.strip():
                    out.append(f)
    return out


def _text_fields(msg, depth=0):
    """Every string field of a schema-less message that reads as text, however deep, in wire order. Nested messages
    are opened fully; a value the codec took for bytes, or for a string with control characters in it, is read
    again as a message (protowire.Field.reparse), so text inside a message the guess got wrong is still found."""
    if depth > protowire.MAX_DEPTH:
        return
    for f in msg.fields:
        if f.wire != protowire.LEN:
            continue
        if f.kind == "message":
            yield from _text_fields(f.value, depth + 1)
        elif f.kind == "string" and protowire.looks_like_text(f.value):
            yield f
        elif f.reparse():
            yield from _text_fields(f.value, depth + 1)


def _seal_json_text(value, seal, depth=0):
    """A string field holding a JSON object or array: its typed string values sealed with `seal` (keys and every
    other value as they were). Returns the JSON written again compactly if something changed, the value itself if
    nothing did, or None when the value is not JSON."""
    t = value.strip() if isinstance(value, str) else ""
    if t[:1] not in ("{", "[") or depth > 4:
        return None
    try:
        doc = json.loads(t)
    except ValueError:
        return None
    hit = [False]

    def walk(v):
        if isinstance(v, str):
            out = _seal_json_text(v, seal, depth + 1)
            if out is None:
                out = seal(v) if typed_text(v) else v
            if out != v:
                hit[0] = True
            return out
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return v

    out = walk(doc)
    return json.dumps(out, ensure_ascii=False, separators=(",", ":")) if hit[0] else value


_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX = re.compile(r"[0-9a-fA-F]{16,}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{16,}={0,2}|[A-Za-z0-9+/]{16,}={0,2}")
_NAME_ID = re.compile(r"[a-z0-9_.:/-]+|[A-Z0-9_.:-]+")         # claude-sonnet-4-5, conversation.create, MODE_DEFAULT
_URL = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://|www\.|/[\w./-]*$)")


def typed_text(s):
    """Does this string field of a schema-less message read like something a person typed (and so may hold private
    details), rather than an id, a token, a name from the program, a URL or packed bytes? Text with a space in it is
    typed; so is one word longer than 12 characters that is none of those (an email address, say), and a phone number."""
    t = s.strip() if isinstance(s, str) else ""
    if not t:
        return False
    if re.fullmatch(r"\+[\d\s().-]{7,}", t):
        return True
    if not protowire.looks_like_text(t) or _UUID.fullmatch(t) or _URL.match(t):
        return False
    if re.search(r"\s", t):
        return True
    if len(t) <= 12:
        return False
    return not (_HEX.fullmatch(t) or _NAME_ID.fullmatch(t) or (_TOKEN.fullmatch(t) and re.search(r"\d", t) and re.search(r"[A-Za-z]", t)))


class ConnectRestore:
    """Puts the real values back into POST /claudeai-rpc/{id}/StreamTimeline, the long-lived reply stream of a
    signed-in claude.ai (application/connect+proto), as it passes. Used as the reply editor of a request that is
    passed, not sealed (page.py before_pass): the request carries no typed text, only which chat to follow.

    Every complete Connect frame is handed on the moment it is complete; nothing is ever held back but the unfinished
    end of a frame the network split, until the rest of it arrives. The stream stays open for minutes between replies,
    so holding a whole frame would hold the end of a reply (the page would sit at "Thinking"). In a frame every text
    field, however deep (_text_fields), has its placeholders and stand-ins put back with the same restore the other
    adapters use (svc.unseal), and only then is the message written again with its lengths counted again; a frame with
    nothing to restore goes on as its very bytes. Compressed frames, end-of-stream frames (JSON), frames that do not
    read as protobuf and a stream that is not Connect framing pass as they came.

    The limit: a placeholder or stand-in cut between two frames (a reply sent piece by piece) is not restored here,
    since restoring it would mean holding a frame; the page helper still shows the real value on the page."""

    def __init__(self, svc, scope, on_restore=None):
        self.svc, self.scope, self.active, self.on_restore = svc, scope, False, on_restore
        self.reader = protowire.FrameReader()

    def request_headers(self, out):
        drop = ("accept-encoding", "connect-accept-encoding")         # frames that arrive compressed could not be read
        return [(k, v) for k, v in out if k not in drop] + [("accept-encoding", "identity")]

    def start(self, status, headers):
        get = dict(headers).get
        if status != 200 or "connect+proto" not in (get("content-type") or "").lower() \
                or (get("content-encoding") or "identity").strip().lower() != "identity":
            return headers
        self.active = True
        return [(k, v) for k, v in headers if k != "content-length"]

    def feed(self, chunk):
        if not self.active:
            return chunk
        return b"".join(payload if flags is None else self._frame(flags, payload) for flags, payload in self.reader.feed(chunk))

    def close(self):
        return self.reader.rest() if self.active else b""

    def _frame(self, flags, payload):
        same = protowire.frame(flags, payload)
        if flags & (protowire.COMPRESSED | protowire.END_STREAM):
            return same
        try:
            msg = protowire.decode(payload)
            n = 0
            for f in _text_fields(msg):
                restored = self.svc.unseal(self.scope, f.value)[0]
                if restored != f.value:
                    f.set(restored)
                    n += 1
            if not msg.changed():
                return same
            out = protowire.frame(flags, msg.encode())
            if n and self.on_restore:
                try:
                    self.on_restore(n)
                except Exception:
                    pass
            return out
        except (protowire.ProtoError, UnicodeError, ValueError):
            return same


# ---------------------------------------------------------------------------- Gemini (the website)
def _utf16(text):
    return len(text.encode("utf-16-le")) // 2


class GeminiWebStream:
    """The reply of .../BardFrontendService/StreamGenerate: the line )]}' and then frames, each a line holding a
    length and a line holding a JSON array such as [["wrb.fr", null, "<a JSON document as text>"]]. Every frame
    repeats the whole reply so far, so each one is unsealed on its own and its length is counted again."""

    def __init__(self, svc, scope, on_conversation=None):
        self.svc, self.scope, self.on_conversation = svc, scope, on_conversation
        self._buf, self._started = b"", False

    def _walk(self, value):
        if isinstance(value, str):
            return self.svc.unseal(self.scope, value)[0] if value else value
        if isinstance(value, list):
            return [self._walk(v) for v in value]
        if isinstance(value, dict):
            return {k: self._walk(v) for k, v in value.items()}
        return value

    def _frame(self, text):
        try:
            rows = json.loads(text)
        except ValueError:
            return text
        changed = False
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, list) and len(row) > 2 and row[0] == "wrb.fr" and isinstance(row[2], str):
                try:
                    inner = json.loads(row[2])
                except ValueError:
                    continue
                if self.on_conversation and isinstance(inner, list) and len(inner) > 1 and isinstance(inner[1], list) and inner[1] \
                        and isinstance(inner[1][0], str) and inner[1][0].startswith("c_"):
                    self.on_conversation(inner[1][0])
                restored = self._walk(inner)
                if restored != inner:
                    row[2] = json.dumps(restored, ensure_ascii=False, separators=(",", ":"))
                    changed = True
        return json.dumps(rows, ensure_ascii=False, separators=(",", ":")) if changed else text

    def feed(self, chunk):
        self._buf += chunk
        out = []
        while True:
            if not self._started:
                if b"\n" not in self._buf:
                    break
                head, self._buf = self._buf.split(b"\n", 1)
                out.append(head + b"\n")
                self._started = True
                continue
            # a frame: optional blank lines, a line with digits, then the JSON line
            stripped = self._buf.lstrip(b"\r\n")
            lead = self._buf[:len(self._buf) - len(stripped)]
            nl = stripped.find(b"\n")
            if nl < 0:
                break
            size_line = stripped[:nl].strip()
            if not size_line.isdigit():
                out.append(self._buf)                  # not the framing this adapter knows: pass it on as it came
                self._buf = b""
                break
            rest = stripped[nl + 1:]
            end = rest.find(b"\n")
            if end < 0:
                break
            line = rest[:end]
            try:
                text = line.decode("utf-8")
                json.loads(text)
            except (UnicodeDecodeError, ValueError):
                if len(rest) > 4 * 1024 * 1024:
                    out.append(self._buf)
                    self._buf = b""
                break                                   # the JSON line is not complete yet
            new = self._frame(text)
            if new == text:
                out.append(lead + stripped[:nl + 1] + line + b"\n")
            else:
                # the count is in UTF-16 units and includes the line break before and after the JSON
                out.append(lead + str(_utf16(new) + 2).encode() + b"\n" + new.encode("utf-8") + b"\n")
            self._buf = rest[end + 1:]
        return b"".join(out)

    def close(self):
        rest, self._buf = self._buf, b""
        return rest


class GeminiWebCall(Call):
    streaming = True

    def __init__(self, adapter, scope, ob, data, env, remember):
        super().__init__(adapter, scope, ob, data)
        self.env, self.remember = env, remember

    def stream(self, content_type):
        return GeminiWebStream(self.env.svc, self.scope, self.remember)

    def unseal_body(self, raw, content_type):
        s = GeminiWebStream(self.env.svc, self.scope, self.remember)
        return s.feed(raw) + s.close()


class GeminiWeb(Adapter):
    """POST /_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate, form-encoded:
    f.req=[null,"[[\\"<the message>\\",0,null,...],[\\"en\\"],[\\"c_<conversation>\\",\\"r_...\\",\\"rc_...\\"],...]"]&at=<token>"""
    name, api, surface, profile = "gemini-web", "site", "intercept-gemini-web", "chat"

    def open(self, req, env):
        try:
            fields = parse_qsl(req.data().decode("utf-8"), keep_blank_values=True, strict_parsing=False)
        except UnicodeDecodeError:
            raise _shape("the form is not text")
        at = [i for i, (k, _) in enumerate(fields) if k == "f.req"]
        if len(at) != 1:
            raise _shape("no f.req field")
        try:
            outer = json.loads(fields[at[0]][1])
            inner = json.loads(outer[1])
            message = inner[0][0]
        except (ValueError, TypeError, IndexError, KeyError):
            raise _shape("f.req is not the known shape")
        if not isinstance(message, str):
            raise _shape("the message is not text")
        if len(inner[0]) > 3 and inner[0][3] and env.images != "allow":
            raise Refuse(NO_UPLOAD, 422)
        ids = inner[2] if len(inner) > 2 and isinstance(inner[2], list) else []
        conversation = ids[0] if ids and isinstance(ids[0], str) and ids[0] else None
        scope = site_scope("gemini")
        ob = env.outbound(scope, self, req)
        sealed = seal_text(env, scope, ob, message)
        if sealed and needs_guide(env, sealed, "gemini", conversation, not conversation):
            sealed = guided(sealed, req)
            ob.pin(GUIDE)
        inner[0][0] = sealed
        outer[1] = json.dumps(inner, ensure_ascii=False, separators=(",", ":"))
        fields[at[0]] = ("f.req", json.dumps(outer, ensure_ascii=False, separators=(",", ":")))
        data = urlencode(fields).encode("ascii")
        return GeminiWebCall(self, scope, ob, data, env, lambda cid: env.scopes.remember_site("gemini", cid, scope))


# ---------------------------------------------------------------------------- the sites
class CodexOnChatGPT(ResponsesAdapter):
    """Codex signed in with a ChatGPT account posts the public Responses format to chatgpt.com/backend-api/codex/responses."""
    name, surface = "codex-chatgpt", "intercept-responses"


SITES = {
    "chatgpt": {
        "name": "ChatGPT (website and desktop app)", "short": "ChatGPT", "hosts": ["chatgpt.com"], "site": "chatgpt", "api": "site", "default": "pass",
        # Checked against the live site with nobody signed in. A message from a signed-in page uses a different address, which
        # has not been checked: page.py stops it until the owner chooses to try it (extratunnel switch sites --signed-in chatgpt).
        "signed_in": r"^/backend-api/(f/)?conversation$",
        # Every site is off until the owner switches it on, and so is the signed-in part of this one. The signed-out
        # site is checked end to end on the real site in two browser engines (tests/e2e/chat_site_live.py); the
        # signed-in part is written from the address a signed-in page was seen to use (25 Nov 2026) and not checked.
        # 26 Nov 2026: a signed-in ChatGPT in Dia sealed two messages and restored one with the part switched on.
        "default_on": False,
        "signed_in_default_on": False,
        # hosts the page needs that carry no typed text; let through, unread, while the adapter is on. ws. is the
        # page's web socket and ab. its experiments service: a signed-in page does not work without them.
        "relay": ["*.oaistatic.com", "auth.openai.com", "*.auth.openai.com", "auth0.openai.com", "ws.chatgpt.com", "ab.chatgpt.com"],
        "seal": [("POST", r"^/unauth-mweb/conversation/updates$", ChatGPTAnon()),
                 ("POST", r"^/backend-(api|anon)/(f/)?conversation$", ChatGPTConversation()),
                 ("POST", r"^/backend-api/codex/responses$", CodexOnChatGPT()), ("POST", r"^/backend-api/codex/responses/compact$", CodexOnChatGPT())],
        "refuse": [("POST", r"^/backend-api/files", NO_UPLOAD), ("POST", r"^/backend-api/my/recent/image_gen", NO_UPLOAD),
                   ("POST", r"^/backend-api/(conversation/)?(voice|transcribe)", "ExtraTunnel does not seal voice, so it was not sent.")],
        "src": "known: the web app's POST /backend-api/conversation body and its event stream (both the whole-message form and the "
               "'delta_encoding v1' patch form) as described by many third-party clients. Codex: the public Responses format "
               "(https://developers.openai.com/api/reference/resources/responses/methods/create) at chatgpt.com/backend-api/codex/responses",
        "verify": ["Send a message that names a made-up person and an account number. The reply must read normally, with the real name in it.",
                   "Open the conversation on another device (or reload with the adapter off): your message there must show placeholders, not the name.",
                   "Check Receipts in ExtraTunnel: one receipt per message, surface intercept-chatgpt.",
                   "Try attaching a file: it must be refused with a clear message."],
    },
    "claude": {
        "name": "Claude (website and desktop app)", "short": "Claude", "hosts": ["claude.ai"], "site": "claude", "api": "site", "default": "pass",
        "checked": "Claude has not been checked against the real site yet: if it does not work, turn it off again. Its newer message "
                   "transport (claudeai-rpc PerformAction and StreamTimeline, protobuf) is supported but untested on the live site.",
        "relay": ["*.claudeusercontent.com"],
        "seal": [("POST", r"^/api/organizations/[^/]+/chat_conversations/[^/]+/(retry_)?completion$", ClaudeCompletion()),
                 ("POST", r"^/api/organizations/[^/]+/chat_conversations/[^/]+/title$", ClaudeTitle()),
                 # 26 Nov 2026: a signed-in page sends messages here instead (protobuf; seen in learn mode, not yet tested live)
                 ("POST", r"^/claudeai-rpc/[^/]+/PerformAction$", ClaudeRpcAction())],
        # replies that are passed, not sealed, but edited on the way back (page.py before_pass): (method, path, editor(svc, scope))
        "restore": [("POST", r"^/claudeai-rpc/[^/]+/StreamTimeline$", ConnectRestore)],
        "refuse": [("POST", r"^/api/([^/]+/)?upload", NO_UPLOAD), ("POST", r"^/api/organizations/[^/]+/(upload|convert_document)", NO_UPLOAD),
                   ("POST", r"^/api/organizations/[^/]+/files", NO_UPLOAD)],
        "src": "known: POST /api/organizations/{org}/chat_conversations/{id}/completion with a `prompt` field and a reply stream in the public "
               "Messages event format (https://platform.claude.com/docs/en/api/messages), as described by third-party clients. "
               "seen (learn mode, 26 Nov 2026): POST /claudeai-rpc/{id}/PerformAction (application/proto) carrying the message and "
               "POST /claudeai-rpc/{id}/StreamTimeline (application/connect+proto) streaming the reply; read without a schema",
        "verify": ["Send a message that names a made-up person and an account number. The reply must read normally, with the real name in it.",
                   "Reload the conversation with the adapter off: your message must show placeholders.",
                   "The conversation's title in the side bar must not contain the made-up name when viewed with the adapter off.",
                   "Try attaching a file: it must be refused."],
    },
    "gemini": {
        "name": "Gemini (website)", "short": "Gemini", "hosts": ["gemini.google.com"], "site": "gemini", "api": "site", "default": "pass",
        "checked": "Gemini has not been checked against the real site yet: if it does not work, turn it off again.",
        "relay": [],
        "seal": [("POST", r"/assistant\.lamda\.BardFrontendService/StreamGenerate$", GeminiWeb())],
        "refuse": [("POST", r"^/upload", NO_UPLOAD), ("POST", r"/_/BardChatUi/upload", NO_UPLOAD)],
        "src": "known: the web app's StreamGenerate call (form field f.req holding nested JSON, length-prefixed reply frames) as described by "
               "third-party clients. Uploads go to content-push.googleapis.com, which is not catalogued; see INTERCEPT.md",
        "verify": ["Send a message that names a made-up person and an account number. The reply must read normally, with the real name in it.",
                   "Open gemini.google.com/app on another device: your message there must show placeholders.",
                   "If the reply never appears, the length counting in the reply frames is wrong for this version of the site: switch the adapter off "
                   "and run learn mode."],
    },
}


def site_patterns():
    return [h for s in SITES.values() for h in s["hosts"]]
