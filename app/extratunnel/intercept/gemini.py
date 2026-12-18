# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Google's native Gemini API (generativelanguage.googleapis.com, and the same JSON on Vertex AI).

Written against Google's published reference, read 24 Nov 2026:
    https://ai.google.dev/api/generate-content      generateContent, streamGenerateContent, the response
    https://ai.google.dev/api/caching#Content        Content and Part (text, inlineData, fileData, functionCall,
                                                     functionResponse, executableCode, codeExecutionResult)
    https://ai.google.dev/api/tokens                 countTokens

A request is {"contents": [{"role": "user"|"model", "parts": [...]}], "systemInstruction": {"parts": [...]},
"tools": [...], "generationConfig": {...}}. Field names are accepted in camelCase and snake_case (protobuf
JSON), so both are handled. The language guide goes into systemInstruction, after the app's own.

Streamed replies come in two forms, and both are unsealed as they arrive:
    ?alt=sse   server-sent events, each "data:" line one GenerateContentResponse
    (default)  one JSON array of GenerateContentResponse objects, sent piece by piece
"""
from __future__ import annotations

import codecs
import json

from ..gateway import FILE_NOTE, FULL_GUIDE, IMAGE_NOTE, SSEReader

_ROLE = {"model": "assistant", "function": "tool", "tool": "tool", "user": "user"}
_PAIRS = (("inlineData", "inline_data"), ("fileData", "file_data"), ("functionCall", "function_call"),
          ("functionResponse", "function_response"), ("executableCode", "executable_code"),
          ("codeExecutionResult", "code_execution_result"))


class Unsealable(ValueError):
    """The body is not the documented shape, so it cannot be sealed and must not be sent."""


def _key(d, *names):
    for name in names:
        if name in d:
            return name
    return None


def _seal_part(part, role, ob, images):
    if not isinstance(part, dict):
        raise Unsealable("a part that is not an object")
    out = dict(part)
    if isinstance(part.get("text"), str):
        out["text"] = ob.text(part["text"], role)
    key = _key(part, "inlineData", "inline_data")
    if key:
        blob = part[key] if isinstance(part[key], dict) else {}
        mime = str(blob.get("mimeType") or blob.get("mime_type") or "")
        if mime.startswith("image/") and images == "allow":
            ob.drop("image_sent")
        else:
            ob.drop("image" if mime.startswith("image/") else "file")
            return {"text": IMAGE_NOTE if mime.startswith("image/") else FILE_NOTE}
    key = _key(part, "fileData", "file_data")
    if key:                                     # a pointer to a file uploaded or hosted elsewhere
        ob.drop("file_ref")
        return {"text": FILE_NOTE}
    key = _key(part, "functionCall", "function_call")
    if key and isinstance(part[key], dict):
        call = dict(part[key])
        if "args" in call:
            call["args"] = ob.leaves(call["args"], "tool")
        out[key] = call
    key = _key(part, "functionResponse", "function_response")
    if key and isinstance(part[key], dict):
        reply = dict(part[key])
        if "response" in reply:
            reply["response"] = ob.leaves(reply["response"], "tool")
        if isinstance(reply.get("parts"), list):
            reply["parts"] = [_seal_part(p, "tool", ob, images) for p in reply["parts"]]
        out[key] = reply
    key = _key(part, "executableCode", "executable_code")
    if key and isinstance(part[key], dict) and isinstance(part[key].get("code"), str):
        out[key] = {**part[key], "code": ob.text(part[key]["code"], "assistant")}
    key = _key(part, "codeExecutionResult", "code_execution_result")
    if key and isinstance(part[key], dict) and isinstance(part[key].get("output"), str):
        out[key] = {**part[key], "output": ob.text(part[key]["output"], "tool")}
    return out


def _parts(content):
    parts = content.get("parts")
    if isinstance(parts, dict):
        return [parts]
    if parts is None:
        return []
    if not isinstance(parts, list):
        raise Unsealable("parts is not a list")
    return parts


def _seal_contents(contents, ob, images):
    if isinstance(contents, dict):
        contents = [contents]
    if not isinstance(contents, list):
        raise Unsealable("contents is missing or is not a list")
    out = []
    for content in contents:
        if not isinstance(content, dict):
            raise Unsealable("a content entry that is not an object")
        role = _ROLE.get(content.get("role"), "user")
        out.append({**content, "parts": [_seal_part(p, role, ob, images) for p in _parts(content)]})
    return out


def seal(body, ob, images="allow", guide=FULL_GUIDE, add_guide=True):
    """Seal a GenerateContentRequest. Raises Unsealable when the body is not that.
    The guide is added only when something in the request was swapped."""
    if not isinstance(body, dict):
        raise Unsealable("the body is not a JSON object")
    out = dict(body)
    out["contents"] = _seal_contents(body.get("contents"), ob, images)
    key = _key(body, "systemInstruction", "system_instruction") or "systemInstruction"
    system = body.get(key)
    parts = []
    if isinstance(system, str):
        parts.append({"text": ob.text(system, "system")})
    elif isinstance(system, dict):
        parts += [_seal_part(p, "system", ob, images) for p in _parts(system)]
    elif system is not None:
        raise Unsealable("systemInstruction is not an object")
    if add_guide and ob.counts:
        parts.append({"text": guide})
        ob.pin(guide)
        ob.guided = True
    if parts:
        out[key] = {**(system if isinstance(system, dict) else {}), "parts": parts}
    for name in ("tools", "toolConfig", "tool_config"):
        if body.get(name):
            ob.pin(body[name])
    config = body.get("generationConfig") or body.get("generation_config")
    if isinstance(config, dict):
        for name in ("responseSchema", "response_schema", "responseJsonSchema", "response_json_schema"):
            if config.get(name):
                ob.pin(config[name])
    return out


def seal_count(body, ob, images="allow", guide=FULL_GUIDE):
    """countTokens takes either {"contents": [...]} or {"generateContentRequest": {...}}."""
    if not isinstance(body, dict):
        raise Unsealable("the body is not a JSON object")
    key = _key(body, "generateContentRequest", "generate_content_request")
    if key:
        return {**body, key: seal(body[key], ob, images, guide)}
    return {**body, "contents": _seal_contents(body.get("contents"), ob, images)}


def first_user_text(body):
    """The first user turn, for naming the conversation's Codebook the way gateway.conversation_scope does."""
    if isinstance(body.get("generateContentRequest"), dict):
        body = body["generateContentRequest"]
    contents = body.get("contents")
    contents = [contents] if isinstance(contents, dict) else contents if isinstance(contents, list) else []
    for content in contents:
        if isinstance(content, dict) and content.get("role", "user") == "user":
            parts = content.get("parts")
            parts = [parts] if isinstance(parts, dict) else parts if isinstance(parts, list) else []
            return [{"role": "user", "content": "".join(p.get("text", "") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str))}]
    return []


# ---------------------------------------------------------------------------- replies
def _unseal_part(svc, scope, part):
    if not isinstance(part, dict):
        return part
    out = dict(part)
    if isinstance(part.get("text"), str):
        out["text"] = svc.unseal(scope, part["text"])[0]
    key = _key(part, "functionCall", "function_call")
    if key and isinstance(part[key], dict) and "args" in part[key]:
        out[key] = {**part[key], "args": svc.unseal_json(scope, part[key]["args"])[0]}
    key = _key(part, "executableCode", "executable_code")
    if key and isinstance(part[key], dict) and isinstance(part[key].get("code"), str):
        out[key] = {**part[key], "code": svc.unseal(scope, part[key]["code"])[0]}
    return out


def unseal(svc, scope, data):
    if not isinstance(data, dict) or not isinstance(data.get("candidates"), list):
        return data
    candidates = []
    for cand in data["candidates"]:
        content = cand.get("content") if isinstance(cand, dict) else None
        if isinstance(content, dict) and isinstance(content.get("parts"), list):
            cand = {**cand, "content": {**content, "parts": [_unseal_part(svc, scope, p) for p in content["parts"]]}}
        candidates.append(cand)
    return {**data, "candidates": candidates}


class GeminiStream:
    """Unseal a streamed reply. `sse` picks the form; feed() takes raw bytes and returns raw bytes."""

    def __init__(self, svc, scope, sse=True):
        self.svc, self.scope, self.sse = svc, scope, sse
        self.reader = SSEReader()
        self.text = {}          # (candidate index, is a thought) -> StreamUnsealer
        self.open = {}          # candidate index -> which kind of text is open
        # the JSON-array form
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._buf, self._pos, self._depth, self._in_string, self._escape = "", 0, 0, False, False
        self._start, self._sent, self._plain, self._done = None, 0, None, False

    # --- one GenerateContentResponse ---------------------------------------------
    def _flush(self, idx, kind):
        unsealer = self.text.pop((idx, kind), None)
        rest = unsealer.close() if unsealer else ""
        return [{"text": rest, **({"thought": True} if kind else {})}] if rest else []

    def _chunk(self, obj):
        if not isinstance(obj, dict) or not isinstance(obj.get("candidates"), list):
            return obj
        candidates = []
        for cand in obj["candidates"]:
            if not isinstance(cand, dict):
                candidates.append(cand)
                continue
            idx = cand.get("index", 0)
            content = cand.get("content") if isinstance(cand.get("content"), dict) else None
            parts = []
            for part in (content or {}).get("parts") or []:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    kind = bool(part.get("thought"))
                    if self.open.get(idx, kind) != kind:
                        parts += self._flush(idx, self.open[idx])
                    self.open[idx] = kind
                    unsealer = self.text.get((idx, kind))
                    if unsealer is None:
                        unsealer = self.text[(idx, kind)] = self.svc.stream_unsealer(self.scope)
                    text = unsealer.feed(part["text"])
                    if text or len(part) > 1 + ("thought" in part):
                        parts.append({**part, "text": text})
                else:
                    if idx in self.open:
                        parts += self._flush(idx, self.open.pop(idx))
                    parts.append(_unseal_part(self.svc, self.scope, part))
            if cand.get("finishReason") or cand.get("finish_reason"):
                for kind in (True, False):
                    parts += self._flush(idx, kind)
                self.open.pop(idx, None)
            if content is not None:
                cand = {**cand, "content": {**content, "parts": parts or [{"text": ""}]}}
            elif parts:
                cand = {**cand, "content": {"role": "model", "parts": parts}}
            candidates.append(cand)
        return {**obj, "candidates": candidates}

    def _leftover(self):
        """What the unsealers still hold if the stream ended without a finishReason."""
        out = []
        for idx, kind in sorted(self.text):
            parts = self._flush(idx, kind)
            if parts:
                out.append({"candidates": [{"content": {"role": "model", "parts": parts}, "index": idx}]})
        return out

    @staticmethod
    def _dump(obj):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))

    # --- the two wire forms --------------------------------------------------------
    def feed(self, chunk):
        return self._feed_sse(chunk) if self.sse else self._feed_array(chunk)

    def close(self):
        if self.sse:
            return b"".join(("data: " + self._dump(o) + "\r\n\r\n").encode() for o in self._leftover())
        if self._plain:
            raw = self._buf
            try:
                return self._dump(unseal(self.svc, self.scope, json.loads(raw))).encode()
            except ValueError:
                return raw.encode()
        if self._done:
            return b""
        out = "".join(self._element(self._dump(o)) for o in self._leftover())
        return (out + ("]" if self._sent or out else "")).encode()

    def _feed_sse(self, chunk):
        out = []
        for event, data in self.reader.feed(chunk):
            head = ("event: %s\r\n" % event) if event else ""
            try:
                payload = json.loads(data)
            except ValueError:
                out.append(head + "data: " + data + "\r\n\r\n")
                continue
            out.append(head + "data: " + self._dump(self._chunk(payload)) + "\r\n\r\n")
        return "".join(out).encode()

    def _element(self, text):
        self._sent += 1
        return ("[" if self._sent == 1 else ",\r\n") + text

    def _feed_array(self, chunk):
        self._buf += self._decoder.decode(chunk)
        if self._plain:
            return b""
        if self._plain is None:
            head = self._buf.lstrip()
            if not head:
                return b""
            self._plain = not head.startswith("[")
            if self._plain:
                return b""
        out = []
        while self._pos < len(self._buf):
            ch = self._buf[self._pos]
            if self._in_string:
                if self._escape:
                    self._escape = False
                elif ch == "\\":
                    self._escape = True
                elif ch == '"':
                    self._in_string = False
            elif ch == '"':
                self._in_string = True
            elif ch in "[{":
                self._depth += 1
                if self._depth == 2 and self._start is None:
                    self._start = self._pos
            elif ch in "]}":
                self._depth -= 1
                if self._depth == 1 and self._start is not None:
                    raw = self._buf[self._start:self._pos + 1]
                    try:
                        raw = self._dump(self._chunk(json.loads(raw)))
                    except ValueError:
                        pass
                    out.append(self._element(raw))
                    self._buf, self._pos, self._start = self._buf[self._pos + 1:], -1, None
                elif self._depth == 0:
                    out += [self._element(self._dump(o)) for o in self._leftover()]
                    out.append("]" if self._sent else "[]")
                    self._done = True
                    self._buf, self._pos = "", -1
            self._pos += 1
        return "".join(out).encode()
