# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The API gateway's wire formats.

Apps and agents speak the Anthropic Messages API or the OpenAI Chat
Completions API to the gateway exactly as they would to the provider. This
module rewrites a request so that only sealed text leaves, and rewrites the
reply (plain or streamed) so the app receives real values again, including
inside tool-call arguments.
"""
from __future__ import annotations

import hashlib
import json

from .engine.guide import AGENT_GUIDE, GUIDE
from .tunnel import Outbound, TunnelService

IMAGE_NOTE = "[An image was attached here. ExtraTunnel does not send images to the AI provider.]"
FILE_NOTE = "[A file was attached here. ExtraTunnel does not send binary files to the AI provider.]"
FULL_GUIDE = GUIDE + "\n\n" + AGENT_GUIDE


def conversation_scope(owner, messages, explicit=None):
    """A stable name for one conversation's Codebook, so handles stay the same across its requests."""
    if explicit:
        return "g:%s:%s" % (owner, hashlib.sha256(explicit.encode()).hexdigest()[:20])
    first = ""
    for m in messages or []:
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                first = c
            elif isinstance(c, list):
                first = "".join(b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") in ("text", "input_text"))
            break
    return "g:%s:%s" % (owner, hashlib.sha256(first[:4000].encode("utf-8", "surrogatepass")).hexdigest()[:20])


def _sse(event, data):
    head = ("event: %s\n" % event) if event else ""
    return (head + "data: " + json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n\n").encode()


class SSEReader:
    """Split a byte stream into server-sent events: (event name or None, data string)."""

    def __init__(self):
        self._buf = b""

    def feed(self, chunk):
        self._buf += chunk
        tail = b""
        if self._buf.endswith(b"\r"):          # a line ending cut in half: wait for the other half
            self._buf, tail = self._buf[:-1], b"\r"
        self._buf = self._buf.replace(b"\r\n", b"\n") + tail
        while b"\n\n" in self._buf:
            raw, self._buf = self._buf.split(b"\n\n", 1)
            event, data = None, []
            for line in raw.decode("utf-8", "replace").split("\n"):
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data.append(line[5:].lstrip(" "))
            if event is not None or data:
                yield event, "\n".join(data)


# =========================================================================== Anthropic Messages
def _seal_anthropic_block(block, role, ob: Outbound, images):
    if not isinstance(block, dict):
        return block
    kind = block.get("type")
    if kind == "text":
        return {**block, "text": ob.text(block.get("text", ""), role)}
    if kind == "tool_use":
        return {**block, "input": ob.leaves(block.get("input", {}), "tool")}
    if kind == "tool_result":
        content = block.get("content")
        if isinstance(content, str):
            return {**block, "content": ob.text(content, "tool")}
        if isinstance(content, list):
            return {**block, "content": [_seal_anthropic_block(b, "tool", ob, images) for b in content]}
        return block
    if kind == "search_result":
        out = dict(block)
        if isinstance(block.get("content"), list):
            out["content"] = [_seal_anthropic_block(b, "tool", ob, images) for b in block["content"]]
        for key in ("title", "source"):
            if isinstance(block.get(key), str):
                out[key] = ob.text(block[key], "tool")
        return out
    if kind == "image":
        if images == "allow":
            ob.drop("image_sent")
            return block
        ob.drop("image")
        return {"type": "text", "text": IMAGE_NOTE}
    if kind == "document":
        source = block.get("source") or {}
        if source.get("type") == "text":
            return {**block, "source": {**source, "data": ob.text(source.get("data", ""), role)},
                    **({"title": ob.text(block["title"], role)} if block.get("title") else {}),
                    **({"context": ob.text(block["context"], role)} if block.get("context") else {})}
        ob.drop("document")
        return {"type": "text", "text": FILE_NOTE}
    # thinking, redacted_thinking and server-side tool blocks were written by the provider itself:
    # they hold nothing it has not already seen, and thinking blocks are signed, so they pass untouched.
    return block


BILLING_HEADER = "x-anthropic-billing-header"
GUIDE_NOTE = ("[A note from the privacy tunnel on the user's own computer, not typed by the user. It applies to this whole "
              "conversation.]\n\n")


def app_owns_system(body) -> bool:
    """True for requests whose `system` is laid out by the app for the provider to check, not just prose:
    a stored conversation (`thread`), a block cached for every user of the app (scope "global"), or the
    app's billing header as the first block. Claude Code sends all three."""
    system = body.get("system")
    if isinstance(body.get("thread"), dict):
        return True
    if not isinstance(system, list):
        return False
    for i, b in enumerate(system):
        if not isinstance(b, dict):
            continue
        if isinstance(b.get("cache_control"), dict) and b["cache_control"].get("scope") == "global":
            return True
        if i == 0 and isinstance(b.get("text"), str) and b["text"].lstrip().startswith(BILLING_HEADER):
            return True
    return False


def _fixed_prefix(system) -> int:
    """How many leading system blocks must leave exactly as the app wrote them: everything up to and including
    the last block cached for all users (it is the same text for everyone, so it holds nothing private, and the
    provider refuses the request if anything before it changes), and the billing header."""
    keep = 0
    for i, b in enumerate(system):
        if not isinstance(b, dict):
            continue
        if isinstance(b.get("cache_control"), dict) and b["cache_control"].get("scope") == "global":
            keep = i + 1
        elif i == 0 and isinstance(b.get("text"), str) and b["text"].lstrip().startswith(BILLING_HEADER):
            keep = max(keep, 1)
    return keep


def _guide_into_messages(messages, guide, start=0):
    """Put the guide in the first user message at or after `start` (the message where the first stand-in is), or
    failing that the last one before it. Everything in front of that message leaves exactly as the app wrote it,
    and the guide sits in the same place on every later turn, so what the provider remembered of the
    conversation so far still matches. Tool results must stay first in their message, so there it goes last."""
    order = list(range(start, len(messages))) + list(range(min(start, len(messages)) - 1, -1, -1))
    for i in order:
        m = messages[i]
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        content, note = m.get("content"), GUIDE_NOTE + guide
        if isinstance(content, str):
            messages[i] = {**m, "content": note + "\n\n" + content}
        elif isinstance(content, list):
            block = {"type": "text", "text": note}
            has_results = any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content)
            messages[i] = {**m, "content": content + [block] if has_results else [block] + content}
        else:
            continue
        return True
    return False


def seal_anthropic(body, ob: Outbound, images="allow", guide=FULL_GUIDE, system_mode="seal", guide_in="system", frozen=None):
    """`system_mode`: "seal" seals every system text block (an ordinary app's own prompt).
       "app" leaves the leading blocks the app's provider checks exactly as sent and seals the rest; `frozen(original)`
       may return the sealed text used for this conversation before, which is then sent again unchanged, because a
       stored conversation is refused when its system text differs from one turn to the next.
       "raw" leaves the whole system as sent (a stored conversation that began before the tunnel was switched on).
       `guide_in`: "system" appends the guide as a last system block, "message" puts it in the user message where
       the first stand-in appears, None leaves it out (the conversation already has it).
       The guide is only ever added to a request in which something was swapped: a request that holds no stand-in
       and no handle leaves with nothing added to it. `ob.guided` says whether it was added."""
    out = dict(body)
    system, blocks = body.get("system"), []
    if isinstance(system, str) and system:
        if system_mode == "raw":
            ob.pin(system)
            blocks = system
        else:
            blocks = ob.text(system, "system")          # stays one string unless the guide is added after it
    elif isinstance(system, list):
        fixed = len(system) if system_mode == "raw" else _fixed_prefix(system) if system_mode == "app" else 0
        for i, b in enumerate(system):
            if not (isinstance(b, dict) and b.get("type") == "text"):
                blocks.append(b)
            elif i < fixed:
                ob.pin(b.get("text", ""))
                blocks.append(b)
            else:
                original = b.get("text", "")
                sealed = ob.text(original, "system")
                before = frozen(original, sealed) if frozen else None
                if before is not None and before != sealed:
                    ob.pin(before)
                    sealed = before
                blocks.append({**b, "text": sealed})
    messages, first = [], (0 if ob.items else None)      # `first`: the message in which the first stand-in appears
    for m in body.get("messages", []):
        role = "assistant" if m.get("role") == "assistant" else "user"
        content = m.get("content")
        before = len(ob.items)
        if isinstance(content, str):
            messages.append({**m, "content": ob.text(content, role)})
        elif isinstance(content, list):
            messages.append({**m, "content": [_seal_anthropic_block(b, role, ob, images) for b in content]})
        else:
            messages.append(m)
        if first is None and len(ob.items) > before:
            first = len(messages) - 1
    swapped = bool(ob.counts)
    if guide_in == "system" and swapped:
        if isinstance(blocks, str):
            blocks = [{"type": "text", "text": blocks}]
        blocks.append({"type": "text", "text": guide})
        ob.pin(guide)
        ob.guided = True
    if "system" in body or blocks:
        out["system"] = blocks if (blocks or not isinstance(system, str)) else system
    if guide_in == "message" and swapped and _guide_into_messages(messages, guide, first or 0):
        ob.pin(GUIDE_NOTE + guide)
        ob.pin(GUIDE_NOTE)
        ob.guided = True
    out["messages"] = messages
    if body.get("tools"):
        ob.pin(body["tools"])
    return out


def unseal_anthropic(svc: TunnelService, scope, data):
    if not isinstance(data, dict) or not isinstance(data.get("content"), list):
        return data
    content = []
    for block in data["content"]:
        if isinstance(block, dict) and block.get("type") == "text":
            content.append({**block, "text": svc.unseal(scope, block.get("text", ""))[0]})
        elif isinstance(block, dict) and block.get("type") == "tool_use":
            content.append({**block, "input": svc.unseal_json(scope, block.get("input", {}))[0]})
        else:
            content.append(block)
    return {**data, "content": content}


class AnthropicStream:
    """Unseal a streamed Messages reply event by event."""

    def __init__(self, svc: TunnelService, scope, on_id=None, plain=False):
        """`plain`: the request this answers held no stand-in and no handle, so there is nothing to put back.
        Every byte is then handed on the moment it arrives, tool-call arguments included."""
        self.svc, self.scope, self.on_id, self.plain = svc, scope, on_id, plain
        self.reader = SSEReader()
        self.blocks = {}

    def _watch(self, chunk):
        """Plain replies are not rewritten, but the reply's id is still noted for a stored conversation."""
        if self.on_id is None:
            return
        for _event, data in self.reader.feed(chunk):
            if '"message_start"' in data:
                try:
                    payload = json.loads(data)
                except ValueError:
                    continue
                if isinstance(payload.get("message"), dict):
                    self.on_id(payload["message"].get("id"))
                self.on_id = None
                return

    def feed(self, chunk):
        if self.plain:
            self._watch(chunk)
            return chunk
        out = []
        for event, data in self.reader.feed(chunk):
            try:
                payload = json.loads(data)
            except ValueError:
                out.append(((("event: %s\n" % event) if event else "") + "data: " + data + "\n\n").encode())
                continue
            out += self._event(event, payload)
        return b"".join(out)

    def _event(self, event, p):
        kind, idx = p.get("type"), p.get("index")
        if kind == "message_start" and self.on_id and isinstance(p.get("message"), dict):
            self.on_id(p["message"].get("id"))
        if kind == "content_block_start":
            block = p.get("content_block", {})
            state = {"type": block.get("type"), "json": []}
            if state["type"] == "text":
                state["unsealer"] = self.svc.stream_unsealer(self.scope)
            self.blocks[idx] = state
            return [_sse(event, p)]
        state = self.blocks.get(idx)
        if kind == "content_block_delta" and state:
            delta = p.get("delta", {})
            if delta.get("type") == "text_delta" and "unsealer" in state:
                text = state["unsealer"].feed(delta.get("text", ""))
                return [_sse(event, {**p, "delta": {**delta, "text": text}})] if text else []
            if delta.get("type") == "input_json_delta" and state["type"] == "tool_use":
                state["json"].append(delta.get("partial_json", ""))
                return []
            return [_sse(event, p)]
        if kind == "content_block_stop" and state:
            out = []
            if "unsealer" in state:
                rest = state["unsealer"].close()
                if rest:
                    out.append(_sse("content_block_delta", {"type": "content_block_delta", "index": idx,
                                                            "delta": {"type": "text_delta", "text": rest}}))
            elif state["type"] == "tool_use":
                raw = "".join(state["json"])
                try:
                    args = json.dumps(self.svc.unseal_json(self.scope, json.loads(raw or "{}"))[0], ensure_ascii=False)
                except ValueError:
                    args = self.svc.unseal(self.scope, raw)[0]
                out.append(_sse("content_block_delta", {"type": "content_block_delta", "index": idx,
                                                        "delta": {"type": "input_json_delta", "partial_json": args}}))
            self.blocks.pop(idx, None)
            return out + [_sse(event, p)]
        return [_sse(event, p)]


# =========================================================================== OpenAI Chat Completions
_OPENAI_ROLE = {"system": "system", "developer": "system", "user": "user", "assistant": "assistant",
                "tool": "tool", "function": "tool"}


def seal_openai(body, ob: Outbound, images="allow", guide=FULL_GUIDE):
    out = dict(body)
    messages, lead = [], 0
    for m in body.get("messages", []):
        role = _OPENAI_ROLE.get(m.get("role"), "user")
        nm = dict(m)
        content = m.get("content")
        if isinstance(content, str):
            nm["content"] = ob.text(content, role)
        elif isinstance(content, list):
            parts = []
            for part in content:
                kind = part.get("type") if isinstance(part, dict) else None
                if kind in ("text", "input_text", "output_text"):
                    parts.append({**part, "text": ob.text(part.get("text", ""), role)})
                elif kind in ("image_url", "input_image"):
                    if images == "allow":
                        ob.drop("image_sent")
                        parts.append(part)
                    else:
                        ob.drop("image")
                        parts.append({"type": "text", "text": IMAGE_NOTE})
                elif kind in ("file", "input_audio", "input_file"):
                    ob.drop(kind)
                    parts.append({"type": "text", "text": FILE_NOTE})
                else:
                    parts.append(part)
            nm["content"] = parts
        if isinstance(m.get("function_call"), dict):          # the older single-function form
            fn = dict(m["function_call"])
            if isinstance(fn.get("arguments"), str) and fn["arguments"]:
                try:
                    fn["arguments"] = json.dumps(ob.leaves(json.loads(fn["arguments"]), "tool"), ensure_ascii=False)
                except ValueError:
                    fn["arguments"] = ob.text(fn["arguments"], "tool")
            nm["function_call"] = fn
        if m.get("tool_calls"):
            calls = []
            for call in m["tool_calls"]:
                fn = dict(call.get("function") or {})
                args = fn.get("arguments")
                if isinstance(args, str) and args:
                    try:
                        fn["arguments"] = json.dumps(ob.leaves(json.loads(args), "tool"), ensure_ascii=False)
                    except ValueError:
                        fn["arguments"] = ob.text(args, "tool")
                calls.append({**call, "function": fn})
            nm["tool_calls"] = calls
        messages.append(nm)
        if role == "system" and lead == len(messages) - 1:
            lead = len(messages)
    out["messages"] = messages
    prediction = body.get("prediction")
    if isinstance(prediction, dict):                           # predicted output: text the caller already has
        content = prediction.get("content")
        if isinstance(content, str):
            out["prediction"] = {**prediction, "content": ob.text(content, "user")}
        elif isinstance(content, list):
            out["prediction"] = {**prediction, "content": [
                {**p, "text": ob.text(p.get("text", ""), "user")} if isinstance(p, dict) and "text" in p else p for p in content]}
    if ob.counts:                       # the guide goes only into a request in which something was swapped
        messages.insert(lead, {"role": "system", "content": guide})
        ob.pin(guide)
        ob.guided = True
    for key in ("tools", "functions", "response_format"):
        if body.get(key):
            ob.pin(body[key])
    return out


def _unseal_args(svc, scope, args):
    if not isinstance(args, str) or not args:
        return args
    try:
        return json.dumps(svc.unseal_json(scope, json.loads(args))[0], ensure_ascii=False)
    except ValueError:
        return svc.unseal(scope, args)[0]


def unseal_openai(svc: TunnelService, scope, data):
    if not isinstance(data, dict) or not isinstance(data.get("choices"), list):
        return data
    choices = []
    for choice in data["choices"]:
        msg = dict(choice.get("message") or {})
        if isinstance(msg.get("content"), str):
            msg["content"] = svc.unseal(scope, msg["content"])[0]
        if isinstance(msg.get("function_call"), dict):
            msg["function_call"] = {**msg["function_call"],
                                    "arguments": _unseal_args(svc, scope, msg["function_call"].get("arguments"))}
        if msg.get("tool_calls"):
            msg["tool_calls"] = [{**c, "function": {**(c.get("function") or {}),
                                                    "arguments": _unseal_args(svc, scope, (c.get("function") or {}).get("arguments"))}}
                                 for c in msg["tool_calls"]]
        choices.append({**choice, "message": msg})
    return {**data, "choices": choices}


class OpenAIStream:
    """Unseal a streamed Chat Completions reply chunk by chunk."""

    def __init__(self, svc: TunnelService, scope, plain=False):
        self.svc, self.scope, self.plain = svc, scope, plain     # `plain`: nothing was swapped, so nothing is rewritten
        self.reader = SSEReader()
        self.text = {}      # choice index -> StreamUnsealer
        self.calls = {}     # (choice index, call index) -> [argument pieces]

    def feed(self, chunk):
        if self.plain:
            return chunk
        out = []
        for _, data in self.reader.feed(chunk):
            if data.strip() == "[DONE]":
                out.append(b"data: [DONE]\n\n")
                continue
            try:
                payload = json.loads(data)
            except ValueError:
                out.append(("data: " + data + "\n\n").encode())
                continue
            out += self._chunk(payload)
        return b"".join(out)

    def _chunk(self, p):
        out, choices = [], []
        for choice in p.get("choices", []):
            ci = choice.get("index", 0)
            delta = dict(choice.get("delta") or {})
            if isinstance(delta.get("content"), str):
                unsealer = self.text.setdefault(ci, self.svc.stream_unsealer(self.scope))
                delta["content"] = unsealer.feed(delta["content"])
            if delta.get("tool_calls"):
                calls = []
                for call in delta["tool_calls"]:
                    fn = dict(call.get("function") or {})
                    key = (ci, call.get("index", 0))
                    if fn.get("arguments"):
                        self.calls.setdefault(key, []).append(fn["arguments"])
                        fn["arguments"] = ""
                    else:
                        self.calls.setdefault(key, [])
                    calls.append({**call, "function": fn})
                delta["tool_calls"] = calls
            if choice.get("finish_reason") is not None:
                flush = {}
                if ci in self.text:
                    rest = self.text.pop(ci).close()
                    if rest:
                        flush["content"] = rest
                pending = [(k[1], "".join(v)) for k, v in sorted(self.calls.items()) if k[0] == ci]
                if pending:
                    flush["tool_calls"] = [{"index": i, "function": {"arguments": _unseal_args(self.svc, self.scope, raw or "{}")}}
                                           for i, raw in pending]
                    for k in [k for k in self.calls if k[0] == ci]:
                        del self.calls[k]
                if flush:
                    out.append(_sse(None, {**p, "choices": [{"index": ci, "delta": flush, "finish_reason": None}]}))
            choices.append({**choice, "delta": delta})
        out.append(_sse(None, {**p, "choices": choices}))
        return out


# =========================================================================== local fallbacks (no API key yet)
def flatten_for_cli(sealed_body, api):
    """Turn a sealed request into (system, messages) for the single-turn CLI provider. Text only."""
    system_parts, messages = [], []

    def text_of(content):
        if isinstance(content, str):
            return content
        parts = []
        for b in content or []:
            if not isinstance(b, dict):
                continue
            if b.get("type") in ("text", "input_text", "output_text"):
                parts.append(b.get("text", ""))
            elif b.get("type") == "tool_result":
                parts.append("[tool result]\n" + text_of(b.get("content")))
            elif b.get("type") == "tool_use":
                parts.append("[tool call %s %s]" % (b.get("name"), json.dumps(b.get("input"))))
        return "\n".join(p for p in parts if p)

    if api == "anthropic":
        system = sealed_body.get("system")
        system_parts.append(text_of(system) if not isinstance(system, str) else system)
    for m in sealed_body.get("messages", []):
        role = m.get("role")
        if role in ("system", "developer"):
            system_parts.append(text_of(m.get("content")))
        elif role == "tool":
            messages.append({"role": "user", "content": "[tool result]\n" + text_of(m.get("content"))})
        else:
            messages.append({"role": "assistant" if role == "assistant" else "user", "content": text_of(m.get("content"))})
    return "\n\n".join(p for p in system_parts if p), messages or [{"role": "user", "content": ""}]


# =========================================================================== OpenAI Responses
def responses_messages(body):
    """The user turns of a Responses request, in the shape conversation_scope() expects."""
    data = body.get("input")
    if isinstance(data, str):
        return [{"role": "user", "content": data}]
    return [i for i in data or [] if isinstance(i, dict) and i.get("role")]


def continues_stored(body) -> bool:
    """Does this request carry on a conversation the provider keeps (so earlier turns are not in it)?"""
    thread = body.get("thread") if isinstance(body, dict) else None
    return bool(body.get("previous_response_id") or body.get("conversation")
                or (isinstance(thread, dict) and thread.get("previous_message_id")))


def _seal_response_item(item, ob: Outbound, images):
    if not isinstance(item, dict):
        return item
    kind = item.get("type")
    if kind == "function_call":
        args = item.get("arguments")
        if isinstance(args, str) and args:
            try:
                args = json.dumps(ob.leaves(json.loads(args), "tool"), ensure_ascii=False)
            except ValueError:
                args = ob.text(args, "tool")
        return {**item, "arguments": args}
    if kind in ("function_call_output", "custom_tool_call_output", "local_shell_call_output", "computer_call_output"):
        output = item.get("output")
        if isinstance(output, str):
            return {**item, "output": ob.text(output, "tool")}
        if isinstance(output, list):
            return {**item, "output": [_seal_response_part(p, "tool", ob, images) for p in output]}
        if isinstance(output, dict):
            ob.drop(kind)
            return {**item, "output": FILE_NOTE}
        return item
    if kind == "custom_tool_call" and isinstance(item.get("input"), str):
        return {**item, "input": ob.text(item["input"], "tool")}
    if "role" in item:
        role = _OPENAI_ROLE.get(item.get("role"), "user")
        content = item.get("content")
        if isinstance(content, str):
            return {**item, "content": ob.text(content, role)}
        if isinstance(content, list):
            return {**item, "content": [_seal_response_part(p, role, ob, images) for p in content]}
    return item      # reasoning items and server-side tool records were written by the provider


def _seal_response_part(part, role, ob: Outbound, images):
    kind = part.get("type") if isinstance(part, dict) else None
    if kind in ("input_text", "output_text", "text"):
        return {**part, "text": ob.text(part.get("text", ""), role)}
    if kind == "input_image":
        if images == "allow":
            ob.drop("image_sent")
            return part
        ob.drop("image")
        return {"type": "input_text", "text": IMAGE_NOTE}
    if kind in ("input_file", "input_audio"):
        ob.drop(kind)
        return {"type": "input_text", "text": FILE_NOTE}
    return part


def seal_responses(body, ob: Outbound, images="allow", guide=FULL_GUIDE, continues=False):
    """`continues`: the request carries on a conversation the provider stores, whose earlier turns may hold
    stand-ins this request does not, so it gets the guide whether or not anything in it was swapped."""
    out = dict(body)
    instructions = body.get("instructions")
    has_own = isinstance(instructions, str) and bool(instructions)
    if has_own:
        out["instructions"] = ob.text(instructions, "system")
    data = body.get("input")
    if isinstance(data, str):
        out["input"] = ob.text(data, "user")
    elif isinstance(data, list):
        out["input"] = [_seal_response_item(i, ob, images) for i in data]
    if ob.counts or continues:          # the guide goes only into a request in which something was swapped
        out["instructions"] = (out["instructions"] + "\n\n" + guide) if has_own else guide
        ob.pin(guide)
        ob.guided = True
    for key in ("tools", "text"):
        if body.get(key):
            ob.pin(body[key])
    return out


def _unseal_response_item(svc, scope, item):
    if not isinstance(item, dict):
        return item
    if item.get("type") == "function_call":
        return {**item, "arguments": _unseal_args(svc, scope, item.get("arguments"))}
    if item.get("type") == "custom_tool_call" and isinstance(item.get("input"), str):
        return {**item, "input": svc.unseal(scope, item["input"])[0]}
    if isinstance(item.get("content"), list):
        return {**item, "content": [{**p, "text": svc.unseal(scope, p.get("text", ""))[0]}
                                    if isinstance(p, dict) and p.get("type") in ("output_text", "text") else p
                                    for p in item["content"]]}
    return item


def unseal_responses(svc: TunnelService, scope, data):
    if not isinstance(data, dict) or not isinstance(data.get("output"), list):
        return data
    out = {**data, "output": [_unseal_response_item(svc, scope, i) for i in data["output"]]}
    if isinstance(data.get("output_text"), str):
        out["output_text"] = svc.unseal(scope, data["output_text"])[0]
    return out


class ResponsesStream:
    """Unseal a streamed Responses reply."""

    def __init__(self, svc: TunnelService, scope, on_id=None, plain=False):
        self.svc, self.scope, self.on_id, self.plain = svc, scope, on_id, plain   # `plain`: nothing to put back
        self.reader = SSEReader()
        self.text = {}

    def _watch(self, chunk):
        if self.on_id is None:
            return
        for _event, data in self.reader.feed(chunk):
            if '"response.created"' in data:
                try:
                    payload = json.loads(data)
                except ValueError:
                    continue
                if isinstance(payload.get("response"), dict):
                    self.on_id(payload["response"].get("id"))
                self.on_id = None
                return

    def feed(self, chunk):
        if self.plain:
            self._watch(chunk)
            return chunk
        out = []
        for event, data in self.reader.feed(chunk):
            try:
                p = json.loads(data)
            except ValueError:
                out.append(((("event: %s\n" % event) if event else "") + "data: " + data + "\n\n").encode())
                continue
            out += self._event(event, p)
        return b"".join(out)

    def _event(self, event, p):
        kind = p.get("type", "")
        key = (p.get("item_id"), p.get("content_index"))
        if kind == "response.created" and self.on_id and isinstance(p.get("response"), dict):
            self.on_id(p["response"].get("id"))
        if kind == "response.output_text.delta":
            unsealer = self.text.setdefault(key, self.svc.stream_unsealer(self.scope))
            text = unsealer.feed(p.get("delta", ""))
            return [_sse(event, {**p, "delta": text})] if text else []
        if kind == "response.output_text.done":
            out = []
            if key in self.text:
                rest = self.text.pop(key).close()
                if rest:
                    out.append(_sse("response.output_text.delta", {**{k: v for k, v in p.items() if k != "text"},
                                                                   "type": "response.output_text.delta", "delta": rest}))
            return out + [_sse(event, {**p, "text": self.svc.unseal(self.scope, p.get("text", ""))[0]})]
        if kind == "response.content_part.done" and isinstance(p.get("part"), dict) and "text" in p["part"]:
            return [_sse(event, {**p, "part": {**p["part"], "text": self.svc.unseal(self.scope, p["part"]["text"])[0]}})]
        if kind == "response.function_call_arguments.delta":
            return []                                # the whole argument string arrives again in the .done event
        if kind == "response.function_call_arguments.done":
            args = _unseal_args(self.svc, self.scope, p.get("arguments"))
            delta = {k: v for k, v in p.items() if k not in ("arguments", "name")}
            return [_sse("response.function_call_arguments.delta", {**delta, "type": "response.function_call_arguments.delta", "delta": args}),
                    _sse(event, {**p, "arguments": args})]
        if kind in ("response.output_item.done", "response.output_item.added") and isinstance(p.get("item"), dict):
            return [_sse(event, {**p, "item": _unseal_response_item(self.svc, self.scope, p["item"])})]
        if kind in ("response.completed", "response.incomplete", "response.failed") and isinstance(p.get("response"), dict):
            return [_sse(event, {**p, "response": unseal_responses(self.svc, self.scope, p["response"])})]
        return [_sse(event, p)]
