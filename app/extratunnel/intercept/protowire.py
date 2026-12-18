# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Protocol Buffers on the wire, read and written without a schema (standard library only).

claude.ai sends a message as plain protobuf (POST /claudeai-rpc/{id}/PerformAction, application/proto) and streams the
reply as Connect frames (StreamTimeline, application/connect+proto). Their schemas are not published, so this reads
the wire format alone: every field is a number, a wire type and a value. A length-delimited value can be a nested
message, a string or raw bytes, and the wire does not say which; decode() guesses (see _classify) and keeps the
original bytes of every field, so encode() gives back the very same bytes for anything that was not changed, whichever
way the guess went. Only fields whose value was replaced are written afresh (with their lengths, and the lengths of
the messages around them, counted again).

Connect streaming (https://connectrpc.com/docs/protocol/#streaming-request): each frame is 1 flag byte, a 4-byte
big-endian length and that many bytes. Flag 0x01 means the frame is compressed, 0x02 that it is the end of the stream
(its body is JSON, not protobuf).
"""
from __future__ import annotations

import json
import re
import struct

VARINT, I64, LEN, I32 = 0, 1, 2, 5
MAX_DEPTH = 32
MAX_FIELD = (1 << 29) - 1
PLAUSIBLE_FIELD = 100000          # field numbers real schemas use; larger ones are taken as a sign the bytes are not a message
_TEXT_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ProtoError(ValueError):
    pass


def read_varint(data, at):
    shift, value, start = 0, 0, at
    while True:
        if at >= len(data):
            raise ProtoError("a number runs past the end")
        b = data[at]
        at += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, at
        shift += 7
        if shift >= 70 or at - start >= 10:
            raise ProtoError("a number longer than ten bytes")


def varint(value):
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


class Field:
    """One field. `kind` is varint, i64, i32, message, string or bytes; `value` an int, a Message, a str or bytes.
    `raw` is the field's original bytes (tag, length and value); it is what encode() writes until the field is changed."""
    __slots__ = ("number", "wire", "tag", "kind", "value", "raw", "dirty")

    def __init__(self, number, wire, tag, kind, value, raw):
        self.number, self.wire, self.tag, self.kind, self.value, self.raw, self.dirty = number, wire, tag, kind, value, raw, False

    def set(self, value):
        """Replace a string, bytes or nested-message value."""
        if self.wire != LEN:
            raise ProtoError("only length-delimited fields can be replaced")
        self.kind = "string" if isinstance(value, str) else "message" if isinstance(value, Message) else "bytes"
        self.value, self.dirty = value, True

    def changed(self):
        return self.dirty or (self.kind == "message" and self.value.changed())

    def payload(self):
        """The value's original bytes (a length-delimited field: without its tag and length)."""
        if self.wire != LEN:
            raise ProtoError("not a length-delimited field")
        _, at = read_varint(self.raw, len(self.tag))
        return self.raw[at:]

    def reparse(self):
        """Read an unchanged string or bytes value again as a nested message, strictly but with field numbers of any
        size (schemas that use large numbers fail the PLAUSIBLE_FIELD guess). True if it now is one. Its bytes stay
        the same until something in it is changed."""
        if self.kind == "message":
            return True
        if self.wire != LEN or self.dirty:
            return False
        try:
            msg = _parse(self.payload(), 1)
        except ProtoError:
            return False
        if not msg.fields:
            return False
        self.kind, self.value = "message", msg
        return True

    def encode(self):
        if not self.changed():
            return self.raw
        payload = self.value.encode() if self.kind == "message" else self.value.encode("utf-8", "surrogatepass") if self.kind == "string" else self.value
        return self.tag + varint(len(payload)) + payload

    def __repr__(self):
        return "Field(%d, %s, %r)" % (self.number, self.kind, self.value)


class Message:
    __slots__ = ("fields",)

    def __init__(self, fields=None):
        self.fields = list(fields or [])

    def changed(self):
        return any(f.changed() for f in self.fields)

    def encode(self):
        return b"".join(f.encode() for f in self.fields)

    def strings(self, path=()):
        """Every string field, depth first in wire order: (path of field numbers, Field)."""
        for f in self.fields:
            if f.kind == "string":
                yield path + (f.number,), f
            elif f.kind == "message":
                yield from f.value.strings(path + (f.number,))

    def __repr__(self):
        return "Message(%r)" % self.fields


def _parse(data, depth):
    """Read `data` as a message, strictly: it must end exactly at a field boundary. Raises ProtoError."""
    if depth > MAX_DEPTH:
        raise ProtoError("nested too deeply")
    fields, at, n = [], 0, len(data)
    while at < n:
        start = at
        key, at = read_varint(data, at)
        number, wire = key >> 3, key & 7
        if number < 1 or number > MAX_FIELD:
            raise ProtoError("field number out of range")
        tag = bytes(data[start:at])
        if wire == VARINT:
            value, at = read_varint(data, at)
            fields.append(Field(number, wire, tag, "varint", value, bytes(data[start:at])))
        elif wire == I64:
            if at + 8 > n:
                raise ProtoError("a fixed64 runs past the end")
            value, at = struct.unpack_from("<Q", data, at)[0], at + 8
            fields.append(Field(number, wire, tag, "i64", value, bytes(data[start:at])))
        elif wire == I32:
            if at + 4 > n:
                raise ProtoError("a fixed32 runs past the end")
            value, at = struct.unpack_from("<I", data, at)[0], at + 4
            fields.append(Field(number, wire, tag, "i32", value, bytes(data[start:at])))
        elif wire == LEN:
            size, at = read_varint(data, at)
            if at + size > n:
                raise ProtoError("a length runs past the end")
            payload = bytes(data[at:at + size])
            at += size
            kind, value = _classify(payload, depth)
            fields.append(Field(number, wire, tag, kind, value, bytes(data[start:at])))
        else:
            raise ProtoError("wire type %d (groups and unknown types are not read)" % wire)
    return Message(fields)


def looks_like_text(s):
    """Printable text with letters (or spaces) in it: what a person or a program writes, not packed numbers."""
    return bool(s) and not _TEXT_CONTROL.search(s) and any(c.isalpha() or c == " " for c in s)


def _classify(payload, depth):
    """Decide what a length-delimited value is. Text that is printable wins over a message reading of the same bytes,
    except when it starts with a newline, tab or carriage return: those are the tags of fields 1 (0x0a, 0x09, 0x0d),
    the usual start of a nested message, and rarely the start of something typed."""
    if not payload:
        return "string", ""
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    message = None
    try:
        message = _parse(payload, depth + 1)
        if any(f.number > PLAUSIBLE_FIELD for f in message.fields):
            message = None
    except ProtoError:
        message = None
    if text is not None and looks_like_text(text) and not (message is not None and text[0] in "\n\t\r"):
        return "string", text
    if message is not None:
        return "message", message
    if text is not None:
        return "string", text
    return "bytes", payload


def decode(data) -> Message:
    return _parse(bytes(data), 0)


_UUID_RX = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def looks(s):
    """What a string reads as, in one word, for learn mode: json, uuid, text (has a space), word, or other."""
    t = s.strip()
    if t[:1] in ("{", "["):
        try:
            json.loads(t)
            return "json"
        except ValueError:
            pass
    if _UUID_RX.fullmatch(t):
        return "uuid"
    if not looks_like_text(t):
        return "other"
    return "text" if re.search(r"\s", t) else "word"


def skeleton(msg, depth=0, budget=None):
    """The layout of a message and never a value: for each field its number, wire type and kind; a string as its
    length and what it reads as (looks()); bytes as their length; a nested message as its own skeleton (also for a
    string or bytes value that reads as a message once field numbers of any size are allowed)."""
    budget = budget if budget is not None else [400]
    out = []
    for f in msg.fields:
        if budget[0] <= 0:
            out.append("...")
            break
        budget[0] -= 1
        if f.wire != LEN:
            out.append("%d:%s" % (f.number, f.kind))
        elif f.kind == "message" or (depth < 12 and (f.kind == "bytes" or looks(f.value) == "other") and f.reparse()):
            out.append({"%d" % f.number: skeleton(f.value, depth + 1, budget) if depth < 12 else "..."})
        elif f.kind == "string":
            out.append("%d:str:%d:%s" % (f.number, len(f.value.encode("utf-8", "surrogatepass")), looks(f.value)))
        else:
            out.append("%d:bytes:%d" % (f.number, len(f.value)))
    return out


# ---------------------------------------------------------------------------- building messages (tests, and new fields)
def field_varint(number, value):
    return varint(number << 3 | VARINT) + varint(value)


def field_bytes(number, payload):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return varint(number << 3 | LEN) + varint(len(payload)) + payload


def field_fixed32(number, value):
    return varint(number << 3 | I32) + struct.pack("<I", value)


def field_fixed64(number, value):
    return varint(number << 3 | I64) + struct.pack("<Q", value)


# ---------------------------------------------------------------------------- Connect frames
COMPRESSED, END_STREAM = 0x01, 0x02
MAX_FRAME = 64 * 1024 * 1024


def frame(flags, payload):
    return bytes([flags]) + struct.pack(">I", len(payload)) + payload


class FrameReader:
    """Cuts a byte stream into Connect frames, however the network split it. feed() returns the frames now complete,
    as (flags, payload); what is left waits for the next chunk. `broken` is set when the stream is not Connect framing
    (a length too large to be real); everything from then on is handed back by feed() as raw bytes in (None, bytes)."""

    def __init__(self):
        self.buf, self.broken = bytearray(), False

    def feed(self, chunk):
        if self.broken:
            return [(None, bytes(chunk))] if chunk else []
        self.buf.extend(chunk)
        out = []
        while len(self.buf) >= 5:
            size = struct.unpack_from(">I", self.buf, 1)[0]
            if size > MAX_FRAME:
                self.broken = True
                out.append((None, bytes(self.buf)))
                self.buf.clear()
                return out
            if len(self.buf) < 5 + size:
                break
            out.append((self.buf[0], bytes(self.buf[5:5 + size])))
            del self.buf[:5 + size]
        return out

    def rest(self):
        """Bytes left over at the end (an incomplete frame), handed on as they came."""
        rest, self.buf = bytes(self.buf), bytearray()
        return rest
