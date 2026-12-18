# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Learn mode: record the SHAPE of a chat website's requests and replies, never their content.

The chat websites (chatgpt.com, claude.ai, gemini.google.com) use private formats that change without
notice. To write or repair an adapter against what the site really sends, the owner can switch learn
mode on, use the site for a minute, switch it off, and read (or share) the file.

What is written, per (method, path pattern):
    - the path with ids replaced: /backend-api/conversation/{uuid}
    - the NAMES of query keys and headers (never their values)
    - the content type
    - the body as a skeleton: every text value becomes "str:<length>", every number "int" or "float",
      lists keep their first three item shapes, object keys are kept only when they look like field
      names. Text that itself holds JSON is opened and treated the same way.
    - for a streamed reply, the distinct event skeletons in the order first seen
    - a protobuf body (application/proto, connect+proto frames) as its wire skeleton: field numbers, wire types,
      nesting, string lengths and whether a string reads as text, JSON, a uuid or a word (protowire.skeleton)

What is never written: any text value, number, cookie, token, header value, query value or URL id.

Off by default. The file is intercept-learn.json in the data folder, readable by this user only.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl

from ..config import home
from . import protowire

FILE = "intercept-learn.json"
MAX_KEYS = 400
MAX_SAMPLE = 512 * 1024         # bytes of a body looked at; the rest is counted only
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)
_FIELD = re.compile(r"^[A-Za-z_$@][A-Za-z0-9_.$@:\-]{0,47}$")


def path_pattern(path):
    out = []
    for seg in (path or "/").split("/"):
        if _UUID.match(seg):
            out.append("{uuid}")
        elif _HEX.match(seg):
            out.append("{hex}")
        elif seg.isdigit():
            out.append("{n}")
        elif len(seg) >= 20 and any(c.isdigit() for c in seg) and not seg.isalpha():
            out.append("{id}")
        elif len(seg) > 60:
            out.append("{long}")
        else:
            out.append(seg)
    return "/".join(out) or "/"


def _key(key):
    key = str(key)
    if _UUID.match(key) or _HEX.match(key) or key.isdigit():
        return "<id>"
    return key if _FIELD.match(key) else "<key:%d>" % len(key)


def shape(value, depth=0):
    """A JSON value with everything that could be content replaced by its type and length."""
    if depth > 12:
        return "..."
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if value is None:
        return None
    if isinstance(value, str):
        head = value.lstrip()[:1]
        if head in ("{", "[") and len(value) < MAX_SAMPLE:
            try:
                return {"str": len(value), "json": shape(json.loads(value), depth + 1)}
            except ValueError:
                pass
        return "str:%d" % len(value)
    if isinstance(value, list):
        items = []
        for item in value[:3]:
            s = shape(item, depth + 1)
            if s not in items:
                items.append(s)
        return {"list": len(value), "items": items}
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:80]:
            name = _key(k)
            if name not in out:
                out[name] = shape(v, depth + 1)
        return out
    return type(value).__name__


def proto_shape(ctype, data):
    """The skeleton of a protobuf body (protowire.skeleton: field numbers, wire types, nesting, string lengths and
    what a string reads as, never a value). A Connect stream (connect+proto) is cut into frames first; the distinct
    frame skeletons are kept in the order first seen, with how often each was seen."""
    def one(payload):
        try:
            return protowire.skeleton(protowire.decode(payload))
        except protowire.ProtoError:
            return "not protobuf (%d bytes)" % len(payload)
    if "connect+" not in ctype:
        return {"proto": one(data)}
    reader, frames, counts = protowire.FrameReader(), [], {}
    for flags, payload in reader.feed(data)[:400]:
        if flags is None:
            item = {"unframed": len(payload)}
        elif flags & (protowire.COMPRESSED | protowire.END_STREAM):
            item = {"flags": flags, "bytes": len(payload)}
            if flags & protowire.END_STREAM and not flags & protowire.COMPRESSED:
                try:
                    item["json"] = shape(json.loads(payload.decode("utf-8")))
                except (UnicodeDecodeError, ValueError):
                    pass
        else:
            item = {"proto": one(payload)}
        key = json.dumps(item, sort_keys=True)
        if key not in counts and len(frames) < 24:
            frames.append(item)
        counts[key] = counts.get(key, 0) + 1
    out = {"frames": [{**f, "seen": counts[json.dumps(f, sort_keys=True)]} for f in frames]}
    rest = len(reader.rest())
    if rest:
        out["unfinished_frame_bytes"] = rest
    return out


def body_shape(content_type, data, total=None):
    """The skeleton of a request or reply body."""
    ctype = (content_type or "").split(";")[0].strip().lower()
    out = {"type": ctype or None, "bytes": total if total is not None else len(data)}
    if not data:
        return out
    if "proto" in ctype:
        out.update(proto_shape(ctype, data))
        return out
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return out
    if "event-stream" in ctype:
        events, counts = [], {}
        for block in text.replace("\r\n", "\n").split("\n\n")[:400]:
            name, lines = None, []
            for line in block.split("\n"):
                if line.startswith("event:"):
                    name = line[6:].strip()
                elif line.startswith("data:"):
                    lines.append(line[5:].lstrip(" "))
            if name is None and not lines:
                continue
            payload = "\n".join(lines)
            try:
                skeleton = shape(json.loads(payload))
            except ValueError:
                skeleton = "str:%d" % len(payload)
            item = {"event": name if name is None or _FIELD.match(name) else "<name>", "data": skeleton}
            key = json.dumps(item, sort_keys=True)
            if key not in counts and len(events) < 40:
                events.append(item)
            counts[key] = counts.get(key, 0) + 1
        out["events"] = [{**e, "seen": counts[json.dumps(e, sort_keys=True)]} for e in events]
    elif "json" in ctype or text.lstrip()[:1] in ("{", "["):
        try:
            out["json"] = shape(json.loads(text))
        except ValueError:
            out["text"] = "str:%d" % len(text)
    elif "x-www-form-urlencoded" in ctype:
        out["form"] = {_key(k): shape(v) for k, v in parse_qsl(text, keep_blank_values=True)[:60]}
    else:
        out["text"] = "str:%d" % len(text)
        frames = re.findall(r"^\d+$", text[:20000], re.M)           # Google's length-prefixed frames
        if frames:
            out["length_prefixed_frames"] = len(frames)
            chunks = []
            for line in text.splitlines()[:200]:
                if line.startswith("[["):
                    try:
                        s = shape(json.loads(line))
                    except ValueError:
                        continue
                    if s not in chunks and len(chunks) < 8:
                        chunks.append(s)
            out["frames"] = chunks
    return out


class Recorder:
    def __init__(self, folder=None):
        self.path = (Path(folder) if folder else home()) / FILE
        self._lock = threading.Lock()
        self._data, self._dirty, self._written = None, False, 0.0

    def _load(self):
        if self._data is None:
            try:
                self._data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self._data = {}
            if not isinstance(self._data, dict):
                self._data = {}
        return self._data

    def observe(self, host, method, path, query, req_headers, req_type, req_body, req_total,
                status=None, resp_headers=(), resp_type=None, resp_body=b"", resp_total=None):
        """Record one exchange. Bodies are samples (at most MAX_SAMPLE bytes); totals are the real sizes."""
        key = "%s %s%s" % (method.upper(), host, path_pattern(path))
        entry = {"query_keys": sorted({_key(k) for k, _ in parse_qsl(query or "", keep_blank_values=True)}),
                 "request_headers": sorted({str(n).lower() for n, _ in req_headers}),
                 "request": body_shape(req_type, req_body, req_total),
                 "status": status, "response_headers": sorted({str(n).lower() for n, _ in resp_headers}),
                 "response": body_shape(resp_type, resp_body, resp_total)}
        with self._lock:
            data = self._load()
            slot = data.get(key)
            if slot is None:
                if len(data) >= MAX_KEYS:
                    return
                slot = data[key] = {"count": 0, "first": int(time.time()), "shapes": []}
            slot["count"] += 1
            slot["last"] = int(time.time())
            if entry not in slot["shapes"] and len(slot["shapes"]) < 4:
                slot["shapes"].append(entry)
            self._dirty = True
            if time.time() - self._written > 2:
                self._write()

    def _write(self):
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self._data, fh, indent=1, sort_keys=True)
        os.replace(tmp, self.path)
        self._dirty, self._written = False, time.time()

    def flush(self):
        with self._lock:
            if self._dirty:
                self._write()

    def summary(self):
        with self._lock:
            data = self._load()
            return {"file": str(self.path), "endpoints": len(data), "exchanges": sum(v.get("count", 0) for v in data.values())}

    def clear(self):
        with self._lock:
            self._data, self._dirty = {}, False
            try:
                self.path.unlink()
            except OSError:
                pass
