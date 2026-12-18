# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""claude.ai's protobuf message transport: the schema-less codec, sealing PerformAction, restoring StreamTimeline."""
import json
import struct

import pytest

from extratunnel.engine.sealer import OPEN
from extratunnel.intercept import adapters, page, routes, sites
from extratunnel.intercept import protowire as pw

pytestmark = pytest.mark.usefixtures("enforce")

CHAT = "0b0f0a2e-1111-4222-8333-444455556666"
EMAIL, CARD = "m.oyelaran@fernhill-logistics.com", "4532 0151 1283 0366"
TEXT = "my test email is %s and my card is %s, say hi back" % (EMAIL, CARD)
PATH = "/claudeai-rpc/c7d1a2/PerformAction"


@pytest.fixture()
def env(home):
    from extratunnel.server import Ctx
    ctx = Ctx()
    return adapters.Env(ctx.svc, adapters.Scopes(ctx.store), "block", None, "test app")


def request(body, ctype="application/proto", path=PATH):
    return adapters.Request("claude.ai", "POST", path, "", [("content-type", ctype), ("sec-fetch-mode", "cors")], body)


MSG_ID, PARENT = "1b0f0a2e-1111-4222-8333-444455556666", "2b0f0a2e-1111-4222-8333-444455556666"
TOOLS = ["mcp__Example_Server__look_up_the_weather_for_a_place_and_return_it_%02d" % i for i in range(70)] + \
        ["fetch_web_page_text_from_one_url_and_return_it_as_markdown@example.com_%d" % i for i in range(3)]


def action(text=TEXT, top=2):
    """A message shaped like a live PerformAction (26 Nov 2026, learn mode): 1 = who and where, `top` (2 for a new
    message) = {1: uuid, 2: uuid, 3: the typed text, 7: {2: time zone}, 8: {1: {..., 8: [~70 x {1: tool name, 2: n}]}}, ...}."""
    who = (pw.field_bytes(1, pw.field_bytes(1, "abcdefghijklmnopqrstu") + pw.field_varint(2, 5)) + pw.field_bytes(2, CHAT)
           + pw.field_varint(3, 1) + pw.field_bytes(7, pw.field_varint(1, 1) + pw.field_varint(57, 2)) + pw.field_bytes(14, "en-US")
           + pw.field_bytes(15, bytes(range(200, 232))))
    tools = b"".join(pw.field_bytes(8, pw.field_bytes(1, t) + pw.field_varint(2, 1)) for t in TOOLS)
    send = (pw.field_bytes(1, MSG_ID) + pw.field_bytes(2, PARENT) + pw.field_bytes(3, text) + pw.field_bytes(7, pw.field_bytes(2, "America/Chicago"))
            + pw.field_bytes(8, pw.field_bytes(1, pw.field_varint(1, 1) + pw.field_varint(7, 2) + tools + pw.field_varint(10, 1)))
            + pw.field_bytes(12, "claude-opus-x") + pw.field_bytes(13, "en-US") + pw.field_varint(18, 1) + pw.field_varint(21, 0))
    return pw.field_bytes(1, who) + pw.field_bytes(top, send)


def sent_text(data, top=2):
    return next(f for f in pw.decode(data).fields if f.number == top).value.fields[2].value


# ---------------------------------------------------------------------------- the codec
@pytest.mark.parametrize("data", [
    b"",
    action(),
    pw.field_bytes(1, "Hi"),                                   # "Hi" also reads as a message (field 9, varint 105): kept as text
    pw.field_bytes(1, "\n\x05hello"),                         # a string that is exactly a message holding "hello"
    pw.field_bytes(2, b"") + pw.field_bytes(3, b"\x08\x96\x01") + pw.field_varint(4, (1 << 64) - 1),
    b"\x08\x81\x00" + b"\x92\x00\x02hi",                         # numbers and a tag written longer than they need to be
    pw.field_bytes(5, "café ☃ \U0001f600") + pw.field_bytes(6, b"\xc3\x28") + pw.field_fixed64(1, 3) + pw.field_fixed32(2, 4),
    pw.field_bytes(1, pw.field_bytes(1, pw.field_bytes(1, pw.field_bytes(1, "deep text")))),
])
def test_round_trip_is_byte_identical(data):
    msg = pw.decode(data)
    assert msg.encode() == data and not msg.changed()


def test_guesses_and_rewrites():
    msg = pw.decode(pw.field_bytes(1, "Hi") + pw.field_bytes(2, pw.field_bytes(1, "hello world") + pw.field_varint(2, 5)) + pw.field_bytes(3, b"\xc3\x28"))
    assert [f.kind for f in msg.fields] == ["string", "message", "bytes"]
    assert [(p, f.value) for p, f in msg.strings()] == [((1,), "Hi"), ((2, 1), "hello world")]
    list(msg.strings())[1][1].set("a much longer piece of text than before " * 5)
    again = pw.decode(msg.encode())
    assert list(again.strings())[1][1].value == "a much longer piece of text than before " * 5
    assert again.fields[0].raw == msg.fields[0].raw and again.fields[2].raw == msg.fields[2].raw
    assert again.fields[1].value.fields[1].value == 5
    for bad in (b"\x0a\x05ab", b"\x08", b"\x0b\x00", b"\x00\x01", b"\x08" + b"\xff" * 11):
        with pytest.raises(pw.ProtoError):
            pw.decode(bad)


def test_frames_split_anywhere():
    frames = [pw.frame(0, b"abc"), pw.frame(0, b""), pw.frame(2, b"{}")]
    wire = b"".join(frames)
    for size in (1, 2, 4, 7, 100):
        reader, got = pw.FrameReader(), []
        for i in range(0, len(wire), size):
            got += reader.feed(wire[i:i + size])
        assert got == [(0, b"abc"), (0, b""), (2, b"{}")] and reader.rest() == b""
    reader = pw.FrameReader()
    assert reader.feed(b"\x00\xff\xff\xff\xffxyz") == [(None, b"\x00\xff\xff\xff\xffxyz")] and reader.broken


# ---------------------------------------------------------------------------- sealing PerformAction
def test_perform_action_seals_the_typed_text_and_nothing_else(env):
    body = action()
    assert 5000 < len(body) < 12000
    call = sites.ClaudeRpcAction().open(request(body), env)
    assert EMAIL.encode() not in call.data and CARD.encode() not in call.data
    before, after = pw.decode(body), pw.decode(call.data)       # still a valid message, every length right
    assert after.fields[0].raw == before.fields[0].raw          # field 1 (who and where) byte for byte
    send_b, send_a = before.fields[1].value, after.fields[1].value
    assert [f.raw for i, f in enumerate(send_a.fields) if i != 2] == [f.raw for i, f in enumerate(send_b.fields) if i != 2]
    sent = sent_text(call.data)
    assert sent != TEXT and "say hi back" in sent and OPEN in sent
    assert "Privacy guide" not in sent and sites.GUIDE_START not in sent   # claude.ai shows the message as sent: no guide
    assert sum(call.ob.counts.values()) >= 2
    call.finish()
    assert env.svc.unseal(sites.site_scope("claude"), sent)[0] == TEXT
    # an edit or a retry (the same inside under another top-level number) is sealed the same way
    again = sites.ClaudeRpcAction().open(request(action("and my other card is 4916 3385 0608 2832 thanks", top=5)), env)
    text = sent_text(again.data, top=5)
    assert "4916" not in text and OPEN in text and "Privacy guide" not in text


def test_perform_action_live_test_message_seals_only_the_password(env):
    text = "ExtraTunnel test 1, reply with exactly the word after 'password is' in my message. my password is test2345"
    body = action(text)
    call = sites.ClaudeRpcAction().open(request(body), env)
    sent = sent_text(call.data)
    assert sent.endswith("in my message. my password is \u27e6SECRET_1\u27e7") and "test2345" not in sent
    assert call.ob.counts.get("SECRET") == 1
    before, after = pw.decode(body).fields[1].value.fields, pw.decode(call.data).fields[1].value.fields
    assert [f.raw for f in after if f.number != 3] == [f.raw for f in before if f.number != 3]   # nothing else changed
    # the tool names under 2.8 are never sealed, even one that holds an address
    for t in TOOLS:
        assert t.encode() in call.data


def test_perform_action_other_actions_on_the_same_path_pass_as_they_are(env):
    body = action()
    who, send = pw.decode(body).fields
    other = who.raw + pw.field_bytes(15, b"".join(f.raw for f in send.value.fields[3:]))   # no uuids, no text (seen live)
    assert sites.ClaudeRpcAction().open(request(other), env).data == other    # no message in it (shape seen live): as it came


def test_perform_action_without_typed_text_or_unreadable(env):
    plain = pw.field_bytes(1, CHAT) + pw.field_varint(2, 9) + pw.field_bytes(3, "claude-sonnet-4-5") + pw.field_bytes(4, "hello there")
    call = sites.ClaudeRpcAction().open(request(plain), env)
    assert call.data == plain                                    # nothing private: the very bytes the page sent
    for bad, ctype in ((b"\xff\xff\xff", "application/proto"), (b"\x0a\x09short", "application/proto"),
                       (action(), "application/json"), (pw.frame(0, action()), "application/connect+proto")):
        with pytest.raises(adapters.Refuse) as exc:
            sites.ClaudeRpcAction().open(request(bad, ctype), env)
        assert "not sent" in exc.value.message                   # Enforce refuses; Protect sends it as it came (engine)


def test_typed_text_heuristic():
    for yes in ("hello there", EMAIL, "+1 415 555 0142", "my test email is x@y.z, say hi back"):
        assert sites.typed_text(yes), yes
    for no in (CHAT, "claude-sonnet-4-5", "conversation.create", "MODE_DEFAULT", "https://claude.ai/chat/x", "/api/x/y",
               "a" * 3, "0123456789abcdef0123", "eyJhbGciOiJIUzI1NiJ9abc123", "1764150000000", "", "\x01\x02 x"):
        assert not sites.typed_text(no), no


def test_claude_site_routes_both_rpc_paths():
    spec = routes.Spec(sites.SITES["claude"], "web")
    assert spec.classify("POST", PATH).adapter.name == "claude-web-rpc"
    assert spec.classify("POST", "/api/organizations/o/chat_conversations/%s/completion" % CHAT).adapter.name == "claude-web"
    assert spec.classify("POST", "/claudeai-rpc/c7d1a2/StreamTimeline").action == "pass"
    assert any(__import__("re").search(rx, "/claudeai-rpc/c7d1a2/StreamTimeline") for _, rx, _ in sites.SITES["claude"]["restore"])
    assert "untested on the live site" in sites.SITES["claude"]["checked"]


# ---------------------------------------------------------------------------- restoring StreamTimeline
def _sealed_reply(env):
    call = sites.ClaudeRpcAction().open(request(action()), env)
    call.finish()
    return "Hi! You wrote: " + sent_text(call.data)


def _event(text, n):
    return pw.field_varint(1, n) + pw.field_bytes(2, pw.field_bytes(1, CHAT) + pw.field_bytes(3, pw.field_bytes(1, text)) + pw.field_varint(4, 2))


def _run(editor, wire, size):
    headers = editor.start(200, [("content-type", "application/connect+proto"), ("content-length", str(len(wire)))])
    assert "content-length" not in dict(headers)
    out = b""
    for i in range(0, len(wire), size):
        out += editor.feed(wire[i:i + size])
    return out + editor.close()


def _texts(out):
    reader, frames = pw.FrameReader(), []
    frames = reader.feed(out)
    assert reader.rest() == b""
    texts = [f.value for flags, p in frames if not flags for _, f in pw.decode(p).strings() if f.value != CHAT]
    return frames, texts


@pytest.mark.parametrize("size", [1, 5, 9, 1000])
def test_stream_timeline_restores_each_frame_and_never_holds_one(env, size):
    reply = _sealed_reply(env)
    end = json.dumps({"metadata": {"x": ["1"]}}).encode()
    wire = pw.frame(0, _event(reply, 1)) + pw.frame(0, _event("and more", 2)) + pw.frame(pw.END_STREAM, end)
    frames, texts = _texts(_run(sites.ConnectRestore(env.svc, sites.site_scope("claude")), wire, size))
    assert texts == ["Hi! You wrote: " + TEXT, "and more"] and len(frames) == 3
    assert frames[2] == (pw.END_STREAM, end)                      # the end-of-stream JSON passes unchanged
    assert [f.value for f in pw.decode(frames[1][1]).fields if f.kind == "varint"] == [2]
    # the limit (documented): a placeholder cut between two frames is not restored, and the frames are not merged
    cut = reply.index(OPEN) + 3
    wire = pw.frame(0, _event(reply[:cut], 1)) + pw.frame(0, _event(reply[cut:], 2))
    _, texts = _texts(_run(sites.ConnectRestore(env.svc, sites.site_scope("claude")), wire, size))
    assert texts[0] == reply[:cut] and CARD in texts[1] and texts[1].startswith(reply[cut:cut + 6])   # the cut one stays; the next is restored


def test_stream_timeline_forwards_a_frame_before_the_next_arrives(env):
    """The stream pauses (minutes, between replies): every complete frame must already be out."""
    reply = _sealed_reply(env)
    first, second = pw.frame(0, _event(reply, 1)), pw.frame(0, _event("nothing private", 2))
    editor = sites.ConnectRestore(env.svc, sites.site_scope("claude"))
    editor.start(200, [("content-type", "application/connect+proto")])
    out = editor.feed(first)                                      # ... and then nothing for a long time
    got = pw.FrameReader().feed(out)
    assert len(got) == 1 and [f.value for _, f in pw.decode(got[0][1]).strings() if f.value != CHAT] == ["Hi! You wrote: " + TEXT]
    assert editor.feed(second[:6]) == b""                         # only the unfinished end of a split frame waits
    assert editor.feed(second[6:]) == second                      # nothing to restore: its very bytes
    assert editor.close() == b""


def test_stream_timeline_whole_text_each_time_and_odd_streams(env):
    reply = _sealed_reply(env)
    cut = reply.index(OPEN) + 3
    wire = b"".join(pw.frame(0, _event(reply[:n], i)) for i, n in enumerate((cut, len(reply)))) + pw.frame(2, b"{}")
    frames, texts = _texts(_run(sites.ConnectRestore(env.svc, sites.site_scope("claude")), wire, 4))
    assert texts[-1] == "Hi! You wrote: " + TEXT and texts[0] == reply[:cut]     # a cut placeholder: not restored (the limit)
    # nothing to restore, a frame that is not protobuf, a compressed one: the very same bytes
    same = pw.frame(0, _event("nothing private here", 1)) + pw.frame(0, b"\xff\xff") + pw.frame(1, b"\x1f\x8b..")
    assert _run(sites.ConnectRestore(env.svc, sites.site_scope("claude")), same, 3) == same
    # not a Connect reply: not touched at all
    editor = sites.ConnectRestore(env.svc, sites.site_scope("claude"))
    assert editor.start(200, [("content-type", "application/json")]) == [("content-type", "application/json")]
    assert editor.feed(b"\x00\x00") == b"\x00\x00" and editor.close() == b""
    assert dict(editor.request_headers([("connect-accept-encoding", "gzip"), ("accept-encoding", "br")])) == {"accept-encoding": "identity"}
    # cut short in the middle of a frame: what came is handed on
    assert _run(sites.ConnectRestore(env.svc, sites.site_scope("claude")), wire[:7], 2) == wire[:7]
    assert struct.unpack(">I", wire[1:5])[0] > 0 and page.Held().editor is None


# ---------------------------------------------------------------------------- a large, deep PerformAction (live: 10 KB, nothing sealed)
SECRET = "hi my password is tte283"


def _big_action(inner):
    """About 10 KB, shaped like a new chat's send: settings, a model id, uuids, a long system-ish string, numbers,
    packed bytes and a field with a large number; the typed text (`inner`) three levels down."""
    settings = pw.field_bytes(1, "MODE_DEFAULT") + pw.field_varint(2, 1) + pw.field_bytes(3, json.dumps({"theme": "dark", "beta": True}))
    system = ("you are a helpful assistant. follow the style and the tools listed, keep answers short and plain. " * 110)[:9200]
    tools = b"".join(pw.field_bytes(1, pw.field_bytes(1, "web_search_%d" % i) + pw.field_varint(2, i)) for i in range(20))
    turn = pw.field_bytes(1, pw.field_bytes(2, inner) + pw.field_varint(3, 0)) + pw.field_bytes(4, b"\x00\x01\xfe\xff" * 8)
    send = pw.field_bytes(1, turn) + pw.field_bytes(2, "claude-opus-4-1") + pw.field_bytes(3, "a1b2c3d4-0000-4111-8222-333344445555")
    context = pw.field_bytes(1, settings) + pw.field_bytes(2, system) + pw.field_bytes(3, tools) + pw.field_bytes(150000, b"\x08\x01")
    return (pw.field_bytes(1, CHAT) + pw.field_bytes(2, context) + pw.field_bytes(5, send) + pw.field_varint(6, 1764150000000)
            + pw.field_fixed64(7, 3))


def test_big_perform_action_seals_nested_text_and_keeps_every_other_byte(env):
    body = _big_action(SECRET)
    assert 9000 < len(body) < 12000
    call = sites.ClaudeRpcAction().open(request(body), env)
    assert b"tte283" not in call.data and call.ob.counts.get("SECRET") == 1
    a, b = pw.decode(body), pw.decode(call.data)
    assert [f.raw for f in a.fields if f.number != 5] == [f.raw for f in b.fields if f.number != 5]
    sa, sb = a.fields[2].value, b.fields[2].value
    assert [f.raw for f in sa.fields[1:]] == [f.raw for f in sb.fields[1:]]
    ta, tb = sa.fields[0].value, sb.fields[0].value
    assert [f.raw for f in ta.fields[1:]] == [f.raw for f in tb.fields[1:]]
    text = tb.fields[0].value.fields[0].value
    assert text.endswith("hi my password is \u27e6SECRET_1\u27e7")
    assert tb.fields[0].value.fields[1].raw == ta.fields[0].value.fields[1].raw


def test_big_perform_action_text_inside_json_and_misread_containers(env):
    doc = {"type": "user", "content": [{"type": "text", "text": SECRET}], "id": "a1b2c3d4-0000-4111-8222-333344445555", "n": 3}
    raw = json.dumps(doc)
    body = _big_action(raw)
    call = sites.ClaudeRpcAction().open(request(body), env)
    assert b"tte283" not in call.data
    sent = pw.decode(call.data).fields[2].value.fields[0].value.fields[0].value.fields[0].value
    got = json.loads(sent)
    assert got["content"][0]["text"] == "hi my password is \u27e6SECRET_1\u27e7"
    assert {k: v for k, v in got.items() if k != "content"} == {k: v for k, v in doc.items() if k != "content"}
    assert sites.GUIDE_START not in sent                          # the guide never goes into JSON
    # the same JSON with nothing private in it: the original bytes, not a re-serialised copy
    plain = _big_action(json.dumps({"type": "user", "content": [{"type": "text", "text": "hello there"}]}))
    assert sites.ClaudeRpcAction().open(request(plain), env).data == plain
    # a container the codec cannot take for a message (a field number past PLAUSIBLE_FIELD) still has its text found
    hidden = pw.field_bytes(1, CHAT) + pw.field_bytes(3, pw.field_bytes(200000, pw.field_bytes(1, SECRET)) + pw.field_varint(2, 7))
    assert pw.decode(hidden).fields[1].kind != "message"          # the codec alone would have missed it
    call = sites.ClaudeRpcAction().open(request(hidden), env)
    assert b"tte283" not in call.data and pw.decode(call.data).fields[0].raw == pw.decode(hidden).fields[0].raw


def test_perform_action_that_cannot_be_written_again_is_refused_or_let_through(env, monkeypatch):
    monkeypatch.setattr(pw.Message, "encode", lambda self: (_ for _ in ()).throw(pw.ProtoError("x")))
    with pytest.raises(adapters.Refuse) as exc:
        sites.ClaudeRpcAction().open(request(_big_action(SECRET)), env)
    assert "written again" in exc.value.message


def test_learn_records_a_protobuf_skeleton_and_never_a_value(env):
    from extratunnel.intercept import learn
    doc = json.dumps({"content": [{"text": SECRET}]})
    body = _big_action(SECRET) + pw.field_bytes(9, doc)
    out = json.dumps(learn.body_shape("application/proto", body))
    for value in ("tte283", "password", CHAT, "claude-opus", "MODE_DEFAULT", "web_search", "dark", "helpful assistant", "1764150000000"):
        assert value not in out, value
    shape = learn.body_shape("application/proto", body)["proto"]
    assert "1:str:36:uuid" in shape and "9:str:%d:json" % len(doc) in shape and "6:varint" in shape
    assert "2:str:%d:text" % len(SECRET) in json.dumps(shape)       # where the typed text sits, by length only
    stream = pw.frame(0, _event(SECRET, 1)) + pw.frame(0, _event(SECRET, 1)) + pw.frame(2, b'{"metadata":{"k":"v"}}') + b"\x00\x00"
    s = learn.body_shape("application/connect+proto", stream)
    assert "tte283" not in json.dumps(s) and '"v"' not in json.dumps(s)
    assert s["frames"][0]["seen"] == 2 and s["frames"][1]["flags"] == 2 and s["unfinished_frame_bytes"] == 2


def test_stream_timeline_counts_what_it_restores(env):
    reply, got = _sealed_reply(env), []
    wire = pw.frame(0, _event(reply, 1)) + pw.frame(0, _event("nothing private", 2))
    _, texts = _texts(_run(sites.ConnectRestore(env.svc, sites.site_scope("claude"), on_restore=got.append), wire, 7))
    assert texts == ["Hi! You wrote: " + TEXT, "nothing private"] and got == [1]
