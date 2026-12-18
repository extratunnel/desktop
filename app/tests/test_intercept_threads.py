# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Apps whose system text the provider checks (Claude Code): the tunnel must never make the provider refuse a request.

What was observed on the wire on 24 November 2026 (layouts only, in a sandbox, with the real tool and the real provider):
  * the first system block is a billing header, and a later one is cached for every user (`scope: "global"`);
    changing any text at or before that block gets "cache_control.scope: global is only valid when every
    preceding block is also globally scoped"
  * conversations are stored by the provider: `thread: {"type": "create"}`, then
    `thread: {"type": "continue", "previous_message_id": ...}` with only the new messages; if `system` differs
    from the stored one in any way (an added block, or the same text sealed differently) the request is refused
    with "does not match the stored Thread"
"""
import json

from extratunnel import gateway
from extratunnel.config import PROFILES
from extratunnel.crypto import Keys
from extratunnel.intercept import adapters
from extratunnel.receipts import ReceiptLog
from extratunnel.store import Store
from extratunnel.tunnel import TunnelService
import pytest

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")


HEADER = "x-anthropic-billing-header: cc_version=2.1.331.abc; cc_entrypoint=sdk-cli; cch=7f3a1;"
IDENTITY = "You are Claude Code, Anthropic's official CLI for Claude."
STATIC = "You are an interactive agent. Margaret Hale wrote this manual in 2019 and her phone was 415-555-0199. " * 4
DYNAMIC = "Working directory: /Users/priya.raman/Projects/northwind-ledger\nGit user: priya.raman@northwind.com\nToday is fine."
SECRET = "priya.raman@northwind.com"


def system():
    return [{"type": "text", "text": HEADER}, {"type": "text", "text": IDENTITY},
            {"type": "text", "text": STATIC, "cache_control": {"type": "ephemeral", "ttl": "1h", "scope": "global"}},
            {"type": "text", "text": DYNAMIC, "cache_control": {"type": "ephemeral", "ttl": "1h"}}]


class Rig:
    def __init__(self):
        self.store = Store()
        keys = Keys()
        self.svc = TunnelService(self.store, keys, ReceiptLog(self.store, keys))
        self.scopes = adapters.Scopes(self.store)
        self.adapter = adapters.AnthropicAdapter()

    def send(self, body):
        req = adapters.Request("api.anthropic.com", "POST", "/v1/messages", "", [("content-type", "application/json")], json.dumps(body).encode())
        call = self.adapter.open(req, adapters.Env(self.svc, self.scopes, "block", None, "Claude Code"))
        call.finish()
        return call, json.loads(call.data)

    def answer(self, call, message_id):
        stream = call.stream("text/event-stream")
        stream.feed(('event: message_start\ndata: {"type":"message_start","message":{"id":"%s","content":[]}}\n\n' % message_id).encode())


def rig(home):
    return Rig()


def test_the_apps_own_leading_blocks_leave_exactly_as_sent_and_nothing_is_added(home):
    r = rig(home)
    body = {"model": "m", "stream": True, "system": system(), "thread": {"type": "create"},
            "messages": [{"role": "user", "content": [{"type": "text", "text": "Email %s about the ledger." % SECRET}]}]}
    assert gateway.app_owns_system(body)
    call, out = r.send(body)
    assert [b.get("text") for b in out["system"][:3]] == [HEADER, IDENTITY, STATIC]          # byte for byte, names and numbers included
    assert out["system"][2]["cache_control"] == {"type": "ephemeral", "ttl": "1h", "scope": "global"}
    assert len(out["system"]) == 4                                                            # no block added
    assert SECRET not in out["system"][3]["text"] and "priya.raman" not in json.dumps(out["messages"])
    first = out["messages"][0]["content"]
    assert first[0]["text"].startswith(gateway.GUIDE_NOTE) and gateway.FULL_GUIDE[:60] in first[0]["text"]   # the guide rides in the message
    assert out["thread"] == {"type": "create"}


def test_every_turn_of_a_stored_conversation_sends_the_same_system_text(home):
    r = rig(home)
    create = {"model": "m", "stream": True, "system": system(), "thread": {"type": "create"},
              "messages": [{"role": "user", "content": "Who is Tomas Okafor?"}]}
    call, first = r.send(create)
    r.answer(call, "msg_one")
    # Later turns teach the tunnel new private words; the system text must still go out exactly as it did the first time.
    nxt = {"model": "m", "stream": True, "system": system(), "thread": {"type": "continue", "previous_message_id": "msg_one"},
           "messages": [{"role": "user", "content": "Today is fine, says Tomas Okafor of northwind-ledger, card 4111 1111 1111 1111."}]}
    call2, second = r.send(nxt)
    assert second["system"] == first["system"] and call2.scope == call.scope                   # same conversation, same Codebook
    assert gateway.GUIDE_NOTE not in json.dumps(second["messages"])                              # the guide is given once
    assert "4111 1111 1111 1111" not in json.dumps(second["messages"])
    r.answer(call2, "msg_two")
    call3, third = r.send({**nxt, "thread": {"type": "continue", "previous_message_id": "msg_two"}})
    assert third["system"] == first["system"] and call3.scope == call.scope

    again = Rig.__new__(Rig)                                                                    # the server restarted: it still knows
    again.store, again.svc, again.adapter, again.scopes = r.store, r.svc, r.adapter, adapters.Scopes(r.store)
    call4, fourth = again.send({**nxt, "thread": {"type": "continue", "previous_message_id": "msg_two"}})
    assert fourth["system"] == first["system"] and call4.scope == call.scope


def test_a_follow_up_that_sends_only_the_billing_header_gets_nothing_added(home):
    r = rig(home)
    call, _ = r.send({"model": "m", "stream": True, "system": system(), "thread": {"type": "create"},
                      "messages": [{"role": "user", "content": "hello"}]})
    r.answer(call, "msg_a")
    _, out = r.send({"model": "m", "stream": True, "system": [{"type": "text", "text": HEADER}],
                     "thread": {"type": "continue", "previous_message_id": "msg_a"},
                     "messages": [{"role": "user", "content": "Write a title for %s" % SECRET}]})
    assert out["system"] == [{"type": "text", "text": HEADER}] and SECRET not in json.dumps(out["messages"])


def test_a_conversation_that_began_before_the_tunnel_keeps_its_system_text_as_sent(home):
    r = rig(home)
    body = {"model": "m", "stream": True, "system": system(), "thread": {"type": "continue", "previous_message_id": "msg_from_before"},
            "messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "owner: %s" % SECRET}]}]}
    call, out = r.send(body)
    assert out["system"] == system()                                                            # the provider holds it as first sent
    blocks = out["messages"][0]["content"]
    assert blocks[0]["type"] == "tool_result" and SECRET not in json.dumps(blocks[0])            # the new turn is sealed all the same
    assert blocks[-1]["type"] == "text" and blocks[-1]["text"].startswith(gateway.GUIDE_NOTE)   # guide after the tool results, never before
    r.answer(call, "msg_next")
    call2, out2 = r.send({**body, "thread": {"type": "continue", "previous_message_id": "msg_next"},
                          "messages": [{"role": "user", "content": "and again %s" % SECRET}]})
    assert out2["system"] == system() and call2.scope == call.scope and gateway.GUIDE_NOTE not in json.dumps(out2["messages"])


def test_an_ordinary_apps_prompt_is_still_sealed_and_gets_the_guide_as_a_system_block(home):
    r = rig(home)
    body = {"model": "m", "system": "You help %s with invoices." % SECRET, "messages": [{"role": "user", "content": "hi"}]}
    assert not gateway.app_owns_system(body)
    _, out = r.send(body)
    assert SECRET not in json.dumps(out["system"]) and out["system"][-1]["text"] == gateway.FULL_GUIDE
    assert out["messages"][0]["content"] == "hi"


def test_profiles_are_unchanged():
    assert PROFILES["agent"]["standins"] is True
