# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The interceptor under the default stance, Protect, and under Observe (stance.py; intercept/engine.py).

The same rig as test_intercept_proxy.py: the Guard proxy on a loopback port, a real TLS client behind it and a
local stand-in for the providers and chat sites in front of it. Those tests ask for the stance Enforce; these do
not, so they see what the product does by default:

    * nothing gets a refusal from the tunnel: what cannot be sealed is sent on as written and written down
    * a chat site is not opened until the owner switches it on; one that is on never stops a message
    * a connection that is open is not cut when sealing stops; what is left on it passes untouched

No real site or provider is contacted.
"""
import asyncio
import json

import pytest

from extratunnel import stance
from extratunnel.guard import catalogue
from test_intercept_page import FORM, PAGE, UPDATES, form, hello, sent_to, site  # noqa: F401  (fixtures)
from test_intercept_proxy import NAME, PLANTED, SECRET, clean, event_loop_policy, rig  # noqa: F401  (fixtures)

pytestmark = pytest.mark.filterwarnings("ignore:Overriding the .event_loop_policy. fixture:pytest.PytestDeprecationWarning")


def let_through(rig):
    rows = rig.ctx.store.all("SELECT detail FROM events WHERE kind='let_through' ORDER BY id")
    return [json.loads(r["detail"]) for r in rows]


def forgiving(rig):
    """The stand-in provider answers a request it does not understand with an echo, as a real one answers with an
    error of its own: either way the request arrived, which is what these tests look at."""
    inner = rig.up._answer

    async def answer(writer, method, target, headers, raw):
        try:
            return await inner(writer, method, target, headers, raw)
        except (KeyError, TypeError, ValueError, IndexError, AttributeError):
            try:
                body = json.loads(raw)
            except ValueError:
                body = None
            return await rig.up._send(writer, {"ok": True, "echo": body})
    rig.up._answer = answer


async def local_internet(monkeypatch, rig):
    """Everything the proxy would relay unread goes to a local echo instead of the internet."""
    async def echo(reader, writer):
        data = await reader.read(100)
        writer.write(b"raw:" + data)
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def dial(host, _port):
        return await asyncio.open_connection("127.0.0.1", port)
    monkeypatch.setattr(rig.proxy, "_dial", dial)
    return server


# ----------------------------------------------------------------------------- provider APIs
async def test_nothing_is_refused_what_cannot_be_sealed_is_sent_as_written_and_written_down(rig):
    forgiving(rig)
    assert rig.it.stance() == "protect" and not rig.it.strict()
    calls = (("https://api.openai.com/v1/embeddings", {"input": SECRET}, "refuse:"),               # content the tunnel cannot seal
             ("https://api.openai.com/v1/some/new/endpoint", {"prompt": SECRET}, "unknown"),       # an endpoint nobody taught it
             ("https://api.anthropic.com/v1/messages/batches", {"requests": []}, "refuse:"),
             ("https://api.anthropic.com/api/event_logging/batch", {"events": [1]}, "refuse:"),    # Claude Code's usage reporting
             ("https://api.openai.com/v1/chat/completions", {"prompt": "no messages here"}, "unsealable:openai-chat"))
    async with rig.client() as c:
        for url, body, _rule in calls:
            r = await c.post(url, json=body)
            assert r.status_code == 200 and r.json() == {"ok": True, "echo": body}, (url, r.status_code, r.text)
            assert json.loads(rig.up.seen[-1]["body"]) == body and rig.up.seen[-1]["target"] == url.split(".com", 1)[1]
            assert "x-extratunnel" not in r.headers
    assert rig.it.totals["refused"] == 0 and rig.it.totals["let_through"] == 5 and rig.it.totals["sealed"] == 0
    assert rig.it.status()["hosts"]["let_through"] == ["api.anthropic.com", "api.openai.com"]
    notes = let_through(rig)
    assert [n["host"] for n in notes] == ["api.openai.com", "api.openai.com", "api.anthropic.com", "api.openai.com"]     # usage reporting is not noted each time
    assert all(n["stance"] == "protect" and not any(p in json.dumps(n) for p in PLANTED) for n in notes)                # never content
    feed = [e for e in rig.ctx.svc.live if e["verdict"] == "let through"]
    assert len(feed) == 4 and all("not sealed" in e["why"] and e["receipt"] is None for e in feed)
    assert rig.receipts() == []                                                    # nothing was sealed, so there is nothing to certify


async def test_a_request_the_tunnel_knows_is_still_sealed_and_a_failed_check_does_not_stop_it(rig, monkeypatch):
    r = await rig.post("https://api.openai.com/v1/chat/completions", {"model": "gpt-test", "messages": [{"role": "user", "content": SECRET}]})
    assert r.status_code == 200 and clean(rig.up.bodies()) and r.json()["choices"][0]["message"]["content"] == "You wrote: " + SECRET
    import extratunnel.tunnel as t
    monkeypatch.setattr(t.TunnelService, "_repair", staticmethod(lambda vault, text, bad: (text, [])))
    monkeypatch.setattr(t, "violations", lambda payload, policy=None: ["something"])
    r = await rig.post("https://api.anthropic.com/v1/messages", {"model": "claude-test", "max_tokens": 9, "messages": [{"role": "user", "content": "And " + SECRET}]})
    assert r.status_code == 200 and clean(rig.up.bodies())                         # sent, in its sealed form
    receipt = rig.receipts()[-1]
    assert receipt["verdict"] == "pass" and receipt["violations"] and "outbound check" in receipt["notes"][0]
    assert rig.it.totals["blocked"] == 0 and rig.it.totals["refused"] == 0


async def test_a_websocket_to_a_provider_is_relayed_not_refused(rig):
    reader, writer = (await rig.connect("api.openai.com"))[1:]
    await writer.start_tls(rig.trust, server_hostname="api.openai.com")
    writer.write(b"GET /v1/realtime?model=x HTTP/1.1\r\nHost: api.openai.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    assert head.startswith(b"HTTP/1.1 101")
    writer.write(b"frame")
    assert await asyncio.wait_for(reader.read(100), 5) == b"echo:frame"            # bytes both ways, unread
    writer.close()
    assert rig.it.totals["let_through"] == 1 and let_through(rig)[0]["rule"] == "websocket"


async def test_a_request_too_large_to_seal_is_streamed_on(rig, monkeypatch):
    from extratunnel.intercept import adapters
    monkeypatch.setattr(adapters, "MAX_BODY", 2000)
    big = {"model": "gpt-test", "messages": [{"role": "user", "content": "x" * 5000}]}

    async def chunks():
        data = json.dumps(big).encode()
        for i in range(0, len(data), 700):
            yield data[i:i + 700]
    async with rig.client() as c:
        r = await c.post("https://api.openai.com/v1/chat/completions", json=big)                        # its length is known up front
        assert r.status_code == 200 and json.loads(rig.up.seen[-1]["body"]) == big
    assert rig.it.totals["let_through"] == 1 and let_through(rig)[0]["rule"] == "too-large"


# ----------------------------------------------------------------------------- observe
async def test_under_observe_requests_leave_as_written_and_receipts_say_what_would_have_been_swapped(rig):
    stance.write(rig.ctx.store, "observe")
    rig.ctx.apply_stance()
    rig.it.refresh()
    body = {"model": "claude-test", "max_tokens": 50, "stream": True, "messages": [{"role": "user", "content": SECRET}]}
    raw = json.dumps(body, indent=3).encode()
    async with rig.client() as c:
        r = await c.post("https://api.anthropic.com/v1/messages", content=raw, headers={"content-type": "application/json"})
        assert r.status_code == 200 and rig.up.seen[-1]["body"] == raw             # byte for byte
        text = "".join(json.loads(b.split("data: ", 1)[1])["delta"]["text"] for b in r.text.split("\n\n") if b.startswith("event: content_block_delta"))
        assert text == "You wrote: " + SECRET
        r = await c.post("https://api.openai.com/v1/embeddings", json={"input": SECRET})
        assert r.status_code == 200
    receipt = rig.receipts()[-1]
    assert receipt["stance"] == "observe" and receipt["sealed"] == {} and receipt["verdict"] == "pass"
    assert receipt["would_seal"] and sum(receipt["would_seal"].values()) >= 4 and not any(p in json.dumps(receipt) for p in PLANTED)
    assert rig.it.totals["observed"] == 1 and rig.it.totals["sealed"] == 0 and rig.it.totals["refused"] == 0


# ----------------------------------------------------------------------------- chat sites
async def test_a_chat_site_is_not_opened_until_it_is_switched_on(rig, monkeypatch):
    server = await local_internet(monkeypatch, rig)
    assert rig.it.settings()["sites"] == {"chatgpt": False, "claude": False, "gemini": False}
    for host in ("chatgpt.com", "claude.ai", "gemini.google.com", "ws.chatgpt.com", "downloads.claude.ai"):
        assert rig.it.wants(host, "web", True, allowed=True) is None
        head, reader, writer = await rig.connect(host)
        assert b" 200 " in head, (host, head)                                      # not refused, although no extension is checking in
        writer.write(b"\x16\x03\x01 tls")
        assert await asyncio.wait_for(reader.read(100), 5) == b"raw:\x16\x03\x01 tls"       # relayed byte for byte: not opened, nothing added
        writer.close()
    # an AI address that cannot be sealed (Bedrock, Cursor) is written down as one Guard would refuse, and let through
    for host in ("bedrock-runtime.us-east-1.amazonaws.com", "api2.cursor.sh"):
        head, _, writer = await rig.connect(host)
        assert b" 200 " in head, (host, head)
        writer.close()
    server.close()
    rig.proxy.events.flush(everything=True)
    events = {(json.loads(r["detail"])["host"], json.loads(r["detail"])["action"])
              for r in rig.ctx.store.all("SELECT detail FROM events WHERE kind='guard'")}
    assert ("chatgpt.com", "allow") in events and ("bedrock-runtime.us-east-1.amazonaws.com", "monitor") in events
    assert not any(action == "block" for _, action in events)
    assert rig.it.totals["sealed"] == 0 and rig.it.totals["passed"] == 0


async def test_a_site_that_is_on_never_stops_a_message(site):
    rig = site
    forgiving(rig)
    typed = form(SECRET)
    async with rig.client() as c:
        # a page that was open before ExtraTunnel was ready has no helper: its message goes as typed, not sealed
        r = await c.post(UPDATES, content=typed, headers={**FORM, **PAGE})
        assert r.status_code == 200 and sent_to(rig, "/unauth-mweb/conversation/updates")[-1]["body"].decode() == typed
        # once the page has its helper and checks in, the message is sealed
        await hello(c)
        r = await c.post(UPDATES, content=typed, headers={**FORM, **PAGE})
        assert r.status_code == 200 and r.headers["x-extratunnel-receipt"] and clean(sent_to(rig, "/unauth-mweb/conversation/updates")[-1]["body"].decode())
        # a form that is not the known one, an upload, a message from a signed-in page (a part that is off): all sent as they are
        r = await c.post(UPDATES, json={"prompt": SECRET}, headers=PAGE)
        assert r.status_code == 200 and json.loads(rig.up.seen[-1]["body"]) == {"prompt": SECRET}
        r = await c.post("https://chatgpt.com/backend-api/files", content=b"\x89PNG....", headers={"content-type": "image/png", **PAGE})
        assert r.status_code == 200 and rig.up.seen[-1]["body"] == b"\x89PNG...."
        signed_in = {"action": "next", "messages": [{"author": {"role": "user"}, "content": {"content_type": "text", "parts": [SECRET]}}]}
        r = await c.post("https://chatgpt.com/backend-api/f/conversation", json=signed_in, headers=PAGE)
        assert r.status_code == 200 and json.loads(rig.up.seen[-1]["body"]) == signed_in
        # the backstop reads the page's other requests and stops none of them
        r = await c.post("https://chatgpt.com/backend-api/drafts", json={"draft": "Write to " + NAME + " at m.oyelaran@fernhill-logistics.com"}, headers=PAGE)
        assert r.status_code == 200
        assert (await hello(c)).json()["notes"] == []                              # and the page is shown no "stopped" banner
    pages = rig.it.status()["pages"]["chatgpt"]
    assert pages["stopped"] == 0 and pages["sealed"] == 1 and pages["let_through"] == 3 and pages["would_stop"] >= 1
    assert pages["let_through_why"] and "not recognise" in pages["let_through_why"]     # the form it did not know, said on the tile
    rules = [n["rule"] for n in let_through(rig)]
    assert "page" in rules and any(r.startswith("unsealable:") for r in rules) and any(r.startswith("backstop:") for r in rules)
    assert rig.it.totals["refused"] == 0


async def test_only_the_site_that_is_on_is_opened_when_provider_apis_are_left_alone(rig, monkeypatch):
    server = await local_internet(monkeypatch, rig)
    rig.set(sites={"chatgpt": True}, apis=False)                                   # what the Switch sets when tools are connected by address
    assert rig.it.wants("chatgpt.com", "web", True) is not None
    assert rig.it.wants("api.openai.com", "api", True) is None and rig.it.wants("api.anthropic.com", "api", True) is None
    assert rig.it.relays("ws.chatgpt.com", "web") and rig.it.relays("ab.chatgpt.com", "web")       # the page's own helpers pass under Enforce too
    head, reader, writer = await rig.connect("api.openai.com")
    assert b" 200 " in head
    writer.write(b"\x16\x03\x01 tls")
    assert await asyncio.wait_for(reader.read(100), 5) == b"raw:\x16\x03\x01 tls"                   # a provider API: relayed unread
    writer.close()
    server.close()
    async with rig.client() as c:
        assert (await c.get("https://chatgpt.com/backend-api/me")).status_code == 200                # the site that is on: opened
    assert rig.it.status()["apis"] is False


# ----------------------------------------------------------------------------- toggling does not cut work in flight
async def test_an_open_connection_is_not_cut_when_sealing_stops_and_passes_untouched_from_then_on(rig):
    body = {"model": "gpt-test", "messages": [{"role": "user", "content": SECRET}]}
    async with rig.client() as c:
        r = await c.post("https://api.openai.com/v1/chat/completions", json=body)
        assert r.status_code == 200 and clean(rig.up.seen[-1]["body"].decode())
        live = dict(rig.proxy._live)
        assert len(live) == 1
        rig.ctx.store.set_setting("switch", {"on": False, "paused": True})         # Disconnect
        rig.set(on=False)
        rig.proxy.mode_changed()
        await asyncio.sleep(0.05)
        assert dict(rig.proxy._live) == live and not any(t.cancelled() for t in live)      # the connection is still there
        assert rig.proxy.recheck_open() == 0
        r = await c.post("https://api.openai.com/v1/chat/completions", json=body)          # the same connection, used again
        assert r.status_code == 200 and json.loads(rig.up.seen[-1]["body"]) == body        # as written: off means off
        assert "x-extratunnel-receipt" not in r.headers and rig.it.recent[-1]["rule"] == "off"
        assert len(rig.proxy._live) == 1
        rig.ctx.store.set_setting("switch", {"on": True, "paused": False})         # Connect again
        rig.set(on=True)
        rig.proxy.mode_changed()
        r = await c.post("https://api.openai.com/v1/chat/completions", json=body)
        assert r.status_code == 200 and clean(rig.up.seen[-1]["body"].decode()) and dict(rig.proxy._live) == live      # sealed again, never cut
    assert len(rig.receipts()) == 2


async def test_under_enforce_coming_back_on_closes_what_was_opened_unread(enforce, rig):
    cancelled = []

    class Task:
        def cancel(self):
            cancelled.append(1)
    rig.proxy._live[Task()] = ("api.anthropic.com", "127.0.0.1")
    from extratunnel import switch
    sw = switch.Switch(rig.ctx.store, system=switch.SandboxSystem())
    from extratunnel import guard
    guard.STATE.proxy = rig.proxy
    try:
        sw._proxy_mode_changed()                                                   # pausing: nothing is cut, whatever the stance
        await asyncio.sleep(0)
        assert cancelled == []
        sw._proxy_mode_changed(resumed=True)                                       # sealing back on, strictly: connections start afresh
        await asyncio.sleep(0.05)
        assert cancelled == [1]
    finally:
        guard.STATE.proxy = None
        rig.proxy._live.clear()
    assert catalogue.current(rig.ctx.store).mode == "enforce"
