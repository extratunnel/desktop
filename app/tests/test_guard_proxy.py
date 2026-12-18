# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The Guard proxy, run for real on a loopback port against a local stand-in for the internet.

Nothing here leaves the machine: every upstream connection is redirected to a local server.
"""
import asyncio
import json
import time
from types import SimpleNamespace

import pytest

from extratunnel import guard
from extratunnel.guard import catalogue, proxy as proxy_mod
from extratunnel.guard.events import EventLog
from extratunnel.guard.proxy import GuardProxy, split_hostport

# pytest-asyncio now prefers a conftest hook for choosing event loops; this file may not edit conftest.py.
# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = [pytest.mark.filterwarnings("ignore:Overriding the .event_loop_policy. fixture:pytest.PytestDeprecationWarning"),
              pytest.mark.usefixtures("enforce")]


def _loops():
    """Every async test in this file runs on plain asyncio and, when installed, on uvloop:
    `extratunnel serve` runs on uvloop, and the two differ in what create_connection accepts."""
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


class Rig:
    def __init__(self, ctx, proxy, upstream, seen):
        self.ctx, self.proxy, self.upstream, self.seen = ctx, proxy, upstream, seen
        self.port = proxy.port

    async def send(self, data, then=None, wait=3.0):
        """Send bytes to the proxy. Returns everything it sent back (after an optional second write)."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(data)
        try:
            await writer.drain()
        except ConnectionError:
            pass
        out = b""
        if then is not None:
            out = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), wait)
            if b" 200 " not in out.split(b"\r\n", 1)[0]:
                rest = await asyncio.wait_for(reader.read(), wait)
                writer.close()
                return out + rest
            writer.write(then)
            await writer.drain()
            writer.write_eof()
        try:
            out += await asyncio.wait_for(reader.read(), wait)
        except ConnectionError:
            pass
        writer.close()
        return out

    async def connect(self, host, port=443, payload=b"ping"):
        return await self.send(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: t\r\n\r\n" % (host, port, host, port)).encode(), payload)

    async def get(self, url, extra=""):
        host = url.split("/")[2]
        return await self.send(("GET %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n"
                                "Proxy-Authorization: Basic c2VjcmV0\r\nAccept: */*\r\n%s\r\n" % (url, host, extra)).encode())

    def events(self):
        rows = self.ctx.store.all("SELECT user_id, kind, detail FROM events WHERE kind='guard' ORDER BY id")
        return [json.loads(r["detail"]) for r in rows]

    def set(self, **cfg):
        catalogue.save(self.ctx.store, cfg)


@pytest.fixture()
async def rig(home):
    from extratunnel.store import Store
    guard.STATE.__init__()
    seen = []

    async def internet(reader, writer):
        """Stands in for every destination: answers HTTP requests, echoes anything else."""
        try:
            data = await reader.read(65536)
            if data.startswith((b"GET ", b"POST ")):
                seen.append(data)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            else:
                while data:
                    writer.write(b"echo:" + data)
                    await writer.drain()
                    data = await reader.read(65536)
            await writer.drain()
        finally:
            writer.close()

    upstream = await asyncio.start_server(internet, "127.0.0.1", 0)
    up_port = upstream.sockets[0].getsockname()[1]
    ctx = SimpleNamespace(store=Store(), heartbeats={})
    proxy = GuardProxy(ctx, "127.0.0.1", 0, fresh=lambda client: guard.extension_fresh(ctx, client))
    dialled = []

    async def dial(host, port):
        dialled.append((host, port))
        return await asyncio.open_connection("127.0.0.1", up_port)

    proxy._dial = dial
    await proxy.start()
    r = Rig(ctx, proxy, upstream, seen)
    r.dialled = dialled
    yield r
    await proxy.stop()
    upstream.close()
    ctx.store.close()


async def test_api_host_is_refused_with_a_plain_reason(rig):
    out = await rig.connect("api.openai.com")
    head, _, body = out.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 403 Forbidden")
    assert b"text/plain" in head and b"X-ET-Guard: block; class=api" in head
    assert b"api.openai.com" in body and b"gateway" in body
    assert rig.dialled == []                                   # no connection was opened towards the provider
    assert rig.events() == [{"host": "api.openai.com", "klass": "api", "action": "block", "count": 1}]


async def test_uncatalogued_host_passes_untouched_both_ways(rig):
    out = await rig.connect("example.org", payload=b"\x16\x03\x01 binary \x00\xff bytes")
    assert out.startswith(b"HTTP/1.1 200 Connection established\r\n\r\n")
    assert out.endswith(b"echo:\x16\x03\x01 binary \x00\xff bytes")
    assert rig.dialled == [("example.org", 443)]
    assert rig.events() == []                                  # not catalogued, so nothing is recorded


async def test_web_host_passes_only_with_a_fresh_extension_heartbeat(rig):
    assert (await rig.connect("claude.ai")).startswith(b"HTTP/1.1 403")
    rig.ctx.heartbeats["t_1"] = time.time() - 300             # stale
    assert (await rig.connect("claude.ai")).startswith(b"HTTP/1.1 403")
    rig.ctx.heartbeats["t_1"] = time.time() - 30              # fresh (< 90 s)
    out = await rig.connect("claude.ai")
    assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"echo:ping")
    assert (await rig.connect("chatgpt.com")).startswith(b"HTTP/1.1 200")
    # the extension being on never opens provider APIs or uncovered apps
    assert (await rig.connect("api.anthropic.com")).startswith(b"HTTP/1.1 403")
    assert (await rig.connect("www.perplexity.ai")).startswith(b"HTTP/1.1 403")
    rig.ctx.heartbeats["t_1"] = time.time() - 91
    assert (await rig.connect("claude.ai")).startswith(b"HTTP/1.1 403")
    actions = [(e["host"], e["action"]) for e in rig.events()]
    assert ("claude.ai", "block") in actions and ("claude.ai", "allow") in actions


async def test_open_chat_connections_are_closed_when_the_extension_goes_quiet(rig):
    """A tab opened while the extension was on must not keep its connection after the extension is switched off."""
    async def open_tunnel(host):
        reader, writer = await asyncio.open_connection("127.0.0.1", rig.port)
        writer.write(("CONNECT %s:443 HTTP/1.1\r\n\r\n" % host).encode())
        assert b" 200 " in await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
        writer.write(b"hi")
        assert await asyncio.wait_for(reader.readexactly(7), 3) == b"echo:hi"
        return reader, writer

    rig.ctx.heartbeats["t_1"] = time.time()
    chat = await open_tunnel("chatgpt.com")
    plain = await open_tunnel("example.org")
    assert rig.proxy.recheck_open() == 0                      # extension still on: nothing is touched
    chat[1].write(b"hi")
    assert await asyncio.wait_for(chat[0].readexactly(7), 3) == b"echo:hi"
    rig.ctx.heartbeats["t_1"] = time.time() - 120             # the extension stopped checking in
    assert rig.proxy.recheck_open() == 1
    assert await asyncio.wait_for(chat[0].read(), 3) == b""   # the chat connection is closed
    plain[1].write(b"hi")                                     # the ordinary one is not
    assert await asyncio.wait_for(plain[0].readexactly(7), 3) == b"echo:hi"
    assert ("chatgpt.com", "block") in [(e["host"], e["action"]) for e in rig.events()]
    # an admin blocking a class closes what is open in it, too; monitor mode closes nothing
    rig.ctx.heartbeats["t_1"] = time.time()
    chat = await open_tunnel("claude.ai")
    rig.set(mode="monitor", classes={"web": "block"})
    assert rig.proxy.recheck_open() == 0
    rig.set(mode="enforce", classes={"web": "block"})
    assert rig.proxy.recheck_open() == 1
    assert await asyncio.wait_for(chat[0].read(), 3) == b""
    assert rig.proxy._live == {}
    for _, writer in (chat, plain):
        writer.close()


async def test_the_periodic_check_runs_by_itself(rig):
    rig.proxy.recheck = 0.05
    await rig.proxy.stop()
    await rig.proxy.start()
    rig.port = rig.proxy.port
    rig.ctx.heartbeats["t_1"] = time.time()
    reader, writer = await asyncio.open_connection("127.0.0.1", rig.port)
    writer.write(b"CONNECT gemini.google.com:443 HTTP/1.1\r\n\r\n")
    assert b" 200 " in await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
    rig.ctx.heartbeats.clear()
    assert await asyncio.wait_for(reader.read(), 3) == b""
    writer.close()


async def test_blocked_plain_http_gets_the_block_page(rig):
    out = await rig.get("http://chatgpt.com/c/123?q=secret-question")
    head, _, body = out.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 403 Forbidden") and b"text/html" in head
    assert b"X-ET-Guard: block; class=web" in head and b"Content-Security-Policy: default-src 'none'" in head
    page = body.decode()
    assert "<!doctype html>" in page and "chatgpt.com" in page and "extension" in page
    assert "secret-question" not in page and "/c/123" not in page
    assert rig.seen == []


async def test_allowed_plain_http_is_forwarded_in_origin_form_without_proxy_headers(rig):
    out = await rig.get("http://example.org/some/page?x=1")
    assert out.startswith(b"HTTP/1.1 200 OK") and out.endswith(b"hello")
    sent = rig.seen[0].decode()
    assert sent.startswith("GET /some/page?x=1 HTTP/1.1\r\n")
    assert "Host: example.org" in sent and "Accept: */*" in sent and "Connection: close" in sent
    assert "Proxy-Connection" not in sent and "Proxy-Authorization" not in sent
    assert rig.dialled == [("example.org", 80)]


async def test_events_never_contain_paths_queries_or_bodies(rig):
    await rig.get("http://chatgpt.com/c/123?q=secret-question")
    await rig.send(b"POST http://api.openai.com/v1/chat/completions?key=sk-live HTTP/1.1\r\nHost: api.openai.com\r\n"
                   b"Authorization: Bearer sk-live\r\nContent-Length: 12\r\n\r\nmy salary is")
    await rig.connect("api.openai.com")
    rig.proxy.events.flush(everything=True)
    rows = rig.ctx.store.all("SELECT * FROM events")
    blob = json.dumps(rows)
    for secret in ("secret-question", "/c/123", "sk-live", "salary", "/v1/chat", "Bearer"):
        assert secret not in blob
    for e in rig.events():
        assert set(e) == {"host", "klass", "action", "count"}
    assert all(r["user_id"] is None for r in rows)


async def test_repeated_hits_collapse_into_counts(rig):
    for _ in range(7):
        assert (await rig.connect("api.openai.com")).startswith(b"HTTP/1.1 403")
    assert rig.events() == [{"host": "api.openai.com", "klass": "api", "action": "block", "count": 1}]
    assert rig.proxy.events.pending() == {("api.openai.com", "api", "block"): 6}
    rig.proxy.events.flush(everything=True)
    assert rig.events() == [{"host": "api.openai.com", "klass": "api", "action": "block", "count": 1},
                            {"host": "api.openai.com", "klass": "api", "action": "block", "count": 6}]
    from extratunnel.guard import events
    assert events.recent(rig.ctx.store)[0] == {"host": "api.openai.com", "klass": "api", "count": 7,
                                               "last": events.recent(rig.ctx.store)[0]["last"]}


def test_event_windows(home):
    from extratunnel.store import Store
    store, now = Store(), [1000.0]
    log = EventLog(store, window=60, clock=lambda: now[0])
    for t in (0, 1, 2, 59):
        now[0] = 1000 + t
        log.record("poe.com", "block", "block")
    now[0] = 1061                                              # the window has closed: counts are written, a new one opens
    log.record("poe.com", "block", "block")
    log.record("poe.com", "block", "monitor")                  # a different outcome is its own line
    counts = [json.loads(r["detail"])["count"] for r in store.all("SELECT detail FROM events ORDER BY id")]
    assert counts == [1, 3, 1, 1]
    now[0] = 1200
    log.flush()
    assert log.pending() == {} and log._open == {}


async def test_monitor_mode_lets_everything_through_and_logs_it(rig):
    rig.set(mode="monitor")
    out = await rig.connect("api.openai.com")
    assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"echo:ping")
    assert (await rig.get("http://chatgpt.com/")).startswith(b"HTTP/1.1 200 OK")
    # While Guard only watches, chat sites are allowed outright (the default class rule outside enforce), so only the
    # provider API is written down as something that would have been refused.
    assert [(e["host"], e["action"]) for e in rig.events()] == [("api.openai.com", "monitor"), ("chatgpt.com", "allow")]
    rig.set(mode="monitor", classes={"web": "require-extension"})          # an admin's own class rule still holds while watching
    assert (await rig.get("http://chatgpt.com/")).startswith(b"HTTP/1.1 200 OK")
    assert [(e["host"], e["action"]) for e in rig.events()][-1] == ("chatgpt.com", "monitor")


async def test_off_mode_passes_everything_and_records_nothing(rig):
    rig.set(mode="off")
    assert (await rig.connect("api.openai.com")).startswith(b"HTTP/1.1 200")
    assert rig.events() == []


async def test_settings_changes_apply_to_the_next_connection(rig):
    assert (await rig.connect("llm.intranet.example.com")).startswith(b"HTTP/1.1 200")
    rig.set(hosts={"llm.intranet.example.com": "api", "poe.com": "ignore", "*.poe.com": "ignore"})
    assert (await rig.connect("llm.intranet.example.com")).startswith(b"HTTP/1.1 403")
    assert (await rig.connect("poe.com")).startswith(b"HTTP/1.1 200")
    rig.set(classes={"api": "allow"})
    assert (await rig.connect("api.openai.com")).startswith(b"HTTP/1.1 200")


async def test_other_devices_get_catalogued_hosts_only(rig, monkeypatch):
    """A phone on the LAN: no open relay, web sites need a heartbeat from that same address."""
    monkeypatch.setattr(proxy_mod, "is_loopback", lambda addr: False)   # treat the test client as a remote device

    async def resolve(host, port):
        return {"claude.ai": ["160.79.104.10"], "internal.example.com": ["10.0.0.7"]}.get(host, ["93.184.216.34"])
    rig.proxy._resolve = resolve
    out = await rig.connect("example.org")
    assert out.startswith(b"HTTP/1.1 403") and b"catalogued AI hosts only" in out
    assert (await rig.connect("10.0.0.1", 22)).startswith(b"HTTP/1.1 403")
    assert (await rig.get("http://192.168.1.1/admin")).startswith(b"HTTP/1.1 403")
    assert (await rig.connect("api.openai.com")).startswith(b"HTTP/1.1 403")
    rig.ctx.heartbeats["someone-else"] = time.time()            # another person's extension must not open it
    monkeypatch.setattr(guard, "is_loopback", lambda addr: False)
    assert (await rig.connect("claude.ai")).startswith(b"HTTP/1.1 403")
    guard.note_heartbeat("127.0.0.1")                           # a heartbeat from this device's own address does
    assert (await rig.connect("claude.ai")).startswith(b"HTTP/1.1 200")
    assert rig.dialled[-1] == ("160.79.104.10", 443)            # connected to the resolved public address
    assert (await rig.connect("claude.ai", 8443)).startswith(b"HTTP/1.1 403")
    rig.set(hosts={"internal.example.com": "web"})              # a catalogued name that resolves to a private address
    out = await rig.connect("internal.example.com")
    assert out.startswith(b"HTTP/1.1 403") and b"public address" in out


async def test_malformed_and_odd_requests(rig):
    assert (await rig.send(b"NONSENSE\r\n\r\n")).startswith(b"HTTP/1.1 400")
    assert (await rig.send(b"CONNECT nohost HTTP/1.1\r\n\r\n", b"x")).startswith(b"HTTP/1.1 200")   # port defaults to 443
    assert (await rig.send(b"CONNECT :443 HTTP/1.1\r\n\r\n")).startswith(b"HTTP/1.1 400")
    assert (await rig.send(b"GET https://example.org/ HTTP/1.1\r\n\r\n")).startswith(b"HTTP/1.1 400")
    out = await rig.send(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 200 OK") and b"X-ET-Guard: proxy" in out
    out = await rig.connect("127.0.0.1", rig.port)             # the proxy will not loop into itself
    assert out.startswith(b"HTTP/1.1 403")
    assert (await rig.send(b"GET http://example.org/" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n")) == b""
    assert (await rig.connect("API.OpenAI.com.")).startswith(b"HTTP/1.1 403")
    assert (await rig.connect("[::1]", 9)).startswith(b"HTTP/1.1 200")


async def test_the_real_dialler_works_on_this_event_loop(rig):
    """No stand-in for the onward connection here: the proxy really connects, to the local stand-in server by name."""
    up_port = rig.upstream.sockets[0].getsockname()[1]
    rig.proxy._dial = GuardProxy._dial
    out = await rig.connect("localhost", up_port)
    assert out.startswith(b"HTTP/1.1 200 Connection established") and out.endswith(b"echo:ping")
    out = await rig.get("http://localhost:%d/x" % up_port)
    assert out.startswith(b"HTTP/1.1 200 OK") and out.endswith(b"hello")
    closed = rig.upstream.sockets[0].getsockname()[1] + 0
    rig.upstream.close()
    await rig.upstream.wait_closed()
    out = await rig.connect("localhost", closed)
    assert out.startswith(b"HTTP/1.1 502")


async def test_unreachable_destination_is_a_502(rig):
    async def dial(host, port):
        raise OSError("no route")
    rig.proxy._dial = dial
    out = await rig.connect("example.org")
    assert out.startswith(b"HTTP/1.1 502") and b"could not reach example.org" in out


def test_split_hostport():
    assert split_hostport("example.com:443", 443) == ("example.com", 443)
    assert split_hostport("example.com", 80) == ("example.com", 80)
    assert split_hostport("[2001:db8::1]:8443", 443) == ("2001:db8::1", 8443)
    for bad in (":443", "example.com:0", "example.com:99999", "example.com:abc"):
        with pytest.raises(ValueError):
            split_hostport(bad, 443)


async def test_start_and_stop_through_the_public_functions(home):
    from extratunnel.store import Store
    guard.STATE.__init__()
    ctx = SimpleNamespace(store=Store(), heartbeats={})
    assert await guard.start(ctx, host="127.0.0.1", port=0) is True
    assert guard.running() and guard.STATE.port > 0
    port = guard.STATE.port
    assert await guard.start(ctx, host="127.0.0.1", port=0) is True and guard.STATE.port == port   # second call is a no-op
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"CONNECT api.openai.com:443 HTTP/1.1\r\n\r\n")
    assert (await reader.read()).startswith(b"HTTP/1.1 403")
    writer.close()
    await guard.stop()
    assert not guard.running()
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", port)
    await guard.stop()                                           # stopping twice is fine


async def test_a_busy_port_does_not_crash_the_server(home, capsys):
    from extratunnel.store import Store
    guard.STATE.__init__()
    taken = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = taken.sockets[0].getsockname()[1]
    ctx = SimpleNamespace(store=Store(), heartbeats={})
    assert await guard.start(ctx, host="127.0.0.1", port=port) is False
    assert not guard.running() and "Could not listen" in guard.STATE.error
    assert "did not start" in capsys.readouterr().err
    taken.close()


async def test_listening_beyond_this_computer_warns(home, capsys, monkeypatch):
    """The warning is checked with a stand-in so the test itself never opens a port to the network."""
    from extratunnel.store import Store
    guard.STATE.__init__()

    class Quiet:
        running = True

        def __init__(self, ctx, host, port, **kw):
            self.host, self.port = host, port or 8788

        async def start(self):
            return self

        async def stop(self):
            pass

    monkeypatch.setattr(guard, "GuardProxy", Quiet)
    ctx = SimpleNamespace(store=Store(), heartbeats={})
    assert await guard.start(ctx, host="0.0.0.0", port=8788)
    err = capsys.readouterr().err
    assert "WARNING" in err and "0.0.0.0:8788" in err and "beyond this computer" in err and "no sign-in" in err
    await guard.stop()
    assert await guard.start(ctx, host="127.0.0.1", port=8788)
    assert capsys.readouterr().err == ""                         # no warning on loopback
    await guard.stop()
