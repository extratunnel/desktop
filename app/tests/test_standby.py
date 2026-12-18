# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Standby keeps Guard's proxy address answering while ExtraTunnel is closed: straight through after a deliberate
quit (the switch parked), refused after a crash, and out of the way the moment ExtraTunnel starts."""
import asyncio
import socket

from extratunnel import standby


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def ask(port, request):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(request)
    await w.drain()
    data = await asyncio.wait_for(r.read(4096), 5)
    w.close()
    return data


def test_open_marker_follows_park(home):
    assert not standby.passing_through()
    standby.mark_open(True)
    assert standby.passing_through()
    standby.mark_open(False)
    assert not standby.passing_through()


def test_release_without_a_standby_is_harmless(home):
    assert standby.release(free_port(), wait=0.1) is False


def test_after_a_crash_requests_are_refused_and_release_frees_the_port(home):
    port = free_port()

    async def go():
        sb = standby.Standby(port)
        task = asyncio.create_task(sb.run())
        await asyncio.sleep(0.3)
        refused = await ask(port, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        released = await asyncio.to_thread(standby.release, port, 2.0)
        with socket.socket() as s:                    # Guard can now bind the port
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", port))
        task.cancel()
        return refused, released

    refused, released = asyncio.run(go())
    assert refused.startswith(b"HTTP/1.1 503") and b"Open ExtraTunnel again" in refused
    assert released is True


def test_parking_the_switch_opens_the_standby(home, monkeypatch):
    from extratunnel import switch
    switch._standby_open(True)
    assert standby.passing_through()
    switch._standby_open(False)
    assert not standby.passing_through()
