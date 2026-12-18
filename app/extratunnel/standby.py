# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Standby: keeps Guard's proxy address answering while ExtraTunnel itself is closed.

Why: when ExtraTunnel connects in a way that sets HTTPS_PROXY for programs, every app started while it was connected
(a terminal, Claude Code, an editor) keeps that address for as long as it runs. Quitting ExtraTunnel takes the
setting off the computer, but those apps still hold it, so while ExtraTunnel was closed (or restarting for an update)
every request they made failed with "connection refused".

What it does: a small background service (macOS: a LaunchAgent) that holds the proxy port only while ExtraTunnel
does not. It never runs at the same time as Guard on the same port:
  * ExtraTunnel is open: Guard has the port; standby waits.
  * ExtraTunnel was closed on purpose (it parked its settings, see switch.park): standby passes traffic straight
    through, unprotected, exactly like an app started after quitting. Nothing breaks.
  * ExtraTunnel stopped without parking (a crash): standby refuses with a plain message, so nothing leaves unsealed.
  * ExtraTunnel starts: Guard asks standby to step aside (release()), standby closes the port and waits again.

Run:  extratunnel standby [--port 8788]      (the installed app runs it as `ExtraTunnel standby`)
"""
from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import sys
import time
import urllib.request

from .config import home

DEFAULT_PORT = 8788
RELEASE_PATH = "/__extratunnel/standby/release"
OPEN_FILE = "standby-open"        # written by switch.park (closed on purpose), removed by unpark
LABEL = "ai.extratunnel.standby"
CRASH_MESSAGE = (b"HTTP/1.1 503 ExtraTunnel stopped\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                 b"ExtraTunnel stopped unexpectedly, so this request was not sent. Open ExtraTunnel again.\r\n")


def mark_open(is_open: bool):
    """switch.park / unpark: tell standby whether ExtraTunnel was closed on purpose (pass traffic through)."""
    path = home() / OPEN_FILE
    if is_open:
        path.write_text(str(int(time.time())))
    elif path.exists():
        path.unlink()


def passing_through() -> bool:
    return (home() / OPEN_FILE).exists()


def release(port: int = DEFAULT_PORT, wait: float = 2.0) -> bool:
    """Called by Guard before it binds: ask a standby holding the port to step aside. True if one did."""
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                "http://127.0.0.1:%d%s" % (port, RELEASE_PATH), timeout=1) as r:
            if r.status != 200:
                return False
    except Exception:
        return False
    deadline = time.time() + wait
    while time.time() < deadline:                       # wait until the port is really free
        with contextlib.closing(socket.socket()) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                return True
            except OSError:
                time.sleep(0.05)
    return True


async def _pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


class Standby:
    def __init__(self, port=DEFAULT_PORT, host="127.0.0.1"):
        self.port, self.host = port, host
        self.server = None
        self.released = asyncio.Event()

    async def handle(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
        except Exception:
            writer.close()
            return
        line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split(" ")
        if len(parts) < 3:
            writer.close()
            return
        method, target = parts[0].upper(), parts[1]
        if target == "/__extratunnel/standby/ping":       # the app asking who holds its port
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\nConnection: close\r\n\r\nextratunnel-standby")
            await writer.drain()
            writer.close()
            return
        if target == RELEASE_PATH:                       # ExtraTunnel is starting: step aside
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
            writer.close()
            self.released.set()
            return
        if not passing_through():
            writer.write(CRASH_MESSAGE)
            await writer.drain()
            writer.close()
            return
        try:
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host.strip("[]"), int(port or 443)), 15)
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await writer.drain()
            else:                                        # plain http://host/path through a proxy
                from urllib.parse import urlsplit
                u = urlsplit(target)
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection(u.hostname, u.port or 80), 15)
                path = (u.path or "/") + ("?" + u.query if u.query else "")
                rest = head.split(b"\r\n", 1)[1]
                up_w.write(("%s %s %s\r\n" % (method, path, parts[2])).encode("latin-1") + rest)
                await up_w.drain()
        except Exception:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        await asyncio.gather(_pipe(reader, up_w), _pipe(up_r, writer))

    async def run(self):
        while True:
            try:
                self.server = await asyncio.start_server(self.handle, self.host, self.port)
            except OSError:                              # Guard (ExtraTunnel) has the port: wait
                await asyncio.sleep(1)
                continue
            self.released.clear()
            await self.released.wait()                   # held until ExtraTunnel asks for it back
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
            await asyncio.sleep(5)                       # give ExtraTunnel time to take the port


# ---------------------------------------------------------------------------- macOS LaunchAgent
def plist_path():
    return os.path.expanduser("~/Library/LaunchAgents/%s.plist" % LABEL)


def install(program=None, port=DEFAULT_PORT):
    """Install and start the LaunchAgent (macOS). `program`: the command that runs `standby` (default: this one)."""
    if sys.platform != "darwin":
        return False
    if program is None:
        program = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-m", "extratunnel"]
    args = "".join("<string>%s</string>" % a for a in program + ["standby", "--port", str(port)])
    plist = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
             "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>"
             "<key>Label</key><string>%s</string><key>ProgramArguments</key><array>%s</array>"
             "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>"
             "<key>EnvironmentVariables</key><dict><key>EXTRATUNNEL_HOME</key><string>%s</string></dict>"
             "<key>StandardErrorPath</key><string>%s</string></dict></plist>\n") % (
        LABEL, args, str(home()), str(home() / "standby.log"))
    path = plist_path()
    old = open(path).read() if os.path.exists(path) else None
    if old == plist:
        return True
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(plist)
    os.system("launchctl bootout gui/%d %s >/dev/null 2>&1" % (os.getuid(), path))
    os.system("launchctl bootstrap gui/%d %s >/dev/null 2>&1" % (os.getuid(), path))
    return True


def _cli(args):
    if args.install:
        print("installed" if install(port=args.port) else "only on macOS")
        return
    print("ExtraTunnel standby on 127.0.0.1:%d (waits while ExtraTunnel is open)" % args.port, file=sys.stderr)
    asyncio.run(Standby(args.port).run())


def register(sub):
    p = sub.add_parser("standby", help="keep the proxy address answering while ExtraTunnel is closed")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--install", action="store_true", help="install it as a background service (macOS)")
    p.set_defaults(fn=_cli)
