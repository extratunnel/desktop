# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Guard: watches AI calls that skip the tunnel, and refuses them when ExtraTunnel is set to Enforce.

What it does follows the installation's stance (stance.py) unless an admin sets Guard's own mode: under Observe and
Protect it records what it would refuse and refuses nothing; under Enforce every AI call either goes through the
tunnel or gets blocked.

How it fits together (details in app/GUARD.md):

    hosts.json + admin settings   the catalogue of AI hosts, in three classes (web, api, block)
    GET /proxy.pac                tells the operating system: AI hosts -> Guard proxy, the rest -> direct
    the proxy (127.0.0.1:8788)    allows or refuses each connection by host name; never opens TLS

What the server calls:

    guard.register(app, ctx)                              add the routes (once, anywhere in create_app)
    await guard.start(ctx, host="127.0.0.1", port=8788)   run the proxy in the server's event loop
    await guard.stop()

Importing this package is cheap: FastAPI is only imported inside register().
"""
from __future__ import annotations

import logging
import asyncio
import sys
import time

from . import catalogue
from .catalogue import HEARTBEAT_FRESH
from .proxy import GuardProxy, is_loopback

log = logging.getLogger("extratunnel.guard")
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8788
LAN_WARNING = ("Guard proxy is listening on %s:%d, beyond this computer. Any device that can reach this address can "
               "connect to it. It has no sign-in and adds no encryption of its own. For other devices it relays "
               "catalogued AI hosts only. Use it on a network you trust, or put a firewall rule in front of it.")


class _State:
    def __init__(self):
        self.ctx = None
        self.proxy = None
        self.host, self.port = DEFAULT_HOST, DEFAULT_PORT
        self.gateway_url = None     # the gateway's address, if start() was told it
        self.gateway_port = None    # else the port the gateway was seen answering on (see routes.py)
        self.ip_beats = {}          # client address -> time of its last extension heartbeat (see routes.py)
        self.error = None           # why the proxy is not running, if start() failed


STATE = _State()


def running() -> bool:
    return bool(STATE.proxy and STATE.proxy.running)


def heartbeat_age(ctx, client=None, now=None):
    """Seconds since the extension last checked in, or None. For this computer any heartbeat counts.
    For another device only a heartbeat that came from that device's address counts."""
    now = now or time.time()
    if client and not is_loopback(client):
        seen = STATE.ip_beats.get(client)
    else:
        beats = getattr(ctx, "heartbeats", None) or {}
        seen = max(beats.values()) if beats else None
    return None if seen is None else max(0.0, now - seen)


def extension_fresh(ctx, client=None, now=None) -> bool:
    age = heartbeat_age(ctx, client, now)
    return age is not None and age < HEARTBEAT_FRESH


def note_heartbeat(client, now=None):
    """Remember which address an extension heartbeat came from."""
    if not client:
        return
    now = now or time.time()
    STATE.ip_beats[client] = now
    if len(STATE.ip_beats) > 5000:
        for addr, seen in list(STATE.ip_beats.items()):
            if now - seen > HEARTBEAT_FRESH:
                del STATE.ip_beats[addr]


def gateway_address(local=None) -> str:
    """Where a blocked person should go instead. ``local`` is this computer's address as their device sees it."""
    from ..config import DEFAULT_PORT as GATEWAY_PORT
    if STATE.gateway_url:
        return STATE.gateway_url
    host = "localhost" if not local or is_loopback(local) else ("[%s]" % local if ":" in local else local)
    return "http://%s:%d" % (host, STATE.gateway_port or GATEWAY_PORT)


def register(app, ctx):
    """Add Guard's routes to the FastAPI app. Safe to call from anywhere in create_app, and more than once."""
    from .routes import install
    STATE.ctx = ctx
    install(app, ctx)


async def start(ctx, host=DEFAULT_HOST, port=DEFAULT_PORT, gateway_url=None) -> bool:
    """Start the proxy in the running event loop. Returns False (and logs why) if the port cannot be opened,
    so that the server still starts; in enforce mode AI hosts then fail closed until the proxy is back."""
    if running():
        return True
    STATE.ctx, STATE.host, STATE.port, STATE.error = ctx, host, int(port), None
    if gateway_url:
        STATE.gateway_url = gateway_url.rstrip("/")
    proxy = GuardProxy(ctx, host, int(port), fresh=lambda client: extension_fresh(ctx, client), gateway_url=gateway_address)
    try:                                   # the standby service (standby.py) holds the port while ExtraTunnel is closed
        from .. import standby
        await asyncio.to_thread(standby.release, int(port))
    except Exception:
        pass
    try:
        await proxy.start()
    except OSError as exc:
        STATE.error = "Could not listen on %s:%s (%s)." % (host, port, exc.strerror or exc)
        log.error("Guard proxy did not start. %s", STATE.error)
        print("Guard proxy did not start. %s" % STATE.error, file=sys.stderr)
        return False
    STATE.proxy, STATE.port = proxy, proxy.port
    if not (is_loopback(host) or host == "localhost"):
        log.warning(LAN_WARNING, host, proxy.port)
        print("WARNING: " + LAN_WARNING % (host, proxy.port), file=sys.stderr)
    return True


async def stop():
    proxy, STATE.proxy = STATE.proxy, None
    if proxy:
        await proxy.stop()


__all__ = ["register", "start", "stop", "running", "extension_fresh", "catalogue", "DEFAULT_HOST", "DEFAULT_PORT"]
