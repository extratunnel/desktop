# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Guard's routes on the ExtraTunnel server.

    GET  /proxy.pac                        no sign-in; the operating system fetches it
    GET  /api/guard/status                 signed-in user
    GET  /api/guard/hosts                  admin
    PUT  /api/guard/hosts                  admin (header X-ET: 1, like every other change in the app)
    GET  /api/guard/profile.mobileconfig   signed-in user

This module imports FastAPI, so it is only imported from guard.register().
"""
from __future__ import annotations

import logging
import re
import time

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, Response

from .. import guard
from .. import stance as stance_mod
from ..crypto import token_hash
from . import catalogue, events, pac, profile
from .proxy import is_loopback

log = logging.getLogger("extratunnel.guard")
COOKIE = "et_session"  # the same cookie server.py sets; kept in step with server.COOKIE
_HOSTNAME = re.compile(r"^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)$")


def request_host(request):
    """(host, port-or-None) from the Host header, or (None, None) if it is not a plain host name."""
    raw = (request.headers.get("host") or "").strip()
    host, port = raw, None
    if raw.startswith("["):
        host, _, rest = raw.partition("]")
        host, port = host + "]", rest[1:] if rest.startswith(":") else None
    elif ":" in raw:
        host, port = raw.rsplit(":", 1)
    if not _HOSTNAME.match(host or "") or (port and not port.isdigit()):
        return None, None
    return host, int(port) if port else None


def proxy_address(cat, host=None) -> str:
    """The proxy address to write into the PAC for a client that reached the gateway as ``host``."""
    if cat.advertise:
        return cat.advertise
    bound, port = guard.STATE.host, guard.STATE.port
    bare = (host or "").strip("[]")
    if is_loopback(bound) or bound == "localhost":
        return "127.0.0.1:%d" % port
    if not host or is_loopback(bare) or bare == "localhost":
        if bound in ("0.0.0.0", "::"):
            return "127.0.0.1:%d" % port
        return "%s:%d" % ("[%s]" % bound if ":" in bound else bound, port)
    return "%s:%d" % (host, port)


def install(app, ctx):
    if getattr(app.state, "guard_installed", False):
        return
    app.state.guard_installed = True

    first = len(app.router.routes)

    def get(path, **kw):
        return lambda fn: (app.add_api_route(path, fn, methods=["GET"], **kw), fn)[1]

    def put(path, **kw):
        return lambda fn: (app.add_api_route(path, fn, methods=["PUT"], **kw), fn)[1]

    def session_user(request: Request):
        raw = request.cookies.get(COOKIE)
        if not raw:
            return None
        row = ctx.store.one("SELECT user_id, expires FROM sessions WHERE id_hash=?", (token_hash(raw),))
        if not row or row["expires"] < time.time():
            return None
        user = ctx.store.one("SELECT id,email,name,role,created,disabled FROM users WHERE id=?", (row["user_id"],))
        return user if user and not user["disabled"] else None

    def need_user(request: Request):
        user = session_user(request)
        if not user:
            raise HTTPException(401, "Sign in first.")
        return user

    def need_admin(request: Request):
        user = need_user(request)
        if user["role"] != "admin":
            raise HTTPException(403, "Only an admin can do this.")
        return user

    def base_url(request: Request):
        host, port = request_host(request)
        if not host:
            return None
        return "%s://%s%s" % (request.url.scheme, host, ":%d" % port if port else "")

    def learn_gateway(request: Request):
        """Remember which port the gateway answers on, for the link on the block page."""
        server = request.scope.get("server")
        if server and isinstance(server[1], int) and server[1] > 0:
            guard.STATE.gateway_port = server[1]

    @get("/proxy.pac", include_in_schema=False)
    async def proxy_pac(request: Request):
        learn_gateway(request)
        cat = catalogue.current(ctx.store)
        host, _ = request_host(request)
        # Disconnected (paused) means off: the rules then send nothing to the proxy at all.
        paused = bool((ctx.store.get_setting("switch") or {}).get("paused"))
        body = pac.render(cat, proxy_address(cat, host), paused=paused)
        return Response(body, media_type=pac.CONTENT_TYPE, headers={"Cache-Control": "no-cache"})

    @get("/api/guard/status")
    async def guard_status(request: Request):
        need_user(request)
        learn_gateway(request)
        cat = catalogue.current(ctx.store)
        client = request.client.host if request.client else None
        age = guard.heartbeat_age(ctx, client)
        waiting = guard.STATE.proxy.events.pending() if guard.STATE.proxy else {}
        blocks = events.recent(ctx.store, 24, ("block",), 20, waiting)
        would = events.recent(ctx.store, 24, ("monitor",), 20, waiting)
        host, _ = request_host(request)
        base = base_url(request)
        bound = guard.STATE.host
        return {
            "mode": cat.mode, "classes": cat.class_modes, "mode_setting": cat.mode_setting,
            "stance": stance_mod.read(ctx.store),
            "proxy": {"running": guard.running(), "host": bound, "port": guard.STATE.port,
                      "beyond_this_computer": not (is_loopback(bound) or bound == "localhost"),
                      "error": guard.STATE.error},
            "extension": {"fresh": age is not None and age < catalogue.HEARTBEAT_FRESH,
                          "seconds_since_heartbeat": None if age is None else int(age),
                          "fresh_within": catalogue.HEARTBEAT_FRESH},
            "pac_url": base + "/proxy.pac" if base else None,
            "proxy_address": proxy_address(cat, host),
            "blocks": {"hours": 24, "total": sum(b["count"] for b in blocks), "by_host": blocks},
            "would_block": {"hours": 24, "total": sum(b["count"] for b in would), "by_host": would},
            "catalogue": {"version": cat.builtin.get("version"), "patterns": cat.counts(), "overrides": len(cat.overrides)},
        }

    def hosts_view():
        cat = catalogue.current(ctx.store)
        data = cat.builtin
        entries = []
        for entry in data["entries"]:
            hosts = [{"host": h, "class": (cat.overrides.get(h) or entry["class"])} for h in entry["hosts"]]
            entries.append({"name": entry["name"], "class": entry["class"], "hosts": hosts,
                            "sources": [data["sources"].get(s, s) for s in entry.get("src", [])],
                            "note": entry.get("note", "")})
        return {"mode": cat.mode, "classes": cat.class_modes, "overrides": cat.overrides, "advertise": cat.advertise,
                # what an admin chose here, apart from what the stance gives: "follow" and {} when nothing was chosen
                "mode_setting": cat.mode_setting, "class_settings": cat.class_overrides, "stance": stance_mod.read(ctx.store),
                "modes": list(catalogue.MODES) + [catalogue.FOLLOW], "class_modes": list(catalogue.CLASS_MODES),
                "catalogue": {"version": data.get("version"), "entries": entries,
                              "left_direct": data.get("left_direct", []), "not_enforceable": data.get("not_enforceable", []),
                              "consider": data.get("consider", [])}}

    @get("/api/guard/hosts")
    async def get_hosts(request: Request):
        need_admin(request)
        return hosts_view()

    @put("/api/guard/hosts")
    async def put_hosts(request: Request):
        user = need_admin(request)
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Send a JSON object."}, status_code=400)
        merged = catalogue.settings(ctx.store)
        for key in ("mode", "hosts", "advertise"):
            if key in body:
                merged[key] = body[key]
        if "classes" in body:
            if not isinstance(body["classes"], dict):
                return JSONResponse({"error": "classes must be an object."}, status_code=400)
            merged["classes"] = {**merged["classes"], **body["classes"]}
        cfg, problems = catalogue.clean(merged)
        if problems:
            return JSONResponse({"error": "Nothing was changed. " + " ".join(problems), "problems": problems}, status_code=400)
        ctx.store.set_setting(catalogue.SETTING, cfg)
        if guard.STATE.proxy is not None:
            guard.STATE.proxy.rules_changed()
        ctx.store.event("guard_changed", user["id"], mode=cfg["mode"], classes=cfg["classes"], overrides=len(cfg["hosts"]))
        return hosts_view()

    @get("/api/guard/profile.mobileconfig")
    async def mobileconfig(request: Request, kind: str = "global", ssid: str = "", encryption: str = "Any"):
        need_user(request)
        base = base_url(request)
        host, _ = request_host(request)
        if not base:
            return JSONResponse({"error": "Open ExtraTunnel by its host name or address and try again."}, status_code=400)
        bare = host.strip("[]")
        if kind != "mac" and (is_loopback(bare) or bare == "localhost"):
            return JSONResponse({"error": "This profile would point the phone at itself. Open ExtraTunnel by the address "
                                          "other devices use to reach this computer (for example http://192.168.1.20:8787), "
                                          "then download the profile again."}, status_code=400)
        cat = catalogue.current(ctx.store)
        try:
            data = profile.build(base + "/proxy.pac", kind=kind, fallback=cat.mode != "enforce", ssid=ssid, encryption=encryption)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return Response(data, media_type=profile.CONTENT_TYPE,
                        headers={"Content-Disposition": 'attachment; filename="%s"' % profile.filename(kind),
                                 "Cache-Control": "no-store"})

    # Put Guard's routes ahead of the web app's catch-all, wherever register() was called from.
    added = app.router.routes[first:]
    del app.router.routes[first:]
    app.router.routes[0:0] = added

    # Note which address each extension heartbeat came from, so that a phone or a second laptop is not
    # let through to chat sites because somebody else's extension is on.
    try:
        @app.middleware("http")
        async def guard_heartbeats(request: Request, call_next):
            response = await call_next(request)
            if request.url.path == "/api/x/status" and response.status_code == 200 and request.client:
                guard.note_heartbeat(request.client.host)
            return response
    except RuntimeError:  # the app has already started; per-device heartbeats are then unavailable
        log.warning("Guard was registered after the app started; other devices will not be matched to their extension.")
