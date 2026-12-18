# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Interception: seal AI traffic on this device without any per-tool setting.

How it fits together (details in app/INTERCEPT.md):

    ca.py         the device certificate authority: a root limited to AI host names, leaf certificates per host
    routes.py     which (host, method, path) is sealed, passed or refused, with sources
    adapters.py   the adapters for the public API formats (Anthropic, OpenAI chat and responses, Gemini)
    gemini.py     Google's native Gemini JSON, plain and streamed
    sites.py      adapters for chatgpt.com, claude.ai and gemini.google.com (each off until the owner switches it on)
    page.py       those sites with no browser add-on: the helper the tunnel adds to the page, and the backstop
    learn.py      learn mode: records request and reply shapes on those sites, never content
    whoami.py     which app owns a connection
    engine.py     the interceptor the Guard proxy hands a CONNECT tunnel to

What other parts call:

    intercept.attach(ctx, proxy_port)    the Guard proxy does this when it starts; returns the Interceptor
    await intercept.detach(interceptor)  ... and this when it stops
    intercept.register(app, ctx)         add the routes under /api/intercept (the Switch calls this; calling it
                                         again from create_app is harmless)
    intercept.current()                  the running Interceptor, or None

Interception does nothing until the setting "intercept" says on. The Switch sets that when an admin has chosen
the intercept way for coding tools, or when a chat site is switched on. What a request that cannot be handled
gets (a refusal, or being sent on as written) depends on the stance (stance.py).
Importing this package is cheap: cryptography, h11 and httpx load only when the engine is first needed.
"""
from __future__ import annotations

import logging

log = logging.getLogger("extratunnel.intercept")


class _State:
    def __init__(self):
        self.interceptor = None
        self.error = None


STATE = _State()


def current():
    return STATE.interceptor


def attach(ctx, proxy_port=None):
    """Make the interceptor for a Guard proxy that is starting. None (with the reason kept) if a package is missing."""
    try:
        from .engine import Interceptor
        import cryptography  # noqa: F401
    except ImportError as exc:
        STATE.error = "Interception is not available: %s." % exc
        log.warning(STATE.error)
        return None
    STATE.interceptor, STATE.error = Interceptor(ctx, proxy_port=proxy_port), None
    return STATE.interceptor


async def detach(interceptor):
    if STATE.interceptor is interceptor:
        STATE.interceptor = None
    if interceptor is not None:
        await interceptor.aclose()


def authority():
    """The device authority: the running interceptor's, or one that reads the same files."""
    from .ca import Authority
    it = STATE.interceptor
    return it.authority if it is not None else Authority()


def names():
    from .engine import all_names
    return all_names()


def status(store, trust=None):
    """(certificate, intercept): the two objects the Switch adds to its status. Works with no server running."""
    from . import ca
    from .engine import read_settings
    auth = authority()
    cert = ca.status(auth, trust or ca.trust_store())
    if cert.get("created"):
        missing = [n for n in names() if not ca.covered(n, cert.get("limited_to") or [])]
        cert["covers_all"] = not missing
        if missing:
            cert["missing"] = missing
    it = STATE.interceptor
    if it is not None:
        info = it.status()
        info["running"] = bool(info["on"] and cert.get("created"))
    else:
        cfg = read_settings(store)
        info = {"available": STATE.error is None, "on": cfg["on"], "running": False, "learn": cfg["learn"], "sites": cfg["sites"],
                "requests": {"sealed": 0, "passed": 0, "refused": 0, "blocked": 0, "failed": 0},
                "hosts": {"sealed": [], "passed": [], "refused": []}, "last_error": STATE.error}
    return cert, info


def register(app, ctx):
    """Add /api/intercept routes. Uses the Switch's sign-in rules (signed-in user, admin, or the local key)."""
    import asyncio

    from fastapi import HTTPException, Request
    from fastapi.responses import FileResponse, JSONResponse

    from .. import switch as switch_mod
    from . import ca, routes, sites
    from .engine import read_settings, write_settings

    if getattr(app.state, "intercept_registered", False):
        return
    app.state.intercept_registered = True
    switch = switch_mod.register(app, ctx)             # idempotent; gives the sign-in helpers and the "system"
    need_user, need_admin = app.state.switch_auth
    first = len(app.router.routes)

    def trust():
        return switch.system.trust_store()

    def view():
        cert, info = status(ctx.store, trust())
        return {"certificate": cert, "intercept": info}

    def refresh():
        if STATE.interceptor is not None:
            STATE.interceptor.refresh()

    async def get_status(request: Request):
        need_user(request)
        return await asyncio.to_thread(view)

    async def post_settings(request: Request):
        need_admin(request)                # asked again below, for the person's id
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": 'Send an object such as {"sites": {"chatgpt": true}}, {"signed_in": {"chatgpt": true}} or {"learn": true}.'}, status_code=400)
        user = need_admin(request)
        before = read_settings(ctx.store)
        try:
            cfg = write_settings(ctx.store, on=body.get("on") if isinstance(body.get("on"), bool) else None,
                                 learn=body.get("learn") if isinstance(body.get("learn"), bool) else None,
                                 sites=body.get("sites") if isinstance(body.get("sites"), dict) else None)
            if isinstance(body.get("signed_in"), dict):          # try a part of a chat site that has not been checked yet (page.py)
                from . import page
                page.write_options(ctx.store, signed_in=body["signed_in"])
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        sw = getattr(app.state, "switch", None)
        if isinstance(body.get("sites"), dict) and sw is not None:
            # A chat site is opened for browsers only once it is switched on. While connected, the first site to go on
            # needs the certificate made and trusted (the operating system asks); if that does not happen the site
            # goes back off, so nothing is left switched on that cannot work.
            def follow():
                sw.live = switch_mod.live_from_ctx(ctx)
                return sw.sites_changed(user["id"] if user else sw.first_admin())
            try:
                await asyncio.to_thread(follow)
            except switch_mod.SwitchError as exc:
                write_settings(ctx.store, sites={n: before["sites"][n] for n in body["sites"] if n in before["sites"]})
                refresh()
                return JSONResponse({"ok": False, "error": str(exc), "code": switch_mod.reason_code(exc),
                                     **(await asyncio.to_thread(view))}, status_code=409)
            cfg = read_settings(ctx.store)
        if cfg["on"]:
            await asyncio.to_thread(lambda: authority().ensure(names()))     # files in the data folder only; trust is separate
        refresh()
        if sw is not None:
            sw._cache.clear()              # the next status shows the change at once, not after its short memory runs out
        ctx.store.event("intercept_settings", None, **{k: v for k, v in body.items() if k in ("on", "learn", "sites", "signed_in")})
        return await asyncio.to_thread(view)

    async def post_certificate(request: Request):
        need_admin(request)
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = {}
        action = (body or {}).get("action")

        def work():
            auth, store = authority(), trust()
            if action == "create":
                auth.ensure(names())
            elif action == "install":
                auth.ensure(names())
                if store.is_trusted(auth.cert_path, (auth.fingerprints() or {}).get("sha1")) is not True:
                    store.install(auth.cert_path)
                ctx.store.event("certificate_trusted", None, fingerprint=(auth.fingerprints() or {}).get("sha256"))
            elif action == "remove":
                return switch.remove_certificate()
            else:
                raise ca.CAError('Send {"action": "create"}, {"action": "install"} or {"action": "remove"}.')
            return {"ok": True}
        try:
            result = await asyncio.to_thread(work)
        except (ca.CAError, switch_mod.SwitchError) as exc:
            return JSONResponse({"ok": False, "error": str(exc), **(await asyncio.to_thread(view))}, status_code=409)
        refresh()
        return {**result, **(await asyncio.to_thread(view))}

    async def get_ca(request: Request):
        need_user(request)                 # public data, but nobody else has a use for it
        auth = authority()
        if not auth.cert_path.is_file():
            raise HTTPException(404, "There is no ExtraTunnel certificate yet.")
        return FileResponse(auth.cert_path, media_type="application/x-pem-file", filename="extratunnel-local-ca.pem")

    async def get_table(request: Request):
        need_user(request)
        return {"api": routes.table(), "not_sealed": routes.NOT_SEALED,
                "sites": [{"id": k, "name": v["name"], "hosts": v["hosts"], "src": v["src"], "verify": v["verify"],
                           "enabled": read_settings(ctx.store)["sites"].get(k, False)} for k, v in sites.SITES.items()]}

    async def get_learn(request: Request):
        need_admin(request)
        from .learn import Recorder
        rec = STATE.interceptor.recorder if STATE.interceptor is not None else Recorder()
        rec.flush()
        return {"summary": rec.summary(), "shapes": rec._load()}

    async def delete_learn(request: Request):
        need_admin(request)
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        from .learn import Recorder
        (STATE.interceptor.recorder if STATE.interceptor is not None else Recorder()).clear()
        return {"ok": True}

    for path, fn, method in (("/api/intercept", get_status, "GET"), ("/api/intercept", post_settings, "POST"),
                             ("/api/intercept/certificate", post_certificate, "POST"), ("/api/intercept/ca.pem", get_ca, "GET"),
                             ("/api/intercept/table", get_table, "GET"), ("/api/intercept/learn", get_learn, "GET"),
                             ("/api/intercept/learn", delete_learn, "DELETE")):
        fn.__annotations__ = {"request": Request}
        app.add_api_route(path, fn, methods=[method])
    added = app.router.routes[first:]
    del app.router.routes[first:]
    app.router.routes[0:0] = added


__all__ = ["attach", "detach", "current", "register", "status", "authority", "names", "STATE"]
