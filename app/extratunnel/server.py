# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The ExtraTunnel server: the app people sign in to, and the gateway their AI tools point at.

    /                    the web app (sign in, chat, files, receipts, connect, settings)
    /api/...             the web app's own API (session cookie)
    /api/x/...           seal / unseal for the browser extension (token)
    /v1/messages         Anthropic-compatible gateway (token)
    /v1/chat/completions OpenAI-compatible gateway (token)
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import mimetypes
import os
import re
import sys
import time
from collections import OrderedDict
from pathlib import Path

import httpx
from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse

from . import datatools, gateway, protection, providers
from . import stance as stance_mod
from . import connectors, destinations, fleet, netcfg, team, teamroutes
from .config import PROFILES, VERSION, package_dir
from .crypto import Keys, check_password, hash_password, new_id, new_token, token_hash
from .engine.certify import violations
from .engine.guide import BASELINE, GUIDE
from .engine.sealer import CLOSE, HANDLE_TYPES, OPEN, Policy, Sealer, Vault
from .engine import lexicon as _lexicon
from .receipts import ReceiptLog, verify_chain
from .store import Store
from .intercept import adapters as wire          # the same adapters the interceptor uses (no heavy imports)
from .tunnel import Blocked, Outbound, Sealed, TunnelService

COOKIE = "et_session"
SESSION_DAYS = 14
MAX_UPLOAD = 25 * 1024 * 1024
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
RETRY_NOTE = ("\n\nYour previous code raised an error on the user's device. Check it for mistakes such as wrong "
              "table or column names, empty (None) cells or mixed types, and reply with the full corrected code.")
# "images": pictures inside a request are sent on ("allow") unless an admin chooses to have them taken out ("block").
DEFAULT_POLICY = {"chat_mode": "strict", "images": "allow", "currency_symbol": "$", "open_signup": False,
                  "default_model": None}
# What is taken off a request that is handed on exactly as it was written (the gateway's own address and the like).
RELAY_DROP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
              "proxy-authorization", "proxy-connection", "cookie"}
HOP_HEADERS = {"host", "content-length", "accept-encoding", "connection", "cookie", "transfer-encoding",
               "content-encoding", "keep-alive", "upgrade", "te", "trailer", "proxy-authorization"}


class Ctx:
    def __init__(self, store=None, keys=None):
        self.store = store or Store()
        self.keys = keys or Keys()
        self.receipts = ReceiptLog(self.store, self.keys)
        self.svc = TunnelService(self.store, self.keys, self.receipts)
        self._http, self._http_gen = None, -1
        self.fails = {}
        self.tables = OrderedDict()
        self.heartbeats = {}
        self.scopes = wire.Scopes(self.store)      # which Codebook a follow-up of a stored conversation belongs to
        self.gateway = {"sealed": 0, "observed": 0, "let_through": 0, "off": 0}    # requests tools sent to the gateway
        team.setup(self.store)
        self.resolver = team.Resolver(self.store)       # user -> group -> company default (team.py)
        self.svc.policy_for = self.resolver
        device = team.local_device()
        self.svc.on_activity = lambda e: team.record(self.store, e.get("user"), device, e)
        netcfg.load(self.store, self.keys)               # the company proxy and root certificate
        self.destinations = destinations.Destinations(self.store, self.keys)
        self.store.on_record = self.destinations.activity
        self.store.on_event = self.destinations.admin
        self.apply_words()
        self.apply_protection()
        self.apply_stance()

    @property
    def http(self):
        """The client for provider calls. Made again when the company proxy or root changes (netcfg.py)."""
        if self._http is None or self._http_gen != netcfg.generation():
            old = self._http
            self._http_gen = netcfg.generation()
            self._http = netcfg.async_client(timeout=netcfg.UPSTREAM_TIMEOUT, trust_env=False)
            if old is not None:
                try:
                    asyncio.get_running_loop().create_task(old.aclose())
                except RuntimeError:
                    pass
        return self._http

    @http.setter
    def http(self, client):
        self._http, self._http_gen = client, netcfg.generation()

    def policy(self):
        return {**DEFAULT_POLICY, **(self.store.get_setting("policy") or {})}

    def images_for(self, user_id):
        """"allow" or "block" for pictures in this person's requests: their group's policy, else the install's."""
        res = self.resolver(user_id)
        if res.source == "company" and res.stance is None:
            return self.policy()["images"]
        return "block" if res.images == "strip" else "allow"

    def apply_protection(self):
        """Which kinds of detail are swapped before a request leaves: the owner's choice (protection.py)."""
        now = protection.read(self.store)
        self.svc.set_protection(now["level"], now["types"])
        return now

    def apply_stance(self):
        """How firmly the tunnel acts: observe, protect or enforce (stance.py)."""
        now = stance_mod.read(self.store)
        self.svc.set_stance(now)
        return now

    def apply_words(self):
        """Words the organisation has declared public (product names and the like)."""
        words = self.store.get_setting("public_words") or []
        _lexicon.PUBLIC_PROPER.update(w for w in words if w)
        _lexicon.SUPPLEMENT.update(w.lower() for w in words if w.isalpha())
        _lexicon.get_lexicon()._cache.clear()


def err(status, message, **extra):
    return JSONResponse({"error": message, **extra}, status_code=status)


def create_app(store=None, keys=None, allowed_hosts=None, guard=None) -> FastAPI:
    """`guard` is (host, port) to run the blocking proxy alongside the app, or None."""
    ctx = Ctx(store, keys)
    try:
        from . import guard as guard_mod
    except ImportError:
        guard_mod = None

    @contextlib.asynccontextmanager
    async def lifespan(_app):
        started = False
        if guard and guard_mod is not None:
            await guard_mod.start(ctx, host=guard[0], port=guard[1])
            started = True
            if sys.platform == "darwin" and getattr(sys, "frozen", False):
                try:                             # keep Guard's address answering while the app is closed (standby.py)
                    from . import standby
                    await asyncio.to_thread(standby.install, None, int(guard[1]))
                except Exception as exc:
                    ctx.store.event("standby_unavailable", None, error=str(exc)[:200])
        phones_on = False
        from . import phones as phones_mod
        try:                                     # phones paired with this computer (phones.py), only if someone turned them on
            if started and phones_mod.enabled(ctx.store):
                phones_on = await phones_mod.start(ctx, guard_port=guard[1])
        except Exception as exc:
            ctx.store.event("phones_unavailable", None, error=str(exc)[:200])
        sw = getattr(_app.state, "switch", None) if started else None
        if sw is not None:
            # This computer was set up when the server last stopped: set it up again the same way, so the person
            # never has to press Connect (or reopen an app) just because ExtraTunnel was restarted.
            try:
                from . import switch as switch_mod
                sw.live = switch_mod.live_from_ctx(ctx)
                await asyncio.to_thread(sw.unpark)
            except Exception as exc:
                ctx.store.event("switch_unavailable", None, error="unpark: %s" % str(exc)[:200])
        async def fleet_loop():
            while True:
                try:
                    if fleet.state(ctx.store).get("url"):
                        await asyncio.to_thread(fleet.sync_once, ctx.store, ctx.keys)
                except Exception as exc:
                    ctx.store.event("fleet_error", None, error=str(exc)[:200])
                await asyncio.sleep(fleet.EVERY)
        syncing = asyncio.create_task(fleet_loop()) if fleet.state(ctx.store).get("url") else None

        async def events_loop():                 # outbound events to the company's SIEM, chat and webhooks
            while True:
                await asyncio.sleep(5)
                try:
                    await ctx.destinations.flush()
                except Exception as exc:
                    ctx.store.run("INSERT INTO events(ts,user_id,kind,detail) VALUES(?,?,?,?)",
                                  (int(time.time()), None, "destinations_error", json.dumps({"error": str(exc)[:200]})))
        sending = asyncio.create_task(events_loop())
        security = getattr(_app.state, "security", None)
        if security is not None:                 # device and network checks, the DNS shield (security/)
            try:
                await security.start()
            except Exception as exc:
                ctx.store.event("security_unavailable", None, error=str(exc)[:200])
        try:
            yield
        finally:
            if security is not None:
                with contextlib.suppress(Exception):
                    await security.stop()
            sending.cancel()
            if syncing is not None:
                syncing.cancel()
            if sw is not None:
                # Stopping: leave nothing on this computer pointing at an address that is about to stop answering.
                try:
                    await asyncio.to_thread(sw.park)
                except Exception as exc:
                    ctx.store.event("switch_unavailable", None, error="park: %s" % str(exc)[:200])
            if phones_on or phones_mod.running():
                await phones_mod.stop()
            if started:
                await guard_mod.stop()
            await ctx.http.aclose()

    app = FastAPI(title="ExtraTunnel", version=VERSION, docs_url=None, redoc_url=None,
                  openapi_url="/api/openapi.json", lifespan=lifespan)
    app.state.ctx = ctx
    hosts = set(allowed_hosts or os.environ.get("EXTRATUNNEL_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1],testserver").split(","))
    web = package_dir() / "web"

    # ------------------------------------------------------------------ plumbing
    @app.middleware("http")
    async def guard_rails(request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0] if "]" not in (request.headers.get("host") or "") \
            else (request.headers.get("host") or "").rsplit("]", 1)[0] + "]"
        if "*" not in hosts and host not in hosts:
            return PlainTextResponse("This address is not allowed to reach ExtraTunnel.", status_code=421)
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.url.path.startswith("/api/") \
                and not request.url.path.startswith("/api/x/") and COOKIE in request.cookies \
                and request.headers.get("x-et") != "1":
            return err(403, "Missing the X-ET header.")
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if not request.url.path.startswith(("/v1/", "/t/")):
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        return response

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

    def token_from(request: Request, path_token=None):
        candidates = [path_token, request.headers.get("x-extratunnel-token"), request.headers.get("x-api-key")]
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            candidates.append(auth[7:].strip())
        for raw in candidates:
            if raw and raw.startswith("et_"):
                row = ctx.store.one("SELECT * FROM tokens WHERE token_hash=? AND revoked=0", (token_hash(raw),))
                if row:
                    user = ctx.store.one("SELECT id,email,name,role,disabled FROM users WHERE id=?", (row["user_id"],))
                    if user and not user["disabled"]:
                        ctx.store.run("UPDATE tokens SET last_used=? WHERE id=?", (int(time.time()), row["id"]))
                        return row, user
        return None, None

    def need_token(request: Request, path_token=None):
        row, user = token_from(request, path_token)
        if not row:
            raise HTTPException(401, "A valid ExtraTunnel token is required. Create one on the Connect page.")
        return row, user

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        if request.url.path.startswith(("/v1/", "/t/")):
            return JSONResponse({"type": "error", "error": {"type": "authentication_error" if exc.status_code == 401
                                 else "invalid_request_error", "message": exc.detail}}, status_code=exc.status_code)
        return err(exc.status_code, exc.detail)

    def public_user(user):
        return {**{k: user[k] for k in ("id", "email", "name", "role")}, "role_label": team.role_label(user["role"])}

    def start_session(user, request, resp=None):
        raw = new_token("s")
        now = int(time.time())
        ctx.store.run("INSERT INTO sessions(id_hash,user_id,created,expires,ua) VALUES(?,?,?,?,?)",
                      (token_hash(raw), user["id"], now, now + SESSION_DAYS * 86400,
                       (request.headers.get("user-agent") or "")[:200]))
        resp = resp if resp is not None else JSONResponse({"user": public_user(user)})
        resp.set_cookie(COOKIE, raw, max_age=SESSION_DAYS * 86400, httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", path="/")
        return resp

    def throttled(key):
        now = time.time()
        recent = [t for t in ctx.fails.get(key, []) if now - t < 300]
        ctx.fails[key] = recent
        return len(recent) >= 8

    # ------------------------------------------------------------------ account
    @app.get("/healthz")
    async def healthz():
        return {"ok": True, "version": VERSION}

    @app.get("/api/state")
    async def state():
        count = ctx.store.one("SELECT COUNT(*) AS n FROM users")["n"]
        return {"setup_needed": count == 0, "open_signup": bool(ctx.policy()["open_signup"]), "version": VERSION,
                "sso": connectors.sso_public_state(ctx.store)}

    @app.post("/api/auth/signup")
    async def signup(request: Request):
        body = await request.json()
        email = (body.get("email") or "").strip().lower()
        name = (body.get("name") or "").strip() or email.split("@")[0]
        password = body.get("password") or ""
        if not EMAIL_RE.match(email):
            return err(400, "Enter a valid email address.")
        if len(password) < 10:
            return err(400, "Use a password of at least 10 characters.")
        first = ctx.store.one("SELECT COUNT(*) AS n FROM users")["n"] == 0
        role, invite = "admin" if first else "member", None
        if not first and connectors.sso_required(ctx.store):
            return err(403, "Your company signs in with its own account. Use \"Sign in with your company account\".")
        if not first and not ctx.policy()["open_signup"]:
            code = (body.get("invite") or "").strip()
            invite = ctx.store.one("SELECT * FROM invites WHERE code_hash=? AND used_by IS NULL", (token_hash(code),)) if code else None
            if not invite or (invite["email"] and invite["email"] != email):
                return err(403, "You need an invite code from your admin to create an account.")
            role = invite["role"]
        if ctx.store.one("SELECT id FROM users WHERE email=?", (email,)):
            return err(409, "An account with this email already exists. Sign in instead.")
        user = {"id": new_id("u_"), "email": email, "name": name, "role": role}
        pw = await asyncio.to_thread(hash_password, password)
        ctx.store.run("INSERT INTO users(id,email,name,pw,role,created) VALUES(?,?,?,?,?,?)",
                      (user["id"], email, name, pw, role, int(time.time())))
        if invite:
            ctx.store.run("UPDATE invites SET used_by=? WHERE code_hash=?", (user["id"], invite["code_hash"]))
            if invite.get("group_id") and team.group(ctx.store, invite["group_id"]):
                ctx.store.run("UPDATE users SET group_id=? WHERE id=?", (invite["group_id"], user["id"]))
                team.changed()
                team.lead_group(ctx.store, user["id"], role, invite["group_id"])
        ctx.store.event("signup", user["id"], role=role)
        return start_session(user, request)

    @app.post("/api/auth/login")
    async def login(request: Request):
        body = await request.json()
        email = (body.get("email") or "").strip().lower()
        key = "%s|%s" % (email, request.client.host if request.client else "")
        if throttled(key):
            return err(429, "Too many attempts. Wait five minutes and try again.")
        user = ctx.store.one("SELECT * FROM users WHERE email=?", (email,))
        ok = bool(user) and not user["disabled"] and await asyncio.to_thread(check_password, body.get("password") or "", user["pw"])
        if not ok:
            ctx.fails.setdefault(key, []).append(time.time())
            return err(401, "That email and password do not match.")
        if user["role"] != "admin" and connectors.sso_required(ctx.store):
            # Company sign-in is required: only an owner may still use a password (the break-glass way in).
            return err(403, "Your company signs in with its own account. Use \"Sign in with your company account\".")
        ctx.store.event("login", user["id"])
        return start_session(user, request)

    @app.post("/api/auth/logout")
    async def logout(request: Request):
        raw = request.cookies.get(COOKIE)
        if raw:
            ctx.store.run("DELETE FROM sessions WHERE id_hash=?", (token_hash(raw),))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/")
        return resp

    @app.get("/api/me")
    async def me(request: Request):
        user = need_user(request)
        return {"user": public_user(user), "device": device_info(), "policy": ctx.policy()}

    @app.put("/api/me")
    async def update_me(request: Request):
        user = need_user(request)
        body = await request.json()
        if body.get("name"):
            ctx.store.run("UPDATE users SET name=? WHERE id=?", (body["name"].strip()[:80], user["id"]))
        if body.get("password"):
            row = ctx.store.one("SELECT pw FROM users WHERE id=?", (user["id"],))
            if not await asyncio.to_thread(check_password, body.get("current_password") or "", row["pw"]):
                return err(403, "Your current password is not right.")
            if len(body["password"]) < 10:
                return err(400, "Use a password of at least 10 characters.")
            ctx.store.run("UPDATE users SET pw=? WHERE id=?", (await asyncio.to_thread(hash_password, body["password"]), user["id"]))
            ctx.store.run("DELETE FROM sessions WHERE user_id=? AND id_hash<>?", (user["id"], token_hash(request.cookies[COOKIE])))
        return {"user": public_user(ctx.store.one("SELECT id,email,name,role FROM users WHERE id=?", (user["id"],)))}

    def device_info():
        return {"key_id": ctx.keys.key_id, "public_key": ctx.keys.public_key_b64, "key_storage": "software key file",
                "version": VERSION, "lexicon": _lexicon.get_lexicon().version, "smart_mode": "native" if ctx.svc.smart_native else "interim"}

    # ------------------------------------------------------------------ preview (nothing is sent or stored)
    @app.post("/api/preview")
    async def preview(request: Request):
        need_user(request)
        body = await request.json()
        text, mode = (body.get("text") or "")[:200_000], body.get("mode") or ctx.policy()["chat_mode"]
        if mode not in ("strict", "smart", "balanced"):
            mode = "strict"

        def work():
            vault = Vault()
            protect = ctx.svc.protect                       # the owner's choice of what is swapped (protection.py)
            if body.get("level") in protection.LEVEL_IDS:   # "show me what this level would do", without changing the choice
                protect = None if body["level"] == "everything" else frozenset(protection.types_for(body["level"]))
            if protect is not None:
                # what a real request would do: only the chosen kinds stay swapped, and nothing is stopped for the rest
                res = Sealer(Policy(mode="smart" if ctx.svc.smart_native else "strict"), vault).seal(text)
                return TunnelService._only(vault, Sealed(res.text, list(res.sealed), "smart"), protect), 0
            res = Sealer(Policy(mode=mode), vault).seal(text)
            return res, len(violations(res.text, Policy(mode=mode))) if mode != "smart" or ctx.svc.smart_native else 0
        res, bad = await asyncio.to_thread(work)
        seen, items = set(), []
        for handle, original in (res.items if isinstance(res, Sealed) else res.sealed):
            if handle not in seen:
                seen.add(handle)
                items.append({"handle": handle, "type": handle.rsplit("_", 1)[0], "original": original})
        return {"outbound": res.text, "items": items, "violations": bad, "mode": mode}

    # ------------------------------------------------------------------ conversations
    def enc(text):
        return ctx.keys.encrypt(text or "")

    def dec(blob):
        return ctx.keys.decrypt(blob) if blob else ""

    def conv_for(user, cid):
        conv = ctx.store.one("SELECT * FROM conversations WHERE id=? AND user_id=?", (cid, user["id"]))
        if not conv:
            raise HTTPException(404, "That conversation does not exist.")
        return conv

    def conv_view(conv):
        return {"id": conv["id"], "title": dec(bytes.fromhex(conv["title"])) if conv["title"] else "New chat",
                "model": conv["model"], "created": conv["created"], "updated": conv["updated"]}

    def message_view(row):
        return {"id": row["id"], "role": row["role"], "content": dec(row["content"]), "outbound": dec(row["outbound"]),
                "meta": json.loads(row["meta"] or "{}"), "created": row["created"]}

    @app.get("/api/conversations")
    async def conversations(request: Request):
        user = need_user(request)
        rows = ctx.store.all("SELECT * FROM conversations WHERE user_id=? ORDER BY updated DESC LIMIT 200", (user["id"],))
        return {"conversations": [conv_view(r) for r in rows]}

    @app.post("/api/conversations")
    async def new_conversation(request: Request):
        user = need_user(request)
        body = await request.json() if await request.body() else {}
        now = int(time.time())
        conv = {"id": new_id("c_"), "user_id": user["id"], "title": enc(body.get("title") or "").hex() if body.get("title") else "",
                "model": body.get("model"), "created": now, "updated": now}
        ctx.store.run("INSERT INTO conversations(id,user_id,title,model,created,updated) VALUES(?,?,?,?,?,?)",
                      (conv["id"], conv["user_id"], conv["title"], conv["model"], now, now))
        return {"conversation": conv_view(conv)}

    @app.get("/api/conversations/{cid}")
    async def get_conversation(cid: str, request: Request):
        user = need_user(request)
        conv = conv_for(user, cid)
        rows = ctx.store.all("SELECT * FROM messages WHERE conv_id=? ORDER BY created, rowid", (cid,))
        msgs = [message_view(r) for r in rows]
        file_ids = list(dict.fromkeys(fid for m in msgs for fid in m["meta"].get("file_ids", [])))
        files = [file_view(f) for f in (ctx.store.one("SELECT * FROM files WHERE id=?", (fid,)) for fid in file_ids) if f]
        return {"conversation": conv_view(conv), "messages": msgs, "files": files}

    @app.patch("/api/conversations/{cid}")
    async def rename_conversation(cid: str, request: Request):
        user = need_user(request)
        conv_for(user, cid)
        body = await request.json()
        if "title" in body:
            ctx.store.run("UPDATE conversations SET title=? WHERE id=?", (enc(body["title"][:120]).hex(), cid))
        if "model" in body:
            ctx.store.run("UPDATE conversations SET model=? WHERE id=?", (body["model"], cid))
        return {"conversation": conv_view(conv_for(user, cid))}

    @app.delete("/api/conversations/{cid}")
    async def delete_conversation(cid: str, request: Request):
        user = need_user(request)
        conv_for(user, cid)
        ctx.store.run("DELETE FROM messages WHERE conv_id=?", (cid,))
        ctx.store.run("DELETE FROM conversations WHERE id=?", (cid,))
        ctx.svc.forget("c:" + cid)
        return {"ok": True}

    @app.get("/api/conversations/{cid}/codebook")
    async def codebook(cid: str, request: Request):
        user = need_user(request)
        conv_for(user, cid)
        return {"entries": ctx.svc.codebook("c:" + cid)}

    def sse(obj):
        return ("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n").encode()

    def tables_of(file_row):
        hit = ctx.tables.get(file_row["id"])
        if hit is None:
            hit = datatools.load_tables(file_row["name"], ctx.keys._aead.decrypt(file_row["body"][:12], file_row["body"][12:], b""))
            ctx.tables[file_row["id"]] = hit
            while len(ctx.tables) > 16:
                ctx.tables.popitem(last=False)
        return hit

    def doc_text(file_row):
        data = ctx.keys._aead.decrypt(file_row["body"][:12], file_row["body"][12:], b"")
        return datatools.extract_text(file_row["name"], data)

    @app.post("/api/conversations/{cid}/messages")
    async def send_message(cid: str, request: Request):
        user = need_user(request)
        conv = conv_for(user, cid)
        body = await request.json()
        text = (body.get("text") or "").strip()
        file_ids = [f for f in (body.get("file_ids") or []) if isinstance(f, str)][:8]
        if not text and not file_ids:
            return err(400, "Type a message first.")
        model_id = body.get("model") or conv["model"] or ctx.policy()["default_model"]
        policy = ctx.policy()
        scope = "c:" + cid

        saved = {}

        def note_failure(message):
            """Keep a failed or stopped exchange in the conversation, marked as such."""
            if saved.get("user") and not saved.get("assistant"):
                saved["failed"] = True
                ctx.store.run("INSERT INTO messages(id,conv_id,role,content,outbound,meta,created) VALUES(?,?,?,?,?,?,?)",
                              (new_id("m_"), cid, "assistant", enc(""), enc(""), json.dumps({"error": message[:300]}), time.time_ns()))

        async def run():
            try:
                rows = ctx.store.all("SELECT * FROM messages WHERE conv_id=? ORDER BY created, rowid", (cid,))
                history = [message_view(r) for r in rows]
                all_ids = list(dict.fromkeys([fid for m in history for fid in m["meta"].get("file_ids", [])] + file_ids))
                files = {}
                for fid in all_ids:
                    row = ctx.store.one("SELECT * FROM files WHERE id=? AND user_id=?", (fid, user["id"]))
                    if row:
                        files[fid] = row

                def expand(content, ids):
                    parts = [content] if content else []
                    for fid in ids:
                        row = files.get(fid)
                        if row and row["kind"] == "document":
                            parts.append("Attached document (%s):\n%s" % (os.path.splitext(row["name"])[1].lstrip(".") or "text", doc_text(row)))
                    return "\n\n".join(parts)

                modes = dict(PROFILES["chat"])
                modes["user"] = modes["assistant"] = modes["tool"] = policy["chat_mode"]
                ob = Outbound(ctx.svc, scope, modes, "chat", user["id"], model=model_id or "default", app="ExtraTunnel chat")
                observed = ob.observed          # stance Observe: sent as typed, and the receipt says what would have been swapped

                def seal_all():
                    msgs = []
                    for m in history:
                        if m["role"] in ("user", "assistant") and m["content"]:
                            typed_text = expand(m["content"], m["meta"].get("file_ids", []) if m["role"] == "user" else [])
                            sealed_text = ob.text(typed_text, m["role"])
                            msgs.append({"role": m["role"], "content": typed_text if observed else sealed_text})
                    before = len(ob.items)
                    last = ob.text(expand(text, file_ids), "user")
                    new_items = [] if observed else ob.items[before:]
                    if observed:
                        last = expand(text, file_ids)
                    tables = {}
                    for fid, row in files.items():
                        if row["kind"] == "table":
                            for tname, table in tables_of(row).items():
                                tables[tname if tname not in tables else "%s_%s" % (tname, fid[-4:])] = table
                    # the language guide is for a request that holds a handle; one that holds none gets a plain instruction
                    system, typed, types = (GUIDE if (ob.counts and not observed) else BASELINE), None, None
                    if tables:
                        shape, typed, types = datatools.describe_tables(tables)
                        system = GUIDE + "\n\n" + datatools.DATA_GUIDE
                        last += "\n\n" + ob.checked(shape)
                        kinds = []
                        vault = ctx.svc.vault(scope)
                        for handle in dict.fromkeys(h for h, _ in new_items):
                            entry = vault.get(handle)
                            kind = "number" if entry.type in ("AMT", "NUM") and entry.value is not None else \
                                "date" if entry.type == "DATE" and entry.value is not None else "text"
                            kinds.append("%s%s%s is a %s" % (OPEN, handle, CLOSE, kind))
                        if kinds:
                            last += "\n\nHandle types: " + "; ".join(kinds)
                    msgs.append({"role": "user", "content": last})
                    ob.pin(system)
                    return system, msgs, last, new_items, typed, types

                system, msgs, last, new_items, typed, types = await asyncio.to_thread(seal_all)
                try:
                    receipt = ob.finish({"system": system, "messages": msgs})
                except Blocked as exc:
                    yield sse({"type": "blocked", "count": exc.count, "receipt": exc.receipt["body"]["id"],
                               "message": exc.why})
                    return
                seen, items = set(), []
                for handle, original in new_items:
                    if handle not in seen:
                        seen.add(handle)
                        items.append({"handle": handle, "type": handle.rsplit("_", 1)[0], "original": original})
                yield sse({"type": "sealed", "outbound": last, "items": items, "counts": ob.counts})
                yield sse({"type": "receipt", "id": receipt["body"]["id"], "n": receipt["body"]["n"],
                           "verdict": receipt["body"]["verdict"], "hash": receipt["hash"], "bytes_out": receipt["body"]["bytes_out"]})

                uid, aid = new_id("m_"), new_id("m_")
                ctx.store.run("INSERT INTO messages(id,conv_id,role,content,outbound,meta,created) VALUES(?,?,?,?,?,?,?)",
                              (uid, cid, "user", enc(text), enc(last), json.dumps({
                                  "file_ids": file_ids, "receipt": receipt["body"]["id"], "counts": ob.counts,
                                  "handles": [i["handle"] for i in items]}), time.time_ns()))
                ctx.store.run("UPDATE conversations SET updated=?, title=?, model=? WHERE id=?",
                              (int(time.time()), conv["title"] or enc((text or "Attached file")[:60]).hex(), model_id, cid))
                saved["user"] = uid
                cfg, model = providers.resolve(ctx.store, ctx.keys, model_id)
                raw_reply, final, code, report_meta = "", "", None, {}
                if typed is None:
                    unsealer = ctx.svc.stream_unsealer(scope)
                    async for piece in providers.stream_chat(cfg, system, msgs, model):
                        raw_reply += piece
                        out = piece if observed else unsealer.feed(piece)
                        if out:
                            final += out
                            yield sse({"type": "delta", "text": out})
                    rest = "" if observed else unsealer.close()
                    if rest:
                        final += rest
                        yield sse({"type": "delta", "text": rest})
                    rep = unsealer.report
                    report_meta = {"restored": rep.restored, "computed": rep.computed,
                                   "unknown_handles": rep.unknown_handles, "compute_errors": [e[1] for e in rep.compute_errors]}
                else:
                    yield sse({"type": "status", "text": "The AI is writing the analysis from the column names"})
                    attempt_msgs, error = msgs, None
                    for attempt in range(2):
                        raw_reply = await providers.complete(cfg, system, attempt_msgs, model)
                        if "def analyze" not in raw_reply:
                            final, rep = ctx.svc.unseal(scope, raw_reply)
                            report_meta = {"restored": rep.restored, "computed": rep.computed}
                            break
                        code = datatools.blindtable.extract_code(raw_reply)
                        yield sse({"type": "status", "text": "Running the analysis on your side, on the real rows"})
                        try:
                            final, sandboxed = await asyncio.to_thread(
                                datatools.run_analysis, code, typed, types, ctx.svc.vault(scope), policy["currency_symbol"])
                            report_meta = {"ran_locally": True, "sandboxed": sandboxed, "attempts": attempt + 1}
                            error = None
                            break
                        except (RuntimeError, ValueError, SyntaxError) as exc:
                            error = str(exc)
                            attempt_msgs = msgs[:-1] + [{"role": "user", "content": msgs[-1]["content"] + RETRY_NOTE}]
                            ob2 = Outbound(ctx.svc, scope, modes, "chat", user["id"], model=model_id or "default", retry=True)
                            ob2.pin(RETRY_NOTE)
                            ob2.pin(system)
                            ob2.counts, ob2.parts = dict(ob.counts), ob.parts
                            ob2.finish({"system": system, "messages": attempt_msgs})
                    if error:
                        final = "The analysis could not be completed on this device (%s). Try asking in a different way." % error[:200]
                        report_meta = {"ran_locally": False, "error": error[:300]}
                    yield sse({"type": "delta", "text": final})

                ctx.store.run("INSERT INTO messages(id,conv_id,role,content,outbound,meta,created) VALUES(?,?,?,?,?,?,?)",
                              (aid, cid, "assistant", enc(final), enc(raw_reply), json.dumps({
                                  "model": "%s/%s" % (cfg["id"], model), "report": report_meta, "code": code}), time.time_ns()))
                saved["assistant"] = aid
                yield sse({"type": "done", "user_message": uid, "assistant_message": aid, "outbound_reply": raw_reply,
                           "report": report_meta, "code": code, "model": "%s/%s" % (cfg["id"], model)})
            except providers.ProviderError as exc:
                note_failure(str(exc))
                yield sse({"type": "error", "message": str(exc), "user_message": saved.get("user")})
            except httpx.HTTPError as exc:
                message = netcfg.upstream_failure(exc)[2] + " Your message was sealed but not delivered."
                note_failure(message)
                yield sse({"type": "error", "message": message, "user_message": saved.get("user")})
            except Exception as exc:   # keep the stream well-formed whatever happens
                message = "Something went wrong on this device: %s" % (str(exc)[:300] or type(exc).__name__)
                note_failure(message)
                yield sse({"type": "error", "message": message, "user_message": saved.get("user")})
            finally:
                if saved.get("user") and not saved.get("assistant") and not saved.get("failed"):
                    note_failure("The reply was stopped before it finished.")

        return StreamingResponse(run(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    # ------------------------------------------------------------------ files
    def file_view(row):
        return {"id": row["id"], "name": row["name"], "kind": row["kind"], "size": row["size"],
                "shape": row["shape"], "created": row["created"]}

    @app.post("/api/files")
    async def upload(request: Request, file: UploadFile = File(...)):
        user = need_user(request)
        data = await file.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            return err(413, "That file is larger than 25 MB.")
        name = os.path.basename(file.filename or "file")[:160]
        kind = datatools.kind_of(name)
        if not kind:
            return err(415, "This file type is not supported yet. Use CSV, Excel, SQLite, text, PDF or Word.")
        shape = None
        try:
            if kind == "table":
                tables = await asyncio.to_thread(datatools.load_tables, name, data)
                if not tables:
                    return err(400, "No table with a header row was found in that file.")
                shape = (await asyncio.to_thread(datatools.describe_tables, tables))[0]
            else:
                if not (await asyncio.to_thread(datatools.extract_text, name, data)):
                    return err(400, "No text could be read from that file.")
        except HTTPException:
            raise
        except Exception as exc:
            return err(400, "That file could not be read: %s" % str(exc)[:200])
        fid = new_id("f_")
        ctx.store.run("INSERT INTO files(id,user_id,name,kind,size,body,shape,created) VALUES(?,?,?,?,?,?,?,?)",
                      (fid, user["id"], name, kind, len(data), ctx.keys.encrypt(data), shape, int(time.time())))
        return {"file": file_view(ctx.store.one("SELECT * FROM files WHERE id=?", (fid,)))}

    @app.get("/api/files")
    async def list_files(request: Request):
        user = need_user(request)
        return {"files": [file_view(r) for r in ctx.store.all(
            "SELECT id,name,kind,size,shape,created FROM files WHERE user_id=? ORDER BY created DESC", (user["id"],))]}

    @app.delete("/api/files/{fid}")
    async def delete_file(fid: str, request: Request):
        user = need_user(request)
        ctx.store.run("DELETE FROM files WHERE id=? AND user_id=?", (fid, user["id"]))
        ctx.tables.pop(fid, None)
        return {"ok": True}

    # ------------------------------------------------------------------ receipts
    @app.get("/api/receipts")
    async def list_receipts(request: Request, limit: int = 50, before: int = 0, verdict: str = "", all: int = 0):
        user = need_user(request)
        scope_user = None if (all and user["role"] == "admin") else user["id"]
        rows = ctx.receipts.list(scope_user, min(max(limit, 1), 500), before or None, verdict or None)
        return {"receipts": rows}

    @app.get("/api/receipts/stats")
    async def receipt_stats(request: Request, days: int = 30, all: int = 0):
        user = need_user(request)
        return ctx.receipts.stats(None if (all and user["role"] == "admin") else user["id"], min(max(days, 1), 365))

    # ------------------------------------------------------------------ the private language
    @app.get("/api/language")
    async def language(request: Request):
        """The two halves of the private language: the grammar, which the AI is given and anyone may
        read, and the Codebook, which says what each word really means and stays on this device."""
        need_user(request)
        grammar = gateway.FULL_GUIDE
        rows = ctx.store.all("SELECT scope, COUNT(*) AS n, MIN(created) AS first, MAX(created) AS last FROM vault "
                             "WHERE scope NOT LIKE '%#standins' GROUP BY scope")
        standins = ctx.store.one("SELECT COUNT(*) AS n FROM vault WHERE scope LIKE '%#standins'")["n"]
        by_type = {r["type"]: r["n"] for r in ctx.store.all(
            "SELECT type, COUNT(*) AS n FROM vault WHERE scope NOT LIKE '%#standins' GROUP BY type")}
        return {"grammar": {"text": grammar, "sha256": hashlib.sha256(grammar.encode()).hexdigest(), "words": len(grammar.split()),
                            "chat_text": GUIDE, "public": True},
                "word_types": [{"type": t, "count": by_type.get(t, 0)} for t in sorted(set(HANDLE_TYPES) | set(by_type))],
                "codebook": {"conversations": len(rows), "words": sum(r["n"] for r in rows), "stand_ins": standins,
                             "encrypted_at_rest": True, "leaves_device": False},
                "keys": device_info()}

    def codebook_owner(user, scope):
        """Whose Codebook is this? Chat scopes are c:<conversation>, gateway and extension scopes carry a token id."""
        if scope.startswith("c:"):
            return bool(ctx.store.one("SELECT id FROM conversations WHERE id=? AND user_id=?", (scope[2:], user["id"])))
        parts = scope.split(":")
        if len(parts) >= 2 and parts[0] in ("g", "x"):
            return bool(ctx.store.one("SELECT id FROM tokens WHERE id=? AND user_id=?", (parts[1], user["id"]))) \
                or parts[1] == "web:" + user["id"]
        return False

    @app.get("/api/codebooks")
    async def codebooks(request: Request):
        user = need_user(request)
        rows = ctx.store.all("SELECT scope, COUNT(*) AS n, MIN(created) AS first, MAX(created) AS last FROM vault "
                             "WHERE scope NOT LIKE '%#standins' GROUP BY scope ORDER BY last DESC LIMIT 300")
        out = []
        for r in rows:
            if user["role"] == "admin" or codebook_owner(user, r["scope"]):
                kind = {"c": "Chat in this app", "g": "Connected app or agent", "x": "Browser", "mcp": "MCP tools"}.get(r["scope"].split(":")[0], "Other")
                out.append({"id": r["scope"], "kind": kind, "words": r["n"], "first": r["first"] // 10 ** 9, "last": r["last"] // 10 ** 9})
        return {"codebooks": out}

    @app.get("/api/codebooks/entries")
    async def codebook_entries(request: Request, id: str):
        user = need_user(request)
        if not codebook_owner(user, id):
            raise HTTPException(404, "That Codebook does not exist.")
        standins = ctx.svc.standins(id).by_handle
        return {"entries": [{**e, "stand_in": standins.get(e["handle"])} for e in ctx.svc.codebook(id)]}

    @app.get("/api/live")
    async def live(request: Request, after: int = 0, wait: int = 1):
        """What just went through the tunnel, as a stream of events for this device's own screen.
        Each event: n, ts, surface, app, host, verdict, kept, by_type, bytes_out, receipt and up to six
        examples of {type, real, sent}. Members see their own requests, admins see everyone's."""
        user = need_user(request)

        def mine(e):
            return user["role"] == "admin" or e.get("user") in (None, user["id"])

        def shown(e):
            # real values are shown only to the person who sent them (and for requests nobody signed for)
            return e if e.get("user") in (None, user["id"]) or not e.get("examples") else {**e, "examples": []}

        async def stream():
            last = after
            backlog = [e for e in list(ctx.svc.live) if e["n"] > last and mine(e)][-40:]
            for e in backlog:
                last = e["n"]
                yield sse(shown(e))
            if not wait:
                return
            idle = 0
            while not await request.is_disconnected():
                fresh = [e for e in list(ctx.svc.live) if e["n"] > last and mine(e)]
                for e in fresh:
                    last = e["n"]
                    yield sse(shown(e))
                idle = 0 if fresh else idle + 1
                if idle % 40 == 39:
                    yield b": keep-alive\n\n"
                await asyncio.sleep(0.5)
        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @app.get("/api/receipts/export")
    async def export_receipts(request: Request):
        need_admin(request)
        lines = "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in ctx.receipts.export())
        return PlainTextResponse(lines + ("\n" if lines else ""), media_type="application/x-ndjson", headers={
            "Content-Disposition": 'attachment; filename="extratunnel-receipts.jsonl"',
            "X-ExtraTunnel-Public-Key": ctx.keys.public_key_b64})

    @app.post("/api/receipts/verify")
    async def verify_receipts(request: Request):
        need_user(request)
        records = await asyncio.to_thread(ctx.receipts.export)
        ok, problems = await asyncio.to_thread(verify_chain, records, ctx.keys.public_key_b64, "0" * 64)
        return {"ok": ok, "count": len(records), "problems": problems[:50], **device_info()}

    @app.get("/api/receipts/{rid}/kept")
    async def receipt_kept(rid: str, request: Request):
        """The real values one request kept on this device, beside what the AI saw instead. For the owner's own
        screen: read from the Codebook here, never part of the signed receipt, never sent anywhere."""
        user = need_user(request)
        rec = ctx.receipts.get(rid)
        if not rec or (rec["body"].get("user") != user["id"] and user["role"] != "admin"):
            raise HTTPException(404, "That receipt does not exist.")
        out = await asyncio.to_thread(ctx.svc.kept_for, rid)
        ctx.store.event("receipt_values_viewed", user["id"], receipt=rid, count=len(out["items"]))
        return out

    @app.get("/api/receipts/{rid}")
    async def get_receipt(rid: str, request: Request):
        user = need_user(request)
        rec = ctx.receipts.get(rid)
        if not rec or (rec["body"].get("user") != user["id"] and user["role"] != "admin"):
            raise HTTPException(404, "That receipt does not exist.")
        return rec

    @app.get("/api/device")
    async def device(request: Request):
        need_user(request)
        return device_info()

    # ------------------------------------------------------------------ tokens (for apps, agents, the extension)
    @app.get("/api/tokens")
    async def list_tokens(request: Request):
        user = need_user(request)
        return {"tokens": ctx.store.all(
            "SELECT id,name,prefix,profile,created,last_used FROM tokens WHERE user_id=? AND revoked=0 ORDER BY created DESC",
            (user["id"],)), "profiles": list(PROFILES)}

    @app.post("/api/tokens")
    async def create_token(request: Request):
        user = need_user(request)
        body = await request.json()
        profile = body.get("profile") if body.get("profile") in PROFILES else "agent"
        raw = new_token("et")
        row = {"id": new_id("t_"), "name": (body.get("name") or "My token").strip()[:60], "prefix": raw[:9], "profile": profile}
        ctx.store.run("INSERT INTO tokens(id,user_id,name,token_hash,prefix,profile,created) VALUES(?,?,?,?,?,?,?)",
                      (row["id"], user["id"], row["name"], token_hash(raw), row["prefix"], profile, int(time.time())))
        ctx.store.event("token_created", user["id"], token=row["id"], profile=profile)
        return {"token": raw, **row}

    @app.delete("/api/tokens/{tid}")
    async def revoke_token(tid: str, request: Request):
        user = need_user(request)
        ctx.store.run("UPDATE tokens SET revoked=1 WHERE id=? AND user_id=?", (tid, user["id"]))
        return {"ok": True}

    # ------------------------------------------------------------------ settings
    @app.get("/api/models")
    async def list_models(request: Request):
        need_user(request)
        return {"models": providers.models(ctx.store), "default": ctx.policy()["default_model"]}

    @app.get("/api/settings")
    async def get_settings(request: Request):
        user = need_user(request)
        out = {"policy": ctx.policy(), "protection": protection.describe(ctx.store), "stance": stance_mod.describe(ctx.store),
               "public_words": ctx.store.get_setting("public_words") or [],
               "providers": providers.public_view(providers.provider_list(ctx.store)), "can_edit": user["role"] == "admin",
               "known_bases": providers.KNOWN_BASES}
        return out

    @app.put("/api/settings/policy")
    async def put_policy(request: Request):
        user = need_admin(request)
        body = await request.json()
        policy = ctx.policy()
        if body.get("chat_mode") in ("strict", "smart"):
            policy["chat_mode"] = body["chat_mode"]
        if body.get("images") in ("block", "allow"):
            policy["images"] = body["images"]
        if isinstance(body.get("currency_symbol"), str):
            policy["currency_symbol"] = body["currency_symbol"][:3]
        if "open_signup" in body:
            policy["open_signup"] = bool(body["open_signup"])
        if "default_model" in body:
            policy["default_model"] = body["default_model"] or None
        ctx.store.set_setting("policy", policy)
        ctx.store.event("policy_changed", user["id"], policy=policy)
        return {"policy": policy}

    @app.put("/api/settings/protection")
    async def put_protection(request: Request):
        """Choose what is swapped before a request leaves: {"level": "essentials" | "personal" | "business" | "everything"}
        or {"types": ["SECRET", "CARD", ...]} (or {"types": {"EMAIL": true}} merged into the current choice)."""
        user = need_admin(request)
        body = await request.json()
        try:
            if isinstance(body.get("types"), dict):
                current = set(protection.read(ctx.store)["types"])
                for kind, on in body["types"].items():
                    (current.add if on else current.discard)(kind)
                protection.write(ctx.store, types=list(current))
            elif isinstance(body.get("types"), list):
                protection.write(ctx.store, types=body["types"])
            else:
                protection.write(ctx.store, level=body.get("level"))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        now = ctx.apply_protection()
        ctx.store.event("protection_changed", user["id"], level=now["level"], types=now["types"])
        return {"protection": protection.describe(ctx.store)}

    @app.put("/api/settings/stance")
    async def put_stance(request: Request):
        """Choose how firmly ExtraTunnel acts: {"stance": "observe" | "protect" | "enforce"} ("mode" is read too).
        It holds for the whole installation, from the next request on. Open connections are not cut.
        Only the owner: a manager changes the mode of their own group's policy (PUT /api/policies/{group})."""
        user = need_admin(request)
        body = await request.json()
        try:
            stance_mod.write(ctx.store, (body or {}).get("stance") or (body or {}).get("mode"))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        now = ctx.apply_stance()
        if guard_mod is not None and guard_mod.STATE.proxy is not None:
            guard_mod.STATE.proxy.rules_changed()
        sw = getattr(app.state, "switch", None)
        if sw is not None:
            sw._cache.clear()
        ctx.store.event("stance_changed", user["id"], stance=now)
        return {"stance": stance_mod.describe(ctx.store)}

    @app.put("/api/settings/providers")
    async def put_providers(request: Request):
        user = need_admin(request)
        body = await request.json()
        current = {p["id"]: p for p in providers.provider_list(ctx.store)}
        out = []
        for p in body.get("providers", []):
            if p.get("kind") not in ("claude-cli", "openai", "anthropic") or not p.get("id"):
                return err(400, "Each provider needs an id and a known type.")
            item = {"id": re.sub(r"[^a-z0-9-]", "-", p["id"].lower())[:30], "kind": p["kind"],
                    "label": (p.get("label") or p["id"])[:60], "enabled": bool(p.get("enabled", True)),
                    "models": [m.strip() for m in p.get("models", []) if isinstance(m, str) and m.strip()][:40]}
            if p.get("base_url"):
                if not re.match(r"^https?://", p["base_url"]):
                    return err(400, "A provider address must start with http:// or https://")
                item["base_url"] = p["base_url"].rstrip("/")
            if p.get("api_key"):
                item["api_key_enc"] = ctx.keys.encrypt(p["api_key"].strip()).hex()
            elif current.get(item["id"], {}).get("api_key_enc"):
                item["api_key_enc"] = current[item["id"]]["api_key_enc"]
            out.append(item)
        ctx.store.set_setting("providers", out)
        ctx.store.event("providers_changed", user["id"], ids=[p["id"] for p in out])
        return {"providers": providers.public_view(out)}

    @app.post("/api/settings/providers/test")
    async def test_provider(request: Request):
        need_admin(request)
        body = await request.json()
        try:
            cfg, _ = providers.resolve(ctx.store, ctx.keys, "%s/x" % body.get("id"))
            if cfg["id"] != body.get("id"):
                return err(404, "That provider is not saved or is switched off.")
            return {"ok": True, "models": await providers.upstream_models(cfg)}
        except providers.ProviderError as exc:
            return err(400, str(exc))
        except httpx.HTTPError as exc:
            return err(400, "Could not reach the provider: %s" % type(exc).__name__)

    @app.put("/api/settings/public_words")
    async def put_words(request: Request):
        user = need_admin(request)
        body = await request.json()
        words = sorted({w.strip() for w in body.get("words", []) if isinstance(w, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,40}", w.strip())})[:2000]
        ctx.store.set_setting("public_words", words)
        ctx.apply_words()
        ctx.store.event("public_words_changed", user["id"], count=len(words))
        return {"public_words": words}

    # ------------------------------------------------------------------ admin
    @app.get("/api/admin/users")
    async def admin_users(request: Request):
        need_admin(request)
        return {"users": ctx.store.all("SELECT id,email,name,role,created,disabled FROM users ORDER BY created")}

    @app.patch("/api/admin/users/{uid}")
    async def admin_update_user(uid: str, request: Request):
        admin = need_admin(request)
        body = await request.json()
        if uid == admin["id"] and (body.get("role") in ("member", "manager") or body.get("disabled")):
            return err(400, "You cannot remove your own admin access.")
        if body.get("role") in team.ROLES:
            ctx.store.run("UPDATE users SET role=? WHERE id=?", (body["role"], uid))
            team.changed()
        if "disabled" in body:
            ctx.store.run("UPDATE users SET disabled=? WHERE id=?", (1 if body["disabled"] else 0, uid))
            if body["disabled"]:
                ctx.store.run("DELETE FROM sessions WHERE user_id=?", (uid,))
        ctx.store.event("user_changed", admin["id"], target=uid, change={k: body[k] for k in ("role", "disabled") if k in body})
        return {"ok": True}

    @app.post("/api/admin/invites")
    async def admin_invite(request: Request):
        admin = need_admin(request)
        body = await request.json()
        code = new_token("inv")
        email = (body.get("email") or "").strip().lower() or None
        ctx.store.run("INSERT INTO invites(code_hash,email,role,created) VALUES(?,?,?,?)",
                      (token_hash(code), email, body.get("role") if body.get("role") in team.ROLES else "member", int(time.time())))
        ctx.store.event("invite_created", admin["id"], email=email)
        return {"code": code, "email": email}

    @app.get("/api/admin/invites")
    async def admin_invites(request: Request):
        need_admin(request)
        rows = ctx.store.all("SELECT code_hash,email,role,created,used_by FROM invites ORDER BY created DESC")
        return {"invites": [{"id": r["code_hash"][:16], "email": r["email"], "role": r["role"], "created": r["created"],
                             "used": bool(r["used_by"])} for r in rows]}

    @app.delete("/api/admin/invites/{invite_id}")
    async def admin_cancel_invite(invite_id: str, request: Request):
        admin = need_admin(request)
        if not re.fullmatch(r"[0-9a-f]{16}", invite_id):
            raise HTTPException(404, "That invite does not exist.")
        ctx.store.run("DELETE FROM invites WHERE code_hash LIKE ? AND used_by IS NULL", (invite_id + "%",))
        ctx.store.event("invite_cancelled", admin["id"])
        return {"ok": True}

    @app.get("/api/admin/events")
    async def admin_events(request: Request, limit: int = 100):
        need_admin(request)
        rows = ctx.store.all("SELECT id,ts,user_id,kind,detail FROM events ORDER BY id DESC LIMIT ?", (min(limit, 500),))
        for r in rows:
            r["detail"] = json.loads(r["detail"]) if r["detail"] else None
        return {"events": rows}

    # ------------------------------------------------------------------ browser extension
    def x_auth(request: Request):
        row, user = token_from(request)
        if row:
            return row, user
        user = session_user(request)
        if user:
            return {"id": "web:" + user["id"], "profile": "chat"}, user
        raise HTTPException(401, "A valid ExtraTunnel token is required.")

    @app.get("/api/x/status")
    async def x_status(request: Request):
        row, user = x_auth(request)
        if not str(row["id"]).startswith("web:"):
            ctx.heartbeats[row["id"]] = time.time()
        return {"ok": True, "version": VERSION, "user": user["name"], "mode": PROFILES[row["profile"]]["user"],
                "key_id": ctx.keys.key_id}

    @app.post("/api/x/seal")
    async def x_seal(request: Request):
        row, user = x_auth(request)
        body = await request.json()
        text = body.get("text") or ""
        scope = "x:%s:%s" % (row["id"], re.sub(r"[^A-Za-z0-9_.:-]", "_", str(body.get("conversation") or "default"))[:120])
        modes = dict(PROFILES[row["profile"] if row["profile"] in PROFILES else "chat"])
        site = str(body.get("site") or "")[:80]
        ob = Outbound(ctx.svc, scope, modes, "extension", user["id"], site=site, token=row["id"],
                      app="Browser", host=site or None)
        sealed = await asyncio.to_thread(ob.text, text, "user")
        observed = ob.observed                  # stance Observe: the text goes back as typed
        if observed:
            sealed = text
        elif body.get("guide", True):
            ob.pin(GUIDE)
        try:
            receipt = ob.finish(sealed)
        except Blocked as exc:                  # only under the stance Enforce
            return err(422, exc.why,
                       receipt=exc.receipt["body"]["id"])
        seen, items = set(), []
        for handle, original in ([] if observed else ob.items):
            if handle not in seen:
                seen.add(handle)
                items.append({"handle": handle, "type": handle.rsplit("_", 1)[0], "original": original})
        return {"text": sealed, "items": items, "counts": {} if observed else ob.counts, "would": ob.counts if observed else {},
                "guide": GUIDE, "stance": ob.stance, "receipt": {"id": receipt["body"]["id"], "n": receipt["body"]["n"]}}

    @app.post("/api/x/unseal")
    async def x_unseal(request: Request):
        row, _ = x_auth(request)
        body = await request.json()
        scope = "x:%s:%s" % (row["id"], re.sub(r"[^A-Za-z0-9_.:-]", "_", str(body.get("conversation") or "default"))[:120])
        text, rep = await asyncio.to_thread(ctx.svc.unseal, scope, body.get("text") or "")
        return {"text": text, "restored": rep.restored, "computed": rep.computed, "unknown": rep.unknown_handles}

    # ------------------------------------------------------------------ API gateway
    def upstream_headers(request: Request, drop_auth):
        headers = {}
        for k, v in request.headers.items():
            lk = k.lower()
            if lk in HOP_HEADERS or lk.startswith("x-extratunnel"):
                continue
            if lk in ("authorization", "x-api-key") and (drop_auth or v.replace("Bearer ", "").strip().startswith("et_")):
                continue
            headers[k] = v
        headers["accept-encoding"] = "identity"
        return headers

    def client_has_own_key(request: Request):
        auth = request.headers.get("authorization", "")
        own = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        key = request.headers.get("x-api-key", "")
        return bool((own and not own.startswith("et_")) or (key and not key.startswith("et_")))

    def find_provider(kind, model=None):
        candidates = [p for p in providers.provider_list(ctx.store) if p.get("enabled", True) and p["kind"] == kind and p.get("api_key_enc")]
        if model and "/" in model:
            pid, name = model.split("/", 1)
            for p in candidates:
                if p["id"] == pid:
                    return {**p, "api_key": ctx.keys.decrypt(bytes.fromhex(p["api_key_enc"]))}, name
        for p in candidates:
            if not model or model in p.get("models", []):
                return {**p, "api_key": ctx.keys.decrypt(bytes.fromhex(p["api_key_enc"]))}, model
        if candidates:
            p = candidates[0]
            return {**p, "api_key": ctx.keys.decrypt(bytes.fromhex(p["api_key_enc"]))}, model
        return None, model

    def app_name(request: Request):
        """A friendly name for the program that made a gateway call, from what it says about itself."""
        ua = (request.headers.get("x-extratunnel-app") or request.headers.get("user-agent") or "").lower()
        for needle, name in (("claude-cli", "Claude Code"), ("claude-code", "Claude Code"), ("codex", "Codex"), ("cursor", "Cursor"),
                             ("aider", "aider"), ("litellm", "LiteLLM app"), ("langchain", "LangChain app"), ("openai/python", "OpenAI SDK (Python)"),
                             ("openai/js", "OpenAI SDK (JavaScript)"), ("openai-node", "OpenAI SDK (JavaScript)"), ("anthropic/python", "Anthropic SDK (Python)"),
                             ("anthropic-sdk", "Anthropic SDK"), ("anthropic/js", "Anthropic SDK (JavaScript)"), ("ai-sdk", "Vercel AI SDK app"),
                             ("curl", "curl"), ("python", "Python script"), ("node", "Node script")):
            if needle in ua:
                return name
        return None

    def cli_model(name):
        name = (name or "").lower()
        return "opus" if "opus" in name else "haiku" if "haiku" in name else "sonnet"

    def response_headers(resp, receipt):
        out = {k: v for k, v in resp.headers.items() if k.lower() not in HOP_HEADERS}
        out["x-extratunnel-receipt"] = receipt["body"]["id"]
        return out

    tap_dir = os.environ.get("EXTRATUNNEL_TAP_DIR")   # tests only: keep a copy of every byte that leaves
    response_scopes = OrderedDict()                   # Responses API: reply id -> the conversation's Codebook
    noted = {}                                        # (address, reason) -> when a "let through" event was last written

    def remember_response(response_id, scope):
        if response_id:
            response_scopes[response_id] = scope
            while len(response_scopes) > 5000:
                response_scopes.popitem(last=False)

    class Through(Exception):
        """This request cannot be sealed here. Under Enforce the tool is told so; otherwise it is sent on as written."""

        def __init__(self, why, status=400):
            super().__init__(why)
            self.why, self.status = why, status

    def strict(user=None):
        """May a request that cannot be sealed be refused? Only under Enforce: the person's own resolved policy
        (their group's, else the company's), so an Enforce group is strict on an install set to Protect and back."""
        stance = ctx.svc.stance
        if user and user.get("id"):
            try:
                stance = ctx.resolver(user["id"]).concrete_stance(ctx.store)
            except Exception:                  # a policy that cannot be read falls back to the install's own setting
                stance = ctx.svc.stance
        return stance_mod.refuses(stance)

    def switched_off(row):
        """Is this the Switch's own token while ExtraTunnel is not connected (paused, or taken off this computer)?
        A tool that still carries the gateway's address then gets what it would get with no ExtraTunnel at all:
        its request is handed to the provider untouched and nothing is recorded. A token someone made by hand on
        the Connect page is not affected: whoever points a tool at it has asked for sealing."""
        sw = getattr(app.state, "switch", None)
        if sw is None:
            return False
        try:
            if row["id"] not in sw.token_ids():
                return False
            setting = sw.setting()
        except Exception:
            return False
        return not setting.get("on") or bool(setting.get("paused"))

    def provider_for(request: Request, rest):
        """Which provider a request the gateway does not seal was meant for. Anthropic's tools say so in a header."""
        if request.headers.get("anthropic-version") or request.headers.get("x-api-key") or rest.startswith("api/"):
            return "anthropic"
        return "openai"

    async def as_it_comes(resp):
        """A reply's bytes, piece by piece as the provider sends them, untouched."""
        try:
            if resp.is_stream_consumed:            # it was read whole already (a stand-in provider in a test does that)
                yield resp.content
            else:
                async for chunk in resp.aiter_raw():
                    yield chunk
        finally:
            await resp.aclose()

    async def relay(request: Request, provider, rest, cfg=None):
        """Hand a request to the provider exactly as the tool wrote it and hand the reply back as it comes:
        same method, same body bytes, same headers apart from the ones that name this computer or the tunnel."""
        base = ((cfg or {}).get("base_url") or ctx.store.get_setting(provider + "_base") or providers.KNOWN_BASES[provider]).rstrip("/")
        path = rest.lstrip("/")
        if provider == "openai" and base.endswith("/v1") and path.startswith("v1/"):
            path = path[3:]
        url = base + "/" + path + (("?" + request.url.query) if request.url.query else "")
        headers = {}
        for k, v in request.headers.items():
            lk = k.lower()
            if lk in RELAY_DROP or lk.startswith("x-extratunnel"):
                continue
            if lk in ("authorization", "x-api-key") and (cfg or v.replace("Bearer ", "").strip().startswith("et_")):
                continue
            headers[k] = v
        if cfg:
            if provider == "anthropic":
                headers["x-api-key"] = cfg["api_key"]
                headers.setdefault("anthropic-version", "2023-06-01")
            else:
                headers["authorization"] = "Bearer " + cfg["api_key"]
        data = await request.body()
        req = ctx.http.build_request(request.method, url, headers=headers, content=data or None)
        try:
            resp = await ctx.http.send(req, stream=True)
        except httpx.HTTPError as exc:
            status, code, message = netcfg.upstream_failure(exc)
            message += " The request was not delivered."
            body = ({"type": "error", "error": {"type": "api_error", "message": message}} if provider == "anthropic"
                    else {"error": {"message": message, "type": "api_error", "code": code}})
            return JSONResponse(body, status_code=status)
        out = {k: v for k, v in resp.headers.items() if k.lower() not in ("connection", "keep-alive", "transfer-encoding", "content-length")}
        return StreamingResponse(as_it_comes(resp), status_code=resp.status_code, headers=out)

    async def let_through(request: Request, provider, rest, why, user=None, cfg=None):
        """Nothing is refused outside Enforce: a request the gateway cannot seal is sent as written and written down
        (a count, a row in the live feed, and an event at most once a minute for the same address and reason)."""
        ctx.gateway["let_through"] += 1
        now, key = time.time(), (rest.split("?")[0][:80], why[:60])
        if now - noted.get(key, 0) >= 60:
            noted[key] = now
            if len(noted) > 2000:
                noted.clear()
            host = {"anthropic": "api.anthropic.com"}.get(provider, "api.openai.com")
            ctx.svc.note_refused(surface="gateway", host=host, app=app_name(request), user_id=(user or {}).get("id"),
                                 verdict="let through", why="Sent as written, not sealed: %s" % why)
            ctx.store.event("let_through", (user or {}).get("id"), host=host, rule="gateway", path="/" + key[0], why=why[:200],
                            stance=ctx.svc.stance)
        return await relay(request, provider, rest, cfg)

    def api_error(api, status, message, code="extratunnel_refused"):
        if api == "anthropic":
            return JSONResponse({"type": "error", "error": {"type": "invalid_request_error" if status < 500 else "api_error",
                                                            "message": message}}, status_code=status)
        return JSONResponse({"error": {"message": message, "type": "invalid_request_error" if status < 500 else "api_error",
                                       "code": code}}, status_code=status)

    def raw_reply(resp, receipt):
        """The provider's reply handed on byte for byte (nothing in the request was swapped, so nothing is put back)."""
        headers = response_headers(resp, receipt)
        headers.pop("content-length", None)
        return StreamingResponse(as_it_comes(resp), status_code=resp.status_code, headers=headers,
                                 media_type=resp.headers.get("content-type") or None)

    async def forward(method, url, headers, data, receipt, scope, api, streaming, call=None, plain=False):
        """Send the request and unseal the reply. `call` is the adapter's Call when one sealed the request (it knows
        how to unseal its own reply). `plain`: nothing was swapped, so the reply is handed on untouched as it arrives."""
        if tap_dir:
            Path(tap_dir).mkdir(parents=True, exist_ok=True)
            (Path(tap_dir) / ("%s.json" % receipt["body"]["id"])).write_bytes(data)
        req = ctx.http.build_request(method, url, headers=headers, content=data)
        try:
            resp = await ctx.http.send(req, stream=True)
        except httpx.HTTPError as exc:
            status, code, message = netcfg.upstream_failure(exc)
            message += " The sealed request was not delivered."
            ctx.store.event("upstream_unreachable", None, receipt=receipt["body"]["id"], error=type(exc).__name__)
            body = ({"type": "error", "error": {"type": "api_error", "message": message}} if api == "anthropic"
                    else {"error": {"message": message, "type": "api_error", "code": code}})
            return JSONResponse(body, status_code=status, headers={"x-extratunnel-receipt": receipt["body"]["id"]})
        ctype = resp.headers.get("content-type", "")
        if plain and call is None:
            return raw_reply(resp, receipt)
        if resp.status_code < 400 and streaming and "event-stream" in ctype:
            if call is not None:
                stream = call.stream(ctype)
            elif api == "responses":
                stream = gateway.ResponsesStream(ctx.svc, scope, lambda rid: remember_response(rid, scope), plain=plain)
            else:
                stream = gateway.OpenAIStream(ctx.svc, scope, plain=plain)

            async def body():
                try:
                    async for chunk in resp.aiter_raw():
                        out = stream.feed(chunk)
                        if out:
                            yield out
                    tail = stream.close() if hasattr(stream, "close") else b""
                    if tail:
                        yield tail
                finally:
                    await resp.aclose()
            return StreamingResponse(body(), status_code=resp.status_code, headers=response_headers(resp, receipt),
                                     media_type="text/event-stream")
        raw = await resp.aread()
        await resp.aclose()
        if resp.status_code < 400 and "json" in ctype:
            if call is not None:
                raw = await asyncio.to_thread(call.unseal_body, raw, ctype)
            else:
                try:
                    payload = json.loads(raw)
                    if api == "responses":
                        remember_response(payload.get("id") if isinstance(payload, dict) else None, scope)
                        payload = gateway.unseal_responses(ctx.svc, scope, payload)
                    else:
                        payload = gateway.unseal_openai(ctx.svc, scope, payload)
                    if not plain:
                        raw = json.dumps(payload, ensure_ascii=False).encode()
                except ValueError:
                    pass
        return Response(raw, status_code=resp.status_code, headers=response_headers(resp, receipt), media_type=ctype or None)

    def blocked_response(exc, api):
        message = ("ExtraTunnel blocked this request before it left the device. %s Receipt %s."
                   % (exc.why, exc.receipt["body"]["id"]))
        return api_error("anthropic" if api == "anthropic" else "openai", 422, message, "extratunnel_blocked")

    async def read_body(request: Request):
        try:
            body = json.loads(await request.body())
        except ValueError:
            raise Through("The request body is not valid JSON.")
        if not isinstance(body, dict):
            raise Through("The request body must be a JSON object.")
        return body

    async def prepare(request: Request, row, user, api, surface):
        """Seal an OpenAI-format request. Returns (body as sent by the tool, sealed body, scope, outbound)."""
        body = await read_body(request)
        explicit = request.headers.get("x-extratunnel-scope")
        if api == "responses":
            scope = response_scopes.get(body.get("previous_response_id")) if not explicit else None
            scope = scope or gateway.conversation_scope(row["id"], gateway.responses_messages(body), explicit)
        else:
            scope = gateway.conversation_scope(row["id"], body.get("messages"), explicit)
        modes = PROFILES.get(row["profile"], PROFILES["agent"])
        ob = Outbound(ctx.svc, scope, modes, surface, user["id"], model=str(body.get("model") or "")[:80], token=row["id"],
                      app=app_name(request), host="api.openai.com")
        images = ctx.images_for(user["id"])
        try:
            if api == "responses":
                # a conversation the provider keeps: its earlier turns are not in this request, and may hold stand-ins
                ob.continues = gateway.continues_stored(body) and ctx.svc.swapped(scope)
                sealed = await asyncio.to_thread(gateway.seal_responses, body, ob, images, gateway.FULL_GUIDE, ob.continues)
            else:
                ob.continues = False
                sealed = await asyncio.to_thread(gateway.seal_openai, body, ob, images)
        except Exception as exc:                   # a shape the sealing code did not expect
            raise Through("ExtraTunnel could not seal this request (%s)." % type(exc).__name__, 422)
        return body, sealed, scope, ob

    def refused(api, exc):
        """The answer under Enforce to a request that cannot be sealed: nothing was sent, and why."""
        why = exc.why.rstrip(".") + "."
        return api_error(api, exc.status, why if "not sent" in why else why + " It was not sent.")

    async def anthropic_route(request: Request, token: str = None):
        return await anthropic_call(request, token, "messages")

    async def anthropic_call(request: Request, token=None, tail="messages"):
        row, user = need_token(request, token)
        rest, count = "v1/" + tail, tail != "messages"
        if switched_off(row):
            ctx.gateway["off"] += 1
            return await relay(request, "anthropic", rest)
        cfg, model = None, None
        try:
            body = await read_body(request)
            cfg, model = find_provider("anthropic", body.get("model"))
            env = wire.Env(ctx.svc, ctx.scopes, ctx.images_for(user["id"]), user["id"], app_name(request), owner=row["id"],
                           explicit=request.headers.get("x-extratunnel-scope"),
                           surface="gateway-anthropic-count" if count else "gateway-anthropic",
                           modes=PROFILES.get(row["profile"], PROFILES["agent"]), meta={"token": row["id"]})
            req = wire.Request("api.anthropic.com", "POST", "/" + rest, request.url.query,
                               [(k.lower(), v) for k, v in request.headers.items()], await request.body(), parsed=body)
            try:
                call = await asyncio.to_thread(wire.AnthropicAdapter(count=count).open, req, env)
            except wire.Refuse as exc:
                raise Through(exc.message, exc.status)
            except Exception as exc:
                raise Through("ExtraTunnel could not seal this request (%s)." % type(exc).__name__, 422)
        except Through as exc:
            if strict(user) or not (cfg or client_has_own_key(request)):
                return refused("anthropic", exc)
            return await let_through(request, "anthropic", rest, exc.why, user, cfg)
        ob, sealed, scope, observed = call.ob, call.body, call.scope, call.ob.observed
        own = client_has_own_key(request)
        if not cfg and not own:
            # no upstream credentials at all: answer through the local Claude Code sign-in (text only)
            if count:
                return JSONResponse({"input_tokens": max(1, len(json.dumps(sealed)) // 4)})
            system, msgs = gateway.flatten_for_cli(body if observed else sealed, "anthropic")
            try:
                receipt = ob.finish({"system": system, "messages": msgs})
            except Blocked as exc:
                return blocked_response(exc, "anthropic")
            cli = {"id": "claude-cli", "kind": "claude-cli"}
            try:
                reply = await providers.complete(cli, system, msgs, cli_model(body.get("model")))
            except providers.ProviderError as exc:
                return JSONResponse({"type": "error", "error": {"type": "api_error", "message": str(exc)}}, status_code=502)
            text = reply if observed else ctx.svc.unseal(scope, reply)[0]
            message = {"id": "msg_" + new_id(), "type": "message", "role": "assistant", "model": body.get("model") or "claude",
                       "content": [{"type": "text", "text": text}], "stop_reason": "end_turn", "stop_sequence": None,
                       "usage": {"input_tokens": 0, "output_tokens": 0}}
            headers = {"x-extratunnel-receipt": receipt["body"]["id"]}
            if not body.get("stream"):
                return JSONResponse(message, headers=headers)

            async def events():
                yield gateway._sse("message_start", {"type": "message_start", "message": {**message, "content": [], "stop_reason": None}})
                yield gateway._sse("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
                yield gateway._sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}})
                yield gateway._sse("content_block_stop", {"type": "content_block_stop", "index": 0})
                yield gateway._sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 0}})
                yield gateway._sse("message_stop", {"type": "message_stop"})
            return StreamingResponse(events(), media_type="text/event-stream", headers=headers)
        if observed:                               # as written (apart from the model's name, when the provider is the gateway's own)
            data = json.dumps({**body, "model": model}, ensure_ascii=False).encode() if (cfg and model) else await request.body()
        else:
            if cfg and model:
                sealed["model"] = model
                call.redo()
            data = call.data
        try:
            receipt = ob.finish(data)
        except Blocked as exc:
            return blocked_response(exc, "anthropic")
        ctx.gateway["observed" if observed else "sealed"] += 1
        headers = upstream_headers(request, drop_auth=bool(cfg))
        if cfg:
            headers["x-api-key"] = cfg["api_key"]
            headers.setdefault("anthropic-version", "2023-06-01")
        headers["content-type"] = "application/json"
        base = ((cfg or {}).get("base_url") or ctx.store.get_setting("anthropic_base") or providers.KNOWN_BASES["anthropic"]).rstrip("/")
        url = base + "/v1/" + tail + (("?" + request.url.query) if request.url.query else "")
        return await forward("POST", url, headers, data, receipt, scope, "anthropic", bool(body.get("stream")) and not count,
                             call=None if observed else call, plain=observed)

    async def openai_route(request: Request, token: str = None):
        row, user = need_token(request, token)
        if switched_off(row):
            ctx.gateway["off"] += 1
            return await relay(request, "openai", "v1/chat/completions")
        cfg = None
        try:
            cfg, model = find_provider("openai", None)
            body, sealed, scope, ob = await prepare(request, row, user, "openai", "gateway-openai")
        except Through as exc:
            if strict(user) or not (cfg or client_has_own_key(request)):
                return refused("openai", exc)
            return await let_through(request, "openai", "v1/chat/completions", exc.why, user, cfg)
        cfg, model = find_provider("openai", body.get("model"))
        own = client_has_own_key(request)
        observed = ob.observed
        if not cfg and not own:
            system, msgs = gateway.flatten_for_cli(body if observed else sealed, "openai")
            try:
                receipt = ob.finish({"system": system, "messages": msgs})
            except Blocked as exc:
                return blocked_response(exc, "openai")
            try:
                reply = await providers.complete({"id": "claude-cli", "kind": "claude-cli"}, system, msgs, cli_model(body.get("model")))
            except providers.ProviderError as exc:
                return JSONResponse({"error": {"message": str(exc), "type": "api_error"}}, status_code=502)
            text = reply if observed else ctx.svc.unseal(scope, reply)[0]
            base = {"id": "chatcmpl-" + new_id(), "created": int(time.time()), "model": body.get("model") or "claude"}
            headers = {"x-extratunnel-receipt": receipt["body"]["id"]}
            if not body.get("stream"):
                return JSONResponse({**base, "object": "chat.completion", "choices": [{"index": 0, "finish_reason": "stop",
                                     "message": {"role": "assistant", "content": text}}],
                                     "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}, headers=headers)

            async def events():
                chunk = {**base, "object": "chat.completion.chunk"}
                yield gateway._sse(None, {**chunk, "choices": [{"index": 0, "delta": {"role": "assistant", "content": text}, "finish_reason": None}]})
                yield gateway._sse(None, {**chunk, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
                yield b"data: [DONE]\n\n"
            return StreamingResponse(events(), media_type="text/event-stream", headers=headers)
        return await send_openai(request, "chat/completions", "openai", body, sealed, scope, ob, cfg, model)

    async def send_openai(request, tail, api, body, sealed, scope, ob, cfg, model):
        observed = ob.observed
        if observed:
            data = json.dumps({**body, "model": model}, ensure_ascii=False).encode() if (cfg and model) else await request.body()
        else:
            if cfg and model:
                sealed["model"] = model
            # sealing changed nothing at all: the tool's own bytes are sent on, not a rewritten copy
            data = await request.body() if sealed == body else json.dumps(sealed, ensure_ascii=False).encode()
        try:
            receipt = ob.finish(data)
        except Blocked as exc:
            return blocked_response(exc, "openai")
        ctx.gateway["observed" if observed else "sealed"] += 1
        headers = upstream_headers(request, drop_auth=bool(cfg))
        if cfg:
            headers["authorization"] = "Bearer " + cfg["api_key"]
        headers["content-type"] = "application/json"
        base = ((cfg or {}).get("base_url") or ctx.store.get_setting("openai_base") or providers.KNOWN_BASES["openai"]).rstrip("/")
        # nothing swapped in this request (and no stored earlier turn that holds a stand-in): the reply needs nothing put back
        plain = observed or (not ob.counts and not getattr(ob, "continues", False))
        return await forward("POST", base + "/" + tail, headers, data, receipt, scope, api, bool(body.get("stream")), plain=plain)

    async def responses_route(request: Request, token: str = None):
        row, user = need_token(request, token)
        if switched_off(row):
            ctx.gateway["off"] += 1
            return await relay(request, "openai", "v1/responses")
        cfg = None
        try:
            cfg, model = find_provider("openai", None)
            body, sealed, scope, ob = await prepare(request, row, user, "responses", "gateway-responses")
        except Through as exc:
            if strict(user) or not (cfg or client_has_own_key(request)):
                return refused("openai", exc)
            return await let_through(request, "openai", "v1/responses", exc.why, user, cfg)
        cfg, model = find_provider("openai", body.get("model"))
        if not cfg and not client_has_own_key(request):
            return JSONResponse({"error": {"message": "The Responses API needs an OpenAI-compatible provider key. Add one in "
                                           "Settings, or send your own key with the tunnel token in the address. Nothing was sent.",
                                           "type": "invalid_request_error"}}, status_code=400)
        return await send_openai(request, "responses", "responses", body, sealed, scope, ob, cfg, model)

    async def models_route(request: Request, token: str = None):
        row, _ = need_token(request, token)
        if switched_off(row):
            ctx.gateway["off"] += 1
            return await relay(request, provider_for(request, "v1/models"), "v1/models")
        data = [{"id": m["id"], "object": "model", "owned_by": m["provider"], "type": "model", "display_name": m["label"]}
                for m in providers.models(ctx.store)]
        return {"object": "list", "data": data, "has_more": False}

    async def unsupported(request: Request, rest: str = "", token: str = None):
        """An address under /v1/ that the gateway does not seal (embeddings, files, batches and so on)."""
        return await other(request, "v1/" + rest, token)

    async def other_route(request: Request, rest: str = "", token: str = None):
        """Any other address a tool reaches through its tunnel address: a tool's own sign-in, settings and usage calls."""
        return await other(request, rest, token)

    async def other(request: Request, rest, token):
        row, user = need_token(request, token)
        provider = provider_for(request, rest)
        if switched_off(row):
            ctx.gateway["off"] += 1
            return await relay(request, provider, rest)
        if not strict(user) and client_has_own_key(request):
            # Nothing is refused outside Enforce. The gateway does not know this address, so it cannot seal what is
            # sent to it; it is handed on as written, with the tool's own key, and written down.
            return await let_through(request, provider, rest, "an address the gateway does not seal (/%s)" % rest.split("?")[0][:60], user)
        if not rest.startswith("v1/"):
            raise HTTPException(404, "Not found.")
        return JSONResponse({"type": "error", "error": {"type": "not_found_error", "message":
                             "ExtraTunnel does not handle /%s yet, so it was not sent. Supported: /v1/messages, "
                             "/v1/chat/completions and /v1/responses." % rest}}, status_code=501)

    every = ["GET", "POST", "PUT", "PATCH", "DELETE"]
    for prefix in ("", "/t/{token}"):
        app.add_api_route(prefix + "/v1/messages", anthropic_route, methods=["POST"])
        app.add_api_route(prefix + "/v1/messages/count_tokens", _count_tokens_factory(anthropic_call), methods=["POST"])
        app.add_api_route(prefix + "/v1/chat/completions", openai_route, methods=["POST"])
        app.add_api_route(prefix + "/chat/completions", openai_route, methods=["POST"])
        app.add_api_route(prefix + "/v1/responses", responses_route, methods=["POST"])
        app.add_api_route(prefix + "/responses", responses_route, methods=["POST"])
        app.add_api_route(prefix + "/v1/models", models_route, methods=["GET"])
        app.add_api_route(prefix + "/v1/{rest:path}", unsupported, methods=every)
    app.add_api_route("/t/{token}/{rest:path}", other_route, methods=every)

    # ------------------------------------------------------------------ benchmarks (read-only, from files)
    @app.get("/api/bench")
    async def bench(request: Request):
        need_user(request)
        out = {"available": False}
        for root in (package_dir() / "benchdata", package_dir().parents[1] / "bench"):
            results, landscape = root / "RESULTS.md", root / "competitors" / "landscape.md"
            if results.is_file() and "results_md" not in out:
                out["results_md"] = results.read_text(encoding="utf-8")
            if landscape.is_file() and "landscape_md" not in out:
                out["landscape_md"] = landscape.read_text(encoding="utf-8")
            summary = root / "results" / "summary.json"
            if summary.is_file() and "summary" not in out:
                try:
                    out["summary"] = json.loads(summary.read_text(encoding="utf-8"))
                except ValueError:
                    pass
        out["available"] = "results_md" in out or "landscape_md" in out
        return out

    if guard_mod is not None:
        guard_mod.register(app, ctx)
    try:                                   # the one switch: status and on/off for every surface
        from . import switch as switch_mod
        switch_mod.register(app, ctx)
    except ImportError:
        pass
    except Exception as exc:               # a problem in an optional part must not stop the app from starting
        ctx.store.event("switch_unavailable", None, error=str(exc)[:200])
    try:                                   # phones paired with this computer (phones.py)
        from . import phones as phones_routes
        phones_routes.register(app, ctx)
    except Exception as exc:
        ctx.store.event("phones_unavailable", None, error=str(exc)[:200])
    try:                                   # device and network security: /security/ and /api/sec/ (security/)
        from .security import routes as security_routes
        security_routes.register(app, ctx)
    except Exception as exc:
        ctx.store.event("security_unavailable", None, error=str(exc)[:200])
    try:                                   # the ExtraTunnel Dongle, the hardware key (dongle.py)
        from . import dongle as dongle_routes
        dongle_routes.register_routes(app, ctx)
    except Exception as exc:
        ctx.store.event("dongle_unavailable", None, error=str(exc)[:200])

    # ------------------------------------------------------------------ teams, policies, activity, fleet (teamroutes.py)
    def after_company():
        ctx.apply_protection()
        ctx.apply_stance()
        if guard_mod is not None and guard_mod.STATE.proxy is not None:
            guard_mod.STATE.proxy.rules_changed()
        sw = getattr(app.state, "switch", None)
        if sw is not None:
            sw._cache.clear()
    teamroutes.register(app, ctx, need_user, need_admin, sse, after_company)
    connectors.register(app, ctx, need_user, need_admin, start_session)

    # ------------------------------------------------------------------ the web app (static files)
    @app.get("/{path:path}", include_in_schema=False)
    async def static(path: str, request: Request):
        if path.startswith(("api/", "v1/", "t/")):
            raise HTTPException(404, "Not found.")
        target = (web / path).resolve() if path else web / "index.html"
        if path and web.resolve() in target.parents and target.is_file():
            headers = {"Cache-Control": "no-cache"} if target.suffix in (".html", ".js", ".css", ".json") else {"Cache-Control": "public, max-age=604800"}
            return FileResponse(target, media_type=mimetypes.guess_type(str(target))[0], headers=headers)
        index = web / "index.html"
        if index.is_file():
            return FileResponse(index, media_type="text/html", headers={"Cache-Control": "no-cache"})
        return PlainTextResponse("ExtraTunnel %s is running. The web app files are not installed." % VERSION)

    return app


def _count_tokens_factory(route):
    async def count_tokens(request: Request, token: str = None):
        return await route(request, token, "messages/count_tokens")
    return count_tokens
