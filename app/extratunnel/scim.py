# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""SCIM 2.0 provisioning, the minimal part identity providers use (RFC 7643/7644).

    /scim/v2/Users     list (filter userName/externalId eq), get, create, PUT, PATCH (active, names, email), delete
    /scim/v2/Groups    list (filter displayName eq), get, create, PATCH (members add/remove/replace, displayName), delete
    /scim/v2/ServiceProviderConfig

Bearer token made by the owner on the Connectors page (setting "scim", only its hash is kept).
People map to ExtraTunnel accounts (role Member, no password: they sign in with the company sign-in);
groups map to ExtraTunnel groups. A person is in one group here, so the last group that adds them wins.
The owner account cannot be deactivated or deleted through SCIM.
PATCH request shapes follow what Okta and Microsoft Entra ID send (Entra sends "Replace" and "False" strings).
"""
from __future__ import annotations

import json
import re
import time

from fastapi import Request
from fastapi.responses import JSONResponse, Response

from . import team
from .crypto import new_id, new_token, token_hash

SETTING = "scim"
USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
CT = "application/scim+json"
SCHEMA = "CREATE TABLE IF NOT EXISTS scim_ext(id TEXT PRIMARY KEY, external_id TEXT);"
_FILTER = re.compile(r'^\s*(\w+)\s+eq\s+"([^"]*)"\s*$', re.I)
_MEMBER_PATH = re.compile(r'^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$', re.I)


def make_token(store):
    raw = new_token("scim")
    store.set_setting(SETTING, {"token_hash": token_hash(raw), "created": int(time.time())})
    return raw


def state(store):
    s = store.get_setting(SETTING) or {}
    return {"enabled": bool(s.get("token_hash")), "created": s.get("created")}


def _truthy(v):
    return v.strip().lower() == "true" if isinstance(v, str) else bool(v)


def register(app, ctx):
    store = ctx.store
    store._db.executescript(SCHEMA)

    def out(body, status=200):
        return JSONResponse(body, status_code=status, media_type=CT)

    def fail(status, detail, scim_type=None):
        body = {"schemas": [ERROR], "status": str(status), "detail": detail}
        if scim_type:
            body["scimType"] = scim_type
        return out(body, status)

    def authorised(request):
        s = store.get_setting(SETTING) or {}
        auth = request.headers.get("authorization", "")
        raw = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        return bool(s.get("token_hash") and raw and token_hash(raw) == s["token_hash"])

    def ext(rid):
        row = store.one("SELECT external_id FROM scim_ext WHERE id=?", (rid,))
        return row["external_id"] if row else None

    def set_ext(rid, value):
        if value is not None:
            store.run("INSERT INTO scim_ext(id,external_id) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET external_id=excluded.external_id",
                      (rid, str(value)[:200]))

    def base(request):
        return str(request.base_url).rstrip("/") + "/scim/v2"

    def user_res(u, request):
        parts = (u["name"] or "").split(" ", 1)
        g = team.group(store, u["group_id"]) if u.get("group_id") else None
        res = {"schemas": [USER], "id": u["id"], "userName": u["email"], "displayName": u["name"],
               "name": {"formatted": u["name"], "givenName": parts[0], "familyName": parts[1] if len(parts) > 1 else ""},
               "emails": [{"value": u["email"], "primary": True, "type": "work"}], "active": not u["disabled"],
               "groups": [{"value": g["id"], "display": g["name"]}] if g else [],
               "meta": {"resourceType": "User", "created": _iso(u["created"]), "location": base(request) + "/Users/" + u["id"]}}
        e = ext(u["id"])
        if e:
            res["externalId"] = e
        return res

    def group_res(g, request, members=True):
        res = {"schemas": [GROUP], "id": g["id"], "displayName": g["name"],
               "meta": {"resourceType": "Group", "created": _iso(g.get("created")), "location": base(request) + "/Groups/" + g["id"]}}
        if members:
            res["members"] = [{"value": r["id"], "display": r["email"]}
                              for r in store.all("SELECT id,email FROM users WHERE group_id=? ORDER BY created", (g["id"],))]
        e = ext(g["id"])
        if e:
            res["externalId"] = e
        return res

    def get_user(uid):
        return store.one("SELECT id,email,name,role,group_id,disabled,created FROM users WHERE id=?", (uid,))

    def listing(items, request):
        try:
            start = max(1, int(request.query_params.get("startIndex", 1)))
            count = max(0, min(int(request.query_params.get("count", 100)), 500))
        except ValueError:
            start, count = 1, 100
        page = items[start - 1:start - 1 + count]
        return out({"schemas": [LIST], "totalResults": len(items), "startIndex": start, "itemsPerPage": len(page), "Resources": page})

    def email_of(body):
        emails = body.get("emails") or []
        primary = next((e.get("value") for e in emails if isinstance(e, dict) and e.get("primary")), None)
        value = body.get("userName") or primary or (emails[0].get("value") if emails and isinstance(emails[0], dict) else "")
        return str(value or "").strip().lower()

    def name_of(body, fallback):
        n = body.get("name") if isinstance(body.get("name"), dict) else {}
        full = body.get("displayName") or n.get("formatted") or " ".join(x for x in (n.get("givenName"), n.get("familyName")) if x)
        return (str(full or "").strip() or fallback)[:80]

    def deactivate(u, active):
        if not active and u["role"] == team.OWNER:
            return False
        store.run("UPDATE users SET disabled=? WHERE id=?", (0 if active else 1, u["id"]))
        if not active:
            store.run("DELETE FROM sessions WHERE user_id=?", (u["id"],))
        return True

    # ------------------------------------------------------------------ discovery
    @app.get("/scim/v2/ServiceProviderConfig")
    async def spc(request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        return out({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                    "patch": {"supported": True}, "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
                    "filter": {"supported": True, "maxResults": 500}, "changePassword": {"supported": False},
                    "sort": {"supported": False}, "etag": {"supported": False},
                    "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token", "description": "Made on the Connectors page."}]})

    # ------------------------------------------------------------------ users
    @app.get("/scim/v2/Users")
    async def list_users(request: Request, filter: str = ""):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        rows = store.all("SELECT id,email,name,role,group_id,disabled,created FROM users ORDER BY created")
        if filter:
            m = _FILTER.match(filter)
            if not m:
                return fail(400, "Only 'attribute eq \"value\"' filters are supported.", "invalidFilter")
            attr, value = m.group(1).lower(), m.group(2)
            if attr == "username":
                rows = [r for r in rows if r["email"] == value.lower()]
            elif attr == "externalid":
                rows = [r for r in rows if ext(r["id"]) == value]
            elif attr == "id":
                rows = [r for r in rows if r["id"] == value]
            else:
                return fail(400, "Filter on userName, externalId or id.", "invalidFilter")
        return listing([user_res(r, request) for r in rows], request)

    @app.get("/scim/v2/Users/{uid}")
    async def one_user(uid: str, request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        u = get_user(uid)
        return out(user_res(u, request)) if u else fail(404, "No such user.")

    @app.post("/scim/v2/Users")
    async def create_user(request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        body = await request.json()
        email = email_of(body)
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return fail(400, "userName must be an email address.", "invalidValue")
        if store.one("SELECT id FROM users WHERE email=?", (email,)):
            return fail(409, "A user with this userName already exists.", "uniqueness")
        uid = new_id("u_")
        store.run("INSERT INTO users(id,email,name,pw,role,created,disabled) VALUES(?,?,?,?,?,?,?)",
                  (uid, email, name_of(body, email.split("@")[0]), "sso-only", team.MEMBER, int(time.time()),
                   0 if _truthy(body.get("active", True)) else 1))
        set_ext(uid, body.get("externalId"))
        store.event("scim_user_created", None, user=uid)
        return out(user_res(get_user(uid), request), 201)

    @app.put("/scim/v2/Users/{uid}")
    async def replace_user(uid: str, request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        u = get_user(uid)
        if not u:
            return fail(404, "No such user.")
        body = await request.json()
        email = email_of(body) or u["email"]
        other = store.one("SELECT id FROM users WHERE email=? AND id<>?", (email, uid))
        if other:
            return fail(409, "A user with this userName already exists.", "uniqueness")
        if not deactivate(u, _truthy(body.get("active", True))):
            return fail(400, "The owner account cannot be deactivated through SCIM.", "mutability")
        store.run("UPDATE users SET email=?, name=? WHERE id=?", (email, name_of(body, u["name"]), uid))
        set_ext(uid, body.get("externalId"))
        team.changed()
        store.event("scim_user_changed", None, user=uid)
        return out(user_res(get_user(uid), request))

    @app.patch("/scim/v2/Users/{uid}")
    async def patch_user(uid: str, request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        u = get_user(uid)
        if not u:
            return fail(404, "No such user.")
        body = await request.json()
        changes = {}
        for op in body.get("Operations") or []:
            kind = str(op.get("op", "")).lower()
            if kind not in ("replace", "add"):
                continue
            path, value = op.get("path"), op.get("value")
            items = value.items() if not path and isinstance(value, dict) else [(path, value)]
            for p, v in items:
                p = str(p or "")
                low = p.lower()
                if low == "active":
                    changes["active"] = _truthy(v)
                elif low in ("username",) or low.startswith("emails"):
                    changes["email"] = str(v[0].get("value") if isinstance(v, list) and v else v).strip().lower()
                elif low in ("displayname", "name.formatted"):
                    changes["name"] = str(v)[:80]
                elif low == "name.givenname":
                    changes["given"] = str(v)
                elif low == "name.familyname":
                    changes["family"] = str(v)
                elif low == "name" and isinstance(v, dict):
                    changes["given"], changes["family"] = v.get("givenName", ""), v.get("familyName", "")
                elif low == "externalid":
                    set_ext(uid, v)
        if "active" in changes and not deactivate(u, changes["active"]):
            return fail(400, "The owner account cannot be deactivated through SCIM.", "mutability")
        if "email" in changes and re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", changes["email"]):
            if store.one("SELECT id FROM users WHERE email=? AND id<>?", (changes["email"], uid)):
                return fail(409, "A user with this userName already exists.", "uniqueness")
            store.run("UPDATE users SET email=? WHERE id=?", (changes["email"], uid))
        if "given" in changes or "family" in changes:
            parts = (u["name"] or "").split(" ", 1)
            given = changes.get("given", parts[0])
            family = changes.get("family", parts[1] if len(parts) > 1 else "")
            changes.setdefault("name", " ".join(x for x in (given, family) if x))
        if changes.get("name"):
            store.run("UPDATE users SET name=? WHERE id=?", (changes["name"][:80], uid))
        team.changed()
        store.event("scim_user_changed", None, user=uid, active=changes.get("active", not u["disabled"]))
        return out(user_res(get_user(uid), request))

    @app.delete("/scim/v2/Users/{uid}")
    async def delete_user(uid: str, request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        u = get_user(uid)
        if not u:
            return fail(404, "No such user.")
        if u["role"] == team.OWNER:
            return fail(400, "The owner account cannot be deleted through SCIM.", "mutability")
        for sql in ("DELETE FROM sessions WHERE user_id=?", "UPDATE tokens SET revoked=1 WHERE user_id=?",
                    "UPDATE devices SET revoked=1 WHERE user_id=?", "DELETE FROM scim_ext WHERE id=?", "DELETE FROM users WHERE id=?"):
            store.run(sql, (uid,))
        team.changed()
        store.event("scim_user_deleted", None, user=uid)
        return Response(status_code=204)

    # ------------------------------------------------------------------ groups
    def set_members(gid, ids, add=True):
        ids = [i for i in ids if isinstance(i, str)][:5000]
        if not ids:
            return
        marks = ",".join("?" * len(ids))
        if add:
            store.run("UPDATE users SET group_id=? WHERE id IN (%s)" % marks, (gid, *ids))
        else:
            store.run("UPDATE users SET group_id=NULL WHERE group_id=? AND id IN (%s)" % marks, (gid, *ids))

    def member_ids(value):
        return [m.get("value") for m in (value if isinstance(value, list) else [value]) if isinstance(m, dict)]

    @app.get("/scim/v2/Groups")
    async def list_groups(request: Request, filter: str = "", excludedAttributes: str = ""):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        rows = team.groups(store)
        if filter:
            m = _FILTER.match(filter)
            if not m or m.group(1).lower() not in ("displayname", "externalid", "id"):
                return fail(400, "Filter on displayName, externalId or id.", "invalidFilter")
            attr, value = m.group(1).lower(), m.group(2)
            rows = [g for g in rows if (g["name"] if attr == "displayname" else ext(g["id"]) if attr == "externalid" else g["id"]) == value]
        members = "members" not in excludedAttributes
        return listing([group_res(g, request, members) for g in rows], request)

    @app.get("/scim/v2/Groups/{gid}")
    async def one_group(gid: str, request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        g = team.group(store, gid)
        return out(group_res(g, request)) if g else fail(404, "No such group.")

    @app.post("/scim/v2/Groups")
    async def create_group(request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        body = await request.json()
        name = str(body.get("displayName") or "").strip()[:60]
        if not name:
            return fail(400, "displayName is required.", "invalidValue")
        if any(g["name"] == name for g in team.groups(store)):
            return fail(409, "A group with this displayName already exists.", "uniqueness")
        gid = new_id("g_")
        store.run("INSERT INTO groups(id,name,managers,policy,created) VALUES(?,?,?,?,?)",
                  (gid, name, "[]", json.dumps(team.company_policy(store)), int(time.time())))
        set_ext(gid, body.get("externalId"))
        set_members(gid, member_ids(body.get("members") or []))
        team.changed()
        store.event("scim_group_created", None, group=gid)
        return out(group_res(team.group(store, gid), request), 201)

    @app.patch("/scim/v2/Groups/{gid}")
    async def patch_group(gid: str, request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        if not team.group(store, gid):
            return fail(404, "No such group.")
        body = await request.json()
        for op in body.get("Operations") or []:
            kind, path, value = str(op.get("op", "")).lower(), str(op.get("path") or ""), op.get("value")
            one = _MEMBER_PATH.match(path)
            if kind == "remove" and one:
                set_members(gid, [one.group(1)], add=False)
            elif kind == "remove" and path.lower() == "members":
                if value is None:
                    store.run("UPDATE users SET group_id=NULL WHERE group_id=?", (gid,))
                else:
                    set_members(gid, member_ids(value), add=False)
            elif kind in ("add", "replace") and path.lower() == "members":
                if kind == "replace":
                    store.run("UPDATE users SET group_id=NULL WHERE group_id=?", (gid,))
                set_members(gid, member_ids(value))
            elif kind in ("add", "replace") and path.lower() == "displayname":
                store.run("UPDATE groups SET name=? WHERE id=?", (str(value).strip()[:60], gid))
            elif kind in ("add", "replace") and path.lower() == "externalid":
                set_ext(gid, value)
            elif kind in ("add", "replace") and not path and isinstance(value, dict):
                if value.get("displayName"):
                    store.run("UPDATE groups SET name=? WHERE id=?", (str(value["displayName"]).strip()[:60], gid))
                if "members" in value:
                    set_members(gid, member_ids(value["members"]))
                if value.get("externalId"):
                    set_ext(gid, value["externalId"])
        team.changed()
        store.event("scim_group_changed", None, group=gid)
        return Response(status_code=204)                  # what Okta and Entra expect

    @app.delete("/scim/v2/Groups/{gid}")
    async def delete_group(gid: str, request: Request):
        if not authorised(request):
            return fail(401, "A valid SCIM token is required.")
        if not team.group(store, gid):
            return fail(404, "No such group.")
        store.run("UPDATE users SET group_id=NULL WHERE group_id=?", (gid,))
        store.run("DELETE FROM groups WHERE id=?", (gid,))
        store.run("DELETE FROM scim_ext WHERE id=?", (gid,))
        team.changed()
        store.event("scim_group_deleted", None, group=gid)
        return Response(status_code=204)


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts or 0)))
