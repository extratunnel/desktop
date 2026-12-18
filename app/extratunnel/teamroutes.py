# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""HTTP routes for teams, policies, the rules lab, value-free activity and the fleet link (see team.py, fleet.py).

Every route checks the role on the server: owner (stored as "admin"), manager (their groups only), member (self).
"""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import StreamingResponse

from . import connectors, fleet, team
from .crypto import new_id, new_token, token_hash
from .engine.detect.exact import values as exact_values
from .engine.sealer import CLOSE, HANDLE_RE, OPEN, Policy, Sealer, Vault
from .tunnel import Sealed, TunnelService


def _catalogue_tools():
    """One choice per product: a vendor's API and chat site (same 'product' in hosts.json) are a single entry,
    so blocking it blocks both (team.ResolvedPolicy.tool looks the product up)."""
    try:
        data = json.loads((Path(__file__).parent / "guard" / "hosts.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    index, out = {}, []
    for e in data.get("entries", []):
        if not e.get("name"):
            continue
        key = e.get("product") or e["name"]
        if key in index:
            item = index[key]
            if e["name"] not in item["covers"]:
                item["covers"].append(e["name"])
            continue
        index[key] = {"name": key, "class": e.get("class"), "covers": [e["name"]]}
        out.append(index[key])
    return out


def lab(svc, resolved, text):
    """What a policy would do to a text: marked pieces and the text as the AI would see it. Nothing is stored."""
    vault = Vault()
    protect = svc.protect if resolved.protect is team.INHERIT else resolved.protect
    stance = resolved.stance or svc.stance
    if protect is None:
        res = Sealer(Policy(mode="strict"), vault).seal(text)
        sealed = Sealed(res.text, list(res.sealed), "strict")
    else:
        res = Sealer(Policy(mode="smart" if svc.smart_native else "strict"), vault).seal(text)
        # the values an exact rule confirms (a real key, a Luhn-valid card) stay swapped below "Everything",
        # the same as on the wire (TunnelService._seal_block)
        sealed = TunnelService._only(vault, Sealed(res.text, list(res.sealed), "smart", 0, exact_values(text)), protect)
    before = {h for h, _ in sealed.items}
    sealed, hits = team.apply_rules(vault, sealed, resolved.rules, OPEN, CLOSE, HANDLE_RE, Sealed)
    allow = [r for r in resolved.rules if r.action == "allow"]
    take = [r for r in resolved.rules if r.action in ("swap", "block")]
    blocks = any(a == "block" for _r, a in hits)
    pieces, last = [], 0

    def plain(chunk):
        if not chunk:
            return
        spans = []
        for r in allow:
            spans += [(m.start(), m.end(), r.id) for m in r.regex.finditer(chunk) if m.end() > m.start()]
        spans.sort()
        at = 0
        for s, e, rid in spans:
            if s < at:
                continue
            if s > at:
                pieces.append({"text": chunk[at:s]})
            pieces.append({"text": chunk[s:e], "rule": rid, "action": "allow"})
            at = e
        if at < len(chunk):
            pieces.append({"text": chunk[at:]})
    for m in HANDLE_RE.finditer(sealed.text):
        plain(sealed.text[last:m.start()])
        entry = vault.get(m.group(1))
        original = entry.text if entry else m.group(0)
        piece = {"text": original, "kind": entry.type if entry else None, "action": "swap", "sent": m.group(0)}
        for r in take:
            if r.regex.search(original):
                piece["rule"] = r.id
                piece["action"] = r.action
                if m.group(1) not in before:
                    piece["kind"] = None
                break
        if stance == "observe":
            piece["action"] = "record"
        pieces.append(piece)
        last = m.end()
    plain(sealed.text[last:])
    stopped = blocks and stance == "enforce"
    ai = text if stance == "observe" else sealed.text
    return {"pieces": pieces, "ai_sees": None if stopped else ai, "stopped": stopped, "stance": stance,
            "policy": resolved.name, "hits": [{"rule": r, "action": a} for r, a in hits],
            "counts": {k: sum(1 for p in pieces if p.get("kind") == k) for k in {p.get("kind") for p in pieces} if k}}


def register(app, ctx, need_user, need_admin, sse, after_company):
    store = ctx.store
    resolver = ctx.resolver

    def need_lead(request):
        """An owner or a manager."""
        user = need_user(request)
        if user["role"] not in (team.OWNER, team.MANAGER):
            raise HTTPException(403, "Only an owner or a manager can do this.")
        return user

    def person(u, totals, devices):
        t = totals.get(u["id"], {})
        mine = [d for d in devices if d["user_id"] == u["id"]]
        last = max([d["last_seen"] or 0 for d in mine] + [t.get("last", 0) or 0]) or None
        return {"id": u["id"], "email": u["email"], "name": u["name"], "role": u["role"], "role_label": team.role_label(u["role"]),
                "group_id": u.get("group_id"), "disabled": bool(u.get("disabled")),
                "devices": [{"id": d["id"], "name": d["name"], "last_seen": d["last_seen"]} for d in mine] + t.get("local", []),
                "last_seen": last, "today": {"requests": t.get("requests", 0), "swapped": t.get("swapped", 0), "alerts": t.get("alerts", 0)}}

    # ------------------------------------------------------------------ people and groups
    @app.get("/api/team")
    async def team_view(request: Request):
        user = need_lead(request)
        ids = team.visible_users(store, user)
        users = store.all("SELECT id,email,name,role,group_id,disabled FROM users ORDER BY created")
        if ids is not None:
            users = [u for u in users if u["id"] in ids]
        totals = {}
        for p in team.today_totals(store, user):
            totals[p["user_id"]] = {**p, "local": []}
        last = {r["user_id"]: r for r in store.all("SELECT user_id, MAX(ts) AS ts, device FROM activity GROUP BY user_id, device")}
        for uid, r in last.items():
            totals.setdefault(uid, {}).setdefault("last", r["ts"])
        devices = store.all("SELECT id,name,user_id,last_seen FROM devices WHERE revoked=0")
        managed = set(team.managed_groups(store, user))
        groups = [{"id": g["id"], "name": g["name"], "managers": g["managers"],
                   "people": sum(1 for u in users if u.get("group_id") == g["id"]), "editable": g["id"] in managed}
                  for g in team.groups(store) if user["role"] == team.OWNER or g["id"] in managed]
        return {"me": {"id": user["id"], "role": user["role"], "role_label": team.role_label(user["role"])},
                "people": [person(u, totals, devices) for u in users], "groups": groups,
                "can": {"groups": user["role"] == team.OWNER, "roles": user["role"] == team.OWNER,
                        "invite_roles": list(team.ROLES) if user["role"] == team.OWNER else [team.MEMBER]}}

    @app.post("/api/team/groups")
    async def create_group(request: Request):
        user = need_admin(request)
        body = await request.json()
        name = str(body.get("name") or "").strip()[:60]
        if not name:
            raise HTTPException(400, "Give the group a name.")
        gid = new_id("g_")
        store.run("INSERT INTO groups(id,name,managers,policy,created) VALUES(?,?,?,?,?)",
                  (gid, name, json.dumps(_managers(body.get("managers"))), json.dumps(team.company_policy(store)), int(time.time())))
        team.changed()
        store.event("group_created", user["id"], group=gid)
        return {"group": team.group(store, gid)}

    def _managers(ids):
        ids = [i for i in (ids or []) if isinstance(i, str)][:50]
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        return [r["id"] for r in store.all("SELECT id FROM users WHERE role IN ('manager','admin') AND id IN (%s)" % marks, tuple(ids))]

    @app.patch("/api/team/groups/{gid}")
    async def change_group(gid: str, request: Request):
        user = need_lead(request)
        g = team.group(store, gid)
        if not g or not team.may_manage_group(store, user, gid):
            raise HTTPException(404, "That group does not exist.")
        body = await request.json()
        if "managers" in body:
            if user["role"] != team.OWNER:
                raise HTTPException(403, "Only the owner chooses who manages a group.")
            store.run("UPDATE groups SET managers=? WHERE id=?", (json.dumps(_managers(body["managers"])), gid))
        if body.get("name"):
            store.run("UPDATE groups SET name=? WHERE id=?", (str(body["name"]).strip()[:60], gid))
        team.changed()
        return {"group": team.group(store, gid)}

    @app.delete("/api/team/groups/{gid}")
    async def delete_group(gid: str, request: Request):
        user = need_admin(request)
        if not team.group(store, gid):
            raise HTTPException(404, "That group does not exist.")
        store.run("UPDATE users SET group_id=NULL WHERE group_id=?", (gid,))
        store.run("DELETE FROM groups WHERE id=?", (gid,))
        team.changed()
        store.event("group_deleted", user["id"], group=gid)
        return {"ok": True}

    @app.patch("/api/team/people/{uid}")
    async def change_person(uid: str, request: Request):
        user = need_lead(request)
        if not store.one("SELECT id FROM users WHERE id=?", (uid,)) or not team.may_manage_user(store, user, uid):
            raise HTTPException(404, "That person is not in your team.")
        body = await request.json()
        if "group_id" in body:
            gid = body["group_id"] or None
            if gid is not None and (not team.group(store, gid) or not team.may_manage_group(store, user, gid)):
                raise HTTPException(403, "You can only move people into a group you manage.")
            store.run("UPDATE users SET group_id=? WHERE id=?", (gid, uid))
        if "role" in body:
            if user["role"] != team.OWNER:
                raise HTTPException(403, "Only the owner changes roles.")
            if body["role"] not in team.ROLES:
                raise HTTPException(400, "Choose owner, manager or member.")
            if uid == user["id"] and body["role"] != team.OWNER:
                raise HTTPException(400, "You cannot remove your own owner access.")
            store.run("UPDATE users SET role=? WHERE id=?", (body["role"], uid))
        team.changed()
        store.event("person_changed", user["id"], target=uid, change={k: body[k] for k in ("group_id", "role") if k in body})
        return {"ok": True}

    @app.post("/api/team/invites")
    async def team_invite(request: Request):
        user = need_lead(request)
        body = await request.json()
        role = body.get("role") or team.MEMBER
        gid = body.get("group_id") or None
        if role not in team.ROLES:
            raise HTTPException(400, "Choose owner, manager or member.")
        if user["role"] != team.OWNER:
            if role != team.MEMBER:
                raise HTTPException(403, "A manager can only invite members.")
            if not gid:
                raise HTTPException(400, "Choose one of your groups.")
        if gid and (not team.group(store, gid) or not team.may_manage_group(store, user, gid)):
            raise HTTPException(403, "You can only invite into a group you manage.")
        code = new_token("inv")
        email = (body.get("email") or "").strip().lower() or None
        store.run("INSERT INTO invites(code_hash,email,role,created,group_id) VALUES(?,?,?,?,?)",
                  (token_hash(code), email, role, int(time.time()), gid))
        store.event("invite_created", user["id"], email=email, group=gid)
        return {"code": code, "email": email, "role": role, "group_id": gid}

    # ------------------------------------------------------------------ policies
    def policy_item(pid, name, pol, editable, people, changed=None):
        return {"id": pid, "name": name, "policy": pol, "summary": team.summary(pol), "editable": editable, "people": people,
                "changed": changed}

    def last_changes():
        """policy id -> {"ts", "by"}: who last saved each policy and when (a read of the event log)."""
        out = {}
        for r in store.all("SELECT e.ts, e.detail, u.name AS who FROM events e LEFT JOIN users u ON u.id=e.user_id "
                           "WHERE e.kind='team_policy_changed' ORDER BY e.id DESC LIMIT 500"):
            try:
                pid = json.loads(r["detail"] or "{}").get("policy")
            except ValueError:
                continue
            if pid and pid not in out:
                out[pid] = {"ts": r["ts"], "by": r["who"]}
        return out

    @app.get("/api/policies")
    async def list_policies(request: Request):
        user = need_lead(request)
        managed = set(team.managed_groups(store, user))
        counts = {r["group_id"]: r["n"] for r in store.all("SELECT group_id, COUNT(*) AS n FROM users GROUP BY group_id")}
        changes = last_changes()
        out = [policy_item(team.COMPANY, "Company default", team.company_policy(store), user["role"] == team.OWNER, counts.get(None, 0),
                           changes.get(team.COMPANY))]
        out += [policy_item(g["id"], g["name"], g["policy"], True, counts.get(g["id"], 0), changes.get(g["id"]))
                for g in team.groups(store) if g["id"] in managed]
        return {"policies": out, "can_add_group": user["role"] == team.OWNER, "categories": [{"id": c, "name": n, "types": list(t)} for c, n, t in team.CATEGORIES],
                "tools": _catalogue_tools()}

    @app.put("/api/policies/{pid}")
    async def put_policy(pid: str, request: Request):
        user = need_lead(request)
        body = await request.json()
        if pid == team.COMPANY:
            if user["role"] != team.OWNER:
                raise HTTPException(403, "Only the owner changes the company default.")
            try:
                pol = team.clean_policy(body, team.company_policy(store))
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            team.write_company(store, pol)
            after_company()
        else:
            g = team.group(store, pid)
            if not g or not team.may_manage_group(store, user, pid):
                raise HTTPException(404 if not g else 403, "That group is not yours to change.")
            try:
                pol = team.clean_policy(body, g["policy"])
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            store.run("UPDATE groups SET policy=? WHERE id=?", (json.dumps(pol), pid))
            team.changed()
        store.event("team_policy_changed", user["id"], policy=pid)
        return {"policy": pol, "summary": team.summary(pol), "changed": {"ts": int(time.time()), "by": user.get("name")}}

    @app.get("/api/policy/mine")
    async def my_policy(request: Request):
        user = need_user(request)
        res = resolver(user["id"])
        pol = dict(res.raw)
        if res.stance is None:
            pol["stance"] = ctx.svc.stance
        return {"name": res.name, "source": res.source, "policy": pol, "summary": team.summary(pol)}

    @app.post("/api/policy/test")
    async def policy_test(request: Request):
        user = need_user(request)
        body = await request.json()
        text = str(body.get("text") or "")[:20000]
        gid = body.get("group")
        if gid:
            if user["role"] == team.MEMBER or (gid != team.COMPANY and not team.may_manage_group(store, user, gid)):
                raise HTTPException(403, "You can only try the rules of a group you manage.")
            res = resolver.for_group(gid)
            if res is None:
                raise HTTPException(404, "That group does not exist.")
            if body.get("policy") is not None:          # an unsaved draft from the editor
                try:
                    res = team.Resolved(team.clean_policy(body["policy"], res.raw), res.source, res.name)
                except ValueError as exc:
                    raise HTTPException(400, str(exc))
        else:
            res = resolver(user["id"])
        return await asyncio.to_thread(lab, ctx.svc, res, text)

    # ------------------------------------------------------------------ activity (no values)
    @app.get("/api/team/activity")
    async def team_activity(request: Request, after: int = 0, limit: int = 200, since: int = 0):
        return {"events": team.activity(store, need_user(request), after, limit, since=since)}

    @app.get("/api/team/alerts")
    async def team_alerts(request: Request, limit: int = 100):
        return {"alerts": team.activity(store, need_user(request), 0, limit, alerts=True)}

    @app.get("/api/team/today")
    async def team_today(request: Request):
        return {"people": team.today_totals(store, need_user(request))}

    @app.get("/api/team/stream")
    async def team_stream(request: Request, after: int = 0, wait: int = 1):
        user = need_user(request)

        async def stream():
            last = after
            for e in team.activity(store, user, last, 50):
                last = e["id"]
                yield sse(e)
            if not wait:
                return
            idle = 0
            while not await request.is_disconnected():
                fresh = team.activity(store, user, last, 50)
                for e in fresh:
                    last = e["id"]
                    yield sse(e)
                idle = 0 if fresh else idle + 1
                if idle % 20 == 19:
                    yield b": keep-alive\n\n"
                await asyncio.sleep(1)
        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    # ------------------------------------------------------------------ fleet: the console side
    def need_device(request):
        auth = request.headers.get("authorization", "")
        raw = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        row = store.one("SELECT * FROM devices WHERE token_hash=? AND revoked=0", (token_hash(raw),)) if raw.startswith("etd_") else None
        if not row:
            raise HTTPException(401, "This device is not enrolled.")
        if not store.one("SELECT id FROM users WHERE id=? AND disabled=0", (row["user_id"],)):
            raise HTTPException(401, "This device's person is not active.")
        store.run("UPDATE devices SET last_seen=? WHERE id=?", (int(time.time()), row["id"]))
        return row

    def device_policy(user_id):
        res = resolver(user_id)
        pol = dict(res.raw)
        if res.stance is None:
            pol["stance"] = ctx.svc.stance
        return pol, res.name

    @app.post("/api/fleet/codes")
    async def enroll_code(request: Request):
        user = need_lead(request)
        body = await request.json()
        target = body.get("user_id") or user["id"]
        if not store.one("SELECT id FROM users WHERE id=?", (target,)) or (target != user["id"] and not team.may_manage_user(store, user, target)):
            raise HTTPException(403, "You can only enroll laptops for people in your team.")
        code = new_token("enr")
        store.run("INSERT INTO enroll_codes(code_hash,user_id,created_by,created) VALUES(?,?,?,?)",
                  (token_hash(code), target, user["id"], int(time.time())))
        return {"code": code, "user_id": target}

    @app.post("/api/fleet/enroll")
    async def enroll(request: Request):
        body = await request.json()
        code = str(body.get("code") or "")
        row = store.one("SELECT * FROM enroll_codes WHERE code_hash=? AND used_by IS NULL", (token_hash(code),)) if code else None
        if not row or row["created"] < time.time() - 7 * 86400:
            # A group code from Deploy (connectors.py): many laptops, each says whose it is.
            uid = connectors.group_code_user(store, code, body.get("email")) if code.startswith("enrg_") else None
            if not uid:
                raise HTTPException(403, "That enrollment code is not valid.")
            row = {"user_id": uid, "code_hash": None}
        token, did = new_token("etd"), new_id("d_")
        store.run("INSERT INTO devices(id,name,user_id,token_hash,created,last_seen) VALUES(?,?,?,?,?,?)",
                  (did, team._safe(body.get("name"), 60) or "Laptop", row["user_id"], token_hash(token), int(time.time()), int(time.time())))
        if row["code_hash"]:
            store.run("UPDATE enroll_codes SET used_by=? WHERE code_hash=?", (did, row["code_hash"]))
        u = store.one("SELECT email,name FROM users WHERE id=?", (row["user_id"],))
        pol, name = device_policy(row["user_id"])
        store.event("device_enrolled", row["user_id"], device=did)
        return {"device_id": did, "token": token, "user": u, "policy": pol, "policy_name": name}

    @app.get("/api/fleet/policy")
    async def fleet_policy(request: Request):
        dev = need_device(request)
        pol, name = device_policy(dev["user_id"])
        return {"policy": pol, "policy_name": name, "every": fleet.EVERY}

    @app.post("/api/fleet/events")
    async def fleet_events(request: Request):
        dev = need_device(request)
        body = await request.json()
        events = body.get("events") if isinstance(body, dict) else None
        if not isinstance(events, list) or len(events) > 500:
            raise HTTPException(400, "Send at most 500 events.")
        for e in events:
            if isinstance(e, dict):
                team.record(store, dev["user_id"], dev["name"], e, origin=dev["id"])
        return {"ok": True, "stored": len(events)}

    @app.get("/api/fleet/devices")
    async def fleet_devices(request: Request):
        user = need_lead(request)
        ids = team.visible_users(store, user)
        rows = store.all("SELECT d.id,d.name,d.user_id,d.created,d.last_seen,u.email FROM devices d LEFT JOIN users u ON u.id=d.user_id "
                         "WHERE d.revoked=0 ORDER BY d.created")
        return {"devices": [r for r in rows if ids is None or r["user_id"] in ids]}

    @app.delete("/api/fleet/devices/{did}")
    async def fleet_revoke(did: str, request: Request):
        user = need_lead(request)
        row = store.one("SELECT user_id FROM devices WHERE id=?", (did,))
        if not row or not (team.may_manage_user(store, user, row["user_id"]) or row["user_id"] == user["id"]):
            raise HTTPException(404, "That device does not exist.")
        store.run("UPDATE devices SET revoked=1 WHERE id=?", (did,))
        return {"ok": True}

    # ------------------------------------------------------------------ fleet: this laptop's side
    @app.get("/api/fleet/status")
    async def fleet_status(request: Request):
        need_user(request)
        return fleet.public_state(store)

    @app.post("/api/fleet/join")
    async def fleet_join(request: Request):
        need_admin(request)
        body = await request.json()
        try:
            out = await asyncio.to_thread(fleet.join, store, ctx.keys, body.get("url"), body.get("code"), body.get("name"))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return out

    @app.post("/api/fleet/leave")
    async def fleet_leave(request: Request):
        need_admin(request)
        fleet.leave(store)
        return {"joined": False}

    @app.post("/api/fleet/sync")
    async def fleet_sync(request: Request):
        need_admin(request)
        return await asyncio.to_thread(fleet.sync_once, store, ctx.keys)
