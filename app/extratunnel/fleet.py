# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Fleet link: one install acts as the company console, laptops join it.

A laptop joins with an enrollment code an owner or manager made on the console (`extratunnel join <url> <code>`
or Settings). It then, every 30 seconds:
    pulls its person's resolved policy (GET /api/fleet/policy), kept here so it keeps working offline, and
    pushes value-free activity events in small batches (POST /api/fleet/events).
The device token issued at enrollment is kept encrypted in this install's database.
"""
from __future__ import annotations

import time

import httpx

from . import netcfg, team

SETTING = "fleet"
EVERY = 30
BATCH = 100


def state(store) -> dict:
    return store.get_setting(SETTING) or {}


def public_state(store) -> dict:
    s = state(store)
    if not s.get("url"):
        return {"joined": False}
    return {"joined": True, "url": s["url"], "device_id": s.get("device_id"), "user": s.get("user"),
            "policy_name": s.get("policy_name"), "last_pull": s.get("last_pull"), "last_push": s.get("last_push"),
            "last_error": s.get("last_error"), "joined_at": s.get("joined_at")}


def _client(url, client):
    return client if client is not None else netcfg.sync_client(timeout=15, trust_env=False)


def join(store, keys, url, code, name=None, client=None, email=None) -> dict:
    url = (url or "").strip().rstrip("/")
    if not url.startswith(("http://", "https://")):
        raise ValueError("The console address must start with http:// or https://")
    c = _client(url, client)
    try:
        r = c.post(url + "/api/fleet/enroll", json={"code": (code or "").strip(), "name": name or team.local_device(), "email": (email or "").strip() or None},
                   headers={"x-et": "1"})
    except httpx.HTTPError as exc:
        raise ValueError("Could not reach the console: %s" % type(exc).__name__)
    finally:
        if client is None:
            c.close()
    if r.status_code != 200:
        try:
            msg = r.json().get("error") or r.text
        except ValueError:
            msg = r.text
        raise ValueError("The console said no: %s" % str(msg)[:200])
    body = r.json()
    store.set_setting(SETTING, {"url": url, "device_id": body["device_id"], "token": keys.encrypt(body["token"]).hex(),
                                "user": body.get("user"), "policy": body.get("policy"), "policy_name": body.get("policy_name"),
                                "joined_at": int(time.time()), "last_pull": int(time.time())})
    team.changed()
    return public_state(store)


def leave(store):
    store.set_setting(SETTING, {})
    team.changed()


def sync_once(store, keys, client=None) -> dict:
    """Pull the policy, push what happened. Errors are written down; the last policy stays in force."""
    s = state(store)
    if not s.get("url"):
        return {"joined": False}
    token = keys.decrypt(bytes.fromhex(s["token"]))
    headers = {"authorization": "Bearer " + token, "x-et": "1"}
    c = _client(s["url"], client)
    try:
        r = c.get(s["url"] + "/api/fleet/policy", headers=headers)
        if r.status_code == 200:
            body = r.json()
            if body.get("policy") != s.get("policy"):
                team.changed()
            s.update(policy=body.get("policy"), policy_name=body.get("policy_name"), last_pull=int(time.time()), last_error=None)
        else:
            s["last_error"] = "Policy pull answered %d." % r.status_code
        rows = team.unpushed(store, BATCH)
        if rows:
            events = [{k: row[k] for k in ("ts", "tool", "host", "kinds", "verdict", "rules", "alert")} for row in rows]
            r = c.post(s["url"] + "/api/fleet/events", json={"events": events}, headers=headers)
            if r.status_code == 200:
                team.mark_pushed(store, [row["id"] for row in rows])
                s["last_push"] = int(time.time())
            else:
                s["last_error"] = "Activity push answered %d." % r.status_code
    except httpx.HTTPError as exc:
        s["last_error"] = "Could not reach the console: %s" % type(exc).__name__
    finally:
        if client is None:
            c.close()
    store.set_setting(SETTING, s)
    return public_state(store)
