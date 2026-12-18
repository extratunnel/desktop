# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Connectors: how ExtraTunnel fits beside what a company already runs.

A few standard mechanisms cover the named products on the Connectors page:
    events     webhook, Splunk HEC, syslog (CEF), Slack, Teams          destinations.py
    oidc       company sign-in, OpenID Connect with PKCE                  oidc.py
    scim       provisioning of people and groups (SCIM 2.0)               scim.py
    proxy      upstream proxy and the company root certificate            netcfg.py
    deploy     install files for device management (profile, scripts, extension policy)

Routes (owner unless noted):
    GET  /api/connectors                          owner or manager: the catalogue with honest statuses
    GET/POST /api/connectors/destinations, PUT/DELETE /api/connectors/destinations/{id}, POST .../{id}/test
    GET/PUT /api/connectors/sso                   GET /api/auth/sso/start, GET /api/auth/sso/callback (anyone)
    GET /api/connectors/scim, POST /api/connectors/scim/token, DELETE /api/connectors/scim/token
    GET/PUT /api/connectors/network
    GET /api/connectors/deploy/{group}/{kind}     owner, or a manager for a group they manage
"""
from __future__ import annotations

import plistlib
import re
import secrets
import shlex
import time
import urllib.parse
import uuid

import httpx
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from . import apps, netcfg, oidc, scim, team
from .crypto import new_id, new_token, token_hash

SSO = "sso"
OWNER_FORMS = ("destination", "sso", "network")    # set up by an owner; their state is not shown to managers
OWNER_ONLY = "Set up by an owner"
SSO_ROLES = (team.MANAGER, team.MEMBER)       # the owner role is never handed out by a group claim
SCHEMA = """CREATE TABLE IF NOT EXISTS group_codes(
  code_hash TEXT PRIMARY KEY, group_id TEXT, created_by TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL);"""
CODE_DAYS = 30
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# ---------------------------------------------------------------------- the catalogue
# form: which set-up form the tile opens. preset: the typical values for that product.
_ID, _SIEM, _ALERT, _GW, _MDM, _DLP, _AI, _AGENT = ("Identity", "SIEM and logs", "Alerts and tickets", "Web gateways and SASE",
                                                      "Device management", "DLP and CASB", "AI providers", "Coding agents and chat")


def _idp(name, discovery, scim_ok, note="", claim="groups"):
    return {"name": name, "category": _ID, "mechanism": "OIDC + SCIM" if scim_ok else "OIDC", "form": "sso",
            "preset": {"discovery_url": discovery, "groups_claim": claim, "scim": scim_ok}, "note": note}


def _dest(name, category, kind, url, note="", mech=None):
    return {"name": name, "category": category, "mechanism": mech or {"splunk_hec": "HEC", "syslog": "Syslog (CEF)", "webhook": "Webhook",
                                                                    "slack": "Webhook", "teams": "Webhook"}[kind],
            "form": "destination", "preset": {"type": kind, "url": url}, "note": note}


def _gw(name, note=""):
    return {"name": name, "category": _GW, "mechanism": "Upstream proxy", "form": "network",
            "preset": {"url": "http://<your %s proxy>:<port>" % name}, "note": note or "Set its proxy address, and trust its root "
            "certificate if it inspects TLS. We sit beside it, not in its path."}


def _planned(name, category, mech, note):
    return {"name": name, "category": category, "mechanism": mech, "form": None, "preset": {}, "note": note, "planned": True}


CATALOGUE = [
    _idp("Okta", "https://<your-org>.okta.com/.well-known/openid-configuration", True,
         "Add a groups claim to the app's ID token (filter: matches regex .*)."),
    _idp("Microsoft Entra ID", "https://login.microsoftonline.com/<tenant-id>/v2.0/.well-known/openid-configuration", True,
         "Group claims arrive as object IDs unless you choose names in Token configuration."),
    _idp("Google Workspace", "https://accounts.google.com/.well-known/openid-configuration", False,
         "Google's sign-in carries no group claim; map people to groups here or by SCIM from another directory.", claim=""),
    _idp("Ping Identity", "https://auth.pingone.com/<environment-id>/as/.well-known/openid-configuration", True),
    _idp("OneLogin", "https://<subdomain>.onelogin.com/oidc/2/.well-known/openid-configuration", True),
    _idp("JumpCloud", "https://oauth.id.jumpcloud.com/.well-known/openid-configuration", True),
    _idp("Duo", "https://<api-hostname>/oidc/<client-id>/.well-known/openid-configuration", False),
    _idp("Auth0", "https://<tenant>.<region>.auth0.com/.well-known/openid-configuration", False),
    _planned("SAML 2.0 providers", _ID, "SAML", "SAML sign-in is planned. Use OpenID Connect today; every provider above offers it."),
    _dest("Splunk", _SIEM, "splunk_hec", "https://<your-splunk>:8088/services/collector/event"),
    _dest("Microsoft Sentinel", _SIEM, "syslog", "tcp://<your-AMA-forwarder>:514",
          "CEF through the Azure Monitor Agent forwarder; or a webhook into a Logic App."),
    _dest("Elastic", _SIEM, "syslog", "tls://<your-elastic-agent>:6514", "Elastic Agent's CEF integration listening for syslog."),
    _dest("Google SecOps", _SIEM, "webhook", "https://<your-secops-webhook-feed-url>", "A webhook feed in Google SecOps."),
    _dest("IBM QRadar", _SIEM, "syslog", "tls://<your-qradar>:6514", "QRadar reads CEF over syslog."),
    _dest("Sumo Logic", _SIEM, "webhook", "https://endpoint.collection.sumologic.com/receiver/v1/http/<token>",
          "An HTTP Logs and Metrics source."),
    _dest("Datadog", _SIEM, "webhook", "https://http-intake.logs.datadoghq.com/api/v2/logs?dd-api-key=<api-key>&ddsource=extratunnel",
          "The logs intake takes the API key in the address."),
    _dest("CrowdStrike Falcon LogScale", _SIEM, "splunk_hec", "https://<your-logscale>/api/v1/ingest/hec",
          "LogScale accepts the Splunk HEC format with an ingest token."),
    _dest("Rapid7 InsightIDR", _SIEM, "syslog", "tcp://<your-collector>:<port>", "A custom logs event source on a collector."),
    _dest("Slack", _ALERT, "slack", "https://hooks.slack.com/services/<...>", "Alerts only, one short line each."),
    _dest("Microsoft Teams", _ALERT, "teams", "https://<tenant>.webhook.office.com/<...>",
          "Alerts only. An incoming webhook or a Workflows webhook that posts the text."),
    _planned("PagerDuty", _ALERT, "Webhook", "PagerDuty's Events API format is planned. Today: route Slack or webhook alerts to it."),
    _dest("ServiceNow", _ALERT, "webhook", "https://<instance>.service-now.com/api/<your-scripted-rest-path>",
          "Needs a Scripted REST API or Flow on your side that opens the ticket."),
    _dest("Jira", _ALERT, "webhook", "https://api-private.atlassian.com/automation/webhooks/jira/a/<...>",
          "A Jira Automation rule with an incoming webhook trigger."),
    _planned("Opsgenie", _ALERT, "Webhook", "Opsgenie's alert API format is planned."),
    _gw("Zscaler"), _gw("Netskope"), _gw("Palo Alto Prisma Access"), _gw("Cisco Umbrella"), _gw("Cloudflare Gateway"),
    _gw("Forcepoint"), _gw("Symantec"), _gw("iboss"),
]
for _m in ("Jamf", "Microsoft Intune", "Kandji", "Mosyle", "Workspace ONE", "Addigy"):
    CATALOGUE.append({"name": _m, "category": _MDM, "mechanism": "Install profile", "form": "deploy", "preset": {},
                      "note": "Upload the profile or script from Deploy. Not tried in a real %s console yet." % _m})
for _d in ("Microsoft Purview", "Netskope DLP", "Symantec DLP", "Forcepoint DLP", "Cyberhaven"):
    CATALOGUE.append({**_dest(_d, _DLP, "webhook", "https://<your receiving endpoint>"),
                      "mechanism": "Works alongside", "note": "Works alongside: send events via webhook. ExtraTunnel does not "
                                                              "change or read its policies."})
for _p in ("OpenAI", "Anthropic", "Google Gemini", "Azure OpenAI", "Mistral", "OpenRouter"):
    CATALOGUE.append({"name": _p, "category": _AI, "mechanism": "Gateway", "form": "link", "preset": {"href": "/connect"},
                      "note": "Tools send requests through the ExtraTunnel gateway, which seals them before they go to %s." % _p})
for _a in apps.CATALOGUE:
    if _a["id"] == "sdk":
        continue
    _today, _why = apps.TODAY[_a["id"]]
    CATALOGUE.append({"name": _a["name"], "category": _AGENT, "mechanism": "The switch", "form": "link" if _today != "uncovered" else None,
                      "preset": {"href": "/switch"}, "note": _why, "watched": _today == "watched", "planned": _today == "uncovered"})


def setup(store):
    store._db.executescript(SCHEMA)


# ---------------------------------------------------------------------- sign-in settings
def sso_read(store):
    s = store.get_setting(SSO) or {}
    return {"enabled": bool(s.get("enabled")), "product": s.get("product") or "", "discovery_url": s.get("discovery_url") or "",
            "client_id": s.get("client_id") or "", "client_secret": s.get("client_secret") or "",
            "domains": list(s.get("domains") or []), "groups_claim": s.get("groups_claim", "groups"),
            "mapping": list(s.get("mapping") or []), "require_sso": bool(s.get("require_sso")), "redirect_uri": s.get("redirect_uri") or ""}


def sso_public_state(store):
    s = sso_read(store)
    on = s["enabled"] and bool(s["discovery_url"] and s["client_id"])
    return {"enabled": on, "required": on and s["require_sso"]}


def sso_required(store):
    return sso_public_state(store)["required"]


def _https(url, what):
    u = urllib.parse.urlsplit(url or "")
    if u.scheme == "https" and u.hostname:
        return url
    if u.scheme == "http" and (u.hostname or "") in ("127.0.0.1", "localhost", "::1"):
        return url
    raise ValueError("The %s must start with https://" % what)


def domain_ok(store, email):
    domains = [d.lower().lstrip("@") for d in sso_read(store)["domains"]]
    return not domains or email.rsplit("@", 1)[-1].lower() in domains


def map_claims(cfg, claims):
    """(role, group_id) from the first mapping row whose value is in the group claim, else (None, None)."""
    raw = claims.get(cfg["groups_claim"]) if cfg["groups_claim"] else None
    values = {str(v) for v in (raw if isinstance(raw, list) else [raw] if raw else [])}
    for row in cfg["mapping"]:
        if str(row.get("claim")) in values:
            return row.get("role") if row.get("role") in SSO_ROLES else None, row.get("group_id") or None
    return None, None


# ---------------------------------------------------------------------- deploy
def group_code(store, gid, by):
    code = new_token("enrg")
    now = int(time.time())
    store.run("INSERT INTO group_codes(code_hash,group_id,created_by,created,expires) VALUES(?,?,?,?,?)",
              (token_hash(code), None if gid == team.COMPANY else gid, by, now, now + CODE_DAYS * 86400))
    return code


def group_code_user(store, code, email):
    """The person a laptop enrolling with a group code belongs to (made if new), or None."""
    row = store.one("SELECT * FROM group_codes WHERE code_hash=?", (token_hash(code or ""),))
    if not row or row["expires"] < time.time():
        return None
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email) or not domain_ok(store, email):
        return None
    user = store.one("SELECT id, disabled, group_id FROM users WHERE email=?", (email,))
    if user and user["disabled"]:
        return None
    if not user:
        uid = new_id("u_")
        store.run("INSERT INTO users(id,email,name,pw,role,created,group_id) VALUES(?,?,?,?,?,?,?)",
                  (uid, email, email.split("@")[0][:80], "sso-only", team.MEMBER, int(time.time()), row["group_id"]))
        store.event("deploy_user_created", None, user=uid)
        team.changed()
        return uid
    if row["group_id"] and not user["group_id"]:
        store.run("UPDATE users SET group_id=? WHERE id=?", (row["group_id"], user["id"]))
        team.changed()
    return user["id"]


def mobileconfig(console, code, group_name, pac_url, gid):
    """The Guard PAC payload (guard/profile.py) plus the company settings as managed preferences."""
    from .guard import profile
    top = plistlib.loads(profile.build(pac_url, kind="mac", fallback=True, organisation=None))
    ident = "ai.extratunnel.company.%s" % re.sub(r"[^A-Za-z0-9]", "", gid)[:20]
    top["PayloadContent"].append({
        "PayloadType": "ai.extratunnel.app", "PayloadVersion": 1, "PayloadIdentifier": ident + ".settings",
        "PayloadUUID": str(uuid.uuid4()).upper(), "PayloadDisplayName": "ExtraTunnel company settings",
        "ConsoleURL": console, "EnrollmentCode": code, "Group": group_name, "UserEmail": "$EMAIL"})
    top.update(PayloadIdentifier=ident, PayloadUUID=str(uuid.uuid4()).upper(), PayloadDisplayName="ExtraTunnel (%s)" % group_name,
               PayloadScope="System",
               PayloadDescription=("Points this Mac at the ExtraTunnel Guard proxy rules (%s) and stores the company console "
                                   "address and enrollment code for the install script. $EMAIL is filled in by Jamf; replace it "
                                   "with your MDM's variable for the user's email." % pac_url))
    return plistlib.dumps(top, fmt=plistlib.FMT_XML, sort_keys=True)


def shell_script(console, code, group_name):
    return """#!/bin/sh
# ExtraTunnel: join the company console for the group "%(group)s".
# For Jamf, Intune, Kandji, Mosyle, Workspace ONE and the like. The person's work email can be given in ET_EMAIL,
# as any argument (Jamf passes its own first three, so put it in parameter 4), or in the managed preference
# UserEmail. It may run as root, as MDM tools do: it then joins as the person signed in at the screen.
# Not tried in a real MDM console yet.
set -eu
CONSOLE=%(console)s
CODE=%(code)s
EMAIL="${ET_EMAIL:-}"
if [ -z "$EMAIL" ]; then for a in "$@"; do case "$a" in *@*.*) EMAIL="$a"; break ;; esac; done; fi
PREFS="/Library/Managed Preferences/ai.extratunnel.app"
if [ -z "$EMAIL" ] && [ -f "$PREFS.plist" ]; then EMAIL="$(defaults read "$PREFS" UserEmail 2>/dev/null || true)"; fi
case "$EMAIL" in *@*) ;; *) echo "Give the person's work email (ET_EMAIL, parameter 4 in Jamf, or the UserEmail preference)." >&2; exit 64 ;; esac
ET="$(command -v extratunnel 2>/dev/null || true)"
[ -z "$ET" ] && [ -x /Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel ] && ET=/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel
if [ -z "$ET" ]; then echo "ExtraTunnel is not installed on this Mac yet. Install it first, then run this again." >&2; exit 69; fi
if [ "$(id -u)" = "0" ]; then
  WHO="$(stat -f %%Su /dev/console 2>/dev/null || true)"
  case "$WHO" in ""|root|_mbsetupuser|loginwindow) echo "Nobody is signed in at the screen; run this again after the person signs in." >&2; exit 75 ;; esac
  exec launchctl asuser "$(id -u "$WHO")" sudo -u "$WHO" -H "$ET" join "$CONSOLE" "$CODE" --email "$EMAIL"
fi
exec "$ET" join "$CONSOLE" "$CODE" --email "$EMAIL"
""" % {"group": group_name.replace('"', "'"), "console": shlex.quote(console), "code": shlex.quote(code)}


def powershell_script(console, code, group_name):
    q = lambda s: "'" + s.replace("'", "''") + "'"
    return """# ExtraTunnel: join the company console for the group "%(group)s".
# For Intune, Workspace ONE and the like. Run it as the signed-in user, with the person's work email in -Email or
# ET_EMAIL (defaults to the signed-in account's UPN). Not tried in a real MDM console yet.
param([string]$Email = $env:ET_EMAIL)
$ErrorActionPreference = 'Stop'
$Console = %(console)s
$Code = %(code)s
if (-not $Email) { try { $Email = (whoami /upn) 2>$null } catch { } }
if ($Email -notmatch '@') { Write-Error 'Give the person''s work email (-Email or ET_EMAIL).'; exit 64 }
$Et = Get-Command extratunnel -ErrorAction SilentlyContinue
if (-not $Et) { Write-Error 'ExtraTunnel is not installed on this computer yet. Install it first, then run this again.'; exit 69 }
& $Et.Source join $Console $Code --email $Email
exit $LASTEXITCODE
""" % {"group": group_name.replace('"', "'"), "console": q(console), "code": q(code)}


# ---------------------------------------------------------------------- routes
def register(app, ctx, need_user, need_admin, start_session):
    store = ctx.store
    setup(store)
    scim.register(app, ctx)
    pending = {}                                        # state -> {verifier, nonce, expires}

    def need_lead(request):
        user = need_user(request)
        if user["role"] not in (team.OWNER, team.MANAGER):
            raise HTTPException(403, "Only an owner or a manager can do this.")
        return user

    def idp_client():
        transport = getattr(ctx, "oidc_transport", None)           # tests hand in a fake provider
        if transport is not None:
            return httpx.AsyncClient(transport=transport, timeout=15)
        return netcfg.async_client(timeout=15, trust_env=False)

    def bad(exc):
        raise HTTPException(400, str(exc))

    def statuses():
        dests = [d for d in ctx.destinations.all() if d.get("enabled")]
        sso = sso_read(store)
        net = netcfg.read(store)
        scim_on = scim.state(store)["enabled"]
        out = []
        for item in CATALOGUE:
            status = "Ready to set up"
            if item.get("planned"):
                status = "Planned"
            elif item.get("watched"):
                status = "Watched only"
            elif item["form"] == "destination" and any(d.get("product") == item["name"] for d in dests):
                status = "Connected"
            elif item["form"] == "sso" and sso["enabled"] and sso["product"] == item["name"]:
                status = "Connected"
            elif item["form"] == "network" and ((net["proxy"]["mode"] != "off" and net["proxy"]["product"] == item["name"])
                                                or ((net["trust"]["pem"] or net["trust"]["system"]) and net["trust"]["product"] == item["name"])):
                status = "Connected"
            extra = {"scim_connected": scim_on} if item["form"] == "sso" and item["preset"].get("scim") else {}
            out.append({**{k: v for k, v in item.items() if k not in ("planned", "watched")}, "status": status, **extra})
        return out

    @app.get("/api/connectors")
    async def catalogue(request: Request):
        user = need_lead(request)
        owner = user["role"] == team.OWNER
        managed = set(team.managed_groups(store, user))
        groups = [{"id": team.COMPANY, "name": "Company default"}] if owner else []
        groups += [{"id": g["id"], "name": g["name"]} for g in team.groups(store) if owner or g["id"] in managed]
        if not owner:
            # a manager sees the catalogue, not how the company is set up: no SSO, SCIM, proxy or destination state
            products = [{**{k: v for k, v in p.items() if k != "scim_connected"},
                         "status": p["status"] if p["form"] not in OWNER_FORMS or p["status"] == "Planned" else OWNER_ONLY}
                        for p in statuses()]
            return {"products": products, "can_edit": False, "groups": groups}
        body = {"products": statuses(), "can_edit": owner, "groups": groups,
                "mechanisms": {"destinations": len(ctx.destinations.all()), "sso": sso_public_state(store),
                               "scim": scim.state(store), "proxy": netcfg.read(store)["proxy"]["mode"]},
                "destinations": ctx.destinations.public()}
        return body

    # ------------------------------------------------------------------ outbound events
    @app.get("/api/connectors/destinations")
    async def list_destinations(request: Request):
        need_admin(request)
        return {"destinations": ctx.destinations.public()}

    @app.post("/api/connectors/destinations")
    async def add_destination(request: Request):
        user = need_admin(request)
        try:
            d = ctx.destinations.save(await request.json())
        except (ValueError, KeyError) as exc:
            bad(exc)
        store.event("destination_added", user["id"], type=d["type"], product=d["product"])
        return {"destination": next(p for p in ctx.destinations.public() if p["id"] == d["id"])}

    @app.put("/api/connectors/destinations/{did}")
    async def change_destination(did: str, request: Request):
        user = need_admin(request)
        try:
            d = ctx.destinations.save(await request.json(), did)
        except KeyError:
            raise HTTPException(404, "That destination does not exist.")
        except ValueError as exc:
            bad(exc)
        store.event("destination_changed", user["id"], type=d["type"], enabled=d["enabled"])
        return {"destination": next(p for p in ctx.destinations.public() if p["id"] == d["id"])}

    @app.delete("/api/connectors/destinations/{did}")
    async def remove_destination(did: str, request: Request):
        user = need_admin(request)
        try:
            ctx.destinations.delete(did)
        except KeyError:
            raise HTTPException(404, "That destination does not exist.")
        store.event("destination_removed", user["id"])
        return {"ok": True}

    @app.post("/api/connectors/destinations/{did}/test")
    async def test_destination(did: str, request: Request):
        need_admin(request)
        try:
            return await ctx.destinations.send_test(did)
        except KeyError:
            raise HTTPException(404, "That destination does not exist.")

    # ------------------------------------------------------------------ company sign-in
    def sso_view():
        s = sso_read(store)
        s["has_secret"] = bool(s.pop("client_secret"))
        s["state"] = sso_public_state(store)
        return s

    @app.get("/api/connectors/sso")
    async def get_sso(request: Request):
        need_admin(request)
        return {"sso": sso_view()}

    @app.put("/api/connectors/sso")
    async def put_sso(request: Request):
        user = need_admin(request)
        body = await request.json()
        now = sso_read(store)
        try:
            new = {**now, **{k: body[k] for k in ("enabled", "product", "discovery_url", "client_id", "domains", "groups_claim",
                                                  "mapping", "require_sso", "redirect_uri") if k in body}}
            if new["discovery_url"]:
                new["discovery_url"] = _https(new["discovery_url"].strip(), "discovery address")
            if new["redirect_uri"]:
                new["redirect_uri"] = _https(new["redirect_uri"].strip(), "return address")
            new["client_id"] = str(new["client_id"]).strip()[:200]
            new["product"] = str(new["product"] or "")[:60]
            new["groups_claim"] = re.sub(r"[^\w:./-]", "", str(new["groups_claim"] or ""))[:80]
            new["domains"] = [str(d).strip().lower().lstrip("@")[:120] for d in new["domains"] if str(d).strip()][:20]
            rows = []
            for m in new["mapping"][:100]:
                if m.get("role") not in SSO_ROLES + (None, ""):
                    raise ValueError("A group claim can make someone a manager or a member, not an owner.")
                if m.get("group_id") and not team.group(store, m["group_id"]):
                    raise ValueError("A mapping points at a group that does not exist.")
                if str(m.get("claim") or "").strip():
                    rows.append({"claim": str(m["claim"]).strip()[:200], "group_id": m.get("group_id") or None, "role": m.get("role") or None})
            new["mapping"] = rows
            if "client_secret" in body:
                new["client_secret"] = ctx.keys.encrypt(body["client_secret"]).hex() if body["client_secret"] else ""
            if new["enabled"] and not (new["discovery_url"] and new["client_id"]):
                raise ValueError("Company sign-in needs the discovery address and the client ID.")
        except ValueError as exc:
            bad(exc)
        store.set_setting(SSO, new)
        store.event("sso_changed", user["id"], enabled=bool(new["enabled"]), required=bool(new["require_sso"]))
        return {"sso": sso_view()}

    def redirect_uri(request, cfg):
        return cfg["redirect_uri"] or str(request.base_url).rstrip("/") + "/api/auth/sso/callback"

    def back(message):
        return RedirectResponse("/signin?" + urllib.parse.urlencode({"sso_error": message[:200]}), status_code=303)

    @app.get("/api/auth/sso/start")
    async def sso_start(request: Request):
        cfg = sso_read(store)
        if not sso_public_state(store)["enabled"]:
            raise HTTPException(404, "Company sign-in is not set up.")
        try:
            async with idp_client() as client:
                meta = await oidc.discover(client, cfg["discovery_url"])
        except (oidc.OIDCError, httpx.HTTPError, ValueError) as exc:
            return back("The company sign-in could not be reached (%s)." % (exc if isinstance(exc, oidc.OIDCError) else type(exc).__name__))
        now = time.time()
        for k in [k for k, v in pending.items() if v["expires"] < now]:
            pending.pop(k, None)
        if len(pending) > 1000:
            pending.clear()
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        verifier, challenge = oidc.pkce_pair()
        pending[state] = {"verifier": verifier, "nonce": nonce, "expires": now + 600}
        return RedirectResponse(oidc.authorize_url(meta, cfg["client_id"], redirect_uri(request, cfg), state, nonce, challenge),
                                status_code=303)

    @app.get("/api/auth/sso/callback")
    async def sso_callback(request: Request, code: str = "", state: str = "", error: str = "", error_description: str = ""):
        if error:
            return back("The company sign-in said: %s" % (error_description or error)[:150])
        started = pending.pop(state, None) if state else None
        if not started or started["expires"] < time.time():
            return back("That sign-in link has expired. Try again.")
        cfg = sso_read(store)
        if not sso_public_state(store)["enabled"]:
            return back("Company sign-in is not set up.")
        secret = ""
        if cfg["client_secret"]:
            try:
                secret = ctx.keys.decrypt(bytes.fromhex(cfg["client_secret"]))
            except Exception:
                return back("The client secret could not be read. The owner should enter it again.")
        try:
            async with idp_client() as client:
                meta = await oidc.discover(client, cfg["discovery_url"])
                tokens = await oidc.exchange(client, meta, code, started["verifier"], redirect_uri(request, cfg), cfg["client_id"], secret)
                head = oidc.decode_unverified(tokens["id_token"])[0]
                jwks = await oidc.keys_for(client, meta, head.get("kid"))
            claims = oidc.verify(tokens["id_token"], jwks, meta["issuer"], cfg["client_id"], started["nonce"])
        except oidc.OIDCError as exc:
            return back(str(exc))
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            return back("The company sign-in could not be completed (%s)." % type(exc).__name__)
        email = str(claims.get("email") or (claims.get("preferred_username") if "@" in str(claims.get("preferred_username") or "") else "")).strip().lower()
        if not EMAIL_RE.match(email):
            return back("The company sign-in did not say which email this is. Add the email scope.")
        if claims.get("email_verified") is False:
            return back("The company sign-in says this email is not verified.")
        if not domain_ok(store, email):
            return back("%s is not one of the company's email domains here." % email.rsplit("@", 1)[-1])
        role, gid = map_claims(cfg, claims)
        user = store.one("SELECT id,email,name,role,disabled FROM users WHERE email=?", (email,))
        if user and user["disabled"]:
            return back("This account is switched off. Ask your admin.")
        if not user:
            if not store.one("SELECT COUNT(*) AS n FROM users")["n"]:
                return back("Set up the owner account first.")
            uid = new_id("u_")
            name = str(claims.get("name") or email.split("@")[0])[:80]
            store.run("INSERT INTO users(id,email,name,pw,role,created,group_id) VALUES(?,?,?,?,?,?,?)",
                      (uid, email, name, "sso-only", role or team.MEMBER, int(time.time()), gid))
            store.event("sso_user_created", uid, role=role or team.MEMBER)
            team.changed()
        else:
            uid = user["id"]
            if user["role"] != team.OWNER and (role or gid):
                if role:
                    store.run("UPDATE users SET role=? WHERE id=?", (role, uid))
                if gid:
                    store.run("UPDATE users SET group_id=? WHERE id=?", (gid, uid))
                team.changed()
        user = store.one("SELECT id,email,name,role,group_id FROM users WHERE id=?", (uid,))
        team.lead_group(store, uid, user["role"], user["group_id"])
        store.event("sso_login", uid)
        return start_session(user, request, RedirectResponse("/", status_code=303))

    # ------------------------------------------------------------------ provisioning
    @app.get("/api/connectors/scim")
    async def get_scim(request: Request):
        need_admin(request)
        return {"scim": {**scim.state(store), "base_url": str(request.base_url).rstrip("/") + "/scim/v2"}}

    @app.post("/api/connectors/scim/token")
    async def scim_token(request: Request):
        user = need_admin(request)
        raw = scim.make_token(store)
        store.event("scim_token_created", user["id"])
        return {"token": raw, "base_url": str(request.base_url).rstrip("/") + "/scim/v2"}

    @app.delete("/api/connectors/scim/token")
    async def scim_off(request: Request):
        user = need_admin(request)
        store.set_setting(scim.SETTING, {})
        store.event("scim_token_removed", user["id"])
        return {"ok": True}

    # ------------------------------------------------------------------ company network
    @app.get("/api/connectors/network")
    async def get_network(request: Request):
        need_admin(request)
        return {"network": netcfg.public(store)}

    @app.put("/api/connectors/network")
    async def put_network(request: Request):
        user = need_admin(request)
        try:
            out = netcfg.write(store, ctx.keys, await request.json())
        except ValueError as exc:
            bad(exc)
        store.event("network_changed", user["id"], proxy=out["proxy"]["mode"], trust=bool(out["trust"]["certificates"] or out["trust"]["system"]))
        return {"network": out}

    # ------------------------------------------------------------------ deploy
    KINDS = {"mobileconfig": ("application/x-apple-aspen-config", "extratunnel-%s.mobileconfig"),
             "sh": ("text/x-shellscript", "extratunnel-join-%s.sh"), "ps1": ("text/plain", "extratunnel-join-%s.ps1"),
             "extension": ("application/json", "extratunnel-extension-policy-%s.json")}

    def deploy_group(user, gid):
        """The name of a group this owner or manager may deploy to, else 403/404."""
        if gid == team.COMPANY:
            if user["role"] != team.OWNER:
                raise HTTPException(403, "Only the owner deploys for the Company default.")
            return "Company default"
        g = team.group(store, gid)
        if not g or not team.may_manage_group(store, user, gid):
            raise HTTPException(404, "That group does not exist.")
        return g["name"]

    # The Deploy page: a group code to hand out by itself (the downloads each carry their own), and when the last one runs out.
    @app.get("/api/connectors/deploy/{gid}/codes")
    async def deploy_codes(gid: str, request: Request):
        user = need_lead(request)
        deploy_group(user, gid)
        rows = store.all("SELECT created, expires FROM group_codes WHERE group_id IS ? AND expires>? ORDER BY created DESC",
                         (None if gid == team.COMPANY else gid, int(time.time())))
        return {"active": len(rows), "latest": dict(rows[0]) if rows else None, "days": CODE_DAYS}

    @app.post("/api/connectors/deploy/{gid}/code")
    async def deploy_new_code(gid: str, request: Request):
        user = need_lead(request)
        name = deploy_group(user, gid)
        code = group_code(store, gid, user["id"])
        store.event("deploy_code_created", user["id"], group=gid, file="code")
        return {"code": code, "group": name, "expires": int(time.time()) + CODE_DAYS * 86400, "days": CODE_DAYS}

    @app.get("/api/connectors/deploy/{gid}/{kind}")
    async def deploy(gid: str, kind: str, request: Request, console: str = "", pac: str = "", gateway: str = ""):
        user = need_lead(request)
        if kind not in KINDS:
            raise HTTPException(404, "Choose mobileconfig, sh, ps1 or extension.")
        name = deploy_group(user, gid)
        console = (console.strip() or str(request.base_url)).rstrip("/")
        pac = pac.strip() or "http://127.0.0.1:8787/proxy.pac"
        gateway = gateway.strip() or "http://127.0.0.1:8787"
        if not all(re.match(r"^https?://[A-Za-z0-9.\-\[\]:]+(/[\w.~/-]*)?$", v) for v in (console, pac, gateway)):
            raise HTTPException(400, "Addresses must start with http:// or https://")
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "group"
        ctype, fname = KINDS[kind]
        if kind == "extension":
            import json as _json
            data = _json.dumps({"gatewayUrl": gateway, "token": "", "lockOn": True}, indent=2).encode()
        else:
            code = group_code(store, gid, user["id"])
            store.event("deploy_code_created", user["id"], group=gid, file=kind)
            if kind == "mobileconfig":
                try:
                    data = mobileconfig(console, code, name, pac, gid)
                except ValueError as exc:
                    bad(exc)
            elif kind == "sh":
                data = shell_script(console, code, name).encode()
            else:
                data = powershell_script(console, code, name).encode()
        return Response(data, media_type=ctype, headers={"Content-Disposition": 'attachment; filename="%s"' % (fname % slug),
                                                         "Cache-Control": "no-store"})
