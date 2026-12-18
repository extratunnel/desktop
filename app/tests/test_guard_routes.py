# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Guard's routes on the real FastAPI app, wired in the way server.py is meant to: guard.register(app, ctx)."""
import plistlib
import time

import pytest
from fastapi.testclient import TestClient

from extratunnel import guard

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")



@pytest.fixture()
def gapp(home):
    from extratunnel.server import create_app
    guard.STATE.__init__()
    app = create_app(allowed_hosts=["*"])
    guard.register(app, app.state.ctx)       # after create_app, so after the web app's catch-all route
    guard.register(app, app.state.ctx)       # a second call must be harmless
    return app


@pytest.fixture()
def admin(gapp):
    with TestClient(gapp) as c:
        c.headers.update({"X-ET": "1"})
        assert c.post("/api/auth/signup", json={"email": "owner@example.com", "name": "Owner",
                                                "password": "correct horse battery"}).status_code == 200
        yield c


@pytest.fixture()
def member(admin, gapp):
    code = admin.post("/api/admin/invites", json={"email": "m@example.com"}).json()["code"]
    c = TestClient(gapp)
    c.headers.update({"X-ET": "1"})
    assert c.post("/api/auth/signup", json={"email": "m@example.com", "password": "another long pass", "invite": code}).status_code == 200
    return c


def test_pac_needs_no_sign_in_and_has_the_right_type(gapp):
    r = TestClient(gapp).get("/proxy.pac")
    assert r.status_code == 200
    assert r.headers["content-type"].split(";")[0] == "application/x-ns-proxy-autoconfig"
    assert r.headers["cache-control"] == "no-cache"
    assert "function FindProxyForURL(url, host)" in r.text and 'var P = "PROXY 127.0.0.1:8788";' in r.text
    assert '"api.openai.com":1' in r.text


def test_routes_are_not_swallowed_by_the_web_apps_catch_all(gapp):
    paths = [getattr(r, "path", "") for r in gapp.router.routes]
    assert paths.index("/proxy.pac") < paths.index("/{path:path}")
    assert sum(1 for p in paths if p == "/proxy.pac") == 1       # registered once, despite two register() calls


def test_status_needs_a_signed_in_user(gapp, admin):
    assert TestClient(gapp).get("/api/guard/status").status_code == 401
    body = admin.get("/api/guard/status").json()
    assert body["mode"] == "enforce"
    assert body["classes"] == {"web": "require-extension", "api": "block", "block": "block"}
    assert body["proxy"]["running"] is False and body["proxy"]["port"] == 8788
    assert body["extension"] == {"fresh": False, "seconds_since_heartbeat": None, "fresh_within": 90}
    assert body["blocks"] == {"hours": 24, "total": 0, "by_host": []}
    assert body["pac_url"] == "http://testserver/proxy.pac"
    assert body["catalogue"]["patterns"]["api"] > 30


def test_status_reports_heartbeat_and_block_counts(gapp, admin):
    ctx = gapp.state.ctx
    ctx.heartbeats["t_1"] = time.time() - 20
    guard.note_heartbeat("testclient", time.time() - 20)
    for host, klass, action, count in [("api.openai.com", "api", "block", 1), ("api.openai.com", "api", "block", 4),
                                       ("poe.com", "block", "block", 2), ("claude.ai", "web", "allow", 9),
                                       ("grok.com", "block", "monitor", 3)]:
        ctx.store.event("guard", user_id=None, host=host, klass=klass, action=action, count=count)
    body = admin.get("/api/guard/status").json()
    assert body["extension"]["fresh"] is True and 19 <= body["extension"]["seconds_since_heartbeat"] <= 22
    assert body["blocks"]["total"] == 7
    assert [(b["host"], b["count"]) for b in body["blocks"]["by_host"]] == [("api.openai.com", 5), ("poe.com", 2)]
    assert [(b["host"], b["count"]) for b in body["would_block"]["by_host"]] == [("grok.com", 3)]
    ctx.heartbeats["t_1"] = time.time() - 200
    guard.STATE.ip_beats.clear()
    assert admin.get("/api/guard/status").json()["extension"]["fresh"] is False


def test_extension_heartbeat_route_is_noted_per_address(gapp, admin):
    token = admin.post("/api/tokens", json={"name": "ext", "profile": "chat"}).json()["token"]
    assert guard.STATE.ip_beats == {}
    assert TestClient(gapp).get("/api/x/status", headers={"x-extratunnel-token": token}).status_code == 200
    assert list(guard.STATE.ip_beats) == ["testclient"]
    assert guard.extension_fresh(gapp.state.ctx, "testclient") is True
    assert guard.extension_fresh(gapp.state.ctx, "192.168.1.77") is False     # another device does not ride along
    assert guard.extension_fresh(gapp.state.ctx, "127.0.0.1") is True         # this computer: any heartbeat counts
    guard.STATE.ip_beats.clear()
    assert TestClient(gapp).get("/api/x/status", headers={"x-extratunnel-token": "et_wrong"}).status_code == 401
    assert guard.STATE.ip_beats == {}


def test_hosts_is_admin_only(gapp, admin, member):
    assert TestClient(gapp).get("/api/guard/hosts").status_code == 401
    assert member.get("/api/guard/hosts").status_code == 403
    assert member.put("/api/guard/hosts", json={"mode": "off"}).status_code == 403
    assert member.get("/api/guard/status").status_code == 200
    body = admin.get("/api/guard/hosts").json()
    assert body["mode"] == "enforce" and body["overrides"] == {}
    entry = next(e for e in body["catalogue"]["entries"] if e["name"] == "OpenAI API")
    assert {"host": "api.openai.com", "class": "api"} in entry["hosts"] and entry["sources"]
    assert body["catalogue"]["not_enforceable"] and body["catalogue"]["left_direct"]


def test_put_hosts_changes_modes_and_overrides(gapp, admin):
    r = admin.put("/api/guard/hosts", json={"mode": "monitor", "classes": {"block": "allow"},
                                            "hosts": {"LLM.intranet.example.com": "api", "*.deepl.com": "ignore"}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "monitor"
    assert body["classes"] == {"web": "allow", "api": "block", "block": "allow"}      # while Guard only watches, chat sites are allowed
    assert body["mode_setting"] == "monitor" and body["class_settings"] == {"block": "allow"}
    assert body["overrides"] == {"llm.intranet.example.com": "api", "*.deepl.com": "ignore"}
    text = TestClient(gapp).get("/proxy.pac").text
    assert 'var P = "PROXY 127.0.0.1:8788; DIRECT";' in text and '"llm.intranet.example.com":1' in text
    assert '[".deepl.com",0]' in text
    # a partial update keeps the rest
    assert admin.put("/api/guard/hosts", json={"mode": "enforce"}).json()["overrides"] == body["overrides"]
    assert admin.put("/api/guard/hosts", json={"mode": "off"}).status_code == 200
    assert "PROXY" not in TestClient(gapp).get("/proxy.pac").text
    events = admin.get("/api/admin/events").json()["events"]
    changed = [e for e in events if e["kind"] == "guard_changed"]
    assert len(changed) == 3 and changed[0]["user_id"] and changed[0]["detail"]["mode"] == "off"


def test_put_hosts_rejects_bad_input_and_changes_nothing(gapp, admin):
    r = admin.put("/api/guard/hosts", json={"mode": "enforce", "hosts": {"*.com": "block", "ok.example.com": "api"}})
    assert r.status_code == 400 and "Nothing was changed" in r.json()["error"]
    assert admin.get("/api/guard/hosts").json()["overrides"] == {}
    assert admin.put("/api/guard/hosts", json={"mode": "loud"}).status_code == 400
    assert admin.put("/api/guard/hosts", json={"classes": {"web": "sometimes"}}).status_code == 400
    assert admin.put("/api/guard/hosts", json={"classes": "all"}).status_code == 400
    assert admin.put("/api/guard/hosts", json=["mode"]).status_code == 400
    assert admin.put("/api/guard/hosts", content=b"{not json", headers={"content-type": "application/json"}).status_code == 400


def test_put_hosts_needs_the_x_et_header(gapp, admin):
    r = admin.put("/api/guard/hosts", json={"mode": "off"}, headers={"X-ET": "0"})
    assert r.status_code == 403
    assert admin.get("/api/guard/hosts").json()["mode"] == "enforce"


def test_pac_names_the_proxy_address_each_client_can_reach(gapp, admin):
    c = TestClient(gapp)
    # proxy bound to loopback: always loopback, whatever name the gateway was reached by
    assert "PROXY 127.0.0.1:8788" in c.get("/proxy.pac", headers={"host": "192.168.1.20:8787"}).text
    # proxy listening on the LAN: a phone that fetched the rules from 192.168.1.20 is sent to 192.168.1.20
    guard.STATE.host, guard.STATE.port = "0.0.0.0", 8790
    assert 'var P = "PROXY 192.168.1.20:8790";' in c.get("/proxy.pac", headers={"host": "192.168.1.20:8787"}).text
    assert 'var P = "PROXY gateway.corp.example:8790";' in c.get("/proxy.pac", headers={"host": "gateway.corp.example"}).text
    assert 'var P = "PROXY 127.0.0.1:8790";' in c.get("/proxy.pac", headers={"host": "localhost:8787"}).text
    # a hostile Host header cannot put script into the file
    text = c.get("/proxy.pac", headers={"host": 'x";alert(1);//'}).text
    assert "alert" not in text and 'var P = "PROXY 127.0.0.1:8790";' in text
    # an admin can pin the advertised address
    assert admin.put("/api/guard/hosts", json={"advertise": "10.9.8.7:8788"}).status_code == 200
    assert 'var P = "PROXY 10.9.8.7:8788";' in c.get("/proxy.pac", headers={"host": "192.168.1.20:8787"}).text


def test_mobileconfig(gapp, admin):
    assert TestClient(gapp).get("/api/guard/profile.mobileconfig").status_code == 401
    r = admin.get("/api/guard/profile.mobileconfig", headers={"host": "localhost:8787"})
    assert r.status_code == 400 and "point the phone at itself" in r.json()["error"]
    r = admin.get("/api/guard/profile.mobileconfig", headers={"host": "192.168.1.20:8787"})
    assert r.status_code == 200
    assert r.headers["content-type"].split(";")[0] == "application/x-apple-aspen-config"
    assert 'filename="extratunnel-guard-global.mobileconfig"' in r.headers["content-disposition"]
    top = plistlib.loads(r.content)
    inner = top["PayloadContent"][0]
    assert inner["PayloadType"] == "com.apple.proxy.http.global" and inner["ProxyType"] == "Auto"
    assert inner["ProxyPACURL"] == "http://192.168.1.20:8787/proxy.pac"
    assert inner["ProxyPACFallbackAllowed"] is False              # enforce: no direct fallback
    admin.put("/api/guard/hosts", json={"mode": "monitor"})
    r = admin.get("/api/guard/profile.mobileconfig?kind=wifi&ssid=Office%20WiFi", headers={"host": "192.168.1.20:8787"})
    inner = plistlib.loads(r.content)["PayloadContent"][0]
    assert inner["PayloadType"] == "com.apple.wifi.managed" and inner["SSID_STR"] == "Office WiFi"
    assert inner["ProxyPACFallbackAllowed"] is True and "Password" not in inner
    assert admin.get("/api/guard/profile.mobileconfig?kind=wifi", headers={"host": "192.168.1.20:8787"}).status_code == 400
    assert admin.get("/api/guard/profile.mobileconfig?kind=nope", headers={"host": "192.168.1.20:8787"}).status_code == 400
    r = admin.get("/api/guard/profile.mobileconfig?kind=mac", headers={"host": "localhost:8787"})
    assert r.status_code == 200 and plistlib.loads(r.content)["PayloadContent"][0]["PayloadType"] == "com.apple.SystemConfiguration"


def test_the_rest_of_the_app_still_works_with_guard_registered(gapp, admin):
    assert admin.get("/healthz").json()["ok"] is True
    assert admin.get("/api/me").json()["user"]["role"] == "admin"
    assert admin.get("/some/web/app/page").status_code == 200       # the catch-all still serves the web app
    assert admin.get("/api/nope").status_code == 404
