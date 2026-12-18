# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Stage 4: connectors. Outbound events (webhook, Splunk HEC, syslog CEF, Slack/Teams), company sign-in (OIDC),
SCIM provisioning, the company proxy and root certificate, Deploy files, the Connectors page and its role rules.
Everything runs against local fakes: no real provider, SIEM or identity service is called."""
import asyncio
import base64
import datetime
import hashlib
import hmac
import http.server
import ipaddress
import json
import plistlib
import re
import socket
import ssl
import threading
import time
import urllib.parse

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from extratunnel import connectors, destinations, netcfg, oidc, team
from extratunnel.guard.proxy import GuardProxy

PW = "correct horse battery"


@pytest.fixture(autouse=True)
def fresh_network():
    netcfg.reset()
    oidc._cache.clear()
    yield
    netcfg.reset()


def join_as(app, owner, email, role="member", group_id=None):
    code = owner.post("/api/team/invites", json={"email": email, "role": role, "group_id": group_id}).json()["code"]
    c = TestClient(app)
    c.headers.update({"X-ET": "1"})
    assert c.post("/api/auth/signup", json={"email": email, "name": email.split("@")[0], "password": PW, "invite": code}).status_code == 200
    return c


# ----------------------------------------------------------------------------- local fake receivers
class Capture:
    """A local HTTP server that writes down every POST and answers with the next status in `answers`."""
    def __init__(self, answers=None):
        self.got, self.answers = [], list(answers or [])
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                outer.got.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                code = outer.answers.pop(0) if outer.answers else 200
                self.send_response(code)
                self.send_header("content-length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture()
def capture():
    made = []

    def make(answers=None):
        c = Capture(answers)
        made.append(c)
        return c
    yield make
    for c in made:
        c.close()


def flush(app):
    return asyncio.run(app.state.ctx.destinations.flush(now=time.time() + 7200))


def owner_id(client):
    return client.get("/api/me").json()["user"]["id"]


# ----------------------------------------------------------------------------- outbound events
def test_webhook_is_signed_value_free_and_retried_from_a_queue_that_survives_a_restart(client, capture):
    cap = capture([500])                                  # the first try fails, the retry goes through
    r = client.post("/api/connectors/destinations", json={"type": "webhook", "url": cap.url + "/hook", "secret": "s3cret",
                                                          "events": ["activity", "alerts"], "product": "Sumo Logic"})
    assert r.status_code == 200, r.text
    d = r.json()["destination"]
    assert "secret" not in d and d["has_secret"] and "url" not in d and d["url_shown"].startswith("http://127.0.0.1")
    ctx = client.app.state.ctx
    team.record(ctx.store, owner_id(client), "laptop-1", {"tool": "Claude Code", "host": "api.anthropic.com",
                                                          "kinds": {"SECRET": 2}, "verdict": "pass", "text": "sk-live-REAL-VALUE"})
    # a restart: a new Destinations on the same database still has the queued event
    again = destinations.Destinations(ctx.store, ctx.keys)
    assert ctx.store.one("SELECT COUNT(*) AS n FROM outbox")["n"] == 1
    asyncio.run(again.flush())
    st = client.get("/api/connectors/destinations").json()["destinations"][0]
    assert "answered 500" in st["status"]["last_error"] and st["queued"] == 1
    row = ctx.store.one("SELECT attempts, next_try FROM outbox")
    assert row["attempts"] == 1 and row["next_try"] > time.time() + 20          # backoff
    flush(client.app)
    assert len(cap.got) == 2 and ctx.store.one("SELECT COUNT(*) AS n FROM outbox")["n"] == 0
    got = cap.got[-1]
    expected = "sha256=" + hmac.new(b"s3cret", got["body"], hashlib.sha256).hexdigest()
    assert got["headers"]["x-extratunnel-signature"] == expected
    ev = json.loads(got["body"])
    assert ev["type"] == "activity" and ev["event"]["user"] == "owner@example.com"
    assert ev["event"]["kinds"] == {"SECRET": 2} and ev["event"]["tool"] == "Claude Code"
    assert b"REAL-VALUE" not in got["body"] and "text" not in ev["event"]
    assert client.get("/api/connectors/destinations").json()["destinations"][0]["status"]["last_ok"]


def test_admin_changes_go_only_where_asked(client, capture):
    cap = capture()
    client.post("/api/connectors/destinations", json={"type": "webhook", "url": cap.url, "events": ["admin"]})
    team.record(client.app.state.ctx.store, None, "d", {"tool": "x"})             # activity: not wanted here
    client.post("/api/team/groups", json={"name": "Finance"})
    flush(client.app)
    actions = [json.loads(g["body"])["event"].get("action") for g in cap.got]
    assert "group_created" in actions and all(json.loads(g["body"])["type"] == "admin" for g in cap.got)
    assert "x-extratunnel-signature" not in cap.got[0]["headers"]                 # no secret, no signature


def test_splunk_hec_shape_and_test_button(client, capture):
    cap = capture()
    did = client.post("/api/connectors/destinations", json={"type": "splunk_hec", "url": cap.url + "/services/collector/event",
                                                            "secret": "hec-token-1"}).json()["destination"]["id"]
    assert client.post("/api/connectors/destinations/%s/test" % did).json() == {"ok": True}
    got = cap.got[0]
    assert got["path"] == "/services/collector/event" and got["headers"]["authorization"] == "Splunk hec-token-1"
    body = json.loads(got["body"])
    assert body["sourcetype"] == "extratunnel" and body["event"]["test"] is True and isinstance(body["time"], int)
    assert client.post("/api/connectors/destinations", json={"type": "splunk_hec", "url": cap.url}).status_code == 400


def test_slack_and_teams_get_alerts_only_as_one_line(client, capture):
    cap = capture()
    client.post("/api/connectors/destinations", json={"type": "slack", "url": cap.url, "events": ["activity", "admin"]})
    store = client.app.state.ctx.store
    team.record(store, owner_id(client), "laptop", {"tool": "ChatGPT", "verdict": "pass"})
    team.record(store, owner_id(client), "laptop", {"tool": "ChatGPT", "verdict": "blocked", "alert": "rule",
                                                    "kinds": {"NAME": 1}, "rules": {"r1": 1}})
    flush(client.app)
    assert len(cap.got) == 1
    text = json.loads(cap.got[0]["body"])["text"]
    assert text.startswith("ExtraTunnel alert") and "ChatGPT" in text and "1 name" in text and "\n" not in text


def test_https_is_required_except_on_this_computer(client):
    bad = client.post("/api/connectors/destinations", json={"type": "webhook", "url": "http://siem.example.com/x"})
    assert bad.status_code == 400 and "https" in bad.json()["error"]
    assert client.post("/api/connectors/destinations", json={"type": "syslog", "url": "https://x"}).status_code == 400


def test_syslog_rfc5424_cef_over_udp(client):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(5)
    did = client.post("/api/connectors/destinations", json={"type": "syslog", "url": "udp://127.0.0.1:%d" % sock.getsockname()[1]}).json()["destination"]["id"]
    assert client.post("/api/connectors/destinations/%s/test" % did).json()["ok"]
    line = sock.recv(65536).decode()
    sock.close()
    assert re.match(r"^<110>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \S+ extratunnel - activity - CEF:0\|ExtraTunnel\|ExtraTunnel\|[^|]+\|activity\|AI request\|3\|", line), line
    assert "suser=test@example.com" in line and "cs2=SECRET:1" in line and "dhost=api.example.com" in line


def test_cef_escaping():
    line = destinations.cef({"type": "admin", "ts": 1, "action": "a=b", "by": "x\\y", "detail": {"k": "v|w"}})
    assert "act=a\\=b" in line and "suser=x\\\\y" in line and line.split("|", 7)[7].startswith("rt=")


def _self_signed(host="localhost"):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Corp Root")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def test_syslog_over_tls_needs_and_uses_the_company_root(client, tmp_path):
    cert, key = _self_signed()
    (tmp_path / "c.pem").write_bytes(cert)
    (tmp_path / "k.pem").write_bytes(key)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(5)
    got = []

    def serve(n):
        for _ in range(n):
            try:
                conn, _ = srv.accept()
                with sctx.wrap_socket(conn, server_side=True) as s:
                    got.append(s.recv(65536))
            except (OSError, ssl.SSLError):
                got.append(None)
    t = threading.Thread(target=serve, args=(2,), daemon=True)
    t.start()
    did = client.post("/api/connectors/destinations", json={"type": "syslog", "url": "tls://localhost:%d" % srv.getsockname()[1]}).json()["destination"]["id"]
    first = client.post("/api/connectors/destinations/%s/test" % did).json()
    assert first["ok"] is False and "TLS" in first["error"]                      # not trusted yet
    r = client.put("/api/connectors/network", json={"trust": {"pem": cert.decode(), "product": "Zscaler"}})
    assert r.status_code == 200 and r.json()["network"]["trust"]["certificates"] == 1
    assert client.post("/api/connectors/destinations/%s/test" % did).json()["ok"] is True
    t.join(5)
    srv.close()
    frame = got[-1].decode()
    size, msg = frame.split(" ", 1)
    assert int(size) == len(msg.encode()) and "CEF:0|ExtraTunnel" in msg
    assert client.put("/api/connectors/network", json={"trust": {"pem": "not a certificate"}}).status_code == 400


# ----------------------------------------------------------------------------- company sign-in (OIDC)
ISS = "https://idp.example.test"


class FakeIdP:
    """Discovery, JWKS and a token endpoint, answered by httpx.MockTransport. Checks PKCE."""
    def __init__(self, alg="RS256"):
        self.alg = alg
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if alg == "RS256" else ec.generate_private_key(ec.SECP256R1())
        self.claims, self.challenge, self.token_calls = {}, None, []

    def jwk(self):
        pub = self.key.public_key().public_numbers()
        b = lambda n, size=None: oidc.b64url(n.to_bytes(size or (n.bit_length() + 7) // 8, "big"))
        if self.alg == "RS256":
            return {"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": b(pub.n), "e": b(pub.e)}
        return {"kty": "EC", "kid": "k1", "use": "sig", "crv": "P-256", "x": b(pub.x, 32), "y": b(pub.y, 32)}

    def sign(self, claims, alg=None, kid="k1"):
        head = oidc.b64url(json.dumps({"alg": alg or self.alg, "kid": kid, "typ": "JWT"}).encode())
        body = oidc.b64url(json.dumps(claims).encode())
        msg = (head + "." + body).encode()
        if self.alg == "RS256":
            sig = self.key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
        else:
            r, s = decode_dss_signature(self.key.sign(msg, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return head + "." + body + "." + oidc.b64url(sig)

    def handler(self, request):
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={"issuer": ISS, "authorization_endpoint": ISS + "/authorize",
                                             "token_endpoint": ISS + "/token", "jwks_uri": ISS + "/jwks"})
        if url == ISS + "/jwks":
            return httpx.Response(200, json={"keys": [self.jwk()]})
        if url == ISS + "/token":
            form = urllib.parse.parse_qs(request.content.decode())
            self.token_calls.append({"form": form, "auth": request.headers.get("authorization")})
            verifier = form["code_verifier"][0]
            if oidc.b64url(hashlib.sha256(verifier.encode()).digest()) != self.challenge:
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "PKCE"})
            return httpx.Response(200, json={"id_token": self.sign(self.claims), "access_token": "x", "token_type": "Bearer"})
        return httpx.Response(404)


def claims_for(nonce, email="ann@corp.example", **extra):
    now = int(time.time())
    return {"iss": ISS, "aud": "et-client", "sub": "123", "email": email, "email_verified": True, "nonce": nonce,
            "iat": now, "exp": now + 300, "name": "Ann Lee", **extra}


def sso_login(app, idp, **extra):
    """Run the browser's part: start, the provider's redirect back, the callback. Returns (client, response)."""
    c = TestClient(app)
    c.headers.update({"X-ET": "1"})
    start = c.get("/api/auth/sso/start", follow_redirects=False)
    assert start.status_code == 303, start.text
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(start.headers["location"]).query)
    assert q["code_challenge_method"] == ["S256"] and q["response_type"] == ["code"] and "openid" in q["scope"][0]
    idp.challenge = q["code_challenge"][0]
    idp.claims = claims_for(q["nonce"][0], **extra)
    return c, c.get("/api/auth/sso/callback", params={"code": "abc", "state": q["state"][0]}, follow_redirects=False)


@pytest.fixture()
def idp(client):
    fake = FakeIdP()
    client.app.state.ctx.oidc_transport = httpx.MockTransport(fake.handler)
    gid = client.post("/api/team/groups", json={"name": "Engineering"}).json()["group"]["id"]
    r = client.put("/api/connectors/sso", json={"enabled": True, "product": "Okta", "discovery_url": ISS + "/.well-known/openid-configuration",
                                                 "client_id": "et-client", "client_secret": "shh", "domains": ["corp.example"],
                                                 "groups_claim": "groups", "mapping": [{"claim": "eng", "group_id": gid, "role": "manager"}]})
    assert r.status_code == 200, r.text
    assert r.json()["sso"]["has_secret"] and "client_secret" not in r.json()["sso"]
    fake.gid = gid
    return fake


def test_oidc_sign_in_creates_the_person_with_the_mapped_group_and_role(client, idp):
    c, r = sso_login(client.app, idp, groups=["eng", "all"])
    assert r.status_code == 303 and r.headers["location"] == "/", r.headers.get("location")
    me = c.get("/api/me").json()["user"]
    assert me["email"] == "ann@corp.example" and me["role"] == "manager"
    row = client.app.state.ctx.store.one("SELECT group_id FROM users WHERE email='ann@corp.example'")
    assert row["group_id"] == idp.gid
    call = idp.token_calls[0]
    assert call["auth"].startswith("Basic ") and call["form"]["grant_type"] == ["authorization_code"]
    assert client.get("/api/state").json()["sso"] == {"enabled": True, "required": False}
    assert any(p["name"] == "Okta" and p["status"] == "Connected" for p in client.get("/api/connectors").json()["products"])


def test_oidc_refuses_other_domains_and_bad_nonces(client, idp):
    _, r = sso_login(client.app, idp, email="eve@elsewhere.example")
    assert r.status_code == 303 and "sso_error" in r.headers["location"] and "elsewhere.example" in urllib.parse.unquote_plus(r.headers["location"])
    c = TestClient(client.app)
    assert "expired" in urllib.parse.unquote_plus(c.get("/api/auth/sso/callback", params={"code": "x", "state": "made-up"},
                                                        follow_redirects=False).headers["location"])


def test_require_sso_turns_password_sign_in_off_except_for_the_owner(client, idp):
    join_as(client.app, client, "bob@corp.example")
    client.put("/api/connectors/sso", json={"require_sso": True})
    c = TestClient(client.app)
    c.headers.update({"X-ET": "1"})
    r = c.post("/api/auth/login", json={"email": "bob@corp.example", "password": PW})
    assert r.status_code == 403 and "company" in r.json()["error"]
    assert c.post("/api/auth/login", json={"email": "owner@example.com", "password": PW}).status_code == 200   # break-glass
    assert client.get("/api/state").json()["sso"]["required"] is True


def test_id_token_checks():
    for alg in ("RS256", "ES256"):
        idp = FakeIdP(alg)
        jwks = {"keys": [idp.jwk()]}
        good = claims_for("n1")
        assert oidc.verify(idp.sign(good), jwks, ISS, "et-client", "n1")["email"] == "ann@corp.example"
        bad = [({**good, "iss": "https://evil"}, "issued"), ({**good, "aud": "other"}, "different application"),
               ({**good, "exp": int(time.time()) - 600}, "expired"), ({**good, "nonce": "n2"}, "does not match")]
        for claims, why in bad:
            with pytest.raises(oidc.OIDCError, match=why):
                oidc.verify(idp.sign(claims), jwks, ISS, "et-client", "n1")
    token = FakeIdP().sign(claims_for("n1"))
    other = FakeIdP()
    with pytest.raises(oidc.OIDCError, match="signature"):
        oidc.verify(token, {"keys": [other.jwk()]}, ISS, "et-client", "n1")
    head, body, _ = token.split(".")
    for alg in ("none", "HS256"):
        forged = oidc.b64url(json.dumps({"alg": alg, "kid": "k1"}).encode()) + "." + body + "."
        with pytest.raises(oidc.OIDCError, match="only RS256"):
            oidc.verify(forged, {"keys": [other.jwk()]}, ISS, "et-client", "n1")
    tampered = head + "." + oidc.b64url(json.dumps({**claims_for("n1"), "email": "boss@corp.example"}).encode()) + "." + token.split(".")[2]
    with pytest.raises(oidc.OIDCError, match="signature"):
        oidc.verify(tampered, {"keys": [FakeIdP().jwk()]}, ISS, "et-client", "n1")


def test_a_group_claim_cannot_make_an_owner(client):
    gid = client.post("/api/team/groups", json={"name": "G"}).json()["group"]["id"]
    r = client.put("/api/connectors/sso", json={"mapping": [{"claim": "x", "group_id": gid, "role": "admin"}]})
    assert r.status_code == 400 and "owner" in r.json()["error"]


# ----------------------------------------------------------------------------- SCIM
@pytest.fixture()
def scim(client):
    token = client.post("/api/connectors/scim/token").json()["token"]
    c = TestClient(client.app)
    c.headers.update({"Authorization": "Bearer " + token, "Content-Type": "application/scim+json"})
    return c


OKTA_USER = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "carl@corp.example",
             "name": {"givenName": "Carl", "familyName": "Ng"}, "emails": [{"primary": True, "value": "carl@corp.example", "type": "work"}],
             "displayName": "Carl Ng", "locale": "en-US", "externalId": "00u1abc", "groups": [], "password": "ignored", "active": True}


def test_scim_users_okta_and_entra_shapes(client, scim):
    assert TestClient(client.app).get("/scim/v2/Users").status_code == 401
    assert scim.get("/scim/v2/Users", params={"filter": 'userName eq "carl@corp.example"'}).json()["totalResults"] == 0
    r = scim.post("/scim/v2/Users", json=OKTA_USER)
    assert r.status_code == 201 and r.headers["content-type"].startswith("application/scim+json")
    u = r.json()
    assert u["userName"] == "carl@corp.example" and u["active"] is True and u["externalId"] == "00u1abc" and u["name"]["familyName"] == "Ng"
    assert scim.post("/scim/v2/Users", json=OKTA_USER).status_code == 409
    found = scim.get("/scim/v2/Users", params={"filter": 'userName eq "carl@corp.example"', "startIndex": 1, "count": 100}).json()
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == u["id"]
    # Okta deactivates with a value object
    okta = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "value": {"active": False}}]}
    assert scim.patch("/scim/v2/Users/" + u["id"], json=okta).json()["active"] is False
    # Entra sends "Replace", a path, and a string
    entra = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [
        {"op": "Replace", "path": "active", "value": "True"}, {"op": "Replace", "path": "name.givenName", "value": "Carlos"},
        {"op": "Add", "path": "emails[type eq \"work\"].value", "value": "carlos@corp.example"}]}
    after = scim.patch("/scim/v2/Users/" + u["id"], json=entra).json()
    assert after["active"] is True and after["name"]["givenName"] == "Carlos" and after["userName"] == "carlos@corp.example"
    assert scim.delete("/scim/v2/Users/" + u["id"]).status_code == 204
    assert scim.get("/scim/v2/Users/" + u["id"]).status_code == 404


def test_scim_cannot_switch_off_the_owner(client, scim):
    oid = owner_id(client)
    r = scim.patch("/scim/v2/Users/" + oid, json={"Operations": [{"op": "replace", "path": "active", "value": False}]})
    assert r.status_code == 400 and r.json()["scimType"] == "mutability"
    assert scim.delete("/scim/v2/Users/" + oid).status_code == 400


def test_scim_groups_map_to_extratunnel_groups(client, scim):
    a = scim.post("/scim/v2/Users", json=OKTA_USER).json()["id"]
    b = scim.post("/scim/v2/Users", json={"userName": "dee@corp.example", "active": True}).json()["id"]
    g = scim.post("/scim/v2/Groups", json={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Sales",
                                           "members": [{"value": a}]})
    assert g.status_code == 201
    gid = g.json()["id"]
    assert team.group(client.app.state.ctx.store, gid)["name"] == "Sales"
    assert [m["value"] for m in g.json()["members"]] == [a]
    entra_add = {"Operations": [{"op": "Add", "path": "members", "value": [{"value": b}]}]}
    assert scim.patch("/scim/v2/Groups/" + gid, json=entra_add).status_code == 204
    okta_remove = {"Operations": [{"op": "remove", "path": 'members[value eq "%s"]' % a}]}
    assert scim.patch("/scim/v2/Groups/" + gid, json=okta_remove).status_code == 204
    rename = {"Operations": [{"op": "replace", "value": {"id": gid, "displayName": "Sales EMEA"}}]}
    scim.patch("/scim/v2/Groups/" + gid, json=rename)
    now = scim.get("/scim/v2/Groups/" + gid).json()
    assert now["displayName"] == "Sales EMEA" and [m["value"] for m in now["members"]] == [b]
    assert scim.get("/scim/v2/Groups", params={"filter": 'displayName eq "Sales EMEA"'}).json()["totalResults"] == 1
    assert scim.delete("/scim/v2/Groups/" + gid).status_code == 204
    assert client.app.state.ctx.store.one("SELECT group_id FROM users WHERE id=?", (b,))["group_id"] is None


# ----------------------------------------------------------------------------- company proxy
class FakeConnectProxy:
    """A CONNECT proxy on loopback: writes down the target and relays it to a local echo server."""
    def __init__(self, loop):
        self.seen, self.loop = [], loop

    async def start(self, need_auth=None):
        self.need_auth = need_auth

        async def echo(r, w):
            data = await r.read(100)
            w.write(b"echo:" + data)
            await w.drain()
            w.close()
        self.echo = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.srv = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return "http://127.0.0.1:%d" % self.srv.sockets[0].getsockname()[1]

    async def handle(self, r, w):
        head = (await r.readuntil(b"\r\n\r\n")).decode()
        self.seen.append(head)
        if self.need_auth and "Proxy-Authorization: Basic %s" % self.need_auth not in head:
            w.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            w.close()
            return
        ur, uw = await asyncio.open_connection("127.0.0.1", self.echo.sockets[0].getsockname()[1])
        w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await w.drain()
        uw.write(await r.read(100))
        await uw.drain()
        w.write(await ur.read(100))
        await w.drain()
        w.close()

    def close(self):
        self.srv.close()
        self.echo.close()


def test_guard_and_tunnels_connect_through_the_company_proxy():
    async def run():
        fake = FakeConnectProxy(asyncio.get_running_loop())
        url = await fake.start(need_auth=base64.b64encode(b"svc:p@ss").decode())
        netcfg._state.update(proxy=url.replace("http://", "http://svc:p%40ss@"), bypass=["corp.example"])
        reader, writer = await GuardProxy._dial("api.openai.com", 443)            # Guard's onward connection
        writer.write(b"hello")
        await writer.drain()
        assert await reader.read(100) == b"echo:hello"
        writer.close()
        assert fake.seen[0].startswith("CONNECT api.openai.com:443 HTTP/1.1") and "Proxy-Authorization: Basic" in fake.seen[0]
        assert netcfg.proxy_for("127.0.0.1") is None and netcfg.proxy_for("wiki.corp.example") is None
        netcfg._state.update(proxy=url)                                            # wrong credentials: a clear error
        fake.need_auth = "something-else"
        with pytest.raises(netcfg.ProxyError, match="407"):
            await netcfg.open_tunnel(url, "api.anthropic.com", 443)
        fake.close()
    asyncio.run(run())


def test_http_clients_route_through_the_proxy_but_not_for_loopback():
    netcfg._state.update(proxy="http://proxy.corp.example:8080", bypass=[])
    c = netcfg.async_client(timeout=5, trust_env=False)
    assert c._transport_for_url(httpx.URL("http://127.0.0.1:9/")) is c._transport
    via = c._transport_for_url(httpx.URL("https://api.openai.com/v1"))
    assert via is not c._transport and via._pool._proxy_url.host == b"proxy.corp.example"
    asyncio.run(c.aclose())


def test_network_settings_are_saved_and_applied(client, monkeypatch):
    r = client.put("/api/connectors/network", json={"proxy": {"mode": "manual", "url": "http://proxy.corp.example:8080",
                                                              "username": "svc", "password": "pw", "product": "Zscaler"}})
    assert r.status_code == 200, r.text
    n = r.json()["network"]
    assert n["proxy"]["has_password"] and "password" not in n["proxy"] and n["active"]["proxy"] == "http://proxy.corp.example:8080"
    assert netcfg.proxy_for("api.openai.com").startswith("http://svc:pw@proxy.corp.example")
    assert any(p["name"] == "Zscaler" and p["status"] == "Connected" for p in client.get("/api/connectors").json()["products"])
    monkeypatch.setattr(netcfg.urllib.request, "getproxies", lambda: {"https": "http://sys-proxy.example:3128"})
    client.put("/api/connectors/network", json={"proxy": {"mode": "system"}})
    assert netcfg.proxy_for("api.openai.com").startswith("http://svc:pw@sys-proxy.example:3128")
    assert client.put("/api/connectors/network", json={"proxy": {"mode": "manual", "url": "ftp://x"}}).status_code == 400
    client.put("/api/connectors/network", json={"proxy": {"mode": "off"}})
    assert netcfg.proxy_for("api.openai.com") is None


# ----------------------------------------------------------------------------- deploy, the page, roles
def test_deploy_files_and_enrolling_with_a_group_code(client):
    gid = client.post("/api/team/groups", json={"name": "Design"}).json()["group"]["id"]
    prof = client.get("/api/connectors/deploy/%s/mobileconfig" % gid, params={"console": "https://console.corp.example"})
    assert prof.status_code == 200 and prof.headers["content-type"].startswith("application/x-apple-aspen-config")
    top = plistlib.loads(prof.content)
    types = [p["PayloadType"] for p in top["PayloadContent"]]
    assert types == ["com.apple.SystemConfiguration", "ai.extratunnel.app"]
    prefs = top["PayloadContent"][1]
    assert prefs["ConsoleURL"] == "https://console.corp.example" and prefs["EnrollmentCode"].startswith("enrg_") and prefs["Group"] == "Design"
    assert top["PayloadContent"][0]["Proxies"]["ProxyAutoConfigURLString"] == "http://127.0.0.1:8787/proxy.pac"
    sh = client.get("/api/connectors/deploy/%s/sh" % gid).text
    code = re.search(r"CODE=(\S+)", sh).group(1).strip("'")
    assert sh.startswith("#!/bin/sh") and 'join "$CONSOLE" "$CODE" --email "$EMAIL"' in sh
    ps = client.get("/api/connectors/deploy/%s/ps1" % gid).text
    assert "join $Console $Code --email $Email" in ps
    ext = client.get("/api/connectors/deploy/%s/extension" % gid).json()
    schema_file = __import__("pathlib").Path(__file__).resolve().parents[2] / "extension" / "managed_schema.json"
    if schema_file.is_file():       # the browser extension's policy schema, when its repository is checked out as extension/
        schema = json.load(open(schema_file))
        assert set(ext) == set(schema["properties"])
    assert {"gatewayUrl", "token", "lockOn"} <= set(ext) and ext["lockOn"] is True
    # a laptop joins with the group code and says whose it is
    anon = TestClient(client.app)
    assert anon.post("/api/fleet/enroll", json={"code": code, "name": "mac-1"}).status_code == 403          # no email
    r = anon.post("/api/fleet/enroll", json={"code": code, "name": "mac-1", "email": "fay@corp.example"})
    assert r.status_code == 200 and r.json()["token"].startswith("etd_")
    assert client.app.state.ctx.store.one("SELECT group_id FROM users WHERE email='fay@corp.example'")["group_id"] == gid
    assert anon.post("/api/fleet/enroll", json={"code": code, "name": "mac-2", "email": "gus@corp.example"}).status_code == 200


def test_the_connectors_page_is_honest(client):
    body = client.get("/api/connectors").json()
    products = body["products"]
    names = [p["name"] for p in products]
    assert len(names) >= 50 and len(set(names)) == len(names)
    for n in ("Okta", "Microsoft Entra ID", "Splunk", "Microsoft Sentinel", "Zscaler", "Jamf", "Microsoft Purview", "Cyberhaven",
              "OpenAI", "Claude Code", "Cursor", "Gemini CLI", "PagerDuty"):
        assert n in names, n
    by = {p["name"]: p for p in products}
    assert not any(p["status"] == "Connected" for p in products)
    assert by["SAML 2.0 providers"]["status"] == "Planned" and by["Cursor"]["status"] == "Watched only"
    assert by["Microsoft Purview"]["note"].startswith("Works alongside: send events via webhook")
    assert by["Splunk"]["preset"]["url"].endswith("/services/collector/event") and by["Okta"]["preset"]["discovery_url"].startswith("https://<your-org>.okta.com")
    assert len({p["category"] for p in products}) == 8
    client.post("/api/connectors/destinations", json={"type": "splunk_hec", "url": "https://splunk.corp.example:8088/services/collector/event",
                                                      "secret": "t", "product": "Splunk"})
    assert {p["name"]: p["status"] for p in client.get("/api/connectors").json()["products"]}["Splunk"] == "Connected"


def test_roles(client):
    gid = client.post("/api/team/groups", json={"name": "Ops"}).json()["group"]["id"]
    other = client.post("/api/team/groups", json={"name": "Legal"}).json()["group"]["id"]
    mgr = join_as(client.app, client, "mia@corp.example", role="manager")
    client.patch("/api/team/groups/" + gid, json={"managers": [mgr.get("/api/me").json()["user"]["id"]]})
    member = join_as(client.app, client, "max@corp.example")
    page = mgr.get("/api/connectors")
    assert page.status_code == 200 and page.json()["can_edit"] is False and "destinations" not in page.json()
    assert [g["id"] for g in page.json()["groups"]] == [gid]
    for method, path, body in (("post", "/api/connectors/destinations", {"type": "webhook", "url": "https://x.example"}),
                               ("put", "/api/connectors/sso", {"enabled": False}), ("post", "/api/connectors/scim/token", {}),
                               ("put", "/api/connectors/network", {"proxy": {"mode": "off"}}), ("get", "/api/connectors/network", None)):
        r = getattr(mgr, method)(path, **({"json": body} if body is not None else {}))
        assert r.status_code == 403, (path, r.status_code)
    assert mgr.get("/api/connectors/deploy/%s/sh" % gid).status_code == 200
    assert mgr.get("/api/connectors/deploy/%s/sh" % other).status_code == 404
    assert mgr.get("/api/connectors/deploy/company/sh").status_code == 403
    made = mgr.post("/api/connectors/deploy/%s/code" % gid).json()
    assert made["code"].startswith("enrg_") and made["group"] == "Ops" and made["days"] == 30
    codes = mgr.get("/api/connectors/deploy/%s/codes" % gid).json()
    assert codes["active"] >= 1 and codes["latest"]["expires"] > codes["latest"]["created"] and "code" not in codes["latest"]
    assert mgr.post("/api/connectors/deploy/%s/code" % other).status_code == 404
    assert mgr.get("/api/connectors/deploy/company/codes").status_code == 403
    assert member.post("/api/connectors/deploy/%s/code" % gid).status_code == 403
    assert member.get("/api/connectors").status_code == 403
    assert member.get("/api/connectors/deploy/%s/sh" % gid).status_code == 403
