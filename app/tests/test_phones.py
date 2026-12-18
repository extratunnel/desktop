# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Phones, run for real: the phone link and the phone proxy on this computer's network address, a real TLS client
standing in for a phone (it connects from that address, so the gateway sees another device, not this computer),
and a local stand-in for the AI providers. Nothing leaves the machine; the certificate lives in the test's folder.
"""
import asyncio
import json
import plistlib
import ssl
import time

import httpx
import pytest

from extratunnel import phones
from extratunnel.guard import catalogue
from extratunnel.guard.proxy import GuardProxy
from extratunnel.intercept import engine

from test_intercept_proxy import NAME, PLANTED, SECRET, Upstream, clean

LAN = (phones.lan_addresses() or [None])[0]
needs_lan = pytest.mark.skipif(LAN is None, reason="this machine has no network address other than loopback")


@pytest.fixture(autouse=True)
def fresh_state(monkeypatch):
    monkeypatch.setattr(phones, "STATE", phones._State())
    if LAN:
        monkeypatch.setenv("EXTRATUNNEL_PHONE_ADDRESS", LAN)
    yield


class PhoneRig:
    def __init__(self, ctx, proxy, upstream):
        self.ctx, self.proxy, self.up, self.it = ctx, proxy, upstream, proxy.interceptor
        self.base = "http://%s:%d" % (LAN, phones.STATE.api_port)
        self.trust = ssl.create_default_context(cafile=str(self.it.authority.cert_path))

    def link(self, token=None):
        headers = {"authorization": "Bearer " + token} if token else {}
        return httpx.AsyncClient(base_url=self.base, headers=headers, trust_env=False, timeout=10)

    def phone(self, verify=None):
        """A browser on the phone: it goes through the phone proxy, from this computer's network address."""
        proxy = "http://%s:%d" % (LAN, phones.STATE.proxy_port)
        return httpx.AsyncClient(proxy=proxy, verify=verify or self.trust, trust_env=False, timeout=15)

    async def pair(self, name="Pixel 9", platform="android"):
        code, _ = phones.new_code("u_owner")
        async with self.link() as c:
            r = await c.post("/phone/v1/pair", json={"code": code, "name": name, "platform": platform, "model": "Pixel 9 · Android 16"})
        assert r.status_code == 200, r.text
        return r.json()

    async def connect(self, token):
        async with self.link(token) as c:
            r = await c.post("/phone/v1/connect", json={})
        assert r.status_code == 200, r.text
        return r.json()

    async def status(self, token, after=0):
        async with self.link(token) as c:
            r = await c.get("/phone/v1/status", params={"after": after})
        assert r.status_code == 200, r.text
        return r.json()


@pytest.fixture()
async def rig(home, tmp_path, monkeypatch):
    if LAN is None:
        pytest.skip("no network address other than loopback")
    from extratunnel.server import Ctx
    monkeypatch.setitem(catalogue._cached, "cat", None)
    ctx = Ctx()
    ctx.store.run("INSERT INTO users(id,email,name,pw,role,created) VALUES('u_owner','owner@example.com','Owner','x','admin',1)")
    upstream = await Upstream(tmp_path).start()
    ctx.heartbeats = {}
    own = GuardProxy(ctx, "127.0.0.1", 0, fresh=lambda client: bool(ctx.heartbeats))
    await own.start()
    it = own.interceptor
    it.authority.ensure(engine.all_names())
    it.verify = upstream.client_context()
    it.upstreams = {h: "127.0.0.1:%d" % upstream.port for h in ("api.openai.com", "api.anthropic.com", "chatgpt.com", "claude.ai")}
    engine.write_settings(ctx.store, on=True)
    from extratunnel import guard
    monkeypatch.setattr(guard.STATE, "proxy", own)
    assert await phones.start(ctx, ports=(0, 0))
    phone_proxy = phones.STATE.proxy
    assert phone_proxy.interceptor is it          # one interceptor: the same rules, certificate and receipts

    async def to_upstream(host, port):           # anything relayed unread goes to the stand-in, never to the internet
        return await asyncio.open_connection("127.0.0.1", upstream.port)
    monkeypatch.setattr(phone_proxy, "_dial", to_upstream)

    async def public(host, port):
        return ["93.184.216.34"]
    monkeypatch.setattr(phone_proxy, "_resolve", public)
    yield PhoneRig(ctx, phone_proxy, upstream)
    await phones.stop()
    assert own.interceptor is it                  # stopping the phone side leaves the computer's interceptor running
    await own.stop()
    await upstream.stop()
    await ctx.http.aclose()


# ---------------------------------------------------------------------------- codes and links
def test_codes_are_eight_unambiguous_characters_and_typing_is_forgiving():
    code, expires = phones.new_code()
    assert len(code) == 8 and set(code) <= set(phones.CODE_ALPHABET) and not set(code) & set("0O1IL")
    assert expires - time.time() == pytest.approx(phones.CODE_TTL, abs=2)
    assert phones.normalise_code(" k7qm-4xrt ") == "K7QM4XRT"


def test_the_pair_link_carries_the_address_code_name_and_fingerprint(monkeypatch):
    monkeypatch.setattr(phones, "computer_name", lambda: "Alex’s MacBook Pro")
    link = phones.pair_link("K7QM4XRT", base="http://192.168.1.20:8789", cert={"sha256": "ab12"})
    assert link == ("extratunnel://pair?v=1&gw=http%3A%2F%2F192.168.1.20%3A8789&code=K7QM4XRT"
                    "&name=Alex%E2%80%99s%20MacBook%20Pro&fp=ab12")
    svg = phones.qr_svg(link)
    assert svg is None or svg.lstrip().startswith("<svg")


def test_a_code_works_once_and_not_after_ten_minutes(home):
    from extratunnel.server import Ctx
    store = Ctx().store
    code, _ = phones.new_code("u1")
    did, token = phones.claim(store, code[:4] + "-" + code[4:].lower(), "My phone", "ios")
    assert did.startswith("ph_") and len(token) > 30
    dev = phones.devices(store)[did]
    assert dev["name"] == "My phone" and dev["platform"] == "ios" and token not in json.dumps(dev)   # only a hash is kept
    with pytest.raises(phones.PairError) as e:
        phones.claim(store, code, "Again", "ios")
    assert e.value.code == "bad_code"
    old, _ = phones.new_code()
    phones.STATE.codes[old]["expires"] = time.time() - 1
    with pytest.raises(phones.PairError) as e:
        phones.claim(store, old, "Late", "android")
    assert e.value.code == "expired"


# ---------------------------------------------------------------------------- the phone link
@needs_lan
async def test_pairing_over_the_network_gives_the_phone_what_it_needs(rig):
    async with rig.link() as c:
        hello = (await c.get("/phone/v1/hello")).json()
        assert hello["ok"] and hello["phone_api"] == 1 and hello["kind"] == "computer"
        bad = await c.post("/phone/v1/pair", json={"code": "AAAA-AAAA", "name": "x", "platform": "android"})
        assert bad.status_code == 400 and bad.json()["code"] == "bad_code"
        pem = await c.get("/phone/v1/ca.pem")
        assert pem.status_code == 200 and pem.text.startswith("-----BEGIN CERTIFICATE-----")
        profile = plistlib.loads((await c.get("/phone/v1/ca.mobileconfig")).content)
        assert profile["PayloadContent"][0]["PayloadType"] == "com.apple.security.root"
    paired = await rig.pair()
    assert paired["ca"]["pem"] == pem.text and len(paired["ca"]["sha256"]) == 64
    assert paired["pac_url"].startswith(rig.base + "/phone/v1/proxy.pac?t=")
    assert paired["proxy"] == {"host": LAN, "port": phones.STATE.proxy_port}
    st = await rig.status(paired["token"])
    assert st["connected"] is False and st["state"] == "off" and st["since"] is None


@needs_lan
async def test_connect_starts_the_clock_and_the_pac_file_follows_the_switch(rig):
    paired = await rig.pair()
    async with rig.link() as c:
        before = (await c.get(paired["pac_url"].replace(rig.base, ""))).text
    assert "PROXY" not in before.split("function", 1)[1]
    t0 = int(time.time())
    st = await rig.connect(paired["token"])
    assert st["connected"] and st["state"] == "on" and t0 - 1 <= st["since"] <= st["now"] + 1
    assert "Install the certificate" in st["sub"]                 # not seen trusted yet
    async with rig.link() as c:
        pac = (await c.get(paired["pac_url"].replace(rig.base, ""))).text
        nobody = (await c.get("/phone/v1/proxy.pac?t=wrong")).text
    assert ("PROXY %s:%d" % (LAN, phones.STATE.proxy_port)) in pac
    assert "PROXY" not in nobody.split("function", 1)[1]
    async with rig.link(paired["token"]) as c:
        off = (await c.post("/phone/v1/disconnect", json={})).json()
    assert off["connected"] is False and off["since"] is None and phones.device_at(LAN) is None


@needs_lan
async def test_a_connected_phones_ai_call_is_sealed_here_and_counted_for_that_phone(rig):
    paired = await rig.pair()
    await rig.connect(paired["token"])
    assert phones.device_at(LAN) == paired["device_id"]
    async with rig.phone() as browser:
        r = await browser.post("https://api.openai.com/v1/chat/completions", json={"model": "gpt-test", "messages": [
            {"role": "user", "content": SECRET}]}, headers={"user-agent": "Mozilla/5.0 (Linux; Android 16) Chrome/140.0 Mobile"})
    assert r.status_code == 200, r.text
    sent = rig.up.seen[-1]["body"].decode()
    assert clean(sent), sent                                           # what left the computer had stand-ins
    assert NAME in r.json()["choices"][0]["message"]["content"]       # and the phone got its real words back
    st = await rig.status(paired["token"])
    assert st["session"]["requests"] == 1 and st["session"]["kept"] >= 3 and st["today"]["requests"] == 1
    assert st["certificate"]["seen_trusted"] is True and "sealed by" in st["sub"]
    ev = st["events"][-1]
    assert ev["host"] == "api.openai.com" and ev["verdict"] == "sealed" and ev["app"] == "Chrome"
    assert not any(p.lower() in json.dumps(st).lower() for p in PLANTED)   # counts and names only reach the phone
    live = list(rig.ctx.svc.live)[-1]
    assert live["device"] == paired["device_id"]
    again = await rig.status(paired["token"], after=st["last"])
    assert again["events"] == []
    view = phones.computer_view(rig.ctx)
    assert view["devices"][0]["connected"] and view["devices"][0]["session"]["requests"] == 1


@needs_lan
async def test_an_unpaired_device_is_relayed_unread_and_only_to_ai_hosts(rig):
    untrusting = ssl.create_default_context(cafile=str(rig.up.public.cert_path))   # trusts only the providers' own certificate
    async with rig.phone(verify=untrusting) as browser:
        r = await browser.get("https://api.openai.com/v1/models")
        assert r.status_code == 200                                  # the provider's own certificate: not opened
        with pytest.raises(httpx.ProxyError):
            await browser.get("https://example.com/")                # not an AI host: refused for an unknown device
    assert not [e for e in rig.ctx.svc.live if e.get("device")]


@needs_lan
async def test_a_paired_phone_may_reach_other_sites_through_the_proxy(rig):
    paired = await rig.pair()
    await rig.connect(paired["token"])
    untrusting = ssl.create_default_context(cafile=str(rig.up.public.cert_path))
    async with rig.phone(verify=untrusting) as browser:
        r = await browser.get("https://test/anything")              # relayed byte for byte to the (stand-in) site
    assert r.status_code == 200


@needs_lan
async def test_an_app_that_refuses_the_certificate_is_passed_through_unread_next_time(rig):
    paired = await rig.pair()
    await rig.connect(paired["token"])
    untrusting = ssl.create_default_context(cafile=str(rig.up.public.cert_path))
    async with rig.phone(verify=untrusting) as app:
        with pytest.raises(httpx.ConnectError):
            await app.get("https://api.openai.com/v1/models")       # the first try meets the ExtraTunnel certificate
        r = await app.get("https://api.openai.com/v1/models")       # the retry is relayed unread, so the app works
    assert r.status_code == 200
    assert phones.skipped(paired["device_id"], "api.openai.com")
    until = phones.STATE.skips[(paired["device_id"], "api.openai.com")]
    assert until - time.time() <= phones.SKIP_FIRST + 1            # never accepted it: try sealing again soon
    st = await rig.status(paired["token"])
    assert st["skipped"][0]["host"] == "api.openai.com"
    await rig.connect(paired["token"])                               # already on: nothing changes
    async with rig.link(paired["token"]) as c:
        await c.post("/phone/v1/disconnect", json={})
    await rig.connect(paired["token"])                               # a new connection tries every host again
    assert not phones.skipped(paired["device_id"], "api.openai.com")


@needs_lan
async def test_a_removed_phone_is_told_so(rig):
    paired = await rig.pair(name="Old iPhone", platform="ios")
    await rig.connect(paired["token"])
    assert phones.unpair(rig.ctx.store, paired["device_id"])
    async with rig.link(paired["token"]) as c:
        r = await c.get("/phone/v1/status")
    assert r.status_code == 401 and r.json()["code"] == "unpaired"
    assert phones.device_at(LAN) is None


async def test_a_lease_runs_out(monkeypatch):
    phones.renew("ph_x", "192.168.1.50")
    assert phones.device_at("192.168.1.50") == "ph_x" and phones.device_at("192.168.1.51") is None
    phones.STATE.leases["ph_x"]["ts"] -= phones.LEASE + 1
    assert phones.device_at("192.168.1.50") is None


def test_this_computers_own_proxy_opens_only_for_this_computer():
    p = GuardProxy.__new__(GuardProxy)
    assert p.opens("127.0.0.1") and p.opens("::1") and not p.opens("192.168.1.50")
    assert not p.relays_all("192.168.1.50")


# ---------------------------------------------------------------------------- the computer's routes
def test_the_computer_routes_need_an_admin_and_the_header(client, monkeypatch):
    monkeypatch.setenv("EXTRATUNNEL_PHONE_ADDRESS", "127.0.0.1")

    async def fake_start(ctx, guard_port=None, ports=None):
        phones.STATE.link, phones.STATE.api_port, phones.STATE.proxy_port = object(), 18789, 18790
        return True
    monkeypatch.setattr(phones, "start", fake_start)
    assert client.get("/api/phones").json()["devices"] == []
    assert client.post("/api/phones/pair", headers={"X-ET": ""}).status_code == 403
    r = client.post("/api/phones/pair")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["code_display"] == body["code"][:4] + "-" + body["code"][4:]
    assert body["link"].startswith("extratunnel://pair?v=1&gw=http%3A%2F%2F127.0.0.1%3A18789&code=" + body["code"])
    assert body["qr_svg"] is None or "<svg" in body["qr_svg"]
    ctx = client.app.state.ctx
    did, _ = phones.claim(ctx.store, body["code"], "Pixel", "android")
    listed = client.get("/api/phones").json()
    assert listed["enabled"] and listed["devices"][0]["name"] == "Pixel"
    assert client.delete("/api/phones/" + did).json()["devices"] == []
    phones.STATE.link = None


@needs_lan
async def test_a_phone_is_sealed_while_the_switch_is_on_even_when_this_computer_connects_by_address(rig):
    engine.write_settings(rig.ctx.store, on=False)          # this computer's tools go to the gateway by address
    rig.it.refresh()
    paired = await rig.pair()
    await rig.connect(paired["token"])
    st = await rig.status(paired["token"])
    assert st["state"] == "needs" and "is off on" in st["sub"]          # the switch is off: say so
    rig.ctx.store.set_setting("switch", {"on": True, "since": int(time.time())})
    rig.it.refresh()
    assert (await rig.status(paired["token"]))["state"] == "on"
    async with rig.phone() as browser:
        r = await browser.post("https://api.openai.com/v1/chat/completions", json={"model": "gpt-test", "messages": [
            {"role": "user", "content": SECRET}]})
    assert r.status_code == 200 and clean(rig.up.seen[-1]["body"].decode())
    assert rig.it.settings()["on"] is False                   # and nothing of this computer's own is opened
    rig.ctx.store.set_setting("switch", {"on": False, "paused": True, "since": int(time.time())})
    rig.it.refresh()
    assert (await rig.status(paired["token"]))["state"] == "needs"


@needs_lan
async def test_a_call_passed_unread_shows_on_the_phone_and_a_rename_reaches_the_computer(rig):
    paired = await rig.pair()
    await rig.connect(paired["token"])
    untrusting = ssl.create_default_context(cafile=str(rig.up.public.cert_path))
    phones.STATE.skips[(paired["device_id"], "api.openai.com")] = time.time() + 60      # as after a refused certificate
    async with rig.phone(verify=untrusting) as app:
        assert (await app.get("https://api.openai.com/v1/models")).status_code == 200
        assert (await app.get("https://api.openai.com/v1/models")).status_code == 200
    st = await rig.status(paired["token"])
    passed = [e for e in st["events"] if e["verdict"] == "passed"]
    assert len(passed) == 1 and passed[0]["host"] == "api.openai.com" and st["session"]["passed"] == 1   # once a minute per host
    assert st["session"]["requests"] == 0
    async with rig.link(paired["token"]) as c:
        r = await c.post("/phone/v1/device", json={"name": "Work Pixel"})
    assert r.status_code == 200 and phones.devices(rig.ctx.store)[paired["device_id"]]["name"] == "Work Pixel"
    async with rig.link(paired["token"]) as c:
        await c.post("/phone/v1/disconnect", json={})
        await c.post("/phone/v1/connect", json={"name": "Pixel 9 Pro"})
    assert phones.devices(rig.ctx.store)[paired["device_id"]]["name"] == "Pixel 9 Pro"
