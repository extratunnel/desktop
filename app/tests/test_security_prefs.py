# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel contributors
"""Settings that send or scan beyond this computer start off, and the code follows them: pass or fail per check is
uploaded only when sharing is on, the device name is a generic label unless the person opts in, and the network
scan sends nothing until it is turned on."""
from extratunnel.security import cloud, net
from extratunnel.security.engine import Engine


def test_prefs_start_off_and_round_trip(client):
    p = client.get("/api/sec/prefs").json()
    assert p["intel"] is True and p["posture"] is False and p["device_name"] is False and p["lan_scan"] is False
    p = client.post("/api/sec/prefs", json={"posture": True, "lan_scan": True}).json()
    assert p["posture"] is True and p["lan_scan"] is True and p["device_name"] is False
    assert client.post("/api/sec/prefs", json={"posture": True}, headers={"X-ET": ""}).status_code == 403


def test_posture_is_sent_only_when_sharing_is_on(app, client, monkeypatch):
    sec = app.state.security
    sent = []
    monkeypatch.setattr(cloud, "report_posture", lambda *a: sent.append(a))
    monkeypatch.setattr(sec, "account", lambda: {"mode": "cloud", "device_id": "dev_1"})
    sec.report_posture()
    assert sent == []                                       # signed in, sharing off: nothing goes
    sec.history.put("prefs", {"posture": True})
    sec.report_posture()
    assert len(sent) == 1 and sent[0][0] == "dev_1"


def test_device_name_is_generic_unless_chosen(app, monkeypatch):
    sec = app.state.security
    got = []
    monkeypatch.setattr(sec.engine, "facts", lambda: {"os": {"model": "MacBookPro18,3", "os": "macOS 27.0", "name": "Alex's MacBook Pro"}})
    monkeypatch.setattr(cloud, "register_device", lambda install, info: got.append(info["name"]) or {"id": "dev_1"})
    sec.register_device()
    sec.history.put("prefs", {"device_name": True})
    sec.register_device()
    assert got == ["MacBook Pro", "Alex's MacBook Pro"]
    assert cloud.generic_label({"model": "Mac14,2"}) in ("Mac", "Windows PC", "Computer")
    assert cloud.generic_label({"model": "MacBookAir10,1"}) == "MacBook Air"


def test_network_scan_is_passive_until_turned_on(tmp_path, monkeypatch):
    calls = []

    def fake_scan(history=None, sweep=True, active=True):
        calls.append(active)
        return {"devices": [], "network_id": "en0 via 192.168.1.1", "arp_hidden": False}
    monkeypatch.setattr(net, "scan_lan", fake_scan)
    e = Engine(tmp_path)
    checks, _ = e._lan()
    assert calls == [False] and next(c for c in checks if c["id"] == "lan_unknown")["state"] == "na"
    e.history.put("prefs", {"lan_scan": True})
    e._lan()
    assert calls == [False, True]


def test_loose_secrets_are_found_reading_the_minimum(tmp_path, monkeypatch):
    import os
    from extratunnel.security import inventory
    monkeypatch.setattr(inventory, "HOME", tmp_path)
    (tmp_path / ".aws").mkdir()
    aws = tmp_path / ".aws" / "credentials"
    aws.write_text("[default]\naws_secret_access_key = x\n")
    os.chmod(aws, 0)                                   # found by being there: never opened, so unreadable is fine
    (tmp_path / ".npmrc").write_text("x" * 5000 + "\n//registry.npmjs.org/:_authToken=abc\n")
    (tmp_path / ".kube").mkdir()
    (tmp_path / ".kube" / "config").write_text("clusters: []\n")
    try:
        found = {f["path"] for f in inventory.secrets()}
    finally:
        os.chmod(aws, 0o600)
    assert found == {"~/.aws/credentials", "~/.npmrc"}
