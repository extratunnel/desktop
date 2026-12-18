# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel contributors
"""The DNS shield without the network: blocklist matching, the DNS wire format, signed receipts for blocks,
and the exact commands it would run to point the Mac at itself (nothing is run here)."""
import asyncio
import json
import struct
import time

from extratunnel.security import dnsshield as D


def query(name, qtype=1, qid=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack("!HH", qtype, 1)
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q


def test_blocklist_matches_parents_and_respects_allow():
    bl = D.Blocklist()
    bl.domains = {"evil.example": "phishing"}
    assert bl.merge([{"domain": "Tracker.Example.", "category": "tracker"}, "plain.example", "nodot"], "cloud") == 2
    assert bl.match("evil.example") == "phishing"
    assert bl.match("login.evil.example.") == "phishing"            # a subdomain of a listed name
    assert bl.match("notevil.example") is None                       # not a suffix match on the label
    assert bl.match("cdn.tracker.example") == "tracker"
    assert bl.match("plain.example") == "threat"
    bl.allow.add("evil.example")
    assert bl.match("evil.example") is None
    assert bl.counts() == {"phishing": 1, "tracker": 1, "threat": 1}


def test_bundled_list_loads():
    assert len(D.load_bundled()) > 20


def test_wire_format_round_trip():
    data = query("login.evil.example", 1)
    qid, name, qtype, end = D.parse_question(data)
    assert (qid, name, qtype, end) == (0x1234, "login.evil.example", 1, len(data))
    ans = D.blocked_answer(data, end, 1)
    assert ans[:2] == data[:2]
    flags, qd, an = struct.unpack("!HHH", ans[2:8])
    assert flags & 0x8000 and qd == 1 and an == 1
    assert ans.endswith(b"\x00\x00\x00\x00")                           # 0.0.0.0
    aaaa = D.blocked_answer(query("x.example", 28), len(query("x.example", 28)), 28)
    assert aaaa.endswith(b"\x00" * 16)
    https = D.blocked_answer(query("x.example", 65), len(query("x.example", 65)), 65)
    assert struct.unpack("!H", https[6:8])[0] == 0                    # no answer records
    assert D.parse_question(b"\x00" * 5) is None
    assert D.parse_question(struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\x00\x00\x01\x00\x01") is None   # a response


class Receipts:
    def __init__(self):
        self.rows = []

    def append(self, **body):
        body["id"] = "r_%d" % len(self.rows)
        self.rows.append(body)
        return {"body": body}


def test_blocked_query_is_answered_locally_and_receipted():
    rc = Receipts()
    shield = D.Shield(receipts=rc, blocklist=D.Blocklist())
    shield.blocklist.domains = {"evil.example": "phishing"}

    async def go():
        a = await shield.answer(query("evil.example"))
        b = await shield.answer(query("www.evil.example"))
        c = await shield.answer(query("evil.example"))            # within a minute: counted, no new receipt
        return a, b, c
    a, b, c = asyncio.run(go())
    assert a and b and c and shield.blocked == 3 and shield.queries == 3
    deadline = time.time() + 3
    while len(rc.rows) < 2 and time.time() < deadline:
        time.sleep(0.02)
    assert [(r["surface"], r["verdict"], r["host"], r["category"]) for r in rc.rows] == [
        ("dns_shield", "blocked", "evil.example", "phishing"), ("dns_shield", "blocked", "www.evil.example", "phishing")]
    assert shield.recent["evil.example"][1] == 1


def test_plans_point_dns_at_the_shield_and_restore_it():
    fb = D.fallback_plan({"Wi-Fi": ["Empty"], "USB LAN": ["10.0.0.53"]}, ["192.168.1.1"])
    assert fb == {"Wi-Fi": ["192.168.1.1"], "USB LAN": ["10.0.0.53"]}       # the network's own DNS, never 1.1.1.1
    on = D.plan_on(fb)
    assert any("rdr pass on lo0" in c and "port %d" % D.PORT in c for c in on if isinstance(c, str))
    assert ["/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "127.0.0.1", "192.168.1.1"] in on
    assert ["/usr/sbin/networksetup", "-setdnsservers", "USB LAN", "127.0.0.1", "10.0.0.53"] in on
    assert not any(D.LAST_RESORT in c for c in on if isinstance(c, list))
    off = D.plan_off({"Wi-Fi": [], "USB 10/100/1000 LAN": ["192.168.1.1"]})
    assert ["/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "Empty"] in off
    assert ["/usr/sbin/networksetup", "-setdnsservers", "USB 10/100/1000 LAN", "192.168.1.1"] in off
    assert any("-F all" in c for c in off if isinstance(c, str))


def test_compliance_marks_follow_the_checks():
    from extratunnel.security import checks as C, compliance
    good = [C.make(cid, "pass", "ok") for cid in C.CATALOGUE]
    laws = compliance.evaluate(good)["laws"]
    assert len(laws) == 16 and all(l["mark"] == "tick" and l["readiness"] >= 85 for l in laws)
    bad = [C.make(cid, "fail", "no") for cid in C.CATALOGUE]
    out = compliance.evaluate(bad)
    assert all(l["mark"] == "cross" for l in out["laws"])
    assert "not legal compliance" in out["about"].lower()


def test_upstreams_and_stale_fallback(tmp_path):
    import json
    assert D.upstream_servers(dhcp=[]) == [D.LAST_RESORT]                   # only when nothing else can be read
    (tmp_path / D.STATE_FILE).write_text(json.dumps({"on": True, "services": {"Wi-Fi": ["9.9.9.9", "127.0.0.1"]}}))
    assert D.upstream_servers(tmp_path, dhcp=["192.168.1.1"]) == ["192.168.1.1", "9.9.9.9"]
    st = {"on": True, "fallback": {"Wi-Fi": ["192.168.1.1"]}, "dhcp": ["192.168.1.1"]}
    assert not D.fallback_stale(st, ["192.168.1.1"])
    assert D.fallback_stale(st, ["10.1.0.2"])                               # moved to another network
    assert not D.fallback_stale(dict(st, fallback={"Wi-Fi": ["9.9.9.9"]}), ["10.1.0.2"])   # set by hand: still valid


def test_turn_on_refuses_without_network_dns(tmp_path, monkeypatch):
    monkeypatch.setattr(D.sys, "platform", "darwin")
    monkeypatch.setattr(D, "_services", lambda: ["Wi-Fi"])
    monkeypatch.setattr(D, "_current_dns", lambda s: ["Empty"])
    monkeypatch.setattr(D, "dhcp_servers", lambda: [])
    ran = []
    monkeypatch.setattr(D, "run_admin", lambda cmds, prompt: ran.append(cmds) or (True, ""))
    ok, msg = D.turn_on(tmp_path)
    assert not ok and "not turned on" in msg and not ran
    monkeypatch.setattr(D, "dhcp_servers", lambda: ["192.168.1.1"])
    ok, msg = D.turn_on(tmp_path)
    assert ok and ["/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "127.0.0.1", "192.168.1.1"] in ran[0]
    state = json.loads((tmp_path / D.STATE_FILE).read_text())
    assert state["services"] == {"Wi-Fi": ["Empty"]} and state["fallback"] == {"Wi-Fi": ["192.168.1.1"]}


def test_dns_history_keeps_a_week_and_clears(tmp_path):
    from extratunnel.security import history
    h = history.History(tmp_path / "s.db")
    now = int(time.time())
    h.dns([(now - 8 * 86400, "old.example", "A", 0, None, 1.0), (now, "new.example", "A", 0, None, 1.0)])
    h.prune()
    assert [r["domain"] for r in h.all("SELECT domain FROM dns")] == ["new.example"]
    assert h.clear_dns() == 1 and h.all("SELECT * FROM dns") == []
