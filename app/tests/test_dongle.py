# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The ExtraTunnel Dongle: receipts signed on it, nothing leaves without it, the kill switch and approvals.
A pretend Dongle stands in for the board; the real one speaks the same calls over USB (firmware/PROTOCOL.md)."""
import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from extratunnel import dongle
from extratunnel.config import PROFILES
from extratunnel.crypto import Keys, verify_signature
from extratunnel.receipts import ReceiptLog
from extratunnel.store import Store
from extratunnel.tunnel import Blocked, Outbound, TunnelService

TEXT = "Refund Dana Whitfield, card 4111 1111 1111 1111, email priya.raman@northwind.com"


class FakeDongle:
    def __init__(self):
        self._k = Ed25519PrivateKey.generate()
        raw = self._k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.pub_b64, self.key_id = base64.b64encode(raw).decode(), "fakekey000000001"
        self.state, self.killed, self.answer, self.asked, self.events = "unlocked", False, True, [], []

    ready = property(lambda self: self.state == "unlocked")
    why_not = dongle.Dongle.why_not

    def sign(self, digest, n=0, verdict="pass", info=None):
        if not self.ready or self.killed:
            raise PermissionError(self.why_not())
        return base64.b64encode(self._k.sign(digest)).decode()

    def ask(self, title, body, agent=""):
        self.asked.append(title)
        return self.answer, "held on the dongle" if self.answer else "button on the dongle"

    def event(self, *a, **kw):
        self.events.append(a)


@pytest.fixture
def fake(home, monkeypatch):
    f = FakeDongle()
    monkeypatch.setattr(dongle, "get", lambda: f)
    return f


def send(app="Claude Code", text=TEXT):
    store, keys = Store(), Keys()
    svc = TunnelService(store, keys, ReceiptLog(store, keys))
    ob = Outbound(svc, "g:t:1", dict(PROFILES["chat"]), "gateway", "u1", app=app)
    return keys, ob.finish(ob.text(text, "user"))


def test_receipts_are_signed_by_the_dongle_key(fake):
    dongle.remember_app("Claude Code")
    keys, r = send()
    assert r["body"]["key_id"] == fake.key_id
    assert verify_signature(fake.pub_b64, bytes.fromhex(r["hash"]), r["sig"])
    assert fake.events, "the request should be shown on the Dongle's live screen"


@pytest.mark.parametrize("state", ["absent", "locked", "setup", "wiped", "disconnected"])
def test_nothing_leaves_when_the_dongle_is_not_ready(fake, state):
    dongle.remember_app("Claude Code")
    fake.state = state
    with pytest.raises(Blocked) as e:
        send()
    assert e.value.why.startswith("Nothing was sent.")


def test_the_kill_switch_stops_everything(fake):
    dongle.remember_app("Claude Code")
    fake.killed = True
    with pytest.raises(Blocked) as e:
        send()
    assert "kill switch" in e.value.why


def test_a_new_app_needs_a_yes_once(fake):
    send(app="Windsurf")
    send(app="Windsurf")
    assert fake.asked == ["Let Windsurf use the tunnel?"]


def test_a_refused_request_is_blocked_with_a_signed_receipt(fake):
    fake.answer = False
    with pytest.raises(Blocked) as e:
        send(app="Windsurf")
    assert "Refused on the ExtraTunnel key" in e.value.why
    assert e.value.receipt["body"]["verdict"] == "blocked"
    assert verify_signature(fake.pub_b64, bytes.fromhex(e.value.receipt["hash"]), e.value.receipt["sig"])


def test_many_private_values_need_a_yes(fake, monkeypatch):
    dongle.remember_app("Claude Code")
    monkeypatch.setattr(dongle, "ASK_OVER", 2)
    send()
    assert fake.asked and fake.asked[0].startswith("Send ")


def test_the_screen_never_gets_a_whole_real_value():
    assert dongle.mask("Dana Whitfield") == "Da** Wh*******"
    assert "4111 1111" not in dongle.mask("4111 1111 1111 1111")
