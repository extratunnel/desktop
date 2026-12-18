# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The tunnel service, the Codebook at rest, and the proof log."""
import json

from extratunnel.crypto import Keys, check_password, hash_password
from extratunnel.receipts import ReceiptLog, verify_chain
from extratunnel.store import Store
from extratunnel.tunnel import Outbound, TunnelService

TEXT = "Remind Sarah Collins that her $24,500 payment is due on 5 December 2026. Account 4455667788, email sarah@acme.io"
PRIVATE = ["Sarah", "Collins", "24,500", "5 December", "4455667788", "sarah@acme.io"]


def make(home):
    store, keys = Store(), Keys()
    log = ReceiptLog(store, keys)
    return store, keys, log, TunnelService(store, keys, log)


def test_seal_hides_every_private_value(home):
    _, _, _, svc = make(home)
    sealed = svc.seal("c1", TEXT, "strict")
    assert not any(p in sealed.text for p in PRIVATE)
    assert sealed.violations == 0
    assert sealed.counts["NAME"] == 2 and sealed.counts["AMT"] == 1


def test_round_trip_and_compute(home):
    _, _, _, svc = make(home)
    svc.seal("c1", TEXT, "strict")
    out, report = svc.unseal("c1", "Hi ⟦NAME_1⟧, the fee is ⟦= AMT_1 * 2 / 100⟧ after ⟦DATE_1⟧.")
    assert out == "Hi Sarah, the fee is $490 after 5 December 2026."
    assert report.restored == 2 and report.computed == 1 and report.clean


def test_codebook_survives_restart_and_is_encrypted_at_rest(home):
    store, keys, log, svc = make(home)
    first = svc.seal("c1", TEXT, "strict").text
    raw = b"".join(bytes(r["body"]) for r in store.all("SELECT body FROM vault"))
    assert b"Sarah" not in raw and b"4455667788" not in raw and b"acme" not in raw
    again = TunnelService(store, keys, log)
    assert again.seal("c1", TEXT, "strict").text == first              # same handles after a restart
    assert again.unseal("c1", "⟦NAME_1⟧ ⟦NAME_2⟧")[0] == "Sarah Collins"
    assert svc.seal("other", "Sarah", "strict").text == "⟦NAME_1⟧"     # another conversation has its own Codebook
    assert again.unseal("other2", "⟦NAME_1⟧")[0] == "⟦NAME_1⟧"         # and cannot read this one


def test_forget_deletes_the_codebook(home):
    store, _, _, svc = make(home)
    svc.seal("c1", TEXT, "strict")
    svc.forget("c1")
    assert store.one("SELECT COUNT(*) AS n FROM vault")["n"] == 0
    assert svc.unseal("c1", "⟦NAME_1⟧")[0] == "⟦NAME_1⟧"


def test_unseal_json_restores_tool_arguments(home):
    _, _, _, svc = make(home)
    svc.seal("c1", TEXT, "strict")
    args, _ = svc.unseal_json("c1", {"to": "⟦EMAIL_1⟧", "lines": ["Dear ⟦NAME_1⟧", {"fee": "⟦= AMT_1 * 2 / 100⟧"}], "n": 3})
    assert args == {"to": "sarah@acme.io", "lines": ["Dear Sarah", {"fee": "$490"}], "n": 3}


def test_receipts_chain_and_tamper_detection(home):
    _, keys, log, svc = make(home)
    for i in range(3):
        ob = Outbound(svc, "c1", {"user": "strict"}, "test", user_id="u1", model="m")
        body = {"messages": [{"role": "user", "content": ob.text(TEXT + " #%d" % i, "user")}]}
        receipt = ob.finish(body)
        assert receipt["body"]["verdict"] == "pass" and receipt["body"]["n"] == i + 1
        assert "Sarah" not in json.dumps(receipt)                      # a receipt never holds text
    records = log.export()
    assert verify_chain(records, keys.public_key_b64, "0" * 64) == (True, [])
    edited = json.loads(json.dumps(records))
    edited[1]["body"]["sealed"] = {}
    assert not verify_chain(edited, keys.public_key_b64)[0]            # edited
    assert not verify_chain([records[0], records[2]], keys.public_key_b64)[0]   # one removed
    assert not verify_chain(records, Keys.__new__(Keys).__class__ and "A" * 44)[0]  # wrong key


def test_repair_keeps_requests_fail_closed(home, monkeypatch):
    _, _, _, svc = make(home)
    import extratunnel.tunnel as t
    real = t.violations
    monkeypatch.setattr(t, "violations", lambda payload, policy=None: real(payload, policy) + (["payment"] if "payment" in payload else []))
    sealed = svc.seal("c9", "her payment is late", "strict")
    assert "payment" not in sealed.text and sealed.violations == 0
    assert svc.unseal("c9", sealed.text)[0] == "her payment is late"


def test_passwords():
    stored = hash_password("correct horse battery")
    assert check_password("correct horse battery", stored) and not check_password("wrong", stored)
    assert "correct" not in stored
