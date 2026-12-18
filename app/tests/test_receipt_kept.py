# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""A receipt can show, on this device only, the real values its request kept. The signed receipt stays free of text."""
import json

from extratunnel.config import PROFILES
from extratunnel.crypto import Keys
from extratunnel.receipts import ReceiptLog, verify_chain
from extratunnel.store import Store
from extratunnel.tunnel import Outbound, TunnelService

TEXT = "My password is Tiger#2291, card 4111 1111 1111 1111, write to priya.raman@northwind.com."
PRIVATE = ("Tiger#2291", "4111 1111 1111 1111", "priya.raman@northwind.com")


def make(home):
    store, keys = Store(), Keys()
    return store, keys, TunnelService(store, keys, ReceiptLog(store, keys))


def test_the_values_are_listed_beside_what_the_ai_saw_and_the_receipt_itself_holds_no_text(home):
    store, keys, svc = make(home)
    ob = Outbound(svc, "g:tok1:abc", dict(PROFILES["chat"]), "gateway", "u1", app="curl")
    sealed = ob.text(TEXT, "user")
    receipt = ob.finish(sealed)
    assert not any(p in sealed for p in PRIVATE)

    got = svc.kept_for(receipt["body"]["id"])
    assert got["recorded"] is True and got["missing"] == 0
    assert {i["real"] for i in got["items"]} >= set(PRIVATE)
    for item in got["items"]:
        assert item["sent"] in sealed and item["real"] not in sealed and item["type"] and item["handle"]

    stored = json.dumps(receipt) + json.dumps([dict(r) for r in store.all("SELECT * FROM receipts")]) \
        + json.dumps([dict(r) for r in store.all("SELECT * FROM receipt_items")])
    assert not any(p in stored for p in PRIVATE)                       # neither the receipt nor the list beside it holds a value
    assert verify_chain(svc.receipts.export(), keys.public_key_b64, "0" * 64)[0]


def test_older_receipts_and_cleared_codebooks_say_so(home):
    store, keys, svc = make(home)
    assert svc.kept_for("r_does_not_exist") == {"recorded": False, "items": [], "missing": 0}
    ob = Outbound(svc, "g:tok1:xyz", dict(PROFILES["chat"]), "gateway", "u1")
    receipt = ob.finish(ob.text(TEXT, "user"))
    svc.forget("g:tok1:xyz")
    got = svc.kept_for(receipt["body"]["id"])
    assert got["recorded"] is True and got["items"] == [] and got["missing"] >= 3


def test_only_the_owner_or_an_admin_can_ask(client, token):
    tok = token("chat")
    r = client.post("/api/x/seal", json={"text": TEXT}, headers={"Authorization": "Bearer " + tok})
    assert r.status_code == 200, r.text
    rid = client.get("/api/receipts").json()["receipts"][0]["body"]["id"]
    got = client.get("/api/receipts/%s/kept" % rid)
    assert got.status_code == 200 and {i["real"] for i in got.json()["items"]} >= set(PRIVATE)
    assert client.get("/api/receipts/r_nope/kept").status_code == 404
    from fastapi.testclient import TestClient
    assert TestClient(client.app).get("/api/receipts/%s/kept" % rid).status_code == 401
