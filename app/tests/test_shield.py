# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Column-by-column sealing of tables, and realistic stand-in values for agents."""
import pytest

from extratunnel.crypto import Keys
from extratunnel.receipts import ReceiptLog
from extratunnel.store import Store
from extratunnel.tunnel import TunnelService

CSV = """customer_id,full_name,email,phone,ssn,card_number,balance_usd,notes
C-1001,Margaret Oyelaran,m.oyelaran@fernhill-logistics.com,+1 415 555 0142,512-44-9087,4532 0151 1283 0366,18250.75,VIP; prefers email
C-1002,Tobias Lindqvist,tobias@lindqvist-marine.se,+46 70 123 45 67,078-05-1120,5425 2334 3010 9903,920.10,late twice in 2026
C-1003,Aiko Tanemura,aiko.tanemura@kestrelbank.co.jp,+81 90 1234 5678,219-09-9999,3714 496353 98431,40310.00,password hint: Sakura2019!
"""
PRIVATE = ["Oyelaran", "Margaret", "fernhill", "415 555 0142", "512-44-9087", "4532 0151 1283 0366", "18250.75", "Tobias",
           "Lindqvist", "078-05-1120", "Aiko", "Tanemura", "kestrelbank", "219-09-9999", "3714 496353 98431", "40310",
           "Sakura2019", "C-1001"]


@pytest.fixture()
def svc(home):
    store, keys = Store(), Keys()
    service = TunnelService(store, keys, ReceiptLog(store, keys))
    if not service.smart_native:
        pytest.skip("the engine has no detector-based mode")
    return service


@pytest.mark.parametrize("numbering", ["", "%6d\t", "%6d→"])
def test_a_table_is_sealed_column_by_column(svc, numbering):
    text = CSV if not numbering else "\n".join((numbering % (i + 1)) + line for i, line in enumerate(CSV.split("\n")))
    sealed = svc.seal("t", text, "smart", standins=True)
    for value in PRIVATE:
        assert value.lower() not in sealed.text.lower(), value
    assert sealed.violations == 0
    assert "customer_id,full_name,email" in sealed.text                    # the header stays readable
    assert "VIP; prefers email" in sealed.text and "@example.com" in sealed.text
    assert sealed.text.count("⟦AMT_") == 3                                 # balances stay computable
    assert svc.unseal("t", sealed.text)[0] == text                         # and it all comes back exactly


def test_stand_ins_are_stable_and_come_back_in_replies_and_tool_arguments(svc):
    first = svc.seal("t", CSV, "smart", standins=True).text
    assert svc.seal("t", CSV, "smart", standins=True).text == first
    fake_name = first.split("\n")[1].split(",")[1]
    fake_first, fake_last = fake_name.split(" ")
    notes = svc.seal("t", "Call Margaret Oyelaran about invoice 88231.", "smart", standins=True).text
    assert fake_name in notes and "88231" not in notes                     # the same person, the same stand-in
    reply = "I will write to %s (Mr %s) and to %s." % (fake_name, fake_last.upper(), fake_first)
    assert svc.unseal("t", reply)[0] == "I will write to Margaret Oyelaran (Mr Oyelaran) and to Margaret."
    args, _ = svc.unseal_json("t", {"pattern": fake_last, "paths": [first.split("\n")[1].split(",")[0] + ".txt"]})
    assert args == {"pattern": "Oyelaran", "paths": ["C-1001.txt"]}


def test_stand_ins_survive_a_restart_and_are_encrypted_at_rest(svc, home):
    first = svc.seal("t", CSV, "smart", standins=True).text
    store, keys = Store(), Keys()
    again = TunnelService(store, keys, ReceiptLog(store, keys))
    assert again.seal("t", CSV, "smart", standins=True).text == first
    raw = b"".join(bytes(r["body"]) for r in store.all("SELECT body FROM vault"))
    fake_last = first.split("\n")[1].split(",")[1].split(" ")[1]
    assert fake_last.encode() not in raw and b"Oyelaran" not in raw


def test_a_streamed_reply_never_shows_half_a_stand_in(svc):
    sealed = svc.seal("t", CSV, "smart", standins=True).text
    fake_name = sealed.split("\n")[2].split(",")[1]
    fake_phone = sealed.split("\n")[2].split(",")[3]
    reply = "The contact is %s, phone %s, and the fee is ⟦= AMT_2 * 2 / 100⟧." % (fake_name, fake_phone)
    for size in (1, 3, 7, 50):
        stream = svc.stream_unsealer("t")
        out = "".join(stream.feed(reply[i:i + size]) for i in range(0, len(reply), size)) + stream.close()
        assert out == "The contact is Tobias Lindqvist, phone +46 70 123 45 67, and the fee is $18.40."


def test_secrets_in_code_get_same_shape_stand_ins(svc):
    code = 'STRIPE_KEY = "sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc"\ndef late_fee(balance, rate=0.02):\n    return round(balance * rate, 2)\n'
    sealed = svc.seal("t", code, "smart", standins=True).text
    assert "51NxQ2LKd8sYt3VbWm4Rz7Hc" not in sealed and 'STRIPE_KEY = "sk_live_' in sealed
    assert "def late_fee(balance, rate=0.02):" in sealed                   # the code itself is untouched
    assert svc.unseal("t", sealed)[0] == code


def test_chat_profile_keeps_placeholders(svc):
    sealed = svc.seal("c", "Remind Sarah Collins about invoice 7781.", "strict").text
    assert "⟦NAME_1⟧ ⟦NAME_2⟧" in sealed and "example.com" not in sealed
