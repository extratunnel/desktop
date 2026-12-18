# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""What is swapped is the owner's choice. The default is the short list that does real harm; each level adds kinds."""
import pytest

from extratunnel import protection
from extratunnel.crypto import Keys
from extratunnel.receipts import ReceiptLog
from extratunnel.store import Store
from extratunnel.tunnel import Outbound, TunnelService
from extratunnel.config import PROFILES

TEXT = ("Hi, I'm Priya Raman from Northwind (priya.raman@northwind.com, 415-555-0199). Invoice INV-20418 for $18,250.75 is due "
        "14 March 2026. My password is Tiger#2291, API key sk-live-9fK2mQ7xLpR4vT8wZb3nYc6d, card 4111 1111 1111 1111, "
        "SSN 078-05-1120. Docs: https://intranet.northwind.com/q3 and https://files.example.com/get?token=abc123def456ghi789 .")
HARMFUL = ("Tiger#2291", "sk-live-9fK2mQ7xLpR4vT8wZb3nYc6d", "4111 1111 1111 1111", "078-05-1120", "abc123def456ghi789")
PERSONAL = ("Priya Raman", "priya.raman@northwind.com", "415-555-0199")
BUSINESS = ("$18,250.75", "14 March 2026", "intranet.northwind.com")


def service(level):
    store, keys = Store(), Keys()
    svc = TunnelService(store, keys, ReceiptLog(store, keys))
    svc.set_protection(level, protection.types_for(level))
    return svc


def test_the_default_is_the_short_harmful_list_and_everything_else_goes_as_written(home, monkeypatch):
    monkeypatch.delenv("EXTRATUNNEL_PROTECTION", raising=False)
    assert protection.read(Store()) == {"level": "essentials", "types": ["SECRET", "CARD", "ID"]}
    svc = service("essentials")
    out = svc.seal("s", TEXT, "strict").text                           # even the strictest profile follows the owner's choice
    assert not any(v in out for v in HARMFUL)
    assert all(v in out for v in PERSONAL + BUSINESS) and "INV-20418" in out     # an invoice number is a code, not an identity number
    assert "https://intranet.northwind.com/q3" in out                  # an ordinary link is left alone
    assert "files.example.com/get?token=" in out and "abc123def456ghi789" not in out   # a link with a key in it loses the key
    assert svc.unseal("s", out)[0] == TEXT


@pytest.mark.parametrize("level,hidden,shown", [
    ("personal", HARMFUL + PERSONAL, BUSINESS),
    ("business", HARMFUL + PERSONAL + BUSINESS, ()),
    ("everything", HARMFUL + PERSONAL + BUSINESS + ("INV-20418",), ()),
])
def test_each_level_adds_kinds(home, level, hidden, shown):
    svc = service(level)
    out = svc.seal("s", TEXT, "strict").text
    assert not any(v in out for v in hidden), [v for v in hidden if v in out]
    assert all(v in out for v in shown)
    assert svc.unseal("s", out)[0] == TEXT


def test_a_change_takes_effect_on_the_next_request_and_the_receipt_says_which_level_applied(home):
    svc = service("essentials")
    assert "priya.raman@northwind.com" in svc.seal("s", TEXT, "smart").text
    svc.set_protection("personal", protection.types_for("personal"))
    assert "priya.raman@northwind.com" not in svc.seal("s", TEXT, "smart").text     # nothing remembered from the old choice
    ob = Outbound(svc, "s2", dict(PROFILES["chat"]), "gateway", "u1")
    receipt = ob.finish(ob.text(TEXT, "user"))
    assert receipt["body"]["protection"] == "personal" and receipt["body"]["verdict"] == "pass"
    assert set(receipt["body"]["sealed"]) <= set(protection.types_for("personal"))  # the counts are of what was really swapped
    assert {i["type"] for i in svc.kept_for(receipt["body"]["id"])["items"]} <= set(protection.types_for("personal"))


def test_choosing_kinds_one_by_one(home):
    store = Store()
    assert protection.write(store, types=["SECRET", "CARD", "ID", "EMAIL"]) == {"level": "custom", "types": ["SECRET", "CARD", "ID", "EMAIL"]}
    assert protection.write(store, types={"SECRET": True, "CARD": True, "ID": True}) == {"level": "essentials", "types": ["SECRET", "CARD", "ID"]}
    seen = protection.describe(store)
    assert [lv["id"] for lv in seen["levels"]] == ["essentials", "personal", "business", "everything"] and len(seen["kinds"]) == 14
    assert [k["type"] for k in seen["kinds"] if k["on"]] == ["SECRET", "CARD", "ID"] and seen["name"] == "Essentials"
    with pytest.raises(ValueError):
        protection.write(store, types=["PASSWORDS"])
    with pytest.raises(ValueError):
        protection.write(store, level="paranoid")


def test_the_setting_over_the_api(client, token):
    got = client.get("/api/settings").json()["protection"]
    assert got["level"] == "everything"                                 # the tests' default (conftest.py); the product's is essentials
    r = client.put("/api/settings/protection", json={"level": "essentials"})
    assert r.status_code == 200 and r.json()["protection"]["types"] == ["SECRET", "CARD", "ID"]
    tok = token("chat")
    sealed = client.post("/api/x/seal", json={"text": TEXT}, headers={"Authorization": "Bearer " + tok}).json()["text"]
    assert "Priya Raman" in sealed and "Tiger#2291" not in sealed
    r = client.put("/api/settings/protection", json={"types": {"EMAIL": True}})
    assert r.json()["protection"]["level"] == "custom" and "EMAIL" in r.json()["protection"]["types"]
    sealed = client.post("/api/x/seal", json={"text": TEXT}, headers={"Authorization": "Bearer " + tok}).json()["text"]
    assert "priya.raman@northwind.com" not in sealed and "Priya Raman" in sealed
    assert client.put("/api/settings/protection", json={"level": "nope"}).status_code == 400
    assert client.get("/api/switch").json()["protection"]["level"] == "custom"


def test_tool_names_folder_slugs_and_record_ids_are_not_mistaken_for_secrets(home):
    """Seen with a real coding agent on 25 Nov 2026: its own list of tool names was swapped as 54 "secrets", which
    breaks the tool. A name built from words is an identifier; a random string is still a secret."""
    svc = service("essentials")
    text = ("Tools: mcp__claude_ai_Microsoft_365__chat_message_search, mcp__claude_ai_Microsoft_365__outlook_send_mail. "
            "Session 9cd37075-0615-466e-a265-f8df697b874c in -private-tmp-claude-501--Users-priya-Developer-9cd37075-0615-466e-a265-f8df697b874c-scratchpad. "
            "Deploy key sk-live-9fK2mQ7xLpR4vT8wZb3nYc6d and token ghp_16C7e42F292c6912E7710c838347Ae178B4a.")
    out = svc.seal("s", text, "smart")
    assert "mcp__claude_ai_Microsoft_365__chat_message_search" in out.text and "9cd37075-0615-466e-a265-f8df697b874c" in out.text
    assert "-private-tmp-claude-501--Users-priya-Developer" in out.text
    assert "sk-live-9fK2mQ7xLpR4vT8wZb3nYc6d" not in out.text and "ghp_16C7e42F292c6912E7710c838347Ae178B4a" not in out.text
    assert out.counts == {"SECRET": 2}
