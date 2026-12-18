# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The app's own API: accounts, chat, files, receipts, settings."""
import json

import pytest

from extratunnel import providers


def events(resp):
    out = []
    for line in resp.text.split("\n\n"):
        if line.startswith("data: "):
            out.append(json.loads(line[6:]))
    return out


@pytest.fixture()
def fake_model(monkeypatch):
    seen = []

    async def fake(cfg, system, messages, model):
        seen.append({"system": system, "messages": [dict(m) for m in messages]})
        last = messages[-1]["content"]
        if "def analyze" in system and "Table" in last:
            yield ("```python\ndef analyze(tables, H):\n    rows = next(iter(tables.values()))\n"
                   "    best = max(rows, key=lambda r: r['amount'] or 0)\n"
                   "    return 'Largest: ' + best['customer_name'] + ' ' + money(best['amount'])\n```")
            return
        for piece in ["Hi ", "⟦NAME", "_1⟧ ⟦NAME_2⟧, fee ", "⟦= AMT_1 * 2", " / 100⟧."]:
            yield piece
    monkeypatch.setitem(providers._KINDS, "claude-cli", fake)
    return seen


def test_first_signup_is_admin_and_later_ones_need_an_invite(client):
    assert client.get("/api/me").json()["user"]["role"] == "admin"
    from fastapi.testclient import TestClient
    other = TestClient(client.app)
    assert other.post("/api/auth/signup", json={"email": "b@example.com", "password": "another long pass"}).status_code == 403
    code = client.post("/api/admin/invites", json={"email": "b@example.com"}).json()["code"]
    r = other.post("/api/auth/signup", json={"email": "b@example.com", "password": "another long pass", "invite": code})
    assert r.status_code == 200 and r.json()["user"]["role"] == "member"
    assert other.get("/api/admin/users").status_code == 403
    assert other.post("/api/auth/signup", json={"email": "c@example.com", "password": "another long pass", "invite": code}).status_code == 403


def test_login_logout_and_csrf_header(client):
    from fastapi.testclient import TestClient
    fresh = TestClient(client.app)
    assert fresh.post("/api/auth/login", json={"email": "owner@example.com", "password": "nope"}).status_code == 401
    assert fresh.post("/api/auth/login", json={"email": "owner@example.com", "password": "correct horse battery"}).status_code == 200
    assert fresh.post("/api/conversations", json={}).status_code == 403          # cookie but no X-ET header
    assert fresh.post("/api/conversations", json={}, headers={"X-ET": "1"}).status_code == 200
    fresh.post("/api/auth/logout", headers={"X-ET": "1"})
    assert fresh.get("/api/me").status_code == 401


def test_chat_sends_only_sealed_text_and_returns_real_values(client, fake_model):
    cid = client.post("/api/conversations", json={}).json()["conversation"]["id"]
    r = client.post("/api/conversations/%s/messages" % cid,
                    json={"text": "Remind Sarah Collins her $24,500 payment was due 5 November 2026."})
    ev = events(r)
    kinds = [e["type"] for e in ev]
    assert kinds[0] == "sealed" and kinds[1] == "receipt" and kinds[-1] == "done"
    sent = json.dumps(fake_model[0], ensure_ascii=False)
    for private in ("Sarah", "Collins", "24,500", "5 November"):
        assert private not in sent
    reply = "".join(e["text"] for e in ev if e["type"] == "delta")
    assert reply == "Hi Sarah Collins, fee $490."
    assert not any("⟦" in e["text"] and "⟧" not in e["text"] for e in ev if e["type"] == "delta")   # never half a handle
    conv = client.get("/api/conversations/%s" % cid).json()
    assert conv["messages"][0]["content"].startswith("Remind Sarah") and "⟦NAME_1⟧" in conv["messages"][0]["outbound"]
    assert conv["messages"][1]["content"] == reply
    # second turn: history is re-sealed with the same handles
    client.post("/api/conversations/%s/messages" % cid, json={"text": "Make it shorter."})
    history = fake_model[1]["messages"]
    assert len(history) == 3 and "⟦NAME_1⟧ ⟦NAME_2⟧" in history[0]["content"] and "Sarah" not in json.dumps(history)
    book = client.get("/api/conversations/%s/codebook" % cid).json()["entries"]
    assert {"handle": "NAME_1", "type": "NAME", "text": "Sarah"} in book
    assert client.post("/api/receipts/verify").json()["ok"] is True


def test_messages_are_encrypted_in_the_database(client, fake_model, home):
    cid = client.post("/api/conversations", json={}).json()["conversation"]["id"]
    client.post("/api/conversations/%s/messages" % cid, json={"text": "Call Margaret Oyelaran on +1 415 555 0142."})
    client.app.state.ctx.store.run("PRAGMA wal_checkpoint(FULL)")
    blob = b"".join(p.read_bytes() for p in home.glob("extratunnel.db*"))
    for private in (b"Margaret", b"Oyelaran", b"415 555 0142"):
        assert private not in blob


def test_table_never_leaves_and_analysis_runs_locally(client, fake_model, tmp_path):
    csv = "customer_name,amount,city\nMargaret Oyelaran,18250.75,Lagos\nTobias Lindqvist,920.10,Malmo\n"
    f = client.post("/api/files", files={"file": ("customers.csv", csv.encode(), "text/csv")}).json()["file"]
    assert f["kind"] == "table" and "customer_name" in f["shape"] and "Oyelaran" not in f["shape"] and "18250" not in f["shape"]
    cid = client.post("/api/conversations", json={}).json()["conversation"]["id"]
    ev = events(client.post("/api/conversations/%s/messages" % cid, json={"text": "Who has the largest amount?", "file_ids": [f["id"]]}))
    sent = json.dumps(fake_model[0], ensure_ascii=False)
    for private in ("Oyelaran", "Margaret", "18250", "Lindqvist", "Lagos"):
        assert private not in sent
    assert "".join(e["text"] for e in ev if e["type"] == "delta") == "Largest: Margaret Oyelaran $18,250.75"
    assert ev[-1]["report"]["ran_locally"] is True


def test_document_is_sealed(client, fake_model):
    doc = "Loan agreement between Tobias Lindqvist and Fernhill Logistics Ltd for $920,000 dated 3 March 2026."
    f = client.post("/api/files", files={"file": ("loan.txt", doc.encode(), "text/plain")}).json()["file"]
    cid = client.post("/api/conversations", json={}).json()["conversation"]["id"]
    client.post("/api/conversations/%s/messages" % cid, json={"text": "Summarise this.", "file_ids": [f["id"]]})
    sent = json.dumps(fake_model[0], ensure_ascii=False)
    assert "Attached document" in sent
    for private in ("Tobias", "Lindqvist", "Fernhill", "920,000", "3 March"):
        assert private not in sent


def test_extension_seal_and_unseal(client, token):
    auth = {"Authorization": "Bearer " + token("chat")}
    r = client.post("/api/x/seal", json={"text": "Email john.doe@acme.com about SSN 123-45-6789", "conversation": "abc"}, headers=auth)
    body = r.json()
    assert r.status_code == 200 and "john.doe" not in body["text"] and "123-45-6789" not in body["text"]
    back = client.post("/api/x/unseal", json={"text": "I will write to ⟦EMAIL_1⟧.", "conversation": "abc"}, headers=auth).json()
    assert back["text"] == "I will write to john.doe@acme.com."
    other = client.post("/api/x/unseal", json={"text": "⟦EMAIL_1⟧", "conversation": "zzz"}, headers=auth).json()
    assert other["text"] == "⟦EMAIL_1⟧"
    from fastapi.testclient import TestClient
    assert TestClient(client.app).post("/api/x/seal", json={"text": "x"}, headers={"Authorization": "Bearer et_wrong"}).status_code == 401


def test_tokens_are_shown_once_and_can_be_revoked(client):
    made = client.post("/api/tokens", json={"name": "laptop", "profile": "agent"}).json()
    listed = client.get("/api/tokens").json()["tokens"]
    assert made["token"].startswith("et_") and all("token" not in t and "token_hash" not in t for t in listed)
    assert client.get("/v1/models", headers={"x-api-key": made["token"]}).status_code == 200
    client.delete("/api/tokens/%s" % made["id"])
    assert client.get("/v1/models", headers={"x-api-key": made["token"]}).status_code == 401


def test_provider_keys_are_write_only(client):
    r = client.put("/api/settings/providers", json={"providers": [
        {"id": "claude-cli", "kind": "claude-cli", "label": "Claude", "models": ["haiku"]},
        {"id": "openai", "kind": "openai", "label": "OpenAI", "models": ["gpt-x"], "api_key": "sk-test-secret-123456"}]})
    assert r.status_code == 200 and "sk-test" not in r.text and r.json()["providers"][1]["has_key"] is True
    assert "sk-test" not in client.get("/api/settings").text
    stored = json.dumps(client.app.state.ctx.store.get_setting("providers"))
    assert "sk-test-secret" not in stored
    assert [m["id"] for m in client.get("/api/models").json()["models"]] == ["claude-cli/haiku", "openai/gpt-x"]


def test_public_words_pass_once_declared(client):
    before = client.post("/api/preview", json={"text": "Open the Zentrix portal."}).json()["outbound"]
    assert "Zentrix" not in before
    client.put("/api/settings/public_words", json={"words": ["Zentrix"]})
    after = client.post("/api/preview", json={"text": "Open the Zentrix portal."}).json()["outbound"]
    assert "Zentrix" in after


def test_unknown_host_is_refused(app):
    from fastapi.testclient import TestClient
    assert TestClient(app, base_url="http://evil.example").get("/api/state").status_code == 421
