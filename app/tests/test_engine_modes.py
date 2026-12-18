# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Structure-aware chunking in strict mode, the smart mode, and the checker in every mode.
Includes the cases a live coding-agent run through the gateway got wrong on 24 Nov 2026."""
import threading
import time

import pytest

from extratunnel.engine.certify import violations
from extratunnel.engine.sealer import HANDLE_RE, Policy, Sealer, Vault
from extratunnel.engine.unsealer import unseal

CSV = ("customer_id,full_name,email,phone,ssn,card_number,balance_usd,notes\n"
       "1001,Margaret Oyelaran,margaret.oyelaran@example.com,+1 415 555 0132,123-45-6789,3714 496353 98431,18250.75,prefers email\n"
       "1002,Tobias Lindqvist,tobias.lindqvist@example.com,+46 70 123 45 67,219-09-9999,4539 1488 0343 6467,40310.00,vip\n"
       "1003,Aiko Tanemura,aiko.tanemura@example.com,+81 90-1234-5678,078-05-1120,5555 5555 5555 4444,920.10,none\n")
CSV_PRIVATE = ["Margaret", "Oyelaran", "Tobias", "Lindqvist", "Aiko", "Tanemura", "example.com", "415 555", "123-45-6789",
               "3714", "98431", "496353", "18250.75", "40310.00", "920.10", "5555 5555"]
CONFIG = ('import os\n\nSTRIPE_KEY = "sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc"\n'
          'DB_URL = "postgres://billing_admin:Zx9!kQ2mVp@db.internal.fernhill-logistics.com:5432/billing"\n'
          "# password hint: Sakura2019!\n\n\ndef late_fee(balance, rate=0.02):\n    return balance * rate\n")
CONFIG_PRIVATE = ["sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc", "51NxQ2", "billing_admin", "Zx9!kQ2mVp", "fernhill", "Sakura2019"]


def seal(text, mode, **kw):
    s = Sealer(Policy(mode=mode, detector="off", **kw))
    return s.seal(text), s


# ------------------------------------------------------------------ strict
def test_strict_keeps_csv_header_readable_and_hides_every_value():
    r, s = seal(CSV, "strict")
    assert r.text.splitlines()[0] == "customer_id,full_name,email,phone,ssn,card_number,balance_usd,notes"
    for p in CSV_PRIVATE:
        assert p not in r.text, p
    assert violations(r.text, Policy(mode="strict")) == []
    assert unseal(r.text, s.vault)[0] == CSV


def test_strict_keeps_code_shape():
    r, s = seal(CONFIG, "strict")
    assert "def late_fee(balance, rate=0.02):" in r.text and "return balance * rate" in r.text and "import os" in r.text
    for p in CONFIG_PRIVATE:
        assert p not in r.text, p
    assert violations(r.text, Policy(mode="strict")) == []
    assert unseal(r.text, s.vault)[0] == CONFIG


@pytest.mark.parametrize("text", ["open config.py and data.csv", "see report_2024.json", "x = max(values, key=len)",
                                  "for item in items: total += item.price * 0.05", "rate=0.02, ratio 1.5, v1.2.3",
                                  "getUserById(user_id) returns a user_record", "call me at 5pm or 10am"])
def test_strict_lets_public_identifiers_and_small_decimals_through(text):
    r, _ = seal(text, "strict")
    assert r.text == text


def test_strict_still_fails_closed_inside_identifiers():
    r, _ = seal("call getUserById in the qwzrtx module, then rajesh_statement.pdf and report_11.25.txt", "strict")
    assert "getUserById" in r.text and "qwzrtx" not in r.text and "rajesh" not in r.text and "11.25" not in r.text
    assert "_statement.pdf" in r.text
    for text, hidden in (("Tr!ckyP@ss#2026", "Tr!cky"), ("SunsetRiver!Mountain", "Sunset"), ("Ocean99", "Ocean"),
                         ("GreenTech has not paid", "GreenTech"), ("ref SMITH/JAMES today", "SMITH"),
                         ("user ruth.hill logged in", "hill")):
        out = seal(text, "strict")[0].text
        assert hidden not in out, out
        assert violations(out, Policy(mode="strict")) == []


def test_common_id_acronyms_are_public():
    r, _ = seal("Tell me about SSN 123-45-6789 and the IBAN, PAN and DOB fields.", "strict")
    for word in ("SSN", "IBAN", "PAN", "DOB"):
        assert word in r.text
    assert "123-45-6789" not in r.text


def test_user_name_in_paths_is_the_only_part_sealed():
    for mode in ("strict", "smart"):
        text = "open /Users/moyelaran/billing/config.py, /home/tlindqvist/notes.txt and C:\\Users\\aiko\\Desktop\\customers.csv"
        r, s = seal(text, mode)
        assert "/billing/config.py" in r.text and "/notes.txt" in r.text and "\\Desktop\\customers.csv" in r.text
        for user in ("moyelaran", "tlindqvist", "aiko"):
            assert user not in r.text
        assert "/Users/" in r.text and "/home/" in r.text and "C:\\Users\\" in r.text
        assert unseal(r.text, s.vault)[0] == text


# ------------------------------------------------------------------- smart
def test_server_probe_for_native_smart_mode():
    out = Sealer(Policy(mode="smart"), Vault()).seal("call getUserById in the qwzrtx module").text
    assert "getUserById" in out and "qwzrtx" in out


def test_smart_csv_regression():
    r, s = seal(CSV, "smart")
    lines = r.text.splitlines()
    assert lines[0] == "customer_id,full_name,email,phone,ssn,card_number,balance_usd,notes"
    assert lines[1].startswith("1001,") and lines[1].endswith(",prefers email") and lines[2].endswith(",vip")
    for p in CSV_PRIVATE:
        assert p not in r.text, p
    amounts = [e for e in s.vault.entries.values() if e.type == "AMT"]
    assert len(amounts) == 3 and all(e.currency == "USD" for e in amounts) and str(amounts[0].value) == "18250.75"
    assert violations(r.text, Policy(mode="smart")) == []
    assert unseal(r.text, s.vault)[0] == CSV


def test_smart_config_regression():
    r, s = seal(CONFIG, "smart")
    for p in CONFIG_PRIVATE:
        assert p not in r.text, p
    assert "def late_fee(balance, rate=0.02):" in r.text and "postgres://" in r.text and ":5432/billing" in r.text
    assert violations(r.text, Policy(mode="smart")) == []
    assert unseal(r.text, s.vault)[0] == CONFIG


BENIGN_CODE = '''class LRUCache:
    def __init__(self, capacity=128):
        self.capacity = capacity
        self._data = OrderedDict()

    def get(self, key, default=None):
        if key not in self._data:
            return default
        self._data.move_to_end(key)
        return self._data[key]

SELECT o.order_id, SUM(i.quantity * i.unit_price) AS total FROM orders o WHERE o.created_at >= NOW() - INTERVAL '30 days' LIMIT 25;
[2026-11-19T03:12:44.118Z] INFO  scheduler: tick 88412 took 14ms, 3 jobs due on worker-2 (pid 40213)
$ pip install requests==2.32.3 && kubectl get pods -n kafka --selector app=redis
fetch("https://api.github.com/repos/python/cpython/issues?per_page=100").then(r => r.json())
'''


def test_smart_leaves_ordinary_code_and_logs_alone():
    r, _ = seal(BENIGN_CODE, "smart")
    assert r.text == BENIGN_CODE
    assert violations(r.text, Policy(mode="smart")) == []


def test_smart_seals_names_keys_money_and_personal_dates_in_tool_output():
    text = ('{"id": 4412, "first_name": "mark", "last_name": "rose", "dob": "1984-02-11", "salary": 84500.00, '
            '"created_at": "2026-10-02T11:04:55Z", "status": "active", "retries": 3, "name": "ingest-worker"}\n'
            "2026-11-20 14:02:11 INFO auth user=priya.sharma@corp-mail.io ip=203.0.113.9 card=4539148803436467\n"
            "Dear Rajesh Kumar, your invoice of $1,250.00 is due 5 November 2026.")
    r, s = seal(text, "smart")
    for p in ('"mark"', '"rose"', "1984-02-11", "84500.00", "priya.sharma", "203.0.113.9", "4539148803436467", "Rajesh", "Kumar",
              "1,250.00", "5 November 2026"):
        assert p not in r.text, p
    for kept in ('"id": 4412', '"created_at": "2026-10-02T11:04:55Z"', '"status": "active"', '"retries": 3',
                 '"name": "ingest-worker"', "2026-11-20 14:02:11 INFO auth user="):
        assert kept in r.text, kept
    assert violations(r.text, Policy(mode="smart")) == []
    assert unseal(r.text, s.vault)[0] == text


def test_name_column_without_names_on_any_list():
    table = "id | customer | tier\n----+----------+------\n 1 | Zorblat Quenxi | gold\n 2 | Mirev Tolundo | silver\n"
    for mode in ("strict", "smart"):
        r, _ = seal(table, mode)
        for p in ("Zorblat", "Quenxi", "Mirev", "Tolundo"):
            assert p not in r.text
    # no header: the column is recognised from the cells that are known names
    rows = "1\tRajesh Kumar\tgold\n2\tPriya Sharma\tsilver\n3\tOpen Field\tbronze\n"
    r, _ = seal(rows, "smart")
    assert "Open" not in r.text and "Field" not in r.text and "gold" in r.text


# ---------------------------------------------------------------- checker
def test_smart_checker_is_an_independent_rescan():
    p = Policy(mode="smart")
    assert violations("def add(a, b): return a + b  # qwzrtx getUserById 1732456789", p) == []
    leaks = ["mail me at jane.doe@corp-mail.io", "card 4539 1488 0343 6467", "card 4539148803436467", "amex 3714 496353 98431",
             "ssn 573-25-7331", "iban DE89370400440532013000", "aadhaar 3672 0550 1565", "call +44 20 7946 0958",
             "-----BEGIN RSA PRIVATE KEY-----", "key AKIAIOSFODNN7EXAMPLE", 'k = "sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc"',
             "ghp_16C7e42F292c6912E7710c838347Ae178B4a", "postgres://admin:Zx9kQ2mVp@db.internal:5432/x",
             "Authorization: Bearer abcdEFGH1234ijklMNOP5678qrst", 'password = "Sakura2019!"', "ask rajesh about it",
             "ग्राहक राजेश"]
    for text in leaks:
        assert violations(text, p), text
    assert violations("card 4539 1488 0343 6468 is not a card number", p) == []      # Luhn fails: not flagged


def test_checker_and_sealer_agree_on_mixed_traffic():
    blob = "\n".join([CSV, CONFIG, BENIGN_CODE, "ask mark rose at blue star about the loan",
                      "Draft a reminder to Rajesh Kumar of Sunrise Textiles Pvt Ltd for ₹1,24,500 due 5 November 2026."])
    for mode in ("strict", "smart", "balanced"):
        r, s = seal(blob, mode)
        assert violations(r.text, Policy(mode=mode)) == [], mode
        assert unseal(r.text, s.vault)[0] == blob
        assert all(s.vault.get(h) for h in HANDLE_RE.findall(r.text))


def test_strict_checker_reads_identifiers_piece_by_piece():
    p = Policy(mode="strict")
    assert violations("call getUserById with user_id and open config.py", p) == []
    assert "qwzrtx" in violations("call qwzrtx", p)
    assert "GreenTech" in violations("we met GreenTech today", p)


# ------------------------------------------------------------ speed, threads
def test_seals_200kb_quickly():
    para = ("The quarterly review covered pending invoices, vendor onboarding and the migration plan for the reporting "
            "service. Rajesh Kumar asked whether the reconciliation job could run nightly, and the team agreed to test it "
            "with account 50100234567891 and a limit of ₹1,24,500 before 5 November 2026.\n"
            "def reconcile(batch, limit=500):\n    return [row for row in batch if row.amount > limit]\n")
    text = para * (200_000 // len(para) + 1)
    for mode in ("strict", "smart"):
        s = Sealer(Policy(mode=mode, detector="off"))
        s.seal(para)
        t0 = time.perf_counter()
        r = s.seal(text)
        took = time.perf_counter() - t0
        assert "Rajesh" not in r.text and "50100234567891" not in r.text
        assert took < 4.0, "%s mode took %.2fs for %d KB" % (mode, took, len(text) // 1000)


def test_blocks_can_be_sealed_independently_and_in_threads():
    blocks = ["Pay Rajesh Kumar ₹%d,500 by 5 November 2026. card 4539 1488 0343 6467" % i for i in range(40)]
    expected = [Sealer(Policy(detector="off")).seal(b).text for b in blocks]
    results = [None] * len(blocks)

    def work(i):
        results[i] = Sealer(Policy(detector="off"), Vault()).seal(blocks[i]).text

    threads = [threading.Thread(target=work, args=(i,)) for i in range(len(blocks))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == expected
    shared = Sealer(Policy(detector="off"))
    a, b = shared.seal(blocks[0]).text, shared.seal(blocks[1]).text
    assert HANDLE_RE.findall(a)[0] == HANDLE_RE.findall(b)[0] == "NAME_1"       # same person, same handle across blocks


def test_checker_agrees_on_non_english_text():
    samples = ["Bonjour Monsieur Lefèvre, votre facture n° 4521 est échue. Veuillez régler à l'adresse 8 rue de la Paix, 75002 Paris.",
               "Gentile dott.ssa Rossi, il pagamento è dovuto entro il 15 maggio 2026 — perché non c'è più tempo.",
               "Sehr geehrte Frau Müller, die Rechnung für die Hauptstraße 12 in München ist am 5. März 2026 fällig.",
               "Estimado señor García: su préstamo vence el 3 de abril de 2026. Atentamente, María Fernández.",
               "Hej Åsa Lindqvist, din faktura förfaller den 3 juni 2026. Vänliga hälsningar, Östersunds kommun."]
    for text in samples:
        for mode in ("strict", "smart", "balanced"):
            r, s = seal(text, mode)
            assert violations(r.text, Policy(mode=mode)) == [], (mode, r.text)
            assert unseal(r.text, s.vault)[0] == text


@pytest.mark.parametrize("text,private", [
    (":86:321/5331530012655168,511217-8701/20220920/CAD", "5331530012655168"),          # card after a slash
    ("Contact for reporting incidents (529-33-8001)", "529-33-8001"),                    # identifier in brackets
    (":86:346741507583302/1234567890", "346741507583302"),
])
def test_identifiers_next_to_slashes_and_brackets(text, private):
    for mode in ("strict", "smart"):
        r, _ = seal(text, mode)
        assert private not in r.text, (mode, r.text)
        assert violations(r.text, Policy(mode=mode)) == []


def test_table_header_after_an_id_cue_is_not_sealed():
    text = "| Timestamp | User ID | User Name | Action |\n| Customer ID | Order Date | Order Number |"
    r, _ = seal(text, "strict")
    assert r.text == text and violations(r.text, Policy(mode="strict")) == []
