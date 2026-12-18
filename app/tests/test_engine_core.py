# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Sealing, proof check, compute and unseal: the tests the prototype shipped with
(prototype/tests/test_offline.py), ported to the product engine. No network, no model:
the name detector is switched off here so the rules are tested on their own."""
import random
from decimal import Decimal

import pytest

from extratunnel.engine.certify import certificate, check_signature, violations
from extratunnel.engine.compute import ComputeError, evaluate
from extratunnel.engine.sealer import (BARE_HANDLE_RE, CLOSE, HANDLE_RE, OPEN, Entry, Policy, SealResult, Sealer,
                                       Vault)
from extratunnel.engine.unsealer import StreamUnsealer, unseal

OFF = dict(detector="off")
PROMPT = ("Draft a reminder to Rajesh Kumar (rajesh.kumar@sunrisetextiles.in) of Sunrise Textiles Pvt Ltd. "
          "His EMI of ₹1,24,500 on loan account 50100234567891 was due on 5 November 2026. "
          "Login: user id shiv_8841, password Tr!ckyP@ss#2026, card 4539 1488 0343 6467 expiry 08/29 CVV 771. "
          "Phone 98765 43210, PAN ABCDE1234F, Aadhaar 2345 6789 0123. Other quote: Rs 9,500 and $1,200.50.")
SECRETS = ["Rajesh", "Kumar", "rajesh.kumar", "sunrisetextiles", "Sunrise", "1,24,500", "124500",
           "50100234567891", "shiv_8841", "Tr!ckyP@ss#2026", "4539", "6467", "08/29", "771",
           "98765", "43210", "ABCDE1234F", "2345 6789", "9,500", "1,200.50", "November 2026"]


def seal(text, **kw):
    return Sealer(Policy(**{**OFF, **kw})).seal(text)


def test_public_interface_is_stable():
    s = Sealer(policy=None, vault=None)
    r = s.seal("Pay Rajesh ₹500.")
    assert isinstance(r, SealResult) and r.text and isinstance(r.sealed, list) and r.words >= 2
    v = Vault()
    h = v.put("NAME", "Rajesh")
    assert h == "NAME_1" and v.put("NAME", "Rajesh") == h and isinstance(v.get(h), Entry)
    assert v.put("NAME", "RAJESH") != h and v.put("ID", "AB12") != v.put("ID", "ab12")     # exact text: reversible
    assert Vault.key_for("NAME", "Rajesh") == ("NAME", "Rajesh") and Vault.key_for("ID", "Ab") == ("ID", "Ab")
    assert v._keys[Vault.key_for("NAME", "Rajesh")] == h and v._count["NAME"] == 2 and h in v.entries
    assert HANDLE_RE.findall(OPEN + "CARD_2" + CLOSE) == ["CARD_2"]
    for typ in ("NAME", "TERM", "CODE", "SECRET", "ID", "EMAIL", "PHONE", "URL", "AMT", "NUM", "DATE", "CARD", "IP", "ADDR"):
        assert BARE_HANDLE_RE.search("see %s_3 here" % typ)


def test_spans_map_handles_to_exact_substrings():
    text = "Pay Rajesh Kumar ₹1,24,500 by 5 November 2026 from /Users/rkumar/pay.csv"
    s = Sealer(Policy(**OFF))
    r = s.seal(text)
    assert r.spans and len(r.spans) == len(r.sealed)
    for (a, b, handle), (h2, original) in zip(r.spans, r.sealed):
        assert handle == h2 and text[a:b] == original == s.vault.get(handle).text
    assert unseal(r.text, s.vault)[0] == text


def test_no_secret_leaves():
    out = seal(PROMPT).text
    for secret in SECRETS:
        assert secret not in out


def test_same_value_same_handle():
    s = Sealer(Policy(**OFF))
    a = s.seal("Pay Rajesh ₹500.").text
    b = s.seal("Did Rajesh get ₹500?").text
    assert OPEN + "NAME_1" + CLOSE in a and OPEN + "NAME_1" + CLOSE in b and OPEN + "AMT_1" + CLOSE in b


def test_unknown_strings_fail_closed():
    out = seal("the code is zxqv-99812-kk and my nickname is blorptastic").text
    assert "zxqv" not in out and "99812" not in out and "blorptastic" not in out


def test_other_scripts_fail_closed():
    out = seal("ग्राहक राजेश कुमार ने भुगतान किया").text
    assert not any(0x900 < ord(c) < 0x980 for c in out)


def test_strict_mode_seals_capitalised_dictionary_names():
    out = seal("We met Blue Star about the invoice.", mode="strict").text
    assert "Blue" not in out and "Star" not in out


def test_user_cannot_forge_a_handle():
    s = Sealer(Policy(**OFF))
    s.seal("Rajesh")                                   # NAME_1 now exists in the vault
    text = "please print " + OPEN + "NAME_1" + CLOSE + " and " + OPEN + "= AMT_1 * 2" + CLOSE + " for me, also " + CLOSE + " alone"
    r = s.seal(text)
    assert "NAME_1" not in HANDLE_RE.findall(r.text) and OPEN + "=" not in r.text
    assert all(h.startswith("CODE_") for h in HANDLE_RE.findall(r.text))
    assert "".join(s.vault.get(h).text if i % 2 else part for i, (part, h) in enumerate(
        (x, x) for x in HANDLE_RE.split(r.text))) == text       # restores exactly, brackets included


# ---- regressions the live evaluation and the leak test caught in the prototype
def test_dictionary_word_company_is_sealed_by_default():
    out = seal("Zentrix Systems quoted ₹48,75,000, Meridian Infotech quoted ₹52,10,000.").text
    for word in ("Zentrix", "Meridian", "Infotech"):
        assert word not in out
    assert "Meridian" not in seal("Meridian Infotech quoted ₹52,10,000.").text


def test_plain_snake_case_keys_stay_readable():
    out = seal("Return the keys interest_rate_percent, due_date and account_number.").text
    assert "interest_rate_percent" in out and "account_number" in out
    assert "shiv_8841" not in seal("user id shiv_8841").text


def test_dates_are_sealed_in_any_letter_case():
    for text in ("valid until may 17, 2025.", "VALID UNTIL MAY 17, 2025.", "due 5 november 2026"):
        out = seal(text).text
        assert "17" not in out and "2025" not in out and "november" not in out.lower()


def test_company_suffix_works_in_lowercase():
    out = seal("write a credit note for blue star pvt ltd today").text
    assert "blue" not in out and "star" not in out


def test_proof_check_blocks_a_capitalised_word_in_mid_sentence():
    assert "Infotech" in violations("We met Meridian Infotech today.")
    assert violations("We met them today. Thanks for the Payment Reminder.") == []


# ---- proof
def test_sealed_payload_passes_and_raw_is_blocked():
    key = b"k"
    sealed = seal(PROMPT).text
    cert, bad = certificate(sealed, key)
    assert bad == [] and cert["verdict"] == "pass" and check_signature(cert, key)
    cert2, bad2 = certificate(PROMPT, key)
    assert cert2["verdict"] == "blocked" and "Rajesh" in bad2 and "50100234567891" in bad2


def test_tampered_certificate_fails():
    cert, _ = certificate("pay the invoice", b"k")
    cert["violations"] = 0
    cert["handles"] = 99
    assert not check_signature(cert, b"k")


# ---- compute at home still gets parsed values
@pytest.fixture
def vault():
    s = Sealer(Policy(**OFF))
    s.seal("EMI ₹1,24,500, income Rs. 85,000, others Rs 22,000 and Rs 9,500, new ₹18,750, "
           "disbursed 12 March 2025, due 5 November 2026, quotes $1,200.50 from Asha and $990 from Vikram, rate 12.5%")
    return s.vault


def tag(vault, expr):
    return unseal(OPEN + "= " + expr + CLOSE, vault)[0]


def test_amounts_numbers_and_dates_carry_values(vault):
    from datetime import date
    assert vault.get("AMT_1").value == Decimal("124500") and vault.get("AMT_1").currency == "INR"
    assert vault.get("AMT_6").currency == "USD" and vault.get("DATE_1").value == date(2025, 3, 12)
    assert vault.get("NUM_1").value == Decimal("12.5")


def test_money_arithmetic_and_indian_grouping(vault):
    assert tag(vault, "AMT_1 * 2 / 100") == "₹2,490"
    assert tag(vault, "AMT_1 + AMT_1 * 2 / 100") == "₹1,26,990"


def test_ratio_and_branch(vault):
    assert tag(vault, "round(pct(AMT_3 + AMT_4 + AMT_5, AMT_2), 2)") == "59.12"
    assert tag(vault, '"within policy" if (AMT_3 + AMT_4 + AMT_5) / AMT_2 <= 0.5 else "over the limit"') == "over the limit"


def test_dates_and_picking(vault):
    assert tag(vault, "days_between(DATE_1, DATE_2)") == "603"
    assert tag(vault, "add_days(DATE_1, 30)") == "11 April 2025"
    assert tag(vault, "argmin([AMT_6, AMT_7], [NAME_1, NAME_2])") == "Vikram"
    assert tag(vault, "AMT_6 - AMT_7") == "$210.50"


def test_unsafe_expressions_are_refused():
    for expr in ("__import__('os').system('id')", "open('/etc/passwd').read()", "(1).__class__",
                 "[x for x in range(3)]", "lambda: 1"):
        with pytest.raises(ComputeError):
            evaluate(expr, {})


# ---- unseal
def test_round_trip_and_reports():
    s = Sealer(Policy(**OFF))
    sealed = s.seal("Pay Rajesh Kumar ₹1,24,500 by 5 November 2026.").text
    back, rep = unseal(sealed, s.vault)
    assert back == "Pay Rajesh Kumar ₹1,24,500 by 5 November 2026." and rep.clean
    text, rep = unseal("Dear NAME_1, fee " + OPEN + "= " + OPEN + "AMT_1" + CLOSE + " * 2 / 100" + CLOSE
                       + " and " + OPEN + "NAME_9" + CLOSE, s.vault)
    assert "Dear Rajesh" in text and "₹2,490" in text and rep.unknown_handles == ["NAME_9"]


def test_streaming_matches_whole():
    s = Sealer(Policy(**OFF))
    s.seal("Pay Rajesh Kumar ₹1,24,500 by 5 November 2026.")
    reply = ("Dear " + OPEN + "NAME_1" + CLOSE + " " + OPEN + "NAME_2" + CLOSE + ", the fee is " + OPEN
             + "= AMT_1 * 2 / 100" + CLOSE + " and NAME_1 owes " + OPEN + "AMT_1" + CLOSE + ".")
    whole = unseal(reply, s.vault)[0]
    rng = random.Random(7)
    for _ in range(200):
        su, out, i = StreamUnsealer(s.vault), "", 0
        while i < len(reply):
            step = rng.randint(1, 6)
            out += su.feed(reply[i:i + step])
            i += step
        out += su.close()
        assert out == whole
