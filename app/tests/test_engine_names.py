# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The on-device name model. Tests that need the model files are skipped when they are not
installed (python -m extratunnel.engine.detect.pull); the fallback tests always run."""
import time

import pytest

from extratunnel.engine.certify import violations
from extratunnel.engine.detect.names import MODELS, NameDetector, get_detector
from extratunnel.engine.sealer import Policy, Sealer

HAVE = get_detector().available()
needs_model = pytest.mark.skipif(not HAVE, reason="name model not installed")


def test_missing_model_degrades_to_rules(tmp_path):
    det = NameDetector(directory=str(tmp_path))
    assert det.available() == []
    res = det.detect("ask mark rose at blue star about the loan")
    assert res.spans == [] and res.complete is False
    r = Sealer(Policy(), detector=det).seal("ask Rajesh Kumar about ₹500")
    assert r.detector == "absent" and "Rajesh" not in r.text and "500" not in r.text


def test_corrupt_model_never_breaks_sealing(tmp_path):
    d = tmp_path / "fast"
    d.mkdir()
    for name in ("model.onnx", "tokenizer.json", "config.json"):
        (d / name).write_text("not a model")
    det = NameDetector(directory=str(tmp_path))
    r = Sealer(Policy(), detector=det).seal("ask Rajesh Kumar about ₹500")
    assert "Rajesh" not in r.text and r.detector in ("absent", "off", "partial:None")


def test_detector_off_by_policy():
    r = Sealer(Policy(detector="off")).seal("ask mark rose about the loan")
    assert r.detector == "off"


def test_registry_records_licences():
    for tier, spec in MODELS.items():
        assert spec["licence"] and spec["repo"] and spec["sha256"]["model.onnx"]


@needs_model
@pytest.mark.parametrize("text,private", [
    ("ask mark rose at blue star about the loan", ["mark", "rose", "blue", "star"]),
    ("Ask Mark Rose at Blue Star about the loan", ["Mark", "Rose", "Blue", "Star"]),
    ("ASK MARK ROSE AT BLUE STAR ABOUT THE LOAN", ["MARK", "ROSE"]),
    ("can you write a note to my accountant grace hope before friday", ["grace", "hope"]),
    ("will baker called today regarding the invoice", ["will", "baker"]),
    ("forward this to penny fields and frank cook please", ["penny", "fields", "frank", "cook"]),
])
def test_ordinary_word_names_are_sealed_in_any_case(text, private):
    for mode in ("strict", "smart"):
        r = Sealer(Policy(mode=mode)).seal(text)
        assert r.detector in ("accurate", "fast")
        for word in private:
            assert word not in r.text.split() and (" " + word + " ") not in (" " + r.text + " "), (mode, r.text)
        assert violations(r.text, Policy(mode=mode)) == []


@needs_model
def test_ordinary_sentences_are_not_eaten():
    text = "please mark the invoice as paid and rose-tinted forecasts will not help the baker street branch"
    r = Sealer(Policy(mode="smart")).seal(text)
    assert r.sealed_words <= 5 and "invoice" in r.text and "forecasts" in r.text and "paid" in r.text, r.text


@needs_model
def test_long_input_is_windowed_and_the_latency_guard_holds():
    para = "The review covered invoices and onboarding. Later mark rose from blue star joined the call about the loan. "
    text = para * 400                                   # about 40,000 characters
    det = get_detector()
    full = det.detect(text, tier="fast")
    assert full.complete and full.windows > 10 and len(full.spans) >= 700
    t0 = time.perf_counter()
    cut = det.detect(text, tier="accurate", max_ms=150)
    took = (time.perf_counter() - t0) * 1000
    assert cut.complete is False and cut.skipped > 0 and took < 5000      # generous: CI machines are slow
    r = Sealer(Policy(detector="accurate", detector_max_ms=150)).seal(text)
    assert r.detector == "partial:accurate"


@needs_model
def test_auto_tier_respects_the_budget():
    det = get_detector()
    if len(det.available()) < 2:
        pytest.skip("needs both tiers")
    short = det.detect("ask mark rose at blue star about the loan", budget_ms=60)
    long = det.detect("ask mark rose at blue star about the loan. " * 600, budget_ms=60)
    assert short.tier == "accurate" and long.tier == "fast"


@needs_model
@pytest.mark.parametrize("text,private", [
    ("set up a call with anjali sharma of capgemini tomorrow morning", ["anjali", "sharma", "capgemini"]),
    ("we lost the tender to razorpay again", ["razorpay"]),
    ("remind me to send the contract to kenji yamamoto tonight", ["kenji", "yamamoto"]),
    ("the contract with blue star ends next month", ["blue", "star"]),
    ("mark rose at blue star freight still owes us for the march shipment", ["mark", "rose", "blue", "star"]),
])
def test_short_lowercase_prompts_are_read_whole_in_smart_mode(text, private):
    """Regression: gating smart mode at every length (a speed change) let lowercase names that are
    on no list through in short prompts. Texts up to Policy.detector_full_chars are read whole."""
    r = Sealer(Policy(mode="smart")).seal(text)
    for word in private:
        assert word not in r.text.split(), r.text


@needs_model
def test_long_texts_are_gated_but_still_catch_given_name_sentences():
    filler = "The service retries failed uploads with exponential backoff and writes a summary line to the audit log.\n" * 40
    text = filler + "Later mark rose from blue star asked for the export.\n" + filler
    assert len(text) > 4000
    for mode in ("strict", "smart"):
        r = Sealer(Policy(mode=mode)).seal(text)
        assert r.detector == "fast" and "mark rose" not in r.text and "blue star" not in r.text, mode
        assert r.text.count("retries failed uploads") == 80        # ordinary sentences untouched
