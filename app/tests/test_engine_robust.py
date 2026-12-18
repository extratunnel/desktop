# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Nothing a user can type may crash the sealer or break the round trip."""
import random

from extratunnel.engine.certify import violations
from extratunnel.engine.sealer import BARE_HANDLE_RE, HANDLE_RE, Policy, Sealer
from extratunnel.engine.unsealer import unseal

SEEDS = [
    "", " ", "\n\n\t", "a", "1", "⟦NAME_1⟧ and ⟦= AMT_1 * 2⟧", "😀 Rajesh 👍 ₹500", "e\u0301cole José Müller Ærø",
    "x" * 5000, "1234567890" * 300, "a,b;c|d=e:f(g)[h]{i}<j>\"k\"'l'`m`", "\\\\server\\share\\Users\\rkumar\\a.txt",
    "password=", "key: ", "name: ", "$", "@", "://", "+", "-----BEGIN RSA PRIVATE KEY-----", "0x", "::", "1.2.3.4.5.6",
    "Mr.", "Dr. ", "ltd", "Pvt Ltd", "Bank", "a.b.c.d.e", "__init__.py", "C:\\", "~", "/Users/", "/home/a",
    "1,2,3\n4,5,6\n", "a|b\n-+-\n1|2\n", '{"name": null, "ssn": "", "balance": -12.5}', "col1\tcol2\n\t\n",
    "2026-11-24T10:00:00Z 2026-13-45 99/99/9999 31 February 2025", "₹ $ € £ Rs. 5 lakh crore", "९८७६५४३२१०", "مرحبا راجيش", "你好 王伟 13800138000",
    "ask mark rose at blue star about the loan\n" * 3, "A B C D E F G", "I. A. Smith", "O'Brien-Smith & Sons",
]


def roundtrip(text, mode):
    s = Sealer(Policy(mode=mode, detector="off"))
    r = s.seal(text)
    clean = text          # nothing is rewritten: bracket characters typed by the user are sealed as they are
    pos = 0
    for a, b, handle in r.spans:
        assert pos <= a < b <= len(clean), (text, r.spans)
        assert s.vault.get(handle).text == clean[a:b]
        pos = b
    rebuilt, i = [], 0
    for a, b, handle in r.spans:
        rebuilt.append(clean[i:a])
        rebuilt.append("⟦%s⟧" % handle)
        i = b
    rebuilt.append(clean[i:])
    assert "".join(rebuilt) == r.text
    if not BARE_HANDLE_RE.search(clean):       # text that itself spells a handle name is repaired by the unsealer
        assert unseal(r.text, s.vault)[0] == clean
    assert all(s.vault.get(h) for h in HANDLE_RE.findall(r.text))
    violations(r.text, Policy(mode=mode))      # must not raise
    return r


def test_edge_inputs_round_trip():
    for text in SEEDS:
        for mode in ("strict", "smart", "balanced"):
            roundtrip(text, mode)


def test_random_mixtures_round_trip():
    rng = random.Random(4)
    alphabet = "abc XYZ 019 .,;:|=()[]{}<>\"'`_-/\\@#$%&*+!?\n\t₹é"
    for _ in range(300):
        parts = [rng.choice(SEEDS)[:rng.randrange(1, 60)] for _ in range(rng.randrange(1, 6))]
        parts.append("".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 80))))
        rng.shuffle(parts)
        text = rng.choice([" ", "\n", "", ","]).join(parts)
        for mode in ("strict", "smart"):
            roundtrip(text, mode)


def test_strict_output_always_passes_the_checker_on_random_mixtures():
    rng = random.Random(9)
    words = ("pay Rajesh Kumar the invoice of ₹1,24,500 by 5 November 2026 account 50100234567891 card 4539 1488 0343 6467 "
             "getUserById config.py rate=0.02 /Users/rkumar/x.csv GreenTech Ocean99$ SMITH/JAMES ruth.hill IPv4 sha256 "
             "Mr. Smith Blue Star Pvt Ltd password: hunter2 +44 20 7946 0958 a@b.co 10.0.0.5 Q3 2026 v1.2.3 don't O'Brien").split()
    for _ in range(300):
        text = " ".join(rng.choice(words) for _ in range(rng.randrange(3, 30)))
        for mode in ("strict", "smart"):
            r = Sealer(Policy(mode=mode, detector="off")).seal(text)
            assert violations(r.text, Policy(mode=mode)) == [], (mode, text, r.text)


# ---------------------------------------------------------------- this repository's own files
import os
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPO_FILES = ["app/extratunnel/server.py", "app/extratunnel/tunnel.py", "app/extratunnel/engine/sealer.py",
              "app/extratunnel/engine/compute.py", "app/pyproject.toml", "README.md", "docs/03-prd.md",
              "docs/private-language.md", "prototype/eval/transactions.csv", "prototype/eval/run_eval.py"]


def _read(rel):
    path = os.path.join(ROOT, rel)
    if not os.path.exists(path):
        pytest.skip("%s is not in this checkout" % rel)
    with open(path, encoding="utf-8") as fh:
        return fh.read()


@pytest.mark.parametrize("rel", REPO_FILES)
@pytest.mark.parametrize("mode", ["strict", "smart", "balanced"])
def test_repo_files_seal_reversibly_and_pass_the_checker(rel, mode):
    text = _read(rel)
    for detector in ("off", "auto"):
        s = Sealer(Policy(mode=mode, detector=detector))
        r = s.seal(text)
        assert violations(r.text, Policy(mode=mode)) == [], (rel, mode, detector)
        # exact reversal from the spans, and through the unsealer
        rebuilt, i = [], 0
        for a, b, handle in r.spans:
            rebuilt.append(text[i:a])
            rebuilt.append(s.vault.get(handle).text)
            i = b
        rebuilt.append(text[i:])
        assert "".join(rebuilt) == text
        pieces = HANDLE_RE.split(r.text)
        assert "".join(p if k % 2 == 0 else s.vault.get(p).text for k, p in enumerate(pieces)) == text, (rel, mode, detector)
        if "⟦" not in text:
            assert unseal(r.text, s.vault)[0] == text, (rel, mode, detector)


def _blocks(text, size=3000):
    out, cur, n = [], [], 0
    for line in text.split("\n"):
        cur.append(line)
        n += len(line) + 1
        if n >= size:
            out.append("\n".join(cur))
            cur, n = [], 0
    if cur:
        out.append("\n".join(cur))
    return out


@pytest.mark.parametrize("rel,repeat", [("docs/03-prd.md", 4), ("app/extratunnel/server.py", 3)])
def test_markdown_and_source_code_seal_fast_with_the_name_model_on(rel, repeat):
    """The gateway seals long texts in blocks of about 3 KB. With the name model on, Markdown and
    source code must still go through quickly (the target is 150 KB/s on an idle machine; the
    assertion is looser so a busy CI machine does not fail it)."""
    text = _read(rel) * repeat
    for mode in ("strict", "smart"):
        Sealer(Policy(mode=mode)).seal("warm up: ask mark rose at blue star about the loan")
        best = 1e9
        for _ in range(2):
            t0 = time.perf_counter()
            for block in _blocks(text):
                Sealer(Policy(mode=mode)).seal(block)
            best = min(best, time.perf_counter() - t0)
            t0 = time.perf_counter()
            Sealer(Policy(mode=mode)).seal(text)
            best = min(best, time.perf_counter() - t0)
        rate = len(text) / 1000.0 / best
        assert rate > 40, "%s %s: %.0f KB/s" % (rel, mode, rate)
