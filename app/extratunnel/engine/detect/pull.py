# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Download the name-detector models to this machine.

    python -m extratunnel.engine.detect.pull            # both tiers (about 140 MB)
    python -m extratunnel.engine.detect.pull fast       # one tier
    python -m extratunnel.engine.detect.pull --status

Files go to ~/.extratunnel/models/<tier>/ (or $EXTRATUNNEL_MODELS). Nothing is
written into the source tree. Only the model files are fetched; no text from
this machine is sent anywhere.
"""
from __future__ import annotations

import hashlib
import os
import sys
import urllib.request

from .names import MODELS, NameDetector, models_dir

BASE = "https://huggingface.co/%s/resolve/main/%s"


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def pull(tier, directory=None, out=sys.stdout):
    spec = MODELS[tier]
    dest = os.path.join(directory or models_dir(), tier)
    os.makedirs(dest, exist_ok=True)
    for remote, local in spec["files"].items():
        path = os.path.join(dest, local)
        if os.path.exists(path) and os.path.getsize(path) > 0:
            print("  have %s" % path, file=out)
        else:
            url = BASE % (spec["repo"], remote)
            print("  fetching %s" % url, file=out)
            tmp = path + ".part"
            req = urllib.request.Request(url, headers={"User-Agent": "model-pull/1.0"})
            with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as fh:
                for block in iter(lambda: resp.read(1 << 20), b""):
                    fh.write(block)
            os.replace(tmp, path)
        want = spec["sha256"].get(local)
        if want:
            got = _sha256(path)
            if got != want:
                os.remove(path)
                raise RuntimeError("checksum mismatch for %s (got %s); file removed" % (path, got))
    with open(os.path.join(dest, "LICENCE.txt"), "w", encoding="utf-8") as fh:
        fh.write("Model: %s\nSource: https://huggingface.co/%s\nLicence: %s\n" % (spec["source_model"], spec["repo"], spec["licence"]))
    return dest


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--status" in argv:
        det = NameDetector()
        for tier in MODELS:
            print("%-9s %s  %s" % (tier, "installed" if det.installed(tier) else "missing  ", det.path(tier)))
        print("usable now:", ", ".join(det.available()) or "none (sealing falls back to rules only)")
        return 0
    tiers = [a for a in argv if not a.startswith("-")] or list(MODELS)
    for tier in tiers:
        if tier not in MODELS:
            print("unknown tier %r; choose from %s" % (tier, ", ".join(MODELS)))
            return 2
        print("%s: %s (%s)" % (tier, MODELS[tier]["repo"], MODELS[tier]["licence"]))
        print("  ->", pull(tier))
    return 0


if __name__ == "__main__":
    sys.exit(main())
