# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Where ExtraTunnel keeps its files, and product-wide constants."""
from __future__ import annotations

import os
from pathlib import Path

VERSION = "0.9.4"
DEFAULT_PORT = 8787

# How each kind of text is sealed, per profile.
#   strict  fail-closed: only public dictionary words and small numbers leave
#   smart   detector-based: identifiers, secrets, names and money are sealed,
#           ordinary technical tokens pass (for code and agent traffic)
#   off     passed through untouched and pinned by hash in the receipt
#   standins  sealed names, emails, phone numbers and identifiers are shown to the AI as realistic
#             made-up values of the same shape instead of placeholders (amounts and dates stay
#             placeholders so sums can be worked out on the device)
PROFILES = {
    "chat": {"user": "strict", "assistant": "strict", "tool": "strict", "system": "smart", "standins": False},
    "agent": {"user": "smart", "assistant": "smart", "tool": "smart", "system": "smart", "standins": True},
    "strict-agent": {"user": "strict", "assistant": "strict", "tool": "strict", "system": "smart", "standins": True},
}


def home() -> Path:
    path = Path(os.environ.get("EXTRATUNNEL_HOME", "~/.extratunnel")).expanduser()
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path


def package_dir() -> Path:
    return Path(__file__).resolve().parent
