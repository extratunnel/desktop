# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Unsealing: put real values back into the model's reply, on-device."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal

from .compute import ComputeError, Money, display, evaluate
from .sealer import BARE_HANDLE_RE, CLOSE, HANDLE_RE, OPEN


@dataclass
class UnsealReport:
    restored: int = 0
    computed: int = 0
    unknown_handles: list = field(default_factory=list)
    compute_errors: list = field(default_factory=list)
    bare_repaired: int = 0

    @property
    def clean(self):
        return not self.unknown_handles and not self.compute_errors


def _env(vault):
    env = {}
    for handle, entry in vault.entries.items():
        if entry.type == "AMT" and entry.value is not None:
            env[handle] = Money(entry.value, entry.currency)
        elif entry.type == "NUM" and isinstance(entry.value, Decimal):
            env[handle] = entry.value
        elif entry.type == "DATE" and isinstance(entry.value, date):
            env[handle] = entry.value
        else:
            env[handle] = entry.text
    return env


def unseal(text, vault, report=None):
    report = report if report is not None else UnsealReport()
    env = _env(vault)

    def restore_bare(s):
        def sub(m):
            entry = vault.get(m.group(1))
            if entry is None:
                return m.group(0)
            report.bare_repaired += 1
            return entry.text
        return BARE_HANDLE_RE.sub(sub, s)

    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] != OPEN:
            j = text.find(OPEN, i)
            j = n if j < 0 else j
            out.append(text[i:j])
            i = j
            continue
        depth, j = 0, i
        while j < n:
            if text[j] == OPEN:
                depth += 1
            elif text[j] == CLOSE:
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= n:                       # unclosed bracket: leave as is
            out.append(text[i:])
            break
        inner = text[i + 1:j].strip()
        i = j + 1
        if inner.startswith("="):
            expr = inner[1:].replace(OPEN, "").replace(CLOSE, "")
            try:
                value = evaluate(expr, env)
                out.append(restore_bare(display(value)))
                report.computed += 1
            except ComputeError as exc:
                report.compute_errors.append((expr.strip(), str(exc)))
                out.append("[could not compute]")
        else:
            entry = vault.get(inner)
            if entry is not None:
                out.append(entry.text)
                report.restored += 1
            else:
                report.unknown_handles.append(inner)
                out.append(OPEN + inner + CLOSE)
    return restore_bare("".join(out)), report


class StreamUnsealer:
    """Unseal a streamed reply. Text is held back only while a bracket is open."""

    def __init__(self, vault):
        self.vault = vault
        self.report = UnsealReport()
        self._buf = ""

    def feed(self, chunk):
        self._buf += chunk
        depth, safe = 0, 0
        for k, ch in enumerate(self._buf):
            if ch == OPEN:
                depth += 1
            elif ch == CLOSE and depth:
                depth -= 1
            if depth == 0:
                safe = k + 1
        ready, self._buf = self._buf[:safe], self._buf[safe:]
        # Hold back a trailing fragment that could be the start of a bare handle.
        cut = len(ready)
        while cut and (ready[cut - 1].isalnum() or ready[cut - 1] == "_"):
            cut -= 1
        self._buf = ready[cut:] + self._buf
        return unseal(ready[:cut], self.vault, self.report)[0]

    def close(self):
        rest, self._buf = self._buf, ""
        return unseal(rest, self.vault, self.report)[0]


def leftover_handles(text):
    """Handles that survived unsealing (should be none)."""
    return HANDLE_RE.findall(text)
