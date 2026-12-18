# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Settings written into a tool's own settings file, so the tool finds the tunnel by itself.

Most programs learn where the tunnel is from the environment they were started with, which is fixed at the
moment they open. Claude Code is different: it reads an `env` section from its own settings file, re-reads it
while it is running, and applies it to sessions that were open before the file changed. So writing the tunnel's
address there covers every Claude Code session on this computer, whichever app started it and however long ago,
with nothing to quit or reopen.

Rules kept here:
  * only the `env` keys named below are touched; everything else in the file is left exactly as it is
  * a file that is not valid JSON is never written to
  * what a key held before is remembered in the record, and put back by restore()
  * restore() leaves alone any key that something else has changed since
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .config import home

# The address of the tunnel and the certificate to accept from it. Nothing here names a provider or a key.
CLAUDE_KEYS = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS")
SANDBOX_FILE = "sandbox-claude-settings.json"


class ToolConfigError(RuntimeError):
    """The tool's settings file could not be read or written. Written for the person at the computer."""


def claude_settings_path(sandbox=False) -> Path:
    """Claude Code's settings file for this user. In the sandbox it is a pretend file in the data folder."""
    if sandbox:
        return home() / SANDBOX_FILE
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    return Path(base) / "settings.json"


def claude_present(sandbox=False) -> bool:
    """Is Claude Code set up for this user? (Its folder exists; the file itself may not yet.)"""
    return True if sandbox else claude_settings_path().parent.is_dir()


def _read(path: Path):
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ToolConfigError("%s could not be read (%s), so it was left alone." % (path, exc))
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        raise ToolConfigError("%s is not valid JSON, so it was left alone." % path)
    if not isinstance(data, dict) or not isinstance(data.get("env", {}), dict):
        raise ToolConfigError("%s is not laid out the way Claude Code writes it, so it was left alone." % path)
    return data


def _write(path: Path, data):
    tmp = path.with_name(path.name + ".extratunnel-tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = (path.stat().st_mode & 0o777) if path.exists() else 0o600
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise ToolConfigError("%s could not be written (%s)." % (path, exc))


def wanted(values) -> dict:
    """The part of the switch's settings that belongs in Claude Code's file."""
    return {k: values[k] for k in CLAUDE_KEYS if values.get(k)}


def apply(path, values, record=None) -> dict:
    """Put `values` into the file's `env` section. Returns the record restore() needs:
    {"tool", "path", "created", "set": {...}, "previous": {key: old value or None}}.
    Pass the record from an earlier apply() to keep its memory of what was there first."""
    path = Path(path)
    data = _read(path)
    created = data is None
    data = {} if data is None else data
    env = dict(data.get("env") or {})
    old = record or {}
    ours_before = old.get("set") or {}
    previous = dict(old.get("previous") or {})
    for key, value in values.items():
        if key not in previous:
            now = env.get(key)
            previous[key] = None if now == ours_before.get(key) else now
        env[key] = value
    if data.get("env") != env:
        data["env"] = env
        _write(path, data)
    return {"tool": "claude", "path": str(path), "created": bool(old.get("created", created)),
            "set": dict(values), "previous": previous}


def restore(record) -> list:
    """Put back what apply() changed. Returns the problems, empty when everything is as it was."""
    path = Path(record.get("path") or "")
    ours, previous = record.get("set") or {}, record.get("previous") or {}
    try:
        data = _read(path)
    except ToolConfigError as exc:
        return [str(exc)]
    if data is None:
        return []
    env = dict(data.get("env") or {})
    problems, changed = [], False
    for key, value in ours.items():
        now, was = env.get(key), previous.get(key)
        if now == was:
            continue
        if now is not None and now != value:
            problems.append("%s in %s was changed by something else since, so it was left as it is." % (key, path))
            continue
        if was is None:
            env.pop(key, None)
        else:
            env[key] = was
        changed = True
    if not changed:
        return problems
    if env:
        data["env"] = env
    else:
        data.pop("env", None)
    try:
        if not data and record.get("created"):
            path.unlink()
        else:
            _write(path, data)
    except (OSError, ToolConfigError) as exc:
        problems.append(str(exc))
    return problems


def in_place(record) -> bool:
    """Is every value from the record still in the file?"""
    try:
        data = _read(Path(record.get("path") or ""))
    except ToolConfigError:
        return False
    env = (data or {}).get("env") or {}
    return all(env.get(k) == v for k, v in (record.get("set") or {}).items())
