#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
# Install ExtraTunnel on macOS or Linux into ./.venv and start it.
#   sh scripts/install.sh            install
#   sh scripts/install.sh --detector also install the on-device name detector runtime
set -e
cd "$(dirname "$0")/.."
EXTRA="mcp"
[ "$1" = "--detector" ] && EXTRA="mcp,detector"
if command -v uv >/dev/null 2>&1; then
  uv venv --python 3.12 .venv
  uv pip install --python .venv/bin/python -e ".[$EXTRA]"
else
  PY=$(command -v python3.12 || command -v python3.11 || command -v python3.10 || true)
  [ -z "$PY" ] && { echo "Python 3.10 or newer is needed (or install uv: https://docs.astral.sh/uv/)."; exit 1; }
  "$PY" -m venv .venv
  .venv/bin/pip install -e ".[$EXTRA]"
fi
echo
echo "Installed. Start it with:"
echo "  $(pwd)/.venv/bin/extratunnel serve"
echo "then open http://localhost:8787 and create the first account (it becomes the admin)."
