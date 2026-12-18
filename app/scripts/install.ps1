# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
# Install ExtraTunnel on Windows into .\.venv and print how to start it.
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 [-Detector]
param([switch]$Detector)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$extra = if ($Detector) { "mcp,detector" } else { "mcp" }
if (Get-Command uv -ErrorAction SilentlyContinue) {
  uv venv --python 3.12 .venv
  uv pip install --python .venv\Scripts\python.exe -e ".[$extra]"
} else {
  $py = Get-Command py -ErrorAction SilentlyContinue
  if (-not $py) { throw "Python 3.10 or newer is needed (https://www.python.org/downloads/), or install uv." }
  py -3 -m venv .venv
  .\.venv\Scripts\pip.exe install -e ".[$extra]"
}
Write-Host ""
Write-Host "Installed. Start it with:"
Write-Host "  $((Get-Location).Path)\.venv\Scripts\extratunnel.exe serve"
Write-Host "then open http://localhost:8787 and create the first account (it becomes the admin)."
