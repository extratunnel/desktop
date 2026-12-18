# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
# Build ExtraTunnel-Setup.exe into desktop\dist.
#
#   powershell -ExecutionPolicy Bypass -File desktop\build-windows.ps1
#   powershell -ExecutionPolicy Bypass -File desktop\build-windows.ps1 -NoInstaller     the program folder only
#
# Needs:
#   a Python 3.12 environment in app\.venv with the app, PyInstaller and pywebview:
#       python -m venv app\.venv
#       app\.venv\Scripts\python -m pip install -e "app[detector,mcp,desktop]"
#   Inno Setup 6 (https://jrsoftware.org/isinfo.php) for the installer
#
# Status on 24 November 2026: written on a Mac and never run. See desktop\README.md, "Known limits".
param([switch]$NoInstaller)
$ErrorActionPreference = "Stop"

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $Here
$Py = if ($env:PYTHON) { $env:PYTHON } else { Join-Path $Root "app\.venv\Scripts\python.exe" }
$Dist = Join-Path $Here "dist"
$Work = Join-Path $Here "build"

if (-not (Test-Path $Py)) { throw "No Python at $Py. Set PYTHON, or create app\.venv (see desktop\README.md)." }
& $Py -c "import PyInstaller"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller is not installed in $Py." }
& $Py -c "import webview"
if ($LASTEXITCODE -ne 0) { Write-Warning "pywebview is not installed: the app will open the web app in the browser instead of its own window." }
$Version = (& $Py -c "import sys; sys.path.insert(0, r'$Root\app'); from extratunnel.config import VERSION; print(VERSION)").Trim()

Write-Host "== ExtraTunnel $Version for Windows"
Write-Host "== removing the previous build"
if (Test-Path $Dist) { Remove-Item -Recurse -Force $Dist }
if (Test-Path $Work) { Remove-Item -Recurse -Force $Work }

Write-Host "== icons"
& $Py (Join-Path $Here "icons\make_icons.py") | Out-Null
if ($LASTEXITCODE -ne 0) { throw "The icons could not be made." }

Write-Host "== freezing with PyInstaller"
& $Py -m PyInstaller (Join-Path $Here "extratunnel.spec") --distpath $Dist --workpath $Work --noconfirm --log-level WARN
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed." }
Remove-Item -Recurse -Force $Work
$Program = Join-Path $Dist "ExtraTunnel"
foreach ($exe in @("ExtraTunnel.exe", "extratunnel-cli.exe")) {
    if (-not (Test-Path (Join-Path $Program $exe))) { throw "$exe was not built." }
}

# Signing is optional here and needed for release: see RELEASING.md.
function Sign($path) {
    if ($env:SIGNTOOL_ARGS) {
        & signtool sign $env:SIGNTOOL_ARGS.Split(" ") $path
        if ($LASTEXITCODE -ne 0) { throw "Signing $path failed." }
    }
}
Sign (Join-Path $Program "ExtraTunnel.exe")
Sign (Join-Path $Program "extratunnel-cli.exe")

if (-not $NoInstaller) {
    Write-Host "== installer"
    $Iscc = (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
    if (-not $Iscc) {
        foreach ($guess in @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe")) {
            if (Test-Path $guess) { $Iscc = $guess; break }
        }
    }
    if (-not $Iscc) { throw "Inno Setup 6 was not found. Install it, or run with -NoInstaller." }
    & $Iscc "/DAppVersion=$Version" "/DSourceDir=$Program" "/O$Dist" (Join-Path $Here "windows\extratunnel.iss")
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed." }
    $Setup = Join-Path $Dist "ExtraTunnel-Setup.exe"
    Sign $Setup
    Write-Host ("installer: {0} ({1:N0} MB)" -f $Setup, ((Get-Item $Setup).Length / 1MB))
}
$Size = (Get-ChildItem -Recurse $Program | Measure-Object -Property Length -Sum).Sum / 1MB
Write-Host ("program:   {0} ({1:N0} MB)" -f $Program, $Size)
