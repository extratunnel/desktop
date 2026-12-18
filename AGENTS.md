# AGENTS.md

Instructions for AI coding agents (and a quick orientation for people). This repository is the ExtraTunnel desktop app for macOS and Windows: a Python gateway and sealing engine with a web app (`app/`), and the installable app around it (`desktop/`). Keep changes small, tested and honest.

## Commands

Python 3.10 or later (3.12 is what CI uses) and [uv](https://docs.astral.sh/uv/). Run the Python commands from `app/`.

| What | Command |
| --- | --- |
| All Python tests | `cd app && uv run --python 3.12 --extra dev pytest -q` |
| One file or test | `cd app && uv run --python 3.12 --extra dev pytest -q tests/test_stance.py -k observe` |
| JavaScript tests of the web app | `node --test "app/tests/web/*.test.mjs"` (Node 22 or later) |
| Run the gateway and web app | `cd app && sh scripts/install.sh && .venv/bin/extratunnel serve` (http://localhost:8787) |
| Build the macOS app | `sh desktop/build-macos.sh` (after installing `app[detector,mcp,dev,desktop]` into `app/.venv`) |
| Build the Windows app | `powershell -ExecutionPolicy Bypass -File desktop\build-windows.ps1` |
| Secret scan | `gitleaks dir --config .gitleaks.toml .` |

Set `EXTRATUNNEL_SWITCH_SYSTEM=sandbox` whenever you run the switch by hand: it then changes a pretend machine kept in a file, not the real proxy, certificate or DNS settings. The tests do this for you. Never run Connect, `extratunnel switch on` or the DNS shield against the real machine from an automated session.

There is no formatter in CI. Follow the style of the file you're editing (4 spaces, the existing line length).

## Layout

| Path | What |
| --- | --- |
| `app/extratunnel/engine/` | Detection and sealing: exact rules, the optional on-device name model, stand-ins |
| `app/extratunnel/tunnel.py`, `gateway.py`, `server.py`, `providers.py` | The sealing service, the AI wire formats, the app's HTTP API |
| `app/extratunnel/intercept/` | Opening AI traffic on this computer (certificate, proxy, per-provider adapters). See `app/INTERCEPT.md` |
| `app/extratunnel/switch.py`, `stance.py`, `protection.py` | Connect and Disconnect; Observe, Protect, Enforce; what gets swapped. See `app/SWITCH.md` |
| `app/extratunnel/guard/` | Refusing AI traffic that goes around the gateway. See `app/GUARD.md` |
| `app/extratunnel/security/` | Device, network and app checks, the DNS shield, insights, the optional cloud client |
| `app/extratunnel/web/` | The web app (plain JavaScript and CSS, no build step) |
| `app/extratunnel/team.py`, `fleet.py`, `oidc.py`, `scim.py`, `destinations.py` | Teams: policies, enrollment, single sign-on, provisioning, outbound events |
| `app/tests/` | pytest suite; `app/tests/web/` holds `node --test` tests; `app/tests/e2e/` needs a real coding agent and isn't run in CI |
| `desktop/extratunnel_desktop/` | The installable app: window, menu-bar or tray item, gateway child process, first-run model download |
| `desktop/` | PyInstaller spec, build scripts, Windows installer script, icons |
| `docs/` | Architecture, privacy and data flows, releasing, the placeholder language |

## Conventions

- Every new source file starts with the two SPDX lines used in the files around it (`SPDX-License-Identifier: AGPL-3.0-only`).
- Add or update tests for every behaviour change. Test data is made up: fictional people ("Alex"), `example.com` addresses, reserved phone numbers (`+1 555 0100` to `0199`), test card numbers. Credential-shaped strings go only in `app/tests/` and must be obviously fake.
- A value that was sealed must never be logged, written to a receipt, sent in an event or shown outside the codebook view. Receipts and events carry counts, kinds and hashes only.
- Anything that sends data off the computer is off by default unless it is needed for the product to work, and is listed in `docs/privacy.md` and the README's "What leaves your device" table in the same pull request.
- Changes to what Connect does to a computer must be undone by Disconnect, and must be described in `app/SWITCH.md` or `app/INTERCEPT.md`.
- New dependencies: permissive licences only (MIT, BSD, Apache-2.0; LGPL only as a separate, replaceable dependency, ask first), added to `app/pyproject.toml` under the right extra, and to `NOTICE` if anything is bundled.

## Claims and wording

ExtraTunnel is a security product, so wording is part of correctness. In UI text, docs and commit messages:

- Don't write "never", "guarantee", "100%", "fully private", "nothing leaves", "unhackable" or similar absolutes about what the product does. Say what was tested, and on what.
- Say **readiness**, not compliance: the readiness map shows how a computer measures up to a law's security expectations. It isn't legal advice, and ExtraTunnel doesn't make anyone compliant or certified.
- Say plainly what leaves the computer, and keep `docs/privacy.md`, the README table and the app's Settings in step with the code.
- Plain language, short sentences, no marketing superlatives. `app/extratunnel/web/assets/js/wording.js` and its tests flag jargon in the web app.

## Pull requests

One change per pull request, tests passing, and the checklist in the pull request template. A maintainer reviews every change (see `.github/CODEOWNERS`). Contributors sign the CLA once.
