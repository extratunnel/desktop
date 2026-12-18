<!-- readme:hero -->
<div align="center">

<!-- art:start -->
<p align="center">
<a href="https://extratunnel.ai/?utm_source=github&utm_medium=readme&utm_campaign=desktop"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/hero.svg"><img alt="ExtraTunnel Shield for Mac: Your Mac, checked. Your prompts, sealed. Device, network and app checks, plus an AI shield that seals private details before they reach AI tools." src=".github/readme/light/hero.svg" width="100%"></picture></a>
</p>
<!-- art:end -->

**An open-source security app for your computer: it checks your device and network, blocks phishing and trackers with a DNS shield, and seals names, IDs and secrets on your computer before a prompt reaches an AI, then puts the real values back in the answer.**

<!-- art:start -->
<p align="center">
<a href="https://extratunnel.ai/download?utm_source=github&utm_medium=readme&utm_campaign=desktop"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/btn-download.svg"><img alt="Download for Mac" src=".github/readme/light/btn-download.svg" height="44"></picture></a>
<a href="#build-from-source"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/btn-source.svg"><img alt="Build from source" src=".github/readme/light/btn-source.svg" height="44"></picture></a>
<a href="https://extratunnel.ai/contact-sales?utm_source=github&utm_medium=readme&utm_campaign=desktop"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/btn-companies.svg"><img alt="For companies" src=".github/readme/light/btn-companies.svg" height="44"></picture></a>
</p>

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/screens.svg"><img alt="Screenshots: Seal text, Stand-ins before it goes to an AI; AI calls, Which apps reach AI services; Receipts, Signed proof of what was sealed. Sample data." src=".github/readme/light/screens.svg" width="100%"></picture>
</p>
<!-- art:end -->

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-0c0c0d.svg)](LICENSE)
[![CI](https://github.com/extratunnel/desktop/actions/workflows/ci.yml/badge.svg)](https://github.com/extratunnel/desktop/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/extratunnel/desktop?include_prereleases&label=release&color=ff5a1f)](https://github.com/extratunnel/desktop/releases)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-0c0c0d.svg)](#build-from-source)

[Download](https://extratunnel.ai/download?utm_source=github&utm_medium=readme&utm_campaign=desktop) · [Build from source](#build-from-source) · [How it works](#how-it-works) · [What leaves your device](#what-leaves-your-device) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

</div>

<!-- readme:h:what-it-does -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-what-it-does.svg"><img alt="What it does: Checks for the computer. A seal for your prompts." src=".github/readme/light/h-what-it-does.svg" width="100%"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/features.svg"><img alt="What it does: Device checks: Disk encryption, firewall, updates and more, biggest gain first.; Network: Wi-Fi, DNS answers and secure connections, checked for tampering.; Apps and files: What is installed, what runs at login and what looks risky.; Identity: Leaked-password check with k-anonymity.; AI shield: Prompts are sealed on the Mac before they reach AI tools.; Receipts: A signed record of what was sealed: counts and types, not values." src=".github/readme/light/features.svg" width="100%"></picture>
<!-- art:end -->
<a id="what-it-does"></a><!-- art:heading ## What it does -->

ExtraTunnel is one app with two halves: device security, and a privacy gateway for the AI tools you already use. It runs on your computer, and an account is optional.

| Area | What it does |
| --- | --- |
| **Device checks** | Disk encryption, firewall, Gatekeeper and SIP (macOS), Defender (Windows), screen lock, pending updates, open ports, start-up items, risky apps and browser extensions, and secrets left in files. Each with a plain fix |
| **Network** | Risky Wi-Fi, changed DNS answers, interception of secure connections, proxies; an optional scan for unknown devices on your network (off by default) |
| **DNS shield** | Blocks listed phishing, malware, scam and tracker domains for every app on the computer, and puts your DNS settings back when you turn it off |
| **AI shield (the gateway)** | Press **Connect** once. Requests from AI tools (coding agents, SDKs, desktop apps and, with the [browser extension](https://github.com/extratunnel/browser-extension), ChatGPT, Claude and Gemini) pass through a local gateway that swaps private values for realistic stand-ins and puts the real values back in the answer. You choose how much is swapped, from secrets and ID numbers only (the default) up to everything |
| **Seal text** | Paste anything, see what was found and what the AI will see, and copy the sealed text |
| **Insights and readiness** | A security score, trends, and a readiness map that shows how the computer measures up to the security expectations of privacy laws and frameworks (readiness, not legal advice) |
| **Receipts** | A numbered, signed record of every request that passed the gateway: counts and kinds of what was sealed, not the values |
| **Teams (optional)** | One install can act as a company console: policies per group, enrollment codes for laptops, single sign-on (OIDC), SCIM, and value-free events to a SIEM or Slack |

<p align="center">
<img src="docs/images/desktop-seal.png" width="820" alt="The Seal text page: a made-up message with a name, email, phone number and card number, and the same message as the AI will see it, with stand-ins">
</p>

The screenshots show made-up data.

<!-- readme:h:install -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-install.svg"><img alt="Install: Get the app." src=".github/readme/light/h-install.svg" width="100%"></picture>
<!-- art:end -->
<a id="install"></a><!-- art:heading ## Install -->

- **Preview builds:** [extratunnel.ai/download](https://extratunnel.ai/download?utm_source=github&utm_medium=readme&utm_campaign=desktop) has the macOS disk image (Apple silicon) and the Windows installer.
- **From source:** see [Build from source](#build-from-source). You can run the gateway and its web app with Python alone, or build the installable app yourself.

<!-- readme:cta -->
<!-- art:start -->
<p>
<a href="https://extratunnel.ai/contact-sales?utm_source=github&utm_medium=readme&utm_campaign=desktop"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/btn-talk.svg"><img alt="Talk to us" src=".github/readme/light/btn-talk.svg" height="44"></picture></a>
<a href="https://extratunnel.ai/get-demo?utm_source=github&utm_medium=readme&utm_campaign=desktop"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/btn-backtest.svg"><img alt="Back-test your files" src=".github/readme/light/btn-backtest.svg" height="44"></picture></a>
</p>
<!-- art:end -->

<!-- readme:h:build-from-source -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-build-from-source.svg"><img alt="Build from source: Read it, build it, run it." src=".github/readme/light/h-build-from-source.svg" width="100%"></picture>
<!-- art:end -->
<a id="build-from-source"></a><!-- art:heading ## Build from source -->

You need **Python 3.10 or later** (3.12 recommended) and [uv](https://docs.astral.sh/uv/). macOS is the main development platform; Windows builds run in CI.

**Run the tests:**

```sh
git clone https://github.com/extratunnel/desktop.git
cd desktop/app
uv run --python 3.12 --extra dev pytest -q
```

The switch and the DNS shield are tested against a pretend machine, so the tests don't change your computer's settings. A few tests are skipped on purpose (live services, other operating systems).

**Run the gateway and web app from source:**

```sh
cd app
sh scripts/install.sh --detector      # once: creates app/.venv
.venv/bin/extratunnel serve           # then open http://localhost:8787
```

The first account you create becomes the admin. `extratunnel switch status` shows what Connect would change; `EXTRATUNNEL_SWITCH_SYSTEM=sandbox` makes the switch work on a pretend machine.

**Build the installable app:**

```sh
uv venv --python 3.12 app/.venv
uv pip install --python app/.venv/bin/python -e "app[detector,mcp,dev,desktop]"
sh desktop/build-macos.sh                     # macOS: desktop/dist/ExtraTunnel.app and the .dmg
```

On Windows, `powershell -ExecutionPolicy Bypass -File desktop\build-windows.ps1` (needs Inno Setup 6). To bundle the browser extension into the app, clone the [browser-extension](https://github.com/extratunnel/browser-extension) repository into `extension/` first (`git clone https://github.com/extratunnel/browser-extension.git extension`); without it the app is built without the extension. Details: [desktop/README.md](desktop/README.md).

<!-- readme:h:how-it-works -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-how-it-works.svg"><img alt="How it works: On the device first." src=".github/readme/light/h-how-it-works.svg" width="100%"></picture>
<!-- art:end -->
<a id="how-it-works"></a><!-- art:heading ## How it works -->

```
                                  Your computer
 ┌────────────────────────────────────────────────────────────────────────┐
 │  AI tools: coding agents, SDKs, desktop chat apps, browser extension    │
 │        │  Connect points them at the gateway (by address or proxy)      │
 │        ▼                                                                │
 │  gateway (Python, FastAPI) on 127.0.0.1                                 │
 │   detect ─► seal (stand-ins) ─► receipt ─────────────┐                  │
 │                                                      │ sealed request   │
 │   restore ◄────────────────────────── answer ◄───────┤                  │
 │   codebook: the real values, encrypted, on this computer                │
 │                                                      │                  │
 │  security engine: device, network and app checks, DNS shield            │
 │  web app (the window) · menu-bar or tray item · paired phones           │
 └──────────────────────────────────────────────────────┼──────────────────┘
                                                        ▼
                                 the AI provider your tool already uses
                                 (with your own key or account)
```

- `app/`: the gateway, the sealing engine, the security engine and the web app, as one Python package (`extratunnel`) with an `extratunnel` command. Start with [app/README.md](app/README.md); then [SWITCH.md](app/SWITCH.md) (what Connect changes), [INTERCEPT.md](app/INTERCEPT.md) (opening AI traffic on this computer), [GUARD.md](app/GUARD.md) (refusing AI traffic that goes around the gateway) and [PHONES.md](app/PHONES.md) (pairing phones).
- `desktop/`: the installable app around `app/`: the window, the menu-bar item (macOS) or tray icon (Windows), the gateway as a child process, the first-run download of the name model, and the PyInstaller and Inno Setup builds. See [desktop/README.md](desktop/README.md).
- Detection combines exact rules (key formats, card and ID check digits, labels) with an optional on-device name model. The placeholder language that tells the AI how to treat stand-ins is in [docs/placeholder-language.md](docs/placeholder-language.md).

More in [docs/architecture.md](docs/architecture.md).

<!-- readme:h:what-leaves-your-device -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-what-leaves-your-device.svg"><img alt="What leaves your device: Short, specific, and written down." src=".github/readme/light/h-what-leaves-your-device.svg" width="100%"></picture>
<!-- art:end -->
<a id="what-leaves-your-device"></a><!-- art:heading ## What leaves your device -->

Sealing and the device checks run on your computer. This is everything the app sends, matching the [privacy policy](https://extratunnel.ai/legal/privacy?utm_source=github&utm_medium=readme&utm_campaign=desktop):

| What | Where to | When |
| --- | --- | --- |
| AI requests from your tools, **after sealing** | The AI provider each tool already uses (OpenAI, Anthropic, Google and others), with your own key or account | While connected. The real values stay in the encrypted codebook on your computer. What is swapped depends on the level you choose; at the default level only secrets and ID numbers are |
| Your IP address, when fetching the threat list | `api.extratunnel.ai` | About every 12 hours. On by default; can be turned off in Settings. Nothing about your computer is sent |
| Your IP address, during network checks | DNS lookups of well-known names (such as `www.apple.com`, `github.com`, `www.wikipedia.org`), the same names asked of Cloudflare's `1.1.1.1` over HTTPS, and HTTPS connections to four of those sites | About every 30 minutes, to spot changed DNS answers and intercepted connections |
| DNS questions from your apps | Your network's own DNS servers (`1.1.1.1` only if none can be read) | While the DNS shield is on. Not through ExtraTunnel |
| A request for pending updates | Apple (`softwareupdate`) or Windows Update | About every 6 hours |
| Your IP address, when downloading the name model | Hugging Face (`huggingface.co`) | Once, on first launch of the desktop app |
| Your phone number, name and email | `api.extratunnel.ai` | Only if you choose to sign in |
| Platform, model, OS version, app version, a device name and an install ID | `api.extratunnel.ai` | Only when signed in. The name is generic ("MacBook Pro") unless you turn on the option to send your computer's own name |
| Pass or fail per check, and the score | `api.extratunnel.ai` | Only when signed in **and** you turn on sharing in Settings (off by default); then every 30 minutes |
| Value-free activity events (who, which tool, counts per kind, verdict) | A company console your admin runs, and the SIEM or chat tools your admin connects | Only if the computer joins a company console with an enrollment code, or an admin sets up a destination |
| Status and pairing | Your phone, on your local network | Only after you pair a phone |

No analytics or advertising SDKs are in the app. Details and the code behind each row: [docs/privacy.md](docs/privacy.md).

<!-- readme:h:status-and-roadmap -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-status-and-roadmap.svg"><img alt="Status and roadmap: What works today, and what is next." src=".github/readme/light/h-status-and-roadmap.svg" width="100%"></picture>
<!-- art:end -->
<a id="status-and-roadmap"></a><!-- art:heading ## Status and roadmap -->

**Preview (0.9.x).** Built by a small team.

- **Tested:** about 1,100 automated tests on every change (macOS and Windows in CI), including the switch against a pretend machine and recorded traffic from the supported AI providers; the macOS app by hand on Apple silicon; a real coding agent working through the gateway with planted made-up values. Detection accuracy is measured in the open [benchmark](https://github.com/extratunnel/bench).
- **Not done yet:** an independent security audit; Developer ID signing and notarisation for macOS builds (see [desktop/RELEASING.md](desktop/RELEASING.md)); Intel Mac builds; Linux packaging; reading managed preferences from device management by itself; checks of signed-in ChatGPT, Claude and Gemini on the live sites, whose private formats can change at any time.
- **Coming:** the email breach check (needs a breach-data provider), and support for the hardware ExtraTunnel Key, which is in design.

ExtraTunnel lowers the risk of private data reaching an AI; it can't remove it. Programs that ignore both the system proxy and the proxy variables are neither sealed nor blocked. See [CHANGELOG.md](CHANGELOG.md).

<!-- readme:h:what-are-we-selling -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-what-are-we-selling.svg"><img alt="What are we selling?: Free apps. Paid help for companies." src=".github/readme/light/h-what-are-we-selling.svg" width="100%"></picture>
<!-- art:end -->
<a id="what-are-we-selling"></a><!-- art:heading ## What are we selling? -->

ExtraTunnel is **open core**, and we'd rather say so plainly:

- **Free:** this app, the Android app, the browser extension and the benchmark, under the AGPL-3.0. Use them, change them, ship your changes under the same licence.
- **Paid:** [ExtraTunnel Cloud](https://extratunnel.ai/pricing?utm_source=github&utm_medium=readme&utm_campaign=desktop) for teams (hosted API, console, team policies, fleet reports and support), and a [commercial licence](COMMERCIAL-LICENSE.md) for companies that want to embed ExtraTunnel in a closed product or can't accept the AGPL. The Cloud's code is open too ([extratunnel/cloud](https://github.com/extratunnel/cloud)), so you can run it yourself.

There are no ads, and we don't sell data. The app works without an account.

<!-- readme:h:extratunnel-repositories -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-extratunnel-repositories.svg"><img alt="ExtraTunnel repositories: Five repos, one idea." src=".github/readme/light/h-extratunnel-repositories.svg" width="100%"></picture>
<!-- art:end -->
<a id="extratunnel-repositories"></a><!-- art:heading ## ExtraTunnel repositories -->

| Repository | What it is |
| --- | --- |
| [shield-android](https://github.com/extratunnel/shield-android) | The Android app |
| **[desktop](https://github.com/extratunnel/desktop)** | This app: Mac and Windows, and the sealing engine and gateway |
| [browser-extension](https://github.com/extratunnel/browser-extension) | Seals chats in ChatGPT, Claude and Gemini through this gateway |
| [cloud](https://github.com/extratunnel/cloud) | ExtraTunnel Cloud: the API and console on Cloudflare Workers, self-hostable |
| [bench](https://github.com/extratunnel/bench) | The detection benchmark and its held-out data |

<!-- readme:h:contributing -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-contributing.svg"><img alt="Contributing: Help us catch more." src=".github/readme/light/h-contributing.svg" width="100%"></picture>
<!-- art:end -->
<a id="contributing"></a><!-- art:heading ## Contributing -->

New detectors, country formats, AI-provider adapters, checks and fixes are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md); AI coding agents read [AGENTS.md](AGENTS.md). Before your first pull request is merged you sign the [Contributor Licence Agreement](CLA.md) by replying to the CLA bot: you keep your copyright, and ExtraTunnel may offer your contribution under the AGPL-3.0 and under its commercial licence. Everyone follows the [Code of Conduct](CODE_OF_CONDUCT.md).

<!-- readme:h:security -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-security.svg"><img alt="Security: Found a hole? Tell us privately." src=".github/readme/light/h-security.svg" width="100%"></picture>
<!-- art:end -->
<a id="security"></a><!-- art:heading ## Security -->

Found a vulnerability? Please don't open a public issue. Report it privately through [GitHub](https://github.com/extratunnel/desktop/security/advisories/new) or email **someet@extratunnel.ai**. We confirm within 3 working days. See [SECURITY.md](SECURITY.md).

<!-- readme:h:license -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-license.svg"><img alt="License: AGPL-3.0, or a commercial licence." src=".github/readme/light/h-license.svg" width="100%"></picture>
<!-- art:end -->
<a id="license"></a><!-- art:heading ## License -->

- **Code:** [GNU Affero General Public License v3.0 only](LICENSE). If you run a changed version as a network service, offer its source to its users.
- **Commercial licence:** for closed products and enterprise terms, see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) or email someet@extratunnel.ai.
- **Docs and screenshots:** [CC BY 4.0](LICENSE-docs).
- **Third-party material** (dictionaries, word lists, Apache ECharts, flag icons, the Inter font and others) keeps its own licence: see [NOTICE](NOTICE).

<!-- readme:h:trademarks-and-forks -->
<!-- art:start -->
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/h-trademarks-and-forks.svg"><img alt="Trademarks and forks: Fork the code, not the name." src=".github/readme/light/h-trademarks-and-forks.svg" width="100%"></picture>
<!-- art:end -->
<a id="trademarks-and-forks"></a><!-- art:heading ## Trademarks and forks -->

Forks are welcome. "ExtraTunnel", the logo and the app icons are trademarks and aren't covered by the licences above, so **a fork you distribute needs its own name, icon and bundle identifier**, and should point at its own servers (`EXTRATUNNEL_CLOUD_URL`, or `DEFAULT_URL` in `app/extratunnel/security/cloud.py`). [CONTRIBUTING.md](CONTRIBUTING.md#forks-and-rebranding) lists the places to change, and [TRADEMARKS.md](TRADEMARKS.md) has the full policy. "Based on ExtraTunnel" is fine.

<!-- readme:footer -->
<!-- art:start -->
<a href="https://extratunnel.ai/?utm_source=github&utm_medium=readme&utm_campaign=desktop"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/dark/footer.svg"><img alt="ExtraTunnel. Your Mac, checked. Your prompts, sealed. extratunnel.ai" src=".github/readme/light/footer.svg" width="100%"></picture></a>
<!-- art:end -->
