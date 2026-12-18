# Architecture

The desktop app is one Python package, `extratunnel` (in `app/`), wrapped as an installable program by `extratunnel_desktop` (in `desktop/`). The same frozen program plays every part, chosen by its arguments: the app with its window, the gateway, and the `extratunnel` command line.

## Processes

```
ExtraTunnel                                  the app: window, menu-bar item or tray icon, one copy per data folder
 └── ExtraTunnel serve --guard               the gateway (FastAPI on 127.0.0.1:8787) and the tunnel's proxy (8788)
      └── ExtraTunnel -I -B …/_runner.py     table analysis, when used: no network, no writes
```

The gateway is a child of the app: it starts and stops with it, and restarts up to three times in ten minutes if it crashes. Ports move to 8797/8798 (and so on) if another program holds them. Details: [desktop/README.md](../desktop/README.md).

## What happens to a request

```
 AI tool ──► gateway ──► detect ──► seal ──► receipt ──► AI provider
                          │          │                       │
                          │          └─ codebook (encrypted, │
                          │             on this computer)    │
 AI tool ◄── restore ◄────┴──────────────────────────────────┘
```

1. **Reach.** Connect points AI tools at the gateway by address (base-URL settings and environment variables), or, as an option, through a proxy with a certificate that is limited to AI hosts. Chat websites are covered through the [browser extension](https://github.com/extratunnel/browser-extension), or opened per site. What Connect changes and how Disconnect undoes it: [app/SWITCH.md](../app/SWITCH.md) and [app/INTERCEPT.md](../app/INTERCEPT.md).
2. **Detect** (`app/extratunnel/engine/`). Exact rules confirm secrets and ID numbers by format, check digit or label. An optional on-device name model (ONNX, downloaded on first launch) finds names. The **protection level** decides which kinds are swapped: Essentials (the default: secrets, cards, ID numbers), Personal details, Business details, or Everything.
3. **Seal.** Each value becomes a stand-in of the same shape, stable across a conversation, so the AI can still reason about it. When something was swapped, a short rulebook (the [placeholder language](placeholder-language.md)) is added to the request.
4. **Stance** (`stance.py`). Observe sends requests as written and records what would have been sealed; Protect (the default) seals and never refuses; Enforce also refuses AI traffic that skips the gateway and requests that fail a check ([app/GUARD.md](../app/GUARD.md)).
5. **Receipt** (`receipts.py`). A numbered, signed record with counts, kinds and hashes, never the values.
6. **Restore.** The answer, streamed or not, has the stand-ins swapped back for the real values before your tool sees it.

Supported wire formats include the Anthropic Messages API, OpenAI Chat Completions and Responses, Gemini, and the OpenAI-compatible APIs of many other providers (`intercept/routes.py`).

## The security engine

`app/extratunnel/security/` runs the device, network and app checks on a schedule (settings every 5 minutes, network tests every 30, apps every hour, updates every 6 hours), the DNS shield, the score and insights, and the optional ExtraTunnel Cloud client. macOS and Windows specifics are in `mac.py` and `win.py`. Anything that sends data or scans beyond the computer starts off, except the public threat-list download.

## The web app

`app/extratunnel/web/` is plain HTML, CSS and JavaScript served by the gateway, with no build step. The desktop window shows it in WKWebView (macOS) or WebView2 (Windows). Apache ECharts draws the charts.

## Teams

One install can act as a company console. `team.py` holds roles, groups and policies; `fleet.py` lets laptops enroll with a code, pull their policy and push value-free events; `oidc.py`, `scim.py` and `destinations.py` connect it to the company's sign-in, provisioning and SIEM.

## Phones

A paired phone reaches a phone link on this computer and a phone proxy that seals its AI calls with this computer's rules and receipts. See [app/PHONES.md](../app/PHONES.md) and the [Android app](https://github.com/extratunnel/shield-android).

## Data on disk

Everything lives in `~/.extratunnel/` (Windows: `%USERPROFILE%\.extratunnel\`; `EXTRATUNNEL_HOME` moves it): accounts, the encrypted codebooks, receipts, keys, the device certificate and its key, and the name model. The Cloud sign-in token is kept in the system keychain.
