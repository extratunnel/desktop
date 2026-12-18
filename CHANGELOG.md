# Changelog

All notable changes to the ExtraTunnel desktop app (macOS and Windows) and its gateway. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow `version` in `app/pyproject.toml`.

## [Unreleased]

- First public release of the source, as its own repository.

## [0.9.4] - 2026-12-18

### Changed
- Device check-ins to ExtraTunnel Cloud are off by default and sent only when you turn them on. The device name sent is generic ("MacBook Pro") unless you choose to send your computer's own name.
- The network scan for other devices is off by default; only a passive check of the router runs unless you opt in.
- The DNS shield falls back to the network's own DNS servers, puts the saved settings back when it stops, and warns when the fallback came from another network. DNS history is kept 7 days and can be cleared.
- Connecting the AI shield shows what will change on the computer and asks first.
- The check for secrets left in files reads only the start of each file and stops at the first match.
- Wording: "Law readiness", not compliance; an accurate About and source line; the email breach check is marked as coming; Settings lists the connections the app makes; sign-in defaults to the US country code.

## [0.9.3] - 2026-12-18

### Changed
- The Inter font (SIL Open Font License) replaces the previous brand fonts in the web app, the security screens and the menu-bar panel.

## [0.9.2] - 2026-12-17

### Added
- **Security app**: device and network checks, the DNS shield, a security score with insights and a forecast, the readiness map, receipts, optional sign-in to ExtraTunnel Cloud, and a first-run flow.
- **AI calls** (every AI call on this computer, and the ones that skipped the gateway) and the **Seal text** pad.
- A **This computer** page.

## [0.9.1] - 2026-11-28

### Added
- **Phones**: pair a phone with a QR code; its AI calls are sealed by this computer while connected. A Devices screen, and how long each device has been connected.
- **Do no harm** defaults: Observe, Protect (the default: swap, don't refuse) and Enforce; chat-site sealing opt-in per site; the default level swaps only exact formats of secrets, cards and ID numbers; coding tools connect by address by default.
- **Teams and policies**: Owner, Manager and Member roles; groups with a policy each; a rules lab; a value-free activity log; enrollment of laptops into a company console.
- **Connectors**: webhook (HMAC), Splunk HEC, syslog (CEF), Slack and Teams alerts; OIDC sign-in with group mapping; SCIM 2.0; upstream proxy and company root certificate; deployment files for device management.
- The macOS menu-bar panel; the Windows app and installer, built and tested in CI.
- A proxy standby that keeps the proxy port answering while ExtraTunnel is closed, so apps that hold the proxy setting keep working.
- Early support for the ExtraTunnel Key (hardware in design): receipts signed on the key and approvals for requests.
- An in-app guide.

### Fixed
- Windows: the gateway is asked to stop cleanly before it is ended, so it takes the proxy setting off the computer.

## [0.9.0] - 2026-11-24

### Added
- First working build: the gateway with sealing (stand-ins, tables, signed receipts without the text), accounts, and the Anthropic, OpenAI and Gemini wire formats; Guard; the Switch (one Connect for the computer); Intercept (a device-only certificate limited to AI hosts); the web app; the macOS app.

[Unreleased]: https://github.com/extratunnel/desktop/compare/v0.9.4...HEAD
[0.9.4]: https://github.com/extratunnel/desktop/releases/tag/v0.9.4
[0.9.3]: https://extratunnel.ai/changelog?utm_source=github&utm_medium=readme&utm_campaign=desktop
[0.9.2]: https://extratunnel.ai/changelog?utm_source=github&utm_medium=readme&utm_campaign=desktop
[0.9.1]: https://extratunnel.ai/changelog?utm_source=github&utm_medium=readme&utm_campaign=desktop
[0.9.0]: https://extratunnel.ai/changelog?utm_source=github&utm_medium=readme&utm_campaign=desktop
