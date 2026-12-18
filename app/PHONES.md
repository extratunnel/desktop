# Phones: one switch on Android and iPhone

ExtraTunnel covers every surface that talks to AI. On a computer the gateway runs on the computer. A phone cannot run the gateway, so the phone app works like a VPN client (the way Cloudflare WARP does): one switch points the phone's AI traffic at an ExtraTunnel gateway it is **paired** with. Today that gateway is the user's own Mac or Windows PC on the same Wi-Fi ("Add a phone" shows a QR code). Later it can be a hosted gateway: the phone app only stores a base address, so a cloud gateway that answers the same `/phone/v1` routes over HTTPS needs no app change.

**Status, 27 November 2026: new. Nothing here has run on a real phone yet.** The Android app is tested in the emulator only, and the iOS app is built in CI only. "What was tested" at the end says exactly what ran.

## How it works

```
phone (VPN-style switch)                         your computer (the gateway)
  Android VpnService / iOS packet tunnel           phone link  0.0.0.0:<gateway port + 2>   (8789)  pairing, status, PAC, certificate
  sets only a proxy rule (PAC):         ───────►   phone proxy 0.0.0.0:<gateway port + 3>   (8790)  seals AI calls from paired phones
  AI hosts -> phone proxy, the rest -> direct
```

- The phone app does **not** carry other traffic. Its tunnel has no routes; it exists so the system proxy rule (the PAC file) applies and so the phone shows the VPN key / VPN badge, a "Connected" notification and a timer.
- The phone proxy opens (seals) an AI call only for a **paired phone that is connected**: the gateway knows the phone's current address from its last status check (a lease, renewed by every `GET /phone/v1/status`, kept for 5 minutes). Anything else from that address is relayed byte for byte. Unpaired devices get the same treatment as Guard gives other devices: catalogued AI hosts relayed, nothing opened, nothing else relayed.
- If a phone app refuses the ExtraTunnel certificate (it pins, or on Android it does not accept user certificates), that host is remembered for that phone for 24 hours and relayed unread from then on, so the app keeps working. Under Enforce it is refused instead.
- **Android:** only browsers go through the tunnel by default (Chrome, Edge, Brave, Samsung Internet, Firefox, Opera, DuckDuckGo, Vivaldi), chosen with `addAllowedApplication`. Android apps do not trust a certificate the user installed, so the ChatGPT, Claude and Gemini apps are left out (and keep working) and the app says so plainly.
- **iPhone:** a certificate the user installs and turns on in Settings > General > About > Certificate Trust Settings is trusted by every app that does not pin. The tunnel applies to the whole phone.

## The pairing code (QR)

```
extratunnel://pair?v=1&gw=<base address, URL-encoded>&code=<8 characters>&name=<computer name, URL-encoded>&fp=<SHA-256 of the certificate, hex>
```

Example: `extratunnel://pair?v=1&gw=http%3A%2F%2F192.168.1.20%3A8789&code=K7QM4XRT&name=Alex%E2%80%99s%20MacBook%20Pro&fp=ab12…`

The code is 8 characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789` (no 0/O, 1/I/L), shown as `K7QM-4XRT`; a dash or space typed by the user is ignored. It works once and for 10 minutes. The same screen shows the address and the code for typing in by hand.

## Phone routes (`/phone/v1`, on the phone link)

All bodies are JSON. Errors are `{"error": "<plain sentence>", "code": "<word>"}` with a 4xx status. A phone sends `Authorization: Bearer <token>` on every route marked *device*.

| Route | Who | Body / answer |
| --- | --- | --- |
| `GET /phone/v1/hello` | anyone | `{"ok": true, "name": "Alex's MacBook Pro", "kind": "computer", "version": "0.9.0", "phone_api": 1}` |
| `POST /phone/v1/pair` | anyone with a code | in: `{"code", "name": "Pixel 9", "platform": "android"\|"ios", "model": "Pixel 9 · Android 16"}`. out: `{"device_id", "token", "gateway": {"name", "kind"}, "ca": {"pem", "sha256", "name", "mobileconfig_url"}, "pac_url", "proxy": {"host", "port"}}`. Errors: `bad_code` (wrong or used), `expired` |
| `POST /phone/v1/connect` | device | `{}` -> the status (below), now `connected: true` with a fresh `since` |
| `POST /phone/v1/disconnect` | device | `{}` -> the status with `connected: false` |
| `GET /phone/v1/status?after=<n>` | device | the status. Also renews the lease while connected. Poll every 5 s with the app open, every 15–30 s in the background |
| `GET /phone/v1/proxy.pac?t=<token>` | device (token in the query: the system fetches it) | the PAC file. Not paired or unpaired since: every host `DIRECT` |
| `GET /phone/v1/ca.pem` | anyone | the certificate, `application/x-x509-ca-cert` |
| `GET /phone/v1/ca.mobileconfig` | anyone | an Apple profile with only that certificate (`com.apple.security.root`) |
| `POST /phone/v1/device` | device | `{"name": "Work Pixel"}` renames the phone on the computer too -> the status. `POST /phone/v1/connect` takes the same `name` |
| `DELETE /phone/v1/device` | device | unpair this phone. `{"ok": true}` |

`401` with `code: "unpaired"` means the computer forgot this phone (removed in the computer's app): the phone app goes back to its first screen and says "<computer name> removed this phone."

### The status

```json
{
  "connected": true,
  "since": 1764230400,
  "now": 1764234000,
  "state": "on",
  "headline": "Connected",
  "sub": "AI calls from this phone's browsers are sealed by Alex's MacBook Pro.",
  "gateway": {"name": "Alex's MacBook Pro", "kind": "computer", "stance": "protect", "stance_name": "Protect", "sandbox": false},
  "certificate": {"sha256": "ab12…", "seen_trusted": true},
  "session": {"requests": 12, "kept": 40, "blocked": 0, "passed": 1},
  "today": {"requests": 30, "kept": 95, "blocked": 0},
  "events": [{"n": 7, "ts": 1764233990, "app": "Chrome", "host": "chatgpt.com", "verdict": "sealed", "kept": 3}],
  "last": 7,
  "skipped": [{"host": "api.openai.com", "why": "The app did not accept the certificate, so it is passed through unread."}]
}
```

- `state`: `on` (connected and sealing), `needs` (connected, but something needs the user: `sub` says what, e.g. the certificate has not been seen trusted yet), `off`.
- `since`: when this phone connected, in seconds since 1970. Every app shows the running time from it ("Connected · 1:04:12"). `now` is the computer's clock so a phone with a wrong clock still counts right: elapsed = `now - since` at fetch time, then counted locally.
- `session` counts since `since`. `today` counts since local midnight on the computer. Both count this phone only.
- `events`: newest last, at most 20, only those with `n > after` (`n` counts this computer's phone events, so keep `last` and send it back as `after`). Counts and names only, never a value. A call to an AI host that was relayed unread (no chat site chosen for it on the computer, or the app refused the certificate) shows as `passed`, at most once a minute per host, and counts in `session.passed`, not in `requests`.
- `certificate.seen_trusted`: true once a sealed request from this phone has completed its handshake.

## Computer routes (the web app and the desktop apps, signed in, on 127.0.0.1)

| Route | Who | |
| --- | --- | --- |
| `GET /api/phones` | signed-in | `{"enabled", "listening": {"api": "http://192.168.1.20:8789", "proxy": "192.168.1.20:8790", "addresses": [...]}\|null, "error", "devices": [{"id", "name", "platform", "model", "paired_at", "last_seen", "connected", "since", "address", "session": {...}, "today": {...}}]}` |
| `POST /api/phones/enable` | admin, `X-ET: 1` | `{"on": true\|false}` starts or stops the phone link and phone proxy |
| `POST /api/phones/pair` | admin, `X-ET: 1` | turns the phone link on if needed and makes a code: `{"code", "code_display", "expires", "link", "qr_svg", "address"}` |
| `DELETE /api/phones/<id>` | admin, `X-ET: 1` | unpair |

## Look and feel (every surface)

One system, the website's palette (`website/public/assets/site.css`), dark first with a light theme that follows the phone:

| token | dark | light | meaning |
| --- | --- | --- | --- |
| bg | `#09090a` | `#f4f3ef` | |
| surface / surface-2 | `#111113` / `#19191c` | `#ffffff` / `#eceae4` | |
| line | `rgba(255,255,255,.10)` | `rgba(12,12,13,.10)` | |
| ink / muted / dim | `#f4f3ef` / `#9b9a95` / `#66655f` | `#0c0c0d` / `#5d5c58` / `#98978f` | |
| accent | `#ff5a1f` | `#ff5a1f` | the brand, the switch knob when off |
| raw (a real value, stays with you) | `#ff7d48` | `#d2440c` | |
| seal (a stand-in, what leaves) | `#8ab8ff` | `#1d5fe0` | |
| ok (connected) | `#5ad98c` | `#12803c` | |

Typeface Switzer (400/500/600, in `app/extratunnel/web/assets/fonts`). Words: "Connected", "Not connected", "Needs you", "Connecting…". Counts: "12 requests sealed", "40 details kept". Time: `h:mm:ss` under an hour shows `mm:ss`.

## Run it (developers)

```
cd app
EXTRATUNNEL_HOME=/tmp/et-phones EXTRATUNNEL_SWITCH_SYSTEM=sandbox .venv/bin/extratunnel serve --guard --port 18787 --guard-port 18788
EXTRATUNNEL_HOME=/tmp/et-phones .venv/bin/extratunnel phones --gateway http://127.0.0.1:18787 pair    # QR in the terminal, the address and the code
EXTRATUNNEL_HOME=/tmp/et-phones .venv/bin/extratunnel phones --gateway http://127.0.0.1:18787 list
```

The phone link then listens on `0.0.0.0:18789` and the phone proxy on `0.0.0.0:18790` (the guard port + 1 and + 2; `EXTRATUNNEL_PHONE_PORT` moves both). The address phones are told is this computer's LAN address (`EXTRATUNNEL_PHONE_ADDRESS` overrides it). Phones stay on across restarts once paired (`extratunnel phones off` stops listening; paired phones stay paired). On a Mac the first listen may make macOS ask whether to accept incoming connections: say Allow, or phones cannot reach it.

An Android emulator reaches the computer at its LAN address too (use that, not `10.0.2.2`: traffic to `10.0.2.2` arrives from `127.0.0.1` and is treated as this computer's own).

## What was tested

See the end of `mobile/README.md`.
