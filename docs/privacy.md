# Privacy and data flows

This page lists every connection the desktop app makes, what it sends, and the code that makes it. It matches the README's "What leaves your device" table and the [privacy policy](https://extratunnel.ai/legal/privacy?utm_source=github&utm_medium=readme&utm_campaign=desktop). If you find a connection that isn't listed here, please [report it](../SECURITY.md): we treat it as a bug.

## On the computer only

The real values behind stand-ins (in an encrypted codebook per conversation), receipts, the results of device and network checks, the list of your apps and extensions, your DNS history (kept 7 days, can be cleared), and the accounts of the people who use this install.

## Connections

Paths are under `app/extratunnel/` unless they start with `desktop/`.

| Connection | What is sent | When | Code |
| --- | --- | --- | --- |
| The AI provider your tool uses | Your tool's request **after sealing**, with your own key or account | While connected, for each AI request. At the default level only secrets and ID numbers are swapped; you choose the level | `tunnel.py`, `gateway.py`, `intercept/` |
| Threat list, `GET api.extratunnel.ai/v1/intel/domains` | Your IP address and the version you have | About every 12 hours. On by default (`intel`); can be turned off in Settings | `security/cloud.py` (`intel_domains`), `security/routes.py` |
| Network checks | DNS lookups of well-known names; the same names asked of `1.1.1.1` over DNS-over-HTTPS; HTTPS connections to `www.apple.com`, `www.wikipedia.org`, `github.com`, `www.cloudflare.com` | About every 30 minutes | `security/net.py`, `security/engine.py` |
| Network scan | Pings and Bonjour queries on your local network | Only if you turn on the network scan (off by default), every 15 minutes | `security/engine.py` |
| DNS shield upstream | DNS questions that aren't blocked | While the DNS shield is on. To your network's DNS servers, or `1.1.1.1` only when none can be read | `security/dnsshield.py` |
| Pending updates | The operating system's own update check (`softwareupdate -l`, Windows Update) | About every 6 hours | `security/mac.py`, `security/win.py` |
| Name model, `huggingface.co` | Your IP address; downloads the model files. The weights aren't in this repository or the installers: they come from the model repositories (`gravitee-io/bert-small-pii-detection`, `Xenova/bert-base-NER-uncased`), whose licences apply (see NOTICE) | First launch of the desktop app, unless the model is already there or `EXTRATUNNEL_DESKTOP_MODELS=none` | `desktop/extratunnel_desktop/models.py`, `engine/detect/pull.py` |
| Sign-in, `api.extratunnel.ai/v1/auth/*` | Your phone number and code; your name, email and email code | Only if you choose to sign in | `security/cloud.py` |
| Device registration, `POST /v1/devices` | Platform, model, OS version, app version, a device name and a random install ID. The name is generic ("MacBook Pro") unless you turn on `device_name` | Only when signed in | `security/cloud.py` (`register_device`), `security/routes.py` |
| Posture, `POST /v1/devices/<id>/posture` | Pass or fail per check, the score and the app version | Only when signed in and you turn on sharing (`posture`, off by default); every 30 minutes | `security/cloud.py` (`report_posture`) |
| Breach check, `POST /v1/breach/email` | Your sign-in token; the server checks the verified email it holds | Only when you start it while signed in. Answers "not available" until the server has a breach-data provider | `security/cloud.py` (`breach_check`) |
| Company console | Pull: your policy. Push: value-free activity events (who, device, tool, host, counts per kind, verdict) | Only after this computer joins a console with an enrollment code; every 30 seconds | `fleet.py` |
| Event destinations | Value-free events (webhook, Splunk HEC, syslog, Slack, Teams) | Only if an admin sets up a destination | `destinations.py` |
| Company sign-in and provisioning | OpenID Connect sign-in; SCIM requests come in from your identity provider | Only if an admin sets them up | `oidc.py`, `scim.py` |
| Paired phones | Status, pairing, the proxy auto-config file and the certificate, on your local network | Only after you pair a phone | `phones.py` |
| ExtraTunnel Cloud URL | All `api.extratunnel.ai` calls go to `EXTRATUNNEL_CLOUD_URL` if set | Always | `security/cloud.py` |

## Not in the app

- No analytics, crash-reporting or advertising SDKs.
- Sealed values aren't logged, aren't written to receipts and aren't sent in events.
- No background upload of files, documents, browsing or the contents of your apps.

## Keeping this page true

A pull request that adds a network call updates, in the same change: this page, the README's "What leaves your device" table, and the app's Settings text. Reviewers check all three.
