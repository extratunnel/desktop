# ExtraTunnel: the product

People keep using the AI tools they already use. They press Connect once. From then on, private details
are swapped out before anything reaches an AI service and put back in the answer, on this device.

**Status on 26 November 2026:** a working build, tested on one Mac. Windows has not run, and no customer
has used it. Everything below says what was run and what was not.

**Stage 1, "do no harm" (26 November 2026).** The first real use on the founder's own Mac showed the product
getting in the way of the work it is meant to protect. The defaults were changed so that it does not:

- It is set to **Protect**: values are swapped, and nothing is refused. A request that cannot be sealed is
  sent as it was written and written down. Refusing is the **Enforce** setting; **Observe** only watches.
- Connect points only the AI tools at ExtraTunnel, by address. No proxy or certificate setting goes into
  every shell, so git, npm, pip and curl do not depend on ExtraTunnel running.
- Chat websites in the browser are left alone until the owner switches one on.
- At the default level only exact formats of real secrets and identity numbers are swapped. Code is left as
  written, the rulebook is added only to a request that holds a stand-in, and pictures are sent on.
- Disconnect means off, and neither it nor Connect cuts work that is in flight.

All of this was run in the automated tests against a pretend machine and recorded providers. None of it has
been run with a real coding agent, a real browser or this Mac's real settings since the change.

## The idea in the product's words

- **The grammar** is the short rulebook the AI is given. Anyone may read it; it holds nothing private.
- **The Codebook** is the dictionary of what each sealed word really means. It is made per conversation,
  encrypted, and stays on the device.
- **Stand-ins**: agents and tools are shown realistic made-up values of the same shape in place of the real ones.
- **The Translator** swaps words on the way out and back. **The Signer** stamps every request with a
  numbered, signed receipt.

## How firmly it acts: Observe, Protect, Enforce

One setting for the whole installation (`extratunnel/stance.py`; in code and in the API it is called the
stance, because "mode" already means three other things). An admin changes it with
`PUT /api/settings/stance {"stance": "observe"}` or `extratunnel switch mode observe`; `GET /api/settings`
and `GET /api/switch` show it. Tests: `tests/test_stance.py`, `tests/test_stance_intercept.py`.

| Setting | What happens to a request |
| --- | --- |
| **Observe** | Sent exactly as written. Detection still runs, and the receipt records how many details of each kind would have been swapped. Nothing is refused |
| **Protect** (default) | Private values are swapped according to the level below. Nothing is refused: an address the tunnel does not know, a request it cannot read, an error while sealing or a failed outbound check lets the request through, sealed as far as it could be, with a note in the receipt or the event list |
| **Enforce** | The strict way: swap, refuse AI traffic that skips the tunnel, and stop a request that fails a check |

Guard follows it unless an admin sets Guard's own mode: it watches under Observe and Protect, and refuses
under Enforce (`GUARD.md`). `EXTRATUNNEL_STANCE=<observe|protect|enforce>` sets the starting value for a whole
installation, as `EXTRATUNNEL_PROTECTION` does for the level below and `EXTRATUNNEL_WAY=<gateway|intercept>`
does for how Connect reaches the tools (`SWITCH.md`). A value an admin saves wins over the starting one.

Each receipt records the setting that applied (`stance`). Under Observe it carries `would_seal`, a count per
kind and no value; under Protect a request that was let through after a failed check carries a `notes` line.
The blind data tools for agents (`extratunnel/mcp_server.py`) are a separate program and do not follow this
setting: they seal as strictly as before.

## What gets swapped is the owner's choice

Swapping everything is the safest setting and the least useful: an AI that cannot see a web address, a date or a
project's name starts guessing, and day-to-day work breaks. So the default swaps only what does real harm in the wrong
hands, and each further kind is a choice (`extratunnel/protection.py`, `PUT /api/settings/protection`, tests in
`tests/test_protection.py`).

| Level | Swapped before a request leaves |
| --- | --- |
| **Essentials** (default) | Passwords, keys and tokens; card numbers; identity and account numbers. Only when the format or the label says that is what they are (see below) |
| Personal details | Also people's names, email addresses, phone numbers, street and network addresses |
| Business details | Also money amounts, dates, web addresses, and company, customer and project names |
| Everything | Anything that is not an ordinary word, including codes, file names and other numbers |

Kinds can also be switched one by one. `EXTRATUNNEL_PROTECTION=<level>` sets the starting level for a whole
installation. Each receipt records the level that applied. The benchmark figures in `bench/` were measured at
"Everything"; at the lower levels a name or an email leaving is the owner's choice, not a leak.

**Below "Everything", a secret or an identity number is swapped only when an exact rule confirms it**
(`extratunnel/engine/detect/exact.py`, tests in `tests/test_sealing_coding.py`):

- a published key format (`sk-ant-…`, `ghp_…`, `AKIA…`, a JWT, a private-key block), the password in
  `scheme://user:password@host`, a key in a web address, an `Authorization` value, or a literal assigned to a
  name that ends in password, token, secret or key in a settings file or in quotes;
- 13 to 19 digits written the way a card is, that pass the card check digit;
- a national or bank number in its real format with its check digits (IBAN, an SSN written with its dashes,
  Aadhaar in its groups, PAN, NINO, CPF and others), or a number that directly follows a label that names it
  ("account number 12345678", "passport X1234567"), or a cell in a table column with such a heading.

What the ordinary detector merely guesses at is left as written: `clientId={clientId}`, `props.userId`,
`grace.period`, `jack.connect`, "member 2024", version numbers, years, template slots such as `${TOKEN}`, and
expressions such as `os.environ["KEY"]`. The cost is stated plainly: a random-looking key with no known
prefix and no label, or a password that is one plain word, is not swapped at these levels. As a check, the
product's own source files and two 3 MB JavaScript bundles (Playwright's) were sealed at the default level:
the nine source files in the test came back unchanged, and in the bundles one value was swapped (a sample
WebSocket key). That is one code base, not a measurement.

**Kind to the provider's cache.** A value gets the same stand-in on every turn of a conversation, the
rulebook is added only to a request in which something was swapped and sits in the message where the first
stand-in appears, and a request in which nothing was swapped leaves as the very bytes the tool sent. So what
was sent before is sent again unchanged (tested on recorded requests; the saving at a real provider was not
measured). **Pictures** in a request are sent on unless an admin turns on "Take pictures out".

## Teams and policies

- **Roles.** Owner (the first account; stored as `admin`), Manager, Member. A manager sees the people, activity and
  policies of the groups they manage and can invite into them. They cannot change AI provider keys, install-wide
  settings or other managers' groups. A member sees their own activity and a read-only "Your rules" page.
  The server checks the role on every route (`tests/test_team.py`).
- **Groups.** Each person is in at most one group. People without a group follow the Company default, which is
  the install-wide settings (mode, what to protect, pictures) plus the company's own rules and AI tool choices.
- **A policy per group:** mode (Observe, Protect, Enforce), what to protect (plain categories), custom rules
  (a word, phrase or pattern that is swapped, blocked or always allowed), which AI tools are allowed or blocked,
  and pictures (send or take out). It is applied per request wherever the person is known: gateway tokens,
  chat in the app, the browser extension. Intercepted traffic and Guard use the policy of the person who
  connected this computer.
- **Rules lab.** `POST /api/policy/test` and the "Try a sentence" box on the Policies page show what a policy
  would swap, block or allow, and the text the AI would see. Nothing is stored or sent.
- **Live, without real values.** Each request leaves a value-free activity row (who, laptop, tool, host,
  counts per kind, verdict, rule ids, time). Team, Live and the alerts list read these rows. Real values in
  the device's own live feed are shown only to the person who sent them.
- **Fleet link (minimal).** An owner or manager creates a laptop code on the console (Team page). On the laptop:
  `extratunnel join <console-url> <code>` or Settings > People > Company console. The laptop pulls its person's
  policy every 30 seconds, keeps the last one when offline, and pushes value-free activity in batches, using a
  device token issued at enrollment. Tested with two app instances in one test process; not yet tried across
  two real machines or over the internet. Custom patterns run on Python's regex engine with no time limit, so
  a badly written pattern can slow requests down (untested at scale).

## Integrations

ExtraTunnel sits beside the tools a company already runs (identity provider, SIEM, web gateway, device
management, DLP), not in their path. A few standard mechanisms cover the 56 products on the **Connectors** page
(owners and managers; `connectors.py`). A tile says "Connected" only when that product has been configured here.
Every mechanism below is tested against local fakes in `tests/test_connectors.py`; none has been tried against
the real product yet.

- **Outbound events** (`destinations.py`, owner). Destinations: signed webhook (`X-ExtraTunnel-Signature:
  sha256=<HMAC-SHA256 of the body>`), Splunk HEC (`Authorization: Splunk <token>`, `sourcetype` `extratunnel`;
  also used for CrowdStrike Falcon LogScale), syslog RFC 5424 with a CEF message over UDP, TCP or TLS, and
  Slack/Teams incoming webhooks (alerts only, one line). Each chooses activity, alerts and/or admin changes.
  Events carry the activity log's value-free fields (who, device, tool, host, counts per kind, verdict, rule ids).
  A queue in the database keeps events across restarts; retries back off from 30 s to an hour, up to 10 tries.
  "Send test event" and the last success / last error are on the page. PagerDuty and Opsgenie formats are
  planned; ServiceNow and Jira need a small receiving flow on their side. Purview, Netskope DLP, Symantec DLP,
  Forcepoint DLP and Cyberhaven are "works alongside": they receive events by webhook; their policies are not
  read or changed.
- **Company sign-in** (`oidc.py`, owner). OpenID Connect, authorization code with PKCE (S256). The ID token is
  checked here: JWKS signature (RS256 or ES256 only), issuer, audience, expiry, nonce. Allowed email domains;
  a group claim maps to an ExtraTunnel group and role (manager or member; not owner). "Require company
  sign-in" turns password sign-in off for everyone except owners, who keep a password as the way back in.
  New people are created on first sign-in. SAML is planned. Tested with a locally generated key and a fake
  provider, not with a real Okta or Entra tenant.
- **Provisioning** (`scim.py`). SCIM 2.0 `/scim/v2/Users` and `/scim/v2/Groups`: list with `eq` filters, get,
  create, PUT, PATCH (active, names, email; group members and name), delete. Bearer token made on the page.
  Request shapes follow what Okta and Entra send (tested with those shapes, not with the real services).
  A person is in one group here, so the last group that adds them wins. The owner cannot be switched off by SCIM.
- **Company proxy and certificate** (`netcfg.py`, owner). An upstream proxy (address with optional login, or
  this computer's own proxy setting; PAC files are not read) for the gateway's provider calls, Guard's onward
  connections, the interceptor, the fleet link and events. Loopback and listed hosts go direct. "Trust the
  company's root certificate" adds an uploaded PEM and/or the operating system's roots to certifi, for
  gateways that inspect TLS (Zscaler, Netskope, Palo Alto Prisma Access, Cisco Umbrella...). Tested with a
  local CONNECT proxy and a local self-signed root.
- **Deploy** (owner, or a manager for their groups). Per group: a macOS `.mobileconfig` (the Guard PAC payload
  plus the console address and a group enrollment code as managed preferences), a macOS shell script and a
  Windows PowerShell script that run `extratunnel join <console> <code> --email <person>`, and the browser
  extension's managed policy (`extension/managed_schema.json`). Group codes are valid 30 days and enroll many
  laptops; each says whose it is by email. For Jamf, Intune, Kandji, Mosyle, Workspace ONE, Addigy: not tried
  in a real MDM console. The app does not read the managed preferences by itself yet; the script does the join.

## What is in this folder

| Path | What it is |
| --- | --- |
| `extratunnel/engine/` | Detection and sealing (strict and smart modes), the on-device name model, formulas worked out locally |
| `extratunnel/shield.py` | Whole-column sealing for tables, stand-ins, file paths, "once private, always private" |
| `extratunnel/tunnel.py`, `gateway.py`, `server.py` | The sealing service, the AI wire formats (Anthropic, OpenAI chat and responses), the app's API |
| `extratunnel/intercept/` | The VPN-style part: a device certificate and opening traffic to AI addresses only. See `INTERCEPT.md` |
| `extratunnel/guard/` | Refusing AI traffic that goes around the tunnel. See `GUARD.md` |
| `extratunnel/switch.py` | Connect and Disconnect, and the honest status per surface. See `SWITCH.md` |
| `extratunnel/stance.py` | Observe, Protect, Enforce: how firmly the whole installation acts |
| `extratunnel/web/` | The app's screens: Tunnel, Activity, Language, Receipts, Chat, Files, Connect, Settings |
| `extratunnel/mcp_server.py` | Blind data tools for agents |
| `tests/` | 962 automated tests; `tests/e2e/` holds the tests with a real coding agent (not run since stage 1) |
| `../desktop/` | The installable Mac and Windows app |
| `../extension/` | The browser add-on for the three chat websites |
| `../bench/` | The benchmark against other tools; results in `../bench/RESULTS.md` |

## Run it from source

```
sh scripts/install.sh --detector      # once
.venv/bin/extratunnel serve --guard   # then open http://localhost:8787
```

The first account created becomes the admin. Until an API key is added in Settings, the built-in chat
answers through the Claude Code sign-in on the same computer.

## What has been measured (all on one Mac, made-up data)

- A real coding agent (Claude Code) working through the tunnel with no per-tool setting: 4 of 4 tasks
  right, 0 of 30 planted private values in anything that left (`tests/e2e/intercept_leak.py`). Measured on
  24 November with every kind swapped, the strict setting and traffic opened on the device. It was not
  run again under the stage 1 defaults, where less is swapped and tools are connected by address.
- Against other tools on 715 held-out documents, strict mode leaked the fewest identifiers (9.6%;
  Amazon Comprehend 25.5%, Microsoft Presidio 33.9%) and hid about 15% of harmless words. Smart mode
  does not beat them on detection alone. Details and losses are in `../bench/RESULTS.md`.
- 962 automated tests pass (26 November 2026).

## What is not real yet

- The stage 1 defaults have only run in tests: Connect by address, Disconnect, stop and start were run
  against a pretend machine, and Claude Code's requests were stand-ins written from their known shape. A
  real Claude Code session through the gateway address has not been run.
- The chat websites and the desktop chat apps use private formats. Their adapters are experimental and each
  is off until the owner switches it on. Signed-in ChatGPT, Claude and Gemini are unchecked on the live sites.
- A tool opened while connected keeps the gateway's address until it is reopened. If ExtraTunnel is then
  closed, that tool's AI calls fail until it is reopened or ExtraTunnel runs again. Nothing else on the
  computer is affected.
- Windows and Linux have not run. Phones are a separate set-up.
- Programs that ignore both the system proxy and the proxy variables are neither sealed nor blocked.
- The hardware (the Key and the Box) is a design concept.
