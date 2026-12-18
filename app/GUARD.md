# Guard

> **Update, 24 November 2026:** Connect now also trusts a certificate made on this device and opens traffic to AI addresses so it can be sealed. Where this page says nothing is opened or that there is no certificate, read `INTERCEPT.md`, which is the current description.

> **Stage 1, "do no harm" (26 November 2026): Guard watches by default, and refuses only when ExtraTunnel is set to Enforce.**
> ExtraTunnel has one setting for how firmly it acts (Observe, Protect, Enforce; see `README.md`), and Guard follows it
> unless an admin sets Guard's own mode:
>
> | ExtraTunnel is set to | Guard's mode | Chat sites (`web`) | Rules file |
> | --- | --- | --- | --- |
> | Observe, or Protect (the default) | `monitor`: write down what would be refused, refuse nothing | `allow`: left alone, and not written down as something to refuse | AI hosts go to the proxy **with a direct fallback** (`PROXY 127.0.0.1:8788; DIRECT`), so a stopped or crashed ExtraTunnel does not cut them off |
> | Enforce | `enforce`: refuse | `require-extension`, as described below | AI hosts go to the proxy with no fallback |
>
> While ExtraTunnel is disconnected (paused) the rules file answers `DIRECT` for every address, whatever the setting.
> Pausing, resuming and changing the setting do not close connections that are open.
>
> So under the default, `claude.ai`, `chatgpt.com`, `cursor.com`, GitHub Copilot, Perplexity, DeepL and the other 300 or
> so catalogued addresses all keep working. The rest of this page describes what Guard does **when it refuses**, which is
> the Enforce setting (or an admin's own `--mode enforce`). The checks in "What was tested, and how" were run on
> 24 November 2026 with refusing as the default and were not run again. The stage 1 behaviour is covered by the
> automated tests (`tests/test_stance.py`, `tests/test_stance_intercept.py`) with a local stand-in for the internet; a
> browser's fallback to a direct connection when the proxy is down was seen on 24 November in monitor mode ("Proxy down"
> in the table), and the `DIRECT`-while-disconnected rules have not been tried in a real browser.

When it refuses, Guard makes one rule hold on a device: **a connection to a known AI service either goes through the tunnel or is blocked.**

It does this without opening anyone's traffic. There is no TLS interception and no root certificate. Guard looks at one thing, the name of the host a connection is going to, and either lets the connection through untouched or refuses it.

Status on 24 November 2026: built and tested on one Mac (macOS, Chromium, curl). The Windows and Linux setting code is covered by tests with a faked operating system and has not run on a real Windows or Linux machine. **The phone path has not been tried on a real iPhone, iPad or Android device.**

## How it works

Three parts.

1. **A catalogue of AI hosts** (`extratunnel/guard/hosts.json`, about 310 host patterns). Each entry is in one of three classes:

   | Class | What is in it | What Guard does when it refuses (Enforce) |
   | --- | --- | --- |
   | `web` | Chat sites the browser extension covers: ChatGPT, Claude, Gemini | Open only while the extension has checked in during the last 90 seconds. Otherwise blocked |
   | `api` | Provider APIs: `api.openai.com`, `api.anthropic.com`, Gemini, Bedrock, Azure OpenAI, Mistral, Groq and others | Blocked. Apps must use the gateway's address instead. The gateway itself connects directly and is not affected |
   | `block` | AI apps the tunnel does not cover: Copilot, Perplexity, Grok, Poe, Meta AI, coding assistants, AI note-takers and others | Blocked |

2. **A proxy rules file** at `http://<gateway>/proxy.pac`. The operating system reads it and sends catalogued AI hosts to the Guard proxy. Every other connection goes straight out as before and does not touch Guard.

3. **A small proxy** on `127.0.0.1:8788`, running inside the ExtraTunnel server. For each connection it receives it checks the host name against the catalogue, then relays it byte for byte or refuses it.

```
browser or app ── asks the OS ──> proxy.pac ──┬─ ordinary host ───────────────> internet (direct)
                                              └─ AI host ──> Guard proxy ──┬─ allowed ──> internet (relayed, unread)
                                                                           └─ blocked ──> 403
```

There are three modes. Until an admin chooses one, the mode is `follow`: Guard does what ExtraTunnel's own setting says (the table at the top of this page).

| Mode | Proxy | Rules file |
| --- | --- | --- |
| `follow` (default) | `monitor` when ExtraTunnel is set to Observe or Protect, `enforce` when it is set to Enforce | As for that mode |
| `enforce` | Blocks | AI hosts go to the proxy with no fallback. If the proxy is down, AI hosts fail |
| `monitor` | Lets everything through and records what it would have blocked | AI hosts go to the proxy and fall back to a direct connection if it is down |
| `off` | Lets everything through, records nothing | Everything direct |

Each class can also be set to `allow`, `block` or `require-extension`. A class nobody has set is `block` for `api` and `block`, and for `web` it is `require-extension` while Guard refuses and `allow` while it only watches. A mode or a class that an admin sets holds whatever ExtraTunnel's own setting is: `--mode enforce` refuses under Protect, and `--mode monitor` watches under Enforce.

Settings saved by the version before stage 1 wrote the old defaults out in full, where they cannot be told from a choice. In such a record `enforce` and the old class defaults are read as "not chosen", so an installation that was refusing only because that was the default now follows ExtraTunnel's setting. An admin who did choose `enforce` on purpose has to choose it again (`extratunnel guard hosts --mode enforce`), or set ExtraTunnel to Enforce.

The decision is made when a connection opens, and checked again every 15 seconds while it stays open. So when the extension is switched off, a chat tab that was already open loses its connection within about 15 seconds of the 90-second mark, and a rule an admin tightens takes hold on open connections too.

## Turn it on

Start the server with the proxy:

```
extratunnel serve --guard                    # proxy on 127.0.0.1:8788
extratunnel guard status                     # what the OS, the gateway and the proxy are doing
extratunnel guard on                         # point the OS at http://127.0.0.1:8787/proxy.pac
extratunnel guard off                        # put the OS setting back exactly as it was
```

`guard on` first checks that the gateway hands out the rules file. If it does not, it changes nothing, because an operating system that cannot fetch the rules connects directly and Guard would block nothing. It saves the previous setting in `~/.extratunnel/guard-os-proxy.json`. `guard off` restores from that file and deletes it. `guard on --dry-run` and `guard off --dry-run` print the commands without running them.

| System | What `guard on` changes | Notes |
| --- | --- | --- |
| macOS | `networksetup -setautoproxyurl <service> <url>` and `-setautoproxystate <service> on` for every enabled network service | The same setting as System Settings > Network > Details > Proxies > Automatic proxy configuration. macOS may ask for an admin password |
| Windows | `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\AutoConfigURL`, then tells WinINet to re-read it | The same setting as Settings > Network & internet > Proxy > Use setup script. Edge, Chrome and most desktop apps follow it. Not run on real Windows yet |
| Linux, GNOME | `gsettings set org.gnome.system.proxy autoconfig-url <url>` and `mode auto` | Not run on real Linux yet |
| Linux, other desktops | Nothing. It prints the steps for KDE, Firefox and Chrome | |

Other useful commands:

```
extratunnel guard hosts                              # the catalogue and the current modes
extratunnel guard hosts --sources                    # ... with where each entry came from
extratunnel guard hosts --check api.openai.com       # what would happen to one host
extratunnel guard hosts --mode monitor               # log only, block nothing
extratunnel guard hosts --mode enforce               # refuse, whatever ExtraTunnel itself is set to
extratunnel guard hosts --mode follow                # back to following ExtraTunnel's own setting (the default)
extratunnel guard hosts --add llm.corp.example=api   # add your own host (web, api or block)
extratunnel guard hosts --ignore '*.deepl.com'       # take an entry out
extratunnel guard hosts --set-class block=allow      # change how a whole class is treated
extratunnel guard hosts --reset                      # back to the defaults
extratunnel guard pac                                # print the rules file
```

Changes are stored in the settings table under `guard_hosts`. A running server uses them from the next connection. Devices pick up a changed rules file when they next fetch it (browsers do this when the network changes or they restart; there is no way to push it).

Admins can do the same in the app's API: `GET` and `PUT /api/guard/hosts`. Any signed-in user can read `GET /api/guard/status`.

## What a blocked person sees

- **HTTPS (almost everything):** the browser's own error page, for example `ERR_TUNNEL_CONNECTION_FAILED` in Chrome. Guard cannot show its own page here, because that would mean answering in the site's name, which needs interception. Command-line tools see `403` and one line of text saying why and where the gateway is.
- **Plain HTTP:** Guard's block page. It says which host was stopped, why, and how to use it through the tunnel. Chrome falls back to plain HTTP when an address typed without `https://` fails, so people do land on this page for some sites (seen with `poe.com`), but not for sites the browser insists on HTTPS for (seen with `api.openai.com`).

## What Guard stops and what it does not

Guard stops a connection when all of these are true: the app asks the operating system which proxy to use, the host is in the catalogue, and the rule for its class says block.

That covers Chrome, Edge, Safari, Firefox (with its default "use system proxy settings") and desktop apps that follow the system setting.

It does **not** stop the following. None of these is hidden; each is a property of deciding by host name without interception.

| Gap | Why | What closes it |
| --- | --- | --- |
| Apps that ignore the system proxy | Most command-line tools and SDKs (curl, Python, Node, Claude Code, git) only read `HTTPS_PROXY`, not the rules file | Set `HTTPS_PROXY=http://127.0.0.1:8788` and `NO_PROXY=localhost,127.0.0.1` for staff shells; the proxy passes non-AI hosts through. Do **not** start the gateway itself with that variable set. A firewall rule on the network edge is the real fix |
| Anything on the machine while the extension is on | The 90-second check-in says "an extension is running", not "this connection came from it". While it is fresh, the ChatGPT or Claude desktop app, a second browser without the extension, a private window where the extension is not allowed, and Codex signed in through chatgpt.com all get through unsealed | Force-install the extension in every managed browser, allow it in private windows, and do not allow the desktop apps |
| A VPN or another proxy | It takes over the routing or the proxy setting | Device management: restrict VPN apps and lock the proxy setting |
| Mobile data and other Wi-Fi networks | A per-Wi-Fi setting covers that Wi-Fi only. The proxy is on your network and cannot be reached from outside it | Supervised devices with a device-wide proxy, plus a VPN back to the office. See Phones |
| A user with admin rights | They can run `guard off`, change the setting by hand, or stop the server | Take away local admin rights, or push the setting from device management so it cannot be changed |
| The gateway being down | If the rules file cannot be fetched, an unmanaged device connects directly. Guard is then off without saying so. (If only the proxy is down, enforce mode fails closed, and monitor mode falls back to a direct connection.) | Run the server as a service. On managed devices forbid the fallback: `ProxyPacMandatory` in Chrome and Edge, `ProxyPACFallbackAllowed = false` on Apple devices |
| Hosts that are not in the catalogue | A new AI service, a personal relay or reverse proxy in front of a blocked one, a raw IP address. Changing DNS does not help or hurt: Guard matches the name the app asked for, it does not look anything up | Keep the catalogue current, add your own hosts, watch `monitor` mode. A default-deny firewall is the only complete answer |
| AI built into tools you allow | Copilot inside Word and Teams, Gemini inside Gmail and Docs, Notion AI, Slack AI, Copilot Chat on github.com, HuggingChat, Grok inside X. They use the same hosts as the tool, or a path on a shared host. Guard cannot see paths. The full list is under `not_enforceable` in `hosts.json` | Switch the feature off in that tool's admin console |
| Developer consoles | `platform.openai.com`, `console.anthropic.com` and similar have a playground, but they are also where the API key and bill for the gateway are managed, so they are left open by default | Add the `consider` entries from `hosts.json` on staff machines once setup is done |

Two things that are not gaps:

- **Apps with certificate pinning.** Guard itself does not present a certificate, so there is nothing for pinning to reject. A pinned app that follows the system proxy is either relayed untouched or refused, like any other. It fails closed.
- **HTTP/3 (QUIC).** Browsers do not use QUIC for a host they have been told to reach through an HTTP proxy.

## What Guard records

One event per decision on a catalogued host: the host name, its class, the outcome, and a count. Repeated hits on the same host within a minute are written as one event with a count. Nothing else is available to it: Guard cannot see paths, queries, headers or bodies of HTTPS traffic, and it does not record them for plain HTTP either. Events are not tied to a user, because the proxy has no sign-in.

They appear in `extratunnel guard status`, in `GET /api/guard/status` (blocks per host over 24 hours) and in the admin event list under the kind `guard`.

## Making it stick with device management

On a laptop the user controls, Guard is a seat belt: easy to use, easy to undo. It becomes a control when the settings come from device management (MDM) and the user is not a local admin. Push four things.

**1. The proxy setting, locked.**

- **macOS.** `extratunnel guard profile --kind mac -o guard.mobileconfig` writes a profile with the `com.apple.SystemConfiguration` payload (`ProxyAutoConfigEnable`, `ProxyAutoConfigURLString`, `FallBackAllowed = 0`). Upload it to the MDM (Jamf, Intune, Kandji, Mosyle) as a custom profile. A profile installed by MDM cannot be removed by the user. `--kind global` writes the `com.apple.proxy.http.global` payload instead, which macOS also accepts.
- **Windows.** Group Policy or Intune sets the same value `guard on` sets, for every user: User Configuration > Preferences > Control Panel Settings > Internet Settings, "Use automatic configuration script", or the registry value `AutoConfigURL` shown above. Add the policy that stops users changing proxy settings.

**2. The browser told not to fall back.** In Edge the `ProxySettings` policy (`SOFTWARE\Policies\Microsoft\Edge`, one JSON string) takes:

```json
{"ProxyMode": "pac_script", "ProxyPacUrl": "http://gateway.corp.example:8787/proxy.pac", "ProxyPacMandatory": true}
```

Microsoft describes `ProxyPacMandatory` as preventing "the network stack from falling back to direct connections with invalid or unavailable PAC script". Chrome has the same policy under `SOFTWARE\Policies\Google\Chrome` (on a Mac, the managed preferences `com.google.Chrome` and `com.microsoft.Edge`).

**3. The extension, force-installed.** `ExtensionInstallForcelist` takes one string per extension, `<extension id>;<update url>` (Edge: `SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist`, values named `1`, `2`, ...). Users "can't uninstall or turn off" a force-installed extension. `ExtensionSettings` does the same with more control: `"installation_mode": "force_installed"`, and to keep the button visible `"toolbar_pin": "force_pinned"` in Chrome or `"toolbar_state": "force_shown"` in Edge. Google notes that on Windows an extension from outside the Chrome Web Store can only be force-installed on domain-joined machines.

**4. The extension's switch locked on.** A force-installed extension still has its own on/off switch. Locking that is done with a managed setting the extension reads (Chrome and Edge: `...\3rdparty\extensions\<extension id>\policy`). The name of that setting belongs to the extension and is not defined in this component; check the extension's own notes.

Then two things outside ExtraTunnel: remove local admin rights, and add a firewall rule at the network edge that refuses direct connections to the AI hosts from everything except the gateway. With that rule, tools that ignore the proxy are covered too.

## Phones

**Untested on real devices.** The profile files are checked for structure against Apple's published schema and pass `plutil -lint`. They have not been installed on an iPhone or iPad. The Android steps are written from the settings screens and Google's documentation, not from a device.

Phones cannot run the browser extension. So on a phone the `web` class stays blocked (a check-in only counts for the device it came from), and people use the chat inside ExtraTunnel instead.

### Let phones reach the proxy

```
extratunnel serve --host 0.0.0.0 --guard --guard-host 0.0.0.0
```

> **Warning.** With `--guard-host 0.0.0.0` any device that can reach this computer can connect to the proxy. It has no sign-in and adds no encryption of its own. For other devices it relays catalogued AI hosts only, on ports 80 and 443, and only to public addresses, so it cannot be used as a way into your network. Even so, run it on a network you trust or behind a firewall rule, and put HTTPS in front of the server itself as `serve` already tells you.

The rules file then names the proxy by whatever address the phone used to fetch it. A phone that loads `http://192.168.1.20:8787/proxy.pac` is told to use `192.168.1.20:8788`. To pin a different address, set `advertise` in `PUT /api/guard/hosts`.

### iPhone and iPad

**By hand, one Wi-Fi network (any device).** Settings > Wi-Fi > the (i) next to the network > Configure Proxy > Automatic > URL: `http://<gateway address>:8787/proxy.pac` > Save. The user can undo this, and it does not cover mobile data or other networks.

**By profile, one Wi-Fi network (any device).**

```
extratunnel guard profile --kind wifi --ssid "Office WiFi" --gateway http://192.168.1.20:8787 -o office.mobileconfig
```

Send the file to the phone (AirDrop, email, or sign in to ExtraTunnel on the phone and open `/api/guard/profile.mobileconfig?kind=wifi&ssid=Office%20WiFi`). Then Settings > General > VPN & Device Management > the downloaded profile > Install. It shows as unsigned. Without `--wifi-password` the phone is expected to ask for the network password.

**Device-wide, supervised devices only.**

```
extratunnel guard profile --kind global --gateway http://192.168.1.20:8787 -o guard.mobileconfig
```

This uses the Global HTTP Proxy payload (`com.apple.proxy.http.global`, `ProxyType = Auto`). Apple accepts it on iPhone and iPad only when the device is supervised, so push it from the MDM. It applies on every network, mobile data included. In enforce mode the profile sets `ProxyPACFallbackAllowed = false`: if the phone cannot fetch the rules file (it is off the office network), web traffic waits instead of going direct. That is the strict choice. Pair it with a VPN to the office, or build the profile with `--fallback allow` and accept that Guard is off whenever the phone is away.

### Android

**By hand, one Wi-Fi network.** Settings > Network & internet > Internet > the network > edit > Advanced options > Proxy > Proxy Auto-Config > PAC URL: `http://<gateway address>:8787/proxy.pac`. The wording differs by maker. The user can undo it, and apps are free to ignore it.

**Managed devices.** In the Android Management API a policy can carry `recommendedGlobalProxy` with a `pacUri`. Google's description says it "is only a recommendation and some apps may ignore it". Chrome on Android also takes the proxy policies (`ProxyMode`, `ProxyPacUrl`) as a managed configuration from the EMM. Neither field was checked on a device, and the Chrome-on-Android point was not confirmed against Google's page on the day this was written.

### Windows and macOS in a fleet

See "Making it stick with device management" above. Both use the same rules file as the phones.

## Routes

| Route | Who | What |
| --- | --- | --- |
| `GET /proxy.pac` | Anyone who can reach the server | The rules file, `application/x-ns-proxy-autoconfig` |
| `GET /api/guard/status` | Signed-in user | The mode in force and the one saved (`mode_setting`, `follow` when nobody chose), ExtraTunnel's own setting (`stance`), whether the proxy is running, whether the extension has checked in, blocks per host over 24 hours and what would have been blocked (`would_block`) |
| `GET /api/guard/hosts` | Admin | Modes and classes in force, the ones an admin chose (`mode_setting`, `class_settings`), overrides, the whole catalogue with sources, the lists of what is left alone and what cannot be enforced |
| `PUT /api/guard/hosts` | Admin, header `X-ET: 1` | Any of `mode` (`follow`, `off`, `monitor`, `enforce`), `classes`, `hosts`, `advertise`. A bad value changes nothing and returns the reasons |
| `GET /api/guard/profile.mobileconfig` | Signed-in user | Apple profile. `kind=global` (default), `wifi` (needs `ssid`) or `mac` |

## Where the catalogue came from

Every entry in `hosts.json` names its source. Hosts for ChatGPT, Claude Code, GitHub Copilot, Cursor, Windsurf and Devin, JetBrains AI, Amazon Q, Kiro and Gemini Code Assist were taken from each vendor's own network or firewall page, read on 24 November 2026. Consumer and work assistants were cross-checked against a Kaspersky write-up on shadow AI and a community list of generative-AI domains. Entries marked `known` are a vendor's public address written from general knowledge and not checked that day; treat them as the first to verify.

Three lists in the file are documentation, not rules:

- `left_direct`: hosts the covered sites need that are deliberately not catalogued (Google sign-in, shared CDNs, vendor-wide wildcards), and why.
- `not_enforceable`: AI that lives on a path of a shared host.
- `consider`: entries that are off by default, with the reason.

The catalogue will go stale. Vendors add hosts and new services appear every month. `monitor` is what a new installation runs; look at what it writes down (`GET /api/guard/status`, `would_block`) for a while before choosing `enforce`, and review the list regularly.

## What was tested, and how

Internal tests, one Mac, 24 November 2026.

| Check | How | Result |
| --- | --- | --- |
| Unit tests | `cd app && .venv/bin/python -m pytest -q tests/test_guard_*.py` | Pass. Proxy tests run on both asyncio and uvloop against a local stand-in server |
| API host refused | `curl --proxy http://127.0.0.1:8834 https://api.openai.com/v1/models` against `serve --guard` | `403` from the proxy, no connection opened |
| Ordinary host passes | Same with `https://example.com/` | `200` |
| Chat site needs the extension | `https://claude.ai/`, `https://gemini.google.com/`, `https://chatgpt.com/` before and after a real call to `/api/x/status` | Refused before, tunnel opened after; APIs and uncovered apps still refused |
| Open connections are cut | A real TLS session to `gemini.google.com` held open through the proxy after one check-in, with a session to `example.com` beside it | The chat session was closed 104 seconds after the check-in (90 + the next 15-second look). The ordinary one stayed open |
| Rules file | Evaluated in Node (`FindProxyForURL`) for 42 addresses in each mode, and compared with the Python lookup for about 2,400 host names | Agree |
| Real browser | Playwright's Chromium, already on disk, with `--proxy-pac-url=` | `example.com` loads; `api.openai.com`, `perplexity.ai`, `copilot.microsoft.com` fail with `ERR_TUNNEL_CONNECTION_FAILED`; `chatgpt.com` loads with a fresh check-in |
| Proxy down | Chromium with rules naming a dead port | Enforce: AI host fails (`ERR_PROXY_CONNECTION_FAILED`), `example.com` still loads. Monitor: AI host loads directly |
| Block page | Chromium, plain HTTP to `poe.com` | Shown |
| OS setting on macOS | `guard on --dry-run`, `guard status`, `guard off` with nothing saved | Read-only paths run for real. The commands that change the setting were **not** run on this machine; they are tested with a faked `networksetup` |

Not tested: real Windows, real Linux, real phones, any MDM, Safari, Firefox, Edge, and the real browser extension (its check-in was simulated by calling `/api/x/status` with a token).
