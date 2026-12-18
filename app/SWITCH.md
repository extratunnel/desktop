# The Switch

> **Stage 1, "do no harm" (26 November 2026).** This page describes the defaults after that change.
>
> - **Connect** points only the AI tools at the gateway, by address (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`,
>   `OPENAI_API_BASE`). No certificate is made and no proxy or certificate variable is put into any shell, so git, npm,
>   pip and curl do not depend on ExtraTunnel running. This is the `gateway` way, and it is the default.
> - **Opening AI traffic for every program** (proxy and certificate variables, a trusted certificate, the tunnel's address in
>   Claude Code's own settings file) is the `intercept` way. It is still there, as an explicit choice by an admin:
>   `extratunnel switch on --intercept` or `POST /api/switch {"on": true, "mode": "intercept"}`. The way chosen by name is
>   kept for later Connects. It is described in `INTERCEPT.md`.
> - **Disconnect** means off. Sealing stops at once and nothing that is open is cut. Whatever sends more than AI tools' own
>   calls to ExtraTunnel (the proxy and certificate variables, the settings in Claude Code's file) is taken off the computer.
>   The proxy rules answer `DIRECT` for everything. A tool that still carries the gateway's address has its requests handed
>   to the provider untouched, with no receipt. **Connect** after that puts back what was taken off and needs no password.
> - **When the server stops** it takes its settings off the computer (`park`), and when it starts it puts them back
>   (`unpark`): each setting is read first and written only if it differs, and a computer that was disconnected comes back
>   disconnected without sealing being switched on in between. A start does not ask for a password.
> - **How firmly it acts** is one setting, Observe / Protect / Enforce, described in `README.md`. The default is Protect:
>   nothing is refused. Where this page says "blocked" or "refused", that is what happens when it is set to Enforce.
> - **Remove from this computer** (`POST /api/switch/remove`, `extratunnel switch off`, `extratunnel down`) puts
>   everything back as it was. Code: `switch.py` (`pause`, `_hold`, `_release`, `park`, `_put_back`, `unpark`),
>   `toolconfig.py`, `guard/proxy.py`. Tests: `tests/test_default_way.py`, `tests/test_switch_pause.py`.
>
> All of the above was run against a pretend machine (the sandbox) and recorded providers. It has **not** been run on a
> real Mac's settings since the change. Two things are known and not solved: a tool opened while connected keeps the
> gateway's address until it is reopened, so if ExtraTunnel is closed that tool's AI calls fail until it is reopened or
> ExtraTunnel runs again (nothing else on the computer is affected); and with the `intercept` way, a terminal opened while
> connected keeps `HTTPS_PROXY`, so everything in that terminal fails if ExtraTunnel is closed. That is the cost of choosing
> that way, and the reason it is no longer the default.

One switch turns ExtraTunnel on for a computer. People keep using the AI tools they already use; the switch points those tools at the gateway, turns Guard on to watch what cannot be pointed (and to refuse it, when set to Enforce), and shows what is and is not covered.

Status on 26 November 2026: built and tested on one Mac. The commands that change a real setting (`launchctl setenv`, `networksetup -set...`, the Windows registry) were **not** run on a real machine; they are tested with a faked operating system. Windows and Linux have not run on a real machine at all. The section "What was tested, and how" says exactly where the line is.

## Use it

```
extratunnel up                 # start ExtraTunnel with Guard in the background if needed, then switch on
extratunnel down               # switch off (add --stop to stop the server `up` started)
extratunnel switch status      # what each surface is really doing right now
extratunnel switch on          # switch on (the server must already be running with Guard)
extratunnel switch on --intercept   # ... opening AI traffic for every program instead (see INTERCEPT.md)
extratunnel switch off         # put everything back exactly as it was
extratunnel switch mode        # Observe, Protect or Enforce: show it, or set it (extratunnel switch mode enforce)
extratunnel menubar            # the switch in the menu bar
```

`--dry-run` on `up`, `down`, `switch on` and `switch off` prints every change and makes none.

The same switch is the first screen of the web app (`/` or `/switch`). Only an admin can flip it there. Other signed-in people see the state and the list.

`switch on` talks to the local server. If the server is not running, it changes nothing and says what to start. `switch off` and `switch status` also work with the server stopped, so a stopped server does not leave the switch stuck on.

## What turning it on changes

Four steps, in this order. If any step fails, the ones before it are undone and the switch stays off.

**1. Two gateway tokens.** One for this computer's tools (profile `agent`) and one for the browser extension (profile `chat`). They belong to the admin who turned the switch on, or to the first admin when it is turned on from the command line. They are created once and reused. Environment variables need the raw token, so both are kept in `~/.extratunnel/switch-tokens.json`, readable only by you (mode 0600).

**2. The gateway address for tools and apps.** Three variables:

| Variable | Value |
| --- | --- |
| `ANTHROPIC_BASE_URL` | `http://127.0.0.1:8787/t/<tools token>` |
| `OPENAI_BASE_URL` | `http://127.0.0.1:8787/t/<tools token>/v1` |
| `OPENAI_API_BASE` | the same as `OPENAI_BASE_URL` |

A tool's own API key or sign-in is passed through by the gateway. Where the variables are set depends on the system:

| System | What is changed | Who sees it |
| --- | --- | --- |
| macOS | `launchctl setenv NAME value` for each variable | Apps and terminal apps opened afterwards. `launchctl` describes it as set "on all future processes launched by launchd". An app that was already open, including a terminal app, keeps its old setting until it is quit and reopened. The setting is lost at logout or restart |
| Windows | The values under `HKEY_CURRENT_USER\Environment`, then a `WM_SETTINGCHANGE` broadcast with the text `Environment` | Programs and consoles opened afterwards. This is what `setx` does; the registry is written directly because `setx` cannot delete a variable or keep its type |
| Linux | Nothing system-wide. There is no per-user environment that every desktop reads | Only shells that load the env file (below) |

On every system three files are also written, readable only by you:

```
~/.extratunnel/env.sh      # export NAME='value'      (bash, zsh, sh)
~/.extratunnel/env.fish    # set -gx NAME 'value'
~/.extratunnel/env.ps1     # $env:NAME = 'value'      (PowerShell)
```

A terminal that was already open picks the setting up with `source ~/.extratunnel/env.sh`.

**Your shell profile is not edited** unless you pass `--install-shell`. With that flag one marked block is added to the profile of the shell you use (`~/.zshrc`, `~/.bashrc` or `~/.bash_profile`, `~/.config/fish/config.fish`):

```
# >>> ExtraTunnel switch >>>
[ -f "$HOME/.extratunnel/env.sh" ] && . "$HOME/.extratunnel/env.sh"
# <<< ExtraTunnel switch <<<
```

The line does nothing while the switch is off, because the file is not there. On Linux, without `--install-shell`, the switch prints this one line for you to add, and the status says "needs you" until a profile has it.

**3. Guard.** The same code as `extratunnel guard on`: the operating system's automatic proxy setting is pointed at `http://127.0.0.1:8787/proxy.pac`. Unless ExtraTunnel is set to Enforce, Guard only watches: the rules send known AI addresses through it with a direct fallback, it writes down which ones it would refuse, and it refuses none. Details per system are in `GUARD.md`. This step needs the server to be running with its proxy (`extratunnel serve --guard`, which is what `extratunnel up` starts). If the server is running without it, the switch refuses and changes nothing, instead of ending up half on.

**4. The record.** The settings table gets `switch = {"on": true, "since": ..., "by": ..., "gateway": ..., "vars": [...], "mode": "gateway"}` and the event list gets `switch_on`.

If a chat site has been switched on (`INTERCEPT.md`, "Chat websites with no browser add-on"), Connect also makes and trusts the device certificate and opens that site for browsers. Provider APIs are not opened in that case, and nothing more goes into any shell.

Before step 2 the switch saves what was there, in `~/.extratunnel/switch-state.json` (mode 0600): the previous value of every variable it is about to set, the files it writes, and any profile block it adds. Guard saves the previous proxy setting in `guard-os-proxy.json`, as it always does. Turning the switch on a second time does not overwrite either record.

### The optional terminal proxy

Most command-line tools do not ask the operating system which proxy to use, so Guard does not see them. `extratunnel switch on --terminal-proxy` also sets:

| Variable | Value | Why |
| --- | --- | --- |
| `HTTPS_PROXY` | `http://127.0.0.1:8788` | Sends command-line tools that follow it through Guard's proxy, which refuses AI addresses and passes everything else |
| `NO_PROXY` | `localhost,127.0.0.1,::1` | The gateway itself is reached directly |
| `NODE_USE_ENV_PROXY` | `1` | Makes Node programs read `HTTPS_PROXY` |

It is off by default because it is a bigger change: every program that follows `HTTPS_PROXY` then depends on the ExtraTunnel server running, and fails if it is stopped while the switch is on. Disconnect takes these three variables off the computer again and Connect puts them back. If the computer already has an `HTTPS_PROXY` (a company proxy), the switch leaves it alone and says so. Guard refuses nothing unless ExtraTunnel is set to Enforce, so under the default the terminal proxy only adds what Guard writes down.

## What Disconnect leaves, and what a stop takes off

| | Connected | Disconnected (paused) | Server stopped (parked) | Removed |
| --- | --- | --- | --- | --- |
| `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `OPENAI_API_BASE` | Set | Set; the gateway hands requests on untouched, with no receipt | Taken off | Taken off |
| `HTTPS_PROXY` and the certificate variables (only with `--intercept` or `--terminal-proxy`) | Set | Taken off | Taken off | Taken off |
| The tunnel's address in Claude Code's settings file (only with `--intercept`) | Set | Taken out | Taken out | Taken out |
| `env.sh`, `env.fish`, `env.ps1` | Written | Rewritten without the proxy and certificate variables (deleted if nothing is left) | Deleted | Deleted |
| The automatic proxy setting | Points at the rules file | Still points at it; the rules answer `DIRECT` for everything | Put back as it was | Put back as it was |
| Sealing | On | Off | Off | Off |
| Open connections | | Not cut by Disconnect or Connect. One exception: when ExtraTunnel is set to Enforce, Connect closes connections that were opened unread | | |

A browser picks up a changed rules file when it next fetches it (when the network changes, or the browser restarts). Until then a browser that fetched the rules while connected still sends AI addresses to the Guard proxy, which relays them unread while disconnected. This was not tried with a real browser.

## What turning it off restores

| Changed by On | Put back by Off |
| --- | --- |
| Each variable | Its previous value, or removed if there was none. On Windows the previous type (`REG_SZ` or `REG_EXPAND_SZ`) is kept. If something else changed a variable after the switch set it, that variable is left as it is and the switch says so |
| `env.sh`, `env.fish`, `env.ps1` | Deleted |
| The block in a shell profile (only with `--install-shell`) | Removed, leaving the file byte for byte as it was |
| The automatic proxy setting | The saved setting, per network service on macOS |
| The record | `switch = {"on": false}` and the event `switch_off` |

Not undone: the two tokens stay, so anything still using them keeps working while the server runs. Switch them off on the Connect page if you want them gone. A terminal opened while the switch was on still carries the variables until it is closed; `unset ANTHROPIC_BASE_URL OPENAI_BASE_URL OPENAI_API_BASE` clears one. Off only undoes a Guard that the switch turned on; a `guard on` done by hand is left alone.

## What is covered, blocked, and not covered

The status reports six surfaces. Each has a state (`on`, `off`, `needs you`, `not covered`) and one sentence.

Under **Protect** and **Observe** the promise is smaller than under Enforce, and the headline follows it: "On: your AI tools go through ExtraTunnel" (or "On: watching only") when the tools that were connected go through the gateway and Guard is watching. A chat site that was not switched on is shown as "Left alone", and so are the desktop AI apps: that is the owner's choice, not something to fix, so neither is listed as needing a look. Under **Enforce** the headline says "On: AI on this computer goes through ExtraTunnel" only when all of the first five surfaces are on; otherwise it says "On, but not everything is covered yet" and names them. The table below describes Enforce with tools connected by address; `INTERCEPT.md` says what changes when a chat site is switched on or traffic is opened on this device.

| Surface | With the switch on | Honest limits |
| --- | --- | --- |
| Browser chat sites (ChatGPT, Claude, Gemini) | Sealed while the browser extension is checking in. Until it is, the status says "needs you" and gives the steps and the token to paste; Guard keeps the three sites closed meanwhile | The check-in says an extension is running somewhere on this computer, not in every browser or private window |
| Terminal and coding agents | Sealed for tools that follow the variables. The status looks for `claude`, `codex`, `aider`, `gemini` and `cursor-agent` and reports each one found | See the table below. A tool that follows neither the variables nor a proxy is not covered at all |
| Apps that call an AI API | Sealed when the app reads the standard variables | An app that writes a provider's address into its own code, or uses another provider, is not sealed, and Guard does not see it unless it asks the system for a proxy or the terminal proxy is on |
| Desktop AI apps (ChatGPT, Claude, Copilot) | Cannot be sealed without opening encrypted traffic, which ExtraTunnel does not do. So they are blocked: Guard refuses their connections | **While the browser extension is checking in, the ChatGPT and Claude desktop apps are not blocked.** They use the same addresses as the websites, and Guard cannot tell the app from the browser. The status then says "not covered". Copilot stays blocked. To close this, do not install those two apps, or set the chat sites to always blocked (`extratunnel guard hosts --set-class web=block`), which also closes them in the browser |
| Everything else | Guard refuses about 310 known AI addresses for browsers and apps that follow the system proxy | The gaps in `GUARD.md`: a VPN, hosts not in the catalogue, AI built into tools you allow |
| Phones and tablets | Not switched from here | A phone needs the Guard profile installed on it (`extratunnel guard profile`) |

The status checks the machine each time instead of trusting the record. On macOS it reads `launchctl getenv` for each variable, so after a restart it says the setting is gone and the tools are going direct. It reads the proxy setting, Guard's mode, whether the proxy is running, and when the extension last checked in.

### Coding tools: which setting each one follows

Read on 24 November 2026 from each tool's own documentation or source. Nothing here was assumed.

| Tool | What it follows | With the switch on | Source |
| --- | --- | --- | --- |
| Claude Code (`claude`) | `ANTHROPIC_BASE_URL`: "Override the API endpoint to route requests through a proxy or gateway." A value in a settings file `env` block wins over the environment: "the settings file value applies in most sessions" | Sealed. If `~/.claude/settings.json` or the managed settings file sets its own `ANTHROPIC_BASE_URL`, or a `CLAUDE_CODE_USE_...` cloud provider, the status reports that instead | [env-vars](https://code.claude.com/docs/en/env-vars.md), [settings](https://code.claude.com/docs/en/settings.md) |
| Codex (`codex`) | Not the environment. The documented override is `openai_base_url` in `~/.codex/config.toml` ("Base URL override for the built-in `openai` model provider"). The provider source read that day contains no `OPENAI_BASE_URL` lookup | Needs you: add `openai_base_url = "http://127.0.0.1:8787/t/<tools token>/v1"` to `~/.codex/config.toml`. The status shows the line ready to copy and turns to on when it is there | [config-advanced](https://developers.openai.com/codex/config-advanced.md), [config-reference](https://developers.openai.com/codex/config-reference.md), [source](https://raw.githubusercontent.com/openai/codex/main/codex-rs/model-provider-info/src/lib.rs) |
| aider | `OPENAI_API_BASE` for OpenAI-compatible endpoints (`export OPENAI_API_BASE=<endpoint>`), also `AIDER_OPENAI_API_BASE`. aider's own pages name no variable for the Anthropic address; it reaches Claude through LiteLLM, whose page names `ANTHROPIC_API_BASE` "or 'ANTHROPIC_BASE_URL'" | Sealed for OpenAI-format models. Claude models: expected through LiteLLM, not run. Any other provider is not covered | [openai-compat](https://aider.chat/docs/llms/openai-compat.html), [options](https://aider.chat/docs/config/options.html), [LiteLLM Anthropic](https://docs.litellm.ai/docs/providers/anthropic) |
| Gemini CLI (`gemini`) | `GOOGLE_GEMINI_BASE_URL` ("when using `gemini-api-key` authentication") and `GOOGLE_VERTEX_BASE_URL`. It speaks Google's own API format, which the gateway does not seal. The settings page does not mention `HTTPS_PROXY` | Not covered. With the terminal proxy it is blocked only if it follows `HTTPS_PROXY`, which Google's page does not confirm | [configuration](https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/reference/configuration.md), [enterprise](https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/cli/enterprise.md) |
| Cursor CLI (`cursor-agent`) | No address setting. With your own key "all requests are routed through Cursor's servers". Proxies are documented: `HTTPS_PROXY` together with `NODE_USE_ENV_PROXY=1` | Not covered. With the terminal proxy: blocked, because Guard refuses Cursor's addresses | [CLI configuration](https://cursor.com/docs/cli/reference/configuration), [API keys](https://cursor.com/docs/settings/api-keys) |

Two things about Codex that are not settled. The source read shows a configured base URL also replacing the address used with a ChatGPT sign-in (`https://chatgpt.com/backend-api/codex`); the gateway forwards Responses calls to the OpenAI API, so Codex signed in with ChatGPT is expected to stop working through the gateway until the gateway handles that case. This was not tried. And part of Codex's configuration source was too long to read in full, so an `OPENAI_BASE_URL` lookup elsewhere in it cannot be ruled out.

### SDKs that read the variables

| Library | Variable | Source |
| --- | --- | --- |
| OpenAI Python | `OPENAI_BASE_URL` ("Or use the `OPENAI_BASE_URL` env var") | [README](https://raw.githubusercontent.com/openai/openai-python/main/README.md) |
| OpenAI Node | `OPENAI_BASE_URL` (`readEnv('OPENAI_BASE_URL')`) | [client.ts](https://raw.githubusercontent.com/openai/openai-node/master/src/client.ts) |
| Anthropic Python | `ANTHROPIC_BASE_URL` (`os.environ.get("ANTHROPIC_BASE_URL")`) | [_client.py](https://raw.githubusercontent.com/anthropics/anthropic-sdk-python/main/src/anthropic/_client.py) |
| Anthropic TypeScript | `ANTHROPIC_BASE_URL` (`readEnv('ANTHROPIC_BASE_URL')`) | [client.ts](https://raw.githubusercontent.com/anthropics/anthropic-sdk-typescript/main/src/client.ts) |
| LangChain OpenAI | `OPENAI_API_BASE`, then `OPENAI_BASE_URL` | [base.py](https://raw.githubusercontent.com/langchain-ai/langchain/master/libs/partners/openai/langchain_openai/chat_models/base.py) |
| LiteLLM | `OPENAI_BASE_URL`; `ANTHROPIC_API_BASE` or `ANTHROPIC_BASE_URL` | [OpenAI](https://docs.litellm.ai/docs/providers/openai), [Anthropic](https://docs.litellm.ai/docs/providers/anthropic) |
| Vercel AI SDK | `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL` | [openai-provider.ts](https://raw.githubusercontent.com/vercel/ai/main/packages/openai/src/openai-provider.ts), [anthropic-provider.ts](https://raw.githubusercontent.com/vercel/ai/main/packages/anthropic/src/anthropic-provider.ts) |

Operating-system behaviour: [launchctl](https://ss64.com/mac/launchctl.html), [setx](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/setx) ("available in future command windows only, not in the current command window"), [WM_SETTINGCHANGE](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables).

## The menu-bar item

`extratunnel menubar` shows the mark in the macOS menu bar: the square is an outline when the switch is off, solid when it is on, and solid with a notch when something needs you. The menu has the state, the surfaces that need you, **Turn on** / **Turn off**, today's counts (requests sealed, details kept here, blocked) and **Open ExtraTunnel**. When the server is not running the item reads **Start ExtraTunnel and turn on**, which runs `extratunnel up`.

It talks only to the local server, changes nothing itself, and needs no extra package on macOS (it calls AppKit through `ctypes`). On Windows and Linux it needs one small package: `pip install "extratunnel[tray]"` (pystray). Everything else works without it. The Windows and Linux tray code has not been run.

It does not start at login by itself. Add it to Login Items, or have device management run it.

## How the command line and the menu-bar item sign in

The server writes a random key to `~/.extratunnel/switch-local.key` (mode 0600). A request from this computer (a loopback address) that carries it in the `X-ET-Local` header is treated as the person at the computer. Anyone who can read that file can already read the whole data folder, so it grants nothing new. From any other address the key is refused.

## Locking it on with device management

On a laptop its user controls, the switch is a convenience: the same person can turn it off. It becomes a control when the settings come from device management and the user is not a local admin. **There is no "locked" setting in ExtraTunnel yet**: an admin of the app, or anyone running the command line as the user who runs the server, can turn the switch off. What IT can lock today is each thing the switch sets:

1. **The server, always running.** Run `extratunnel serve --guard` as a service (a LaunchDaemon or LaunchAgent on macOS, a service or scheduled task on Windows). ExtraTunnel does not install one.
2. **Guard's proxy setting, locked**, and the browser told not to fall back to a direct connection. `GUARD.md`, "Making it stick with device management".
3. **The browser extension, force-installed, with its switch locked on.** `ExtensionInstallForcelist`, then the extension's managed settings `gatewayUrl`, `token` and `lockOn` (`extension/README.md`, "Company rollout").
4. **The variables, for every user.** macOS: a LaunchAgent in `/Library/LaunchAgents` that runs `launchctl setenv` at login. Windows: Group Policy Preferences > Environment, or `setx /M` for machine-wide variables. A user can still override a variable in their own shell, so also pin the tools:
   - **Claude Code**: put `"env": {"ANTHROPIC_BASE_URL": "..."}` in the managed settings file, which a user's own settings cannot override: `/Library/Application Support/ClaudeCode/managed-settings.json` (macOS), `C:\Program Files\ClaudeCode\managed-settings.json` (Windows), `/etc/claude-code/managed-settings.json` (Linux). Source: [managed-settings](https://code.claude.com/docs/en/managed-settings.md).
   - **Codex**: OpenAI's managed configuration page lists `/etc/codex/managed_config.toml` and, on macOS, the MDM preference domain `com.openai.codex`. These paths came from a summary of that page, not a full read, so check [the page](https://developers.openai.com/codex/enterprise/managed-configuration.md) before relying on them.
5. **No local admin rights, and a firewall rule** at the network edge that refuses direct connections to AI addresses from everything except the gateway. That rule is what covers tools that ignore both the variables and the proxy.

One limit to know before a fleet rollout: the switch manages a gateway on the same computer (`127.0.0.1`). Pointing laptops at one shared company gateway is done with the settings above; the Switch screen on each laptop then compares against its own local values and is not the place to look.

## Routes

| Route | Who | What |
| --- | --- | --- |
| `GET /api/switch` | Signed-in user, or the local key | The status: headline, the six surfaces, today's counts, `stance` (Observe / Protect / Enforce), `mode` and `way` (how tools are connected), `gateway_requests` (sealed, observed, let through, handed on while off). Raw tokens appear in the steps only for an admin |
| `POST /api/switch` `{"on": true}` | Admin, header `X-ET: 1` | Connects and returns the new status. Optional: `dry_run`, `install_shell`, `terminal_proxy`, `mode` (`gateway`, `intercept`, or `auto` for the way last chosen by name). `{"on": false}` disconnects (a pause); `{"on": false, "remove": true}` takes everything off. A refusal is `409` with the reason and the unchanged status |
| `POST /api/switch/stance` `{"stance": "enforce"}` | Admin, or the local key, header `X-ET: 1` | Sets Observe, Protect or Enforce. The same as `PUT /api/settings/stance`, which takes a signed-in admin |
| `GET /api/switch/setup` | Signed-in user | Gateway address, the env lines, the file paths, the shell line; the browser token and the values only for an admin |

## Files in the data folder

| File | What |
| --- | --- |
| `switch-tokens.json` | The two raw tokens (0600) |
| `switch-state.json` | What On changed and what was there before, and what a Disconnect is holding off the computer; deleted by Off (0600) |
| `switch-local.key` | The key for the command line and the menu-bar item (0600) |
| `env.sh`, `env.fish`, `env.ps1` | The variables for a shell to load; present only while the switch is on (0600) |
| `server.pid`, `server.log` | The server `extratunnel up` started |

## Two safeguards worth knowing

- **The gateway does not call itself.** A server started from a terminal that carries the switch's variables would send its own fallback provider (the local `claude` command) back through the gateway, in a loop. `extratunnel up` starts the server without those variables, and the server removes them from its own process when it starts.
- **Testing without touching the machine.** With `EXTRATUNNEL_SWITCH_SYSTEM=sandbox` the server keeps a pretend machine in `switch-sandbox.json` and changes nothing real. The screen shows a "Sandbox" notice in that mode.

## What was tested, and how

Internal tests, one Mac (Apple silicon), 24 November 2026.

| Check | How | Result |
| --- | --- | --- |
| Unit tests | `cd app && .venv/bin/python -m pytest -q tests/test_switch_*.py tests/test_default_way.py` | Pass (26 November 2026; the whole suite is 962). On, off, exact restore, rollback when a step fails, dry run, shell profile, tokens, every status sentence that could overclaim, routes and permissions, the command line, the menu logic. Stage 1: Connect sets only the three address variables; the intercept way only when asked for by name; Disconnect leaves no proxy or certificate variable; the gateway hands requests on untouched while disconnected; a start writes only what differs; a set-up made by the earlier version is connected by address at the next start |
| macOS commands | A faked `launchctl` and `networksetup` | The exact command list for on and off is asserted. **Not run for real** |
| Windows | A faked `winreg` and `SendMessageTimeoutW` | Values, types and the broadcast are asserted. **Not run on Windows** |
| Linux | A faked `gsettings`; the no-desktop case | **Not run on Linux** |
| Real macOS, read only | `switch on --dry-run` and `switch status` with no server | Ran `launchctl getenv` and `networksetup -get...` for real, printed the commands for this Mac's three network services, changed nothing (checked afterwards) |
| Real server | `serve --guard` on port 8866 with its own data folder, in sandbox mode | `switch status`, `on --dry-run`, `on`, `off --dry-run`, `down`, `up --dry-run` over real HTTP with the local key |
| The address the switch sets | `GET <gateway>/t/<tools token>/v1/models` on that server | `200` |
| Guard, as the switch leaves it | `curl` through the real Guard proxy | `api.openai.com` refused (`403` on connect), `example.com` passes, `claude.ai` refused before an extension check-in and opened after one; the status changed with it |
| Terminal proxy variables | Set for one command only, not machine-wide | `curl`: AI hosts refused, others pass. Node 22 with `NODE_USE_ENV_PROXY=1`: `api.anthropic.com` refused, `example.com` loads. `cursor-agent status`: could no longer fetch account details |
| The screen | Playwright's Chromium, already on disk, at 1280 and 390 pixels wide, dark and light | Lands on the Switch after sign-in, no sideways scrolling, flips on and off, copy buttons work, Chat is still a tab |
| Menu-bar item | Run on this Mac against the sandbox server, with a self-test that presses its own menu action | The item appeared in the menu bar (screenshot), drew all three states, and its Turn on / Turn off changed the switch. A person clicking it with a mouse was not part of the test |

The rows below this one were run on 24 November 2026, before stage 1, when Guard refused by default. They were not run again; under the default setting Guard now refuses nothing, so "refused" in them is what Enforce does.

Not tested: the stage 1 defaults on a real machine (Connect, Disconnect, stop and start were run against the sandbox only); a real Claude Code, Codex or aider session through the variables the switch sets; the real browser extension (its check-in was simulated with a call to `/api/x/status`); the real ChatGPT, Claude and Copilot desktop apps against Guard; the pystray tray; any device management.

## What one switch still does not cover

- Tools that follow neither the variables nor a proxy. Without the terminal proxy that includes the Gemini CLI and the Cursor CLI.
- The ChatGPT and Claude desktop apps while the browser extension is checking in.
- Codex until its own settings line is added, and Codex with a ChatGPT sign-in.
- Apps that write a provider's address into their own code.
- Programs that were already open when the switch was turned on, until they are reopened.
- The other way round: a program opened while connected keeps the gateway's address after ExtraTunnel is closed, and its AI calls fail until it is reopened or ExtraTunnel runs again.
- Chat sites in the browser, until the owner switches one on, and the desktop AI apps, unless ExtraTunnel is set to Enforce (which blocks them).
- macOS after a logout or restart, until the switch is turned on again. The status says so; nothing re-applies it automatically.
- A second user account on the same computer.
- Phones.
- Everything in `GUARD.md`'s list: a VPN, hosts not in the catalogue, AI built into tools you allow, a user with admin rights.
