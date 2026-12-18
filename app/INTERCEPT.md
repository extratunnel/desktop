# Interception

> **Stage 1, "do no harm" (26 November 2026): interception is an opt-in, and it refuses nothing unless ExtraTunnel is set to Enforce.**
>
> - **A plain Connect no longer opens anything.** It points the AI tools at the gateway by address (`SWITCH.md`). No
>   certificate is made, no proxy or certificate variable goes into any shell, and no chat site is opened.
> - **Two things turn interception on, each an explicit choice.** (1) An admin connects the intercept way:
>   `extratunnel switch on --intercept`, or `POST /api/switch {"on": true, "mode": "intercept"}`. That is everything this
>   page describes for terminal tools and provider APIs. (2) The owner switches a chat site on. Then only that site is
>   opened, for browsers; provider APIs are not opened and nothing goes into any shell.
> - **Every chat site is off until the owner switches it on**, and so is the signed-in part of ChatGPT. A site that is off
>   is not opened, not given a page helper and, unless ExtraTunnel is set to Enforce, not refused.
> - **What cannot be handled is let through.** Under Protect (the default) and Observe, an address the tunnel does not
>   know, a request it cannot read, an upload, a WebSocket, an error while sealing, a failed outbound check, and a message
>   from a page that was opened before Connect are all sent on exactly as the app or page wrote them, and written down: a
>   "let through" row in the live feed, an event (at most one a minute for the same address and reason), and a count in
>   the status. Under Observe the requests an adapter knows are also sent as written, and the receipt records what would
>   have been swapped. Where this page says "refused" or "stopped", that is what happens when ExtraTunnel is set to Enforce.
> - **Disconnect takes the proxy and certificate variables off the computer** and out of Claude Code's settings file, and
>   Connect puts them back. Neither cuts a connection that is open: each request on it is looked at afresh, and passes
>   untouched while disconnected.
> - **Pictures are sent on** unless an admin turns on "Take pictures out".
>
> Tested with the same rig as before (a real TLS client, the Guard proxy on a loopback port, a local stand-in for the
> providers and sites): `tests/test_stance_intercept.py`, `tests/test_default_way.py`. **Not tested:** any of this
> against a real provider, a real chat site or a real browser. Two things stay as they were: an app that does not accept
> the tunnel's certificate fails to connect whatever the setting, because by then the tunnel has already answered in the
> provider's name; and a terminal opened while connected the intercept way keeps `HTTPS_PROXY`, so it cannot reach
> anything if ExtraTunnel is closed.

Interception is what makes ExtraTunnel behave like a VPN for AI: connect the intercept way, and what any program on this computer sends to an AI provider is sealed on the way out, with no setting in the program.

Without it, sealing only happens for traffic a tool is told to send to the gateway (a base-URL setting per tool, which is what a plain Connect sets). With it, the tunnel opens AI traffic on the device itself.

Status on 24 November 2026 (everything below this line was written then, with interception as the default and refusing as the rule): built and tested on one Mac. Claude Code, curl, Python (requests, httpx) and Node were run for real through it. The step that adds the certificate to the real macOS keychain was **not** run on this machine (only the owner does that, by pressing Connect); it is tested with a faked `security` command, and the read-only check was run for real. Windows and Linux code has not run on a real Windows or Linux machine. Of the chat sites, ChatGPT with nobody signed in was run against the live site in Chromium and WebKit with no browser add-on; signed-in ChatGPT, Claude and Gemini have **not** been run against the live sites. "What was tested, and how" says exactly where the line is.

## What is opened, and what is not

To seal a request, the tunnel has to read it. An app sends it encrypted to the provider, so the tunnel answers in the provider's name on this computer, reads the request, seals it, and sends the sealed request to the real provider over a new, verified, encrypted connection.

| Traffic | What happens |
| --- | --- |
| A connection to one of the 22 AI providers in the table below (33 host patterns) | **Opened on this computer, when connected the intercept way.** Each request inside is sealed, passed or refused by the rules below. Connected by address (the default), these are not opened |
| A connection to any other host in the AI catalogue (Bedrock, Vertex, Copilot, Cursor, Perplexity and so on) | **Not opened.** Written down by Guard, and refused by host name only when ExtraTunnel is set to Enforce |
| chatgpt.com, claude.ai, gemini.google.com | **Not opened** unless the owner switches that site on. Until then it is left alone (under Enforce: open only while the browser extension is checking in). Switched on: opened, sealed, and given a page helper, with no browser add-on (see "Chat websites with no browser add-on") |
| Every other host: your bank, your mail, GitHub, everything that is not AI | **Not opened, not read.** Browsers do not even send it to the tunnel. With the intercept way a terminal tool sends it through the local proxy, which relays it byte for byte without looking inside |
| Connections from other devices on the network (phones) | **Not opened.** Only connections from this computer are |

This is enforced in three places, not one:

1. The proxy only hands a connection to the interceptor when the host is in `intercept/routes.py` (or is a chat site whose adapter is on), the connection comes from this computer, and the port is 443.
2. The certificate itself cannot be used for anything else. It carries a name constraint listing only the AI hosts (see below). If the tunnel tried to answer for `mybank.example`, the app would reject it. This is tested with a real TLS handshake.
3. Interception is off until the Switch turns it on (for the intercept way, or for a chat site that is switched on), and the Switch turns it off again on Disconnect.

## The certificate

Apps only accept an answer "in the provider's name" from a certificate authority they trust. So ExtraTunnel makes one for this device.

| | |
| --- | --- |
| Where | `~/.extratunnel/intercept-ca.pem` (the certificate, public) and `~/.extratunnel/intercept-ca.key` (its private key) |
| The key | Created on this computer on the first Connect. File mode 0600 in a folder with mode 0700, readable only by you. It is not copied, uploaded or shown. It is stored as a plain file: anyone who can read your files as you can read it, the same as your SSH keys |
| Name on it | `ExtraTunnel local tunnel (this device only)` |
| Valid for | 2 years. `extratunnel switch remove-certificate`, then Connect, makes a new one |
| What it can sign | TLS server certificates only (extended key usage `serverAuth`), and it cannot create another authority (path length 0) |
| Which names | Only the AI hosts the tunnel can seal, as a critical name constraint: 35 names such as `api.anthropic.com`, `api.openai.com`, `openai.azure.com`, `generativelanguage.googleapis.com`, `claude.ai`. Not a whole vendor (`google.com`, `googleapis.com` and `openai.com` are not on it). `extratunnel switch certificate` prints the list |
| Per-host certificates | Made when a connection needs one, valid 3 days, kept in memory. One key for all of them, which exists only inside the running server |
| Trusted how | macOS: `security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db <certificate>`. That is your user's login keychain, for TLS servers only, not the system-wide store. macOS shows its password dialog; that dialog is the consent. Windows: `certutil -user -addstore Root <certificate>` (Windows shows its own warning). Linux: the steps are printed, nothing is done for you |

Two more files are written for command-line tools, which do not read the keychain:

- `intercept-ca-bundle.pem`: the ordinary public roots (the `certifi` list, plus the roots your operating system has) plus the ExtraTunnel certificate. Tools that take one file as their whole trust list are pointed at this.
- `intercept-ca-extra.pem`: just the ExtraTunnel certificate, for tools that add a file to their built-in list.

If one of those variables already pointed at a file (a company root, say), its certificates are copied into both files so they stay trusted, and the variable is put back on Disconnect.

### Removing it

```
extratunnel down                         # Disconnect first
extratunnel switch remove-certificate    # asks for your password again
```

This runs `security remove-trusted-cert <certificate>` and `security delete-certificate -Z <its hash> <login keychain>` (Windows: `certutil -user -delstore Root <hash>`), then deletes the certificate and the key. The bundle file is rewritten without the certificate rather than deleted, so a terminal that is still open keeps working. It is a separate command from Disconnect on purpose: trusting a certificate needs your password each time, and Disconnect should not make the next Connect ask again. `--dry-run` shows the commands. The same thing by hand: Keychain Access > login > Certificates > "ExtraTunnel local tunnel (this device only)" > delete.

## What Connect changes on this computer

This is what connecting **the intercept way** changes: `extratunnel up --intercept`, `extratunnel switch on --intercept`, or `POST /api/switch {"on": true, "mode": "intercept"}`. A plain Connect does steps 1 and 5 only, and sets the three gateway address variables instead of step 4 (`SWITCH.md`). `--dry-run` prints every step and does none.

| Step | Change | Undone by |
| --- | --- | --- |
| 1 | Two gateway tokens, in `~/.extratunnel/switch-tokens.json` | Kept |
| 2 | The certificate and key, if there is none yet | `remove-certificate` |
| 3 | The certificate trusted for your user, if it is not yet. **Password dialog** | `remove-certificate` |
| 4 | Environment for programs opened from now on (macOS `launchctl setenv`, Windows `HKCU\Environment`, Linux `env.sh`): `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, `NODE_USE_ENV_PROXY`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`. The same in `env.sh`, `env.ps1`, `env.fish` | Disconnect puts each back to what it was |
| 5 | The automatic proxy setting points at `http://127.0.0.1:8787/proxy.pac` (browsers and desktop apps) | Disconnect |
| 6 | Interception on (a setting in ExtraTunnel's own database) | Disconnect |

If any step fails, including you cancelling the password dialog, the earlier steps are undone and the switch stays off.

Disconnect (the button, or `POST /api/switch {"on": false}`) undoes 4 and 6: the variables come off the computer and out of the env files and Claude Code's settings file, and interception is switched off. The automatic proxy setting stays, and the rules file it points at answers `DIRECT` for everything while disconnected. Connections that are open are not closed; what is left on them passes untouched. `extratunnel down` (Remove from this computer) undoes 4, 5 and 6 exactly. The certificate stays trusted until you remove it. With interception off, a trusted certificate does nothing: nothing presents it.

**One thing to know, and the reason this way is not the default.** While connected the intercept way, terminal tools send *all* their HTTPS through the local proxy (it relays everything that is not AI without reading it). When the server stops in an orderly way it takes the variables off the computer first. But a terminal that was opened while connected keeps them: if ExtraTunnel is then closed, or crashes, the tools in that terminal cannot connect to anything until the terminal is reopened, the variables are unset in it, or ExtraTunnel runs again. `extratunnel switch status` says so when it happens.

### The variables, and why each is safe

| Variable | Set to | Who reads it | Source |
| --- | --- | --- | --- |
| `HTTPS_PROXY`, `HTTP_PROXY` | `http://127.0.0.1:8788` | Claude Code ("respects standard proxy environment variables"), curl (`HTTPS_PROXY` in either case; `http_proxy` only in lower case, so curl ignores `HTTP_PROXY`), Python requests and httpx, Node with the next variable | code.claude.com/docs/en/network-config, curl.se/docs/manpage.html, requests.readthedocs.io (Advanced usage), python-httpx.org/environment_variables |
| `NODE_USE_ENV_PROXY` | `1` | Node 22.21+ and 24+: makes `fetch` and `https` follow the two variables above | nodejs.org/api/cli.html |
| `NO_PROXY` | `localhost,127.0.0.1,::1` plus whatever was there | All of the above. Keeps local addresses, and the tunnel itself, out of the proxy | same pages |
| `NODE_EXTRA_CA_CERTS` | `intercept-ca-extra.pem` | Node, Claude Code, Gemini CLI. **Adds** to the built-in roots ("will be extended with the extra certificates"), so it cannot break anything | nodejs.org/api/cli.html, code.claude.com/docs/en/network-config |
| `SSL_CERT_FILE` | `intercept-ca-bundle.pem` | Python (`ssl`, httpx), curl, Codex ("fallback PEM CA bundle path"). **Replaces** the tool's roots, which is why it points at a bundle holding all the public roots too | python-httpx.org/environment_variables, curl.se/docs/sslcerts.html, Codex configuration reference |
| `REQUESTS_CA_BUNDLE` | the bundle | Python requests. Replaces its roots; same reasoning | requests.readthedocs.io |
| `CURL_CA_BUNDLE` | the bundle | curl ("used as the `--cacert` value") | curl.se/docs/sslcerts.html |
| `GIT_SSL_CAINFO` | **not set** | git does not talk to a host the tunnel opens, so it needs nothing. Setting it would only add risk | |

Checked on this Mac with the real programs: system curl (LibreSSL), Python requests 2.34 and httpx 0.28, Node 22.23 `fetch`, Claude Code. Not checked with the real program: Codex, Gemini CLI, aider (none was installed). The status marks Codex and Gemini CLI "Check once" for that reason: their documentation does not say whether they follow `HTTPS_PROXY`.

If the computer already has an `HTTPS_PROXY` that something else set, the Switch leaves it alone and falls back to the older base-URL variables for terminal tools.

### The way by address is the default

A plain Connect (or `extratunnel switch on --base-url`, or `{"on": true, "mode": "gateway"}`) sets `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `OPENAI_API_BASE`, with no certificate and nothing opened. It is also what happens if the intercept way was chosen and the running server cannot open traffic. The way an admin names is kept for later Connects, and `EXTRATUNNEL_WAY=intercept` chooses it for a whole installation. See `SWITCH.md`.

The gateway treats Claude Code's requests the same way the interceptor does (it uses the same adapter): the system text an app's provider checks is left exactly as sent, the rulebook goes into a message and only when something was swapped, and a request in which nothing was swapped leaves as the very bytes Claude Code sent. Addresses the gateway does not seal (Claude Code's own sign-in, settings and usage calls, `/v1/embeddings`, `/v1/files` and so on) are handed to the provider untouched with the tool's own key, and written down, unless ExtraTunnel is set to Enforce. Tested with requests written from Claude Code's known shape against a recorder (`tests/test_sealing_coding.py`, `tests/test_stance.py`); **a real Claude Code session through the gateway address has not been run.**

## What happens to each request

Inside an opened connection the tunnel decides per request, by method and path:

What "refused" means below depends on how ExtraTunnel is set. Under Enforce the app gets the refusal described. Under Protect and Observe a request this list refuses is sent on exactly as the app wrote it, and written down; under Observe the sealed ones are sent as written too.

1. **Sealed.** The request is one of the known chat formats. Private details are replaced, a signed receipt is written, the sealed body goes to the provider with the app's own key or sign-in untouched, and the reply (streamed or not, tool-call arguments included) gets the real values back. The language guide is added only when something in the request was swapped: to the system prompt, or, for an app whose system text its provider checks (Claude Code), to the message where the first stand-in appears. A request in which nothing was swapped is sent as the very bytes the app sent, and its reply is handed back as it arrives, tool-call arguments included.
2. **Refused.** It carries content the tunnel cannot seal (a file, audio, text to embed, a batch). The app gets a JSON error in the provider's own error format saying what was refused and why. Nothing is sent.
3. **Passed.** It carries no prompt content (listing models, signing in). Forwarded with the body untouched; headers are forwarded minus the hop-by-hop ones.
4. `GET`, `HEAD`, `OPTIONS` (and `DELETE` with no body) pass.
5. **Anything else is refused.** An unknown `POST`, `PUT` or `PATCH` to an AI provider is not sent, because the tunnel cannot tell whether the body holds private text. Under Enforce that means a provider's new endpoint is blocked until it is added to the table, not leaked. Under Protect, the default, it is sent as written and written down, so a tool that calls it keeps working.

A request that looks like a known endpoint but does not have the expected shape (no `messages` list, say) is treated the same way: refused under Enforce, sent as written otherwise.

Adapters: `anthropic` = Anthropic Messages, `chat` = OpenAI Chat Completions, `responses` = OpenAI Responses, `gemini` = Google's native format. The first three are the gateway's existing code (`gateway.py`); the Gemini one is new (`intercept/gemini.py`). Paths are matched by their ending because every OpenAI-compatible provider puts a different prefix in front.

| Provider and hosts | Sealed | Also refused by name | Path read from |
| --- | --- | --- | --- |
| **Anthropic** `api.anthropic.com` | `POST /v1/messages`, `/v1/messages/count_tokens` (anthropic) | `/v1/messages/batches`, `/v1/files`, `/v1/complete`, Claude Code's usage reporting (`/api/event_logging/`) | Anthropic's API reference |
| **OpenAI** `api.openai.com`, `eu.`, `us.` | `POST …/chat/completions` (chat); `…/responses`, `/responses/compact`, `/responses/input_tokens` (responses) | embeddings, audio, files, uploads, images, videos, batches, the old `/completions`, moderations, realtime | OpenAI's API reference for `/responses`; the others from general knowledge |
| **Google Gemini** `generativelanguage.googleapis.com` | `POST …:generateContent`, `:streamGenerateContent` (both stream forms), `:countTokens` (gemini); `/v1beta/openai/chat/completions` (chat) | file upload, `:embedContent` and the batch forms, `:batchGenerateContent`, `:predict` (images), `cachedContents`, `interactions` | ai.google.dev API reference and the OpenAI-compatibility page |
| **OpenRouter** `openrouter.ai`, `*.openrouter.ai` | chat, responses, `/v1/messages` (anthropic) | as OpenAI | OpenRouter docs (chat, responses); messages from general knowledge |
| **Groq** `api.groq.com` | chat, responses | as OpenAI | Groq docs |
| **Mistral** `api.mistral.ai`, `codestral.mistral.ai` | `POST /v1/chat/completions` | as OpenAI, plus `/fim/completions`, `/agents/completions`, `/conversations`, `/ocr` | Mistral API reference |
| **DeepSeek** `api.deepseek.com` | chat; `/anthropic/v1/messages` (anthropic) | as OpenAI | DeepSeek docs |
| **xAI** `api.x.ai` | chat, responses, `/v1/messages` | as OpenAI | xAI docs (responses); the others from general knowledge |
| **Together** `api.together.xyz`, `api.together.ai` | chat, responses, `/v1/messages` | as OpenAI | Together docs |
| **Fireworks** `api.fireworks.ai` | chat, responses, `/inference/v1/messages` | as OpenAI | Fireworks docs |
| **Perplexity** `api.perplexity.ai` | `POST /chat/completions` | as OpenAI, plus the newer `/v1/sonar` and `/v1/agent` (shape not confirmed) | general knowledge; their docs now show the newer paths |
| **Azure OpenAI and AI Foundry** `*.openai.azure.com`, `*.services.ai.azure.com`, `*.inference.ai.azure.com`, `*.cognitiveservices.azure.com` | chat (deployment paths and `/openai/v1/`), responses, `/anthropic/v1/messages` | as OpenAI | Microsoft Learn for the first two hosts; the rest from general knowledge |
| **Cerebras** `api.cerebras.ai`, **Hugging Face router** `router.huggingface.co`, **Nvidia NIM** `integrate.api.nvidia.com`, **Vercel AI Gateway** `ai-gateway.vercel.sh`, **Moonshot** `api.moonshot.ai`/`.cn`, **Z.ai** `api.z.ai`, `open.bigmodel.cn`, **Novita** `api.novita.ai` | chat | as OpenAI | each provider's docs |
| **DeepInfra** `api.deepinfra.com` | chat, responses | as OpenAI | DeepInfra docs |
| **SambaNova** `api.sambanova.ai` | chat | as OpenAI | general knowledge (their docs page did not load) |
| **Cohere** `api.cohere.com`, `api.cohere.ai` | only `POST /compatibility/v1/chat/completions` | Cohere's own `/v2/chat`, embed, rerank | Cohere docs |

The exact rules and the page each was read from are in `extratunnel/intercept/routes.py`, and `GET /api/intercept/table` returns them. "General knowledge" entries were not confirmed on a page that day; if one is wrong, a request of the wrong shape is refused under Enforce and sent as written otherwise.

What is passed on Anthropic's host besides reads: `POST /v1/oauth/token`, `/api/oauth/…`, `/api/claude_code/…`, `/api/eval/…`. These are Claude Code's own sign-in and feature-flag calls, seen by path when the real tool ran. They carry tokens and settings, not prompt text. Its usage reporting is refused under Enforce (Claude Code carries on without it) and sent on as written otherwise.

### Catalogued providers that are not opened (blocked under Enforce, written down otherwise)

| Provider | Why |
| --- | --- |
| Amazon Bedrock | Each request is signed over its body with the caller's AWS secret key. The tunnel cannot change the body without breaking the signature. Replies stream in a binary format |
| Google Vertex AI | The same JSON as Gemini and as Anthropic (for Claude), so the adapters would fit. Not done: the address form was not confirmed on Google's page and nothing was tested |
| Cohere's own API, Replicate, Hugging Face inference endpoints, AI21, Hyperbolic, Baseten, fal, SiliconFlow, Alibaba Model Studio, MiniMax, Volcengine, Baidu Qianfan, Cloudflare AI Gateway, Portkey, Jina, Voyage, GitHub Models | Request shape not confirmed from documentation |
| ElevenLabs, Stability, AssemblyAI, Deepgram | Audio and images: nothing to seal |
| WebSocket connections on any API host (OpenAI Realtime, Gemini Live) | Under Enforce: refused with a clear error; most tools fall back to ordinary requests. Otherwise: relayed to the provider unread, and written down |

### Pictures and files inside a chat request

The same as the gateway, and the same for Gemini: a picture is sent on as it is (the receipt counts it under `image_sent`), unless an admin set the `images` policy to `block` ("Take pictures out" in Settings), in which case it is replaced by a note. Other files inside a chat request (PDF, audio) are replaced by a note, and the receipt counts what was removed.

## Chat websites with no browser add-on

`chatgpt.com`, `claude.ai` and `gemini.google.com` have no published format, and until now covering them in a browser meant loading an add-on by hand. A site that is switched on needs nothing in the browser: the tunnel already answers for the site on this computer, so it does the add-on's job from there. It works the same in any browser that uses the computer's network settings and trusts the certificate (Chrome, Safari, Arc, Edge, Brave).

```
extratunnel switch sites --enable chatgpt          # or: POST /api/intercept {"sites": {"chatgpt": true}}, or the button under Browser chat sites
```

Nothing changes until a site is switched on, and every site is off until then. While it is off the site is left alone: not opened, not given a helper, not refused (under Enforce: open only while the browser extension is checking in). Switching the first site on while connected makes and trusts the certificate if that has not happened yet (the operating system asks for the password); if that does not happen, the site goes back off. Only the sites that are on are opened: provider APIs are not, unless the intercept way was chosen.

### What the tunnel does for a site that is on (`intercept/page.py`)

1. **The message is sealed on its way out**, by that site's adapter (`intercept/sites.py`), not in the page. The page keeps showing what you typed. The language guide goes in front of the first message of a chat, between two marker lines.
2. **The page gets a helper.** Into the site's HTML document the tunnel adds one tag, `<script src="/__extratunnel__/page.js">`, and answers that address itself. The script is the add-on's own page code (`intercept/pagekit/ext`, copied from `extension/` by `scripts/sync_pagekit.py`) with a stand-in for `chrome.runtime` (`pagekit/shim.js`). It puts the real values back into what the page shows, whatever format the site streams its answer in, shows the status pill by the message box, and checks in every 20 seconds.
3. **Nothing under `/__extratunnel__/` is sent on to the site.** The helper's calls (`POST /__extratunnel__/rpc`: check in, turn placeholders back into values) are answered on this computer from the Codebook. There is no token in the page at all. Only the site's own page may call it (the browser's `Sec-Fetch-Site` and `Origin` are checked).
4. **The page's security policy stays as strict as it was.** If the policy allows scripts by nonce, the tag gets the page's own nonce and the policy is not touched (ChatGPT: no change at all). Only a policy that would refuse the tag gets one nonce made for that tag, and, if needed, the one address `https://<site>/__extratunnel__/` for the helper's calls. No `unsafe-inline`, no wildcard.
5. **A message from a page that is not checking in is not sealed.** The page could not show the answer with your details put back. Under Enforce the message is stopped with "Reload the page". Otherwise it is sent as typed and written down, so a page that was open before Connect keeps working, unsealed, until it is reloaded. A program that is not a web page (the desktop app, a command-line tool) is not held to this.
6. **Every other request the page sends is read before it leaves (the backstop).** Under Enforce an unknown request on a switched-on site no longer simply passes; under Protect and Observe the backstop only counts what it would have stopped and stops nothing. Under Enforce a request is stopped if it carries: an email address, a card number or a phone number anywhere; typed-looking text with a listed name or an address in it; a detail that was sealed in the last 15 minutes (so a detail cannot leave by a side door, such as a title or a draft); a file or picture upload; or more than 8 MB. The sealed message itself is checked once more for the same details in its other fields. The page shows a banner saying what was stopped. This is what closes the hole found on 24 November 2026, when signed-out ChatGPT turned out to send messages to an address no adapter knew and they left as typed.

One Codebook is kept per site, shared by all its chats, so the page can put values back in any chat and after a reload without knowing which chat a placeholder came from. The price: the site can tell that the same placeholder in two of your chats is the same value.

### What this cannot do

- The real values are put back **inside the site's own page**. The site's own code could read them there, exactly as it could with the add-on. The backstop is what stops them being sent back; it does not catch everything (next point).
- Outside a known message field the backstop uses the detector, not the strict rule used for the message itself. A single unusual name on its own, an unlisted name, or private text with no name, number or address in it would pass on an unknown address.
- WebSockets on a chat site are still relayed unread. `ws.chatgpt.com` and `ab.chatgpt.com` (the page's web socket and its experiments service) are relayed unread as helper hosts of ChatGPT.
- A page that was already open before Connect keeps its old direct connections for a while and is not covered until it is reloaded.
- Uploads are not sealed. Under Enforce they are stopped; otherwise they are sent as they are.
- Firefox does not use the system's certificates unless told to (see "What breaks").

### What is checked, and what is not

| Site | State | Sealed | Not checked |
| --- | --- | --- | --- |
| ChatGPT, nobody signed in | **Checked on the live site**, Chromium and WebKit, 24 Nov 2026 (`tests/e2e/chat_site_live.py`) | `POST /unauth-mweb/conversation/updates`, a form with a plain `prompt` field | Pictures (refused) |
| ChatGPT, signed in | Written, **not checked**, and off until you run `extratunnel switch sites --signed-in chatgpt` (or `{"signed_in": {"chatgpt": true}}`). Until then a message from a signed-in page is sent as typed and written down (stopped, under Enforce) | `POST /backend-api/conversation` and `/backend-api/f/conversation`, and `/backend-anon/...` (the same web app with nobody signed in); Codex signed in with ChatGPT: `/backend-api/codex/responses` | Whether the message is where the adapter expects it. If it is not, the message is sent as typed and written down (refused, under Enforce) |
| Claude `claude.ai` | Written, **not checked**, off | `POST …/chat_conversations/{id}/completion`, `/retry_completion`, and the conversation title | Everything. Needs an account |
| Gemini `gemini.google.com` | Written, **not checked**, off | `POST …/BardFrontendService/StreamGenerate` | Everything. Needs an account. Gemini's page policy uses Trusted Types; the helper builds its page elements without HTML strings, but that has not been run there. Uploads go to `content-push.googleapis.com`, which is not catalogued |

Two risks on first try of an unchecked site. Its format may differ from what the adapter expects: under Protect the message then goes as typed, unsealed, with a "let through" row in the live feed; under Enforce it is refused or stopped by the backstop (the site looks broken, and the message does not go out unsealed). And any of these sites can change its format any day; that goes the same way. So under the default, "the site works" does not by itself mean "the message was sealed": the live feed and the receipts say which.

### How to check a site with a signed-in browser

This is the shortest way to check signed-in ChatGPT, Claude or Gemini yourself, in your own browser. Use made-up details only.

1. Connect, then switch the site on (`extratunnel switch sites --enable claude`; for signed-in ChatGPT also `--signed-in chatgpt`), and turn learn mode on (`extratunnel switch learn on`). Reload the site's page.
2. Look for the small ExtraTunnel pill next to the message box. No pill after a reload means the helper did not get into the page; the Browser chat sites line in ExtraTunnel says why.
3. Send: `Write a one line note to Dana Whitlock, dana.whitlock@example.com, about booking ZEPHYR-7741.`
   - **Working:** the answer reads normally with the name, address and code in it, the pill says how many details stayed on this device, and ExtraTunnel's live feed shows the message with the site's name.
   - **Not sealed (the default setting):** the answer reads normally but the live feed shows a "let through" row and no receipt for the message. It went as typed. Send the file from step 5.
   - **Not working, but safe (Enforce):** the site shows an error and a banner says ExtraTunnel stopped something. The message was not sent. Send the file from step 5.
   - **Wrong:** the answer shows `⟦NAME_1⟧` and stays that way. The message was sealed, but the page could not put the values back.
4. To see what the site received, open the same chat on a phone, or switch the site off and reload: your message there must show placeholders, not the name.
5. `extratunnel switch learn off`, and send `~/.extratunnel/intercept-learn.json` to whoever maintains the adapter. It holds the layout of what the site sent and no content.

`extratunnel switch sites -v` prints a shorter list per site.

### Learn mode

```
extratunnel switch learn on      # then use the site for a minute
extratunnel switch learn off
extratunnel switch learn show    # or read ~/.extratunnel/intercept-learn.json
extratunnel switch learn clear
```

While it is on, for each request on those three hosts the tunnel writes the **shape** only: the path with ids replaced (`/backend-api/conversation/{uuid}`), the names of query keys and headers, the content type, and the body as a skeleton in which every text is replaced by `str:<length>`, every number by `int` or `float`, and object keys are kept only when they look like field names. Streamed replies become a list of distinct event skeletons. No text, number, cookie, token or id is written. The file is readable only by you and is safe to hand to whoever repairs the adapter.

Learn mode does not open a site that Guard would not let through anyway: with the adapter off, under Enforce, it only records while the browser extension is checking in. A request the backstop stopped is recorded too (its layout, with no reply), because that is the request an adapter has to be taught.

## Which app made the call

When a connection opens, the tunnel asks the operating system which process owns it (macOS and Linux: `lsof -nP -iTCP:<port>` then `ps`; Windows: `GetExtendedTcpTable`), in a worker thread. The receipt and the live feed then say "Claude Code", "Google Chrome" or "curl". The request does not wait for this: if the answer is not there yet, the name comes from the User-Agent header. Checked on this Mac (`Claude Code`, `curl`, `Node`, `Python (requests)`); the Windows path is tested with a made-up table only.

## What breaks, and how it fails

These apply when traffic is opened on the device (the intercept way, or a chat site that is switched on). The first five fail in the connection itself, not in a rule that can be relaxed, so the app's AI call does not go through whatever ExtraTunnel is set to.

| What | How it fails | What to do |
| --- | --- | --- |
| **Apps that pin the provider's certificate** | The app rejects the tunnel's certificate and its AI call fails. The status shows "the app did not accept the tunnel's certificate" with the host | Nothing can be done from outside the app. Use the provider through another tool |
| **Firefox** | Firefox keeps its own list of authorities. If it does not accept the system's, AI provider pages fail with a certificate error | `about:config` > `security.enterprise_roots.enabled` = true, or import the certificate in Firefox's settings. Not tested |
| **Tools with their own certificate bundle** that ignore the variables above (some Java and Go programs, Electron apps with a custom check) | TLS error in the tool | Point the tool at `~/.extratunnel/intercept-ca-bundle.pem` with its own option |
| **HTTP/3 (QUIC)** | Not an issue: browsers do not use QUIC through an HTTP proxy. A program that ignores the proxy altogether is not opened at all; see the next table | |
| **HTTP/2 to the app** | The tunnel offers HTTP/1.1 only to the app. Every tested client accepted that. A client that insists on HTTP/2 (gRPC) fails to connect | |
| **The ExtraTunnel server stopped or crashed (intercept way)** | A terminal opened while connected still has the proxy variables, so its tools cannot reach anything. Browsers fall back to a direct connection unless ExtraTunnel is set to Enforce | `extratunnel up`, or reopen the terminal |
| **A request larger than 64 MB**, or compressed with something other than gzip or deflate | Under Enforce: refused with a message. Otherwise: sent on as written, unsealed | |
| **The old `functions` call format with streaming** | Under Enforce: refused with a message (the newer `tools` format works). Otherwise: sent on as written, unsealed | |
| **Certificate older than a newly sealable host** | That host is not opened: blocked under Enforce, relayed unread otherwise. The status says so | `remove-certificate`, then Connect |

What still gets through unsealed, because the tunnel does not see it or does not handle it:

| Gap | Why |
| --- | --- |
| A program that ignores both `HTTPS_PROXY` and the system proxy setting | It connects straight to the provider. Only a firewall rule closes this |
| A terminal that was already open before Connect | It does not have the variables until you run `source ~/.extratunnel/env.sh` or reopen it |
| A connection that was opened while disconnected | It was relayed unread and stays that way until the app closes it; pausing and resuming do not cut connections. Under Enforce, Connect closes such connections so they start afresh |
| Anything the tunnel could not handle, under Protect or Observe | Sent as written and written down: unknown endpoints, uploads, WebSockets, requests of an unexpected shape, messages from a page with no helper |
| AI inside other products (Copilot in Office, Gemini in Gmail), AI hosts not in the catalogue, a personal relay in front of a provider | Same hosts as ordinary work, or unknown hosts. Not opened, not blocked |
| Text on an endpoint the adapter does not know, **on a chat site** | Under Enforce: read by the backstop and stopped when it carries what the backstop looks for (see "Chat websites with no browser add-on"); text with none of that in it passes. Otherwise it passes and is counted |
| Fields the adapters leave alone | Tool and function *definitions*, JSON schemas and `metadata` are treated as fixed application text: recorded by hash in the receipt, not sealed. This is the gateway's existing rule |
| What the sealing itself lets through | Interception adds no detection of its own. In the `agent` profile used for API traffic, a bare number with no currency sign or label (`owes 18250.75`) is left as it is; `$18,250.75` is sealed. That is the engine's rule, seen during this testing |
| A VPN, or someone with admin rights | They can take over routing, or turn it off |

## Routes and commands

| Route | Who | What |
| --- | --- | --- |
| `GET /api/switch` | Signed-in user | Now also `mode` (`gateway` or `intercept`), `stance`, a `certificate` object (created, trusted, fingerprint, expiry, the names it is limited to, the one-time step if it is not trusted) and an `intercept` object (on, running, requests sealed / passed / refused, the hosts in each group, last error, added milliseconds, chat sites, learn) |
| `POST /api/switch` | Admin | `{"on": true, "mode": "intercept"}` installs the certificate if needed and connects the intercept way. `{"on": true}` connects the way last chosen by name, by address until one is |
| `POST /api/switch/remove-certificate` | Admin | Stops trusting and deletes the certificate. Refused while the switch is on |
| `GET /api/intercept` | Signed-in user | The two objects on their own |
| `POST /api/intercept` | Admin | `{"sites": {"chatgpt": true}}`, `{"signed_in": {"chatgpt": true}}`, `{"learn": true}`. Switching a site on while connected trusts the certificate if needed; `409` with the reason, and the site back off, if that does not happen |
| `GET`, `POST` `https://<chat site>/__extratunnel__/…` | The site's own page, through the tunnel | The page helper and its calls. Answered on this computer, not sent on |
| `POST /api/intercept/certificate` | Admin | `{"action": "create" \| "install" \| "remove"}` |
| `GET /api/intercept/ca.pem` | Signed-in user | The certificate (not the key) |
| `GET /api/intercept/table` | Signed-in user | The treatment table with sources, and the chat sites with their checks |
| `GET`, `DELETE /api/intercept/learn` | Admin | The learned shapes |

Commands: `extratunnel up [--intercept]`, `down`, `switch status`, `switch on [--base-url | --intercept]`, `switch mode [observe | protect | enforce]`, `switch certificate`, `switch remove-certificate`, `switch sites [--enable … --disable … --signed-in chatgpt]`, `switch learn`.

## What was tested, and how

Internal tests, one Mac. The first row is from 26 November 2026, after stage 1. Every other row was run on 24 November 2026, with interception as the default and refusing as the rule, and was **not run again**; those results describe the intercept way under Enforce.

| Check | How | Result |
| --- | --- | --- |
| Stage 1 defaults | `cd app && .venv/bin/python -m pytest -q` (962 pass), in particular `tests/test_stance_intercept.py`, `tests/test_default_way.py`, `tests/test_sealing_coding.py` | Under Protect: unknown endpoints, embeddings, batches, Claude Code's usage reporting and a request of the wrong shape reach the stand-in provider as written and are written down; a WebSocket to a provider is relayed; a failed check does not stop a sealed request. Under Observe: the body that leaves is byte for byte the one sent, and the receipt holds counts. Chat sites: none is opened until switched on; one that is on stops no message. A connection opened while sealing is on keeps working, unsealed, after Disconnect, and is sealed again after Connect, without being closed |
| Unit and live tests (24 November) | `cd app && .venv/bin/python -m pytest -q --deselect tests/test_guard_live.py` | 726 pass, 79 of them the interception tests (the rest is the existing suite plus what was being built alongside that day). The interception tests run a real proxy, a real TLS client and a local stand-in for the providers, on both asyncio and uvloop |
| Real coding agent, real provider, no base-URL setting | `tests/e2e/intercept_leak.py`: Claude Code (haiku) given only the variables the Switch sets, four tasks on a folder of planted private data, talking to the real `api.anthropic.com` | Run twice. 4 of 4 tasks correct both times. 20 and 18 requests sealed. **0 of 30 planted values in any outbound payload.** Receipts name the app "Claude Code" |
| Real curl, Python requests, Python httpx, Node fetch | Same script, same variables, calling `api.openai.com`, `api.groq.com` and `generativelanguage.googleapis.com`. There is no key for these here, so the server sent them to a local stand-in that speaks their formats; the client side was entirely real | All replies restored; the stand-in saw none of the planted values. Embeddings refused; Bedrock refused at connect; `example.com` untouched with its own certificate |
| A flagged value, looked into | In the first run a scan of all 58 payloads found the word "Margaret" once, outside the agent's payloads. It did not recur in three further runs, nor in 40 re-seals of the same text under fresh keys | The mechanism was reproduced: made-up stand-in names are drawn at random from a list, and about 4 in 6,000 conversations get one that contains the planted first name ("Margarete", "Margareta"). In those the real surname, email and card were all replaced. The first run's payload itself was not kept, so this is the likely explanation, not a proven one |
| Time added | Same script, 30 requests each | Small request: 0.4 ms direct to the stand-in, 2.5 ms through the tunnel. A 71,000-character prompt: 1.4 s the first time (sealing), 45 ms when repeated (remembered blocks). Sealing time per request over one whole run (56 requests, 18 of them Claude Code's): median 1.1 ms, 90th percentile about 160 ms. Claude Code's requests are the slow ones because they are large: median 147 ms and 328 ms at the 90th percentile over the 4 requests of a first, cold run |
| Streaming | Unit test holds the provider back after its first piece and checks the client already has it; the script times the first piece | Pieces are forwarded as they arrive. First piece 1.8 ms after the request against the stand-in |
| The certificate is useless for other names | A real TLS handshake with a certificate signed by the device key for `mybank.example` | Rejected by the client |
| An app that does not trust the certificate | Client with the ordinary public roots only | Handshake fails, nothing reaches the provider, the status records it |
| macOS trust check | `security verify-cert -c <certificate> -p ssl -l -L -q` on a certificate that is not trusted | Run for real: reports not trusted |
| macOS trust install and removal | | **Not run.** Faked `security`. Only the owner pressing Connect does this |
| Connect and Disconnect | Sandboxed Switch over the real HTTP API | Variables, proxy setting and interception set and put back exactly; certificate kept; cancelling the dialog leaves nothing changed |
| ChatGPT in a browser with no add-on | `tests/e2e/chat_site_live.py`: the real chatgpt.com, nobody signed in, headless Chromium and WebKit through a sandbox tunnel. Two messages in one chat, a reload, one more message, each with a planted name, email, card number and code | Both browsers: **none of the planted values in any of the requests that left** (3 sealed messages and 65 or 66 other requests each), the page shows the real values in every answer with no placeholder left on screen, one receipt and one live-feed entry per message naming chatgpt.com. On this site a signed-out chat is not kept across a reload (true without ExtraTunnel too); after the reload the helper is back and a new message works. Result in `tests/e2e/results/chat-site.json`. Nine browser sessions were run while this was built. In two of them the backstop wrongly stopped one of the site's own background requests (the chat itself was unaffected both times): once a tracking label, "No-Auth Login Upsell Inline Card", was taken for a name, and once something was taken for a phone number. The second request was not kept; a timing value such as `5334.800000011921` is taken for a phone number by the detector, which is the likely cause, not a proven one. Both kinds are now ruled out (a name must be on the list of real names; a decimal number is not a phone number). The two sessions run after the last fix had no false stop, which is too few to say it cannot happen again |
| The page helper, the page policy, the backstop | `tests/test_intercept_page.py` (a local stand-in for the site) and `extension/test/unit/tunnel-shim.test.mjs` | 40 tests: the tag and the nonce, policies left alone or given one nonce, nothing under `/__extratunnel__/` reaching the site, the helper's calls refused to other sites' pages, private details on unknown requests stopped, the site's own background requests passing byte for byte |

Not tested: the real keychain install, real Windows, real Linux, Firefox, the real Safari and Chrome through the system proxy with the certificate trusted (the browser check above used headless Chromium told to trust the tunnel's key, and headless WebKit told to ignore certificate errors), signed-in ChatGPT, Claude and Gemini against the live sites, Codex, Gemini CLI, aider, any provider other than Anthropic with a real key.
