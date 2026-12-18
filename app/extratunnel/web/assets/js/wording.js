// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Plain words for what the device says about the tunnel.
   The device writes its status sentences for whoever maintains it, so they name parts the owner never
   sees ("Guard", "proxy", "the switch", "interception"). This file rewrites the sentences it knows into the
   words the rest of the app uses, and keeps the original for a tooltip so support can still quote it.

   plain(text) -> { text, original, changed, rough }
     changed: the text was rewritten
     rough:   a word was left that no rule knew in context, so a last-resort word swap was used.
              Those sentences should be reworded on the device; `roughOnes()` lists the ones seen. */

/* Words the owner should not meet. "switched off" is ordinary English, the noun "switch" is not. */
export const JARGON = /prox(?:y|ies)|\bguard\b|\bswitch\b|outbound check|intercept|payload|violation|\bmitm\b/i;

const NET = "this computer's network settings";

/* Known sentences and phrases, most specific first. Each is applied everywhere it occurs. */
const RULES = [
  // ---- whole sentences that read better rewritten in one piece
  [/Terminal tools are sent through the tunnel on this computer \(HTTPS_PROXY\) and told to accept its certificate \([A-Z_, ]+\)\. Their calls to (\d+) AI providers are opened, sealed and sent on; no tool needs its own setting\. (A call to an AI address that cannot be sealed is refused\.|A call that cannot be sealed is sent on as written and written down; nothing is refused\.) Every program that follows HTTPS_PROXY depends on ExtraTunnel running while this is on\./,
    (m, n, how) => "Terminal tools are sent through the tunnel on this computer and told to accept its certificate. Their requests to " + n + " AI services are sealed and sent on; no tool needs its own setting. " + (how.startsWith("A call to an AI address") ? "A request to an AI service that cannot be sealed is stopped." : "A request that cannot be sealed is sent on as written and noted; nothing is stopped.") + " Every program that uses the tunnel's network setting depends on ExtraTunnel running while this is on."],
  [/Guard is watching, not refusing\. This computer's automatic proxy setting points at it, so connections to about (\d+) known AI addresses that skip the tunnel are written down \(which address, how often\), for browsers and apps that follow the system proxy\. Nothing is turned away, and if ExtraTunnel is not running those connections go straight out\. Refusing them is what the Enforce setting does\./,
    "The tunnel is watching, not blocking. This computer's network setting points at it, so connections to about $1 known AI addresses that skip the tunnel are noted (which address, how often), for browsers and apps that use " + NET + ". Nothing is turned away, and if ExtraTunnel is not running those connections go straight out. Blocking them is what the Enforce setting does."],
  [/This computer's automatic proxy setting points at the tunnel\. For browsers and apps that follow it, calls to (\d+) AI providers are opened and sealed on this computer\. The other known AI addresses are written down, not refused\. Addresses that are not AI are never opened and never pass through\. Since it started: (\d+) sealed, (\d+) passed unread, (\d+) let through as written\./,
    "This computer's network setting points at the tunnel. For browsers and apps that follow it, requests to $1 AI services are sealed on this computer. The other known AI addresses are noted, not stopped. Addresses that are not AI are never read and never go through the tunnel. Since it started: $2 sealed, $3 passed unread, $4 sent as written."],
  [/Guard is set to (\w+) \(ExtraTunnel is set to (\w+)\), so it (records what it would block and blocks nothing|does nothing)\./,
    (m, mode, set, what) => "ExtraTunnel is set to " + set + ", so the tunnel " + what + "."],
  [/Fail to connect rather than leak: apps that pin certificates,/, "These fail to connect rather than leak: apps that accept only the AI service's own certificate,"],
  [/^(?:[A-Z]+_[A-Z_]+)(?:, [A-Z_]+)* taken off this computer$/, "The tunnel's settings that every program follows are taken off this computer"],
  [/^Take (?:[A-Z]+_[A-Z_]+)(?:, [A-Z_]+)* off this computer, so/, "Take the tunnel's settings that every program follows off this computer, so"],
  [/Terminal tools are sent through the tunnel on this computer \(HTTPS_PROXY\) and told to accept its certificate \([A-Z_, ]+\)\. Their calls to (\d+) AI providers are opened, sealed and sent on; no tool needs its own setting\. A call to an AI address that cannot be sealed is refused\./,
    "Terminal tools are sent through the tunnel on this computer and told to accept its certificate. Their requests to $1 AI services are sealed and sent on; no tool needs its own setting. A request to an AI service that cannot be sealed is stopped."],
  [/An app's calls to (\d+) AI providers are opened and sealed on this computer, whatever address is written in its code, as long as it follows HTTPS_PROXY or the system proxy and accepts the certificate: Python \(requests, httpx\), Node \(with NODE_USE_ENV_PROXY, set here\), curl, and apps that use the operating system's trust store\. An app that brings its own certificate list or pins the provider's certificate fails to connect instead; it never goes out unsealed through the tunnel\./,
    "An app's requests to $1 AI services are sealed on this computer, whatever address is written in its code, as long as it uses " + NET + " and accepts the tunnel's certificate: Python (requests, httpx), Node, curl, and apps that use the computer's own list of trusted certificates. An app that brings its own list, or accepts only the AI service's own certificate, fails to connect instead; it never goes out unsealed through the tunnel."],
  [/This computer's automatic proxy setting points at the tunnel\. For browsers and apps that follow it, calls to (\d+) AI providers are opened and sealed on this computer, and the other known AI addresses that cannot be sealed are refused\. Addresses that are not AI are never opened and never pass through\. Since it started: (\d+) sealed, (\d+) passed unread, (\d+) refused\./,
    "This computer's network setting points at the tunnel. For browsers and apps that follow it, requests to $1 AI services are sealed on this computer, and the other known AI addresses that cannot be sealed are stopped. Addresses that are not AI are never read and never go through the tunnel. Since it started: $2 sealed, $3 passed unread, $4 stopped."],
  [/ Browsers and desktop apps do not trust the certificate yet, so for them those calls fail instead of being sealed\./,
    " Browsers and desktop apps do not trust the certificate yet, so for them those requests fail instead of being sealed."],
  [/Guard is enforcing and this computer's automatic proxy setting points at it\. Connections to about (\d+) known AI addresses that skip the tunnel are refused, for browsers and apps that follow the system proxy\. Most command-line tools do not\./,
    "The tunnel is blocking, and this computer's network setting points at it. Connections to about $1 known AI addresses that skip the tunnel are stopped, for browsers and apps that use " + NET + ". Most command-line tools do not."],
  [/Until it does, Guard keeps ChatGPT, Claude and Gemini closed in browsers that follow the system proxy\./,
    "Until it does, the tunnel keeps ChatGPT, Claude and Gemini closed in browsers that use " + NET + "."],
  [/These apps cannot be sealed without opening encrypted traffic, which ExtraTunnel does not do\. So they are blocked( while the switch is on)?: Guard refuses the ChatGPT, Claude and Copilot apps' connections\./,
    (m, on) => "These apps cannot be sealed the way ExtraTunnel is set up here. So they are blocked" + (on ? " while connected" : "") + ": the tunnel stops the ChatGPT, Claude and Copilot apps from connecting."],
  [/Opening the ChatGPT and Claude apps on this computer is experimental and switched off, so they are blocked( while the switch is on)?: Guard refuses the ChatGPT, Claude and Copilot apps' connections\./,
    (m, on) => "Sealing the ChatGPT and Claude apps on this computer is experimental and turned off, so they are blocked" + (on ? " while connected" : "") + ": the tunnel stops the ChatGPT, Claude and Copilot apps from connecting."],
  [/Opening them is experimental and switched off, and nothing is blocking them because Guard is not in place \(see Everything else\)/,
    "Sealing them is experimental and turned off, and nothing is blocking them because the tunnel's blocking is not in place (see Everything else)"],
  [/They cannot be sealed, and nothing is blocking them because Guard is not in place \(see Everything else\)/,
    "They cannot be sealed, and nothing is blocking them because the tunnel's blocking is not in place (see Everything else)"],
  [/Guard cannot tell the app from the browser/, "The tunnel cannot tell the app from the browser"],
  [/An admin has set Guard to let (.+?) through, so desktop AI apps connect unsealed\./, "An admin has set the tunnel to let $1 through, so desktop AI apps connect unsealed."],
  [/Guard is blocking known AI addresses, but nothing is being opened and sealed\./, "The tunnel is blocking known AI addresses, but nothing is being sealed."],
  [/Guard is set to (\w+) by an admin, so it (records what it would block and blocks nothing|does nothing)\./,
    (m, mode, what) => "An admin has set blocking to " + (mode === "monitor" ? "watch only" : mode) + ", so the tunnel " + what + "."],
  [/This computer's proxy setting cannot be changed from here\. Set it by hand to the address below\./,
    "This computer's network setting cannot be changed from here. Enter the address below by hand."],
  [/This computer's automatic proxy setting does not point at Guard \(.*\)\./, "This computer's network setting does not point at the tunnel."],
  [/This computer's proxy setting could not be pointed at Guard: /, "This computer's network setting could not be pointed at the tunnel: "],
  [/Guard cannot change the proxy setting on this system by itself\. Set it by hand:/, "ExtraTunnel cannot change the network setting on this system by itself. Set it by hand:"],
  [/The sandbox was told to refuse the proxy setting\./, "The sandbox was told to refuse the network setting."],
  [/(ExtraTunnel|The server) is running without Guard( \(.*?\))?,? so the switch would only be half on\./,
    "ExtraTunnel is running without the part that blocks, so this computer would only be half connected."],
  [/Stop the server and start it with: extratunnel up\s+\(or: extratunnel serve --guard\)/, "Stop ExtraTunnel and start it with: extratunnel up"],
  [/The server is running without Guard, so nothing is being opened\./, "ExtraTunnel is running without the part that blocks, so nothing is being sealed."],
  [/The server is running without Guard( \(.*?\))?\./, "ExtraTunnel is running without the part that blocks."],
  [/This switch covers this computer only\. A phone needs the Guard profile installed on it/,
    "Connect covers this computer only. A phone needs the ExtraTunnel profile installed on it"],
  [/One switch cannot cover everything\./, "One Connect cannot cover everything."],
  [/tools that ignore both HTTPS_PROXY and the system proxy/, "tools that ignore " + NET],
  [/tools that ignore both the address setting and the system proxy/, "tools that ignore both the tunnel's address and " + NET],
  [/Fails closed rather than leaking: apps that pin certificates,/, "These fail to connect rather than leak: apps that accept only the AI service's own certificate,"],

  // ---- tools found on this computer
  [/Follows HTTPS_PROXY and NODE_EXTRA_CA_CERTS \(its documentation says so\)\. Its calls to (\S+) are opened and sealed; its own sign-in passes through\./,
    "Follows the tunnel's settings (its documentation says so). Its requests to $1 are sealed; its own sign-in passes through."],
  [/With an API key it calls (\S+), which is opened and sealed\. Its documentation says it accepts the certificate through SSL_CERT_FILE, but does not say whether it follows HTTPS_PROXY, and it was not on this computer to try\./,
    "With an API key it calls $1, which is sealed. Its documentation says it accepts the tunnel's certificate, but does not say whether it follows the tunnel's network setting, and it was not on this computer to try."],
  [/which is opened and sealed by the experimental ChatGPT adapter/, "which is sealed the experimental way"],
  [/which is not opened \(experimental, switched off\), so it is blocked unless the browser extension is checking in/,
    "which is not sealed on this computer (experimental, turned off), so it is blocked unless the browser extension is checking in"],
  [/A Python tool \(LiteLLM over httpx\): follows HTTPS_PROXY and SSL_CERT_FILE\./, "A Python tool (LiteLLM over httpx): follows the tunnel's settings."],
  [/With a Gemini API key it calls (\S+), which is opened and sealed \(tested against a stand-in for Google, not with the real tool\)\./,
    "With a Gemini API key it calls $1, which is sealed (tested against a stand-in for Google, not with the real tool)."],
  [/Its documentation does not say whether it follows HTTPS_PROXY\./, "Its documentation does not say whether it follows the tunnel's network setting."],
  [/If it follows HTTPS_PROXY, Cursor's addresses are refused\./, "If it follows the tunnel's network setting, Cursor's addresses are stopped."],
  [/With the terminal proxy on, it follows HTTPS_PROXY and Guard refuses Cursor's addresses\./, "When terminal tools are sent through the tunnel as well, Cursor's addresses are stopped."],
  [/Guard refuses Google's AI addresses for tools that follow HTTPS_PROXY; Google's settings page does not say whether this one does\./,
    "The tunnel stops Google's AI addresses for tools that follow its network setting; Google's settings page does not say whether this one does."],
  [/As a command-line tool it does not ask the operating system for a proxy either, so Guard does not see it\./,
    "As a command-line tool it does not use " + NET + " either, so the tunnel does not see it."],
  [/which sends Claude Code to a cloud provider the gateway does not seal\. For Claude Code a settings file wins over the switch\./,
    "which sends Claude Code to a cloud provider the tunnel does not seal. For Claude Code a settings file wins over Connect."],
  [/Remove that line, or set it to the gateway address\./, "Remove that line, or set it to the tunnel's address."],
  [/Its settings file points at the gateway\./, "Its settings file points at the tunnel."],
  [/Speaks only Google's own API format, which the gateway does not seal\./, "Speaks only Google's own format, which the tunnel does not seal when set up this way."],
  [/To block the command-line tools that cannot be sealed, turn the switch on with the terminal proxy/,
    "To block the command-line tools that cannot be sealed, connect with terminal tools sent through the tunnel as well"],

  // ---- the state of this computer
  [/The switch is recorded as on, but this computer no longer has the setting \([^)]*\)\./, "This computer is recorded as connected, but it no longer has the tunnel's settings."],
  [/The switch is recorded as on, but (.+?) is missing or out of date, so no terminal has the gateway address\./,
    "This computer is recorded as connected, but $1 is missing or out of date, so no terminal has the tunnel's address."],
  [/The gateway address is set \(([^)]*)\)\. None of the tools looked for/, "The tunnel's address is set ($1). None of the tools looked for"],
  [/The gateway address is set and every tool found here follows it/, "The tunnel's address is set and every tool found here follows it"],
  [/The gateway address is not set right now, so SDK apps call the provider directly\./, "The tunnel's address is not set right now, so apps call the AI service directly."],
  [/The gateway address is set\./, "The tunnel's address is set."],
  [/Terminal tools are pointed at the tunnel, but it is not opening anything, so their AI calls fail \(nothing leaves unsealed\)\./,
    "Terminal tools are pointed at the tunnel, but it is not sealing anything, so their AI requests fail (nothing leaves unsealed)."],
  [/Apps are pointed at the tunnel but it is not opening anything\./, "Apps are pointed at the tunnel but it is not sealing anything."],
  [/The certificate for this device is missing, so nothing can be opened\./, "The certificate for this device is missing, so nothing can be sealed."],
  [/There is no ExtraTunnel certificate yet, so nothing can be opened\. Turn the switch on\./, "There is no ExtraTunnel certificate yet, so nothing can be sealed. Turn ExtraTunnel on."],
  [/Interception is switched off\./, "Sealing on this computer is turned off."],
  [/This server did not start the part that opens traffic( \(.*?\))?\. Restart it with: /, "ExtraTunnel did not start the part that seals on this computer. Restart it with: "],
  [/Interception could not be switched off: /, "Sealing on this computer could not be turned off: "],
  [/\s*\(interception (on|off)(; the certificate stays until you remove it)?\)/, ""],
  [/Open and seal calls to AI providers on this device/, "Seal requests to AI services on this device"],
  [/Stop opening AI traffic on this device/, "Stop sealing AI requests on this device"],
  [/AI traffic is opened and sealed on this device/, "Requests to AI services are sealed on this device"],
  [/AI traffic is no longer opened on this device/, "Requests to AI services are no longer sealed on this device"],
  [/This ExtraTunnel(?: server)? cannot open AI traffic on this device(?: \(.*?\))?(, so nothing was changed)?\. Turn the switch on with --base-url (?:to use the per-tool address setting )?instead\./,
    (m, same) => "This ExtraTunnel cannot seal AI requests on this device by itself" + (same || "") + ". It can still be connected the older way, where each tool is given the tunnel's address."],
  [/ExtraTunnel is not running, so there is nothing to switch on\./, "ExtraTunnel is not running, so there is nothing to connect."],
  [/Nobody has an account on this ExtraTunnel yet\. Open it, create the first account, then turn the switch on\./,
    "Nobody has an account on this ExtraTunnel yet. Open it, create the first account, then connect."],
  [/Could not read this computer's proxy setting, so nothing was changed\./, "Could not read this computer's network setting, so nothing was changed."],
  [/This computer's proxy setting could not be read: /, "This computer's network setting could not be read: "],
  [/The switch is on and using this certificate\. Turn the switch off first, then remove the certificate\./,
    "This computer is connected and using this certificate. Disconnect first, then remove the certificate."],
  [/The switch is not fully off\. (.*?) ?The saved copy is kept; fix the problem and turn it off again\./,
    "This computer is not fully disconnected. $1 The saved copy is kept; fix the problem and disconnect again."],
  [/This computer already sends terminals through a proxy \((.*?)\)\. The switch left it alone, so terminal tools are pointed at the gateway address instead of being opened on this device\./,
    "This computer already sends terminal tools through another relay ($1). ExtraTunnel left it alone, so terminal tools are given the tunnel's address instead of being sealed without any setting."],
  [/This computer already sends terminals through a proxy \((.*?)\)\. The switch left it alone, so the terminal proxy is not on\./,
    "This computer already sends terminal tools through another relay ($1). ExtraTunnel left it alone, so terminal tools are not sent through the tunnel."],
  [/Those hosts stay blocked until you run `extratunnel switch remove-certificate` and turn the switch on again\./,
    "Those stay blocked until you remove the certificate and connect again."],
  [/To remove it:\s+extratunnel switch remove-certificate/, "To remove it, use Remove the certificate on this screen."],
  [/Remove the certificate and turn the switch on again( to make one that is)?\./, "Remove the certificate and connect again$1."],
  [/Turning the switch on installs it; the operating system asks for your password once\./, "Connecting installs it; the computer asks for your password once."],
  [/If this is an app you use, see 'what breaks' in INTERCEPT\.md\./, "If this is an app you use, it cannot be used through the tunnel."],
  [/ \(see INTERCEPT\.md\)/, ""],
  [/what you type is opened and sealed on this computer before it is sent, in any browser that follows the system proxy and trusts the certificate, and in the desktop app\./,
    "what you type is sealed on this computer before it is sent, in any browser that uses " + NET + " and trusts the tunnel's certificate, and in the desktop app."],
  [/it is written from the site's known request shape and must be checked once/, "it is built from how the site is known to work and must be checked once"],
  [/would be opened and sealed on this computer, but the browser does not trust/, "would be sealed on this computer, but the browser does not trust"],
  [/so it is opened and sealed the same experimental way as the website/, "so it is sealed the same experimental way as the website"],
  [/An app that pins its certificate fails to connect instead\./, "An app that accepts only its own certificate fails to connect instead."],
  [/Opening the chat sites on this computer instead \(no extension\) is experimental and switched off\./,
    "Sealing the chat sites on this computer instead (no extension) is experimental and turned off."],
  [/did not pass the outbound check/, "did not pass the check before sending"],
  [/failed the outbound check/, "failed the check before sending"],
  [/, but with the terminal proxy on Guard refuses it if it follows HTTPS_PROXY/, ", but when terminal tools are sent through the tunnel as well, it is stopped if it follows the tunnel's network setting"],
  [/, and Guard does not see it unless it asks the system for a proxy/, ", and the tunnel does not see it unless it uses " + NET],
  [/Interception is not available: /, "Sealing on this computer is not available: "],
  [/stopped by the outbound check/, "stopped by the check before sending"],
  [/refused by Guard/, "stopped by the tunnel"],

  // ---- what Connect did, and steps
  [/^(?:[A-Z_]*PROXY[A-Z_]*|[A-Z]+_[A-Z_]+)(?:, [A-Z_]+)* set( for programs opened from now on| in the env files)$/, "The tunnel's settings are in place$1"],
  [/^Automatic proxy setting points at \S+$/, "This computer's network setting points at the tunnel"],
  [/^Automatic proxy setting put back$/, "This computer's network setting put back"],
  [/^Automatic proxy configuration address$/, "Address to enter in this computer's network settings, under automatic configuration"],
  [/Point the automatic proxy setting at Guard/, "Point this computer's network setting at the tunnel"],
  [/Put the automatic proxy setting back as it was/, "Put this computer's network setting back as it was"],
  [/Record that the switch is (on|off)/, (m, on) => "Record that this computer is " + (on === "on" ? "connected" : "disconnected")],
  [/Create a gateway token: /, "Create a token for the tunnel: "],
  [/A terminal opened while the switch was on still carries the setting until it is closed\. To clear one now:\s+unset [A-Z_ ]+$/,
    "A terminal opened while connected still carries the tunnel's settings until it is closed. Close it and open it again to clear them."],
  [/The switch has nothing saved to undo, so it changed nothing on this computer\./, "There was nothing saved to undo, so nothing on this computer was changed."],
  [/The tokens belong to the admin who turned the switch on\./, "The tokens belong to the admin who connected this computer."],
  [/Turn the switch on once to create the browser token, then paste it there/, "Connect once to create the browser token, then paste it there"],
  [/^Not switched from here$/, "Set up separately"],

  // ---- phrases that turn up inside other sentences
  [/Turn the switch off and on again/g, "Disconnect and connect again"],
  [/turn the switch off and on again/g, "disconnect and connect again"],
  [/Turn the switch off first/g, "Disconnect first"],
  [/\b(T|t)urn the switch on again\b/g, (m, t) => (t === "T" ? "Connect" : "connect") + " again"],
  [/while the switch is on/g, "while connected"],
  [/for browsers and apps that follow the system proxy/g, "for browsers and apps that use " + NET],
  [/in browsers that follow the system proxy/g, "in browsers that use " + NET],
  [/(T|t)his computer's (?:automatic )?proxy setting/g, "$1his computer's network setting"],
  [/the system proxy/g, NET],
  [/\bthe gateway address\b/g, "the tunnel's address"]
];

/* A command the person has to type must stay exactly as it is, whatever words it contains. */
const COMMAND = /(`[^`]*`|\bextratunnel [a-z][^.;,)]*|\bunset [A-Z_][A-Z_ ]*|\bexport [A-Z_]+=\S*|\bsource [~/.]\S*)/g;

/** Does this text still show a word the owner should not see? Words inside a command to type do not count. */
export function hasJargon(text) { return JARGON.test(String(text || "").replace(COMMAND, " ")); }

/* When no rule knew the sentence: swap the word itself, and say so. */
const LAST_RESORT = [
  [/\s*\((?:[A-Z]+_)*PROXY(?:_[A-Z]+)*(?:, [A-Z_]+)*\)/g, ""],
  [/\b(?:[A-Z]+_)*PROXY(?:_[A-Z]+)*\b/g, "the tunnel's network setting"],
  [/\b[Tt]he terminal proxy\b/g, "sending terminal tools through the tunnel"],
  [/\b(a|the|this|one) switch\b/gi, "Connect"],
  [/\bswitch\b/gi, "connect"],
  [/\bGuard\b/g, "the tunnel"],
  [/\bproxy\.pac\b/g, "the tunnel"],
  [/\bprox(?:y|ies)\b/gi, "network setting"],
  [/\bthe outbound check\b/gi, "the check before sending"],
  [/\boutbound check\b/gi, "check before sending"],
  [/\bINTERCEPT\.md\b/g, "the ExtraTunnel notes"],
  [/\binterception\b/gi, "sealing on this computer"],
  [/\bintercept(?:ed|ing|s)?\b/gi, "sealed on this computer"],
  [/\bpayloads?\b/gi, "request"],
  [/\bviolations?\b/gi, "details that failed the check"],
  [/\bMITM\b/gi, "reading on this computer"]
];

const EVERYWHERE = RULES.map(([find, put]) => [find.global ? find : new RegExp(find.source, find.flags + "g"), put]);
const rough = new Set();

function tidy(text) {
  return text.replace(/ {2,}/g, " ").replace(/ ([.,;:])/g, "$1").replace(/\.\.(?!\.)/g, ".").trim();
}

/** Rewrite one piece of device text into plain words. Never throws; text it does not know comes back as it was. */
export function plain(value) {
  const original = value === null || value === undefined ? "" : String(value);
  if (!original) { return { text: "", original, changed: false, rough: false }; }
  let text = original;
  for (const [find, put] of EVERYWHERE) { text = text.replace(find, put); }
  let wasRough = false;
  if (hasJargon(text)) {
    wasRough = true;
    text = text.split(COMMAND).map((part, i) => (i % 2 ? part : LAST_RESORT.reduce((out, [find, put]) => out.replace(find, put), part))).join("");
    if (!rough.has(original)) {
      rough.add(original);
      if (typeof console !== "undefined" && console.info) { console.info("ExtraTunnel wording: no plain version yet for:", original); }
    }
  }
  text = tidy(text);
  return { text, original, changed: text !== original, rough: wasRough };
}

/** Just the plain text. */
export function plainText(value) { return plain(value).text; }

/** The sentences seen in this session that only the last-resort word swap could handle. */
export function roughOnes() { return Array.from(rough); }
