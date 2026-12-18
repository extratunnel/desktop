// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Tests for wording.js. Run from anywhere:  node --test app/tests/web/wording.test.mjs
   wording.fixtures.json holds every sentence the device can say about the tunnel: each template in
   switch.py and intercept/ (as of 24 November 2026) with sample values filled in, plus what a running
   device really sent, disconnected and connected. When the device's wording changes, add the new
   sentence there; the first two tests then say whether the screen would still read in plain words. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { plain, plainText, roughOnes, hasJargon } from "../../extratunnel/web/assets/js/wording.js";

const fixtures = JSON.parse(fs.readFileSync(new URL("./wording.fixtures.json", import.meta.url), "utf8"));
console.info = () => {};                       // the module notes rough sentences on the console; not needed here

test("no sentence the device can send still shows a word the owner should not see", () => {
  const left = fixtures.filter((f) => hasJargon(plainText(f.text))).map((f) => f.from + ": " + plainText(f.text));
  assert.deepEqual(left, []);
});

test("every known sentence has a rule of its own, none needs the last-resort word swap", () => {
  const rough = fixtures.filter((f) => plain(f.text).rough).map((f) => f.from + ": " + f.text);
  assert.deepEqual(rough, []);
});

test("the original is always kept, for the tooltip", () => {
  for (const f of fixtures) {
    const r = plain(f.text);
    assert.equal(r.original, f.text);
    assert.equal(r.changed, r.text !== f.text);
  }
});

test("rewriting twice changes nothing more", () => {
  for (const f of fixtures) {
    const once = plainText(f.text);
    assert.equal(plainText(once), once, f.from);
  }
});

test("the sentences people see most read as intended", () => {
  const cases = [
    ["The browser extension is not checking in, so nothing in the browser is sealed. Until it does, Guard keeps ChatGPT, Claude and Gemini closed in browsers that follow the system proxy.",
      "The browser extension is not checking in, so nothing in the browser is sealed. Until it does, the tunnel keeps ChatGPT, Claude and Gemini closed in browsers that use this computer's network settings."],
    ["Terminal tools are sent through the tunnel on this computer (HTTPS_PROXY) and told to accept its certificate (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE). Their calls to 22 AI providers are opened, sealed and sent on; no tool needs its own setting. A call to an AI address that cannot be sealed is refused. Apps and terminal apps opened from now on have it.",
      "Terminal tools are sent through the tunnel on this computer and told to accept its certificate. Their requests to 22 AI services are sealed and sent on; no tool needs its own setting. A request to an AI service that cannot be sealed is stopped. Apps and terminal apps opened from now on have it."],
    ["This computer's automatic proxy setting points at the tunnel. For browsers and apps that follow it, calls to 22 AI providers are opened and sealed on this computer, and the other known AI addresses that cannot be sealed are refused. Addresses that are not AI are never opened and never pass through. Since it started: 14 sealed, 3 passed unread, 2 refused.",
      "This computer's network setting points at the tunnel. For browsers and apps that follow it, requests to 22 AI services are sealed on this computer, and the other known AI addresses that cannot be sealed are stopped. Addresses that are not AI are never read and never go through the tunnel. Since it started: 14 sealed, 3 passed unread, 2 stopped."],
    ["Follows HTTPS_PROXY and NODE_EXTRA_CA_CERTS (its documentation says so). Its calls to api.anthropic.com are opened and sealed; its own sign-in passes through. Checked with the real tool.",
      "Follows the tunnel's settings (its documentation says so). Its requests to api.anthropic.com are sealed; its own sign-in passes through. Checked with the real tool."],
    ["This switch covers this computer only. A phone needs the Guard profile installed on it, and on a phone the chat sites stay blocked, so people use the chat inside ExtraTunnel.",
      "Connect covers this computer only. A phone needs the ExtraTunnel profile installed on it, and on a phone the chat sites stay blocked, so people use the chat inside ExtraTunnel."],
    ["The switch is on and using this certificate. Turn the switch off first, then remove the certificate.",
      "This computer is connected and using this certificate. Disconnect first, then remove the certificate."],
    ["The certificate was not trusted because the password dialog was cancelled. Nothing was changed. Nothing is left half on: what had been changed was put back.",
      "The certificate was not trusted because the password dialog was cancelled. Nothing was changed. Nothing is left half on: what had been changed was put back."],
    ["This computer's proxy setting could not be pointed at Guard: The sandbox was told to refuse the proxy setting. Nothing is left half on: what had been changed was put back.",
      "This computer's network setting could not be pointed at the tunnel: The sandbox was told to refuse the network setting. Nothing is left half on: what had been changed was put back."],
    ["Guard is set to monitor by an admin, so it records what it would block and blocks nothing.",
      "An admin has set blocking to watch only, so the tunnel records what it would block and blocks nothing."],
    ["The ExtraTunnel certificate is still trusted on this computer, so the next Connect needs no password. To remove it:  extratunnel switch remove-certificate",
      "The ExtraTunnel certificate is still trusted on this computer, so the next Connect needs no password. To remove it, use Remove the certificate on this screen."],
    ["Not switched from here", "Set up separately"],
    ["A terminal opened while the switch was on still carries the setting until it is closed. To clear one now:  unset HTTPS_PROXY HTTP_PROXY NO_PROXY NODE_USE_ENV_PROXY NODE_EXTRA_CA_CERTS SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE",
      "A terminal opened while connected still carries the tunnel's settings until it is closed. Close it and open it again to clear them."],
    ["Nothing was sent. 2 item(s) did not pass the outbound check.", "Nothing was sent. 2 item(s) did not pass the check before sending."],
    ["HTTPS_PROXY, HTTP_PROXY, NO_PROXY, NODE_USE_ENV_PROXY, NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE set for programs opened from now on",
      "The tunnel's settings are in place for programs opened from now on"]
  ];
  for (const [from, to] of cases) { assert.equal(plainText(from), to); }
});

test("text that is already plain is left exactly as it is", () => {
  for (const text of ["Sealed", "Check once", "Sealing and blocking", "Sealed (experimental)", "Browser chat sites",
    "Coding tools and agents in the terminal talk straight to their provider.",
    "Opening them is experimental and switched off."]) {
    assert.deepEqual(plain(text), { text, original: text, changed: false, rough: false });
  }
});

test("a new sentence with one of those words is still cleaned, and is reported as rough", () => {
  const text = "Guard restarted its proxy after the switch was flipped, and the outbound check found 2 violations in the payload.";
  const r = plain(text);
  assert.equal(r.rough, true);
  assert.equal(r.changed, true);
  assert.equal(hasJargon(r.text), false, r.text);
  assert.equal(r.text, "the tunnel restarted its network setting after Connect was flipped, and the check before sending found 2 details that failed the check in the request.");
  assert.equal(r.original, text);
  assert.ok(roughOnes().includes(text));
});

test("a command the person has to type is never reworded", () => {
  const text = "The proxy is stuck. Run `extratunnel switch status`, then: unset HTTPS_PROXY HTTP_PROXY";
  const r = plain(text);
  assert.equal(r.text, "The network setting is stuck. Run `extratunnel switch status`, then: unset HTTPS_PROXY HTTP_PROXY");
  assert.equal(hasJargon(r.text), false);
  assert.equal(plainText("See what is covered: extratunnel switch status"), "See what is covered: extratunnel switch status");
});

test("nothing, a number or an empty string do no harm", () => {
  assert.deepEqual(plain(null), { text: "", original: "", changed: false, rough: false });
  assert.deepEqual(plain(undefined), { text: "", original: "", changed: false, rough: false });
  assert.equal(plainText(""), "");
  assert.equal(plainText(22), "22");
});
