// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Coverage and set-up: the folded part at the bottom of Home. The certificate, the set-up, what the tunnel did
   with AI requests since it started, the full "What is covered" list, what cannot be covered and the developer
   lines. There is no on/off control here: the switch lives at the top of Home and in the sidebar. */
import { post } from "../api.js";
import { h, clear, icon, banner, copyLine, copyButton, confirmDialog, plural, fmtTime, toggle, toast } from "../ui.js";
import { plain } from "../wording.js";


const ASKING_MS = 1500;        // a change that takes longer than this is most likely waiting for the person
const CATCH_UP_MS = 3300;      // how long the device's status can lag behind an on/off choice
/* Used only when the device gives no reason code with its error. */
const REFUSED_WORDS = /dialog was cancell?ed|\bcancell?ed\b|was refused|\bdenied\b|\bdeclined\b|not answered|not permitted|not authori[sz]ed/i;
const REFUSED_CODES = /cancel|denied|declin|refus|permission|consent|password|not_?answered/i;
const ICONS = { browser: "globe", terminal: "code", sdk: "plug", desktop: "device", everything: "block", phones: "phone" };
const STOPPED = { Blocked: true, Blocking: true };

/** Device text in plain words. The device's own wording stays one hover away, for support. */
function say(spec, value) {
  const p = plain(value);
  return h(spec, p.changed ? { title: "As the device put it: " + p.original } : null, p.text);
}

/* Green means checked and working, orange means stopped or needing a person, plain means nothing is happening. */
function stateChip(item) {
  const label = plain(item.label).text;
  if (item.state === "on") {
    return STOPPED[item.label] ? h("span.chip.is-raw", icon("block"), label) : h("span.chip.is-ok", icon("check"), label);
  }
  if (item.state === "needs you") { return h("span.chip.is-raw", icon("alert"), label); }
  return h("span.chip", label);
}

function stepList(steps, canSeeSecrets) {
  if (!steps || !steps.length) { return null; }
  return h("ol.sw-steps", steps.map((step) => h("li", say("span", step.text),
    step.copy ? copyLine(step.copy, { wrap: true })
      : step.secret ? h("p.small.dim", canSeeSecrets ? "Turn the switch on once and this value appears here." : "An admin can see and copy this value.") : null)));
}

/* A line's state in one plain word. The device's own label is kept in the part that folds away. */
function stateWord(item) {
  const label = plain(item.label).text;
  if (item.state === "on") {
    if (STOPPED[item.label]) { return h("span.verdict.blocked.cv-state", icon("block"), "Blocked"); }
    const text = /^Seal/.test(label) ? "Protected" : label;
    return h("span.verdict.pass.cv-state", { title: text === label ? null : "As the device put it: " + item.label }, icon("check"), text);
  }
  if (item.state === "needs you") { return h("span.verdict.blocked.cv-state", icon("alert"), label === "Needs you" ? "Needs a look" : label); }
  return h("span.cv-state.muted", item.state === "off" ? "Off" : label === "Separate set-up" ? "Set up separately" : label);
}

const SHORT = 14;              // a choice with a name this short gets its on/off control on the line itself

/* One on/off control for a choice a line offers. One click, and the device does the rest. */
function choiceSwitch(item, choice, ui) {
  const sw = toggle(choice.on, plain(item.name).text + ": " + choice.label, (on, btn) => ui.choose(item, choice, on, btn), !ui.canChange);
  sw.dataset.fk = "choice-" + item.id + "-" + choice.id;
  if (!ui.canChange) { sw.title = "Only an admin can change this."; }
  return sw;
}

/* One line of "What is covered": what it is, its state, and its on/off controls. Everything else folds away under it. */
function coverRow(item, ui) {
  const open = ui.isOpen(item);
  const choices = item.choices || [];
  const onLine = choices.filter((c) => c.label.length <= SHORT);
  const bodyId = "cv-more-" + item.id;
  const opener = h("button.cv-open", { type: "button", "aria-expanded": String(open), "aria-controls": bodyId, dataset: { fk: "open-" + item.id } },
    h("span.sw-ico", icon(ICONS[item.id] || "shield")),
    h("span.cv-name", h("b", plain(item.name).text),
      h("span.small.muted", plain(item.detail).text + (item.state === "on" && /experimental/i.test(item.label || "") ? " · experimental" : ""))));
  const line = h("div.cv-line", opener,
    onLine.length ? h("div.cv-choices", onLine.map((c) => h("label.cv-choice", { title: plain(c.note).text }, h("span", c.label), choiceSwitch(item, c, ui)))) : null,
    stateWord(item), h("span.cv-chev", { "aria-hidden": "true" }, icon("chevron")));
  line.addEventListener("click", (e) => { if (!e.target.closest(".cv-choices")) { ui.toggle(item); } });
  const tools = (item.tools || []).length ? h("ul.sw-tools", item.tools.map((tool) => h("li",
    h("div.sw-tool-head", h("b", { title: tool.cmd || null }, tool.name), stateChip(tool)),
    say("p", tool.sentence), stepList(tool.steps, ui.canChange)))) : null;
  const notes = choices.length ? h("ul.sw-tools", choices.map((c) => h("li",
    h("div.sw-tool-head", h("b", c.label), onLine.includes(c) ? h("span.chip" + (c.on ? ".is-ok" : ""), c.on ? "On" : "Off") : choiceSwitch(item, c, ui)),
    say("p", c.note)))) : null;
  const byHand = !(item.steps || []).length ? null
    : choices.length ? ui.fold("hand-" + item.id, "The older way: a browser add-on loaded by hand", stepList(item.steps, ui.canChange))
      : stepList(item.steps, ui.canChange);
  const kind = item.state === "needs you" ? ".needs" : item.state !== "on" ? "" : STOPPED[item.label] ? ".stopped" : ".on";
  return h("li.cv-row" + kind + (open ? ".open" : ""), line,
    h("div.cv-more", { id: bodyId, hidden: !open }, say("p", item.sentence), notes, tools, byHand));
}

/** Did the person say no (or not answer) when the computer asked? The device's reason code decides when it sends one. */
function wasRefused(error) {
  const d = (error && error.data) || {};
  const code = d.code || d.error_code || d.reason || (d.error && typeof d.error === "object" ? d.error.code : "");
  if (code) { return REFUSED_CODES.test(String(code)); }
  return REFUSED_WORDS.test((error && error.message) || "");
}

function listOf(items) {
  if (items.length < 2) { return items.join(""); }
  return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
}

const when = (seconds) => (seconds ? fmtTime(seconds) : "");
const count = (n) => (n || 0).toLocaleString();

/* ---------- What is being protected right now: only what the device reports as sealed ---------- */
function protecting(s, providers) {
  if (!s.on) { return null; }
  if (s.stance && s.stance.id === "observe") {                 // nothing is swapped: say so, and claim nothing as protected
    return { none: true, text: "Watching only: requests are sent exactly as written, and receipts record what would have been swapped." };
  }
  const by = Object.fromEntries((s.surfaces || []).map((x) => [x.id, x]));
  const read = s.intercept || {};
  const here = s.mode === "intercept";                         // requests are sealed on this computer itself
  if (here && !read.running) {
    return { none: true, text: "Protecting: nothing right now. The tunnel is not sealing on this computer; see what needs a look below." };
  }
  const sitesOn = Object.entries(read.sites || {}).filter(([, on]) => on).map(([id]) => ({ chatgpt: "ChatGPT", claude: "Claude", gemini: "Gemini" }[id] || id));
  const parts = ((by.terminal && by.terminal.tools) || []).filter((tool) => tool.state === "on" && tool.label === "Sealed").map((tool) => tool.name);
  if (by.desktop && by.desktop.state === "on" && by.desktop.label === "Sealed (experimental)") {
    const apps = sitesOn.filter((name) => name !== "Gemini");
    if (apps.length) { parts.push("the " + listOf(apps) + " desktop " + (apps.length > 1 ? "apps" : "app") + " (experimental)"); }
  }
  let withAnd = false;
  if (by.sdk && by.sdk.state === "on") {
    if (here && by.sdk.label === "Sealed") {
      const names = (providers || []).map((p) => String(p.name || "").replace(/^Google /, "").replace(/ API\b.*$/, "")).filter(Boolean);
      const said = /(\d+) AI providers/.exec(by.sdk.sentence || "");
      const total = names.length || (said ? Number(said[1]) : 0);
      if (names.length > 3) { parts.push("apps that use " + listOf(names.slice(0, 3)) + ", and " + (total - 3) + " other AI services"); withAnd = true; }
      else if (names.length) { parts.push("apps that use " + listOf(names)); }
      else { parts.push(total ? "apps that use any of " + total + " AI services" : "apps that call an AI service"); }
    } else {
      parts.push("apps that read the tunnel's address");
    }
  }
  const chat = by.browser;
  const web = !chat ? ""
    : chat.state === "on" && chat.no_addon && sitesOn.length ? "Chat websites: " + listOf(sitesOn) + "."
    : chat.no_addon || (chat.choices && chat.state !== "on") ? "Chat websites: not yet, turn them on below."
    : chat.state === "on" && chat.label === "Sealed (experimental)" && sitesOn.length ? "Chat websites: " + listOf(sitesOn) + " (experimental)."
      : chat.state === "on" ? "Chat websites: through the browser add-on."
        : "Chat websites: not yet" + (chat.state === "needs you" ? ", the browser add-on is not checking in." : ".");
  const main = !parts.length ? "Protecting: no app or tool yet." : "Protecting: " + (withAnd ? parts.join(", ") : listOf(parts)) + ".";
  return { none: !parts.length && !(chat && chat.state === "on"), text: main + (web ? " " + web : "") };
}

/* ---------- The certificate: what it is, what it is limited to, and how to take it away ---------- */
function certFact(s, mac, ui) {
  const cert = s.certificate;
  const read = s.intercept || {};
  if (!cert || typeof cert !== "object" || read.available === false) { return null; }
  const computer = mac ? "your Mac" : "this computer";
  if (!cert.created) {
    if (s.mode === "gateway") { return null; }
    return h("div.tn-fact", h("div.tn-fact-line", icon("lock"), h("b", "Certificate"),
      h("span.muted", "None. One is made only when you turn on a chat website, or choose to have every program's AI requests sealed on this computer; " + computer + " then asks for your password once.")));
  }
  const names = cert.limited_to || [];
  const state = cert.trusted === true ? h("span.verdict.pass", icon("check"), "Trusted on this device")
    : cert.trusted === false ? h("span.verdict.blocked", icon("alert"), "Made, but " + computer + " does not trust it yet. " +
        (s.on ? "Turn the switch off and on again to finish." : "Turn the switch on to finish."))
      : h("span.muted", "Made. Whether browsers and desktop apps trust it cannot be checked on this computer.");
  const facts = [names.length ? "works only for " + plural(names.length, "AI address", "AI addresses") : null,
    cert.expires_days !== undefined ? "good for " + plural(cert.expires_days, "more day") : null].filter(Boolean).join(" · ");
  const missing = cert.missing || [];
  const byHand = (cert.steps || []).length && cert.trusted !== true ? h("div.stack.tight", h("div.lbl", "To trust it by hand"),
    cert.steps.map((line) => (/^\s\s/.test(line) || /^\(sandbox\)/.test(line) ? copyLine(line.trim(), { wrap: true }) : say("p.small.muted", line)))) : null;
  const removal = h("div.stack.tight.tn-remove",
    h("p.small.muted", h("b", "Removing it. "), "The certificate is what lets the tunnel read what your AI apps send, so it can swap private details before they go. " +
      "Remove it only when ExtraTunnel is leaving this computer, or to have a fresh one made. " + (mac ? "Your Mac" : "This computer") +
      " asks for your password to remove it, and again the next time you turn the switch on, when a new one is made."),
    s.on ? h("p.small.muted.note-line", icon("lock"), h("span", "It cannot be removed while the switch is on. Turn it off first."))
      : s.installed ? h("p.small.muted.note-line", icon("lock"), h("span", "It is still in use while this computer is set up. Remove ExtraTunnel from this computer first (under Set-up)."))
      : !s.can_flip ? h("p.small.muted.note-line", icon("lock"), h("span", "Only an admin can remove it."))
        : h("div.row", h("button.btn.quiet.xs.danger", { type: "button", disabled: ui.busy, onclick: ui.remove }, icon("trash"), "Remove the certificate")));
  return h("details.tn-fact", { open: !!ui.open, ontoggle: (e) => ui.toggle(e.target.open) },
    h("summary.tn-fact-line", icon("lock"), h("b", "Certificate"), state, facts ? h("span.muted.small", facts) : null, h("span.tn-more", "Details")),
    h("div.stack.tight.tn-fact-body",
      h("dl.kv",
        cert.subject ? [h("dt", "Name on it"), h("dd", cert.subject)] : null,
        cert.fingerprint ? [h("dt", "Fingerprint"), h("dd", h("div.row", h("span.hashline.grow", { tabindex: "0" }, cert.fingerprint), copyButton(cert.fingerprint, "Copy")))] : null,
        cert.not_before ? [h("dt", "Valid from"), h("dd", when(cert.not_before))] : null,
        cert.expires ? [h("dt", "Good until"), h("dd", when(cert.expires))] : null,
        cert.store ? [h("dt", "Trusted through"), h("dd", cert.store)] : null),
      h("p.small.muted", "Its private half stays in a file only you can read on this computer. It can only vouch for the AI addresses listed here, never for your bank, your mail or anything else."),
      names.length ? h("details.more", h("summary", "The " + plural(names.length, "AI address", "AI addresses") + " it works for"), h("p.mono.muted", names.join("  "))) : null,
      missing.length ? banner("info", "info", "Made before " + plural(missing.length, "AI address", "AI addresses") + " could be sealed",
        "These stay blocked until the certificate is removed and you connect again: " + missing.join(", ") + ".") : null,
      cert.error ? say("p.small.muted", cert.error) : null,
      byHand, removal));
}

/* ---------- Set up once: after that Connect and Disconnect change nothing on the computer ---------- */
function setupFact(s, mac, ui) {
  if (!s.installed || s.mode === "gateway") { return null; }
  const computer = mac ? "this Mac" : "this computer";
  const live = s.live_tools || [];
  return h("details.tn-fact", { open: !!ui.open, ontoggle: (e) => ui.toggle(e.target.open) },
    h("summary.tn-fact-line", icon("check"), h("b", "Set-up"), h("span.verdict.pass", icon("check"), "Done on " + computer),
      h("span.muted.small", "Off stops sealing at once · nothing in flight is cut"), h("span.tn-more", "Details")),
    h("div.stack.tight.tn-fact-body",
      h("p.small.muted", "ExtraTunnel set " + computer + " up once. Turning the switch off stops sealing at once and does not cut anything that is in flight. An AI tool that still has the tunnel's address " +
        "has its requests handed on untouched, and any setting that sends every program through the tunnel is taken off " + computer + ". Turning it on starts sealing again, with no password."),
      live.length ? h("p.small.muted", h("b", listOf(live) + ". "), "Its sessions pick the tunnel up from its own settings file while they are running, " +
        "so sessions that were open before the set-up are covered too.") : null,
      h("p.small.muted", "When ExtraTunnel is quit, it takes its settings off " + computer + " so nothing points at a tunnel that is not there, and puts them back by itself the next time it starts."),
      !s.can_flip ? h("p.small.muted.note-line", icon("lock"), h("span", "Only an admin can remove the set-up."))
        : h("div.row", h("button.btn.quiet.xs.danger", { type: "button", disabled: ui.busy, onclick: ui.remove }, icon("trash"), "Remove from " + computer))));
}

const HAPPENED = { sealed: "Sealed", passed: "Passed unread", refused: "Stopped", blocked: "Stopped by the check before sending", failed: "Could not connect" };

/* ---------- What the tunnel has done with AI requests on this computer since it started ---------- */
function servicesFact(s, ui) {
  const read = s.intercept;
  if (!s.on || !read || typeof read !== "object") { return null; }
  if (s.mode !== "intercept") {
    return h("div.tn-fact", h("div.tn-fact-line", icon("info"), h("b", "Connected the older way"),
      h("span.muted", "Each tool is given the tunnel's address. Nothing is read on this computer itself."),
      read.available === false && read.last_error ? say("span.muted.small", read.last_error) : null));
  }
  const n = read.requests || {};
  const stopped = (n.refused || 0) + (n.blocked || 0);
  const hosts = Object.entries(read.by_host || {});
  const latest = (read.recent || []).slice(-6).reverse();
  const line = !read.running
    ? h("span.verdict.blocked", icon("alert"), "Not sealing on this computer right now")
    : h("span.muted", "Since it started: " + count(n.sealed) + " sealed · " + count(n.passed) + " passed unread · " + count(stopped) + " stopped" +
        (n.failed ? " · " + count(n.failed) + " could not connect" : ""));
  return h("details.tn-fact", { open: !!ui.open, ontoggle: (e) => ui.toggle(e.target.open) },
    h("summary.tn-fact-line", icon("eye"), h("b", "AI requests"), line, h("span.tn-more", "Details")),
    h("div.stack.tight.tn-fact-body",
      h("p.small.muted", "Sealed: private details were swapped before the request went on. Passed unread: requests with no prompt in them, such as signing in. " +
        "Stopped: the tunnel could not seal it, so it was not sent. That only happens when ExtraTunnel is set to Enforce; otherwise such a request is sent as written and noted." +
        (read.since ? " Counted since " + when(read.since) + "." : "")),
      hosts.length ? h("div.tbl-wrap.scroll-x", h("table.tbl", h("thead", h("tr", h("th", "AI service"), h("th.r", "Sealed"), h("th.r", "Passed unread"), h("th.r", "Stopped"), h("th.r", "Could not connect"))),
        h("tbody", hosts.map(([host, c]) => h("tr", h("td", host), h("td.r.num", count(c.sealed)), h("td.r.num", count(c.passed)),
          h("td.r.num", count((c.refused || 0) + (c.blocked || 0))), h("td.r.num", count(c.failed)))))))
        : h("p.small.muted", "No AI service has been called through the tunnel since it started."),
      latest.length ? h("div.stack.tight", h("div.lbl", "Latest"),
        h("div.tbl-wrap.scroll-x", h("table.tbl", h("thead", h("tr", h("th", "When"), h("th", "App"), h("th", "AI service"), h("th", "What happened"))),
          h("tbody", latest.map((r) => h("tr", h("td.num", when(r.ts)), h("td", r.app || "Not known"), h("td", r.host || ""), h("td", HAPPENED[r.action] || r.action || ""))))))) : null,
      read.added_ms ? h("p.small.muted", "Sealing adds about " + read.added_ms.median + " ms to a typical request (" + read.added_ms.p90 + " ms for the slowest tenth, over " + plural(read.added_ms.count, "request") + ").") : null,
      read.last_error ? h("p.small.muted", h("b", "Last problem. "), say("span", read.last_error)) : null,
      read.learn ? h("p.small.muted.note-line", icon("info"), h("span", "Learn mode is on: the shape of chat-site requests is being recorded for repairs, never their text.")) : null));
}

/* Is there something in here a person should look at? Then the fold opens by itself. */
export function needsLook(s) {
  if (!s) { return false; }
  const read = s.intercept || {};
  const cert = s.certificate;
  return (s.surfaces || []).some((x) => x.state === "needs you") || !!(cert && typeof cert === "object" && cert.created && cert.trusted === false) ||
    !!(s.on && s.mode === "intercept" && s.intercept && typeof s.intercept === "object" && !read.running) || !!(s.on && s.state !== "on");
}

/* The quiet facts on the folded line: certificate, set-up, requests sealed. */
function summaryParts(s) {
  const cert = s.certificate, read = s.intercept || {};
  const good = (text) => h("span.verdict.pass", icon("check"), text);
  const bad = (text) => h("span.verdict.blocked", icon("alert"), text);
  const parts = [];
  if (cert && typeof cert === "object" && cert.created && read.available !== false) {
    parts.push(cert.trusted === true ? good("Certificate trusted") : cert.trusted === false ? bad("Certificate not trusted yet") : h("span.muted", "Certificate made"));
  }
  if (s.installed && s.mode !== "gateway") { parts.push(good("Set-up done")); }
  if (s.on && s.intercept && typeof s.intercept === "object") {
    if (s.mode !== "intercept") { parts.push(h("span.muted", "Connected the older way")); }
    else if (!read.running) { parts.push(bad("Not sealing right now")); }
  }
  const lines = s.surfaces || [];
  const fine = lines.filter((x) => x.state === "on").length, needs = lines.filter((x) => x.state === "needs you").length;
  if (lines.length) { parts.push(needs ? bad(plural(needs, "line needs a look", "lines need a look")) : h("span.muted", fine + " of " + lines.length + " covered")); }
  return parts;
}

/** The fold. Returns { el, update(status), setProviders(list), open(scroll) }. `onStatus` hears a status the device sent back
    after a removal here; `refresh` asks Home to fetch a fresh one. */
export function coverage({ ctx, onStatus, refresh }) {
  let status = null, providers = null, busy = null, asking = false, askTimer = null, notes = null, problem = null, touched = false;
  const open = { cert: false, services: false, setup: false };
  const folds = {}, chosen = {}, sending = {}, rows = {};
  const drawn = { head: "", facts: "", cover: "", msg: "" };
  const browserMac = /mac/i.test(navigator.platform || "") || /mac/i.test(navigator.userAgent || "");
  const sumEl = h("span.cov-sum"), msgEl = h("div.cov-msg"), guardEl = h("div"), factsEl = h("div.tn-facts"), coverEl = h("div.cov-cover");
  const el = h("details.card.cov", { id: "coverage" },
    h("summary.cov-head",
      h("span.cov-ico", { "aria-hidden": "true" }, icon("shield")),
      h("span.cov-title", h("b", "Coverage and set-up"), sumEl),
      h("span.cov-chev", { "aria-hidden": "true" }, icon("chevron"))),
    h("div.cov-body", msgEl, guardEl, factsEl, coverEl));
  el.addEventListener("toggle", () => { if (el.dataset.auto !== "1") { touched = true; } el.dataset.auto = ""; });

  async function change(kind) {
    busy = kind; asking = false; notes = null; problem = null;
    clearTimeout(askTimer);
    askTimer = setTimeout(() => { asking = true; draw(); }, ASKING_MS);
    draw();
    try {
      const result = kind === "remove" ? await post("/api/switch/remove-certificate", {}) : await post("/api/switch/remove", {});
      if (result.status) { status = result.status; }
      notes = { kind, lines: result.notes || [] };
    } catch (e) {
      if (e.data && e.data.status) { status = e.data.status; }
      problem = { kind, text: e.message, refused: wasRefused(e) };
    }
    clearTimeout(askTimer);
    busy = null; asking = false;
    if (!ctx.alive()) { return; }
    draw();
    if (onStatus && status) { onStatus(status); }
  }

  async function removeCertificate(mac) {
    const yes = await confirmDialog({ title: "Remove the certificate?", yes: "Remove it", danger: true,
      text: "ExtraTunnel will ask " + (mac ? "your Mac" : "this computer") + " to stop trusting its certificate, then delete it and its key. " +
        (mac ? "Your Mac" : "The computer") + " asks for your password now, and again the next time you turn the switch on, when a new certificate is made. Nothing else on this computer changes." });
    if (yes) { change("remove"); }
  }

  async function removeSetup(mac) {
    const computer = mac ? "this Mac" : "this computer";
    const yes = await confirmDialog({ title: "Remove ExtraTunnel from " + computer + "?", yes: "Remove it", danger: true,
      text: "ExtraTunnel will put every setting it changed on " + computer + " back as it was. Turning the switch on sets it up again, and apps that are open at that moment " +
        "may need reopening once. The certificate stays until you remove it by name." });
    if (yes) { change("uninstall"); }
  }

  const flipped = (set) => Object.fromEntries(Object.entries(set || {}).map(([key, value]) =>
    [key, value && typeof value === "object" ? flipped(value) : typeof value === "boolean" ? !value : value]));
  function withChosen(surfaces) {
    return surfaces.map((item) => (!item.choices ? item : { ...item, choices: item.choices.map((c) => {
      const key = item.id + "/" + c.id, mine = chosen[key];
      if (!mine) { return c; }
      if (mine.on === c.on || Date.now() > mine.until) { delete chosen[key]; return c; }
      return { ...c, on: mine.on, set: flipped(c.set) };
    }) }));
  }

  async function choose(item, choice, on, btn) {
    const key = item.id + "/" + choice.id;
    if (sending[key]) { btn.setAttribute("aria-pressed", String(!on)); return; }
    sending[key] = true;
    btn.setAttribute("aria-busy", "true");
    try {
      const res = await post("/api/intercept", choice.set);
      if (!ctx.alive()) { return; }
      chosen[key] = { on, until: Date.now() + CATCH_UP_MS + 2000 };
      if (res && res.intercept && res.intercept.sites && status.intercept) { status = { ...status, intercept: { ...status.intercept, sites: res.intercept.sites } }; }
      drawn.cover = "";
      draw();
      setTimeout(() => { if (ctx.alive() && refresh) { refresh(); } }, CATCH_UP_MS);
    } catch (e) {
      btn.setAttribute("aria-pressed", String(!on));
      toast(e.message, true);
    } finally {
      delete sending[key];
      btn.removeAttribute("aria-busy");
    }
  }

  function draw() {
    const s = status;
    if (!s) { return; }
    const mac = /mac/i.test(s.platform || "") || (!!s.sandbox && browserMac);
    const admin = ctx.state.user && ctx.state.user.role === "admin";
    const surfaces = withChosen(s.surfaces || []);
    const { today, not_covered: notCovered, ...rest } = s;
    delete rest.surfaces;
    const { added_ms: addedMs, ...read } = rest.intercept || {};
    const headKey = JSON.stringify([s.certificate, s.installed, s.mode, s.on, read.running, read.available, surfaces.map((x) => x.state)]);
    if (headKey !== drawn.head) { drawn.head = headKey; clear(sumEl, summaryParts(s)); }

    const msgKey = JSON.stringify([busy, asking, notes, problem]);
    if (msgKey !== drawn.msg) {
      drawn.msg = msgKey;
      const doing = { remove: "Removing the certificate", uninstall: "Removing the set-up" }[busy];
      const failed = { remove: "The certificate was not removed", uninstall: "The set-up was not fully removed" };
      const done = notes ? { remove: "The certificate is removed.", uninstall: "Removed from this computer." }[notes.kind] : null;
      clear(msgEl,
        busy ? banner("info", "info", doing, asking ? "If a password box has appeared, that is " + (mac ? "macOS" : "the computer") + " checking with you. Nothing changes until you answer." : "One moment.") : null,
        problem ? banner("warn", problem.refused ? "lock" : "alert", problem.refused ? "Permission was not given, so nothing changed" : failed[problem.kind], say("span.muted", problem.text)) : null,
        done && !busy ? h("ul.tn-notes", h("li", h("b", done)), notes.lines.map((text) => say("li", text))) : null);
    }

    const factsKey = JSON.stringify([{ ...rest, intercept: read }, surfaces.map((x) => [x.id, x.state, x.label, (x.tools || []).map((t) => [t.name, t.state, t.label])]), busy, providers ? providers.length : 0, addedMs]);
    if (factsKey !== drawn.facts) {
      drawn.facts = factsKey;
      const guard = protecting(s, providers);
      clear(guardEl, guard ? h("p.tn-protect" + (guard.none ? ".none" : ""), icon("shield"), h("span", guard.text)) : null);
      clear(factsEl,
        certFact(s, mac, { open: open.cert, toggle: (v) => { open.cert = v; }, busy: !!busy, remove: () => removeCertificate(mac) }),
        servicesFact(s, { open: open.services, toggle: (v) => { open.services = v; } }),
        setupFact(s, mac, { open: open.setup, toggle: (v) => { open.setup = v; }, busy: !!busy, remove: () => removeSetup(mac) }));
    }

    const coverKey = JSON.stringify([surfaces, notCovered, s.on, s.platform, admin]);
    if (coverKey !== drawn.cover) {
      drawn.cover = coverKey;
      const held = coverEl.contains(document.activeElement) ? document.activeElement.dataset.fk : null;
      const fold = (key, title, ...inside) => h("details.more", { open: !!folds[key], ontoggle: (e) => { folds[key] = e.target.open; } },
        h("summary", title), inside);
      const ui = {
        canChange: !!admin, fold, choose,
        isOpen: (item) => (item.id in rows ? rows[item.id] : item.state === "needs you"),
        toggle: (item) => { rows[item.id] = !ui.isOpen(item); drawn.cover = ""; draw(); }
      };
      clear(coverEl,
        h("div.sw-head", h("h3", "What is covered"),
          h("p.muted.small", !s.on ? "Nothing is covered while the switch is off." : "On " + (s.platform || "this computer") + ". Click a line for details.")),
        h("ul.cv-list", surfaces.map((item) => coverRow(item, ui))),
        h("div.cv-folds",
          fold("cannot", "What cannot be covered", say("p.small.muted", notCovered)),
          fold("dev", "For developers",
            h("div.stack.tight",
              h("div.lbl", "Start ExtraTunnel and connect everything"), copyLine("extratunnel up"),
              h("div.lbl", "Turn it off and put this computer back as it was"), copyLine("extratunnel down"),
              h("div.lbl", "See what is covered"), copyLine("extratunnel switch status"),
              h("div.lbl", "Show the control in the menu bar"), copyLine("extratunnel menubar")))));
      if (held) { const again = coverEl.querySelector('[data-fk="' + held + '"]'); if (again && !again.disabled) { again.focus({ preventScroll: true }); } }
    }
  }

  function show(scroll) {
    if (!el.open) { el.dataset.auto = "1"; el.open = true; }
    if (scroll) { requestAnimationFrame(() => el.scrollIntoView({ behavior: "smooth", block: "start" })); }
  }

  return {
    el,
    open: show,
    busy: () => !!busy,
    update(next) {
      if (busy || !next) { return; }
      status = next;
      if (!touched && needsLook(next)) { show(false); }
      draw();
    },
    setProviders(list) { providers = list; draw(); },
    stop() { clearTimeout(askTimer); }
  };
}
