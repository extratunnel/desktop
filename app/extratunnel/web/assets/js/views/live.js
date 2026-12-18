// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* The live feed on Home: each request appears as it goes through, with the real value that
   stayed here (orange) beside what the AI saw (blue). It is drawn from memory on the device and shown
   only on this screen; nothing in it is stored by the browser. */
import { streamLive } from "../api.js";
import { h, clear, icon, plural, fmtClock, fmtFull, surfaceName, typeName, remember, recall } from "../ui.js";
import { OPEN } from "../text.js";
import { openReceipt } from "./receipts.js";
import { plainText } from "../wording.js";
import { productMark, brandOf } from "../brand.js";

const MAX_ROWS = 30;          // rows kept on screen
const BURST_SECONDS = 20;     // requests from the same app this close together share one row
const EXAMPLES = 2;           // pairs shown per row
const FRESH_SECONDS = 15;     // only a request this recent plays its arrival
const ICONS = { chat: "chat", extension: "globe", mcp: "table" };
const SITES = [["chatgpt", "chatgpt", "ChatGPT"], ["claude.ai", "claude", "Claude"], ["gemini", "gemini", "Gemini"]];
const iconFor = (surface) => ICONS[surface] || (/chatgpt|claude$|gemini-web/.test(surface) ? "globe" : /^(gateway|intercept)/.test(surface) ? "code" : "plug");

function pair(example, index) {
  const standIn = example.sent.indexOf(OPEN) < 0;
  return h("span.lv-pair", { style: "--i:" + index },
    h("mark.raw", { title: "The real " + typeName(example.type, 1) + ". It stayed on this device." }, example.real),
    h("span.arrow", { "aria-hidden": "true" }, "→"), h("span.sr", "the AI saw"),
    h("mark.h", { title: standIn ? "A made-up stand-in of the same shape. This is what the AI saw." : "A placeholder. This is what the AI saw." }, example.sent));
}

function rowBody(g) {
  const sentAsWritten = g.verdict === "let through";   // could not be sealed, and nothing is stopped unless ExtraTunnel is set to Enforce
  const stopped = g.verdict !== "pass" && !sentAsWritten;
  const seen = Object.values(g.would || {}).reduce((a, b) => a + b, 0);   // counted but not swapped (the Observe setting)
  const many = g.count > 1;
  const site = g.app === "Browser" && g.host ? SITES.find(([part]) => String(g.host).includes(part)) : null;
  const name = site ? site[2] : g.app || surfaceName(g.surface);
  const where = [site ? "in the browser" : null, g.host ? "to " + g.host : null, g.model || null].filter(Boolean).join(" · ");
  const known = site ? site[1] : g.app && !brandOf(null, g.app).letters ? g.app : null;      /* a real brand icon when there is one */
  const taken = Object.entries(g.removed).map(([kind, n]) => n + " " + kind + (n === 1 ? "" : "s")).join(", ");
  const receipt = g.lastReceipt
    ? h("button.chip.lv-receipt", { type: "button", onclick: () => openReceipt(g.lastReceipt),
      "aria-label": "Open receipt " + g.lastN, title: "Signed by this device. Open the receipt." },
    icon("receipt"), many && g.firstN !== g.lastN ? "Receipts #" + g.firstN + " to #" + g.lastN : "Receipt #" + g.lastN)
    : null;
  const shown = g.examples.slice(0, EXAMPLES);
  const rest = g.kept - shown.length;
  const turnedAway = g.verdict === "refused";       // a kind of request the tunnel cannot seal (an upload, say): never read, never sent
  const body = stopped
    ? h("div.lv-line", h("span.lv-stop", icon("block"), many ? plural(g.count, "request") + " stopped before sending" : "Stopped before sending"),
      h("span.small.muted", turnedAway
        ? (g.why ? plainText(g.why).replace(/^ExtraTunnel did not send this request\.\s*/, "") + " " : "") + "Nothing left this device."
        : "A private detail could not be confirmed as safe, so nothing left this device."))
    : sentAsWritten ? h("div.lv-line", h("span.small.muted", (many ? plural(g.count, "request") + ". " : "") +
      (g.why ? plainText(g.why) : "Sent as written, not sealed.")))
    : h("div.lv-line",
      g.kept ? h("span.lv-kept", icon("lock"), plural(g.kept, "detail") + " kept here")
        : seen ? h("span.small.muted", plural(seen, "private detail") + " seen and sent as written (ExtraTunnel is set to Observe)")
          : h("span.small.muted", "No private details in this one"),
      shown.map(pair),
      shown.length && rest > 0 ? h("span.small.dim", "and " + rest.toLocaleString() + " more") : null);
  body.append(receipt || "");
  return [
    h("div.lv-top",
      h("span.lv-ico" + (known && !stopped ? ".brand" : ""), stopped ? icon("block") : known ? productMark(site ? site[1] : null, name, ".lv-mark") : icon(iconFor(String(g.surface || "")))),
      h("div.grow", h("div.lv-name", h("b", name), many ? h("span.chip.lv-count", plural(g.count, "request")) : null),
        where ? h("span.small.muted.lv-where", where) : null),
      h("time.num.small.muted", { dateTime: new Date(g.ts * 1000).toISOString(), title: fmtFull(g.ts) }, fmtClock(g.ts))),
    body,
    taken ? h("div.lv-held.small.muted", taken + " held back on this device") : null
  ];
}

/** Draws the feed into `root` and keeps it up to date. Returns { stop, setOn } for the screen that owns it. */
export function mountLive(root, opts = {}) {
  const groups = [];                 // newest first
  let stopped = false, abort = null, cursor = 0, on = !!opts.on, hide = recall("et-live-real", "1") === "0", gaveUp = false;

  const stateEl = h("span.lv-state", h("i.dot"), h("span", "Connecting"));
  const list = h("ol.lv-list", { role: "log", "aria-live": "polite", "aria-label": "Requests going through the tunnel, newest first" });
  const emptyEl = h("div.lv-empty");
  const hideBtn = h("button.btn.quiet.xs", { type: "button" });
  const box = h("section.card.lv" + (hide ? ".lv-hide" : ""), { "aria-label": "Live" },
    h("div.lv-head", h("div.row", h("h2", "Live"), stateEl), hideBtn),
    h("p.small.muted.lv-legend", "Every request shows up here as it goes through. ", h("mark.raw", "Orange"),
      " is the real value, which stayed on this device. ", h("mark.h", "Blue"), " is what the AI saw."),
    emptyEl, list);
  root.append(box);

  function drawHide() {
    clear(hideBtn, icon("eye"), hide ? "Show real values" : "Hide real values");
    hideBtn.setAttribute("aria-pressed", String(hide));
    box.classList.toggle("lv-hide", hide);
  }
  hideBtn.addEventListener("click", () => { hide = !hide; remember("et-live-real", hide ? "0" : "1"); drawHide(); });
  drawHide();

  function setState(kind, text) {
    stateEl.className = "lv-state " + kind;
    stateEl.lastChild.textContent = text;
  }

  function drawEmpty() {
    emptyEl.hidden = groups.length > 0;
    list.hidden = !groups.length;
    if (groups.length) { return; }
    clear(emptyEl, h("span.dots", { "aria-hidden": "true" }, h("i"), h("i"), h("i")),
      h("b", "Waiting for the first request"),
      h("p", gaveUp ? "This device does not offer a live feed yet. Your requests are still recorded in Receipts."
        : opts.emptyText ? opts.emptyText(on)
          : on ? "Use your AI tools as usual. Each request will appear here, with what was kept on this device."
            : opts.canConnect === false ? "Once an admin turns ExtraTunnel on, each request you make will appear here, with what was kept on this device."
              : "Turn the switch on, then use your AI tools as usual. Each request will appear here, with what was kept on this device."));
  }

  function take(e) {
    if (!(e.n > cursor)) { return; }
    cursor = e.n;
    const fresh = Date.now() / 1000 - e.ts < FRESH_SECONDS;
    if (opts.onEvent) { try { opts.onEvent(e, fresh); } catch (err) { /* the feed carries on */ } }
    const key = [e.app || "", e.surface || "", e.host || "", e.verdict].join("|");
    const top = groups[0];
    if (top && top.key === key && Math.abs(e.ts - top.ts) <= BURST_SECONDS) {
      top.count += 1;
      top.kept += e.kept || 0;
      top.ts = Math.max(top.ts, e.ts);
      top.model = e.model || top.model;
      top.lastReceipt = e.receipt; top.lastN = e.receipt_n;
      for (const [kind, n] of Object.entries(e.removed || {})) { top.removed[kind] = (top.removed[kind] || 0) + n; }
      if ((e.examples || []).length) { top.examples = e.examples; }
      top.why = e.why || top.why;
      for (const [kind, n] of Object.entries(e.would || {})) { top.would[kind] = (top.would[kind] || 0) + n; }
      top.el.classList.toggle("new", false);
      clear(top.el, rowBody(top));
      if (fresh) { top.el.classList.add("bump"); setTimeout(() => top.el.classList.remove("bump"), 700); }
      return;
    }
    const g = { key, app: e.app, surface: e.surface, host: e.host, model: e.model, verdict: e.verdict, count: 1, kept: e.kept || 0,
      ts: e.ts, removed: { ...(e.removed || {}) }, examples: e.examples || [], firstN: e.receipt_n, lastN: e.receipt_n,
      lastReceipt: e.receipt, why: e.why || "", would: { ...(e.would || {}) } };
    g.el = h("li.lv-row" + (e.verdict !== "pass" && e.verdict !== "let through" ? ".stopped" : "") + (fresh ? ".new" : ""), rowBody(g));
    groups.unshift(g);
    list.prepend(g.el);
    while (groups.length > MAX_ROWS) { groups.pop().el.remove(); }
    drawEmpty();
  }

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  async function run() {
    let wait = 1000;
    while (!stopped) {
      abort = new AbortController();
      try {
        // The device numbers every request and keeps counting across restarts, so ask only for what came after the last one shown.
        await streamLive(cursor, take, abort.signal, () => { wait = 1000; setState("ok", "Watching"); });
      } catch (e) {
        if (stopped || (e && (e.name === "AbortError" || e.status === 401))) { return; }
        if (e && e.status === 404) { gaveUp = true; setState("", "Not available"); drawEmpty(); return; }
      }
      if (stopped) { return; }
      setState("wait", "Reconnecting");
      await sleep(wait);
      wait = Math.min(wait * 2, 10000);
    }
  }

  drawEmpty();
  run();
  return {
    stop() { stopped = true; if (abort) { abort.abort(); } },
    setOn(next) { if (on !== !!next) { on = !!next; drawEmpty(); } },
    redrawEmpty() { drawEmpty(); }
  };
}
