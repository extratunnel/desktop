// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Seal text: paste anything, see what is private in it, copy the sealed version into any AI tool, then paste the
// answer back to put the real values in again. It runs the same engine as the tunnel, on this Mac; nothing is sent
// anywhere and no receipt is written (nothing left the computer). Also: pairing a phone with this Mac.
import { h, clear, icon, chip, card, opts, empty, tile, toast, hbars, ago, n } from "../ui.js";
import { get, post } from "../api.js";
import { copyText } from "../logos.js";
import { kindName } from "./ai.js";

const SAMPLE = "Hi, this is Priya Raman (priya.raman@northwind.example, +1 415 555 0142). Please refund card 4111 1111 1111 1111 for order 88213 and email the receipt.";

/** Split `text` around every occurrence of the given strings; returns nodes with <mark> for the hits. */
function marked(text, hits, cls) {
  const list = hits.filter((x) => x.s && x.s.length > 1).sort((a, b) => b.s.length - a.s.length);
  if (!list.length || !text) return [text || ""];
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(list.map((x) => esc(x.s)).join("|"), "g");
  const by = new Map(list.map((x) => [x.s, x]));
  const out = [];
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const x = by.get(m[0]);
    out.push(h("mark." + cls, { title: x.title || "" }, m[0]));
    last = m.index + m[0].length;
    if (!m[0].length) re.lastIndex++;
  }
  out.push(text.slice(last));
  return out;
}

export async function render(root, ctx) {
  ctx.setTop("Seal text", "Paste anything. Private details become stand-ins before it goes to an AI.",
    h("a.btn", { href: "/security/ai" }, icon("shieldai"), "AI calls"));
  let items = [], sealedOut = "";

  const input = h("textarea.input.pad", { placeholder: "Paste an email, a ticket, a log or a document…", rows: 7, spellcheck: "false", "aria-label": "Text to seal" });
  const found = h("div.pad-view", { hidden: true });
  const outView = h("div.pad-view.out", { hidden: true });
  const countsBox = h("div");
  const copyBtn = h("button.btn.primary", { type: "button", disabled: true, onclick: () => copyText(sealedOut, "Sealed text copied. Paste it into any AI tool.") }, icon("copy"), "Copy sealed");
  const sealBtn = h("button.btn.dark", { type: "button", onclick: () => doSeal() }, icon("lock"), "Seal");
  const status = h("span.small.muted");

  async function doSeal() {
    const text = input.value;
    if (!text.trim()) { toast("Paste some text first."); input.focus(); return; }
    sealBtn.classList.add("busy");
    try {
      const r = await post("/api/sec/ai/seal", { text });
      items = r.items || [];
      sealedOut = r.text || "";
      found.hidden = outView.hidden = false;
      clear(found, h("div.pv-hd", h("b", "What was found"), h("span.small.muted", items.length ? items.length + " private " + (items.length === 1 ? "detail" : "details") : "Nothing private found")),
        h("div.pv-body", marked(text, items.map((i) => ({ s: i.original, title: kindName(i.type) })), "found")));
      clear(outView, h("div.pv-hd", h("b", "What the AI will see"), h("span.small.muted", "Stand-ins only")),
        h("div.pv-body", marked(sealedOut, items.map((i) => ({ s: i.sent, title: kindName(i.type) + ": stand-in" })), "standin")));
      copyBtn.disabled = false;
      status.textContent = items.length ? "Sealed on this Mac. Nothing was sent." : "Nothing to seal. It can go as it is.";
      const by = {};
      items.forEach((i) => { by[i.type] = (by[i.type] || 0) + 1; });
      const rows = Object.entries(by).sort((a, b) => b[1] - a[1]);
      clear(countsBox, rows.length ? hbars(rows.map(([k, v]) => ({ label: kindName(k), value: v, max: rows[0][1] })), { wide: true })
        : empty("check", "Nothing private found", "Names, emails, phone numbers, cards, keys and IDs are looked for."));
    } catch (e) { toast(e.message, true); }
    finally { sealBtn.classList.remove("busy"); }
  }
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) doSeal(); });

  const pad = card("Seal", opts({ cls: "s8", sub: "Runs the AI shield's own engine on this Mac. Press ⌘ Enter to seal.",
    right: h("button.btn.sm.ghost", { type: "button", onclick: () => { input.value = SAMPLE; doSeal(); } }, "Try an example") }),
  input,
  h("div.row.mt-s", sealBtn, copyBtn, h("button.btn", { type: "button", onclick: () => {
    input.value = ""; items = []; sealedOut = ""; found.hidden = outView.hidden = true; copyBtn.disabled = true; status.textContent = ""; clear(countsBox, hint()); input.focus();
  } }, "Clear"), h("span.sp"), status),
  h("div.pad-grid", found, outView));

  // restore an answer
  const ans = h("textarea.input.pad.short", { placeholder: "Paste the AI's answer here…", rows: 5, spellcheck: "false", "aria-label": "AI answer to restore" });
  const back = h("div.pad-view.out.mt", { hidden: true });
  let restored = "";
  const copyBack = h("button.btn", { type: "button", disabled: true, onclick: () => copyText(restored, "Answer copied with the real values.") }, icon("copy"), "Copy answer");
  const restoreBtn = h("button.btn.dark", { type: "button", onclick: async () => {
    if (!ans.value.trim()) { toast("Paste the answer first."); ans.focus(); return; }
    restoreBtn.classList.add("busy");
    try {
      const r = await post("/api/sec/ai/restore", { text: ans.value });
      restored = r.text || "";
      back.hidden = false;
      copyBack.disabled = false;
      clear(back, h("div.pv-hd", h("b", "With your real values"), h("span.small.muted", r.restored ? r.restored + " put back" : "No stand-ins found in this answer")),
        h("div.pv-body", marked(restored, items.map((i) => ({ s: i.original, title: kindName(i.type) + ": put back" })), "found")));
    } catch (e) { toast(e.message, true); }
    finally { restoreBtn.classList.remove("busy"); }
  } }, icon("undo"), "Restore");
  const restore = card("Restore an answer", opts({ cls: "s8", sub: "Stand-ins in the answer turn back into the real values. Only this Mac knows them." }),
    ans, h("div.row.mt-s", restoreBtn, copyBack), back);

  function hint() {
    return h("div.list", [["lock", "Paste", "Any text: an email, a support ticket, a log, a contract."], ["shieldai", "Seal", "Names, emails, cards and keys become stand-ins of the same shape."],
      ["send", "Send", "Copy the sealed text into ChatGPT, Claude or any AI tool."], ["undo", "Restore", "Paste the answer back to get the real values in it."]]
      .map(([ic, b, t]) => h("div.li", tile(ic, "", "sm"), h("div.t", h("b", b), h("span", t)))));
  }
  clear(countsBox, hint());
  const side = card("Found", opts({ cls: "s4 sticky", sub: "By type, in the text above" }), countsBox);
  const phones = phonesCard(ctx, { cls: "s4" });
  clear(root, h("div.grid.g12", pad, side), h("div.grid.g12.mt", restore, phones));
  setTimeout(() => input.focus(), 50);
  return () => { if (phones.stop) phones.stop(); };
}

/** Phones: the ones paired with this Mac, and a QR code to pair another. Optional: phones seal on their own. */
export function phonesCard(ctx, o = {}) {
  const body = h("div");
  const pairBox = h("div");
  let timer = null;
  const el = card("Phones", opts({ cls: o.cls || "s4", sub: "Optional. The phone app seals on its own; pairing adds it to this Mac's receipts." }), body, pairBox);
  async function load() {
    let r;
    try { r = await get("/api/sec/phones"); } catch (e) { clear(body, empty("phone", "Phones could not load", e.message)); return; }
    const devs = r.devices || [];
    clear(body, devs.length ? h("div.list", devs.map((d) => h("div.li", tile("phone", d.connected ? "on" : "", "sm"),
      h("div.t", h("b", d.name || "Phone"), h("span", [d.platform === "ios" ? "iPhone" : d.platform === "android" ? "Android" : d.platform, d.connected ? "connected" : d.last_seen ? "seen " + ago(d.last_seen) : "not connected yet",
        d.today && d.today.requests ? n(d.today.requests) + " sealed today" : null].filter(Boolean).join(" · "))),
      chip(d.connected ? "Connected" : "Paired", d.connected ? "ok" : ""))))
      : h("p.small.muted", { style: { margin: "4px 0 0" } }, "No phone is paired with this Mac."),
    h("div.row.mt-s", h("button.btn.sm" + (devs.length ? "" : ".dark"), { type: "button", onclick: (e) => pair(e.currentTarget) }, icon("qr"), devs.length ? "Pair another" : "Pair a phone")));
  }
  async function pair(btn) {
    btn.classList.add("busy");
    try {
      const r = await post("/api/sec/phones/pair");
      clear(pairBox, h("div.pair",
        r.qr_svg ? h("div.qr", { html: r.qr_svg }) : null,
        h("div.t", h("b", "Scan with the ExtraTunnel app"), h("span", "Or type the code: "), h("b.mono.code", r.code_display),
          h("span.small.dim", "Works once, for ten minutes. The phone and this Mac must be on the same network."))));
    } catch (e) { toast(e.message, true); }
    finally { btn.classList.remove("busy"); }
  }
  load();
  timer = setInterval(() => { if (!document.hidden) load(); }, 10000);
  el.stop = () => clearInterval(timer);
  return el;
}
