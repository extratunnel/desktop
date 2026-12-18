// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Language: the founding idea made visible. The AI is given the grammar of a small private language;
   the dictionary that says what each sealed word means (the Codebook) stays on this device. */
import { get, post } from "../api.js";
import { h, clear, icon, banner, loading, seg, copyButton, copyLine, plural, typeName, typeTitle, fmtTime, debounce } from "../ui.js";
import { OPEN, CLOSE, sealedNodes, handleMark, rawMark } from "../text.js";

const SAMPLE = "Remind Marcus Reyes about the $124,500 balance on account 5010 0234 5678, due March 5, 2027.";
const kindOf = (type) => { const name = typeName(type, 1); return name.charAt(0).toUpperCase() + name.slice(1); };
const HIDDEN = "••••••";

/* ---------- The grammar: shared with the AI ---------- */
function grammarPanel(grammar) {
  const texts = { full: grammar.text || "", chat: grammar.chat_text || "" };
  const both = texts.chat && texts.chat !== texts.full;
  let shown = "full";
  const pre = h("pre.code.lg-text", { tabindex: "0", "aria-label": "The grammar, word for word" });
  const facts = h("p.small.muted");
  const draw = () => {
    clear(pre, sealedNodes(texts[shown]));
    pre.scrollTop = 0;
    clear(facts, plural(texts[shown].split(/\s+/).filter(Boolean).length, "word") + ". ",
      shown === "full" ? "This is the text agents and connected apps are given." : "This is the shorter text given with chat messages.");
  };
  draw();
  return h("section.card.leave.lg-panel", { "aria-labelledby": "lg-grammar" },
    h("div.lg-head", h("h2", { id: "lg-grammar" }, "The grammar"), h("span.chip.is-h", icon("globe"), "Shared with the AI")),
    h("p", "The short rulebook the AI is given: how a placeholder works and how to ask this device for a sum. It is the same text for everyone, and it contains nothing private. Anyone may read it. Knowing it unlocks nothing."),
    both ? h("div.row", seg([["full", "For agents and apps"], ["chat", "For chat"]], shown, (v) => { shown = v; draw(); }, "Which version", "leave")) : null,
    pre,
    h("div.row.between", facts, copyButton(() => texts[shown], "Copy the grammar")),
    grammar.sha256 ? h("div.lg-print", h("span.small.muted", "Fingerprint of the agents and apps text"),
      h("div.row", h("span.hashline.grow", { tabindex: "0" }, grammar.sha256), copyButton(grammar.sha256, "Copy"))) : null);
}

/* ---------- The Codebook: stays on this device ---------- */
function codebookPanel(book, wordTypes, ctx) {
  const used = (wordTypes || []).filter((w) => w.count > 0).sort((a, b) => b.count - a.count);
  const unused = (wordTypes || []).length - used.length;
  const pick = h("select", { "aria-label": "Choose a Codebook", disabled: true }, h("option", { value: "" }, "Loading your Codebooks"));
  const reveal = h("button.btn.quiet.xs", { type: "button", hidden: true });
  const tableEl = h("div", { "aria-live": "polite" });
  let entries = null, showReal = false, turn = 0;

  function drawEntries() {
    reveal.hidden = !entries || !entries.length;
    clear(reveal, icon("eye"), showReal ? "Hide real values" : "Show real values");
    reveal.setAttribute("aria-pressed", String(showReal));
    if (!entries) { return; }
    if (!entries.length) { clear(tableEl, h("p.small.muted", "This Codebook has no words in it.")); return; }
    const anyStandIn = entries.some((e) => e.stand_in);
    clear(tableEl, h("div.tbl-wrap.lg-book", h("table.tbl",
      h("thead", h("tr", h("th", "Sealed word"), h("th.lg-kind", "Kind"), h("th", "Real value"), anyStandIn ? h("th", "Stand-in") : null)),
      h("tbody", entries.map((e) => h("tr",
        h("td", handleMark(OPEN + e.handle + CLOSE)),
        h("td.lg-kind.muted", kindOf(e.type)),
        h("td", showReal ? rawMark(e.text) : h("span.dim", { title: "Hidden. Choose Show real values to see it." }, HIDDEN)),
        anyStandIn ? h("td", e.stand_in ? h("mark.h", { title: "A made-up value of the same shape. Agents and apps are shown this." }, e.stand_in) : h("span.dim", "None")) : null))))),
    h("p.small.muted.note-line", icon("lock"), h("span", "This table is drawn on this device from its own encrypted store. " +
      (showReal ? "The real values are on your screen only. Nothing here is sent anywhere." : "The real values stay hidden until you choose to show them. Nothing here is sent anywhere."))));
  }
  reveal.addEventListener("click", () => { showReal = !showReal; drawEntries(); });

  async function open(id) {
    const mine = ++turn;
    entries = null; showReal = false;
    drawEntries();
    if (!id) { clear(tableEl); return; }
    clear(tableEl, loading());
    try {
      const data = await get("/api/codebooks/entries?id=" + encodeURIComponent(id));
      if (mine !== turn) { return; }
      entries = data.entries || [];
      drawEntries();
    } catch (e) {
      if (mine !== turn) { return; }
      clear(tableEl, e.status === 404
        ? h("p.small.muted.note-line", icon("lock"), h("span", "Only the person whose conversation this is can open its Codebook."))
        : banner("warn", "alert", "This Codebook could not be opened", e.message));
    }
  }
  pick.addEventListener("change", () => open(pick.value));

  get("/api/codebooks").then((data) => {
    if (!ctx.alive()) { return; }
    const list = data.codebooks || [];
    pick.disabled = !list.length;
    clear(pick, list.length
      ? list.map((c) => h("option", { value: c.id }, c.kind + " · " + plural(c.words, "word") + " · " + fmtTime(c.last)))
      : h("option", { value: "" }, "No Codebooks yet"));
    if (list.length) { open(list[0].id); }
    else { clear(tableEl, h("div.pa-empty-sm", icon("book"), h("b", "No Codebooks yet"), h("p", "One is made the first time a conversation has a private detail in it. Try a sentence in the Translator below, or send one through the tunnel."))); }
  }).catch((e) => {
    clear(pick, h("option", { value: "" }, "Not available"));
    clear(tableEl, banner("warn", "alert", "Your Codebooks could not be loaded", e.message));
  });

  const fact = (ok, good, bad) => h("span.verdict." + (ok ? "pass" : "blocked"), icon(ok ? "check" : "alert"), ok ? good : bad);
  return h("section.card.stay.lg-panel", { "aria-labelledby": "lg-book" },
    h("div.lg-head", h("h2", { id: "lg-book" }, "The Codebook"), h("span.chip.is-raw", icon("lock"), "Stays on this device")),
    h("p", "The dictionary: what each sealed word really means. A fresh one is made for every conversation, so the same name gets a different word next time. It is kept on this device and the AI is never given it."),
    h("div.kpis.lg-kpis",
      h("div", h("b", (book.conversations || 0).toLocaleString()), h("span", "Codebooks, one per conversation")),
      h("div", h("b", (book.words || 0).toLocaleString()), h("span", "Sealed words")),
      h("div", h("b", (book.stand_ins || 0).toLocaleString()), h("span", "Stand-ins"))),
    h("div.row.lg-facts", fact(book.encrypted_at_rest, "Encrypted on this device", "Not encrypted on this device"),
      fact(book.leaves_device === false, "Never sent", "Check with your admin: this device reports that it can be sent")),
    used.length ? h("div.stack.tight", h("h3.small.muted", "Kinds of word in the Codebooks on this device"),
      h("div.chips", used.map((w) => h("span.chip.is-raw", typeTitle(w.type) + " · " + w.count.toLocaleString())),
        unused > 0 ? h("span.chip", plural(unused, "more kind") + " not used yet") : null)) : null,
    h("div.stack.tight.lg-browse", h("h3", "Look inside one"),
      h("div.row", h("div.grow", pick), reveal),
      tableEl));
}

/* ---------- The Translator, with a sentence to try ---------- */
function translatorCard() {
  const input = h("textarea", { rows: 3, value: SAMPLE, maxLength: 2000, "aria-label": "A sentence to translate", spellcheck: "false" });
  const out = h("div.leaves", { "aria-live": "polite" }, h("div.leaves-head", h("span", "What the AI would see")), h("div.quiet-line", "Translating"));
  let turn = 0;
  const run = async () => {
    const text = input.value;
    const mine = ++turn;
    if (!text.trim()) { clear(out, h("div.leaves-head", h("span", "What the AI would see")), h("div.quiet-line", "Type a sentence above.")); return; }
    try {
      const res = await post("/api/preview", { text });
      if (mine !== turn) { return; }
      const n = res.items.length;
      clear(out,
        h("div.leaves-head", h("span", "What the AI would see"),
          h("span.stay-count" + (n ? "" : ".quiet-line"), n ? plural(n, "detail") + " " + (n === 1 ? "stays" : "stay") + " here" : "No private details found")),
        h("div.leaves-text", { tabindex: "0" }, sealedNodes(res.outbound)),
        n ? h("div.leaves-pairs", res.items.map((it) => h("span.pair", rawMark(it.original), h("span.arrow", { "aria-hidden": "true" }, "→"),
          h("span.sr", "becomes"), handleMark(OPEN + it.handle + CLOSE)))) : null);
    } catch (e) {
      if (mine !== turn) { return; }
      clear(out, h("div.leaves-head", h("span", "What the AI would see")), h("div.quiet-line", "Could not translate just now. " + e.message));
    }
  };
  const later = debounce(run, 260);
  input.addEventListener("input", later);
  run();
  return h("section.card.stack", { "aria-labelledby": "lg-tr" },
    h("div.lg-head", h("h2", { id: "lg-tr" }, icon("book"), "The Translator")),
    h("p.muted", "Swaps your words for sealed ones on the way out, and puts them back in the answer before you read it. Try a sentence:"),
    input, out,
    h("p.small.muted.note-line", icon("lock"), h("span", "This is a rehearsal. What you type here is translated on this device and is not sent or saved. Chat shows placeholders; agents and apps are shown stand-ins of the same shape.")));
}

/* ---------- The Signer ---------- */
function signerCard(keys) {
  return h("section.card.stack", { "aria-labelledby": "lg-sg" },
    h("div.lg-head", h("h2", { id: "lg-sg" }, icon("pen"), "The Signer")),
    h("p.muted", "Stamps every request with a numbered receipt, signed by a key held on this device. A receipt holds counts and fingerprints, never your text."),
    h("dl.kv", h("dt", "Key number"), h("dd.mono", keys.key_id || ""), h("dt", "Where the key is kept"), h("dd", keys.key_storage || "")),
    keys.public_key ? h("div.stack.tight", h("div.lbl", "This device's public key. Anyone holding it can check the receipts."),
      copyLine(keys.public_key, { wrap: true, label: "Copy key" })) : null,
    h("div.row", h("a.btn.sm", { href: "/receipts" }, icon("receipt"), "See the receipts")));
}

export async function mount(root, ctx) {
  const data = await get("/api/language");
  root.append(h("div.page.lg.pa",
    h("div.page-head", h("div", h("h1", "Language"),
      h("p", "The AI is taught a public grammar. The Codebook, which says what each sealed word really means, never leaves this device.")),
      h("div.pa-actions", h("a.btn.quiet.sm", { href: "/chat" }, icon("chat"), "Try it in Chat"), h("a.btn.quiet.sm", { href: "/receipts" }, icon("receipt"), "Receipts"))),
    h("figure.lg-quote", h("blockquote", "“I create my own language and give the AI provider the language guide.”"),
      h("figcaption", "The idea ExtraTunnel started from. The four parts below are that idea, working on this device.")),
    h("div.stack",
      h("div.grid.c2.lg-two", grammarPanel(data.grammar || {}), codebookPanel(data.codebook || {}, data.word_types, ctx)),
      h("div.grid.c2.lg-two", translatorCard(), signerCard(data.keys || ctx.state.device || {})))));
}
