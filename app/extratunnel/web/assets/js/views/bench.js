// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Benchmarks, told in pictures: how the tunnel works, what it protects, how it scored beside the tools that
   were run, and what is not claimed.

   Nothing on this screen is typed in by hand. The numbers are read from /api/bench (bench/results/summary.json
   and the two write-ups, RESULTS.md and competitors/landscape.md), the levels from /api/settings, and the
   sentence in the pictures is swapped by this device's own engine through /api/preview. A section whose data
   is missing is left out rather than filled with a guess. Styles are in assets/bench.css. */
import { get, post } from "../api.js";
import { h, clear, icon, empty, seg, typeName } from "../ui.js";
import { renderMarkdown } from "../md.js";
import { OPEN, CLOSE, handleMark, rawMark } from "../text.js";

/* The sentence in the pictures. Its private details are the examples the protection settings use. */
const SAMPLE = "Remind Priya Raman that invoice INV-20418 for $18,250.75 is due on 14 March 2026. Card on file: 4111 1111 1111 1111.";
/* What this device's engine returned for that sentence, kept for when the rehearsal cannot be run. */
const SAMPLE_SWAPPED = {
  outbound: "Remind ⟦NAME_1⟧ ⟦NAME_2⟧ that invoice ⟦CODE_1⟧ for ⟦AMT_1⟧ is due on ⟦DATE_1⟧. Card on file: ⟦CARD_1⟧.",
  items: [["NAME_1", "Priya"], ["NAME_2", "Raman"], ["CODE_1", "INV-20418"], ["AMT_1", "$18,250.75"], ["DATE_1", "14 March 2026"],
    ["CARD_1", "4111 1111 1111 1111"]].map(([handle, original]) => ({ handle, type: handle.split("_")[0], original }))
};
const SPLIT = /(⟦[^⟧\n]*⟧)/;

/* Marks of three AI services, copied from website/src/partials/icon-*.html. */
const MARKS = {
  ChatGPT: "M22.2819 9.8211a5.9847 5.9847 0 0 0-.5157-4.9108 6.0462 6.0462 0 0 0-6.5098-2.9A6.0651 6.0651 0 0 0 4.9807 4.1818a5.9847 5.9847 0 0 0-3.9977 2.9 6.0462 6.0462 0 0 0 .7427 7.0966 5.98 5.98 0 0 0 .511 4.9107 6.051 6.051 0 0 0 6.5146 2.9001A5.9847 5.9847 0 0 0 13.2599 24a6.0557 6.0557 0 0 0 5.7718-4.2058 5.9894 5.9894 0 0 0 3.9977-2.9001 6.0557 6.0557 0 0 0-.7475-7.0729zm-9.022 12.6081a4.4755 4.4755 0 0 1-2.8764-1.0408l.1419-.0804 4.7783-2.7582a.7948.7948 0 0 0 .3927-.6813v-6.7369l2.02 1.1686a.071.071 0 0 1 .038.052v5.5826a4.504 4.504 0 0 1-4.4945 4.4944zm-9.6607-4.1254a4.4708 4.4708 0 0 1-.5346-3.0137l.142.0852 4.783 2.7582a.7712.7712 0 0 0 .7806 0l5.8428-3.3685v2.3324a.0804.0804 0 0 1-.0332.0615L9.74 19.9502a4.4992 4.4992 0 0 1-6.1408-1.6464zM2.3408 7.8956a4.485 4.485 0 0 1 2.3655-1.9728V11.6a.7664.7664 0 0 0 .3879.6765l5.8144 3.3543-2.0201 1.1685a.0757.0757 0 0 1-.071 0l-4.8303-2.7865A4.504 4.504 0 0 1 2.3408 7.872zm16.5963 3.8558L13.1038 8.364 15.1192 7.2a.0757.0757 0 0 1 .071 0l4.8303 2.7913a4.4944 4.4944 0 0 1-.6765 8.1042v-5.6772a.79.79 0 0 0-.407-.667zm2.0107-3.0231l-.142-.0852-4.7735-2.7818a.7759.7759 0 0 0-.7854 0L9.409 9.2297V6.8974a.0662.0662 0 0 1 .0284-.0615l4.8303-2.7866a4.4992 4.4992 0 0 1 6.6802 4.66zM8.3065 12.863l-2.02-1.1638a.0804.0804 0 0 1-.038-.0567V6.0742a4.4992 4.4992 0 0 1 7.3757-3.4537l-.142.0805L8.704 5.459a.7948.7948 0 0 0-.3927.6813zm1.0976-2.3654l2.602-1.4998 2.6069 1.4998v2.9994l-2.5974 1.4997-2.6067-1.4997Z",
  Claude: "m4.7144 15.9555 4.7174-2.6471.079-.2307-.079-.1275h-.2307l-.7893-.0486-2.6956-.0729-2.3375-.0971-2.2646-.1214-.5707-.1215-.5343-.7042.0546-.3522.4797-.3218.686.0608 1.5179.1032 2.2767.1578 1.6514.0972 2.4468.255h.3886l.0546-.1579-.1336-.0971-.1032-.0972L6.973 9.8356l-2.55-1.6879-1.3356-.9714-.7225-.4918-.3643-.4614-.1578-1.0078.6557-.7225.8803.0607.2246.0607.8925.686 1.9064 1.4754 2.4893 1.8336.3643.3035.1457-.1032.0182-.0728-.164-.2733-1.3539-2.4467-1.445-2.4893-.6435-1.032-.17-.6194c-.0607-.255-.1032-.4674-.1032-.7285L6.287.1335 6.6997 0l.9957.1336.419.3642.6192 1.4147 1.0018 2.2282 1.5543 3.0296.4553.8985.2429.8318.091.255h.1579v-.1457l.1275-1.706.2368-2.0947.2307-2.6957.0789-.7589.3764-.9107.7468-.4918.5828.2793.4797.686-.0668.4433-.2853 1.8517-.5586 2.9021-.3643 1.9429h.2125l.2429-.2429.9835-1.3053 1.6514-2.0643.7286-.8196.85-.9046.5464-.4311h1.0321l.759 1.1293-.34 1.1657-1.0625 1.3478-.8804 1.1414-1.2628 1.7-.7893 1.36.0729.1093.1882-.0183 2.8535-.607 1.5421-.2794 1.8396-.3157.8318.3886.091.3946-.3278.8075-1.967.4857-2.3072.4614-3.4364.8136-.0425.0304.0486.0607 1.5482.1457.6618.0364h1.621l3.0175.2247.7892.522.4736.6376-.079.4857-1.2142.6193-1.6393-.3886-3.825-.9107-1.3113-.3279h-.1822v.1093l1.0929 1.0686 2.0035 1.8092 2.5075 2.3314.1275.5768-.3218.4554-.34-.0486-2.2039-1.6575-.85-.7468-1.9246-1.621h-.1275v.17l.4432.6496 2.3436 3.5214.1214 1.0807-.17.3521-.6071.2125-.6679-.1214-1.3721-1.9246L14.38 17.959l-1.1414-1.9428-.1397.079-.674 7.2552-.3156.3703-.7286.2793-.6071-.4614-.3218-.7468.3218-1.4753.3886-1.9246.3157-1.53.2853-1.9004.17-.6314-.0121-.0425-.1397.0182-1.4328 1.9672-2.1796 2.9446-1.7243 1.8456-.4128.164-.7164-.3704.0667-.6618.4008-.5889 2.386-3.0357 1.4389-1.882.929-1.0868-.0062-.1579h-.0546l-6.3385 4.1164-1.1293.1457-.4857-.4554.0608-.7467.2307-.2429 1.9064-1.3114Z",
  Gemini: "M11.04 19.32Q12 21.51 12 24q0-2.49.93-4.68.96-2.19 2.58-3.81t3.81-2.55Q21.51 12 24 12q-2.49 0-4.68-.93a12.3 12.3 0 0 1-3.81-2.58 12.3 12.3 0 0 1-2.58-3.81Q12 2.49 12 0q0 2.49-.96 4.68-.93 2.19-2.55 3.81a12.3 12.3 0 0 1-3.81 2.58Q2.49 12 0 12q2.49 0 4.68.96 2.19.93 3.81 2.55t2.55 3.81"
};

/* ---------- small helpers ---------- */
function svg(viewBox, markup, cls) {
  const wrap = document.createElement("div");
  wrap.innerHTML = '<svg viewBox="' + viewBox + '"' + (cls ? ' class="' + cls + '"' : "") + ' aria-hidden="true" focusable="false">' + markup + "</svg>";
  return wrap.firstChild;
}
const one = (v) => (Math.round(v * 10) / 10).toFixed(1);
const pct = (v) => one(v) + "%";
const whole = (v) => Math.round(v) + "%";
const capital = (s) => s ? s.charAt(0).toUpperCase() + s.slice(1) : "";
function listOf(names) {
  if (names.length < 2) { return names.join(""); }
  return names.slice(0, -1).join(", ") + " and " + names[names.length - 1];
}

/** Every table under a "## heading" of a Markdown write-up, each as rows of cells (the first row is the header). */
function tablesUnder(md, heading) {
  const start = ("\n" + (md || "")).indexOf("\n## " + heading);
  if (start < 0) { return []; }
  const tables = [];
  let table = null;
  for (const line of ("\n" + md).slice(start + 1).split("\n").slice(1)) {
    if (line.startsWith("## ")) { break; }
    if (line.trim().startsWith("|")) {
      const cells = line.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim().replace(/\*\*/g, ""));
      if (cells.every((c) => /^:?-+:?$/.test(c))) { continue; }
      if (!table) { table = []; tables.push(table); }
      table.push(cells);
    } else {
      table = null;
    }
  }
  return tables;
}

/* ---------- the figure frame every chart sits in ---------- */
function figure({ id, kicker, title, tag, controls, legend, visual, caption, note, table, tableLabel }) {
  return h("figure.bn-fig", { "aria-labelledby": id },
    h("div.bn-fig-head",
      h("div", kicker ? h("p.bn-kicker", kicker) : null, h("h3", { id }, title)),
      h("div.bn-fig-side", tag ? h("span.chip", tag) : null, controls || null)),
    legend ? h("div.bn-legend", legend) : null,
    visual,
    h("figcaption", caption, note ? h("span.bn-note", note) : null),
    table ? h("details.more.bn-table", h("summary", tableLabel || "See the numbers as a table"), table) : null);
}
function dataTable(head, rows, caption) {
  return h("div.tbl-wrap.scroll-x", { tabindex: "0", role: "region", "aria-label": caption },
    h("table.tbl", h("caption.sr", caption),
      h("thead", h("tr", head.map((c, i) => h("th" + (i ? ".r" : ""), { scope: "col" }, c)))),
      h("tbody", rows.map((r) => h("tr", r.map((c, i) => i ? h("td.r.num", c) : h("th", { scope: "row" }, c)))))));
}
const swatch = (cls, text) => h("span.bn-key", h("i.bn-sw." + cls), text);

/** Ranked bars, one row per tool. rows: [{ name, kind, value, text, detail, ours, lead, tags, none, why }]. */
function bars(rows, max, ticks, label) {
  return h("div.bc", h("ul.bc-rows", { "aria-label": label }, rows.map((r) => h("li.bc-row" + (r.ours ? ".ours" : "") + (r.lead ? ".lead" : "") + (r.none ? ".none" : ""),
    { title: r.none ? r.why : r.name + ": " + r.text + (r.detail ? " (" + r.detail + ")" : "") },
    h("div.bc-name", h("b", r.name), h("span.bc-kind", r.kind, (r.tags || []).map((t) => [" ", h("span.bc-tag", t)]))),
    r.none
      ? h("div.bc-track.none", h("span", "Not run"))
      : h("div.bc-track", h("span.bc-bar", { style: "width:" + Math.max(0.6, Math.min(100, 100 * r.value / max)).toFixed(2) + "%" })),
    r.none ? h("div.bc-val", h("span", "No score")) : h("div.bc-val", h("b.num", r.text), r.detail ? h("span.num", r.detail) : null)))),
  h("div.bc-axis", { "aria-hidden": "true" }, h("span"), h("div.bc-ticks", ticks.map((t) => h("span", t))), h("span")));
}

/* =====================================================================
   1. The opener: one sentence, swapped on the way out and restored on the way back
   ===================================================================== */
function sentence(text, byHandle, draw) {
  return String(text).split(SPLIT).filter(Boolean).map((part) => {
    const item = SPLIT.test(part) && part.charAt(0) === OPEN ? byHandle.get(part.slice(1, -1)) : null;
    return item ? draw(item, part) : part;
  });
}

function opener(swap, meta) {
  const byHandle = new Map(swap.items.map((it) => [it.handle, it]));
  const first = (type) => (swap.items.find((it) => it.type === type) || {}).handle;
  const name = first("NAME"), amount = first("AMT"), date = first("DATE");
  const tag = (handle) => OPEN + handle + CLOSE;
  const reply = name && amount && date
    ? "Hi " + tag(name) + ", a quick reminder that " + tag(amount) + " is due on " + tag(date) + "."
    : null;
  const counts = {};
  swap.items.forEach((it) => { counts[it.type] = (counts[it.type] || 0) + 1; });
  const tally = Object.entries(counts).map(([type, n]) => n + " " + typeName(type, n));

  const pane = (side, n, title, where, body) => h("div.bh-pane." + side + ".p" + n,
    h("div.bh-pane-head", h("span.bh-n", String(n)), h("b", title), h("span.bh-where", where)),
    h("p.bh-text", body));
  const arrow = (n, words) => h("div.bh-arrow.a" + n, svg("0 0 24 24", '<path d="M5 12h14M13 6l6 6-6 6"/>', "bh-arrow-ico"), h("span", words));
  const marks = h("span.bh-marks", { role: "img", "aria-label": "Such as ChatGPT, Claude and Gemini" },
    Object.entries(MARKS).map(([label, d]) => h("span", { title: label }, svg("0 0 24 24", '<path d="' + d + '"/>'))));

  const stage = h("div.bh-stage" + (reply ? "" : ".short"),
    h("div.bh-col.here", icon("device"), h("b", "On your device"), h("span", "Real values")),
    h("div.bh-col.there", icon("globe"), h("b", "At the AI service"), h("span", "Placeholders only"), marks),
    h("div.bh-edge", { "aria-hidden": "true" }, h("span", "The edge of your device")),
    pane("here", 1, "You write", "On your device", sentence(swap.outbound, byHandle, (it) => rawMark(it.original))),
    arrow(1, "swapped, then sent"),
    pane("there", 2, "The AI sees", "At the AI service", sentence(swap.outbound, byHandle, (it, part) => handleMark(part))),
    reply ? [
      arrow(2, "the AI works"),
      pane("there", 3, "The AI answers", "At the AI service", sentence(reply, byHandle, (it, part) => handleMark(part))),
      arrow(3, "sent back, then restored"),
      pane("here", 4, "You read", "On your device", sentence(reply, byHandle, (it) => rawMark(it.original)))
    ] : null);

  const receipt = h("div.bh-receipt",
    h("span.bh-receipt-ico", icon("receipt")),
    h("div", h("b", "A signed receipt is kept"), h("span", tally.join(" · "))),
    h("div.bh-receipt-facts", h("span.verdict.pass", icon("check"), "Counts only, never your text"),
      h("span.verdict.pass", icon("check"), "Signed by a key held on this device")));

  return h("header.bn-hero",
    h("p.eyebrow", "Benchmarks" + (meta.ranOn ? " · run on " + meta.ranOn : "")),
    h("h1", h("span", "Private details stay on your device."), " ", h("span", "The AI still does the work.")),
    h("p.bn-lede", "How ExtraTunnel works, what it protects, and how it scored beside the other tools we ran."),
    h("figure.bh", { "aria-label": "One sentence on its way to the AI and back" }, stage, receipt,
      h("figcaption", swap.live
        ? "A rehearsal run on this device just now. The swaps are real and nothing was sent. The reply is an example."
        : "The swaps shown are what this device's engine makes for this sentence. The reply is an example.",
        h("span.bn-note", "Shown with every kind of detail protected." + (meta.hasLevels ? " You choose how much, below." : "")))));
}

/* ---------- the three headline numbers ---------- */
function headlines(d) {
  const tiles = [];
  if (d.strict) {
    const m = d.strict.sample.direct_identifiers;
    const others = d.field.filter((t) => !t.ours);
    const lower = others.filter((t) => t.sample.direct_identifiers.leak_rate_pct < m.leak_rate_pct);
    tiles.push([pct(m.leak_rate_pct), "of private details got through",
      lower.length ? "Lower is better. " + lower.length + " of the " + others.length + " other tools we ran did better." : "Lower is better. None of the " + others.length + " other tools we ran let less through.", "#bn-leak"]);
  }
  if (d.useful.ours) {
    tiles.push([d.useful.ours.right + " of " + d.useful.ours.of, "tasks still done right",
      d.useful.plain ? "With conventional masking: " + d.useful.plain.right + " of " + d.useful.plain.of + "." : "With private details swapped out.", "#bn-useful"]);
  }
  if (d.swapTime) {
    tiles.push([d.swapTime.median + " ms", "to swap a 2,000-word prompt", "Median of " + d.swapTime.runs + " runs. The target was " + d.swapTime.target + ".", "#bn-speed"]);
  }
  if (!tiles.length) { return null; }
  return h("div.bn-heads", tiles.map(([big, label, sub, href]) => h("a.bn-head", { href, dataset: { jump: href.slice(1) } },
    h("b", big), h("span.bn-head-label", label), h("span.bn-head-sub", sub))));
}

/* =====================================================================
   2. How it works, in four pictures
   ===================================================================== */
const DEVICE = '<rect class="s-dev" x="34" y="12" width="172" height="98" rx="10"/><rect class="s-base" x="18" y="114" width="204" height="8" rx="4"/>';
const word = (x, y, w) => '<rect class="s-word" x="' + x + '" y="' + y + '" width="' + w + '" height="8" rx="4"/>';
const chip = (cls, x, y, w) => '<rect class="s-' + cls + '" x="' + x + '" y="' + (y - 3) + '" width="' + w + '" height="14" rx="7"/>';
const SCENES = [
  DEVICE + word(50, 30, 46) + chip("raw", 102, 30, 54) + word(162, 30, 28) +
    word(50, 50, 30) + word(86, 50, 40) + chip("raw", 132, 50, 58) +
    word(50, 70, 64) + chip("raw", 120, 70, 34) + word(160, 70, 30) +
    word(50, 90, 38) + '<rect class="s-caret" x="93" y="87" width="2" height="14" rx="1"/>',
  DEVICE + [32, 54, 76].map((y, i) => chip("raw", 50, y, [54, 46, 58][i]) +
    '<path class="s-go" d="M114 ' + (y + 4) + 'h14m-5-5 5 5-5 5"/>' + chip("seal", 136, y, [48, 54, 42][i])).join("") +
    '<path class="s-lock" d="M113 96.500h14v9h-14zM116 96.500v-2.500a4 4 0 0 1 8 0v2.500"/>',
  '<path class="s-dash" d="M4 68h30"/><path class="s-go" d="M30 63l5 5-5 5"/>' +
    '<rect class="s-cloud" x="42" y="12" width="186" height="110" rx="18"/>' +
    '<path class="s-spark" d="M62 24q1.500 7 8 8-6.500 1-8 8-1.500-7-8-8 6.500-1 8-8z"/>' +
    word(80, 28, 36) + chip("seal", 122, 28, 46) + word(174, 28, 34) +
    word(58, 50, 34) + chip("seal", 98, 50, 56) + word(160, 50, 44) +
    chip("seal", 58, 72, 38) + word(102, 72, 62) +
    '<rect class="s-calc" x="58" y="89" width="124" height="22" rx="11"/><path class="s-eq" d="M70 97.500h8M70 102.500h8"/>' +
    chip("seal", 86, 96, 34) + '<path class="s-eq" d="M128 100h8M132 96v8"/>' + chip("seal", 142, 96, 30),
  '<rect class="s-dev" x="16" y="16" width="146" height="88" rx="10"/><rect class="s-base" x="4" y="108" width="170" height="8" rx="4"/>' +
    word(30, 34, 30) + chip("raw", 66, 34, 48) + word(120, 34, 26) +
    chip("raw", 30, 54, 54) + word(90, 54, 40) +
    word(30, 74, 44) + chip("raw", 80, 74, 32) +
    '<path class="s-paper" d="M160 36h64v86l-8-6-8 6-8-6-8 6-8-6-8 6-8-6-8 6z"/>' +
    word(170, 50, 44) + word(170, 64, 30) + word(170, 78, 38) +
    '<circle class="s-okring" cx="206" cy="98" r="10"/><path class="s-okmark" d="M201 98l3.500 3.500 6.500-7"/>'
];

function howItWorks() {
  const steps = [
    ["You write as usual", "In the AI tool you already use. Nothing new to learn."],
    ["Your device swaps the private details", "Before the request leaves. The list of what was swapped stays here, locked."],
    ["The AI works on placeholders", h("span", "It never sees the real values. For a sum it asks your device: ",
      h("mark.h.calc", OPEN + "= AMT_1 + AMT_2" + CLOSE))],
    ["Your device puts the real values back", "You read a normal answer. A signed receipt records what was swapped: counts only."]
  ];
  return h("section.bn-sec", { "aria-labelledby": "bn-how" },
    h("div.bn-sec-head", h("p.bn-kicker", "How it works"), h("h2", { id: "bn-how" }, "Four steps. The AI only ever sees the third.")),
    h("ol.bw", steps.map(([title, text], i) => h("li.bw-step" + (i === 2 ? ".there" : ".here"),
      h("div.bw-art", svg("0 0 240 134", SCENES[i])),
      h("div.bw-words", h("span.bw-n", String(i + 1)), h("div", h("h3", title), h("p", text)))))),
    h("p.bn-foot", h("span.bn-key", h("i.bn-sw.raw"), "A real value. It stays on your device."),
      h("span.bn-key", h("i.bn-sw.seal"), "A placeholder. It is what leaves."),
      h("span.bn-key.wide", "Chat shows placeholders. Coding tools and apps are shown made-up stand-ins of the same shape.")));
}

/* =====================================================================
   3. What gets protected: the four levels, on the same sentence
   ===================================================================== */
function levels(protection, swap) {
  if (!protection || !(protection.levels || []).length) { return null; }
  const byHandle = new Map(swap.items.map((it) => [it.handle, it]));
  const kinds = protection.kinds || [];
  return h("section.bn-sec", { "aria-labelledby": "bn-levels" },
    h("div.bn-sec-head", h("p.bn-kicker", "What gets protected"), h("h2", { id: "bn-levels" }, "Four levels. Each one swaps a little more of the same sentence.")),
    h("ol.bl", protection.levels.map((level, i) => {
      const on = new Set(level.types || []);
      const added = kinds.filter((k) => k.level === level.id);
      const current = !protection.custom && protection.level === level.id;
      return h("li.bl-card" + (current ? ".now" : ""),
        h("div.bl-head",
          h("span.bl-bars", { "aria-hidden": "true" }, protection.levels.map((_, k) => h("i" + (k <= i ? ".on" : "")))),
          h("div", h("span.bl-n", "Level " + (i + 1)), h("h3", level.name)),
          current ? h("span.chip.is-ok", icon("check"), "In use here") : null),
        h("div.bl-says", h("span.bl-label", "The AI would see"),
          h("p", sentence(swap.outbound, byHandle, (it, part) => on.has(it.type) ? handleMark(part) : it.original))),
        h("div.bl-adds", h("span.bl-label", i ? "Adds" : "Swaps"),
          h("ul", added.map((k) => h("li", h("b", k.name), h("span", k.example))))));
    })),
    h("p.bn-foot", h("span.bn-key", h("i.bn-sw.seal"), "Swapped before it leaves"),
      h("span.bn-key", h("i.bn-sw.plain"), "Sent as you wrote it"),
      h("span.bn-key.wide", protection.custom ? "This device uses its own mix of kinds, chosen in Settings."
        : "The more that is swapped, the less the AI has to go on. An admin picks the level in Settings.")));
}

/* =====================================================================
   4. How it compares
   ===================================================================== */
const SPOKEN = { extratunnel_strict: "This project · the default mode", extratunnel_smart: "This project · the mode for code and agent tools" };

/** The write-up names each way of working for the people who built the test. Say the known ones in plain words. */
function spoken(arm) {
  const mode = /^ExtraTunnel (\w+), full round trip/.exec(arm);
  if (mode) { return { name: "ExtraTunnel " + mode[1], kind: "Swap, ask the AI, put back. Sums are worked out on your device" }; }
  if (/^No masking/.test(arm)) { return { name: "No protection", kind: "The AI is sent everything as written" }; }
  if (/^Conventional mask/.test(arm)) {
    const finder = /,\s*(.+?)(?:'s)? (?:PII )?detection/.exec(arm);
    const own = finder && /^ExtraTunnel/.test(finder[1]);
    return { name: "Ordinary masking" + (finder && !own ? ", with " + finder[1] : ""),
      kind: "Hide, ask the AI, put back. " + (own ? "The same detection as ExtraTunnel, but no sums on the device" : "No sums on the device") };
  }
  return { name: arm, kind: "" };
}

/** Pull what the charts need out of the summary and the two write-ups. */
function shape(data) {
  const summary = data.summary || {};
  const tools = Array.isArray(summary.tools) ? summary.tools : [];
  const scored = tools.filter((t) => t.id && t.metrics && t.metrics.heldout_sample && t.metrics.heldout_sample.direct_identifiers)
    .map((t) => ({
      id: t.id, name: t.name, kind: SPOKEN[t.id] || capital(t.kind || ""), notes: t.notes || "", metrics: t.metrics, sample: t.metrics.heldout_sample,
      ours: /^extratunnel/.test(t.id), variant: /_nomodel$|_prototype$/.test(t.id),
      sampleOnly: Object.entries(t.metrics).some(([set, m]) => set !== "heldout_sample" && m && m.coverage && m.coverage !== "full")
    }));
  const notRun = tools.filter((t) => t.install_ok === false || !t.metrics || !Object.keys(t.metrics).length)
    .map((t) => ({ name: t.name, kind: capital(t.kind || ""), why: t.notes || "Not run." }));
  const strict = scored.find((t) => t.id === "extratunnel_strict") || null;
  const smart = scored.find((t) => t.id === "extratunnel_smart") || null;

  // Does the AI stay useful? One table in the results write-up.
  const usefulRows = (tablesUnder(data.results_md, "Does the AI stay useful?")[0] || []).slice(1).map((r) => {
    const right = /^(\d+)\s*\/\s*(\d+)$/.exec(r[1] || ""), left = /^(\d+)\s*\/\s*(\d+)$/.exec(r[3] || "");
    return right ? Object.assign({ source: r[0], right: +right[1], of: +right[2], left: left ? +left[1] : null, ours: /^ExtraTunnel/.test(r[0]) }, spoken(r[0])) : null;
  }).filter(Boolean);
  const usefulSay = /\n(\d+) tasks \(([^)]+)\), one run each per arm, model `([^`]+)`/.exec(data.results_md || "");

  // The time to swap a 2,000-word prompt, in the mode that ships.
  let swapTime = null;
  for (const table of tablesUnder(data.results_md, "Against the PRD targets")) {
    const row = table.find((r) => /^Sealing a 2,000-word prompt/.test(r[0]) && /what ships/.test(r[0]));
    const got = row && /(\d+) ms median of (\d+) runs/.exec(row[2] || "");
    const goal = row && /under (\d+) ms/.exec(row[1] || "");
    if (got && goal) { swapTime = { median: +got[1], runs: +got[2], target: "under " + goal[1] + " ms", limit: +goal[1] }; }
  }

  // The wider field: the comparison matrix in the landscape write-up.
  const matrix = tablesUnder(data.landscape_md, "2. Comparison matrix")[0] || [];
  const col = (title) => (matrix[0] || []).indexOf(title);
  const field = { products: matrix.slice(1), back: col("Real values back"), sums: col("Compute on hidden values"), receipt: col("Signed receipt"),
    asOf: (/As of ([^.]+)\./.exec(data.landscape_md || "") || [])[1] || "" };

  const ran = /Run on (\d+ \w+ \d{4}) on one laptop \(([^)]+)\)/.exec(data.results_md || "");
  return {
    scored, notRun, strict, smart, swapTime, field: scored.filter((t) => !t.variant), landscape: field,
    ranOn: ran ? ran[1] : "", machine: ran ? ran[2] : "",
    useful: { rows: usefulRows, ours: usefulRows.find((r) => /^ExtraTunnel strict/.test(r.source)) || null,
      plain: usefulRows.find((r) => /^Conventional/.test(r.source) && /ExtraTunnel/.test(r.source)) || null,
      tasks: usefulSay ? usefulSay[2] : "", model: usefulSay ? usefulSay[3] : "" }
  };
}

const tagsOf = (t) => t.sampleOnly ? ["sample only"] : [];
const LEGEND = (d, speed) => [swatch("ours", "ExtraTunnel"), swatch("other", "Other tools"),
  !speed && d.notRun.length ? swatch("none", "Not run, so no score") : null,
  d.field.some((t) => t.sampleOnly) ? h("span.bn-key", h("span.bc-tag", "sample only"), "Scored on these documents, not on the full test sets") : null];
const missing = (d) => d.notRun.map((t) => ({ name: t.name, kind: t.kind, none: true, why: t.why }));
/** One line under a chart for the tools that have no bar in it. */
const absent = (d, why) => d.notRun.length ? h("p.bc-absent", h("span.bc-tag", "Not run"), " " + listOf(d.notRun.map((t) => t.name)) + ". " + why) : null;

function leakChart(d) {
  const sample = d.strict.sample;
  const body = h("div"), cap = h("span");
  const draw = (key) => {
    const strictCount = key === "leak_rate_pct";
    const rows = d.field.map((t) => {
      const m = t.sample.direct_identifiers;
      return { name: t.name, kind: t.kind, value: m[key], text: pct(m[key]), ours: t.ours, lead: t.id === d.strict.id, tags: tagsOf(t),
        detail: strictCount ? m.leaked.toLocaleString() + " of " + m.spans.toLocaleString() : "" };
    }).sort((a, b) => a.value - b.value);
    clear(body, bars(rows.concat(missing(d)), 100, ["0%", "50%", "100%"], "Share of private details each tool let through, lowest first"));
    const mine = rows.find((r) => r.lead), others = rows.filter((r) => !r.ours);
    const lower = others.filter((r) => r.value < mine.value), next = others[0];
    clear(cap, mine.name + " let " + mine.text + " through" + (mine.detail ? " (" + mine.detail + ")" : "") + ". ",
      lower.length ? listOf(lower.map((r) => r.name)) + " let less through."
        : next ? "No other tool that was run let less through. The closest was " + next.name + " at " + next.text + "." : "",
      strictCount ? "" : " This count sets aside details where only a company-form word (Inc, Ltd), a title (Mr, Dr) or a single letter stayed readable. ExtraTunnel leaves those on purpose.");
  };
  draw("leak_rate_pct");
  const all = d.scored.slice().sort((a, b) => a.sample.direct_identifiers.leak_rate_pct - b.sample.direct_identifiers.leak_rate_pct);
  return figure({
    id: "bn-leak", kicker: "Privacy", title: "Private details that got through", tag: "Lower is better",
    controls: seg([["leak_rate_pct", "Strict count"], ["leak_rate_excl_form_words_pct", "Setting aside Inc, Ltd, Mr"]], "leak_rate_pct", draw, "How a leak is counted"),
    legend: LEGEND(d), visual: body, caption: cap,
    note: "Names, companies, places, addresses, emails, phone numbers, ID and account numbers, passwords and keys. A detail counts as let through unless every letter and digit of it was hidden.",
    table: dataTable(["Tool", "Kind of tool", "Let through", "Of", "Rate", "Rate, setting aside Inc, Ltd, Mr", "Run on"],
      all.map((t) => { const m = t.sample.direct_identifiers; return [t.name, t.kind, m.leaked.toLocaleString(), m.spans.toLocaleString(), pct(m.leak_rate_pct),
        pct(m.leak_rate_excl_form_words_pct), t.sampleOnly ? "This sample only" : "This sample and the full sets"]; })
        .concat(d.notRun.map((t) => [t.name, t.kind, "Not run", "", "", "", "Not run"])),
      "Private details let through, every tool and variant, on the held-out sample")
  });
}

function overChart(d) {
  const rows = d.field.map((t) => ({ name: t.name, kind: t.kind, value: t.sample.over_masking_pct, text: pct(t.sample.over_masking_pct),
    ours: t.ours, lead: t.id === d.strict.id, tags: tagsOf(t) })).sort((a, b) => a.value - b.value);
  const top = Math.max(...rows.map((r) => r.value));
  const max = top <= 20 ? 20 : top <= 50 ? 50 : 100;
  const mine = rows.find((r) => r.lead), others = rows.filter((r) => !r.ours);
  const fewer = others.filter((r) => r.value < mine.value).length;
  const smart = d.smart ? rows.find((r) => r.name === d.smart.name) : null;
  const all = d.scored.slice().sort((a, b) => a.sample.over_masking_pct - b.sample.over_masking_pct);
  return figure({
    id: "bn-over", kicker: "The price", title: "Harmless words hidden by mistake", tag: "Lower is better",
    legend: LEGEND(d, true), visual: h("div", bars(rows, max, ["0%", whole(max / 2), whole(max)], "Share of harmless words each tool hid, lowest first"),
      absent(d, "No score, so no bar.")),
    caption: [mine.name + " hid " + mine.text + " of the harmless words, ",
      fewer === others.length ? "more than any other tool here. That is what letting less through costs: the AI has less to read."
        : "more than " + fewer + " of the " + others.length + " other tools. Hiding more leaves the AI less to read.",
      smart ? " " + smart.name + " hid " + smart.text + "." : ""],
    note: "The share of words outside every marked private detail that the tool hid anyway. The test sets do not mark everything that is private, so this is a little high for every tool.",
    table: dataTable(["Tool", "Kind of tool", "Harmless words hidden", "Words checked"],
      all.map((t) => [t.name, t.kind, pct(t.sample.over_masking_pct), (t.sample.non_private_tokens || 0).toLocaleString()])
        .concat(d.notRun.map((t) => [t.name, t.kind, "Not run", ""])),
      "Harmless words hidden, every tool and variant, on the held-out sample")
  });
}

function usefulChart(d) {
  const u = d.useful;
  if (!u.rows.length) { return null; }
  const rows = h("ul.bu", u.rows.map((r) => h("li.bu-row" + (r.ours ? ".ours" : ""),
    h("div.bu-name", h("b", r.name), r.kind ? h("span.bc-kind", r.kind) : null),
    h("div.bu-dots", { role: "img", "aria-label": r.right + " of " + r.of + " tasks right" },
      Array.from({ length: r.of }, (_, i) => h("i" + (i < r.right ? ".on" : "")))),
    h("div.bu-val", h("b.num", r.right + " / " + r.of),
      h("span" + (r.left ? ".warn" : ""), r.left === null ? "Everything leaves the device" : r.left ? "Private text left in " + r.left + " of " + r.of + " runs" : "No private text left the device")))));
  const gap = u.ours && u.plain;
  return figure({
    id: "bn-useful", kicker: "Usefulness", title: "Does the AI still get the work done?", tag: "Higher is better",
    legend: [h("span.bn-key", h("i.bn-dot.on"), "Task done right"), h("span.bn-key", h("i.bn-dot"), "Task got wrong")],
    visual: rows,
    caption: gap ? "Ordinary masking hides the numbers, so the AI cannot add them up: " + u.plain.right + " of " + u.plain.of +
      " right. ExtraTunnel lets the AI hand the sum to your device, which works it out on the real values: " + u.ours.right + " of " + u.ours.of + "."
      : "Each dot is one task, run once.",
    note: (u.tasks ? u.rows[0].of + " tasks we wrote ourselves: " + u.tasks + ". " : "") + "One run each" + (u.model ? ", with the model " + u.model : "") +
      ". A task counts as right only when every automatic check on the final answer passes.",
    table: dataTable(["Way of working", "Tasks right", "Out of", "Runs where private text left"],
      u.rows.map((r) => [r.source, String(r.right), String(r.of), r.left === null ? "All of it leaves" : String(r.left)]), "Tasks done right, by way of working, named as in the results write-up")
  });
}

const SPEED_SETS = [["gretel_finance", "Long documents"], ["nemotron_pii", "Mid-length"], ["adversarial", "Short documents"]];
function speedChart(d) {
  const timed = (set) => d.field.filter((t) => t.metrics[set] && typeof t.metrics[set].ms_per_1k_chars === "number");
  const sets = SPEED_SETS.filter(([set]) => d.strict.metrics[set] && timed(set).length > 1);
  if (!sets.length) { return null; }
  const body = h("div"), cap = h("span");
  const draw = (set) => {
    const rows = timed(set).map((t) => { const v = t.metrics[set].ms_per_1k_chars; return { name: t.name, kind: t.kind, value: v,
      text: (v < 10 ? v.toFixed(1) : Math.round(v)) + " ms", ours: t.ours, lead: t.id === d.strict.id, tags: tagsOf(t) }; }).sort((a, b) => a.value - b.value);
    const top = Math.max(...rows.map((r) => r.value));
    const max = [50, 100, 200, 400, 800, 1600].find((m) => top <= m) || top;
    clear(body, bars(rows, max, ["0", max / 2 + " ms", max + " ms"], "Milliseconds to read 1,000 characters, fastest first"));
    const mine = rows.find((r) => r.lead), others = rows.filter((r) => !r.ours);
    const faster = others.filter((r) => r.value < mine.value).length;
    const m = d.strict.metrics[set];
    clear(cap, mine.name + " took " + mine.text + " for every 1,000 characters. ",
      faster ? faster + " of the " + others.length + " other tools were faster." : "No other tool that was run was faster.",
      m.docs && m.chars ? " These documents average " + Math.round(m.chars / m.docs).toLocaleString() + " characters." : "");
  };
  draw(sets[0][0]);
  const meter = d.swapTime ? h("div.bs-stat",
    h("div.bs-big", h("b", d.swapTime.median + " ms"), h("span", "to swap a 2,000-word prompt on this laptop, in the mode that ships")),
    h("div.bs-meter", { role: "img", "aria-label": d.swapTime.median + " milliseconds, against a target of " + d.swapTime.target },
      h("div.bs-track", h("span.bs-fill", { style: "width:" + Math.min(100, 100 * d.swapTime.median / d.swapTime.limit).toFixed(1) + "%" })),
      h("div.bs-ends", h("span", "0"), h("span", "Target: " + d.swapTime.target)))) : null;
  return figure({
    id: "bn-speed", kicker: "Speed", title: "Time to read 1,000 characters", tag: "Lower is better",
    controls: sets.length > 1 ? seg(sets, sets[0][0], draw, "Which documents") : null,
    legend: LEGEND(d, true),
    visual: h("div.bs", meter, h("div", body, absent(d, "Not timed."))), caption: cap,
    note: "One process per tool, documents read one at a time, after a warm-up. The laptop" + (d.machine ? " (" + d.machine + ")" : "") +
      " was busy with other jobs all day, so compare the tools with each other and treat the times as upper bounds." +
      (d.swapTime ? " The 2,000-word time is the median of " + d.swapTime.runs + " runs." : ""),
    table: dataTable(["Tool", "Kind of tool"].concat(sets.map(([, label]) => label + ", ms per 1,000 characters")),
      d.scored.filter((t) => sets.some(([set]) => t.metrics[set] && typeof t.metrics[set].ms_per_1k_chars === "number"))
        .map((t) => [t.name, t.kind].concat(sets.map(([set]) => t.metrics[set] && typeof t.metrics[set].ms_per_1k_chars === "number" ? String(t.metrics[set].ms_per_1k_chars) : "Not timed"))),
      "Milliseconds to read 1,000 characters, every tool and variant")
  });
}

function fieldChart(d) {
  const f = d.landscape;
  if (f.products.length < 2 || f.back < 0 || f.sums < 0 || f.receipt < 0) { return null; }
  const asked = [[f.back, "Puts the real values back in the answer"], [f.sums, "Lets the AI do sums on values it cannot see"], [f.receipt, "Gives a signed receipt for each request"]];
  const state = (cell) => cell === "yes" ? "yes" : cell === "partial" ? "part" : "none";
  const said = { yes: "described", part: "partly described", none: "not found" };
  const rows = asked.map(([col, label]) => {
    const yes = f.products.filter((p) => p[col] === "yes").length, part = f.products.filter((p) => p[col] === "partial").length;
    return h("li.bf-row",
      h("div.bf-name", h("b", label), h("span.chip.is-ok", icon("check"), "ExtraTunnel does this")),
      h("div.bf-dots", { role: "img", "aria-label": yes + " of " + f.products.length + " describe it" + (part ? ", " + part + " partly" : "") },
        f.products.slice().sort((a, b) => ["yes", "part", "none"].indexOf(state(a[col])) - ["yes", "part", "none"].indexOf(state(b[col])))
          .map((p) => h("i." + state(p[col]), { title: p[0] + ": " + said[state(p[col])] }))),
      h("div.bf-val", h("b.num", yes + " of " + f.products.length), part ? h("span", "and " + part + " partly") : h("span", yes ? "describe it" : "none found")));
  });
  return figure({
    id: "bn-field", kicker: "The wider field", title: "What " + f.products.length + " other products and projects say they do", tag: "From their own pages",
    legend: [h("span.bn-key", h("i.bn-dot.on.ink"), "Described"), h("span.bn-key", h("i.bn-dot.half"), "Partly"), h("span.bn-key", h("i.bn-dot"), "No source found")],
    visual: h("ul.bf", rows),
    caption: "Each dot is one product. Putting real values back is common. Sums on hidden values and signed receipts are rare.",
    note: "Read from each product's own documentation and press" + (f.asOf ? ", as of " + f.asOf : "") + ". None of these products was installed or run. " +
      "An empty dot means no source describing it was found. It does not mean the product cannot do it.",
    table: dataTable(["Product"].concat(asked.map((a) => a[1])), f.products.map((p) => [p[0]].concat(asked.map(([col]) => p[col] === "?" ? "No source found" : p[col]))),
      "What each product is described as doing"),
    tableLabel: "See every product as a table"
  });
}

function compare(d) {
  if (!d.strict) { return null; }
  const s = d.strict.sample;
  return h("section.bn-sec", { "aria-labelledby": "bn-compare" },
    h("div.bn-sec-head", h("p.bn-kicker", "How it compares"), h("h2", { id: "bn-compare" }, "Every tool read the same " + s.docs.toLocaleString() +
      " documents, with " + s.direct_identifiers.spans.toLocaleString() + " private details marked in them")),
    h("p.bn-ground", h("span", icon("info"), "Made-up documents, never real customer text"), h("span", icon("info"), "Set aside, not used to build the engine"),
      h("span", icon("info"), "ExtraTunnel scored with every kind of detail protected")),
    h("div.bn-figs", leakChart(d), overChart(d), usefulChart(d), speedChart(d), fieldChart(d)));
}

/* =====================================================================
   5. What we do not claim
   ===================================================================== */
function limits(d) {
  const cards = [];
  const s = d.strict;
  cards.push(["shield", "No outside audit", "Our own tests, on made-up documents, on one laptop" + (d.ranOn ? ", " + d.ranOn : "") + ". Nobody independent has checked them."]);
  if (s) {
    cards.push(["settings", "Not the default level", "The scores are for every kind of detail protected. At the Essentials level, names, dates and amounts are sent as written, by choice."]);
    const gretel = s.metrics.gretel_finance;
    const beat = d.field.filter((t) => !t.ours && t.metrics.gretel_finance && gretel &&
      t.metrics.gretel_finance.direct_identifiers.leak_rate_pct < gretel.direct_identifiers.leak_rate_pct);
    if (beat.length) {
      cards.push([whole(gretel.direct_identifiers.leak_rate_pct), "let through on financial documents",
        "We lose here. " + listOf(beat.map((t) => t.name + " " + whole(t.metrics.gretel_finance.direct_identifiers.leak_rate_pct))) +
        " let less through" + (beat.every((t) => t.sampleOnly) ? ", on the sample" : "") + ". Mostly company names: we leave words such as Inc. readable."]);
    }
    const other = ["gretel_finance_multilingual", "ai4privacy_500k_multilingual"].map((k) => s.metrics[k] && s.metrics[k].over_masking_pct).filter((v) => typeof v === "number");
    if (other.length) {
      const lo = Math.min(...other), hi = Math.max(...other);
      cards.push([(lo === hi ? whole(lo) : Math.round(lo) + "–" + whole(hi)), "of harmless words hidden outside English",
        "The word list is English only. Other languages stay private, but the AI is left with little to read."]);
    }
    const lowerCo = (s.metrics.adversarial && s.metrics.adversarial.by_adversarial_group || {})["names/org_ordinary|lower"];
    if (lowerCo && lowerCo.spans) {
      cards.push([whole(lowerCo.leak_rate_pct), "of plain-word company names got through",
        lowerCo.leaked + " of " + lowerCo.spans + ", when typed without capitals. A company called “first choice” or “summit” looks like ordinary words."]);
    }
    const cat = s.sample.by_category || {};
    if (cat.ATTRIBUTE && cat.TIME) {
      cards.push([whole(cat.ATTRIBUTE.leak_rate_pct), "of descriptions are left readable",
        "Job, gender, religion and age are ordinary words, so they pass. Times of day pass too (" + whole(cat.TIME.leak_rate_pct) + "). A person can sometimes be picked out from them."]);
    }
  }
  if (d.notRun.length) {
    cards.push([String(d.notRun.length), d.notRun.length === 1 ? "tool we could not run" : "tools we could not run",
      listOf(d.notRun.map((t) => t.name.replace(/\s*\(.*$/, ""))) + ". They have no score here, and none is implied."]);
  }
  return h("section.bn-sec.bn-limits", { "aria-labelledby": "bn-limits" },
    h("div.bn-sec-head", h("p.bn-kicker", "What we do not claim"), h("h2", { id: "bn-limits" }, "Where it falls short, in plain numbers")),
    h("ul.bx", cards.map(([big, title, text]) => h("li.bx-card",
      /^\d/.test(big) ? h("b.bx-big", big) : h("span.bx-ico", icon(big)),
      h("div", h("h3", title), h("p", text))))));
}

/* ---------- the full write-ups, for anyone who wants the tables ---------- */
function reports(data) {
  const docs = [["The full results, with every table", data.results_md], ["The landscape write-up, with its sources", data.landscape_md]].filter((doc) => doc[1]);
  if (!docs.length) { return null; }
  return h("section.bn-sec.bn-reports", { "aria-labelledby": "bn-reports" },
    h("div.bn-sec-head", h("p.bn-kicker", "The source"), h("h2", { id: "bn-reports" }, "Every chart above is drawn from these two documents")),
    docs.map(([label, md]) => {
      const body = h("div.card.doc");
      const fold = h("details.more.bn-doc", h("summary", label), body);
      fold.addEventListener("toggle", () => { if (fold.open && !body.firstChild) { body.append(renderMarkdown(md)); } });
      return fold;
    }));
}

export async function mount(root) {
  let data = null, failed = null;
  const [bench, settings, preview] = await Promise.allSettled([
    get("/api/bench"), get("/api/settings"), post("/api/preview", { text: SAMPLE, mode: "strict", level: "everything" })]);   // the picture shows every kind swapped, whatever this device's own level is
  if (bench.status === "fulfilled") { data = bench.value; } else if (bench.reason && bench.reason.status !== 404) { failed = bench.reason.message; }
  const live = preview.status === "fulfilled" && preview.value && (preview.value.items || []).length && preview.value.outbound;
  const swap = live ? { outbound: preview.value.outbound, items: preview.value.items, live: true } : SAMPLE_SWAPPED;
  const protection = settings.status === "fulfilled" ? settings.value.protection : null;
  const have = !!(data && data.available);
  const d = shape(have ? data : {});

  const page = h("article.page.bn",
    opener(swap, { ranOn: d.ranOn, hasLevels: !!(protection && (protection.levels || []).length) }),
    have ? headlines(d) : null,
    howItWorks(),
    levels(protection, swap),
    have ? compare(d) : null,
    have && d.strict ? limits(d) : null,
    have ? reports(data) : null,
    have && d.strict ? null : h("section.bn-sec", empty("chart", failed ? "The benchmark results could not be loaded" : "No benchmark results on this device yet",
      failed || "When a benchmark run has been saved on this device, the comparison charts appear here.")));
  root.append(page);

  // The headline numbers jump to their chart. The page scrolls inside <main>, so do it by hand.
  page.addEventListener("click", (e) => {
    const link = e.target.closest ? e.target.closest("a[data-jump]") : null;
    const target = link && page.querySelector("#" + link.dataset.jump);
    if (!target) { return; }
    e.preventDefault();
    const fig = target.closest("figure") || target;
    fig.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    fig.setAttribute("tabindex", "-1");
    fig.focus({ preventScroll: true });
  });

  // Bars and dots draw themselves in the first time a chart scrolls into view.
  if (!("IntersectionObserver" in window)) { return undefined; }
  const seen = new IntersectionObserver((entries) => {
    entries.forEach((entry) => { if (entry.isIntersecting) { entry.target.classList.add("in"); seen.unobserve(entry.target); } });
  }, { threshold: 0.15 });
  page.querySelectorAll(".bn-fig, .bw, .bl").forEach((el) => seen.observe(el));
  return () => seen.disconnect();
}
