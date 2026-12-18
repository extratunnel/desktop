// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Policies: the rules for each group (or the Company default), with the Rules lab to try a sentence against them.
   One draft at a time. Changes stay local until Save in the bar at the bottom; leaving with unsaved changes asks first. */
import { get, post, put } from "../api.js";
import { h, clear, banner, toggle, seg, toast, icon, debounce, openDialog, confirmDialog, plural, fmtTime, fmtFull, formMessage } from "../ui.js";
import { productMark } from "../brand.js";

const OPEN = "⟦", CLOSE = "⟧";
const HANDLE = /⟦[A-Z]+(?:_[A-Z]+)*_\d+⟧/g;

const MODES = [
  ["observe", "Observe", "eye", "Watch only. Nothing changes.",
    "The request goes exactly as written. We note what would have been swapped, so you can review it on Activity."],
  ["protect", "Protect", "shield", "Swap private details for stand-ins.",
    "Private details are swapped for stand-ins like ⟦EMAIL_1⟧ before the request leaves, then put back in the answer. Nothing is stopped."],
  ["enforce", "Enforce", "block", "Swap, and stop what breaks a rule.",
    "Everything Protect does. A request that hits a Block rule or a blocked AI tool is stopped before it leaves the computer."]
];
const MODE_NAME = Object.fromEntries(MODES.map(([id, name]) => [id, name]));

/* icon, a tiny example, the stand-in it becomes */
const CAT_META = {
  secrets: ["key", "sk-live-9fK2…", "SECRET"], cards: ["card", "4111 1111 1111 1111", "CARD"], ids: ["id", "Passport X4471920", "ID"],
  contact: ["mail", "priya@northwind.example", "EMAIL"], names: ["user", "Priya Raman", "NAME"], places: ["pin", "10.4.0.17", "IP"],
  money: ["cash", "$18,250.75", "AMT"], dates: ["calendar", "14 March 2026", "DATE"], links: ["link", "intranet.northwind.com/q3", "URL"],
  terms: ["tag", "Project Kestrel", "TERM"], code: ["code", "INV-20418", "CODE"]
};
const PRESETS = [
  ["essentials", "Essentials", "Keys, cards and IDs", ["secrets", "cards", "ids"]],
  ["personal", "Personal", "+ people and contact", ["secrets", "cards", "ids", "contact", "names", "places"]],
  ["business", "Business", "+ money, dates, names", ["secrets", "cards", "ids", "contact", "names", "places", "money", "dates", "links", "terms"]],
  ["everything", "Everything", "All of it", null]
];
const ACTIONS = [["swap", "Swap"], ["block", "Block"], ["allow", "Allow"]];
const RULE_TYPES = [["word", "Word"], ["phrase", "Phrase"], ["regex", "Pattern"]];
const CLASSES = [["class:web", "All chat websites"], ["class:api", "All AI APIs"], ["class:block", "Tools on the block list"]];
const CLASS_LABEL = { web: "Chat website", api: "AI API", block: "On the block list" };
const EXAMPLE = "Email dana.whitlock@northwind.example the Project Kestrel numbers: card 4111 1111 1111 1111 was charged $18,250.75, key sk-live-4eC39HqLyjWDarjtT1zdp7dc.";

let lastGroup = null;                     // the group last open on this screen, kept while the app is open
const clone = (x) => JSON.parse(JSON.stringify(x));
const norm = (p) => JSON.stringify({
  stance: p.stance, images: p.images, kinds: [...(p.kinds || [])].sort(),
  rules: (p.rules || []).filter((r) => r.match.trim()).map((r) => [r.match.trim(), r.type, r.action]),
  tools: Object.entries(p.tools || {}).sort()
});

function ago(ts) {
  const s = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (s < 60) { return "just now"; }
  if (s < 3600) { return Math.floor(s / 60) + " min ago"; }
  if (s < 86400) { return Math.floor(s / 3600) + " h ago"; }
  return fmtTime(ts);
}

function modePill(stance, cls) {
  return h("span.pol-pill." + (stance || "protect") + (cls ? "." + cls : ""), MODE_NAME[stance] || "Protect");
}

/* A seg() whose buttons carry their value, so each choice can have its own colour; disabled when read-only. */
function pills(options, current, onPick, label, cls, disabled) {
  const el = seg(options, current, onPick, label, cls);
  el.querySelectorAll("button").forEach((b, i) => { b.dataset.v = options[i][0]; b.disabled = !!disabled; });
  return el;
}

/* Allow / Block, where pressing the chosen one again goes back to the default. */
function allowBlock(value, label, onPick, disabled) {
  const el = h("div.seg.ab", { role: "group", "aria-label": label });
  const set = (v) => el.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.v === v)));
  [["allow", "Allow"], ["block", "Block"]].forEach(([v, t]) => el.append(h("button", { type: "button", "aria-pressed": String(value === v), disabled, dataset: { v },
    title: "Press again to go back to the default", onclick: () => { value = value === v ? "" : v; set(value); onPick(value); } }, t)));
  return el;
}

/* ---------- The Rules lab ---------- */
function lab(getGroup, getDraft) {
  const input = h("textarea", { rows: 4, spellcheck: "false", "aria-label": "Try a sentence", dataset: { focusTarget: "" },
    placeholder: "Type or paste a sentence. For example: Email priya@northwind.example about Project Kestrel" });
  input.value = EXAMPLE;
  const hl = h("div.lab-hl", { "aria-hidden": "true" });
  const sees = h("div.lab-ai", { "aria-live": "polite" });
  const counts = h("div.chips.lab-counts");
  const status = h("span.small.muted.lab-status");
  let spans = [], last = input.value, seq = 0;

  function paint() {
    const text = input.value, out = [];
    let at = 0;
    for (const s of spans) {
      if (s.start < at || s.end > text.length) { continue; }
      out.push(text.slice(at, s.start), h("mark." + s.cls, text.slice(s.start, s.end)));
      at = s.end;
    }
    out.push(text.slice(at) + "\n");
    clear(hl, ...out);
  }
  function grow() { input.style.height = "auto"; input.style.height = input.scrollHeight + 2 + "px"; }
  /* keep marks in place while the server catches up: shift those after the edit, drop those inside it */
  function shift() {
    const text = input.value;
    let p = 0;
    while (p < last.length && p < text.length && last[p] === text[p]) { p++; }
    let s = 0;
    while (s < last.length - p && s < text.length - p && last[last.length - 1 - s] === text[text.length - 1 - s]) { s++; }
    const d = text.length - last.length, tail = last.length - s;
    spans = spans.filter((m) => m.end <= p || m.start >= tail).map((m) => (m.start >= tail ? { ...m, start: m.start + d, end: m.end + d } : m));
    last = text;
  }
  function aiText(text) {
    const out = [];
    let at = 0;
    for (const m of text.matchAll(HANDLE)) { out.push(text.slice(at, m.index), h("span.h", m[0])); at = m.index + m[0].length; }
    out.push(text.slice(at));
    return out;
  }
  const run = debounce(async () => {
    const text = input.value, mine = ++seq;
    if (!text.trim()) { spans = []; paint(); clear(sees, h("span.muted", "Type a sentence above.")); clear(counts); return; }
    status.textContent = "Checking…";
    try {
      const res = await post("/api/policy/test", { text, group: getGroup(), policy: getDraft() });
      if (mine !== seq) { return; }
      const joined = res.pieces.map((p) => p.text).join("");
      const tally = { swap: 0, block: 0, allow: 0, record: 0 };
      spans = [];
      let at = 0;
      for (const p of res.pieces) {
        if (p.action) {
          tally[p.action] = (tally[p.action] || 0) + 1;
          spans.push({ start: at, end: at + p.text.length, cls: p.action === "block" ? "stop" : p.action === "allow" ? "ok" : p.action === "record" ? "raw.dashed" : "raw" });
        }
        at += p.text.length;
      }
      if (joined !== text) { spans = []; }
      last = text;
      paint();
      clear(counts,
        tally.swap ? h("span.chip.is-raw", plural(tally.swap, "detail") + " swapped") : null,
        tally.record ? h("span.chip.is-raw", plural(tally.record, "detail") + " noted, not swapped") : null,
        tally.block ? h("span.chip.is-stop", plural(tally.block, "block rule hit", "block rule hits")) : null,
        tally.allow ? h("span.chip.is-ok", plural(tally.allow, "allowed word", "allowed words")) : null,
        !(tally.swap || tally.record || tally.block || tally.allow) ? h("span.chip", "Nothing private found") : null);
      if (res.stopped) {
        clear(sees, h("div.lab-stopped", icon("block"), h("div", h("b", "Stopped. Nothing would be sent."), h("span", "A Block rule matched, and this group enforces."))));
      } else {
        clear(sees, ...aiText(res.ai_sees || ""));
      }
      status.textContent = res.stance === "observe" ? "Observe: sent as written" : "";
    } catch (e) {
      if (mine !== seq) { return; }
      status.textContent = "";
      clear(sees, h("span.lab-err", e.message));
    }
  }, 220);
  input.addEventListener("input", () => { shift(); paint(); grow(); run(); });
  const reset = h("button.link-btn.small", { type: "button", onclick: () => { input.value = EXAMPLE; shift(); paint(); grow(); run(); input.focus(); } }, "Use the example");
  const dot = (cls, text) => h("span.lab-key", h("i." + cls), text);
  const el = h("aside.card.pol-lab", { id: "lab", "aria-labelledby": "lab-title" },
    h("div.row.between", h("div.row", icon("flask"), h("h3", { id: "lab-title" }, "Rules lab")), status),
    h("p.small.muted", "Try a sentence against this draft, before you save. Nothing here is stored or sent."),
    h("div.lab-box", hl, input),
    h("div.lab-legend", dot("raw", "Real value"), dot("seal", "Stand-in"), dot("stop", "Blocked"), dot("ok", "Allowed")),
    counts,
    h("div.lab-label", icon("send"), "What the AI sees"), sees,
    h("div.row.between", h("span.small.muted", "Stand-ins are put back in the answer."), reset));
  requestAnimationFrame(grow);
  paint();
  return { el, run, grow };
}

/* ---------- The screen ---------- */
export async function mount(root, ctx) {
  let data = await get("/api/policies");
  const asked = ctx.query.get("group") || lastGroup;
  /* the group lives in memory, not the address, so the sidebar's "Rules lab" link (/policies#lab) stays on this screen */
  if (location.search) { history.replaceState(null, "", "/policies" + location.hash); }
  let current = data.policies.find((p) => p.id === asked) || data.policies.find((p) => p.editable) || data.policies[0];
  let saved = null, draft = null, off = false;
  const bad = new WeakMap();                      // rule -> why the server refused it

  const usable = () => ({ ...draft, rules: draft.rules.filter((r) => r.match.trim() && !bad.get(r)) });
  const tester = lab(() => current.id, usable);
  const nav = h("nav.pol-nav", { "aria-label": "Groups" });
  const head = h("div.pol-head");
  const main = h("div.pol-main.stack");
  const barMsg = h("p.form-msg", { hidden: true });
  const saveBtn = h("button.btn.sm.accent", { type: "button", onclick: () => save() }, icon("check"), "Save changes");
  const discardBtn = h("button.btn.sm.quiet", { type: "button", onclick: () => discard() }, "Discard");
  const barText = h("span");
  const bar = h("div.pol-bar", { hidden: true, role: "region", "aria-label": "Unsaved changes" },
    h("div.pol-bar-in", h("span.pol-bar-dot"), h("div.pol-bar-text", barText, barMsg), discardBtn, saveBtn));

  const dirty = () => !!draft && norm(draft) !== norm(saved);
  const kindsOn = (pol) => data.categories.filter((c) => c.types.every((t) => (pol.kinds || []).includes(t))).length;

  function drawNav() {
    const item = (p) => {
      const on = p === current;
      return h("button.pol-g" + (on ? ".on" : ""), { type: "button", "aria-current": on ? "true" : null, onclick: () => pick(p) },
        h("span.pol-g-ico", icon(p.id === "company" ? "shield" : "users")),
        h("span.pol-g-txt", h("b", p.name), h("span", plural(p.people || 0, "person", "people") + (on && dirty() ? " · unsaved" : ""))),
        modePill((on ? draft || p.policy : p.policy).stance, "sm"));
    };
    clear(nav, h("div.pol-nav-label", "Groups"), h("div.pol-nav-list", ...data.policies.map(item),
      data.can_add_group ? h("button.pol-g.add", { type: "button", onclick: newGroup }, h("span.pol-g-ico", icon("plus")), h("span.pol-g-txt", h("b", "New group"))) : null));
  }

  function drawHead() {
    const n = kindsOn(draft), ch = current.changed;
    clear(head,
      h("div.pol-head-main",
        h("div.pol-head-title", h("h2", current.name), modePill(draft.stance)),
        h("div.pol-head-meta",
          h("span", icon("users"), current.id === "company" ? plural(current.people || 0, "person", "people") + " not in a group" : plural(current.people || 0, "person", "people")),
          h("span", icon("lock"), n + " of " + data.categories.length + " kinds protected"),
          h("span", icon("pen"), ch ? h("span", { title: fmtFull(ch.ts) }, "Changed " + (ch.by ? "by " + ch.by + " " : "") + ago(ch.ts)) : "Not changed yet"))),
      off ? banner("info", "info", "Read only", "Only the owner can change the Company default. You can still try sentences in the Rules lab.") : null);
  }

  function changed() {
    const d = dirty();
    bar.hidden = !d || off;
    barText.textContent = "Unsaved changes to " + current.name;
    saveBtn.disabled = draft.rules.some((r) => bad.get(r));
    if (!d) { formMessage(barMsg, ""); } else if (saveBtn.disabled) { formMessage(barMsg, "Fix the rule marked in red to save."); }
    else if (barMsg.textContent === "Fix the rule marked in red to save.") { formMessage(barMsg, ""); }
    drawHead(); drawNav();
    tester.run();
  }

  /* Mode */
  function modeSection() {
    const hint = h("div.pol-hint");
    const showHint = () => {
      const m = MODES.find((x) => x[0] === draft.stance) || MODES[1];
      clear(hint, icon("info"), h("div", h("b", "What happens to a request"), h("span", m[4])));
    };
    const name = "mode-" + current.id;
    const cards = h("div.pol-modes", { role: "radiogroup", "aria-label": "Mode" }, MODES.map(([id, title, ico, line]) => {
      const input = h("input.vh", { type: "radio", name, value: id, checked: draft.stance === id, disabled: off });
      input.addEventListener("change", () => { draft.stance = id; showHint(); changed(); });
      return h("label.pol-mode." + id, input, h("span.pol-mode-ico", icon(ico)), h("b", title), h("span", line));
    }));
    showHint();
    return h("section.card.stack", { "aria-labelledby": "s-mode" }, h("div", h("h2", { id: "s-mode" }, "Mode"), h("p.muted.small", "How firm to be with every request from this group.")), cards, hint);
  }

  /* What to protect */
  function kindsSection() {
    const rail = h("div.pol-presets", { role: "group", "aria-label": "Quick presets" });
    const grid = h("div.pol-cats");
    const all = data.categories.map((c) => c.id);
    const onIds = () => data.categories.filter((c) => c.types.every((t) => draft.kinds.includes(t))).map((c) => c.id);
    function setCats(ids) {
      const set = new Set(draft.kinds);
      data.categories.forEach((c) => c.types.forEach((t) => (ids.includes(c.id) ? set.add(t) : set.delete(t))));
      draft.kinds = [...set];
    }
    function drawRail() {
      const now = onIds().sort().join();
      const at = PRESETS.findIndex(([, , , ids]) => (ids || all).slice().sort().join() === now);
      clear(rail, ...PRESETS.map(([id, name, sub, ids], i) => h("button.pol-preset" + (i <= at ? ".fill" : ""), {
        type: "button", "aria-pressed": String(i === at), disabled: off,
        onclick: () => { setCats(ids || all); drawRail(); drawGrid(); changed(); }
      }, h("span.pol-preset-bar"), h("b", name), h("span", sub))),
      h("span.pol-preset-note.small.muted", at < 0 ? "Custom mix" : ""));
    }
    function drawGrid() {
      const on = onIds();
      clear(grid, ...data.categories.map((c) => {
        const [ico, ex, tag] = CAT_META[c.id] || ["lock", "", c.types[0]];
        const isOn = on.includes(c.id);
        const sw = toggle(isOn, c.name, (v) => { setCats(v ? [...onIds(), c.id] : onIds().filter((x) => x !== c.id)); card.classList.toggle("on", v); drawRail(); changed(); }, off);
        const card = h("div.pol-cat" + (isOn ? ".on" : ""), { onclick: (e) => { if (!off && !e.target.closest(".sw")) { sw.click(); } } },
          h("div.pol-cat-top", h("span.pol-cat-ico", icon(ico)), sw),
          h("b", c.name),
          h("span.pol-cat-ex", h("span.r", ex), " → ", h("span.h", OPEN + tag + "_1" + CLOSE)));
        return card;
      }));
    }
    drawRail(); drawGrid();
    return h("section.card.stack", { "aria-labelledby": "s-kinds" },
      h("div", h("h2", { id: "s-kinds" }, "What to protect"), h("p.muted.small", "Pick a preset, then fine-tune. Each kind is swapped for a stand-in before it leaves.")),
      rail, grid);
  }

  /* Custom rules */
  function rulesSection() {
    const list = h("div.pol-rules", { role: "table", "aria-label": "Custom rules" });
    const emptyNote = h("div.pol-empty", icon("pen"), h("span", "No custom rules yet. Add a codename, a customer or a pattern to always swap, block or allow it."));
    async function verify(rule, msg, row) {
      if (rule.type !== "regex" || !rule.match.trim()) { setBad(rule, msg, row, rule.match.length > 200 ? "A rule can be at most 200 characters." : ""); return; }
      try {
        await post("/api/policy/test", { text: "x", group: current.id, policy: { rules: [{ match: rule.match, type: rule.type, action: rule.action }] } });
        setBad(rule, msg, row, "");
      } catch (e) { setBad(rule, msg, row, e.status === 400 ? e.message : ""); }
    }
    function setBad(rule, msg, row, why) {
      if (why) { bad.set(rule, why); } else { bad.delete(rule); }
      msg.textContent = why; msg.hidden = !why; row.classList.toggle("bad", !!why);
      changed();
    }
    function row(rule) {
      const msg = h("p.pol-rule-msg", { hidden: true, role: "alert" });
      const match = h("input", { value: rule.match, placeholder: rule.type === "regex" ? "A pattern, e.g. INV-\\d{5}" : "A word or a phrase", "aria-label": "Match", disabled: off, spellcheck: "false" });
      const el = h("div.pol-rule", { role: "row" });
      const check = debounce(() => verify(rule, msg, el), 350);
      match.addEventListener("input", () => { rule.match = match.value; check(); changed(); });
      const typ = pills(RULE_TYPES, rule.type, (v) => { rule.type = v; match.classList.toggle("mono", v === "regex"); check(); changed(); }, "Kind of match", "kind", off);
      const act = pills(ACTIONS, rule.action, (v) => { rule.action = v; changed(); }, "What to do", "act", off);
      const rm = h("button.icon-btn", { type: "button", "aria-label": "Remove rule", disabled: off, onclick: () => {
        draft.rules = draft.rules.filter((r) => r !== rule); bad.delete(rule); el.remove(); emptyNote.hidden = draft.rules.length > 0; changed();
      } }, icon("trash"));
      match.classList.toggle("mono", rule.type === "regex");
      el.append(h("div.pol-rule-m", { role: "cell" }, match, msg), h("div", { role: "cell" }, typ), h("div", { role: "cell" }, act), h("div", { role: "cell" }, rm));
      if (rule.type === "regex") { check(); }
      return el;
    }
    const headRow = h("div.pol-rule.th", { role: "row" }, ...["Match", "Kind", "Action", ""].map((t) => h("div", { role: "columnheader" }, t)));
    list.append(headRow, ...draft.rules.map(row));
    emptyNote.hidden = draft.rules.length > 0;
    const add = h("button.btn.sm.quiet", { type: "button", disabled: off, onclick: () => {
      const r = { match: "", type: "word", action: "swap" };
      draft.rules.push(r); const el = row(r); list.append(el); emptyNote.hidden = true; el.querySelector("input").focus();
    } }, icon("plus"), "Add rule");
    return h("section.card.stack", { "aria-labelledby": "s-rules" },
      h("div.row.between", h("div", h("h2", { id: "s-rules" }, "Custom rules"),
        h("p.muted.small", "Swap: treat it as private. Block: swap it and raise an alert; under Enforce the request stops. Allow: always leave it alone.")), add),
      list, emptyNote);
  }

  /* AI tools allowed */
  function toolsSection() {
    const search = h("input", { type: "search", placeholder: "Find an AI tool", "aria-label": "Find an AI tool" });
    const grid = h("div.pol-tools");
    const classes = h("div.pol-classes");
    const tally = h("span.small.muted");
    const more = h("button.link-btn.small", { type: "button" });
    let showAll = false;
    const allBlocked = () => CLASSES.every(([k]) => draft.tools[k] === "block");
    const unlisted = toggle(allBlocked(), "Block every tool not allowed here", (v) => {
      CLASSES.forEach(([k]) => { if (v) { draft.tools[k] = "block"; } else { delete draft.tools[k]; } });
      drawClasses(); drawTools(); changed();
    }, off);
    const setTool = (key, v) => { if (v) { draft.tools[key] = v; } else { delete draft.tools[key]; } };
    function drawClasses() {
      unlisted.setAttribute("aria-pressed", String(allBlocked()));
      clear(classes, ...CLASSES.map(([k, t]) => h("div.pol-class", h("span", t),
        allowBlock(draft.tools[k] || "", t, (v) => { setTool(k, v); unlisted.setAttribute("aria-pressed", String(allBlocked())); drawTools(); changed(); }, off))));
    }
    function stateOf(t) {
      const own = draft.tools[t.name] || (t.covers || []).map((c) => draft.tools[c]).find(Boolean);
      if (own) { return [own, own === "allow" ? "Allowed" : "Blocked"]; }
      const cls = draft.tools["class:" + t.class];
      return cls ? [cls + " dim", (cls === "allow" ? "Allowed" : "Blocked") + " by kind"] : ["", "Default"];
    }
    function drawTools() {
      const q = search.value.trim().toLowerCase();
      const hits = data.tools.filter((t) => !q || [t.name, ...(t.covers || [])].some((n) => n.toLowerCase().includes(q)));
      const shown = q || showAll ? hits : hits.slice(0, 18);
      const allowed = Object.entries(draft.tools).filter(([k, v]) => !k.startsWith("class:") && v === "allow").length;
      const blocked = Object.entries(draft.tools).filter(([k, v]) => !k.startsWith("class:") && v === "block").length;
      tally.textContent = data.tools.length + " tools · " + allowed + " allowed · " + blocked + " blocked by name";
      clear(grid, ...shown.map((t) => {
        const [st, word] = stateOf(t);
        const tile = h("div.pol-tool", { dataset: { state: st } },
          productMark(null, t.name, ".tool-mark"),
          h("div.pol-tool-txt", h("b", { title: t.name }, t.name),
            h("span", { title: (t.covers || []).length > 1 ? "Covers " + t.covers.join(" and ") : null }, (t.covers || []).length > 1 ? "Site and API · " + word : (CLASS_LABEL[t.class] || "AI tool") + " · " + word)),
          allowBlock(draft.tools[t.name] || "", t.name, (v) => { setTool(t.name, v); drawTools(); changed(); }, off));
        return tile;
      }), !shown.length ? h("div.pol-empty", icon("search"), h("span", "No AI tool matches “" + search.value.trim() + "”.")) : null);
      more.hidden = !!q || hits.length <= 18;
      more.textContent = showAll ? "Show fewer" : "Show all " + hits.length + " tools";
    }
    more.addEventListener("click", () => { showAll = !showAll; drawTools(); });
    search.addEventListener("input", debounce(drawTools, 120));
    drawClasses(); drawTools();
    const images = pills([["allow", "Send pictures"], ["strip", "Take pictures out"]], draft.images, (v) => { draft.images = v; changed(); }, "Pictures", "", off);
    return h("section.card.stack", { "aria-labelledby": "s-tools" },
      h("div", h("h2", { id: "s-tools" }, "AI tools allowed"), h("p.muted.small", "A block holds under Protect and Enforce; under Observe it is only noted. A tool's own choice beats the choice for its kind.")),
      h("div.pol-unlisted", h("div", h("b", "Block all unlisted"), h("span", "Only tools you allow below can be used.")), unlisted),
      h("details.pol-kinds", h("summary", "Choices by kind of tool"), classes),
      h("div.pol-tools-bar", h("div.pol-search", icon("search"), search), tally),
      grid, h("div.row", more),
      h("div.pol-unlisted", h("div", h("b", "Pictures"), h("span", "Send pictures with requests, or take them out first.")), images));
  }

  function draw() {
    lastGroup = current.id;
    saved = clone(current.policy);
    draft = clone(current.policy);
    off = !current.editable;
    clear(main, modeSection(), kindsSection(), rulesSection(), toolsSection());
    changed();
  }

  async function leaveOk() {
    if (!dirty() || off) { return true; }
    return confirmDialog({ title: "Discard unsaved changes?", text: "Your changes to " + current.name + " have not been saved.", yes: "Discard changes", danger: true });
  }
  async function pick(p) {
    if (p === current || !(await leaveOk())) { return; }
    current = p;
    draw();
  }
  function discard() { formMessage(barMsg, ""); draw(); }
  async function save() {
    if (saveBtn.disabled || !dirty()) { return; }
    saveBtn.disabled = true; formMessage(barMsg, "");
    try {
      const res = await put("/api/policies/" + encodeURIComponent(current.id), { ...draft, rules: draft.rules.filter((r) => r.match.trim()) });
      current.policy = res.policy;
      current.changed = res.changed || current.changed;
      toast("Saved. It applies from the next request.");
      draw();
    } catch (e) {
      formMessage(barMsg, e.message);
      saveBtn.disabled = false;
    }
  }
  function newGroup() {
    const name = h("input", { placeholder: "For example: Design", "aria-label": "Group name", maxlength: 60 });
    const msg = h("p.form-msg", { hidden: true });
    const ok = h("button.btn.sm", { type: "submit" }, "Create group");
    const form = h("form.stack", h("p.muted.small", "A new group starts with the Company default rules. Add people to it on Team."), name, msg);
    const dlg = openDialog({ title: "New group", small: true, body: form, foot: [h("button.btn.sm.quiet", { type: "button", onclick: () => dlg.close() }, "Cancel"), ok] });
    const go = async (e) => {
      if (e) { e.preventDefault(); }
      if (!name.value.trim()) { formMessage(msg, "Give the group a name."); return; }
      if (!(await leaveOk())) { return; }
      ok.disabled = true;
      try {
        const res = await post("/api/team/groups", { name: name.value.trim() });
        data = await get("/api/policies");
        current = data.policies.find((p) => p.id === res.group.id) || current;
        dlg.close(); toast("Group created"); draw();
      } catch (err) { ok.disabled = false; formMessage(msg, err.message); }
    };
    form.addEventListener("submit", go); ok.addEventListener("click", go);
    name.focus();
  }

  /* leaving with unsaved changes: links inside the app, reload or close, Cmd/Ctrl+S saves */
  const onClick = async (e) => {
    const a = e.target.closest ? e.target.closest("a[href]") : null;
    if (!a || a.target || !dirty() || off || e.metaKey || e.ctrlKey || e.shiftKey) { return; }
    const url = new URL(a.href, location.href);
    if (url.origin !== location.origin || url.pathname === location.pathname) { return; }
    e.preventDefault(); e.stopImmediatePropagation();
    if (await leaveOk()) { saved = clone(draft); ctx.navigate(url.pathname + url.search + url.hash); }
  };
  const onUnload = (e) => { if (dirty() && !off) { e.preventDefault(); e.returnValue = ""; } };
  const onKey = (e) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s" && dirty() && !off) { e.preventDefault(); save(); } };
  document.addEventListener("click", onClick, true);
  window.addEventListener("beforeunload", onUnload);
  document.addEventListener("keydown", onKey);

  root.append(h("div.page.pol-page",
    h("div.page-head", h("div", h("h1", "Policies"), h("p", "Choose how firm to be and what to keep private, for the whole company or one group. Changes apply from the next request."))),
    h("div.pol-shell", nav, h("div.pol-center.stack", head, main), tester.el),
    bar));
  draw();
  return () => {
    document.removeEventListener("click", onClick, true);
    window.removeEventListener("beforeunload", onUnload);
    document.removeEventListener("keydown", onKey);
  };
}
