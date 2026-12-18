// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* What to protect: the one choice of how much is swapped before a request leaves.
   Four stops from "only what does real harm" to "everything", or kinds picked one by one.
   The same control is shown on the Tunnel screen and in Settings; the device holds the choice. */
import { get, put } from "./api.js";
import { h, clear, icon, toggle, toast } from "./ui.js";

/* One fixed sentence, drawn as the AI would see it. Each piece that is a detail names its kind. */
const SAMPLE = ["Pay ", ["NAME", "Priya Raman"], " at ", ["TERM", "Northwind"], " ", ["AMT", "$18,250.75"], " for invoice ", ["CODE", "INV-20418"],
  " with card ", ["CARD", "4111 1111 1111 1111"], "."];
const STILL_SEEN = 3;          // kinds named in "The AI still sees" before "and N more"
let made = 0;

const lower = (text) => text.charAt(0).toLowerCase() + text.slice(1);
function listOf(items) {
  if (items.length < 2) { return items.join(""); }
  return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
}

/** The picker. `data` is the `protection` record from /api/settings. Returns { el, update(data), level() }. */
export function protectionPicker({ data, canEdit, onChange }) {
  if (!data || !Array.isArray(data.levels) || !Array.isArray(data.kinds)) { return { el: null, update() {}, level: () => null }; }
  let now = copy(data), asked = 0, waiting = 0, queue = Promise.resolve();
  const group = "pp-" + (++made);

  function copy(d) { return { ...d, levels: d.levels, kinds: d.kinds.map((k) => ({ ...k })) }; }

  /* The picture after a change, worked out here so the screen answers at once; the device's answer replaces it. */
  function withTypes(types) {
    const match = now.levels.find((lv) => lv.types.length === types.length && lv.types.every((t) => types.includes(t)));
    return { ...now, level: match ? match.id : "custom", custom: !match, name: match ? match.name : "Your own choice", types,
      kinds: now.kinds.map((k) => ({ ...k, on: types.includes(k.type) })) };
  }

  const stops = h("div.pp-stops", { role: "radiogroup", "aria-label": "How much to protect" },
    h("i.pp-track", { "aria-hidden": "true" }, h("i.pp-fill")),
    now.levels.map((lv) => h("label.pp-stop", { title: lv.summary },
      h("input.sr", { type: "radio", name: group, value: lv.id, disabled: !canEdit, onchange: () => send({ level: lv.id }, withTypes(lv.types.slice())) }),
      h("i.pp-dot", { "aria-hidden": "true" }), h("span.pp-name", lv.name))));
  const own = h("span.chip.is-raw.pp-own-chip", { hidden: true }, "Your own choice");
  const lead = h("p.pp-lead"), seen = h("p.pp-seen.small.muted"), sample = h("p.pp-sample");
  const kindRows = new Map();
  const kinds = h("ul.pp-kinds", now.kinds.map((k) => {
    const sw = toggle(k.on, "Protect " + lower(k.name), (on) => {
      const types = now.kinds.filter((x) => (x.type === k.type ? on : x.on)).map((x) => x.type);
      send({ types: { [k.type]: on } }, withTypes(types));
    }, !canEdit);
    kindRows.set(k.type, sw);
    return h("li", h("div.grow", h("b", k.name), h("span.small.muted", k.example)), sw);
  }));
  const el = h("section.card.pp", { "aria-label": "What to protect" },
    h("div.pp-head", h("div.grow", h("h2", "What to protect"),
      h("p.small.muted", "The more you protect, the less the AI sees and the more it has to guess.")), own),
    stops,
    h("div.pp-now", { "aria-live": "polite" }, lead, seen),
    h("div.pp-eg", h("span.pp-eg-label", "What the AI sees"), sample,
      h("p.pp-key.small.muted", h("i.dot.h"), "swapped before it leaves", h("i.dot.raw"), "sent as you wrote it")),
    canEdit ? null : h("p.note-line", icon("lock"), "Only an admin can change this."),
    h("details.more.pp-own", h("summary", "Choose kinds yourself"),
      h("p.small.muted", "Turn a kind on to protect it, off to send it as you wrote it."), kinds));

  function draw() {
    const at = now.levels.findIndex((lv) => lv.id === now.level);
    stops.dataset.at = at < 0 ? "none" : String(at);
    stops.querySelectorAll(".pp-stop").forEach((stop, i) => {
      stop.classList.toggle("in", at >= 0 && i <= at);
      stop.firstChild.checked = i === at;
    });
    own.hidden = at >= 0;
    const on = now.kinds.filter((k) => k.on), off = now.kinds.filter((k) => !k.on);
    const level = now.levels[at];
    const said = level ? (/^Also /.test(level.summary) && at > 0 ? "Everything in " + now.levels[at - 1].name + ". " : "") + level.summary
      : on.length ? "Protects " + listOf(on.map((k) => lower(k.name))) + "." : "Nothing is protected. Everything is sent as you wrote it.";
    clear(lead, h("b", (level ? level.name : "Your own choice") + ". "), said);
    seen.hidden = !off.length;
    seen.textContent = off.length ? "The AI still sees " + listOf(off.slice(0, STILL_SEEN).map((k) => lower(k.name)).concat(
      off.length > STILL_SEEN ? [(off.length - STILL_SEEN) + " more " + (off.length - STILL_SEEN === 1 ? "kind" : "kinds")] : [])) + "." : "";
    const protectedNow = new Set(on.map((k) => k.type));
    clear(sample, SAMPLE.map((piece) => {
      if (typeof piece === "string") { return piece; }
      const [type, real] = piece;
      return protectedNow.has(type)
        ? h("mark.h", { title: "Swapped before it leaves. The AI sees this instead of " + real + "." }, "⟦" + type + "_1⟧", h("span.sr", " (swapped)"))
        : h("mark.raw", { title: "Sent as you wrote it. The AI sees it." }, real, h("span.sr", " (sent as you wrote it)"));
    }));
    for (const k of now.kinds) { kindRows.get(k.type).setAttribute("aria-pressed", String(!!k.on)); }
  }

  /* Changes are sent one after another, so two quick clicks cannot land in the wrong order. */
  function send(body, next) {
    const turn = ++asked;
    waiting += 1;
    now = next;
    draw();
    queue = queue.then(async () => {
      try {
        const res = await put("/api/settings/protection", body);
        if (turn === asked && res.protection) { now = copy(res.protection); draw(); if (onChange) { onChange(now); } }
      } catch (e) {
        toast(e.message, true);
        if (turn !== asked) { return; }
        try { const fresh = await get("/api/settings"); if (turn === asked && fresh.protection) { now = copy(fresh.protection); draw(); } } catch (e2) { /* keep what is shown */ }
      } finally {
        waiting -= 1;
      }
    });
  }

  draw();
  return {
    el,
    level: () => now.level,
    /** Take a newer picture from the device. Ignored while a change made here is on its way: its answer is newer. */
    update(next) { if (!waiting && next && Array.isArray(next.kinds)) { now = copy(next); draw(); } }
  };
}
