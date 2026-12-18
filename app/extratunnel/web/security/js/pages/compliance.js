// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Law readiness: a dot-matrix world map with one flag pin per privacy or security law. Each pin carries a tick,
// a partial mark or a cross for how ready this Mac is against that law's security expectations. Pins that would
// cover each other are pushed apart, with a thin line back to the real place. Clicking a pin or a card opens the
// controls behind the mark. Readiness, not legal compliance.
import { h, clear, icon, ring, drawer, chip, card, opts, empty, hbars, checkTile, tile } from "../ui.js";
import { get } from "../api.js";
import { chart, chartCard, dotMap, loadMaps, radar, C } from "../charts.js";
import { fixButton } from "../actions.js";
import { checkDrawer } from "../widgets.js";
import { statCard } from "./overview.js";

const MARK = { tick: { color: "#0F9D63", glyph: "\u2713", word: "Device controls met", icon: "check" }, partial: { color: "#F2A516", glyph: "\u2013", word: "Some met", icon: "minus" },
  cross: { color: "#FF5A1F", glyph: "\u2715", word: "Gaps", icon: "x" } };
const flagUrl = (f) => "/security/flags/" + ({ "us-ca": "us" }[f] || f) + ".svg";
const CSTATE = { pass: "pass", partial: "warn", fail: "fail", unknown: "unknown", na: "na" };
const markIcon = (m, sm) => h("span.mark." + m + (sm ? ".sm" : ""), { title: MARK[m].word }, icon(MARK[m].icon));

/** Push pins apart until none covers another. Works in degrees: about 3 px per degree on a 1100 px map. */
export function spread(pins, minDx = 25, minDy = 21) {
  const p = pins.map((x) => ({ ...x, value: [...x.value] }));
  for (let it = 0; it < 120; it++) {
    let moved = false;
    for (let i = 0; i < p.length; i++) for (let j = i + 1; j < p.length; j++) {
      const a = p[i].value, b = p[j].value;
      const dx = b[0] - a[0], dy = b[1] - a[1];
      if (Math.abs(dx) < minDx && Math.abs(dy) < minDy) {
        moved = true;
        // move along whichever axis needs the smaller push
        const px = (minDx - Math.abs(dx)) / 2 + 0.2, py = (minDy - Math.abs(dy)) / 2 + 0.2;
        if (px <= py) { const s = dx >= 0 ? 1 : -1; a[0] -= s * px; b[0] += s * px; }
        else { const s = dy >= 0 ? 1 : -1; a[1] -= s * py; b[1] += s * py; }
      }
    }
    if (!moved) break;
  }
  return p;
}

export async function render(root, ctx) {
  ctx.setTop("Law readiness", "How this Mac's device controls line up with each law. Readiness, not compliance.");
  let data, dots;
  try { [data, { dots }] = await Promise.all([get("/api/sec/compliance"), loadMaps()]); }
  catch (e) { clear(root, card(null, empty("alert", "Law readiness could not load", e.message))); return null; }
  const laws = data.laws;
  const fixCtx = { ...ctx, refresh: async () => { await ctx.refresh(); } };

  function open(law) {
    const m = MARK[law.mark];
    const met = law.controls.filter((c) => c.state === "pass").length;
    const controls = law.controls.map((c) => h("div.ctl",
      h("div.ctl-hd", h("b", c.title), h("span", c.citation), chip(c.state === "pass" ? "Met" : c.state === "partial" ? "Partly met" : c.state === "fail" ? "Not met" : "Unknown",
        c.state === "pass" ? "ok" : c.state === "fail" ? "need" : c.state === "partial" ? "warn" : "")),
      h("div.list", c.checks.map((k) => h("div.li.click", { onclick: () => checkDrawer({ ...k, category: k.category || "device", weight: k.weight || 0 }, ctx), role: "button", tabindex: "0" },
        checkTile(k), h("div.t", h("b", k.title), h("span", k.why)),
        k.state === "pass" ? h("span.v", h("span.chip.ok", "Pass")) : fixButton(k, fixCtx, { short: true }) || h("span.v", k.state === "fail" ? h("span.chip.need", "Fail") : h("span.chip", k.value || "Unknown")))))));
    drawer(law.short, [
      h("div.law-head", h("img", { src: flagUrl(law.flag), alt: "" }), h("div", h("b", law.name), h("span", law.jurisdiction))),
      h("div.law-ring", ring(law.readiness, { size: "md", aria: law.short + " readiness" }),
        h("div.w", h("b", markIcon(law.mark), m.word), h("p", met + " of " + law.controls.length + " device controls met on this Mac. Readiness " + law.readiness + " of 100."))),
      ...controls,
      h("div.note", icon("info"), data.about)]);
  }

  // ---- stats
  const counts = { tick: 0, partial: 0, cross: 0 };
  laws.forEach((l) => counts[l.mark]++);
  const avg = Math.round(laws.reduce((a, l) => a + l.readiness, 0) / Math.max(1, laws.length));
  const stats = h("div.grid.g4",
    statCard({ label: "Average readiness", icon: "globe", value: avg, unit: "/ 100", need: avg < 60, hint: "Across " + laws.length + " laws and frameworks" }),
    statCard({ label: "Device controls met", icon: "check", value: counts.tick, unit: "laws", hint: "At least 85 of 100 device controls" }),
    statCard({ label: "Some met", icon: "minus", value: counts.partial, unit: "laws", hint: "50 to 84 of 100" }),
    statCard({ label: "Gaps", icon: "x", value: counts.cross, unit: "laws", need: counts.cross > 0, hint: "Fix the items below to move these" }));

  // ---- the map: true places, then spread so no pin covers another
  const base = laws.map((l) => ({ name: l.short, short: l.short, value: [l.lon, l.lat], true: /^global/.test(l.flag) ? null : [l.lon, l.lat],
    symbol: "image://" + flagUrl(l.flag), ring: MARK[l.mark].color, law: l.id, tip: `<b>${l.short}</b> · ${l.jurisdiction}<br>${MARK[l.mark].word}, ${l.readiness} of 100` }));
  const pins = spread(base);
  const map = chart(dotMap(dots, pins, { labels: true, marks: (p) => MARK[laws.find((l) => l.id === p.law).mark], pin: 30, dot: 4.2 }),
    { height: 480, label: "World map of privacy laws", onClick: (p) => { const id = p.data && p.data.law; const l = laws.find((x) => x.id === id); if (l) open(l); } });
  const mapCard = h("section.card.map-card",
    h("div.hd", h("div.tt", h("h3", "Privacy and security laws"), h("p", "Click a flag to see which controls hold it back.")),
      h("div.r.map-leg", ...Object.entries(MARK).map(([k, m]) => h("span", markIcon(k, true), m.word + " " + counts[k])))),
    h("div.map-wrap", map), h("div.note.mt-s", icon("info"), data.about));

  // ---- which fixes move the most laws
  const block = {};
  laws.forEach((l) => l.controls.forEach((c) => c.checks.forEach((k) => {
    if (k.state === "fail" || k.state === "warn") (block[k.id] = block[k.id] || { k, laws: new Set() }).laws.add(l.short);
  })));
  const worst = Object.values(block).sort((a, b) => b.laws.size - a.laws.size).slice(0, 6);
  const fixFirst = card("One fix, many laws", opts({ cls: "s4", sub: "Each of these holds back several laws at once" }),
    worst.length ? h("div.list", worst.map((w) => h("div.li.click", { onclick: () => checkDrawer({ ...w.k, category: "device", weight: 0 }, ctx) },
      checkTile(w.k), h("div.t", h("b", w.k.title), h("span", "Holds back " + w.laws.size + " law" + (w.laws.size === 1 ? "" : "s") + ": " + [...w.laws].slice(0, 4).join(", ") + (w.laws.size > 4 ? "…" : ""))),
      fixButton(w.k, fixCtx, { short: true })))) : empty("shield", "Nothing holds a law back", "The device controls these laws list are met on this Mac."));
  const themes = ["Encryption", "Access", "Updates", "Network", "Monitoring"];
  const themeOf = (t) => /encrypt|crypt/i.test(t) ? 0 : /access|auth|identit|lock/i.test(t) ? 1 : /update|patch|vulnerab|integrity/i.test(t) ? 2 : /network|transmi|transfer|firewall/i.test(t) ? 3 : 4;
  const tv = themes.map(() => [0, 0]);
  laws.forEach((l) => l.controls.forEach((c) => { const i = themeOf(c.title); tv[i][1]++; if (c.state === "pass") tv[i][0] += 1; else if (c.state === "partial") tv[i][0] += 0.5; }));
  const rad = chartCard("Across all laws", radar(themes.map((t) => ({ name: t, max: 100 })), [{ name: "This Mac", value: tv.map(([a, b]) => b ? Math.round(100 * a / b) : 0), color: C.ink, labels: true }]),
    { cls: "s4", size: "md", lead: "Share of controls met, by theme." });
  const sorted = laws.slice().sort((a, b) => b.readiness - a.readiness);
  const bars = card("Readiness by law", opts({ cls: "s4", sub: "Out of 100. Orange is under 60." }),
    hbars(sorted.map((l) => ({ label: l.short, value: l.readiness, need: l.readiness < 60, onClick: () => open(l), title: l.name + ": " + l.readiness })), { wide: true }));

  const grid = card("Every law", opts({ cls: "s12", sub: "Click one to see why it is marked the way it is" }),
    h("div.law-grid", sorted.map((l) => h("div.law", { onclick: () => open(l), role: "button", tabindex: "0", onkeydown: (e) => { if (e.key === "Enter") open(l); } },
      h("img", { src: flagUrl(l.flag), alt: "" }), h("div.t", h("b", l.short), h("span", l.jurisdiction)), h("span.pct", l.readiness), markIcon(l.mark)))));

  clear(root, stats, h("div.mt", mapCard), h("div.grid.g12.mt", fixFirst, rad, bars), h("div.grid.g12.mt", grid));
  return null;
}
