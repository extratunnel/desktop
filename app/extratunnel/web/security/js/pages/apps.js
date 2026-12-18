// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Apps and files: who signed each app, what starts by itself, which browser extensions can read every site.
import { h, clear, icon, chip, drawer, n, card, opts, empty, hbars, tile } from "../ui.js";
import { get, post } from "../api.js";
import { chart, treemap, C } from "../charts.js";
import { checkRow } from "../widgets.js";
import { statCard } from "./overview.js";

const BAD = ["unsigned", "adhoc", "broken"];
const VERDICT = { apple: "Apple", appstore: "App Store", developer: "Identified developer", signed: "Signed", ours: "ExtraTunnel", adhoc: "Ad-hoc signed",
  unsigned: "Unsigned", broken: "Signature broken", missing: "Program missing" };
const vcol = (v) => BAD.includes(v) ? C.orange : v === "missing" ? C.g1 : C.block;
const vchip = (v) => chip(VERDICT[v] || v, BAD.includes(v) ? "need" : v === "missing" ? "" : "ok");

export async function render(root, ctx) {
  const rescan = h("button.btn", { type: "button", onclick: async () => {
    rescan.classList.add("busy");
    try { await post("/api/sec/scan", { part: "inventory" }); } catch (e) { /* shown on reload */ }
    setTimeout(async () => { await load(); rescan.classList.remove("busy"); }, 15000);
  } }, icon("refresh"), "Scan again");
  ctx.setTop("Apps and files", "Signatures, start-up items, browser extensions", rescan);
  let f = null, filter = "all";

  async function load() { f = await get("/api/sec/facts?part=apps"); draw(); }

  function draw() {
    const s = ctx.state.summary || { checks: [] };
    const checks = s.checks.filter((c) => c.category === "apps");
    const apps = f.apps || [], items = f.persistence || [], ext = (f.extensions && f.extensions.items) || [];
    if (!apps.length && !items.length) { clear(root, card(null, empty("refresh", "Reading apps and start-up items", "This takes about 15 seconds the first time."))); setTimeout(load, 5000); return; }
    const badApps = apps.filter((a) => BAD.includes(a.verdict));
    const badItems = items.filter((i) => BAD.includes(i.verdict));
    const broad = ext.filter((e) => e.broad);
    const stats = h("div.grid.g4",
      statCard({ label: "Apps", icon: "apps", value: apps.length, need: badApps.length > 0, hint: badApps.length ? badApps.length + " without a trusted signature" : "All signed" }),
      statCard({ label: "Start-up items", icon: "power", value: items.length, need: badItems.length > 0, hint: badItems.length ? badItems.length + " unsigned" : "All signed" }),
      statCard({ label: "Browser extensions", icon: "puzzle", value: ext.length, need: ext.some((e) => e.risk === "high"), hint: broad.length + " can read every site" }),
      statCard({ label: "Checks passing", icon: "check", value: checks.filter((c) => c.state === "pass").length, unit: "of " + checks.length, hint: "Apps and files" }));

    const groups = {};
    apps.forEach((a) => { (groups[a.verdict] = groups[a.verdict] || []).push(a); });
    const tm = Object.entries(groups).sort((a, b) => BAD.includes(b[0]) - BAD.includes(a[0])).map(([v, list]) => ({ name: (VERDICT[v] || v) + " · " + list.length,
      children: list.map((a) => ({ name: a.name, value: Math.round(Math.sqrt(Math.max(4, a.size_mb || 4)) * 10) / 10, path: a.path, itemStyle: { color: vcol(v) } })) }));
    const tmCard = card("Apps by who signed them", opts({ cls: "s8", sub: "Bigger block, bigger app. Orange ones nobody vouched for." }),
      chart(treemap(tm, { fmt: (v) => n(Math.round(v * v)) + " MB", upper: true }), { height: 380, label: "Apps grouped by signer",
        onClick: (p) => { const a = apps.find((x) => x.path === (p.data && p.data.path)); if (a) appDrawer(a); } }));
    const checkCard = card("Checks", opts({ cls: "s4", sub: "What ExtraTunnel looks at here" }), h("div.list", checks.map((c) => checkRow(c, ctx, { detail: false, short: true }))));

    const shown = apps.filter((a) => filter === "all" || (filter === "attention" ? BAD.includes(a.verdict) : filter === "apple" ? ["apple", "appstore"].includes(a.verdict) : a.verdict === filter));
    const seg = h("div.seg", [["all", "All " + apps.length], ["attention", "Needs a look " + badApps.length], ["developer", "Developers"], ["apple", "Apple"]].map(([k, l]) =>
      h("button", { type: "button", "aria-pressed": String(filter === k), onclick: () => { filter = k; draw(); } }, l)));
    const list = card("Apps", opts({ cls: "s12", right: seg }),
      shown.length ? h("table.table", h("thead", h("tr", h("th", "App"), h("th", "Signed by"), h("th", "Size"), h("th", "Updated"))),
        h("tbody", shown.slice(0, 40).map((a) => h("tr.click", { onclick: () => appDrawer(a) },
          h("td", h("div.row", tile("apps", BAD.includes(a.verdict) ? "need" : "", "sm"), h("div", h("b", a.name), h("div.tiny.dim", a.version ? "Version " + a.version : "")))),
          h("td", vchip(a.verdict), a.team ? h("span.tiny.dim", "  " + a.team) : null),
          h("td.num", a.size_mb ? n(Math.round(a.size_mb)) + " MB" : "–"), h("td.num.muted", a.age_days !== null && a.age_days !== undefined ? a.age_days + " days ago" : "–")))))
        : empty("check", "Nothing here", "No apps match this filter."),
      shown.length > 40 ? h("p.small.dim", "Showing 40 of " + shown.length + ".") : null);

    const byKind = {};
    items.forEach((i) => { const k = (i.scope === "user" ? "Your " : "System ") + (i.kind === "daemon" ? "daemons" : i.kind === "agent" ? "agents" : i.kind + "s"); byKind[k] = (byKind[k] || 0) + 1; });
    const kinds = Object.entries(byKind).sort((a, b) => b[1] - a[1]);
    const kindCard = card("What starts by itself", opts({ cls: "s4", sub: "Start-up items by kind" }),
      kinds.length ? hbars(kinds.map(([k, v]) => ({ label: k, value: v })), { max: kinds[0][1], wide: true }) : empty("power", "Nothing starts by itself", ""));
    const persist = card("Start-up items", opts({ cls: "s8", right: chip(badItems.length ? badItems.length + " unsigned" : "All signed", badItems.length ? "need" : "ok") }),
      items.length ? h("div.list", { style: { maxHeight: "380px", overflow: "auto" } }, items.slice().sort((a, b) => BAD.includes(b.verdict) - BAD.includes(a.verdict)).map((i) => h("div.li",
        tile("power", BAD.includes(i.verdict) ? "need" : i.verdict === "missing" ? "warn" : "", "sm"),
        h("div.t", h("b", i.label), h("span", (i.program || "no program") + (i.note ? " · " + i.note : ""))), vchip(i.verdict)))) : empty("power", "No start-up items", ""));

    const needs = (f.extensions && f.extensions.needs_access) || [];
    const extList = card("Browser extensions", opts({ cls: "s12", sub: "An extension that can read every site sees what you type into it", right: chip(broad.length + " can read every site", broad.length ? "warn" : "ok") }),
      ext.length ? h("div.grid.g2", { style: { gap: "0 32px" } }, [0, 1].map((col) => h("div.list", ext.filter((_, i) => i % 2 === col).map((e) => h("div.li.click", { onclick: () => extDrawer(e) },
        h("span.ext-ic" + (e.risk === "high" ? ".need" : ""), (e.name || "?")[0].toUpperCase()),
        h("div.t", h("b", e.name), h("span", e.browser + " · " + (e.broad ? "every site" : "some sites") + (e.risky.length ? " · " + e.risky.slice(0, 3).join(", ") : ""))),
        chip(e.risk === "high" ? "High risk" : e.risk === "medium" ? "Medium" : "Low", e.risk === "high" ? "need" : e.risk === "medium" ? "warn" : "ok"))))))
        : empty("puzzle", "No extensions found", "Checked Chrome, Edge, Brave, Arc, Dia, Vivaldi, Opera and Firefox."),
      needs.length ? h("p.small.muted", needs.join(", ") + " could not be read without Full Disk Access.") : null);

    clear(root, stats, h("div.grid.g12.mt", tmCard, checkCard), h("div.grid.g12.mt", list), h("div.grid.g12.mt", persist, kindCard), h("div.grid.g12.mt", extList));
  }

  function appDrawer(a) {
    drawer(a.name, [h("div.d-hero", tile("apps", BAD.includes(a.verdict) ? "need" : "on", "lg"), h("div", h("div.big", { style: { fontSize: "24px" } }, VERDICT[a.verdict] || a.verdict), h("div.small.muted", a.version ? "Version " + a.version : ""))),
      h("dl.kv", h("dt", "Path"), h("dd.mono", a.path), h("dt", "Bundle"), h("dd", a.bundle || "–"),
        h("dt", "Signed by"), h("dd", a.authority || "Nobody"), h("dt", "Team"), h("dd", a.team || "–"), h("dt", "Size"), h("dd", a.size_mb ? n(Math.round(a.size_mb)) + " MB" : "–"),
        h("dt", "Updated"), h("dd", a.age_days !== null && a.age_days !== undefined ? a.age_days + " days ago" : "–")),
      a.note ? h("div.note", icon("info"), a.note) : null,
      BAD.includes(a.verdict) ? h("div.note", icon("alert"), "Nobody vouched for this app's code. If you did not build or install it on purpose, move it to the Bin.") : null]);
  }
  function extDrawer(e) {
    drawer(e.name, [h("div.row.wrap", chip(e.risk === "high" ? "High risk" : e.risk === "medium" ? "Medium risk" : "Low risk", e.risk === "high" ? "need" : e.risk === "medium" ? "warn" : "ok"), chip(e.browser), chip("Manifest v" + (e.mv || "?"))),
      h("dl.kv", h("dt", "ID"), h("dd.mono", e.id), h("dt", "Version"), h("dd", e.version || "–"), h("dt", "Profile"), h("dd", e.profile), h("dt", "Sites"), h("dd", e.broad ? "Every site you open" : "Some sites")),
      h("div", h("h4", "Asks for"), h("div.chips", (e.permissions.length ? e.permissions : ["nothing special"]).map((p) => chip(p, e.risky.includes(p) ? "warn" : "")))),
      e.broad ? h("div.note", icon("info"), "An extension that can read every site sees what you type into them, mail and banking included. Keep it only if you trust its maker.") : null]);
  }

  try { await load(); } catch (e) { clear(root, card(null, empty("alert", "Apps could not load", e.message))); }
  return null;
}
