// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// AI calls: every AI call on this computer, live. Which app made it, which AI service it went to, the model, what was
// sealed first and what happened to it. Below: what skipped the AI shield, totals per service and per app, the calls
// over time and the data types sealed most. Rows come from the signed receipt log and the live list (no text is
// in either). Where this computer has no AI calls yet, the screen shows an example and says so.
import { h, clear, icon, chip, n, compact, card, opts, empty, tile, sampleTag, hbars, drawer, closeDrawer, toast, ago } from "../ui.js";
import { get, post } from "../api.js";
import { chart, chartCard, bar, sankey, heatmap, choropleth, loadMaps, C, alpha } from "../charts.js";
import { statCard } from "./overview.js";
import { loadBrands, logo } from "../logos.js";
import { phonesCard } from "./seal.js";

export const KIND_NAME = { NAME: "Names", EMAIL: "Emails", ADDR: "Addresses", ID: "ID numbers", SECRET: "Secrets and keys", PHONE: "Phone numbers",
  URL: "Private links", CARD: "Card numbers", CODE: "Internal code", AMT: "Amounts", DATE: "Dates", TERM: "Company terms", IP: "IP addresses",
  PERSON: "Names", "ID NUMBER": "ID numbers", ADDRESS: "Addresses", IBAN: "Bank accounts", ACCOUNT: "Bank accounts", PASSPORT: "Passports" };
export const KIND_ONE = { NAME: "name", EMAIL: "email", ADDR: "address", ID: "ID", SECRET: "secret", PHONE: "phone", URL: "link", CARD: "card",
  CODE: "code", AMT: "amount", DATE: "date", TERM: "term", IP: "IP", PERSON: "name", ADDRESS: "address", IBAN: "account", PASSPORT: "passport" };
export const kindName = (k) => KIND_NAME[String(k).toUpperCase()] || (String(k).charAt(0).toUpperCase() + String(k).slice(1));
const kindOne = (k, v) => { const w = KIND_ONE[String(k).toUpperCase()] || String(k).toLowerCase(); return v + " " + (v === 1 ? w : w === "address" ? "addresses" : w + "s"); };
const VERDICT = { sealed: ["Sealed", "ok"], allowed: ["Allowed", ""], blocked: ["Blocked", "need"], watched: ["Watched", ""], not_sealed: ["Not sealed", "need"] };
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const NAMES = { US: "United States", GB: "United Kingdom", FR: "France", CN: "China", DE: "Germany", CA: "Canada", IL: "Israel", JP: "Japan", KR: "South Korea", IN: "India" };
const time = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const day = (ts) => { const d = new Date(ts * 1000), t = new Date(); return d.toDateString() === t.toDateString() ? "" : d.toLocaleDateString([], { month: "short", day: "numeric" }) + " "; };

export function sealedText(sealed) {
  const e = Object.entries(sealed || {}).filter(([, v]) => v).sort((a, b) => b[1] - a[1]);
  if (!e.length) return "";
  const shown = e.slice(0, 2).map(([k, v]) => kindOne(k, v));
  return shown.join(", ") + (e.length > 2 ? " +" + (e.length - 2) : "");
}

export async function render(root, ctx) {
  await loadBrands();
  let s, list, ins;
  try { [s, list, ins] = await Promise.all([get("/api/sec/ai/summary"), get("/api/sec/ai/calls?limit=60"), get("/api/sec/insights").catch(() => null)]); }
  catch (e) { clear(root, card(null, empty("alert", "AI calls could not load", e.message))); return null; }
  ctx.setTop("AI calls", "AI calls ExtraTunnel can see on this Mac, and what was sealed before they left",
    h("a.btn", { href: "/security/seal" }, icon("lock"), "Seal text"), h("a.btn", { href: "/security/receipts" }, icon("receipt"), "Receipts"));
  const T = s.totals, sample = s.sample;
  const on = s.switch_on;

  // ---------------------------------------------------------------- the switch, and three numbers for today
  // Connect can trust a certificate made on this Mac, which is a big change: say so, and what Disconnect undoes, first.
  const reallyConnect = async (btn) => {
    btn.classList.add("busy");
    try {
      await post("/api/switch", { on: true, source: "web" });
      closeDrawer();
      toast("Connected. AI calls now go through the AI shield.");
      setTimeout(() => ctx.go("ai", true), 600);
    } catch (e) {
      if (e.status === 401 || e.status === 403) { location.href = "/switch"; return; }
      toast(e.message, true);
    } finally { btn.classList.remove("busy"); }
  };
  const connect = async (btn) => {
    btn.classList.add("busy");
    let plan = [];
    try { plan = ((await post("/api/switch", { on: true, dry_run: true, source: "web" })).plan || []).map((p) => (p && p.what) || String(p)); }
    catch (e) { if (e.status === 401 || e.status === 403) { location.href = "/switch"; return; } }
    finally { btn.classList.remove("busy"); }
    const cert = plan.some((w) => /certificate/i.test(w));
    const go = h("button.btn.primary", { type: "button", onclick: (e) => reallyConnect(e.currentTarget) }, "Connect", icon("arrow"));
    drawer("Connect the AI shield", [
      h("p", "Connect will:"),
      h("ol.limits",
        cert ? h("li", "Trust an ExtraTunnel certificate made on this Mac, used only for AI addresses. Your Mac asks for your password.") : null,
        h("li", "Point AI tools at ExtraTunnel, so private details are sealed before they leave.")),
      h("p.small.muted", "Disconnect points AI tools back to their usual addresses." + (cert ? " The certificate stays trusted until you remove it in Advanced settings." : "")),
      plan.length ? h("details", h("summary", "Exactly what changes"), h("ul.limits", plan.map((w) => h("li", w)))) : null,
      h("div.row", go, h("button.btn", { type: "button", onclick: closeDrawer }, "Cancel"))]);
  };
  const status = card(null, opts({ cls: "s4" }),
    h("div.hero-state", tile("shieldai", on ? "on" : "need", "lg"), h("div", h("b", on ? "AI shield on" : "AI shield off"),
      h("span", on ? "AI calls are sealed before they leave" : "AI tools send what you type as it is"))),
    h("p.small.muted", { style: { margin: "14px 0 0" } }, on ? "Names, emails, cards and keys become stand-ins. The real values are put back in the answer, on this Mac."
      : "Connect to seal private details before any AI provider sees them."),
    h("div.ft", on ? h("a.btn", { href: "/switch" }, "AI shield settings", icon("external"))
      : h("button.btn.primary", { type: "button", onclick: (e) => connect(e.currentTarget) }, "Connect", icon("arrow")),
    h("a.btn", { href: "/security/seal" }, "Seal text")));
  const hrs = T.hours;
  const open = s.uncovered.length + T.today.open;
  const stats = h("div.s8.grid.g3",
    statCard({ label: "AI calls today", icon: "shieldai", value: compact(T.today.calls), spark: hrs.map((r) => r[1] + r[2] + r[3]), hint: compact(T.week.calls) + " in 7 days", sample }),
    statCard({ label: "Items sealed today", icon: "lock", value: compact(T.today.items), spark: hrs.map((r) => r[2]), hint: T.today.sealed_calls + " calls had something to seal", sample }),
    statCard({ label: "Not protected", icon: "alert", value: String(open), need: open > 0, spark: hrs.map((r) => r[3]),
      hint: open ? "Fix below" : s.dns_shield_on ? "Nothing skipped the AI shield today" : "DNS shield is off", sample }));

  // ---------------------------------------------------------------- what went around the AI shield
  const fixBtn = (u) => {
    if (u.fix === "connect") return h("button.btn.sm.fix", { type: "button", onclick: (e) => connect(e.currentTarget) }, "Connect");
    return h("a.btn.sm.fix", { href: "/switch" }, "Fix", icon("external"));
  };
  let notProt = null;
  if (s.uncovered.length) {
    notProt = card("Not protected", opts({ cls: "s12 need-card", sub: "AI services this Mac reached today without going through the AI shield. A lookup is a sign, not proof that text was sent." }),
      h("div.list", s.uncovered.map((u) => h("div.li", logo(u.service), h("div.t", h("b", u.service),
        h("span", u.reason + " · " + (u.sent_as_written ? u.sent_as_written + " sent as written" : u.lookups + (u.lookups === 1 ? " lookup" : " lookups")) + " · last " + ago(u.last))),
        h("span.mono.small.dim.hosts", u.hosts.slice(0, 2).join(", ")), chip("Not protected", "need"), fixBtn(u)))));
  } else if (!s.dns_shield_on && !sample) {
    notProt = card(null, opts({ cls: "s12 slim" }), h("div.li.flat", tile("dns", "", "sm"), h("div.t", h("b", "Spot AI calls that skip the AI shield"),
      h("span", "With the DNS shield on, ExtraTunnel notices when an app reaches an AI service directly.")),
    h("button.btn.sm", { type: "button", onclick: async (e) => {
      const b = e.currentTarget; b.classList.add("busy");
      try { const r = await post("/api/sec/fix", { action: "dns_shield_on" }); toast(r.message || "DNS shield on."); ctx.go("ai", true); }
      catch (err) { toast(err.data && err.data.cancelled ? "You cancelled, so nothing was changed." : err.message, !(err.data && err.data.cancelled)); }
      finally { b.classList.remove("busy"); }
    } }, "Turn on DNS shield")));
  }

  // ---------------------------------------------------------------- the live feed
  let filter = "all";
  const rowsBox = h("div.calls");
  const seen = new Set();
  const live = h("span.chip.live", h("i.dot.live"), "Live");
  const seg = h("div.seg.sm", [["all", "All"], ["sealed", "Sealed"], ["blocked", "Blocked"], ["open", "Not sealed"]].map(([k, l]) =>
    h("button", { type: "button", "aria-pressed": String(k === filter), onclick: (e) => {
      filter = k; seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); applyFilter();
    } }, l)));
  const head = h("div.call.head", h("span", "Time"), h("span", "App"), h("span", "AI service"), h("span", "Model"), h("span", "Sealed"), h("span", "Result"), h("span.r", "Seal time"));
  function callRow(c, fresh) {
    const [word, kind] = VERDICT[c.verdict] || [c.verdict, ""];
    const r = h("div.call" + (fresh ? ".fresh" : ""), { role: "button", tabindex: "0", dataset: { v: c.verdict }, onclick: () => callDrawer(c),
      onkeydown: (e) => { if (e.key === "Enter") callDrawer(c); } },
      h("span.when.num", h("small", day(c.ts)), time(c.ts)),
      h("span.who", logo(c.app), h("span.nm", c.app, c.device ? h("small", " · " + c.device) : null)),
      h("span.who", logo(c.service), h("span.nm", c.service)),
      h("span.mono.small.model", c.model || "–"),
      h("span.sealed", c.kept ? sealedText(c.sealed) : h("span.dim", c.verdict === "watched" && Object.keys(c.sealed).length ? "Would seal " + sealedText(c.sealed) : "Nothing")),
      h("span", chip(word, kind)),
      h("span.r.num.small", c.seal_ms != null ? Math.round(c.seal_ms) + " ms" : "–"));
    return r;
  }
  function applyFilter() {
    rowsBox.querySelectorAll(".call:not(.head)").forEach((r) => {
      const v = r.dataset.v;
      r.hidden = !(filter === "all" || (filter === "sealed" && v === "sealed") || (filter === "blocked" && v === "blocked") || (filter === "open" && v === "not_sealed"));
    });
  }
  function addCalls(calls, fresh) {
    const add = calls.filter((c) => !seen.has(c.key));
    add.forEach((c) => seen.add(c.key));
    if (!add.length) return 0;
    if (fresh) [...add].reverse().forEach((c) => rowsBox.insertBefore(callRow(c, true), head.nextSibling));
    else add.forEach((c) => rowsBox.append(callRow(c)));
    while (rowsBox.children.length > 151) rowsBox.lastChild.remove();
    applyFilter();
    return add.length;
  }
  rowsBox.append(head);
  if (list.calls.length) addCalls(list.calls, false);
  const feedCard = card("AI calls", opts({ cls: "s12 feed-card", sub: sample ? "An example of what this list shows once AI tools run through the AI shield." : "Newest first. Updates by itself. Click a call for its receipt.",
    right: [sample ? sampleTag() : live, seg] }), list.calls.length ? rowsBox : empty("shieldai", "No AI calls yet", "Use any AI tool with the AI shield on. Each call appears here as it happens."));
  let timer = null;
  if (!sample) {
    timer = setInterval(async () => {
      if (document.hidden) return;
      try {
        const r = await get("/api/sec/ai/calls?limit=30");
        if (!r.sample && addCalls(r.calls, true)) { live.classList.add("ping"); setTimeout(() => live.classList.remove("ping"), 900); }
      } catch (e) { /* next time */ }
    }, 3000);
  }

  // ---------------------------------------------------------------- over time, by service, by app, sealed kinds
  const ranges = { "24h": ["24 hours", T.hours.map((r) => new Date(r[0]).getHours() + ":00"), T.hours.map((r) => r.slice(1))],
    "7d": ["7 days", T.days.slice(-7).map((r) => fmtDay(r[0])), T.days.slice(-7).map((r) => r.slice(1))],
    "30d": ["30 days", T.days.map((r) => fmtDay(r[0])), T.days.map((r) => r.slice(1))] };
  const has = (k) => ranges[k][2].some((r) => r[0] + r[1] + r[2] > 0);
  let range = has("24h") ? "24h" : has("7d") ? "7d" : "30d";
  const overBox = h("div");
  const rseg = h("div.seg.sm", Object.entries(ranges).map(([k, v]) => h("button", { type: "button", "aria-pressed": String(k === range),
    onclick: (e) => { range = k; rseg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); drawOver(); } }, v[0])));
  function drawOver() {
    const [, cats, vals] = ranges[range];
    clear(overBox, chart(bar(cats, [{ name: "Sealed", data: vals.map((v) => v[1]), color: C.ink }, { name: "Nothing to seal", data: vals.map((v) => v[0]), color: C.g2 },
      { name: "Blocked or not sealed", data: vals.map((v) => v[2]), color: C.orange }], { stack: true, barWidth: range === "30d" ? 12 : 18 }), { size: "md", label: "AI calls over time" }));
  }
  drawOver();
  const over = card("AI calls over time", opts({ cls: "s8", sub: "Ink was sealed, grey had nothing to seal, orange was blocked or sent as written.", right: [sample ? sampleTag() : null, rseg] }), overBox);

  const tally = (rows, title, sub, cls) => card(title, opts({ cls, sub, right: sample ? sampleTag() : null }),
    rows.length ? h("div.tally", h("div.trow.head", h("span"), h("span.r", "Today"), h("span.r", "7 days"), h("span.r", "30 days")),
      rows.slice(0, 8).map((r) => h("div.trow", h("span.who", logo(r.name), h("span.nm", r.name, r.open ? h("small.need-t", " · " + r.open + " not sealed") : null)),
        [r.today, r.week, r.month].map((x) => h("span.r.num" + (x ? "" : ".dim"), n(x))))))
      : empty("chart", "Nothing in the last 30 days", ""));
  const bySvc = tally(T.services, "By AI service", "Where the calls went", "s4");
  const byApp = tally(T.apps, "By app", "Which app made them", "s4");
  const kinds = T.kinds.slice(0, 8);
  const max = Math.sqrt(Math.max(1, ...kinds.map((k) => k[1])));
  const kindCard = card("Most sealed", opts({ cls: "s4", sub: "Data types swapped for stand-ins, last 30 days. Square-root scale, so small counts show.", right: sample ? sampleTag() : null }),
    kinds.length ? hbars(kinds.map(([k, v]) => ({ label: kindName(k), value: Math.sqrt(v), max, text: compact(v), title: kindName(k) + ": " + n(v) })), { wide: true }) : empty("lock", "Nothing sealed yet", ""));

  // ---------------------------------------------------------------- the older pictures, from the insights history
  const extra = [];
  if (ins) {
    const nodes = new Map(), flow = {};
    const addN = (name, color) => { if (!nodes.has(name)) nodes.set(name, { name, itemStyle: { color } }); };
    ins.ai_flows.rows.forEach(([app, host, verdict, v]) => {
      const vn = verdict === "passed" ? "Clean" : verdict === "sealed" ? "Sealed" : "Stopped";
      addN(app, C.ink); addN(host, C.g1); addN(vn, vn === "Stopped" ? C.orange : vn === "Sealed" ? C.ink : C.g2);
      flow[app + "|" + host] = (flow[app + "|" + host] || 0) + v; flow[host + "|" + vn] = (flow[host + "|" + vn] || 0) + v;
    });
    const links = Object.entries(flow).map(([k, v]) => { const [a, b] = k.split("|"); return { source: a, target: b, value: v }; });
    if (links.length) extra.push(chartCard("App, then AI service, then outcome", sankey([...nodes.values()], links), { sample: ins.ai_flows.sample, cls: "s8", size: "tall", lead: "Width is the number of calls." }));
    extra.push(chartCard("When you use AI", heatmap(Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0")), DAYS, ins.ai_heat.cells, { xInterval: 5, unit: "calls" }),
      { sample: ins.ai_heat.sample, cls: "s4", size: "tall", lead: "Hour of day by weekday." }));
    const mapEl = h("div");
    const total = ins.destinations.rows.reduce((a, r) => a + r[1], 0) || 1;
    extra.push(card("Where AI calls went", opts({ cls: "s8", sub: "By each AI company's home country, not where its servers are", right: ins.destinations.sample ? sampleTag() : null }), mapEl));
    loadMaps().then(() => mapEl.append(chart(choropleth(ins.destinations.rows.map(([iso, v]) => ({ name: iso, value: v })), { unit: "calls" }), { size: "md", label: "Map of AI destinations" })));
    extra.push(card("Countries", opts({ cls: "s4" }), ins.destinations.rows.length ? h("div.list", ins.destinations.rows.map(([iso, v]) => h("div.li",
      h("img.flag-sm", { src: "/security/flags/" + iso.toLowerCase() + ".svg", alt: "", onerror: (e) => { e.target.style.visibility = "hidden"; } }),
      h("div.t", h("b", NAMES[iso] || iso), h("span", n(v) + " calls")), h("b.num", { style: { fontWeight: 500, fontSize: "17px" } }, Math.round(100 * v / total) + "%")))) : empty("globe", "No AI calls yet", "")));
  }

  const phones = phonesCard(ctx, { cls: "s4" });
  const ext = card("Browser extension", opts({ cls: "s12 slim" }), h("div.li.flat", tile("browser", "", "sm"),
    h("div.t", h("b", "ChatGPT, Claude and Gemini in the browser (preview)"), h("span", "The extension needs the gateway address and a token from this Mac.")),
    h("a.btn.sm", { href: "/connect" }, "Create token", icon("external"))));
  clear(root,
    h("div.grid.g12", status, stats),
    notProt ? h("div.grid.g12.mt", notProt) : null,
    h("div.grid.g12.mt", feedCard),
    h("div.grid.g12.mt", over, kindCard),
    h("div.grid.g12.mt", bySvc, byApp, phones),
    h("div.grid.g12.mt", ext),
    extra.length ? h("div.grid.g12.mt", extra.slice(0, 2)) : null,
    extra.length > 2 ? h("div.grid.g12.mt", extra.slice(2)) : null);
  return () => { if (timer) clearInterval(timer); if (phones.stop) phones.stop(); };
}

function fmtDay(d) { return new Date(d + "T12:00:00").toLocaleDateString([], { month: "short", day: "numeric" }); }

function callDrawer(c) {
  const [word, kind] = VERDICT[c.verdict] || [c.verdict, ""];
  const kinds = Object.entries(c.sealed || {}).filter(([, v]) => v).sort((a, b) => b[1] - a[1]);
  const body = [
    h("div.d-hero", logo(c.service, "xl"), h("div", h("div.big", c.service), h("div.row.mt-s", chip(word, kind), h("span.chip", c.app), c.device ? h("span.chip", c.device) : null))),
    h("dl.kv", [["When", new Date(c.ts * 1000).toLocaleString()], ["App", c.app], ["AI service", c.service], ["Host", c.host], ["Model", c.model],
      ["Seal time", c.seal_ms != null ? Math.round(c.seal_ms) + " ms added by sealing" : null], ["Size sent", c.bytes ? compact(c.bytes) + " bytes" : null],
      ["Stance", c.stance ? c.stance.charAt(0).toUpperCase() + c.stance.slice(1) : null], ["Receipt", c.receipt ? "#" + c.n + " · " + c.receipt : null]]
      .filter(([, v]) => v).map(([k, v]) => [h("dt", k), h("dd", { class: k === "Host" || k === "Receipt" || k === "Model" ? "mono" : "" }, String(v))])),
    kinds.length ? h("div", h("h4", c.verdict === "watched" ? "Would have been sealed" : "Sealed before it left"),
      hbars(kinds.map(([k, v]) => ({ label: kindName(k), value: v, max: kinds[0][1] })), { wide: true })) : h("p.muted", "Nothing private was found in this call."),
    c.notes && c.notes.length ? h("div.note", icon("info"), h("div", c.notes.join(" "))) : null,
    h("p.small.dim", { style: { margin: 0 } }, "The receipt holds counts and fingerprints, not your text."),
    c.receipt ? h("div.row", h("a.btn.sm", { href: "/receipts" }, "Open receipts", icon("external"))) : null,
  ];
  drawer("AI call", body);
}
