// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Insights: everything drawn from this Mac's own history (security.db, the receipt log, the latest scan). Two steps: a
// menu of cards (one number and a small trend each), then the chosen view in full: Score, Traffic, Devices and apps,
// Activity or Predict (#score, #traffic... so the browser's back button returns to the menu). AI and Laws open their
// screens. Each card holds one idea. Where there is no history yet a chart shows example data and says so. The Predictive tab is a forecast from a simple trend model, labelled as such.
import { h, clear, icon, sampleTag, card, opts, empty, hbars, delta, tile, chip, n, compact, checkTile, ago, scoreWord } from "../ui.js";
import { get } from "../api.js";
import { chartCard, chart, line, bar, pie, radar, calendar, heatmap, treemap, sankey, scatter, histogram, boxplot, waterfall, funnel,
  timeline, graph, sparkline, forecast, C, alpha, disposeAll } from "../charts.js";
import { checkRow, checkDrawer } from "../widgets.js";
import { fixButton } from "../actions.js";
import { statCard, pctDelta } from "./overview.js";

const CAT = { device: "Device", network: "Network", apps: "Apps", identity: "Identity", ai: "AI" };
const SHIELD = { dns: "Web (DNS)", network: "Network", device: "Device", firewall: "Firewall", identity: "Identity", apps: "Apps", ai: "AI" };
const STATE_NAME = { pass: "Good", warn: "Worth a look", fail: "Needs you", unknown: "Unknown", na: "n/a" };
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const TABS = [["score", "Score", "shield"], ["traffic", "Traffic", "dns"], ["devices", "Devices and apps", "devices"], ["activity", "Activity", "clock"], ["predict", "Predict", "forecast"]];
const DAY = 86400000;

export async function render(root, ctx) {
  ctx.setTop("Insights", "What ExtraTunnel has seen on this Mac, and where it is heading");
  let d, f, law = null;
  try { [d, f] = await Promise.all([get("/api/sec/insights"), get("/api/sec/facts?part=all")]); }
  catch (e) { clear(root, card(null, empty("alert", "Insights could not load", e.message))); return null; }
  get("/api/sec/compliance").then((r) => { law = r; if (alive && !current()) { disposeAll(); paint(); } }).catch(() => {});
  // old links: /security/insights?tab=traffic opens the same view as #traffic
  const q = new URLSearchParams(location.search).get("tab");
  if (q && TABS.some((t) => t[0] === q)) history.replaceState(null, "", "/security/insights#" + q);
  let fromMenu = false, alive = true;
  function current() { const k = location.hash.replace(/^#/, ""); return TABS.some((t) => t[0] === k) ? k : null; }
  function open(k) { fromMenu = true; history.pushState(null, "", "/security/insights#" + k); paint(); }
  function paint() {
    const tab = current();
    shown = tab;
    const s = ctx.state.summary || { checks: [], by_category: {}, counts: {} };
    root.closest(".main") && (root.closest(".main").scrollTop = 0);
    if (!tab) {
      ctx.setTop("Insights", "Pick one to see it in full");
      clear(root, menu(d, f, s, law, open));
      return;
    }
    const [, label, ic] = TABS.find((t) => t[0] === tab);
    const back = h("button.btn", { type: "button", onclick: () => { if (fromMenu) history.back(); else { history.pushState(null, "", "/security/insights"); paint(); } } }, icon("back"), "All insights");
    ctx.setTop(label, SUBS[tab], back);
    clear(root, h("div.crumb", h("a", { href: "/security/insights", onclick: (e) => { e.preventDefault(); back.click(); } }, "Insights"), icon("chevron"), h("span", label)),
      ({ score: scoreTab, traffic: trafficTab, devices: devicesTab, activity: activityTab, predict: predictTab })[tab](d, f, s, ctx));
  }
  let shown = undefined;
  const onHash = () => { if (location.pathname !== "/security/insights" || current() === shown) return; disposeAll(); paint(); };
  // pushState entries come back with popstate only; a typed #hash comes with hashchange
  window.addEventListener("hashchange", onHash);
  window.addEventListener("popstate", onHash);
  paint();
  return () => { alive = false; window.removeEventListener("hashchange", onHash); window.removeEventListener("popstate", onHash); };
}

const SUBS = { score: "Your security score, area by area, and what it costs", traffic: "What the DNS shield answered on this Mac",
  devices: "The network around this Mac and the apps on it", activity: "Everything ExtraTunnel did, day by day", predict: "A simple trend model of the next 7 days" };

/** Step one: a card per view, each with its icon tile, one number and a small trend. */
function menu(d, f, s, law, open) {
  const sum = (a) => (a || []).reduce((x, y) => x + (y || 0), 0);
  const sd = d.shield_days.series || {};
  const daysTotal = (d.shield_days.days || []).map((_, i) => Object.values(sd).reduce((a, arr) => a + (arr[i] || 0), 0));
  const dnsRows = d.dns_hourly.rows || [];
  const lan = (f.lan && f.lan.devices) || [];
  const apps = f.apps || [];
  const pts = daily(d.score_history.points);
  const m = holt(pts.map((p) => p[1]), 0.5, pts.length >= 3 && !d.score_history.sample ? 0.3 : 0);
  const now = s.score ?? (pts.length ? pts[pts.length - 1][1] : 0);
  const trend = m ? Math.max(-6, Math.min(6, m.trend)) : 0;
  const next = Math.max(0, Math.min(100, Math.round(now + 7 * trend)));
  const laws = law && (law.laws || law.items || law.rows) || [];
  const pct = (x) => Math.round(x.readiness ?? x.pct ?? 0);
  const lawAvg = laws.length ? Math.round(laws.reduce((a, x) => a + pct(x), 0) / laws.length) : null;
  const items = [
    { k: "score", icon: "shield", label: "Score", value: s.score ?? "–", unit: "/ 100", cap: scoreWord(s), spark: d.score_history.points.slice(-30).map((p) => p[1]),
      sample: d.score_history.sample, need: (s.score || 0) < 60 },
    { k: "predict", icon: "forecast", label: "Predict", value: next, unit: "in 7 days", cap: trend > 0.2 ? "Heading up" : trend < -0.2 ? "Heading down" : "Holding steady",
      spark: [...pts.slice(-14).map((p) => p[1]), ...Array.from({ length: 7 }, (_, i) => Math.max(0, Math.min(100, now + (i + 1) * trend)))], sample: d.score_history.sample, need: next < 60 },
    { k: "activity", icon: "clock", label: "Activity", value: compact(sum(daysTotal)), unit: "events", cap: "In the last 30 days", spark: daysTotal, sample: d.shield_days.sample },
    { k: "traffic", icon: "dns", label: "Traffic", value: compact(sum(dnsRows.map((r) => r[1]))), unit: "lookups", cap: compact(sum(dnsRows.map((r) => r[2]))) + " blocked in 48 hours",
      spark: dnsRows.map((r) => r[1]), sample: d.dns_hourly.sample },
    { k: "devices", icon: "devices", label: "Devices and apps", value: lan.length, unit: lan.length === 1 ? "device" : "devices", cap: apps.length + " apps checked on this Mac",
      spark: (sd.network || []).slice(-30), sample: d.shield_days.sample },
    { href: "/security/ai", icon: "shieldai", label: "AI", value: compact((d.ai_total || {}).requests || 0), unit: "calls", cap: compact((d.ai_total || {}).sealed || 0) + " items sealed",
      spark: (d.ai_days.rows || []).map((r) => r[0]), sample: d.ai_days.sample },
    { href: "/security/compliance", icon: "law", label: "Laws", value: lawAvg === null ? "–" : lawAvg, unit: lawAvg === null ? "" : "% ready", cap: laws.length ? "Readiness across " + laws.length + " laws" : "Readiness for privacy laws",
      bars: laws.map(pct), need: lawAvg !== null && lawAvg < 60 },
  ];
  return h("div.ins-menu", items.map((it) => {
    const go = () => { if (it.k) open(it.k); else location.assign(it.href); };
    const el = h(it.href ? "a.card.ins-card" : "button.card.ins-card", Object.assign({ type: it.href ? null : "button", onclick: (e) => { if (it.href) { return; } e.preventDefault(); go(); } },
      it.href ? { href: it.href } : {}),
    h("div.ic-row", tile(it.icon, it.need ? "need" : "", ""), h("span.lbl", it.label), h("span.sp"), h("span.go", icon(it.href ? "arrow" : "chevron"))),
    h("div.v", String(it.value), it.unit ? h("small", it.unit) : null),
    h("div.cap", it.cap, it.sample ? sampleTag() : null),
    it.bars && it.bars.length ? h("div.spk", h("div.mini-bars", { title: "Readiness per law" }, it.bars.map((v) => h("i" + (v < 60 ? ".need" : ""), { style: { height: Math.max(4, v) + "%" } }))))
      : it.spark && it.spark.length > 2 && Math.max(...it.spark) > Math.min(...it.spark) ? h("div.spk", chart(sparkline(it.spark, it.need ? C.orange : C.ink), { size: "xs", label: it.label + " trend" })) : h("div.spk"));
    return el;
  }));
}

// ================================================================== score
function scoreTab(d, f, s, ctx) {
  const checks = s.checks || [];
  const by = s.by_category || {};
  const sh = d.score_history, runs = d.check_runs.rows;
  const open = checks.filter((c) => c.state === "fail" || c.state === "warn");
  const top = (s.fix_next || [])[0];
  const weekAgo = Date.now() - 7 * DAY;
  const before = sh.points.length ? (sh.points.find((p) => p[0] >= weekAgo) || sh.points[0])[1] : null;
  const dd = before === null ? null : (s.score || 0) - before;
  const stats = h("div.grid.g4",
    statCard({ label: "Security score", icon: "shield", value: s.score ?? "–", unit: "/ 100", need: (s.score || 0) < 60, spark: sh.points.slice(-40).map((p) => p[1]),
      delta: dd === null ? null : delta(Math.abs(dd) + " pts", dd >= 0, Math.sign(dd)), hint: "vs a week ago" }),
    statCard({ label: "Checks passing", icon: "check", value: s.counts.pass || 0, unit: "of " + checks.length, spark: runs.slice(-30).map((r) => r[1]), hint: "Each fix moves this up" }),
    statCard({ label: "Open issues", icon: "alert", value: open.length, need: !!(s.counts.fail), hint: (s.counts.fail || 0) + " need you, " + (s.counts.warn || 0) + " worth a look" }),
    statCard({ label: "Biggest single gain", icon: "bolt", value: top ? "+" + Math.round(top.weight) : "0", unit: "points", hint: top ? top.title : "Nothing to fix",
      onClick: top ? () => checkDrawer(top, ctx) : null }));

  const scoreLine = chartCard("Security score over time", line([{ name: "Score", data: sh.points, color: C.ink, area: true }], { min: 0, max: 100, unit: "points" }),
    { sample: sh.sample, cls: "s8", lead: "One point per scan.", size: "md", label: "Security score over time" });
  const areas = card("Areas at a glance", opts({ cls: "s4", sub: "Score per area, out of 100. The tick marks 80." }),
    hbars(Object.keys(CAT).map((k) => ({ label: CAT[k], value: by[k] ?? 0, target: 80, need: (by[k] ?? 0) < 60,
      icon: { device: "laptop", network: "network", apps: "apps", identity: "fingerprint", ai: "shieldai" }[k] }))));

  const total = checks.filter((c) => c.state !== "unknown" && c.state !== "na").reduce((a, c) => a + c.weight, 0) || 1;
  const losses = open.map((c) => ({ name: c.title, value: -Math.round(1000 * (c.state === "fail" ? 1 : 0.5) * c.weight / total) / 10 }))
    .sort((a, b) => a.value - b.value).slice(0, 8);
  const fall = chartCard("Where your points go", waterfall([{ name: "Best case", value: 100 }, ...losses, { name: "Now", value: s.score ?? 0, total: true }], { max: 100 }),
    { cls: "s8", lead: "Each orange bar is one open check and the points it costs. Fix the tallest first.", size: "md" });
  const shape = chartCard("Shape of your protection", radar(Object.values(CAT).map((name) => ({ name, max: 100 })),
    [{ name: "This Mac", value: Object.keys(CAT).map((k) => by[k] ?? 0), color: C.ink, labels: true }, { name: "Target", value: Object.keys(CAT).map(() => 80), color: C.orange, dashed: true }]),
  { cls: "s4", lead: "Ink is this Mac. The dashed orange line is 80 in every area.", size: "md" });

  const areaLines = chartCard("Score by area", line(Object.keys(CAT).map((k, i) => ({ name: CAT[k], color: [C.orange, C.ink, C.g1, C.g2, C.orange45][i],
    data: sh.by_cat.map(([t, v]) => [t, v[k] ?? null]).filter((p) => p[1] !== null) })), { min: 0, max: 100, unit: "points" }),
  { sample: sh.sample, cls: "s6", lead: "Each line is named at its end." });
  const step = chartCard("Passing checks, step by step", line([{ name: "Passing", data: [...runs.map((r) => [r[0], r[1]]), ...(runs.length ? [[Date.now(), runs[runs.length - 1][1]]] : [])], color: C.ink, area: true }],
    { step: true, min: 0, unit: "checks" }), { sample: d.check_runs.sample, cls: "s4", height: 360, lead: "Goes up each time something is fixed." });
  const STATE_COL = { pass: C.ink, warn: C.g1, fail: C.orange, unknown: C.g2, na: C.g2 };
  const tm = chartCard("What matters most", treemap(Object.keys(CAT).map((k) => ({ name: CAT[k],
    children: checks.filter((x) => x.category === k).map((x) => ({ name: x.title, value: x.weight, itemStyle: { color: STATE_COL[x.state] } })) })).filter((x) => x.children.length),
  { fmt: (v) => "counts " + v + " points", upper: true }), { cls: "s8", height: 360, lead: "Block size is how much a check counts. Orange needs you, grey is worth a look, ink is good." });
  const perScan = chartCard("Checks per scan", bar(runs.slice(-14).map((r) => new Date(r[0]).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })),
    [{ name: "Passing", data: runs.slice(-14).map((r) => r[1]), color: C.ink }, { name: "Not yet", data: runs.slice(-14).map((r) => r[2]), color: C.orange }], { stack: true }),
  { sample: d.check_runs.sample, cls: "s6", lead: "The last 14 scans." });
  const order = { fail: 0, warn: 1, unknown: 2, na: 3, pass: 4 };
  const all = card("All " + checks.length + " checks", opts({ cls: "s12", sub: "Needs you first. Click one for why it matters and how to fix it." }),
    h("div.grid.g2", { style: { gap: "0 32px" } }, [0, 1].map((col) => h("div.list", checks.slice().sort((a, b) => order[a.state] - order[b.state] || b.weight - a.weight)
      .filter((_, i) => (i < Math.ceil(checks.length / 2)) === (col === 0)).map((c) => checkRow(c, ctx, { detail: false, short: true }))))));
  return [stats, h("div.grid.g12.mt", scoreLine, areas), h("div.grid.g12.mt", fall, shape), h("div.grid.g12.mt", areaLines, perScan),
    h("div.grid.g12.mt", tm, step), h("div.grid.g12.mt", all)];
}

// ================================================================== traffic
function trafficTab(d) {
  const dh = d.dns_hourly, db = d.dns_blocked, lat = d.dns_latency.ms, sd = d.shield_days;
  const asked = dh.rows.reduce((a, r) => a + r[1], 0), blocked = dh.rows.reduce((a, r) => a + r[2], 0);
  const med = lat.length ? lat.slice().sort((a, b) => a - b)[Math.floor(lat.length / 2)] : null;
  const days = sd.days.map((x) => Date.parse(x));
  const tot = (v) => v.reduce((a, b) => a + b, 0);
  const allDay = days.map((_, i) => Object.values(sd.series).reduce((a, v) => a + (v[i] || 0), 0));
  const stats = h("div.grid.g4",
    statCard({ label: "DNS questions, last day", icon: "dns", value: compact(asked), spark: dh.rows.map((r) => r[1]), sample: dh.sample, hint: "Every name an app looked up" }),
    statCard({ label: "Blocked, last day", icon: "block", value: compact(blocked), spark: dh.rows.map((r) => r[2]), sample: dh.sample, need: false, hint: "Trackers, scams, malware" }),
    statCard({ label: "Block rate", icon: "filter", value: asked ? (100 * blocked / asked).toFixed(1) : "0", unit: "%", sample: dh.sample, hint: "Share of questions stopped" }),
    statCard({ label: "Median answer time", icon: "clock", value: med === null ? "–" : Math.round(med), unit: "ms", spark: lat, sample: d.dns_latency.sample, hint: d.dns_latency.source === "probe" ? "From the last network check" : "Through the DNS shield" }));
  const area = chartCard("DNS questions per hour", line([{ name: "Questions", data: dh.rows.map((r) => [r[0], r[1]]), color: C.ink, area: true },
    { name: "Blocked", data: dh.rows.map((r) => [r[0], r[2]]), color: C.orange, area: true }], { hours: true }), { sample: dh.sample, cls: "s8", size: "md", lead: "Ink is every question; orange is what the shield stopped." });
  const kinds = db.categories.slice().sort((a, b) => b.n - a.n);
  const donut = chartCard("Blocked, by kind", pie(kinds.map((c, i) => ({ name: c.category.charAt(0).toUpperCase() + c.category.slice(1), value: c.n, color: [C.orange, C.ink, C.g1, C.g2, C.orange45][i % 5] })),
    { donut: true, center: compact(kinds.reduce((a, c) => a + c.n, 0)), centerSub: "blocked" }), { sample: db.sample, cls: "s4", size: "md" });
  const topN = db.top.slice(0, 8);
  const hb = chartCard("Most blocked names", bar(topN.map((t) => t.domain), [{ name: "Blocked", data: topN.map((t) => t.n), color: C.orange }], { horizontal: true, labelWidth: 170 }),
    { sample: db.sample, cls: "s6", size: "tall" });
  const fun = chartCard("From question to block", funnel(d.funnel.rows), { sample: d.funnel.sample, cls: "s6", size: "tall", lead: "How a day of lookups narrows down to the few that matter." });
  const hist = chartCard("DNS answer times", histogram(lat, { unit: "ms", bins: 8, name: "lookups" }), { sample: d.dns_latency.sample, cls: "s4", lead: "How many lookups took how long." });
  const groups = d.dns_latency.groups || {};
  const box = chartCard("Spread of answer times", boxplot(Object.keys(groups), Object.values(groups), { unit: "ms" }), { sample: d.dns_latency.sample, cls: "s4", lead: "The box is the middle half; the line is the median." });
  const keys = Object.keys(sd.series);
  const grouped = chartCard("This week and last week", bar(keys.map((k) => SHIELD[k] || k), [
    { name: "Last week", data: Object.values(sd.series).map((v) => tot(v.slice(-14, -7))), color: C.g2 },
    { name: "This week", data: Object.values(sd.series).map((v) => tot(v.slice(-7))), color: C.ink }]), { sample: sd.sample, cls: "s4", lead: "Events per shield." });
  const stack = chartCard("Shield activity, last 30 days", line(keys.map((k, i) => ({ name: SHIELD[k] || k, data: sd.series[k].map((x, j) => [days[j], x]),
    color: [C.orange, C.ink, C.g1, C.g2, C.orange45, C.dim, C.g1][i % 7] })), { stack: true, area: true, unit: "events" }),
  { sample: sd.sample, cls: "s12", size: "md", lead: "Stacked: the top edge is the total for the day (" + n(tot(allDay)) + " in all)." });
  return [stats, h("div.grid.g12.mt", area, donut), h("div.grid.g12.mt", hb, fun), h("div.grid.g12.mt", hist, box, grouped), h("div.grid.g12.mt", stack)];
}

// ================================================================== devices and apps
function devicesTab(d, f) {
  const lan = (f.lan && f.lan.devices) || [];
  const ls = (f.listeners || []).filter((x) => x.port < 65536);
  const apps = f.apps || [], ext = (f.extensions && f.extensions.items) || [], persist = f.persistence || [];
  const reach = ls.filter((x) => x.exposure !== "loopback");
  const risky = ext.filter((e) => e.risk === "high").length;
  const stats = h("div.grid.g4",
    statCard({ label: "Devices on your network", icon: "devices", value: lan.length || "–", hint: lan.filter((x) => x.new && !x.trusted && !x.me && !x.gateway).length + " new" }),
    statCard({ label: "Ports reachable from the network", icon: "port", value: reach.length, need: reach.length > 3, hint: ls.length + " listening in all" }),
    statCard({ label: "Apps", icon: "apps", value: apps.length, hint: apps.filter((a) => ["unsigned", "adhoc", "broken"].includes(a.verdict)).length + " without a trusted signature" }),
    statCard({ label: "Browser extensions", icon: "puzzle", value: ext.length, need: risky > 0, hint: risky + " high risk" }));

  const nodes = [{ name: "Router", symbolSize: 30, itemStyle: { color: C.ink } }];
  lan.filter((x) => !x.gateway).forEach((x) => nodes.push({ name: x.me ? "This Mac" : x.name || x.ip, sub: x.ip, symbolSize: x.me ? 22 : 16,
    itemStyle: { color: x.new && !x.trusted && !x.me ? C.orange : x.me ? C.ink : C.g1 } }));
  const topo = chartCard("Your network", lan.length ? graph(nodes, nodes.slice(1).map((x) => ({ source: "Router", target: x.name }))) : {},
    { cls: "s7", size: "tall", lead: lan.length ? lan.length + " devices. Orange ones are new and not yet marked as yours. Drag to move." : "No network scan yet. Open Network and press Scan network." });
  const kinds = {};
  lan.forEach((x) => { const k = x.kind || "unknown"; kinds[k] = (kinds[k] || 0) + 1; });
  const kd = Object.entries(kinds).sort((a, b) => b[1] - a[1]);
  const kindDonut = chartCard("Devices by kind", pie(kd.map(([name, value], i) => ({ name: name.charAt(0).toUpperCase() + name.slice(1), value, color: [C.ink, C.orange, C.g1, C.g2, C.orange45, C.dim][i % 6] })),
    { donut: true, center: String(lan.length), centerSub: "devices" }), { cls: "s5", size: "tall" });
  const procs = {};
  ls.forEach((x) => { const p = procs[x.process] = procs[x.process] || { n: 0, any: 0 }; p.n++; if (x.exposure !== "loopback") p.any++; });
  const pnames = Object.keys(procs).sort((x, y) => procs[x].n - procs[y].n).slice(-12);
  const bubble = chartCard("Open ports by program", scatter([], { yCats: pnames, xName: "Port number (log scale)", xType: "log", xMin: 1, xMax: 65535,
    tip: (p) => `${p.data.name}<br>port ${p.value[0]}`, size: 12,
    groups: [{ name: "Reachable from the network", color: C.orange, data: ls.filter((x) => x.exposure !== "loopback" && pnames.includes(x.process)).map((x) => ({ name: x.process, value: [x.port, x.process] })) },
      { name: "This Mac only", color: C.ink, data: ls.filter((x) => x.exposure === "loopback" && pnames.includes(x.process)).map((x) => ({ name: x.process, value: [x.port, x.process] })) }] }),
  { cls: "s7", size: "tall", lead: "Each dot is a port a program listens on. Orange dots answer other devices." });
  const pt = Object.entries(procs).sort((a, b) => b[1].n - a[1].n).slice(0, 8);
  const portBar = chartCard("Listening sockets per program", bar(pt.map((x) => x[0]), [{ name: "This Mac only", data: pt.map((x) => x[1].n - x[1].any), color: C.ink },
    { name: "Reachable", data: pt.map((x) => x[1].any), color: C.orange }], { horizontal: true, stack: true }), { cls: "s5", size: "tall" });
  const pairs = [];
  ext.forEach((e) => e.risky.forEach((p) => pairs.push([e.browser, e.name, p])));
  const sk = new Map(), links = {};
  pairs.forEach(([b, n2, p]) => { sk.set(b, C.ink); sk.set(n2, C.g1); sk.set(p, C.orange); links[b + "|" + n2] = 1; links[n2 + "|" + p] = (links[n2 + "|" + p] || 0) + 1; });
  const extFlow = pairs.length ? chartCard("Extensions and what they can do", sankey([...sk.entries()].map(([name, color]) => ({ name, itemStyle: { color } })),
    Object.keys(links).map((k) => { const [a, b] = k.split("|"); return { source: a, target: b, value: 1 }; })), { cls: "s7", size: "tall", lead: "Browser, then extension, then each risky permission it holds." })
    : card("Extensions and what they can do", opts({ cls: "s7" }), empty("puzzle", "No risky permissions", "None of your browser extensions can read every site or your cookies."));
  const pv = {};
  persist.forEach((p) => { pv[p.verdict] = (pv[p.verdict] || 0) + 1; });
  const NAME = { apple: "Apple", developer: "Identified developer", signed: "Signed", ours: "ExtraTunnel", adhoc: "Ad-hoc", unsigned: "Unsigned", missing: "Program missing", broken: "Broken" };
  const pieC = chartCard("Start-up items, by signer", pie(Object.entries(pv).sort((a, b) => b[1] - a[1]).map(([k, v], i) => ({ name: NAME[k] || k, value: v,
    color: k === "unsigned" || k === "adhoc" || k === "broken" ? C.orange : [C.ink, C.g1, C.g2, C.dim][i % 4] }))), { cls: "s5", size: "tall", lead: "What starts by itself, and who vouched for it." });
  return [stats, h("div.grid.g12.mt", topo, kindDonut), h("div.grid.g12.mt", bubble, portBar), h("div.grid.g12.mt", extFlow, pieC)];
}

// ================================================================== activity
function activityTab(d) {
  const sd = d.shield_days;
  const total = d.calendar.rows.reduce((a, r) => a + r[1], 0);
  const busiest = d.calendar.rows.slice().sort((a, b) => b[1] - a[1])[0];
  const cal = chartCard("Every day this year", calendar(d.calendar.rows, { unit: "events" }), { sample: d.calendar.sample, cls: "s12", height: 170,
    lead: n(total) + " events" + (busiest ? ". Busiest day: " + new Date(busiest[0]).toLocaleDateString([], { month: "short", day: "numeric" }) + " (" + busiest[1] + ")" : "") });
  const cats = ["dns", "network", "device", "firewall", "identity", "apps", "ai"];
  const tl = chartCard("Timeline of what happened", timeline(d.timeline.rows, cats, { names: SHIELD }), { sample: d.timeline.sample, cls: "s8", size: "md", lead: "Orange events needed you; ink ones were handled." });
  const heat = chartCard("When you use AI", heatmap(Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0")), DAYS, d.ai_heat.cells, { xInterval: 5, unit: "requests" }),
    { sample: d.ai_heat.sample, cls: "s4", size: "md", lead: "Hour of day by weekday. Darker orange is busier." });
  const sparks = card("Last 30 days, per shield", opts({ cls: "s12", sub: "Small multiples on their own scales. The number is the 30-day total.", right: sd.sample ? sampleTag() : null }),
    h("div.grid.g6", Object.entries(sd.series).map(([k, v]) => h("div", { style: { padding: "4px 0" } },
      h("div.row", { style: { gap: "8px" } }, tile({ dns: "dns", network: "network", device: "laptop", firewall: "firewall", identity: "fingerprint", apps: "apps", ai: "shieldai" }[k] || "shield", "", "sm"),
        h("div", h("div.small.muted", SHIELD[k] || k), h("b.num", { style: { fontSize: "20px", fontWeight: 500 } }, compact(v.reduce((a, b) => a + b, 0))))),
      chart(sparkline(v), { size: "xs", label: (SHIELD[k] || k) + " trend" })))));
  const KIND = { NAME: "Names", EMAIL: "Emails", ADDR: "Addresses", ID: "ID numbers", SECRET: "Secrets and keys", PHONE: "Phone numbers", URL: "Private links", CARD: "Card numbers", CODE: "Internal code", AMT: "Amounts", DATE: "Dates", TERM: "Company terms" };
  const rows = d.ai_kinds.rows.slice(0, 8);
  const kOpt = bar(rows.map(([k]) => KIND[k] || k), [{ name: "Sealed", data: rows.map(([, v]) => v), color: C.ink }], { horizontal: true, log: true, fmt: compact });
  const sealed = chartCard("What the AI shield sealed", kOpt, { sample: d.ai_kinds.sample, cls: "s6", size: "tall", lead: "Log scale, so small counts stay visible." });
  const hosts = {};
  d.ai_flows.rows.forEach(([, host, , v]) => { hosts[host] = (hosts[host] || 0) + v; });
  const ht = Object.entries(hosts).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const services = chartCard("AI services used", bar(ht.map((x) => x[0]), [{ name: "Requests", data: ht.map((x) => x[1]), color: C.ink }], { horizontal: true, labelWidth: 150 }),
    { sample: d.ai_flows.sample, cls: "s6", size: "tall", lead: "Requests that went through the AI shield." });
  return [h("div.grid.g12", cal), h("div.grid.g12.mt", tl, heat), h("div.grid.g12.mt", sparks), h("div.grid.g12.mt", sealed, services)];
}

// ================================================================== predictive
/** Holt's linear trend: level and slope, smoothed. Returns the forecast for h steps ahead and an 80% band. */
export function holt(ys, a = 0.5, b = 0.3) {
  if (!ys.length) return null;
  let l = ys[0], t = ys.length > 1 ? ys[1] - ys[0] : 0;
  const res = [];
  for (let i = 1; i < ys.length; i++) {
    const pred = l + t, pl = l;
    res.push(ys[i] - pred);
    l = a * ys[i] + (1 - a) * (l + t);
    t = b * (l - pl) + (1 - b) * t;
  }
  const sd = res.length > 1 ? Math.sqrt(res.reduce((s, r) => s + r * r, 0) / (res.length - 1)) : 0;
  return { level: l, trend: t, sd, at: (k) => l + k * t, band: (k) => 1.28 * Math.max(sd, 1) * Math.sqrt(k) };
}
function daily(points) {
  // last value per calendar day
  const m = new Map();
  points.forEach(([t, v]) => { const k = new Date(t).toDateString(); m.set(k, [new Date(new Date(t).toDateString()).getTime(), v]); });
  return [...m.values()].sort((x, y) => x[0] - y[0]);
}
function predictTab(d, f, s, ctx) {
  const checks = s.checks || [];
  const by = Object.fromEntries(checks.map((c) => [c.id, c]));
  const sh = d.score_history;
  const dayPts = daily(sh.points);
  const enough = dayPts.length >= 3 && !sh.sample;
  const model = holt(dayPts.map((p) => p[1]), 0.5, enough ? 0.3 : 0);
  const now = Date.now(), raw = sh.points.length ? sh.points : [[now, s.score || 0]], last = raw[raw.length - 1];
  const measured = enough ? dayPts.slice(0, -1).concat([last]) : raw;
  const trend = enough ? Math.max(-6, Math.min(6, model.trend)) : 0;
  const fc = Array.from({ length: 7 }, (_, i) => {
    const k = i + 1, v = Math.max(0, Math.min(100, last[1] + trend * k)), band = Math.max(3, model ? model.band(k) : 3);
    return [last[0] + k * DAY, v, Math.max(0, v - band), Math.min(100, v + band)];
  });
  const f7 = fc[6];
  // expected blocks next week from the DNS shield's daily counts
  const dnsDays = (d.shield_days.series && d.shield_days.series.dns) || [];
  const dm = holt(dnsDays.slice(-21), 0.4, 0.15);
  const blocksNext = dm ? Math.max(0, Math.round(Array.from({ length: 7 }, (_, i) => Math.max(0, dm.at(i + 1))).reduce((a, b) => a + b, 0))) : 0;
  const blocksLast = dnsDays.slice(-7).reduce((a, b) => a + b, 0);
  // likely next issues, each with a reason taken from this Mac's own state
  const lan = (f.lan && f.lan.devices) || [];
  const reach = (f.listeners || []).filter((x) => x.exposure !== "loopback");
  const likely = [];
  const add = (c, p, reason) => { if (c) likely.push({ c, p: Math.round(Math.min(0.95, p) * 100), reason }); };
  if (by.os_updates && by.os_updates.state !== "pass") add(by.os_updates, by.auto_updates && by.auto_updates.state === "pass" ? 0.55 : 0.8, "Updates are already waiting (" + by.os_updates.value + "). Unpatched systems are the most common way in.");
  if (by.dns_shield && by.dns_shield.state !== "pass") add(by.dns_shield, 0.7, Math.max(blocksLast, blocksNext) ? "The shield is off, so about " + compact(Math.max(blocksLast, blocksNext)) + " tracker, scam and malware lookups a week would go through." : "The shield is off, so tracker, scam and malware lookups from every app go through unchecked.");
  if (by.firewall && by.firewall.state !== "pass" && reach.length) add(by.firewall, 0.6, reach.length + " ports answer other devices while the firewall is off.");
  if (by.lan_unknown && lan.length > 2) add(by.lan_unknown, by.lan_unknown.state === "pass" ? 0.35 : 0.6, lan.length + " devices share this network. New ones are flagged until you mark them as yours.");
  if (by.breach && by.breach.state !== "pass") add(by.breach, 0.45, "Your email has not been checked against known breaches yet.");
  checks.filter((c) => c.state === "warn" && !likely.some((x) => x.c.id === c.id)).forEach((c) => add(c, 0.3 + Math.min(0.3, c.weight * 0.03), "Already worth a look: " + c.value + "."));
  if (by.disk_encryption && by.disk_encryption.state === "fail") add(by.disk_encryption, 0.4, "If this Mac is lost next week, every file on it is readable.");
  likely.sort((a, b) => b.p - a.p);
  const fails = checks.filter((c) => c.state === "fail");
  const parts = [
    { label: "Open checks", value: Math.min(100, fails.reduce((a, c) => a + c.weight, 0) * 2.2), why: fails.length + " need you now" },
    { label: "Score trend", value: trend < -0.5 ? 70 : trend > 0.5 ? 10 : 30, why: !enough ? "Too little history to see a trend" : trend > 0.5 ? "Rising" : trend < -0.5 ? "Falling" : "Flat" },
    { label: "Exposure", value: Math.min(100, reach.length * 8 + (by.firewall && by.firewall.state !== "pass" ? 30 : 0)), why: reach.length + " reachable ports" + (by.firewall && by.firewall.state !== "pass" ? ", firewall off" : "") },
    { label: "Unfiltered web", value: by.dns_shield && by.dns_shield.state !== "pass" ? 70 : 10, why: by.dns_shield && by.dns_shield.state !== "pass" ? "DNS shield off" : "DNS shield on" },
  ];
  const risk = Math.round(parts.reduce((a, p) => a + p.value, 0) / parts.length);
  const word = risk >= 55 ? "High" : risk >= 30 ? "Medium" : "Low";

  const honest = h("div.note", icon("forecast"), h("div", h("b", "A forecast, not a promise. "),
    enough ? "The score line uses Holt's linear trend over " + dayPts.length + " days of this Mac's scans, with an 80% band. Issue chances are estimates from the checks below."
      : "This Mac has " + (sh.sample ? "no" : dayPts.length + " day" + (dayPts.length === 1 ? "" : "s") + " of") + " history, so the score forecast assumes no trend and the band shows ordinary scan-to-scan swing. It sharpens after three days."));
  const stats = h("div.grid.g4.mt",
    statCard({ label: "Risk next week", icon: "alert", value: word, need: risk >= 30, hint: "Estimate from four signals below" }),
    statCard({ label: "Score in 7 days", icon: "forecast", value: Math.round(f7[1]), unit: "/ 100", need: f7[1] < 60, spark: dayPts.map((p) => p[1]).concat(fc.map((p) => p[1])),
      hint: "Likely " + Math.round(f7[2]) + "–" + Math.round(f7[3]) + " if nothing changes" }),
    statCard({ label: "Blocks expected next week", icon: "dns", value: compact(blocksNext), spark: dnsDays.slice(-21), sample: d.shield_days.sample,
      delta: blocksLast ? delta(Math.abs(pctDelta(blocksNext, blocksLast)) + "%", true, Math.sign(blocksNext - blocksLast)) : null, hint: blocksLast ? "vs last week" : "From the last three weeks" }),
    statCard({ label: "Likely new issues", icon: "bell", value: likely.filter((x) => x.p >= 50).length, need: likely.some((x) => x.p >= 50), hint: "With a 50% chance or more" }));
  const fcCard = chartCard("Security score, next 7 days", forecast(measured, fc, { min: 0, max: 100, target: 80, targetLabel: "Protected (80)", name: "Measured", unit: "" }),
    { cls: "s8", size: "md", sample: sh.sample, lead: "Ink is measured. The dashed orange line is the forecast; the shaded band is where it will likely land.",
      foot: h("div.legend.mt-s", h("span", h("i", { style: { background: "var(--ink)" } }), "Measured"), h("span", h("i.dash"), "Forecast"), h("span", h("i", { style: { background: "rgba(255,90,31,.18)" } }), "Likely range")) });
  const riskCard = card("Risk next week", opts({ cls: "s4", sub: "Four signals, each from this Mac's current state" }),
    h("div.row", h("div.risk-word" + (risk >= 30 ? ".need" : ""), word), h("span.sp"), h("span.muted.small", risk + " / 100")),
    h("div.col.mt", { style: { gap: "14px" } }, parts.map((p) => h("div", h("div.row", h("b", { style: { fontWeight: 500, fontSize: "13px" } }, p.label), h("span.sp"), h("span.small.muted", p.why)),
      h("div.meter" + (p.value >= 50 ? ".need" : ""), h("i", { style: { width: Math.max(3, p.value) + "%" } }))))));
  const next = card("Most likely next issues", opts({ cls: "s7", sub: "Chance it needs you within a week, and why" }),
    likely.length ? h("div.list.pred-list", likely.slice(0, 6).map((x) => h("div.li", checkTile(x.c),
      h("div.t", h("b", x.c.title), h("span", { style: { whiteSpace: "normal" } }, x.reason)),
      h("div.p", "~" + x.p + "%", h("small", x.p >= 60 ? "likely" : x.p >= 40 ? "possible" : "unlikely")),
      fixButton(x.c, ctx, { short: true }) || h("span", { style: { width: "52px" } })))) : empty("shield", "Nothing on the horizon", "Every check passes and nothing is trending down."));
  const dnsFc = dm && dnsDays.some((x) => x > 0) ? chartCard("DNS blocks, next 7 days", forecast(d.shield_days.days.slice(-21).map((x, i) => [Date.parse(x), dnsDays.slice(-21)[i]]),
    Array.from({ length: 7 }, (_, i) => { const t = Date.parse(d.shield_days.days[d.shield_days.days.length - 1]) + (i + 1) * DAY; const v = Math.max(0, dm.at(i + 1)); const b = dm.band(i + 1); return [t, v, Math.max(0, v - b), v + b]; }),
    { min: 0, name: "Blocked" }), { cls: "s5", size: "md", sample: d.shield_days.sample, lead: "Daily blocks with the same trend model." })
    : card("DNS blocks, next 7 days", opts({ cls: "s5" }), empty("dns", "No blocks to forecast yet", "Once the DNS shield is on and blocking, this shows the week ahead."));
  return [honest, stats, h("div.grid.g12.mt", fcCard, riskCard), h("div.grid.g12.mt", next, dnsFc)];
}
