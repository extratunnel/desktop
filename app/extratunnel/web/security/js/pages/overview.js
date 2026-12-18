// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Overview: the readiness ring, the live radar, what to fix next, four stat cards, areas at a glance, the live feed.
import { h, clear, icon, ring, ago, chip, n, compact, card, opts, empty, hbars, delta, tile, scoreWord, sampleTag } from "../ui.js";
import { get, post } from "../api.js";
import { chart, sparkline, line, C, disposeAll } from "../charts.js";
import { checkRow, checkDrawer, feed, radarEvents } from "../widgets.js";
import { liveRadar } from "../radar.js";

const AREAS = [["device", "Device", "laptop", "device"], ["network", "Network", "network", "network"], ["apps", "Apps", "apps", "apps"],
  ["identity", "Identity", "fingerprint", "identity"], ["ai", "AI", "shieldai", "ai"]];

/** A KaDeep-style stat card: tile, label, a big number, a delta chip and a sparkline. */
export function statCard(o) {
  return h("section.card.stat" + (o.onClick ? ".click" : ""), { onclick: o.onClick || null },
    h("div.top-row", tile(o.icon, o.need ? "need" : "", "sm"), h("span", o.label)),
    h("div.vals", h("div.v", o.value, o.unit ? h("small", o.unit) : null),
      o.spark && o.spark.length > 2 ? h("div.spk", chart(sparkline(o.spark, o.need ? C.orange : C.ink), { size: "xs", label: o.label + " trend" })) : null),
    h("div.foot", o.delta || null, h("span", o.hint || ""), o.sample ? h("span.sp") : null, o.sample ? sampleTag() : null));
}
export function pctDelta(now, before) {
  if (before === null || before === undefined || !isFinite(before)) return null;
  if (before === 0) return now === 0 ? 0 : 100;
  return Math.round(100 * (now - before) / Math.abs(before));
}

export async function render(root, ctx) {
  const scan = h("button.btn", { type: "button", onclick: async () => {
    scan.classList.add("busy");
    try { await post("/api/sec/scan", {}); } catch (e) { /* the next refresh shows it */ }
    setTimeout(async () => { await ctx.refresh(); scan.classList.remove("busy"); draw(ctx.state.summary, true); }, 6000);
  } }, icon("refresh"), "Scan again");
  ctx.setTop("Overview", "This Mac, its network and what leaves it", scan);
  let ins = null;
  get("/api/sec/insights").then((r) => { ins = r; draw(ctx.state.summary, true); }).catch(() => {});
  const fd = feed();

  // the radar lives for as long as the screen does; draw() only moves it
  const radar = liveRadar({ onClick: (b) => b.check ? checkDrawer(b.check, ctx) : ctx.go(b.sector === "Web" || b.sector === "Network" ? "network" : b.sector === "AI" ? "ai" : b.sector === "Apps" ? "apps" : b.sector === "Identity" ? "identity" : "overview") });
  const blipList = h("div.blips");
  const radarCount = h("span.chip");
  async function loadRadar() {
    const s = ctx.state.summary;
    if (!s) return;
    const ev = await radarEvents(s);
    radar.set(ev);
    radarCount.textContent = ev.length + (ev.length === 1 ? " event" : " events");
    clear(blipList, ev.length ? ev.slice(0, 6).map((b) => h("div.bl", h("i" + (b.need ? ".need" : "")), h("div.t", h("b", b.title), h("span", b.sector + " · " + b.when)))) :
      empty(null, "All quiet", "Blocks, new devices and failed checks appear here and on the radar."));
  }
  loadRadar();
  const rt = setInterval(() => { if (!document.hidden) loadRadar(); }, 10000);

  let sig = "";
  function draw(s, force) {
    if (!s) return;
    const now = JSON.stringify([s.score, s.ready, (s.checks || []).map((c) => c.state + c.value), !!ins, s.shield.list_size]);
    if (!force && now === sig) return;
    sig = now;
    disposeAll();
    const checks = s.checks || [];
    const by = Object.fromEntries(checks.map((c) => [c.id, c]));
    const look = (s.counts.warn || 0), needs = (s.counts.fail || 0);

    // ---- readiness ring: the number centred and big, the words below the ring
    const ringCard = h("section.card.ring-card",
      ring(s.ready ? s.score : 0, { pending: !s.ready, aria: "Security score" }),
      h("div.ring-cap", h("b", scoreWord(s)), h("span", "Security score out of 100")),
      h("div.split", h("div", h("b", s.counts.pass || 0), h("span", "Passing")), h("div", h("b", look), h("span", "To review")),
        h("div" + (needs ? ".need" : ""), h("b", needs), h("span", "Need you"))));

    // ---- live radar
    const radarCard = h("section.card.radar-card",
      h("div.hd", h("div.tt", h("h3", h("i.dot.live"), "Live radar"), h("p", "Real events, by area. Closer to the centre is more recent.")), h("div.r", radarCount)),
      h("div.body", radar.el, blipList));

    // ---- fix next
    const fixes = (s.fix_next || []).slice(0, 5);
    const fixCard = card("Fix next", opts({ cls: "fix-card", sub: "Biggest gain first", right: needs ? chip(needs + " need you", "need") : chip("All clear", "ok") }),
      fixes.length ? h("div.list", fixes.map((c) => checkRow(c, ctx, { detail: false, short: true }))) :
        empty("shield", "Nothing to fix", "Every check passes. ExtraTunnel keeps watching."),
      h("div.ft", h("span.small.dim", "Checked " + ago(s.parts && s.parts.system && s.parts.system.ts)), h("span.sp"),
        h("a.link", { href: "/security/insights" }, "All " + checks.length + " checks", icon("arrow"))));

    // ---- stat cards
    const hist = ins && ins.score_history;
    const pts = hist ? hist.points : [];
    const weekAgo = Date.now() - 7 * 86400000;
    const before = pts.length ? (pts.find((p) => p[0] >= weekAgo) || pts[0])[1] : null;
    const scoreD = s.ready && before !== null ? s.score - before : null;
    const runs = ins ? ins.check_runs.rows : [];
    const passD = runs.length > 1 ? (s.counts.pass || 0) - runs[0][1] : null;
    const sd = ins ? ins.shield_days : null;
    const dnsDays = sd && sd.series && sd.series.dns ? sd.series.dns : [];
    const wk = (arr, k) => arr.slice(arr.length - 7 * (k + 1), arr.length - 7 * k).reduce((a, b) => a + b, 0);
    const dnsWeek = wk(dnsDays, 0), dnsPrev = wk(dnsDays, 1);
    const ai = ins ? ins.ai_days : null;
    const sealedDays = ai ? ai.rows.map((r) => r[1] || 0) : [];
    const sealedWeek = wk(sealedDays, 0), sealedPrev = wk(sealedDays, 1);
    const dpct = (a, b) => { const p = pctDelta(a, b); return p === null ? null : (p > 0 ? "+" : "") + p + "%"; };
    const stats = h("div.grid.g4.mt",
      statCard({ label: "Security score", icon: "shield", value: s.ready ? s.score : "–", unit: "/ 100", need: s.ready && s.score < 60, spark: pts.slice(-40).map((p) => p[1]),
        delta: scoreD === null ? null : delta((scoreD > 0 ? "+" : "") + scoreD + " pts", scoreD >= 0, Math.sign(scoreD)), hint: scoreD === null ? "Building history" : "vs a week ago",
        onClick: () => ctx.go("insights") }),
      statCard({ label: "Checks passing", icon: "check", value: s.counts.pass || 0, unit: "of " + checks.length, spark: runs.slice(-30).map((r) => r[1]),
        delta: passD === null ? null : delta((passD > 0 ? "+" : "") + passD, passD >= 0, Math.sign(passD)), hint: passD === null ? "" : "since the first scan",
        onClick: () => ctx.go("insights") }),
      statCard({ label: "Blocked by the DNS shield", icon: "dns", value: compact(dnsWeek), unit: "this week", spark: dnsDays.slice(-30), sample: sd && sd.sample,
        need: !s.shield.system_on,
        delta: dpct(dnsWeek, dnsPrev) ? delta(dpct(dnsWeek, dnsPrev), true, Math.sign(dnsWeek - dnsPrev)) : null,
        hint: s.shield.system_on ? "vs last week" : "Shield is off", onClick: () => ctx.go("network") }),
      statCard({ label: "Private items sealed", icon: "shieldai", value: compact(sealedWeek), unit: "this week", spark: sealedDays.slice(-30), sample: ai && ai.sample,
        need: by.ai_shield && by.ai_shield.state === "fail",
        delta: dpct(sealedWeek, sealedPrev) ? delta(dpct(sealedWeek, sealedPrev), true, Math.sign(sealedWeek - sealedPrev)) : null,
        hint: by.ai_shield && by.ai_shield.state === "pass" ? "vs last week" : "AI shield is off", onClick: () => ctx.go("ai") }));

    // ---- areas at a glance: labelled horizontal bars, target tick at 80
    const areas = card("Areas at a glance", opts({ cls: "s4", sub: "Score per area. The tick marks 80, where an area counts as protected." }),
      hbars(AREAS.map(([k, label, ic, page]) => ({ label, icon: ic, value: s.by_category[k] ?? 0, target: 80, need: (s.by_category[k] ?? 0) < 60,
        onClick: () => ctx.go(page), title: label + ": " + (s.by_category[k] ?? 0) + " of 100. Open " + label + "." }))),
      h("div.ft", h("span.legend", h("span", h("i", { style: { background: "var(--ink)" } }), "60 and up"), h("span", h("i", { style: { background: "var(--orange)" } }), "Under 60"))));

    // ---- score over time
    const scoreLine = hist ? card("Score over time", opts({ cls: "s8", sub: hist.sample ? "Example data until this Mac has its own history" : "Every scan since ExtraTunnel started on this Mac",
      right: hist.sample ? sampleTag() : h("a.link", { href: "/security/insights#predict" }, "Forecast", icon("arrow")) }),
    chart(line([{ name: "Score", data: hist.points, color: C.ink, area: true }], { min: 0, max: 100, unit: "points" }), { size: "md", label: "Security score over time" })) :
      card("Score over time", opts({ cls: "s8" }), empty("chart", "Loading history", ""));

    // ---- this Mac, and the live feed
    const device = s.device || {};
    const facts = card("This Mac", opts({ cls: "s5 click-hd", right: h("a", { href: "/security/device", title: "All details of this Mac", "aria-label": "All details of this Mac" }, tile("laptop", "on", "sm")) }),
      h("dl.facts", h("dt", "Name"), h("dd", device.name || "–"), h("dt", "System"), h("dd", (device.os || "–") + (device.build ? " (" + device.build + ")" : "")),
        h("dt", "Hardware"), h("dd", [device.model, device.chip].filter(Boolean).join(" · ") || "–"),
        h("dt", "DNS shield"), h("dd", s.shield.system_on ? "On, every app" : s.shield.listening ? "Ready, not in use" : "Stopped"),
        h("dt", "Threat list"), h("dd", n(s.shield.list_size) + " domains"),
        h("dt", "Account"), h("dd", s.account.mode === "cloud" ? "Signed in" : "Offline, local only")),
      h("div.ft", h("a.btn.sm.dark", { href: "/security/device" }, icon("laptop"), "All details"), h("a.btn.sm", { href: "/security/compliance" }, icon("globe"), "Law readiness"),
        h("a.btn.sm", { href: "/security/receipts" }, icon("receipt"), "Receipts")));
    const feedCard = card("Live feed", opts({ cls: "s7", sub: "Blocks, fixes and new devices as they happen", right: h("i.dot.live") }), fd);

    clear(root,
      h("div.grid.g12", h("div.s3", { style: { display: "flex" } }, ringCard), h("div.s6", { style: { display: "flex" } }, radarCard), h("div.s3", { style: { display: "flex" } }, fixCard)),
      stats,
      h("div.grid.g12.mt", areas, scoreLine),
      h("div.grid.g12.mt", feedCard, facts));
    [ringCard, radarCard, fixCard].forEach((c) => { c.style.flex = "1"; });
  }
  draw(ctx.state.summary);
  const off = ctx.onSummary((s) => { if (!document.querySelector(".drawer")) draw(s); });
  return () => { off(); fd.stop(); radar.stop(); clearInterval(rt); };
}
