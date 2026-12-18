// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Apache ECharts (vendored in /security/vendor, Apache-2.0), themed with the brand: ink, one orange, greys.
// One builder per chart type the screens use. Every chart is drawn when its box scrolls into view and disposed
// when the screen changes. Axes are 12px, labels sit on the marks where they fit, every chart has a tooltip.
import { h, sampleTag } from "./ui.js";

const E = window.echarts;
function css(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
export function dark() { return document.documentElement.dataset.theme === "dark"; }
export const ORANGE = "#FF5A1F";
/** Colours read from the live theme. Ink means fine, orange means needs you; greys for the rest. */
export const C = {
  orange: ORANGE, orange45: "rgba(255,90,31,.45)", orange20: "rgba(255,90,31,.2)",
  get ink() { return css("--ink") || "#0F0F10"; }, get muted() { return css("--muted"); }, get dim() { return css("--dim"); },
  get g1() { return css("--grey-1") || "#9A9A9F"; }, get g2() { return css("--grey-2") || "#C9C6BE"; },
  get surface() { return css("--surface"); }, get surface2() { return css("--surface-2"); }, get grid() { return css("--grid"); },
  get line() { return css("--line"); }, get block() { return dark() ? "#3A3A3A" : css("--ink") || "#0F0F10"; }, get green() { return css("--green"); }, amber: "#F2A516",
};
/** series colours, in the order APP_DESIGN gives: orange, ink, then greys, then orange at 45% */
export function palette() { return [C.orange, C.ink, C.g1, C.g2, C.orange45, C.dim]; }
let active = [];

function theme() {
  const ink = C.ink, muted = C.muted, grid = C.grid, line = css("--line-2");
  const axis = { axisLine: { lineStyle: { color: line } }, axisTick: { show: false }, axisLabel: { color: muted, fontSize: 12 },
    splitLine: { lineStyle: { color: grid } }, nameTextStyle: { color: muted, fontSize: 12 } };
  return {
    color: palette(), backgroundColor: "transparent",
    textStyle: { fontFamily: "Inter, system-ui, sans-serif", color: muted, fontSize: 12 },
    title: { textStyle: { color: ink } },
    legend: { textStyle: { color: muted, fontSize: 12 }, icon: "roundRect", itemWidth: 10, itemHeight: 10, itemGap: 16 },
    tooltip: { backgroundColor: C.surface, borderColor: line, borderWidth: 1, padding: [8, 12],
      textStyle: { color: ink, fontSize: 12.5 }, extraCssText: "border-radius:10px;box-shadow:0 12px 32px rgba(0,0,0,.14);" },
    categoryAxis: axis, valueAxis: { ...axis, axisLine: { show: false } }, timeAxis: axis, logAxis: { ...axis, axisLine: { show: false } },
    grid: { left: 8, right: 12, top: 26, bottom: 4, containLabel: true },
    radar: { axisName: { color: muted, fontSize: 12 }, splitLine: { lineStyle: { color: grid } }, splitArea: { show: false }, axisLine: { lineStyle: { color: grid } } },
  };
}
let themeKey = null;
function ensureTheme() {
  const k = dark() ? "et-dark" : "et-light";
  if (themeKey !== k) { E.registerTheme(k, theme()); themeKey = k; }
  return k;
}
window.addEventListener("et-theme", () => { themeKey = null; });

const io = new IntersectionObserver((entries) => {
  for (const e of entries) {
    if (e.isIntersecting && e.target.__pending) { const fn = e.target.__pending; e.target.__pending = null; io.unobserve(e.target); fn(); }
  }
}, { rootMargin: "200px" });

/** A chart box: the element is returned at once; the chart is drawn when it scrolls into view. */
export function chart(option, opts = {}) {
  const el = h("div.chart" + (opts.size ? "." + opts.size : ""), { style: opts.height ? { height: opts.height + "px" } : null, role: "img", "aria-label": opts.label || "Chart" });
  el.__pending = () => {
    const inst = E.init(el, ensureTheme(), { renderer: opts.svg ? "svg" : "canvas" });
    const opt = typeof option === "function" ? option() : option;
    fitGeo(opt, el);
    inst.setOption(opt);
    if ((opt.geo && opt.geo.fit) || (opt.series || []).some((x) => x.fit)) inst.__refit = () => { fitGeo(opt, el); inst.setOption(opt); };
    if (opts.onClick) inst.on("click", opts.onClick);
    el.__chart = inst;
    active.push(inst);
    if (opts.ready) opts.ready(inst);
  };
  io.observe(el);
  return el;
}
/** A KaDeep-style chart card: title, one-line subtitle, the chart, an optional footer. One idea per card. */
export function chartCard(title, option, opts = {}) {
  return h("section.card" + (opts.cls ? "." + opts.cls.split(" ").join(".") : ""),
    h("div.hd", h("div.tt", h("h3", title), opts.lead ? h("p", opts.lead) : null), h("div.r", opts.right || null, opts.sample ? sampleTag() : null)),
    chart(option, opts), opts.foot || null);
}
const MAP_ASPECT = 360 / 138;
function fitGeo(opt, el) { [opt.geo, ...(opt.series || []).filter((x) => x.type === "map")].forEach((g) => fitOne(g, el)); }
function fitOne(g, el) {
  if (!g || !g.fit) return;
  const w = el.clientWidth || 800, hgt = el.clientHeight || 400;
  const k = g.fitScale || 1, dy = g.fitShift || 0;
  let mw, mh;
  if ((g.fit === "contain") === (w / hgt > MAP_ASPECT)) { mh = hgt * k; mw = mh * MAP_ASPECT; } else { mw = w * k; mh = mw / MAP_ASPECT; }
  g.left = (w - mw) / 2; g.right = (w - mw) / 2; g.top = (hgt - mh) / 2 + dy * hgt; g.bottom = (hgt - mh) / 2 - dy * hgt;
}
export function disposeAll() { active.forEach((c) => { try { c.dispose(); } catch (e) { /* gone */ } }); active = []; }
window.addEventListener("resize", () => active.forEach((c) => { try { c.resize(); if (c.__refit) c.__refit(); } catch (e) { /* gone */ } }));
export function resizeAll() { active.forEach((c) => { try { c.resize(); if (c.__refit) c.__refit(); } catch (e) { /* gone */ } }); }

// ---------------------------------------------------------------------------------------- helpers
const tip = (extra) => Object.assign({ trigger: "axis", axisPointer: { type: "line", lineStyle: { color: css("--line-2"), width: 1 } } }, extra || {});
const fade = (col, a = 0.18) => new E.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: alpha(col, a) }, { offset: 1, color: alpha(col, 0) }]);
export function alpha(col, a) {
  if (col.startsWith("rgba")) return col.replace(/[\d.]+\)$/, a + ")");
  const v = parseInt(col.slice(1), 16);
  return `rgba(${(v >> 16) & 255},${(v >> 8) & 255},${v & 255},${a})`;
}
export const hexA = alpha;
const fmtDay = (v) => new Date(v).toLocaleDateString([], { month: "short", day: "numeric" });
const fmtClock = (v) => { const d = new Date(v); return d.getHours() + ":" + String(d.getMinutes()).padStart(2, "0"); };
const endLabel = (s, show) => show ? { show: true, formatter: s.name, color: s.color, fontSize: 12, fontWeight: 500, distance: 6 } : undefined;

// ---------------------------------------------------------------------------------------- builders
/** Lines and areas. series: [{name, data:[[t,v]], color, area, dashed}]. Lines are named at their end, not in a legend. */
export function line(series, o = {}) {
  let lo = Infinity, hi = -Infinity;
  series.forEach((s) => (s.data || []).forEach((p) => { if (Array.isArray(p)) { lo = Math.min(lo, p[0]); hi = Math.max(hi, p[0]); } }));
  const short = o.hours || (hi - lo < 2 * 86400000 && hi > lo);
  const named = series.length > 1 && o.endLabels !== false;
  return {
    tooltip: tip({ valueFormatter: o.unit ? (v) => (v === null || v === undefined ? "–" : Math.round(v * 10) / 10 + " " + o.unit) : undefined }),
    legend: { show: false },
    grid: { left: 4, right: named ? 78 : 14, top: 14, bottom: 2, containLabel: true },
    xAxis: { type: o.x || "time", boundaryGap: o.x === "category" ? !!o.bars : false, data: o.cats,
      axisLabel: o.x === "time" || !o.x ? { formatter: short ? fmtClock : fmtDay, hideOverlap: true, showMaxLabel: named ? false : undefined } : { hideOverlap: true } },
    yAxis: { type: "value", min: o.min, max: o.max, splitNumber: 4, interval: o.max === 100 && !o.min ? 25 : undefined },
    series: series.map((s, i) => {
      const col = s.color || palette()[i % 6];
      return {
        type: "line", name: s.name, data: s.data, smooth: o.step ? false : o.smooth !== false ? 0.3 : false, step: o.step ? "end" : false,
        showSymbol: false, symbolSize: 6, stack: o.stack ? "all" : undefined, connectNulls: true,
        lineStyle: { width: s.width || 2, type: s.dashed ? "dashed" : "solid", color: col }, itemStyle: { color: col },
        areaStyle: o.area || s.area ? { color: o.stack ? alpha(col, 0.85) : fade(col, s.areaAlpha || 0.16) } : undefined,
        endLabel: endLabel({ name: s.name, color: col }, named), labelLayout: named ? { moveOverlap: "shiftY" } : undefined, emphasis: { focus: "series" }, animationDuration: 800,
      };
    }),
  };
}
export function sparkline(values, color) {
  const col = color || C.ink;
  return { grid: { left: 1, right: 1, top: 3, bottom: 2, containLabel: false }, xAxis: { type: "category", show: false, data: values.map((_, i) => i), boundaryGap: false },
    yAxis: { type: "value", show: false, min: (v) => v.min - (v.max - v.min) * 0.15 - 0.01, max: (v) => (v.max === v.min ? v.max + 1 : v.max) }, tooltip: { show: false },
    series: [{ type: "line", data: values, smooth: 0.35, showSymbol: false, lineStyle: { width: 1.6, color: col }, areaStyle: { color: fade(col, 0.16) }, silent: true, animation: false }] };
}
/** Bars. Horizontal bars carry their value at the end of the bar. */
export function bar(cats, series, o = {}) {
  const horiz = !!o.horizontal;
  const cat = { type: "category", data: cats, inverse: horiz,
    axisLabel: { hideOverlap: !horiz, width: o.labelWidth || 130, overflow: "truncate", interval: horiz ? 0 : "auto", color: horiz ? C.ink : undefined, fontSize: horiz ? 12.5 : 12 },
    axisLine: horiz ? { show: false } : undefined };
  const val = { type: o.log ? "log" : "value", splitNumber: 4, min: o.log ? 1 : undefined, show: !(horiz && o.labels !== false && series.length === 1) };
  const multi = series.length > 1;
  return {
    tooltip: tip({ axisPointer: { type: "shadow", shadowStyle: { color: alpha(C.g1, 0.12) } } }),
    legend: multi ? { top: 0, left: 0 } : { show: false },
    grid: { left: horiz ? 12 : 4, right: horiz ? 48 : 10, top: multi ? 34 : 10, bottom: 2, containLabel: true },
    xAxis: horiz ? val : cat, yAxis: horiz ? cat : val,
    series: series.map((s, i) => ({
      type: "bar", name: s.name, data: s.data, stack: o.stack ? "all" : undefined, barMaxWidth: o.barWidth || (horiz ? 14 : 28), barGap: "30%", barCategoryGap: o.gap || "38%",
      itemStyle: { color: s.color || palette()[i % 6], borderRadius: o.stack ? (i === series.length - 1 ? (horiz ? [0, 4, 4, 0] : [4, 4, 0, 0]) : 0) : horiz ? [0, 5, 5, 0] : [5, 5, 0, 0] },
      label: (o.labels !== false && horiz && !o.stack) || o.labels ? { show: true, position: horiz ? "right" : "top", color: C.ink, fontSize: 12, fontWeight: 500,
        formatter: o.fmt ? (p) => o.fmt(p.value) : undefined } : undefined,
      showBackground: !!o.track, backgroundStyle: { color: C.surface2, borderRadius: 5 },
      emphasis: { focus: "series" },
    })),
  };
}
/** Donut or pie. Slices are labelled outside with their share; the total sits in the middle. */
export function pie(data, o = {}) {
  const total = data.reduce((a, d) => a + (d.value || 0), 0) || 1;
  const solo = data.filter((d) => d.value > 0).length <= 1;
  return {
    tooltip: { trigger: "item", formatter: (p) => `${p.name}<br><b>${p.value.toLocaleString()}</b> · ${Math.round(p.percent)}%` },
    legend: o.legend ? { orient: "vertical", right: 0, top: "middle", type: "scroll" } : { show: false },
    title: o.donut ? { text: o.center || "", subtext: o.centerSub || "", left: o.legend ? "37%" : "49%", top: "41%", textAlign: "center",
      textStyle: { fontSize: 24, fontWeight: 500, color: C.ink }, subtextStyle: { fontSize: 12, color: C.muted }, itemGap: 2 } : undefined,
    series: [{
      type: "pie", radius: o.donut ? ["54%", "74%"] : ["0%", "72%"], center: [o.legend ? "38%" : "50%", "50%"],
      avoidLabelOverlap: true, padAngle: o.donut && !solo ? 1.5 : 0, minAngle: 3, minShowLabelAngle: 7,
      itemStyle: { borderRadius: o.donut ? 4 : 2, borderColor: C.surface, borderWidth: o.donut ? 0 : 2 },
      label: o.legend || (solo && o.donut) ? { show: false } : { show: true, color: C.ink, fontSize: 12, formatter: (p) => `{n|${p.name}}\n{p|${Math.round(100 * p.value / total)}%}`,
        rich: { n: { color: C.muted, fontSize: 12, lineHeight: 16 }, p: { color: C.ink, fontSize: 13, fontWeight: 500, lineHeight: 16 } } },
      labelLine: { length: 14, length2: 12, lineStyle: { color: css("--line-2") } },
      emphasis: { scale: true, scaleSize: 4 },
      data: data.map((d, i) => ({ ...d, itemStyle: { color: d.color || palette()[i % 6], ...(d.itemStyle || {}) } })),
    }],
  };
}
export function radar(indicators, series) {
  return { tooltip: {}, legend: { show: false },
    radar: { indicator: indicators, radius: "62%", center: ["50%", "52%"], splitNumber: 4, shape: "polygon", axisName: { color: C.ink, fontSize: 12.5 } },
    series: [{ type: "radar", symbol: "circle", symbolSize: 6,
      data: series.map((s, i) => ({ name: s.name, value: s.value, lineStyle: { color: s.color || palette()[i], width: 2, type: s.dashed ? "dashed" : "solid" },
        itemStyle: { color: s.color || palette()[i] }, areaStyle: s.dashed ? undefined : { color: alpha(s.color || palette()[i], 0.12) },
        label: s.labels ? { show: true, color: C.ink, fontSize: 12, fontWeight: 500 } : undefined })) }] };
}
export function calendar(rows, o = {}) {
  const end = new Date(), start = new Date(Date.now() - 364 * 86400000);
  const max = Math.max(4, ...rows.map((r) => r[1]));
  return { tooltip: { formatter: (p) => `${new Date(p.value[0]).toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" })}<br><b>${p.value[1]}</b> ${o.unit || "events"}` },
    visualMap: { show: false, min: 0, max, inRange: { color: [C.surface2, alpha(ORANGE, 0.35), ORANGE] } },
    calendar: { range: [start.toISOString().slice(0, 10), end.toISOString().slice(0, 10)], cellSize: ["auto", 14], left: 34, right: 6, top: 24, bottom: 4,
      splitLine: { show: false }, itemStyle: { color: C.surface2, borderColor: C.surface, borderWidth: 3 },
      dayLabel: { color: C.muted, fontSize: 12, firstDay: 1, nameMap: ["", "Mon", "", "Wed", "", "Fri", ""] },
      monthLabel: { color: C.muted, fontSize: 12 }, yearLabel: { show: false } },
    series: [{ type: "heatmap", coordinateSystem: "calendar", data: rows, itemStyle: { borderRadius: 3 } }] };
}
export function heatmap(xcats, ycats, cells, o = {}) {
  const max = Math.max(1, ...cells.map((c) => c[2]));
  return { tooltip: { formatter: (p) => `${ycats[p.value[1]]} ${xcats[p.value[0]]}:00<br><b>${p.value[2]}</b> ${o.unit || ""}` },
    grid: { left: 4, right: 6, top: 6, bottom: 4, containLabel: true },
    xAxis: { type: "category", data: xcats, splitArea: { show: false }, axisLine: { show: false }, axisLabel: { interval: o.xInterval ?? 2 } },
    yAxis: { type: "category", data: ycats, inverse: true, splitArea: { show: false }, axisLine: { show: false } },
    visualMap: { show: false, min: 0, max, inRange: { color: [C.surface2, alpha(ORANGE, 0.4), ORANGE] } },
    series: [{ type: "heatmap", data: cells, itemStyle: { borderRadius: 3, borderColor: C.surface, borderWidth: 2 }, emphasis: { itemStyle: { borderColor: C.ink } } }] };
}
export function treemap(data, o = {}) {
  return { tooltip: { formatter: (p) => `${p.name}<br><b>${o.fmt ? o.fmt(p.value) : p.value}</b>` },
    series: [{ type: "treemap", data, roam: false, nodeClick: o.drill ? "zoomToNode" : false, breadcrumb: { show: !!o.drill, bottom: 0, itemStyle: { color: C.surface2 }, textStyle: { color: C.muted } },
      width: "100%", height: o.drill ? "88%" : "100%", top: 0, left: 0,
      label: { fontSize: 12, fontWeight: 500, overflow: "truncate", color: "#FFFFFF" }, upperLabel: { show: !!o.upper, height: 22, color: C.ink, fontSize: 12, fontWeight: 500 },
      itemStyle: { borderColor: C.surface, borderWidth: 2, gapWidth: 2, borderRadius: 6 },
      levels: [{ itemStyle: { borderWidth: 0, gapWidth: 4 }, upperLabel: { show: !!o.upper } }, { itemStyle: { gapWidth: 2, borderRadius: 5 } }] }] };
}
export function sunburst(data) {
  return { tooltip: { trigger: "item", formatter: (p) => `${p.treePathInfo.slice(1).map((x) => x.name).join(" · ")}` },
    series: [{ type: "sunburst", data, radius: ["16%", "92%"], sort: undefined, nodeClick: "rootToNode",
      itemStyle: { borderColor: C.surface, borderWidth: 2, borderRadius: 4 },
      label: { color: "#fff", fontSize: 12, minAngle: 14, overflow: "truncate", width: 80, rotate: 0 },
      levels: [{}, { label: { fontWeight: 500 } }, { label: { fontSize: 11.5 } }, { label: { show: false } }] }] };
}
export function sankey(nodes, links) {
  return { tooltip: { trigger: "item", formatter: (p) => p.dataType === "edge" ? `${p.data.source} → ${p.data.target}<br><b>${p.data.value.toLocaleString()}</b>` : `<b>${p.name}</b>` },
    series: [{ type: "sankey", data: nodes, links, left: 4, right: 120, top: 8, bottom: 8, nodeGap: 14, nodeWidth: 10, draggable: false,
      emphasis: { focus: "adjacency" }, lineStyle: { color: "source", curveness: 0.5, opacity: 0.22 },
      label: { color: C.ink, fontSize: 12.5, fontWeight: 500, width: 112, overflow: "truncate" }, itemStyle: { borderWidth: 0, borderRadius: 2 } }] };
}
export function scatter(points, o = {}) {
  return { tooltip: { trigger: "item", formatter: o.tip || ((p) => p.data.name || p.value.join(", ")) },
    grid: { left: o.yName ? 26 : 6, right: 28, top: o.groups && o.groups.length > 1 ? 34 : 16, bottom: o.xName ? 26 : 4, containLabel: true },
    xAxis: { type: o.xType || "value", name: o.xName, nameLocation: "middle", nameGap: 28, min: o.xMin, max: o.xMax, splitLine: { show: false } },
    yAxis: o.yCats ? { type: "category", data: o.yCats, axisLabel: { width: 120, overflow: "truncate", color: C.ink }, splitLine: { show: true } }
      : { type: "value", name: o.yName, nameLocation: "middle", nameGap: 36, min: o.yMin, max: o.yMax },
    series: (o.groups || [{ name: "", data: points }]).map((g, i) => ({ type: "scatter", name: g.name, data: g.data, symbolSize: o.size || 10,
      itemStyle: { color: g.color || palette()[i], opacity: 0.9, borderColor: C.surface, borderWidth: 1.5 }, emphasis: { scale: 1.4 } })),
    legend: o.groups && o.groups.length > 1 ? { top: 0, left: 0 } : { show: false } };
}
export function histogram(values, o = {}) {
  if (!values.length) values = [0];
  const max = Math.max(...values), min = Math.min(...values);
  const bins = o.bins || 10, w = Math.max(0.5, (max - min) / bins || 1);
  const counts = Array(bins).fill(0);
  values.forEach((v) => { counts[Math.min(bins - 1, Math.floor((v - min) / w))]++; });
  const cats = counts.map((_, i) => `${Math.round(min + i * w)}`);
  const opt = bar(cats, [{ name: o.name || "count", data: counts, color: o.color || C.ink }], { barWidth: 60, gap: "8%", labels: true });
  opt.series[0].itemStyle.borderRadius = [3, 3, 0, 0];
  opt.xAxis.name = o.unit || ""; opt.xAxis.nameLocation = "end"; opt.xAxis.nameTextStyle = { color: C.muted, fontSize: 12 };
  opt.tooltip = { trigger: "axis", formatter: (ps) => `${ps[0].name}–${Math.round(+ps[0].name + w)} ${o.unit || ""}<br><b>${ps[0].value}</b> ${o.name || ""}` };
  return opt;
}
export function boxplot(names, groups, o = {}) {
  const stats = groups.map((g) => {
    const s = [...g].sort((a, b) => a - b);
    if (!s.length) return [0, 0, 0, 0, 0];
    const q = (p) => s[Math.min(s.length - 1, Math.max(0, Math.round(p * (s.length - 1))))];
    return [s[0], q(0.25), q(0.5), q(0.75), s[s.length - 1]].map((v) => Math.round(v * 10) / 10);
  });
  return { tooltip: { trigger: "item", formatter: (p) => `<b>${p.name}</b><br>median ${p.data[3]} ${o.unit || ""}<br>middle half ${p.data[2]}–${p.data[4]}<br>range ${p.data[1]}–${p.data[5]}` },
    grid: { left: 4, right: 10, top: 16, bottom: 4, containLabel: true },
    xAxis: { type: "category", data: names, axisLabel: { interval: 0, width: 96, overflow: "truncate", color: C.ink } },
    yAxis: { type: "value", name: o.unit || "", splitNumber: 4, nameTextStyle: { align: "left" } },
    series: [{ type: "boxplot", data: stats, itemStyle: { color: alpha(ORANGE, 0.14), borderColor: ORANGE, borderWidth: 1.6 }, boxWidth: [10, 34] }] };
}
export function waterfall(items, o = {}) {
  const cats = [], base = [], pos = [], neg = [];
  let run = 0;
  items.forEach((it, i) => {
    cats.push(it.name);
    if (i === 0 || it.total) { base.push(0); pos.push(it.value); neg.push("-"); run = it.value; return; }
    if (it.value >= 0) { base.push(run); pos.push(it.value); neg.push("-"); run += it.value; }
    else { run += it.value; base.push(run); neg.push(-it.value); pos.push("-"); }
  });
  return { tooltip: tip({ axisPointer: { type: "shadow", shadowStyle: { color: alpha(C.g1, 0.12) } }, formatter: (ps) => ps.filter((p) => p.seriesIndex > 0 && p.value !== "-").map((p) => `${p.name}<br><b>${p.seriesIndex === 2 ? "−" : ""}${Math.round(p.value * 10) / 10} points</b>`).join("<br>") }),
    grid: { left: 4, right: 10, top: 20, bottom: 4, containLabel: true },
    xAxis: { type: "category", data: cats, axisLabel: { interval: 0, rotate: o.rotate ?? 28, width: 100, overflow: "truncate" } },
    yAxis: { type: "value", max: o.max, splitNumber: 4, interval: o.max === 100 ? 25 : undefined },
    series: [{ type: "bar", stack: "w", data: base, itemStyle: { color: "transparent" }, emphasis: { disabled: true }, tooltip: { show: false } },
      { type: "bar", stack: "w", data: pos, itemStyle: { color: C.ink, borderRadius: 4 }, barMaxWidth: 34, label: { show: true, position: "top", color: C.ink, fontSize: 12, fontWeight: 500, formatter: (p) => p.value === "-" ? "" : Math.round(p.value) } },
      { type: "bar", stack: "w", data: neg, itemStyle: { color: ORANGE, borderRadius: 4 }, barMaxWidth: 34, label: { show: true, position: "bottom", color: ORANGE, fontSize: 12, fontWeight: 500, formatter: (p) => p.value === "-" ? "" : "−" + Math.round(p.value * 10) / 10 } }] };
}
export function funnel(rows) {
  const ramp = [C.g2, C.g1, C.ink, ORANGE, C.orange45];
  return { tooltip: { trigger: "item", formatter: (p) => `${p.name}<br><b>${p.value.toLocaleString()}</b>` },
    series: [{ type: "funnel", left: "2%", right: "40%", top: 6, bottom: 6, minSize: "10%", sort: "none", gap: 3,
      label: { show: true, position: "right", color: C.ink, fontSize: 12.5, formatter: (p) => `{n|${p.value.toLocaleString()}}  {l|${p.name}}`,
        rich: { n: { fontWeight: 500, color: C.ink, fontSize: 13 }, l: { color: C.muted, fontSize: 12 } } },
      labelLine: { show: true, length: 12, lineStyle: { color: css("--line-2") } },
      itemStyle: { borderWidth: 0, borderRadius: 4 },
      data: rows.map(([name, value], i) => ({ name, value, itemStyle: { color: ramp[i % ramp.length] } })) }] };
}
export function timeline(events, cats, o = {}) {
  return { tooltip: { trigger: "item", formatter: (p) => `${new Date(p.value[0]).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}<br><b>${p.data.title}</b>` },
    grid: { left: 4, right: 14, top: 10, bottom: 4, containLabel: true },
    xAxis: { type: "time", axisLabel: { hideOverlap: true, formatter: { year: "{yyyy}", month: "{MMM}", day: "{MMM} {d}", hour: "{HH}:{mm}", minute: "{HH}:{mm}", second: "{HH}:{mm}" } } },
    yAxis: { type: "category", data: cats.map((c) => (o.names && o.names[c]) || c), splitLine: { show: true }, axisLine: { show: false }, axisLabel: { color: C.ink } },
    series: [{ type: "scatter", data: events.map((e) => ({ value: [e.ts * 1000, Math.max(0, cats.indexOf(e.shield))], title: e.title,
      itemStyle: { color: e.severity === "high" || e.kind === "flagged" ? ORANGE : C.ink } })),
      symbolSize: 11, itemStyle: { borderColor: C.surface, borderWidth: 2 } }] };
}
export function graph(nodes, links, o = {}) {
  return { tooltip: { trigger: "item", formatter: (p) => p.dataType === "node" ? `<b>${p.data.name}</b><br>${p.data.sub || ""}` : "" },
    series: [{ type: "graph", layout: "force", roam: true, draggable: true, data: nodes, links,
      force: { repulsion: o.repulsion || 260, edgeLength: o.edge || [90, 150], gravity: 0.08 },
      label: { show: true, position: "bottom", color: C.ink, fontSize: 12, distance: 6 },
      lineStyle: { color: css("--line-2"), width: 1.2, curveness: 0 }, emphasis: { focus: "adjacency", lineStyle: { width: 2 } } }] };
}
/** A forecast: the measured line in ink, then a dashed orange projection with a shaded band. pts: [[t,v]], fc: [[t,v,lo,hi]] */
export function forecast(pts, fc, o = {}) {
  const join = pts.length ? [pts[pts.length - 1][0], pts[pts.length - 1][1]] : null;
  const proj = (join ? [[join[0], join[1], join[1], join[1]]] : []).concat(fc);
  const lo = proj.map((p) => [p[0], p[2]]), band = proj.map((p) => [p[0], Math.max(0, p[3] - p[2])]);
  const first = fc.length ? fc[0][0] : null, last = fc.length ? fc[fc.length - 1][0] : null;
  return {
    tooltip: tip({ formatter: (ps) => {
      const t = ps[0].value[0];
      const rows = ps.filter((p) => p.seriesName !== "lo" && p.seriesName !== "band");
      const f = proj.find((p) => p[0] === t);
      return `${fmtDay(t)}<br>` + rows.map((p) => `${p.seriesName}: <b>${Math.round(p.value[1])}${o.unit || ""}</b>`).join("<br>") +
        (f && t !== (join && join[0]) ? `<br><span style="color:${C.muted}">likely ${Math.round(f[2])}–${Math.round(f[3])}</span>` : "");
    } }),
    grid: { left: 4, right: 18, top: 24, bottom: 2, containLabel: true },
    xAxis: { type: "time", boundaryGap: false, axisLabel: { formatter: fmtDay, hideOverlap: true } },
    yAxis: { type: "value", min: o.min, max: o.max, splitNumber: 4, interval: o.max === 100 && !o.min ? 25 : undefined },
    series: [
      { type: "line", name: "lo", data: lo, stack: "band", lineStyle: { opacity: 0 }, symbol: "none", silent: true, tooltip: { show: false } },
      { type: "line", name: "band", data: band, stack: "band", lineStyle: { opacity: 0 }, symbol: "none", areaStyle: { color: alpha(ORANGE, 0.13) }, silent: true, tooltip: { show: false } },
      { type: "line", name: o.name || "Measured", data: pts, smooth: 0.3, showSymbol: false, lineStyle: { width: 2.2, color: C.ink }, itemStyle: { color: C.ink }, areaStyle: o.area ? { color: fade(C.ink, 0.08) } : undefined },
      { type: "line", name: "Forecast", data: proj.map((p) => [p[0], p[1]]), smooth: 0.3, showSymbol: false, lineStyle: { width: 2.2, type: [6, 5], color: ORANGE }, itemStyle: { color: ORANGE },
        markArea: first ? { silent: true, itemStyle: { color: alpha(C.g1, 0.06) }, label: { show: true, position: "insideTop", color: C.muted, fontSize: 12, distance: 4 },
          data: [[{ name: o.bandLabel || "Next 7 days", xAxis: join ? join[0] : first }, { xAxis: last }]] } : undefined,
        markLine: o.target ? { silent: true, symbol: "none", lineStyle: { color: C.g1, type: "dotted" }, label: { formatter: o.targetLabel || "Target", color: C.muted, fontSize: 12, position: "insideEndTop" }, data: [{ yAxis: o.target }] } : undefined },
    ],
  };
}

// ---------------------------------------------------------------------------------------- maps
let mapsReady = null;
export function loadMaps() {
  if (!mapsReady) {
    mapsReady = Promise.all([fetch("/security/data/world.json").then((r) => r.json()), fetch("/security/data/dots.json").then((r) => r.json())])
      .then(([world, dots]) => { E.registerMap("world", world); return { world, dots }; });
  }
  return mapsReady;
}
/** The dot-matrix world: grey dots, optional pins (flag images) with a mark badge, and leader lines from a moved pin to its true place. */
export function dotMap(dots, pins, o = {}) {
  const geo = { map: "world", roam: false, silent: true, fit: o.fit || "contain", fitScale: o.fitScale, fitShift: o.fitShift, aspectScale: 1,
    boundingCoords: [[-170, 80], [190, -58]], itemStyle: { areaColor: "transparent", borderColor: "transparent" }, emphasis: { disabled: true } };
  const dotCol = o.dotColor || (dark() ? "rgba(255,255,255,.16)" : "rgba(15,15,16,.14)");
  const leaders = pins.filter((p) => p.true && (Math.abs(p.true[0] - p.value[0]) > 0.5 || Math.abs(p.true[1] - p.value[1]) > 0.5));
  return { geo, tooltip: { trigger: "item", formatter: (p) => p.data && p.data.tip ? p.data.tip : "", show: true },
    series: [
      { type: "scatter", coordinateSystem: "geo", data: dots, symbolSize: o.dot || 3.4, silent: true, large: true, itemStyle: { color: dotCol }, animation: false },
      ...(o.extra || []),
      ...(leaders.length ? [{ type: "lines", coordinateSystem: "geo", silent: true, z: 4, data: leaders.map((p) => ({ coords: [p.true, p.value] })), lineStyle: { color: C.g1, width: 1, opacity: 0.9 } },
        { type: "scatter", coordinateSystem: "geo", silent: true, z: 4, symbolSize: 5, data: leaders.map((p) => p.true), itemStyle: { color: C.ink } }] : []),
      ...(pins.length ? [{ type: "scatter", coordinateSystem: "geo", z: 5, data: pins.map((p) => ({ name: p.name, value: p.value, tip: p.tip, law: p.law, symbol: "circle",
          itemStyle: { color: C.surface, borderColor: p.ring || C.ink, borderWidth: 2.5, shadowBlur: 10, shadowColor: "rgba(0,0,0,.18)" } })), symbolSize: (o.pin || 30) + 6,
        emphasis: { scale: 1.15 } },
      { type: "scatter", coordinateSystem: "geo", data: pins, z: 6, symbolKeepAspect: true, symbolSize: o.pin || 30,
        label: { show: !!o.labels, formatter: (p) => p.data.short || "", position: "bottom", distance: 9, color: C.ink, fontSize: 12, fontWeight: 500,
          backgroundColor: C.surface, padding: [2, 6], borderRadius: 6 },
        emphasis: { scale: 1.15 } }] : []),
      ...(o.marks ? [{ type: "scatter", coordinateSystem: "geo", z: 7, symbolSize: 16, symbolOffset: [14, -14], silent: true, tooltip: { show: false },
        data: pins.map((p) => ({ name: p.name, value: p.value, symbol: "circle", itemStyle: { color: o.marks(p).color, borderColor: C.surface, borderWidth: 2 },
          label: { show: true, formatter: o.marks(p).glyph, color: "#fff", fontSize: 10, fontWeight: 600, position: "inside" } })) }] : []),
    ] };
}
export function choropleth(values, o = {}) {
  const max = Math.max(1, ...values.map((v) => v.value));
  return { tooltip: { trigger: "item", formatter: (p) => `${p.name}: <b>${p.value || 0}</b> ${o.unit || ""}` },
    visualMap: { min: 0, max, show: false, inRange: { color: [alpha(ORANGE, 0.35), ORANGE] } },
    series: [{ type: "map", map: "world", fit: "contain", aspectScale: 1, roam: false, nameProperty: "iso", data: values, boundingCoords: [[-170, 80], [190, -58]],
      itemStyle: { areaColor: C.surface2, borderColor: C.surface, borderWidth: 0.6 },
      emphasis: { label: { show: false }, itemStyle: { areaColor: C.ink } }, select: { disabled: true } }] };
}

