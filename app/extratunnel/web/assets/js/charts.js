// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Charts shared by Activity and Receipts. Drawn as SVG with the app's own tokens:
   blue = what left, orange = what stayed here or was stopped. One measure and one axis per chart,
   a readout that follows the pointer or the arrow keys, and every chart is offered as a table by the
   screen that uses it. */
import { h, clear } from "./ui.js";

const NS = "http://www.w3.org/2000/svg";
function s(tag, attrs, text) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) { el.setAttribute(k, v); }
  if (text !== undefined) { el.textContent = text; }
  return el;
}

function niceMax(v) {
  if (v <= 4) { return 4; }
  const pow = Math.pow(10, Math.floor(Math.log10(v)));
  for (const step of [1, 2, 4, 6, 8, 10]) { if (v <= step * pow) { return step * pow; } }
  return 10 * pow;
}

function tickSlots(n) {
  if (n <= 8) { return Array.from({ length: n }, (_, i) => i); }
  if (n === 24 || n === 25) { return [0, 6, 12, 18, n - 1]; }
  return [0, Math.floor(n / 2), n - 1];
}

/** Bars over time. `series` is one or two parts of the same measure, stacked: [{ kind: "leave" | "stay", name }].
    `points` are [{ label, values: [n, ...] }] in time order. `span` finishes the sentence "12 in ...". */
export function timeChart({ title, series, points, unit, span }) {
  const read = h("span.read", { "aria-live": "off" }, "");
  const sumOf = (p) => p.values.reduce((a, b) => a + b, 0);
  const total = points.reduce((a, p) => a + sumOf(p), 0);
  const say = (p) => series.length === 1 ? sumOf(p).toLocaleString() + " " + unit
    : p.values.map((v, i) => v.toLocaleString() + " " + series[i].name.toLowerCase()).join(", ");
  const resting = () => {
    read.textContent = (series.length === 1 ? total.toLocaleString()
      : series.map((sr, i) => points.reduce((a, p) => a + p.values[i], 0).toLocaleString() + " " + sr.name.toLowerCase()).join(", ")) + " in " + span;
  };
  /* The plot is one stop for the Tab key. Left and right arrows then walk the bars, and each bar is read out
     both in the line above the chart and to a screen reader. */
  const holder = h("div.chart-plot", { tabindex: "0", role: "slider", "aria-orientation": "horizontal", "aria-valuemin": "1",
    "aria-valuemax": String(points.length), "aria-label": title + ", " + span + ". Left and right arrow keys read each bar." });
  let current = -1;
  const pick = (i) => {
    current = i;
    holder.querySelectorAll(".hit").forEach((el, k) => el.classList.toggle("on", k === i));
    if (i < 0) { resting(); } else { read.textContent = points[i].label + ": " + say(points[i]); }
    holder.setAttribute("aria-valuenow", String(i < 0 ? points.length : i + 1));
    holder.setAttribute("aria-valuetext", read.textContent);
  };
  pick(-1);
  holder.addEventListener("focus", () => {
    if (!holder.matches(":focus-visible")) { return; }
    let newest = points.length - 1;
    while (newest > 0 && !sumOf(points[newest])) { newest--; }
    pick(sumOf(points[newest]) ? newest : points.length - 1);
  });
  holder.addEventListener("blur", () => pick(-1));
  holder.addEventListener("keydown", (e) => {
    const at = current < 0 ? points.length - 1 : current;
    const to = { ArrowLeft: at - 1, ArrowDown: at - 1, ArrowRight: at + 1, ArrowUp: at + 1, Home: 0, End: points.length - 1,
      PageDown: at - 6, PageUp: at + 6 }[e.key];
    if (e.key === "Escape") { pick(-1); return; }
    if (to === undefined) { return; }
    e.preventDefault();
    pick(Math.max(0, Math.min(points.length - 1, current < 0 && (e.key === "ArrowLeft" || e.key === "ArrowRight") ? at : to)));
  });
  const key = series.length === 1 ? h("span.key", h("i.swatch." + series[0].kind), title)
    : h("span.key", title, series.map((sr) => h("span.key.part", h("i.swatch." + sr.kind), sr.name)));
  const wrap = h("div.chart", h("div.chart-title", key, read), holder);
  const draw = () => {
    const W = Math.max(280, Math.round(holder.clientWidth || 600)), H = 132;
    const left = 30, right = 4, top = 8, bottom = 22;
    const max = niceMax(Math.max(1, ...points.map(sumOf)));
    const pw = W - left - right, ph = H - top - bottom, slot = pw / points.length;
    const bw = Math.max(2, Math.min(24, slot - 2));
    const svg = s("svg", { viewBox: "0 0 " + W + " " + H, height: H, preserveAspectRatio: "none", "aria-hidden": "true" });
    for (const frac of [0, 0.5, 1]) {
      const y = top + ph - ph * frac;
      svg.append(s("line", { x1: left, x2: W - right, y1: y, y2: y, class: frac ? "grid-line" : "base-line" }));
      svg.append(s("text", { x: left - 6, y: y + 4, "text-anchor": "end" }, String(Math.round(max * frac))));
    }
    points.forEach((p, i) => {
      const x = left + i * slot + (slot - bw) / 2;
      let base = top + ph;
      const shown = p.values.map((v, k) => [v, k]).filter(([v]) => v > 0);
      shown.forEach(([v, k], order) => {
        const last = order === shown.length - 1;
        const gap = order > 0 ? 2 : 0;                    // a sliver of the surface between stacked parts
        const bh = Math.max(2, ph * v / max - gap);
        const y = base - gap - bh;
        const r = last ? Math.min(3, bw / 2, bh) : 0;
        svg.append(s("path", { class: "bar-" + series[k].kind,
          d: "M" + x + " " + (y + bh) + "V" + (y + r) + "a" + r + " " + r + " 0 0 1 " + r + " " + (-r) + "h" + (bw - 2 * r) + "a" + r + " " + r + " 0 0 1 " + r + " " + r + "V" + (y + bh) + "z" }));
        base = y;
      });
      const hit = s("rect", { class: "hit", x: left + i * slot, y: top, width: slot, height: ph });
      hit.append(s("title", {}, p.label + ": " + say(p)));
      const show = () => { read.textContent = p.label + ": " + say(p); };
      hit.addEventListener("pointerenter", show);
      hit.addEventListener("pointerdown", show);
      hit.addEventListener("pointerleave", () => pick(current));
      svg.append(hit);
    });
    const marks = tickSlots(points.length);
    marks.forEach((i, k) => {
      const edge = points.length > 8;
      svg.append(s("text", { x: left + i * slot + (edge && k === 0 ? 0 : edge && k === marks.length - 1 ? slot : slot / 2), y: H - 6,
        "text-anchor": edge && k === 0 ? "start" : edge && k === marks.length - 1 ? "end" : "middle" }, points[i].tick || points[i].label));
    });
    clear(holder, svg);
    if (current >= 0) { pick(current); }
  };
  draw();
  if ("ResizeObserver" in window) {
    let last = 0;
    new ResizeObserver(() => requestAnimationFrame(() => {
      const w = Math.round(holder.clientWidth);
      if (w && w !== last) { last = w; draw(); }
    })).observe(holder);
  }
  return wrap;
}

/** A ranked list with one bar per row: [{ name, value, note }]. `kind` is "stay" (orange) or "leave" (blue). */
export function rankBars(rows, kind) {
  const top = Math.max(1, ...rows.map((r) => r.value));
  return h("ul.types" + (kind === "leave" ? ".leave" : ""), rows.map((r) => h("li", h("span", { title: r.name }, r.name),
    h("span.track", r.value > 0 ? h("span.fill", { style: "width:" + Math.max(2, Math.round(100 * r.value / top)) + "%" }) : null),
    h("b.num", r.value.toLocaleString()))));
}
