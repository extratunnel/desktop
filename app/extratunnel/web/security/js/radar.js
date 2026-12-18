// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// The live radar. A canvas with hairline rings, six sectors (Network, Apps, Web, Identity, AI, Device) and an orange
// sweep that turns once every four seconds for as long as the card is on screen. Each blip is a real recent event:
// a blocked domain, a new device on the network, a check that failed. Its sector is where it happened and its distance
// from the centre is how long ago (centre = now, outer ring = a day). A blip flashes orange as the sweep passes it.
// With reduced motion the sweep stands still and the blips are drawn once.
import { h } from "./ui.js";

export const SECTORS = ["Network", "Apps", "Web", "Identity", "AI", "Device"];
const PERIOD = 4000, TRAIL = 75 * Math.PI / 180, DAY = 86400;
const RINGS = [[3600, "1 h"], [6 * 3600, "6 h"], [DAY, "24 h"]];
const rOf = (age) => 0.12 + 0.86 * Math.min(1, Math.sqrt(Math.max(0, age) / DAY));
function hash(s) { let x = 2166136261; for (const ch of String(s)) { x ^= ch.charCodeAt(0); x = Math.imul(x, 16777619); } return (x >>> 0) / 4294967295; }

export function liveRadar(o = {}) {
  const canvas = h("canvas", { "aria-hidden": "true" });
  const tipEl = h("div.radar-tip", { hidden: true });
  const wrap = h("div.radar-wrap", { role: "img", "aria-label": "Live radar of recent security events" }, canvas, tipEl);
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  let blips = [], raf = 0, visible = true, stopped = false, col = null, size = { w: 0, h: 0, dpr: 1 }, lastSweep = 0, hover = null;

  function colours() {
    const cs = getComputedStyle(document.documentElement);
    const v = (n) => cs.getPropertyValue(n).trim();
    col = { ink: v("--ink"), muted: v("--muted"), dim: v("--dim"), grid: v("--grid"), line: v("--line-2"), surface: v("--surface"), orange: "#FF5A1F", font: "Inter, system-ui, sans-serif" };
  }
  function resize() {
    const r = wrap.getBoundingClientRect();
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (!r.width) return;
    size = { w: r.width, h: r.height, dpr };
    canvas.width = Math.round(r.width * dpr); canvas.height = Math.round(r.height * dpr);
    if (reduce.matches) draw(performance.now());
  }
  function geom() { const R = Math.max(40, Math.min(size.w, size.h) / 2 - 6); return { cx: size.w / 2, cy: size.h / 2, R }; }
  function place(b) {
    const i = Math.max(0, SECTORS.indexOf(b.sector));
    const a = (i + 0.14 + 0.72 * hash(b.id)) * (Math.PI / 3);
    const age = Date.now() / 1000 - (b.ts || Date.now() / 1000);
    // open checks are "now", so they would pile up at the centre: spread them across the inner hour instead
    return { a, r: b.kind === "check" ? 0.16 + 0.2 * hash(b.id + "r") : rOf(age) };
  }
  function xy(a, r) { const { cx, cy, R } = geom(); return [cx + Math.sin(a) * r * R, cy - Math.cos(a) * r * R]; }

  function draw(now) {
    if (!col || !size.w) return;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(size.dpr, 0, 0, size.dpr, 0, 0);
    ctx.clearRect(0, 0, size.w, size.h);
    const { cx, cy, R } = geom();
    const sweep = reduce.matches ? Math.PI / 4 : ((now % PERIOD) / PERIOD) * 2 * Math.PI;
    // rings and spokes
    ctx.lineWidth = 1; ctx.strokeStyle = col.grid;
    RINGS.forEach(([t]) => { ctx.beginPath(); ctx.arc(cx, cy, rOf(t) * R, 0, 2 * Math.PI); ctx.stroke(); });
    ctx.strokeStyle = col.line; ctx.beginPath(); ctx.arc(cx, cy, R, 0, 2 * Math.PI); ctx.stroke();
    ctx.strokeStyle = col.grid;
    for (let i = 0; i < 6; i++) { const [x, y] = xy(i * Math.PI / 3, 1); ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(x, y); ctx.stroke(); }
    // ring labels, on the spoke between Identity and AI where the sweep rarely leaves a blip
    ctx.font = `12px ${col.font}`; ctx.fillStyle = col.dim; ctx.textAlign = "left"; ctx.textBaseline = "middle";
    RINGS.forEach(([t, l]) => { const [x, y] = xy(Math.PI, rOf(t)); ctx.fillText(l, x + 5, y - 8); });
    // sweep wedge: thin slices fading behind the leading edge
    const N = 28;
    for (let k = 0; k < N; k++) {
      const a1 = sweep - (k / N) * TRAIL, a0 = sweep - ((k + 1) / N) * TRAIL;
      ctx.beginPath(); ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, R, a0 - Math.PI / 2, a1 - Math.PI / 2);
      ctx.closePath();
      ctx.fillStyle = `rgba(255,90,31,${0.2 * Math.pow(1 - k / N, 1.8)})`;
      ctx.fill();
    }
    const [ex, ey] = xy(sweep, 1);
    ctx.strokeStyle = col.orange; ctx.lineWidth = 1.6; ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(ex, ey); ctx.stroke();
    // sector labels with counts, inside the rim of each sector
    ctx.font = `500 12.5px ${col.font}`; ctx.textBaseline = "middle"; ctx.textAlign = "left";
    SECTORS.forEach((s, i) => {
      const a = (i + 0.5) * Math.PI / 3;
      const [x, y] = xy(a, 1 - 22 / R);
      const mine = blips.filter((b) => b.sector === s);
      const cnt = mine.length ? "  " + mine.length : "";
      const w = ctx.measureText(s + cnt).width, left = x - w / 2;
      ctx.fillStyle = col.surface; ctx.globalAlpha = 0.85; ctx.fillRect(left - 4, y - 9, w + 8, 18); ctx.globalAlpha = 1;
      ctx.fillStyle = col.ink; ctx.fillText(s, left, y);
      if (cnt) { ctx.fillStyle = mine.some((b) => b.need) ? col.orange : col.muted; ctx.fillText(cnt, left + ctx.measureText(s).width, y); }
    });
    // blips
    const prev = lastSweep; lastSweep = sweep;
    blips.forEach((b) => {
      const p = place(b);
      if (!reduce.matches) {
        const crossed = prev <= sweep ? p.a > prev && p.a <= sweep : p.a > prev || p.a <= sweep;
        if (crossed) b.hit = now;
      }
      const k = b.hit ? Math.exp(-(now - b.hit) / 1300) : 0;
      const [x, y] = xy(p.a, p.r);
      b._x = x; b._y = y;
      if (k > 0.02) {
        ctx.beginPath(); ctx.arc(x, y, 5 + 12 * (1 - k), 0, 2 * Math.PI);
        ctx.strokeStyle = `rgba(255,90,31,${0.7 * k})`; ctx.lineWidth = 1.5; ctx.stroke();
      }
      ctx.beginPath(); ctx.arc(x, y, b === hover ? 6 : 4.5, 0, 2 * Math.PI);
      ctx.fillStyle = b.need || k > 0.25 ? col.orange : col.ink;
      ctx.globalAlpha = b.need ? 1 : 0.55 + 0.45 * Math.max(k, 0.4);
      ctx.fill(); ctx.globalAlpha = 1;
      ctx.lineWidth = 2; ctx.strokeStyle = col.surface; ctx.stroke();
    });
    // centre
    ctx.beginPath(); ctx.arc(cx, cy, 3.5, 0, 2 * Math.PI); ctx.fillStyle = col.ink; ctx.fill();
  }

  function loop(t) {
    raf = 0;
    if (stopped) return;
    draw(t);
    if (visible && !reduce.matches) raf = requestAnimationFrame(loop);
  }
  function kick() { if (!raf && !stopped) raf = requestAnimationFrame(loop); }

  canvas.addEventListener("mousemove", (e) => {
    const r = canvas.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    let best = null, bd = 12;
    blips.forEach((b) => { const d = Math.hypot((b._x || -99) - x, (b._y || -99) - y); if (d < bd) { bd = d; best = b; } });
    hover = best;
    canvas.style.cursor = best && o.onClick ? "pointer" : "default";
    if (best) {
      tipEl.replaceChildren(h("b", best.title), h("span", best.sector + " · " + best.when));
      tipEl.style.left = best._x + "px"; tipEl.style.top = best._y + "px"; tipEl.hidden = false;
    } else tipEl.hidden = true;
    if (reduce.matches) draw(performance.now());
  });
  canvas.addEventListener("mouseleave", () => { hover = null; tipEl.hidden = true; });
  canvas.addEventListener("click", () => { if (hover && o.onClick) o.onClick(hover); });

  const ro = new ResizeObserver(resize);
  const io = new IntersectionObserver((es) => { visible = es.some((e) => e.isIntersecting); if (visible) kick(); }, { threshold: 0 });
  const onTheme = () => { colours(); draw(performance.now()); };
  const onMotion = () => { kick(); draw(performance.now()); };
  requestAnimationFrame(() => { colours(); ro.observe(wrap); io.observe(wrap); resize(); kick(); });
  window.addEventListener("et-theme", onTheme);
  reduce.addEventListener && reduce.addEventListener("change", onMotion);

  return {
    el: wrap,
    set(list) {
      const old = new Map(blips.map((b) => [b.id, b]));
      blips = list.map((b) => Object.assign(old.get(b.id) || {}, b));
      if (reduce.matches) draw(performance.now());
    },
    stop() {
      stopped = true; if (raf) cancelAnimationFrame(raf);
      ro.disconnect(); io.disconnect(); window.removeEventListener("et-theme", onTheme);
      reduce.removeEventListener && reduce.removeEventListener("change", onMotion);
    },
  };
}
