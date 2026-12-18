// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* The request path, as in the desktop panel: a stadium-shaped loop of characters. Out along the top, round the
   AI provider, back along the bottom, round your tools. While sealing, the stream turns from orange to blue at
   the Seal bracket and back at Restore. Copied from desktop/extratunnel_desktop/panel.py so the two match;
   the web app does not import the desktop file. */
import { h } from "./ui.js";

const OPEN = "⟦", CLOSE = "⟧";
const RAWG = "0123456789ABCDEFGHKLMNPRSTWXYZ$#@%&", SEALG = [OPEN, CLOSE, "_", "N", "A", "M", "E", "1", "I", "D", "2", "="];

function plural(n, one) { return Number(n || 0).toLocaleString() + " " + (n === 1 ? one : one + "s"); }

/** A live picture of the request path. setMode("sealed" | "open" | "idle", busy), launch({who, kept, verdict}), stop(). */
export function requestLoop() {
  const cv = h("canvas", { "aria-hidden": "true" });
  const zone = h("div.lp-zone", { "aria-hidden": "true" });
  const who = h("b", "Your tools"), aiSub = h("span", "sees stand-ins only");
  const st = {
    agent: h("div.lp-st", { "aria-hidden": "true" }, who, h("span", "on this computer")),
    ai: h("div.lp-st", { "aria-hidden": "true" }, h("b", "AI provider"), aiSub),
    seal: h("div.lp-st.tag", { "aria-hidden": "true" }, h("b", "Seal")),
    restore: h("div.lp-st.tag", { "aria-hidden": "true" }, h("b", "Restore"))
  };
  const el = h("div.lp-stage", { role: "img", "aria-label": "The path of one AI request: out through Seal, to the AI provider, back through Restore" },
    zone, cv, st.agent, st.ai, st.seal, st.restore);
  const ctx = cv.getContext ? cv.getContext("2d") : null;
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let W = 0, H = 0, dpr = 1, g = null, parts = [], pkts = [], col = {}, running = false, last = 0, clock0 = 0, lastPaint = 0;
  let mode = "idle", busy = false, speed = 0, sealMix = 0, alive = true;

  function colors() {
    const cs = getComputedStyle(el), v = (n, d) => cs.getPropertyValue(n).trim() || d;
    col.raw = v("--raw", "#ff7d48"); col.seal = v("--seal", "#8ab8ff"); col.hot = v("--ink", "#fff"); col.ok = v("--ok", "#5ad98c");
    col.bg = v("--bg", "#09090a"); col.dim = v("--dim", "#66655f"); col.surf = v("--surface", "#111113");
  }
  function at(s) {
    let d = ((s % g.L) + g.L) % g.L, t, f, c, sn;
    const A = g.A, B = g.B, r = g.r;
    if (d < g.len) { t = d / g.len; return [A[0] + (B[0] - A[0]) * t, A[1] - r, 0, -1, 0, 0]; }
    d -= g.len;
    if (d < g.arc) { f = d / r; c = Math.cos(f); sn = Math.sin(f); return [B[0] + r * sn, B[1] - r * c, sn, -c, 1, f]; }
    d -= g.arc;
    if (d < g.len) { t = d / g.len; return [B[0] - (B[0] - A[0]) * t, B[1] + r, 0, 1, 2, 0]; }
    d -= g.len; f = d / r; c = Math.cos(f); sn = Math.sin(f);
    return [A[0] - r * sn, A[1] + r * c, -sn, c, 3, f];
  }
  const mod = (s) => ((s % g.L) + g.L) % g.L;
  const between = (s) => { const d = mod(s); return d >= g.sSeal && d < g.sRestore; };
  const hotAt = (s) => { const d = mod(s); return Math.abs(d - g.sSeal) < 6 || Math.abs(d - g.sRestore) < 6; };
  function place(node, x, y, tx, ty, align) {
    node.style.left = x.toFixed(1) + "px"; node.style.top = y.toFixed(1) + "px";
    node.style.setProperty("--tx", tx); node.style.setProperty("--ty", ty); node.style.textAlign = align || "left";
  }
  function layout() {
    const b = el.getBoundingClientRect(); W = b.width; H = b.height; dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (!W || !H || !ctx) { return; }
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
    const r = Math.min(48, H * 0.25), A = [r + 22, H * 0.5], B = [W - r - 22, H * 0.5];
    const len = B[0] - A[0], arc = Math.PI * r;
    g = { A, B, r, len, arc, L: 2 * len + 2 * arc, sSeal: len * 0.28, sEdge: len * 0.6,
      sAI: len + arc / 2, sRestore: len + arc + len * 0.52, sAgent: 2 * len + arc + arc / 2 };
    g.edgeX = at(g.sEdge)[0];
    zone.style.setProperty("--bx", (g.edgeX / W * 100).toFixed(2) + "%");
    const ps = at(g.sSeal), pr = at(g.sRestore);
    place(st.seal, ps[0], ps[1] - 24, "-50%", "-100%", "center");
    place(st.restore, pr[0], pr[1] + 24, "-50%", "0%", "center");
    place(st.agent, A[0] - 14, A[1], "0%", "-50%", "left");
    place(st.ai, B[0] + 14, B[1], "-100%", "-50%", "right");
    parts = [];
    [[-10, 0.5, 10], [0, 1, 12], [10, 0.5, 10]].forEach((row) => {
      for (let s = 0; s < g.L; s += 9.2) {
        parts.push({ s: s + Math.random() * 5, o: row[0] + (Math.random() - 0.5) * 3, a: row[1] * (0.7 + Math.random() * 0.3), z: row[2], c: (Math.random() * 997) | 0, ph: Math.random() * 6.28 });
      }
    });
    colors();
    if (!running) { paint(0, 0); }
  }
  function brackets(s, c, alpha) {
    const p = at(s), nx = p[2], ny = p[3], tx = -ny, ty = nx, hh = 18, gap = 11, serif = 6;
    ctx.strokeStyle = c; ctx.lineWidth = 2; ctx.globalAlpha = alpha; ctx.beginPath();
    [-1, 1].forEach((sd) => {
      const cx = p[0] + tx * gap * sd, cy = p[1] + ty * gap * sd, sx = -tx * serif * sd, sy = -ty * serif * sd;
      ctx.moveTo(cx + nx * hh + sx, cy + ny * hh + sy); ctx.lineTo(cx + nx * hh, cy + ny * hh);
      ctx.lineTo(cx - nx * hh, cy - ny * hh); ctx.lineTo(cx - nx * hh + sx, cy - ny * hh + sy);
    });
    ctx.stroke(); ctx.globalAlpha = 1;
  }
  function paint(t, dt) {
    if (!g || !ctx) { return; }
    const sealing = mode === "sealed", idle = mode === "idle";
    sealMix += ((sealing ? 1 : 0) - sealMix) * Math.min(1, dt * 3.2); if (reduce || !dt) { sealMix = sealing ? 1 : 0; }
    speed += ((idle ? 6 : sealing ? 58 : 30) - speed) * Math.min(1, dt * 2.5);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    ctx.textAlign = "center"; ctx.textBaseline = "middle";
    const groups = [[], [], [], [], [], []], front = g.sSeal + (g.sRestore - g.sSeal) * sealMix;
    for (const q of parts) {
      q.s += dt * speed;
      const p = at(q.s), d = mod(q.s);
      let k = 0;
      if (sealMix > 0.001 && d >= g.sSeal && d < front) { k = 1; }
      if (sealMix > 0.5 && hotAt(q.s)) { k = 2; }
      groups[k * 2 + (q.z > 11 ? 1 : 0)].push(q, p[0] + p[2] * q.o, p[1] + p[3] * q.o, k);
    }
    const fills = idle ? [col.dim, col.dim, col.dim, col.dim, col.dim, col.dim] : [col.raw, col.raw, col.seal, col.seal, col.hot, col.hot];
    groups.forEach((list, gi) => {
      if (!list.length) { return; }
      ctx.fillStyle = fills[gi]; ctx.font = "500 " + (gi % 2 ? 12 : 10) + "px ui-monospace, Menlo, monospace";
      for (let j = 0; j < list.length; j += 4) {
        const q = list[j], k = list[j + 3];
        ctx.globalAlpha = Math.min(1, q.a * (0.55 + 0.45 * Math.sin(q.ph + t * 2.3)) * (k === 2 ? 1.3 : 1) * (idle ? 0.55 : 1));
        ctx.fillText(k === 1 ? SEALG[q.c % SEALG.length] : RAWG[q.c % RAWG.length], list[j + 1], list[j + 2]);
      }
    });
    ctx.globalAlpha = 1;
    let ba = sealing ? 0.85 : 0.4;
    if (busy && !reduce) { ba = 0.35 + 0.5 * (0.5 + 0.5 * Math.sin(t * 5)); }
    brackets(g.sSeal, sealing || busy ? col.ok : col.dim, ba); brackets(g.sRestore, sealing || busy ? col.ok : col.dim, ba);
    ctx.font = "600 12px ui-monospace, Menlo, monospace"; ctx.shadowColor = col.bg; ctx.shadowBlur = 9;
    pkts.forEach((pk) => {
      const raw = pk.raw, alt = pk.alt, n = Math.max(raw.length, alt.length), cw = 7.4, p = at(pk.s);
      let a = pk.fade;
      if (p[4] === 1 || p[4] === 3) { a *= Math.max(0, 1 - Math.min(p[5], Math.PI - p[5]) / 0.3); }
      if (a < 0.03) { return; }
      ctx.shadowBlur = 0; ctx.globalAlpha = a * 0.9; ctx.fillStyle = p[0] < g.edgeX ? col.surf : col.bg;
      const pw = n * cw + 16, ph = 20;
      ctx.beginPath();
      if (ctx.roundRect) { ctx.roundRect(p[0] - pw / 2, p[1] - ph / 2, pw, ph, 10); } else { ctx.rect(p[0] - pw / 2, p[1] - ph / 2, pw, ph); }
      ctx.fill(); ctx.shadowBlur = 9;
      for (let c = 0; c < n; c++) {
        const o = c - (n - 1) / 2, sc = p[4] === 2 ? pk.s - o * cw : pk.s + o * cw, sealed = between(sc), ch = (sealed ? alt[c] : raw[c]) || " ";
        ctx.globalAlpha = a; ctx.fillStyle = hotAt(sc) ? col.hot : sealed ? col.seal : col.raw;
        ctx.fillText(ch, p[0] + o * cw, p[1]);
      }
    });
    ctx.shadowBlur = 0; ctx.globalAlpha = 1;
  }
  function pop(name) { const n = st[name]; n.classList.remove("pop"); void n.offsetWidth; n.classList.add("pop"); }
  function step(pk, dt) {
    pk.s += dt * 132;
    const d = pk.s - pk.s0, toSeal = mod(g.sSeal - pk.s0);
    if (pk.stopped && d >= toSeal - 46) { pk.s -= dt * 132; pk.fade -= dt * 1.1; if (pk.fade <= 0) { pk.done = true; } return; }
    if (!pk.ai && d >= mod(g.sAI - pk.s0)) { pk.ai = true; pop("ai"); }
    if (d >= g.L) { pk.done = true; }
  }
  function frame(now) {
    if (!running || !alive) { return; }
    requestAnimationFrame(frame);
    if (document.hidden || now - lastPaint < 30) { return; }
    const dt = Math.min(0.06, (now - (last || now)) / 1000); last = now; lastPaint = now;
    pkts.forEach((pk) => step(pk, dt));
    pkts = pkts.filter((pk) => !pk.done);
    paint((now - clock0) / 1000, dt);
  }
  function start() { if (running || reduce) { paint(0, 0); return; } running = true; last = 0; clock0 = performance.now(); requestAnimationFrame(frame); }

  const ro = typeof ResizeObserver === "function" ? new ResizeObserver(() => layout()) : null;
  if (ro) { ro.observe(el); } else { setTimeout(layout, 0); }
  const scheme = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  const recolor = () => { colors(); if (!running) { paint(0, 0); } };
  const themeWatch = new MutationObserver(recolor);
  themeWatch.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  if (scheme && scheme.addEventListener) { scheme.addEventListener("change", recolor); }
  start();

  return {
    el,
    setMode(next, isBusy) {
      mode = next; busy = !!isBusy;
      aiSub.textContent = next === "sealed" ? "sees stand-ins only" : next === "open" ? "sees what was written" : "nothing going through";
      if (reduce) { paint(0, 0); }
    },
    launch(e) {
      if (!g || pkts.length > 3 || reduce) { return; }
      const stopped = e.verdict === "stopped", open = e.verdict === "passed" || e.seen, k = e.kept;
      who.textContent = e.who || "Your tools"; pop("agent");
      pkts.push({ s: g.sAgent, s0: g.sAgent, fade: 1, stopped,
        raw: stopped ? "stopped here" : open ? "sent as written" : k ? plural(k, "real value") : "nothing private",
        alt: open ? "sent as written" : k ? plural(k, "stand-in") : "nothing private" });
    },
    stop() {
      alive = false; running = false;
      if (ro) { ro.disconnect(); }
      themeWatch.disconnect();
      if (scheme && scheme.removeEventListener) { scheme.removeEventListener("change", recolor); }
    }
  };
}
