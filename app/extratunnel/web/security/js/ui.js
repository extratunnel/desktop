// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Small DOM helpers, the site's icons and icon tiles, the score ring, stat cards, labelled bars, drawers and toasts.
import { ICONS } from "./icons.js";

export function h(tag, attrs, ...kids) {
  const m = /^([a-z0-9]+)((?:[.#][\w-]+)*)$/i.exec(tag) || [null, tag, ""];
  const el = document.createElement(m[1]);
  (m[2].match(/[.#][\w-]+/g) || []).forEach((p) => { if (p[0] === ".") el.classList.add(p.slice(1)); else el.id = p.slice(1); });
  if (attrs === 0 || attrs === "" || (attrs && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs)))) { kids.unshift(attrs); attrs = null; }
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
    else if (k === "html") el.innerHTML = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  add(el, kids);
  return el;
}
function add(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}
export function clear(el, ...kids) { el.replaceChildren(); add(el, kids); return el; }

// ---------- icons: only the website's line icons (brand/icons). Old names map onto them.
const ALIAS = { overview: "dashboard", identity: "fingerprint", ai: "shieldai", insights: "chart", compliance: "globe", receipts: "receipt",
  settings: "gear", "shield-check": "shield", chip: "cpu", storage: "db", out: "logout", home: "home", tunnel: "flow" };
export function icon(name, cls) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("fill", "none"); s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "1.7"); s.setAttribute("stroke-linecap", "round"); s.setAttribute("stroke-linejoin", "round");
  s.setAttribute("aria-hidden", "true");
  if (cls) s.setAttribute("class", cls);
  s.innerHTML = ICONS[ALIAS[name] || name] || ICONS.info;
  return s;
}
/** The site's icon tile: an ink rounded square with a light glyph. state: "" | "need" (orange) | "on" (green dot) | "warn" (orange dot) | "off". */
export function tile(name, state, size) {
  return h("span.ti" + (size ? "." + size : "") + (state ? "." + state : ""), icon(name));
}
// which icon each check shows
export const CHECK_ICON = { disk_encryption: "lock", firewall: "firewall", firewall_stealth: "eyeoff", sip: "shield", gatekeeper: "shield", os_updates: "refresh",
  auto_updates: "refresh", screen_lock: "lock", auto_login: "user", guest_account: "users", airdrop: "wifi", remote_login: "terminal", screen_sharing: "laptop",
  file_sharing: "file", open_ports: "port", wifi_security: "wifi", ai_shield: "shieldai", dns_shield: "dns", breach: "mail", gateway_stable: "router",
  lan_unknown: "devices", dns_integrity: "globe", tls_integrity: "lock", unsigned_persistence: "power", unsigned_apps: "apps", browser_extensions: "puzzle",
  secrets_on_disk: "key", bluetooth: "signal", defender: "shield", bitlocker: "lock", uac: "shield" };
export const CAT_ICON = { device: "laptop", network: "network", apps: "apps", identity: "fingerprint", ai: "shieldai" };
export function checkIcon(c) { return CHECK_ICON[c.id] || CAT_ICON[c.category] || "shield"; }
/** tile state for a check: fail = orange tile, warn = ink tile with an orange dot, pass = ink tile with a green dot */
export function checkState(st) { return st === "fail" ? "need" : st === "warn" ? "warn" : st === "pass" ? "on" : "off"; }
export function checkTile(c, size) { return tile(checkIcon(c), checkState(c.state), size || "sm"); }
export const STATE_ICON = { pass: "check", fail: "alert", warn: "alert", unknown: "minus", na: "minus" };
export function stateIcon(state, name) { return tile(name || STATE_ICON[state] || "minus", checkState(state), "sm"); }
export const KIND_ICON = { router: "router", "this computer": "laptop", computer: "laptop", phone: "phone", tablet: "tablet", tv: "tv",
  printer: "printer", speaker: "speaker", camera: "camera", iot: "cpu", "smart home": "home", storage: "db", console: "tv", watch: "clock", unknown: "cpu" };
export function chip(text, kind, ic) { return h("span.chip" + (kind ? "." + kind : ""), ic ? icon(ic) : null, text); }
export const STATE_CHIP = { pass: ["Good", "ok"], fail: ["Needs you", "need"], warn: ["Worth a look", "warn"], unknown: ["Unknown", ""], na: ["n/a", ""] };
export function stateChip(state) { const [t, k] = STATE_CHIP[state] || STATE_CHIP.na; return chip(t, k); }
export function sampleTag() { return h("span.chip.sample", { title: "There is no history on this computer yet, so this chart shows an example of what it will look like." }, "Example data"); }

// ---------- the score ring: a thick track, an ink arc (orange under 60), the number centred, the label outside
export function ring(score, opts = {}) {
  const sz = opts.size === "sm" ? 40 : opts.size === "md" ? 128 : 200;
  const w = opts.size === "sm" ? 4.5 : opts.size === "md" ? 11 : 15;
  const r = (sz - w) / 2, c = 2 * Math.PI * r;
  const v = Math.max(0, Math.min(100, score || 0));
  const col = opts.color || (opts.pending ? "var(--surface-3)" : v < 60 ? "var(--orange)" : "var(--ink)");
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${sz} ${sz}`);
  const mk = (cls, extra) => { const e = document.createElementNS(NS, "circle"); Object.entries({ cx: sz / 2, cy: sz / 2, r, fill: "none", "stroke-width": w, class: cls, ...extra }).forEach(([k, x]) => e.setAttribute(k, x)); return e; };
  const val = mk("val", { stroke: col, "stroke-linecap": "round", "stroke-dasharray": c, "stroke-dashoffset": c, transform: `rotate(-90 ${sz / 2} ${sz / 2})` });
  svg.append(mk("track"), val);
  const num = h("b", opts.pending ? "–" : "0");
  const el = h("div.ring" + (opts.size ? "." + opts.size : ""), { role: "img", "aria-label": (opts.aria || "Score") + " " + v + " of 100" }, svg, h("div.mid", num));
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  requestAnimationFrame(() => requestAnimationFrame(() => {
    val.setAttribute("stroke-dashoffset", String(c * (1 - v / 100)));
    if (!opts.pending) { if (reduce || opts.size === "sm") num.textContent = v; else countUp(num, v, 1200); }
  }));
  return el;
}
export function countUp(el, to, ms = 900) {
  const t0 = performance.now();
  const step = (t) => {
    const k = Math.min(1, (t - t0) / ms), e = 1 - Math.pow(1 - k, 3);
    el.textContent = Math.round(to * e).toLocaleString();
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

// ---------- cards
/** A card with a KaDeep-style header: title, a one-line subtitle, actions on the right. */
export function card(title, ...kids) {
  const o = kids[0] && kids[0].__opts ? kids.shift() : {};
  return h("section.card" + (o.cls ? "." + o.cls.split(" ").join(".") : ""), o.attrs || {},
    title ? h("div.hd", h("div.tt", h("h3", title), o.sub ? h("p", o.sub) : null), o.right ? h("div.r", o.right) : null) : null, kids);
}
export const opts = (o) => Object.assign({ __opts: true }, o);
export function empty(ic, title, text, action) {
  return h("div.empty", ic ? tile(ic, "off") : null, title ? h("b", title) : null, text ? h("p", text) : null, action || null);
}
/** A delta chip. good: whether the change is good news (ink) or bad (orange). */
export function delta(text, good, dir) {
  return h("span.delta" + (good ? "" : ".bad"), (dir > 0 ? "▲ " : dir < 0 ? "▼ " : "") + (dir ? String(text).replace(/^[+−-]/, "") : text));
}
/** Labelled horizontal bars: [{label, value, max?, icon?, need?, onClick?, target?}] */
export function hbars(rows, o = {}) {
  const box = h("div.hbars" + (o.wide ? ".wide" : ""));
  rows.forEach((r) => {
    const max = r.max || o.max || 100;
    const fill = h("i");
    const need = r.need !== undefined ? r.need : (o.needBelow !== undefined && r.value < o.needBelow);
    box.append(h("div.hbar" + (need ? ".need" : "") + (r.onClick ? ".click" : ""), { onclick: r.onClick || null, title: r.title || (r.label + ": " + r.value) },
      h("span.l", r.icon ? icon(r.icon) : null, r.label),
      h("span.tr", fill, r.target ? h("span.tg", { style: { left: (100 * r.target / max) + "%" } }) : null),
      h("span.n", r.text !== undefined ? r.text : r.value)));
    requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = Math.max(r.value ? 2 : 0, Math.min(100, 100 * r.value / max)) + "%"; }));
  });
  return box;
}

// ---------- drawer, toast, toggle
let openDrawer = null, lastFocus = null;
export function drawer(title, body, o = {}) {
  closeDrawer();
  lastFocus = document.activeElement;
  const scrim = h("div.scrim", { onclick: closeDrawer });
  const close = h("button.icon-btn", { onclick: closeDrawer, "aria-label": "Close", type: "button" }, icon("x"));
  const d = h("aside.drawer", { role: "dialog", "aria-modal": "true", tabindex: "-1", "aria-label": typeof title === "string" ? title : "Details" },
    h("div.dh", o.lead || null, h("h2", title), close), h("div.db", body));
  document.body.append(scrim, d);
  openDrawer = [scrim, d];
  setTimeout(() => d.focus({ preventScroll: true }), 30);
  return d;
}
export function closeDrawer() {
  if (openDrawer) { openDrawer.forEach((e) => e.remove()); openDrawer = null; if (lastFocus && lastFocus.focus) lastFocus.focus(); }
}
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

let toasts = null;
export function toast(text, bad) {
  if (!toasts) { toasts = h("div.toasts", { role: "status", "aria-live": "polite" }); document.body.append(toasts); }
  const t = h("div.toast" + (bad && bad !== "ok" ? ".bad" : ""), text);
  toasts.append(t);
  setTimeout(() => t.remove(), 4200);
}
export function toggle(on, label, onchange) {
  const b = h("button.toggle", { role: "switch", "aria-checked": String(!!on), "aria-label": label, type: "button" });
  b.addEventListener("click", async () => {
    if (b.classList.contains("busy")) return;
    b.classList.add("busy");
    try { await onchange(b.getAttribute("aria-checked") !== "true", b); } finally { b.classList.remove("busy"); }
  });
  return b;
}
export function setToggle(b, on) { b.setAttribute("aria-checked", String(!!on)); }

// ---------- formatting
export function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return Math.round(s / 60) + " min ago";
  if (s < 86400) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " d ago";
}
export function clock(ts) { const d = new Date(ts * 1000); return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }); }
export function n(x) { return (x || 0).toLocaleString(); }
export function compact(x) {
  x = x || 0;
  if (x >= 1e6) return (x / 1e6).toFixed(x >= 1e7 ? 0 : 1).replace(/\.0$/, "") + "M";
  if (x >= 1e4) return Math.round(x / 1e3) + "k";
  if (x >= 1e3) return (x / 1e3).toFixed(1).replace(/\.0$/, "") + "k";
  return String(Math.round(x));
}
/** "Protected" only when every check has an answer; otherwise say how many have not run yet. */
export function scoreWord(s) {
  if (!s.ready) return "Checking this Mac…";
  const open = (s.counts && s.counts.unknown) || 0;
  if (s.score >= 85) return open ? "Looks good so far (" + open + (open === 1 ? " check" : " checks") + " not run yet)" : "Protected";
  return s.score >= 60 ? "Mostly protected" : "Needs you";
}
