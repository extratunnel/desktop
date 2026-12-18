// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Small building blocks shared by every screen: element helper, icons, dialogs, copy, formatting. */

/** h("div.card.stack", {onclick}, child, ...) -> element. Children may be strings, nodes, arrays or empty. */
export function h(spec, attrs, ...children) {
  const [tag, ...classes] = spec.split(".");
  const el = document.createElement(tag || "div");
  if (classes.length) { el.className = classes.join(" "); }
  if (attrs && (attrs instanceof Node || typeof attrs !== "object" || Array.isArray(attrs))) {
    children.unshift(attrs);
    attrs = null;
  }
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) { continue; }
    if (key.startsWith("on") && typeof value === "function") {
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === "class") {
      el.className = (el.className + " " + value).trim();
    } else if (key === "dataset") {
      Object.assign(el.dataset, value);
    } else if (key in el && !key.startsWith("aria") && key !== "list" && key !== "form" && key !== "role" && key !== "spellcheck") {
      el[key] = value;
    } else {
      el.setAttribute(key, value === true ? "" : value);
    }
  }
  add(el, children);
  return el;
}

export function add(el, children) {
  for (const child of [].concat(children)) {
    if (child === null || child === undefined || child === false) { continue; }
    if (Array.isArray(child)) { add(el, child); } else { el.append(child instanceof Node ? child : String(child)); }
  }
  return el;
}

export function clear(el, ...children) {
  el.replaceChildren();
  add(el, children);
  return el;
}

/* ---------- Icons (drawn with the current text colour) ---------- */
const PATHS = {
  chat: '<path d="M4 5.5h16v11H9.5L5 20v-3.5H4z"/>',
  file: '<path d="M6 3.5h8l4 4v13H6z"/><path d="M14 3.5v4h4"/>',
  table: '<rect x="3.5" y="5" width="17" height="14" rx="2"/><path d="M3.5 10h17M3.5 14.5h17M9.5 5v14"/>',
  receipt: '<path d="M6 3.5h12v17l-3-2-3 2-3-2-3 2z"/><path d="M9 8.5h6M9 12.5h6"/>',
  plug: '<path d="M9 3v5M15 3v5M6.5 8h11v3a5.5 5.5 0 0 1-11 0zM12 16.5V21"/>',
  settings: '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
  chart: '<path d="M4 20V4M4 20h16M8.5 16v-5M12.5 16V8M16.5 16v-3"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  send: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  stop: '<rect x="7" y="7" width="10" height="10" rx="1.5"/>',
  clip: '<path d="M19 11.5l-7.2 7.2a4.2 4.2 0 0 1-6-6L13 5.500a2.800 2.800 0 0 1 4 4l-7.200 7.200a1.400 1.400 0 0 1-2-2L14.500 8"/>',
  copy: '<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5v-2a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2"/>',
  check: '<path d="M5 12.5l4.500 4.500L19 7.500"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  more: '<circle cx="5.5" cy="12" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="18.5" cy="12" r="1.2"/>',
  trash: '<path d="M4.500 7h15M9.500 7V4.500h5V7M6.500 7l1 13h9l1-13M10 11v5.500M14 11v5.500"/>',
  shield: '<path d="M12 3.500l7 2.500v5.500c0 4.300-2.900 7.300-7 9-4.100-1.700-7-4.700-7-9V6z"/><path d="M9 12l2.200 2.200L15.200 10"/>',
  lock: '<rect x="5.500" y="10.500" width="13" height="9.500" rx="2"/><path d="M8.500 10.500V8a3.500 3.500 0 0 1 7 0v2.500"/>',
  key: '<circle cx="8" cy="15.500" r="3.500"/><path d="M10.700 13l8.300-8.300M15.500 8l2.500 2.500M18 5.500L20 7.500"/>',
  book: '<path d="M5 4.500h10.500a3 3 0 0 1 3 3V20H8a3 3 0 0 1-3-3z"/><path d="M5 17a3 3 0 0 1 3-3h10.500M9 8.500h5.500"/>',
  down: '<path d="M12 4v11M7 10.500l5 5 5-5M5 20h14"/>',
  alert: '<path d="M12 4l9 15.500H3z"/><path d="M12 10v4.500M12 17.300v.2"/>',
  info: '<circle cx="12" cy="12" r="8.500"/><path d="M12 11v5.500M12 7.800v.2"/>',
  user: '<circle cx="12" cy="8.500" r="3.500"/><path d="M5 20c.6-3.600 3.400-5.500 7-5.500s6.400 1.900 7 5.500"/>',
  out: '<path d="M10 4.500H5.500v15H10M14.500 8l4 4-4 4M18.500 12h-9"/>',
  phone: '<rect x="7" y="3" width="10" height="18" rx="2.500"/><path d="M11 17.500h2"/>',
  code: '<path d="M8.500 7.500L4 12l4.500 4.500M15.500 7.500L20 12l-4.500 4.500M13.500 5l-3 14"/>',
  globe: '<circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c2.500 2.600 3.500 5.400 3.500 8.500s-1 5.900-3.500 8.500c-2.500-2.600-3.500-5.400-3.500-8.500s1-5.900 3.500-8.500z"/>',
  block: '<circle cx="12" cy="12" r="8.500"/><path d="M6 6l12 12"/>',
  edit: '<path d="M4.500 19.500l1-4L16 5l3 3L8.500 18.500z"/><path d="M13.500 7.500l3 3"/>',
  chevron: '<path d="M8 10l4 4 4-4"/>',
  device: '<rect x="4" y="5" width="16" height="11" rx="2"/><path d="M2.500 19.500h19"/>',
  power: '<path d="M12 3.500v8"/><path d="M6.700 6.800a7.800 7.800 0 1 0 10.600 0"/>',
  bars: '<path d="M3.500 20h17"/><rect x="5" y="12" width="3.200" height="5" rx="1"/><rect x="10.400" y="6" width="3.200" height="11" rx="1"/><rect x="15.800" y="9" width="3.200" height="8" rx="1"/>',
  gauge: '<path d="M4.300 17.500a8.500 8.500 0 1 1 15.400 0"/><path d="M12 14.200l3.600-4.200"/><circle cx="12" cy="14.200" r="1.300"/><path d="M7 9.400l1 .9M12 6.200v1.300M5.600 14h1.300M17.100 14h1.300"/>',
  pause: '<path d="M9 6v12M15 6v12"/>',
  play: '<path d="M8 5.500v13l10.500-6.500z"/>',
  search: '<circle cx="11" cy="11" r="6.500"/><path d="M16 16l4.500 4.500"/>',
  pulse: '<path d="M3 12.500h4l2.500-7 4.500 13 2.500-6H21"/>',
  eye: '<path d="M2.500 12c2.300-4.200 5.500-6.300 9.500-6.300s7.200 2.100 9.500 6.300c-2.300 4.200-5.500 6.300-9.500 6.300S4.800 16.200 2.500 12z"/><circle cx="12" cy="12" r="2.800"/>',
  pen: '<path d="M6 3.500h12v17l-3-2-3 2-3-2-3 2z"/><path d="M9 13l2 2 4-5"/>',
  home: '<path d="M4 10.5L12 4l8 6.5V20h-5.5v-5.5h-5V20H4z"/>',
  users: '<circle cx="9" cy="8.5" r="3.2"/><path d="M3.5 19.5c.5-3.3 2.8-5 5.5-5s5 1.7 5.5 5"/><path d="M15.5 5.6a3 3 0 0 1 0 5.8M17.5 14.8c1.7.6 2.7 2.2 3 4.7"/>',
  flask: '<path d="M9.5 3.5h5M10.5 3.5v6L5 19a1.2 1.2 0 0 0 1 1.5h12a1.2 1.2 0 0 0 1-1.5l-5.5-9.5v-6"/><path d="M7.5 15h9"/>',
  rocket: '<path d="M12 3.5c3 2 4.5 5 4.5 8.5l-2 4h-5l-2-4c0-3.5 1.5-6.5 4.5-8.5z"/><circle cx="12" cy="10" r="1.6"/><path d="M9.5 16L7 18.5M14.5 16l2.5 2.5M12 18v2.5"/>',
  link: '<path d="M10 14a3.8 3.8 0 0 0 5.4 0l3-3a3.8 3.8 0 0 0-5.4-5.4l-1.2 1.2"/><path d="M14 10a3.8 3.8 0 0 0-5.4 0l-3 3a3.8 3.8 0 0 0 5.4 5.4l1.2-1.2"/>',
  sidebar: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><path d="M9.5 4.5v15"/>',
  card: '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="M3 10h18M7 14.5h4"/>',
  id: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2.200"/><path d="M5.800 16c.7-1.600 1.800-2.300 3.200-2.300s2.500.7 3.200 2.300M14.500 10h3.500M14.500 13.500h3.500"/>',
  mail: '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="M3.500 7l8.500 6.500L20.500 7"/>',
  pin: '<path d="M12 21s-6.500-5.600-6.500-11a6.500 6.500 0 0 1 13 0c0 5.400-6.500 11-6.500 11z"/><circle cx="12" cy="10" r="2.300"/>',
  cash: '<rect x="2.500" y="6" width="19" height="12" rx="2"/><circle cx="12" cy="12" r="2.600"/><path d="M6 9.500v5M18 9.500v5"/>',
  calendar: '<rect x="3.5" y="5" width="17" height="15" rx="2"/><path d="M3.500 9.500h17M8 3v4M16 3v4"/>',
  tag: '<path d="M3.500 12.200V4.500h7.700l9.300 9.300-7.700 7.700z"/><circle cx="8" cy="9" r="1.400"/>'
};

export function icon(name, cls) {
  const wrap = document.createElement("span");
  wrap.innerHTML = '<svg class="ico' + (cls ? " " + cls : "") + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
    'stroke-width="1.700" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (PATHS[name] || "") + "</svg>";
  return wrap.firstChild;
}

export function brandMark() {
  const wrap = document.createElement("span");
  wrap.innerHTML = '<svg class="mark" viewBox="0 0 28 20" aria-hidden="true"><path d="M8 1.500H2v17h6M20 1.500h6v17h-6" fill="none" ' +
    'stroke="currentColor" stroke-width="3"/><rect x="11" y="7" width="6" height="6"/></svg>';
  return wrap.firstChild;
}

export function themeButton() {
  const btn = h("button.theme", { type: "button", "aria-label": "Switch between light and dark", title: "Light or dark" });
  btn.innerHTML = '<svg class="moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.800" stroke-linecap="round" ' +
    'stroke-linejoin="round" aria-hidden="true"><path d="M20 14.500A8 8 0 0 1 9.500 4a8 8 0 1 0 10.500 10.500z"/></svg>' +
    '<svg class="sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.800" stroke-linecap="round" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.500 1.500M17.500 17.500 19 19M19 5l-1.500 1.500M6.500 17.500 5 19"/></svg>';
  btn.addEventListener("click", () => {
    const root = document.documentElement;
    const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    remember("et-theme", next);
    syncThemeColor();
  });
  return btn;
}

/** Keep the browser's own chrome (phone status bar) on the page background of the current theme. */
export function syncThemeColor() {
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) { meta.setAttribute("content", getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()); }
}

export function remember(key, value) {
  try { localStorage.setItem(key, value); } catch (e) { /* private mode */ }
}
export function recall(key, fallback) {
  try { const v = localStorage.getItem(key); return v === null ? fallback : v; } catch (e) { return fallback; }
}

/* ---------- Toasts, copy ---------- */
let toastBox = null;
export function toast(message, bad) {
  if (!toastBox) {
    toastBox = h("div.toasts", { role: "status", "aria-live": "polite" });
    document.body.append(toastBox);
  }
  const node = h("div.toast" + (bad ? ".bad" : ""), message);
  toastBox.append(node);
  setTimeout(() => node.remove(), bad ? 6000 : 2400);
}

export async function copyText(text, done) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch (e) {
    const ta = h("textarea", { value: text, readOnly: true, style: "position:fixed;opacity:0;top:0;left:0" });
    document.body.append(ta);
    ta.select();
    try { ok = document.execCommand("copy"); } catch (e2) { ok = false; }
    ta.remove();
  }
  toast(ok ? (done || "Copied") : "Could not copy. Select the text and copy it by hand.", !ok);
  return ok;
}

export function copyButton(getText, label, cls) {
  return h("button.btn.quiet." + (cls || "xs"), { type: "button", onclick: () => copyText(typeof getText === "function" ? getText() : getText) },
    icon("copy"), label || "Copy");
}

/** A line of text or code with its own copy button. */
export function copyLine(text, opts = {}) {
  return h("div.copy-line" + (opts.wrap ? ".wrap" : ""), h(opts.block ? "pre" : "code", { tabindex: "0" }, text), copyButton(text, opts.label));
}

/* ---------- Dialogs ---------- */
export function openDialog({ title, body, foot, small, onClose }) {
  const dlg = h("dialog" + (small ? ".sm" : ""), { "aria-label": typeof title === "string" ? title : "Dialog" });
  const close = () => { if (dlg.open) { dlg.close(); } };
  const head = h("div.dlg-head", h("h2", title),
    h("button.icon-btn", { type: "button", "aria-label": "Close", onclick: close }, icon("x")));
  const bodyEl = h("div.dlg-body", body);
  const footEl = foot ? h("div.dlg-foot", foot) : null;
  dlg.append(h("div.dlg", head, bodyEl, footEl));
  dlg.addEventListener("click", (e) => { if (e.target === dlg) { close(); } });
  dlg.addEventListener("close", () => { dlg.remove(); if (onClose) { onClose(); } });
  document.body.append(dlg);
  dlg.showModal();
  return { el: dlg, body: bodyEl, foot: footEl, close };
}

export function confirmDialog({ title, text, yes, danger }) {
  return new Promise((resolve) => {
    let answer = false;
    const ok = h("button.btn.sm" + (danger ? ".danger" : ""), { type: "button" }, yes || "Yes");
    const no = h("button.btn.sm.quiet", { type: "button" }, "Cancel");
    const dlg = openDialog({ title, small: true, body: h("p.muted", text), foot: [no, ok], onClose: () => resolve(answer) });
    ok.addEventListener("click", () => { answer = true; dlg.close(); });
    no.addEventListener("click", () => dlg.close());
    no.focus();
  });
}

/* ---------- Small pieces ---------- */
export function banner(kind, iconName, title, text) {
  return h("div.banner." + kind, { role: kind === "warn" ? "alert" : null }, icon(iconName), h("div", title ? h("b", title) : null, text ? h("p", text) : null));
}

export function empty(iconName, title, text, action) {
  return h("div.empty", icon(iconName), h("b", title), text ? h("p", text) : null, action || null);
}

export function loading(text) {
  return h("div.loading", { role: "status" }, h("span.spin"), text || "Loading");
}

export function field(label, control, hint) {
  return h("label.field", h("span", label, hint ? h("span.hint", " · " + hint) : null), control);
}

export function toggle(pressed, label, onChange, disabled) {
  const btn = h("button.sw", { type: "button", "aria-pressed": String(!!pressed), "aria-label": label, disabled: !!disabled });
  btn.addEventListener("click", () => {
    const next = btn.getAttribute("aria-pressed") !== "true";
    btn.setAttribute("aria-pressed", String(next));
    if (onChange) { onChange(next, btn); }
  });
  return btn;
}

/** A small either-or control. options: [[value, text], ...]. Calls onPick(value) when the choice changes. */
export function seg(options, current, onPick, label, cls) {
  const el = h("div.seg" + (cls ? "." + cls : ""), { role: "group", "aria-label": label });
  options.forEach(([value, text]) => {
    const btn = h("button", { type: "button", "aria-pressed": String(value === current) }, text);
    btn.addEventListener("click", () => {
      if (btn.getAttribute("aria-pressed") === "true") { return; }
      el.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
      onPick(value);
    });
    el.append(btn);
  });
  return el;
}

export function formMessage(el, text, good) {
  el.hidden = !text;
  el.textContent = text || "";
  el.className = "form-msg " + (good ? "good" : "bad");
  if (!good && text) { el.setAttribute("role", "alert"); } else { el.removeAttribute("role"); }
}

/** Run an async action from a button: disables it, shows progress, reports a failure in plain words. */
export async function busy(button, work, msgEl) {
  if (button.disabled) { return undefined; }
  button.disabled = true;
  if (msgEl) { formMessage(msgEl, ""); }
  try {
    return await work();
  } catch (e) {
    if (msgEl) { formMessage(msgEl, e.message); } else { toast(e.message, true); }
    return undefined;
  } finally {
    button.disabled = false;
  }
}

/* ---------- Words and numbers ---------- */
export const TYPES = {
  NAME: ["name", "names"], TERM: ["unusual word", "unusual words"], AMT: ["amount", "amounts"],
  NUM: ["number", "numbers"], DATE: ["date", "dates"], ID: ["ID number", "ID numbers"],
  EMAIL: ["email address", "email addresses"], PHONE: ["phone number", "phone numbers"],
  URL: ["web address", "web addresses"], CODE: ["code", "codes"], SECRET: ["secret", "secrets"],
  CARD: ["card number", "card numbers"], IP: ["network address", "network addresses"], ADDR: ["street address", "street addresses"]
};

export function typeName(type, n) {
  const pair = TYPES[type];
  if (!pair) { return type.toLowerCase(); }
  return n === 1 ? pair[0] : pair[1];
}

export function typeTitle(type) {
  const name = typeName(type, 2);
  return name.charAt(0).toUpperCase() + name.slice(1);
}

export function plural(n, one, many) {
  return n.toLocaleString() + " " + (n === 1 ? one : (many || one + "s"));
}

export function countLine(counts) {
  const parts = Object.entries(counts || {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1])
    .map(([type, n]) => n + " " + typeName(type, n));
  return parts.join(" · ");
}

export function totalOf(counts) {
  return Object.values(counts || {}).reduce((a, b) => a + b, 0);
}

export function fmtBytes(n) {
  if (n === null || n === undefined) { return ""; }
  if (n < 1000) { return n + " bytes"; }
  if (n < 1000 * 1000) { return (n / 1000).toFixed(n < 10000 ? 1 : 0) + " KB"; }
  return (n / 1e6).toFixed(1) + " MB";
}

const DAY = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short" });
const DAY_YEAR = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", year: "numeric" });
const CLOCK = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
const FULL = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });

/** Seconds since 1970 -> "14:02" today, "23 Nov, 14:02" this year, otherwise with the year. */
export function fmtTime(seconds) {
  if (!seconds) { return ""; }
  const d = new Date(seconds * 1000), now = new Date();
  if (d.toDateString() === now.toDateString()) { return "Today " + CLOCK.format(d); }
  if (d.getFullYear() === now.getFullYear()) { return DAY.format(d) + ", " + CLOCK.format(d); }
  return DAY_YEAR.format(d);
}

const CLOCK_S = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
/** Seconds since 1970 -> "14:02:31", for things that happened moments ago. */
export function fmtClock(seconds) {
  return seconds ? CLOCK_S.format(new Date(seconds * 1000)) : "";
}

export function fmtFull(seconds) {
  return seconds ? FULL.format(new Date(seconds * 1000)) : "";
}

export function timeEl(seconds) {
  return h("time.num", { dateTime: new Date(seconds * 1000).toISOString(), title: fmtFull(seconds) }, fmtTime(seconds));
}

export const SURFACES = {
  chat: "Chat in this app",
  extension: "Browser extension",
  "gateway-anthropic": "Connected app (Claude format)",
  "gateway-anthropic-count": "Connected app (size check)",
  "gateway-openai": "Connected app (OpenAI format)",
  mcp: "Data tools for agents",
  intercept: "App on this computer",
  "intercept-anthropic": "App on this computer (Claude format)",
  "intercept-anthropic-count": "App on this computer (size check)",
  "intercept-openai": "App on this computer (OpenAI format)",
  "intercept-responses": "App on this computer (OpenAI format)",
  "intercept-gemini": "App on this computer (Gemini format)",
  "intercept-gemini-count": "App on this computer (size check)",
  "intercept-chatgpt": "ChatGPT website or app",
  "intercept-claude": "Claude website or app",
  "intercept-gemini-web": "Gemini website"
};
export function surfaceName(surface) { return SURFACES[surface] || surface || "Unknown"; }

export function debounce(fn, ms) {
  let timer = null;
  const wrapped = (...args) => { clearTimeout(timer); timer = setTimeout(() => fn(...args), ms); };
  wrapped.cancel = () => clearTimeout(timer);
  return wrapped;
}
