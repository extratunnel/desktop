// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* ExtraTunnel web app: start-up, the frame around every screen, and moving between screens. */
import { get, post, whenSignedOut } from "./api.js";
import { h, clear, icon, brandMark, themeButton, syncThemeColor, toast, loading, toggle, remember, recall } from "./ui.js";
import * as auth from "./views/auth.js";
import * as chat from "./views/chat.js";
import * as files from "./views/files.js";
import * as receipts from "./views/receipts.js";
import * as connect from "./views/connect.js";
import * as settings from "./views/settings.js";
import * as bench from "./views/bench.js";
import * as theSwitch from "./views/switch.js";
import * as activity from "./views/activity.js";
import * as language from "./views/language.js";
import * as team from "./views/team.js";
import * as policies from "./views/policies.js";
import * as teamlive from "./views/teamlive.js";
import * as rules from "./views/rules.js";
import * as welcome from "./views/welcome.js";
import * as connectors from "./views/connectors.js";
import * as deploy from "./views/deploy.js";
import * as devices from "./views/devices.js";
import * as guide from "./views/guide.js";

const VIEWS = { auth, chat, files, receipts, connect, settings, bench, activity, language, switch: theSwitch, team, policies, teamlive, rules, welcome, connectors, deploy, devices, guide };
const LEAD = ["admin", "manager"];
/* The sidebar: groups of screens, each with the roles that may open it (a group's roles apply to its items).
   Owners ("admin") and managers see Team and the company integrations; members see only what they may use. */
const NAV = [
  { group: "Overview", items: [
    { path: "/switch", view: "switch", label: "Home", icon: "home" },
    { path: "/devices", view: "devices", label: "Devices", icon: "phone" },
    { path: "/activity", view: "activity", label: "Activity", icon: "bars" },
    { path: "/live", view: "teamlive", label: "Live", icon: "eye" },
    { path: "/rules", view: "rules", label: "Your rules", icon: "lock", roles: ["member"] }] },
  { group: "Team", roles: LEAD, items: [
    { path: "/team", view: "team", label: "People", icon: "users" },
    { path: "/policies", view: "policies", label: "Policies", icon: "lock" },
    { path: "/policies#lab", view: "policies", hash: "lab", label: "Rules lab", icon: "flask" }] },
  { group: "Integrations", items: [
    { path: "/connectors", view: "connectors", label: "Connectors", icon: "plug", roles: LEAD },
    { path: "/deploy", view: "deploy", label: "Deploy", icon: "rocket", roles: LEAD },
    { path: "/connect", view: "connect", label: "Connect a tool", icon: "link" }] },
  { group: "Records", items: [
    { path: "/receipts", view: "receipts", label: "Receipts", icon: "receipt" },
    { path: "/language", view: "language", label: "Language", icon: "book" },
    { path: "/files", view: "files", label: "Files", icon: "file" },
    { path: "/chat", view: "chat", label: "Chat", icon: "chat" },
    { path: "/benchmarks", view: "bench", label: "Benchmarks", icon: "gauge" }] }
];
const FOOT = [{ path: "/guide", view: "guide", label: "Guide", icon: "book" }, { path: "/settings", view: "settings", label: "Settings", icon: "settings" }];
/* Every screen in the sidebar, one level, each with the roles that may open it. */
const FLAT = [...NAV.flatMap((g) => g.items.map((c) => ({ ...c, roles: c.roles || g.roles }))), ...FOOT];
const MODE_NAMES = { observe: "Observe", protect: "Protect", enforce: "Enforce" };
const ROUTES = [
  [/^\/(?:(?:switch|tunnel)\/?)?$/, "switch", []],
  [/^\/(?:switch|tunnel)\/details$/, "switch", []],          // the old details page is now the "Coverage and set-up" part of Home
  [/^\/welcome$/, "welcome", []],
  [/^\/activity$/, "activity", []],
  [/^\/devices$/, "devices", []],
  [/^\/guide$/, "guide", []],
  [/^\/team$/, "team", []],
  [/^\/policies$/, "policies", []],
  [/^\/connectors$/, "connectors", []],
  [/^\/deploy$/, "deploy", []],
  [/^\/rules$/, "rules", []],
  [/^\/live$/, "teamlive", []],
  [/^\/language$/, "language", []],
  [/^\/chat\/?$/, "chat", []],
  [/^\/chat\/([\w-]+)$/, "chat", ["id"]],
  [/^\/files$/, "files", []],
  [/^\/receipts$/, "receipts", []],
  [/^\/receipts\/([\w-]+)$/, "receipts", ["id"]],
  [/^\/connect$/, "connect", []],
  [/^\/settings(?:\/([\w-]+))?$/, "settings", ["tab"]],
  [/^\/benchmarks$/, "bench", []],
  [/^\/(signin|signup|setup)$/, "auth", ["mode"]]
];

const state = { boot: { setup_needed: false, open_signup: false, version: "" }, user: null, device: null, policy: null };
const app = document.getElementById("app");
let mainEl = null, frame = null, cleanup = null, visit = 0;

function match(pathname) {
  for (const [rx, view, names] of ROUTES) {
    const m = pathname.match(rx);
    if (m) {
      const params = {};
      names.forEach((n, i) => { params[n] = m[i + 1] ? decodeURIComponent(m[i + 1]) : undefined; });
      return { view, params };
    }
  }
  return null;
}

export function navigate(path, opts = {}) {
  if (opts.replace) { history.replaceState(null, "", path); } else { history.pushState(null, "", path); }
  return render(!opts.keepFocus);
}

async function loadMe() {
  try {
    const me = await get("/api/me", { quiet401: true });
    state.user = me.user; state.device = me.device; state.policy = me.policy;
  } catch (e) {
    state.user = null;
    if (e.status !== 401) { throw e; }
  }
}

async function signOut() {
  try { await post("/api/auth/logout"); } catch (e) { /* the session is dropped on this side either way */ }
  state.user = null;
  try { state.boot = await get("/api/state"); } catch (e) { /* keep the last known state */ }
  navigate("/signin", { replace: true });
}

function closeMenus(except) {
  document.querySelectorAll("details.menu[open]").forEach((d) => { if (d !== except) { d.open = false; } });
}

const may = (n) => !n.roles || (state.user && n.roles.includes(state.user.role));
/* Only what this person's role may use. */
function navFor() {
  return NAV.filter(may).map((g) => ({ ...g, items: g.items.filter(may) })).filter((g) => g.items.length);
}

function navLink(n) {
  return h("a.side-link", { href: n.path, dataset: { view: n.view, hash: n.hash || "", tip: n.label } },
    icon(n.icon), h("span.side-lbl", n.label));
}

/* ---------- The sidebar: brand, the live switch, the screens, and who is signed in ---------- */
let shell = null, statusTimer = null, statusBusy = false, menuBtn = null, tipEl = null;
const RAIL = "(min-width: 720px) and (max-width: 1099.98px)", DRAWER = "(max-width: 719.98px)";

function setDrawer(open) {
  if (!shell) { return; }
  const was = shell.classList.contains("drawer");
  shell.classList.toggle("drawer", open);
  if (menuBtn) { menuBtn.setAttribute("aria-expanded", String(open)); }
  const side = shell.querySelector(".side");
  if (open && !was) { setTimeout(() => { const first = side.querySelector(".side-link"); if (first && shell.classList.contains("drawer")) { first.focus(); } }, 60); }
  if (!open && was && side.contains(document.activeElement) && menuBtn) { menuBtn.focus(); }
}

function railCollapsed() {
  return !!shell && matchMedia(RAIL).matches && !shell.classList.contains("pinned");
}

function showTip(el) {
  if (!railCollapsed() || !el.dataset.tip) { return; }
  if (!tipEl) { tipEl = h("div.side-tip", { role: "tooltip", "aria-hidden": "true" }); document.body.append(tipEl); }
  const r = el.getBoundingClientRect();
  tipEl.textContent = el.dataset.tip;
  tipEl.style.top = Math.round(r.top + r.height / 2) + "px";
  tipEl.style.left = Math.round(r.right + 10) + "px";
  tipEl.hidden = false;
}
function hideTip() { if (tipEl) { tipEl.hidden = true; } }

function drawStatus(box, st) {
  const on = !!(st && st.on), needs = on && st.state !== "on";
  const word = statusBusy ? (statusBusy === "on" ? "Turning on" : "Turning off") : !st ? "Not reachable" : !on ? "Off" : needs ? "Needs you"
    : st.stance && st.stance.id === "observe" ? "Watching" : "Protected";      /* the same words as Home */
  const cls = statusBusy ? "busy" : !on ? "off" : needs ? "need" : "on";
  const mode = st && st.stance && st.stance.id ? MODE_NAMES[st.stance.id] || st.stance.id : null;
  const canFlip = !!(st && st.can_flip) && !statusBusy;
  const sw = toggle(on, on ? "Turn ExtraTunnel off for this computer" : "Turn ExtraTunnel on for this computer", flipFromSide, !canFlip);
  sw.classList.add("sw-sm");
  if (st && !st.can_flip) { sw.title = "Only the owner of this ExtraTunnel can turn it on or off."; }
  box.className = "side-status is-" + cls;
  box.dataset.tip = word + (mode ? " · " + mode : "");
  clear(box,
    h("a.ss-main", { href: "/switch", "aria-label": "Tunnel: " + word + (mode ? ", mode " + mode : "") },
      h("i.ss-dot", { "aria-hidden": "true" }),
      h("span.ss-text", h("b", word), mode ? h("span.ss-mode", mode) : null)),
    sw);
}

async function refreshStatus() {
  const box = shell && shell.querySelector(".side-status");
  if (!box || statusBusy || document.hidden) { return; }
  let st = null;
  try { st = await get("/api/switch"); } catch (e) { st = null; }
  if (!statusBusy && box.isConnected) { drawStatus(box, st); }
}

async function flipFromSide(on) {
  const box = shell && shell.querySelector(".side-status");
  statusBusy = on ? "on" : "off";
  if (box) { drawStatus(box, null); }
  window.dispatchEvent(new CustomEvent("et-side-flip", { detail: { busy: statusBusy } }));    /* Home shows the same switch */
  let st = null;
  try {
    const res = await post("/api/switch", { on, source: "web" });
    st = res.status || null;
  } catch (e) {
    st = e.data && e.data.status ? e.data.status : null;
    toast(e.message, true);
  }
  statusBusy = false;
  if (box && box.isConnected) { if (st) { drawStatus(box, st); } else { refreshStatus(); } }
  window.dispatchEvent(new CustomEvent("et-side-flip", { detail: { busy: null, status: st } }));
}

function buildFrame(signedIn) {
  const kind = signedIn ? "in:" + state.user.role : "out";
  if (frame === kind) { return; }
  frame = kind;
  clearInterval(statusTimer); statusTimer = null; shell = null;
  mainEl = h("main", { id: "main", tabindex: "-1" });
  const offline = h("div.offline", { hidden: navigator.onLine, role: "status" }, "This browser is offline. Nothing can be sent until the ExtraTunnel device is reachable again.");
  window.ononline = () => { offline.hidden = true; };
  window.onoffline = () => { offline.hidden = false; };
  if (!signedIn) {
    clear(app, mainEl);
    return;
  }
  const brand = () => h("a.brand", { href: "/switch", "aria-label": "ExtraTunnel, go to Home" }, brandMark(), h("span.side-lbl", "ExtraTunnel"));
  let pinned = recall("et-rail-open", "0") === "1";
  const pin = h("button.icon-btn.side-pin", { type: "button", "aria-label": "Show labels in the sidebar", "aria-pressed": String(pinned),
    onclick: () => {
      pinned = !pinned;
      shell.classList.toggle("pinned", pinned);
      pin.setAttribute("aria-pressed", String(pinned));
      remember("et-rail-open", pinned ? "1" : "0");
    } }, icon("sidebar"));
  const close = h("button.icon-btn.side-close", { type: "button", "aria-label": "Close the menu", onclick: () => setDrawer(false) }, icon("x"));
  const status = h("div.side-status");
  drawStatus(status, null);
  const groups = navFor().map((g) => h("div.side-group", { role: "group", "aria-label": g.group },
    h("p.side-gh", { "aria-hidden": "true" }, h("span.side-lbl", g.group)), g.items.map(navLink)));
  const initial = (state.user.name || state.user.email || "?").trim().charAt(0).toUpperCase();
  const who = h("div.side-who",
    h("a.side-me", { href: "/settings/account", dataset: { tip: state.user.name + " · " + (state.user.role_label || "Member") }, "aria-label": "Your account: " + state.user.name },
      h("span.avatar", { "aria-hidden": "true" }, initial),
      h("span.side-lbl.me-text", h("b", { dataset: { me: "name" } }, state.user.name), h("span", state.user.role_label || "Member"))),
    h("button.icon-btn.side-out", { type: "button", onclick: signOut, "aria-label": "Sign out", dataset: { tip: "Sign out" } }, icon("out")));
  const theme = themeButton();
  theme.dataset.tip = "Light or dark";
  const side = h("aside.side", { id: "side", "aria-label": "Sidebar" },
    h("div.side-top", brand(), pin, close),
    status,
    h("nav.side-nav", { "aria-label": "Main" }, groups),
    h("div.side-end", FOOT.map(navLink), h("div.side-row", who, theme)));
  menuBtn = h("button.icon-btn.line.mtop-menu", { type: "button", "aria-label": "Open the menu", "aria-controls": "side", "aria-expanded": "false",
    onclick: () => setDrawer(!shell.classList.contains("drawer")) }, icon("menu"));
  const mtop = h("header.mtop", brand(), menuBtn);
  const scrim = h("button.side-scrim", { type: "button", tabindex: "-1", "aria-label": "Close the menu", onclick: () => setDrawer(false) });
  shell = h("div.shell" + (pinned ? ".pinned" : ""), side, scrim, h("div.content", mtop, offline, mainEl));
  side.addEventListener("mouseover", (e) => { const t = e.target.closest("[data-tip]"); if (t) { showTip(t); } });
  side.addEventListener("mouseout", hideTip);
  side.addEventListener("focusin", (e) => { const t = e.target.closest("[data-tip]"); if (t && t.matches(":focus-visible")) { showTip(t); } else { hideTip(); } });
  side.addEventListener("focusout", hideTip);
  side.addEventListener("scroll", hideTip, true);
  clear(app, h("a.skip", { href: "#main", onclick: (e) => { e.preventDefault(); mainEl.focus(); } }, "Skip to content"), shell);
  refreshStatus();
  statusTimer = setInterval(refreshStatus, 6000);
}

function current(view) {
  const hash = location.hash.slice(1);
  return FLAT.find((n) => n.view === view && n.hash && n.hash === hash) || FLAT.find((n) => n.view === view && !n.hash);
}

function markCurrent(view) {
  const on = current(view);
  document.querySelectorAll(".side [data-view]").forEach((a) => {
    if (on && a.getAttribute("href") === on.path) { a.setAttribute("aria-current", "page"); } else { a.removeAttribute("aria-current"); }
  });
  document.querySelectorAll('[data-me="name"]').forEach((el) => { el.textContent = state.user ? state.user.name : ""; });
}

/* Rules lab is part of a screen: scroll to them once the screen has drawn them. */
function toHash(tries = 20) {
  const id = location.hash.slice(1);
  if (!id) { return; }
  const el = document.getElementById(id);
  if (el) {
    el.scrollIntoView({ behavior: "smooth", block: "start" });
    const target = el.matches("[data-focus-target]") ? el : el.querySelector("[data-focus-target]");    /* "Rules lab" lands in its box */
    if (target) { target.focus({ preventScroll: true }); }
  }
  else if (tries > 0) { setTimeout(() => toHash(tries - 1), 100); }
}

async function render(moveFocus) {
  const turn = ++visit;
  closeMenus();
  let hit = match(location.pathname);
  if (!state.user) {
    if (!hit || hit.view !== "auth" || (state.boot.setup_needed && hit.params.mode !== "setup") || (!state.boot.setup_needed && hit.params.mode === "setup")) {
      if (hit && hit.view !== "auth") { try { sessionStorage.setItem("et-next", location.pathname + location.search); } catch (e) { /* ignore */ } }
      const target = state.boot.setup_needed ? "/setup" : (hit && hit.view === "auth" && hit.params.mode !== "setup" ? location.pathname + location.search : "/signin");
      history.replaceState(null, "", target);
      hit = match(location.pathname);
    }
  } else if (hit && FLAT.some((n) => n.view === hit.view && n.roles && !n.roles.includes(state.user.role))) {
    const to = hit.view === "rules" ? "/team" : "/rules";
    history.replaceState(null, "", state.user.role === "member" ? "/rules" : to);
    hit = match(location.pathname);
  } else if (!hit || hit.view === "auth") {
    history.replaceState(null, "", "/switch");
    hit = match("/switch");
  }
  if (cleanup) { try { cleanup(); } catch (e) { /* a screen failed to tidy up; carry on */ } cleanup = null; }
  buildFrame(!!state.user);
  setDrawer(false);
  hideTip();
  markCurrent(hit.view);
  const nav = current(hit.view);
  document.title = (nav ? nav.label + " · " : "") + "ExtraTunnel";
  clear(mainEl, loading());
  mainEl.scrollTop = 0;
  const ctx = {
    state, params: hit.params, query: new URLSearchParams(location.search), navigate, signOut,
    alive: () => turn === visit,
    async refreshMe() { await loadMe(); markCurrent(hit.view); },
    async signedIn() {
      await loadMe();
      try { state.boot = await get("/api/state"); } catch (e) { /* keep */ }
      let next = "/switch";
      try { next = sessionStorage.getItem("et-next") || next; sessionStorage.removeItem("et-next"); } catch (e) { /* ignore */ }
      navigate(next, { replace: true });
    }
  };
  try {
    const holder = h("div", { style: "height:100%" });
    const result = await VIEWS[hit.view].mount(holder, ctx);
    if (turn !== visit) { if (typeof result === "function") { result(); } return; }
    clear(mainEl, holder);
    cleanup = typeof result === "function" ? result : null;
    if (moveFocus) { mainEl.focus({ preventScroll: true }); }
    if (location.hash) { requestAnimationFrame(() => toHash()); }
  } catch (e) {
    if (turn !== visit) { return; }
    clear(mainEl, h("div.page.narrow", h("div.empty", icon("alert"), h("b", "This screen could not be opened"),
      h("p", e && e.message ? e.message : "Something unexpected happened."),
      h("button.btn.sm", { type: "button", onclick: () => render(false) }, "Try again"))));
    if (!(e && e.status !== undefined)) { console.error(e); }
  }
}

/* Links inside the app move between screens without reloading the page. */
document.addEventListener("click", (e) => {
  const openMenu = document.querySelector("details.menu[open]");
  if (openMenu && !openMenu.contains(e.target)) { openMenu.open = false; }
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) { return; }
  const a = e.target.closest ? e.target.closest("a[href]") : null;
  if (!a || a.target || a.hasAttribute("download")) { return; }
  const url = new URL(a.href, location.href);
  if (url.origin !== location.origin || /^\/(api|v1|t)\//.test(url.pathname) || url.pathname.startsWith("/assets/")) { return; }
  e.preventDefault();
  if (url.pathname + url.search === location.pathname + location.search) {
    closeMenus(); setDrawer(false);
    if (url.hash !== location.hash) { history.pushState(null, "", url.pathname + url.search + url.hash); const hit = match(url.pathname); if (hit) { markCurrent(hit.view); } toHash(); }
    return;
  }
  navigate(url.pathname + url.search + url.hash);
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeMenus(); hideTip(); if (shell && shell.classList.contains("drawer")) { setDrawer(false); } } });
window.addEventListener("et-switch", () => refreshStatus());
window.addEventListener("popstate", () => render(false));
whenSignedOut(() => {
  if (!state.user) { return; }
  state.user = null;
  toast("You have been signed out. Sign in again to carry on.", true);
  navigate("/signin", { replace: true });
});

async function start() {
  syncThemeColor();
  clear(app, loading("Starting"));
  try {
    state.boot = await get("/api/state");
    await loadMe();
  } catch (e) {
    clear(app, h("div.auth", h("div.auth-in", h("div.empty", icon("alert"), h("b", "The ExtraTunnel device is not answering"),
      h("p", e.message), h("button.btn.sm", { type: "button", onclick: start }, "Try again")))));
    return;
  }
  await render(false);
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => { /* the app works without it */ });
  }
}

start();
