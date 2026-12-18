// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// ExtraTunnel Security: the frame (sidebar, top bar), moving between screens, and the summary every screen shares.
import { get, post } from "./api.js";
import { h, clear, icon, toast, closeDrawer, ring, scoreWord } from "./ui.js";
import { disposeAll, resizeAll } from "./charts.js";
import * as overview from "./pages/overview.js";
import * as network from "./pages/network.js";
import * as apps from "./pages/apps.js";
import * as identity from "./pages/identity.js";
import * as ai from "./pages/ai.js";
import * as seal from "./pages/seal.js";
import * as device from "./pages/device.js";
import * as insights from "./pages/insights.js";
import * as compliance from "./pages/compliance.js";
import * as receipts from "./pages/receipts.js";
import * as settings from "./pages/settings.js";
import * as signin from "./pages/signin.js";
import * as setup from "./pages/setup.js";

const NAV = [
  { id: "overview", label: "Overview", icon: "overview", mod: overview },
  { id: "network", label: "Network", icon: "network", mod: network, cats: ["network"] },
  { id: "apps", label: "Apps and files", icon: "apps", mod: apps, cats: ["apps"] },
  { id: "identity", label: "Identity", icon: "identity", mod: identity, cats: ["identity"] },
  { gap: "AI" },
  { id: "ai", label: "AI calls", icon: "ai", mod: ai, cats: ["ai"] },
  { id: "seal", label: "Seal text", icon: "lock", mod: seal },
  { gap: "Understand" },
  { id: "insights", label: "Insights", icon: "insights", mod: insights },
  { id: "compliance", label: "Law readiness", icon: "compliance", mod: compliance },
  { id: "receipts", label: "Receipts", icon: "receipts", mod: receipts },
];
const FOOT = { id: "settings", label: "Settings", icon: "settings", mod: settings };
// pages that are not in the sidebar: they light up their parent's item
const HIDDEN = [{ id: "device", label: "This computer", parent: "settings", mod: device }];
const FULL = { welcome: signin, setup };
export const state = { summary: null, listeners: new Set() };
const app = document.getElementById("app");
let renderedPath = null;
let cleanup = null, timer = null, shellBuilt = false, mainEl = null, topEl = null, sideScore = null, who = null;

export function go(path, replace) {
  const url = path.startsWith("/security") ? path : "/security/" + path.replace(/^\//, "");
  if (replace) history.replaceState(null, "", url); else history.pushState(null, "", url);
  render();
}

export async function refresh() {
  try {
    state.summary = await get("/api/sec/summary");
    state.listeners.forEach((fn) => { try { fn(state.summary); } catch (e) { console.error(e); } });
    paintSide();
  } catch (e) { /* keep the last one */ }
  return state.summary;
}
export function onSummary(fn) { state.listeners.add(fn); return () => state.listeners.delete(fn); }

function pageId() {
  const m = location.pathname.replace(/^\/security\/?/, "").split("/")[0];
  return m || "overview";
}

function buildShell() {
  shellBuilt = true;
  const nav = h("nav.nav", { "aria-label": "Main" }, h("div.nav-lbl", "Protect"), NAV.map((n) => n.gap ? h("div.nav-lbl", n.gap) :
    h("a", { href: "/security/" + n.id, dataset: { id: n.id } }, icon(n.icon), h("span", n.label), h("span.badge", { hidden: true }))));
  sideScore = h("a.side-score", { href: "/security/overview", "aria-label": "Security score" });
  who = h("a.who", { href: "/security/settings" });
  const side = h("aside.side",
    h("a.brand", { href: "/security/overview" }, h("img", { src: "/assets/mark.svg", alt: "" }), h("div", "ExtraTunnel", h("small", "Security"))),
    nav,
    h("div.side-foot", sideScore,
      h("nav.nav", h("a", { href: "/security/settings", dataset: { id: "settings" } }, icon("settings"), h("span", "Settings"))), who));
  topEl = h("header.top");
  mainEl = h("main.main", topEl, h("div"));
  mainEl.addEventListener("scroll", () => topEl.classList.toggle("scrolled", mainEl.scrollTop > 4));
  clear(app, h("div.shell", side, mainEl));
}

let sideSig = "";
function paintSide() {
  const s = state.summary;
  if (!s || !shellBuilt) return;
  const need = (s.checks || []).filter((c) => c.state === "fail");
  const sig = [s.ready, s.score, need.length].join("|");
  if (sig !== sideSig || !sideScore.firstChild) {
    sideSig = sig;
    clear(sideScore, ring(s.ready ? s.score : 0, { size: "sm", pending: !s.ready, aria: "Score" }),
      h("div", h("b", scoreWord(s)), h("span", need.length ? need.length + " need you" : "Nothing needs you")));
  }
  document.querySelectorAll(".nav a[data-id]").forEach((a) => {
    const n = NAV.find((x) => x.id === a.dataset.id);
    const b = a.querySelector(".badge");
    if (!n || !n.cats || !b) return;
    const k = need.filter((c) => n.cats.includes(c.category)).length;
    b.hidden = !k; b.textContent = k;
  });
  const acc = s.account || {};
  const u = acc.user || {};
  const name = acc.mode === "cloud" ? (u.name || u.email || u.phone || "Signed in") : "Offline";
  clear(who, h("span.avatar", acc.mode === "cloud" ? (name[0] || "?").toUpperCase() : icon("laptop")),
    h("div.t", h("b", name), h("span", acc.mode === "cloud" ? "ExtraTunnel account" : "Local only, not signed in")));
}

function themeButton() {
  const dark = document.documentElement.dataset.theme === "dark";
  return h("button.icon-btn", { type: "button", title: dark ? "Light mode" : "Dark mode", "aria-label": dark ? "Switch to light mode" : "Switch to dark mode",
    onclick: () => window.etTheme && window.etTheme.set(dark ? "light" : "dark") }, icon(dark ? "sun" : "moon"));
}

export function setTop(title, sub, ...acts) {
  clear(topEl, h("div", h("h1", title), sub ? h("div.sub", sub) : null), h("div.acts", acts, themeButton()));
}

async function render() {
  closeDrawer();
  if (cleanup) { try { cleanup(); } catch (e) { /* ignore */ } cleanup = null; }
  disposeAll();
  const id = pageId();
  if (FULL[id]) {
    shellBuilt = false;
    const root = h("div");
    clear(app, root);
    cleanup = await FULL[id].render(root, { go, refresh, state });
    return;
  }
  if (!shellBuilt) buildShell();
  const n = [...NAV, FOOT, ...HIDDEN].find((x) => x.id === id) || NAV[0];
  const lit = n.parent || n.id;
  renderedPath = location.pathname;
  document.querySelectorAll(".nav a[data-id]").forEach((a) => (a.dataset.id === lit ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
  document.title = n.label + " · ExtraTunnel Security";
  const page = h("div.page");
  mainEl.replaceChild(page, mainEl.lastChild);
  mainEl.scrollTop = 0;
  setTop(n.label, "");
  paintSide();
  try {
    cleanup = await n.mod.render(page, { go, refresh, state, setTop, onSummary });
  } catch (e) {
    console.error(e);
    clear(page, h("div.card", h("div.empty", icon("alert"), h("p", "This screen could not be drawn: " + (e.message || e)))));
  }
}

document.addEventListener("click", (e) => {
  const a = e.target.closest && e.target.closest("a[href]");
  if (!a || e.metaKey || e.ctrlKey || a.target) return;
  const url = new URL(a.href, location.href);
  if (url.origin !== location.origin || !url.pathname.startsWith("/security")) return;
  e.preventDefault();
  if (url.pathname !== location.pathname) go(url.pathname + url.search + url.hash);
  else if (url.hash !== location.hash) { history.pushState(null, "", url.pathname + url.search + url.hash); window.dispatchEvent(new HashChangeEvent("hashchange")); }
});
// a change of #hash only (Insights' menu and its detail views) is the page's own business
window.addEventListener("popstate", () => { if (location.pathname !== renderedPath || FULL[pageId()]) render(); });
window.addEventListener("et-theme", () => { sideSig = ""; render(); });
new ResizeObserver(() => resizeAll()).observe(document.body);

async function start() {
  let s = null;
  for (let i = 0; i < 40 && !s; i++) {
    s = await refresh();
    if (!s) await new Promise((r) => setTimeout(r, 500));
  }
  if (!s) { clear(app, h("div.boot", h("div.empty", h("b", "ExtraTunnel is not answering"), h("p", "Start ExtraTunnel on this computer, then reload this window.")))); return; }
  const id = pageId();
  const acc = s.account || {};
  if (!FULL[id] && (!acc.mode || acc.mode === "none" || acc.mode === "signed_out") && !location.search.includes("skipauth")) {
    go("welcome", true);
  } else if (!FULL[id] && !s.setup_done && !location.search.includes("skipauth")) {
    go("setup", true);
  } else {
    render();
  }
  timer = setInterval(() => { if (!document.hidden) refresh(); }, 8000);
}
start();
export { post, get, toast };
