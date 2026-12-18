// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Home: the one screen for the tunnel on this computer. From the top: the state, the switch and the mode with the
   request path; what ExtraTunnel did today; the live feed beside what to protect and your apps; and, folded at
   the bottom, coverage and set-up (the certificate, what is covered, what cannot be, the developer lines).
   The switch here and the one in the sidebar are the only two on/off controls, and they stay in step. */
import { get, post, put } from "../api.js";
import { h, clear, icon, loading, toggle, toast, openDialog, copyButton, plural } from "../ui.js";
import { plain } from "../wording.js";
import { requestLoop } from "../loop.js";
import { protectionPicker } from "../protect.js";
import { appMark, MODE_LINE } from "./welcome.js";
import { mountLive } from "./live.js";
import { coverage } from "./coverage.js";
import { clock } from "./devices.js";

const REFRESH_MS = 5000;
const ASKING_MS = 1500;
const TREND_MS = 60000;
const DAYS = 7;
const MODES = [["observe", "Observe"], ["protect", "Protect"], ["enforce", "Enforce"]];
const DOT = { protected: "ok", watched: "watch", "needs you": "need", off: "off", uncovered: "none" };
const APP_NAMES = { "claude-code": "Claude Code", claude: "Claude", codex: "Codex", cursor: "Cursor", chatgpt: "ChatGPT",
  gemini: "Gemini", "gemini-cli": "Gemini CLI", copilot: "Copilot" };
const HOSTS = [["anthropic", "Claude"], ["claude", "Claude"], ["openai", "OpenAI"], ["chatgpt", "ChatGPT"], ["googleapis", "Gemini"],
  ["gemini", "Gemini"], ["cursor", "Cursor"]];

function who(e) {
  const app = String(e.app || "").trim();
  if (app) { return APP_NAMES[app.toLowerCase()] || app.slice(0, 22); }
  const host = String(e.host || "").toLowerCase();
  const hit = HOSTS.find(([part]) => host.includes(part));
  return hit ? hit[1] : "An app";
}

function listOf(items) {
  if (items.length < 2) { return items.join(""); }
  return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
}

/* Seven thin bars, one per day, today last. Real counts from the receipts; drawn only when there is something to draw. */
function trend(days, key, label) {
  const values = days.map((d) => d[key]);
  if (!values.some((n) => n > 0)) { return null; }
  const top = Math.max(...values), W = 8, GAP = 3, H = 26;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 " + (values.length * (W + GAP) - GAP) + " " + H);
  svg.setAttribute("class", "hm-spark");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label + ", last " + DAYS + " days: " + values.join(", "));
  values.forEach((n, i) => {
    const bh = n ? Math.max(3, Math.round((n / top) * (H - 2))) : 2;
    const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    r.setAttribute("x", String(i * (W + GAP))); r.setAttribute("y", String(H - bh));
    r.setAttribute("width", String(W)); r.setAttribute("height", String(bh)); r.setAttribute("rx", "2");
    r.setAttribute("class", (i === values.length - 1 ? "now" : "") + (n ? "" : " zero"));
    const t = document.createElementNS("http://www.w3.org/2000/svg", "title");
    t.textContent = days[i].label + ": " + n.toLocaleString();
    r.append(t);
    svg.append(r);
  });
  return h("span.hm-trend", svg, h("span", DAYS + " days"));
}

export async function mount(root, ctx) {
  const role = ctx.state.user ? ctx.state.user.role : "member";
  const page = h("div.page.hm-page", loading());
  root.append(page);
  if (/\/details$/.test(location.pathname)) { history.replaceState(null, "", "/switch#coverage"); }
  const toCoverage = location.hash === "#coverage";
  const mac = /mac/i.test(navigator.platform || "") || /mac/i.test(navigator.userAgent || "");
  const [first, settings] = await Promise.all([get("/api/switch"), get("/api/settings").catch(() => null)]);
  let status = first;
  if (status.apps && !status.apps.done && !status.on && !status.installed && !status.paused && status.can_flip) {
    ctx.navigate("/welcome", { replace: true });
    return null;
  }
  let busy = null, asking = false, problem = null, mine = null, timer = null, askTimer = null, trendTimer = null, days = null, picker = null;
  const loop = requestLoop();
  const drawn = {};

  /* ---------- The hero: built once, so the switch and the mode slide instead of being redrawn ---------- */
  const eyebrow = h("p.eyebrow.hm-eyebrow");
  const word = h("span.hm-word");
  const clockEl = h("span.hm-clock.num", { hidden: true, "aria-hidden": "true", title: "How long ExtraTunnel has been connected" });
  const sub = h("p.hm-sub");
  const sw = toggle(!!status.on, "Turn ExtraTunnel on for this computer", (on) => flip(on), true);
  sw.classList.add("sw-xl");
  const swWord = h("span.hm-sw-word", { "aria-hidden": "true" });
  const thumb = h("i.hm-seg-thumb", { "aria-hidden": "true" });
  const modeBtns = MODES.map(([id, label]) => h("button", { type: "button", role: "radio", dataset: { mode: id }, onclick: () => pickMode(id) }, label));
  const seg = h("div.hm-seg", { role: "radiogroup", "aria-label": "Mode" }, thumb, modeBtns);
  const hint = h("p.hm-hint");
  const callout = h("div.hm-callout-slot");
  const notes = h("div.hm-notes");
  const hero = h("section.card.hm-hero", { "aria-label": "ExtraTunnel on this computer" },
    h("div.hm-hero-top",
      h("div.hm-hero-text",
        eyebrow,
        h("div", { "aria-live": "polite" }, h("h2.hm-state", h("i.hm-dot", { "aria-hidden": "true" }), word, clockEl), sub)),
      h("div.hm-ctl", sw, swWord)),
    h("div.hm-hero-row",
      h("div.hm-mode", h("span.hm-mode-lbl", "Mode"), seg, hint),
      h("div.hm-loop", loop.el)),
    callout, notes);

  /* The mode: the owner changes it for everyone; a manager changes it for the group they look after; a member sees it. */
  async function loadMine() {
    if (role === "admin") { return; }
    try { mine = await get("/api/policy/mine"); } catch (e) { mine = null; }
  }
  function modeNow() {
    if (role !== "admin" && mine && mine.policy && mine.policy.stance) { return mine.policy.stance; }
    return (status.stance && status.stance.id) || "protect";
  }
  function modeTarget() {
    if (role === "admin") { return { kind: "install", label: "for everyone here" }; }
    if (role === "manager" && mine && /^group:/.test(mine.source || "")) {
      return { kind: "group", id: mine.source.slice(6), label: "for " + (mine.name || "your group") };
    }
    return null;
  }
  function drawMode(now) {
    const target = modeTarget();
    const at = Math.max(0, MODES.findIndex((m) => m[0] === now));
    seg.style.setProperty("--i", String(at));
    seg.classList.toggle("ro", !target);
    modeBtns.forEach((b, i) => { b.setAttribute("aria-checked", String(i === at)); b.disabled = !target; b.tabIndex = i === at ? 0 : -1; });
    hint.textContent = MODE_LINE[now] + (target ? "" : " Your admin sets the mode.");
  }
  async function pickMode(id) {
    const target = modeTarget();
    if (!target || id === modeNow()) { return; }
    drawMode(id);                                   /* answer at once; the device's answer follows */
    try {
      if (target.kind === "install") { await put("/api/settings/stance", { stance: id }); }
      else { await put("/api/policies/" + encodeURIComponent(target.id), { stance: id }); }
      await loadMine();
      status = await get("/api/switch");
      draw();
      window.dispatchEvent(new Event("et-switch"));
      toast("Mode set to " + MODES.find((m) => m[0] === id)[1] + " " + target.label + ".");
    } catch (e) { drawMode(modeNow()); toast(e.message, true); }
  }
  seg.addEventListener("keydown", (e) => {
    const step = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!step || !modeTarget()) { return; }
    e.preventDefault();
    const at = MODES.findIndex((m) => m[0] === modeNow());
    const next = Math.min(MODES.length - 1, Math.max(0, at + step));
    modeBtns[next].focus();
    pickMode(MODES[next][0]);
  });

  async function flip(on) {
    busy = on ? "on" : "off"; asking = false; problem = null;
    clearTimeout(askTimer);
    if (on) { askTimer = setTimeout(() => { asking = true; draw(); }, ASKING_MS); }
    draw();
    try {
      const res = await post("/api/switch", { on, source: "web" });
      if (res.status) { status = res.status; }
    } catch (e) {
      if (e.data && e.data.status) { status = e.data.status; }
      problem = e.message;
    }
    window.dispatchEvent(new Event("et-switch"));          /* the sidebar shows the same switch */
    clearTimeout(askTimer);
    busy = null; asking = false;
    if (ctx.alive()) { draw(); }
  }

  const chosenApps = (s) => (s.apps ? s.apps.apps : []).filter((a) => a.chosen);
  const needsApp = (s) => chosenApps(s).find((a) => a.state === "needs you" && !a.hint);
  function stateOf(s) {
    if (busy) { return { word: busy === "on" ? (asking ? "Waiting for you" : "Turning on") : "Turning off", cls: "busy" }; }
    if (!s.on) { return { word: "Off", cls: "off" }; }
    if (problem || s.state !== "on" || needsApp(s) || chosenApps(s).some((a) => a.hint) || (s.unprotected || []).length) { return { word: "Needs you", cls: "need" }; }
    return { word: modeNow() === "observe" ? "Watching" : "Protected", cls: "on" };
  }

  /* The one thing that needs the person, with its fix right there. */
  function needItem(s) {
    if (busy) { return null; }
    const fix = (label, onclick, quiet) => h("button.btn.sm" + (quiet ? ".quiet" : ""), { type: "button", onclick }, label);
    if (problem) {
      return { title: "That did not work", text: plain(problem).text, btn: !s.on && s.can_flip ? fix("Try again", () => flip(true)) : null };
    }
    const stray = s.unprotected || [];
    if (stray.length) {
      return { title: "Restart once: " + listOf(stray.map((t) => t.tool)),
        text: "They were open before ExtraTunnel was set up. Quit and reopen them once, and they stay covered from then on.", btn: fix("Check again", () => refresh(true), true) };
    }
    const reload = chosenApps(s).filter((a) => a.hint);
    if (reload.length) {
      return { title: plain(reload[0].hint).text,
        text: "Nothing from " + listOf(reload.map((a) => a.name)) + " has reached ExtraTunnel since it was turned on. A browser keeps its old settings until the page is reloaded or the browser is restarted.",
        btn: fix("Check again", () => refresh(true), true) };
    }
    const app = needsApp(s);
    if (app) { return { title: app.name + " needs one step", text: plain(app.sentence).text, btn: fix("Open " + app.name, () => openSheet(app)) }; }
    if (s.on && s.state !== "on") { return { title: "One part needs a look", text: plain(s.sub).text, btn: fix("Show me", () => cov.open(true)) }; }
    return null;
  }

  /* How long it has been connected, ticking, as on the menu-bar panel, the tray and the phone apps. */
  function tickClock() {
    const s = status || {};
    const show = !!(s.on && s.since && !busy);
    clockEl.hidden = !show;
    if (show) { clockEl.textContent = clock(Date.now() / 1000 - s.since); }
  }
  const clockTimer = setInterval(tickClock, 1000);

  function drawHero(s) {
    tickClock();
    const st = stateOf(s);
    const computer = mac ? "your Mac" : "this computer";
    hero.className = "card hm-hero is-" + st.cls;
    eyebrow.textContent = s.computer ? "This computer · " + s.computer : "This computer";
    word.textContent = st.word;
    sub.textContent = busy && asking ? "If a password box has appeared, that is " + (mac ? "macOS" : "the computer") + " checking with you. Nothing changes until you answer."
      : busy ? "One moment."
        : !s.on ? "AI apps on " + computer + " talk to the providers directly. Turn the switch on to protect them."
          : st.cls === "need" ? "On, with one thing left to do."
            : modeNow() === "observe" ? "Requests go out as written. ExtraTunnel notes what it would have swapped."
              : "Private details are swapped for stand-ins before any AI request leaves " + computer + ".";
    const pressed = busy ? busy === "on" : !!s.on;
    sw.setAttribute("aria-pressed", String(pressed));
    sw.setAttribute("aria-label", s.on ? "Turn ExtraTunnel off for this computer" : "Turn ExtraTunnel on for this computer");
    sw.disabled = !!busy || !s.can_flip;
    sw.title = s.can_flip ? "" : "Only the owner of this ExtraTunnel can turn it on or off.";
    swWord.textContent = busy ? "" : pressed ? "On" : "Off";
    drawMode(modeNow());
    loop.setMode(!s.on ? "idle" : modeNow() === "observe" ? "open" : "sealed", !!busy);
    const need = needItem(s);
    const key = JSON.stringify(need ? [need.title, need.text, !!need.btn] : null);
    if (key !== drawn.callout) {
      drawn.callout = key;
      clear(callout, need ? h("div.hm-callout", { role: "alert" }, h("span.hm-callout-ico", icon("alert")),
        h("div.grow", h("b", need.title), h("p", need.text)), need.btn) : null);
    }
    clear(notes,
      s.local === false ? h("p.note-line", icon("info"), h("span", "This switch belongs to " + (s.computer || "the computer ExtraTunnel runs on") + ", not the device you are reading this on.")) : null,
      s.sandbox ? h("p.note-line.hm-sandbox", icon("info"), h("span", h("b", "Test mode. "), "The switch changes a pretend computer, not this one.")) : null);
  }

  /* ---------- Today: three numbers, each with its last seven days ---------- */
  const valueEl = h("section.hm-value", { "aria-label": "Today" });
  function drawValue(s) {
    const t = s.today || {};
    const watching = modeNow() === "observe";
    const series = days || [];
    const tile = (n, label, key, cls) => h("div.hm-stat" + (cls ? "." + cls : ""),
      h("div.hm-stat-top", h("i.hm-stat-dot", { "aria-hidden": "true" }), h("span.hm-stat-lbl", label)),
      h("div.hm-stat-row", h("b.num", Number(n || 0).toLocaleString()), series.length ? trend(series, key, label) : null));
    clear(valueEl,
      h("div.hm-value-head", h("h2", "Today ExtraTunnel"), h("a.small", { href: "/receipts" }, "See the receipts")),
      h("div.hm-stats",
        tile(t.requests, watching ? "AI requests checked" : "AI requests protected", "requests", "seal"),
        tile(t.kept, "private details kept on " + (mac ? "this Mac" : "this computer"), "sealed", "raw"),
        tile(t.blocked, "risky requests stopped", "blocked", "stop")));
  }
  async function loadTrend() {
    try {
      const st = await get("/api/receipts/stats?days=" + DAYS + (role === "admin" ? "&all=1" : ""));
      const by = st.by_day || {};
      const fmt = new Intl.DateTimeFormat(undefined, { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" });
      days = Array.from({ length: DAYS }, (_, i) => {
        const d = new Date(Date.now() - (DAYS - 1 - i) * 86400000);
        const k = d.toISOString().slice(0, 10), v = by[k] || {};
        return { label: fmt.format(d), requests: v.requests || 0, sealed: v.sealed || 0, blocked: v.blocked || 0 };
      });
      if (ctx.alive()) { drawn.value = ""; draw(); }
    } catch (e) { days = null; }
  }

  /* ---------- Your apps ---------- */
  function openSheet(app) {
    const admin = !!(status.apps && role === "admin");
    const isChat = app.kind === "chat";
    const appSw = isChat
      ? toggle(!!app.chosen, "Seal " + app.name + " in the browser", async (on, btn) => {
        btn.setAttribute("aria-busy", "true");
        const list = new Set(status.apps.chosen);
        if (on) { list.add(app.id); } else { list.delete(app.id); }
        try {
          const res = await post("/api/apps", { chosen: Array.from(list) });
          if (res.status) { status = res.status; }
          draw();
          dlg.close();
        } catch (e) { btn.setAttribute("aria-pressed", String(!on)); toast(e.message, true); }
        btn.removeAttribute("aria-busy");
      }, !admin)
      : null;
    const fresh = (status.apps.apps || []).find((a) => a.id === app.id) || app;
    const remove = admin && app.chosen ? h("button.btn.quiet.xs", { type: "button", onclick: async () => {
      const list = status.apps.chosen.filter((id) => id !== app.id);
      try { const res = await post("/api/apps", { chosen: list }); if (res.status) { status = res.status; } draw(); dlg.close(); }
      catch (e) { toast(e.message, true); }
    } }, "Remove from your apps") : null;
    const dlg = openDialog({ title: app.name, small: true,
      body: h("div.stack",
        h("div.sw-row", h("div", h("b", isChat ? "Seal it in the browser" : "Goes through ExtraTunnel"),
          h("p", h("span.hm-app-state." + DOT[fresh.state], fresh.label))), appSw),
        h("p.muted", plain(fresh.sentence).text),
        fresh.hint ? h("p.note-line", icon("alert"), h("span", h("b", plain(fresh.hint).text))) : null,
        fresh.caveat ? h("p.small.muted.note-line", icon("info"), h("span", plain(fresh.caveat).text)) : null,
        isChat && !fresh.chosen ? h("p.small.muted.note-line", icon("lock"), h("span", "This needs ExtraTunnel's certificate, so " + (mac ? "your Mac" : "your computer") + " asks for your password once.")) : null,
        !isChat ? h("p.small.muted", "Coding tools and your own apps follow the switch at the top of Home.") : null,
        fresh.todo ? h("div.stack.tight", h("div.lbl", plain(fresh.todo.text).text), h("div.row", h("code.grow", fresh.todo.copy), copyButton(fresh.todo.copy, "Copy"))) : null),
      foot: remove ? [remove] : null });
  }

  const appsEl = h("section.card.hm-apps-card", { "aria-label": "Your apps" });
  function drawApps(s) {
    const list = chosenApps(s);
    const good = list.filter((a) => a.state === "protected").length;
    const tile = (a) => h("button.hm-app", { type: "button", onclick: () => openSheet(a), "aria-label": a.name + ": " + a.label },
      appMark(a), h("span.hm-app-name", a.name), h("span.hm-app-state." + DOT[a.state], a.hint ? "Reload your browser" : a.label));
    clear(appsEl,
      h("div.hm-card-head", h("h2", "Your apps"), list.length ? h("span.chip" + (good === list.length ? ".is-ok" : ""), good + " of " + list.length + " protected") : null),
      h("div.hm-apps", list.map(tile),
        role === "admin" ? h("a.hm-app.hm-add", { href: "/welcome?step=apps" }, h("span.app-mark", { "aria-hidden": "true" }, icon("plus")), h("span.hm-app-name", "Add an app"), h("span.hm-app-state", "Change the list")) : null),
      !list.length && role !== "admin" ? h("p.small.muted", "Your admin chooses which apps go through ExtraTunnel.") : null);
  }

  /* ---------- The live feed ---------- */
  const liveEl = h("div.hm-live");
  function emptyText(on) {
    const names = chosenApps(status).filter((a) => a.kind !== "chat").map((a) => a.name).slice(0, 2);
    const use = names.length ? listOf(names) : "one of your AI apps";
    if (!on) {
      return status.can_flip ? "Turn on the switch at the top, then ask " + use + " anything. The request shows up here a moment later, with each private detail that stayed on this device."
        : "Once your admin turns ExtraTunnel on, ask " + use + " anything and the request shows up here a moment later.";
    }
    return "Ask " + use + " anything that mentions a person, an email or an amount. It shows up here a moment later: the real value in orange, what the AI saw in blue.";
  }
  const feed = mountLive(liveEl, { on: status.on, canConnect: !!status.can_flip, emptyText,
    onEvent: (e, fresh) => {
      if (!fresh) { return; }
      const stopped = e.verdict !== "pass" && e.verdict !== "let through";
      loop.launch({ who: who(e), kept: Number(e.kept || 0), verdict: stopped ? "stopped" : e.verdict === "let through" ? "passed" : "sealed" });
    } });
  const liveBox = liveEl.querySelector(".lv");
  if (liveBox) { liveBox.append(h("a.hm-live-more", { href: "/activity" }, "See all activity", icon("chevron"))); }

  /* ---------- What to protect ---------- */
  const pickEl = h("div.hm-pick");
  async function loadProtection(data) {
    try {
      const d = data || await get("/api/settings");
      if (!ctx.alive() || !d || !d.protection) { return; }
      if (picker) { picker.update(d.protection); return; }
      picker = protectionPicker({ data: d.protection, canEdit: !!d.can_edit });
      if (picker.el) { clear(pickEl, picker.el); }
    } catch (e) { /* it is also in Settings */ }
  }

  /* ---------- Coverage and set-up, folded ---------- */
  const cov = coverage({ ctx, refresh: () => refresh(true), onStatus: (s) => { status = s; draw(); window.dispatchEvent(new Event("et-switch")); } });

  function draw() {
    const s = status;
    const keys = {
      hero: JSON.stringify([s.on, s.state, s.sub, s.stance, s.unprotected, s.can_flip, s.computer, s.local, s.sandbox, s.apps && s.apps.apps.map((a) => [a.state, a.chosen, a.hint]), busy, asking, problem, mine && mine.policy && mine.policy.stance]),
      value: JSON.stringify([s.today || {}, modeNow(), !!days]),
      apps: JSON.stringify(s.apps || {})
    };
    if (keys.hero !== drawn.hero) { drawn.hero = keys.hero; drawHero(s); }
    if (keys.value !== drawn.value) {
      const before = drawn.todayN;
      drawn.value = keys.value; drawValue(s);
      drawn.todayN = (s.today || {}).requests;
      if (before !== undefined && before !== drawn.todayN) { clearTimeout(trendTimer); trendTimer = setTimeout(loadTrend, 3000); }
    }
    if (keys.apps !== drawn.apps) { drawn.apps = keys.apps; drawApps(s); feed.redrawEmpty(); }
    feed.setOn(!!s.on);
    cov.update(s);
  }

  async function refresh(force) {
    if (busy || (document.hidden && !force)) { return; }
    try {
      const next = await get("/api/switch");
      if (!ctx.alive() || busy) { return; }
      status = next;
      draw();
      if (picker && next.protection && next.protection.level && next.protection.level !== picker.level()) { loadProtection(); }
    } catch (e) { /* keep the last picture */ }
  }

  /* The sidebar's switch: show its change here as it happens. */
  async function fromSide(e) {
    const d = (e && e.detail) || {};
    if (d.busy) { busy = d.busy; asking = false; problem = null; draw(); return; }
    busy = null;
    if (d.status) { status = d.status; draw(); } else { draw(); refresh(true); }
  }
  window.addEventListener("et-side-flip", fromSide);

  await Promise.all([loadMine(), loadProtection(settings)]);
  clear(page,
    h("h1.sr", "Home"),
    hero, valueEl,
    h("div.hm-cols", h("div.hm-main", liveEl), h("div.hm-side", pickEl, appsEl)),
    cov.el);
  draw();
  if (toCoverage) { cov.open(false); }
  loadTrend();
  get("/api/intercept/table").then((table) => { if (ctx.alive() && Array.isArray(table.api)) { cov.setProviders(table.api); } }).catch(() => {});
  timer = setInterval(() => refresh(false), REFRESH_MS);
  const trendEvery = setInterval(() => { if (!document.hidden) { loadTrend(); } }, TREND_MS);
  return () => {
    clearInterval(timer); clearInterval(trendEvery); clearInterval(clockTimer); clearTimeout(askTimer); clearTimeout(trendTimer);
    window.removeEventListener("et-side-flip", fromSide);
    loop.stop(); feed.stop(); cov.stop();
  };
}
