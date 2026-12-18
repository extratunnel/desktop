// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Live: what is happening across the team you can see, as it happens. No real values, only counts and kinds.
   The one exception is the viewer's own request: its drawer can show what was swapped (real -> stand-in), read
   from this device's Codebook on request (/api/receipts/{id}/kept), the same as the receipt page. */
import { api, get, readEvents } from "../api.js";
import { h, clear, icon, banner, empty, timeEl, fmtFull, fmtClock, typeName, plural, totalOf, surfaceName } from "../ui.js";
import { productMark } from "../brand.js";

/* ---------- Words ---------- */
const SHORT = { NAME: "Name", TERM: "Word", AMT: "Amount", NUM: "Number", DATE: "Date", ID: "ID", EMAIL: "Email", PHONE: "Phone",
  URL: "Link", CODE: "Code", SECRET: "Secret", CARD: "Card", IP: "IP", ADDR: "Address", RULE: "Rule" };
const kindShort = (k) => SHORT[k] || k.charAt(0) + k.slice(1).toLowerCase();
const kindCount = (k, n) => k === "RULE" ? plural(n, "rule match", "rule matches") : n.toLocaleString() + " " + typeName(k, n);

/* The AI service a host belongs to: a display name and the key brand.js knows it by. */
const SERVICES = [
  [/(^|\.)chatgpt\.com$|(^|\.)chat\.openai\.com$/, "ChatGPT", "chatgpt"], [/(^|\.)openai\.com$/, "OpenAI API", "openai"],
  [/(^|\.)claude\.ai$/, "Claude", "claude"], [/(^|\.)anthropic\.com$/, "Claude API", "anthropic"],
  [/^gemini\.google\.com$|^aistudio\.google\.com$/, "Gemini", "gemini"], [/generativelanguage\.googleapis\.com$/, "Gemini API", "gemini"],
  [/(^|\.)perplexity\.ai$/, "Perplexity", "perplexity"], [/copilot\.microsoft\.com$|githubcopilot\.com$/, "Copilot", "copilot"],
  [/(^|\.)deepseek\.com$/, "DeepSeek", "deepseek"], [/(^|\.)mistral\.ai$/, "Mistral", "mistral"], [/(^|\.)x\.ai$|grok\.com$/, "Grok", "grok"],
  [/(^|\.)cursor\.(sh|com)$/, "Cursor", "cursor"], [/(^|\.)openrouter\.ai$/, "OpenRouter", "openrouter"], [/(^|\.)poe\.com$/, "Poe", "poe"],
  [/meta\.ai$/, "Meta AI", "meta ai"], [/huggingface\.co$/, "Hugging Face", "hugging face"]
];
function serviceOf(e) {
  const host = String(e.host || "").toLowerCase();
  for (const [re, name, key] of SERVICES) { if (re.test(host)) { return { name, key }; } }
  if (host) {
    const parts = host.split(".");
    const base = parts.length > 1 ? parts[parts.length - 2] : parts[0];
    return { name: host, key: base };
  }
  const tool = e.tool || "";
  return { name: surfaceName(tool), key: tool };
}
const appName = (e) => e.tool ? surfaceName(e.tool) : "";
const who = (e) => e.name || e.email || "Unknown";

/* Sent, Swapped, Stopped or Let through: the one word for what happened, its colour and why. */
function verdictOf(e) {
  const n = totalOf(e.kinds);
  if (e.verdict === "blocked" || e.verdict === "refused" || e.verdict === "tool blocked" || e.alert === "block" || e.alert === "tool") {
    return { key: "stopped", label: "Stopped", why: e.reason || (e.alert === "tool" ? "This AI tool is blocked by policy." :
      e.alert === "rule" ? "A block rule matched." : "It was turned away and not sent.") };
  }
  if (e.verdict === "let through" || e.verdict === "observed") {
    return { key: "let", label: "Let through", why: e.reason || (e.verdict === "observed" ? "Observe mode: watched and sent as written." : "Sent as written, not sealed.") };
  }
  if (n > 0) { return { key: "swapped", label: "Swapped", why: (e.alert === "rule" ? "A block rule matched. " : "") + plural(n, "detail") + " swapped for stand-ins before it left." }; }
  return { key: "sent", label: "Sent", why: "Nothing needed swapping." };
}
const VERDICTS = [["sent", "Sent"], ["swapped", "Swapped"], ["stopped", "Stopped"], ["let", "Let through"]];
const RANGES = [["hour", "Last hour"], ["today", "Today"], ["week", "7 days"]];
function rangeStart(r) {
  const now = Date.now() / 1000;
  if (r === "hour") { return now - 3600; }
  if (r === "today") { const d = new Date(); d.setHours(0, 0, 0, 0); return d.getTime() / 1000; }
  return now - 7 * 86400;
}

const badge = (v) => h("span.tl-badge.is-" + v.key, { title: v.why }, v.label);
const kindChips = (kinds, max) => {
  const list = Object.entries(kinds || {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]);
  const shown = max ? list.slice(0, max) : list;
  return h("span.tl-kinds", shown.map(([k, n]) => h("span.tl-kind", { title: kindCount(k, n) }, kindShort(k), n > 1 ? h("b", "×" + n) : null)),
    max && list.length > max ? h("span.tl-kind.more", "+" + (list.length - max)) : null);
};

/* A small menu that can show a brand mark beside each choice (a native select cannot). */
function picker(label, onPick) {
  let options = [], value = "";
  const btn = h("button.tl-pick", { type: "button", "aria-haspopup": "listbox", "aria-expanded": "false" });
  const list = h("ul.tl-menu", { role: "listbox", "aria-label": label, hidden: true });
  const wrap = h("div.tl-pick-wrap", btn, list);
  const close = () => { list.hidden = true; btn.setAttribute("aria-expanded", "false"); };
  const paint = () => {
    const cur = options.find((o) => o.value === value) || options[0];
    clear(btn, cur && cur.mark ? cur.mark() : null, h("span", cur ? cur.label : label), icon("chevron"));
    clear(list, options.map((o) => h("li", h("button", { type: "button", role: "option", "aria-selected": String(o.value === value),
      onclick: () => { value = o.value; close(); paint(); onPick(value); } }, o.mark ? o.mark() : null, h("span", o.label), o.count ? h("small", o.count) : null))));
  };
  btn.addEventListener("click", () => {
    const open = list.hidden;
    document.querySelectorAll(".tl-menu").forEach((m) => { m.hidden = true; });
    list.hidden = !open; btn.setAttribute("aria-expanded", String(open));
    if (open) { const sel = list.querySelector('[aria-selected="true"]') || list.querySelector("button"); if (sel) { sel.focus(); } }
  });
  list.addEventListener("keydown", (ev) => {
    const items = [...list.querySelectorAll("button")], i = items.indexOf(document.activeElement);
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") { ev.preventDefault(); const n = items[(i + (ev.key === "ArrowDown" ? 1 : -1) + items.length) % items.length]; if (n) { n.focus(); } }
    if (ev.key === "Escape") { ev.stopPropagation(); close(); btn.focus(); }
  });
  return { el: wrap, close, set(opts, v) { options = opts; if (v !== undefined) { value = v; } if (!options.some((o) => o.value === value)) { value = ""; } paint(); }, get value() { return value; } };
}

export async function mount(root, ctx) {
  const me = (ctx && ctx.state && ctx.state.user) || {};
  const lead = me.role === "admin" || me.role === "manager";
  const all = [];                 // newest first
  const byId = new Map();
  const pending = [];             // arrived while paused
  const f = { q: "", verdicts: new Set(), tool: "", person: "", range: "today" };
  let paused = false, cursor = -1, openId = null, lastFocus = null;

  /* ---------- Head: live indicator, pause ---------- */
  const liveDot = h("span.tl-live", { role: "status" }, h("i"), h("span", "Live"));
  const pauseBtn = h("button.btn.quiet.xs", { type: "button", "aria-pressed": "false" }, icon("pause"), "Pause");
  const newPill = h("button.tl-newpill", { type: "button", hidden: true });
  pauseBtn.addEventListener("click", () => setPaused(!paused));
  newPill.addEventListener("click", () => setPaused(false));

  /* ---------- Filters ---------- */
  const search = h("input.tl-search", { type: "search", placeholder: "Search person, tool or site", "aria-label": "Search person, tool or site", autocomplete: "off" });
  let qTimer = 0;
  search.addEventListener("input", () => { clearTimeout(qTimer); qTimer = setTimeout(() => { f.q = search.value.trim().toLowerCase(); render(); }, 120); });
  const chips = VERDICTS.map(([k, label]) => h("button.tl-chip.is-" + k, { type: "button", "aria-pressed": "false", dataset: { v: k },
    onclick: (ev) => { f.verdicts.has(k) ? f.verdicts.delete(k) : f.verdicts.add(k); ev.currentTarget.setAttribute("aria-pressed", String(f.verdicts.has(k))); render(); } },
  h("i"), label));
  const toolPick = picker("AI tool", (v) => { f.tool = v; render(); });
  const personPick = picker("Person", (v) => { f.person = v; render(); paintToday(); });
  const rangeSeg = h("div.seg", { role: "group", "aria-label": "Time range" }, RANGES.map(([k, label]) => h("button", { type: "button", "aria-pressed": String(k === f.range),
    onclick: (ev) => { f.range = k; rangeSeg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === ev.currentTarget))); render(); } }, label)));
  const clearBtn = h("button.link-btn.small", { type: "button", hidden: true, onclick: () => resetFilters() }, "Clear filters");
  const bar = h("div.tl-bar", h("label.tl-search-wrap", icon("search"), search), h("div.tl-chips", { role: "group", "aria-label": "Verdict" }, chips),
    toolPick.el, lead ? personPick.el : null, rangeSeg, clearBtn);

  /* ---------- Feed, side, drawer ---------- */
  const list = h("div.tl-list", { role: "list", "aria-label": "Requests" });
  const count = h("span.small.muted");
  const totals = h("div.tl-side-list");
  const alerts = h("div.tl-side-list");
  const drawerBody = h("div.tl-dr-body");
  const drawerTitle = h("h2", "Request");
  const drawer = h("aside.tl-drawer", { role: "dialog", "aria-modal": "false", "aria-label": "Request details", hidden: true },
    h("div.tl-dr-head", drawerTitle, h("button.icon-btn", { type: "button", "aria-label": "Close", onclick: () => closeDrawer() }, icon("x"))), drawerBody);
  const scrim = h("button.tl-scrim", { type: "button", "aria-label": "Close details", tabindex: "-1", hidden: true, onclick: () => closeDrawer() });

  root.append(h("div.page.tl", h("div.page-head", h("div", h("div.tl-title", h("h1", "Live"), liveDot, pauseBtn),
    h("p", "Requests across the people you can see, as they happen. Only counts and kinds are shown, never what was typed."))),
  bar,
  h("div.pol-grid", h("div.card.stack.tl-feed", h("div.tl-feed-head", h("h2", "Right now"), count, newPill), list,
    h("p.small.muted.tl-keys", h("kbd", "↑"), " ", h("kbd", "↓"), " to move, ", h("kbd", "Enter"), " to open")),
  h("aside.stack", h("div.card.stack", h("h3", "Today"), totals), h("div.card.stack", h("h3", "Alerts"), alerts)))), scrim, drawer);

  /* ---------- Rows ---------- */
  function matches(e) {
    if (e.ts < rangeStart(f.range)) { return false; }
    const v = verdictOf(e);
    if (f.verdicts.size && !f.verdicts.has(v.key)) { return false; }
    if (f.tool && serviceOf(e).name !== f.tool) { return false; }
    if (f.person && (e.user_id || "") !== f.person) { return false; }
    if (f.q) {
      const hay = [who(e), e.email, e.device, e.tool, appName(e), e.host, serviceOf(e).name].join(" ").toLowerCase();
      if (!hay.includes(f.q)) { return false; }
    }
    return true;
  }
  function row(e, fresh) {
    const s = serviceOf(e), v = verdictOf(e), n = totalOf(e.kinds), app = appName(e);
    const swapped = n ? [h("span.tl-n", v.key === "let" ? plural(n, "detail") + " seen" : plural(n, "detail") + " swapped"), kindChips(e.kinds, 3)]
      : h("span.tl-n.muted", "Nothing swapped");
    return h("button.tl-row" + (fresh ? ".is-new" : "") + (e.id === openId ? ".is-open" : ""), { type: "button", role: "listitem", dataset: { id: e.id }, onclick: () => openDrawer(e) },
      h("span.tl-when", h("time.num", { dateTime: new Date(e.ts * 1000).toISOString(), title: fmtFull(e.ts) }, fmtClock(e.ts))),
      h("span.tl-who", h("b", who(e)), h("small", e.device || "")),
      h("span.tl-tool", productMark(s.key, s.name, ".tl-mark"), h("span", h("b", s.name), app && app !== s.name ? h("small", "via " + app) : null)),
      h("span.tl-what", swapped),
      h("span.tl-v", badge(v)));
  }
  function emptyFeed() {
    const filtered = f.q || f.verdicts.size || f.tool || f.person;
    if (filtered) {
      return empty("search", "No requests match", "Nothing in " + RANGES.find((r) => r[0] === f.range)[1].toLowerCase() + " fits these filters.",
        h("button.btn.quiet.sm", { type: "button", onclick: () => resetFilters() }, "Clear filters"));
    }
    if (all.length && f.range !== "week") {
      return empty("eye", "Quiet " + (f.range === "hour" ? "for the last hour" : "so far today"), "Older requests are under 7 days.",
        h("button.btn.quiet.sm", { type: "button", onclick: () => rangeSeg.querySelectorAll("button")[2].click() }, "Show 7 days"));
    }
    return empty("eye", "Waiting for requests", "Turn on the switch on Home, then use ChatGPT, Claude or another AI tool. Each request shows up here as it happens.",
      h("a.btn.quiet.sm", { href: "/switch" }, "Go to Home"));
  }
  function render() {
    const rows = all.filter(matches);
    clearBtn.hidden = !(f.q || f.verdicts.size || f.tool || f.person);
    count.textContent = plural(rows.length, "request");
    clear(list, rows.length ? rows.slice(0, 300).map((e) => row(e)) : emptyFeed());
    cursor = -1;
  }
  function resetFilters() {
    f.q = ""; search.value = ""; f.verdicts.clear(); chips.forEach((c) => c.setAttribute("aria-pressed", "false"));
    f.tool = ""; f.person = ""; refreshPickers(); render(); paintToday();
  }
  function refreshPickers() {
    const tools = new Map(), people = new Map();
    for (const e of all) {
      const s = serviceOf(e);
      if (!tools.has(s.name)) { tools.set(s.name, { s, n: 0 }); }
      tools.get(s.name).n += 1;
      const pid = e.user_id || "";
      if (!people.has(pid)) { people.set(pid, { name: who(e), n: 0 }); }
      people.get(pid).n += 1;
    }
    toolPick.set([{ value: "", label: "All tools", mark: () => icon("globe") },
      ...[...tools.values()].sort((a, b) => b.n - a.n).map(({ s, n }) => ({ value: s.name, label: s.name, count: n, mark: () => productMark(s.key, s.name, ".tl-mark.xs") }))], f.tool);
    personPick.set([{ value: "", label: "Everyone", mark: () => icon("users") },
      ...[...people.entries()].sort((a, b) => a[1].name.localeCompare(b[1].name)).map(([id, p]) => ({ value: id, label: p.name, count: p.n, mark: () => icon("user") }))], f.person);
  }
  function add(e, live) {
    if (byId.has(e.id)) { return false; }
    byId.set(e.id, e);
    all.unshift(e);
    if (all.length > 2000) { byId.delete(all.pop().id); }
    if (!live) { return true; }
    if (matches(e)) {
      const empt = list.querySelector(".empty");
      if (empt) { empt.remove(); }
      list.prepend(row(e, true));
      while (list.children.length > 300) { list.lastChild.remove(); }
      count.textContent = plural(all.filter(matches).length, "request");
      if (cursor >= 0) { cursor += 1; }
    }
    return true;
  }
  function setPaused(p) {
    paused = p;
    pauseBtn.setAttribute("aria-pressed", String(p));
    clear(pauseBtn, icon(p ? "play" : "pause"), p ? "Resume" : "Pause");
    liveDot.classList.toggle("is-paused", p);
    liveDot.lastChild.textContent = p ? "Paused" : "Live";
    if (!p) {
      const got = pending.splice(0).sort((a, b) => a.id - b.id);
      for (const e of got) { add(e, true); }
      if (got.length) { refreshPickers(); }
    }
    paintPill();
  }
  function paintPill() {
    newPill.hidden = !paused || !pending.length;
    newPill.textContent = pending.length + " new · show";
  }

  /* ---------- Drawer ---------- */
  function dl(pairs) { return h("dl.tl-dl", pairs.filter(Boolean).map(([k, v]) => [h("dt", k), h("dd", v)]).flat()); }
  function openDrawer(e) {
    if (!drawer.hidden && openId === e.id) { closeDrawer(); return; }
    lastFocus = document.activeElement;
    openId = e.id;
    list.querySelectorAll(".tl-row.is-open").forEach((r) => r.classList.remove("is-open"));
    const r = list.querySelector('.tl-row[data-id="' + e.id + '"]');
    if (r) { r.classList.add("is-open"); }
    const s = serviceOf(e), v = verdictOf(e), app = appName(e), n = totalOf(e.kinds);
    const own = !!me.id && e.user_id === me.id;
    const kinds = Object.entries(e.kinds || {}).filter(([, c]) => c > 0).sort((a, b) => b[1] - a[1]);
    const ruleHits = Object.values(e.rules || {}).reduce((a, b) => a + b, 0);
    clear(drawerTitle, productMark(s.key, s.name, ".tl-mark"), h("span", s.name));
    const reveal = h("div.stack.tight");
    if (own && e.receipt && n > 0 && v.key === "swapped") {
      const box = h("div");
      let shownVals = false;
      const btn = h("button.btn.quiet.sm", { type: "button" }, icon("eye"), "Show what was swapped");
      btn.addEventListener("click", async () => {
        if (shownVals) { shownVals = false; clear(box); clear(btn, icon("eye"), "Show what was swapped"); return; }
        btn.disabled = true;
        try {
          const got = await get("/api/receipts/" + encodeURIComponent(e.receipt) + "/kept");
          shownVals = true;
          clear(btn, icon("eye"), "Hide values");
          clear(box, got.items.length ? h("div.tl-swaps", got.items.map((it) => h("div.tl-swap", h("small", typeName(it.type, 1)),
            h("mark.raw", it.real), icon("send", "tl-arrow"), h("mark.h", it.sent))))
            : h("p.small.muted", got.missing ? "The Codebook for this request has been cleared." : "No values were kept for this request."));
        } catch (err) { clear(box, banner("warn", "alert", "Could not load the values", err.message)); }
        btn.disabled = false;
      });
      reveal.append(h("h3", "Your values"), h("p.small.muted", "Only you can see these. They are read from this device and never leave it."), btn, box);
    } else if (!own && n > 0) {
      reveal.append(h("p.small.muted.tl-note", icon("lock"), "What " + who(e) + " typed stays on their device. You see the kinds and counts only."));
    }
    const receiptLink = e.receipt ? h("span.tl-rid", h("code", e.receipt),
      own || me.role === "admin" ? h("a.small", { href: "/receipts/" + encodeURIComponent(e.receipt) }, "Open receipt") : h("small.muted", "Only they and the owner can open it"))
      : h("span.muted", v.key === "let" || v.key === "stopped" ? "None: nothing was sealed" : "None");
    clear(drawerBody,
      h("div.tl-dr-verdict.is-" + v.key, badge(v), h("p", v.why)),
      dl([["When", h("span", fmtFull(e.ts))],
        ["Who", h("span", h("b", who(e)), e.email && e.name ? h("small.muted", " " + e.email) : null, own ? h("small.tl-you", "You") : null)],
        ["Device", e.device || "Unknown"],
        ["Path", h("span.tl-path", app ? h("span", app) : null, app ? icon("send", "tl-arrow") : null, h("span", s.name), e.host && e.host !== s.name ? h("small.muted", " " + e.host) : null)],
        ["Swapped", kinds.length ? h("span.tl-kinds.wrap", kinds.map(([k, c]) => h("span.tl-kind", kindCount(k, c)))) : h("span.muted", "Nothing")],
        ruleHits ? ["Rules", plural(ruleHits, "rule match", "rule matches")] : null,
        ["Receipt", receiptLink]]),
      reveal);
    drawer.hidden = false; scrim.hidden = false;
    requestAnimationFrame(() => { drawer.classList.add("is-open"); scrim.classList.add("is-open"); });
    drawer.querySelector(".tl-dr-head .icon-btn").focus({ preventScroll: true });
  }
  function closeDrawer() {
    if (drawer.hidden) { return; }
    drawer.classList.remove("is-open"); scrim.classList.remove("is-open");
    drawer.hidden = true; scrim.hidden = true;
    list.querySelectorAll(".tl-row.is-open").forEach((r) => r.classList.remove("is-open"));
    openId = null;
    if (lastFocus && lastFocus.isConnected) { lastFocus.focus({ preventScroll: true }); }
  }

  /* ---------- Keyboard ---------- */
  function onKey(ev) {
    if (!root.isConnected) { return; }
    if (ev.key === "Escape") {
      if (document.querySelector(".tl-menu:not([hidden])")) { toolPick.close(); personPick.close(); return; }
      if (!drawer.hidden) { ev.preventDefault(); closeDrawer(); }
      return;
    }
    if (ev.key !== "ArrowDown" && ev.key !== "ArrowUp") { return; }
    const t = ev.target;
    if (t && (t.closest("input,textarea,select,.tl-menu,.tl-drawer") || (t.isContentEditable))) { return; }
    const rows = [...list.querySelectorAll(".tl-row")];
    if (!rows.length) { return; }
    ev.preventDefault();
    const at = rows.indexOf(document.activeElement);
    const from = at >= 0 ? at : cursor;
    cursor = Math.max(0, Math.min(rows.length - 1, from + (ev.key === "ArrowDown" ? 1 : -1)));
    if (from < 0) { cursor = 0; }
    rows[cursor].focus();
    rows[cursor].scrollIntoView({ block: "nearest" });
    if (!drawer.hidden) { const e = byId.get(Number(rows[cursor].dataset.id)); if (e) { openDrawer(e); lastFocus = rows[cursor]; rows[cursor].focus(); } }
  }
  function onDocClick(ev) { if (!ev.target.closest(".tl-pick-wrap")) { toolPick.close(); personPick.close(); } }
  document.addEventListener("keydown", onKey);
  document.addEventListener("click", onDocClick);

  /* ---------- Right column ---------- */
  let today = [];
  function paintToday() {
    clear(totals, today.length ? today.map((p) => {
      const id = p.user_id || "";
      return h("button.tl-person", { type: "button", "aria-pressed": String(f.person === id), title: "Show only " + (p.name || p.email || "this person"),
        onclick: () => { f.person = f.person === id ? "" : id; refreshPickers(); render(); paintToday(); } },
      h("span.tl-av", (p.name || p.email || "?").trim().charAt(0).toUpperCase()),
      h("span.tl-pn", h("b", p.name || p.email || "Unknown"), h("small", plural(p.requests, "request") + " · " + p.swapped.toLocaleString() + " swapped")),
      p.alerts ? h("span.tl-badge.is-stopped", { title: plural(p.alerts, "alert") }, String(p.alerts)) : null);
    }) : h("p.muted.small", "Nothing yet today. Each person you can see is counted here once they send a request."));
  }
  async function side() {
    try {
      const [t, a] = await Promise.all([get("/api/team/today"), get("/api/team/alerts?limit=20")]);
      today = t.people.slice().sort((x, y) => y.requests - x.requests);
      paintToday();
      clear(alerts, a.alerts.length ? a.alerts.slice().reverse().map((e) => {
        const s = serviceOf(e), v = verdictOf(e);
        return h("button.tl-alert", { type: "button", onclick: () => openDrawer(byId.get(e.id) || e) },
          productMark(s.key, s.name, ".tl-mark.xs"),
          h("span.tl-pn", h("b", who(e)), h("small", (e.alert === "tool" ? "Blocked tool: " : e.alert === "rule" ? "Block rule: " : v.label + ": ") + s.name)),
          h("small.muted", fmtClock(e.ts)));
      }) : h("p.muted.small", "No alerts. Stopped requests and block-rule matches show up here."));
    } catch (e) { clear(totals, banner("warn", "alert", "Could not load today's totals", e.message)); }
  }

  /* ---------- Load, then stream ---------- */
  let last = 0;
  try {
    const got = await get("/api/team/activity?limit=1000&since=" + Math.floor(rangeStart("week")));
    for (const e of got.events) { add(e, false); last = Math.max(last, e.id || 0); }
  } catch (e) { list.before(banner("warn", "alert", "Could not load recent requests", e.message)); }
  refreshPickers();
  render();
  await side();
  const stop = new AbortController();
  (async () => {
    while (!stop.signal.aborted) {
      try {
        const resp = await api("/api/team/stream?after=" + last, { raw: true, signal: stop.signal });
        await readEvents(resp, (e) => {
          last = Math.max(last, e.id || 0);
          if (byId.has(e.id)) { return; }
          if (paused) { pending.push(e); paintPill(); return; }
          add(e, true);
          refreshPickers();
          if (e.alert) { side(); }
        });
      } catch (e) { if (stop.signal.aborted) { return; } }
      await new Promise((r) => setTimeout(r, 3000));
    }
  })();
  const timer = setInterval(side, 30000);
  return () => {
    stop.abort(); clearInterval(timer); clearTimeout(qTimer);
    document.removeEventListener("keydown", onKey); document.removeEventListener("click", onDocClick);
  };
}
