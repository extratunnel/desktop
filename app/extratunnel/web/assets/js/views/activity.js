// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Activity: how much went through the tunnel, what was kept on this device, and where it was going.
   Every ranked row opens the receipts behind it (Receipts reads ?app=, ?service=, ?kind=, ?days= and ?all=). */
import { get } from "../api.js";
import { h, clear, icon, banner, empty, loading, seg, fmtBytes, typeTitle, surfaceName, SURFACES, remember, recall, plural } from "../ui.js";
import { timeChart } from "../charts.js";
import { productMark, brandOf } from "../brand.js";

const RANGES = {
  today: { days: 1, label: "Today", title: "The last 24 hours", span: "the last 24 hours" },
  week: { days: 7, label: "7 days", title: "The last 7 days", span: "the last 7 days" },
  month: { days: 30, label: "30 days", title: "The last 30 days", span: "the last 30 days" }
};
const ZERO = { requests: 0, sealed: 0, blocked: 0 };
const HOUR = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const HOUR_SHORT = new Intl.DateTimeFormat(undefined, { hour: "numeric" });
const DAY = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", timeZone: "UTC" });
const two = (n) => String(n).padStart(2, "0");

/* ---------- AI services and apps: a name and a mark (shared with Receipts) ---------- */
const SERVICES = [
  [/(^|\.)chatgpt\.com$|(^|\.)chat\.openai\.com$/, "ChatGPT", "chatgpt"], [/(^|\.)openai\.com$/, "OpenAI API", "openai"],
  [/(^|\.)claude\.ai$/, "Claude", "claude"], [/(^|\.)anthropic\.com$/, "Claude API", "anthropic"],
  [/^gemini\.google\.com$|^aistudio\.google\.com$/, "Gemini", "gemini"], [/generativelanguage\.googleapis\.com$/, "Gemini API", "gemini"],
  [/(^|\.)perplexity\.ai$/, "Perplexity", "perplexity"], [/copilot\.microsoft\.com$|githubcopilot\.com$/, "Copilot", "copilot"],
  [/(^|\.)deepseek\.com$/, "DeepSeek", "deepseek"], [/(^|\.)mistral\.ai$/, "Mistral", "mistral"], [/(^|\.)x\.ai$|grok\.com$/, "Grok", "grok"],
  [/(^|\.)cursor\.(sh|com)$/, "Cursor", "cursor"], [/(^|\.)openrouter\.ai$/, "OpenRouter", "openrouter"], [/(^|\.)poe\.com$/, "Poe", "poe"],
  [/meta\.ai$/, "Meta AI", "meta ai"], [/huggingface\.co$/, "Hugging Face", "hugging face"]
];
/** The AI service a host belongs to: { name, key } where key is what brand.js knows it by. */
export function serviceOf(host) {
  const hst = String(host || "").toLowerCase();
  if (!hst) { return { name: "Unknown service", key: "" }; }
  for (const [re, name, key] of SERVICES) { if (re.test(hst)) { return { name, key }; } }
  const parts = hst.split(".");
  return { name: hst, key: parts.length > 1 ? parts[parts.length - 2] : parts[0] };
}
const APP_ICONS = { chat: "chat", extension: "globe", browser: "globe", mcp: "code", intercept: "device" };
const APP_BRANDS = { "intercept-chatgpt": "chatgpt", "intercept-claude": "claude", "intercept-gemini-web": "gemini" };
/** The name of the app a request came from (a receipt's app, else its surface). */
export function appName(key) { return SURFACES[key] ? surfaceName(key) : (key || "Unknown app"); }
/** A tile for an AI service host. */
export function serviceMark(host, cls) { const s = serviceOf(host); return s.key ? productMark(s.key, s.name, cls || ".pa-mark") : genericMark("globe", cls); }
/** A tile for an app: its brand when there is one, else a plain icon for the kind of app. */
export function appMark(key, cls) {
  const k = String(key || "");
  if (APP_BRANDS[k]) { return productMark(APP_BRANDS[k], appName(k), cls || ".pa-mark"); }
  const b = brandOf(k);
  if (!b.letters) { return productMark(k, appName(k), cls || ".pa-mark"); }
  const kind = Object.keys(APP_ICONS).find((p) => k.toLowerCase().startsWith(p));
  return genericMark(kind ? APP_ICONS[kind] : (k.startsWith("gateway") ? "plug" : "device"), cls);
}
function genericMark(name, cls) { return h("span.brand-mark.pa-generic" + (cls || ".pa-mark"), { "aria-hidden": "true" }, icon(name)); }

/* ---------- Time slots: the device counts hours on its own clock and days in UTC ---------- */
function lastHours(byHour) {
  const out = [];
  const now = new Date();
  now.setMinutes(0, 0, 0);
  for (let i = 24; i >= 0; i--) {
    const d = new Date(now.getTime() - i * 3600000);
    const key = d.getFullYear() + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate()) + "T" + two(d.getHours());
    const yesterday = d.getDate() !== new Date().getDate();
    out.push({ label: (yesterday ? "Yesterday " : "") + HOUR.format(d), tick: HOUR_SHORT.format(d), row: byHour[key] || ZERO });
  }
  return out;
}

function lastDays(byDay, n) {
  const out = [];
  const now = new Date();
  const base = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  for (let i = n - 1; i >= 0; i--) {
    const d = new Date(base - i * 86400000);
    out.push({ label: DAY.format(d), row: byDay[d.toISOString().slice(0, 10)] || ZERO });
  }
  return out;
}

function asTable(heads, rows) {
  return h("details.more.pa-table", h("summary", "Show as a table"),
    h("div.tbl-wrap.scroll-x", h("table.tbl", h("thead", h("tr", heads.map((text, i) => h(i ? "th.r" : "th", text)))),
      h("tbody", rows.map((cells) => h("tr", cells.map((cell, i) => h(i ? "td.r.num" : "td", typeof cell === "number" ? cell.toLocaleString() : cell))))))));
}

function ranked(group) {
  return Object.entries(group || {}).map(([key, row]) => ({ key, ...row })).sort((a, b) => b.requests - a.requests || a.key.localeCompare(b.key));
}

/** A ranked list: a mark, a name, a bar and a count per row; each row links to the receipts behind it. */
function rankList(rows, kind, label) {
  const top = Math.max(1, ...rows.map((r) => r.value));
  return h("ol.pa-rank" + (kind === "stay" ? ".is-stay" : ""), { "aria-label": label }, rows.map((r, i) => h("li",
    h("a.pa-rank-row", { href: r.href, title: "Open the receipts for " + r.name },
      h("span.pa-rank-n.num", String(i + 1)), r.mark,
      h("span.pa-rank-main", h("span.pa-rank-top", h("b", r.name), h("span.num", r.value.toLocaleString())),
        h("span.pa-rank-track", h("span.pa-rank-fill", { style: "width:" + Math.max(2, Math.round(100 * r.value / top)) + "%" })),
        r.note ? h("small", r.note) : null),
      icon("chevron", "pa-rank-go")))));
}

function kpi(value, label, note, tone) {
  return h("div.pa-kpi" + (tone ? ".is-" + tone : ""), h("span.pa-kpi-label", tone ? h("i.pa-dot") : null, label), h("b.num", value), note ? h("small", note) : null);
}

function report(stats, range, view) {
  const sent = stats.requests - stats.blocked;
  const q = (extra) => "/receipts?days=" + range.days + (view.all ? "&all=1" : "") + extra;
  const kpis = h("div.pa-kpis",
    kpi(sent.toLocaleString(), "Requests sent", stats.requests ? "of " + plural(stats.requests, "request") + " made" : "Nothing yet", "leave"),
    kpi(stats.sealed.toLocaleString(), "Details kept here", stats.requests ? (stats.sealed / stats.requests).toFixed(1) + " per request" : "Swapped before sending", "stay"),
    kpi(stats.blocked.toLocaleString(), "Stopped before sending", stats.blocked ? "Nothing of these left" : "None stopped", stats.blocked ? "stop" : null),
    kpi(fmtBytes(stats.bytes_out || 0), "Data sent", "After swapping"));
  if (!stats.requests) {
    return h("div.stack", kpis, empty("pulse", "Nothing went through in " + range.span,
      "Turn the switch on at Home and use your AI tools as usual. Every request is counted here.",
      h("a.btn.sm", { href: "/switch" }, "Go to Home")));
  }
  const hourly = range.days === 1;
  const slots = hourly ? lastHours(stats.by_hour || {}) : lastDays(stats.by_day || {}, range.days);
  const per = hourly ? "per hour" : "per day";
  const used = slots.filter((p) => p.row.requests).reverse();
  const types = Object.entries(stats.by_type || {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]);
  const note = (r) => [plural(r.sealed, "detail") + " kept", r.blocked ? r.blocked.toLocaleString() + " stopped" : null].filter(Boolean).join(" · ");
  const hosts = ranked(stats.by_host).map((r) => ({ ...r, name: serviceOf(r.key).name, mark: serviceMark(r.key), value: r.requests, note: note(r),
    href: q("&service=" + encodeURIComponent(r.key)) }));
  const apps = ranked(stats.by_app).map((r) => ({ ...r, name: appName(r.key), mark: appMark(r.key), value: r.requests, note: note(r),
    href: q("&app=" + encodeURIComponent(r.key)) }));
  const kinds = types.map(([type, n]) => ({ name: typeTitle(type), value: n, note: Math.round(100 * n / stats.sealed) + "% of details kept",
    mark: h("span.pa-kind-dot", { "aria-hidden": "true" }), href: q("&kind=" + encodeURIComponent(type)) }));
  const groupCard = (title, lead, rows, kind, first, none) => h("section.card.pa-card",
    h("div.pa-card-head", h("div", h("h2", title), h("p", lead))),
    rows.length ? [rankList(rows, kind, title), asTable([first, "Requests", "Details kept here", "Stopped"], rows.map((r) => [r.name, r.requests, r.sealed, r.blocked]))]
      : h("p.pa-none", none));
  return h("div.stack", kpis,
    h("div.pa-charts",
      h("section.card.pa-card",
        timeChart({ title: "Requests " + per, unit: "requests", span: range.span,
          series: [{ kind: "leave", name: "Sent" }, { kind: "stay", name: "Stopped" }],
          points: slots.map((p) => ({ label: p.label, tick: p.tick, values: [p.row.requests - p.row.blocked, p.row.blocked] })) }),
        asTable([hourly ? "Hour" : "Day", "Requests", "Details kept here", "Stopped"], used.map((p) => [p.label, p.row.requests, p.row.sealed, p.row.blocked]))),
      h("section.card.pa-card",
        timeChart({ title: "Details kept here " + per, unit: "details", span: range.span, series: [{ kind: "stay", name: "Kept here" }],
          points: slots.map((p) => ({ label: p.label, tick: p.tick, values: [p.row.sealed] })) }),
        h("p.pa-foot", icon("info"), hourly ? "Point at a bar, or use the arrow keys, to read an hour. Hours are on this device's clock."
          : "Point at a bar, or use the arrow keys, to read a day. Days are counted in UTC."))),
    h("div.pa-ranks",
      groupCard("By AI service", "Where the requests were going.", hosts, "leave", "AI service",
        "No AI service was recorded for these requests. Requests made before the device started recording it are counted under By app only."),
      groupCard("By app", "Where the requests came from.", apps, "leave", "App", "No app was recorded for these requests."),
      groupCard("Kinds kept here", "Private details swapped before a request left.", kinds, "stay", "Kind of detail", "No private details in these requests.")));
}

export async function mount(root, ctx) {
  const admin = ctx.state.user.role === "admin";
  const saved = recall("et-activity", "today");
  const view = { range: RANGES[saved] ? saved : "today", all: admin && recall("et-activity-all", "") === "1" };
  const body = h("div", loading());
  const title = h("h2.pa-range-title");
  const receiptsLink = h("a.btn.quiet.sm", { href: "/receipts" }, icon("receipt"), "Receipts");
  let turn = 0;

  async function load() {
    const mine = ++turn;
    const range = RANGES[view.range];
    title.textContent = range.title + (view.all ? ", everyone" : admin ? ", your requests" : "");
    receiptsLink.href = "/receipts?days=" + range.days + (view.all ? "&all=1" : "");
    try {
      const stats = await get("/api/receipts/stats?days=" + range.days + (view.all ? "&all=1" : ""));
      if (mine === turn && ctx.alive()) { clear(body, report(stats, range, view)); }
    } catch (e) {
      if (mine === turn) { clear(body, banner("warn", "alert", "The figures could not be loaded", e.message)); }
    }
  }

  root.append(h("div.page.pa",
    h("div.page-head",
      h("div", h("h1", "Activity"), h("p", "How much went through the tunnel, what stayed on this device, and where it was going.")),
      h("div.pa-actions",
        admin ? seg([["mine", "My requests"], ["all", "Everyone"]], view.all ? "all" : "mine", (v) => { view.all = v === "all"; remember("et-activity-all", view.all ? "1" : ""); load(); }, "Whose requests") : null,
        seg(Object.entries(RANGES).map(([key, r]) => [key, r.label]), view.range, (v) => { view.range = v; remember("et-activity", v); load(); }, "Period"),
        receiptsLink)),
    h("div.stack", title, body)));

  const onShow = () => { if (!document.hidden) { load(); } };
  document.addEventListener("visibilitychange", onShow);
  await load();
  return () => document.removeEventListener("visibilitychange", onShow);
}
