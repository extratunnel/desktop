// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Receipts: the signed, chained record of every request that left this device.
   /receipts lists them (filters: ?app=, ?service=, ?kind=, ?days=, ?all=, as Activity links them);
   /receipts/{id} is one receipt as a signed record. openReceipt() shows the same record in a dialog for Chat and Live. */
import { get, post } from "../api.js";
import { h, clear, icon, banner, empty, loading, copyLine, copyButton, openDialog, busy, seg, timeEl, fmtFull, fmtBytes,
  plural, typeName, typeTitle, totalOf, remember, recall } from "../ui.js";
import { serviceOf, serviceMark, appMark, appName } from "./activity.js";

const PAGE = 50;
const MODES = { strict: "strictest", smart: "smart (for code)", off: "left as it is, recorded by fingerprint" };
const ROLES = { user: "What people type", assistant: "Earlier replies", tool: "Tool results", system: "App instructions" };
const DAYS = [["", "Any time"], ["1", "Today"], ["7", "7 days"], ["30", "30 days"]];
const short = (hash) => (hash && hash.length > 20 ? hash.slice(0, 10) + "…" + hash.slice(-6) : hash || "");
const appKey = (b) => b.app || b.surface || "";

function verdictEl(verdict) {
  const pass = verdict === "pass";
  return h("span.pa-verdict.is-" + (pass ? "pass" : "stop"), icon(pass ? "check" : "block"), pass ? "Passed" : "Stopped");
}

function kindChips(counts, max) {
  const list = Object.entries(counts || {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]);
  if (!list.length) { return h("span.pa-nothing", "Nothing to swap"); }
  const shown = max ? list.slice(0, max) : list;
  return h("span.pa-kinds", shown.map(([type, n]) => h("span.pa-kind", { title: n + " " + typeName(type, n) }, typeTitle(type), n > 1 ? h("b", "×" + n) : null)),
    max && list.length > max ? h("span.pa-kind.more", "+" + (list.length - max)) : null);
}

/* ---------- The real values a request kept here, shown only when asked for ---------- */
function keptSection(rec) {
  const b = rec.body;
  const box = h("div.stack.tight", { "aria-live": "polite" });
  const btn = h("button.btn.quiet.xs", { type: "button" }, icon("eye"), "Show what was kept");
  let shown = false;
  async function toggle() {
    if (shown) { shown = false; clear(box); clear(btn, icon("eye"), "Show what was kept"); return; }
    btn.disabled = true;
    try {
      const got = await get("/api/receipts/" + encodeURIComponent(b.id) + "/kept");
      shown = true;
      clear(btn, icon("eye"), "Hide them");
      if (!got.recorded) {
        clear(box, h("p.small.muted", "The values were not noted for this request. It was made before ExtraTunnel started keeping that list; receipts from now on have it."));
      } else if (!got.items.length) {
        clear(box, h("p.small.muted", got.missing ? "The Codebook for this conversation has been cleared since, so the values can no longer be shown."
          : "Nothing private was found in this request, so there is nothing to show."));
      } else {
        clear(box,
          h("div.tbl-wrap.scroll-x", h("table.tbl", h("thead", h("tr", h("th", "Kind"), h("th", "The real value, kept here"), h("th", "What the AI saw instead"))),
            h("tbody", got.items.map((it) => h("tr", h("td", typeName(it.type, 1)), h("td", h("mark.raw", it.real)), h("td", h("mark.h", it.sent))))))),
          h("p.small.muted", plural(got.items.length, "value") + (got.missing ? ", and " + got.missing + " more whose Codebook has been cleared" : "") +
            ". This list is read from this device's Codebook. It is not part of the signed receipt and is never sent anywhere."));
      }
    } catch (e) {
      clear(box, banner("warn", "alert", "The values could not be shown", e.message));
    }
    btn.disabled = false;
  }
  btn.onclick = toggle;
  return h("div.stack.tight", h("div", btn), box);
}

/* ---------- One receipt, as a signed record ---------- */
function verifyOne(n) {
  const out = h("div", { "aria-live": "polite" });
  const btn = h("button.btn.sm", { type: "button" }, icon("shield"), "Verify");
  btn.addEventListener("click", () => busy(btn, async () => {
    clear(out, h("div.banner", h("span.spin"), h("div", "Checking the signature and the chain")));
    try {
      const res = await post("/api/receipts/verify");
      clear(out, res.ok
        ? banner("good", "check", "Verified. Receipt #" + n + " is genuine and unchanged.",
          "Signed by this device (key " + res.key_id + "), and it sits in an unbroken chain of " + plural(res.count, "receipt") + ".")
        : h("div.banner.warn", { role: "alert" }, icon("alert"), h("div", h("b", "The log does not check out: " + plural(res.problems.length, "problem")),
          h("p", "Do not rely on these receipts until your admin has looked."), h("ul", res.problems.slice(0, 6).map((p) => h("li", p))))));
    } catch (e) {
      clear(out, banner("warn", "alert", "The check could not be run", e.message));
    }
  }));
  return { btn, out };
}

function hashRow(label, value, note) {
  return h("div.pa-hash", h("span.pa-hash-k", label),
    h("code.pa-hash-v", { title: value, tabindex: "0" }, short(value)),
    copyButton(value, "Copy", "xs.pa-copy"), note ? h("small", note) : null);
}

export function receiptBody(rec) {
  const b = rec.body;
  const pass = b.verdict === "pass";
  const svc = serviceOf(b.host);
  const left = [
    ["To", b.host ? h("span.pa-inline", serviceMark(b.host, ".pa-mark.xs"), svc.name, svc.name !== b.host ? h("small", b.host) : null) : "Not recorded"],
    ["From", h("span.pa-inline", appMark(appKey(b), ".pa-mark.xs"), appName(appKey(b)), b.site && b.site !== b.host ? h("small", b.site) : null)],
    b.model ? ["Model", b.model] : null,
    ["Size", pass ? fmtBytes(b.bytes_out) + " left" : "Nothing left. " + fmtBytes(b.bytes_out) + " was prepared and stopped."],
    ["Checked", plural(b.parts || 0, "piece") + " of text"],
    b.violations ? ["Failed the check", plural(b.violations, "detail")] : null,
    b.removed && Object.keys(b.removed).length ? ["Taken out", Object.entries(b.removed).map(([k, n]) => n + " " + k).join(", ")] : null,
    b.retry ? ["Note", "Sent a second time after the analysis code needed a fix."] : null,
    ["When", fmtFull(b.ts)]
  ].filter(Boolean);
  const modes = Object.entries(b.modes || {}).filter(([role]) => ROLES[role]).map(([role, mode]) => h("li", h("span", ROLES[role]), h("span", MODES[mode] || mode)));
  const first = /^0+$/.test(b.prev || "");
  const kept = totalOf(b.sealed);
  const v = verifyOne(b.n);
  return h("article.pa-record",
    h("header.pa-rec-head",
      serviceMark(b.host, ".pa-mark.lg"),
      h("div.pa-rec-title", h("span.small.muted", "Receipt #" + b.n + " · " + fmtFull(b.ts)), h("h2", pass ? (kept ? plural(kept, "detail") + " swapped, then sent" : "Sent, nothing to swap") : "Stopped before sending")),
      verdictEl(b.verdict)),
    pass ? null : banner("warn", "block", "Nothing was sent", plural(b.violations || 0, "detail") + " could not be confirmed as safe, so the request never left this device."),
    h("div.pa-rec-grid",
      h("section.pa-rec-sec", h("h3", "What left"), h("dl.pa-dl", left.map(([k, val]) => [h("dt", k), h("dd", val)]))),
      h("section.pa-rec-sec", h("h3", "Kept on this device"),
        kindChips(b.sealed),
        kept ? h("p.small.muted", plural(kept, "detail") + " across the whole request, including earlier messages sent along for context.") : h("p.small.muted", "Nothing private was found."),
        kept && b.id ? keptSection(rec) : null)),
    h("section.pa-rec-sec.pa-proof",
      h("div.pa-proof-head", h("div", h("h3", icon("pen"), "Signed record"),
        h("p.small.muted", "Holds counts and fingerprints, never your text. Each receipt carries the fingerprint of the one before it, so removing or editing one breaks the chain.")),
      v.btn),
      v.out,
      h("div.pa-hashes",
        hashRow("What left", b.payload_sha256, "Fingerprint of the exact bytes sent"),
        hashRow("This receipt", rec.hash),
        first ? h("div.pa-hash", h("span.pa-hash-k", "Before it"), h("span.small.muted", "None. This is the first receipt.")) : hashRow("Before it", b.prev),
        hashRow("Signature", rec.sig),
        h("div.pa-hash", h("span.pa-hash-k", "Signed with"), h("code.pa-hash-v", "key " + (b.key_id || "")), b.lexicon ? h("small", "Word list " + b.lexicon) : null)),
      modes.length ? h("details.more", h("summary", "How each kind of text was treated"), h("ul.pa-modes", modes)) : null,
      h("div.row", copyButton(() => JSON.stringify(rec, null, 2), "Copy the full receipt"),
        h("button.btn.quiet.xs", { type: "button", onclick: () => download("extratunnel-receipt-" + b.n + ".json", JSON.stringify(rec, null, 2)) }, icon("down"), "Download"))));
}

function download(name, text) {
  const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: "application/json" })), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

export async function openReceipt(idOrRecord, onClose) {
  const dlg = openDialog({ title: "Receipt", body: loading(), onClose });
  dlg.el.classList.add("pa-rec-dialog");
  try {
    const rec = typeof idOrRecord === "string" ? await get("/api/receipts/" + encodeURIComponent(idOrRecord)) : idOrRecord;
    dlg.el.querySelector("h2").textContent = "Receipt #" + rec.body.n;
    clear(dlg.body, receiptBody(rec), h("a.small", { href: "/receipts/" + encodeURIComponent(rec.body.id), onclick: () => dlg.close() }, "Open as a page"));
  } catch (e) {
    clear(dlg.body, banner("warn", "alert", "This receipt could not be opened", e.message));
  }
  return dlg;
}

/* ---------- /receipts/{id} ---------- */
async function mountOne(root, ctx) {
  const box = h("div", loading());
  const back = recall("et-receipts-q", "");
  root.append(h("div.page.pa.pa-one",
    h("a.pa-back", { href: "/receipts" + (back && back.startsWith("?") ? back : "") }, icon("chevron"), "All receipts"), box));
  try {
    const rec = await get("/api/receipts/" + encodeURIComponent(ctx.params.id));
    if (!ctx.alive()) { return; }
    clear(box, h("div.card.pa-rec-card", receiptBody(rec)));
  } catch (e) {
    clear(box, e.status === 404
      ? empty("receipt", "No such receipt", "It may belong to someone else, or the link is wrong. Only the person who sent it and the owner can open a receipt.", h("a.btn.sm", { href: "/receipts" }, "See your receipts"))
      : banner("warn", "alert", "This receipt could not be opened", e.message));
  }
}

/* ---------- A native select with a label, for the filters ---------- */
function pick(label, options, value, onPick) {
  const sel = h("select.pa-select", { "aria-label": label }, options.map(([v, t]) => h("option", { value: v, selected: v === value }, t)));
  sel.addEventListener("change", () => onPick(sel.value));
  return sel;
}

/* ---------- /receipts ---------- */
export async function mount(root, ctx) {
  if (ctx.params.id) { return mountOne(root, ctx); }
  const admin = ctx.state.user.role === "admin";
  const q = ctx.query || new URLSearchParams(location.search);
  const view = { all: admin && q.get("all") === "1", verdict: "", list: [], more: false,
    search: "", app: q.get("app") || "", service: q.get("service") || "", kind: q.get("kind") || "", days: DAYS.some(([d]) => d === q.get("days")) ? q.get("days") : "" };
  const statsEl = h("div", loading());
  const listEl = h("div", loading());
  const countEl = h("span.small.muted");
  const filtersEl = h("div.pa-toolbar");
  const verifyEl = h("div", { "aria-live": "polite" });
  const moreBtn = h("button.btn.quiet.sm", { type: "button", hidden: true }, "Load older receipts");
  const scope = () => (view.all ? "&all=1" : "");

  function keepQuery() {
    const p = new URLSearchParams();
    for (const k of ["app", "service", "kind", "days"]) { if (view[k]) { p.set(k, view[k]); } }
    if (view.all) { p.set("all", "1"); }
    const s = p.toString() ? "?" + p.toString() : "";
    history.replaceState(null, "", "/receipts" + s);
    remember("et-receipts-q", s);
  }

  async function loadStats() {
    try {
      const s = await get("/api/receipts/stats?days=30" + scope());
      clear(statsEl, h("div.pa-kpis",
        h("div.pa-kpi", h("span.pa-kpi-label", "Receipts, 30 days"), h("b.num", s.requests.toLocaleString()), h("small", s.requests ? "One per request" : "None yet")),
        h("div.pa-kpi.is-ok", h("span.pa-kpi-label", h("i.pa-dot"), "Passed and sent"), h("b.num", (s.requests - s.blocked).toLocaleString()), h("small", fmtBytes(s.bytes_out || 0) + " left")),
        h("div.pa-kpi" + (s.blocked ? ".is-stop" : ""), h("span.pa-kpi-label", h("i.pa-dot"), "Stopped"), h("b.num", s.blocked.toLocaleString()), h("small", "Nothing of these left")),
        h("div.pa-kpi.is-stay", h("span.pa-kpi-label", h("i.pa-dot"), "Details kept here"), h("b.num", s.sealed.toLocaleString()),
          h("small", s.requests ? (s.sealed / s.requests).toFixed(1) + " per request · " : "", h("a", { href: "/activity" }, "Charts in Activity")))));
    } catch (e) { clear(statsEl, banner("warn", "alert", "The 30-day figures could not be loaded", e.message)); }
  }

  function since() {
    if (!view.days) { return 0; }
    if (view.days === "1") { return Date.now() / 1000 - 86400; }
    return Date.now() / 1000 - Number(view.days) * 86400;
  }
  function matches(rec) {
    const b = rec.body;
    if (view.app && appKey(b) !== view.app) { return false; }
    if (view.service && (b.host || "") !== view.service) { return false; }
    if (view.kind && !(b.sealed && b.sealed[view.kind] > 0)) { return false; }
    if (view.days && b.ts < since()) { return false; }
    if (view.search) {
      const hay = ["#" + b.n, String(b.n), b.host, serviceOf(b.host).name, appName(appKey(b)), b.site, b.model,
        ...Object.keys(b.sealed || {}).map((k) => typeTitle(k))].join(" ").toLowerCase();
      if (!hay.includes(view.search)) { return false; }
    }
    return true;
  }
  const filtered = () => !!(view.app || view.service || view.kind || view.days || view.search);

  function drawFilters() {
    const apps = new Map(), services = new Map(), kinds = new Map();
    for (const r of view.list) {
      const b = r.body;
      apps.set(appKey(b), appName(appKey(b)));
      if (b.host) { services.set(b.host, serviceOf(b.host).name); }
      for (const [k, n] of Object.entries(b.sealed || {})) { if (n > 0) { kinds.set(k, typeTitle(k)); } }
    }
    for (const [m, k] of [[apps, "app"], [services, "service"], [kinds, "kind"]]) {
      if (view[k] && !m.has(view[k])) { m.set(view[k], k === "app" ? appName(view[k]) : k === "service" ? serviceOf(view[k]).name : typeTitle(view[k])); }
    }
    const sorted = (m) => [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]));
    const search = h("input.tl-search", { type: "search", placeholder: "Search number, app, service or kind", "aria-label": "Search receipts", value: view.search, autocomplete: "off" });
    search.addEventListener("input", () => { view.search = search.value.trim().toLowerCase(); drawList(); });
    const set = (k) => (v) => { view[k] = v; keepQuery(); drawFilters(); drawList(); };
    clear(filtersEl,
      h("label.tl-search-wrap", icon("search"), search),
      seg([["", "All"], ["pass", "Passed"], ["blocked", "Stopped"]], view.verdict, (v) => { view.verdict = v; loadList(false); }, "Result"),
      pick("AI service", [["", "Every AI service"], ...sorted(services)], view.service, set("service")),
      pick("App", [["", "Every app"], ...sorted(apps)], view.app, set("app")),
      pick("Kind kept", [["", "Every kind"], ...sorted(kinds)], view.kind, set("kind")),
      pick("Date", DAYS, view.days, set("days")),
      filtered() ? h("button.link-btn.small", { type: "button", onclick: () => { view.app = view.service = view.kind = view.days = view.search = ""; keepQuery(); drawFilters(); drawList(); } }, "Clear filters") : null);
  }

  function row(rec) {
    const b = rec.body;
    const svc = serviceOf(b.host);
    return h("a.pa-rc-row" + (b.verdict === "pass" ? "" : ".is-stop"), { href: "/receipts/" + encodeURIComponent(b.id), "aria-label": "Receipt " + b.n + ", " + svc.name + ", " + (b.verdict === "pass" ? "passed" : "stopped") },
      h("span.pa-rc-n.num", "#" + b.n),
      h("span.pa-rc-svc", serviceMark(b.host), h("span", h("b", b.host ? svc.name : "Unknown service"), h("small", appName(appKey(b)) + (b.model ? " · " + b.model : "")))),
      h("span.pa-rc-kinds", kindChips(b.sealed, 3)),
      h("span.pa-rc-v", verdictEl(b.verdict)),
      h("span.pa-rc-size.num", b.verdict === "pass" ? fmtBytes(b.bytes_out) : "None left"),
      h("span.pa-rc-when", timeEl(b.ts)));
  }

  function drawList() {
    moreBtn.hidden = !view.more;
    const list = view.list.filter(matches);
    countEl.textContent = filtered()
      ? list.length.toLocaleString() + " of " + plural(view.list.length, "loaded receipt") + (view.more ? ". Load older ones to search further back." : "")
      : plural(view.list.length, "receipt") + (view.more ? " so far" : "");
    if (!view.list.length) {
      clear(listEl, empty("receipt", view.verdict === "blocked" ? "Nothing has been stopped" : "No receipts yet",
        view.verdict === "blocked" ? "A request is stopped when a private detail could not be confirmed as safe. None so far."
          : "Turn the switch on at Home and use an AI tool. The first request that leaves this device is recorded here, signed and numbered.",
        view.verdict === "blocked" ? null : h("a.btn.sm", { href: "/switch" }, "Go to Home")));
      return;
    }
    if (!list.length) {
      clear(listEl, empty("search", "No receipts match", "None of the " + plural(view.list.length, "loaded receipt") + " fit these filters.",
        h("button.btn.sm.quiet", { type: "button", onclick: () => { view.app = view.service = view.kind = view.days = view.search = ""; keepQuery(); drawFilters(); drawList(); } }, "Clear filters")));
      return;
    }
    clear(listEl, h("div.pa-rc-list", { role: "list" },
      h("div.pa-rc-row.is-head", { "aria-hidden": "true" }, h("span", "No."), h("span", "AI service"), h("span", "Kept here"), h("span", "Result"), h("span", "Size left"), h("span", "When")),
      list.map(row)));
  }

  async function loadList(older) {
    const before = older && view.list.length ? "&before=" + view.list[view.list.length - 1].body.n : "";
    try {
      const data = await get("/api/receipts?limit=" + PAGE + before + (view.verdict ? "&verdict=" + view.verdict : "") + scope());
      view.list = older ? view.list.concat(data.receipts) : data.receipts;
      view.more = data.receipts.length === PAGE;
      drawFilters();
      drawList();
    } catch (e) {
      clear(listEl, banner("warn", "alert", "The receipts could not be loaded", e.message));
    }
  }
  moreBtn.addEventListener("click", () => busy(moreBtn, () => loadList(true)));

  const verifyBtn = h("button.btn.sm", { type: "button" }, icon("shield"), "Verify the log");
  verifyBtn.addEventListener("click", () => busy(verifyBtn, async () => {
    clear(verifyEl, h("div.banner", h("span.spin"), h("div", "Checking every receipt against the device key")));
    try {
      const res = await post("/api/receipts/verify");
      clear(verifyEl, res.ok
        ? banner("good", "shield", res.count ? (res.count === 1 ? "The receipt is intact" : "All " + plural(res.count, "receipt") + " are intact") : "The log is empty, and intact",
          "Each one is signed by this device (key " + res.key_id + ") and follows the one before it. None is missing, reordered or edited.")
        : h("div.banner.warn", { role: "alert" }, icon("alert"), h("div", h("b", plural(res.problems.length, "problem") + " found in " + plural(res.count, "receipt")),
          h("p", "The log does not match what this device signed. Tell your admin before relying on it."),
          h("ul", res.problems.map((p) => h("li", p))))));
    } catch (e) {
      clear(verifyEl, banner("warn", "alert", "The check could not be run", e.message));
    }
  }));

  const device = ctx.state.device || await get("/api/device");
  const deviceCard = h("section.card.pa-card",
    h("div.pa-card-head", h("div", h("h2", "Check them anywhere"),
      h("p", "Anyone holding this device's public key can check an exported log on their own computer, without access to this device."))),
    copyLine(device.public_key, { wrap: true, label: "Copy key" }),
    h("dl.pa-dl", h("dt", "Key number"), h("dd.mono", device.key_id), h("dt", "Key kept in"), h("dd", device.key_storage),
      h("dt", "App version"), h("dd", device.version)),
    h("details.more", h("summary", "How to check an exported log"),
      copyLine("extratunnel verify extratunnel-receipts.jsonl --public-key " + device.public_key + " --from-start", { wrap: true })));

  root.append(h("div.page.pa",
    h("div.page-head",
      h("div", h("h1", "Receipts"), h("p", "A signed, numbered receipt for every request that leaves this device. Counts and fingerprints, never your text.")),
      h("div.pa-actions",
        admin ? seg([["mine", "My requests"], ["all", "Everyone"]], view.all ? "all" : "mine", (v) => { view.all = v === "all"; keepQuery(); loadStats(); loadList(false); }, "Whose requests") : null,
        admin ? h("a.btn.quiet.sm", { href: "/api/receipts/export", download: "extratunnel-receipts.jsonl" }, icon("down"), "Export") : null,
        verifyBtn)),
    h("div.stack",
      verifyEl,
      statsEl,
      h("section.card.pa-card.pa-flush",
        h("div.pa-card-head", h("div", h("h2", "Every receipt"), h("p", "Newest first. Open one to see what left and check its signature.")), countEl),
        filtersEl, listEl,
        h("div.pa-more-row", moreBtn)),
      deviceCard)));

  loadStats();
  await loadList(false);
}
