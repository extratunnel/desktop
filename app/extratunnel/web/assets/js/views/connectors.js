// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Connectors: the products a company already runs, each mapped to the standard way ExtraTunnel works with it.
   Owners set things up; managers can look. Rolling out to laptops lives on its own page, Deploy (views/deploy.js). */
import { get, post, put, del } from "../api.js";
import { h, clear, banner, field, busy, toast, icon, openDialog, copyLine, formMessage, timeEl, confirmDialog, plural } from "../ui.js";
import { productMark } from "../brand.js";

const STATUS_CLASS = { "Connected": "is-ok", "Ready to set up": "", "Planned": "is-dim", "Watched only": "is-dim", "Set up by an owner": "is-dim" };
const TYPE_MARK = { splunk_hec: "Splunk", slack: "Slack", teams: "Microsoft Teams" };
const EVENT_NAMES = [["activity", "Activity"], ["alerts", "Alerts"], ["admin", "Admin changes"]];
const TYPES = [["webhook", "Webhook (signed JSON)"], ["splunk_hec", "Splunk HEC"], ["syslog", "Syslog (CEF)"], ["slack", "Slack"], ["teams", "Microsoft Teams"]];

/* A form in a side drawer: the same dialog (focus kept inside, Esc closes), slid in from the right with the product's mark. */
function drawer(opts) {
  const d = openDialog(opts);
  d.el.classList.add("pb-drawer");
  if (opts.mark) { d.el.querySelector(".dlg-head h2").prepend(productMark(null, opts.mark, ".conn-mark")); }
  return d;
}

const failing = (st) => !!(st && st.last_error && (!st.last_ok || (st.last_error_at || 0) >= st.last_ok));

function select(options, current, label) {
  return h("select", { "aria-label": label }, options.map(([v, t]) => h("option", { value: v, selected: v === current }, t)));
}

/* ---------- forms ---------- */
function destinationForm(preset, existing, reload) {
  const d = existing || { type: preset.type || "webhook", url: preset.url || "", events: ["activity", "alerts", "admin"], enabled: true, name: preset.product || "" };
  const type = select(TYPES, d.type, "Kind");
  const url = h("input", { type: "url", value: existing ? "" : d.url, placeholder: existing ? "Leave empty to keep " + d.url_shown : "https://…", spellcheck: "false", autocapitalize: "none" });
  const secret = h("input", { type: "password", autocomplete: "off", placeholder: existing && existing.has_secret ? "Leave empty to keep the saved one" : "" });
  const boxes = EVENT_NAMES.map(([v, t]) => h("label.row", h("input", { type: "checkbox", value: v, checked: d.events.includes(v) }), t));
  const msg = h("p.form-msg", { hidden: true });
  const save = h("button.btn.sm", { type: "button" }, existing ? "Save" : "Add");
  const secretLabel = () => (type.value === "splunk_hec" ? "HEC token" : type.value === "webhook" ? "Signing secret" : "Secret");
  const secretField = field(secretLabel(), secret, "kept encrypted");
  type.addEventListener("change", () => { secretField.querySelector("span").firstChild.textContent = secretLabel(); });
  save.addEventListener("click", () => busy(save, async () => {
    const body = { type: type.value, product: preset.product || d.product || "", name: preset.product || d.name,
      events: boxes.map((b) => b.querySelector("input")).filter((i) => i.checked).map((i) => i.value) };
    if (url.value.trim()) { body.url = url.value.trim(); }
    if (secret.value) { body.secret = secret.value; }
    if (existing) { await put("/api/connectors/destinations/" + existing.id, body); } else { await post("/api/connectors/destinations", body); }
    toast("Saved. Events are sent within a few seconds.");
    dlg.close(); reload();
  }, msg));
  const dlg = drawer({ mark: preset.product || TYPE_MARK[d.type] || null, title: (preset.product || "Events") + ": send events", body: h("div.stack",
    h("p.muted.small", "Events hold who, which device, which tool and host, how many of each kind were swapped, and the verdict. Never the values."),
    field("Kind", type), field("Address", url, preset.url && !existing ? "replace the parts in <angle brackets>" : null), secretField,
    h("div.stack.tight", h("span.small.muted", "Send"), boxes), h("p.dim.small", "Slack and Teams get alerts only, as one short line."), msg),
    foot: [save] });
}

function ssoForm(preset, data, reload) {
  const s = data.sso;
  const disc = h("input", { type: "url", value: s.discovery_url || preset.discovery_url || "", spellcheck: "false", autocapitalize: "none" });
  const cid = h("input", { type: "text", value: s.client_id, autocomplete: "off" });
  const secret = h("input", { type: "password", autocomplete: "off", placeholder: s.has_secret ? "Leave empty to keep the saved one" : "" });
  const domains = h("input", { type: "text", value: s.domains.join(", "), placeholder: "example.com" });
  const claim = h("input", { type: "text", value: s.groups_claim || preset.groups_claim || "" });
  const rows = h("div.stack.tight");
  const groups = data.groups.filter((g) => g.id !== "company");
  function mapRow(m) {
    const value = h("input", { type: "text", value: m.claim || "", placeholder: "Value in the claim", "aria-label": "Claim value" });
    const grp = select([["", "No group"]].concat(groups.map((g) => [g.id, g.name])), m.group_id || "", "Group");
    const role = select([["", "Keep role"], ["member", "Member"], ["manager", "Manager"]], m.role || "", "Role");
    const el = h("div.row", value, grp, role, h("button.icon-btn", { type: "button", "aria-label": "Remove", onclick: () => el.remove() }, icon("trash")));
    el.read = () => ({ claim: value.value.trim(), group_id: grp.value || null, role: role.value || null });
    rows.append(el);
  }
  s.mapping.forEach(mapRow);
  const enabled = h("input", { type: "checkbox", checked: s.enabled || !s.discovery_url });
  const required = h("input", { type: "checkbox", checked: s.require_sso });
  const msg = h("p.form-msg", { hidden: true });
  const save = h("button.btn.sm", { type: "button" }, "Save");
  save.addEventListener("click", () => busy(save, async () => {
    const body = { product: preset.product || s.product, discovery_url: disc.value.trim(), client_id: cid.value.trim(),
      domains: domains.value.split(",").map((x) => x.trim()).filter(Boolean), groups_claim: claim.value.trim(),
      mapping: [...rows.children].map((r) => r.read()).filter((m) => m.claim), enabled: enabled.checked, require_sso: required.checked };
    if (secret.value) { body.client_secret = secret.value; }
    await put("/api/connectors/sso", body);
    toast("Company sign-in saved"); dlg.close(); reload();
  }, msg));
  const dlg = drawer({ mark: preset.product || s.product || null, title: (preset.product || "Company") + " sign-in", body: h("div.stack",
    h("p.muted.small", "Create a web application in your identity provider with this sign-in return address:"),
    copyLine(location.origin + "/api/auth/sso/callback"),
    field("Discovery address", disc, "replace the parts in <angle brackets>"), field("Client ID", cid), field("Client secret", secret, "kept encrypted"),
    field("Allowed email domains", domains, "comma-separated; empty allows any"), field("Group claim", claim, "for example groups"),
    h("div.stack.tight", h("span.small.muted", "Group claim value → ExtraTunnel group and role"), rows,
      h("div.row", h("button.btn.sm.quiet", { type: "button", onclick: () => mapRow({}) }, icon("plus"), "Add mapping"))),
    h("label.row", enabled, "Turn company sign-in on"),
    h("label.row", required, "Require it: passwords stop working for everyone except owners (the way back in if the provider is down)"),
    preset.scim ? scimBlock(data) : null, msg), foot: [save] });
}

function scimBlock(data) {
  const out = h("div.stack.tight");
  const btn = h("button.btn.sm.quiet", { type: "button" }, data.scim.enabled ? "Make a new SCIM token" : "Turn on SCIM provisioning");
  btn.addEventListener("click", () => busy(btn, async () => {
    const r = await post("/api/connectors/scim/token");
    clear(out, h("p.small", "Base URL"), copyLine(r.base_url), h("p.small", "Bearer token (shown once)"), copyLine(r.token));
  }));
  return h("div.card.stack.tight", h("b", "Provisioning (SCIM 2.0)"),
    h("p.muted.small", data.scim.enabled ? "On. A new token replaces the old one." : "Lets the provider create, switch off and group people here."), btn, out);
}

function networkForm(preset, data, reload) {
  const n = data.network;
  const mode = select([["off", "No proxy"], ["manual", "This proxy address"], ["system", "This computer's proxy settings"]], n.proxy.mode === "off" && preset.url ? "manual" : n.proxy.mode, "Proxy");
  const url = h("input", { type: "url", value: n.proxy.url || preset.url || "", spellcheck: "false", autocapitalize: "none" });
  const user = h("input", { type: "text", value: n.proxy.username, autocomplete: "off" });
  const pass = h("input", { type: "password", autocomplete: "off", placeholder: n.proxy.has_password ? "Leave empty to keep the saved one" : "" });
  const bypass = h("input", { type: "text", value: n.proxy.bypass.join(", "), placeholder: "intranet.example.com" });
  const sys = h("input", { type: "checkbox", checked: n.trust.system });
  const pem = h("textarea", { rows: 5, placeholder: "-----BEGIN CERTIFICATE-----", spellcheck: "false" }, n.trust.pem ? "" : "");
  const msg = h("p.form-msg", { hidden: true });
  const save = h("button.btn.sm", { type: "button" }, "Save");
  save.addEventListener("click", () => busy(save, async () => {
    const body = { proxy: { mode: mode.value, url: url.value.trim(), username: user.value.trim(), product: preset.product || n.proxy.product,
      bypass: bypass.value.split(",").map((x) => x.trim()).filter(Boolean) }, trust: { system: sys.checked, product: preset.product || n.trust.product } };
    if (pass.value) { body.proxy.password = pass.value; }
    if (pem.value.trim()) { body.trust.pem = pem.value.trim(); }
    await put("/api/connectors/network", body);
    toast("Company network saved"); dlg.close(); reload();
  }, msg));
  const dlg = drawer({ mark: preset.product || null, title: (preset.product || "Company network") + ": proxy and certificate", body: h("div.stack",
    h("p.muted.small", "ExtraTunnel's own outbound connections (the gateway, Guard, the interceptor, the fleet link and events) go through this proxy. Connections on this computer stay direct. A PAC file is not read: give the proxy address."),
    field("Upstream proxy", mode), field("Proxy address", url), h("div.grid.c2", field("User name", user, "optional"), field("Password", pass, "kept encrypted")),
    field("Go direct for", bypass, "comma-separated host names"),
    h("label.row", sys, "Trust the certificates this computer trusts (for a gateway that inspects TLS)"),
    field("Company root certificate", pem, n.trust.certificates ? n.trust.certificates + " saved: " + n.trust.subjects.join("; ") : "PEM, in addition to the public roots"),
    n.active.note ? banner("info", "info", null, n.active.note) : null, msg), foot: [save] });
}

/* ---------- the page ---------- */

/* One destination: its mark, where it sends, and how its last deliveries went. */
function destinationRow(d, can, reload) {
  const st = d.status || {};
  const health = failing(st)
    ? h("span.pb-health.is-bad", { title: st.last_error }, h("i"), h("span", "Failing: " + st.last_error))
    : st.last_ok ? h("span.pb-health.is-ok", h("i"), h("span", "Delivered ", timeEl(st.last_ok)))
      : h("span.pb-health", h("i"), h("span", "Nothing sent yet"));
  const test = h("button.btn.xs.quiet", { type: "button", disabled: !can }, icon("send"), "Send test");
  test.addEventListener("click", () => busy(test, async () => {
    const r = await post("/api/connectors/destinations/" + d.id + "/test");
    toast(r.ok ? "Test event delivered" : r.error, !r.ok); reload();
  }));
  const edit = h("button.btn.xs.quiet", { type: "button", disabled: !can, onclick: () => destinationForm({ product: d.product }, d, reload) }, icon("edit"), "Edit");
  const rm = h("button.icon-btn", { type: "button", disabled: !can, "aria-label": "Remove " + d.name, title: "Remove", onclick: async () => {
    if (await confirmDialog({ title: "Remove " + d.name + "?", text: "Queued events for it are dropped.", yes: "Remove", danger: true })) {
      await del("/api/connectors/destinations/" + d.id); reload();
    }
  } }, icon("trash"));
  return h("li.pb-dest",
    d.product || TYPE_MARK[d.type] ? productMark(null, d.product || TYPE_MARK[d.type], ".conn-mark")
      : h("span.conn-mark.pb-ico-mark", { "aria-hidden": "true" }, icon(d.type === "syslog" ? "code" : "link")),
    h("div.pb-dest-main", h("b", d.name || d.type_label), h("span.small.muted.mono", d.type_label + " · " + d.url_shown),
      h("div.chips", d.events.map((e) => h("span.chip", (EVENT_NAMES.find(([v]) => v === e) || [e, e])[1])))),
    h("div.pb-dest-health", health, d.queued ? h("span.small.muted.num", plural(d.queued, "event") + " queued") : null),
    can ? h("div.pb-dest-acts", test, edit, rm) : null);
}

function destinationsCard(data, reload) {
  if (!data.destinations) { return null; }
  const can = data.can_edit;
  return h("section.card.stack", { "aria-labelledby": "pb-dest-h" },
    h("div.row.between", h("div", h("h2", { id: "pb-dest-h" }, "Where events go"),
      h("p.muted.small", "Who, which tool, how many details were swapped, and the verdict. Never the values. Retried from a queue kept on disk.")),
    null),
    data.destinations.length ? h("ul.pb-dests", data.destinations.map((d) => destinationRow(d, can, reload)))
      : h("div.pb-empty", icon("pulse"), h("div", h("b", "No events are sent anywhere yet"),
        h("p", "Pick a SIEM, chat or ticketing product below, or add a plain signed webhook."))));
}

function overview(data) {
  const n = (s) => data.products.filter((p) => p.status === s).length;
  const m = data.mechanisms || {};
  const connected = n("Connected");
  const bad = (data.destinations || []).filter((d) => failing(d.status)).length;
  const tile = (value, label, sub, cls) => h("div.pb-stat" + (cls || ""), h("b.num", String(value)), h("span", label), sub ? h("small", sub) : null);
  return h("div.pb-stats", { role: "list", "aria-label": "Overview" },
    tile(connected, "Connected", connected ? "running now" : "nothing yet", connected ? ".is-ok" : ""),
    tile(n("Ready to set up"), "Ready to set up", "a few fields each"),
    tile(n("Planned") + n("Watched only"), "Planned or watched", "coming in a later version", ".is-dim"),
    tile((data.destinations || []).length, (data.destinations || []).length === 1 ? "Event destination" : "Event destinations",
      bad ? bad + " failing" : m.sso && m.sso.enabled ? "Company sign-in on" : "Company sign-in off", bad ? ".is-bad" : ""));
}

export async function mount(root, ctx) {
  const box = h("div.stack.pb-conn");
  const actions = h("div.row");
  root.append(h("div.page", h("div.page-head", h("div", h("h1", "Connectors"),
    h("p", "Plug ExtraTunnel into the identity, SIEM, gateway and device tools you already run. We sit beside them, not in their path.")), actions), box));
  async function load() {
    try {
      const data = await get("/api/connectors");
      if (data.can_edit) {
        const [sso, scim, net] = await Promise.all([get("/api/connectors/sso"), get("/api/connectors/scim"), get("/api/connectors/network")]);
        data.sso = sso.sso; data.scim = scim.scim; data.network = net.network;
      }
      clear(actions, h("a.btn.sm.quiet", { href: "/deploy" }, icon("rocket"), "Roll out to laptops"),
        data.can_edit ? h("button.btn.sm", { type: "button", onclick: () => destinationForm({}, null, load) }, icon("plus"), "Add a destination") : null);
      clear(box, overview(data),
        data.can_edit ? null : banner("info", "info", "You can look, an owner sets things up", "Ask an owner of this ExtraTunnel to connect a product."),
        destinationsCard(data, load), grid(data, load, ctx));
    } catch (e) {
      clear(box, banner("warn", "alert", "Connectors could not be loaded", e.message));
    }
  }
  await load();
}

let lastCat = "all";
function grid(data, reload, ctx) {
  const search = h("input.pb-search-in", { type: "search", placeholder: "Find a product, like Okta or Splunk", "aria-label": "Find a product" });
  const list = h("div.stack");
  const cats = [];
  data.products.forEach((p) => { if (!cats.includes(p.category)) { cats.push(p.category); } });
  if (lastCat !== "all" && !cats.includes(lastCat)) { lastCat = "all"; }
  const tabs = h("div.pb-cats", { role: "tablist", "aria-label": "Categories" });
  function drawTabs() {
    clear(tabs, [["all", "All", data.products.length]].concat(cats.map((c) => [c, c, data.products.filter((p) => p.category === c).length])).map(([id, label, n]) =>
      h("button", { type: "button", role: "tab", "aria-selected": String(id === lastCat), onclick: () => { lastCat = id; drawTabs(); draw(); } },
        label, h("span.num", String(n)))));
  }
  function open(p) {
    const preset = { ...p.preset, product: p.name };
    if (p.form === "link") { ctx.navigate(p.preset.href); return; }
    if (p.form === "deploy") { ctx.navigate("/deploy?tool=" + p.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")); return; }
    if (!data.can_edit) { toast("Only an owner can set this up.", true); return; }
    if (p.form === "destination") { destinationForm(preset, null, reload); }
    if (p.form === "sso") { ssoForm(preset, data, reload); }
    if (p.form === "network") { networkForm(preset, data, reload); }
  }
  function tile(p) {
    const can = p.form && p.status !== "Planned" && (data.can_edit || p.form === "link" || p.form === "deploy");
    const label = p.status === "Connected" ? "Change" : p.form === "link" || p.form === "deploy" ? "Open" : "Set up";
    return h("div.conn-tile.pb-tile" + (p.status === "Connected" ? ".is-on" : p.status === "Planned" ? ".is-planned" : ""),
      h("div.pb-tile-top", productMark(null, p.name, ".conn-mark"),
        h("div.grow", h("b", p.name), h("div.small.muted", p.mechanism)),
        h("span.chip.conn-status." + (STATUS_CLASS[p.status] || "x"), p.status === "Connected" ? icon("check") : null, p.status + (p.scim_connected ? " · SCIM on" : ""))),
      p.note ? h("p.small.muted.pb-tile-note", { title: p.note }, p.note) : h("p.small.muted.pb-tile-note", p.category),
      can ? h("button.btn.xs" + (p.status === "Connected" ? ".quiet" : ".quiet"), { type: "button", onclick: () => open(p), "aria-label": label + ": " + p.name },
        label, icon("chevron", "pb-chev")) : h("span.small.dim", p.status === "Planned" ? "Not in this version yet" : "Set up by an owner"));
  }
  function draw() {
    const q = search.value.trim().toLowerCase();
    const hits = data.products.filter((p) => (lastCat === "all" || p.category === lastCat) &&
      (!q || (p.name + " " + p.category + " " + p.mechanism).toLowerCase().includes(q)));
    const groups = [];
    hits.forEach((p) => {
      let c = groups.find((x) => x.name === p.category);
      if (!c) { c = { name: p.category, items: [] }; groups.push(c); }
      c.items.push(p);
    });
    clear(list, groups.length ? groups.map((c) => h("section.stack.tight",
      lastCat === "all" ? h("h3.pb-cat-h", c.name, h("span.muted.num", " · " + c.items.length)) : null,
      h("div.conn-grid", c.items.map(tile))))
      : h("div.pb-empty", icon("search"), h("div", h("b", "No product matches “" + search.value.trim() + "”"),
        h("p", "Most products work through a signed webhook, OpenID Connect or a proxy address. Pick the closest standard one under All."))));
  }
  search.addEventListener("input", draw);
  drawTabs();
  draw();
  return h("section.card.stack", { "aria-labelledby": "pb-prod-h" },
    h("div.row.between", h("div", h("h2", { id: "pb-prod-h" }, "Products"), h("p.muted.small", plural(data.products.length, "product") + " in " + plural(cats.length, "category", "categories") + ". Each uses a standard way in.")),
      h("label.pb-search", icon("search"), search)),
    tabs, list);
}
