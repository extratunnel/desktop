// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Settings: a left sub-navigation (Account, Protection, AI services, People, Company console, Advanced) and one
   section at a time. Each section is a header, grouped cards, and a danger zone where something cannot be undone. */
import { get, post, put, patch } from "../api.js";
import { h, clear, icon, banner, empty, loading, toast, busy, field, toggle, formMessage, copyLine, confirmDialog, timeEl, plural } from "../ui.js";
import { protectionPicker } from "../protect.js";

const EVENTS = {
  signup: "Created an account", login: "Signed in", token_created: "Created a token", policy_changed: "Changed the rules",
  providers_changed: "Changed the AI providers", public_words_changed: "Changed the public words", user_changed: "Changed a person's access",
  invite_created: "Created an invite", protection_changed: "Changed what is protected"
};
const KIND_NAME = { "claude-cli": "Claude Code sign-in on this computer", openai: "OpenAI-compatible", anthropic: "Anthropic" };

function radios(name, options, current, disabled) {
  return h("div.choice", { role: "radiogroup" }, options.map(([value, label, text]) =>
    h("label", h("input", { type: "radio", name, value, checked: value === current, disabled: !!disabled }), h("span", h("b", label), text))));
}

/* The top of one section: its name, one line on what it is for, and actions on the right. */
function sectionHead(title, text, ...actions) {
  return h("div.pb-sec-head", h("div", h("h2", title), text ? h("p", text) : null), actions.length ? h("div.row", actions) : null);
}
function dangerZone(...rows) {
  return h("section.pb-danger", { "aria-label": "Danger zone" }, h("h3", icon("alert"), "Danger zone"), rows);
}
function dangerRow(title, text, button) {
  return h("div.pb-danger-row", h("div", h("b", title), h("p", text)), button);
}
/* Each rule is saved the moment it is changed; there is no Save button to forget. */
async function savePolicy(ctx, p, change) {
  const res = await put("/api/settings/policy", change);
  ctx.state.policy = res.policy;
  ctx.state.boot.open_signup = !!res.policy.open_signup;
  Object.assign(p, res.policy);
  toast("Saved");
}

/* A card that folds: a title, a few words about it, and the rest behind one click. */
function foldCard(title, hint, body, opts = {}) {
  const el = h("details.card.fold", { open: !!opts.open },
    h("summary", h("span.grow", h("b", title), hint ? h("span", hint) : null), icon("chevron")),
    h("div.fold-body", body));
  if (opts.onOpen) { el.addEventListener("toggle", () => { if (el.open) { opts.onOpen(); } }); }
  return el;
}

/* ---------- Protection: the picker, pictures, words that may pass, and the rarely used rules ---------- */
async function protection(box, ctx, data) {
  const p = data.policy, can = data.can_edit;
  const picker = protectionPicker({ data: data.protection, canEdit: can });
  const pictures = h("div.card.sw-row",
    h("div", h("b", "Take pictures out"), h("p", "A picture cannot be checked for private details. Turn this on to have pictures removed before a request leaves. While it is off they are sent as they are.")),
    toggle(p.images !== "allow", "Take pictures out", async (on, btn) => {
      try { await savePolicy(ctx, p, { images: on ? "block" : "allow" }); } catch (e) { btn.setAttribute("aria-pressed", String(!on)); toast(e.message, true); }
    }, !can));
  box.append(h("div.stack",
    sectionHead("Protection", "What is swapped before a request leaves this device. Changes save as you make them."),
    can ? null : banner("info", "info", "Only an admin can change these", "You can see the rules your requests follow."),
    picker.el, pictures,
    h("section.card.stack", h("div", h("h3", "Words that are always fine to send"), h("p.small.muted", "Your product names, for example.")), words(data))));
}

/* ---------- Advanced: how the built-in chat reads, the currency it writes, its default model ---------- */
async function advanced(box, ctx, data) {
  const p = data.policy, can = data.can_edit;
  let models = [];
  try { models = (await get("/api/models")).models; } catch (e) { /* the picker just stays short */ }
  const currency = h("input", { type: "text", value: p.currency_symbol || "", maxLength: 3, disabled: !can, style: "max-width:120px" });
  currency.addEventListener("change", () => savePolicy(ctx, p, { currency_symbol: currency.value }).catch((e) => toast(e.message, true)));
  const model = h("select", { disabled: !can }, h("option", { value: "" }, "The first one available"),
    models.map((m) => h("option", { value: m.id, selected: m.id === p.default_model }, m.label)));
  model.addEventListener("change", () => savePolicy(ctx, p, { default_model: model.value || null }).catch((e) => toast(e.message, true)));
  const mode = radios("chat_mode", [
    ["strict", "Word by word", "Anything that is not an everyday word or a small number is swapped."],
    ["smart", "Smart", "Names, ID numbers, secrets and money are swapped. Technical words and code pass."]
  ], p.chat_mode, !can);
  mode.setAttribute("aria-label", "How the chat inside ExtraTunnel reads a message");
  mode.addEventListener("change", (e) => savePolicy(ctx, p, { chat_mode: e.target.value }).catch((err) => toast(err.message, true)));
  box.append(h("div.stack",
    sectionHead("Advanced", "Rarely needed. These only change the chat built into ExtraTunnel."),
    can ? null : banner("info", "info", "Only an admin can change these"),
    h("section.card.stack", h("div", h("h3", "How Chat reads a message"), h("p.small.muted", "Only matters when What to protect is set to Everything.")), mode),
    h("section.card.form", h("h3", "Defaults"),
      field("AI model used when none is picked", model),
      field("Currency symbol", currency, "used when this device writes an amount it has worked out"))));
}

/* ---------- AI providers ---------- */
async function providers(box, ctx, data) {
  const can = data.can_edit, known = data.known_bases || {};
  let list = data.providers.map((p) => ({ ...p, saved: true }));
  const cards = h("div.stack");
  const msg = h("p.form-msg", { hidden: true });
  const save = h("button.btn.sm", { type: "button", disabled: !can }, "Save AI services");

  const payload = () => ({ providers: list.map((p) => ({ id: p.id.trim(), kind: p.kind, label: p.label.trim() || p.id, enabled: p.enabled !== false,
    models: p.models, base_url: p.base_url || undefined, api_key: p.new_key || undefined })) });

  async function saveAll() {
    const ids = list.map((p) => p.id.trim().toLowerCase());
    if (ids.some((id) => !id)) { throw new Error("Give every AI service a short name."); }
    if (new Set(ids).size !== ids.length) { throw new Error("Two AI services have the same short name. Change one of them."); }
    const res = await put("/api/settings/providers", payload());
    const editing = new Set(list.filter((p) => p.editing).map((p) => p.id.trim().toLowerCase()));
    list = res.providers.map((p) => ({ ...p, saved: true, editing: editing.has(p.id) }));
    draw();
  }

  function card(p) {
    const cli = p.kind === "claude-cli";
    const result = h("div", { "aria-live": "polite" });
    const label = h("input", { type: "text", value: p.label || "", disabled: !can, maxLength: 60, oninput: () => { p.label = label.value; } });
    const id = h("input", { type: "text", value: p.id, disabled: !can || p.saved, maxLength: 30, autocapitalize: "none", oninput: () => { p.id = id.value; } });
    const base = h("input", { type: "url", value: p.base_url || "", disabled: !can, placeholder: "https://…/v1", oninput: () => { p.base_url = base.value.trim(); } });
    const key = h("input", { type: "password", autocomplete: "new-password", disabled: !can,
      placeholder: p.has_key ? "A key is saved. Type a new one to replace it." : "Paste the key", oninput: () => { p.new_key = key.value.trim(); } });
    const models = h("textarea", { rows: 3, disabled: !can, placeholder: "One model name per line", value: (p.models || []).join("\n"),
      oninput: () => { p.models = models.value.split(/[\n,]+/).map((m) => m.trim()).filter(Boolean); } });
    const test = h("button.btn.quiet.xs", { type: "button", disabled: !can }, "Save and test");
    test.addEventListener("click", () => busy(test, async () => {
      clear(result, h("div.banner", h("span.spin"), h("div", "Saving, then asking the AI service")));
      try {
        const pid = p.id.trim().toLowerCase();
        await saveAll();
        const res = await post("/api/settings/providers/test", { id: pid });
        const fresh = list.find((x) => x.id === pid) || p;
        const target = cards.querySelector('[data-result="' + pid + '"]') || result;
        const missing = (res.models || []).filter((m) => !(fresh.models || []).includes(m));
        clear(target, h("div.banner.good", icon("check"), h("div", h("b", "Connected"),
          h("p", plural((res.models || []).length, "model") + (fresh.kind === "claude-cli" ? " available." : " can be used with this key.") + (missing.length ? " Pick the ones to offer in Chat, then save:" : "")),
          missing.length ? h("div.row", { style: "margin-top:8px" }, missing.slice(0, 40).map((m) => {
            const chip = h("button.chip", { type: "button" }, icon("plus"), m);
            chip.addEventListener("click", () => { fresh.models = (fresh.models || []).concat(m); chip.remove(); const ta = target.closest(".prov").querySelector("textarea"); ta.value = fresh.models.join("\n"); });
            return chip;
          })) : null)));
      } catch (e) {
        const target = cards.querySelector('[data-result="' + p.id.trim().toLowerCase() + '"]') || result;
        clear(target, banner("warn", "alert", "That did not work", e.message));
      }
    }));
    const remove = h("button.btn.quiet.xs", { type: "button", disabled: !can }, icon("trash"), "Remove");
    remove.addEventListener("click", async () => {
      if (p.saved && !(await confirmDialog({ title: "Remove this AI service?", yes: "Remove", danger: true,
        text: "“" + (p.label || p.id) + "” and its saved key are removed when you save. Chats that used it will fall back to another AI service." }))) { return; }
      list = list.filter((x) => x !== p);
      draw();
      if (p.saved) { formMessage(msg, "Removed here. Press Save AI services to make it final.", true); }
    });
    result.dataset.result = p.id.trim().toLowerCase();
    return h("div.card.prov",
      h("div.prov-head", h("h3", p.label || p.id || "New AI service"),
        h("div.row", h("span.small.muted", p.enabled !== false ? "On" : "Off"),
          toggle(p.enabled !== false, "Use " + (p.label || p.id), (v, btn) => { p.enabled = v; btn.previousSibling.textContent = v ? "On" : "Off"; }, !can))),
      h("p.small.muted", KIND_NAME[p.kind] + (cli ? ". No key needed: it uses the Claude Code tool already signed in on the computer running ExtraTunnel." : "")),
      h("details.more", { open: !p.saved || !!p.editing, ontoggle: (e) => { p.editing = e.target.open; } },
        h("summary", cli ? "Name and models" : p.has_key ? "Name, address, key and models" : "Add its key"),
        h("div.form.two", field("Name shown in Chat", label), field("Short name", id, "letters, digits, dashes"),
          cli ? null : h("div.full", field("Address", base, p.kind === "anthropic" ? "leave as it is for Anthropic" : "the service's API address")),
          cli ? null : h("div.full", field("Key", key, "write-only: it is stored encrypted and never shown again")),
          h("div.full", field("Models to offer in Chat", models, "one per line"))),
        h("div.row", test, remove)),
      result);
  }

  function draw() {
    clear(cards, list.length ? list.map(card) : empty("plug", "No AI service yet", "Add one below. Until then nobody can use the chat inside ExtraTunnel."));
  }

  function add(preset) {
    let id = preset.id, n = 2;
    while (list.some((p) => p.id === id)) { id = preset.id + "-" + n++; }
    list.push({ ...preset, id, enabled: true, models: preset.models || [], has_key: false, saved: false });
    draw();
    const last = cards.lastElementChild;
    if (last) { last.scrollIntoView({ block: "center" }); const first = last.querySelector('input[type="password"]') || last.querySelector("input"); if (first) { first.focus(); } }
  }
  const presets = [
    ["OpenAI", { id: "openai", kind: "openai", label: "OpenAI", base_url: known.openai }],
    ["Gemini", { id: "gemini", kind: "openai", label: "Google Gemini", base_url: known.gemini }],
    ["Anthropic", { id: "anthropic", kind: "anthropic", label: "Anthropic", base_url: known.anthropic }],
    ["Another OpenAI-compatible service", { id: "custom", kind: "openai", label: "Custom", base_url: "" }],
    ["Claude Code sign-in", { id: "claude-cli", kind: "claude-cli", label: "Claude (this computer's Claude Code sign-in)", models: ["haiku", "sonnet", "opus"] }]
  ];
  save.addEventListener("click", () => busy(save, async () => { await saveAll(); formMessage(msg, "Saved.", true); }, msg));
  draw();
  box.append(h("div.stack",
    sectionHead("AI services", "The AI services the chat inside ExtraTunnel can use. Keys are stored encrypted on this device and never sent back to a browser."),
    can ? null : banner("info", "info", "Only an admin can change these"),
    cards,
    can ? h("div.card.stack", h("h3", "Add an AI service"),
      h("div.row", presets.filter(([, preset]) => preset.kind !== "claude-cli" || !data.providers.some((x) => x.kind === "claude-cli"))
        .map(([label, preset]) => h("button.btn.quiet.xs", { type: "button", onclick: () => add(preset) }, icon("plus"), label))),
      h("p.small.muted", "Tip: paste the key, press Save and test, and the list of models that key can use is fetched for you.")) : null,
    msg, h("div.row.pb-save-row", save)));
}

/* ---------- Words that are always fine to send ---------- */
function words(data) {
  const can = data.can_edit;
  let list = (data.public_words || []).slice();
  const chips = h("div.words");
  const input = h("input", { type: "text", placeholder: "Type words, separated by spaces or commas", disabled: !can, autocapitalize: "none", "aria-label": "Words to add" });
  const msg = h("p.form-msg", { hidden: true });
  async function save(next, skipped) {
    try {
      const res = await put("/api/settings/public_words", { words: next });
      list = res.public_words;
      draw();
      formMessage(msg, skipped.length ? "Saved. Skipped: " + skipped.join(", ") + ". A word starts with a letter and has only letters, digits and dashes." : "", !skipped.length);
      if (!skipped.length) { toast("Saved"); }
    } catch (e) { formMessage(msg, e.message); }
  }
  const draw = () => clear(chips, list.length ? list.map((w) => h("span.chip", h("span", w),
    can ? h("button", { type: "button", "aria-label": "Remove " + w, onclick: () => save(list.filter((x) => x !== w), []) }, icon("x")) : null))
    : h("span.muted.small", "None yet."));
  const addBtn = h("button.btn.quiet.sm", { type: "submit", disabled: !can }, "Add");
  const form = h("form.row", { style: "flex-wrap:nowrap" }, h("div.grow", input), addBtn);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const bad = [], next = list.slice();
    input.value.split(/[\s,]+/).filter(Boolean).forEach((w) => {
      if (/^[A-Za-z][A-Za-z0-9-]{0,40}$/.test(w)) { if (!next.includes(w)) { next.push(w); } } else { bad.push(w); }
    });
    input.value = "";
    save(next.sort((a, b) => a.localeCompare(b)), bad);
  });
  draw();
  return [
    h("p.small.muted", "A word on this list is never swapped, in any request. Add only words that are already public."),
    chips, can ? form : null, msg];
}

/* ---------- Your account ---------- */
function account(box, ctx) {
  const me = ctx.state.user;
  const name = h("input", { type: "text", value: me.name, maxLength: 80, autocomplete: "name" });
  const msg1 = h("p.form-msg", { hidden: true });
  const save1 = h("button.btn.sm", { type: "submit" }, "Save name");
  const f1 = h("form.form", field("Your name", name), field("Email", h("input", { type: "email", value: me.email, disabled: true })), msg1, h("div.row", save1));
  f1.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(save1, async () => {
      if (!name.value.trim()) { throw new Error("Type your name first."); }
      await put("/api/me", { name: name.value.trim() });
      await ctx.refreshMe();
      formMessage(msg1, "Saved.", true);
    }, msg1);
  });
  const cur = h("input", { type: "password", autocomplete: "current-password", required: true });
  const next = h("input", { type: "password", autocomplete: "new-password", required: true, minLength: 10 });
  const msg2 = h("p.form-msg", { hidden: true });
  const save2 = h("button.btn.sm", { type: "submit" }, "Change password");
  const f2 = h("form.form", h("input", { type: "text", autocomplete: "username", value: me.email, hidden: true, readOnly: true }),
    field("Current password", cur), field("New password", next, "at least 10 characters"), msg2, h("div.row", save2));
  f2.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(save2, async () => {
      await put("/api/me", { password: next.value, current_password: cur.value });
      cur.value = ""; next.value = "";
      formMessage(msg2, "Password changed. Other browsers signed in to this account have been signed out.", true);
    }, msg2);
  });
  const initials = (me.name || me.email || "?").split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  box.append(h("div.stack",
    sectionHead("Account", "Your name, your password, and this browser's session."),
    h("section.card.pb-me", h("span.pb-avatar", { "aria-hidden": "true" }, initials),
      h("div", h("b", me.name), h("span.small.muted", me.email)),
      h("span.chip" + (me.role === "admin" ? ".is-raw" : ""), me.role_label || (me.role === "admin" ? "Owner" : me.role === "manager" ? "Manager" : "Member"))),
    h("div.grid.c2",
      h("section.card.stack", h("div", h("h3", "Profile"), h("p.muted.small", me.role === "admin" ? "You are an admin of this device." : "You are a member on this device.")), f1),
      h("section.card.stack", h("div", h("h3", "Password"), h("p.muted.small", "Changing it signs out your other browsers.")), f2)),
    dangerZone(dangerRow("Sign out", "Ends your session in this browser. Your settings and chats stay on this device.",
      h("button.btn.sm.danger", { type: "button", onclick: ctx.signOut }, icon("out"), "Sign out")))));
}

/* ---------- People (admin): who can sign in, how new people join, and the log of changes ---------- */
async function peopleCard(ctx) {
  const me = ctx.state.user;
  const users = (await get("/api/admin/users")).users;
  return h("div.card.stack", h("div", h("h2", "People"), h("p.muted.small", plural(users.length, "person", "people") + " can sign in to this device.")),
    h("div.people", users.map((u) => {
      const self = u.id === me.id;
      const role = h("select", { "aria-label": "Role of " + u.name, disabled: self },
        h("option", { value: "member", selected: u.role === "member" }, "Member"), h("option", { value: "manager", selected: u.role === "manager" }, "Manager"),
        h("option", { value: "admin", selected: u.role === "admin" }, "Owner"));
      role.addEventListener("change", async () => {
        try { await patch("/api/admin/users/" + u.id, { role: role.value }); u.role = role.value; toast(u.name + " is now " + ({ admin: "an owner", manager: "a manager" }[role.value] || "a member")); }
        catch (e) { role.value = u.role; toast(e.message, true); }
      });
      const state = h("span.small.muted", u.disabled ? "Cannot sign in" : "Can sign in");
      const sw = toggle(!u.disabled, "Let " + u.name + " sign in", async (on, btn) => {
        try { await patch("/api/admin/users/" + u.id, { disabled: !on }); u.disabled = on ? 0 : 1; state.textContent = on ? "Can sign in" : "Cannot sign in"; toast(on ? u.name + " can sign in again" : u.name + " has been signed out and cannot sign in"); }
        catch (e) { btn.setAttribute("aria-pressed", String(!on)); toast(e.message, true); }
      }, self);
      return h("div.person", h("div.who", h("b", u.name + (self ? " (you)" : "")), h("span", u.email + " · joined ", timeEl(u.created))), role, h("div.row", state, sw));
    })));
}

function inviteForm() {
  const email = h("input", { type: "email", placeholder: "Leave empty to let anyone with the code use it", autocapitalize: "none" });
  const role = h("select", h("option", { value: "member" }, "Member"), h("option", { value: "manager" }, "Manager"), h("option", { value: "admin" }, "Owner"));
  const msg = h("p.form-msg", { hidden: true });
  const out = h("div.stack");
  const make = h("button.btn.sm", { type: "submit" }, icon("plus"), "Create invite");
  const form = h("form.form.two", field("Only for this email", email, "optional"), field("Joins as", role), h("div.full", msg), h("div.full.row", make));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(make, async () => {
      const res = await post("/api/admin/invites", { email: email.value.trim() || undefined, role: role.value });
      out.prepend(h("div.once", { role: "status" },
        h("b", "Copy this invite now. It is shown only once and works one time."),
        h("div.lbl.small.muted", "Link to send" + (res.email ? " to " + res.email : "")),
        copyLine(location.origin + "/signup?invite=" + encodeURIComponent(res.code), { wrap: true, label: "Copy link" }),
        h("div.lbl.small.muted", "Or just the code"),
        copyLine(res.code, { wrap: true, label: "Copy code" })));
      email.value = "";
    }, msg);
  });
  return [form, out];
}


async function activityLog() {
  const [ev, us] = await Promise.all([get("/api/admin/events?limit=200"), get("/api/admin/users")]);
  const names = new Map(us.users.map((u) => [u.id, u.name]));
  const LABELS = { role: "role", profile: "profile", email: "for", count: "words", ids: "AI services", disabled: "can sign in", level: "level", types: "kinds" };
  const say = (k, v) => {
    if (k === "disabled") { return v ? "no" : "yes"; }
    if (Array.isArray(v)) { return v.join(", ") || "none"; }
    return v === null || v === undefined || v === "" ? "anyone" : String(v);
  };
  const detail = (d) => {
    if (!d) { return ""; }
    const flat = Object.assign({}, d, d.change && typeof d.change === "object" ? d.change : {});
    return Object.entries(flat).filter(([k, v]) => k !== "change" && k !== "policy" && k !== "token" && !(v && typeof v === "object" && !Array.isArray(v)))
      .map(([k, v]) => (k === "target" ? "person: " + (names.get(v) || v) : (LABELS[k] || k) + ": " + say(k, v))).join(" \u00b7 ");
  };
  return ev.events.length ? h("ul.events", ev.events.map((e) => h("li", timeEl(e.ts),
    h("div", h("b", EVENTS[e.kind] || e.kind), " ", h("span.muted", "by " + (names.get(e.user_id) || "someone")), h("small", detail(e.detail))))))
    : h("p.muted.small", "Nothing yet.");
}


/* ---------- Company console: this laptop follows the rules set on another ExtraTunnel ---------- */
async function consoleCard() {
  const card = h("div.stack");
  async function draw() {
    const st = await get("/api/fleet/status");
    if (st.joined) {
      const leave = h("button.btn.sm", { type: "button", onclick: (e) => busy(e.currentTarget, async () => { await post("/api/fleet/leave"); draw(); }) }, "Leave");
      const sync = h("button.btn.sm", { type: "button", onclick: (e) => busy(e.currentTarget, async () => { await post("/api/fleet/sync"); toast("Checked"); draw(); }) }, "Check now");
      leave.className = "btn sm danger";
      clear(card, h("div.card.stack", h("div.row.between", h("div", h("h3", "Joined"), h("p.muted.small", "This laptop follows the rules from " + (st.policy_name || "Company") + " and sends counts there, not what was typed.")),
        h("span.chip.is-ok", icon("check"), "Connected")),
        h("dl.kv", h("dt", "Console"), h("dd.mono", st.url), h("dt", "Last checked"), h("dd", st.last_pull ? timeEl(st.last_pull) : "never")),
        st.last_error ? banner("warn", "alert", "Last check did not work", st.last_error + " The last rules stay in force.") : null,
        h("div.row", sync)),
      dangerZone(dangerRow("Leave the company console", "This laptop stops following the company's rules and goes back to its own.", leave)));
      return;
    }
    const url = h("input", { type: "url", placeholder: "https://console.company.com", autocapitalize: "none" });
    const code = h("input", { placeholder: "enr_…", autocapitalize: "none" });
    const msg = h("p.form-msg", { hidden: true });
    const go = h("button.btn.sm", { type: "submit" }, "Join");
    const form = h("form.form.two", field("Console address", url), field("Laptop code", code), h("div.full", msg), h("div.full.row", go));
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      busy(go, async () => { await post("/api/fleet/join", { url: url.value.trim(), code: code.value.trim() }); toast("Joined"); draw(); }, msg);
    });
    clear(card, h("div.card.stack", h("div", h("h3", "Join your company"), h("p.muted.small", "Follow the rules set on your company's ExtraTunnel. Ask an owner or manager for the address and a laptop code.")), form));
  }
  try { await draw(); } catch (e) { clear(card, banner("warn", "alert", "Could not load", e.message)); }
  return card;
}

async function people(box, ctx) {
  const policy = ctx.state.policy || {};
  const logBox = h("div", loading());
  let logged = false;
  box.append(h("div.stack",
    sectionHead("People", "Who can sign in to this device, how new people join, and a log of changes."),
    await peopleCard(ctx),
    h("div.card.sw-row", h("div", h("b", "Open sign-up"), h("p", "On: anyone who can reach this device can create an account. Off: they need an invite from you.")),
      toggle(!!policy.open_signup, "Open sign-up", async (on, btn) => {
        try {
          const res = await put("/api/settings/policy", { open_signup: on });
          ctx.state.policy = res.policy; ctx.state.boot.open_signup = !!res.policy.open_signup;
          toast("Saved");
        } catch (e) { btn.setAttribute("aria-pressed", String(!on)); toast(e.message, true); }
      })),
    foldCard("Invite someone", "A code that lets one person create an account", inviteForm(), { open: ctx.params.tab === "invites" }),
    foldCard("Activity log", "Sign-ins and changes to settings. Messages are never listed.", logBox, { open: ctx.params.tab === "activity",
      onOpen: async () => {
        if (logged) { return; }
        logged = true;
        try { clear(logBox, await activityLog()); } catch (e) { logged = false; clear(logBox, banner("warn", "alert", "The log could not be loaded", e.message)); }
      } })));
}

/* Older addresses of this screen still open the part that took their place. */
const MOVED = { rules: "protection", words: "protection", invites: "people", activity: "people" };

export async function mount(root, ctx) {
  const admin = ctx.state.user.role === "admin";
  const TABS = [["account", "Account", "user"], ["protection", "Protection", "shield"], ["providers", "AI services", "plug"]]
    .concat(admin ? [["people", "People", "users"], ["console", "Company console", "globe"]] : [], [["advanced", "Advanced", "settings"]]);
  const asked = MOVED[ctx.params.tab] || ctx.params.tab;
  const tab = TABS.some(([id]) => id === asked) ? asked : "protection";
  const box = h("div.pb-set-main");
  root.append(h("div.page.pb-settings",
    h("div.page-head", h("div", h("h1", "Settings"), h("p", "Your account, what to keep private, and the AI services ExtraTunnel talks to."))),
    h("div.pb-set",
      h("nav.pb-set-nav", { "aria-label": "Settings sections" }, TABS.map(([id, label, ico]) =>
        h("a", { href: "/settings/" + id, "aria-current": id === tab ? "page" : null }, icon(ico), h("span", label)))),
      box)));
  try {
    if (tab === "account") { account(box, ctx); }
    else if (tab === "people") { await people(box, ctx); }
    else if (tab === "console") {
      box.append(h("div.stack", sectionHead("Company console", "Have this laptop follow the rules your company sets on its own ExtraTunnel."), await consoleCard()));
    } else {
      const data = await get("/api/settings");
      if (tab === "protection") { await protection(box, ctx, data); }
      else if (tab === "advanced") { await advanced(box, ctx, data); }
      else { await providers(box, ctx, data); }
    }
  } catch (e) {
    clear(box, banner("warn", "alert", "This part of Settings could not be loaded", e.message));
  }
  const current = root.querySelector('.pb-set-nav [aria-current="page"]');
  if (current && current.scrollIntoView && window.innerWidth < 760) { setTimeout(() => current.scrollIntoView({ block: "nearest", inline: "center" }), 0); }
}
