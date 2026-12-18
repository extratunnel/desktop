// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* People: who uses AI through ExtraTunnel, their role, group and laptops, today's counts, invites and groups.
   Owners and managers only. Owners change roles, groups' managers and who can sign in; managers move people
   between the groups they manage and invite members. */
import { get, post, patch, del } from "../api.js";
import { h, clear, banner, empty, field, busy, toast, copyLine, icon, plural, timeEl, confirmDialog, openDialog, loading } from "../ui.js";

const ROLE_NAMES = { admin: "Owner", manager: "Manager", member: "Member" };
const ROLE_HINT = { admin: "Everything, including roles and billing", manager: "Their groups' people and rules", member: "Uses AI through the tunnel" };

function initials(name, email) {
  const words = String(name || email || "?").replace(/[^\p{L}\p{N} ]/gu, " ").split(/\s+/).filter(Boolean);
  return (words.length > 1 ? words[0][0] + words[1][0] : (words[0] || "?").slice(0, 2)).toUpperCase();
}
/* A steady colour per person, from the three signal tints so it reads in both themes. */
const TONES = ["seal", "raw", "ok"];
function avatar(p, cls) {
  let sum = 0;
  for (const ch of String(p.id || p.email || "")) { sum = (sum + ch.charCodeAt(0)) % 997; }
  return h("span.pa-av.is-" + TONES[sum % TONES.length] + (cls || ""), { "aria-hidden": "true" }, initials(p.name, p.email));
}
const statusOf = (p) => (p.disabled ? { key: "off", label: "Switched off" } : { key: "on", label: "Active" });
const statusEl = (p) => { const s = statusOf(p); return h("span.pa-status.is-" + s.key, h("i"), s.label); };

function groupSelect(groups, current, label, withNone) {
  return h("select.pa-select", { "aria-label": label },
    withNone ? h("option", { value: "", selected: !current }, "Company default") : null,
    groups.filter((g) => g.editable).map((g) => h("option", { value: g.id, selected: g.id === current }, g.name)));
}
function roleSelect(p, onDone) {
  const sel = h("select.pa-select", { "aria-label": "Role of " + p.name }, Object.entries(ROLE_NAMES).map(([v, t]) => h("option", { value: v, selected: v === p.role }, t)));
  sel.addEventListener("change", async () => {
    try { await patch("/api/team/people/" + p.id, { role: sel.value }); toast(p.name + " is now " + ROLE_NAMES[sel.value]); p.role = sel.value; onDone(); }
    catch (e) { sel.value = p.role; toast(e.message, true); }
  });
  return sel;
}
function wireGroup(sel, p, data, onDone) {
  sel.addEventListener("change", async () => {
    try {
      await patch("/api/team/people/" + p.id, { group_id: sel.value || null });
      p.group_id = sel.value || null;
      const g = data.groups.find((x) => x.id === p.group_id);
      toast(p.name + " moved to " + (g ? g.name : "Company default"));
      onDone();
    } catch (e) { sel.value = p.group_id || ""; toast(e.message, true); }
  });
  return sel;
}

/* ---------- Laptop code ---------- */
async function laptopCode(btn, person, box) {
  await busy(btn, async () => {
    const res = await post("/api/fleet/codes", { user_id: person.id });
    clear(box, h("div.once", { role: "status" }, h("b", "Laptop code for " + person.name + ". Works once, for 7 days."),
      h("div.small.muted", "On the laptop, run this, or paste the code in Settings."),
      copyLine("extratunnel join " + location.origin + " " + res.code, { wrap: true, label: "Copy command" })));
  });
}

/* ---------- Invite: a modal ---------- */
function inviteDialog(data) {
  const email = h("input", { type: "email", placeholder: "name@example.com", autocapitalize: "none", autocomplete: "off" });
  const role = h("select", data.can.invite_roles.map((r) => h("option", { value: r, selected: r === "member" }, ROLE_NAMES[r] + " · " + ROLE_HINT[r])));
  const grp = groupSelect(data.groups, null, "Group", data.can.groups);
  const msg = h("p.form-msg", { hidden: true });
  const out = h("div.stack.tight");
  const make = h("button.btn.sm", { type: "submit" }, icon("link"), "Create invite link");
  const form = h("form.form.pa-invite", field("Work email", email, "optional, locks the link to them"), field("Role", role), field("Group", grp, data.can.groups ? null : "one of yours"), msg, out);
  const cancel = h("button.btn.sm.quiet", { type: "button" }, "Done");
  const dlg = openDialog({ title: "Invite someone", body: [h("p.muted.small", "Make a one-time link. They sign up with the role and group you pick here."), form], foot: [cancel, make] });
  make.setAttribute("form", "pa-invite-form");
  form.id = "pa-invite-form";
  cancel.addEventListener("click", () => dlg.close());
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(make, async () => {
      const res = await post("/api/team/invites", { email: email.value.trim() || undefined, role: role.value, group_id: grp.value || null });
      clear(out, h("div.once", { role: "status" }, h("b", "Copy this link now. It is shown once and works one time."),
        h("div.small.muted", (res.email ? "For " + res.email + ". " : "Anyone with the link can join. ") + "Joins as " + ROLE_NAMES[res.role] + "."),
        copyLine(location.origin + "/signup?invite=" + encodeURIComponent(res.code), { wrap: true, label: "Copy link" })));
      email.value = "";
      clear(make, icon("link"), "Make another");
    }, msg);
  });
  setTimeout(() => email.focus(), 30);
}

/* ---------- The screen ---------- */
export async function mount(root, ctx) {
  const box = h("div.stack", loading());
  const inviteBtn = h("button.btn.sm", { type: "button", disabled: true }, icon("plus"), "Invite people");
  const f = { q: "", group: "*", status: "" };
  let data = null, openId = null, lastFocus = null;

  /* Drawer, the same one Live uses */
  const drawerTitle = h("h2", "Person");
  const drawerBody = h("div.tl-dr-body");
  const drawer = h("aside.tl-drawer.pa-drawer", { role: "dialog", "aria-modal": "false", "aria-label": "Person", hidden: true },
    h("div.tl-dr-head", drawerTitle, h("button.icon-btn", { type: "button", "aria-label": "Close", onclick: () => closeDrawer() }, icon("x"))), drawerBody);
  const scrim = h("button.tl-scrim", { type: "button", "aria-label": "Close details", tabindex: "-1", hidden: true, onclick: () => closeDrawer() });

  root.append(h("div.page.pa", h("div.page-head",
    h("div", h("h1", "People"), h("p", "Who uses AI through ExtraTunnel, their role and group, their laptops, and what was swapped for them today.")),
    h("div.pa-actions", inviteBtn)), box), scrim, drawer);
  inviteBtn.addEventListener("click", () => data && inviteDialog(data));

  function closeDrawer() {
    if (drawer.hidden) { return; }
    drawer.classList.remove("is-open"); scrim.classList.remove("is-open");
    drawer.hidden = true; scrim.hidden = true; openId = null;
    box.querySelectorAll("tr.is-open").forEach((r) => r.classList.remove("is-open"));
    if (lastFocus && lastFocus.isConnected) { lastFocus.focus({ preventScroll: true }); }
  }
  const onKey = (ev) => { if (ev.key === "Escape" && !drawer.hidden && !document.querySelector("dialog[open]")) { ev.preventDefault(); closeDrawer(); } };
  document.addEventListener("keydown", onKey);

  function openDrawer(p, from) {
    openId = p.id; lastFocus = from || lastFocus;
    const self = p.id === data.me.id;
    const g = data.groups.find((x) => x.id === p.group_id);
    clear(drawerTitle, avatar(p, ".sm"), h("span", p.name + (self ? " (you)" : "")));
    const codeBox = h("div");
    const addLaptop = h("button.btn.sm.quiet", { type: "button" }, icon("device"), "Add a laptop");
    addLaptop.addEventListener("click", () => laptopCode(addLaptop, p, codeBox));
    const devices = p.devices.length
      ? h("ul.pa-devices", p.devices.map((d) => {
        const rm = d.id ? h("button.icon-btn", { type: "button", "aria-label": "Remove " + d.name, title: "Remove this laptop", onclick: async () => {
          if (await confirmDialog({ title: "Remove " + d.name + "?", text: "This laptop stops using the company's rules until it joins again with a new code.", yes: "Remove", danger: true })) {
            try { await del("/api/fleet/devices/" + d.id); toast(d.name + " removed"); load(); } catch (e) { toast(e.message, true); }
          }
        } }, icon("trash")) : null;
        return h("li", h("span.pa-dev-ico", icon("device")), h("span.pa-dev-txt", h("b", d.name), h("small", d.last_seen ? ["Last seen ", timeEl(d.last_seen)] : "Not seen yet")), rm);
      }))
      : h("p.small.muted", "No laptop has joined for " + (self ? "you" : p.name) + " yet. Requests from this computer are still counted.");
    const canRole = data.can.roles && !self;
    const grpSel = wireGroup(groupSelect(data.groups, p.group_id, "Group of " + p.name, true), p, data, () => { load(); });
    const ownGroup = !g || g.editable;
    const access = data.can.roles && !self ? h("section.pa-dr-sec.pa-danger",
      h("h3", p.disabled ? "Switched off" : "Remove access"),
      h("p.small.muted", p.disabled ? p.name + " cannot sign in. Their receipts and history are kept." : "Signs " + p.name + " out everywhere and stops them signing in. Their receipts and history are kept."),
      h("div", h("button.btn.sm" + (p.disabled ? ".quiet" : ".danger"), { type: "button", onclick: async (ev) => {
        const on = p.disabled;
        if (!on && !(await confirmDialog({ title: "Switch off " + p.name + "?", text: "They are signed out now and cannot sign in until you switch them back on.", yes: "Switch off", danger: true }))) { return; }
        await busy(ev.currentTarget, async () => {
          await patch("/api/admin/users/" + p.id, { disabled: !on });
          toast(on ? p.name + " can sign in again" : p.name + " has been switched off");
          await load();
        });
      } }, icon(p.disabled ? "power" : "block"), p.disabled ? "Switch back on" : "Switch off"))) : null;
    clear(drawerBody,
      h("div.pa-dr-who", h("span.small.muted", p.email), h("div.row", statusEl(p), h("span.pa-role-pill", ROLE_NAMES[p.role] || "Member"))),
      h("div.pa-mini", ["requests", "swapped", "alerts"].map((k) => h("div" + (k === "alerts" && p.today.alerts ? ".is-stop" : ""),
        h("b.num", (p.today[k] || 0).toLocaleString()), h("span", { requests: "Requests today", swapped: "Details swapped", alerts: "Alerts" }[k])))),
      h("p.small.muted.pa-lastseen", p.last_seen ? ["Last active ", timeEl(p.last_seen)] : "Not active yet"),
      h("section.pa-dr-sec", h("h3", "Role and group"),
        h("div.pa-dr-fields",
          field("Role", canRole ? roleSelect(p, () => { load(); }) : h("div.pa-static", ROLE_NAMES[p.role] || "Member", self ? h("small", "You cannot change your own role") : null)),
          field("Group", ownGroup ? grpSel : h("div.pa-static", g.name, h("small", "Managed by someone else")))),
        h("a.small", { href: p.group_id ? "/policies?group=" + p.group_id : "/policies" }, "See the rules " + (g ? g.name : "the Company default") + " follows")),
      h("section.pa-dr-sec", h("div.row.between", h("h3", "Laptops"), h("span.small.muted", plural(p.devices.length, "laptop"))), devices,
        h("div", addLaptop), codeBox),
      access);
    drawer.hidden = false; scrim.hidden = false;
    requestAnimationFrame(() => { drawer.classList.add("is-open"); scrim.classList.add("is-open"); });
    box.querySelectorAll("tr[data-id]").forEach((r) => r.classList.toggle("is-open", r.dataset.id === p.id));
    drawer.querySelector(".tl-dr-head .icon-btn").focus({ preventScroll: true });
  }

  function matches(p) {
    if (f.q && !(p.name + " " + p.email).toLowerCase().includes(f.q)) { return false; }
    if (f.group !== "*" && (p.group_id || "") !== f.group) { return false; }
    if (f.status && statusOf(p).key !== f.status) { return false; }
    return true;
  }

  function peopleCard() {
    const tbody = h("tbody");
    const countEl = h("span.small.muted");
    const search = h("input.tl-search", { type: "search", placeholder: "Search name or email", "aria-label": "Search people", value: f.q ? f.q : "", autocomplete: "off" });
    const groupFilter = h("select.pa-select", { "aria-label": "Filter by group" }, h("option", { value: "*" }, "All groups"), h("option", { value: "" }, "Company default"),
      data.groups.map((g) => h("option", { value: g.id }, g.name)));
    groupFilter.value = f.group;
    const statusFilter = h("div.seg", { role: "group", "aria-label": "Status" }, [["", "All"], ["on", "Active"], ["off", "Switched off"]].map(([v, t]) =>
      h("button", { type: "button", "aria-pressed": String(f.status === v), onclick: (ev) => { f.status = v; statusFilter.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === ev.currentTarget))); draw(); } }, t)));
    search.addEventListener("input", () => { f.q = search.value.trim().toLowerCase(); draw(); });
    groupFilter.addEventListener("change", () => { f.group = groupFilter.value; draw(); });

    function row(p) {
      const self = p.id === data.me.id;
      const g = data.groups.find((x) => x.id === p.group_id);
      const role = data.can.roles && !self ? roleSelect(p, () => { load(); }) : h("span.pa-role-pill", ROLE_NAMES[p.role] || "Member");
      const grp = !g || g.editable ? wireGroup(groupSelect(data.groups, p.group_id, "Group of " + p.name, true), p, data, () => { load(); }) : h("span.small", g.name);
      const tr = h("tr.click" + (p.disabled ? ".is-off" : "") + (p.id === openId ? ".is-open" : ""), { tabindex: "0", dataset: { id: p.id }, "aria-label": p.name + ", open details",
        onclick: (e) => { if (!e.target.closest("select,button,a,input")) { openDrawer(p, tr); } },
        onkeydown: (e) => { if ((e.key === "Enter" || e.key === " ") && e.target === tr) { e.preventDefault(); openDrawer(p, tr); } } },
      h("td", h("div.pa-person", avatar(p), h("div.pa-person-txt", h("b", p.name, self ? h("span.pa-you", "You") : null), h("small", p.email)))),
      h("td", role), h("td", grp), h("td", statusEl(p)),
      h("td.small.pa-seen", p.last_seen ? timeEl(p.last_seen) : h("span.muted", "Not yet")),
      h("td.r.num", (p.today.requests || 0).toLocaleString()), h("td.r.num", (p.today.swapped || 0).toLocaleString()),
      h("td.r.num", p.today.alerts ? h("span.pa-alerts", p.today.alerts.toLocaleString()) : h("span.dim", "0")),
      h("td.pa-go", icon("chevron")));
      return tr;
    }
    function draw() {
      const list = data.people.filter(matches);
      countEl.textContent = list.length === data.people.length ? plural(data.people.length, "person", "people") : list.length.toLocaleString() + " of " + plural(data.people.length, "person", "people");
      clear(tbody, list.length ? list.map(row) : h("tr", h("td", { colSpan: 9 }, h("div.pa-none-row", "No one matches these filters. ",
        h("button.link-btn", { type: "button", onclick: () => { f.q = ""; f.group = "*"; f.status = ""; clear(box, ...screen()); } }, "Clear filters")))));
    }
    draw();
    return h("section.card.pa-card.pa-flush",
      h("div.pa-card-head", h("div", h("h2", "Everyone"), h("p", "Counts are for today. No real values are shown here.")), countEl),
      h("div.pa-toolbar", h("label.tl-search-wrap", icon("search"), search), groupFilter, statusFilter),
      h("div.tbl-wrap.scroll-x.pa-tbl", h("table.tbl.pa-people",
        h("thead", h("tr", ["Person", "Role", "Group", "Status", "Last seen"].map((t) => h("th", t)), ["Requests", "Swapped", "Alerts"].map((t) => h("th.r", t)), h("th", h("span.sr", "Open")))),
        tbody)));
  }

  function groupCards() {
    const managers = data.people.filter((p) => p.role === "manager");
    const ungrouped = data.people.filter((p) => !p.group_id);
    const faces = (people) => h("div.pa-faces", people.slice(0, 5).map((p) => avatar(p, ".xs")), people.length > 5 ? h("span.pa-more", "+" + (people.length - 5)) : null);
    const cards = [h("article.pa-group.is-default",
      h("div.pa-group-top", h("span.pa-group-ico", icon("home")), h("div.pa-group-name", h("b", "Company default"), h("small", plural(ungrouped.length, "person", "people")))),
      faces(ungrouped), h("p.small.muted", "Everyone not in a group follows these rules."),
      h("div.pa-group-acts", h("a.btn.xs.quiet", { href: "/policies" }, icon("lock"), "Rules")))];
    for (const g of data.groups) {
      const members = data.people.filter((p) => p.group_id === g.id);
      const name = h("input.pa-group-input", { value: g.name, "aria-label": "Group name", disabled: !g.editable, maxLength: 60 });
      name.addEventListener("change", async () => {
        const v = name.value.trim();
        if (!v) { name.value = g.name; return; }
        try { await patch("/api/team/groups/" + g.id, { name: v }); g.name = v; toast("Renamed to " + v); } catch (e) { name.value = g.name; toast(e.message, true); }
      });
      const lead = data.can.groups ? h("select.pa-select", { "aria-label": "Manager of " + g.name },
        h("option", { value: "" }, "No manager"), managers.map((m) => h("option", { value: m.id, selected: g.managers.includes(m.id) }, m.name))) : null;
      if (lead) {
        lead.addEventListener("change", async () => {
          try { await patch("/api/team/groups/" + g.id, { managers: lead.value ? [lead.value] : [] }); toast("Saved"); } catch (e) { toast(e.message, true); }
        });
      }
      const leadNames = g.managers.map((id) => (data.people.find((p) => p.id === id) || {}).name).filter(Boolean);
      const remove = data.can.groups ? h("button.icon-btn", { type: "button", "aria-label": "Delete " + g.name, title: "Delete group", onclick: async () => {
        if (await confirmDialog({ title: "Delete " + g.name + "?", text: plural(members.length, "person", "people") + " move to the Company default.", yes: "Delete", danger: true })) {
          try { await del("/api/team/groups/" + g.id); toast(g.name + " deleted"); load(); } catch (e) { toast(e.message, true); }
        }
      } }, icon("trash")) : null;
      cards.push(h("article.pa-group",
        h("div.pa-group-top", h("span.pa-group-ico", icon("users")), h("div.pa-group-name", name, h("small", plural(members.length, "person", "people"))), remove),
        members.length ? faces(members) : h("p.small.muted.pa-faces-none", "No one in this group yet."),
        lead ? field("Manager", lead) : h("p.small.muted", leadNames.length ? "Managed by " + leadNames.join(", ") : "No manager"),
        h("div.pa-group-acts", h("a.btn.xs.quiet", { href: "/policies?group=" + g.id }, icon("lock"), "Rules"))));
    }
    let form = null;
    if (data.can.groups) {
      const add = h("input", { placeholder: "New group name", "aria-label": "New group name", maxLength: 60 });
      const make = h("button.btn.sm", { type: "submit" }, icon("plus"), "Add group");
      form = h("form.pa-group.is-add", h("div.pa-group-top", h("span.pa-group-ico", icon("plus")), h("div.pa-group-name", h("b", "New group"), h("small", "For a team with its own rules"))), add, h("div.pa-group-acts", make));
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        if (!add.value.trim()) { add.focus(); return; }
        busy(make, async () => { await post("/api/team/groups", { name: add.value.trim() }); toast("Group added"); await load(); });
      });
    }
    return h("section.stack",
      h("div.pa-sec-head", h("div", h("h2", "Groups"), h("p.muted.small", "Each person is in one group, and each group can have its own rules."))),
      h("div.pa-groups", cards, form));
  }

  function screen() {
    const active = data.people.filter((p) => !p.disabled);
    const today = data.people.filter((p) => p.today.requests > 0);
    const sum = (k) => data.people.reduce((n, p) => n + (p.today[k] || 0), 0);
    const kpis = h("div.pa-kpis",
      h("div.pa-kpi", h("span.pa-kpi-label", "People"), h("b.num", data.people.length.toLocaleString()), h("small", active.length === data.people.length ? "All active" : plural(data.people.length - active.length, "switched off", "switched off"))),
      h("div.pa-kpi", h("span.pa-kpi-label", "Used AI today"), h("b.num", today.length.toLocaleString()), h("small", plural(sum("requests"), "request"))),
      h("div.pa-kpi.is-stay", h("span.pa-kpi-label", h("i.pa-dot"), "Swapped today"), h("b.num", sum("swapped").toLocaleString()), h("small", "Private details kept here")),
      h("div.pa-kpi" + (sum("alerts") ? ".is-stop" : ""), h("span.pa-kpi-label", h("i.pa-dot"), "Alerts today"), h("b.num", sum("alerts").toLocaleString()), h("small", sum("alerts") ? h("a", { href: "/live" }, "See them in Live") : "Nothing needs a look")));
    return [kpis, peopleCard(), groupCards()];
  }

  async function load() {
    try {
      data = await get("/api/team");
      if (!ctx.alive()) { return; }
      inviteBtn.disabled = false;
      if (!data.people.length) {
        clear(box, empty("users", "No one here yet", "Invite the first person. They get a one-time link and join with the role and group you pick.",
          h("button.btn.sm", { type: "button", onclick: () => inviteDialog(data) }, icon("plus"), "Invite people")));
        return;
      }
      clear(box, ...screen());
      if (openId && !drawer.hidden) {
        const p = data.people.find((x) => x.id === openId);
        if (p) { openDrawer(p); } else { closeDrawer(); }
      }
    } catch (e) {
      clear(box, banner("warn", "alert", "The team could not be loaded", e.message));
    }
  }
  await load();
  return () => { document.removeEventListener("keydown", onKey); drawer.remove(); scrim.remove(); };
}
