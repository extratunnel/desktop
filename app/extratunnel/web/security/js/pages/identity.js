// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Identity and breaches: who is signed in, whether their own confirmed email shows up in known breaches,
// and which keys and passwords sit on this disk in plain files.
import { h, clear, icon, chip, toast, ago, ring, card, opts, empty, tile } from "../ui.js";
import { get, post } from "../api.js";
import { chart, timeline } from "../charts.js";
import { checkRow } from "../widgets.js";

export async function render(root, ctx) {
  ctx.setTop("Identity", "Your account, breaches and keys on disk");
  let facts = {}, acc = {};
  async function load() {
    [facts, acc] = await Promise.all([get("/api/sec/facts?part=identity"), get("/api/sec/account")]);
    draw();
  }

  function draw() {
    const s = ctx.state.summary || { checks: [] };
    const checks = s.checks.filter((c) => c.category === "identity");
    const breach = facts.breach || null;
    const user = acc.user || {};
    const signed = acc.mode === "cloud" && acc.user;

    const who = card(null, opts({ cls: "s8" }),
      h("div.hero-state", h("span.ti.lg" + (signed ? ".on" : ""), signed ? h("b", { style: { fontSize: "20px", fontWeight: 500 } }, (user.name || "?").slice(0, 1).toUpperCase()) : icon("user")),
        h("div", h("b", signed ? (user.name || "Signed in") : "Not signed in"),
          h("span", signed ? [user.phone, user.email].filter(Boolean).join(" · ") : "Everything on this Mac works offline. Signing in lets your phone see this Mac. Breach checks are coming."))),
      h("div.chips.mt", signed ? [chip("Phone confirmed", "ok"), chip(user.email_verified ? "Email confirmed" : "Email not confirmed", user.email_verified ? "ok" : "warn"),
        acc.device_id ? chip("This Mac registered", "ok") : null] : [chip("Offline")]),
      h("div.ft", signed ? h("button.btn", { type: "button", onclick: () => ctx.go("settings") }, icon("gear"), "Account settings")
        : h("button.btn.primary", { type: "button", onclick: () => ctx.go("welcome") }, "Sign in", icon("arrow"))));
    const score = (s.by_category || {}).identity;
    const scoreCard = card("Identity score", opts({ cls: "s4", sub: "Breaches, keys on disk and your account" }),
      h("div.row", { style: { gap: "18px" } }, ring(score ?? 0, { size: "md", pending: score === undefined, aria: "Identity score" }),
        h("div.col", { style: { gap: "4px" } }, h("b", { style: { fontWeight: 500, fontSize: "15px" } }, score === undefined ? "No data yet" : score >= 80 ? "In good shape" : score >= 60 ? "Mostly fine" : "Needs you"),
          h("span.small.muted", checks.filter((c) => c.state === "pass").length + " of " + checks.length + " checks pass"))));

    let body;
    if (!signed) body = empty("lock", "Sign in to check breaches", "Breach checks run only on your own confirmed email.", h("button.btn.primary.sm", { type: "button", onclick: () => ctx.go("welcome") }, "Sign in"));
    else if (!user.email_verified) body = empty("mail", "Confirm your email first", "Breach checks only ever run on your own confirmed email.");
    else if (!breach) body = empty("search", "Not checked yet", "Press Check my email. It takes a few seconds.");
    else if (breach.available === false) body = h("div.note", icon("info"), breach.reason || "Breach checks are not switched on in ExtraTunnel Cloud yet.");
    else if (!breach.breached) body = h("div.col", h("div.hero-state", tile("shield", "on", "lg"), h("div", h("b", "No breaches found"), h("span", breach.email + " · checked " + ago(breach.checked_at)))),
      breach.attribution ? h("p.tiny.dim", breach.attribution) : null);
    else {
      const rows = (breach.breaches || []).filter((b) => b.date).map((b) => ({ ts: Date.parse(b.date) / 1000, shield: "identity", severity: "high", title: b.name + " (" + b.data_classes.slice(0, 3).join(", ") + ")" }));
      body = h("div.col", { style: { gap: "12px" } }, h("div.hero-state", tile("alert", "need", "lg"), h("div", h("b", breach.count + " breach" + (breach.count === 1 ? "" : "es")), h("span", breach.email))),
        rows.length > 1 ? chart(timeline(rows, ["identity"], { names: { identity: "Breaches" } }), { height: 110, label: "When the breaches happened" }) : null,
        h("div.list", (breach.breaches || []).map((b) => h("div.li", tile("alert", "need", "sm"), h("div.t", h("b", b.name), h("span", (b.date || "date unknown") + " · " + b.data_classes.join(", ")))))),
        h("div.note", icon("info"), "Change the password you used on these sites, and anywhere you reused it. Turn on two-step sign-in where you can."),
        breach.attribution ? h("p.tiny.dim", breach.attribution) : null);
    }
    const checkBtn = h("button.btn.primary.sm", { type: "button", disabled: !(signed && user.email_verified), onclick: async () => {
      checkBtn.classList.add("busy");
      try { facts.breach = await post("/api/sec/breach/check"); draw(); ctx.refresh(); }
      catch (e) { toast(e.message, true); }
      checkBtn.classList.remove("busy");
    } }, icon("search"), "Check my email");
    const breachCard = card("Breaches", opts({ cls: "s6", sub: "Is your email in a known data breach?", right: checkBtn }), body);

    const secrets = facts.secrets || [];
    const secretCard = card("Keys and passwords in plain files", opts({ cls: "s6", sub: "Opened on this Mac only to see whether they hold a key. Only the file name and permissions are kept, on this Mac.",
      right: chip(secrets.length ? secrets.length + " found" : "None found", secrets.length ? "warn" : "ok") }),
      secrets.length ? h("div.list", secrets.map((x) => h("div.li", tile("key", x.world_readable ? "need" : "warn", "sm"),
        h("div.t", h("b.mono", x.path), h("span", x.what + (x.world_readable ? " · anyone on this Mac can read it" : " · only you can read it"))),
        h("span.chip", x.mode.replace("0o", ""))))) : empty("key", "No plain-text keys", "Nothing found in the usual places."));
    const checkCard = card("Checks", opts({ cls: "s12" }), h("div.list", checks.map((c) => checkRow(c, ctx, { detail: false, short: true }))));
    clear(root, h("div.grid.g12", who, scoreCard), h("div.grid.g12.mt", breachCard, secretCard), h("div.grid.g12.mt", checkCard));
  }
  try { await load(); } catch (e) { clear(root, card(null, empty("alert", "Identity could not load", e.message))); }
  return null;
}
