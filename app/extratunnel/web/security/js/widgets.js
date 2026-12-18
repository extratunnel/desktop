// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Pieces several screens share: a check as a row, a check in a drawer, the live feed, the radar's events.
import { h, icon, checkTile, tile, stateChip, drawer, clock, ago, clear, chip, empty, KIND_ICON } from "./ui.js";
import { fixButton } from "./actions.js";
import { get } from "./api.js";

/** One check: its site-icon tile, title, value, and one action. */
export function checkRow(c, ctx, opts = {}) {
  const gain = Math.round(c.weight * (c.state === "fail" ? 1 : 0.5));
  return h("div.li.click", { onclick: () => checkDrawer(c, ctx), role: "button", tabindex: "0", onkeydown: (e) => { if (e.key === "Enter") checkDrawer(c, ctx); } },
    checkTile(c),
    h("div.t", h("b", c.title), h("span", opts.why ? c.why : c.value + (c.detail && opts.detail !== false ? " · " + c.detail : ""))),
    opts.weight && c.state !== "pass" ? h("span.gain", { title: "Points this adds to your score" }, "+" + gain) : null,
    c.state === "pass" ? h("span.v", c.value) :
      fixButton(c, ctx, { short: opts.short, quiet: c.state !== "fail" && !opts.short }) || h("span.v", c.state === "unknown" ? "Unknown" : c.value));
}

export function checkDrawer(c, ctx) {
  const body = [
    h("div.d-hero", checkTile(c, "lg"), h("div", h("div.big", c.value), h("div.row.mt-s", stateChip(c.state), h("span.chip", { ai: "AI", device: "Device", network: "Network", apps: "Apps", identity: "Identity" }[c.category] || c.category)))),
    c.detail ? h("p.muted", { style: { margin: 0 } }, c.detail) : null,
    h("div.note", icon("info"), h("div", h("b", "Why it matters. "), c.why)),
    c.fix ? h("div.row", fixButton(c, ctx), h("span.small.muted", c.fix.kind === "settings" ? "Opens the right page in System Settings." :
      c.fix.admin ? "Your Mac asks for your password first. Nothing changes if you cancel." : "")) : null,
    c.shared ? h("p.small.dim", { style: { margin: 0 } }, "The ExtraTunnel phone app runs the same check (" + c.shared + ").") : null,
    c.data && typeof c.data === "object" && !Array.isArray(c.data) ? dataView(c) : null,
  ];
  drawer(c.title, body);
}

function dataView(c) {
  const d = c.data;
  if (c.id === "os_updates" && d.items) {
    return h("div", h("h4", "Waiting updates"), d.items.length ? h("div.list", d.items.map((i) => h("div.li", tile("refresh", "", "sm"), h("div.t", h("b", i.title), h("span", (i.version || "") + (i.restart ? " · needs a restart" : "")))))) : h("p.muted", "None."),
      h("p.small.dim", d.running ? "Asking Apple now…" : "Checked " + ago(d.checked)));
  }
  if (c.id === "unsigned_persistence" && d.items) {
    return h("div.list", d.items.map((i) => h("div.li", tile("power", i.verdict === "unsigned" || i.verdict === "adhoc" ? "need" : i.verdict === "missing" ? "warn" : "on", "sm"),
      h("div.t", h("b", i.label), h("span", (i.team ? "Team " + i.team + " · " : "") + i.verdict + " · " + i.scope + " " + i.kind)))));
  }
  if (c.id === "secrets_on_disk" && d.items) {
    return h("div.list", d.items.map((i) => h("div.li", tile("key", "warn", "sm"), h("div.t", h("b.mono", i.path), h("span", i.what + " · permissions " + i.mode)))));
  }
  const flat = Object.entries(d).filter(([, v]) => v !== null && typeof v !== "object").slice(0, 12);
  if (!flat.length) return null;
  return h("div", h("h4", "Details"), h("dl.kv", flat.map(([k, v]) => [h("dt", k.replace(/_/g, " ")), h("dd", String(v))])));
}

export const SHIELD_ICON = { dns: "dns", firewall: "firewall", network: "network", device: "laptop", identity: "fingerprint", ai: "shieldai", apps: "apps" };
/** The live feed: blocks, fixes and new devices, newest first. */
export function feed(o = {}) {
  const box = h("div.feed");
  let last = 0, timer = null;
  async function load() {
    try {
      const r = await get("/api/sec/feed?after=" + last + "&limit=40");
      const evs = r.events || [];
      if (!last && !evs.length) clear(box, empty("radar", "Quiet so far", "Blocks, fixes and new devices show up here the moment they happen."));
      if (evs.length && !last) clear(box);
      [...evs].reverse().forEach((e) => {
        last = Math.max(last, e.id);
        const bad = e.severity === "high" || e.kind === "flagged";
        box.prepend(h("div.ev", h("span.when", clock(e.ts)), tile(SHIELD_ICON[e.shield] || "shield", bad ? "need" : e.kind === "fixed" ? "on" : "", "sm"),
          h("div.t", h("b", e.title), h("span", [e.shield === "dns" ? "Web" : e.shield, e.detail].filter(Boolean).join(" · ")))));
        if (o.onEvent) o.onEvent(e);
      });
      while (box.children.length > (o.max || 40)) box.lastChild.remove();
    } catch (e) { /* try again */ }
  }
  load();
  timer = setInterval(() => { if (!document.hidden) load(); }, 4000);
  box.stop = () => clearInterval(timer);
  return box;
}

// ------------------------------------------------------------------ radar events
const SECTOR_OF = { network: "Network", firewall: "Network", lan: "Network", apps: "Apps", dns: "Web", web: "Web", identity: "Identity", ai: "AI", device: "Device" };
/** Real recent events for the radar: the feed, recent DNS blocks, new devices and checks that need you. Nothing invented. */
export async function radarEvents(summary) {
  const now = Date.now() / 1000;
  const out = [];
  const [fd, dns, net] = await Promise.all([
    get("/api/sec/feed?after=0&limit=60").catch(() => ({ events: [] })),
    get("/api/sec/dns").catch(() => ({})),
    get("/api/sec/facts?part=network").catch(() => ({})),
  ]);
  (fd.events || []).forEach((e) => out.push({ id: "f" + e.id, sector: SECTOR_OF[e.shield] || "Device", ts: e.ts, title: e.title,
    need: e.severity === "high" || e.kind === "flagged", kind: "event" }));
  (dns.recent || []).filter((r) => r.blocked).slice(0, 20).forEach((r, i) => out.push({ id: "d" + r.domain + r.ts, sector: "Web", ts: r.ts,
    title: "Blocked " + r.domain, need: false, kind: "dns" }));
  ((net.lan && net.lan.devices) || []).filter((d) => d.new && !d.trusted && !d.me && !d.gateway).forEach((d) => out.push({ id: "n" + (d.mac || d.ip), sector: "Network",
    ts: d.first_seen || (net.lan.ts || now), title: "New device: " + (d.name || d.vendor || d.ip), need: true, kind: "device", icon: KIND_ICON[d.kind] || "cpu" }));
  const ts = (summary.parts && summary.parts.system && summary.parts.system.ts) || now;
  (summary.checks || []).filter((c) => c.state === "fail").forEach((c) => out.push({ id: "c" + c.id, sector: SECTOR_OF[c.category] || "Device",
    ts: Math.min(now, ts), title: c.title + ": " + c.value, need: true, kind: "check", check: c }));
  const seen = new Set();
  return out.filter((b) => b.ts > now - 7 * 86400 && !seen.has(b.id) && seen.add(b.id))
    .sort((a, b) => b.ts - a.ts).slice(0, 40).map((b) => Object.assign(b, { when: ago(b.ts) }));
}
export { chip };
