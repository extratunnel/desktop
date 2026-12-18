// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Settings: account, what is shared (all off by default but the public threat list), the network scan, DNS history,
// the connections this app makes, look, and the honest limits of each shield.
import { h, clear, icon, chip, toggle, toast, card, opts, empty, tile } from "../ui.js";
import { get, post } from "../api.js";

export async function render(root, ctx) {
  ctx.setTop("Settings", "Account, what is shared, and how it looks");
  let acc, prefs, dns;
  try { [acc, prefs, dns] = await Promise.all([get("/api/sec/account"), get("/api/sec/prefs"), get("/api/sec/dns")]); }
  catch (e) { clear(root, card(null, empty("alert", "Settings could not load", e.message))); return null; }
  const s = ctx.state.summary || {};
  const signed = acc.mode === "cloud" && acc.user;
  const u = acc.user || {};
  const row = (ic, title, sub, control) => h("div.set-row", ic ? tile(ic, "", "sm") : null, h("div.t", h("b", title), sub ? h("span", sub) : null), control);
  const pref = (ic, k, title, sub) => row(ic, title, sub, toggle(!!prefs[k], title, async (v, b) => {
    try { prefs = await post("/api/sec/prefs", { [k]: v }); b.setAttribute("aria-checked", String(!!prefs[k])); toast(v ? "Turned on." : "Turned off."); }
    catch (e) { toast(e.message, true); }
  }));

  const account = card("Account", opts({ cls: "s6" }),
    row("user", signed ? (u.name || "Signed in") : "Not signed in", signed ? [u.phone, u.email].filter(Boolean).join(" · ") : "Works fully offline. Signing in lets your phone see this Mac. Breach checks are coming.",
      signed ? h("button.btn.sm", { type: "button", onclick: async () => { await post("/api/sec/auth/logout"); toast("Signed out."); ctx.go("settings"); } }, "Sign out")
        : h("button.btn.primary.sm", { type: "button", onclick: () => ctx.go("welcome") }, "Sign in")),
    row("key", "Where your sign-in is kept", acc.storage === "keychain" ? "The macOS Keychain." : acc.storage, chip(acc.storage === "keychain" ? "Keychain" : acc.storage, "ok")),
    row("laptop", "This Mac", s.device ? [s.device.name, s.device.chip, s.device.os].filter(Boolean).join(" · ") : "", chip(acc.device_id ? "Registered" : "Not registered", acc.device_id ? "ok" : "")));

  const computer = card("This computer", opts({ cls: "s12", sub: "Model, macOS version and build, serial number, battery, displays and network" }),
    row("cpu", s.device ? [s.device.model, s.device.chip, s.device.os, s.device.build ? "build " + s.device.build : null].filter(Boolean).join(" · ") : "Every detail of this Mac in one place",
      "Copy any value, or all of it as text. Serial numbers and addresses stay blurred until you click them.",
      h("a.btn.sm.dark", { href: "/security/device" }, "Open", icon("arrow"))));

  const cloud = card("What goes to ExtraTunnel Cloud", opts({ cls: "s6", sub: "Signed in, this Mac sends its model and macOS version. The rest is off until you turn it on." }),
    pref("cloud", "intel", "Download threat lists", "Fetches phishing, malware and tracker domains twice a day. Nothing about this Mac is sent."),
    pref("chart", "posture", "Share pass or fail per check", "Off by default. When on and signed in, this Mac sends pass or fail for each check every 30 minutes, so your phone and team can see it."),
    pref("laptop", "device_name", "Send this Mac's name", "Off: your account shows a plain label such as MacBook Pro. On: it shows this Mac's own name."),
    h("p.small.dim", { style: { margin: "12px 0 0" } }, "Not your files, messages, contacts or browsing. Cloud: " + acc.cloud));

  const onMac = card("On this Mac", opts({ cls: "s6", sub: "Scans and what is kept" }),
    pref("network", "lan_scan", "Network scan", "Looks for other devices on this network every 15 minutes (ping, ARP and Bonjour). Company networks may flag this."),
    row("dns", "DNS history", "Every name the DNS shield answered, kept " + (dns.history_days || 7) + " days on this Mac only. " + (dns.history_rows || 0).toLocaleString() + " kept now.",
      h("button.btn.sm", { type: "button", onclick: async () => {
        try { const r = await post("/api/sec/dns/clear"); toast("Cleared " + (r.cleared || 0).toLocaleString() + " lookups."); ctx.go("settings", true); }
        catch (e) { toast(e.message, true); }
      } }, "Clear now")));

  const conns = card("Connections this app makes", opts({ cls: "s6", sub: "Device checks run on this Mac. These reach out." }),
    h("ul.limits",
      h("li", "Network checks look up names such as apple.com, google.com and github.com, compare answers with Cloudflare's 1.1.1.1, and open apple.com, wikipedia.org, github.com and cloudflare.com every 30 minutes to check secure connections."),
      h("li", "The threat list download and, when signed in, your account go to api.extratunnel.ai."),
      h("li", "With the DNS shield on, lookups go to your network's own DNS servers. Cloudflare's 1.1.1.1 is used only if none can be read."),
      h("li", "With the AI shield on, AI requests go to the AI provider you chose, after sealing.")));

  const cur = (window.etTheme && window.etTheme.get()) || "system";
  const seg = h("div.seg", [["system", "System"], ["light", "Light"], ["dark", "Dark"]].map(([k, l]) =>
    h("button", { type: "button", "aria-pressed": String(cur === k), onclick: () => window.etTheme && window.etTheme.set(k) }, l)));
  const look = card("Look", opts({ cls: "s6" }),
    row("sun", "Theme", "Light by default. System follows your Mac.", seg),
    h("p.small.muted", { style: { margin: "12px 0 0" } }, "Until this Mac has its own history, some charts show example data, always tagged Example data."));

  const shield = card("DNS shield", opts({ cls: "s6", sub: "What it does and does not do" }),
    row("dns", dns.system_on ? "On for this Mac" : "Off", dns.system_on ? "Every app's DNS goes through ExtraTunnel." : "Running, but this Mac is not using it yet.",
      h("button.btn.sm" + (dns.system_on ? "" : ".primary"), { type: "button", onclick: async (e) => {
        e.currentTarget.classList.add("busy");
        try { const r = await post("/api/sec/fix", { action: dns.system_on ? "dns_shield_off" : "dns_shield_on" }); toast(r.message || "Done."); }
        catch (err) { toast(err.data && err.data.cancelled ? "You cancelled, so nothing was changed." : err.message, !(err.data && err.data.cancelled)); }
        ctx.go("settings");
      } }, dns.system_on ? "Turn off" : "Turn on")),
    h("ul.limits", (dns.limits || []).map((l) => h("li", l))));

  const about = card("About", opts({ cls: "s12" }),
    row("info", "ExtraTunnel " + (s.version || "dev"), "Device checks run on this Mac. Scan results, DNS history and receipts stay in your ExtraTunnel folder.",
      h("a.btn.sm", { href: "/" }, "Advanced settings", icon("external"))),
    h("p.small.muted", { style: { margin: "12px 0 0" } }, "ExtraTunnel is open source under the AGPL-3.0. Source: github.com/extratunnel/desktop. Charts: Apache ECharts (Apache-2.0). World map: Natural Earth (public domain). Flags: flag-icons (MIT). Vendor names: IEEE OUI registry. Font: Inter (SIL Open Font License 1.1)."));
  clear(root, h("div.grid.g12", computer, account, cloud, onMac, conns, look, shield, about));
  return null;
}
