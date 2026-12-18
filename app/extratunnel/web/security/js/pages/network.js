// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Network: who else is on this network, what listens here, Wi-Fi, DNS and the DNS shield, the firewall, interception.
import { h, clear, icon, chip, stateChip, drawer, toggle, setToggle, toast, n, ago, compact, KIND_ICON, sampleTag, card, opts, empty, tile, checkTile, hbars } from "../ui.js";
import { get, post } from "../api.js";
import { chart, chartCard, graph, bar, pie, scatter, histogram, boxplot, C } from "../charts.js";
import { runFix } from "../actions.js";
import { checkDrawer } from "../widgets.js";
import { statCard } from "./overview.js";

const cap = (s) => (s || "").charAt(0).toUpperCase() + (s || "").slice(1);

export async function render(root, ctx) {
  const rescan = h("button.btn", { type: "button", onclick: async () => {
    rescan.classList.add("busy");
    try { await post("/api/sec/scan", { part: "lan" }); } catch (e) { /* shown on reload */ }
    setTimeout(async () => { await load(); rescan.classList.remove("busy"); }, 16000);
  } }, icon("refresh"), "Scan network");
  ctx.setTop("Network", "Devices, ports, Wi-Fi, DNS and the firewall", rescan);
  let facts = null, dns = null;

  async function load() {
    [facts, dns] = await Promise.all([get("/api/sec/facts?part=network"), get("/api/sec/dns")]);
    draw();
  }

  function draw() {
    const s = ctx.state.summary || { checks: [] };
    const by = Object.fromEntries(s.checks.map((c) => [c.id, c]));
    const lan = facts.lan || { devices: [] };
    const listeners = facts.listeners || [];
    const exposed = listeners.filter((l) => l.exposure !== "loopback");
    const wifi = facts.wifi || {};
    const fresh = lan.devices.filter((d) => d.new && !d.trusted && !d.me && !d.gateway);
    const stats = h("div.grid.g4",
      statCard({ label: "Devices on this network", icon: "devices", value: lan.devices.length || "–", need: fresh.length > 0,
        hint: fresh.length ? fresh.length + " new, not yet marked as yours" : "All known", onClick: () => document.getElementById("lan").scrollIntoView({ behavior: "smooth" }) }),
      statCard({ label: "Ports open to the network", icon: "port", value: exposed.length, need: by.open_ports && by.open_ports.state === "fail",
        hint: listeners.length + " listening in all", onClick: () => document.getElementById("ports").scrollIntoView({ behavior: "smooth" }) }),
      statCard({ label: "Wi-Fi", icon: "wifi", value: wifi.connected ? (wifi.security || "?").replace(" Personal", "") : "Off", need: by.wifi_security && by.wifi_security.state === "fail",
        hint: wifi.connected ? (wifi.signal ? wifi.signal + " dBm" : "") + (wifi.channel ? " · channel " + wifi.channel : "") : "Not on Wi-Fi", onClick: () => by.wifi_security && checkDrawer(by.wifi_security, ctx) }),
      statCard({ label: "DNS answers", icon: "globe", value: by.dns_integrity ? by.dns_integrity.value : "…", need: by.dns_integrity && by.dns_integrity.state === "fail",
        hint: "Checked against 1.1.1.1", onClick: () => by.dns_integrity && checkDrawer(by.dns_integrity, ctx) }));

    // ---- the LAN map: ink for known, orange for new, grey for the rest
    const nodes = [], links = [];
    const gw = lan.devices.find((d) => d.gateway);
    lan.devices.forEach((d) => {
      const isNew = d.new && !d.trusted && !d.me && !d.gateway;
      const col = isNew ? C.orange : d.gateway || d.me ? C.ink : C.g1;
      nodes.push({ id: d.ip, name: d.me ? "This Mac" : d.gateway ? "Router" : d.name || d.vendor || d.ip, sub: [d.ip, d.vendor, d.kind, d.private_mac ? "private Wi-Fi address" : null].filter(Boolean).join(" · "),
        symbolSize: d.gateway ? 40 : d.me ? 30 : 22, itemStyle: { color: col, borderColor: C.surface, borderWidth: 3 },
        label: { fontWeight: d.me || d.gateway ? 500 : 400 }, dev: d });
      if (gw && d !== gw) links.push({ source: gw.ip, target: d.ip, lineStyle: isNew ? { color: C.orange, type: "dashed", width: 1.4 } : undefined });
    });
    if (gw) { nodes.push({ id: "wan", name: "Internet", symbolSize: 18, itemStyle: { color: C.g2 }, sub: "Beyond your router" }); links.push({ source: gw.ip, target: "wan", lineStyle: { type: "dotted" } }); }
    const lanCard = h("section.card.s8#lan", h("div.hd", h("div.tt", h("h3", "Your network"), h("p", (lan.network || "This network") + " · scanned " + ago(lan.ts) + (lan.took ? " in " + lan.took + " s" : ""))),
      h("div.r", h("span.legend", h("span", h("i", { style: { background: "var(--ink)" } }), "Router and this Mac"), h("span", h("i", { style: { background: C.g1 } }), "Known"), h("span", h("i", { style: { background: "var(--orange)" } }), "New")))),
      lan.scan === false ? h("div.note.mb", icon("info"), h("div", "The network scan is off, so only your router is shown. When on, it pings every address on this network every 15 minutes. Company networks may flag this. ",
        h("button.link", { type: "button", onclick: async () => {
          try { await post("/api/sec/prefs", { lan_scan: true }); toast("Network scan on. The first scan takes about 15 seconds."); setTimeout(load, 16000); }
          catch (e) { toast(e.message, true); }
        } }, "Turn on network scan", icon("arrow")))) : null,
      lan.arp_hidden ? h("div.note.mb", icon("info"), h("div", "macOS hides hardware addresses from ExtraTunnel, so makers are unknown. ",
        h("button.link", { type: "button", onclick: () => runFix({ kind: "settings", url: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork" }, ctx) }, "Allow Local Network access", icon("arrow")))) : null,
      lan.devices.length ? chart(graph(nodes, links, { repulsion: 340 }), { size: "xl", label: "Map of devices on your network", onClick: (p) => p.data && p.data.dev && deviceDrawer(p.data.dev) })
        : empty("network", "No scan yet", "Press Scan network to see who shares this network.", h("button.btn.primary.sm", { type: "button", onclick: () => rescan.click() }, "Scan network")));
    const devList = card("Devices", opts({ cls: "s4", sub: "Click one to name it or mark it as yours", right: chip(lan.devices.length + " seen") }),
      lan.devices.length ? h("div.list", { style: { maxHeight: "430px", overflow: "auto" } }, lan.devices.map((d) => {
        const isNew = d.new && !d.trusted && !d.me && !d.gateway;
        return h("div.li.click", { onclick: () => deviceDrawer(d) }, tile(KIND_ICON[d.kind] || "cpu", isNew ? "need" : d.trusted || d.me || d.gateway ? "on" : "", "sm"),
          h("div.t", h("b", d.me ? "This Mac" : d.gateway ? "Router" : d.name || d.vendor || "Unknown device"), h("span", [d.ip, d.vendor || (d.private_mac ? "Private address" : null)].filter(Boolean).join(" · "))),
          isNew ? chip("New", "need") : d.rtt && d.rtt.length ? h("span.v", Math.round(d.rtt[0]) + " ms") : null);
      })) : empty("devices", "Nothing found yet", ""));

    // ---- firewall
    const fw = by.firewall || { data: {} };
    const fwOn = fw.state === "pass";
    const fwToggle = toggle(fwOn, "Firewall", async (on, b) => {
      toast("Your Mac will ask for your password.");
      try { const r = await post("/api/sec/fix", { action: on ? "firewall_on" : "firewall_off" }); toast(r.message || "Done."); setToggle(b, on); setTimeout(() => ctx.refresh().then(load), 1500); }
      catch (e) { toast(e.data && e.data.cancelled ? "You cancelled, so nothing was changed." : e.message, !(e.data && e.data.cancelled)); }
    });
    const stealth = by.firewall_stealth || {};
    const stToggle = toggle(stealth.state === "pass", "Stealth mode", async (on, b) => {
      try { const r = await post("/api/sec/fix", { action: on ? "stealth_on" : "stealth_off" }); toast(r.message || "Done."); setToggle(b, on); setTimeout(() => ctx.refresh().then(load), 1500); }
      catch (e) { toast(e.data && e.data.cancelled ? "You cancelled, so nothing was changed." : e.message, !(e.data && e.data.cancelled)); }
    });
    const apps = (fw.data && fw.data.apps) || [];
    const fwCard = card("Firewall", opts({ cls: "s6", sub: "Stops other computers from connecting in", right: tile("firewall", fwOn ? "on" : "need", "sm") }),
      h("div.big-toggle", h("div.t", h("b", fwOn ? "On" : "Off"), h("span", fwOn ? "Incoming connections are filtered app by app." : "Anyone on this network can try to connect in. Turning it on asks for your password.")), fwToggle),
      h("div.big-toggle.mt-s", h("div.t", h("b", "Stealth mode"), h("span", "Do not answer pings and port probes.")), stToggle),
      apps.length ? h("div.mt", h("h4", { style: { margin: "0 0 4px", fontSize: "13px", fontWeight: 500, color: "var(--muted)" } }, apps.length + " app rules"),
        h("div.list", apps.slice(0, 6).map((a) => h("div.li", tile(a.allow === false ? "block" : "check", a.allow === false ? "need" : "", "sm"),
          h("div.t", h("b", a.path.split("/").pop()), h("span", a.path)), h("button.btn.sm", { type: "button", onclick: (e) => blockApp(a.path, a.allow !== false, e.currentTarget) }, a.allow === false ? "Allow" : "Block"))))) : null,
      h("details.mt", h("summary", "What the firewall can and cannot do"), h("ul.limits", FW_LIMITS.map((t) => h("li", t)))));

    // ---- DNS shield
    const sh = dns;
    const shieldOn = sh.system_on;
    const shToggle = toggle(shieldOn, "DNS shield", async (on, b) => {
      toast("Your Mac will ask for your password.");
      try { const r = await post("/api/sec/fix", { action: on ? "dns_shield_on" : "dns_shield_off" }); toast(r.message || "Done."); setToggle(b, on); setTimeout(() => ctx.refresh().then(load), 1500); }
      catch (e) { toast(e.data && e.data.cancelled ? "You cancelled, so nothing was changed." : e.message, !(e.data && e.data.cancelled)); }
    });
    const testIn = h("input.input.sm", { value: "internetbadguys.com", "aria-label": "Domain to test" });
    const testOut = h("span");
    const counts = Object.entries(sh.list_counts || {}).sort((a, b) => b[1] - a[1]);
    const dnsCard = card("DNS shield", opts({ cls: "s6", sub: "Blocks malware, phishing, scam and tracker domains for every app", right: tile("dns", shieldOn ? "on" : "need", "sm") }),
      h("div.big-toggle", h("div.t", h("b", shieldOn ? "On for every app" : "Off"), h("span", shieldOn ? "This Mac's DNS goes through ExtraTunnel." : "The resolver is " + (sh.listening ? "ready" : "stopped") + ". Asks for your password each time you turn it on or off.")), shToggle),
      h("div.kpis", h("div.kpi", h("b", compact(sh.list_size)), h("span", "domains on the list")), h("div.kpi", h("b", compact(sh.queries)), h("span", "questions answered")),
        h("div.kpi", h("b", { style: sh.blocked ? { color: "var(--orange)" } : null }, compact(sh.blocked)), h("span", "blocked"))),
      h("div.mt", hbars(counts.slice(0, 5).map(([k, v]) => ({ label: cap(k), value: v, text: compact(v) })), { max: counts.length ? counts[0][1] : 1 })),
      h("div.row.mt", testIn, h("button.btn.sm", { type: "button", onclick: async (e) => {
        const b = e.currentTarget; b.classList.add("busy");
        try {
          const r = await post("/api/sec/dns/test", { domain: testIn.value });
          clear(testOut, r.answered ? (r.blocked ? chip("Blocked · " + r.ms + " ms", "need") : chip("Allowed · " + r.ms + " ms", "ok")) : chip("No answer"));
        } catch (err) { clear(testOut, chip(err.message)); }
        b.classList.remove("busy");
      } }, "Test a domain"), testOut),
      h("details.mt", h("summary", "How it works, and its limits"),
        h("p.small.muted", "A resolver inside ExtraTunnel on 127.0.0.1:" + sh.port + ". Turning it on points this Mac's DNS at it, with your network's own DNS servers as the fallback. If ExtraTunnel stops, this Mac uses your network's own DNS again. Turning it off puts back the DNS settings you had."),
        h("ul.limits", (sh.limits || []).map((t) => h("li", t)))));

    // ---- ports
    const byProc = {};
    exposed.forEach((l) => { byProc[l.process] = (byProc[l.process] || 0) + 1; });
    const procs = Object.entries(byProc).sort((a, b) => b[1] - a[1]);
    const portsCard = card("What listens on this Mac", opts({ cls: "s8", attrs: { id: "ports" }, sub: "Programs waiting for connections, and who can reach them",
      right: chip(exposed.length + " reachable", exposed.length ? "warn" : "ok") }),
      listeners.length ? h("table.table", h("thead", h("tr", h("th", "Program"), h("th", "Port"), h("th", "Reachable from"), h("th", ""))),
        h("tbody", listeners.slice().sort((a, b) => (a.exposure === "loopback") - (b.exposure === "loopback")).slice(0, 12).map((l) => h("tr", h("td", h("b", l.process), h("div.tiny.dim", l.app || l.path || "")), h("td.num", l.port),
          h("td", l.exposure === "loopback" ? chip("This Mac only", "ok") : chip(l.exposure === "any" ? "Every network" : l.address, "warn")),
          h("td", { style: { textAlign: "right" } }, l.exposure !== "loopback" && (l.app || l.path) && !/^\/System|^\/usr\/libexec|^\/usr\/sbin/.test(l.path || "") ?
            h("button.btn.sm", { type: "button", title: "Adds a macOS firewall rule blocking incoming connections to this app", onclick: (e) => blockApp(l.app || l.path, true, e.currentTarget) }, "Block incoming") : null)))))
        : empty("port", "Nothing listening", "No program waits for connections on this Mac."));
    const portBars = card("Open to the network, by program", opts({ cls: "s4", sub: "Ports each program answers on" }),
      procs.length ? hbars(procs.slice(0, 8).map(([p, k]) => ({ label: p, value: k, need: true })), { max: procs[0][1], wide: true }) : empty("shield", "Nothing reachable", "Every listening port is for this Mac only."));

    // ---- Wi-Fi
    const near = (wifi.nearby || []).filter((x) => x.channel && x.signal);
    const q = wifi.signal ? Math.max(0, Math.min(100, 2 * (wifi.signal + 100))) : 0;
    const wifiCard = card("Wi-Fi", opts({ cls: "s4", right: by.wifi_security ? stateChip(by.wifi_security.state) : null }),
      wifi.connected ? [h("div.row", tile("wifi", by.wifi_security && by.wifi_security.state === "fail" ? "need" : "on", "lg"),
        h("div", h("div.big", wifi.signal || "–", h("small", "dBm")), h("div.small.muted", q >= 70 ? "Strong signal" : q >= 40 ? "Fair signal" : "Weak signal"))),
      h("div.meter.mt" + (q < 40 ? ".need" : ""), h("i", { style: { width: q + "%" } })),
      h("dl.facts.mt", h("dt", "Network"), h("dd", wifi.ssid || (wifi.connected ? "Hidden until Location is allowed" : "–")),
        h("dt", "Encryption"), h("dd", wifi.security || "–"), h("dt", "Standard"), h("dd", wifi.phy || "–"), h("dt", "Channel"), h("dd", (wifi.channel || "–") + (wifi.band ? " · " + wifi.band : ""))),
      !wifi.ssid && wifi.connected ? h("div.ft", h("button.link", { type: "button", onclick: () => runFix({ kind: "settings", url: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices" }, ctx) }, "Allow Location to see the name", icon("arrow"))) : null]
        : empty("wifi", "Not on Wi-Fi", "Wired or offline. Nothing to check here."));
    const groups = [["WPA3", C.ink, (x) => /wpa3/i.test(x.security || "")], ["WPA2", C.g1, (x) => /wpa2/i.test(x.security || "") && !/wpa3/i.test(x.security || "")],
      ["Weak or open", C.orange, (x) => !/wpa2|wpa3/i.test(x.security || "")]];
    const nearCard = near.length ? chartCard("Networks around you", scatter([], { xName: "Channel", yName: "Signal (dBm)", yMax: -30,
      groups: groups.map(([name, color, fn]) => ({ name, color, data: near.filter(fn).map((x) => ({ value: [x.channel, x.signal], name: (x.ssid || "Hidden name") + " · " + (x.security || "?") + " · channel " + x.channel })) })),
      tip: (p) => p.data.name, size: 13 }), { cls: "s8", size: "md", lead: near.length + " networks in range. Higher is stronger; orange ones are open or weakly protected." })
      : card("Networks around you", opts({ cls: "s8" }), empty("wifi", "No nearby networks listed", "macOS shares nearby networks only when Location is allowed."));

    // ---- DNS integrity, blocked, TLS
    const probe = facts.dns_probe || { rows: [] };
    const lat = probe.rows.map((r) => r.ms).filter((x) => x !== undefined);
    const dnsInt = chartCard("DNS answer times", histogram(lat, { bins: 8, unit: "ms", name: "lookups" }), { cls: "s4",
      lead: (probe.agree || 0) + " of " + (probe.compared || 0) + " answers match 1.1.1.1 over HTTPS. Servers: " + ((facts.dns_servers || []).join(", ") || "–") });
    const top = dns.top_blocked || [];
    const rows = top.length ? top : SAMPLE_TOP;
    const blockedCard = chartCard("Blocked this week", bar(rows.slice(0, 7).map((t) => t.domain), [{ name: "Blocked", data: rows.slice(0, 7).map((t) => t.n), color: C.orange }], { horizontal: true, labelWidth: 150 }),
      { cls: "s4", sample: !top.length, lead: top.length ? "Most blocked names through the shield." : "Example of what this shows once the shield blocks something." });
    const tls = (facts.tls && facts.tls.rows) || [];
    const proxy = facts.proxy || {};
    const tlsCard = card("Secure connections", opts({ cls: "s4", sub: "Is anything reading your encrypted traffic?", right: by.tls_integrity ? stateChip(by.tls_integrity.state) : null }),
      tls.length ? h("div.list", tls.slice(0, 5).map((r) => h("div.li", tile("lock", r.ok ? "on" : r.ok === false ? "need" : "off", "sm"),
        h("div.t", h("b", r.host), h("span", (r.issuer || r.error || "") + (r.pin ? " · key " + (r.pin === "same" ? "unchanged" : r.pin === "first" ? "first seen" : "CHANGED") : "")))))) : empty("lock", "Not checked yet", ""),
      h("dl.facts.mt", h("dt", "VPN"), h("dd", proxy.vpn_on ? "On" : "Off"),
        h("dt", "Proxy"), h("dd", proxy.proxy && proxy.proxy.pac_url ? (proxy.ours ? "ExtraTunnel AI shield" : "Set") : proxy.proxy && (proxy.proxy.http || proxy.proxy.https) ? "Set" : "None")));
    const rttDevs = lan.devices.filter((d) => d.rtt && d.rtt.length && !d.me);
    const rttCard = rttDevs.length ? chartCard("Response time per device", boxplot(rttDevs.map((d) => d.gateway ? "Router" : d.name || d.ip), rttDevs.map((d) => d.rtt), { unit: "ms" }),
      { cls: "s6", lead: "Ping round trips from the last scan. A slow router can mean a crowded channel." }) : card("Response time per device", opts({ cls: "s6" }), empty("clock", "No timings yet", "Scan the network to measure each device."));

    clear(root, stats,
      h("div.grid.g12.mt", lanCard, devList),
      h("div.grid.g12.mt", fwCard, dnsCard),
      h("div.grid.g12.mt", portsCard, portBars),
      h("div.grid.g12.mt", wifiCard, nearCard),
      h("div.grid.g12.mt", dnsInt, blockedCard, tlsCard),
      h("div.grid.g12.mt", rttCard, recentCard(dns)));
  }

  function recentCard(dns) {
    const rows = dns.recent || [];
    return card("Latest DNS questions", opts({ cls: "s6", sub: "Through the shield, newest first" }),
      rows.length ? h("div.list", rows.slice(0, 7).map((r) => h("div.li", tile(r.blocked ? "block" : "globe", r.blocked ? "need" : "", "sm"),
        h("div.t", h("b", r.domain), h("span", r.qtype + (r.blocked ? " · blocked · " + r.category : ""))), h("span.v", ago(r.ts))))) :
        empty("dns", "Nothing yet", "Turn the shield on, or test a domain above."));
  }

  async function blockApp(path, block, btn) {
    btn.classList.add("busy");
    toast("Your Mac will ask for your password.");
    try { const r = await post("/api/sec/fix", { action: block ? "block_app" : "allow_app", arg: path }); toast(r.message || "Done."); setTimeout(() => ctx.refresh().then(load), 1500); }
    catch (e) { toast(e.data && e.data.cancelled ? "You cancelled, so nothing was changed." : e.message, !(e.data && e.data.cancelled)); }
    finally { btn.classList.remove("busy"); }
  }

  function deviceDrawer(d) {
    const trust = toggle(d.trusted, "I know this device", async (on, b) => { await post("/api/sec/devices/trust", { mac: d.mac || "ip:" + d.ip, trusted: on }); setToggle(b, on); toast(on ? "Marked as yours." : "No longer marked as yours."); });
    drawer(d.me ? "This Mac" : d.gateway ? "Router" : d.name || d.vendor || d.ip, [
      h("div.d-hero", tile(KIND_ICON[d.kind] || "cpu", d.new && !d.trusted && !d.me && !d.gateway ? "need" : "on", "lg"), h("div", h("div.big", d.ip), h("div.small.muted", cap(d.kind || "device")))),
      h("dl.kv", h("dt", "Hardware address"), h("dd", d.mac || "Hidden"), h("dt", "Maker"), h("dd", d.vendor || (d.private_mac ? "Unknown: a private (randomised) address" : "Unknown")),
        h("dt", "Offers"), h("dd", d.services && d.services.length ? d.services.join(", ") : "–"), h("dt", "Response"), h("dd", d.rtt && d.rtt.length ? Math.round(d.rtt[0]) + " ms" : "–"),
        h("dt", "First seen"), h("dd", d.first_seen ? new Date(d.first_seen * 1000).toLocaleString() : "–")),
      d.me || d.gateway ? null : h("div.big-toggle", h("div.t", h("b", "I know this device"), h("span", "Known devices are not flagged as new.")), trust),
      h("p.small.dim", "Makers come from the IEEE OUI registry (a bundled subset).")]);
  }

  try { await load(); } catch (e) { clear(root, card(null, empty("alert", "Network could not load", e.message))); }
  const t = setInterval(() => { if (!document.querySelector(".drawer") && !document.hidden) get("/api/sec/dns").then((d) => { dns = d; }); }, 15000);
  return () => clearInterval(t);
}

const FW_LIMITS = [
  "It controls incoming connections only, app by app. It cannot stop an app from connecting out.",
  "macOS's packet filter (pf) works on addresses and ports and cannot tell which app sent a packet, so ExtraTunnel does not claim per-app outgoing blocking.",
  "Outgoing protection comes from the DNS shield (every app, by domain) and the AI shield (AI tools, by content).",
];
const SAMPLE_TOP = [["doubleclick.net", 131], ["google-analytics.com", 96], ["app-measurement.com", 61], ["telemetry.microsoft.com", 44], ["hotjar.com", 39], ["criteo.com", 31], ["iplogger.org", 9]]
  .map(([domain, n]) => ({ domain, n }));
