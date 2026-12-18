// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// First run: "Protect this Mac". A few choices, each optional, each one click; then the Overview.
import { h, clear, icon, toast, tile } from "../ui.js";
import { get, post } from "../api.js";
import { runFix } from "../actions.js";

export async function render(root, ctx) {
  let st = await get("/api/sec/setup");
  let prefs = await get("/api/sec/prefs").catch(() => ({}));
  const box = h("div.box", { style: { width: "min(520px,100%)" } });
  clear(root, h("div.auth", { style: { gridTemplateColumns: "1fr" } }, h("div.pane", box)));

  function item(ic, title, sub, done, btn) {
    return h("div.setup-item", tile(done ? "check" : ic, done ? "on" : "", "sm"),
      h("div.t", h("b", title), h("span", sub)), done ? h("span.chip.ok", "Done") : btn);
  }
  const open = (url) => h("button.btn.sm", { type: "button", onclick: async (e) => {
    await runFix({ kind: "settings", url }, ctx, e.currentTarget);
    setTimeout(async () => { st = await get("/api/sec/setup"); draw(); }, 8000);
  } }, icon("external"), "Open Settings");

  function draw() {
    const mac = st.platform === "macos";
    const shieldBtn = h("button.btn.sm.dark", { type: "button", onclick: async (e) => {
      await runFix({ kind: "action", action: "dns_shield_on", admin: true }, ctx, e.currentTarget);
      st = await get("/api/sec/setup"); draw();
    } }, "Turn on");
    const lanBtn = h("button.btn.sm", { type: "button", onclick: async (e) => {
      e.currentTarget.classList.add("busy");
      try { prefs = await post("/api/sec/prefs", { lan_scan: true }); toast("Network scan on."); } catch (err) { toast(err.message, true); }
      draw();
    } }, "Turn on");
    clear(box,
      h("span.chip.need", "Almost there"),
      h("h2", mac ? "Protect this Mac" : "Protect this PC"),
      h("p.lead", "A few things ExtraTunnel works better with. All optional, all reversible."),
      h("div.setup-list",
        mac ? item("file", "Full Disk Access", "Optional. Lets ExtraTunnel list Safari's extensions and check for loose keys in protected folders. Nothing is copied or sent.", st.full_disk, open(st.panes.full_disk)) : null,
        mac ? item("pin", "Location, for the Wi-Fi name", "macOS hides network names from apps without it. Nothing else uses it.", st.location || !st.wifi_connected, open(st.panes.location)) : null,
        item("dns", "DNS shield", "Points " + (mac ? "this Mac's" : "this PC's") + " DNS at the shield to block listed phishing, malware and tracker domains. Asks for your password each time you turn it on or off.", st.dns_shield, shieldBtn),
        item("network", "Network scan", "Scan this network for other devices every 15 minutes? Company networks may flag this. Off unless you turn it on.", !!prefs.lan_scan, lanBtn)),
      h("button.btn.primary.lg", { type: "button", style: { width: "100%", justifyContent: "center" }, onclick: async () => {
        await post("/api/sec/setup/done"); await ctx.refresh(); ctx.go("overview", true);
      } }, "Go to Overview", icon("arrow")),
      h("p.small.dim", { style: { textAlign: "center", marginTop: "14px" } }, "You can change all of this later in Settings."));
  }
  draw();
  return null;
}
