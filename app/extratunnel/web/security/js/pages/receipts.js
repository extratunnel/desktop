// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Receipts: every block, AI request and fix is a signed, hash-chained record. Anyone with the public key can
// check that no earlier receipt was changed or removed. The key is on this Mac, so this is tamper-evident within limits.
import { h, clear, icon, chip, drawer, toast, ago, n, compact, card, opts, empty, tile } from "../ui.js";
import { get, post } from "../api.js";
import { chart, chartCard, pie, bar, C } from "../charts.js";
import { statCard } from "./overview.js";

const SURF = { dns_shield: ["DNS shield", "dns"], firewall: ["Firewall", "firewall"], security: ["Device and network", "shield"] };
const surf = (s) => SURF[s] || ["AI shield", "shieldai"];

export async function render(root, ctx) {
  let filter = "", data, shown = 20;
  const verifyBtn = h("button.btn.primary", { type: "button", onclick: verify }, icon("shield"), "Check the whole chain");
  ctx.setTop("Receipts", "Signed proof of everything ExtraTunnel did", verifyBtn);
  const result = h("div.verify", tile("key", "", "sm"), h("div", h("b", "Tamper-evident, within limits"),
    h("span", "Each receipt is signed with a key kept on this Mac and carries the hash of the one before it.")));

  async function verify() {
    verifyBtn.classList.add("busy");
    try {
      const r = await post("/api/sec/receipts/verify");
      clear(result, tile(r.ok ? "check" : "alert", r.ok ? "on" : "need", "sm"),
        h("div", h("b", r.ok ? "All " + n(r.checked) + " receipts check out" : "Problems found in the chain"),
          h("span", r.ok ? "Every signature is valid and no receipt in the chain was changed or removed." : r.problems.slice(0, 3).join(" · "))));
    } catch (e) { toast(e.message, true); }
    verifyBtn.classList.remove("busy");
  }

  async function load() {
    data = await get("/api/sec/receipts?limit=200" + (filter ? "&surface=" + encodeURIComponent(filter) : ""));
    draw();
  }
  function draw() {
    const bySurf = {};
    data.by.forEach((b) => { const [name] = surf(b.surface); bySurf[name] = (bySurf[name] || 0) + b.n; });
    const blocked = data.by.filter((b) => b.verdict !== "pass").reduce((a, b) => a + b.n, 0);
    const stats = h("div.grid.g4",
      statCard({ label: "Receipts on this Mac", icon: "receipt", value: compact(data.total), hint: "Signed and chained" }),
      statCard({ label: "Blocks and seals", icon: "block", value: compact(blocked), hint: "Everything that was stopped or sealed" }),
      statCard({ label: "Shields writing receipts", icon: "layers", value: Object.keys(bySurf).length, hint: Object.keys(bySurf).join(", ") || "None yet" }),
      statCard({ label: "Signing key", icon: "key", value: h("span.mono", { style: { fontSize: "20px", letterSpacing: 0 } }, data.key_id || "–"), hint: "Ed25519, the key is on this Mac" }));
    const chain = card("The chain", opts({ cls: "s8", sub: "Check every signature and link, from the first receipt to the last" }), result,
      h("p.small.muted", { style: { margin: "14px 0 0" } }, "Each receipt includes the hash of the one before it, so changing or removing an earlier receipt breaks the chain. Anyone with the public key can check this, without ExtraTunnel. The signing key is on this Mac, so someone with full access to it could delete the newest receipts or sign a new chain; that is not detected until receipts are also kept off this Mac."));
    const ents = Object.entries(bySurf).sort((a, b) => b[1] - a[1]);
    const donut = ents.length ? chartCard("By shield", pie(ents.map(([name, value], i) => ({ name, value, color: [C.ink, C.orange, C.g1, C.g2][i % 4] })), { donut: true, center: compact(data.total), centerSub: ents.length === 1 ? "all from " + ents[0][0] : "receipts" }),
      { cls: "s4", size: "sm" }) : card("By shield", opts({ cls: "s4" }), empty("receipt", "No receipts yet", ""));
    const seg = h("div.seg", [["", "All"], ["security", "Device and network"], ["dns_shield", "DNS"], ["firewall", "Firewall"]].map(([k, l]) =>
      h("button", { type: "button", "aria-pressed": String(filter === k), onclick: async () => { filter = k; shown = 20; await load(); } }, l)));
    const list = card("Latest receipts", opts({ cls: "s8", right: seg }),
      data.receipts.length ? h("div.list", data.receipts.slice(0, shown).map((r) => {
        const b = r.body, [name, ic] = surf(b.surface);
        const what = b.surface === "dns_shield" ? "Blocked " + b.host + (b.count > 1 ? " ×" + b.count : "") + (b.category ? " · " + b.category : "")
          : b.app && b.host ? b.app + " → " + b.host : b.action ? b.action.replace(/_/g, " ") + (b.app ? " · " + b.app : "") : b.surface;
        return h("div.li.click", { onclick: () => detail(r) }, tile(ic, b.verdict === "blocked" ? "need" : "", "sm"),
          h("div.t", h("b", what), h("span", name + " · " + ago(b.ts))), chip(b.verdict, b.verdict === "pass" ? "ok" : b.verdict === "blocked" ? "need" : ""),
          h("span.mono.dim", "#" + r.seq));
      }), data.receipts.length > shown ? h("button.btn.sm.more", { type: "button", onclick: () => { shown += 40; draw(); } }, "Show more") : null)
        : empty("receipt", filter ? "None of this kind yet" : "No receipts yet", filter ? "They appear when the DNS shield or firewall blocks something." : "Receipts appear as the shields work."));
    const days = {};
    data.receipts.forEach((r) => { const k = new Date(r.body.ts * 1000).toISOString().slice(0, 10); const v = days[k] = days[k] || { pass: 0, other: 0 }; if (r.body.verdict === "pass") v.pass++; else v.other++; });
    const ks = Object.keys(days).sort().slice(-14);
    const perDay = ks.length ? chartCard("Receipts per day", bar(ks.map((k) => new Date(k).toLocaleDateString([], { month: "short", day: "numeric" })),
      [{ name: "Passed", data: ks.map((k) => days[k].pass), color: C.ink }, { name: "Blocked or sealed", data: ks.map((k) => days[k].other), color: C.orange }], { stack: true }),
    { cls: "s4", size: "md", lead: "From the latest " + data.receipts.length + " receipts." }) : card("Receipts per day", opts({ cls: "s4" }), empty("chart", "Nothing to chart yet", ""));
    clear(root, stats, h("div.grid.g12.mt", chain, donut), h("div.grid.g12.mt", list, h("div.s4", { style: { alignSelf: "start", display: "grid" } }, perDay)));
  }
  function detail(r) {
    drawer("Receipt #" + r.seq, [
      h("dl.kv", ...Object.entries(r.body).filter(([, v]) => typeof v !== "object").flatMap(([k, v]) => [h("dt", k), h("dd" + (String(v).length > 30 ? ".mono" : ""), k === "ts" ? new Date(v * 1000).toLocaleString() : String(v))])),
      h("div", h("h4", "Hash"), h("div.mono.code-box", r.hash)), h("div", h("h4", "Previous"), h("div.mono.code-box", r.body.prev || "–")),
      h("div", h("h4", "Signature (Ed25519)"), h("div.mono.code-box", r.sig)),
      h("div.note", icon("info"), "Each receipt includes the hash of the one before it, so changing or removing an earlier receipt breaks the chain. The signing key is on this Mac.")]);
  }
  try { await load(); } catch (e) { clear(root, card(null, empty("alert", "Receipts could not load", e.message))); }
  return null;
}
