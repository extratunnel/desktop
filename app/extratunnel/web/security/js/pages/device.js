// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// This computer: model, chip, memory, macOS version and build, serial number, battery, displays, network, names.
// Read on this Mac with stock commands (GET /api/sec/device). Values that identify this exact machine on a network
// or to a shop (serial, hardware UUID, MAC addresses) stay blurred until clicked. Copy any value, or all as text.
import { h, clear, icon, card, opts, empty, tile, toast, ago } from "../ui.js";
import { get, post } from "../api.js";
import { copyText } from "../logos.js";

function asText(v) {
  const lines = ["ExtraTunnel: this computer", v.title, v.subtitle, ""];
  v.sections.forEach((s) => {
    lines.push(s.title);
    const w = Math.max(...s.rows.map((r) => r.label.length));
    s.rows.forEach((r) => lines.push("  " + r.label.padEnd(w) + "  " + r.value));
    lines.push("");
  });
  return lines.join("\n");
}

export async function render(root, ctx) {
  let v;
  const load = async (refresh) => {
    v = await get("/api/sec/device" + (refresh ? "?refresh=1" : ""));
    draw();
  };
  const refreshBtn = h("button.btn", { type: "button", onclick: async () => {
    refreshBtn.classList.add("busy");
    try { await load(true); toast("Read again."); } catch (e) { toast(e.message, true); } finally { refreshBtn.classList.remove("busy"); }
  } }, icon("refresh"), "Read again");
  ctx.setTop("This computer", "Model, versions, serial and hardware, read on this Mac",
    h("a.btn", { href: "/security/settings" }, icon("back"), "Settings"), refreshBtn);
  try { v = await get("/api/sec/device"); }
  catch (e) { clear(root, card(null, empty("alert", "This computer could not be read", e.message))); return null; }

  function valueCell(r) {
    const val = h("span.dv-v" + (r.mono ? ".mono" : "") + (r.private ? ".blur" : ""), r.private ? { role: "button", tabindex: "0", title: "Click to show", "aria-label": r.label + ": hidden, click to show" } : {},
      r.state ? h("i.dot." + (r.state === "ok" ? "ok" : "need")) : null, r.value);
    if (r.private) {
      const show = () => { val.classList.remove("blur"); val.removeAttribute("role"); val.removeAttribute("title"); val.setAttribute("aria-label", r.label + ": " + r.value); };
      val.addEventListener("click", show);
      val.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); show(); } });
    }
    return val;
  }
  function section(s) {
    return card(s.title, opts({ cls: "dv-card", right: tile(s.icon, "", "sm") }),
      h("dl.dv", s.rows.map((r) => h("div.dv-row", h("dt", r.label), h("dd", valueCell(r),
        r.copy ? h("button.icon-btn.sm", { type: "button", title: "Copy " + r.label, "aria-label": "Copy " + r.label, onclick: () => copyText(r.value, r.label + " copied.") }, icon("copy")) : null)))));
  }
  function draw() {
    const hw = v.sections.find((s) => s.id === "hardware") || { rows: [] };
    const sw = v.sections.find((s) => s.id === "software") || { rows: [] };
    const get_ = (s, l) => (s.rows.find((r) => r.label === l) || {}).value;
    const hero = card(null, opts({ cls: "s12 dv-hero" }),
      h("div.hero-state", tile("laptop", "on", "lg"), h("div", h("b", v.title), h("span", v.subtitle))),
      h("div.dv-keys", [["Operating system", get_(sw, "Operating system")], ["Build", get_(sw, "Build")], ["Chip", get_(hw, "Chip") || get_(hw, "Processor")],
        ["Memory", get_(hw, "Memory")], ["Up for", get_(sw, "Up for")]].filter(([, x]) => x).map(([k, x]) => h("div.kpi", h("span", k), h("b", x)))),
      h("div.ft", h("button.btn.primary", { type: "button", onclick: () => copyText(asText(v), "Everything copied as text.") }, icon("copy"), "Copy all as text"),
        h("button.btn", { type: "button", onclick: async (e) => {
          const b = e.currentTarget; b.classList.add("busy");
          try { const r = await post("/api/sec/device/export"); toast("Saved: " + r.path.split("/").pop()); }
          catch (err) { toast(err.message, true); } finally { b.classList.remove("busy"); }
        } }, icon("download"), "Save as text file"),
        h("span.sp"), h("span.small.dim", "Read " + ago(v.ts) + ". Blurred values show when clicked. Nothing here leaves this Mac.")));
    clear(root, h("div.grid.g12", hero), h("div.mt.dv-grid", v.sections.map(section)));
  }
  draw();
  return null;
}
