// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// What a Fix button does: open the right System Settings pane, run the change behind the system's password dialog,
// or go to the screen that explains it. Nothing here runs without a click.
import { post } from "./api.js";
import { h, icon, toast } from "./ui.js";

export async function runFix(fix, ctx, btn) {
  if (!fix) return;
  if (btn) { btn.classList.add("busy"); btn.disabled = true; }
  try {
    if (fix.kind === "settings") {
      await post("/api/sec/open", { url: fix.url });
      toast("Opened System Settings. Come back here when you are done; the check updates by itself.");
      setTimeout(() => post("/api/sec/scan", { part: "system" }).then(() => setTimeout(() => ctx.refresh(), 2500)), 15000);
    } else if (fix.kind === "action") {
      if (fix.admin) toast("Your Mac will ask for your password.");
      const res = await post("/api/sec/fix", { action: fix.action, arg: fix.arg });
      toast(res.message || "Done.");
      setTimeout(() => ctx.refresh(), 1800);
      setTimeout(() => ctx.refresh(), 5000);
    } else if (fix.kind === "link") {
      ctx.go(fix.page);
    }
  } catch (e) {
    toast(e.data && e.data.cancelled ? "You cancelled, so nothing was changed." : e.message, !(e.data && e.data.cancelled));
  } finally {
    if (btn) { btn.classList.remove("busy"); btn.disabled = false; }
  }
}

export function fixButton(check, ctx, opts = {}) {
  const fix = check.fix;
  if (!fix) return null;
  const need = check.state === "fail";
  const label = opts.short ? (fix.kind === "link" ? "Review" : "Fix") : (fix.label || "Fix");
  const b = h("button.btn.sm" + (opts.quiet ? "" : need ? ".fix" : ""), { type: "button",
    title: (fix.label || "Fix") + (fix.kind === "settings" ? " (opens System Settings)" : fix.admin ? " (asks for your password)" : ""), "aria-label": (fix.label || "Fix") + ": " + check.title },
    label, fix.kind === "settings" && !opts.short ? icon("external") : null);
  b.addEventListener("click", (e) => { e.stopPropagation(); runFix(fix, ctx, b); });
  return b;
}
