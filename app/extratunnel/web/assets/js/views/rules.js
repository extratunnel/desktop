// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Your rules: what your company has set for you, read only. A summary first (the mode and three counts),
   then what is protected, the word rules, the AI tools and pictures, and who to ask. */
import { get } from "../api.js";
import { h, icon, plural } from "../ui.js";
import { productMark } from "../brand.js";

const MODE_TEXT = {
  observe: "Requests go as written. We note what would have been swapped.",
  protect: "Private details are swapped before they leave. Nothing is stopped.",
  enforce: "Private details are swapped, and a request that breaks a block rule is stopped."
};
const MODE_ICON = { observe: "eye", protect: "shield", enforce: "lock" };
const ACTION = { swap: ["Kept private", "is-h"], block: ["Blocked", "is-stop"], allow: ["Always left alone", "is-ok"] };
const CLASS_NAME = { "class:web": "All chat websites", "class:api": "All AI APIs", "class:block": "Tools on the block list" };

export async function mount(root) {
  const res = await get("/api/policy/mine");
  const s = res.summary;
  const tools = Object.entries(s.tools || {});
  const on = s.categories.filter((c) => c.on), off = s.categories.filter((c) => !c.on);
  const blockedTools = tools.filter(([, v]) => v !== "allow").length;
  const blockRules = s.rules.filter((r) => r.action === "block").length;
  const stat = (n, label, cls) => h("div.pb-stat" + (cls || ""), h("b.num", String(n)), h("span", label));

  root.append(h("div.page.narrow.pb-rules",
    h("div.page-head", h("div", h("h1", "Your rules"),
      h("p", "What ExtraTunnel does with your AI requests, set by " + res.name + ". You can look; your admin can change them."))),
    h("div.stack",
      h("section.card.pb-rules-hero.is-" + (s.stance || "protect"),
        h("div.pb-rules-mode", h("span.pb-rules-ico", icon(MODE_ICON[s.stance] || "shield")),
          h("div", h("p.eyebrow", "Your mode"), h("h2", s.stance_name), h("p", MODE_TEXT[s.stance] || ""))),
        h("div.pb-stats.pb-stats-3",
          stat(on.length, on.length === 1 ? "kind kept private" : "kinds kept private", on.length ? ".is-ok" : ""),
          stat(blockRules, blockRules === 1 ? "word that is blocked" : "words that are blocked", blockRules ? ".is-bad" : ""),
          stat(blockedTools, blockedTools === 1 ? "AI tool blocked" : "AI tools blocked", blockedTools ? ".is-bad" : ""))),
      h("section.card.stack", h("div", h("h2", "Kept private"), h("p.muted.small", "Swapped for a stand-in before a request leaves, and put back in the answer.")),
        on.length ? h("div.chips", on.map((c) => h("span.chip.is-h", icon("check"), c.name)))
          : h("p.small.muted", "Nothing is swapped for you right now."),
        off.length ? h("div.stack.tight", h("span.small.muted", "Sent as written"), h("div.chips", off.map((c) => h("span.chip", c.name)))) : null),
      s.rules.length ? h("section.card.stack", h("div", h("h2", "Words and patterns"), h("p.muted.small", plural(s.rules.length, "rule") + " from your company.")),
        h("ul.pb-rule-list", s.rules.map((r) => h("li", h("code", r.match), h("span.chip." + (ACTION[r.action] || ["", ""])[1], (ACTION[r.action] || [r.action])[0]))))) : null,
      tools.length ? h("section.card.stack", h("div", h("h2", "AI tools")),
        h("ul.pb-rule-list", tools.map(([k, v]) => {
          const name = CLASS_NAME[k] || k;
          return h("li", h("span.row", productMark(CLASS_NAME[k] ? null : k, name, ".conn-mark.pb-sm"), h("span", name)),
            h("span.chip." + (v === "allow" ? "is-ok" : "is-stop"), v === "allow" ? "Allowed" : "Blocked"));
        }))) : null,
      h("section.card.sw-row", h("div", h("b", "Pictures"), h("p", s.images === "strip" ? "Taken out of requests, since a picture cannot be checked." : "Sent with requests as they are.")),
        h("span.chip" + (s.images === "strip" ? ".is-h" : ""), s.images === "strip" ? "Removed" : "Sent")),
      h("div.banner.info", icon("users"), h("div", h("b", "Need something changed?"),
        h("p", "Ask your admin. If a tool you need is blocked, or a word keeps getting swapped that is fine to send, they can change it for " + res.name + "."))))));
}
