// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* First run, steps two and three (step one is creating the account): "Which do you use?" and "Turn on".
   Also opened from the home screen's "Add an app" tile, with ?step=apps, to change the list later. */
import { get, post } from "../api.js";
import { h, clear, icon, loading, toast, copyButton, toggle } from "../ui.js";
import { plain } from "../wording.js";
import { productMark } from "../brand.js";

const ASKING_MS = 1500;
const TODAY_WORD = { sealed: "Sealed", watched: "Watched only", uncovered: "Not covered yet" };
/** The mode in one plain line, the same on the home screen. */
export const MODE_LINE = {
  observe: "Requests are sent as written. Receipts note what would have been swapped.",
  protect: "Private details are swapped before they leave, and nothing is refused.",
  enforce: "Private details are swapped, and what cannot be sealed is stopped."
};
const GROUPS = [["coding", "Coding tools"], ["chat", "Chat websites"], ["sdk", "Your own apps"]];

function listOf(items) {
  if (items.length < 2) { return items.join(""); }
  return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
}

/** One app's mark, the same on every screen: its real brand mark, bundled (brand.js). */
export function appMark(app, cls) {
  return productMark(app.id, app.name, ".app-mark" + (cls || ""));
}

export async function mount(root, ctx) {
  const onlyApps = ctx.query.get("step") === "apps";
  const page = h("div.page.narrow.wl-page.pb-welcome", loading());
  root.append(page);
  let data = await get("/api/apps");
  const chosen = new Set(data.chosen);
  const mac = /mac/i.test(navigator.platform || "") || /mac/i.test(navigator.userAgent || "");
  const computer = mac ? "your Mac" : "your computer";
  let busy = false, asking = false, problem = null;

  const steps = (n) => h("div.pb-auth-steps.wl-step", { "aria-label": "Step " + n + " of 3" },
    [1, 2, 3].map((i) => h("i" + (i <= n ? ".on" : ""))), h("span", "Step " + n + " of 3"));

  /* ---------- Step 2: which do you use? ---------- */
  function drawApps() {
    const note = h("p.note-line.wl-cert", { hidden: true }, icon("lock"), h("span"));
    const sync = () => {
      const sites = data.catalogue.filter((a) => a.kind === "chat" && chosen.has(a.id)).map((a) => a.name);
      note.hidden = !sites.length;
      note.lastChild.textContent = listOf(sites) + " in the browser need" + (sites.length === 1 ? "s" : "") +
        " ExtraTunnel's certificate, so " + computer + " asks for your password once.";
    };
    const tile = (a) => {
      const btn = h("button.wl-tile", { type: "button", "aria-pressed": String(chosen.has(a.id)), disabled: !data.can_change },
        appMark(a), h("span.wl-name", h("b", a.name), h("span.small.muted", (data.detected.includes(a.id) ? "Found here · " : "") + TODAY_WORD[a.today])),
        h("span.wl-tick", { "aria-hidden": "true" }, icon("check")));
      btn.title = a.says;
      btn.addEventListener("click", () => {
        if (chosen.has(a.id)) { chosen.delete(a.id); } else { chosen.add(a.id); }
        btn.setAttribute("aria-pressed", String(chosen.has(a.id)));
        sync();
      });
      return btn;
    };
    const next = h("button.btn", { type: "button" }, onlyApps ? "Save" : "Next");
    next.addEventListener("click", async () => {
      if (!data.can_change) { ctx.navigate(onlyApps ? "/switch" : "/welcome?step=on"); return; }
      next.disabled = true;
      try {
        const res = await post("/api/apps", { chosen: Array.from(chosen), done: true });
        data = { ...data, ...res };
        if (onlyApps || (res.status && res.status.on)) { ctx.navigate("/switch"); return; }
        drawOn();
      } catch (e) {
        toast(e.message, true);
        next.disabled = false;
      }
    });
    const watched = data.catalogue.filter((a) => a.today !== "sealed").map((a) => a.name + ": " + TODAY_WORD[a.today].toLowerCase());
    clear(page,
      onlyApps ? h("p.small", h("a", { href: "/switch" }, "← Back")) : steps(2),
      h("h1", "Which do you use?"),
      h("p.lead", data.detected.length ? "We ticked what we found on this computer. Tick anything else you use." : "Tick the AI tools you use. You can change this later."),
      GROUPS.map(([kind, title]) => {
        const list = data.catalogue.filter((a) => a.kind === kind);
        return h("section.wl-group", h("h2.lbl", title, h("span.dim.num", " · " + list.length)), h("div.wl-grid", list.map(tile)));
      }),
      note,
      watched.length ? h("p.small.muted.wl-honest", "Honest list of today's limits. " + watched.join(" · ") + ".") : null,
      data.can_change ? null : h("p.note-line", icon("lock"), h("span", "Only the owner of this ExtraTunnel can change this list.")),
      h("div.row.wl-actions", next));
    sync();
  }

  /* ---------- Step 3: turn on, then the done screen ---------- */
  async function turnOn() {
    busy = true; asking = false; problem = null;
    const t = setTimeout(() => { asking = true; drawOn(); }, ASKING_MS);
    drawOn();
    try {
      await post("/api/switch", { on: true, source: "web" });
    } catch (e) {
      problem = e.message;
    }
    clearTimeout(t);
    busy = false; asking = false;
    if (!ctx.alive()) { return; }
    data = { ...data, ...(await get("/api/apps")) };
    if (problem) { drawOn(); } else { drawDone(); }
  }

  function drawOn() {
    const s = data.status || {};
    if (s.on && !busy) { drawDone(); return; }
    const sw = toggle(!!busy, "Turn ExtraTunnel on", () => turnOn(), busy || !s.can_flip);
    sw.classList.add("sw-xl");
    const mode = (s.stance && s.stance.name) || "Protect", modeId = (s.stance && s.stance.id) || "protect";
    clear(page,
      steps(3),
      h("h1", "Turn on"),
      h("p.lead", "One switch for this computer. Your apps keep working as they do now."),
      h("div.card.wl-on" + (busy ? ".is-busy" : ""),
        h("div.wl-on-row", h("div", h("b.wl-on-state", busy ? (asking ? "Waiting for " + computer + "'s permission" : "Turning on") : "Off"),
          h("p.small.muted", busy && asking ? "If a password box has appeared, that is " + (mac ? "macOS" : "the computer") + " checking with you. Nothing changes until you answer."
            : "Mode: " + mode + ". " + MODE_LINE[modeId] + " An admin can change the mode.")), sw)),
      problem ? h("div.banner.warn", { role: "alert" }, icon("alert"), h("div", h("b", "It did not turn on"), h("p", plain(problem).text))) : null,
      s.can_flip ? null : h("p.note-line", icon("lock"), h("span", "Only the owner of this ExtraTunnel can turn it on.")),
      h("p.small", h("a", { href: "/welcome?step=apps", onclick: (e) => { e.preventDefault(); drawApps(); } }, "← Change your apps")));
  }

  function drawDone() {
    const s = data.status || {};
    const mine = data.apps.filter((a) => a.chosen);
    const on = mine.filter((a) => a.state === "protected").map((a) => a.name);
    const watched = mine.filter((a) => a.state === "watched").map((a) => a.name);
    const todo = (data.todo || []).slice();
    (s.unprotected || []).forEach((t) => todo.push({ app: t.tool, text: "Restart " + t.tool + " once", copy: null }));
    clear(page,
      h("div.wl-done",
        h("span.wl-done-mark", { "aria-hidden": "true" }, icon("shield")),
        h("h1", s.state === "on" || !todo.length ? "You're protected" : "Almost there"),
        h("p.lead", on.length ? "Protected now: " + listOf(on) + "." : "ExtraTunnel is on. Nothing you picked needed sealing yet."),
        watched.length ? h("p.muted", "Watched only: " + listOf(watched) + ". They are sent as written, and ExtraTunnel notes them.") : null,
        todo.length ? h("ul.wl-todo", todo.map((t) => h("li", icon("alert"), h("span", h("b", t.app + ". "), plain(t.text).text),
          t.copy ? copyButton(t.copy, "Copy the line") : null))) : null,
        h("div.row.wl-actions", h("a.btn", { href: "/switch" }, "Go to your home screen"))));
  }

  if (onlyApps) { drawApps(); }
  else if (ctx.query.get("step") === "on") { drawOn(); }
  else if (data.status && data.status.on && data.done) { drawDone(); }
  else { drawApps(); }
}
