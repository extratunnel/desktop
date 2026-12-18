// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Deploy: put ExtraTunnel on a group's laptops through the device management the company already runs.
   Owners and managers; a manager sees only the groups they manage. */
import { get, post, del } from "../api.js";
import { h, clear, banner, empty, field, busy, toast, copyLine, icon, timeEl, fmtFull, confirmDialog, plural } from "../ui.js";
import { productMark } from "../brand.js";

/* The files /api/connectors/deploy/{group}/{kind} makes. Each script or profile download carries a fresh group code. */
const FILES = {
  mobileconfig: "macOS profile (.mobileconfig)",
  sh: "Mac join script (.sh)",
  ps1: "Windows join script (.ps1)",
  extension: "Browser extension policy (.json)"
};

/* id: the product name as a slug (the Connectors tiles link here with ?tool=<id>). mark: the name brand.js knows. */
const TOOLS = [
  { id: "jamf", name: "Jamf", mark: "Jamf", files: ["mobileconfig", "sh"], steps: [
    "In Jamf Pro, open Computers › Configuration Profiles › Upload and upload the macOS profile.",
    "On the profile's Scope tab, add the computers or smart group for {g}, then Save. Jamf fills in $EMAIL for each Mac.",
    "Add the join script under Settings › Computer management › Scripts.",
    "Make a Policy with that script (trigger: Recurring Check-in, once per computer) and scope it to the same group. The script reads the email from the profile; you can also put it in Parameter 4.",
    "Try it on one Mac first, then widen the scope."] },
  { id: "microsoft-intune", name: "Microsoft Intune", mark: "Microsoft Intune", files: ["mobileconfig", "sh", "ps1", "extension"], steps: [
    "Macs: Devices › macOS › Configuration › Create › Templates › Custom, upload the macOS profile. Replace $EMAIL with {{mail}} first.",
    "Macs: Devices › macOS › Shell scripts › Add, upload the join script, run it as the signed-in user.",
    "Windows: Devices › Scripts and remediations › Platform scripts › Add, upload the PowerShell script, run it with the signed-in credentials.",
    "Browsers: add the extension policy with a Settings catalog profile for Chrome or Edge.",
    "Assign each one to the Entra group for {g}. Try one laptop first."] },
  { id: "kandji", name: "Kandji", mark: "Kandji", files: ["mobileconfig", "sh"], steps: [
    "In Kandji, open Library › Add new › Custom Profile and upload the macOS profile. Kandji fills in $EMAIL.",
    "Library › Add new › Custom Script: paste the join script, set it to run once per device.",
    "Assign both to the Blueprint your {g} Macs use.",
    "Check one Mac, then let the rest pick it up on their next check-in."] },
  { id: "mosyle", name: "Mosyle", mark: "Mosyle", files: ["mobileconfig", "sh"], steps: [
    "In Mosyle, open Management › Custom Profiles › Add new profile and upload the macOS profile. Replace $EMAIL with %Email% first.",
    "Management › Custom Commands › Add new command: paste the join script, run it once, as the signed-in user.",
    "Assign both to the device group for {g}.",
    "Check one Mac first."] },
  { id: "workspace-one", name: "Workspace ONE", mark: "Workspace ONE", files: ["mobileconfig", "sh", "ps1"], steps: [
    "In Workspace ONE UEM, open Resources › Profiles & Baselines › Profiles › Add › Upload Profile (macOS). Replace $EMAIL with {EmailAddress} first.",
    "Resources › Scripts › Add › macOS: paste the join script, run it as the current user.",
    "For Windows laptops, add the PowerShell script the same way under Add › Windows.",
    "Assign everything to the smart group for {g}. Try one laptop first."] },
  { id: "addigy", name: "Addigy", mark: "Addigy", files: ["mobileconfig", "sh"], steps: [
    "In Addigy, open Catalog › MDM Configurations › New › Custom Profile and upload the macOS profile.",
    "Catalog › Custom Software › New: add the join script as the installation script.",
    "Add both to the Policy your {g} Macs are in.",
    "Pass the person's work email to the script (first argument or ET_EMAIL), since Addigy has no email variable for the profile.",
    "Check one Mac first."] },
  { id: "mac", name: "Script (Mac)", mark: "Apple", untested: "Not yet tested on a real managed Mac", files: ["sh"], steps: [
    "Install ExtraTunnel on the Mac.",
    "Run the join script as the person who uses the Mac (not with sudo): sh extratunnel-join-….sh name@example.com",
    "The Mac shows up under Laptops joined below within a minute."] },
  { id: "windows", name: "Script (Windows)", mark: "Windows", untested: "Not yet tested on a real Windows fleet", files: ["ps1"], steps: [
    "Install ExtraTunnel on the laptop.",
    "Open PowerShell as the person who uses it and run the script. It takes their work account's email, or -Email name@example.com.",
    "If PowerShell blocks it, run it with: powershell -ExecutionPolicy Bypass -File extratunnel-join-….ps1",
    "The laptop shows up under Laptops joined below within a minute."] },
  { id: "browser", name: "Browser policy (Chrome/Edge)", mark: "Google Chrome", untested: "Not yet tested in a real Chrome or Edge rollout", files: ["extension"], steps: [
    "Download the extension policy. It holds the gateway address and locks the extension on.",
    "In Google Admin (Chrome) or Intune / Group Policy (Edge), force-install the ExtraTunnel extension and paste the policy as its managed settings.",
    "Each person adds their own token from their Connect page; the policy never holds one.",
    "Open a browser on one laptop and check the extension shows as managed."] }
];

const fmtDay = (s) => new Date(s * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });

function stepHead(n, title, text) {
  return h("div.dep-head", h("span.dep-num", String(n)), h("div", h("h2", title), text ? h("p.muted.small", text) : null));
}

/* ---------- 1. the group and its enrollment code ---------- */
function groupCard(st, redraw) {
  const grp = h("select.group-select", { "aria-label": "Group" }, st.groups.map((g) => h("option", { value: g.id, selected: g.id === st.gid }, g.name)));
  grp.addEventListener("change", () => { st.gid = grp.value; st.fresh = null; redraw(); });
  const consoleUrl = h("input", { type: "url", value: st.console, spellcheck: "false", autocapitalize: "none" });
  consoleUrl.addEventListener("change", () => { st.console = consoleUrl.value.trim() || location.origin; redraw(); });
  const codeBox = h("div.stack.tight", { "aria-live": "polite" });
  const make = h("button.btn.sm", { type: "button" }, icon("key"), "Make a new code");
  make.addEventListener("click", () => busy(make, async () => {
    st.fresh = await post("/api/connectors/deploy/" + encodeURIComponent(st.gid) + "/code");
    drawCode();
  }));
  async function drawCode() {
    if (st.fresh) {
      clear(codeBox, h("div.once", { role: "status" },
        h("b", "Enrollment code for " + st.fresh.group + ". Copy it now: it is shown once."),
        h("div.small.muted", "Works for any number of laptops until " + fmtDay(st.fresh.expires) + " (" + st.fresh.days + " days)."),
        copyLine(st.fresh.code, { wrap: true, label: "Copy code" }),
        h("div.small.muted", "Or on a laptop, run"),
        copyLine("extratunnel join " + st.console + " " + st.fresh.code + " --email name@example.com", { wrap: true, label: "Copy command" })));
      return;
    }
    try {
      const c = await get("/api/connectors/deploy/" + encodeURIComponent(st.gid) + "/codes");
      clear(codeBox, c.latest
        ? h("p.small", plural(c.active, "code is", "codes are") + " live for this group. The newest was made ", timeEl(c.latest.created),
          " and runs out " + fmtDay(c.latest.expires) + ". Codes are stored scrambled, so make a new one to see it.")
        : h("p.small.muted", "No live code for this group yet. Make one, or download a file in step 2: each download carries its own code."));
    } catch (e) { clear(codeBox, h("p.small.muted", e.message)); }
  }
  drawCode();
  return h("section.card.stack", stepHead(1, "Pick a group", "Laptops that join with this group's code follow its rules. People are matched by their work email."),
    h("div.grid.c2", field("Group", grp), field("Console address", consoleUrl, "how laptops reach this console")),
    h("div.dep-code", h("div.row.between", h("b", "Enrollment code"), make), codeBox));
}

/* ---------- 2. the tool ---------- */
function toolCard(st, pick) {
  const tiles = TOOLS.map((t) => h("button.dep-tile", { type: "button", "aria-pressed": String(t.id === st.tool), onclick: () => pick(t.id) },
    productMark(null, t.mark, ".conn-mark"), h("span", t.name)));
  const tool = TOOLS.find((t) => t.id === st.tool);
  const gname = (st.groups.find((g) => g.id === st.gid) || {}).name || "the group";
  let detail = h("p.muted.small", "Pick one to see the files and steps for it.");
  if (tool) {
    const q = "?console=" + encodeURIComponent(st.console);
    const base = "/api/connectors/deploy/" + encodeURIComponent(st.gid) + "/";
    detail = h("div.dep-detail.stack",
      h("div.row.between", h("div.row", productMark(null, tool.mark, ".conn-mark"), h("h3", tool.name)),
        h("span.chip.is-raw", icon("alert"), tool.untested || "Not yet tested in a real " + tool.name)),
      h("div.row.wrap", tool.files.map((k) => h("a.btn.sm" + (k === tool.files[0] ? "" : ".quiet"), { href: base + k + q, download: "" }, icon("down"), FILES[k]))),
      h("ol.dep-steps", tool.steps.map((s) => h("li", s.replace("{g}", gname)))),
      h("p.dim.small", "Files are for " + gname + ". Each profile or script download carries a new code, valid 30 days."));
  }
  return h("section.card.stack", stepHead(2, "Pick how you roll it out", "Use the device management you already run, or a script for a few laptops."),
    h("div.dep-tiles", { role: "group", "aria-label": "Roll-out tool" }, tiles), detail);
}

/* ---------- 3. the laptops ---------- */
async function laptopsCard(st) {
  const box = h("section.card.stack", stepHead(3, "Laptops joined", "Every laptop enrolled with a code you can see. Revoking one stops it getting rules and sending activity."));
  try {
    const [dev, team] = await Promise.all([get("/api/fleet/devices"), get("/api/team")]);
    const people = new Map(team.people.map((p) => [p.id, p]));
    const groupName = (gid) => (team.groups.find((g) => g.id === gid) || {}).name || "Company default";
    const rows = dev.devices.slice().sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0)).map((d) => {
      const p = people.get(d.user_id) || {};
      const revoke = h("button.btn.sm.quiet", { type: "button" }, "Revoke");
      revoke.addEventListener("click", async () => {
        if (await confirmDialog({ title: "Revoke " + d.name + "?", text: "It stops getting rules and sending activity. It can join again with a new code.", yes: "Revoke", danger: true })) {
          busy(revoke, async () => { await del("/api/fleet/devices/" + d.id); toast(d.name + " revoked"); revoke.closest("tr").remove(); });
        }
      });
      return h("tr", h("td", h("b", d.name)), h("td", p.name || d.email || "Unknown", d.email && p.name ? h("div.small.muted", d.email) : null),
        h("td.small", groupName(p.group_id)), h("td.small", d.last_seen ? timeEl(d.last_seen) : h("span.muted", "Not yet")),
        h("td.small", { title: fmtFull(d.created) }, fmtDay(d.created)), h("td.r", revoke));
    });
    box.append(rows.length
      ? h("div.tbl-wrap.scroll-x", h("table.tbl.dep-tbl", h("thead", h("tr", ["Laptop", "Person", "Group", "Last seen", "Joined", ""].map((t) => h("th", t)))), h("tbody", rows)))
      : empty("device", "No laptops yet", "Laptops show up here once the profile and script have run, or someone pastes a code."));
  } catch (e) {
    box.append(banner("warn", "alert", "Laptops could not be loaded", e.message));
  }
  return box;
}

export async function mount(root, ctx) {
  const box = h("div.stack");
  root.append(h("div.page", h("div.page-head", h("div", h("h1", "Deploy to your team"),
    h("p", "Three steps: a group, the tool you roll out with, and the laptops that joined."))), box));
  let data;
  try { data = await get("/api/connectors"); } catch (e) { clear(box, banner("warn", "alert", "Deploy could not be loaded", e.message)); return; }
  if (!data.groups.length) {
    clear(box, empty("users", "No group to deploy to", "Ask an owner to make you a manager of a group first."));
    return;
  }
  const q = ctx.query;
  const st = { groups: data.groups, gid: data.groups.some((g) => g.id === q.get("group")) ? q.get("group") : data.groups[0].id,
    tool: TOOLS.some((t) => t.id === q.get("tool")) ? q.get("tool") : null, console: location.origin, fresh: null };
  const one = h("div"), two = h("div"), three = h("div");
  function sync() {
    const u = new URLSearchParams();
    if (st.gid !== data.groups[0].id) { u.set("group", st.gid); }
    if (st.tool) { u.set("tool", st.tool); }
    history.replaceState(null, "", "/deploy" + (u.toString() ? "?" + u : ""));
  }
  const drawTwo = () => clear(two, toolCard(st, (id) => { st.tool = id; sync(); drawTwo(); }));
  function redraw() { sync(); clear(one, groupCard(st, redraw)); drawTwo(); }
  redraw();
  clear(box, one, two, three);
  clear(three, await laptopsCard(st));
  if (st.tool) { requestAnimationFrame(() => two.scrollIntoView({ block: "start" })); }
}
