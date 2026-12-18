// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Connect a tool: pick the tool, follow its exact steps (every line has a copy button), and keep the tokens tidy.
   This computer's own switch sits on top; how it works is at the bottom. */
import { get, post, del } from "../api.js";
import { h, clear, icon, banner, confirmDialog, openDialog, toast, busy, field, copyLine, copyText, timeEl, plural } from "../ui.js";
import { productMark } from "../brand.js";
import { plainText } from "../wording.js";

const PROFILES = [
  ["agent", "Agent", "For coding tools and agents. Ordinary code passes as it is."],
  ["chat", "Chat", "For writing and questions in plain language."],
  ["strict-agent", "Strict agent", "For agents, with tool results and files read word by word, like chat."]
];
const PROFILE_NAME = Object.fromEntries(PROFILES.map(([id, name]) => [id, name]));
const CARD = "4111 1111 1111 1111", SWAPPED = "⟦CARD_1⟧";

/* The same card number at each of the three steps: real on the way in, swapped on the way out. */
function howItWorks() {
  const step = (n, iconName, title, text, pass) => h("li.how-step",
    h("span.how-node", { "aria-hidden": "true" }, icon(iconName)),
    h("b", h("span.dim", n + " "), title), h("p", text), pass || null);
  return h("section.card.how-card", { "aria-label": "How it works" },
    h("ol.how",
      step(1, "device", "You use AI as usual", "ChatGPT, Claude Code, or any app you connect.",
        h("span.how-pass", h("span.sr", "You write "), h("mark.raw", { title: "What you wrote. It stays on this device." }, CARD))),
      step(2, "shield", "ExtraTunnel swaps private details", "On this device, before anything leaves.",
        h("span.how-pass", h("span.sr", "The AI gets "), h("mark.h", { title: "What the AI gets instead." }, SWAPPED))),
      step(3, "chat", "The AI never sees them", "Its answer comes back with your details put back.")));
}

/* The tools, in the order people reach for them. mark: a brand key for productMark, or an icon name. */
const TOOLS = [
  { id: "claude", name: "Claude Code", sub: "Terminal agent", brand: "claude-code" },
  { id: "openai", name: "OpenAI-compatible", sub: "Cursor, Codex, any base URL", brand: "openai" },
  { id: "anthropic", name: "Anthropic SDK", sub: "Your own app", brand: "anthropic" },
  { id: "browser", name: "Browser extension", sub: "ChatGPT, Claude, Gemini", brand: "google chrome" },
  { id: "mcp", name: "Data tools (MCP)", sub: "Ask about files", ico: "table" },
  { id: "phone", name: "Phone or tablet", sub: "Home-screen app", ico: "phone" },
  { id: "cli", name: "This computer", sub: "From the terminal", ico: "code" }
];
const NEEDS_TOKEN = new Set(["claude", "openai", "anthropic", "browser"]);

export async function mount(root, ctx) {
  const origin = location.origin;
  const local = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname);
  let tokens = [], tokensError = null;
  let fresh = null;                                    // the token just created; shown once, kept only in this tab
  let tool = TOOLS.some((t) => t.id === ctx.query.get("tool")) ? ctx.query.get("tool") : "claude";
  let status = null;
  const tokensBox = h("div.stack.tight");
  const tokCount = h("span.small.muted");
  const picker = h("div.pb-tools", { role: "tablist", "aria-label": "Which tool" });
  const detail = h("div.pb-tool-detail", { role: "tabpanel", "aria-live": "polite" });
  const lbl = (text) => h("div.lbl", text);

  /* ---------- Tokens ---------- */
  function tokenList() {
    if (tokensError) { return banner("warn", "alert", "Your tokens could not be loaded", tokensError); }
    if (!tokens.length) {
      return h("div.pb-empty", icon("key"), h("div", h("b", "No tokens yet"),
        h("p", "A token is a private pass for one app. Make one, paste it where the app asks for an API key, and turn it off any time.")));
    }
    return h("ul.pb-toks", tokens.map((t) => {
      const name = plainText(t.name);
      const off = h("button.btn.quiet.xs", { type: "button", "aria-label": "Turn off the token for " + name }, icon("x"), "Turn off");
      off.addEventListener("click", async () => {
        const yes = await confirmDialog({ title: "Turn this token off?", yes: "Turn it off", danger: true,
          text: "Any app still using “" + name + "” stops working straight away. This cannot be undone." });
        if (!yes) { return; }
        busy(off, async () => {
          await del("/api/tokens/" + t.id);
          tokens = tokens.filter((x) => x.id !== t.id);
          if (fresh && fresh.id === t.id) { fresh = null; }
          drawTokens(); drawDetail();
          toast("Token turned off");
        });
      });
      return h("li.pb-tok" + (fresh && fresh.id === t.id ? ".is-new" : ""),
        h("span.pb-tok-ico", icon("key")),
        h("div.pb-tok-main", h("b", name),
          h("span.small.muted", h("span.mono", t.prefix + "…"), " · made ", timeEl(t.created))),
        h("span.chip", (PROFILE_NAME[t.profile] || t.profile)),
        h("span.small.pb-tok-used" + (t.last_used ? "" : ".muted"), t.last_used ? ["Used ", timeEl(t.last_used)] : "Never used"),
        off);
    }));
  }
  function drawTokens() {
    tokCount.textContent = tokens.length ? plural(tokens.length, "token") + " in use" : "";
    clear(tokensBox,
      fresh ? h("div.once", { role: "status" },
        h("b", "Copy this token now. It is shown only once."),
        copyLine(fresh.token, { wrap: true, label: "Copy token" }),
        h("p.small", "“" + fresh.name + "”. The steps above already include it.")) : null,
      tokenList());
  }

  /* ---------- One tool's exact steps ---------- */
  const step = (title, ...body) => h("li.pb-step", h("div.pb-step-body", h("b", title), body));
  function tokenStep() {
    if (fresh) { return step("Your token is filled in below", h("p.small.muted", "“" + fresh.name + "”, made just now. It is shown once, so save it in the app now.")); }
    return step("Make a token for this app", h("p.small.muted", "The lines below show YOUR_TOKEN until you do. Then each one is ready to copy."),
      h("div.row", h("button.btn.sm", { type: "button", onclick: addApp }, icon("plus"), "Create a token")));
  }
  function steps() {
    const tok = fresh ? fresh.token : "YOUR_TOKEN";
    const base = origin + "/t/" + tok;
    if (tool === "claude") {
      return [tokenStep(),
        step("Start Claude Code through this device", lbl("Mac and Linux"), copyLine("ANTHROPIC_BASE_URL=" + base + " claude"),
          lbl("Windows (PowerShell)"), copyLine('$env:ANTHROPIC_BASE_URL="' + base + '"; claude')),
        step("Check it worked", h("p.small.muted", "Ask Claude anything. The request shows up on ", h("a", { href: "/live" }, "Live"), " with what was swapped."))];
    }
    if (tool === "openai") {
      return [tokenStep(),
        step("Set the base URL and key in the app", h("p.small.muted", "Any app that lets you set a base URL works. The AI service's real key stays on this device."),
          lbl("Base URL"), copyLine(base + "/v1"), lbl("API key"), copyLine(tok)),
        step("Or in code", h("details.more", h("summary", "Python example"),
          copyLine('from openai import OpenAI\n\nclient = OpenAI(\n    base_url="' + base + '/v1",\n    api_key="' + tok + '",\n)', { block: true })))];
    }
    if (tool === "anthropic") {
      return [tokenStep(),
        step("Point the SDK at this device", h("p.small.muted", "Instead of straight at the AI service."), lbl("Base URL"), copyLine(base)),
        step("Example", h("details.more", h("summary", "Python example"),
          copyLine('from anthropic import Anthropic\n\nclient = Anthropic(\n    base_url="' + base + '",\n    api_key="' + tok + '",\n)', { block: true })))];
    }
    if (tool === "browser") {
      return [tokenStep(),
        step("Open the extension's settings on the other computer", h("p.small.muted", "For ChatGPT, Claude and Gemini in a browser there. Paste these two values."),
          lbl("Address"), copyLine(origin), lbl("Token"), copyLine(tok))];
    }
    if (tool === "mcp") {
      return [step("Run it on the computer that holds the files", h("p.small.muted", "An agent can ask about files in a folder without ever being handed a real row."),
        copyLine("extratunnel mcp --root ~/data")),
      step("Or add it to an MCP settings file", h("details.more", h("summary", "Settings entry"),
        copyLine('{\n  "mcpServers": {\n    "extratunnel": {\n      "command": "extratunnel",\n      "args": ["mcp", "--root", "~/data"]\n    }\n  }\n}', { block: true })))];
    }
    if (tool === "phone") {
      if (local) { return [h("div.pb-empty", icon("phone"), h("div", h("b", "Not in this version yet"), h("p", "ExtraTunnel covers this computer. A phone needs its own set-up, coming later.")))]; }
      return [step("Open this address in the phone's browser and sign in", copyLine(origin)),
        step("Add it to the home screen", h("ul.plain.small",
          h("li", "iPhone or iPad: tap Share, then Add to Home Screen."),
          h("li", "Android: open the browser menu, then Install app or Add to Home screen.")))];
    }
    return [step("Start ExtraTunnel and connect everything", copyLine("extratunnel up")),
      step("Disconnect and put this computer back as it was", copyLine("extratunnel down")),
      step("On another work computer: stop AI that skips ExtraTunnel",
        copyLine("extratunnel guard on" + (/^https?:\/\/(127\.0\.0\.1|localhost):8787$/.test(origin) ? "" : " --gateway " + origin)),
        h("p.small.muted", "To undo it: ", h("code", "extratunnel guard off")))];
  }
  const markOf = (t, cls) => t.brand ? productMark(t.brand, t.name, ".conn-mark" + (cls || "")) : h("span.conn-mark.pb-ico-mark" + (cls || ""), icon(t.ico));
  function drawPicker() {
    clear(picker, TOOLS.map((t) => h("button.dep-tile.pb-tool", { type: "button", role: "tab", "aria-selected": String(t.id === tool), "aria-pressed": String(t.id === tool),
      onclick: () => { tool = t.id; drawPicker(); drawDetail(); } }, markOf(t), h("span.pb-tool-txt", h("b", t.name), h("span", t.sub)))));
  }
  function drawDetail() {
    const t = TOOLS.find((x) => x.id === tool);
    clear(detail, h("div.pb-tool-head", markOf(t, ".pb-lg"), h("div", h("h3", t.name), h("p.small.muted", t.sub))),
      local && NEEDS_TOKEN.has(tool) ? h("p.note-line", icon("info"), h("span", "You opened ExtraTunnel on this computer itself, so these addresses work here only. Another computer needs this one's address on your network.")) : null,
      h("ol.pb-steps", steps()));
  }

  /* ---------- Create a token: a name, one button, and the token shown once ---------- */
  function addApp() {
    const t = TOOLS.find((x) => x.id === tool);
    const name = h("input", { type: "text", placeholder: "For example: " + (NEEDS_TOKEN.has(tool) ? t.name : "Claude Code") + " on my laptop", maxLength: 60 });
    const choice = h("div.choice", { role: "radiogroup", "aria-label": "How its requests are read" }, PROFILES.map(([id, label, text]) =>
      h("label", h("input", { type: "radio", name: "profile", value: id, checked: id === "agent" }), h("span", h("b", label), text))));
    const msg = h("p.form-msg", { hidden: true });
    const create = h("button.btn.sm", { type: "submit" }, icon("plus"), "Create its token");
    const form = h("form.form", field("What is it for?", name),
      h("details.more", h("summary", "How its requests are read"),
        h("p.small.muted", "Which details are swapped is your choice under What to protect. This only sets how the app's requests are read. Agent suits most apps."), choice),
      msg, h("div.row.end", create));
    const dlg = openDialog({ title: "Create a token", body: form, small: true });
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      busy(create, async () => {
        const profile = form.querySelector("input[name=profile]:checked").value;
        const res = await post("/api/tokens", { name: name.value.trim() || "My app", profile });
        fresh = res;
        tokens.unshift({ id: res.id, name: res.name, prefix: res.prefix, profile: res.profile, created: Math.floor(Date.now() / 1000), last_used: null });
        drawTokens(); drawDetail();
        const done = h("button.btn.sm", { type: "button", onclick: () => dlg.close() }, "Done");
        clear(dlg.body, h("div.once", { role: "status" },
          h("b", "Copy this token now. It is shown only once."),
          copyLine(res.token, { wrap: true, label: "Copy token" })),
        h("p.small.muted", "Paste it into the app where it asks for an API key. The steps on this page now have it filled in."),
        h("div.row.end", done));
        done.focus();
        dlg.el.addEventListener("close", () => detail.scrollIntoView({ block: "nearest" }), { once: true });
      }, msg);
    });
    name.focus();
  }

  const thisState = h("div.cn-act");
  function drawThis() {
    const on = status && status.on;
    clear(thisState, on ? h("span.verdict.pass", icon("check"), "Connected") : null,
      h("a.btn.sm" + (on ? ".quiet" : ""), { href: "/switch" }, on ? "See what is covered" : "Connect this computer"));
  }

  const page = h("div.page.cn.pb-connect",
    h("div.page-head", h("div", h("h1", "Connect a tool"),
      h("p", "Put any AI tool behind ExtraTunnel. Pick it, follow the steps, copy the lines. Private details stay with you.")),
    h("div.row", h("button.btn.sm", { type: "button", onclick: addApp }, icon("plus"), "Create a token"))),
    h("div.card.cn-way.pb-this",
      h("div.cn-way-top", h("span.sw-ico", icon("device")),
        h("div.grow", h("h3", "This computer"), h("p", "One switch covers the AI apps and chat sites here. No token needed.")), thisState)),
    h("section.card.pb-pick", { "aria-labelledby": "pb-pick-h" },
      h("div", h("h2", { id: "pb-pick-h" }, "Which tool?"), h("p.muted.small", "Exact steps for each one. Every line has a copy button.")),
      h("div.pb-pick-grid", picker, detail)),
    h("section.card.stack", { "aria-labelledby": "pb-tok-h" },
      h("div.row.between", h("div", h("h2", { id: "pb-tok-h" }, "Tokens"), h("p.muted.small", "One per app. Turning one off stops that app at once and leaves the rest alone.")),
        h("div.row", tokCount, h("button.btn.sm.quiet", { type: "button", onclick: addApp }, icon("plus"), "Create a token"))),
      tokensBox),
    h("h2.cn-title", "How it works"),
    howItWorks());
  root.append(page);

  drawThis();
  drawPicker();
  drawDetail();
  drawTokens();
  const [st, tk] = await Promise.all([get("/api/switch").catch(() => null), get("/api/tokens").catch((e) => ({ error: e.message }))]);
  if (!ctx.alive()) { return; }
  status = st;
  if (tk.error) { tokensError = tk.error; } else { tokens = tk.tokens || []; }
  drawThis();
  drawTokens();
}
