// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Guide: how ExtraTunnel works and how to use it, in plain words, with real pictures of the app and of the
   ExtraTunnel key. Each picture has orange numbers; the steps beside it use the same numbers.
   Two tabs: "Start here" (the app) and "Your key" (/guide#key, also opened from the i on the key's card).
   Pictures: assets/guide/*.png, made by scripts/make_guide_images.py from real screenshots. */
import { h, clear, icon } from "../ui.js";

const IMG = "/assets/guide/";

const START = [
  { title: "What ExtraTunnel does", lead: "You keep using ChatGPT, Claude, Cursor, Copilot and the rest, exactly as today. Before anything leaves your computer, ExtraTunnel swaps private details for look-alike stand-ins, so the AI never sees the real ones. When the answer comes back, the real details are put back in. Every request gets a receipt you can check later.",
    points: [["Nothing changes in how you work", "Same apps, same accounts, same AI bills. One switch."],
      ["The AI sees stand-ins", "A customer called Dana Whitfield is sent as Rohan Malhotra. A card number is sent as a different card number."],
      ["You can prove it", "A numbered, signed receipt for every request. Counts only, never your text."]] },
  { title: "Set up in three steps", img: "app-setup.png", alt: "The first-run screen with the switch and the list of AI tools",
    steps: [["Turn on the switch", "Top left, under the ExtraTunnel name. Green means your AI requests now go through the tunnel."],
      ["Tick the AI tools you use", "We tick what we found on this computer. Add anything else. Watched only means we can see it but not change it yet."],
      ["Press Next", "Then follow the last screen. It takes about a minute."]] },
  { title: "Devices: everything in one tunnel", img: "app-devices.png", alt: "The Devices page with this computer, the key and Add a phone",
    steps: [["This computer", "It runs the tunnel. The numbers are today's: sealed, kept here, blocked."],
      ["Your ExtraTunnel key", "The small hardware key on USB-C. It signs every receipt. The i on the card opens its guide."],
      ["Pair key, or Stop using the key", "Pair it once. On another laptop, sign in and press Use this key here."],
      ["Add a phone", "Scan a code with the phone app, and the phone's AI apps go through this computer too."]] },
  { title: "Activity: what went through", img: "app-activity.png", alt: "The Activity page with totals, charts and breakdowns",
    steps: [["Today at a glance", "Requests sent, details kept on this computer, requests stopped, and how much data left."],
      ["Hour by hour", "When you used AI, and when something was stopped. Point at a bar to read it."],
      ["Where it went", "By AI service, by app, and which kinds of detail were kept back, such as names or emails."]] },
  { title: "Receipts: proof for every request", img: "app-receipts.png", alt: "The Receipts page with totals, Verify the log and the list",
    steps: [["The totals", "How many receipts, how many passed, how many were stopped."],
      ["Verify the log", "Checks that no receipt was changed or removed. Your security team can run the same check on their own."],
      ["Every receipt", "Newest first. Open one to see what was kept back and its signature. It never holds your text."]] },
  { title: "Connect a tool", img: "app-connect.png", alt: "The Connect a tool page with the tool list and the steps",
    steps: [["Connect this computer", "The easy way: one switch for the AI apps and chat sites on this computer."],
      ["Or pick a tool", "For terminal tools and your own code: Claude Code, OpenAI-compatible tools, SDKs, the browser extension and more."],
      ["Copy the lines", "Each step has a Copy button. Paste, run, and the tool's requests go through ExtraTunnel."]] },
  { title: "Settings: choose what to protect", img: "app-settings.png", alt: "The Settings page with the protection slider",
    steps: [["The sections", "Account, Protection, AI services, People, the company console and Advanced."],
      ["What to protect", "Slide from Essentials (passwords, cards, ID numbers) to Everything. The more you protect, the more the AI has to guess, so pick what fits your work."]] },
];

const KEY = [
  { title: "What the key is for", lead: "The ExtraTunnel key is a small screen on a USB-C cable. Think of it as the key to a safe: the app does the work, and the key holds the one thing that proves the work was done right.",
    points: [["It signs every receipt", "The signing key is made inside the key and never leaves it. A receipt signed by it cannot be faked by software on the laptop."],
      ["Nothing leaves without it", "Unplugged, locked, or disconnected: the laptop sends no AI request at all."],
      ["You stay in charge", "Risky requests wait for you to hold Allow on the key. A kill switch stops everything at once."],
      ["You see it happen", "Real details on the left, what the AI sees on the right, live."]] },
  { title: "Set up your key in five steps", steps: [
      ["Plug it in", "Use a USB-C cable that carries data (a MacBook charger cable works; many earbud cables do not)."],
      ["Choose a PIN on the key", "Four digits, typed twice. The digits are in a new place every time, so smudges give nothing away."],
      ["Open Devices in this app", "On the ExtraTunnel key card, press Pair key. Three words appear here."],
      ["Check the words, then hold", "The key shows three words too. If they match, hold Hold if they match on the key for one second."],
      ["Done", "The key welcomes you by name. From now on every receipt is signed on it."]] },
  { title: "Unlocking", img: "key-unlock.png", alt: "The PIN pad on the key",
    steps: [["Tap your PIN", "The numbers move every time you unlock."],
      ["Four dots", "They fill as you type. Five wrong PINs erase the key, so nobody can guess it."]] },
  { title: "The live screen", img: "key-live.png", alt: "The key's live screen with real values left and stand-ins right",
    steps: [["On your laptop", "The real details, partly hidden on the screen. They never leave your computer."],
      ["The tunnel", "Each request flies through the ExtraTunnel mark. It flashes green as it is sealed."],
      ["What the AI sees", "The stand-ins that actually went out."],
      ["Tap a row", "Opens that request's signed receipt."]] },
  { title: "Getting around the key", img: "key-bar.png", alt: "The key's top bar",
    steps: [["The menu", "Tap the mark at top left to jump to any page."],
      ["Tunnel status", "Green: on. Red border and text: the kill switch is on."],
      ["Which page", "Swipe left and right, or press the button once, to move between pages."],
      ["Lock", "Tap the padlock to lock now. It also locks itself when you walk away."]] },
  { title: "The menu", img: "key-menu.png", alt: "The key's menu with eight pages",
    steps: [["Eight pages", "Live, Insights, Receipts, Account, Connection, Key, Settings and About. Tap one to go there."]] },
  { title: "Insights", img: "key-insights.png", alt: "The key's Insights page",
    steps: [["The ring", "How much of your AI use had private details in it."],
      ["By kind", "Names, emails, secrets and the rest, with counts."],
      ["More below", "Swipe up for Activity, AI apps and a Summary."]] },
  { title: "A receipt", img: "key-receipt.png", alt: "A receipt opened on the key",
    steps: [["Number and result", "Each request gets the next number. Sent sealed, or blocked."],
      ["What it records", "Which app, what kinds of detail were sealed, how much left, and the link to the receipt before it."],
      ["Signed on this key", "Proof the key itself signed it. Tap anywhere to close."]] },
  { title: "Connect and disconnect", img: "key-connection.png", alt: "The key's Connection page",
    steps: [["Who it is connected to", "The laptop's name, and whether it is signing."],
      ["Disconnect or Connect", "Needs your PIN. While disconnected the key signs nothing, so the laptop sends nothing to any AI."]] },
  { title: "Your key's identity", img: "key-key.png", alt: "The key's Key page",
    steps: [["The key ID", "Partly hidden, like a card number."],
      ["The i button", "Tap it and type your PIN to see the whole key for 20 seconds."]] },
  { title: "Settings on the key", img: "key-settings.png", alt: "The key's Settings page",
    steps: [["Make it yours", "Theme (Dark, Light, Midnight), the look of the live screen (Split, Loop, Focus, Minimal), brightness, when it locks, flip the screen, how much of a real value it shows, change PIN, erase the key. Swipe up for more."]] },
  { title: "When the key asks you", lead: "Two things make the key ask before a request leaves: an AI app it has not seen on this laptop before, and a single request with more than 50 private details (a whole customer file, say).",
    points: [["To allow", "Hold the green Hold to allow area for one second. A quick tap is not enough, so nothing is allowed by accident."],
      ["To refuse", "Tap Block, or press the button on the side. If you do nothing for 30 seconds, it is refused."],
      ["Either way", "A signed receipt records what happened."]] },
  { title: "Kill switch and locking", points: [
      ["Kill switch", "Hold the button on the side for 3 seconds. A red bar fills, then every AI request from the laptop stops. Hold again to turn it off."],
      ["Lock", "Tap the padlock, or walk away: it locks after the time you chose in Settings. Unplugging also locks it."],
      ["Use it on another laptop", "Install ExtraTunnel, sign in with the same account, plug in the key, unlock it, then press Use this key here on the Devices page."]] },
  { title: "If something goes wrong", points: [
      ["The app says plug in your key", "Check the cable carries data, and that the key is unlocked."],
      ["You forgot the PIN", "Five wrong tries erase the key. Set it up again and pair it again. Old receipts stay valid."],
      ["Nothing is sending", "Look for a red border on the key (kill switch) or Disconnected at the top (Connection page)."]] },
];

function section(s, i) {
  const steps = s.steps ? h("ol.gd-steps", s.steps.map(([b, t], n) => h("li", h("span.gd-num", String(n + 1)), h("div", h("b", b), h("p", t))))) : null;
  const points = s.points ? h("div.gd-points", s.points.map(([b, t]) => h("div.gd-point", h("b", b), h("p", t)))) : null;
  const pic = s.img ? h("figure.gd-pic", h("img", { src: IMG + s.img, alt: s.alt || s.title, loading: "lazy" })) : null;
  return h("section.gd-sec", { id: "g" + i }, h("h2", s.title), s.lead ? h("p.gd-lead", s.lead) : null, pic, steps, points);
}

export async function mount(root) {
  const page = h("div.page.gd-page");
  root.append(page);
  const body = h("div.gd-body");
  const tabs = h("div.gd-tabs", { role: "tablist" });

  function show(which) {
    const list = which === "key" ? KEY : START;
    clear(tabs,
      h("a.gd-tab" + (which === "start" ? ".on" : ""), { href: "/guide", role: "tab" }, icon("book"), "Start here"),
      h("a.gd-tab" + (which === "key" ? ".on" : ""), { href: "/guide#key", role: "tab" }, icon("key"), "Your key"));
    clear(body,
      h("nav.gd-toc", h("p", "On this page"), list.map((s, i) => h("a", { href: "#g" + i, onclick: (e) => { e.preventDefault(); body.querySelector("#g" + i).scrollIntoView({ behavior: "smooth" }); } }, s.title))),
      h("div.gd-list", list.map(section)));
  }

  clear(page,
    h("header.page-head", h("div", h("p.eyebrow", "Guide"), h("h1", "How ExtraTunnel works"),
      h("p", "Plain steps with pictures. The orange numbers on each picture match the steps beside it."))),
    tabs, body);
  const pick = () => show(location.hash === "#key" ? "key" : "start");
  pick();
  window.addEventListener("hashchange", pick);
  return () => window.removeEventListener("hashchange", pick);
}
