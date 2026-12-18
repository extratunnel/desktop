// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Devices: every surface that talks to AI, in one place. This computer runs the tunnel; phones pair with it
   (app/PHONES.md) and send their AI calls through it. Each card shows its state and how long it has been
   connected, ticking, the same way the menu-bar panel, the tray and the phone apps show it. */
import { get, post, del } from "../api.js";
import { h, clear, icon, loading, toast, openDialog, confirmDialog, copyButton, plural, fmtTime } from "../ui.js";

const REFRESH_MS = 4000;
const PAIR_POLL_MS = 1500;

/** Seconds -> "4:07" under an hour, "1:04:07" after: the clock on every ExtraTunnel surface. */
export function clock(seconds) {
  const s = Math.max(0, Math.floor(seconds || 0)), hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
  return (hh ? hh + ":" + String(mm).padStart(2, "0") : String(mm)) + ":" + String(ss).padStart(2, "0");
}

const PLATFORM = { android: "Android", ios: "iPhone", phone: "Phone" };

function stateOfPhone(p) {
  if (p.connected) { return { cls: "on", word: "Connected" }; }
  if (p.switched_on) { return { cls: "need", word: "Can't reach it" }; }
  return { cls: "off", word: "Not connected" };
}

function stat(n, label, cls) {
  return h("p.dv-stat" + (cls ? "." + cls : ""), h("b.num", Number(n || 0).toLocaleString()), h("span", label));
}

export async function mount(root, ctx) {
  const admin = ctx.state.user && ctx.state.user.role === "admin";
  const page = h("div.page.dv-page", loading());
  root.append(page);
  let phones = null, status = null, key = null, skew = 0, timer = null, ticker = null, dialog = null;

  async function load() {
    const [p, s, k] = await Promise.all([get("/api/phones"), get("/api/switch").catch(() => null), get("/api/dongle").catch(() => null)]);
    phones = p; status = s; key = k;
    skew = 0;
  }

  const grid = h("div.dv-grid");
  const note = h("p.dv-foot");

  function computerCard() {
    const s = status || {};
    const on = !!s.on, need = on && s.state !== "on";
    const cls = !on ? "off" : need ? "need" : "on";
    const t = s.today || {};
    return h("article.card.dv-card.is-" + cls, { "aria-label": "This computer" },
      h("div.dv-top", h("span.dv-ico", icon("device")),
        h("div.dv-name", h("b", s.computer || "This computer"), h("span", "This computer · runs the tunnel"))),
      h("p.dv-state", h("i.dv-dot", { "aria-hidden": "true" }),
        h("span", !on ? "Not connected" : need ? "Needs you" : "Connected"),
        on && s.since ? h("span.dv-clock.num", { dataset: { since: String(s.since) } }, clock(Date.now() / 1000 - s.since)) : null),
      h("div.dv-stats", stat(t.requests, "sealed today", "seal"), stat(t.kept, "details kept", "raw"), stat(t.blocked, "blocked")),
      h("div.dv-actions", h("a.btn.xs.quiet", { href: "/switch" }, "Open Home")));
  }

  function phoneCard(p) {
    const st = stateOfPhone(p);
    const t = p.today || {};
    const remove = admin ? h("button.btn.xs.quiet", { type: "button", onclick: () => unpair(p) }, icon("trash"), "Remove") : null;
    return h("article.card.dv-card.is-" + st.cls, { "aria-label": p.name },
      h("div.dv-top", h("span.dv-ico", icon("phone")),
        h("div.dv-name", h("b", p.name || "Phone"), h("span", p.model || PLATFORM[p.platform] || "Phone"))),
      h("p.dv-state", h("i.dv-dot", { "aria-hidden": "true" }), h("span", st.word),
        p.connected && p.since ? h("span.dv-clock.num", { dataset: { since: String(p.since) } }, clock(Date.now() / 1000 - p.since)) : null),
      h("div.dv-stats", stat(t.requests, "sealed today", "seal"), stat(t.kept, "details kept", "raw"), stat(t.blocked, "blocked")),
      h("p.dv-meta", p.seen_trusted ? "Certificate installed" : "Certificate not seen yet: install it from the phone app",
        p.last_seen ? " · last seen " + fmtTime(p.last_seen) : ""),
      h("div.dv-actions", remove));
  }

  /* ---------- The ExtraTunnel key (the Dongle on USB-C): pair it, use it on this laptop, or switch it off ---------- */
  const KEY_STATE = { absent: "Not plugged in", setup: "Choose a PIN on the key", locked: "Locked: enter your PIN on the key",
    unlocked: "Unlocked", wiped: "Erased: set it up again", disconnected: "Disconnected on the key" };

  function keyCard() {
    const k = key || {};
    const on = k.enabled && k.state === "unlocked" && !k.killed;
    const cls = k.killed ? "need" : on ? "on" : k.enabled ? "need" : "off";
    const word = k.killed ? "Kill switch on: nothing leaves" : !k.present ? "Not plugged in" : k.enabled ? KEY_STATE[k.state] || k.state : KEY_STATE[k.state] || k.state;
    let action = null;
    if (k.present && k.state === "unlocked" && !k.enabled) {
      action = k.mine ? h("button.btn.xs", { type: "button", onclick: useKey }, "Use this key here")
        : h("button.btn.xs", { type: "button", onclick: pairKey }, "Pair key");
    } else if (k.enabled) {
      action = h("button.btn.xs.quiet", { type: "button", onclick: keyOff }, "Stop using the key");
    }
    const p = k.profile || {};
    return h("article.card.dv-card.is-" + cls, { "aria-label": "ExtraTunnel key" },
      h("div.dv-top", h("span.dv-ico", icon("lock")),
        h("div.dv-name", h("b", "ExtraTunnel key"), h("span", k.enabled ? "Signs every receipt · needed to send" : "Hardware key on USB-C")),
        h("a.btn.xs.quiet.dv-info", { href: "/guide#key", title: "What the key is and how to use it", "aria-label": "Key guide" }, icon("info"))),
      h("p.dv-state", h("i.dv-dot", { "aria-hidden": "true" }), h("span", word)),
      h("p.dv-meta", k.key_id ? "Key " + k.key_id.slice(0, 4) + " ···· " + k.key_id.slice(-4) : "No key read yet",
        k.fw ? " · firmware " + k.fw : "", p.email ? " · paired to " + p.email : (k.paired_email && !k.mine ? " · belongs to another account" : "")),
      h("div.dv-actions", action));
  }

  async function pairKey() {
    const body = h("div.dv-pair", loading("Asking the key…"));
    const d = openDialog({ title: "Pair your ExtraTunnel key", body, onClose: () => { clearInterval(d.poll); dialog = null; } });
    dialog = d;
    let started;
    try { started = await post("/api/dongle/pair"); }
    catch (e) { clear(body, h("p.dv-err", e.message)); return; }
    const words = (started.pairing && started.pairing.words) || [];
    clear(body,
      h("p", "Your key shows three words. If they are the same as these, ", h("b", "hold Hold if they match"), " on the key for a second."),
      h("div.dv-words", words.map((w) => h("code.dv-big", w))),
      h("p.dv-left", "Waiting for the key… (one minute)"));
    d.poll = setInterval(async () => {
      try {
        key = await get("/api/dongle");
        const st = key.pairing && key.pairing.status;
        if (st === "ok") {
          clearInterval(d.poll);
          clear(body, h("div.dv-done", h("span.dv-plus.ok", icon("check")), h("h3", "Key paired"),
            h("p", "From now on every receipt is signed on the key, and nothing leaves this laptop unless it is plugged in and unlocked. Sign in on another laptop with this account and the same key works there too.")));
          draw(); setTimeout(() => d.close(), 5000);
        } else if (st === "refused") {
          clearInterval(d.poll);
          clear(body, h("p.dv-err", "Not paired: " + (key.pairing.why || "refused on the key") + "."));
          draw();
        }
      } catch (e) { /* try again */ }
    }, PAIR_POLL_MS);
  }

  async function useKey() {
    try { key = await post("/api/dongle/use"); draw(); toast("This laptop now uses your key."); } catch (e) { toast(e.message, true); }
  }

  async function keyOff() {
    const yes = await confirmDialog({ title: "Stop using the key on this laptop?", text: "Receipts go back to being signed by this computer, and AI requests no longer need the key plugged in.", yes: "Stop using it" });
    if (!yes) { return; }
    try { key = await post("/api/dongle/off"); draw(); } catch (e) { toast(e.message, true); }
  }

  function addCard() {
    return h("button.card.dv-card.dv-add", { type: "button", onclick: () => pair(), disabled: !admin, title: admin ? "" : "Only an admin can add a phone" },
      h("span.dv-plus", icon("plus")), h("b", "Add a phone"), h("span", "Android or iPhone. Scan a code and its AI apps go through this computer too."));
  }

  function draw() {
    const list = (phones && phones.devices) || [];
    clear(grid, computerCard(), keyCard(), list.map(phoneCard), addCard());
    const where = phones && phones.listening;
    note.textContent = phones && phones.error ? phones.error
      : where ? "Phones reach this computer at " + where.api + " on your Wi-Fi. Away from it, the phone app says it can't reach this computer and AI apps on the phone work as usual, unprotected."
        : "Phones connect over your Wi-Fi. A hosted gateway, for phones on any network, is on the way.";
    tick();
  }

  function tick() {
    page.querySelectorAll(".dv-clock[data-since]").forEach((el) => { el.textContent = clock(Date.now() / 1000 + skew - Number(el.dataset.since)); });
    if (dialog && dialog.tick) { dialog.tick(); }
  }

  async function refresh() {
    if (document.hidden) { return; }
    try { await load(); if (ctx.alive()) { draw(); } } catch (e) { /* keep the last picture */ }
  }

  async function unpair(p) {
    const yes = await confirmDialog({ title: "Remove " + p.name + "?", text: "Its AI calls stop going through this computer. To use it again, pair it again with a new code.", yes: "Remove", danger: true });
    if (!yes) { return; }
    try { phones = await del("/api/phones/" + encodeURIComponent(p.id)); draw(); toast(p.name + " was removed."); }
    catch (e) { toast(e.message, true); }
  }

  /* ---------- Add a phone: a QR code that works once, for ten minutes ---------- */
  async function pair() {
    const before = new Set(((phones && phones.devices) || []).map((d) => d.id));
    const body = h("div.dv-pair", loading("Making a code…"));
    const d = openDialog({ title: "Add a phone", body, onClose: () => { clearInterval(d.poll); dialog = null; } });
    dialog = d;
    let made;
    try { made = await post("/api/phones/pair"); }
    catch (e) { clear(body, h("p.dv-err", e.message)); return; }
    const left = h("span.num");
    d.tick = () => {
      const s = Math.max(0, Math.round(made.expires - Date.now() / 1000));
      left.textContent = s ? "Works once, for " + clock(s) + " more" : "This code ran out.";
    };
    const qr = h("div.dv-qr", { role: "img", "aria-label": "QR code for pairing" });
    qr.innerHTML = made.qr_svg || "";
    clear(body,
      h("div.dv-pair-cols",
        qr,
        h("ol.dv-steps",
          h("li", h("b", "Get ExtraTunnel on the phone."), h("span", " Android or iPhone, on the same Wi-Fi as this computer.")),
          h("li", h("b", "Open it and tap Scan the QR code."), h("span", " Point the camera here.")),
          h("li", h("b", "Install the certificate it offers."), h("span", " That is what lets this computer seal the phone's AI calls.")),
          h("li", h("b", "Turn on the switch."), h("span", " The phone shows a key or VPN sign while it is connected.")))),
      h("div.dv-code",
        h("p", "No camera? Tap ", h("b", "Type it in"), " on the phone:"),
        h("dl",
          h("dt", "Address"), h("dd", h("code", made.address), copyButton(() => made.address, "Copy address", "xs")),
          h("dt", "Code"), h("dd", h("code.dv-big", made.code_display), copyButton(() => made.code, "Copy code", "xs"))),
        h("p.dv-left", left)));
    d.tick();
    d.poll = setInterval(async () => {
      try {
        const next = await get("/api/phones");
        const fresh = (next.devices || []).find((x) => !before.has(x.id));
        phones = next;
        if (fresh) {
          clearInterval(d.poll);
          clear(body, h("div.dv-done", h("span.dv-plus.ok", icon("check")), h("h3", fresh.name + " is paired"),
            h("p", "Install the certificate on the phone, then turn on its switch. It shows up here as Connected, with its own timer.")));
          draw();
          setTimeout(() => d.close(), 4000);
        }
      } catch (e) { /* try again on the next round */ }
    }, PAIR_POLL_MS);
  }

  await load();
  clear(page,
    h("header.page-head",
      h("div", h("p.eyebrow", "Every surface"), h("h1", "Devices"),
        h("p", "Everything that talks to AI goes through one tunnel. This computer runs it. Phones pair with it and send their AI calls through it."))),
    grid, note);
  draw();
  timer = setInterval(refresh, REFRESH_MS);
  ticker = setInterval(tick, 1000);
  if (/[?&]add=1/.test(location.search)) { history.replaceState(null, "", "/devices"); if (admin) { pair(); } }
  return () => { clearInterval(timer); clearInterval(ticker); if (dialog) { dialog.close(); } };
}
