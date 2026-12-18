// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Sign-in: phone, the texted code, name and email, the emailed code. Against ExtraTunnel Cloud (cloud/AUTH.md),
// through the gateway, which keeps the session token in the system keychain. "Skip for now" keeps it local.
import { h, clear, icon } from "../ui.js";
import { post } from "../api.js";
import { chart, dotMap, loadMaps, C } from "../charts.js";

// Alphabetical by country; +1 is chosen by default.
const CODES = [["+61", "Australia"], ["+55", "Brazil"], ["+1", "Canada"], ["+86", "China"], ["+33", "France"], ["+49", "Germany"], ["+91", "India"],
  ["+353", "Ireland"], ["+39", "Italy"], ["+81", "Japan"], ["+52", "Mexico"], ["+31", "Netherlands"], ["+65", "Singapore"], ["+27", "South Africa"],
  ["+34", "Spain"], ["+46", "Sweden"], ["+971", "United Arab Emirates"], ["+44", "United Kingdom"], ["+1", "United States"]];

export async function render(root, ctx) {
  const st = { step: 1, phone: "", challenge: null, dev: null, email: "", name: "", devEmail: null };
  const box = h("div.box");
  const art = h("div.art", h("div.globe"), h("div.logo", h("img", { src: "/assets/mark.svg", alt: "" }), "ExtraTunnel"),
    h("h1", "One place to check this Mac and control what ", h("em", "leaves"), " it."),
    h("p", "Device checks, a DNS shield, one-click control of the macOS firewall, and the AI shield that seals private details before AI providers see them."));
  clear(root, h("div.auth", art, h("div.pane", box)));
  loadMaps().then(({ dots }) => {
    const pins = [[-74, 40.7], [-0.1, 51.5], [-122.4, 37.8], [139.7, 35.7], [-47.9, -15.8], [103.8, 1.35], [55.3, 25.2], [151.2, -33.9], [4.35, 50.85]]
      .map((v) => ({ value: v, symbol: "circle", symbolSize: 8, itemStyle: { color: C.orange } }));
    // the art panel is always black, whatever the theme
    const g = art.querySelector(".globe");
    const el = chart(dotMap(dots, [], { dot: 3.2, dotColor: "rgba(255,255,255,.16)", fit: "contain", fitScale: 1.5, fitShift: -0.08, extra: [{ type: "effectScatter", coordinateSystem: "geo", data: pins, symbolSize: 7,
      rippleEffect: { scale: 4, brushType: "stroke", period: 3 }, itemStyle: { color: C.orange } }] }), { height: 520 });
    el.style.height = "100%";
    g.append(el);
  });

  const err = h("div.err", { role: "alert" });
  const fail = (e) => { err.textContent = e.message || String(e); };
  const steps = () => h("div.steps", [1, 2, 3, 4].map((i) => h("i" + (i <= st.step ? ".on" : ""))));
  const skip = () => h("button.skip", { type: "button", onclick: async () => { await post("/api/sec/auth/skip"); await ctx.refresh(); ctx.go("setup", true); } },
    "Skip for now and use ExtraTunnel offline");

  function otp(onDone) {
    const inputs = Array.from({ length: 6 }, (_, i) => h("input", { inputmode: "numeric", maxlength: "1", "aria-label": "Digit " + (i + 1), autocomplete: i === 0 ? "one-time-code" : "off" }));
    inputs.forEach((inp, i) => {
      inp.addEventListener("input", () => {
        const v = inp.value.replace(/\D/g, "");
        if (v.length > 1) { v.split("").slice(0, 6 - i).forEach((d, k) => { inputs[i + k].value = d; }); }
        else inp.value = v;
        const next = inputs.find((x) => !x.value);
        if (next) next.focus(); else onDone(inputs.map((x) => x.value).join(""));
      });
      inp.addEventListener("keydown", (e) => { if (e.key === "Backspace" && !inp.value && i > 0) inputs[i - 1].focus(); });
    });
    setTimeout(() => inputs[0].focus(), 50);
    const wrap = h("div.otp", inputs);
    wrap.fill = (code) => { code.split("").forEach((d, k) => { inputs[k].value = d; }); onDone(code); };
    return wrap;
  }

  function draw() {
    err.textContent = "";
    if (st.step === 1) {
      const sel = h("select.input", CODES.map(([c, l]) => h("option", { value: c, selected: l === "United States" }, l + "  " + c)));
      const num = h("input.input", { type: "tel", placeholder: "Phone number", autocomplete: "tel-national", "aria-label": "Phone number" });
      const go = h("button.btn.primary.lg", { type: "submit", style: { width: "100%", justifyContent: "center" } }, "Text me a code");
      const form = h("form", { onsubmit: async (e) => {
        e.preventDefault();
        const raw = num.value.trim();
        st.phone = raw.startsWith("+") ? raw.replace(/[^\d+]/g, "") : sel.value + raw.replace(/\D/g, "");
        go.classList.add("busy");
        try {
          const r = await post("/api/sec/auth/phone/start", { phone: st.phone });
          st.challenge = r.challenge_id; st.dev = r.dev_code || null; st.step = 2; draw();
        } catch (e2) { fail(e2); } finally { go.classList.remove("busy"); }
      } }, h("div.field", h("label", "Your phone number"), h("div.phone", sel, num)), err, go);
      clear(box, steps(), h("h2", "Sign in"), h("p.lead", "We text you a 6-digit code. No password to remember."), form, skip());
      setTimeout(() => num.focus(), 50);
    } else if (st.step === 2) {
      const code = otp(async (c) => {
        try {
          const r = await post("/api/sec/auth/phone/verify", { challenge_id: st.challenge, code: c });
          if (r.needs_profile) { st.step = 3; const u = r.user || {}; st.name = u.name || ""; st.email = u.email || ""; draw(); }
          else { await ctx.refresh(); ctx.go("setup", true); }
        } catch (e) { fail(e); }
      });
      clear(box, steps(), h("h2", "Enter the code"), h("p.lead", "Sent to " + st.phone + "."),
        st.dev ? h("p.hint", "Development server: the code is ", h("b", st.dev), ". ", h("a", { href: "#", onclick: (e) => { e.preventDefault(); code.fill(st.dev); } }, "Fill it in")) : null,
        code, err, h("button.btn.ghost.sm", { type: "button", onclick: () => { st.step = 1; draw(); } }, "Use another number"), skip());
    } else if (st.step === 3) {
      const name = h("input.input", { placeholder: "Your name", value: st.name, autocomplete: "name", "aria-label": "Your name" });
      const email = h("input.input", { type: "email", placeholder: "you@example.com", value: st.email, autocomplete: "email", "aria-label": "Email" });
      const go = h("button.btn.primary.lg", { type: "submit", style: { width: "100%", justifyContent: "center" } }, "Email me a code");
      const form = h("form", { onsubmit: async (e) => {
        e.preventDefault();
        go.classList.add("busy");
        try {
          const r = await post("/api/sec/auth/profile", { name: name.value, email: email.value });
          st.email = email.value; st.devEmail = r.dev_code || null;
          if (r.email_verified) { await ctx.refresh(); ctx.go("setup", true); return; }
          st.step = 4; draw();
        } catch (e2) { fail(e2); } finally { go.classList.remove("busy"); }
      } }, h("div.field", h("label", "Name"), name), h("div.field", h("label", "Email"), email), err, go);
      clear(box, steps(), h("h2", "Who is this?"), h("p.lead", "For your receipts and account emails. We confirm the email with one more code."), form, skip());
      setTimeout(() => name.focus(), 50);
    } else {
      const code = otp(async (c) => {
        try { await post("/api/sec/auth/email/verify", { code: c }); await ctx.refresh(); ctx.go("setup", true); }
        catch (e) { fail(e); }
      });
      clear(box, steps(), h("h2", "Check your email"), h("p.lead", "A code is on its way to " + st.email + "."),
        st.devEmail ? h("p.hint", "Development server: the code is ", h("b", st.devEmail), ". ", h("a", { href: "#", onclick: (e) => { e.preventDefault(); code.fill(st.devEmail); } }, "Fill it in")) : null,
        code, err, h("div.row", h("button.btn.ghost.sm", { type: "button", onclick: async () => { try { const r = await post("/api/sec/auth/email/resend"); st.devEmail = r.dev_code || st.devEmail; draw(); } catch (e) { fail(e); } } }, "Send again"),
          h("button.btn.ghost.sm", { type: "button", onclick: () => { st.step = 3; draw(); } }, "Change email")), skip());
    }
  }
  draw();
  return null;
}
