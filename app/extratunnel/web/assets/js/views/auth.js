// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* First-run set-up, sign in, and creating an account (with an invite code when the device asks for one). */
import { post } from "../api.js";
import { h, brandMark, themeButton, field, formMessage, busy, icon, seg, toast } from "../ui.js";

export async function mount(root, ctx) {
  const mode = ctx.params.mode;                       // "setup" | "signin" | "signup"
  const boot = ctx.state.boot;
  const invite = ctx.query.get("invite") || "";
  const needsInvite = mode === "signup" && !boot.open_signup;
  document.title = (mode === "signin" ? "Sign in" : mode === "setup" ? "Set up" : "Create account") + " · ExtraTunnel";

  const name = h("input", { type: "text", name: "name", autocomplete: "name", required: true, maxLength: 80 });
  const email = h("input", { type: "email", name: "email", autocomplete: "username", required: true, inputMode: "email", autocapitalize: "none", spellcheck: "false" });
  const password = h("input", { type: "password", name: "password", required: true, minLength: mode === "signin" ? 1 : 10,
    autocomplete: mode === "signin" ? "current-password" : "new-password" });
  const code = h("input", { type: "text", name: "invite", value: invite, required: needsInvite, autocomplete: "off", autocapitalize: "none", spellcheck: "false" });
  /* First run on a company laptop: one form signs in here and joins the company console in one go. */
  const consoleUrl = h("input", { type: "url", name: "console", autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: "https://console.example.com" });
  const laptopCode = h("input", { type: "text", name: "laptop-code", autocomplete: "off", autocapitalize: "none", spellcheck: "false" });
  const joinFields = h("div.stack.tight", { hidden: true }, field("Company console address", consoleUrl, "from your admin"), field("Laptop code", laptopCode, "from your admin"));
  let joining = false;
  const kind = mode === "setup" ? seg([["new", "Create your account"], ["join", "Join your company"]], "new", (v) => {
    joining = v === "join";
    joinFields.hidden = !joining;
    consoleUrl.required = joining; laptopCode.required = joining;
  }, "How to start") : null;
  const msg = h("p.form-msg", { hidden: true });
  const sso = boot.sso || {};
  const ssoError = ctx.query.get("sso_error");
  const ssoButton = mode === "signin" && sso.enabled
    ? h("a.btn.block" + (sso.required ? "" : ".quiet"), { href: "/api/auth/sso/start" }, icon("key"), "Sign in with your company account") : null;
  const submit = h("button.btn.block", { type: "submit" },
    mode === "signin" ? "Sign in" : mode === "setup" ? "Next" : "Create account");

  const form = h("form.form", { noValidate: false },
    mode !== "signin" ? field("Your name", name) : null,
    field("Work email", email),
    field("Password", password, mode === "signin" ? null : "at least 10 characters"),
    needsInvite ? field("Invite code", code, "from your admin") : null,
    mode === "setup" ? joinFields : null,
    msg, submit);

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    busy(submit, async () => {
      const body = { email: email.value.trim(), password: password.value };
      if (mode !== "signin") {
        body.name = name.value.trim();
        if (needsInvite || code.value.trim()) { body.invite = code.value.trim(); }
      }
      await post(mode === "signin" ? "/api/auth/login" : "/api/auth/signup", body, { quiet401: true });
      if (mode === "setup") {
        if (joining) {
          try { await post("/api/fleet/join", { url: consoleUrl.value.trim(), code: laptopCode.value.trim() }); }
          catch (e) { toast("Your account is made, but joining the console did not work: " + e.message + " Try again from Settings.", true); }
        }
        try { sessionStorage.setItem("et-next", "/welcome"); } catch (e) { /* the home screen opens instead */ }
      }
      await ctx.signedIn();
    }, msg);
  });

  const heading = mode === "setup" ? "Create your account" : mode === "signin" ? "Sign in" : "Create your account";
  const lead = mode === "setup"
    ? "Three short steps: your account, the AI tools you use, and one switch. This first account is the owner here."
    : mode === "signin"
      ? "Use any AI at work. Private details stay on this device."
      : needsInvite
        ? "Your admin sends you an invite code. Paste it below to join."
        : "Anyone who can reach this device can create an account.";

  const swap = mode === "signin"
    ? h("p.muted.small", "New here? ", h("a", { href: "/signup" }, "Create an account"), boot.open_signup ? "" : " with an invite code.")
    : mode === "signup"
      ? h("p.muted.small", "Already have an account? ", h("a", { href: "/signin" }, "Sign in"))
      : null;

  const pair = h("div.pair", { "aria-hidden": "true" },
    h("span", h("mark.raw", "Rajesh Kumar"), h("span.muted", " stays here")),
    h("span", h("mark.h", "\u27E6NAME_1\u27E7 \u27E6NAME_2\u27E7"), h("span.muted", " is what leaves")));

  /* The brand side: what ExtraTunnel does, shown with one sentence before and after. Hidden on narrow screens. */
  const story = h("aside.pb-auth-story", { "aria-hidden": "true" },
    h("span.brand", brandMark(), h("span", "ExtraTunnel")),
    h("div.pb-auth-pitch", h("h2", "Use any AI at work. Keep private details on this device."),
      h("p", "Names, numbers and secrets are swapped for stand-ins before a request leaves, and put back in the answer.")),
    h("div.pb-auth-demo",
      h("div", h("span.lbl", "You write"), h("p", "Remind ", h("mark.raw", "Rajesh Kumar"), " that ", h("mark.raw", "$1,245"), " is due.")),
      h("div", h("span.lbl", "The AI gets"), h("p", "Remind ", h("mark.h", "\u27E6NAME_1\u27E7"), " that ", h("mark.h", "\u27E6AMT_1\u27E7"), " is due."))),
    h("p.dim.small.note-line", icon("lock"), h("span", "Everything on this page talks only to this device.")));

  root.append(h("div.auth.pb-auth",
    h("div.pb-auth-grid",
      story,
      h("div.auth-in",
        h("div.auth-top", h("span.brand.pb-auth-brand", brandMark(), h("span", "ExtraTunnel")), themeButton()),
        h("div.card.pb-auth-card",
          h("div.stack.tight", mode === "setup" ? h("div.pb-auth-steps", { "aria-label": "Step 1 of 3" }, h("i.on"), h("i"), h("i"), h("span", "Step 1 of 3")) : null,
            h("h1", heading), h("p.lead", lead)),
          kind, ssoError ? h("p.form-msg.bad", { role: "alert" }, ssoError) : null, ssoButton,
          ssoButton && !sso.required ? h("div.pb-or", h("span", "or with your password")) : null,
          sso.required && mode === "signin" ? h("p.dim.small", "Password sign-in is for owners only here.") : null,
          form),
        swap,
        h("div.pb-auth-pair", pair),
        h("p.dim.small.pb-auth-ver", "Version " + (boot.version || "") + ".", h("span.pb-auth-narrow", " Everything on this page talks only to this device."))))));
  setTimeout(() => (mode === "signin" ? email : name).focus(), 0);
}
