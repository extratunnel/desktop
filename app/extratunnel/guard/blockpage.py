# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The page a browser shows when Guard stops a plain-HTTP request, and the one-line reason for the rest.

Self-contained: no script, no image, no font or style from anywhere else.

Colour rule from the product owner: every colour on this page is a token copied verbatim from
website/public/assets/site.css (dark theme). Orange (--raw*) means blocked, blue (--seal*) is
information, green (--ok*) is allowed. tests/test_guard_blockpage.py checks the values against
that file and fails if any other colour appears.
"""
from __future__ import annotations

from html import escape

# Copied verbatim from website/public/assets/site.css, ":root,.dark-ui" and ":root".
TOKENS = {
    "--bg": "#09090a", "--surface": "#111113", "--surface-2": "#19191c",
    "--line": "rgba(255,255,255,.1)", "--line-2": "rgba(255,255,255,.19)",
    "--ink": "#f4f3ef", "--muted": "#9b9a95", "--dim": "#66655f",
    "--seal": "#8ab8ff", "--seal-bg": "rgba(110,165,255,.14)", "--seal-line": "rgba(138,184,255,.42)",
    "--raw": "#ff7d48", "--raw-bg": "rgba(255,90,31,.15)", "--raw-line": "rgba(255,125,72,.45)",
    "--ok": "#5ad98c", "--ok-bg": "rgba(90,217,140,.13)",
    "--accent": "#ff5a1f",
}
SANS = '"Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif'  # the app's --sans, verbatim

CSS = """
:root{color-scheme:dark;%(tokens)s;--sans:%(sans)s}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%%}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:1.0625rem;line-height:1.5;letter-spacing:-0.01em;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
a{color:inherit;text-underline-offset:.2em;text-decoration-thickness:1px;text-decoration-color:var(--line-2)}
:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
header,main,footer{width:min(680px,calc(100%% - 36px));margin-inline:auto}
header{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:28px 0 0}
.brand{display:inline-flex;align-items:center;gap:10px;font-weight:600;letter-spacing:-0.03em;text-decoration:none}
.brand svg{display:block;width:24px;height:17px;fill:currentColor}
.tag{display:inline-flex;align-items:center;gap:8px;font-size:.8125rem;font-weight:500;color:var(--muted);border:1px solid var(--line-2);border-radius:99px;padding:5px 13px 5px 11px;background:var(--surface);white-space:nowrap}
.tag i{width:6px;height:6px;border-radius:50%%;background:var(--raw)}
main{flex:1;display:flex;flex-direction:column;justify-content:center;padding:48px 0}
.card{background:var(--surface);border:1px solid var(--line-2);border-radius:20px;padding:clamp(24px,5vw,44px)}
.eyebrow{font-size:.9375rem;font-weight:500;color:var(--accent);margin:0 0 14px}
h1{font-weight:500;font-size:clamp(2rem,1.2rem + 3vw,3rem);letter-spacing:-0.045em;line-height:1.02;margin:0 0 18px;text-wrap:balance;overflow-wrap:anywhere}
h1 mark{font:inherit;color:var(--raw);background:var(--raw-bg);box-shadow:inset 0 0 0 1px var(--raw-line);border-radius:10px;padding:0 .18em}
h2{font-weight:500;font-size:1.0625rem;letter-spacing:-0.02em;line-height:1.2;margin:0 0 10px;color:var(--seal)}
p{margin:0 0 1em}
.lead{color:var(--muted);max-width:52ch}
.how{margin:26px 0 0;padding:18px 20px;background:var(--seal-bg);border:1px solid var(--seal-line);border-radius:14px}
.how ol{margin:0;padding-left:1.25em}
.how li{margin:0 0 .45em}
.how li:last-child{margin-bottom:0}
code{font:inherit;font-weight:500;font-size:.9em;font-variant-numeric:tabular-nums;background:var(--surface-2);border:1px solid var(--line);border-radius:7px;padding:.12em .5em;overflow-wrap:anywhere}
.acts{display:flex;flex-wrap:wrap;gap:10px;margin:26px 0 0}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:10px;min-height:50px;padding:0 26px;background:var(--ink);color:var(--bg);font:inherit;font-size:1rem;font-weight:500;text-decoration:none;border:1px solid var(--ink);border-radius:99px;white-space:nowrap}
.btn.quiet{background:transparent;color:var(--ink);border-color:var(--line-2)}
.covered{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:26px 0 0;padding-top:20px;border-top:1px solid var(--line);font-size:.9375rem;color:var(--muted)}
.covered b{font-weight:500;color:var(--ok);background:var(--ok-bg);border-radius:7px;padding:.12em .5em;white-space:nowrap}
footer{padding:0 0 28px;font-size:.8125rem;color:var(--dim)}
@media (max-width:480px){.btn{flex:1 1 100%%}}
""" % {"tokens": ";".join("%s:%s" % kv for kv in TOKENS.items()), "sans": SANS}

MARK = ('<svg viewBox="0 0 28 20" aria-hidden="true"><path d="M8 1.5H2v17h6M20 1.5h6v17h-6" fill="none" '
        'stroke="currentColor" stroke-width="3"/><rect x="11" y="7" width="6" height="6"/></svg>')

HEADLINE = {
    "web": "is waiting for the extension.",
    "api": "is reached through the gateway.",
    "block": "is not covered by the tunnel.",
}
LEAD = {
    "web": "Guard opens this AI site only while the ExtraTunnel browser extension is on, so that private details "
           "are swapped for placeholders before a prompt leaves. The extension has not checked in for a while, "
           "so the request was not sent.",
    "api": "This is an AI provider's API. Apps and scripts reach it through the ExtraTunnel gateway, which swaps "
           "private details for placeholders first. A direct call skips that step, so it was not sent.",
    "block": "This AI service is not one ExtraTunnel covers yet, so a prompt typed there would leave as written. "
             "The request was not sent.",
}


def steps(klass, gateway):
    g = escape(gateway)
    if klass == "web":
        return ["Open the ExtraTunnel extension in this browser's toolbar and switch it on.",
                "Wait until it shows <b>on</b>, then try again."]
    if klass == "api":
        return ["In the app or script, set the API address to the gateway: <code>%s</code> for Anthropic-style "
                "clients, <code>%s/v1</code> for OpenAI-style clients." % (g, g),
                "Use an ExtraTunnel token as the API key. Create one on the Connect page."]
    return ["Use the chat in ExtraTunnel at <code>%s</code>, or" % g,
            "use ChatGPT, Claude or Gemini in this browser with the extension on.",
            "Need this service for work? Ask your admin. They can allow it in the Guard settings."]


def render(host, klass, gateway="http://localhost:8787") -> str:
    klass = klass if klass in HEADLINE else "block"
    h = escape(host)
    how = "".join("<li>%s</li>" % s for s in steps(klass, gateway))
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Blocked by ExtraTunnel Guard</title>
<style>%(css)s</style>
</head>
<body>
<header>
  <a class="brand" href="%(gateway)s" aria-label="Open ExtraTunnel">%(mark)s<span>ExtraTunnel</span></a>
  <span class="tag"><i></i>Guard · blocked</span>
</header>
<main>
  <div class="card">
    <p class="eyebrow">Not sent</p>
    <h1><mark>%(host)s</mark> %(headline)s</h1>
    <p class="lead">%(lead)s</p>
    <section class="how" aria-labelledby="how">
      <h2 id="how">How to use it through the tunnel</h2>
      <ol>%(how)s</ol>
    </section>
    <div class="acts">
      <a class="btn" href="%(gateway)s">Open ExtraTunnel</a>
      <a class="btn quiet" href="">Try again</a>
    </div>
    <p class="covered">Open with the extension on: <b>ChatGPT</b> <b>Claude</b> <b>Gemini</b></p>
  </div>
</main>
<footer>Guard decided this on your side from the address alone (%(host)s, %(klass)s class). It did not read the page or what you typed.</footer>
</body>
</html>
""" % {"css": CSS, "mark": MARK, "host": h, "headline": HEADLINE[klass], "lead": LEAD[klass], "how": how,
       "gateway": escape(gateway, quote=True), "klass": klass}


def reason_text(decision, gateway="http://localhost:8787") -> str:
    """The short plain-text body of a refused CONNECT."""
    extra = {"api": " Gateway: %s" % gateway, "web": "", "block": " ExtraTunnel: %s" % gateway}.get(decision.klass, "")
    return "Blocked by ExtraTunnel Guard: %s (%s). %s%s\n" % (decision.host, decision.klass, decision.reason, extra)
