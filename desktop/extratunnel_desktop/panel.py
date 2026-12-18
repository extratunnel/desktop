# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The panel that opens from the menu-bar item: one page, drawn by a web view inside a popover.

It is the request path from the website (real values flow out in orange, pass the seal, leave the computer as
blue stand-in characters and turn orange again on the way home), with the switch, today's counts, the last
half hour, each surface's state and the newest requests around it.

The page makes no network request and holds no logic about the tunnel. mac.py hands it core.panel_model()
through ETPanel.update(), and it posts the name of what was clicked back ("toggle", "open", "quit", ...).
What it shows of a request is a name and a count: the feed it is given has no values in it.

    page()          the whole page as one string, with the app's own typeface inside it
    WIDTH, HEIGHT   the popover's size before the page has said how tall it is
    ACTIONS         what the page may ask for; anything else it posts is ignored
"""
from __future__ import annotations

import base64
import json
import re

WIDTH, HEIGHT = 372, 680
ACTIONS = ("toggle", "open", "quit", "login", "cli", "addon", "logs", "restart", "models", "close", "phones")
FONTS = ((400, "inter-400.woff2"), (500, "inter-500.woff2"), (600, "inter-600.woff2"))  # Inter, SIL OFL 1.1


def font_css(folder=None):
    """@font-face rules with the files inside them, so the page needs nothing from disk or from the gateway.
    A missing file is left out and the system typeface is used for that weight."""
    if folder is None:
        from extratunnel.config import package_dir
        folder = package_dir() / "web" / "assets" / "fonts"
    rules = []
    for weight, name in FONTS:
        try:
            data = base64.b64encode((folder / name).read_bytes()).decode("ascii")
        except OSError:
            continue
        rules.append('@font-face{font-family:"Inter";font-weight:%d;font-style:normal;src:url("data:font/woff2;base64,%s") format("woff2")}'
                     % (weight, data))
    return "".join(rules)


# The apps the panel can list (core.APP_NAMES): their brand marks are inlined so the page stays self-contained.
PANEL_APPS = ("claude-code", "claude", "codex", "cursor", "copilot", "chatgpt", "gemini", "gemini-cli", "windsurf")


def icon_js(folder=None):
    """`var MARKS = {id: [colour or null, path]}` for PANEL_APPS, read from the web app's bundled brand-icons.js
    (built by app/scripts/make_brand_icons.py). Empty when the file is missing: the panel then shows names only."""
    if folder is None:
        from extratunnel.config import package_dir
        folder = package_dir() / "web" / "assets" / "js"
    try:
        text = (folder / "brand-icons.js").read_text(encoding="utf-8")
        icons = json.loads(re.search(r"^export const ICONS = (\{.*\});$", text, re.M).group(1))
        brands = json.loads(re.search(r"^export const BRANDS = (\{.*\});$", text, re.M).group(1))
    except (OSError, ValueError, AttributeError):
        return "var MARKS = {};"
    marks = {a: icons[brands[a]] for a in PANEL_APPS if isinstance(brands.get(a), str) and brands[a] in icons}
    return "var MARKS = " + json.dumps(marks, separators=(",", ":")) + ";"


def page(folder=None, icons=None):
    return PAGE.replace("/*FONTS*/", font_css(folder)).replace("/*MARKS*/", icon_js(icons))


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="color-scheme" content="dark light">
<style>
/*FONTS*/
:root{
  color-scheme:dark;
  --bg:#09090a; --surface:#111113; --surface-2:#19191c;
  --line:rgba(255,255,255,.1); --line-2:rgba(255,255,255,.19);
  --ink:#f4f3ef; --muted:#9b9a95; --dim:#66655f;
  --seal:#8ab8ff; --seal-bg:rgba(110,165,255,.14);
  --raw:#ff7d48; --raw-bg:rgba(255,90,31,.15);
  --ok:#5ad98c; --ok-bg:rgba(90,217,140,.13);
  --accent:#ff5a1f; --off:#3a3a3e;
  --sans:"Inter",system-ui,-apple-system,sans-serif;
  --ease:cubic-bezier(.2,.7,.2,1);
}
@media (prefers-color-scheme:light){:root{
  color-scheme:light;
  --bg:#f4f3ef; --surface:#fff; --surface-2:#eceae4;
  --line:rgba(12,12,13,.1); --line-2:rgba(12,12,13,.2);
  --ink:#0c0c0d; --muted:#5d5c58; --dim:#98978f;
  --seal:#1d5fe0; --seal-bg:rgba(29,95,224,.1);
  --raw:#d2440c; --raw-bg:rgba(255,90,31,.13);
  --ok:#12803c; --ok-bg:rgba(18,128,60,.11);
  --off:#d3d2cc;
}}
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:13px;line-height:1.4;letter-spacing:-0.01em;
  -webkit-font-smoothing:antialiased;-webkit-user-select:none;user-select:none;cursor:default;overflow:hidden}
button{font:inherit;color:inherit;letter-spacing:inherit}
:focus{outline:none}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
#p{width:372px;padding:13px 16px 14px;display:grid;gap:10px}
[hidden]{display:none!important}

.top{display:flex;align-items:center;justify-content:space-between;gap:12px}
.brand{display:flex;align-items:center;gap:8px;font-weight:500;font-size:15px;letter-spacing:-0.02em}
.brand svg{width:22px;height:22px;flex:none}
.brand svg path{stroke:var(--ink)}
.pill{display:inline-flex;align-items:center;gap:6px;height:24px;padding:0 10px;border-radius:99px;font-size:12px;font-weight:500;
  background:var(--surface-2);color:var(--muted);transition:background .3s,color .3s}
.pill i{width:6px;height:6px;border-radius:50%;background:currentColor}
.live{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--dim);font-variant-numeric:tabular-nums}
.live i{width:6px;height:6px;border-radius:50%;background:var(--off)}
[data-tone="on"] .live{color:var(--ok)}
[data-tone="on"] .live i{background:var(--ok);animation:beat 2.4s ease-in-out infinite}
[data-tone="alert"] .live{color:var(--raw)}
[data-tone="alert"] .live i{background:var(--raw)}
.tags{display:flex;align-items:center;gap:10px}
@keyframes beat{50%{opacity:.3}}

.stage{position:relative;height:190px;border-radius:14px;background:var(--bg);overflow:hidden;isolation:isolate;border:1px solid var(--line)}
.zone{position:absolute;inset:0;z-index:-1}
.zone::before{content:"";position:absolute;left:0;top:0;bottom:0;width:var(--bx,62%);background:var(--surface)}
.stage canvas{position:absolute;inset:0;width:100%;height:100%}
.st{position:absolute;display:grid;gap:1px;width:max-content;max-width:120px;transform:translate(var(--tx,-50%),var(--ty,-50%));pointer-events:none}
.st b{font-weight:500;font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.st span{font-size:11px;color:var(--muted);white-space:nowrap}
.st.tag b{font-size:11px;color:var(--muted);font-weight:400}
.st .raw{color:var(--raw)}.st .seal{color:var(--seal)}
.st.pop b{animation:pop .6s var(--ease)}
@keyframes pop{0%{opacity:.2;transform:translateY(3px)}100%{opacity:1;transform:none}}

.sw{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:13px 14px 13px 16px;border-radius:14px;background:var(--surface);border:1px solid var(--line)}
.sw h1{margin:0;font-size:21px;font-weight:500;letter-spacing:-0.035em;line-height:1.1}
.sw p{margin:4px 0 0;font-size:12.5px;color:var(--muted);line-height:1.35}
.sw h1 .clock{margin-left:8px;font-size:15px;font-weight:500;letter-spacing:-0.01em;color:var(--ok);font-variant-numeric:tabular-nums}
.phones{display:grid;gap:4px}
.phones .cap button{padding:0;border:0;background:none;color:var(--ink);font-size:11px;cursor:pointer;text-decoration:underline;text-underline-offset:.2em;text-decoration-color:var(--line-2)}
.phones .cap button:hover{text-decoration-color:currentColor}
.phones p.ph{margin:0;display:flex;align-items:center;gap:7px;font-size:12px;height:22px}
.phones p.ph i{flex:none;width:7px;height:7px;border-radius:50%;background:var(--off)}
.phones p.ph[data-on] i{background:var(--ok);animation:beat 2.4s ease-in-out infinite}
.phones p.ph b{font-weight:400;flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.phones p.ph span{font-size:11px;color:var(--dim);font-variant-numeric:tabular-nums;white-space:nowrap}
.phones p.ph[data-on] span{color:var(--ok)}
.phones p.none{margin:0;font-size:12px;color:var(--dim)}
.tog{position:relative;flex:none;width:84px;height:48px;border:0;border-radius:99px;background:var(--off);cursor:pointer;padding:0;transition:background .3s}
.tog i{position:absolute;left:4px;top:4px;width:40px;height:40px;border-radius:50%;background:#fff;box-shadow:0 1px 4px rgba(0,0,0,.35);transition:transform .34s var(--ease)}
.tog[aria-pressed="true"]{background:var(--ok)}
.tog[aria-pressed="true"] i{transform:translateX(36px)}
.tog:active i{width:46px}
.tog[aria-pressed="true"]:active i{transform:translateX(30px)}
.tog[disabled]{cursor:default;opacity:.55}
.tog.busy{opacity:1}
.tog.busy i::after{content:"";position:absolute;inset:9px;border-radius:50%;border:2.5px solid rgba(0,0,0,.14);border-top-color:rgba(0,0,0,.6);animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.act{flex:none;height:40px;padding:0 16px;border:0;border-radius:99px;background:var(--ink);color:var(--bg);font-weight:500;cursor:pointer}

.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}
.stat{padding:8px 12px 9px;border-radius:12px;background:var(--surface);border:1px solid var(--line);min-width:0}
.stat b{display:block;font-size:20px;font-weight:500;letter-spacing:-0.04em;line-height:1.1;font-variant-numeric:tabular-nums}
.stat span{display:block;margin-top:2px;font-size:11px;color:var(--muted);line-height:1.25;white-space:nowrap}
.stat.seal b{color:var(--seal)}.stat.raw b{color:var(--raw)}
.stat.bump b{animation:pop .5s var(--ease)}

.pulse{display:grid;gap:6px}
.cap{display:flex;justify-content:space-between;align-items:baseline;font-size:11px;color:var(--dim)}
.cap b{font-weight:400;color:var(--muted);font-variant-numeric:tabular-nums}
.bars{display:grid;grid-template-columns:repeat(30,1fr);gap:2px;height:26px;align-items:end}
.bars i{display:block;height:2px;border-radius:1.5px;background:var(--line-2);transition:height .5s var(--ease),background .3s}
.bars i.has{background:var(--seal)}
.bars i.now.has{background:var(--ok)}

.cover{display:grid;grid-template-columns:1fr 1fr;gap:4px 14px}
.cover p{margin:0;display:flex;align-items:center;gap:7px;min-width:0;font-size:12px;height:22px}
.cover p:last-child:nth-child(odd){grid-column:1 / -1}
.cover em{flex:none;display:grid;place-items:center;width:16px;height:16px;color:var(--brand,var(--ink))}
.cover em svg{width:13px;height:13px;fill:currentColor}
.cover i{flex:none;width:7px;height:7px;border-radius:50%;background:var(--off)}
.cover b{font-weight:400;white-space:nowrap;flex:none}
.cover span{flex:1;min-width:0;text-align:right;font-size:11px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cover p[data-s="on"] i{background:var(--ok)}
.cover p[data-s="needs you"] i{background:var(--raw)}
.cover p[data-s="needs you"] span{color:var(--raw)}
.cover p[data-s="off"] b,.cover p[data-s="not covered"] b{color:var(--muted)}
.cover p[data-s="not covered"] i{background:transparent;box-shadow:inset 0 0 0 1.5px var(--dim)}
.cover p[data-s="watched"] i{background:#e5b53a}

.ledger{list-style:none;margin:0;padding:0;display:grid;gap:5px;min-height:39px;align-content:start;font-size:12px;color:var(--dim);font-variant-numeric:tabular-nums}
.ledger li{display:flex;gap:10px;align-items:baseline;animation:rowin .5s var(--ease)}
.ledger li:first-child{color:var(--muted)}
.ledger li b{font-weight:500;color:var(--ink);flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ledger li .ok{color:var(--ok)}.ledger li .raw{color:var(--raw)}
.ledger li.none{animation:none;color:var(--dim)}
@keyframes rowin{from{opacity:0;transform:translateY(-5px)}to{opacity:1;transform:none}}

.note{margin:0;padding:9px 12px;border-radius:10px;background:var(--surface);border:1px solid var(--line);font-size:12px;color:var(--muted);line-height:1.4;-webkit-user-select:text;user-select:text}
.note.warn{background:var(--raw-bg);border-color:transparent;color:var(--raw)}
.note button{margin-left:6px;padding:0;border:0;background:none;color:var(--ink);text-decoration:underline;text-underline-offset:.2em;cursor:pointer}

.foot{display:flex;gap:8px;align-items:center;padding-top:2px}
.go{flex:1;height:36px;border:0;border-radius:99px;background:var(--ink);color:var(--bg);font-weight:500;font-size:13px;cursor:pointer;transition:transform .2s var(--ease)}
.go:active{transform:scale(.98)}
.quiet{height:36px;padding:0 14px;border:0;border-radius:99px;background:transparent;color:var(--muted);cursor:pointer;transition:color .2s,background .2s}
.quiet:hover,.quiet[aria-expanded="true"]{color:var(--ink);background:var(--surface-2)}
.more{display:grid;gap:1px;padding:4px;border-radius:12px;background:var(--surface);border:1px solid var(--line)}
.more button{display:flex;justify-content:space-between;align-items:center;width:100%;height:30px;padding:0 10px;border:0;border-radius:8px;background:none;text-align:left;cursor:pointer;font-size:12.5px}
.more button:hover{background:var(--surface-2)}
.more button span{color:var(--ok)}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style></head>
<body>
<main id="p" data-tone="off">
  <div class="top">
    <div class="brand"><svg viewBox="0 0 32 32" aria-hidden="true"><path d="M12 7.5H6v17h6M20 7.5h6v17h-6" fill="none" stroke-width="3"/><rect x="13" y="13" width="6" height="6" fill="#ff5a1f"/></svg>ExtraTunnel</div>
    <div class="tags"><span class="pill" data-test hidden title="Connect changes a pretend computer kept in a file, not this one">Test mode</span><span class="live" role="status"><i></i><span data-live>Starting</span></span></div>
  </div>

  <div class="stage" data-stage role="img" aria-label="The path of one AI request">
    <div class="zone" aria-hidden="true"></div>
    <canvas aria-hidden="true"></canvas>
    <div class="st" data-st="agent" aria-hidden="true"><b data-agent>Your tools</b><span>on this Mac</span></div>
    <div class="st" data-st="ai" aria-hidden="true"><b>AI provider</b><span data-ai-sub>sees stand-ins only</span></div>
    <div class="st tag" data-st="seal" aria-hidden="true"><b>Seal</b></div>
    <div class="st tag" data-st="restore" aria-hidden="true"><b>Restore</b></div>
  </div>

  <div class="sw">
    <div><h1><span data-title>Starting</span><span class="clock" data-clock hidden></span></h1><p data-sub>The gateway on this Mac is starting.</p></div>
    <button class="tog" type="button" role="switch" aria-pressed="false" aria-label="ExtraTunnel" data-tog><i></i></button>
    <button class="act" type="button" data-act hidden></button>
  </div>

  <p class="note warn" data-problem hidden></p>

  <div class="stats" aria-label="Today">
    <p class="stat seal" data-stat="requests"><b>0</b><span>requests today</span></p>
    <p class="stat raw" data-stat="kept"><b>0</b><span>details kept here</span></p>
    <p class="stat" data-stat="blocked"><b>0</b><span>blocked today</span></p>
  </div>

  <div class="pulse">
    <p class="cap" style="margin:0"><span>Last 30 minutes</span><b data-bars-n>0 requests</b></p>
    <div class="bars" data-bars aria-hidden="true"></div>
  </div>

  <div class="cover" data-cover aria-label="What is covered"></div>

  <ol class="ledger" data-ledger aria-label="Newest requests"></ol>

  <div class="phones" data-phones hidden>
    <p class="cap" style="margin:0"><span>Phones</span><button type="button" data-do="phones">Add a phone</button></p>
    <div data-phone-list></div>
  </div>

  <p class="note" data-info hidden></p>

  <div class="more" data-more hidden></div>
  <div class="foot">
    <button class="go" type="button" data-do="open">Open ExtraTunnel</button>
    <button class="quiet" type="button" data-more-btn aria-expanded="false">More</button>
    <button class="quiet" type="button" data-do="quit">Quit</button>
  </div>
</main>
<script>
/*MARKS*/
(function () {
  "use strict";
  var doc = document, OPEN = "⟦", CLOSE = "⟧";
  var $ = function (s, r) { return (r || doc).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || doc).querySelectorAll(s)); };
  var raf = window.requestAnimationFrame.bind(window);
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var root = $("#p"), stage = $("[data-stage]"), cv = $("canvas", stage), ctx = cv.getContext("2d"), zone = $(".zone", stage);
  var st = {}; $$(".st", stage).forEach(function (el) { st[el.getAttribute("data-st")] = el; });
  var model = null, lastN = null, shown = false, moreOpen = false, sentHeight = 0;

  function post(msg) {
    try { window.webkit.messageHandlers.etpanel.postMessage(JSON.stringify(msg)); } catch (e) { /* opened in a browser */ }
  }
  function esc(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
  function num(n) { return Number(n || 0).toLocaleString("en-US"); }
  function plural(n, one, many) { return num(n) + " " + (n === 1 ? one : (many || one + "s")); }

  /* ---------- The request path, as on the website: a stadium-shaped loop of characters. Out along the top,
     round the AI provider, back along the bottom, round your tools. Sealed means blue between the two brackets. ---------- */
  var RAWG = "0123456789ABCDEFGHKLMNPRSTWXYZ$#@%&", SEALG = [OPEN, CLOSE, "_", "N", "A", "M", "E", "1", "I", "D", "2", "="];
  var W = 0, H = 0, dpr = 1, g = null, parts = [], pkts = [], col = {}, running = false, last = 0, clock0 = 0, lastPaint = 0;
  var mode = "idle", speed = 0, sealMix = 0;   /* sealMix eases 0..1 so the stream changes colour, it does not jump */
  function colors() {
    var cs = getComputedStyle(root), v = function (n, d) { return cs.getPropertyValue(n).trim() || d; };
    col.raw = v("--raw", "#ff7d48"); col.seal = v("--seal", "#8ab8ff"); col.hot = v("--ink", "#fff"); col.ok = v("--ok", "#5ad98c");
    col.bg = v("--bg", "#09090a"); col.dim = v("--dim", "#66655f"); col.surf = v("--surface", "#111113");
  }
  function at(s) {
    var d = ((s % g.L) + g.L) % g.L, A = g.A, B = g.B, r = g.r, t, f, c, sn;
    if (d < g.len) { t = d / g.len; return [A[0] + (B[0] - A[0]) * t, A[1] - r, 0, -1, 0, 0]; }
    d -= g.len;
    if (d < g.arc) { f = d / r; c = Math.cos(f); sn = Math.sin(f); return [B[0] + r * sn, B[1] - r * c, sn, -c, 1, f]; }
    d -= g.arc;
    if (d < g.len) { t = d / g.len; return [B[0] - (B[0] - A[0]) * t, B[1] + r, 0, 1, 2, 0]; }
    d -= g.len; f = d / r; c = Math.cos(f); sn = Math.sin(f);
    return [A[0] - r * sn, A[1] + r * c, -sn, c, 3, f];
  }
  function mod(s) { return ((s % g.L) + g.L) % g.L; }
  function between(s) { var d = mod(s); return d >= g.sSeal && d < g.sRestore; }
  function hotAt(s) { var d = mod(s); return Math.abs(d - g.sSeal) < 6 || Math.abs(d - g.sRestore) < 6; }
  function place(el, x, y, tx, ty, align) {
    el.style.left = x.toFixed(1) + "px"; el.style.top = y.toFixed(1) + "px";
    el.style.setProperty("--tx", tx); el.style.setProperty("--ty", ty); el.style.textAlign = align || "left";
  }
  function layout() {
    var b = stage.getBoundingClientRect(); W = b.width; H = b.height; dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (!W || !H) { return; }
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
    var r = 48, A = [r + 20, H * 0.5], B = [W - r - 20, H * 0.5];
    var len = B[0] - A[0], arc = Math.PI * r;
    g = { A: A, B: B, r: r, len: len, arc: arc, L: 2 * len + 2 * arc, sSeal: len * 0.28, sEdge: len * 0.6,
      sAI: len + arc / 2, sRestore: len + arc + len * 0.52, sAgent: 2 * len + arc + arc / 2 };
    g.edgeX = at(g.sEdge)[0];
    zone.style.setProperty("--bx", (g.edgeX / W * 100).toFixed(2) + "%");
    var ps = at(g.sSeal), pr = at(g.sRestore);
    place(st.seal, ps[0], ps[1] - 24, "-50%", "-100%", "center");
    place(st.restore, pr[0], pr[1] + 24, "-50%", "0%", "center");
    place(st.agent, A[0] - 14, A[1], "0%", "-50%", "left");
    place(st.ai, B[0] + 14, B[1], "-100%", "-50%", "right");
    parts = [];
    [[-10, 0.5, 10], [0, 1, 12], [10, 0.5, 10]].forEach(function (row) {
      for (var s = 0; s < g.L; s += 9.2) {
        parts.push({ s: s + Math.random() * 5, o: row[0] + (Math.random() - 0.5) * 3, a: row[1] * (0.7 + Math.random() * 0.3), z: row[2], c: (Math.random() * 997) | 0, ph: Math.random() * 6.28 });
      }
    });
    colors();
  }
  function brackets(s, c, alpha) {
    var p = at(s), nx = p[2], ny = p[3], tx = -ny, ty = nx, h = 18, gap = 11, serif = 6;
    ctx.strokeStyle = c; ctx.lineWidth = 2; ctx.globalAlpha = alpha; ctx.beginPath();
    [-1, 1].forEach(function (sd) {
      var cx = p[0] + tx * gap * sd, cy = p[1] + ty * gap * sd, sx = -tx * serif * sd, sy = -ty * serif * sd;
      ctx.moveTo(cx + nx * h + sx, cy + ny * h + sy); ctx.lineTo(cx + nx * h, cy + ny * h);
      ctx.lineTo(cx - nx * h, cy - ny * h); ctx.lineTo(cx - nx * h + sx, cy - ny * h + sy);
    });
    ctx.stroke(); ctx.globalAlpha = 1;
  }
  function paint(t, dt) {
    if (!g) { return; }
    var busy = !!(model && model.busy), sealing = mode === "sealed", idle = mode === "idle";
    sealMix += ((sealing ? 1 : 0) - sealMix) * Math.min(1, dt * 3.2); if (reduce || !dt) { sealMix = sealing ? 1 : 0; }
    speed += ((idle ? 6 : sealing ? 58 : 30) - speed) * Math.min(1, dt * 2.5);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    ctx.textAlign = "center"; ctx.textBaseline = "middle";
    var groups = [[], [], [], [], [], []], front = g.sSeal + (g.sRestore - g.sSeal) * sealMix;
    for (var i = 0; i < parts.length; i++) {
      var q = parts[i]; q.s += dt * speed;
      var p = at(q.s), d = mod(q.s), k = 0;
      if (sealMix > 0.001 && d >= g.sSeal && d < front) { k = 1; }     /* the blue grows out from the seal when it comes on */
      if (sealMix > 0.5 && hotAt(q.s)) { k = 2; }
      groups[k * 2 + (q.z > 11 ? 1 : 0)].push(q, p[0] + p[2] * q.o, p[1] + p[3] * q.o, k);
    }
    var fills = idle ? [col.dim, col.dim, col.dim, col.dim, col.dim, col.dim] : [col.raw, col.raw, col.seal, col.seal, col.hot, col.hot];
    groups.forEach(function (list, gi) {
      if (!list.length) { return; }
      ctx.fillStyle = fills[gi]; ctx.font = "500 " + (gi % 2 ? 12 : 10) + "px ui-monospace, Menlo, monospace";
      for (var j = 0; j < list.length; j += 4) {
        var q = list[j], k = list[j + 3];
        ctx.globalAlpha = Math.min(1, q.a * (0.55 + 0.45 * Math.sin(q.ph + t * 2.3)) * (k === 2 ? 1.3 : 1) * (idle ? 0.55 : 1));
        ctx.fillText(k === 1 ? SEALG[q.c % SEALG.length] : RAWG[q.c % RAWG.length], list[j + 1], list[j + 2]);
      }
    });
    ctx.globalAlpha = 1;
    /* the brackets are green and closed while sealing, grey while not; they breathe while a change is being made */
    var ba = sealing ? 0.85 : 0.4;
    if (busy && !reduce) { ba = 0.35 + 0.5 * (0.5 + 0.5 * Math.sin(t * 5)); }
    brackets(g.sSeal, sealing || busy ? col.ok : col.dim, ba); brackets(g.sRestore, sealing || busy ? col.ok : col.dim, ba);
    /* real requests, spelled out in the stream: what was found, then what was sent in its place */
    ctx.font = "600 12px ui-monospace, Menlo, monospace"; ctx.shadowColor = col.bg; ctx.shadowBlur = 9;
    pkts.forEach(function (pk) {
      var raw = pk.raw, alt = pk.alt, n = Math.max(raw.length, alt.length), cw = 7.4, p = at(pk.s), a = pk.fade;
      /* the words are level, so they are shown on the two straight runs and fade out as a bend begins */
      if (p[4] === 1 || p[4] === 3) { a *= Math.max(0, 1 - Math.min(p[5], Math.PI - p[5]) / 0.3); }
      if (a < 0.03) { return; }
      ctx.shadowBlur = 0; ctx.globalAlpha = a * 0.9; ctx.fillStyle = p[0] < g.edgeX ? col.surf : col.bg;
      var pw = n * cw + 16, ph = 20;
      ctx.beginPath();
      if (ctx.roundRect) { ctx.roundRect(p[0] - pw / 2, p[1] - ph / 2, pw, ph, 10); } else { ctx.rect(p[0] - pw / 2, p[1] - ph / 2, pw, ph); }
      ctx.fill(); ctx.shadowBlur = 9;
      for (var c = 0; c < n; c++) {
        var o = c - (n - 1) / 2, sc = p[4] === 2 ? pk.s - o * cw : pk.s + o * cw, sealed = between(sc), ch = (sealed ? alt[c] : raw[c]) || " ";
        ctx.globalAlpha = a; ctx.fillStyle = hotAt(sc) ? col.hot : sealed ? col.seal : col.raw;
        ctx.fillText(ch, p[0] + o * cw, p[1]);
      }
    });
    ctx.shadowBlur = 0; ctx.globalAlpha = 1;
  }
  function pop(name) { var el = st[name]; el.classList.remove("pop"); void el.offsetWidth; el.classList.add("pop"); }
  function launch(e) {
    if (!g || pkts.length > 3) { return; }
    var stopped = e.verdict === "stopped", open = e.verdict === "passed" || e.seen, k = e.kept;
    $("[data-agent]").textContent = e.who; pop("agent");
    pkts.push({ s: g.sAgent, s0: g.sAgent, fade: 1, stopped: stopped,
      raw: stopped ? "stopped here" : open ? "sent as written" : k ? plural(k, "real value") : "nothing private",
      alt: open ? "sent as written" : k ? plural(k, "stand-in") : "nothing private" });
  }
  function step(pk, dt) {
    pk.s += dt * 132;
    var d = pk.s - pk.s0, toSeal = mod(g.sSeal - pk.s0);
    if (pk.stopped && d >= toSeal - 46) { pk.s -= dt * 132; pk.fade -= dt * 1.1; if (pk.fade <= 0) { pk.done = true; } return; }
    if (!pk.ai && d >= mod(g.sAI - pk.s0)) { pk.ai = true; pop("ai"); }
    if (d >= g.L) { pk.done = true; }
  }
  function frame(now) {
    if (!running) { return; }
    raf(frame);
    if (now - lastPaint < 30) { return; }
    var dt = Math.min(0.06, (now - (last || now)) / 1000); last = now; lastPaint = now;
    pkts.forEach(function (pk) { step(pk, dt); });
    pkts = pkts.filter(function (pk) { return !pk.done; });
    paint((now - clock0) / 1000, dt);
  }
  function start() { if (running || reduce) { paint(0, 0); return; } running = true; last = 0; clock0 = performance.now(); raf(frame); }
  function stop() { running = false; }

  /* ---------- Numbers that count up to their new value ---------- */
  function setNumber(el, to) {
    var b = $("b", el), from = el._n || 0;
    if (from === to && b.textContent) { return; }
    el._n = to;
    if (reduce || !shown || el._first === undefined) { el._first = 1; b.textContent = num(to); return; }
    el.classList.remove("bump"); void el.offsetWidth; el.classList.add("bump");
    var t0 = performance.now();
    (function tick(now) {
      var k = Math.min(1, (now - t0) / 520), e = 1 - Math.pow(1 - k, 3);
      b.textContent = num(Math.round(from + (to - from) * e));
      if (k < 1 && el._n === to) { raf(tick); }
    })(t0);
  }
  /* the running time since Connect, as on every ExtraTunnel surface: 4:07 under an hour, 1:04:07 after.
     The app's clock and the page's are the same machine's, so the model's `now` is only used to start counting. */
  var skew = 0, clockTimer = null;
  function elapsed(since) {
    var s = Math.max(0, Math.floor(Date.now() / 1000 + skew - since)), h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), x = s % 60;
    return (h ? h + ":" + (m < 10 ? "0" : "") : "") + m + ":" + (x < 10 ? "0" : "") + x;
  }
  function tickClock() {
    var el = $("[data-clock]"), on = !!(model && model.since && model.state === "Connected" && !model.busy);
    el.hidden = !on;
    if (on) { el.textContent = elapsed(model.since); }
    $$("[data-phone-since]").forEach(function (p) { $("span", p).textContent = "Connected · " + elapsed(+p.getAttribute("data-phone-since")); });
  }
  function hhmmss(ts) {
    var d = new Date(ts * 1000);
    return [d.getHours(), d.getMinutes(), d.getSeconds()].map(function (v) { return (v < 10 ? "0" : "") + v; }).join(":");
  }

  /* ---------- Draw what the app says ---------- */
  var bars = $("[data-bars]");
  for (var i = 0; i < 30; i++) { bars.appendChild(doc.createElement("i")); }
  bars.lastChild.className = "now";
  var tog = $("[data-tog]"), act = $("[data-act]");

  function render(m) {
    var first = model === null;
    model = m;
    root.setAttribute("data-tone", m.icon);
    $("[data-live]").textContent = m.busy ? "Working" : m.icon === "on" ? "Live" : m.icon === "alert" ? "Needs you" : m.state === "Starting" ? "Starting" : "Off";
    $("[data-test]").hidden = !m.sandbox;
    $("[data-title]").textContent = m.busy || m.state;
    $("[data-sub]").textContent = m.failed || m.sub;
    var sealing = m.on && (m.state === "Connected" || m.state === "Needs you");
    mode = (m.state === "Starting" || m.state === "Could not start" || (!m.on && m.setup)) ? "idle" : sealing ? "sealed" : "open";
    var ai = $("[data-ai-sub]");
    ai.textContent = mode === "open" ? "sees everything" : mode === "sealed" ? "sees stand-ins only" : "not connected yet";
    ai.className = mode === "open" ? "raw" : mode === "sealed" ? "seal" : "";

    /* the switch, or the one thing to do instead of it */
    var other = m.setup ? ["Create your account", "open"] : m.state === "Could not start" ? ["Try again", "restart"] : null;
    tog.hidden = !!other; act.hidden = !other;
    if (other) { act.textContent = other[0]; act.setAttribute("data-do", other[1]); }
    tog.setAttribute("aria-pressed", m.on ? "true" : "false");
    tog.disabled = !m.can_flip || !!m.busy;
    tog.classList.toggle("busy", !!m.busy);
    tog.setAttribute("aria-label", m.on ? "Disconnect ExtraTunnel" : "Connect ExtraTunnel");

    if (m.now) { skew = m.now - Date.now() / 1000; }
    var phones = m.phones || [], wrap = $("[data-phones]");
    wrap.hidden = !!(m.setup || m.state === "Starting" || m.state === "Could not start");
    $("[data-phone-list]").innerHTML = phones.length ? phones.map(function (p) {
      return '<p class="ph"' + (p.on ? " data-on" : "") + (p.on && p.since ? ' data-phone-since="' + Number(p.since) + '"' : "") +
        "><i></i><b>" + esc(p.name) + "</b><span>" + esc(p.state) + "</span></p>";
    }).join("") : '<p class="none">Add your phone and its AI apps go through this ' + (navigator.platform.indexOf("Mac") === 0 ? "Mac" : "computer") + " too.</p>";
    tickClock();

    var problem = $("[data-problem]");
    problem.hidden = !m.problem; problem.textContent = m.problem || "";

    ["requests", "kept", "blocked"].forEach(function (k) { setNumber($('[data-stat="' + k + '"]'), m.today[k]); });

    var top = Math.max.apply(null, m.bins.concat([1])), total = 0;
    m.bins.forEach(function (n, i) {
      var el = bars.children[i]; total += n;
      el.style.height = (n ? Math.max(5, Math.round(n / top * 30)) : 2) + "px"; el.classList.toggle("has", n > 0);
    });
    $("[data-bars-n]").textContent = plural(total, "request");

    $("[data-cover]").innerHTML = m.surfaces.map(function (s) {
      var mk = MARKS[s.id];
      return '<p data-s="' + esc(s.state) + '"><i></i>' + (mk ? '<em aria-hidden="true"' + (mk[0] ? ' style="--brand:' + mk[0] + '"' : "") +
        '><svg viewBox="0 0 24 24" focusable="false"><path d="' + mk[1] + '"/></svg></em>' : "") + "<b>" + esc(s.name) + "</b><span>" + esc(s.label || "") + "</span></p>";
    }).join("");

    var ledger = $("[data-ledger]"), rows = m.events.slice(-3).reverse();
    ledger.innerHTML = rows.length ? rows.map(function (e, i) {
      var what = e.verdict === "stopped" ? '<span class="raw">stopped</span>' : e.verdict === "passed" ? "<span>sent as written</span>"
        : e.kept ? '<span class="ok">' + plural(e.kept, "detail") + " sealed</span>"
          : e.seen ? "<span>" + plural(e.seen, "detail") + " seen, sent as written</span>" : "<span>nothing private</span>";
      return "<li" + (i || e.n === ledger._top ? ' style="animation:none"' : "") + "><span>" + hhmmss(e.ts) + "</span><b>" + esc(e.who) + "</b>" + what + "</li>";
    }).join("") : '<li class="none">' + (mode === "sealed" ? "Nothing has gone through yet. Requests show up here as they are sealed." : "Requests show up here once you are connected.") + "</li>";
    ledger._top = rows.length ? rows[0].n : 0;

    var info = $("[data-info]"), lines = m.notes.slice();
    if (m.model) { lines.push(m.model); }
    info.hidden = !lines.length;
    info.innerHTML = lines.map(esc).join("<br>") + (m.model_retry ? '<button type="button" data-do="models">Try the download again</button>' : "");

    var more = [];
    if (m.login !== null && m.login !== undefined) { more.push(["login", "Open at login", m.login ? "On" : ""]); }
    if (m.cli !== null && m.cli !== undefined) { more.push(["cli", m.cli ? "Remove command-line tool" : "Install command-line tool…", ""]); }
    if (m.addon) { more.push(["addon", "Show browser add-on folder", ""]); }
    more.push(["logs", "Show the logs", ""]);
    $("[data-more]").innerHTML = more.map(function (x) { return '<button type="button" data-do="' + x[0] + '">' + esc(x[1]) + "<span>" + esc(x[2]) + "</span></button>"; }).join("");

    /* a request that arrived since the last look travels the path; what was already there when the panel opened does not */
    if (lastN !== null && shown) { m.events.forEach(function (e) { if (e.n > lastN) { launch(e); } }); }
    lastN = m.last || lastN || 0;
    if (!running) { paint(0, 0); }
    if (first) { layout(); paint(0, 0); }
    size();
  }
  function size() {
    var h = Math.ceil(root.getBoundingClientRect().height);
    if (h && h !== sentHeight) { sentHeight = h; post({ height: h }); }
  }

  doc.addEventListener("click", function (ev) {
    var b = ev.target.closest ? ev.target.closest("button") : null;
    if (!b) { return; }
    if (b === tog) { if (!tog.disabled) { tog.classList.add("busy"); post({ action: "toggle" }); } return; }
    if (b.hasAttribute("data-more-btn")) {
      moreOpen = !moreOpen; $("[data-more]").hidden = !moreOpen; b.setAttribute("aria-expanded", moreOpen ? "true" : "false"); size(); return;
    }
    var name = b.getAttribute("data-do");
    if (name) { post({ action: name }); }
  });
  doc.addEventListener("keydown", function (ev) { if (ev.key === "Escape") { post({ action: "close" }); } });
  window.addEventListener("resize", function () { layout(); if (!running) { paint(0, 0); } });
  var lightQ = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
  function scheme() { post({ scheme: lightQ && lightQ.matches ? "light" : "dark" }); }
  if (lightQ) { lightQ.addEventListener("change", function () { colors(); scheme(); if (!running) { paint(0, 0); } }); }

  window.ETPanel = {
    update: function (m) { try { render(m); } catch (e) { post({ error: String(e && e.stack || e) }); } },
    /* the app says when the panel is on screen, so nothing is drawn while it is not */
    visible: function (on) {
      shown = !!on;
      if (clockTimer) { clearInterval(clockTimer); clockTimer = null; }
      if (shown) { clockTimer = setInterval(tickClock, 1000); tickClock(); }
      if (shown) { layout(); start(); size(); } else { stop(); pkts = []; if (moreOpen) { moreOpen = false; $("[data-more]").hidden = true; $("[data-more-btn]").setAttribute("aria-expanded", "false"); } }
    }
  };
  layout();
  scheme();
  post({ ready: true });
})();
</script>
</body></html>
"""
