# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Rebuild app/extratunnel/web/assets/js/brand-icons.js: the brand marks of every AI tool, AI provider and connector
the app names, bundled so the product never fetches an icon at run time.

    npm pack simple-icons && tar xzf simple-icons-*.tgz        # in a scratch folder
    cd app && .venv/bin/python scripts/make_brand_icons.py /path/to/package

Marks come from Simple Icons (CC0). Products Simple Icons does not carry keep a letter mark in their brand colour;
nothing is drawn by hand. Products Simple Icons lacks take the vendor's own mark from app/scripts/brand-sources/
(fetched once by scripts/fetch_brand_sources.py, listed in its sources.json): SVG is embedded as sanitised inline
markup, PNG as a data: URI downscaled to 64 px with the macOS sips tool. The OpenAI knot is not in Simple Icons any more, so it is read from the site's own
website/src/partials/icon-chatgpt.html (an earlier Simple Icons release, also CC0).
"""
from __future__ import annotations

import base64
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP))

from extratunnel import apps, connectors, teamroutes  # noqa: E402

OUT = APP / "extratunnel" / "web" / "assets" / "js" / "brand-icons.js"
SOURCES = APP / "scripts" / "brand-sources"
OPENAI_PARTIAL = APP.parent / "website" / "src" / "partials" / "icon-chatgpt.html"

# Product name or app id -> Simple Icons slug. Only real matches: a product whose own mark is not in Simple Icons
# is left out here and gets a letter mark.
SLUG = {
    # apps (ids from apps.py and the desktop panel)
    "claude-code": "claude", "claude": "claude", "codex": "openai", "cursor": "cursor", "gemini-cli": "googlegemini",
    "chatgpt": "openai", "gemini": "googlegemini", "copilot": "githubcopilot", "windsurf": "windsurf",
    # the Deploy page (Windows takes Microsoft's own four squares from brand-sources)
    "Apple": "apple", "Google Chrome": "googlechrome",
    # connectors
    "Okta": "okta", "Google Workspace": "google", "Auth0": "auth0", "Splunk": "splunk", "Elastic": "elastic",
    "Google SecOps": "googlechronicle", "Sumo Logic": "sumologic", "Datadog": "datadog", "Jira": "jira",
    "Opsgenie": "opsgenie", "PagerDuty": "pagerduty", "Palo Alto Prisma Access": "paloaltonetworks",
    "Cisco Umbrella": "cisco", "Cloudflare Gateway": "cloudflare", "Symantec": "symantec", "Symantec DLP": "symantec",
    "OpenAI": "openai", "Anthropic": "anthropic", "Google Gemini": "googlegemini", "Mistral": "mistralai",
    "OpenRouter": "openrouter", "Claude Code": "claude", "Codex": "openai", "Cursor": "cursor",
    "Gemini CLI": "googlegemini", "ChatGPT": "openai", "Claude": "claude", "Gemini": "googlegemini",
    # AI tools (product names from guard/hosts.json)
    "ChatGPT uploads, files and static assets": "openai", "OpenAI sign-in": "openai",
    "Claude artifacts and page content": "claude", "OpenAI API": "openai", "Anthropic API": "anthropic",
    "Google Gemini API": "googlegemini", "Google Vertex AI": "googlecloud", "GitHub Models": "github",
    "DeepSeek": "deepseek", "Perplexity": "perplexity", "Replicate API": "replicate",
    "Hugging Face inference": "huggingface", "Nvidia NIM API": "nvidia", "Qwen (Alibaba)": "qwen",
    "Kimi (Moonshot)": "kimi", "Zhipu / Z.ai": "zdotai", "MiniMax": "minimax", "Doubao (ByteDance)": "bytedance",
    "Baidu Ernie": "baidu", "ElevenLabs": "elevenlabs", "Deepgram API": "deepgram",
    "Cloudflare AI Gateway": "cloudflare", "Vercel AI Gateway": "vercel", "Poe": "poe", "Meta AI": "metaai",
    "Hugging Face Spaces apps": "huggingface", "Google AI Studio": "google", "NotebookLM": "notebooklm",
    "Duck.ai": "duckduckgo", "Proton Lumo": "proton", "GitHub Copilot": "githubcopilot",
    "Windsurf, Codeium and Devin": "windsurf", "JetBrains AI Assistant": "jetbrains",
    "Gemini Code Assist and Gemini CLI": "googlegemini", "Google Jules and Antigravity": "googlejules",
    "Zed AI": "zedindustries", "Warp": "warp", "Replit": "replit", "v0": "v0", "Cline": "cline",
    "CodeRabbit": "coderabbit", "Grammarly": "grammarly", "DeepL": "deepl", "Zoom AI Companion (stand-alone)": "zoom",
    "Suno": "suno",
}

# Letter marks: the brand colour where it is well known, else the theme ink.
MS = "0078D4"
LETTER_HEX = {
    "Microsoft Entra ID": MS, "Microsoft Sentinel": MS, "Microsoft Teams": "5059C9", "Microsoft Intune": MS,
    "Microsoft Purview": MS, "Azure OpenAI": MS, "Azure OpenAI and Azure AI Foundry": MS, "Microsoft Copilot": MS,
    "Microsoft 365 Copilot app": MS, "Copilot in Edge and Bing chat back end": MS, "Ping Identity": "B3282D",
    "Duo": "6DC04B", "IBM QRadar": "0F62FE", "CrowdStrike Falcon LogScale": "E01E26", "Rapid7 InsightIDR": "E95F2B",
    "Slack": "4A154B", "ServiceNow": "62D84E", "Zscaler": "0090D7", "Amazon Bedrock": "FF9900",
    "Amazon Q Developer and CodeWhisperer": "FF9900", "Groq API": "F55036", "Cohere API": "39594D",
    "Adobe Firefly": "FF0000",
}
LETTER_TEXT = {"sdk": "{ }"}


def letters(name):
    words = re.sub(r"[^A-Za-z0-9 ]", " ", name).split()
    return (words[0][0] + words[1][0] if len(words) > 1 else name[:2]).upper()


def glyph_hex(hex_):
    """None when the brand colour is too near black or white to read on both themes: the page uses its ink."""
    if not hex_:
        return None
    r, g, b = (int(hex_[i:i + 2], 16) / 255 for i in (0, 2, 4))
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in (r, g, b)]
    lum = 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
    return None if lum < 0.035 or lum > 0.8 else "#" + hex_.upper()


def names():
    out = [a["id"] for a in apps.CATALOGUE] + ["copilot", "windsurf"]
    out += [c["name"] for c in connectors.CATALOGUE] + [t["name"] for t in teamroutes._catalogue_tools()]
    out += ["Apple", "Windows", "Google Chrome"]          # the Deploy page's script and browser-policy tiles
    return list(dict.fromkeys(out))


# ---- vendor marks from brand-sources/ ---------------------------------------------------------------------------

# A source that is a symbol + wordmark lockup: the view box of the symbol alone, and the wordmark's elements to drop.
SYMBOL_ONLY = {"microsoft-sentinel.svg": ("0 0 72 72", "path")}   # Microsoft's four squares, without "Microsoft"

DROP_ELEMENTS = r"script|foreignObject|metadata|title|desc|image|iframe|audio|video|sodipodi:[\w-]+|inkscape:[\w-]+"


def lum(hex_):
    hex_ = hex_.lstrip("#")
    if len(hex_) == 3:
        hex_ = "".join(c * 2 for c in hex_)
    r, g, b = (int(hex_[i:i + 2], 16) / 255 for i in (0, 2, 4))
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in (r, g, b)]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def inline_styles(svg):
    """Fold `.cls{...}` rules of a <style> block into style attributes (a <style> in inline SVG would leak into the
    page and collide with other marks), then drop the block."""
    rules, tags = {}, {}
    for block in re.findall(r"<style[^>]*>(.*?)</style>", svg, re.S | re.I):
        block = re.sub(r"<!\[CDATA\[|\]\]>|/\*.*?\*/", "", block, flags=re.S)
        for sels, body in re.findall(r"([^{}]+)\{([^}]*)\}", block):
            for sel in sels.split(","):
                sel = sel.strip()
                if re.fullmatch(r"\.[\w-]+", sel):
                    rules[sel[1:]] = rules.get(sel[1:], "") + body.strip().rstrip(";") + ";"
                elif re.fullmatch(r"[a-z]+", sel) and not sel.startswith("@"):
                    tags[sel] = tags.get(sel, "") + body.strip().rstrip(";") + ";"
    svg = re.sub(r"<style[^>]*>.*?</style>", "", svg, flags=re.S | re.I)

    def apply(m):
        tag, cls = m.group(0), m.group(2)
        extra = "".join(rules.get(c, "") for c in cls.split())
        tag = tag.replace(m.group(1), "")
        if extra:
            tag = re.sub(r"^<([\w:-]+)", lambda t: '<%s style="%s"' % (t.group(1), extra), tag)
        return tag
    svg = re.sub(r"<[\w:-]+[^>]*?(\s+class=\"([^\"]*)\")[^>]*>", apply, svg)
    for tag, body in tags.items():   # a bare `path {...}` rule: weaker than the element's own style, so it goes first
        svg = re.sub(r"<%s\b(?![^>]*\bstyle=)" % tag, '<%s style="%s"' % (tag, body), svg)
        svg = re.sub(r"<%s\b([^>]*?)\bstyle=\"" % tag, lambda m: '<%s%sstyle="%s' % (tag, m.group(1), body), svg)
    return svg


def sanitise_svg(raw, key):
    """Inline-safe SVG markup: no scripts, event handlers, external references, styles or editor cruft; ids prefixed
    with the brand key so two marks on a page never share a gradient; no xmlns (brand.js adds the SVG namespace)."""
    s = raw.decode("utf-8", "replace")
    s = s[s.lower().index("<svg"):]
    s = s[:s.lower().rindex("</svg>") + 6]
    s = re.sub(r"<!--.*?-->|<!\[CDATA\[.*?\]\]>|<!DOCTYPE[^>]*>", "", s, flags=re.S)
    s = re.sub(r"<(%s)\b[^>]*/>" % DROP_ELEMENTS, "", s, flags=re.S | re.I)
    s = re.sub(r"<(%s)\b[^>]*>.*?</\1\s*>" % DROP_ELEMENTS, "", s, flags=re.S | re.I)
    s = inline_styles(s)
    s = re.sub(r"\s+on[a-z]+\s*=\s*(\"[^\"]*\"|'[^']*')", "", s, flags=re.I)
    # root: keep only what draws
    root = re.match(r"<svg\b([^>]*)>", s)
    attrs = dict(re.findall(r"([\w:-]+)=\"([^\"]*)\"", root.group(1)))
    vb = attrs.get("viewBox") or "0 0 %s %s" % (re.sub(r"[^\d.]", "", attrs.get("width", "24")) or 24,
                                                  re.sub(r"[^\d.]", "", attrs.get("height", "24")) or 24)
    keep = {k: v for k, v in attrs.items() if k in ("fill", "fill-rule", "clip-rule", "stroke", "stroke-width",
                                                     "stroke-linecap", "stroke-linejoin", "style")}
    keep["viewBox"] = vb
    s = "<svg " + " ".join('%s="%s"' % kv for kv in keep.items()) + ">" + s[root.end():]
    s = re.sub(r"\s+xmlns(:[\w-]+)?=\"[^\"]*\"", "", s)
    s = re.sub(r"\s+(sodipodi|inkscape|serif|data-name|data-[\w-]+)(:[\w-]+)?=\"[^\"]*\"", "", s)
    s = s.replace("xlink:href", "href")
    # references: only to ids inside this mark
    s = re.sub(r"\s+href=\"(?!#)[^\"]*\"", "", s)
    s = re.sub(r"url\(\s*['\"]?(?!#)[^)]*\)", "none", s)
    s = re.sub(r"\bid=\"([^\"]+)\"", lambda m: 'id="%s-%s"' % (key, m.group(1)), s)
    s = re.sub(r"url\(\s*['\"]?#([^)'\"]+)['\"]?\s*\)", lambda m: "url(#%s-%s)" % (key, m.group(1)), s)
    s = re.sub(r"href=\"#([^\"]+)\"", lambda m: 'href="#%s-%s"' % (key, m.group(1)), s)
    s = re.sub(r">\s+<", "><", re.sub(r"[ \t\r\n]+", " ", s)).strip()
    return s


def svg_tone(svg):
    """"ink" when every colour the mark paints is near black (it vanishes on the dark theme), "paper" when every
    colour is near white (it vanishes on the light theme), else None. Gradients count as colour."""
    if "Gradient" in svg:
        return None
    cols = re.findall(r"(?:fill|stop-color|stroke)[:=]\s*\"?\s*(#[0-9a-fA-F]{3,6}\b|black|white|none|currentColor)", svg)
    cols = [c for c in cols if c != "none"]
    unfilled = re.search(r"<(path|circle|rect|polygon|ellipse)\b(?![^>]*\bfill)", svg) and \
        not re.match(r"<svg[^>]*\bfill=\"(?!none)", svg)
    lums = [0 if c in ("black", "currentColor") else 1 if c == "white" else lum(c) for c in cols]
    if unfilled:
        lums.append(0)
    if not lums:
        return None
    return "ink" if max(lums) < 0.03 else "paper" if min(lums) > 0.8 else None


def sips(args):
    subprocess.run(["sips"] + args, check=True, capture_output=True)


def png_mark(path):
    """(data: URI of the mark at 64 px max, tone) for a PNG or ICO source. Tone as svg_tone, from the opaque pixels
    of a 16 px BMP copy, and only when most of the square is transparent (an app-icon tile reads on both themes)."""
    with tempfile.TemporaryDirectory() as tmp:
        png, bmp = Path(tmp) / "m.png", Path(tmp) / "m.bmp"
        raw = path.read_bytes()
        if raw[:4] == b"\x00\x00\x01\x00":
            # an .ico: take its largest frame (sips reads only the first, often 16 px)
            count = struct.unpack_from("<H", raw, 4)[0]
            frames = [struct.unpack_from("<BBBBHHII", raw, 6 + 16 * i) for i in range(count)]
            w, _, _, _, _, _, size, off = max(frames, key=lambda f: (f[0] or 256, f[5]))
            frame = raw[off:off + size]
            if frame[:8] == b"\x89PNG\r\n\x1a\n":
                path = Path(tmp) / "frame.png"
                path.write_bytes(frame)
            else:   # a BMP frame: wrap it as a one-image .ico so sips reads that frame
                path = Path(tmp) / "frame.ico"
                path.write_bytes(struct.pack("<HHH", 0, 1, 1) + raw[6 + 16 * frames.index(max(frames, key=lambda f: (f[0] or 256, f[5]))):][:12] + struct.pack("<I", 22) + frame)
        sips(["-s", "format", "png", str(path), "--out", str(png)])
        w, h = (int(x) for x in re.findall(r"pixel(?:Width|Height): (\d+)",
                subprocess.run(["sips", "-g", "pixelWidth", "-g", "pixelHeight", str(png)],
                               capture_output=True, text=True).stdout))
        if max(w, h) > 64:
            sips(["-Z", "64", str(png)])
        data = png.read_bytes()
        sips(["-s", "format", "bmp", "-z", "16", "16", str(png), "--out", str(bmp)])
        b = bmp.read_bytes()
    off, bw, bh, bpp = struct.unpack_from("<I", b, 10)[0], *struct.unpack_from("<iiHH", b, 18)[:2], struct.unpack_from("<H", b, 28)[0]
    tone = None
    if bpp == 32:
        px = [struct.unpack_from("<BBBB", b, off + i * 4) for i in range(abs(bw) * abs(bh))]
        solid = [(r, g, bl) for bl, g, r, a in px if a > 128]
        if len(solid) < 0.75 * len(px) and solid:
            ls = [lum("%02x%02x%02x" % c) for c in solid]
            tone = "ink" if max(ls) < 0.05 else "paper" if min(ls) > 0.8 else None
    return "data:image/png;base64," + base64.b64encode(data).decode(), tone


def vendor_marks():
    """name -> (art key, [kind, markup or data URI, tone]) for every product with a fetched source."""
    index = json.loads((SOURCES / "sources.json").read_text()) if (SOURCES / "sources.json").exists() else {}
    out, by_file = {}, {}
    for name, entry in index.items():
        f = entry["file"]
        if f not in by_file:
            key = "v-" + Path(f).stem
            path = SOURCES / f
            raw = path.read_bytes()
            wrapped = path.suffix == ".svg" and re.search(rb'<image\b[^>]*href="data:image/(?:png|jpeg);base64,([^"]+)"', raw)
            if wrapped and not re.search(rb"<(path|circle|rect|polygon|ellipse)\b", raw):
                # an SVG that only wraps a raster: embed the raster itself
                with tempfile.TemporaryDirectory() as tmp:
                    (Path(tmp) / "w.img").write_bytes(base64.b64decode(re.sub(rb"\s", b"", wrapped.group(1))))
                    uri, tone = png_mark(Path(tmp) / "w.img")
                by_file[f] = (key, ["png", uri, tone])
            elif path.suffix == ".svg":
                svg = sanitise_svg(raw, key)
                if f in SYMBOL_ONLY:
                    box, drop = SYMBOL_ONLY[f]
                    svg = re.sub(r'viewBox="[^"]*"', 'viewBox="%s"' % box, re.sub(r"<%s\b[^>]*/>" % drop, "", svg), count=1)
                by_file[f] = (key, ["svg", svg, svg_tone(svg)])
            else:
                uri, tone = png_mark(path)
                by_file[f] = (key, ["png", uri, tone])
        out[name] = by_file[f]
    return out


def main(pkg):
    pkg = Path(pkg)
    meta = {i["slug"]: i for i in json.loads((pkg / "data" / "simple-icons.json").read_text())}
    def path_of(svg):
        return re.search(r'<path d="([^"]+)"', svg).group(1)
    openai = path_of(OPENAI_PARTIAL.read_text())
    icons, brands, fell = {}, {}, []
    vendor, art = vendor_marks(), {}
    for key in names():
        slug = SLUG.get(key)
        if not slug and key in vendor:
            slug = vendor[key][0]
            art[slug] = vendor[key][1]
            brands[key.lower()] = slug
            continue
        if slug == "openai":
            icons[slug] = [None, openai]
        elif slug:
            icons[slug] = [glyph_hex(meta[slug]["hex"]), path_of((pkg / "icons" / (slug + ".svg")).read_text())]
        if slug:
            brands[key.lower()] = slug
        else:
            brands[key.lower()] = [LETTER_TEXT.get(key) or letters(key), glyph_hex(LETTER_HEX.get(key))]
            fell.append(key)
    head = ("/* GENERATED by app/scripts/make_brand_icons.py; do not edit by hand.\n"
            "   Marks: Simple Icons " + json.loads((pkg / "package.json").read_text())["version"] + " (CC0 1.0, simpleicons.org);"
            " OpenAI from website/src/partials (an earlier Simple Icons release);\n"
            "   ART: the vendors' own marks from app/scripts/brand-sources (see its sources.json for where each came from).\n"
            "   Every mark is a trademark of its owner, shown only to say which products ExtraTunnel works with.\n"
            "   ICONS: slug -> [glyph colour or null for the theme ink, 24x24 path]. BRANDS: lower-case product name or app id\n"
            "   -> slug (an ICONS or ART key), or [letters, colour or null] for a product with no mark on file.\n"
            "   ART: key -> [\"svg\", inline markup without xmlns, tone] or [\"png\", data: URI, tone]; tone is \"ink\" for a mark\n"
            "   drawn only in near-black, \"paper\" for one only in near-white, else null. */\n")
    OUT.write_text(head + "export const ICONS = " + json.dumps(icons, separators=(",", ":"), sort_keys=True) + ";\n"
                   + "export const ART = " + json.dumps(art, separators=(",", ":"), sort_keys=True) + ";\n"
                   + "export const BRANDS = " + json.dumps(brands, separators=(",", ":"), sort_keys=True) + ";\n")
    print("%d names, %d with real marks (%d icons, %d vendor marks), %d letter marks; bundle %d bytes:" % (
        len(brands), len(brands) - len(fell), len(icons), len(art), len(fell), OUT.stat().st_size))
    print(", ".join(fell))


if __name__ == "__main__":
    main(sys.argv[1])
