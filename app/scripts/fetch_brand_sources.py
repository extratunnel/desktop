# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Fetch the official marks of the products Simple Icons does not carry into app/scripts/brand-sources/, once, at build
time. make_brand_icons.py then embeds them from that folder, so a rebuild works offline and the app never fetches.

    cd app && python3 scripts/fetch_brand_sources.py [name ...]     # all of SITES, or only the names given

Each mark comes from the vendor's own site (in order: an SVG icon in the page head or /favicon.svg, the
apple-touch-icon, the largest favicon) or from Wikimedia Commons' copy of the official logo. Requests go one at a
time with a normal browser user agent. Nothing is drawn: a product with no usable mark keeps its letter mark.
"""
from __future__ import annotations

import html
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urljoin

SRC = Path(__file__).resolve().parent / "brand-sources"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/130.0.0.0 Safari/537.36")
COMMONS = "https://commons.wikimedia.org/wiki/Special:FilePath/"

# product name -> a site to read the head of, or "commons:<file>" / a direct https URL of the logo file.
SITES = {
    "Microsoft Entra ID": "commons:Microsoft Entra ID color icon.svg",
    "Microsoft Intune": "commons:Microsoft-intune.svg",
    "Microsoft Purview": "commons:Microsoft Purview Logo.svg",
    "Microsoft Teams": "commons:Microsoft Office Teams (2025–present).svg",
    "Microsoft Sentinel": "https://learn.microsoft.com/en-us/azure/sentinel/media/index/azure-sentinel.svg"
                          "|commons:Microsoft logo (2012).svg",
    "Azure OpenAI": "commons:Microsoft Azure.svg",
    "Azure OpenAI and Azure AI Foundry": "commons:Microsoft Azure.svg",
    "Microsoft Copilot": "copilot.microsoft.com",
    "Microsoft 365 Copilot app": "copilot.microsoft.com",
    "Copilot in Edge and Bing chat back end": "copilot.microsoft.com",
    "Adobe Firefly": "commons:Adobe Firefly CC 2026 icon.svg",
    "Ping Identity": "pingidentity.com", "OneLogin": "onelogin.com", "JumpCloud": "jumpcloud.com", "Duo": "duo.com",
    "IBM QRadar": "ibm.com", "CrowdStrike Falcon LogScale": "crowdstrike.com", "Rapid7 InsightIDR": "rapid7.com",
    "Slack": "slack.com", "ServiceNow": "servicenow.com", "Zscaler": "zscaler.com", "Netskope": "netskope.com",
    "Netskope DLP": "netskope.com", "Forcepoint": "forcepoint.com", "Forcepoint DLP": "forcepoint.com",
    "iboss": "iboss.com", "Jamf": "jamf.com", "Kandji": "kandji.io", "Mosyle": "mosyle.com",
    "Workspace ONE": "omnissa.com", "Addigy": "addigy.com", "Cyberhaven": "cyberhaven.com",
    "Amazon Bedrock": "aws.amazon.com", "Amazon Q Developer and CodeWhisperer": "aws.amazon.com",
    "Groq API": "groq.com", "Cohere API": "cohere.com", "xAI Grok": "grok.com", "Together AI API": "together.ai",
    "Fireworks AI API": "fireworks.ai", "Cerebras API": "cerebras.ai", "SambaNova API": "sambanova.ai",
    "DeepInfra API": "deepinfra.com", "AI21 API": "ai21.com", "Voyage AI API": "voyageai.com",
    "Jina AI API": "jina.ai", "Novita AI API": "novita.ai", "Hyperbolic API": "hyperbolic.xyz",
    "Baseten inference": "baseten.co", "fal inference": "fal.ai", "SiliconFlow API": "siliconflow.com",
    "Stability AI": "stability.ai|www.stability.ai|platform.stability.ai", "AssemblyAI API": "assemblyai.com", "Portkey gateway": "portkey.ai",
    "You.com": "you.com", "Character.AI": "character.ai", "Sora": "sora.com|sora.chatgpt.com",
    "Tencent Yuanbao": "yuanbao.tencent.com", "Manus": "manus.im", "Genspark": "genspark.ai", "Monica": "monica.im",
    "LMArena": "lmarena.ai", "Phind": "phind.com|www.phind.com", "Elicit": "elicit.com", "Consensus": "consensus.app",
    "DeepAI": "deepai.org", "TypingMind": "typingmind.com|www.typingmind.com|docs.typingmind.com", "NanoGPT": "nano-gpt.com", "Kiro": "kiro.dev",
    "Tabnine": "tabnine.com", "Sourcegraph Cody": "sourcegraph.com", "Amp": "ampcode.com",
    "Continue": "continue.dev", "Lovable": "lovable.dev", "Bolt": "bolt.new", "Augment Code": "augmentcode.com",
    "Supermaven": "supermaven.com", "Factory": "factory.ai", "Greptile": "greptile.com",
    "OpenClaw and NanoClaw agents": "openclaw.ai", "Wordtune": "wordtune.com",
    "Jasper": "jasper.ai", "Writesonic": "writesonic.com", "Copy.ai": "copy.ai", "Writer": "writer.com",
    "Gamma": "gamma.app", "Glean": "glean.com", "Harvey": "harvey.ai", "Legora": "legora.com", "Rogo": "rogo.ai",
    "Hebbia": "hebbia.com", "Dust": "dust.tt", "Langdock": "langdock.com", "Otter": "otter.ai",
    "Fireflies": "fireflies.ai", "Read AI": "read.ai", "Fathom": "fathom.video", "Tactiq": "tactiq.io",
    "Granola": "granola.ai", "tl;dv": "tldv.io", "Wispr Flow": "wisprflow.ai", "Superwhisper": "superwhisper.com",
    "Midjourney": "commons:Midjourney Emblem.svg", "Runway": "runwayml.com", "Leonardo": "leonardo.ai|www.leonardo.ai|app.leonardo.ai", "Luma": "lumalabs.ai",
    "Krea": "krea.ai", "HeyGen": "heygen.com", "Synthesia": "synthesia.io",
}


def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def get(url):
    """(bytes, final url) or (None, url). One request, a normal browser user agent, a short timeout."""
    time.sleep(0.4)
    out = subprocess.run(["curl", "-sSL", "--max-time", "15", "--max-filesize", "3000000", "-A", UA,
                          "-H", "Accept-Language: en-US,en;q=0.9", "-w", "\n%{url_effective}\n%{http_code}", url],
                         capture_output=True)
    if out.returncode:
        return None, url
    body, final, code = out.stdout.rsplit(b"\n", 2)
    return (body if code.startswith(b"2") else None), final.decode()


def kind(data):
    if not data:
        return None
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:4] in (b"\x00\x00\x01\x00",):
        return "ico"
    head = data[:2000].lstrip().lower()
    if b"<svg" in data[:5000].lower() and (head.startswith(b"<svg") or head.startswith(b"<?xml") or head.startswith(b"<!--")):
        return "svg"
    return None


def candidates(page, base):
    """Icon URLs from a page head, best first: SVG icons, apple-touch-icons (largest first), other icons."""
    svg, touch, other = [], [], []
    for tag in re.findall(r"<link\b[^>]*>", page, re.I):
        rel = (re.search(r'\brel=["\']?([^"\'>]+)', tag, re.I) or [None, ""])[1].lower()
        href = re.search(r'\bhref=["\']?([^"\'\s>]+)', tag, re.I)
        if "icon" not in rel or not href or "mask-icon" in rel:
            continue
        url = urljoin(base, html.unescape(href.group(1)))
        size = max([int(n) for n in re.findall(r"(\d+)x\d+", tag)] or [0])
        if ".svg" in url.lower() or "svg" in tag.lower():
            svg.append(url)
        elif "apple-touch" in rel:
            touch.append((size or 180, url))
        else:
            other.append((size, url))
    return svg + [u for _, u in sorted(touch, reverse=True)] + [u for _, u in sorted(other, reverse=True)]


def fetch(name, site):
    if "|" in site:
        for one in site.split("|"):
            got = fetch(name, one)
            if got[0]:
                return got
        return None, None, None
    if site.startswith("commons:"):
        urls = [COMMONS + site[8:].replace(" ", "_")]
    elif site.startswith("https://"):
        urls = [site]
    else:
        page, final = get("https://" + site + "/")
        text = page.decode("utf-8", "replace") if page else ""
        root = final if page else "https://" + site + "/"
        urls = candidates(text, root)
        urls[len([u for u in urls if ".svg" in u.lower()]):0] = [urljoin(root, "/favicon.svg")]
        urls += [urljoin(root, "/apple-touch-icon.png"), urljoin(root, "/favicon.ico")]
    for url in dict.fromkeys(urls):
        if url.startswith("data:"):
            continue
        data, _ = get(url)
        k = kind(data)
        if k:
            return k, data, url
    return None, None, None


def main(only):
    """Fetch every product of SITES not yet in sources.json (or only the names given, again); the index is saved
    after each product so an interrupted run resumes."""
    SRC.mkdir(exist_ok=True)
    index_path = SRC / "sources.json"
    index = json.loads(index_path.read_text()) if index_path.exists() else {}
    for name, site in SITES.items():
        if (only and name not in only) or (not only and name in index):
            continue
        twin = next((n for n, s in SITES.items() if s == site and n != name and n in index), None)
        if twin and not only:
            index[name] = dict(index[twin])
        else:
            k, data, url = fetch(name, site)
            if not k:
                print("no mark:", name, site, flush=True)
                index.pop(name, None)
                continue
            file = slug(name) + "." + k
            (SRC / file).write_bytes(data)
            index[name] = {"file": file, "from": url}
            print("%-40s %s %6d %s" % (name, k, len(data), url), flush=True)
        index_path.write_text(json.dumps(dict(sorted(index.items())), indent=1) + "\n")

if __name__ == "__main__":
    main(set(sys.argv[1:]))
