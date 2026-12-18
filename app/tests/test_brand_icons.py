# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Every product the app names has a bundled mark (a real brand mark or a declared letter mark), and none is fetched."""
import json
import re
import sys
from pathlib import Path

from extratunnel import apps, connectors, teamroutes

JS = Path(__file__).resolve().parents[1] / "extratunnel" / "web" / "assets" / "js"
DESKTOP = Path(__file__).resolve().parents[2] / "desktop"


def bundle():
    text = (JS / "brand-icons.js").read_text(encoding="utf-8")
    icons = json.loads(re.search(r"^export const ICONS = (\{.*\});$", text, re.M).group(1))
    art = json.loads(re.search(r"^export const ART = (\{.*\});$", text, re.M).group(1))
    brands = json.loads(re.search(r"^export const BRANDS = (\{.*\});$", text, re.M).group(1))
    return text, icons, art, brands


def test_every_product_id_resolves_to_an_icon_or_a_declared_letter_mark():
    _, icons, art, brands = bundle()
    keys = [a["id"] for a in apps.CATALOGUE] + [c["name"] for c in connectors.CATALOGUE]
    keys += [t["name"] for t in teamroutes._catalogue_tools()]
    assert len(connectors.CATALOGUE) >= 56 and len(keys) > 150
    missing, broken = [], []
    for k in keys:
        hit = brands.get(k.lower())
        if hit is None:
            missing.append(k)
        elif isinstance(hit, str) and hit in art:
            kind, body, tone = art[hit]
            if tone not in (None, "ink", "paper") or not (
                    (kind == "svg" and body.startswith("<svg ") and body.endswith("</svg>"))
                    or (kind == "png" and re.fullmatch(r"data:image/png;base64,[A-Za-z0-9+/]+=*", body))):
                broken.append(k)
        elif isinstance(hit, str):
            if hit not in icons or not re.fullmatch(r"[MmLlHhVvCcSsQqTtAaZz0-9.,\- e]+", icons[hit][1]):
                broken.append(k)
        elif not (isinstance(hit, list) and hit[0] and (hit[1] is None or re.fullmatch(r"#[0-9A-F]{6}", hit[1]))):
            broken.append(k)
    assert not missing, "no mark for: " + ", ".join(missing)
    assert not broken, "bad mark for: " + ", ".join(broken)
    for slug, (colour, _) in icons.items():
        assert colour is None or re.fullmatch(r"#[0-9A-F]{6}", colour), slug
    # the products people see most carry their real marks
    for k in ("claude-code", "codex", "chatgpt", "cursor", "gemini", "okta", "splunk", "openai", "anthropic"):
        assert isinstance(brands[k], str), k


def test_no_icon_points_off_site():
    text, _, art, _ = bundle()
    body = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    # the only references a mark may hold are to ids inside itself; images are data: URIs, never a URL
    body = re.sub(r'url\(#[\w.-]+\)|href=\\"#[\w.-]+\\"|"data:image/png;base64,[A-Za-z0-9+/]+=*"', "", body)
    assert not re.search(r"https?:|//|url\(|<img|src=|xlink|href|@import|<use[^>]*href=\\\"[^#]", body)

    helper = (JS / "brand.js").read_text(encoding="utf-8").replace('"http://www.w3.org/2000/svg"', "")
    helper = re.sub(r"/\*.*?\*/", "", helper, flags=re.S)
    assert not re.search(r"https?:|url\(|<img|fetch\(|new Image|innerHTML", helper)
    # an <img> only ever gets a data: PNG from the bundle
    assert re.findall(r"\bsrc\b", helper) == ["src"] and "data:image\\/png;base64," in helper
    for view in ("welcome.js", "connectors.js", "policies.js", "live.js"):
        assert "productMark" in (JS / "views" / view).read_text(encoding="utf-8"), view


def test_the_panel_inlines_the_marks_of_its_apps():
    sys.path.insert(0, str(DESKTOP))
    from extratunnel_desktop import panel
    page = panel.page()
    marks = json.loads(re.search(r"var MARKS = (\{.*?\});", page).group(1))
    assert {"claude-code", "codex", "cursor", "chatgpt", "gemini"} <= set(marks)
    assert set(marks) <= set(panel.PANEL_APPS)


def test_embedded_svg_marks_are_inert():
    _, _, art, _ = bundle()
    svgs = [body for kind, body, _ in art.values() if kind == "svg"]
    assert svgs, "no vendor SVG marks"
    for svg in svgs:
        assert not re.search(r"<\s*(script|foreignObject|iframe|image|style|object|embed|a)\b", svg, re.I), svg[:80]
        assert not re.search(r"\son[a-z]+\s*=", svg, re.I), svg[:80]
        assert not re.search(r"javascript:|xmlns|<!|<\?", svg, re.I), svg[:80]
        for ref in re.findall(r'(?:href="|url\()([^")]*)', svg):
            assert ref.startswith("#"), ref
        ids = re.findall(r'\bid="([^"]+)"', svg)
        assert all(i.startswith("v-") for i in ids), ids


def test_bundle_stays_small():
    assert (JS / "brand-icons.js").stat().st_size < 700_000
