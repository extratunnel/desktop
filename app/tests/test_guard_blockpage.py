# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The block page: self-contained, safe, and coloured only with the product's own tokens."""
import re
from pathlib import Path

import pytest

from extratunnel.guard import blockpage
from extratunnel.guard.catalogue import Decision

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")


SITE_CSS = Path(__file__).resolve().parents[2] / "website" / "public" / "assets" / "site.css"
COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b|\b(?:rgb|rgba|hsl|hsla|hwb|lab|lch|oklab|oklch|color)\([^)]*\)")
NAMED = re.compile(r"(?<![-\w])(?:white|black|red|green|blue|orange|yellow|gray|grey|silver|purple|pink|brown|"
                   r"navy|teal|lime|aqua|maroon|olive|fuchsia|crimson|gold|coral|tomato|salmon|indigo|violet)(?![-\w])")
PAGES = [blockpage.render("chatgpt.com", k, "http://localhost:8787") for k in ("web", "api", "block")]


def site_tokens():
    """The dark-theme tokens as the site's stylesheet defines them, read fresh from the working tree."""
    css = SITE_CSS.read_text(encoding="utf-8")
    dark = css[css.index(":root,.dark-ui{"):]
    dark = dark[:dark.index("}")]
    root = css[css.index("\n:root{"):]
    root = root[:root.index("}")]
    tokens = dict(re.findall(r"(--[a-z0-9-]+):\s*([^;]+);", dark))
    tokens.update((k, v) for k, v in re.findall(r"(--[a-z0-9-]+):\s*([^;]+);", root) if k in ("--accent", "--sans"))
    return {k: v.strip() for k, v in tokens.items()}


@pytest.mark.skipif(not SITE_CSS.is_file(), reason="the website folder is not in this checkout")
def test_tokens_are_copied_verbatim_from_the_site_stylesheet():
    site = site_tokens()
    for name, value in blockpage.TOKENS.items():
        assert site[name] == value, "%s differs from website/public/assets/site.css" % name
    # The typeface follows the app's own stylesheet (Inter, SIL OFL), not the website's licensed brand font.
    app_css = (Path(blockpage.__file__).resolve().parents[1] / "web" / "assets" / "app.css").read_text(encoding="utf-8")
    assert blockpage.SANS == re.search(r"--sans:\s*([^;]+);", app_css).group(1).strip()
    for wanted in ("--bg", "--surface", "--surface-2", "--line", "--line-2", "--ink", "--muted", "--dim", "--accent",
                   "--raw", "--raw-bg", "--raw-line", "--seal", "--seal-bg", "--seal-line", "--ok", "--ok-bg"):
        assert wanted in blockpage.TOKENS


@pytest.mark.parametrize("page", PAGES)
def test_every_colour_on_the_page_is_a_token(page):
    allowed = set(blockpage.TOKENS.values())
    found = COLOUR.findall(page)
    assert found, "expected the token definitions themselves"
    for literal in found:
        assert literal in allowed, "%s is not one of the product's colour tokens" % literal
    # ... and the literals appear only where the tokens are defined: every rule below uses var(--token)
    style = page[page.index("<style>") + 7:page.index("</style>")]
    definitions, _, rules = style.partition("}")
    assert definitions.lstrip().startswith(":root{")
    assert not COLOUR.search(rules)
    assert not NAMED.search(rules), NAMED.search(rules)
    for name in re.findall(r"var\((--[a-z0-9-]+)\)", rules):
        assert name in blockpage.TOKENS or name == "--sans", name
    # no colour hides in the markup either
    body = page[page.index("</style>"):]
    assert not COLOUR.search(body) and "style=" not in body and not re.search(r'\b(fill|stroke|color|bgcolor)="(?!none|currentColor)', body)


def test_blocked_is_orange_information_is_blue_allowed_is_green():
    css = blockpage.CSS
    assert "h1 mark{" in css and "var(--raw)" in css and "var(--raw-bg)" in css and "var(--raw-line)" in css
    assert ".tag i{" in css and "background:var(--raw)" in css
    how = css[css.index(".how{"):css.index(".how ol")]
    assert "var(--seal-bg)" in how and "var(--seal-line)" in how
    covered = css[css.index(".covered b{"):]
    assert "var(--ok)" in covered[:120] and "var(--ok-bg)" in covered[:120]
    assert "background:var(--bg)" in css and "color:var(--ink)" in css and "var(--accent)" in css


@pytest.mark.parametrize("page", PAGES)
def test_page_is_self_contained(page):
    assert "<script" not in page and "@import" not in page and "url(" not in page and "@font-face" not in page
    assert "<img" not in page and "<link" not in page and "<iframe" not in page and "javascript:" not in page
    refs = re.findall(r'(?:href|src)="([^"]*)"', page)
    assert set(refs) <= {"http://localhost:8787", ""}             # the gateway, and "try again" (same address)
    assert page.startswith("<!doctype html>") and '<meta name="viewport"' in page
    assert blockpage.SANS in page


def test_each_class_says_what_was_blocked_and_how_to_use_it_through_the_tunnel():
    web, api, block = PAGES
    for page in PAGES:
        assert "chatgpt.com" in page and "How to use it through the tunnel" in page and "not sent" in page
    assert "extension" in web and "switch it on" in web
    assert "http://localhost:8787/v1" in api and "token" in api
    assert "not one ExtraTunnel covers yet" in block and "admin" in block
    other = blockpage.render("api.openai.com", "api", "http://192.168.1.20:8787")
    assert "http://192.168.1.20:8787/v1" in other and 'href="http://192.168.1.20:8787"' in other


def test_wording_follows_the_rules_for_public_text():
    for page in PAGES:
        text = re.sub(r"<style>.*?</style>", "", page, flags=re.S).lower()
        for banned in ("nothing leaves", "never", "guarantee", "100%", "encrypted prompts", "compliant", "certified", "audited"):
            assert banned not in text, banned


def test_host_and_gateway_are_escaped():
    page = blockpage.render('evil"><script>alert(1)</script>.com', "block", 'http://x/"><script>')
    assert "<script" not in page and "&lt;script&gt;" in page
    assert blockpage.render("x.example", "unknown-class").count("not covered by the tunnel") == 1


def test_plain_text_reason():
    text = blockpage.reason_text(Decision("api.openai.com", "api", "block", "Use the gateway."), "http://localhost:8787")
    assert text == "Blocked by ExtraTunnel Guard: api.openai.com (api). Use the gateway. Gateway: http://localhost:8787\n"
