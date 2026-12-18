# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Chat sites with no browser add-on (intercept/page.py): the helper the tunnel adds to the page, the page's
security policy, the calls the helper makes back, the address that is never sent on, and the backstop.

Run for real, like test_intercept_proxy.py: the Guard proxy on a loopback port, a real TLS client behind it and a
local stand-in for the chat site in front of it. No real site is contacted.
"""
import gzip
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

import pytest

from extratunnel.engine.guide import GUIDE
from extratunnel.intercept import page, sites
from test_intercept_proxy import CARD, EMAIL, NAME, SECRET, clean, event_loop_policy, rig  # noqa: F401  (fixtures)

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = [pytest.mark.filterwarnings("ignore:Overriding the .event_loop_policy. fixture:pytest.PytestDeprecationWarning"),
              pytest.mark.usefixtures("enforce")]
ROOT = Path(__file__).resolve().parents[2]
JARGON = re.compile(r"prox(?:y|ies)|\bguard\b|\bswitch\b|outbound check|intercept|payload|violation|\bmitm\b", re.I)    # web/assets/js/wording.js
NONCE = "pageNonce123"
CSP = "default-src 'self'; script-src 'nonce-%s' 'strict-dynamic'; connect-src 'self' https://api.example" % NONCE
HTML = ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Chat</title>"
        "<script nonce=\"%s\">window.site = 1</script></head><body><main>Hello</main></body></html>" % NONCE)
PAGE = {"sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "origin": "https://chatgpt.com"}
DOCUMENT = {"sec-fetch-dest": "document", "sec-fetch-mode": "navigate", "accept": "text/html,application/xhtml+xml"}
UPDATES = "https://chatgpt.com/unauth-mweb/conversation/updates?lightweight_authenticated=0"
FORM = {"content-type": "application/x-www-form-urlencoded;charset=UTF-8"}


def form(prompt, state=None, **more):
    state = state or {"messages": [], "parentMessageId": "client-created-root", "userMessageCount": 0}
    fields = {"conversationState": json.dumps(state), "messageMetadata": "", "imageAttachments": "[]", "pendingImageUploads": "[]",
              "prompt": prompt, "timezone": "Asia/Calcutta", "userMessageId": "76fc982b-3cce-4bbc-9b71-8e97bee756f7",
              "chatRequirementsToken": "gAAAAABrBb9DkQV-V7fIdpq3a_S11aeZBozlcxLu0f0XelCMk", "telemetryToken": "0,3039"}
    fields.update(more)
    return urlencode(fields)


@pytest.fixture()
async def site(rig):
    """The stand-in learns to be a chat site: an HTML page with a strict policy, and the signed-out message address."""
    rig.set(sites={"chatgpt": True})
    rig.page_headers = [("Content-Security-Policy", CSP)]
    rig.html = HTML
    original = rig.up._answer

    async def answer(writer, method, target, headers, raw):
        path = target.partition("?")[0]
        if method == "GET" and (path == "/" or path.startswith(("/c/", "/frame"))):
            return await rig.up._send(writer, rig.html.encode(), "text/html; charset=utf-8", extra=rig.page_headers)
        if path == "/unauth-mweb/conversation/updates":
            said = "You wrote: " + dict(parse_qsl(raw.decode(), keep_blank_values=True))["prompt"].split("\n\n")[-1]
            line = json.dumps({"version": 2, "type": "message", "html": said}, ensure_ascii=False).encode() + b"\n"
            return await rig.up._stream(writer, [line], "application/vnd.openai.conversation-source+ndjson; charset=utf-8")
        if method != "GET" and (path.startswith(("/unauth-mweb/", "/ces/", "/upload")) or "json" not in headers.get("content-type", "")
                                or headers.get("content-encoding")):
            return await rig.up._send(writer, {"ok": True, "bytes": len(raw)})
        return await original(writer, method, target, headers, raw)
    rig.up._answer = answer
    return rig


async def hello(c, **more):
    return await c.post("https://chatgpt.com/__extratunnel__/rpc", json={"type": "hello", **more}, headers=PAGE)


def sent_to(rig, path):
    return [s for s in rig.up.seen if s["target"].partition("?")[0] == path]


# ---------------------------------------------------------------------------- the page's security policy
def test_a_policy_that_allows_scripts_by_nonce_is_not_touched_and_its_nonce_is_reused():
    nonce, fixed = page.fix_csp([CSP], [], "chatgpt.com")
    assert nonce == NONCE and fixed == [CSP]
    # the real signed-out chatgpt.com on 24 Nov 2026: nothing enforced on scripts, a nonce in the report-only policy
    enforced = "base-uri 'none'; object-src 'none'; frame-ancestors 'self'"
    nonce, fixed = page.fix_csp([enforced], ["script-src 'nonce-RepOnly1' 'wasm-unsafe-eval'; report-uri https://chatgpt.com/ces"], "chatgpt.com")
    assert nonce == "RepOnly1" and fixed == [enforced]            # borrowed so the report-only policy stays quiet; nothing changed


def test_a_policy_that_allows_the_sites_own_address_is_not_touched():
    policy = "default-src 'none'; script-src 'self' https://cdn.example; connect-src 'self'"
    assert page.fix_csp([policy], [], "claude.ai") == (None, [policy])


def test_a_policy_that_would_refuse_the_helper_gets_one_nonce_and_nothing_else():
    policy = "default-src 'self'; script-src 'sha256-abc=' 'strict-dynamic'; style-src 'self'; connect-src https://api.example; img-src *"
    nonce, (fixed,) = page.fix_csp([policy], [], "gemini.google.com")
    assert nonce and len(nonce) >= 20
    assert fixed == ("default-src 'self'; script-src 'sha256-abc=' 'strict-dynamic' 'nonce-%s'; style-src 'self'; "
                     "connect-src https://api.example https://gemini.google.com/__extratunnel__/; img-src *" % nonce)
    assert "unsafe" not in fixed and page.fix_csp([policy], [], "gemini.google.com")[0] != nonce           # a fresh nonce for every page
    # scripts refused outright: 'none' cannot stay beside a nonce
    nonce, (fixed,) = page.fix_csp(["script-src 'none'"], [], "chatgpt.com")
    assert fixed == "script-src 'nonce-%s'" % nonce
    # only a default: the nonce goes on it, and the helper's own address is added for its calls without widening the default
    nonce, (fixed,) = page.fix_csp(["default-src https://static.example"], [], "chatgpt.com")
    assert fixed == "default-src https://static.example 'nonce-%s'; connect-src https://static.example https://chatgpt.com/__extratunnel__/" % nonce


def test_several_policies_must_all_allow_the_helper():
    a, b = "script-src 'nonce-AAA'", "script-src 'nonce-BBB'"
    nonce, fixed = page.fix_csp([a, b], [], "chatgpt.com")
    assert nonce not in ("AAA", "BBB") and fixed == [a + " 'nonce-%s'" % nonce, b + " 'nonce-%s'" % nonce]
    nonce, fixed = page.fix_csp(["script-src 'nonce-AAA', script-src 'nonce-AAA' 'self'"], [], "chatgpt.com")       # two policies in one header
    assert nonce == "AAA" and fixed == ["script-src 'nonce-AAA', script-src 'nonce-AAA' 'self'"]


# ---------------------------------------------------------------------------- adding the helper to a document
class _Notes:
    def __init__(self):
        self.seen = []

    def injected(self, site, ok, why=None):
        self.seen.append((ok, why))


def _edit(chunks, headers=None, status=200):
    notes = _Notes()
    editor = page.HtmlEditor(notes, "chatgpt", "chatgpt.com")
    out_headers = editor.start(status, headers or [("content-type", "text/html; charset=utf-8"), ("content-length", "999"), ("content-security-policy", CSP)])
    body = b"".join(editor.feed(c) for c in chunks) + editor.close()
    return out_headers, body, notes.seen


def test_the_tag_goes_first_in_the_head_however_the_document_is_cut_into_pieces():
    want = HTML.replace("<head>", "<head>" + page.script_tag(NONCE).decode()).encode()
    for size in (1, 7, 50, len(HTML)):
        headers, body, notes = _edit([HTML.encode()[i:i + size] for i in range(0, len(HTML), size)])
        assert body == want and notes == [(True, None)]
        assert ("content-security-policy", CSP) in headers and not any(k == "content-length" for k, _ in headers)
    assert b'<script src="/__extratunnel__/page.js" nonce="pageNonce123" data-extratunnel></script>' in want


def test_a_document_without_a_head_and_things_that_are_not_documents():
    _, body, notes = _edit([b"<!doctype html><html lang=en><body>Hi</body></html>"])
    assert body.startswith(b"<!doctype html><html lang=en><script src=\"/__extratunnel__/page.js\"") and notes == [(True, None)]
    _, body, notes = _edit([b"just some text, no markup"])
    assert body == b"just some text, no markup" and notes[0][0] is False                    # not understood: passed as it came, and said so
    for headers in ([("content-type", "application/json")], [("content-type", "text/html"), ("content-encoding", "br")]):
        out, body, notes = _edit([HTML.encode()], headers)
        assert body == HTML.encode() and out == headers                                     # untouched
    assert notes and notes[0][0] is False                                                   # the compressed page is reported
    out, body, _ = _edit([HTML.encode()], status=404)
    assert body == HTML.encode() and ("content-length", "999") in out


def test_the_page_script_is_one_self_contained_file_with_no_secret_in_it():
    data, etag = page.bundle()
    text = data.decode()
    assert text.startswith("(() => {") and text.rstrip().endswith("})();") and etag.startswith('"')
    assert "globalThis.__et" not in text and "globalThis.ET_SHARED" not in text            # ExtraTunnel's names stay inside the script
    assert "Authorization" not in text and "Bearer" not in text and not re.search(r"\bet_[A-Za-z0-9]{8,}", text)
    assert "/__extratunnel__/rpc" in text and "window.top !== window" in text
    for name in page.ORDER:
        assert "// ---- %s\n" % name in text
    # nothing in it that a strict page would refuse to run
    assert not re.search(r"\beval\(|new Function\(|\.innerHTML\s*=|insertAdjacentHTML|document\.write", text)


def test_the_copies_of_the_add_ons_page_code_are_up_to_date():
    if not (ROOT / "extension" / "content" / "restore.js").is_file():
        pytest.skip("the extension folder is not beside the app")
    done = subprocess.run([sys.executable, str(ROOT / "app" / "scripts" / "sync_pagekit.py"), "--check"], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout
    handles = (page.KIT / "ext/content/handles.js").read_text(encoding="utf-8")
    assert "'%s'" % sites.GUIDE_START in handles and "'%s'" % sites.GUIDE_END in handles    # the page code hides exactly what the tunnel adds


# ---------------------------------------------------------------------------- the page, for real
async def test_the_page_gets_the_helper_and_its_address_is_never_sent_on(site):
    rig = site
    async with rig.client() as c:
        r = await c.get("https://chatgpt.com/", headers=DOCUMENT)
        assert r.status_code == 200 and r.headers["content-security-policy"] == CSP         # the policy is as strict as it was
        assert r.text == HTML.replace("<head>", '<head><script src="/__extratunnel__/page.js" nonce="%s" data-extratunnel></script>' % NONCE)
        frame = await c.get("https://chatgpt.com/frame.html", headers={**DOCUMENT, "sec-fetch-dest": "iframe"})
        assert frame.text == HTML                                                           # only the page itself, not frames inside it
        script = await c.get("https://chatgpt.com/__extratunnel__/page.js")
        assert script.status_code == 200 and script.headers["content-type"].startswith("text/javascript") and script.content == page.bundle()[0]
        again = await c.get("https://chatgpt.com/__extratunnel__/page.js", headers={"if-none-match": script.headers["etag"]})
        assert again.status_code == 304
        assert (await hello(c)).json()["ok"] is True
        for method, path in (("GET", "/__extratunnel__/"), ("GET", "/__extratunnel__/nothing.js"), ("POST", "/__extratunnel__/page.js"),
                             ("PUT", "/__extratunnel__/rpc"), ("OPTIONS", "/__extratunnel__/rpc"), ("DELETE", "/__extratunnel__/x?y=1")):
            r = await c.request(method, "https://chatgpt.com" + path, content=b'{"a":1}' if method in ("POST", "PUT") else None)
            assert r.status_code in (403, 404) and r.headers["x-extratunnel"] == "local", (method, path)
        # an AI service's own address never has a helper, and the address is still not sent on
        r = await c.get("https://api.openai.com/__extratunnel__/page.js")
        assert r.status_code == 404 and r.headers["x-extratunnel"] == "local"
    assert [s["target"] for s in rig.up.seen] == ["/", "/frame.html"]                       # nothing under /__extratunnel__/ reached the site
    pages = rig.it.status()["pages"]["chatgpt"]
    assert pages["on"] and pages["pages"] == 1 and pages["page_fresh"] and pages["page_checked_in"] == 0 and pages["signed_in"] is False   # the signed-in part is off until the owner switches it on


async def test_a_page_whose_policy_would_refuse_the_helper_gets_one_nonce(site):
    rig = site
    rig.page_headers = [("Content-Security-Policy", "script-src 'sha256-abc=' 'strict-dynamic'; connect-src https://api.example"),
                        ("Content-Security-Policy-Report-Only", "script-src 'nonce-other'")]
    async with rig.client() as c:
        r = await c.get("https://chatgpt.com/c/abc", headers=DOCUMENT)
    nonce = re.search(r'page\.js" nonce="([^"]+)"', r.text).group(1)
    assert r.headers["content-security-policy"] == ("script-src 'sha256-abc=' 'strict-dynamic' 'nonce-%s'; "
                                                    "connect-src https://api.example https://chatgpt.com/__extratunnel__/" % nonce)
    assert r.headers["content-security-policy-report-only"] == "script-src 'nonce-other'" and nonce != "other"


async def test_the_helpers_calls_are_answered_here_from_the_codebook_and_only_for_the_sites_own_page(site):
    rig = site
    async with rig.client() as c:
        assert (await hello(c)).status_code == 200
        r = await c.post(UPDATES, content=form(SECRET), headers={**FORM, **PAGE})
        assert r.status_code == 200
        sealed = dict(parse_qsl(sent_to(rig, "/unauth-mweb/conversation/updates")[-1]["body"].decode()))["prompt"]
        tokens = sorted(set(re.findall(r"⟦[A-Z]+_\d+⟧", sealed.split(sites.GUIDE_END)[-1])))
        assert len(tokens) >= 4
        r = await c.post("https://chatgpt.com/__extratunnel__/rpc", json={"type": "unseal", "tokens": tokens + ["⟦NAME_999⟧", "⟦= 2 + 3⟧"]}, headers=PAGE)
        got = r.json()
        assert got["extratunnel"] is True and got["ok"] is True
        restored = " ".join(x["text"] for x in got["results"] if x["status"] == "restored")
        assert all(part in restored for part in ("Margaret", "Oyelaran", EMAIL, CARD))
        assert got["results"][-2] == {"status": "unknown", "text": "⟦NAME_999⟧"} and got["results"][-1] == {"status": "computed", "text": "5"}
        r = await c.post("https://chatgpt.com/__extratunnel__/rpc", json={"type": "unseal:text", "text": "Dear " + " ".join(tokens)}, headers=PAGE)
        assert EMAIL in r.json()["text"] and CARD in r.json()["text"]
        # what the status bar shows after a message, with its receipt
        state = (await hello(c)).json()
        assert state["site"].startswith("ChatGPT") and state["last"]["receipt"]["id"] == rig.receipts()[-1]["id"] and state["last"]["guide"] is True
        assert {i["original"] for i in state["last"]["items"]} >= {EMAIL, CARD}
        # another site's page, or a form post, cannot ask
        for headers in ({**PAGE, "sec-fetch-site": "cross-site"}, {**PAGE, "origin": "https://evil.example"}):
            r = await c.post("https://chatgpt.com/__extratunnel__/rpc", json={"type": "unseal", "tokens": tokens}, headers=headers)
            assert r.status_code == 403 and "results" not in r.json()
        r = await c.post("https://chatgpt.com/__extratunnel__/rpc", content=json.dumps({"type": "unseal", "tokens": tokens}), headers={**PAGE, "content-type": "text/plain"})
        assert r.status_code == 403
        r = await c.post("https://chatgpt.com/__extratunnel__/rpc", json={"type": "seal", "text": "x"}, headers=PAGE)
        assert r.json()["ok"] is False                                                      # the page cannot ask for anything else
    assert not any("authorization" in s["headers"] or s["target"].startswith("/__extratunnel__") for s in rig.up.seen)


# ---------------------------------------------------------------------------- the signed-out ChatGPT message
async def test_signed_out_chatgpt_is_sealed_in_place_and_the_rest_of_the_form_is_untouched(site):
    rig = site
    async with rig.client() as c:
        await hello(c)
        r = await c.post(UPDATES, content=form(SECRET), headers={**FORM, **PAGE, "x-conduit-token": "tok"})
        assert r.status_code == 200 and "ndjson" in r.headers["content-type"] and r.headers["x-extratunnel-receipt"]
        seen = sent_to(rig, "/unauth-mweb/conversation/updates")[-1]
        assert seen["target"].endswith("?lightweight_authenticated=0") and seen["headers"]["x-conduit-token"] == "tok"
        assert seen["headers"]["content-type"] == FORM["content-type"] and clean(seen["body"].decode())
        fields = dict(parse_qsl(seen["body"].decode(), keep_blank_values=True))
        before = dict(parse_qsl(form(SECRET), keep_blank_values=True))
        assert {k: v for k, v in fields.items() if k != "prompt"} == {k: v for k, v in before.items() if k != "prompt"}
        prompt = fields["prompt"]
        assert prompt.startswith(sites.GUIDE_START + "\n" + GUIDE + "\n" + sites.GUIDE_END + "\n\n")        # the guide, where the page code can hide it
        message = prompt.split(sites.GUIDE_END)[-1].strip()
        assert message.startswith("My customer ⟦NAME_1⟧ ⟦NAME_2⟧ (⟦EMAIL_1⟧) paid with card ⟦CARD_1⟧")
        assert "You wrote: My customer ⟦NAME_1⟧" in r.text                                 # the reply is passed on as it came: the page puts values back
        receipt = rig.receipts()[-1]
        assert receipt["surface"] == "intercept-chatgpt" and receipt["host"] == "chatgpt.com" and receipt["verdict"] == "pass"
        feed = rig.ctx.svc.live[-1]
        assert feed["host"] == "chatgpt.com" and feed["surface"] == "intercept-chatgpt" and feed["kept"] >= 4 and feed["receipt"] == receipt["id"]
        # the second message of the same chat: no second guide, the same placeholders
        state = {"backendConversationId": "6b05bfde-7980-83ea-a301-9167565aa20e", "messages": [], "parentMessageId": "fc951ae7", "userMessageCount": 1}
        await c.post(UPDATES, content=form("Again: " + NAME + ", quoting ⟦EMAIL_1⟧", state), headers={**FORM, **PAGE})
        again = dict(parse_qsl(sent_to(rig, "/unauth-mweb/conversation/updates")[-1]["body"].decode()))["prompt"]
        assert again == "Again: ⟦NAME_1⟧ ⟦NAME_2⟧, quoting ⟦EMAIL_1⟧"                       # a placeholder already in the text is not sealed twice
        # a new chat after a reload: the guide again, and still the same placeholders (one Codebook for the site)
        await c.post(UPDATES, content=form("Hello " + NAME), headers={**FORM, **PAGE})
        fresh = dict(parse_qsl(sent_to(rig, "/unauth-mweb/conversation/updates")[-1]["body"].decode()))["prompt"]
        assert fresh.startswith(sites.GUIDE_START) and fresh.endswith("Hello ⟦NAME_1⟧ ⟦NAME_2⟧")
        # a picture attached (once an admin has chosen to keep pictures back), or a form that is not the known one: not sent
        rig.ctx.store.set_setting("policy", {"images": "block"})
        r = await c.post(UPDATES, content=form("look", imageAttachments='[{"id":"file-1"}]'), headers={**FORM, **PAGE})
        assert r.status_code == 422 and "not sent" in r.json()["error"]
        r = await c.post(UPDATES, content=urlencode({"text": SECRET}), headers={**FORM, **PAGE})
        assert r.status_code == 422 and "not sent" in r.json()["error"]
        r = await c.post(UPDATES, json={"prompt": SECRET}, headers=PAGE)
        assert r.status_code == 422
    assert len(sent_to(rig, "/unauth-mweb/conversation/updates")) == 3 and clean(rig.up.bodies())


async def test_a_message_from_a_page_that_has_not_checked_in_is_not_sent(site):
    rig = site
    async with rig.client() as c:
        r = await c.post(UPDATES, content=form(SECRET), headers={**FORM, **PAGE})
        assert r.status_code == 409 and "Reload the page" in r.json()["error"] and rig.up.seen == []
        await hello(c)
        assert (await c.post(UPDATES, content=form(SECRET), headers={**FORM, **PAGE})).status_code == 200
        rig.it.pages.seen["chatgpt"] -= page.FRESH + 1                                      # the page went quiet
        assert (await c.post(UPDATES, content=form(SECRET), headers={**FORM, **PAGE})).status_code == 409
        # a program that is not a web page (the desktop app, a command-line tool) has no page to check in from
        assert (await c.post(UPDATES, content=form(SECRET), headers=FORM)).status_code == 200
    assert clean(rig.up.bodies())


async def test_signed_in_chatgpt_can_be_turned_off_and_then_stops_the_message_with_the_reason(site):
    rig = site
    body = {"action": "next", "model": "auto", "messages": [{"id": "u1", "author": {"role": "user"}, "content": {"content_type": "text", "parts": [SECRET]}}]}
    assert page.read_options(rig.ctx.store)["signed_in"] == {"chatgpt": False}              # off until the owner switches it on (see sites.py)
    async with rig.client() as c:
        await hello(c)
        r = await c.post("https://chatgpt.com/backend-api/f/conversation", json=body, headers=PAGE)
        assert r.status_code == 409 and "not yet with an account signed in" in r.json()["error"] and rig.up.seen == []
        assert "Nothing was sent." == (await hello(c)).json()["notes"][-1]["title"]         # and the page is told why
        # the same full web app with nobody signed in uses /backend-anon/, which is not held back
        r = await c.post("https://chatgpt.com/backend-anon/f/conversation", json=body, headers=PAGE)
        assert r.status_code == 200
        part = json.loads(rig.up.seen[-1]["body"])["messages"][0]["content"]["parts"][0]
        assert part.startswith(sites.GUIDE_START) and clean(part)
        page.write_options(rig.ctx.store, signed_in={"chatgpt": True})
        rig.it.refresh()
        r = await c.post("https://chatgpt.com/backend-api/f/conversation", json=body, headers=PAGE)
        assert r.status_code == 200 and clean(rig.up.bodies()) and rig.it.status()["pages"]["chatgpt"]["signed_in"] is True
    with pytest.raises(ValueError):
        page.write_options(rig.ctx.store, signed_in={"claude": True})


# ---------------------------------------------------------------------------- the backstop
async def test_a_request_with_no_adapter_that_carries_something_private_is_stopped(site):
    rig = site
    async with rig.client() as c:
        await hello(c)
        # the leak found on 24 Nov 2026: a message address the tunnel did not know, passed as typed
        r = await c.post("https://chatgpt.com/unauth-mweb/conversation/next-version", content=form(SECRET), headers={**FORM, **PAGE})
        assert r.status_code == 422 and "Nothing was sent" in r.json()["error"] and r.headers["x-extratunnel"] == "refused"
        cases = [
            ("json", {"title": "Call with Margaret Oyelaran about the invoice"}),
            ("json", {"events": [{"name": "x", "props": {"draft": json.dumps({"text": "mail %s today" % EMAIL})}}]}),         # JSON inside JSON
            ("json", {"q": CARD.replace(" ", "")}),
            ("content", ("write to %s" % EMAIL).encode()),
            ("gzip", gzip.compress(json.dumps({"text": "card %s" % CARD}).encode())),
        ]
        for kind, value in cases:
            if kind == "json":
                r = await c.post("https://chatgpt.com/ces/v1/t", json=value, headers=PAGE)
            else:
                r = await c.post("https://chatgpt.com/ces/v1/t", content=value,
                                 headers={**PAGE, "content-type": "text/plain", **({"content-encoding": "gzip"} if kind == "gzip" else {})})
            assert r.status_code == 422, (kind, value)
        r = await c.get("https://chatgpt.com/backend-anon/search", params={"q": "notes on Margaret Oyelaran"})
        assert r.status_code == 422
        r = await c.get("https://chatgpt.com/backend-anon/lookup/Margaret%20Oyelaran%20notes")
        assert r.status_code == 422
        r = await c.post("https://chatgpt.com/upload/1", content=b"--x\r\n\r\nhi\r\n--x--", headers={"content-type": "multipart/form-data; boundary=x"})
        assert r.status_code == 422 and "upload" in r.json()["error"]
        assert rig.up.seen == []                                                            # none of it reached the site
        note = (await hello(c)).json()["notes"]
        assert note and note[0]["title"] == "ExtraTunnel stopped something." and "was not sent" in note[0]["text"]
        assert (await hello(c, since=note[-1]["n"])).json()["notes"] == []                   # told once
    assert rig.it.status()["pages"]["chatgpt"]["stopped"] >= 8


async def test_what_the_site_sends_about_itself_passes_byte_for_byte(site):
    rig = site
    ordinary = [
        {"conversationState": {"messages": [], "parentMessageId": "client-created-root"}, "timezone": "Asia/Calcutta", "clientContextualInfo": json.dumps({"app_name": "chatgpt.com", "page_height": 720})},
        {"event": "No-Auth Login Upsell Inline Card", "anonymousId": "164aec36-99a7-4003-bf8c-63faf274aadd", "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
        {"csp-report": {"document-uri": "https://chatgpt.com/", "original-policy": "script-src 'nonce-XspfgLWQt5Y08HBrdu6eV5U9StKIDH3r' 'wasm-unsafe-eval'; report-uri https://chatgpt.com/ces/v1/telemetry/intake?dd-api-key=dummy-token"}},
        {"prepare_token": "gAAAAABrBb9C_kfvdibNG7nTHe6pvOh2vUdI-rYk3mMXbnIVkkQrUO2fWC7J_HhM2Nn13ETWFTI1uTTKjBjzx78E00FuCT5nGrizkcSpokCOo7Dck"},
        {"text": "Dear ⟦NAME_1⟧ ⟦NAME_2⟧, your card ⟦CARD_1⟧ is on file."},                 # placeholders are not private
    ]
    async with rig.client() as c:
        for body in ordinary:
            raw = json.dumps(body, ensure_ascii=False).encode()
            r = await c.post("https://chatgpt.com/unauth-mweb/events/business", content=raw, headers={**PAGE, "content-type": "application/json"})
            assert r.status_code == 200 and r.json() == {"ok": True, "bytes": len(raw)}, body
            assert rig.up.seen[-1]["body"] == raw
        r = await c.get("https://chatgpt.com/backend-anon/models", params={"iim": "false", "is_gizmo": "false"})
        assert r.status_code == 200
    assert rig.it.status()["pages"]["chatgpt"]["stopped"] == 0


async def test_a_detail_sealed_a_moment_ago_may_not_leave_another_way(site):
    rig = site
    code = "ZEPHYR-7741"
    async with rig.client() as c:
        await hello(c)
        harmless = {"label": "booking " + code}
        assert (await c.post("https://chatgpt.com/unauth-mweb/events/business", json=harmless, headers=PAGE)).status_code == 200   # not private by itself
        assert (await c.post(UPDATES, content=form("My booking code is %s, for %s." % (code, NAME)), headers={**FORM, **PAGE})).status_code == 200
        r = await c.post("https://chatgpt.com/unauth-mweb/events/business", json=harmless, headers=PAGE)
        assert r.status_code == 422 and "a detail from your last message" in r.json()["error"]
        r = await c.post("https://chatgpt.com/unauth-mweb/events/business", json={"title": NAME.upper()}, headers=PAGE)              # the full name, however it is cased
        assert r.status_code == 422
        # the sealed message itself is checked once more: the same detail in another field of it stops the message
        r = await c.post(UPDATES, content=form("Code %s again" % code, messageMetadata=json.dumps({"draft": "Code %s again" % code})), headers={**FORM, **PAGE})
        assert r.status_code == 422 and "still in another part" in r.json()["error"]
        rig.it.pages.recent["chatgpt"].clear()
        assert (await c.post("https://chatgpt.com/unauth-mweb/events/business", json=harmless, headers=PAGE)).status_code == 200   # and only for a few minutes
    assert rig.up.bodies().count(code) == 2                                                 # only the two harmless labels that were allowed


def test_what_counts_as_private_outside_a_known_message():
    pages = page.Pages.__new__(page.Pages)
    page.Pages.__init__(pages, None)
    kinds = lambda text: set(pages._kinds(text))
    assert kinds("write to %s" % EMAIL) == {"EMAIL"} and kinds(EMAIL) == {"EMAIL"} and kinds(CARD) == {"CARD"}
    assert kinds("Summarise the call with Margaret Oyelaran") == {"NAME"}
    assert kinds("call +1 415 555 0134 now") == {"PHONE"} and kinds("card 4539148803436467") == {"CARD"}
    # what a site says about itself: labels, ids, addresses, and timings (one of which was once taken for a phone number)
    for text in ("Asia/Calcutta", "No-Auth Login Upsell Inline Card", "3f2c1a9e-7b1d-4c3e-9a2f-1b2c3d4e5f60", "https://chatgpt.com/uc/6b05bfde-7980-83ea",
                 "web_mobile.page_load.duration:5334.800000011921|ms|#renderer:octane", "5334.800000011921", "1795538748745.7",
                 "Hello ⟦NAME_1⟧, card ⟦CARD_1⟧", sites.GUIDE_START + "\n" + GUIDE + "\n" + sites.GUIDE_END, "What should I try first?",
                 "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"):
        assert kinds(text) == set(), text
    assert page.texts_in("application/x-www-form-urlencoded", urlencode({"a": json.dumps({"b": ["x y", {"c": "z"}]}), "d": "e"}).encode(), "q=one+two") == \
        ["one two", "x y", "z", "e"]
    assert page.texts_in("application/json", b'{"a": "{\\"b\\": \\"deep\\"}"}') == ["deep"]
    assert page.texts_in("text/plain", b'{"a":"1"}\n{"b":"2"}') == ["1", "2"]
    assert page.texts_in("application/x-protobuf", b"\x08\x01\x12\x16dana@whitlock.example\xff\xfe") == ["dana@whitlock.example"]


# ---------------------------------------------------------------------------- what the owner is told
def test_the_browser_line_says_what_is_true_in_plain_words():
    def view(**site):
        pages = {"chatgpt": {"on": True, "name": "ChatGPT", "checked": "", "page_fresh": False, "why_not": None, "signed_in": False, **site},
                 "claude": {"on": False, "name": "Claude", "checked": "Claude has not been checked against the real site yet: if it does not work, turn it off again.",
                            "page_fresh": False, "why_not": None, "signed_in": None}}
        browser = {"id": "browser", "state": "needs you", "label": "Needs you", "sentence": "old", "steps": [{"text": "Load unpacked"}]}
        assert page.browser_surface(browser, {"pages": pages}, site.pop("trusted", True) if "trusted" in site else True, True, True, False, [{"text": "trust"}])
        return browser
    ready = view()
    assert ready["state"] == "on" and ready["label"] == "Ready" and "steps" not in ready and "Nothing is installed in the browser" in ready["sentence"]
    assert "Claude: kept closed until turned on below" in ready["sentence"] and "with an account signed in has not been checked yet" in ready["sentence"]
    sealed = view(page_fresh=True)
    assert sealed["label"] == "Sealed" and "An open page is checking in now" in sealed["sentence"] and sealed["no_addon"] is True
    broken = view(why_not="the helper was added to the page but did not start")
    assert broken["state"] == "needs you" and "did not start" in broken["sentence"] and "are stopped" in broken["sentence"]
    pages = {"chatgpt": {"on": True, "name": "ChatGPT", "signed_in": False}}
    untrusted = {"state": "off"}
    page.browser_surface(untrusted, {"pages": pages}, False, True, True, False, [{"text": "trust it"}])
    assert untrusted["state"] == "needs you" and untrusted["steps"] == [{"text": "trust it"}] and "nothing leaves unsealed" in untrusted["sentence"]
    off = {"state": "needs you", "steps": [{"text": "Load unpacked"}]}
    assert page.browser_surface(off, {"pages": {"chatgpt": {"on": False, "name": "ChatGPT", "signed_in": False}}}, True, True, True, False, [])
    assert off["sentence"].index("Turn a site on below") < off["sentence"].index("The older way, a browser add-on")   # one click first
    assert off["steps"] and off["choices"][0]["set"] == {"sites": {"chatgpt": True}}        # the add-on steps stay, underneath, as the other way
    assert [(c["label"], c["on"], c["set"]) for c in ready["choices"]] == [
        ("ChatGPT", True, {"sites": {"chatgpt": False}}), ("ChatGPT with an account signed in", False, {"signed_in": {"chatgpt": True}}),
        ("Claude", False, {"sites": {"claude": True}})]
    assert page.browser_surface({}, {}, True, True, True, False, []) is False                # a server without the helper: the old wording stays
    said = [x["sentence"] for x in (ready, sealed, broken, untrusted, off)] + [c["note"] + c["label"] for c in ready["choices"]] + \
        [page.RELOAD, page.NOT_CHECKED % {"name": "ChatGPT", "site": "chatgpt"}, page.NO_UPLOAD] + list(page.WORDS.values())
    assert [s for s in said if JARGON.search(s)] == []


def test_the_setting_is_one_request(client):
    r = client.post("/api/intercept", json={"sites": {"chatgpt": True}, "signed_in": {"chatgpt": True}})
    assert r.status_code == 200 and r.json()["intercept"]["sites"]["chatgpt"] is True
    assert page.read_options(client.app.state.ctx.store) == {"signed_in": {"chatgpt": True}}
    assert client.post("/api/intercept", json={"signed_in": {"gemini": True}}).status_code == 400
