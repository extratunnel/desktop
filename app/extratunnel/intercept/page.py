# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Chat sites in the browser with no add-on: the tunnel does the add-on's job from where it already stands.

The tunnel already answers for chatgpt.com, claude.ai and gemini.google.com on this computer (engine.py),
so for a site that is switched on it does four more things. None of them needs anything installed in a
browser, and so they work the same in Chrome, Safari, Arc, Edge and Brave.

    1. THE MESSAGE IS SEALED ON ITS WAY OUT (sites.py). Not in the page: the page cannot be trusted to
       stop every way a message can leave, the network can. The page keeps showing what the person typed.

    2. THE PAGE GETS A HELPER. Into the site's HTML document the tunnel adds one script tag,
           <script src="/__extratunnel__/page.js" nonce="...">
       and answers that address itself. Nothing under /__extratunnel__/ is ever sent on to the site.
       The script is the add-on's own page code (pagekit/ext, copied from extension/ by
       scripts/sync_pagekit.py) plus a stand-in for chrome.runtime (pagekit/shim.js). It puts the real
       values back into what the page shows, whatever format the site streams its answer in, and it
       checks in so the tunnel knows the page can do that. Its calls go to /__extratunnel__/rpc on the
       page's own address; the tunnel answers them from the Codebook. There is no token in the page.

    3. THE PAGE'S SECURITY POLICY IS LEFT AS STRICT AS IT WAS. If the policy allows scripts by nonce, the
       tag is given the page's own nonce and the policy is not touched. Only when the policy would
       refuse the tag is one nonce, made for this tag alone, added to it.

    4. EVERY OTHER REQUEST THE PAGE SENDS IS LOOKED AT BEFORE IT LEAVES (the backstop). A request the
       tunnel has no adapter for is stopped if it carries an email address, a card or phone number, typed
       text with a name or another private detail in it, or a value that was sealed in the last few
       minutes. A file upload is stopped. So when a site changes how it sends a message, the message is
       stopped with a reason on the page; it does not go out as typed.

What this cannot do: the real values are put back inside the site's own page, so the site's own code
could read them there, exactly as it could with the add-on. Point 4 is what stops them being sent back.

Points 1 to 3 hold under every stance. Stopping anything (point 4, an upload, a message from a page that
was opened before ExtraTunnel was ready) happens only under the stance Enforce. Under Protect and Observe
such a request is sent on exactly as the page wrote it, and counted and written down instead (`strict` in
the functions below is "the stance is Enforce").
"""
from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
import zlib
from collections import OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, unquote

import h11

from ..engine.lexicon import get_lexicon
from ..engine.sealer import CLOSE, OPEN, Policy, Sealer, Vault
from . import learn as learn_mod, routes, sites

log = logging.getLogger("extratunnel.intercept")
PREFIX = "/__extratunnel__/"
SETTING = "intercept_page"
FRESH = 120                 # seconds a page's check-in counts as "this page can show real values"
KIT = Path(__file__).resolve().parent / "pagekit"
ORDER = ["shim.js", "ext/lib/shared.js", "ext/content/tokens.gen.js", "ext/content/handles.js", "ext/content/editor.js",
         "ext/content/adapters/chatgpt.js", "ext/content/adapters/claude.js", "ext/content/adapters/gemini.js",
         "ext/content/adapters/generic.js", "ext/content/adapters/index.js", "ext/content/ui.js", "ext/content/restore.js",
         "ext/page/hook.js", "main.js"]
RPC_LIMIT = 512 * 1024
SCAN_LIMIT = 8 * 1024 * 1024        # a request body larger than this is not read to be checked: it is stopped
SCAN_TEXT = 1024 * 1024             # how much text of one request the detector is run over
RECENT_SECONDS = 15 * 60
UPLOAD_TYPES = ("multipart/", "image/", "audio/", "video/", "application/pdf", "application/zip", "application/octet-stream",
                "application/msword", "application/vnd.openxmlformats", "application/vnd.ms-")
ANYWHERE = {"EMAIL", "CARD", "PHONE"}                               # precise enough to act on wherever they turn up
TYPED = ANYWHERE | {"NAME", "ADDR"}                                 # acted on only inside text a person could have typed
RECENT = {"EMAIL", "CARD", "PHONE", "ID", "SECRET", "CODE", "ADDR"}  # sealed a moment ago: must not leave another way
WORDS = {"EMAIL": "an email address", "CARD": "a card number", "PHONE": "a phone number", "NAME": "a name", "ADDR": "an address",
         "ID": "an account or document number", "SECRET": "a password or key", "CODE": "a code",
         "recent": "a detail from your last message"}
_HANDLE = re.compile(re.escape(OPEN) + r"[^" + re.escape(OPEN + CLOSE) + r"]{0,200}" + re.escape(CLOSE))
_GUIDE = re.compile(r"\[Privacy guide for this chat\.[^\]\n]{0,120}\].*?\[End of privacy guide\.[^\]\n]{0,120}\]", re.S)
_TYPED = re.compile(r"(?<![\w/.@-])[^\W\d_]{2,}[,.;:!?]?\s+[^\W\d_]{2,}(?![\w/@-])")      # two words with a space between them
_PRINTABLE = re.compile(rb"[\x20-\x7e\xc2-\xf4\x80-\xbf]{6,}")
_NONCE = re.compile(r"'nonce-([A-Za-z0-9+/_=-]+)'")
_HEAD = re.compile(rb"<head(?=[\s>])[^>]*>", re.I)
_HTML = re.compile(rb"<html(?=[\s>])[^>]*>", re.I)
_DOCTYPE = re.compile(rb"<!doctype[^>]*>", re.I)

NO_UPLOAD = sites.NO_UPLOAD
RELOAD = ("ExtraTunnel did not send this message. This page was opened before ExtraTunnel was ready for it, so it could not have "
          "shown you the answer with your details put back. Reload the page and send the message again.")
NOT_CHECKED = ("ExtraTunnel did not send this message. Sealing has been checked on %(name)s with nobody signed in, but not yet with an "
               "account signed in, so that part stays turned off until you choose to try it. To try it, open ExtraTunnel, and under "
               "Browser chat sites turn on \"%(name)s with an account signed in\". Then send the message again.")
QUIET_AFTER = 60            # seconds a chat site has been on with not one request for its hosts reaching the tunnel
SILENT_AFTER = 20           # seconds after the helper was added to a page without the page checking in: it did not start


# ---------------------------------------------------------------------------- the script the page is given
_bundle = None


def bundle():
    """(bytes, etag): the page code as one script. ExtraTunnel's own names are kept inside it, so the site's
    code does not see them and its `window.chrome` is not touched."""
    global _bundle
    if _bundle is None:
        css = (KIT / "ext/content/page.css").read_text(encoding="utf-8")
        parts = ["(() => {\n",
                 "if (window.top !== window || window.__etPage || !/^https?:$/.test(location.protocol)) return;\n",
                 "try { Object.defineProperty(window, '__etPage', { value: true }); } catch { return; }\n",
                 "const __etg = {};\n"]
        for name in ORDER:
            src = (KIT / name).read_text(encoding="utf-8").replace("globalThis.__et", "__etg.__et").replace("globalThis.ET_SHARED", "__etg.ET_SHARED")
            parts.append("// ---- %s\n%s\n" % (name, src))
            if name == "shim.js":
                parts.append("const chrome = __etg.__et_chrome;\n__etg.__et = { PAGE_CSS: %s };\n" % json.dumps(css))
        parts.append("})();\n")
        data = "".join(parts).encode("utf-8")
        _bundle = (data, '"%s"' % hashlib.sha256(data).hexdigest()[:24])
    return _bundle


def script_tag(nonce=None):
    return ('<script src="%spage.js"%s data-extratunnel></script>' % (PREFIX, ' nonce="%s"' % nonce if nonce else "")).encode("ascii")


# ---------------------------------------------------------------------------- the page's security policy
def _parse(policy):
    return [d.split() for d in policy.split(";") if d.strip()]


def _join(dirs):
    return "; ".join(" ".join(d) for d in dirs)


def _find(dirs, names):
    for name in names:
        for d in dirs:
            if d[0].lower() == name:
                return d
    return None


def _same_origin_ok(d, host):
    sources = [s.lower() for s in d[1:]]
    return any(s in ("'self'", "*", "https:", "https://" + host, "https://" + host + "/") for s in sources)


def fix_csp(enforced, report_only, host):
    """(nonce, policies): the nonce to put on ExtraTunnel's script tag (or None) and the enforced policies to send.

    A policy is changed only when it would otherwise refuse the tag or the tag's calls back to the page's own
    address, and then by the smallest addition: one nonce made for this tag, or one address under /__extratunnel__/.
    Each item of `enforced` is one header value, which may hold several policies separated by commas."""
    groups = [[_parse(p) for p in value.split(",") if p.strip()] for value in enforced]
    policies = [p for group in groups for p in group]
    scripts = [d for d in (_find(p, ("script-src-elem", "script-src", "default-src")) for p in policies) if d is not None]
    plain = [_same_origin_ok(d, host) and "'strict-dynamic'" not in [s.lower() for s in d] for d in scripts]
    nonce = None
    needy = [set(_NONCE.findall(" ".join(d))) for d, ok in zip(scripts, plain) if not ok]
    if not needy:                                    # nothing refuses the tag; borrow a nonce only to keep reports quiet
        for value in list(enforced) + list(report_only):
            found = _NONCE.search(value)
            if found:
                nonce = found.group(1)
                break
    else:
        shared = set.intersection(*needy)
        if shared:
            nonce = next(n for n in _NONCE.findall(" ".join(" ".join(d) for d in scripts)) if n in shared)
        else:                                        # no nonce of the page's own fits every policy: add one for this tag only
            nonce = secrets.token_urlsafe(18)
            for d, ok in zip(scripts, plain):
                if not ok and ("'nonce-%s'" % nonce) not in d:
                    d[:] = [s for s in d if s.lower() != "'none'"] + ["'nonce-%s'" % nonce]
    here = "https://%s%s" % (host, PREFIX)
    for p in policies:                               # the tag's calls go to the page's own address
        d = _find(p, ("connect-src", "default-src"))
        if d is None or _same_origin_ok(d, host):
            continue
        if d[0].lower() == "connect-src":
            d[:] = [s for s in d if s.lower() != "'none'"] + [here]
        else:
            p.append(["connect-src"] + [s for s in d[1:] if s.lower() != "'none'" and not s.startswith("'nonce-")] + [here])
    return nonce, [", ".join(_join(p) for p in group) for group in groups]


class HtmlEditor:
    """Adds the script tag to one HTML document as it streams through. Anything it does not understand passes as it came."""
    HOLD = 64 * 1024

    def __init__(self, pages, site, host):
        self.pages, self.site, self.host = pages, site, host
        self.active, self.done, self.buf, self.nonce = False, False, b"", None

    def request_headers(self, out):
        return [(k, v) for k, v in out if k != "accept-encoding"] + [("accept-encoding", "identity")]

    def start(self, status, headers):
        get = dict(headers).get
        ctype = (get("content-type") or "").lower()
        if status != 200 or "text/html" not in ctype:
            return headers
        if (get("content-encoding") or "identity").strip().lower() != "identity" or "utf-16" in ctype or "utf-32" in ctype:
            self.pages.injected(self.site, False, "the page arrived in a form ExtraTunnel could not add its helper to")
            return headers
        self.active = True
        enforced = [v for k, v in headers if k == "content-security-policy"]
        self.nonce, fixed = fix_csp(enforced, [v for k, v in headers if k == "content-security-policy-report-only"], self.host)
        fixed, out = iter(fixed), []
        for k, v in headers:
            if k == "content-length":
                continue                                # the document gets longer; the engine sends it in pieces
            out.append((k, next(fixed)) if k == "content-security-policy" else (k, v))
        return out

    @staticmethod
    def _point(buf, final):
        for rx in (_HEAD,) + ((_HTML, _DOCTYPE) if final else ()):
            hit = rx.search(buf)
            if hit:
                return hit.end()
        return None

    def _flush(self, final):
        at = self._point(self.buf, final)
        if at is None and not final:
            return b""
        buf, self.buf, self.done = self.buf, b"", True
        if at is None:
            self.pages.injected(self.site, False, "the page did not look like a web page ExtraTunnel knows how to add its helper to")
            return buf
        self.pages.injected(self.site, True)
        return buf[:at] + script_tag(self.nonce) + buf[at:]

    def feed(self, chunk):
        if not self.active or self.done:
            return chunk
        self.buf += chunk
        return self._flush(len(self.buf) >= self.HOLD)

    def close(self):
        return self._flush(True) if self.active and not self.done else b""


# ---------------------------------------------------------------------------- reading a request for the backstop
def _leaves(value, out, depth=0):
    if isinstance(value, str):
        head = value.lstrip()[:1]
        if head in ("{", "[") and depth < 6 and len(value) < SCAN_TEXT:
            try:
                return _leaves(json.loads(value), out, depth + 1)
            except ValueError:
                pass
        out.append(value)
    elif isinstance(value, list):
        for item in value:
            _leaves(item, out, depth)
    elif isinstance(value, dict):
        for item in value.values():
            _leaves(item, out, depth)


def texts_in(content_type, data, query=""):
    """Every piece of text in a request (JSON values, form fields, JSON held inside them, query values)."""
    out = []
    for _, value in parse_qsl(query or "", keep_blank_values=False):
        _leaves(value, out)
    if not data:
        return out
    ctype = (content_type or "").split(";")[0].strip().lower()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return out + [m.group().decode("utf-8", "replace") for m in _PRINTABLE.finditer(data)]
    if "x-www-form-urlencoded" in ctype:
        for _, value in parse_qsl(text, keep_blank_values=False):
            _leaves(value, out)
        return out
    try:
        _leaves(json.loads(text), out)
        return out
    except ValueError:
        pass
    lines = text.split("\n")
    if len(lines) > 1 and lines[0].lstrip()[:1] in ("{", "["):         # one JSON document per line
        for line in lines:
            _leaves(line, out)
        return out
    out.append(text)
    return out


def _digits(text):
    return re.sub(r"[\s().+-]", "", text)


def _plausible(kind, original):
    """Is what the detector called a name, a phone number or a card number likely to be one? A site's own background
    requests are full of numbers and labels (a timing such as 5334.800000011921 was once taken for a phone number, a
    tracking label "Upsell" for a name), and stopping those would break the site for nothing."""
    text = original.strip()
    if kind == "NAME":
        return get_lexicon().is_name(text.lower())               # on the list of real names, not just a capitalised word
    if kind == "PHONE":
        digits = sum(c.isdigit() for c in text)
        return 7 <= digits <= 15 and not re.fullmatch(r"\d+[.,]\d+", text) and not re.search(r"\d[.,]\d{5,}", text)
    if kind == "CARD":
        digits = [int(c) for c in text if c.isdigit()]
        if not 12 <= len(digits) <= 19 or re.search(r"\d\.\d", text):
            return False
        total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(reversed(digits)))
        return total % 10 == 0                                   # the check digit every real card number has
    return True


@dataclass
class Held:
    """What the backstop decided about a request that has no adapter."""
    refuse: str = ""            # the reason, if it is not to be sent
    status: int = 422
    rule: str = ""
    quiet: bool = False
    body: bytes = None          # the body, already read (it is sent on from here)
    editor: object = None       # changes the reply on its way back (the HTML document)
    lead: list = None           # the beginning of a body too large to read whole (the rest is still coming)


class Pages:
    """The page helper's side of the interceptor: one per running tunnel."""

    def __init__(self, interceptor):
        self.it = interceptor
        self.seen = {}                    # site -> when a page of it last checked in
        self.stats = {}                   # site -> counters
        self.notes = {}                   # site -> what the page should tell the person (stopped requests)
        self.last = {}                    # site -> the last sealed message, for the page's status bar
        self.recent = {}                  # site -> values sealed in the last few minutes
        self.why = {}                     # site -> why the helper could not be added, if it could not
        self.let_why = {}                 # site -> why the last message it could not seal went on as typed (no value)
        self.added = {}                   # site -> when the helper was last added to a page
        self.arrived = {}                 # site -> when any request for one of its hosts last reached the tunnel
        self.on_since = {}                # site -> since when it has been opened (seen by status())
        self._n = 0
        self._quiet = {}                  # (site, path pattern, rule) -> when a note was last written
        self._cache = OrderedDict()       # text hash -> the kinds of private detail in it
        self._lock = threading.Lock()
        self._options = (0.0, None)
        self._tap = 0

    # ------------------------------------------------------------------ settings
    def options(self):
        at, value = self._options
        if value is None or time.time() - at > 1.0:
            saved = self.it.ctx.store.get_setting(SETTING) or {}
            value = {"signed_in": {name: bool((saved.get("signed_in") or {}).get(name, entry.get("signed_in_default_on", False)))
                                   for name, entry in sites.SITES.items() if entry.get("signed_in")}}
            self._options = (time.time(), value)
        return value

    def refresh(self):
        self._options = (0.0, None)

    def covers(self, spec):
        """Is this an opened chat site with the page helper on (not an API host, not a learn-only site)?"""
        return isinstance(spec, routes.Spec) and spec.klass == "web" and bool(spec.site) and \
            bool(self.it.settings()["sites"].get(spec.site))

    def arrive(self, site, now=None):
        """A request for one of the site's hosts reached the tunnel (any request: the page, its scripts, a message)."""
        self.arrived[site] = now or time.time()

    def _stat(self, site, key, n=1):
        slot = self.stats.setdefault(site, {})
        slot[key] = slot.get(key, 0) + n

    def unsealable(self, spec, why):
        """Not Enforce: a message of the site could not be read to seal (a layout the adapter does not know) and goes
        on as the page sent it. Counted, with the reason, so the home tile can say so."""
        if self.covers(spec):
            self._stat(spec.site, "let_through")
            self.let_why[spec.site] = str(why or "")[:200]

    def injected(self, site, ok, why=None):
        self._stat(site, "pages" if ok else "pages_failed")
        if ok:
            self.why.pop(site, None)
            self.added[site] = time.time()
        else:
            self.why[site] = why

    def fresh(self, site, now=None):
        seen = self.seen.get(site)
        return seen is not None and (now or time.time()) - seen < FRESH

    def note(self, site, title, text):
        self._n += 1
        self.notes.setdefault(site, deque(maxlen=20)).append({"n": self._n, "ts": time.time(), "title": title, "text": text})

    # ------------------------------------------------------------------ answers given on this computer
    async def _answer(self, io, status, body, content_type="application/json; charset=utf-8", extra=(), head=False):
        data = body if isinstance(body, (bytes, bytearray)) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers = [("content-type", content_type), ("content-length", str(len(data))), ("cache-control", "no-store"),
                   ("x-content-type-options", "nosniff"), ("x-extratunnel", "local"), ("referrer-policy", "no-referrer")] + list(extra)
        await io.send(h11.Response(status_code=status, headers=headers))
        if data and not head and status not in (204, 304):
            await io.send(h11.Data(data=bytes(data)))
        await io.send(h11.EndOfMessage())
        return True

    async def local(self, io, host, spec, method, path, headers, has_body):
        """Answer a request under /__extratunnel__/. Whatever it is, it is never sent on to the site."""
        get = dict(headers).get
        if not self.covers(spec):
            await io.discard()
            return await self._answer(io, 404, {"extratunnel": True, "ok": False, "kind": "off"})
        site = spec.site
        if path == PREFIX + "page.js" and method in ("GET", "HEAD"):
            data, etag = await asyncio.to_thread(bundle)
            extra = [("etag", etag), ("cache-control", "no-cache")]
            if get("if-none-match") == etag:
                return await self._answer(io, 304, b"", "text/javascript; charset=utf-8", extra)
            self._stat(site, "scripts")
            return await self._answer(io, 200, data, "text/javascript; charset=utf-8", extra, head=method == "HEAD")
        if path == PREFIX + "rpc" and method == "POST":
            # Only the site's own page may ask: another site's page cannot send JSON here without the browser asking first.
            if (get("sec-fetch-site") or "same-origin") != "same-origin" or (get("origin") or "https://" + host) != "https://" + host \
                    or "application/json" not in (get("content-type") or "").lower():
                await io.discard()
                return await self._answer(io, 403, {"extratunnel": True, "ok": False, "kind": "error"})
            raw = await io.body(RPC_LIMIT) if has_body else b""
            if raw is None:
                return await self._answer(io, 413, {"extratunnel": True, "ok": False, "kind": "error"}, extra=[("connection", "close")]) and False
            try:
                msg = json.loads(raw)
            except ValueError:
                msg = None
            if not isinstance(msg, dict):
                return await self._answer(io, 400, {"extratunnel": True, "ok": False, "kind": "error"})
            try:
                out = await asyncio.to_thread(self.rpc, site, spec, msg)
            except Exception:
                log.exception("the page helper's request could not be answered")
                out = {"ok": False, "kind": "error"}
            return await self._answer(io, 200, {"extratunnel": True, **out})
        await io.discard()
        return await self._answer(io, 403 if method == "OPTIONS" else 404, {"extratunnel": True, "ok": False, "kind": "error"})

    def rpc(self, site, spec, msg):
        """One call from the page helper. The same messages the add-on's page code sends its background worker."""
        kind = msg.get("type")
        svc, scope = self.it.ctx.svc, sites.site_scope(site)
        if kind == "hello":
            now = time.time()
            self.seen[site] = now
            self._stat(site, "checkins")
            since = msg.get("since") if isinstance(msg.get("since"), int) else 0
            notes = [{"n": n["n"], "title": n["title"], "text": n["text"]} for n in self.notes.get(site, ()) if n["n"] > since and now - n["ts"] < 120]
            last = self.last.get(site)
            return {"ok": True, "on": True, "site": spec.name, "notes": notes, "note": self._n,
                    "last": last if last and now - last["ts"] < 1800 else None}
        if kind == "unseal":
            tokens = [str(t)[:600] for t in (msg.get("tokens") or [])[:60]]
            results = []
            for token in tokens:
                inner = token[1:-1].strip()
                text, rep = svc.unseal(scope, token)
                if inner.startswith("="):
                    results.append({"status": "failed" if text == "[could not compute]" else "computed", "text": text})
                elif text == token or inner in (rep.unknown_handles or []):
                    results.append({"status": "unknown", "text": token})
                else:
                    results.append({"status": "restored", "text": text})
            self._stat(site, "restored", sum(1 for r in results if r["status"] in ("restored", "computed")))
            return {"ok": True, "results": results}
        if kind == "unseal:text":
            text, rep = svc.unseal(scope, str(msg.get("text") or "")[:RPC_LIMIT])
            return {"ok": True, "text": text, "unknown": list(rep.unknown_handles or [])}
        return {"ok": False, "kind": "error"}

    # ------------------------------------------------------------------ the gate in front of a sealed request
    def gate(self, host, spec, method, path, headers, strict=True):
        """A reason not to seal a message that the tunnel knows how to seal, or None.

        Only for requests a web page made (a desktop app or a command-line tool has no page to show values in):
        the page must have checked in, and a part of the site that has not been checked yet must have been turned on.
        Under Enforce (`strict`) the message is then stopped and the page is told why. Otherwise the caller sends it
        on as typed: sealing it would show the person stand-ins the page cannot turn back."""
        if not self.covers(spec):
            return None
        get = dict(headers).get
        if not (get("sec-fetch-mode") or get("sec-fetch-site") or get("sec-fetch-dest") or get("origin") == "https://" + host):
            return None
        site, entry = spec.site, sites.SITES[spec.site]
        part = entry.get("signed_in")
        if part and re.search(part, path) and not self.options()["signed_in"].get(site):
            if not strict:
                self._stat(site, "let_through")
                return "a message from a signed-in %s page, a part that is not switched on" % entry.get("short", spec.name)
            why = NOT_CHECKED % {"name": entry.get("short", spec.name), "site": site}
            self.note(site, "Nothing was sent.", why)
            self._stat(site, "stopped")
            return why
        if not self.fresh(site):
            if not strict:
                self._stat(site, "let_through")
                return "a message from a page that was opened before ExtraTunnel was ready for it (reload the page to have it sealed)"
            self._stat(site, "stopped")
            return RELOAD
        return None

    def sealed(self, host, spec, call, receipt, content_type=None, strict=True):
        """A message was sealed and is about to leave. Remember what the page's status bar shows, and check the
        whole sealed request once more: none of the values just sealed may be anywhere else in it. If one is,
        the message is stopped under Enforce; otherwise it goes in its sealed form and the finding is counted."""
        if not self.covers(spec):
            return None
        site, now = spec.site, time.time()
        items, seen, shown = list(getattr(call.ob, "items", []) or []), set(), []
        for handle, original in items:
            if handle not in seen:
                seen.add(handle)
                shown.append({"handle": handle, "type": handle.rsplit("_", 1)[0], "original": original})
        with self._lock:
            values = self.recent.setdefault(site, deque(maxlen=400))
            for i, (handle, original) in enumerate(items):
                kind = handle.rsplit("_", 1)[0]
                if kind in RECENT and len(original) >= 6 and (kind != "CODE" or any(c.isdigit() for c in original)):
                    values.append((now, original.lower(), kind))
                if kind == "NAME" and i + 1 < len(items) and items[i + 1][0].startswith("NAME_"):
                    values.append((now, (original + " " + items[i + 1][1]).lower(), "NAME"))    # a full name, never one word of it
        self._stat(site, "sealed")
        leak = self._recent_in(site, texts_in(call.content_type or content_type or "application/json", call.data))
        if leak and not strict:
            self._would_stop(site, "", "sealed:" + leak.lower())
            leak = None
        if leak:
            self._stat(site, "stopped")
            why = ("ExtraTunnel did not send this message: after sealing it, %s was still in another part of what %s was about to "
                   "send. Nothing was sent." % (WORDS.get(leak, "a private detail"), spec.name))
            self.note(site, "Nothing was sent.", why)
            return why
        body = receipt["body"]
        self.last[site] = {"ts": now, "items": shown[:40], "total": len(shown), "guide": bool(getattr(call.ob, "static", None)),
                           "receipt": {"id": body["id"], "n": body["n"]}}
        return None

    # ------------------------------------------------------------------ the backstop for everything else
    def _kinds(self, text):
        """The kinds of private detail the detector finds in one piece of text (placeholders and the guide are not private)."""
        key = hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=12).digest()
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                return hit
        clean = _HANDLE.sub(" ", _GUIDE.sub(" ", text))
        kinds = set()
        if clean.strip():
            for at in range(0, len(clean), 6000):
                piece = clean[max(0, at - 200):at + 6000]
                for handle, original in Sealer(Policy(mode="smart"), Vault()).seal(piece).sealed:
                    kind = handle.rsplit("_", 1)[0]
                    if _plausible(kind, original):
                        kinds.add(kind)
        typed = bool(_TYPED.search(clean))
        found = frozenset(kinds & (TYPED if typed else ANYWHERE))
        with self._lock:
            self._cache[key] = found
            while len(self._cache) > 20000:
                self._cache.popitem(last=False)
        return found

    def _recent_in(self, site, texts):
        now = time.time()
        with self._lock:
            values = self.recent.get(site)
            while values and now - values[0][0] > RECENT_SECONDS:
                values.popleft()
            values = list(values or ())
        if not values:
            return None
        hay = "\n".join(_HANDLE.sub(" ", t) for t in texts).lower()
        squeezed = None
        for _, value, kind in values:
            if value in hay:
                return kind
            if kind in ("CARD", "PHONE"):
                squeezed = _digits(hay) if squeezed is None else squeezed
                if len(_digits(value)) >= 9 and _digits(value) in squeezed:
                    return kind
        return None

    def find_private(self, site, texts):
        """The first kind of private detail found in a request that has no adapter, or None."""
        recent = self._recent_in(site, texts)
        if recent:
            return "recent" if recent not in ANYWHERE else recent
        budget = SCAN_TEXT
        for text in dict.fromkeys(texts):
            if len(text) < 5 or (len(text) < 400 and not any(c in text for c in " @") and sum(c.isdigit() for c in text) < 9):
                continue                          # one short word or id: nothing a person typed, and no number long enough
            budget -= len(text)
            if budget < 0:
                return "too-large"
            kinds = self._kinds(text)
            protect = getattr(self.it.ctx.svc, "protect", None)       # the owner's choice of what is swapped (protection.py)
            if protect is not None:
                kinds = kinds & protect                                # a kind the owner lets through is not a reason to stop
            if kinds:
                return sorted(kinds, key=lambda k: (k not in ANYWHERE, k))[0]
        return None

    def _tap_pass(self, method, host, target, body, stopped=None):
        tap = os.environ.get("EXTRATUNNEL_TAP_DIR")       # tests only: keep a copy of every byte that leaves
        if not tap:
            return
        self._tap += 1
        folder = os.path.join(tap, "stopped") if stopped else tap       # what was stopped never left: kept apart, with the reason
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "%s-%s-%05d.bin" % ("stopped" if stopped else "pass", hashlib.sha256(host.encode()).hexdigest()[:6], self._tap)), "wb") as fh:
            fh.write(("%s https://%s%s%s\n\n" % (method, host, target, "\nstopped: %s" % stopped if stopped else "")).encode("utf-8", "replace") + (body or b""))

    def _would_stop(self, site, path, rule):
        """Not Enforce: count and write down what the backstop would have stopped; the request goes on as it is."""
        self._stat(site, "would_stop")
        now, key = time.time(), (site, learn_mod.path_pattern(path), "would:" + rule)
        if now - self._quiet.get(key, 0) < 60:
            return
        self._quiet[key] = now
        if len(self._quiet) > 2000:
            self._quiet.clear()
        try:
            self.it.ctx.store.event("let_through", None, host=sites.SITES[site]["hosts"][0], rule="backstop:" + rule,
                                    path=learn_mod.path_pattern(path), stance=self.it.stance())
        except Exception:
            log.debug("could not write down what the backstop let through", exc_info=True)

    async def before_pass(self, io, host, spec, method, target, path, query, headers, has_body, strict=True):
        """Called for a request the rules would pass unread. On a chat site with the helper on it is read first:
        returns what to do with it (and, for the site's HTML document, how to add the helper to the reply).
        Unless the stance is Enforce (`strict`) nothing is stopped here: what would have been is counted."""
        if not self.covers(spec):
            return Held()
        site = spec.site
        get = dict(headers).get
        held = Held()
        if method == "GET" and not has_body and self.it.stance() != "observe":       # Observe changes nothing, the page included
            dest = (get("sec-fetch-dest") or "").lower()
            if dest == "document" or (not dest and "text/html" in (get("accept") or "").lower() and not get("x-requested-with")):
                held.editor = HtmlEditor(self, site, host)
        if self.it.stance() != "observe":           # a reply stream the page reads: real values put back as it passes
            for m, rx, make in sites.SITES[site].get("restore", ()):
                if method == m and re.search(rx, path):
                    held.editor = make(self.it.ctx.svc, sites.site_scope(site), on_restore=lambda n, site=site: self._stat(site, "restored", n))
        body = None
        if has_body:
            ctype = (get("content-type") or "").lower()
            if ctype.startswith(UPLOAD_TYPES):
                if not strict:
                    self._would_stop(site, path, "upload")
                    return held                       # not read: it goes on as the page sent it
                return self._stop(site, path, "upload", NO_UPLOAD, note=("The file was not sent.", NO_UPLOAD))
            try:
                length = int(get("content-length") or 0)
            except ValueError:
                length = 0
            body, lead = (await io.body_or_lead(SCAN_LIMIT)) if length <= SCAN_LIMIT else (None, None)
            if body is None:
                if not strict:
                    self._would_stop(site, path, "too-large")
                    held.lead = lead
                    return held
                return self._stop(site, path, "too-large", "This request to %s is too large for ExtraTunnel to check before it leaves, "
                                  "so it was not sent." % spec.name)
            held.body = body
        if not query and not body and "%" not in path:
            return held
        data = body or b""
        encoding = (get("content-encoding") or "identity").strip().lower()
        try:
            if encoding in ("gzip", "x-gzip"):
                data = gzip.decompress(data)
            elif encoding == "deflate":
                data = zlib.decompress(data)
            elif encoding != "identity" and data:
                raise ValueError(encoding)
        except (OSError, zlib.error, EOFError, ValueError):
            if not strict:
                self._would_stop(site, path, "unreadable")
                return held
            return self._stop(site, path, "unreadable", "This request to %s is packed in a way ExtraTunnel cannot open to check, "
                              "so it was not sent." % spec.name)
        texts = texts_in(get("content-type"), data, query)
        if "%" in path:
            texts.append(unquote(path))
        found = await asyncio.to_thread(self.find_private, site, texts) if texts else None
        if found and self.it.settings()["learn"]:         # learn mode: keep the shape (never the text) of what was stopped
            try:
                self.it.recorder.observe(host, method, path, query, headers, get("content-type"), data[:learn_mod.MAX_SAMPLE], len(data))
            except Exception:
                log.debug("learn mode could not record a stopped request", exc_info=True)
        if found and not strict:
            self._would_stop(site, path, "private:" + found.lower())
            found = None
        if found:
            self._tap_pass(method, host, target, body, stopped=found)
        if found == "too-large":
            return self._stop(site, path, "too-large", "This request to %s holds more text than ExtraTunnel checks in one piece, "
                              "so it was not sent." % spec.name)
        if found:
            what = WORDS.get(found, "a private detail")
            why = ("ExtraTunnel stopped a request to %s because it carried %s outside the message ExtraTunnel knows how to seal. "
                   "Nothing was sent." % (spec.name, what))
            return self._stop(site, path, "private:" + found.lower(), why,
                              note=("ExtraTunnel stopped something.", "This page tried to send %s in a way ExtraTunnel does not know how to "
                                    "seal, so it was not sent. If the page stops working, reload it; if it keeps happening, the site has "
                                    "changed and ExtraTunnel needs an update." % what))
        self._tap_pass(method, host, target, body)
        return held

    def _stop(self, site, path, rule, why, note=None):
        now, key = time.time(), (site, learn_mod.path_pattern(path), rule)
        quiet = now - self._quiet.get(key, 0) < 60                     # a page that tries again and again is reported once a minute
        if not quiet:
            self._quiet[key] = now
            if len(self._quiet) > 2000:
                self._quiet.clear()
            if note:
                self.note(site, *note)
        self._stat(site, "stopped")
        return Held(refuse=why, status=422, rule="backstop:" + rule, quiet=quiet)

    # ------------------------------------------------------------------ what the status shows
    def status(self):
        cfg, now, out = self.it.settings(), time.time(), {}
        options = self.options()
        for name, entry in sites.SITES.items():
            seen, added = self.seen.get(name), self.added.get(name)
            stats = self.stats.get(name, {})
            why = self.why.get(name)
            if not why and added and now - added > SILENT_AFTER and (seen is None or seen < added - 5) and now - added < 3600:
                why = "the helper was added to the page but did not start"
            on = bool(cfg["on"] and cfg["sites"].get(name))
            if on:
                self.on_since.setdefault(name, now)
            else:
                self.on_since.pop(name, None)
            since, came = self.on_since.get(name), self.arrived.get(name)
            # On for a minute and not one request for the site reached the tunnel: a browser that had the site open
            # may still be using the proxy rules it fetched before (it needs a reload or a restart). Times only.
            quiet = bool(on and since and now - since >= QUIET_AFTER and (came is None or came < since))
            out[name] = {"on": on, "nothing_arrived": quiet, "last_request": None if came is None else int(now - came), "name": entry.get("short", entry["name"]),
                         "checked": entry.get("checked", ""), "page_checked_in": None if seen is None else int(now - seen),
                         "page_fresh": self.fresh(name, now), "pages": stats.get("pages", 0), "pages_failed": stats.get("pages_failed", 0),
                         "sealed": stats.get("sealed", 0), "stopped": stats.get("stopped", 0), "restored": stats.get("restored", 0),
                         "let_through": stats.get("let_through", 0), "would_stop": stats.get("would_stop", 0),
                         "let_through_why": self.let_why.get(name),
                         "why_not": why,
                         "signed_in": options["signed_in"].get(name) if entry.get("signed_in") else None}
        return out


# ---------------------------------------------------------------------------- settings and the Switch's sentence
def read_options(store):
    saved = store.get_setting(SETTING) or {}
    return {"signed_in": {name: bool((saved.get("signed_in") or {}).get(name, entry.get("signed_in_default_on", False)))
                          for name, entry in sites.SITES.items() if entry.get("signed_in")}}


def write_options(store, signed_in=None):
    cur = read_options(store)
    for name, value in (signed_in or {}).items():
        if name not in cur["signed_in"]:
            raise ValueError("%r has no signed-in part to turn on. Known: %s." % (name, ", ".join(cur["signed_in"]) or "none"))
        cur["signed_in"][name] = bool(value)
    store.set_setting(SETTING, cur)
    return cur


def idle_pages(info):
    """The per-site rows for a status made while nothing is opened (no running interceptor to ask)."""
    on = info.get("sites") or {}
    return {name: {"on": bool(on.get(name)), "name": entry.get("short", entry["name"]),
                   "signed_in": False if entry.get("signed_in") else None} for name, entry in sites.SITES.items()}


def choices(pages, strict=False):
    """The on/off choices the Browser chat sites line offers: each site, and a site's part that has not been checked.
    Every one of them is off until the owner turns it on."""
    cannot = "It stops a message it cannot seal." if strict else "A message it cannot seal is sent as typed and written down."
    out = []
    for name, p in pages.items():
        on = bool(p.get("on"))
        out.append({"id": name, "label": p.get("name", name), "on": on, "set": {"sites": {name: not on}},
                    "note": "Checked on the real site with nobody signed in." if p.get("signed_in") is not None
                    else "Not checked on the real site yet. " + cannot})
        if on and p.get("signed_in") is not None:
            out.append({"id": name + "-signed-in", "label": "%s with an account signed in" % p.get("name", name), "on": bool(p["signed_in"]),
                        "set": {"signed_in": {name: not p["signed_in"]}},
                        "note": "Not checked on the real site yet. " + cannot})
    return out


def browser_surface(browser, info, trusted, running, guard_active, extension_fresh, trust_steps, strict=True):
    """Rewrite the Switch's "Browser chat sites" line for sites the tunnel opens itself. Returns True if it did.
    `guard_active`: browsers' AI traffic reaches the tunnel. `strict`: the stance is Enforce, so what cannot be
    handled is stopped; otherwise it is sent as typed and written down."""
    pages = info.get("pages") or {}
    if not pages or not running or not guard_active:
        return False
    browser["choices"] = choices(pages, strict)
    on = [p for p in pages.values() if p.get("on")]
    names = {name: p.get("name", name) for name, p in pages.items()}
    off = [names[name] for name, p in pages.items() if not p.get("on")]
    if not on:
        if browser.get("state") != "on" and strict:    # no add-on checking in either: say what one click here does
            browser.update(state="needs you", label="Needs you", sentence="Nothing typed into %s is sealed yet, so those sites are kept "
                           "closed. Turn a site on below and it is sealed on this computer, with nothing to install in the browser.%s"
                           % (", ".join(off), " The older way, a browser add-on you load by hand, is in the steps underneath."
                              if browser.get("steps") else ""))
            return True
        return False
    browser["no_addon"] = True
    listed = ", ".join(p["name"] for p in on)
    if trusted is not True:
        browser.update(state="needs you", label="Needs you", sentence="%s would be sealed on this computer with nothing to install in the "
                       "browser, but the browser does not trust the ExtraTunnel certificate yet, so the site fails to load (nothing leaves "
                       "unsealed)." % listed, steps=trust_steps)
        return True
    broken = [p for p in on if p.get("why_not") and not p.get("page_fresh")]
    seen = [p for p in on if p.get("page_fresh")]
    rest = ""
    if off:
        rest = " %s: %s." % (", ".join(off), "sealed by the browser add-on" if extension_fresh else
                             "kept closed until turned on below" if strict else "left alone until turned on below")
    stopped = "stopped" if strict else "sent as typed, not sealed, and written down"
    uploads = "Files and pictures are not sent." if strict else "Files and pictures are sent as they are, not sealed."
    parts = []
    for p in on:
        if p.get("signed_in") is False:
            parts.append("%s with an account signed in has not been checked yet, so a message from a signed-in page is %s until "
                         "you turn that on below." % (p["name"], stopped))
        if p.get("checked"):
            parts.append(p["checked"])
        if not strict and (p.get("let_through") or p.get("would_stop")):
            parts.append("%s: %d message(s) sent as typed and %d other request(s) noted since the server started."
                         % (p["name"], p.get("let_through", 0), p.get("would_stop", 0)))
            if p.get("let_through_why"):
                parts.append("The last one: %s" % p["let_through_why"])
    extra = (" " + " ".join(parts)) if parts else ""
    if broken:
        browser.update(state="needs you", label="Needs you", sentence="%s: messages are sealed on this computer before they are sent, but "
                       "ExtraTunnel could not put its helper into the page (%s), so answers could not be shown with your details put back. "
                       "Messages from that page are %s. Reload the page; if this stays, turn the site off below.%s%s"
                       % (listed, broken[0]["why_not"], stopped, extra, rest))
    elif seen:
        browser.update(state="on", label="Sealed", sentence="%s: what you type is sealed on this computer before it is sent, and the "
                       "answer is shown with your details put back. Nothing is installed in the browser; it works in any browser that "
                       "uses this computer's network settings and trusts the ExtraTunnel certificate (Chrome, Safari, Arc, Edge, Brave). "
                       "An open page is checking in now. %s%s%s" % (listed, uploads, extra, rest))
    else:
        browser.update(state="on", label="Ready", sentence="%s: open the site in any browser and what you type is sealed on this computer "
                       "before it is sent, with the answer shown with your details put back. Nothing is installed in the browser. No "
                       "page is open right now (a page that was open before you connected needs one reload%s). %s%s%s"
                       % (listed, "" if strict else "; until then its messages are sent as typed", uploads, extra, rest))
    browser.pop("steps", None)
    return True
