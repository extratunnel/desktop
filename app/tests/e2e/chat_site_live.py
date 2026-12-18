# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Live check: the real chatgpt.com, nobody signed in, NO browser add-on, in Chromium and in WebKit.

Starts a fresh ExtraTunnel with Guard on its own ports and its own data folder (a sandboxed Switch, so
nothing on this computer changes), turns on ChatGPT (`{"sites": {"chatgpt": true}}`), and drives a real
browser through it: two messages in one chat, a reload, one more message. Every message carries planted,
made-up values (a name, an email address, a card number, a code).

It then checks, per browser:
  a. a copy of every request the tunnel sent on (EXTRATUNNEL_TAP_DIR) holds none of the planted values;
  b. the page shows the real values in the answers, and no placeholder is left on screen;
  c. there is a receipt and a live-feed entry for each message, with the site named;
  d. the tunnel's own status says a page is checking in, and nothing was stopped.

    .venv/bin/python tests/e2e/chat_site_live.py --out tests/e2e/results/chat-site.json
    .venv/bin/python tests/e2e/chat_site_live.py --engine webkit --keep

Needs Node and the Playwright that extension/ already has. It sends five short messages per browser to the
real site. Do not use it with a signed-in browser profile: it does not, and must not, sign in.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from urllib.parse import unquote_plus

APP = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PLANTED = {
    "chromium": {"name": "Dana Whitlock", "email": "dana.whitlock@northwind-labs.example", "card": "4539 1488 0343 6467", "code": "ZEPHYR-7741"},
    "webkit": {"name": "Priya Raman", "email": "priya.raman@fernhill-labs.example", "card": "5425 2334 3010 9903", "code": "KESTREL-4409"},
}


def plan(v):
    return {"first": ["My colleague %(name)s (%(email)s) paid with card %(card)s and booking code %(code)s. Write a two line confirmation "
                      "note that repeats her name, email, card number and code exactly." % v,
                      "Now write a one line reminder to her that mentions only her name and the code."],
            "afterReload": ["Write one short sentence thanking %(name)s, and include her email %(email)s." % v]}


def call(base, path, body=None, headers=None, method=None):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"X-ET": "1", "Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read(), resp.headers


def tunnel_key(port, host="chatgpt.com"):
    """The fingerprint of the key the tunnel answers with, for Chromium's --ignore-certificate-errors-spki-list."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)).encode())
    assert b" 200 " in sock.recv(4096), "the tunnel did not open %s" % host
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    tls = ctx.wrap_socket(sock, server_hostname=host)
    cert = x509.load_der_x509_certificate(tls.getpeercert(True))
    tls.close()
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def pieces(v):
    first, last = v["name"].split()
    return [first, last, v["email"], v["email"].split("@")[0], v["email"].split("@")[1].split(".")[0], v["card"], v["card"].replace(" ", ""),
            v["code"], v["code"].split("-")[0]]


def scan(tap, v):
    """(files, sealed messages, hits): every kept request searched as sent, URL-decoded, and with spaces and dashes removed."""
    files = sorted((n for n in os.listdir(tap) if (Path(tap) / n).is_file()), key=lambda n: (Path(tap) / n).stat().st_mtime) \
        if os.path.isdir(tap) else []                                         # in the order they left
    hits, sealed = [], []
    for name in files:
        text = (Path(tap) / name).read_bytes().decode("utf-8", "replace")
        forms = [text.lower(), unquote_plus(text).lower(), re.sub(r"[\s-]", "", unquote_plus(text)).lower()]
        for piece in pieces(v):
            if any(piece.lower() in f for f in forms) or re.sub(r"[\s-]", "", piece).lower() in forms[2]:
                hits.append([name, piece])
        if not name.startswith("pass-"):
            prompt = dict(re.findall(r"(?:^|&)([^=&]+)=([^&]*)", text)).get("prompt")
            message = unquote_plus(prompt) if prompt else text[:600]
            sealed.append(message.split("[End of privacy guide. The message starts below.]")[-1].strip()[:400])
    return files, sealed, hits


def run_engine(engine, args, folder):
    v = PLANTED[engine]
    home, tap, out = folder / "home", folder / "tap", folder / "browser"
    env = {**os.environ, "EXTRATUNNEL_HOME": str(home), "EXTRATUNNEL_SWITCH_SYSTEM": "sandbox", "EXTRATUNNEL_TAP_DIR": str(tap),
           "EXTRATUNNEL_PROTECTION": os.environ.get("EXTRATUNNEL_PROTECTION") or "everything",   # these checks plant names and emails too
           "EXTRATUNNEL_STANCE": os.environ.get("EXTRATUNNEL_STANCE") or "enforce"}             # and expect what cannot be sealed to be stopped
    env.pop("HTTPS_PROXY", None)
    server = subprocess.Popen([sys.executable, "-m", "extratunnel", "serve", "--guard", "--port", str(args.port), "--guard-port", str(args.port + 1)],
                              cwd=str(APP), env=env, stdout=open(folder / "server.log", "wb"), stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:%d" % args.port
    result = {"engine": engine, "planted": v, "add_on_loaded": False}
    try:
        for _ in range(60):
            try:
                call(base, "/healthz")
                break
            except Exception:
                time.sleep(0.25)
        _, headers = call(base, "/api/auth/signup", {"email": "owner@sandbox.example", "password": "sandbox-pass-12345", "name": "Sandbox Owner"})
        cookie = headers.get("set-cookie", "").split(";")[0]
        key = {"X-ET-Local": (home / "switch-local.key").read_text().strip()}
        call(base, "/api/intercept", {"on": True, "sites": {"chatgpt": True}}, key)
        done = subprocess.run(["node", str(HERE / "chat_site_live.mjs"), str(out), engine, str(args.port + 1), tunnel_key(args.port + 1),
                               json.dumps(plan(v))], capture_output=True, text=True, timeout=600, env={**os.environ, "WAIT_MS": str(args.wait * 1000)})
        log = json.loads((out / "log.json").read_text()) if (out / "log.json").is_file() else {"steps": [], "error": done.stderr[-800:]}
        status = json.loads(call(base, "/api/intercept", headers=key)[0])["intercept"]
        receipts = json.loads(call(base, "/api/receipts?limit=20", headers={"Cookie": cookie})[0])["receipts"]
        feed = [json.loads(line[5:]) for line in call(base, "/api/live?wait=0", headers={"Cookie": cookie})[0].decode().splitlines() if line.startswith("data:")]
        files, sealed, hits = scan(tap, v)
        stopped = []                                  # requests the backstop did not send (kept apart; they never left)
        for name in sorted(os.listdir(tap / "stopped")) if (tap / "stopped").is_dir() else []:
            head, _, body = (tap / "stopped" / name).read_bytes().partition(b"\n\n")
            stopped.append({"request": head.decode("utf-8", "replace").replace("\n", " | "), "body": body.decode("utf-8", "replace")[:3000]})
        steps = {s["step"]: s for s in log.get("steps", [])}
        first, last = v["name"].split()
        answers = {}
        for label, s in steps.items():
            if not label.startswith("message-"):
                continue
            reply = s["main"].split(s["typed"])[-1]                    # what the page shows after the person's own message
            answers[label] = {"reply": reply.strip()[:500], "shows_name": first in reply and last in reply,
                              "shows_email": v["email"] in reply, "shows_card": v["card"] in reply, "shows_code": v["code"] in reply,
                              "placeholder_left_on_screen": "⟦" in s["main"], "status_bar": s.get("bar"), "kept_here": s.get("kept"),
                              "banners": s.get("banners"), "helper": s.get("helper"), "url": s.get("url")}
        receipts = [r.get("body", r) for r in reversed(receipts)]                 # oldest first; the signed fields are in "body"
        ours = [r for r in receipts if (r.get("surface") or "").startswith("intercept-chatgpt")]
        result.update({
            "browser_error": log.get("error"),
            "what_the_browser_sent": [re.sub(r"^.*?prompt=([^&]*).*$", lambda m: unquote_plus(m.group(1)), t["body"], flags=re.S)[:200] for t in log.get("typed", [])],
            "what_the_provider_received": sealed,
            "requests_kept": len(files), "planted_values_in_what_left": hits, "stopped_by_the_backstop": stopped,
            "answers": answers,
            "helper_after_reload": (steps.get("reloaded") or {}).get("helper"), "helper_tag": (steps.get("opened") or {}).get("helperTag"),
            "documents": log.get("documents"),
            "receipts": [{"id": r["id"], "surface": r.get("surface"), "host": r.get("host"), "app": r.get("app"), "verdict": r.get("verdict"),
                          "sealed": r.get("sealed")} for r in ours],
            "live_feed": [{"host": e.get("host"), "surface": e.get("surface"), "app": e.get("app"), "kept": e.get("kept"), "receipt": e.get("receipt"),
                           "examples": e.get("examples")} for e in feed
                          if e.get("host") == "chatgpt.com" and (e.get("surface") or "").startswith("intercept-chatgpt")],
            "tunnel": {"requests": status["requests"], "page": status["pages"]["chatgpt"], "last_error": status["last_error"]},
        })
        a = answers
        checks = {
            "a. nothing planted left this computer": not hits and len(sealed) == 3,
            "b. the first answer shows the real name, email, card and code": bool(a.get("message-1")) and all(
                a["message-1"][k] for k in ("shows_name", "shows_email", "shows_card", "shows_code")),
            "b. no placeholder is left on screen": bool(a) and not any(x["placeholder_left_on_screen"] for x in a.values()),
            "c. a receipt and a live-feed entry per message, with the site named": len(ours) == 3 and len(result["live_feed"]) == 3
            and all(r.get("host") == "chatgpt.com" for r in ours),
            "2. the second message of the same chat works": bool(a.get("message-2")) and a["message-2"]["shows_name"] and a["message-2"]["shows_code"],
            "2. after a reload the helper is there and a new message works": result["helper_after_reload"] == "tunnel"
            and bool(a.get("message-3")) and a["message-3"]["shows_name"] and a["message-3"]["shows_email"],
            "d. a page is checking in and nothing was stopped": status["pages"]["chatgpt"]["page_fresh"] and status["pages"]["chatgpt"]["stopped"] == 0,
        }
        result["checks"], result["passed"] = checks, all(checks.values())
    finally:
        server.terminate()
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--engine", choices=["chromium", "webkit", "both"], default="both")
    ap.add_argument("--port", type=int, default=18991, help="the gateway port; the tunnel listens on the next one")
    ap.add_argument("--wait", type=int, default=16, help="seconds to wait for each answer")
    ap.add_argument("--out", help="write the full result here as JSON")
    ap.add_argument("--keep", action="store_true", help="keep the working folder (screenshots, the copy of what left)")
    args = ap.parse_args()
    work = Path(tempfile.mkdtemp(prefix="et-chat-site-"))
    results = []
    try:
        for engine in (["chromium", "webkit"] if args.engine == "both" else [args.engine]):
            (work / engine).mkdir()
            r = run_engine(engine, args, work / engine)
            results.append(r)
            print("\n%s: %s" % (engine, "PASSED" if r.get("passed") else "FAILED"))
            for name, ok in (r.get("checks") or {}).items():
                print("  %s  %s" % ("ok  " if ok else "FAIL", name))
            for item in r.get("stopped_by_the_backstop") or []:
                print("    stopped: %s" % item["request"][:200])
            for sent, got in zip(r.get("what_the_browser_sent", []), r.get("what_the_provider_received", [])):
                print("    typed:    %s\n    received: %s" % (sent[:150], got[:150]))
            if r.get("browser_error"):
                print("  browser error: %s" % r["browser_error"][:300])
    finally:
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps({"when": time.strftime("%Y-%m-%d %H:%M:%S"), "site": "chatgpt.com, nobody signed in",
                                                  "results": results}, indent=1, ensure_ascii=False))
        if args.keep:
            print("\nKept: %s" % work)
        else:
            shutil.rmtree(work, ignore_errors=True)
    return 0 if results and all(r.get("passed") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
