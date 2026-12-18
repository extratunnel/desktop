# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Command line for the Switch.

    extratunnel up                 start ExtraTunnel with Guard in the background if it is not running, then switch on
    extratunnel down               switch off (add --stop to stop the server that `up` started as well)
    extratunnel switch on          connect this computer: point its AI tools at the gateway, turn Guard on
                                   (--intercept: open AI traffic for every program instead; an explicit choice)
    extratunnel switch mode        how firmly ExtraTunnel acts: observe, protect (the default) or enforce
    extratunnel switch off         put everything back exactly as it was
    extratunnel switch status      what each surface is really doing right now
    extratunnel switch certificate         the device certificate: where it is, whether this computer trusts it
    extratunnel switch remove-certificate  stop trusting the device certificate and delete it (asks for your password)
    extratunnel switch sites               the chat sites sealed in the browser, each off until switched on: --enable chatgpt
    extratunnel switch learn on|off|show|clear   record request shapes (never content) on the chat sites
    extratunnel menubar            the menu-bar item

`switch` talks to the local server over HTTP when it is running. When it is not, `on` says what to start,
and `off` and `status` work directly on this computer, so a stopped server can never leave the switch stuck on.
--dry-run shows every change and makes none. Only argparse is imported here; the rest loads when a command runs.
"""
from __future__ import annotations

import argparse
import sys

from .config import DEFAULT_PORT

GATEWAY = "http://127.0.0.1:%d" % DEFAULT_PORT
START = "Start it with:  extratunnel up"
WORDS = {"on": "ON", "off": "OFF", "needs you": "NEEDS YOU", "not covered": "NOT COVERED"}


# ---------------------------------------------------------------------------- talking to the local server
def call(gateway, path, body=None, timeout=60):
    """(status, json) from the local server, never through a proxy. Status None means it did not answer."""
    import json
    import urllib.error
    import urllib.request

    from . import switch
    headers = {"X-ET": "1", "X-ET-Local": switch.local_key(create=False) or "", "Accept": "application/json"}
    data = None
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    req = urllib.request.Request(gateway.rstrip("/") + path, data=data, headers=headers, method="POST" if body is not None else "GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8") or "{}")
        except ValueError:
            return exc.code, {}
    except (OSError, ValueError) as exc:
        return None, {"error": str(getattr(exc, "reason", exc))}


def running(gateway, timeout=3):
    status, body = call(gateway, "/healthz", timeout=timeout)
    return status == 200 and bool(body.get("ok"))


def _local(server=False):
    """The switch on this computer without a server: the real machine, the real data folder."""
    from . import switch
    from .store import Store
    return switch.Switch(Store(), live=switch.Live(server=server, guard_running=server))


# ---------------------------------------------------------------------------- printing
def _wrap(text, indent, width=96, hang=""):
    import textwrap
    return textwrap.fill(text, width=width, initial_indent=indent, subsequent_indent=indent + hang,
                         break_on_hyphens=False, break_long_words=False)


def print_plan(plan):
    import shlex
    for step in plan:
        print("  - " + step["what"])
        if step.get("cmd"):
            print("      " + " ".join(shlex.quote(c) for c in step["cmd"]))


def print_result(result):
    for line in result.get("changed") or []:
        print("  done: " + line)
    for line in result.get("notes") or []:
        print(_wrap(line, "  "))


def print_status(st):
    print("ExtraTunnel switch: %s" % st["headline"])
    print(_wrap(st["sub"], "  "))
    if st.get("sandbox"):
        print("  (sandbox: this server changes a pretend machine, not this computer)")
    print()
    for s in st["surfaces"]:
        print("%-28s %s%s" % (s["name"], WORDS.get(s["state"], s["state"].upper()),
                               "" if s["label"].lower() == s["state"] else "  (%s)" % s["label"].lower()))
        print(_wrap(s["sentence"], "    "))
        for t in s.get("tools") or []:
            print(_wrap("%s (%s): %s. %s" % (t["name"], t["cmd"], t["label"].lower(), t["sentence"]), "      "))
            for step in t.get("steps") or []:
                print("        %s:" % step["text"])
                print("          " + (step.get("copy") or "(an admin can see this value)"))
        for n, step in enumerate(s.get("steps") or [], 1):
            print(_wrap("%d. %s" % (n, step["text"]), "    ", hang="   "))
            if step.get("copy"):
                print("         " + step["copy"])
        print()
    cert, icpt = st.get("certificate"), st.get("intercept")
    if st.get("mode") == "intercept" and cert and icpt:
        print("%-28s %s" % ("Certificate", WORDS.get(cert.get("state"), str(cert.get("state")).upper())))
        print(_wrap(cert.get("sentence") or "", "    "))
        for line in cert.get("steps") or []:
            print("    " + line)
        req = icpt.get("requests") or {}
        print(_wrap("Opened on this device since the server started: %d sealed, %d passed unread, %d refused.%s" % (
            req.get("sealed", 0), req.get("passed", 0), req.get("refused", 0),
            " Last problem: %s" % icpt["last_error"] if icpt.get("last_error") else ""), "    "))
        print()
    t = st["today"]
    print("Today: %d request(s) sealed, %d detail(s) kept on this computer, %d blocked (%d by the outbound check, %d refused by Guard)"
          % (t["requests"], t["kept"], t["blocked"], t["stopped"], t["refused"]))
    print()
    print(_wrap(st["not_covered"], ""))


# ---------------------------------------------------------------------------- switch on / off / status
def _on(args):
    from . import switch
    if getattr(args, "base_url", False) and getattr(args, "intercept", False):
        print("Choose one of --base-url and --intercept.", file=sys.stderr)
        return 2
    mode = "gateway" if getattr(args, "base_url", False) else "intercept" if getattr(args, "intercept", False) else "auto"
    body = {"on": True, "dry_run": args.dry_run, "install_shell": True if args.install_shell else None, "terminal_proxy": args.terminal_proxy, "mode": mode, "source": "cli"}
    if not args.dry_run and mode == "intercept":
        print("If this computer does not trust the ExtraTunnel certificate yet, the operating system now asks for your password. "
              "That is the one-time consent to open AI traffic on this device.")
    if not running(args.gateway):
        if not args.dry_run:
            print("ExtraTunnel is not answering at %s, so the switch was not turned on. Nothing was changed." % args.gateway, file=sys.stderr)
            print(START, file=sys.stderr)
            return 1
        print("ExtraTunnel is not answering at %s. This is what turning the switch on would change once it is running:" % args.gateway)
        try:
            result = _local(server=True).turn_on(args.gateway, dry_run=True, install_shell=args.install_shell,
                                                 terminal_proxy=args.terminal_proxy, mode=mode)
        except switch.SwitchError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print_plan(result["plan"])
        print_result(result)
        return 0
    status, result = call(args.gateway, "/api/switch", body, timeout=240)
    if status != 200:
        print(result.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
        if status in (401, 403):
            print("This command must run as the user who runs the ExtraTunnel server, on the same computer.", file=sys.stderr)
        return 1
    if args.dry_run:
        print("Would change, on %s:" % result["status"]["platform"])
        print_plan(result["plan"])
        print_result(result)
        return 0
    print("The switch is on.")
    print_result(result)
    print()
    print_status(result["status"])
    return 0


def _off(args):
    from . import switch
    if running(args.gateway):
        status, result = call(args.gateway, "/api/switch", {"on": False, "remove": True, "dry_run": args.dry_run, "source": "cli"})
        if status != 200:
            print(result.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
            return 1
    else:
        try:
            result = _local().turn_off(dry_run=args.dry_run)
        except switch.SwitchError as exc:
            print(str(exc), file=sys.stderr)
            return 1
    if args.dry_run:
        print("Would put back:" if result["plan"] else "Nothing to put back.")
        print_plan(result["plan"])
        print_result(result)
        return 0
    print("The switch is off." if result.get("changed") else "The switch was already off.")
    print_result(result)
    return 0


def _status(args):
    import json
    if running(args.gateway):
        status, st = call(args.gateway, "/api/switch")
        if status != 200:
            print(st.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
            return 1
    else:
        st = _local().status(args.gateway)
        if not args.json:
            print("ExtraTunnel is not answering at %s. %s\n" % (args.gateway, START))
    if args.json:
        print(json.dumps(st, indent=2))
    else:
        print_status(st)
    return 0 if st["state"] == "on" or not st["on"] else 3


# ---------------------------------------------------------------------------- certificate, chat sites, learn mode
def _certificate(args):
    import json
    if running(args.gateway):
        status, body = call(args.gateway, "/api/intercept")
        if status != 200:
            print(body.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
            return 1
        cert = body["certificate"]
    else:
        from . import intercept
        sw = _local()
        cert, _ = intercept.status(sw.store, sw.system.trust_store())
    if args.json:
        print(json.dumps(cert, indent=2))
        return 0
    print("ExtraTunnel certificate: %s" % WORDS.get(cert.get("state"), cert.get("state")))
    print(_wrap(cert.get("sentence") or "", "  "))
    for label, key in (("Certificate", "path"), ("Private key", "key_path"), ("Bundle for terminal tools", "bundle_path"),
                       ("SHA-256", "fingerprint")):
        if cert.get(key):
            print("  %-26s %s" % (label + ":", cert[key]))
    if cert.get("created"):
        print("  %-26s %d days" % ("Expires in:", cert.get("expires_days", 0)))
        print(_wrap("Valid only for: " + ", ".join(cert.get("limited_to") or []), "  ", hang="  "))
    for line in cert.get("steps") or []:
        print("  " + line)
    return 0


def _remove_certificate(args):
    from . import switch
    if running(args.gateway):
        status, result = call(args.gateway, "/api/switch/remove-certificate", {"dry_run": args.dry_run}, timeout=240)
        if status != 200:
            print(result.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
            return 1
    else:
        try:
            result = _local().remove_certificate(dry_run=args.dry_run)
        except switch.SwitchError as exc:
            print(str(exc), file=sys.stderr)
            return 1
    if args.dry_run:
        print("Would do:" if result["plan"] else "Nothing to remove.")
        print_plan(result["plan"])
    else:
        print("The certificate is removed." if result.get("changed") else "There was no certificate to remove.")
    print_result(result)
    return 0


def _need_server(args):
    if running(args.gateway):
        return True
    print("ExtraTunnel is not answering at %s. %s" % (args.gateway, START), file=sys.stderr)
    return False


def _sites(args):
    if not _need_server(args):
        return 1
    changes = {name: True for name in args.enable or []}
    changes.update({name: False for name in args.disable or []})
    account = {name: True for name in args.signed_in or []}
    account.update({name: False for name in args.no_signed_in or []})
    send = {**({"sites": changes} if changes else {}), **({"signed_in": account} if account else {})}
    status, body = call(args.gateway, "/api/intercept", send) if send else call(args.gateway, "/api/intercept")
    if status != 200:
        print(body.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
        return 1
    _, table = call(args.gateway, "/api/intercept/table")
    print("Chat sites sealed in the browser (experimental; each is off until you switch it on, and a site that is off is left alone):")
    for site in table.get("sites") or []:
        print("  %-8s %-3s  %s  (%s)" % (site["id"], "on" if body["intercept"]["sites"].get(site["id"]) else "off", site["name"], ", ".join(site["hosts"])))
        page = ((body["intercept"].get("pages") or {}).get(site["id"]) or {})
        if page.get("signed_in") is not None:
            print("           with an account signed in: %s (not checked on the real site yet; --signed-in %s to try it)"
                  % ("on" if page["signed_in"] else "off, such messages are not sealed", site["id"]))
        if args.verbose:
            for n, step in enumerate(site["verify"], 1):
                print(_wrap("%d. %s" % (n, step), "             ", hang="   "))
    if not args.verbose:
        print("  How to check each one with a signed-in browser:  extratunnel switch sites -v   (and app/INTERCEPT.md)")
    return 0


def _stance(args):
    """Show or set how firmly ExtraTunnel acts (stance.py). Setting it needs the running server."""
    if not _need_server(args):
        return 1
    if args.value:
        status, body = call(args.gateway, "/api/switch/stance", {"stance": args.value})
        if status != 200:
            print(body.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
            if status in (401, 403):
                print("This command must run as the user who runs the ExtraTunnel server, on the same computer.", file=sys.stderr)
            return 1
    status, st = call(args.gateway, "/api/switch")
    if status != 200:
        print(st.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
        return 1
    now = st.get("stance") or {}
    print("ExtraTunnel is set to: %s" % now.get("name"))
    print(_wrap(now.get("summary") or "", "  "))
    return 0


def _learn(args):
    import json
    if not _need_server(args):
        return 1
    if args.action in ("on", "off"):
        status, body = call(args.gateway, "/api/intercept", {"learn": args.action == "on"})
        if status != 200:
            print(body.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
            return 1
        print("Learn mode is %s." % args.action)
        if args.action == "on":
            print(_wrap("While it is on, the shape of each request and reply on chatgpt.com, claude.ai and gemini.google.com is written to "
                        "intercept-learn.json in the ExtraTunnel data folder: paths with ids removed, header names, and the structure of "
                        "bodies with every text replaced by its length. No content is written. Turn it off when you are done.", "  "))
        return 0
    if args.action == "clear":
        import urllib.request
        from . import switch
        req = urllib.request.Request(args.gateway.rstrip("/") + "/api/intercept/learn", method="DELETE",
                                     headers={"X-ET": "1", "X-ET-Local": switch.local_key(create=False) or ""})
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=20).read()
        print("The learned shapes are deleted.")
        return 0
    status, body = call(args.gateway, "/api/intercept/learn")
    if status != 200:
        print(body.get("error") or "The server refused (code %s)." % status, file=sys.stderr)
        return 1
    print(json.dumps(body, indent=1))
    return 0


# ---------------------------------------------------------------------------- up / down
def clean_env(environ=None):
    """The environment for a server started here: without the switch's own variables, so the gateway never
    sends its upstream calls (or the `claude` it runs as a fallback) back through itself."""
    import os

    from . import switch
    env = dict(os.environ if environ is None else environ)
    switch.scrub_own_environment(env)
    return env


def start_server(port, guard_port, wait=25):
    """Start `extratunnel serve --guard` detached from this terminal. Returns (ok, message)."""
    import json
    import subprocess
    import time

    from .config import home
    log_path, pid_path = home() / "server.log", home() / "server.pid"
    cmd = [sys.executable, "-m", "extratunnel", "serve", "--guard", "--port", str(port), "--guard-port", str(guard_port)]
    kwargs = {"creationflags": 0x00000008 | 0x00000200} if sys.platform == "win32" else {"start_new_session": True}
    with open(log_path, "ab") as log:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=clean_env(), cwd=str(home()), **kwargs)
    pid_path.write_text(json.dumps({"pid": proc.pid, "port": port, "guard_port": guard_port, "started": int(time.time())}), encoding="utf-8")
    gateway = "http://127.0.0.1:%d" % port
    deadline = time.time() + wait
    while time.time() < deadline:
        if running(gateway, timeout=1):
            return True, "ExtraTunnel started in the background (process %d, log %s)." % (proc.pid, log_path)
        if proc.poll() is not None:
            break
        time.sleep(0.3)
    try:
        tail = log_path.read_text(encoding="utf-8", errors="replace").strip().splitlines()[-6:]
    except OSError:
        tail = []
    return False, "ExtraTunnel did not start. Last lines of %s:\n  %s" % (log_path, "\n  ".join(tail) or "(empty)")


def stop_server():
    """Stop the server `up` started. Returns a sentence saying what happened."""
    import json
    import os
    import signal
    import subprocess
    import time

    from .config import home
    pid_path = home() / "server.pid"
    try:
        info = json.loads(pid_path.read_text(encoding="utf-8"))
        pid = int(info["pid"])
    except (OSError, ValueError, KeyError, TypeError):
        return "No server started by `extratunnel up` is on record. If you started one yourself, stop it where it runs."
    gateway = "http://127.0.0.1:%d" % int(info.get("port") or DEFAULT_PORT)
    if sys.platform != "win32":
        try:
            what = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            what = ""
        if "extratunnel" not in what:
            pid_path.unlink(missing_ok=True)
            return "The server `extratunnel up` started is no longer running."
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pid_path.unlink(missing_ok=True)
        return "The server `extratunnel up` started is no longer running."
    for _ in range(40):
        if not running(gateway, timeout=1):
            pid_path.unlink(missing_ok=True)
            return "The server is stopped."
        time.sleep(0.25)
    return "The server (process %d) was asked to stop but is still answering at %s." % (pid, gateway)


def _up(args):
    args.gateway = "http://127.0.0.1:%d" % args.port
    guard_port = args.guard_port or args.port + 1
    if running(args.gateway):
        print("ExtraTunnel is already running at %s." % args.gateway)
    elif args.dry_run:
        print("Would start ExtraTunnel with Guard in the background:")
        print("  %s -m extratunnel serve --guard --port %d --guard-port %d" % (sys.executable, args.port, guard_port))
    else:
        ok, message = start_server(args.port, guard_port)
        print(message, file=sys.stdout if ok else sys.stderr)
        if not ok:
            return 1
    return _on(args)


def _down(args):
    code = _off(args)
    if args.stop and not args.dry_run and code == 0:
        print(stop_server())
    elif code == 0 and not args.dry_run and running(args.gateway):
        print("  The server is still running, so the app and the tokens keep working. To stop it too:  extratunnel down --stop")
    return code


def _menubar(args):
    from . import menubar
    return menubar.main(args.gateway)


def register(subparsers):
    def run(fn):
        return lambda args: sys.exit(fn(args) or 0)

    def gateway(p):
        p.add_argument("--gateway", default=GATEWAY, help="where the ExtraTunnel server answers on this computer (default %(default)s)")

    def on_options(p):
        p.add_argument("--dry-run", action="store_true", help="show every change; make none")
        p.add_argument("--install-shell", action="store_true",
                       help="also add one line to your shell profile so every new shell loads the setting (removed again by off)")
        p.add_argument("--terminal-proxy", action="store_true",
                       help="(with --base-url) also send command-line tools through Guard (HTTPS_PROXY), so the ones that cannot be sealed are blocked")
        p.add_argument("--base-url", action="store_true",
                       help="point each AI tool at the gateway address (no certificate, nothing in any shell but the address). "
                            "This is the default; naming it makes it the choice kept for next time")
        p.add_argument("--intercept", action="store_true",
                       help="open AI traffic on this device for every program instead: sets HTTPS_PROXY and certificate "
                            "variables for every shell, so everything that follows them depends on ExtraTunnel running")

    s = subparsers.add_parser("switch", help="turn everything on or off for this computer, or see what is covered",
                              description="One switch for this computer: tokens, the gateway address for tools and apps, and Guard.")
    s.set_defaults(fn=lambda args: (s.print_help(), sys.exit(2)))
    sub = s.add_subparsers(dest="switch_cmd")
    p = sub.add_parser("on", help="turn everything on")
    gateway(p)
    on_options(p)
    p.set_defaults(fn=run(_on))
    p = sub.add_parser("off", help="put everything back exactly as it was")
    gateway(p)
    p.add_argument("--dry-run", action="store_true", help="show every change; make none")
    p.set_defaults(fn=run(_off))
    p = sub.add_parser("status", help="what each surface is really doing right now")
    gateway(p)
    p.add_argument("--json", action="store_true", help="print the status as JSON")
    p.set_defaults(fn=run(_status))

    p = sub.add_parser("certificate", help="the device certificate: where it is and whether this computer trusts it")
    gateway(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=run(_certificate))
    p = sub.add_parser("remove-certificate", help="stop trusting the device certificate and delete it and its key")
    gateway(p)
    p.add_argument("--dry-run", action="store_true", help="show every change; make none")
    p.set_defaults(fn=run(_remove_certificate))
    p = sub.add_parser("sites", help="the experimental adapters for chatgpt.com, claude.ai and gemini.google.com")
    gateway(p)
    p.add_argument("--enable", action="append", choices=["chatgpt", "claude", "gemini"])
    p.add_argument("--disable", action="append", choices=["chatgpt", "claude", "gemini"])
    p.add_argument("--signed-in", action="append", choices=["chatgpt"], help="also seal messages from a signed-in page (not checked on the real site yet)")
    p.add_argument("--no-signed-in", action="append", choices=["chatgpt"])
    p.add_argument("-v", "--verbose", action="store_true", help="show how to check each one")
    p.set_defaults(fn=run(_sites))
    p = sub.add_parser("mode", aliases=["stance"], help="how firmly ExtraTunnel acts: observe, protect (the default) or enforce")
    gateway(p)
    p.add_argument("value", nargs="?", choices=["observe", "protect", "enforce"], help="leave out to see the current one")
    p.set_defaults(fn=run(_stance))
    p = sub.add_parser("learn", help="record the shape (never the content) of requests on the chat sites")
    gateway(p)
    p.add_argument("action", choices=["on", "off", "show", "clear"])
    p.set_defaults(fn=run(_learn))

    u = subparsers.add_parser("up", help="start ExtraTunnel with Guard if it is not running, then turn the switch on")
    u.add_argument("--port", type=int, default=DEFAULT_PORT)
    u.add_argument("--guard-port", type=int, help="default: the port after --port")
    on_options(u)
    u.set_defaults(fn=run(_up))

    d = subparsers.add_parser("down", help="turn the switch off")
    gateway(d)
    d.add_argument("--dry-run", action="store_true", help="show every change; make none")
    d.add_argument("--stop", action="store_true", help="also stop the server that `extratunnel up` started")
    d.set_defaults(fn=run(_down))

    m = subparsers.add_parser("menubar", help="show the switch in the menu bar (macOS) or system tray")
    gateway(m)
    m.set_defaults(fn=run(_menubar))
    return s
