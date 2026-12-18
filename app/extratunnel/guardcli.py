# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Command line for Guard.

    extratunnel guard status      the OS proxy setting, whether the gateway and the proxy answer, the last blocks
    extratunnel guard on          point the OS automatic-proxy setting at the PAC file (remembers what was there)
    extratunnel guard off         put the OS setting back exactly as it was
    extratunnel guard pac         print the PAC file
    extratunnel guard hosts       show or change the catalogue and the modes
    extratunnel guard profile     write an Apple configuration profile (.mobileconfig) for phones and managed Macs

Only argparse is imported here; everything else is loaded when a command runs.
"""
from __future__ import annotations

import argparse
import sys

GATEWAY = "http://127.0.0.1:8787"
PROXY = "127.0.0.1:8788"


def _pac_url(args):
    return getattr(args, "pac_url", None) or args.gateway.rstrip("/") + "/proxy.pac"


def _fetch(url, timeout=3):
    """GET without going through any proxy. Returns (status, headers, body) or (None, {}, reason)."""
    import urllib.error
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), ""
    except (OSError, ValueError) as exc:
        return None, {}, str(getattr(exc, "reason", exc))


def _print_cmds(cmds):
    import shlex
    for cmd in cmds:
        print("  " + " ".join(shlex.quote(c) for c in cmd))


def _on(args):
    from .guard import system
    url = _pac_url(args)
    be = system.backend()
    if getattr(be, "manual", False):
        print("\n".join(be.steps(url)))
        return 0
    if args.dry_run:
        print("Would point %s's automatic proxy setting at %s:" % (be.name, url))
        _print_cmds(be.plan_apply(url))
        return 0
    status, headers, body = _fetch(url)
    if status != 200 or "FindProxyForURL" not in body:
        print("The gateway did not hand out the proxy rules at %s (%s)." % (url, status or body), file=sys.stderr)
        if not args.force:
            print("Nothing was changed. If the rules cannot be fetched, the operating system connects directly and Guard "
                  "blocks nothing. Start `extratunnel serve` first, or pass --force.", file=sys.stderr)
            return 1
    try:
        previous = be.read()
    except system.SystemError_ as exc:
        print("Could not read the current setting, so nothing was changed. %s" % exc, file=sys.stderr)
        return 1
    system.save_previous(be, previous, url)
    problems = be.apply(url)
    for p in problems:
        print("  problem: " + p, file=sys.stderr)
    if problems:
        print("Guard is only partly on. The previous setting is saved; `extratunnel guard off` puts it back.", file=sys.stderr)
        return 1
    print("Guard is on. %s now fetches its proxy rules from %s" % (be.name, url))
    print("AI hosts go through the Guard proxy; everything else connects directly.")
    print("Turn it off with: extratunnel guard off")
    return 0


def _off(args):
    from .guard import system
    be = system.backend()
    if getattr(be, "manual", False):
        print("\n".join(be.steps(_pac_url(args))))
        return 0
    saved = system.load_saved()
    if not saved or saved.get("backend") != be.name:
        try:
            current = be.read()
        except system.SystemError_ as exc:
            print("Could not read the current setting. %s" % exc, file=sys.stderr)
            return 1
        print("Guard has no saved setting to put back, so it changed nothing.")
        print("Current setting:\n  " + "\n  ".join(be.describe(current)))
        return 0
    previous = saved.get("previous") or {}
    if args.dry_run:
        print("Would put %s's automatic proxy setting back:" % be.name)
        _print_cmds(be.plan_restore(previous))
        return 0
    problems = be.restore(previous)
    for p in problems:
        print("  problem: " + p, file=sys.stderr)
    if problems:
        print("The setting was not fully restored. The saved copy is kept; fix the problem and run this again.", file=sys.stderr)
        return 1
    system.forget_saved()
    print("Guard is off. The automatic proxy setting is back to what it was:")
    print("  " + "\n  ".join(be.describe(previous)))
    return 0


def _status(args):
    import time
    from .guard import catalogue, events, system
    from .store import Store
    store = Store()
    cat = catalogue.current(store)
    url = _pac_url(args)
    print("Guard mode        %s   (web: %s, api: %s, block: %s)" % (cat.mode, cat.class_modes["web"],
                                                                 cat.class_modes["api"], cat.class_modes["block"]))
    be = system.backend()
    try:
        state = be.read()
        lines, pointed = be.describe(state), be.points_at(state, url)
    except system.SystemError_ as exc:
        lines, pointed = ["could not be read: %s" % exc], False
    print("OS proxy setting  " + ("\n" + " " * 18).join(lines))
    print("                  -> %s" % ("points at Guard (%s)" % url if pointed else "does not point at Guard (%s)" % url))
    status, _, body = _fetch(args.gateway.rstrip("/") + "/healthz")
    print("Gateway           %s  %s" % (args.gateway, "answering" if status == 200 else "not answering (%s)" % (status or body)))
    status, _, body = _fetch(url)
    ok = status == 200 and "FindProxyForURL" in body
    print("Proxy rules       %s  %s" % (url, "served" if ok else "not served (%s)" % (status or body)))
    status, headers, body = _fetch("http://%s/" % args.proxy)
    alive = status == 200 and any(k.lower() == "x-et-guard" for k in headers)
    print("Guard proxy       %s  %s" % (args.proxy, "answering" if alive else "not answering (%s)" % (status or body)))
    if cat.mode == "enforce" and pointed and not alive:
        print("                  AI hosts fail closed until the proxy is back.")
    rows = events.last(store, limit=args.last)
    print("Last blocks       " + ("none recorded" if not rows else ""))
    for r in rows:
        print("  %s  %-40s %-5s %s%s" % (time.strftime("%d %b %H:%M", time.localtime(r["ts"])), r["host"], r["klass"],
                                         "blocked" if r["action"] == "block" else "would block",
                                         "  x%d" % r["count"] if r["count"] > 1 else ""))
    return 0


def _pac(args):
    from .guard import catalogue, pac
    from .store import Store
    cat = catalogue.current(Store())
    if args.mode:
        cat = catalogue.build({"v": 2, "mode": args.mode, "classes": cat.class_overrides, "hosts": cat.overrides,
                               "advertise": cat.advertise})
    sys.stdout.write(pac.render(cat, cat.advertise or args.proxy))
    return 0


def _hosts(args):
    from .guard import catalogue
    from .store import Store
    store = Store()
    cfg = catalogue.settings(store)
    changed = False
    if args.mode:
        cfg["mode"], changed = args.mode, True
    for item in args.set_class or []:
        klass, _, how = item.partition("=")
        cfg["classes"][klass], changed = how, True
    for item in args.add or []:
        host, _, klass = item.rpartition("=")
        if not host:
            sys.exit("Use --add HOST=CLASS, for example --add llm.example.com=api")
        cfg["hosts"][host], changed = klass, True
    for host in args.ignore or []:
        cfg["hosts"][host], changed = catalogue.IGNORE, True
    for host in args.remove or []:
        if cfg["hosts"].pop(catalogue.normalise(host), None) is None:
            sys.exit("%s is not one of your overrides. Built-in entries are switched off with --ignore." % host)
        changed = True
    if args.reset:
        cfg, changed = {}, True
    if changed:
        try:
            cfg = catalogue.save(store, cfg)
        except ValueError as exc:
            sys.exit("Nothing was changed. %s" % exc)
        store.event("guard_changed", None, mode=cfg["mode"], classes=cfg["classes"], overrides=len(cfg["hosts"]), by="cli")
        print("Saved. A running server picks this up on the next connection; devices re-read the proxy rules "
              "when they next fetch them.")
    cat = catalogue.current(store)
    if args.check:
        d = cat.decide(args.check, extension_fresh=False)
        print("%s -> %s%s" % (d.host, {"pass": "not catalogued, connects directly", "allow": "allowed",
                                      "block": "blocked", "monitor": "logged, not blocked"}[d.action],
                              " (%s class, matched %s)" % (d.klass, d.pattern) if d.klass else ""))
        return 0
    print("mode: %s%s    web: %s    api: %s    block: %s" % (
        cat.mode, " (following ExtraTunnel's Observe / Protect / Enforce setting)" if cat.mode_setting == catalogue.FOLLOW else " (set here)",
        cat.class_modes["web"], cat.class_modes["api"], cat.class_modes["block"]))
    if cat.overrides:
        print("your overrides:")
        for host, klass in sorted(cat.overrides.items()):
            print("  %-44s %s" % (host, klass))
    if changed and not args.list:
        return 0
    data = cat.builtin
    print("catalogue %s (%d patterns):" % (data.get("version"), sum(cat.counts().values())))
    for klass in catalogue.CLASSES:
        if args.klass and klass != args.klass:
            continue
        print("\n[%s]" % klass)
        for entry in data["entries"]:
            if entry["class"] == klass:
                hosts = ["%s%s" % (h, "" if cat.overrides.get(h) in (None, klass) else " (now %s)" % cat.overrides[h])
                         for h in entry["hosts"]]
                print("  %-36s %s" % (entry["name"][:36], ", ".join(hosts)))
                if args.sources:
                    print("  %-36s   from: %s" % ("", "; ".join(entry.get("src", []))))
    return 0


def _profile(args):
    from .guard import catalogue, profile
    from .store import Store
    url = _pac_url(args)
    cat = catalogue.current(Store())
    fallback = cat.mode != "enforce" if args.fallback is None else args.fallback == "allow"
    host = url.split("//", 1)[-1].split("/", 1)[0]
    if args.kind != "mac" and host.split(":")[0] in ("127.0.0.1", "localhost", "[::1]"):
        sys.exit("A phone cannot use %s: that address is the phone itself. Pass --gateway with the address other "
                 "devices use to reach this computer, for example --gateway http://192.168.1.20:8787" % url)
    try:
        data = profile.build(url, kind=args.kind, fallback=fallback, ssid=args.ssid, encryption=args.encryption,
                             password=args.wifi_password, organisation=args.organisation)
    except ValueError as exc:
        sys.exit(str(exc))
    out = args.output or profile.filename(args.kind)
    with open(out, "wb") as fh:
        fh.write(data)
    print("Wrote %s (%s, unsigned). It points the device at %s" % (out, args.kind, url))
    if args.wifi_password:
        print("The Wi-Fi password is inside this file in clear text. Treat the file like the password.")
    print("How to install it on each kind of device is in app/GUARD.md. This path has not been tried on real devices yet.")
    return 0


def register(subparsers):
    g = subparsers.add_parser("guard", help="make AI traffic go through the tunnel or get blocked",
                              description="Guard sends known AI hosts through a local proxy that allows or blocks them by address.")
    g.set_defaults(fn=lambda args: (g.print_help(), sys.exit(2)))
    sub = g.add_subparsers(dest="guard_cmd")

    def common(p, pac=True):
        p.add_argument("--gateway", default=GATEWAY, help="where the ExtraTunnel server answers (default %(default)s)")
        if pac:
            p.add_argument("--pac-url", help="full address of the proxy rules, if not <gateway>/proxy.pac")

    def run(fn):
        return lambda args: sys.exit(fn(args) or 0)

    p = sub.add_parser("status", help="show the OS setting, whether the gateway and proxy answer, and the last blocks")
    common(p)
    p.add_argument("--proxy", default=PROXY, help="where the Guard proxy listens (default %(default)s)")
    p.add_argument("--last", type=int, default=10, help="how many recent blocks to show")
    p.set_defaults(fn=run(_status))

    p = sub.add_parser("on", help="point the operating system's automatic proxy setting at Guard")
    common(p)
    p.add_argument("--dry-run", action="store_true", help="show what would be changed; change nothing")
    p.add_argument("--force", action="store_true", help="switch on even if the gateway is not answering")
    p.set_defaults(fn=run(_on))

    p = sub.add_parser("off", help="put the automatic proxy setting back as it was")
    common(p)
    p.add_argument("--dry-run", action="store_true", help="show what would be changed; change nothing")
    p.set_defaults(fn=run(_off))

    p = sub.add_parser("pac", help="print the proxy rules (PAC file)")
    p.add_argument("--proxy", default=PROXY, help="proxy address to write into the rules (default %(default)s)")
    p.add_argument("--mode", choices=["off", "monitor", "enforce"], help="print the rules for this mode instead of the saved one")
    p.set_defaults(fn=run(_pac))

    p = sub.add_parser("hosts", help="show or change the catalogue of AI hosts and the modes")
    p.add_argument("--mode", choices=["off", "monitor", "enforce", "follow"],
                   help="off: do nothing; monitor: log only; enforce: block; follow: do what ExtraTunnel's own setting says "
                        "(Observe and Protect: monitor, Enforce: enforce), which is the default")
    p.add_argument("--set-class", action="append", metavar="CLASS=HOW",
                   help="how a class is treated, e.g. web=require-extension, api=block, block=allow")
    p.add_argument("--add", action="append", metavar="HOST=CLASS", help="add or re-class a host or *.wildcard (web, api or block)")
    p.add_argument("--ignore", action="append", metavar="HOST", help="take a pattern out of the catalogue")
    p.add_argument("--remove", action="append", metavar="HOST", help="drop one of your overrides")
    p.add_argument("--reset", action="store_true", help="drop all overrides and return to the default modes")
    p.add_argument("--check", metavar="HOST", help="say what Guard would do with this host (extension off)")
    p.add_argument("--class", dest="klass", choices=["web", "api", "block"], help="list one class only")
    p.add_argument("--sources", action="store_true", help="show where each entry came from")
    p.add_argument("--list", action="store_true", help="list the catalogue after a change")
    p.set_defaults(fn=run(_hosts))

    p = sub.add_parser("profile", help="write an Apple configuration profile for phones and managed Macs")
    common(p)
    p.add_argument("--kind", choices=["global", "wifi", "mac"], default="global",
                   help="global: whole device (supervised iPhone/iPad, or Mac); wifi: one Wi-Fi network; mac: macOS proxy payload")
    p.add_argument("--ssid", help="Wi-Fi network name, for --kind wifi")
    p.add_argument("--encryption", default="Any", choices=["WEP", "WPA", "WPA2", "WPA3", "Any", "None"])
    p.add_argument("--wifi-password", help="put the Wi-Fi password in the profile (clear text); otherwise the device asks")
    p.add_argument("--fallback", choices=["allow", "deny"], help="may the device connect directly if the rules cannot be "
                   "fetched? default: deny in enforce mode, allow otherwise")
    p.add_argument("--organisation", help="shown on the device as the profile's organisation")
    p.add_argument("-o", "--output", help="file to write (default extratunnel-guard-<kind>.mobileconfig)")
    p.set_defaults(fn=run(_profile))
    return g
