# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Command line.

    extratunnel serve                      start the app and the gateway
    extratunnel dry "some text"            show what would leave; sends nothing
    extratunnel verify receipts.jsonl      check an exported proof log with only the public key
    extratunnel token --email you@example.com    create a gateway token without opening the app
"""
from __future__ import annotations

import argparse
import json
import sys

from .config import DEFAULT_PORT, VERSION


def _serve(args):
    import uvicorn
    from .server import create_app
    hosts = None
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        hosts = ["*"] if not args.allow_host else ["localhost", "127.0.0.1", "[::1]"] + args.allow_host
        print("Listening beyond this computer. Put HTTPS in front of it before real use.", file=sys.stderr)
    app = create_app(allowed_hosts=hosts, guard=(args.guard_host, args.guard_port) if args.guard else None)
    print("ExtraTunnel %s  ->  http://%s:%d" % (VERSION, "localhost" if args.host == "127.0.0.1" else args.host, args.port))
    # open live-feed streams must not keep the server from stopping
    server = uvicorn.Server(uvicorn.Config(app, host=args.host, port=args.port, log_level=args.log_level, access_log=False,
                                           timeout_graceful_shutdown=3))
    app.state.uvicorn = server        # POST /api/shutdown (this computer's owner only) stops it the clean way, where signals cannot
    server.run()


def _dry(args):
    from .engine.certify import violations
    from .engine.sealer import Policy, Sealer
    policy = Policy(mode=args.mode)
    sealed = Sealer(policy).seal(args.text)
    print("WOULD LEAVE THIS MACHINE\n" + sealed.text + "\n\nSTAYS HERE")
    for handle, original in dict(sealed.sealed).items():
        print("  %-10s %s" % (handle, original))
    print("\nproof check:", "pass" if not violations(sealed.text, policy) else "BLOCKED")


def _verify(args):
    from .receipts import verify_chain
    with open(args.file, encoding="utf-8") as fh:
        records = [json.loads(line) for line in fh if line.strip()]
    ok, problems = verify_chain(records, args.public_key, "0" * 64 if args.from_start else None)
    print("%d record(s) checked. %s" % (len(records), "All valid." if ok else "%d PROBLEM(S):" % len(problems)))
    for p in problems:
        print("  - " + p)
    sys.exit(0 if ok else 1)


def _token(args):
    import time
    from .crypto import new_id, new_token, token_hash
    from .store import Store
    store = Store()
    user = store.one("SELECT id FROM users WHERE email=?", (args.email.lower(),))
    if not user:
        sys.exit("No account with that email. Sign up in the app first.")
    raw = new_token("et")
    store.run("INSERT INTO tokens(id,user_id,name,token_hash,prefix,profile,created) VALUES(?,?,?,?,?,?,?)",
              (new_id("t_"), user["id"], args.name, token_hash(raw), raw[:9], args.profile, int(time.time())))
    print(raw)


def _join(args):
    from . import fleet, team
    from .crypto import Keys
    from .store import Store
    store = Store()
    team.setup(store)
    try:
        out = fleet.join(store, Keys(), args.url, args.code, args.name, email=args.email)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
    print("Joined %s as %s. The policy is checked every %d seconds." % (out["url"], (out.get("user") or {}).get("email"), fleet.EVERY))


def main(argv=None):
    if sys.platform == "win32":                       # a Windows console's code page cannot print ⟦ ⟧ and the like
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError, OSError):
                pass
    ap = argparse.ArgumentParser(prog="extratunnel", description="Use any AI at work while private details stay with you.")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="start the app and the gateway")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=DEFAULT_PORT)
    s.add_argument("--allow-host", action="append", help="extra host name people use to reach this server")
    s.add_argument("--log-level", default="warning")
    s.add_argument("--guard", action="store_true", help="also run the proxy that blocks AI traffic bypassing the tunnel")
    s.add_argument("--guard-host", default="127.0.0.1")
    s.add_argument("--guard-port", type=int, default=DEFAULT_PORT + 1)
    s.set_defaults(fn=_serve)
    d = sub.add_parser("dry", help="show what would leave; sends nothing")
    d.add_argument("text")
    d.add_argument("--mode", default="strict", choices=["strict", "smart", "balanced"])
    d.set_defaults(fn=_dry)
    v = sub.add_parser("verify", help="check an exported proof log")
    v.add_argument("file")
    v.add_argument("--public-key", required=True, help="the device's public key (shown on the Receipts page)")
    v.add_argument("--from-start", action="store_true", help="require the file to begin at the very first record")
    v.set_defaults(fn=_verify)
    t = sub.add_parser("token", help="create a gateway token")
    t.add_argument("--email", required=True)
    t.add_argument("--name", default="CLI token")
    t.add_argument("--profile", default="agent", choices=["chat", "agent", "strict-agent"])
    t.set_defaults(fn=_token)
    j = sub.add_parser("join", help="join a company console with an enrollment code")
    j.add_argument("url")
    j.add_argument("code")
    j.add_argument("--name", default=None, help="what the console calls this laptop")
    j.add_argument("--email", default=None, help="whose laptop this is (needed with a group code from Deploy)")
    j.set_defaults(fn=_join)
    try:
        from . import guardcli
        guardcli.register(sub)
    except ImportError:
        pass
    try:
        from . import mcp_server
        mcp_server.register(sub)
    except ImportError:
        pass
    try:
        from . import switchcli
        switchcli.register(sub)
    except ImportError:
        pass
    from . import phones
    phones.register_cli(sub)
    from . import dongle
    dongle.register(sub)
    from . import standby
    standby.register(sub)
    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
