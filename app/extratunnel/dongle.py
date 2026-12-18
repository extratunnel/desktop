# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The ExtraTunnel Dongle: the hardware key on the USB-C cable.

When the Dongle is switched on for this install (`extratunnel dongle on`, or EXTRATUNNEL_DONGLE=1):
  * every receipt is signed by the key inside the Dongle, which never leaves it;
  * no AI request leaves the laptop unless the Dongle is plugged in and unlocked (unplug = locked);
  * holding the Dongle's button for 3 s is a kill switch: every request is stopped until it is held again;
  * a request carrying many private values, or the first request from an AI app not seen before, waits for a
    person to hold "allow" on the Dongle (30 s, then it is refused);
  * every request that goes through is shown on the Dongle's live tunnel animation.

The link is one JSON object per line over the board's USB serial port (firmware/PROTOCOL.md). This module runs a
reader thread and answers calls from the request path synchronously.
"""
from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import threading
import time

from .config import home

try:                                       # loaded up front: a later lazy import can fail if the app was replaced
    import serial as _serial                # while running (the installer swaps the files underneath it)
    from serial.tools import list_ports as _list_ports
except Exception:                          # pragma: no cover - pyserial missing
    _serial = _list_ports = None

ESPRESSIF_VID = 0x303A
ASK_OVER = int(os.environ.get("EXTRATUNNEL_DONGLE_ASK_OVER", "50"))   # private values in one request that need a yes


def enabled() -> bool:
    if os.environ.get("EXTRATUNNEL_DONGLE") in ("1", "true", "yes"):
        return True
    if os.environ.get("EXTRATUNNEL_DONGLE") in ("0", "false", "no"):
        return False
    return (home() / "dongle.on").exists()


def set_enabled(on: bool):
    f = home() / "dongle.on"
    if on:
        f.write_text("1")
    elif f.exists():
        f.unlink()


def find_port():
    try:
        for p in (_list_ports.comports() if _list_ports else []):
            if p.vid == ESPRESSIF_VID:
                return p.device
    except Exception:
        pass
    found = sorted(glob.glob("/dev/cu.usbmodem*")) or sorted(glob.glob("/dev/ttyACM*"))
    return found[0] if found else None


def mask(value: str) -> str:
    """What the Dongle's screen shows of a real value: enough to recognise it, not enough to read it off."""
    out = []
    for word in str(value)[:28].split(" "):
        keep = 2 if len(word) > 3 else 1
        out.append(word[:keep] + "*" * max(0, len(word) - keep))
    return " ".join(out)


class Dongle:
    def __init__(self):
        self.ser = None
        self.port = None
        self.state = "absent"          # absent | setup | locked | unlocked | wiped
        self.killed = False
        self.pub_b64 = ""
        self.key_id = ""
        self.fw = ""
        self.paired_email = ""
        self.pairing = None            # {"words": [...], "status": "waiting|ok|refused|error", "why": ""}
        self._lock = threading.Lock()
        self._waiting = {}             # id -> [Event, reply]
        self._next = 1
        self._started = False

    # ------------------------------------------------------------------ link
    def start(self):
        if self._started:
            return
        self._started = True
        threading.Thread(target=self._run, name="extratunnel-dongle", daemon=True).start()
        deadline = time.time() + 3                      # give a plugged-in Dongle a moment to say who it is
        while time.time() < deadline and self.state == "absent":
            time.sleep(0.05)

    def _open(self):
        port = find_port()
        if not port or _serial is None:
            return False
        try:
            self.ser = _serial.Serial(port, 115200, timeout=0.2)
            self.port = port
            self._write({"t": "hello"})
            return True
        except Exception:
            self.ser = None
            return False

    def _run(self):
        while True:
            try:
                self._loop()
            except Exception as exc:              # never leave the key unwatched: note it, wait, start again
                import logging
                logging.getLogger("extratunnel.dongle").warning("key link restarted: %s", exc)
                self.ser = None
                time.sleep(1)

    def _loop(self):
        buf, last_hello = b"", 0.0
        while True:
            if self.ser is None:
                self._drop()
                if not self._open():
                    time.sleep(1)
                    continue
            try:
                if time.time() - last_hello > 2:
                    self._write({"t": "hello"})
                    last_hello = time.time()
                chunk = self.ser.read(512)
            except Exception:
                self.ser = None
                continue
            buf += chunk
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                try:
                    self._on(json.loads(raw.decode("utf-8", "replace")))
                except ValueError:
                    pass

    def _drop(self):
        self.state, self.pub_b64, self.key_id = "absent", "", ""
        for ev, box in list(self._waiting.values()):
            box.append({"e": "unplugged"})
            ev.set()

    def _write(self, obj):
        with self._lock:
            if self.ser is None:
                raise ConnectionError("dongle not connected")
            self.ser.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())

    def _on(self, msg):
        t = msg.get("t")
        if t == "state":
            self.state = msg.get("state", "locked")
            self.killed = bool(msg.get("kill"))
            self.fw = msg.get("fw", "")
            self.paired_email = msg.get("email", "") or self.paired_email
            if self.state == "unlocked":
                self.push_profile()
            if msg.get("pub"):
                self.pub_b64, self.key_id = msg["pub"], msg.get("key_id", "")
        elif t == "kill":
            self.killed = bool(msg.get("on"))
        if "id" in msg and msg["id"] in self._waiting:
            ev, box = self._waiting[msg["id"]]
            box.append(msg)
            ev.set()

    def _call(self, obj, timeout):
        with self._lock:
            rid = self._next
            self._next += 1
        ev, box = threading.Event(), []
        self._waiting[rid] = (ev, box)
        try:
            self._write({**obj, "id": rid})
            if not ev.wait(timeout):
                return {"e": "timeout"}
            return box[0]
        except ConnectionError:
            return {"e": "unplugged"}
        finally:
            self._waiting.pop(rid, None)

    # ------------------------------------------------------------------ what the app uses
    @property
    def ready(self) -> bool:
        return self.state == "unlocked" and bool(self.pub_b64)

    def why_not(self) -> str:
        if self.killed:
            return "Nothing was sent. The kill switch on your ExtraTunnel key is on (hold its button 3 s to turn it off)."
        return {
            "absent": "Nothing was sent. Plug in your ExtraTunnel key to send AI requests.",
            "setup": "Nothing was sent. Choose a PIN on your ExtraTunnel key first.",
            "locked": "Nothing was sent. Unlock your ExtraTunnel key with your PIN.",
            "wiped": "Nothing was sent. Your ExtraTunnel key was erased. Set it up and pair it again.",
            "disconnected": "Nothing was sent. Your ExtraTunnel key is disconnected from this laptop. Connect it on the key's Connection page.",
        }.get(self.state, "Nothing was sent. Your ExtraTunnel key is not ready.")

    def sign(self, digest: bytes, n=0, verdict="pass", info=None) -> str:
        msg = {"t": "sign", "d": digest.hex(), "n": n, "verdict": verdict}
        if info:
            msg.update(info)
        r = self._call(msg, timeout=3)
        if r.get("s"):
            return r["s"]
        raise PermissionError(self.why_not() if r.get("e") != "bad digest" else "the key refused to sign")

    def ask(self, title: str, body: str, agent: str = "") -> tuple[bool, str]:
        r = self._call({"t": "ask", "title": title[:60], "body": body[:90], "agent": agent[:30]}, timeout=35)
        return bool(r.get("ok")), r.get("why") or r.get("e") or ""

    def event(self, agent: str, real: str, sent: str, n: int, receipt_n: int = 0, kind: str = ""):
        try:
            self._write({"t": "ev", "agent": (agent or "AI")[:20], "raw": mask(real), "alt": str(sent)[:28], "n": n,
                         "r": receipt_n, "type": kind[:10]})
        except ConnectionError:
            pass

    def push_profile(self):
        """Tell the Dongle who it belongs to and what it covers, for its welcome and Account screens."""
        prof = load_profile()
        if prof:
            try:
                self._write({"t": "profile", **prof})
            except ConnectionError:
                pass

    def pair(self, profile: dict):
        """Start pairing: the Dongle shows three words and asks the person to hold if the laptop shows the same."""
        words = random_words()
        self.pairing = {"words": words, "status": "waiting", "why": ""}

        def run():
            r = self._call({"t": "pair", "words": " ".join(words), **profile}, timeout=65)
            if r.get("ok"):
                save_profile(profile)
                set_enabled(True)
                self.paired_email = profile.get("email", "")
                self.pairing = {"words": words, "status": "ok", "why": ""}
            else:
                self.pairing = {"words": words, "status": "refused", "why": r.get("why") or r.get("e") or "refused"}
        threading.Thread(target=run, daemon=True).start()
        return words

    def tunnel(self, on: bool):
        try:
            self._write({"t": "tunnel", "on": bool(on)})
        except ConnectionError:
            pass


_dongle = None


def get():
    """The one Dongle for this process, started on first use. None when the Dongle is not switched on."""
    global _dongle
    if not enabled():
        return None
    if _dongle is None:
        _dongle = Dongle()
        _dongle.start()
    return _dongle


# ---------------------------------------------------------------------- pairing and the account shown on the Dongle
WORDS = ("amber", "seven", "harbor", "cedar", "orbit", "maple", "river", "copper", "falcon", "lumen", "nova", "pixel",
         "quartz", "sierra", "tango", "velvet", "willow", "zephyr", "ember", "garnet", "island", "jasper", "kilo", "lotus")


def random_words():
    import secrets
    return [secrets.choice(WORDS) for _ in range(3)]


def load_profile():
    try:
        return json.loads((home() / "dongle-profile.json").read_text())
    except Exception:
        return None


def save_profile(profile):
    (home() / "dongle-profile.json").write_text(json.dumps(profile))


def build_profile(ctx, user):
    """Name, account, company, this laptop and what the key covers, from what the app already knows."""
    import socket
    store = ctx.store
    email = (user or {}).get("email") or ""
    org = store.get_setting("company_name") or store.get_setting("org_name") or (email.split("@")[-1] if "@" in email else "")
    phones = 0
    try:
        from . import phones as ph
        phones = len(ph.devices(store))
    except Exception:
        pass
    apps = sorted(known_apps())[:6]
    return {"name": ((user or {}).get("name") or email.split("@")[0] or "you")[:28], "email": email[:40], "org": org[:28],
            "laptop": (socket.gethostname().split(".")[0] or "this laptop")[:24], "phones": phones, "apps": ", ".join(apps)[:60]}


# ---------------------------------------------------------------------- approvals
def _apps_file():
    return home() / "dongle-apps.json"


def known_apps() -> set:
    try:
        return set(json.loads(_apps_file().read_text()))
    except Exception:
        return set()


def remember_app(app):
    apps = known_apps() | {app}
    _apps_file().write_text(json.dumps(sorted(apps)))


def needs_ask(app, private_values: int):
    """Why this request needs a yes on the Dongle, or None."""
    if app and app not in known_apps():
        return "new app"
    if private_values > ASK_OVER:
        return "many values"
    return None


__all__ = ["Dongle", "get", "enabled", "set_enabled", "needs_ask", "remember_app", "mask", "find_port"]


# ---------------------------------------------------------------------- command line
def _cli(args):
    if args.action == "on":
        set_enabled(True)
        d = get()
        print("Dongle switched on for this install. Receipts are now signed on the Dongle, and nothing leaves")
        print("the laptop unless it is plugged in and unlocked.")
        print("Dongle:", d.state if d else "?", ("key " + d.key_id) if d and d.key_id else "")
        return
    if args.action == "off":
        set_enabled(False)
        print("Dongle switched off. Receipts are signed by this computer's key file again.")
        return
    if args.action == "status":
        print("switched on:", enabled())
        os.environ.setdefault("EXTRATUNNEL_DONGLE", "1")
        d = get()
        print("port:", d.port or "-", "| state:", d.state, "| kill switch:", "on" if d.killed else "off",
              "| key:", d.key_id or "-", "| firmware:", d.fw or "-")
        return
    if args.action == "demo":                     # plays sample requests on the Dongle's live screen
        os.environ.setdefault("EXTRATUNNEL_DONGLE", "1")
        d = get()
        if d.state == "absent":
            print("No Dongle found. Plug it in with a USB-C data cable.")
            return
        samples = [("Claude Code", "Dana Whitfield", "Rohan Malhotra", 2), ("Cursor", "5010 0234 5678", "7302 1188 4410", 1),
                   ("Codex", "sk_live_51NxQ2v", "sk_live_8Hk2Rzq", 1), ("ChatGPT", "m.reyes@harbor.example", "k.mehta@inlets.example", 1),
                   ("Copilot", "512-44-9087", "807-31-2265", 1), ("Gemini CLI", "$124,500", "$131,200", 1)]
        print("Playing %d sample requests on the Dongle (Ctrl-C to stop)." % (args.count or 999))
        i = 0
        try:
            while not args.count or i < args.count:
                a, real, sent, n = samples[i % len(samples)]
                d.event(a, real, sent, n)
                i += 1
                time.sleep(4.3)
        except KeyboardInterrupt:
            pass
        if args.ask:
            ok, how = d.ask("Send 212 private values?", "customers.xlsx: names and account numbers become stand-ins.",
                            agent="Claude Code")
            print("answer on the Dongle:", "allowed" if ok else "refused", "(%s)" % how)
        return


DEMO = [
    ("Claude Code", "Fix the late fee for Dana Whitfield, account 5010 0234 5678, card 4111 1111 1111 1111."),
    ("Cursor", "Why does the refund for priya.raman@northwind.example fail? Her phone is +1 415 555 0142."),
    ("ChatGPT", "Draft a reply to Marcus Reyes at m.reyes@harbor.example about invoice INV-20931 for $124,500."),
    ("Codex", "The deploy fails with key sk_live_51NxQ2vB8kT3mP9qR and password Tiger#2291."),
    ("Gemini CLI", "Summarise the ticket from Aisha Khan, SSN 512-44-9087, DOB 03/14/1986."),
    ("Windsurf", "Rename the column for Jordan Lee, employee ID E-48213, salary $131,200."),
    ("Claude Code", "Load customers.csv: " + "; ".join("%s %s, %s@acme-bank.example, 4111 1111 1111 %04d" % (f, l, f.lower(), 1000 + i)
                                                       for i, (f, l) in enumerate([("Maria", "Lopez"), ("James", "Okafor"), ("Wei", "Chen"),
                                                                                     ("Sara", "Novak"), ("Ravi", "Patel"), ("Emma", "Brooks"),
                                                                                     ("Liam", "Walsh"), ("Nina", "Ortiz"), ("Omar", "Haddad"),
                                                                                     ("Zoe", "Fischer"), ("Ken", "Sato"), ("Ana", "Silva")]))),
    ("Copilot", "Write tests for the transfer from Dana Whitfield to account 7302 1188 4410."),
]


def run_demo(ctx, user, gap=5.0):
    from .config import PROFILES
    from .tunnel import Blocked, Outbound
    for app_name in ("Claude Code", "Cursor", "ChatGPT", "Codex", "Gemini CLI", "Copilot"):
        remember_app(app_name)                       # Windsurf stays new, so the key asks about it
    global ASK_OVER
    before, ASK_OVER = ASK_OVER, 25                   # the customers.csv request asks for a yes
    try:
        for i, (app_name, text) in enumerate(DEMO):
            ob = Outbound(ctx.svc, "demo:%d" % i, dict(PROFILES["strict-agent"]), "gateway", (user or {}).get("id"), app=app_name)
            try:
                ob.finish(ob.text(text, "user"))
            except Blocked:
                pass
            time.sleep(gap)
    finally:
        ASK_OVER = before


def register_routes(app, ctx):
    """/api/dongle for the web app: status, pair, use a key already paired to this account, switch off."""
    import asyncio
    from fastapi import HTTPException, Request
    need_user, need_admin = getattr(app.state, "switch_auth", (None, None))
    first = len(app.router.routes)

    def _user(request):
        if need_user is None:
            raise HTTPException(503, "The key needs the switch, which did not load.")
        return need_user(request)

    def _peek():                                    # look for a Dongle even before it is switched on here
        global _dongle
        if _dongle is None:
            _dongle = Dongle()
            _dongle.start()
        return _dongle

    def view(user):
        d = _peek()
        mine = bool(user and d.paired_email and d.paired_email == user.get("email"))
        return {"enabled": enabled(), "present": d.state != "absent", "state": d.state, "killed": d.killed,
                "key_id": d.key_id, "fw": d.fw, "paired_email": d.paired_email, "mine": mine,
                "pairing": d.pairing, "profile": load_profile()}

    async def get_dongle(request: Request):
        return await asyncio.to_thread(view, _user(request))

    async def post_pair(request: Request):
        user = _user(request)
        d = _peek()
        if d.state != "unlocked":
            raise HTTPException(409, d.why_not().replace("Nothing was sent. ", ""))
        d.pair(build_profile(ctx, user))
        return view(user)

    async def post_use(request: Request):            # a key already paired to this account, on another laptop
        user = _user(request)
        d = _peek()
        if not (d.state == "unlocked" and d.paired_email and d.paired_email == user.get("email")):
            raise HTTPException(409, "This key is not unlocked, or it belongs to another account.")
        save_profile(build_profile(ctx, user))
        set_enabled(True)
        d.push_profile()
        return view(user)

    async def post_demo(request: Request):
        """Run sample AI requests through the real sealing path (no AI is called), so every Dongle screen fills."""
        user = _user(request)
        threading.Thread(target=run_demo, args=(ctx, user), daemon=True).start()
        return {"ok": True, "requests": len(DEMO)}

    async def post_off(request: Request):
        user = _user(request)
        set_enabled(False)
        return view(user)

    threading.Thread(target=_peek, name="extratunnel-dongle-start", daemon=True).start()   # watch for the key from start-up
    for path, fn, method in (("/api/dongle", get_dongle, "GET"), ("/api/dongle/pair", post_pair, "POST"),
                             ("/api/dongle/use", post_use, "POST"), ("/api/dongle/off", post_off, "POST"),
                             ("/api/dongle/demo", post_demo, "POST")):
        fn.__annotations__ = {"request": Request}
        app.add_api_route(path, fn, methods=[method])
    added = app.router.routes[first:]
    del app.router.routes[first:]
    app.router.routes[0:0] = added


def register(sub):
    p = sub.add_parser("dongle", help="the ExtraTunnel Dongle (hardware key on USB-C)")
    p.add_argument("action", choices=["on", "off", "status", "demo"])
    p.add_argument("--count", type=int, default=0, help="demo: how many sample requests (default: until Ctrl-C)")
    p.add_argument("--ask", action="store_true", help="demo: end with an approval on the Dongle")
    p.set_defaults(fn=_cli)
