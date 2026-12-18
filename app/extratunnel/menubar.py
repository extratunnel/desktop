# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The switch in the menu bar (macOS) or the system tray (Windows, Linux).

    extratunnel menubar            or:  python -m extratunnel.menubar [--gateway URL]

It shows the mark, the state, one "Turn on" / "Turn off" item, today's counts and "Open ExtraTunnel".
It only talks to the local server (GET and POST /api/switch, with the key in the data folder that only
this user can read). It changes nothing on the machine itself; the server does that.

macOS needs no extra package: the item is made by calling AppKit through ctypes.
Windows and Linux need the small `pystray` package:  pip install "extratunnel[tray]"
Everything that decides what the menu says is in menu_model(), which has no user-interface code in it.

The desktop app (the `desktop` folder at the top of the repository) uses the same pieces: MacBar's
Objective-C helpers and status item, mark_png() and Controller. Its own menu wording (Connected, Connect,
Open at login) is in desktop/extratunnel_desktop/core.py, so this menu and its tests stay as they are.
"""
from __future__ import annotations

import struct
import sys
import threading
import time
import zlib

POLL = 5            # seconds between looks at the server
FLIP_TIMEOUT = 240  # the first Turn on waits while the operating system asks for a password (up to three minutes)
CANCELLED = "You cancelled, so nothing was changed."
INK = (244, 243, 239)
ACCENT = (255, 90, 31)


# ---------------------------------------------------------------------------- what the menu says
def fetch(gateway):
    """{"reachable": bool, "status": dict or None, "error": str or None}"""
    from . import switchcli
    code, body = switchcli.call(gateway, "/api/switch", timeout=6)
    if code == 200:
        return {"reachable": True, "status": body, "error": None}
    if code is None:
        return {"reachable": False, "status": None, "error": None}
    return {"reachable": True, "status": None, "error": body.get("error") or "The server answered with code %s." % code}


def plural(n, one, many=None):
    return "%s %s" % (format(n, ","), one if n == 1 else (many or one + "s"))


def permission_words(platform=None):
    """What to show while the operating system's own dialog is waiting for the person."""
    platform = platform or sys.platform
    return {"darwin": "Waiting for your Mac's permission…",
            "win32": "Waiting for your permission in the Windows dialog…"}.get(platform, "Waiting for your permission…")


def needs_permission(status):
    """True when turning on will make the operating system ask: the server has a certificate to offer and
    this computer does not trust it yet. An older server says nothing about a certificate, and asks nothing."""
    cert = (status or {}).get("certificate")
    if not (isinstance(cert, dict) and cert.get("trusted") is not True and cert.get("state") != "not covered"):
        return False
    if "way_default" in (status or {}):
        # A newer server says how it would connect. By address (the default) it needs no certificate, and so asks
        # nothing, unless a chat site has been switched on.
        sites = ((status.get("intercept") or {}).get("sites") or {}).values()
        return status.get("way_default") == "intercept" or any(sites)
    return True


def certificate_gap(status):
    """A line for the list of things that need you, when the switch is on and the certificate is not trusted."""
    cert = (status or {}).get("certificate")
    if (status or {}).get("on") and status.get("mode") == "intercept" and isinstance(cert, dict) and cert.get("trusted") is False:
        return "The certificate is not trusted on this computer"
    return None


def gaps(status):
    """What needs the person, by name. When ExtraTunnel is set to Enforce that is every surface that is not on.
    Otherwise it is only what the server marks as needing them: a chat site that was never switched on, or a
    desktop app that is left alone, is the owner's choice and not a fault. A server that does not say how it is
    set is read the strict way, as before."""
    strict = (((status or {}).get("stance") or {}).get("id") or "enforce") == "enforce"
    out = [s["name"] for s in (status or {}).get("surfaces") or [] if s.get("id") != "phones"
           and (s.get("state") != "on" if strict else s.get("state") == "needs you")]
    return out + ([certificate_gap(status)] if certificate_gap(status) else [])


def was_cancelled(error):
    """The person closed the password dialog. The server has already put everything back."""
    return "cancel" in (error or "").lower()


def menu_model(snapshot, busy=False, problem=None):
    """Turn what the server said into the menu: {"icon", "tooltip", "items": [{"text", "action"}]}.
    An item with action None is a line of text. "-" is a separator. `busy` is True, or the words to show
    while a change is being made; either way there is nothing to click until it is done."""
    st = (snapshot or {}).get("status")
    items = []
    if not snapshot or not snapshot.get("reachable"):
        icon, head = "off", "ExtraTunnel is not running"
        items += [{"text": head, "action": None}, "-",
                  {"text": "Starting…" if busy else "Start ExtraTunnel and turn on", "action": None if busy else "start"}]
    elif not st:
        icon, head = "off", "ExtraTunnel: " + (snapshot.get("error") or "no answer")
        items += [{"text": head[:110], "action": None}]
    else:
        needs = gaps(st)
        icon = "on" if st["state"] == "on" and not certificate_gap(st) else "alert" if st["on"] else "off"
        head = "ExtraTunnel: " + ("On" if icon == "on" else "On, %s" % plural(len(needs), "thing needs you", "things need you")
                                  if st["on"] else "Off")
        items.append({"text": head, "action": None})
        if st["on"] and needs and icon != "on":
            items += [{"text": "   " + name, "action": None} for name in needs]
        items.append("-")
        if busy:
            items.append({"text": busy if isinstance(busy, str) else "Working…", "action": None})
        elif st.get("can_flip", True):
            items.append({"text": "Turn off" if st["on"] else "Turn on", "action": "toggle"})
        t = st.get("today") or {}
        items += ["-", {"text": "Today", "action": None},
                  {"text": "   " + plural(t.get("requests", 0), "request") + " sealed", "action": None},
                  {"text": "   " + plural(t.get("kept", 0), "detail") + " kept here", "action": None},
                  {"text": "   " + format(t.get("blocked", 0), ",") + " blocked", "action": None}]
        if (st.get("stance") or {}).get("name") and st["on"]:
            items.append({"text": "   Set to " + st["stance"]["name"], "action": None})
    if problem:
        items += ["-", {"text": problem if problem == CANCELLED else "Not done: " + problem[:150], "action": None}]
    items += ["-", {"text": "Open ExtraTunnel", "action": "open"}, {"text": "Quit this menu", "action": "quit"}]
    return {"icon": icon, "tooltip": head, "items": items}


# ---------------------------------------------------------------------------- the mark, as a PNG, with no image library
def _chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def mark_png(state="off", width=36, height=26, ink=(0, 0, 0), accent=None, canvas=None):
    """The ExtraTunnel mark: two brackets and the square between them. The square is solid when the
    switch is on, an outline when it is off, and solid with a notch cut out when something needs you.
    Drawn on the 28x20 grid of assets/mark.svg. `accent` colours the square (trays); None keeps one colour
    so macOS can treat it as a template image. `canvas` is (width, height) of the whole picture when the
    mark should sit centred on something larger, which is how the square Windows tray icon is made."""
    sx, sy = width / 28.0, height / 20.0
    full_w, full_h = canvas or (width, height)
    ox, oy = (full_w - width) / 2.0, (full_h - height) / 2.0
    rects = [(0.5, 0, 8, 3), (0.5, 0, 3.5, 20), (0.5, 17, 8, 20), (20, 0, 27.5, 3), (24.5, 0, 27.5, 20), (20, 17, 27.5, 20)]
    square = [(10.5, 6.5, 17.5, 13.5)]
    holes = [] if state == "on" else [(12, 8, 16, 12)] if state == "off" else [(13.2, 6.5, 14.8, 10.5)]
    rows = bytearray()
    for py in range(full_h):
        rows.append(0)
        for px in range(full_w):
            def cover(shapes):
                total = 0.0
                for x0, y0, x1, y1 in shapes:
                    w = min(px + 1, x1 * sx + ox) - max(px, x0 * sx + ox)
                    h = min(py + 1, y1 * sy + oy) - max(py, y0 * sy + oy)
                    if w > 0 and h > 0:
                        total += w * h
                return min(1.0, total)
            a_ink, a_sq = cover(rects), max(0.0, cover(square) - cover(holes))
            colour = (accent or ink) if a_sq > a_ink else ink
            rows += bytes(colour) + bytes([int(round(255 * max(a_ink, a_sq)))])
    head = struct.pack(">IIBBBBB", full_w, full_h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", head) + _chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + _chunk(b"IEND", b"")


def tray_png(state="off", size=32, ink=INK, accent=ACCENT):
    """The mark on a square, for icons that must be square (the Windows tray)."""
    return mark_png(state, size, int(round(size * 20 / 28.0)), ink=ink, accent=accent, canvas=(size, size))


# ---------------------------------------------------------------------------- shared behaviour
class Controller:
    """Polls the server, runs the actions, and tells the user interface when the menu changed."""

    def __init__(self, gateway):
        self.gateway = gateway.rstrip("/")
        self.snapshot, self.busy, self.problem = None, False, None
        self._drawn, self._stop = None, threading.Event()

    def start(self):
        threading.Thread(target=self._poll, daemon=True).start()

    def stop(self):
        self._stop.set()

    def _poll(self):
        while not self._stop.is_set():
            self.snapshot = fetch(self.gateway)
            self._stop.wait(POLL)

    def model(self):
        return menu_model(self.snapshot, self.busy, self.problem)

    def changed(self):
        """The model if it differs from the one last drawn, else None."""
        model = self.model()
        if model == self._drawn:
            return None
        self._drawn = model
        return model

    def act(self, action):
        if action == "open":
            import webbrowser
            webbrowser.open(self.gateway.replace("127.0.0.1", "localhost") + "/")
        elif action in ("toggle", "start") and not self.busy:      # a second click while one is pending does nothing
            st = (self.snapshot or {}).get("status") or {}
            asking = action == "start" or (not st.get("on") and needs_permission(st))
            self.busy, self.problem = permission_words() if asking else True, None
            threading.Thread(target=self._flip, args=(action,), daemon=True).start()

    def _flip(self, action):
        from . import switchcli
        try:
            if action == "start":
                import subprocess
                from urllib.parse import urlsplit
                port = urlsplit(self.gateway).port or 8787
                done = subprocess.run([sys.executable, "-m", "extratunnel", "up", "--port", str(port)],
                                      capture_output=True, text=True, timeout=FLIP_TIMEOUT + 30, env=switchcli.clean_env())
                if done.returncode != 0:
                    why = (done.stderr or done.stdout or "ExtraTunnel did not start.").strip().splitlines()[0]
                    self.problem = CANCELLED if was_cancelled(done.stderr or done.stdout) else why
            else:
                on = not ((self.snapshot or {}).get("status") or {}).get("on")
                code, body = switchcli.call(self.gateway, "/api/switch", {"on": on, "source": "menu"}, timeout=FLIP_TIMEOUT)
                if code != 200:
                    why = body.get("error") or "The server did not answer."
                    self.problem = CANCELLED if was_cancelled(why) else why
        except Exception as exc:    # keep the menu alive whatever happens
            self.problem = str(exc) or type(exc).__name__
        self.snapshot = fetch(self.gateway)
        self.busy = False


# ---------------------------------------------------------------------------- macOS: AppKit through ctypes
class MacBar:
    def __init__(self, controller, seconds=None, script=()):
        import ctypes
        import ctypes.util
        self.c, self.controller = ctypes, controller
        self.seconds, self.script, self.started = seconds, list(script), time.time()
        self.objc = ctypes.cdll.LoadLibrary(ctypes.util.find_library("objc"))
        ctypes.cdll.LoadLibrary("/System/Library/Frameworks/AppKit.framework/AppKit")
        self.objc.objc_getClass.restype = ctypes.c_void_p
        self.objc.objc_getClass.argtypes = [ctypes.c_char_p]
        self.objc.sel_registerName.restype = ctypes.c_void_p
        self.objc.sel_registerName.argtypes = [ctypes.c_char_p]
        self.objc.objc_allocateClassPair.restype = ctypes.c_void_p
        self.objc.objc_allocateClassPair.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        self.objc.class_addMethod.restype = ctypes.c_bool
        self.objc.class_addMethod.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
        self.objc.objc_registerClassPair.argtypes = [ctypes.c_void_p]
        self.actions, self.keep, self.log = {}, [], []

    def cls(self, name):
        return self.objc.objc_getClass(name.encode())

    def sel(self, name):
        return self.objc.sel_registerName(name.encode())

    def send(self, obj, selector, *args, restype=None, argtypes=()):
        c = self.c
        restype = c.c_void_p if restype is None else restype
        fn = c.cast(self.objc.objc_msgSend, c.CFUNCTYPE(None if restype == "void" else restype, c.c_void_p, c.c_void_p, *argtypes))
        return fn(obj, self.sel(selector), *args)

    def text(self, value):
        return self.send(self.cls("NSString"), "stringWithUTF8String:", value.encode("utf-8"), argtypes=[self.c.c_char_p])

    def image(self, state):
        c = self.c

        class Size(c.Structure):
            _fields_ = [("width", c.c_double), ("height", c.c_double)]
        png = mark_png(state)
        data = self.send(self.cls("NSData"), "dataWithBytes:length:", png, len(png), argtypes=[c.c_char_p, c.c_ulong])
        img = self.send(self.send(self.cls("NSImage"), "alloc"), "initWithData:", data, argtypes=[c.c_void_p])
        self.send(img, "setSize:", Size(18.0, 13.0), restype="void", argtypes=[Size])
        self.send(img, "setTemplate:", True, restype="void", argtypes=[c.c_bool])
        return img

    def draw(self, model):
        c, void = self.c, "void"
        self.send(self.button, "setImage:", self.image(model["icon"]), restype=void, argtypes=[c.c_void_p])
        self.send(self.button, "setToolTip:", self.text(model["tooltip"]), restype=void, argtypes=[c.c_void_p])
        self.send(self.menu, "removeAllItems", restype=void)
        self.actions = {}
        for n, entry in enumerate(model["items"], 1):
            if entry == "-":
                item = self.send(self.cls("NSMenuItem"), "separatorItem")
            else:
                action = self.sel("menuAction:") if entry["action"] else None
                item = self.send(self.send(self.cls("NSMenuItem"), "alloc"), "initWithTitle:action:keyEquivalent:",
                                 self.text(entry["text"]), action, self.text(""), argtypes=[c.c_void_p, c.c_void_p, c.c_void_p])
                self.send(item, "setTarget:", self.target, restype=void, argtypes=[c.c_void_p])
                self.send(item, "setTag:", n, restype=void, argtypes=[c.c_long])
                self.send(item, "setEnabled:", bool(entry["action"]), restype=void, argtypes=[c.c_bool])
                if entry.get("checked") is not None:
                    self.send(item, "setState:", 1 if entry["checked"] else 0, restype=void, argtypes=[c.c_long])
                if entry["action"]:
                    self.actions[n] = entry["action"]
            self.send(self.menu, "addItem:", item, restype=void, argtypes=[c.c_void_p])

    def on_action(self, _self, _cmd, sender):
        tag = self.send(sender, "tag", restype=self.c.c_long)
        action = self.actions.get(tag)
        self.log.append("clicked: %s" % action)
        if action == "quit":
            self.quit()
        elif action:
            self.controller.act(action)

    def on_tick(self, _self, _cmd, _timer):
        model = self.controller.changed()
        if model:
            self.draw(model)
            self.log.append("drawn: %s | %s" % (model["icon"], " / ".join(i["text"].strip() for i in model["items"] if i != "-")))
        age = time.time() - self.started
        if self.seconds and age >= 2 and not any(line.startswith("on screen") for line in self.log):
            self.log.append("on screen: %s" % self.where())
        while self.script and age >= self.script[0][0]:       # self-test: press a menu item by its action name
            _, wanted = self.script.pop(0)
            for tag, action in self.actions.items():
                if action == wanted:
                    item = self.send(self.menu, "itemWithTag:", tag, argtypes=[self.c.c_long])
                    self.send(self.target, "menuAction:", item, restype="void", argtypes=[self.c.c_void_p])
        if self.stopping.is_set() or (self.seconds and age >= self.seconds):
            self.quit()

    def quit(self):
        self.controller.stop()
        self.send(self.bar, "removeStatusItem:", self.item, restype="void", argtypes=[self.c.c_void_p])
        self.done = True

    def new_object(self, name, methods):
        """One object of a new Objective-C class whose methods are Python functions.
        `methods` is {selector: (function, return type, argument types after self and _cmd, type encoding)}."""
        c = self.c
        klass = self.objc.objc_allocateClassPair(self.cls("NSObject"), name.encode(), 0)
        if not klass:
            raise RuntimeError("%s already exists in this process." % name)
        for selector, (fn, restype, argtypes, encoding) in methods.items():
            imp = c.CFUNCTYPE(restype, c.c_void_p, c.c_void_p, *argtypes)(fn)
            self.keep.append(imp)                       # the system calls these for as long as the object lives
            self.objc.class_addMethod(klass, self.sel(selector), c.cast(imp, c.c_void_p), encoding)
        self.objc.objc_registerClassPair(klass)
        return self.send(self.send(klass, "alloc"), "init")

    def create_item(self):
        """The item in the menu bar and its empty menu. Needs self.target to exist."""
        c = self.c
        self.bar = self.send(self.cls("NSStatusBar"), "systemStatusBar")
        self.item = self.send(self.send(self.bar, "statusItemWithLength:", -1.0, argtypes=[c.c_double]), "retain")
        self.button = self.send(self.item, "button")
        self.menu = self.send(self.send(self.cls("NSMenu"), "alloc"), "init")
        self.send(self.menu, "setAutoenablesItems:", False, restype="void", argtypes=[c.c_bool])
        self.send(self.item, "setMenu:", self.menu, restype="void", argtypes=[c.c_void_p])

    def run(self):
        import signal
        c = self.c
        self.stopping, self.done = threading.Event(), False
        self.app = self.send(self.cls("NSApplication"), "sharedApplication")
        self.send(self.app, "setActivationPolicy:", 1, restype=c.c_bool, argtypes=[c.c_long])     # no Dock icon
        self.target = self.new_object("ETSwitchMenuTarget", {
            "menuAction:": (self.on_action, None, [c.c_void_p], b"v@:@"),
            "tick:": (self.on_tick, None, [c.c_void_p], b"v@:@")})
        self.create_item()
        self.draw(self.controller.changed() or self.controller.model())
        self.send(self.cls("NSTimer"), "scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:", 1.0, self.target,
                  self.sel("tick:"), None, True, argtypes=[c.c_double, c.c_void_p, c.c_void_p, c.c_void_p, c.c_bool])
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: self.stopping.set())
        self.controller.start()
        self.log.append("status item created: %s" % self.where())
        self.send(self.app, "finishLaunching", restype="void")
        mode = self.send(self.text("kCFRunLoopDefaultMode"), "retain")
        while not self.done:      # the event loop, in half-second turns, so that Quit and Ctrl-C are noticed
            pool = self.send(self.send(self.cls("NSAutoreleasePool"), "alloc"), "init")
            until = self.send(self.cls("NSDate"), "dateWithTimeIntervalSinceNow:", 0.5, argtypes=[c.c_double])
            event = self.send(self.app, "nextEventMatchingMask:untilDate:inMode:dequeue:", 0xFFFFFFFFFFFFFFFF, until, mode, True,
                              argtypes=[c.c_ulonglong, c.c_void_p, c.c_void_p, c.c_bool])
            if event:
                self.send(self.app, "sendEvent:", event, restype="void", argtypes=[c.c_void_p])
            self.send(pool, "drain", restype="void")
        return 0

    def where(self):
        """Where the item sits on screen, as proof that the system really placed it (Apple silicon only:
        the call returns a structure, which needs a different entry point on Intel)."""
        import platform
        c = self.c
        if platform.machine() != "arm64":
            return "position not read on this processor"

        class Rect(c.Structure):
            _fields_ = [("x", c.c_double), ("y", c.c_double), ("w", c.c_double), ("h", c.c_double)]
        window = self.send(self.button, "window")
        if not window:
            return "no window (not shown)"
        r = self.send(window, "frame", restype=Rect)
        return "x=%d y=%d width=%d height=%d" % (r.x, r.y, r.w, r.h)


# ---------------------------------------------------------------------------- Windows and Linux: pystray, if installed
def run_tray(controller):
    import io

    import pystray
    from PIL import Image

    def picture(state):
        return Image.open(io.BytesIO(mark_png(state, 64, 46, ink=INK, accent=ACCENT)))

    def items():
        for entry in controller.model()["items"]:
            if entry == "-":
                yield pystray.Menu.SEPARATOR
            elif entry["action"] == "quit":
                yield pystray.MenuItem(entry["text"], lambda icon, item: (controller.stop(), icon.stop()))
            elif entry["action"]:
                yield pystray.MenuItem(entry["text"], (lambda a: lambda icon, item: controller.act(a))(entry["action"]))
            else:
                yield pystray.MenuItem(entry["text"], None, enabled=False)

    icon = pystray.Icon("extratunnel", picture("off"), "ExtraTunnel", menu=pystray.Menu(items))

    def watch(icon):
        icon.visible = True
        while not controller._stop.is_set():
            model = controller.changed()
            if model:
                icon.icon, icon.title = picture(model["icon"]), model["tooltip"]
                icon.update_menu()
            time.sleep(1)

    controller.start()
    icon.run(setup=watch)
    return 0


def main(gateway="http://127.0.0.1:8787", seconds=None, script=()):
    """Show the item and stay until it is quit. `seconds` and `script` are for the self-test."""
    controller = Controller(gateway)
    controller.snapshot = fetch(controller.gateway)
    if sys.platform == "darwin":
        bar = MacBar(controller, seconds, script)
        try:
            return bar.run()
        finally:
            if seconds:
                print("\n".join(bar.log))
    try:
        return run_tray(controller)
    except ImportError:
        print('The tray item needs one small package on this system. Install it with:  pip install "extratunnel[tray]"\n'
              "Everything else works without it: extratunnel up, extratunnel down, extratunnel switch status.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(prog="extratunnel menubar", description="The ExtraTunnel switch in the menu bar or system tray.")
    ap.add_argument("--gateway", default="http://127.0.0.1:8787")
    ap.add_argument("--selftest", type=float, metavar="SECONDS", help="show the item for this long, press what --press names, print a log, quit")
    ap.add_argument("--press", action="append", default=[], metavar="AT:ACTION", help="self-test: at AT seconds press the item with this action (toggle, open, start)")
    ns = ap.parse_args()
    presses = sorted((float(p.split(":")[0]), p.split(":")[1]) for p in ns.press)
    sys.exit(main(ns.gateway, ns.selftest, presses))
