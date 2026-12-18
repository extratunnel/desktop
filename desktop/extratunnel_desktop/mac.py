# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""macOS: the window, the main menu and the menu-bar item.

Everything is AppKit and WebKit called through ctypes and the Objective-C runtime, the way
extratunnel/menubar.py already makes its status item, so the app needs no user-interface package at all.
MacShell builds on menubar.MacBar for the runtime helpers and the status item, and adds:

    a window holding a WKWebView that shows the gateway's own web app
    the panel that opens from the menu-bar item: a popover holding a second web view, which draws panel.py.
        The plain menu is still there on a right-click, for anyone who wants it or cannot use the panel
    the things a web view does not do by itself: file pickers, downloads, links to other sites,
    alert and confirm boxes, copy and paste (which need an Edit menu to exist)
    closing the window keeps the app running; the Dock icon is there only while the window is

What the app does (start the gateway, decide what the menu says, the order of quitting) is in core.py.
"""
from __future__ import annotations

import ctypes
import html
import json
import logging
import subprocess
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from extratunnel import menubar

from . import core, panel

log = logging.getLogger("extratunnel.desktop")
BG = (9 / 255.0, 9 / 255.0, 10 / 255.0)             # #09090a, the page background of the web app in the dark
PANEL_LIGHT = (244 / 255.0, 243 / 255.0, 239 / 255.0)   # #f4f3ef, the panel's background in the light
CMD, SHIFT, OPTION = 1 << 20, 1 << 17, 1 << 19


class Rect(ctypes.Structure):
    _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double), ("w", ctypes.c_double), ("h", ctypes.c_double)]


class Size(ctypes.Structure):
    _fields_ = [("w", ctypes.c_double), ("h", ctypes.c_double)]


class MacShell(menubar.MacBar):
    def __init__(self, background=False, started=None, environ=None):
        super().__init__(controller=None)
        self.session = core.Session(self, background=background, started=started, environ=environ)
        self.script = self.session.script
        self.depth, self.done, self.system_quit = 0, False, False
        self.home_url, self.usable_at, self.retry_at, self.retries = None, None, None, 0
        self.painted, self.subtitle, self.downloads, self.alert = None, None, {}, None
        self.stopping, self.deferred = threading.Event(), []
        self.popover, self.panel_web, self.panel_ready, self.panel_sent = None, None, False, None
        self.panel_back, self.panel_dark = None, True

    # ------------------------------------------------------------------ small helpers
    def void(self, obj, selector, *args, argtypes=()):
        return self.send(obj, selector, *args, restype="void", argtypes=argtypes)

    def new(self, name):
        return self.send(self.send(self.cls(name), "alloc"), "init")

    def py(self, nsstring):
        if not nsstring:
            return ""
        raw = self.send(nsstring, "UTF8String", restype=self.c.c_char_p)
        return (raw or b"").decode("utf-8", "replace")

    def responds(self, obj, selector):
        return bool(self.send(obj, "respondsToSelector:", self.sel(selector), restype=self.c.c_bool, argtypes=[self.c.c_void_p]))

    def call_block(self, block, argtypes, *args):
        """Call an Objective-C block the system handed us (a completion handler). The function to call
        is the pointer 16 bytes into the block."""
        c = self.c
        if not block:
            return
        invoke = c.cast(block + 16, c.POINTER(c.c_void_p))[0]
        c.CFUNCTYPE(None, c.c_void_p, *argtypes)(invoke)(block, *args)

    def url_of(self, obj):
        return self.py(self.send(self.send(obj, "URL"), "absoluteString")) if obj else ""

    def nsurl(self, text):
        return self.send(self.cls("NSURL"), "URLWithString:", self.text(text), argtypes=[self.c.c_void_p])

    # ------------------------------------------------------------------ what core.Session asks of the user interface
    def show_window(self):
        c = self.c
        self.send(self.app, "setActivationPolicy:", 0, restype=c.c_bool, argtypes=[c.c_long])          # in the Dock
        self.void(self.window, "makeKeyAndOrderFront:", None, argtypes=[c.c_void_p])
        self.void(self.app, "activateIgnoringOtherApps:", True, argtypes=[c.c_bool])
        self.send(self.window, "makeFirstResponder:", self.web, restype=c.c_bool, argtypes=[c.c_void_p])

    def hide_window(self):
        c = self.c
        self.void(self.window, "orderOut:", None, argtypes=[c.c_void_p])
        self.send(self.app, "setActivationPolicy:", 1, restype=c.c_bool, argtypes=[c.c_long])          # menu bar only

    def window_visible(self):
        return bool(self.send(self.window, "isVisible", restype=self.c.c_bool))

    def navigate(self, url):
        self.home_url, self.retries = url, 0
        request = self.send(self.cls("NSURLRequest"), "requestWithURL:", self.nsurl(url), argtypes=[self.c.c_void_p])
        self.send(self.web, "loadRequest:", request, argtypes=[self.c.c_void_p])

    def show_page(self, markup):
        self.send(self.web, "loadHTMLString:baseURL:", self.text(markup), None, argtypes=[self.c.c_void_p, self.c.c_void_p])

    def failed(self, why):
        self.show_page(core.page("ExtraTunnel could not start", "%s<br><br>Choose Try again from the menu-bar item. The logs are in<br><code>%s</code>"
                            % (html.escape(why), html.escape(str(core.log_dir())))))

    def ask(self, title, detail, buttons):
        """A question with up to three buttons. Returns the index of the one pressed."""
        c = self.c
        alert = self.new("NSAlert")
        self.void(alert, "setMessageText:", self.text(title), argtypes=[c.c_void_p])
        self.void(alert, "setInformativeText:", self.text(detail), argtypes=[c.c_void_p])
        for label in buttons:
            self.send(alert, "addButtonWithTitle:", self.text(label), argtypes=[c.c_void_p])
        self.void(self.app, "activateIgnoringOtherApps:", True, argtypes=[c.c_bool])
        self.depth += 1
        self.alert = alert
        try:
            code = self.send(alert, "runModal", restype=c.c_long)
        finally:
            self.depth -= 1
            self.alert = None
        index = code - 1000
        return index if 0 <= index < len(buttons) else None

    def tell(self, title, detail):
        self.ask(title, detail, ["OK"])

    def reveal(self, path, select=False):
        """Open a folder in Finder, or (select) show it selected inside the folder that holds it, ready to drag."""
        subprocess.Popen(["/usr/bin/open", "-R", path] if select else ["/usr/bin/open", path])

    def finish(self):
        self.done = True
        self.close_panel()
        if getattr(self, "menu", None):
            self.void(self.menu, "cancelTracking")           # an open menu or question would keep the loop from ending
        if self.alert:
            self.void(self.app, "abortModal")

    def later(self, fn):
        """Run fn from the run loop instead of from inside the timer. A timer does not fire again while its
        own callback is still running, so anything that opens a menu or a question must not be started there."""
        c = self.c
        self.deferred.append(fn)
        modes = self.send(self.cls("NSArray"), "arrayWithObject:", self.text("kCFRunLoopCommonModes"), argtypes=[c.c_void_p])
        self.void(self.target, "performSelector:withObject:afterDelay:inModes:", self.sel("deferred:"), None, 0.0, modes,
                  argtypes=[c.c_void_p, c.c_void_p, c.c_double, c.c_void_p])

    def on_deferred(self, _self, _cmd, _arg):
        while self.deferred:
            try:
                self.deferred.pop(0)()
            except Exception:
                log.exception("a deferred step failed")

    # ------------------------------------------------------------------ building things
    def build_menus(self):
        c = self.c

        def submenu(title):
            holder, menu = self.new("NSMenuItem"), self.send(self.send(self.cls("NSMenu"), "alloc"), "initWithTitle:", self.text(title), argtypes=[c.c_void_p])
            self.void(holder, "setSubmenu:", menu, argtypes=[c.c_void_p])
            self.void(bar, "addItem:", holder, argtypes=[c.c_void_p])
            return menu

        def item(menu, title, action, key="", mine=False, mask=None):
            if title == "-":
                return self.void(menu, "addItem:", self.send(self.cls("NSMenuItem"), "separatorItem"), argtypes=[c.c_void_p])
            entry = self.send(self.send(self.cls("NSMenuItem"), "alloc"), "initWithTitle:action:keyEquivalent:", self.text(title),
                              self.sel(action), self.text(key), argtypes=[c.c_void_p, c.c_void_p, c.c_void_p])
            if mine:
                self.void(entry, "setTarget:", self.target, argtypes=[c.c_void_p])
            if mask is not None:
                self.void(entry, "setKeyEquivalentModifierMask:", mask, argtypes=[c.c_ulong])
            self.void(menu, "addItem:", entry, argtypes=[c.c_void_p])

        bar = self.new("NSMenu")
        app = submenu("ExtraTunnel")
        item(app, "About ExtraTunnel", "orderFrontStandardAboutPanel:")
        item(app, "-", None)
        item(app, "Hide ExtraTunnel", "hide:", "h")
        item(app, "Hide Others", "hideOtherApplications:", "h", mask=CMD | OPTION)
        item(app, "Show All", "unhideAllApplications:")
        item(app, "-", None)
        item(app, "Quit ExtraTunnel", "quitAction:", "q", mine=True)
        edit = submenu("Edit")                                     # without these, copy and paste do nothing in a web view
        item(edit, "Undo", "undo:", "z")
        item(edit, "Redo", "redo:", "z", mask=CMD | SHIFT)
        item(edit, "-", None)
        item(edit, "Cut", "cut:", "x")
        item(edit, "Copy", "copy:", "c")
        item(edit, "Paste", "paste:", "v")
        item(edit, "Select All", "selectAll:", "a")
        view = submenu("View")
        item(view, "Reload", "reloadAction:", "r", mine=True)
        item(view, "Enter Full Screen", "toggleFullScreen:", "f", mask=CMD | (1 << 18))
        window = submenu("Window")
        item(window, "Minimize", "performMiniaturize:", "m")
        item(window, "Close", "performClose:", "w")
        item(window, "-", None)
        item(window, "ExtraTunnel", "showAction:", "0", mine=True)
        self.void(self.app, "setMainMenu:", bar, argtypes=[c.c_void_p])
        self.void(self.app, "setWindowsMenu:", window, argtypes=[c.c_void_p])

    def create_item(self):
        """The item in the menu bar. A click opens the panel; the menu MacBar keeps up to date is shown on a
        right-click or a Control-click instead, so it is not attached to the item."""
        super().create_item()
        c = self.c
        self.void(self.item, "setMenu:", None, argtypes=[c.c_void_p])
        self.void(self.button, "setTarget:", self.target, argtypes=[c.c_void_p])
        self.void(self.button, "setAction:", self.sel("panelAction:"), argtypes=[c.c_void_p])
        self.send(self.button, "sendActionOn:", (1 << 2) | (1 << 4), restype=c.c_long, argtypes=[c.c_ulong])   # left and right mouse up

    def build_panel(self):
        """The popover and the web view inside it. The page is one string with everything in it (panel.page());
        it is told what to draw by push_panel and answers through the `etpanel` message handler."""
        c = self.c
        config = self.new("WKWebViewConfiguration")
        self.void(self.send(config, "userContentController"), "addScriptMessageHandler:name:", self.target,
                  self.text("etpanel"), argtypes=[c.c_void_p, c.c_void_p])
        frame = Rect(0, 0, panel.WIDTH, panel.HEIGHT)
        self.panel_web = self.send(self.send(self.cls("WKWebView"), "alloc"), "initWithFrame:configuration:", frame, config,
                                   argtypes=[Rect, c.c_void_p])
        no = self.send(self.cls("NSNumber"), "numberWithBool:", False, argtypes=[c.c_bool])
        self.void(self.panel_web, "setValue:forKey:", no, self.text("drawsBackground"), argtypes=[c.c_void_p, c.c_void_p])
        holder = self.new("NSViewController")
        self.void(holder, "setView:", self.panel_web, argtypes=[c.c_void_p])
        self.popover = self.new("NSPopover")
        self.void(self.popover, "setContentViewController:", holder, argtypes=[c.c_void_p])
        self.void(self.popover, "setContentSize:", Size(panel.WIDTH, panel.HEIGHT), argtypes=[Size])
        # It closes on a click anywhere else. In a scripted test run it stays until told, and never takes the
        # keyboard, so the person at the computer can keep working while the pictures are taken.
        self.void(self.popover, "setBehavior:", 0 if self.script else 1, argtypes=[c.c_long])
        self.void(self.popover, "setDelegate:", self.target, argtypes=[c.c_void_p])
        self.send(self.panel_web, "loadHTMLString:baseURL:", self.text(panel.page()), None, argtypes=[c.c_void_p, c.c_void_p])

    def panel_shown(self):
        return bool(self.popover) and bool(self.send(self.popover, "isShown", restype=self.c.c_bool))

    def panel_js(self, code):
        if self.panel_web:
            self.void(self.panel_web, "evaluateJavaScript:completionHandler:", self.text(code), None,
                      argtypes=[self.c.c_void_p, self.c.c_void_p])

    def open_panel(self):
        c = self.c
        if not self.popover or self.panel_shown():
            return
        if not self.script:
            self.void(self.app, "activateIgnoringOtherApps:", True, argtypes=[c.c_bool])    # so a click elsewhere closes it
        self.void(self.popover, "showRelativeToRect:ofView:preferredEdge:", Rect(0, 0, 0, 0), self.button, 1,
                  argtypes=[Rect, c.c_void_p, c.c_ulong])                                # an empty rectangle means the whole button
        window = self.send(self.panel_web, "window")
        if window and not self.script:
            self.void(window, "makeKeyWindow")                                           # Escape, Tab and Space work at once
        self.paint_panel()
        if self.session.controller is not None:
            self.session.controller.watching = True
        self.push_panel(force=True)
        self.panel_js("window.ETPanel&&ETPanel.visible(true)")
        self.script.note("panel opened: %s" % self.panel_shown())

    def paint_panel(self):
        """Give the popover's own frame, the part with the arrow, the page's background, so the two read as one
        surface. The frame clips whatever is put in it to its outline, so the sheet of colour can be any size."""
        c = self.c
        window = self.send(self.panel_web, "window") if self.panel_web else None
        frame = self.send(self.send(window, "contentView"), "superview") if window else None
        if not frame:
            return
        rgb = BG if self.panel_dark else PANEL_LIGHT
        colour = self.send(self.cls("NSColor"), "colorWithSRGBRed:green:blue:alpha:", rgb[0], rgb[1], rgb[2], 1.0, argtypes=[c.c_double] * 4)
        if self.panel_back is None:
            box = self.send(self.send(self.cls("NSBox"), "alloc"), "initWithFrame:", Rect(-200, -200, 4000, 4000), argtypes=[Rect])
            self.void(box, "setBoxType:", 4, argtypes=[c.c_ulong])              # a plain box: a fill and nothing else
            self.void(box, "setTitlePosition:", 0, argtypes=[c.c_ulong])
            self.void(box, "setBorderWidth:", 0.0, argtypes=[c.c_double])
            self.panel_back = box
        self.void(self.panel_back, "setFillColor:", colour, argtypes=[c.c_void_p])
        if self.send(self.panel_back, "superview") != frame:
            self.void(frame, "addSubview:positioned:relativeTo:", self.panel_back, -1, None, argtypes=[c.c_void_p, c.c_long, c.c_void_p])

    def close_panel(self):
        if self.panel_shown():
            self.void(self.popover, "performClose:", None, argtypes=[self.c.c_void_p])

    def push_panel(self, force=False):
        """Hand the page what to draw, when it differs from what it was last handed."""
        if not self.panel_ready:
            return
        controller = self.session.controller
        data = controller.panel() if controller is not None else core.panel_model(None, extra=self.session.menu_extra())
        text = json.dumps(data, separators=(",", ":"))
        if force or text != self.panel_sent:
            self.panel_sent = text
            self.panel_js("window.ETPanel&&ETPanel.update(%s)" % text)

    def show_menu(self):
        """The plain menu, under the item. Returns when it closes."""
        c = self.c
        self.close_panel()
        self.void(self.item, "setMenu:", self.menu, argtypes=[c.c_void_p])
        self.void(self.button, "performClick:", None, argtypes=[c.c_void_p])
        self.void(self.item, "setMenu:", None, argtypes=[c.c_void_p])

    def on_panel_click(self, _self, _cmd, _sender):
        c = self.c
        try:
            event = self.send(self.app, "currentEvent")
            kind = self.send(event, "type", restype=c.c_ulong) if event else 0
            flags = self.send(event, "modifierFlags", restype=c.c_ulong) if event else 0
            if kind in (3, 4) or flags & (1 << 18):          # a right-click or a Control-click
                self.show_menu()
            elif self.panel_shown():
                self.close_panel()
            else:
                self.open_panel()
        except Exception:
            log.exception("opening the panel failed")

    def on_panel_closed(self, _self, _cmd, _note):
        self.script.note("panel closed")
        if self.session.controller is not None:
            self.session.controller.watching = False
        self.panel_js("window.ETPanel&&ETPanel.visible(false)")

    def on_panel_message(self, text):
        """What the page posted: that it is ready, how tall it is, or the name of what was clicked."""
        c = self.c
        try:
            msg = json.loads(text)
        except ValueError:
            return
        if not isinstance(msg, dict):
            return
        if msg.get("ready"):
            self.panel_ready, self.panel_sent = True, None
            self.push_panel(force=True)
        if isinstance(msg.get("height"), (int, float)) and self.popover:
            height = max(320.0, min(float(msg["height"]), 860.0))
            self.void(self.popover, "setContentSize:", Size(panel.WIDTH, height), argtypes=[Size])
        if msg.get("scheme") in ("dark", "light"):
            self.panel_dark = msg["scheme"] == "dark"
            if self.panel_shown():
                self.paint_panel()
        if msg.get("error"):
            log.warning("the panel's page reported: %s", str(msg["error"])[:400])
        action = msg.get("action")
        if action == "close":
            self.close_panel()
        elif action in panel.ACTIONS:
            self.script.note("panel: %s" % action)
            if action not in ("toggle", "login", "models", "restart"):    # these change what the panel shows; the rest lead elsewhere
                self.close_panel()
            self.later(lambda: self.act(action, "panel"))    # it may end in a question, so not from inside the page's call

    def data_store(self):
        """Sign-ins are kept by the web view, per data folder: the usual folder uses the app's own store,
        any other folder (a test, a second set-up) gets a store of its own so the two never mix."""
        from extratunnel.config import home
        folder = home().resolve()
        if folder == Path("~/.extratunnel").expanduser().resolve():
            return None
        klass = self.cls("WKWebsiteDataStore")
        if not self.responds(klass, "dataStoreForIdentifier:"):                  # macOS 14 and later
            return None
        self.store_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "extratunnel-desktop:" + str(folder)))
        ident = self.send(self.send(self.cls("NSUUID"), "alloc"), "initWithUUIDString:", self.text(self.store_id), argtypes=[self.c.c_void_p])
        return self.send(klass, "dataStoreForIdentifier:", ident, argtypes=[self.c.c_void_p])

    def build_window(self):
        from extratunnel.config import VERSION
        c = self.c
        frame = Rect(0, 0, 1180, 800)
        self.window = self.send(self.send(self.cls("NSWindow"), "alloc"), "initWithContentRect:styleMask:backing:defer:",
                                frame, 15, 2, False, argtypes=[Rect, c.c_ulong, c.c_ulong, c.c_bool])
        self.void(self.window, "setReleasedWhenClosed:", False, argtypes=[c.c_bool])
        self.void(self.window, "setTitle:", self.text(core.APP_NAME), argtypes=[c.c_void_p])
        self.void(self.window, "setContentMinSize:", Size(400, 520), argtypes=[Size])
        self.void(self.window, "center")
        self.send(self.window, "setFrameAutosaveName:", self.text("ExtraTunnelMain"), restype=c.c_bool, argtypes=[c.c_void_p])
        self.void(self.window, "setTitlebarAppearsTransparent:", True, argtypes=[c.c_bool])
        self.void(self.window, "setDelegate:", self.target, argtypes=[c.c_void_p])
        self.can_subtitle = self.responds(self.window, "setSubtitle:")
        self.paint(BG)

        config = self.new("WKWebViewConfiguration")
        store = self.data_store()
        if store:
            self.void(config, "setWebsiteDataStore:", store, argtypes=[c.c_void_p])
        self.void(config, "setApplicationNameForUserAgent:", self.text("ExtraTunnelDesktop/" + VERSION), argtypes=[c.c_void_p])
        if self.script:                      # a scripted test run reads results back through this; never present otherwise
            self.void(self.send(config, "userContentController"), "addScriptMessageHandler:name:", self.target,
                      self.text("etdesktop"), argtypes=[c.c_void_p, c.c_void_p])
        self.web = self.send(self.send(self.cls("WKWebView"), "alloc"), "initWithFrame:configuration:", frame, config,
                             argtypes=[Rect, c.c_void_p])
        self.void(self.web, "setNavigationDelegate:", self.target, argtypes=[c.c_void_p])
        self.void(self.web, "setUIDelegate:", self.target, argtypes=[c.c_void_p])
        self.void(self.web, "setAutoresizingMask:", 18, argtypes=[c.c_ulong])
        no = self.send(self.cls("NSNumber"), "numberWithBool:", False, argtypes=[c.c_bool])
        self.void(self.web, "setValue:forKey:", no, self.text("drawsBackground"), argtypes=[c.c_void_p, c.c_void_p])  # no white flash
        self.can_theme = self.responds(self.web, "themeColor")
        self.void(self.window, "setContentView:", self.web, argtypes=[c.c_void_p])
        self.show_page(core.page("Starting ExtraTunnel…", "", moving=True))

    def paint(self, rgb):
        """Give the title bar the page's own background, so the window reads as one surface."""
        c = self.c
        colour = self.send(self.cls("NSColor"), "colorWithSRGBRed:green:blue:alpha:", rgb[0], rgb[1], rgb[2], 1.0,
                           argtypes=[c.c_double] * 4)
        self.void(self.window, "setBackgroundColor:", colour, argtypes=[c.c_void_p])
        dark = 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2] < 0.5
        look = self.send(self.cls("NSAppearance"), "appearanceNamed:",
                         self.text("NSAppearanceNameDarkAqua" if dark else "NSAppearanceNameAqua"), argtypes=[c.c_void_p])
        self.void(self.window, "setAppearance:", look, argtypes=[c.c_void_p])
        self.painted = rgb

    def follow_theme(self):
        c = self.c
        if not self.can_theme:
            return
        colour = self.send(self.web, "themeColor")
        if not colour:
            return
        colour = self.send(colour, "colorUsingColorSpace:", self.send(self.cls("NSColorSpace"), "sRGBColorSpace"), argtypes=[c.c_void_p])
        if not colour:
            return
        rgb = tuple(round(self.send(colour, name, restype=c.c_double), 3) for name in ("redComponent", "greenComponent", "blueComponent"))
        if rgb != self.painted:
            self.paint(rgb)

    # ------------------------------------------------------------------ what the system calls
    def on_action(self, _self, _cmd, sender):
        action = self.actions.get(self.send(sender, "tag", restype=self.c.c_long))
        if action:
            self.act(action)

    def act(self, action, source="menu"):
        if self.session.controller is not None:
            self.session.controller.act(action, source)
        elif action == "quit":
            self.session.request_quit()
        elif action == "open":
            self.show_window()

    def on_quit(self, _self, _cmd, _sender):
        self.session.request_quit()

    def on_reload(self, _self, _cmd, _sender):
        if self.home_url:
            self.send(self.web, "reload")

    def on_show(self, _self, _cmd, _sender):
        self.show_window()

    def on_reopen(self, _self, _cmd, _app, _visible):
        self.show_window()                                   # the app was opened again while it was running
        return False

    def on_should_terminate(self, _self, _cmd, _app):
        if self.system_quit:                                 # logging out or shutting down: no questions
            self.session.shutdown()
            return 1
        self.session.request_quit()
        return 0

    def on_power_off(self, _self, _cmd, _note):
        self.system_quit = True

    def on_window_close(self, _self, _cmd, _window):
        self.hide_window()                                   # the tunnel and the menu-bar item keep running
        return False

    def on_nav_action(self, _self, _cmd, _web, action, handler):
        c, policy = self.c, 1
        try:
            url = self.url_of(self.send(action, "request"))
            if self.responds(action, "shouldPerformDownload") and self.send(action, "shouldPerformDownload", restype=c.c_bool):
                policy = 2
            elif not self.inside(url):
                policy = 0
                if self.send(action, "navigationType", restype=c.c_long) == 0:      # a link somebody clicked
                    self.open_outside(url)
        except Exception:
            log.exception("deciding about a link failed")
        finally:
            self.call_block(handler, [c.c_long], policy)

    def on_nav_response(self, _self, _cmd, _web, response, handler):
        c, policy = self.c, 1
        try:
            if not self.send(response, "canShowMIMEType", restype=c.c_bool):
                policy = 2
            else:
                raw = self.send(response, "response")
                if raw and self.responds(raw, "valueForHTTPHeaderField:"):
                    value = self.py(self.send(raw, "valueForHTTPHeaderField:", self.text("Content-Disposition"), argtypes=[c.c_void_p]))
                    if value.lower().startswith("attachment"):
                        policy = 2
        except Exception:
            log.exception("deciding about a response failed")
        finally:
            self.call_block(handler, [c.c_long], policy)

    def on_new_window(self, _self, _cmd, _web, _config, action, _features):
        try:                                                 # target=_blank and window.open: this app has one window
            url = self.url_of(self.send(action, "request"))
            if self.inside(url) and url.startswith("http"):
                self.navigate(url)
            else:
                self.open_outside(url)
        except Exception:
            log.exception("opening a new window failed")
        return None

    def on_loaded(self, _self, _cmd, web, _navigation):
        url = self.url_of(web)
        if self.home_url and url.startswith(self.home_url) and self.usable_at is None:
            self.usable_at = time.time()
            took = self.usable_at - self.session.started
            log.info("window usable %.1f s after launch", took)
            self.script.note("loaded %s after %.2f s" % (url, took))

    def on_load_failed(self, _self, _cmd, _web, _navigation, error):
        why = self.py(self.send(error, "localizedDescription")) if error else "unknown"
        log.warning("the page did not load: %s", why)
        if self.home_url and self.retries < 8:
            self.retries += 1
            self.retry_at = time.time() + 1.0

    def on_web_crashed(self, _self, _cmd, _web):
        log.warning("the web view's process stopped; loading the page again")
        if self.home_url:
            self.retry_at = time.time() + 0.5

    def on_open_panel(self, _self, _cmd, _web, parameters, _frame, handler):
        c, urls = self.c, None
        try:                                                 # <input type="file">
            panel = self.send(self.cls("NSOpenPanel"), "openPanel")
            many = self.send(parameters, "allowsMultipleSelection", restype=c.c_bool)
            self.void(panel, "setAllowsMultipleSelection:", bool(many), argtypes=[c.c_bool])
            self.void(panel, "setCanChooseDirectories:", False, argtypes=[c.c_bool])
            self.depth += 1
            try:
                if self.send(panel, "runModal", restype=c.c_long) == 1:
                    urls = self.send(panel, "URLs")
            finally:
                self.depth -= 1
        except Exception:
            log.exception("the file picker failed")
        finally:
            self.call_block(handler, [c.c_void_p], urls)

    def on_js_alert(self, _self, _cmd, _web, message, _frame, handler):
        try:
            self.tell(core.APP_NAME, self.py(message))
        finally:
            self.call_block(handler, [])

    def on_js_confirm(self, _self, _cmd, _web, message, _frame, handler):
        answer = False
        try:
            answer = self.ask(core.APP_NAME, self.py(message), ["OK", "Cancel"]) == 0
        finally:
            self.call_block(handler, [self.c.c_bool], answer)

    def on_download_started(self, _self, _cmd, _web, _source, download):
        self.void(download, "setDelegate:", self.target, argtypes=[self.c.c_void_p])

    def on_download_where(self, _self, _cmd, download, _response, suggested, handler):
        c, target = self.c, None
        try:
            panel = self.send(self.cls("NSSavePanel"), "savePanel")
            self.void(panel, "setNameFieldStringValue:", self.text(self.py(suggested) or "download"), argtypes=[c.c_void_p])
            self.depth += 1
            try:
                if self.send(panel, "runModal", restype=c.c_long) == 1:
                    target = self.send(panel, "URL")
                    path = self.py(self.send(target, "path"))
                    Path(path).unlink(missing_ok=True)       # the panel already asked about replacing it
                    self.downloads[download] = path
            finally:
                self.depth -= 1
        except Exception:
            log.exception("choosing where to save failed")
        finally:
            self.call_block(handler, [c.c_void_p], target)

    def on_download_done(self, _self, _cmd, download):
        path = self.downloads.pop(download, None)
        log.info("saved a download")
        if path:
            subprocess.Popen(["/usr/bin/open", "-R", path])

    def on_download_failed(self, _self, _cmd, download, error, _resume):
        self.downloads.pop(download, None)
        log.warning("a download failed: %s", self.py(self.send(error, "localizedDescription")) if error else "unknown")

    def on_script_message(self, _self, _cmd, _controller, message):
        try:
            body = self.py(self.send(self.send(message, "body"), "description"))
            if self.py(self.send(message, "name")) == "etpanel":
                self.on_panel_message(body)
            else:
                self.script.note("page: " + body)
        except Exception:
            log.exception("a message from a page could not be handled")

    def inside(self, url):
        """True for the gateway's own pages and for things that are not the web at all."""
        parts = urlsplit(url)
        if parts.scheme in ("about", "blob", "data", ""):
            return True
        if parts.scheme not in ("http", "https"):
            return False
        ours = urlsplit(self.session.gateway.url if self.session.gateway else "")
        return parts.hostname in ("127.0.0.1", "localhost", "::1") and parts.port == ours.port

    def open_outside(self, url):
        if urlsplit(url).scheme in ("http", "https", "mailto"):
            self.send(self.send(self.cls("NSWorkspace"), "sharedWorkspace"), "openURL:", self.nsurl(url),
                      restype=self.c.c_bool, argtypes=[self.c.c_void_p])

    # ------------------------------------------------------------------ once a tick
    def on_tick(self, _self, _cmd, _timer):
        try:
            self.run_script()
            if self.depth:                                   # a question is on screen: nothing else moves
                return
            self.depth += 1
            try:
                self.tick()
            finally:
                self.depth -= 1
        except Exception:
            log.exception("tick failed")

    def tick(self):
        if self.stopping.is_set():                           # Ctrl-C or a polite kill: go without asking
            self.session.request_quit(ask=False)
            return
        self.session.tick()
        controller = self.session.controller
        snapshot = controller.snapshot if controller else None
        model = controller.changed() if controller else None
        if model:
            self.draw(model)
            self.script.note("menu: %s | %s" % (model["icon"], " / ".join(i["text"].strip() for i in model["items"] if i != "-")))
        if self.can_subtitle:
            line = core.summary_line(snapshot, self.session.menu_extra(), busy=controller.busy if controller else None)
            if line != self.subtitle:
                self.subtitle = line
                self.void(self.window, "setSubtitle:", self.text(line), argtypes=[self.c.c_void_p])
        self.follow_theme()
        self.push_panel()
        if self.retry_at and time.time() >= self.retry_at and self.home_url:
            self.retry_at = None
            self.navigate_again()

    def navigate_again(self):
        retries = self.retries
        self.navigate(self.home_url)
        self.retries = retries

    # ------------------------------------------------------------------ a scripted run (tests only)
    def run_script(self):
        for step in self.script.due():
            try:
                self.script_step(step)
            except Exception as exc:
                self.script.note("step failed: %r: %s" % (step, exc))

    def script_step(self, step):
        c = self.c
        if "js" in step:
            code = step["js"]
            if step.get("report", True):
                code = ("(function(){var say=function(v){window.webkit.messageHandlers.etdesktop.postMessage(String(v));};"
                        "try{Promise.resolve((function(){%s})()).then(say,function(e){say('error: '+e);});}catch(e){say('error: '+e);}})()" % code)
            self.void(self.web, "evaluateJavaScript:completionHandler:", self.text(code), None, argtypes=[c.c_void_p, c.c_void_p])
        elif "press" in step:
            self.script.note("press %s" % step["press"])
            self.later(lambda: self.act(step["press"]))      # as a click would: it may end in a question, so not from the timer
        elif "slow_connect" in step:                         # stand in for the minutes a password dialog can stay open
            controller, seconds = self.session.controller, float(step["slow_connect"])
            real = controller.call

            def slow(path, body=None, timeout=60):
                if path == "/api/switch" and body and body.get("on"):
                    time.sleep(seconds)
                return real(path, body, timeout)
            controller.call = slow
            self.script.note("the next Connect will take %g s longer" % seconds)
        elif step.get("window") == "close":
            self.void(self.window, "performClose:", None, argtypes=[c.c_void_p])
        elif step.get("window") == "show":
            self.show_window()
        elif step.get("menu") == "open":                     # returns when the menu closes, so not from the timer
            self.later(self.show_menu)
        elif step.get("item") == "click":                    # what a click on the menu-bar item does
            self.later(lambda: self.void(self.button, "performClick:", None, argtypes=[c.c_void_p]))
        elif step.get("panel") == "open":
            self.open_panel()
        elif step.get("panel") == "close":
            self.close_panel()
        elif "panel_js" in step:                             # what a click in the panel would do, with nobody to click
            self.panel_js(step["panel_js"])
        elif step.get("menu") == "close":
            self.void(self.menu, "cancelTracking")
        elif "answer" in step:
            self.void(self.app, "stopModalWithCode:", 1000 + int(step["answer"]), argtypes=[c.c_long])
        elif "shot" in step:
            self.script.note("shot %s: %s" % (step["shot"], self.shot(step["shot"], step["path"])))
        elif "quit" in step:
            self.later(lambda: self.session.request_quit(ask=step["quit"] != "now"))
        elif "state" in step:
            controller = self.session.controller
            self.script.note("state: %s; window visible: %s; url: %s; store: %s" % (
                core.headline(controller.snapshot if controller else None, self.session.menu_extra()),
                self.window_visible(), self.url_of(self.web), getattr(self, "store_id", "default")))

    def shot(self, what, path):
        """A picture of one of this app's own windows ("window", "question", "panel"), of the menu-bar item
        alone ("item"), or of the item with its open menu ("menu"). Nothing wider than that is captured."""
        c = self.c
        if what in ("window", "question", "panel"):
            window = (self.window if what == "window" else self.send(self.alert, "window") if what == "question" and self.alert
                      else self.send(self.panel_web, "window") if what == "panel" and self.panel_shown() else None)
            if not window:
                return "no such window"
            cmd = ["/usr/sbin/screencapture", "-x", "-o", "-l", str(self.send(window, "windowNumber", restype=c.c_long)), path]
        else:
            import platform
            if platform.machine() != "arm64":
                return "not on this processor"
            item = self.send(self.send(self.button, "window"), "frame", restype=Rect)
            screens = self.send(self.cls("NSScreen"), "screens")
            screen = self.send(self.send(screens, "objectAtIndex:", 0, argtypes=[c.c_ulong]), "frame", restype=Rect)
            top = int(screen.h - (item.y + item.h))
            width, height = int(item.w) + 12, int(item.h)
            if what == "menu":
                size = self.send(self.menu, "size", restype=Size)
                width, height = int(max(size.w, item.w)) + 12, int(item.h + size.h) + 10
            cmd = ["/usr/sbin/screencapture", "-x", "-R", "%d,%d,%d,%d" % (int(item.x) - 6, top, width, height), path]
            self.script.note("item at x=%d, %d from the top, %d wide" % (item.x, top, item.w))
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return "ok" if done.returncode == 0 else (done.stderr.strip() or "failed")

    # ------------------------------------------------------------------ the run
    def run(self):
        import signal
        c = self.c
        ctypes.cdll.LoadLibrary("/System/Library/Frameworks/WebKit.framework/WebKit")
        self.app = self.send(self.cls("NSApplication"), "sharedApplication")
        self.send(self.app, "setActivationPolicy:", 1 if self.session.background else 0, restype=c.c_bool, argtypes=[c.c_long])
        v, b = c.c_void_p, c.c_bool
        self.target = self.new_object("ETDesktopDelegate", {
            "menuAction:": (self.on_action, None, [v], b"v@:@"),
            "tick:": (self.on_tick, None, [v], b"v@:@"),
            "deferred:": (self.on_deferred, None, [v], b"v@:@"),
            "quitAction:": (self.on_quit, None, [v], b"v@:@"),
            "reloadAction:": (self.on_reload, None, [v], b"v@:@"),
            "showAction:": (self.on_show, None, [v], b"v@:@"),
            "panelAction:": (self.on_panel_click, None, [v], b"v@:@"),
            "popoverDidClose:": (self.on_panel_closed, None, [v], b"v@:@"),
            "willPowerOff:": (self.on_power_off, None, [v], b"v@:@"),
            "applicationShouldHandleReopen:hasVisibleWindows:": (self.on_reopen, b, [v, b], b"B@:@B"),
            "applicationShouldTerminate:": (self.on_should_terminate, c.c_ulong, [v], b"Q@:@"),
            "windowShouldClose:": (self.on_window_close, b, [v], b"B@:@"),
            "webView:decidePolicyForNavigationAction:decisionHandler:": (self.on_nav_action, None, [v, v, v], b"v@:@@@?"),
            "webView:decidePolicyForNavigationResponse:decisionHandler:": (self.on_nav_response, None, [v, v, v], b"v@:@@@?"),
            "webView:createWebViewWithConfiguration:forNavigationAction:windowFeatures:": (self.on_new_window, v, [v, v, v, v], b"@@:@@@@"),
            "webView:didFinishNavigation:": (self.on_loaded, None, [v, v], b"v@:@@"),
            "webView:didFailProvisionalNavigation:withError:": (self.on_load_failed, None, [v, v, v], b"v@:@@@"),
            "webView:didFailNavigation:withError:": (self.on_load_failed, None, [v, v, v], b"v@:@@@"),
            "webViewWebContentProcessDidTerminate:": (self.on_web_crashed, None, [v], b"v@:@"),
            "webView:runOpenPanelWithParameters:initiatedByFrame:completionHandler:": (self.on_open_panel, None, [v, v, v, v], b"v@:@@@@?"),
            "webView:runJavaScriptAlertPanelWithMessage:initiatedByFrame:completionHandler:": (self.on_js_alert, None, [v, v, v, v], b"v@:@@@@?"),
            "webView:runJavaScriptConfirmPanelWithMessage:initiatedByFrame:completionHandler:": (self.on_js_confirm, None, [v, v, v, v], b"v@:@@@@?"),
            "webView:navigationAction:didBecomeDownload:": (self.on_download_started, None, [v, v, v], b"v@:@@@"),
            "webView:navigationResponse:didBecomeDownload:": (self.on_download_started, None, [v, v, v], b"v@:@@@"),
            "download:decideDestinationUsingResponse:suggestedFilename:completionHandler:": (self.on_download_where, None, [v, v, v, v], b"v@:@@@@?"),
            "downloadDidFinish:": (self.on_download_done, None, [v], b"v@:@"),
            "download:didFailWithError:resumeData:": (self.on_download_failed, None, [v, v, v], b"v@:@@@"),
            "userContentController:didReceiveScriptMessage:": (self.on_script_message, None, [v, v], b"v@:@@"),
        })
        self.void(self.app, "setDelegate:", self.target, argtypes=[v])
        centre = self.send(self.send(self.cls("NSWorkspace"), "sharedWorkspace"), "notificationCenter")
        self.void(centre, "addObserver:selector:name:object:", self.target, self.sel("willPowerOff:"),
                  self.text("NSWorkspaceWillPowerOffNotification"), None, argtypes=[v, v, v, v])
        self.build_menus()
        self.create_item()
        self.build_panel()
        self.build_window()
        self.draw(core.desktop_menu(None))
        self.session.start()

        timer = self.send(self.cls("NSTimer"), "timerWithTimeInterval:target:selector:userInfo:repeats:", 0.5, self.target,
                          self.sel("tick:"), None, True, argtypes=[c.c_double, v, v, v, b])
        self.void(self.send(self.cls("NSRunLoop"), "currentRunLoop"), "addTimer:forMode:", timer,
                  self.text("kCFRunLoopCommonModes"), argtypes=[v, v])       # so it also runs while a menu or a question is open
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: self.stopping.set())
        self.void(self.app, "finishLaunching")
        if not self.session.background:
            self.show_window()
        mode = self.send(self.text("kCFRunLoopDefaultMode"), "retain")
        def turn(seconds):
            pool = self.new("NSAutoreleasePool")
            until = self.send(self.cls("NSDate"), "dateWithTimeIntervalSinceNow:", seconds, argtypes=[c.c_double])
            event = self.send(self.app, "nextEventMatchingMask:untilDate:inMode:dequeue:", 0xFFFFFFFFFFFFFFFF, until, mode, True,
                              argtypes=[c.c_ulonglong, v, v, b])
            if event:
                self.void(self.app, "sendEvent:", event, argtypes=[v])
            self.void(pool, "drain")

        while not self.done:
            turn(0.5)
        self.void(timer, "invalidate")
        self.void(self.window, "orderOut:", None, argtypes=[v])
        self.void(self.bar, "removeStatusItem:", self.item, argtypes=[v])
        self.show_page("")                                   # the page lets go of its open connections to the gateway,
        until = time.time() + 0.4                            # which then stops at once instead of waiting for them
        while time.time() < until:
            turn(0.1)
        self.session.shutdown()
        return 0


def main(background=False, started=None):
    shell = MacShell(background=background, started=started)
    if not shell.session.claim():
        log.info("already running: asked the first copy to show its window")
        return 0
    return shell.run()
