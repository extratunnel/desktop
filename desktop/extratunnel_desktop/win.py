# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Windows: the tray icon and the window.

The tray icon is made with Shell_NotifyIcon through ctypes (nothing to install, and smaller than pystray
with Pillow). The window is pywebview on top of the Edge WebView2 runtime, which Windows 11 has and
Windows 10 usually has. When the runtime or pywebview is missing the app still works: the tray icon is
there and "Open ExtraTunnel" opens the web app in the default browser.

Status on 24 November 2026: this file has never run on Windows. It imports cleanly everywhere, and
Tray and WinShell are tested with a stand-in for the Win32 calls (app/tests/test_desktop_win.py).
Win32 itself, the class that makes the real calls, is the part no test here can reach.

    Win32      the real calls: a hidden window, the notification icon, the pop-up menu, a message box
    Tray       what the icon does: which picture, what the menu holds, which click does what
    WinShell   the app: tray plus window, and what core.Session asks of a user interface
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import webbrowser
from pathlib import Path

from extratunnel import menubar

from . import core

log = logging.getLogger("extratunnel.desktop")

WM_NULL, WM_DESTROY, WM_CLOSE, WM_TIMER = 0x0000, 0x0002, 0x0010, 0x0113
WM_CONTEXTMENU, WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_RBUTTONUP = 0x007B, 0x0202, 0x0203, 0x0205
WM_TRAY = 0x8000 + 1                      # WM_APP + 1: what the icon sends its window
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 1, 2, 4
MF_STRING, MF_GRAYED, MF_CHECKED, MF_SEPARATOR = 0x0, 0x1, 0x8, 0x800
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x2, 0x80, 0x100
MB_OK, MB_OKCANCEL, MB_YESNOCANCEL, MB_ICONQUESTION, MB_SETFOREGROUND, MB_TOPMOST = 0x0, 0x1, 0x3, 0x20, 0x10000, 0x40000
IDOK, IDCANCEL, IDYES, IDNO = 1, 2, 6, 7
WEBVIEW2_CLIENT = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
MUTEX = "ExtraTunnelDesktopApp"           # the installer looks for this to know the app is running


# ---------------------------------------------------------------------------- the real Win32 calls
class Win32:
    def __init__(self):
        import ctypes
        from ctypes import wintypes as w
        self.c, self.w = ctypes, w
        u = self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        s = self.shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        k = self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        result, size_t, int_ = ctypes.c_ssize_t, ctypes.c_size_t, ctypes.c_int
        self.WNDPROC = ctypes.WINFUNCTYPE(result, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

        class WNDCLASS(ctypes.Structure):
            _fields_ = [("style", w.UINT), ("lpfnWndProc", self.WNDPROC), ("cbClsExtra", int_), ("cbWndExtra", int_),
                        ("hInstance", w.HINSTANCE), ("hIcon", w.HICON), ("hCursor", w.HANDLE), ("hbrBackground", w.HBRUSH),
                        ("lpszMenuName", w.LPCWSTR), ("lpszClassName", w.LPCWSTR)]

        class NOTIFYICONDATA(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("uFlags", w.UINT), ("uCallbackMessage", w.UINT),
                        ("hIcon", w.HICON), ("szTip", w.WCHAR * 128), ("dwState", w.DWORD), ("dwStateMask", w.DWORD),
                        ("szInfo", w.WCHAR * 256), ("uVersion", w.UINT), ("szInfoTitle", w.WCHAR * 64), ("dwInfoFlags", w.DWORD),
                        ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", w.HICON)]

        self.WNDCLASS, self.NOTIFYICONDATA = WNDCLASS, NOTIFYICONDATA
        for fn, restype, argtypes in (
                (u.DefWindowProcW, result, [w.HWND, w.UINT, w.WPARAM, w.LPARAM]),
                (u.RegisterClassW, w.ATOM, [ctypes.POINTER(WNDCLASS)]),
                (u.CreateWindowExW, w.HWND, [w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, int_, int_, int_, int_, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID]),
                (u.DestroyWindow, w.BOOL, [w.HWND]),
                (u.RegisterWindowMessageW, w.UINT, [w.LPCWSTR]),
                (u.SetTimer, size_t, [w.HWND, size_t, w.UINT, w.LPVOID]),
                (u.GetMessageW, int_, [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT]),
                (u.TranslateMessage, w.BOOL, [ctypes.POINTER(w.MSG)]),
                (u.DispatchMessageW, result, [ctypes.POINTER(w.MSG)]),
                (u.PostQuitMessage, None, [int_]),
                (u.PostMessageW, w.BOOL, [w.HWND, w.UINT, w.WPARAM, w.LPARAM]),
                (u.CreatePopupMenu, w.HMENU, []),
                (u.AppendMenuW, w.BOOL, [w.HMENU, w.UINT, size_t, w.LPCWSTR]),
                (u.TrackPopupMenu, w.BOOL, [w.HMENU, w.UINT, int_, int_, int_, w.HWND, w.LPVOID]),
                (u.DestroyMenu, w.BOOL, [w.HMENU]),
                (u.GetCursorPos, w.BOOL, [ctypes.POINTER(w.POINT)]),
                (u.SetForegroundWindow, w.BOOL, [w.HWND]),
                (u.CreateIconFromResourceEx, w.HICON, [ctypes.c_char_p, w.DWORD, w.BOOL, w.DWORD, int_, int_, w.UINT]),
                (u.LoadIconW, w.HICON, [w.HINSTANCE, w.LPVOID]),
                (u.MessageBoxW, int_, [w.HWND, w.LPCWSTR, w.LPCWSTR, w.UINT]),
                (s.Shell_NotifyIconW, w.BOOL, [w.DWORD, ctypes.POINTER(NOTIFYICONDATA)]),
                (s.SetCurrentProcessExplicitAppUserModelID, ctypes.c_long, [w.LPCWSTR]),
                (k.GetModuleHandleW, w.HMODULE, [w.LPCWSTR]),
                (k.CreateMutexW, w.HANDLE, [w.LPVOID, w.BOOL, w.LPCWSTR])):
            fn.restype, fn.argtypes = restype, argtypes
        self.handler, self.keep = None, []
        s.SetCurrentProcessExplicitAppUserModelID(core.BUNDLE_ID)
        self.mutex = k.CreateMutexW(None, False, MUTEX)

    def _proc(self, hwnd, msg, wparam, lparam):
        answer = None
        try:
            if self.handler is not None:
                answer = self.handler(msg, wparam, lparam)
        except Exception:
            log.exception("handling a window message failed")
        if msg == WM_DESTROY:
            self.user32.PostQuitMessage(0)
            return 0
        return self.user32.DefWindowProcW(hwnd, msg, wparam, lparam) if answer is None else answer

    def create_window(self, handler):
        """A window nobody sees. The icon sends its clicks here, and so does the timer."""
        self.handler = handler
        proc = self.WNDPROC(self._proc)
        self.keep.append(proc)
        instance = self.kernel32.GetModuleHandleW(None)
        klass = self.WNDCLASS()
        klass.lpfnWndProc, klass.hInstance, klass.lpszClassName = proc, instance, "ExtraTunnelTray"
        self.user32.RegisterClassW(self.c.byref(klass))
        return self.user32.CreateWindowExW(0, "ExtraTunnelTray", core.APP_NAME, 0, 0, 0, 0, 0, None, None, instance, None)

    def taskbar_created(self):
        return self.user32.RegisterWindowMessageW("TaskbarCreated")

    def make_icon(self, png, size):
        icon = self.user32.CreateIconFromResourceEx(png, len(png), True, 0x00030000, size, size, 0)
        return icon or self.user32.LoadIconW(None, 32512)              # the plain application icon, if all else fails

    def _data(self, hwnd, icon=None, tip=None):
        data = self.NOTIFYICONDATA()
        data.cbSize, data.hWnd, data.uID = self.c.sizeof(data), hwnd, 1
        data.uFlags, data.uCallbackMessage = NIF_MESSAGE, WM_TRAY
        if icon:
            data.uFlags |= NIF_ICON
            data.hIcon = icon
        if tip is not None:
            data.uFlags |= NIF_TIP
            data.szTip = tip[:127]
        return data

    def add_icon(self, hwnd, icon, tip):
        return bool(self.shell32.Shell_NotifyIconW(NIM_ADD, self.c.byref(self._data(hwnd, icon, tip))))

    def update_icon(self, hwnd, icon, tip):
        return bool(self.shell32.Shell_NotifyIconW(NIM_MODIFY, self.c.byref(self._data(hwnd, icon, tip))))

    def remove_icon(self, hwnd):
        return bool(self.shell32.Shell_NotifyIconW(NIM_DELETE, self.c.byref(self._data(hwnd))))

    def popup(self, hwnd, entries):
        """Show the menu at the pointer and wait. entries: (id, text, flags), or None for a line. Returns the id chosen, or 0."""
        menu = self.user32.CreatePopupMenu()
        for entry in entries:
            if entry is None:
                self.user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            else:
                self.user32.AppendMenuW(menu, entry[2], entry[0], entry[1])
        point = self.w.POINT()
        self.user32.GetCursorPos(self.c.byref(point))
        self.user32.SetForegroundWindow(hwnd)                           # or the menu stays open when you click away
        chosen = self.user32.TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD, point.x, point.y, 0, hwnd, None)
        self.user32.PostMessageW(hwnd, WM_NULL, 0, 0)
        self.user32.DestroyMenu(menu)
        return int(chosen)

    def set_timer(self, hwnd, milliseconds):
        self.user32.SetTimer(hwnd, 1, milliseconds, None)

    def post(self, hwnd, message):
        self.user32.PostMessageW(hwnd, message, 0, 0)

    def destroy(self, hwnd):
        self.user32.DestroyWindow(hwnd)

    def loop(self):
        message = self.w.MSG()
        while self.user32.GetMessageW(self.c.byref(message), None, 0, 0) > 0:
            self.user32.TranslateMessage(self.c.byref(message))
            self.user32.DispatchMessageW(self.c.byref(message))

    def message_box(self, text, title, flags):
        return self.user32.MessageBoxW(None, text, title, flags | MB_SETFOREGROUND | MB_TOPMOST)


# ---------------------------------------------------------------------------- what the icon does
def menu_entries(model):
    """The menu model as (entries for Win32.popup, {id: action})."""
    entries, actions = [], {}
    for number, entry in enumerate(model["items"], 1):
        if entry == "-":
            entries.append(None)
            continue
        flags = MF_STRING | (0 if entry["action"] else MF_GRAYED) | (MF_CHECKED if entry.get("checked") else 0)
        entries.append((number, entry["text"], flags))
        if entry["action"]:
            actions[number] = entry["action"]
    return entries, actions


class Tray:
    """model() gives the menu as data, act(name) runs one of its actions, tick() is called twice a second."""

    def __init__(self, api, model, act, tick=None, png=menubar.tray_png, size=32):
        self.api, self.model, self.act, self.tick, self.png, self.size = api, model, act, tick, png, size
        self.hwnd, self.icons, self.drawn, self.restart, self.closed = None, {}, None, None, False

    def icon(self, state):
        if state not in self.icons:
            self.icons[state] = self.api.make_icon(self.png(state, self.size), self.size)
        return self.icons[state]

    def start(self):
        self.hwnd = self.api.create_window(self.on_message)
        self.restart = self.api.taskbar_created()
        self.show()
        self.api.set_timer(self.hwnd, 500)

    def show(self):
        model = self.model()
        self.api.add_icon(self.hwnd, self.icon(model["icon"]), model["tooltip"])
        self.drawn = (model["icon"], model["tooltip"])

    def refresh(self):
        model = self.model()
        if (model["icon"], model["tooltip"]) != self.drawn:
            self.api.update_icon(self.hwnd, self.icon(model["icon"]), model["tooltip"])
            self.drawn = (model["icon"], model["tooltip"])

    def menu(self):
        entries, actions = menu_entries(self.model())
        chosen = self.api.popup(self.hwnd, entries)
        if chosen in actions:
            self.act(actions[chosen])

    def on_message(self, message, wparam, lparam):
        """Returns 0 when the message was ours, None to let Windows deal with it."""
        if message == WM_TRAY:
            event = lparam & 0xFFFF
            if event in (WM_RBUTTONUP, WM_CONTEXTMENU):
                self.menu()
            elif event in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                self.act("open")
            return 0
        if message == WM_TIMER:
            if self.tick:
                self.tick()
            if not self.closed:
                self.refresh()
            return 0
        if self.restart and message == self.restart:                   # Explorer started again: put the icon back
            self.show()
            return 0
        if message == WM_CLOSE:
            self.closed = True
            self.api.remove_icon(self.hwnd)
            self.api.destroy(self.hwnd)
            return 0
        return None

    def finish(self):
        """Take the icon away and end the loop. Safe from any thread."""
        if self.hwnd is not None and not self.closed:
            self.api.post(self.hwnd, WM_CLOSE)

    def run(self):
        self.start()
        self.api.loop()


# ---------------------------------------------------------------------------- is there a web view to use
def webview2_installed(registry=None):
    """True when the Edge WebView2 runtime is on this computer (per machine or per user)."""
    try:
        reg = registry
        if reg is None:
            import winreg as reg
    except ImportError:
        return False
    places = ((reg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\%s" % WEBVIEW2_CLIENT),
              (reg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\%s" % WEBVIEW2_CLIENT),
              (reg.HKEY_CURRENT_USER, r"Software\Microsoft\EdgeUpdate\Clients\%s" % WEBVIEW2_CLIENT))
    for root, path in places:
        try:
            with reg.OpenKey(root, path) as key:
                version = str(reg.QueryValueEx(key, "pv")[0])
        except OSError:
            continue
        if version and version != "0.0.0.0":
            return True
    return False


def storage_folder(environ=None, folder=None):
    """Where the web view keeps its sign-in. One per data folder, so a test set-up never shares the real one."""
    import hashlib

    from extratunnel.config import home
    environ = os.environ if environ is None else environ
    base = Path(environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / core.APP_NAME
    folder = Path(folder) if folder else home()
    if folder.resolve() == Path("~/.extratunnel").expanduser().resolve():
        return base / "WebView"
    return base / ("WebView-" + hashlib.sha256(str(folder.resolve()).encode()).hexdigest()[:10])


# ---------------------------------------------------------------------------- the app
class WinShell:
    def __init__(self, background=False, started=None, environ=None, api=None, webview=None, registry=None,
                 opener=webbrowser.open, session=None):
        self.environ = os.environ if environ is None else environ
        self.api, self.webview, self.registry, self.opener = api, webview, registry, opener
        self.session = session or core.Session(self, background=background, started=started, environ=self.environ)
        self.window, self.tray, self.url, self.done, self.opened = None, None, None, False, False

    # --- what core.Session asks of the user interface ------------------------------------------
    def show_window(self):
        if self.window is not None:
            self.window.show()
            self.window.restore()
        elif self.url:
            self.opener(self.url)
            self.opened = True

    def navigate(self, url):
        self.url = url
        if self.window is not None:
            self.window.load_url(url)
        elif not self.session.background and not self.opened:
            self.show_window()

    def failed(self, why):
        if self.window is not None:
            import html
            self.window.load_html(core.page("ExtraTunnel could not start", "%s<br><br>Right-click the ExtraTunnel icon near the clock "
                                            "and choose Try again. The logs are in<br><code>%s</code>" % (html.escape(why), html.escape(str(core.log_dir())))))
        else:
            self.tell("ExtraTunnel could not start", "%s\n\nThe logs are in %s" % (why, core.log_dir()))

    def ask(self, title, detail, buttons):
        """A message box cannot name its own buttons, so the text says what Yes and No mean."""
        if len(buttons) >= 3:
            text = "%s\n\n%s\n\nYes: %s\nNo: %s" % (title, detail, buttons[0], buttons[1])
            return {IDYES: 0, IDNO: 1}.get(self.api.message_box(text, core.APP_NAME, MB_YESNOCANCEL | MB_ICONQUESTION), 2)
        if len(buttons) == 2:
            text = "%s\n\n%s\n\nOK: %s" % (title, detail, buttons[0])
            return 0 if self.api.message_box(text, core.APP_NAME, MB_OKCANCEL | MB_ICONQUESTION) == IDOK else 1
        self.api.message_box("%s\n\n%s" % (title, detail), core.APP_NAME, MB_OK)
        return 0

    def tell(self, title, detail):
        self.ask(title, detail, ["OK"])

    def reveal(self, path, select=False):
        """Open a folder in Explorer, or (select) show it selected inside the folder that holds it."""
        if select:
            import subprocess
            subprocess.Popen(["explorer.exe", "/select,", str(path)])
        else:
            os.startfile(path)                              # noqa: only exists on Windows, only called there

    def finish(self):
        self.done = True
        if self.tray is not None:
            self.tray.finish()
        if self.window is not None:
            try:
                self.window.destroy()
            except Exception:
                log.exception("closing the window failed")

    # --- the pieces ------------------------------------------------------------------------------
    def window_mode(self):
        """"webview" when there is something to draw the window with, else "browser"."""
        if (self.environ.get("EXTRATUNNEL_DESKTOP_WINDOW") or "").lower() == "browser":
            return "browser"
        if self.webview is None:
            try:
                import webview
            except Exception as exc:                        # not installed, or its own parts are missing
                log.info("no built-in window (%s); the web app opens in the browser", exc)
                return "browser"
            self.webview = webview
        if not webview2_installed(self.registry):
            log.info("the WebView2 runtime is not installed; the web app opens in the browser")
            return "browser"
        return "webview"

    def model(self):
        controller = self.session.controller
        return controller.model() if controller is not None else core.desktop_menu(None)

    def act(self, action):
        controller = self.session.controller
        if controller is not None:
            controller.act(action)
        elif action == "quit":
            self.session.request_quit()

    def on_closing(self):
        """The window's close button hides it; the tunnel and the tray icon keep running."""
        if self.done:
            return True
        self.window.hide()
        return False

    def make_window(self):
        view = self.webview
        view.settings["ALLOW_DOWNLOADS"] = True
        self.window = view.create_window(core.APP_NAME, html=core.page("Starting ExtraTunnel…", "", moving=True), width=1180, height=800,
                                         min_size=(420, 560), hidden=self.session.background, background_color="#09090a", text_select=True)
        self.window.events.closing += self.on_closing
        return self.window

    def run(self):
        if self.api is None:
            self.api = Win32()
        self.tray = Tray(self.api, self.model, self.act, self.session.tick)
        mode = self.window_mode()
        self.session.start()
        if mode == "webview":
            tray_thread = threading.Thread(target=self.tray.run, name="tray", daemon=True)
            try:
                self.make_window()
                tray_thread.start()
                folder = storage_folder(self.environ, self.session.folder)
                folder.mkdir(parents=True, exist_ok=True)
                self.webview.start(gui="edgechromium", private_mode=False, storage_path=str(folder))    # until the window is destroyed
            except Exception:
                log.exception("the built-in window failed; carrying on with the browser")
                self.window = None
                if not tray_thread.is_alive() and not self.done:
                    tray_thread.start()
                if self.url and not self.done:
                    self.show_window()
                tray_thread.join()
            else:
                if not self.done:                           # the window went away by some other road
                    self.session.request_quit(ask=False)
                self.tray.finish()
                tray_thread.join(5)
        else:
            self.tray.run()                                 # until Quit
        self.session.shutdown()
        return 0


def main(background=False, started=None):
    shell = WinShell(background=background, started=started)
    if not shell.session.claim():
        log.info("already running: asked the first copy to show its window")
        return 0
    return shell.run()
