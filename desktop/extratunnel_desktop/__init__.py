# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The ExtraTunnel desktop app: the gateway as a child process, a window with the web app in it,
and an item in the menu bar (macOS) or the system tray (Windows).

    core.py     everything with no user interface in it: files, ports, the child process, one running
                copy at a time, what the menu says, the order things happen in when the app quits
    models.py   fetching the name model on first launch, with progress
    login.py    "Open at login": a LaunchAgent on macOS, a Run value on Windows
    mac.py      AppKit and WKWebView through ctypes (no PyObjC)
    win.py      the tray through ctypes, the window through pywebview (WebView2)
    smoke.py    start, sign up, read the switch, quit: the check the build runs on the frozen app
    __main__.py decides what this process is: the app, the gateway, a command, or a helper

How to build and install is in desktop/README.md.
"""
