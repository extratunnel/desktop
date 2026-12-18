# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Your apps: the AI tools a person said they use, and what ExtraTunnel does for each one today.

The first-run flow asks "Which do you use?" and keeps the answer here. Each choice maps onto what already exists:

    coding tools (Claude Code, Codex, Cursor, Gemini CLI)  -> the default way: their address setting points at
                                                             the gateway when the switch is on (switch.py)
    browser chat sites (ChatGPT, Claude, Gemini)            -> that site's sealing, which is off until chosen
                                                             (intercept/engine.py); it needs the certificate
    apps that call an AI API                                -> the same address setting, for SDKs that read it

Nothing here changes the computer by itself: choosing a chat site switches its sealing on (the switch makes
the certificate the next time it connects, and the operating system asks once), and the rest follows the switch.

The home screen and the desktop panel show each chosen app with one state:
    protected   private details are swapped before the request leaves
    watched     sent as written; ExtraTunnel notes it (Observe, or an app that cannot be sealed)
    needs you   one thing is left to do, with the line that does it
    off         nothing is done for it right now
    uncovered   ExtraTunnel cannot cover it yet, said plainly
"""
from __future__ import annotations

import sys
from pathlib import Path

SETTING = "apps"
PROTECTED, WATCHED, NEEDS, OFF, UNCOVERED = "protected", "watched", "needs you", "off", "uncovered"

# id, name, kind, how it is found on this computer, its letter mark
CATALOGUE = (
    {"id": "claude-code", "name": "Claude Code", "kind": "coding", "cmd": "claude", "mark": "C"},
    {"id": "codex", "name": "Codex", "kind": "coding", "cmd": "codex", "mark": "Cx"},
    {"id": "cursor", "name": "Cursor", "kind": "coding", "cmd": "cursor-agent", "app": "Cursor", "mark": "Cu"},
    {"id": "gemini-cli", "name": "Gemini CLI", "kind": "coding", "cmd": "gemini", "mark": "G"},
    {"id": "chatgpt", "name": "ChatGPT", "kind": "chat", "site": "chatgpt", "mark": "Ch"},
    {"id": "claude", "name": "Claude", "kind": "chat", "site": "claude", "mark": "Cl"},
    {"id": "gemini", "name": "Gemini", "kind": "chat", "site": "gemini", "mark": "Ge"},
    {"id": "sdk", "name": "Apps that call an AI API", "kind": "sdk", "mark": "{ }"},
)
BY_ID = {a["id"]: a for a in CATALOGUE}

# What each one gets today, said once, for the "Which do you use?" grid.
TODAY = {
    "claude-code": ("sealed", "Sealed: its address setting points at ExtraTunnel."),
    "codex": ("sealed", "Sealed once one line is added to its settings file."),
    "cursor": ("watched", "Watched only: Cursor sends everything through its own servers, so it cannot be sealed."),
    "gemini-cli": ("uncovered", "Not covered yet in the default way: it speaks Google's own format."),
    "chatgpt": ("sealed", "Sealed in the browser once you turn it on. Needs the certificate."),
    "claude": ("sealed", "Sealed in the browser once you turn it on. Needs the certificate."),
    "gemini": ("sealed", "Sealed in the browser once you turn it on. Needs the certificate."),
    "sdk": ("sealed", "Sealed when the app reads the standard address setting, as the OpenAI and Anthropic SDKs do."),
}


def _app_present(name):
    if sys.platform == "darwin":
        return any(Path(p).is_dir() for p in ("/Applications/%s.app" % name, str(Path.home() / "Applications" / ("%s.app" % name))))
    return False


def detect(find_tool=None):
    """The ids of the apps found on this computer. Chat sites cannot be seen from here, so they are not ticked for you."""
    if find_tool is None:
        from .switch import find_tool
    found = []
    for a in CATALOGUE:
        if a.get("cmd") and find_tool(a["cmd"]):
            found.append(a["id"])
        elif a.get("app") and _app_present(a["app"]):
            found.append(a["id"])
    return found


def read(store):
    saved = store.get_setting(SETTING) or {}
    chosen = [i for i in (saved.get("chosen") or []) if i in BY_ID]
    return {"chosen": chosen, "done": bool(saved.get("done")), "asked": "chosen" in saved}


def write(store, chosen=None, done=None):
    saved = dict(store.get_setting(SETTING) or {})
    if chosen is not None:
        if not isinstance(chosen, list) or any(not isinstance(i, str) for i in chosen):
            raise ValueError("Send the apps as a list of ids.")
        unknown = [i for i in chosen if i not in BY_ID]
        if unknown:
            raise ValueError("Unknown app %r. Known: %s." % (unknown[0], ", ".join(BY_ID)))
        saved["chosen"] = [a["id"] for a in CATALOGUE if a["id"] in chosen]
    if done is not None:
        saved["done"] = bool(done)
    store.set_setting(SETTING, saved)
    return read(store)


def _signed_in_parts():
    """The chat sites whose signed-in use is a separate part that is switched on by itself (intercept/sites.py)."""
    try:
        from .intercept import sites as sites_mod
    except ImportError:
        return set()
    return {name for name, entry in sites_mod.SITES.items() if entry.get("signed_in")}


def plan(chosen, sites_now=None, certificate=None, signed_in_now=None):
    """What a choice switches on. Returns {"sites": {site: on}, "signed_in": {site: on}, "certificate": bool,
    "lines": [...]} where `sites` holds only the chat sites whose sealing changes, `signed_in` the signed-in parts
    that change (choosing a site means the person's own use of it, and most people are signed in, so the part
    follows the choice even when the site itself was already on), and `certificate` says the operating system
    will ask for a password once because a chat site needs the certificate and there is none trusted yet."""
    sites_now, signed_in_now = sites_now or {}, signed_in_now or {}
    chosen = set(chosen or [])
    sites, signed_in, parts = {}, {}, _signed_in_parts()
    for a in CATALOGUE:
        if a["kind"] == "chat":
            want = a["id"] in chosen
            if bool(sites_now.get(a["site"])) != want:
                sites[a["site"]] = want
            if a["site"] in parts and bool(signed_in_now.get(a["site"])) != want:
                signed_in[a["site"]] = want
    any_site = any(BY_ID[i]["kind"] == "chat" for i in chosen)
    trusted = isinstance(certificate, dict) and certificate.get("trusted") is True
    lines = []
    coding = [BY_ID[i]["name"] for i in BY_ID if i in chosen and BY_ID[i]["kind"] in ("coding", "sdk")]
    if coding:
        lines.append("Coding tools and apps get ExtraTunnel's address in their settings when you turn it on.")
    if any_site:
        lines.append("Chat websites need ExtraTunnel's certificate, so your computer asks for your password once.")
    return {"sites": sites, "signed_in": signed_in, "certificate": any_site and not trusted, "lines": lines}


def _tool(status, cmd):
    term = next((x for x in status.get("surfaces") or [] if x.get("id") == "terminal"), {})
    return next((t for t in term.get("tools") or [] if t.get("cmd") == cmd), None), term


def _surface(status, sid):
    return next((x for x in status.get("surfaces") or [] if x.get("id") == sid), {})


def _todo(steps, name):
    for step in steps or []:
        if step.get("copy"):
            return {"text": step.get("text") or "One line to add", "copy": step["copy"]}
    return None


# What stays outside the seal even when an app is marked Protected, said once on its tile (the table in
# docs/beta-test-report.md, "Per-provider edge cases", says the same).
CAVEATS = {
    "chatgpt": "Files and pictures you attach are stopped, not sealed. Voice chats are not seen by ExtraTunnel. "
               "The ChatGPT desktop app is not checked yet.",
    "claude": "Sealing for signed-in Claude is not checked on the real site yet. Files you attach are stopped, not sealed. "
              "The Claude desktop app is not checked yet.",
    "gemini": "Sealing for signed-in Gemini is not checked on the real site yet. Files you attach in Gemini are not sealed.",
    "claude-code": "A terminal that was open before ExtraTunnel turned on keeps going straight to Anthropic: open a new one.",
    "codex": "Checked with an API key. Signed in with ChatGPT, Codex talks to chatgpt.com instead.",
    "sdk": "Azure OpenAI, OpenRouter and Google's own Gemini SDK use their own addresses and are not sealed. "
           "An app that was open before ExtraTunnel turned on needs a restart.",
}


def _reload_line(name):
    return "Reload or restart your browser so %s goes through ExtraTunnel." % name


def one(app, status, detected=()):
    """One app's state from the switch's picture of this computer."""
    on = bool(status.get("on"))
    observe = (status.get("stance") or {}).get("id") == "observe"
    out = {"id": app["id"], "name": app["name"], "kind": app["kind"], "mark": app["mark"], "detected": app["id"] in detected,
           "today": TODAY[app["id"]][0], "todo": None, "hint": None, "caveat": None}
    if app["kind"] == "chat":
        sites = (status.get("intercept") or {}).get("sites") or {}
        running = bool((status.get("intercept") or {}).get("running"))
        if not sites.get(app["site"]):
            out.update(state=OFF, sentence="Sealing on %s in the browser is off. Turn it on to have what you type there sealed." % app["name"])
        elif not on:
            out.update(state=OFF, sentence="Sealing is chosen for %s. It starts when ExtraTunnel is on." % app["name"])
        elif running:
            page = ((status.get("intercept") or {}).get("pages") or {}).get(app["site"]) or {}
            if page.get("signed_in") is False:
                out.update(state=NEEDS, sentence="Signed in to %s, your messages are sent unsealed: its signed-in part is off. "
                           "Turn it on." % app["name"])
                out["todo"] = {"text": "Turn on sealing for a signed-in %s" % app["name"],
                               "copy": "extratunnel switch sites --signed-in %s" % app["site"]}
            else:
                out.update(state=PROTECTED, sentence="What you type into %s in the browser is sealed before it is sent (experimental)." % app["name"])
                if page.get("nothing_arrived") or (status.get("pac_refresh") or {}).get("stale"):
                    out["hint"] = _reload_line(app["name"])
                elif page.get("let_through") and page.get("page_fresh") is False:
                    out["hint"] = "Reload the %s page so what you type there is sealed." % app["name"]
        else:
            out.update(state=NEEDS, sentence="Sealing is chosen for %s, but the certificate is not in use yet. Turn ExtraTunnel off and on "
                       "once; your computer asks for your password." % app["name"])
    elif app["kind"] == "sdk":
        s = _surface(status, "sdk")
        if not on:
            out.update(state=OFF, sentence="Apps that call an AI API send their requests straight to the provider while ExtraTunnel is off.")
        elif s.get("state") == "on":
            out.update(state=PROTECTED, sentence="Sealed when the app reads the standard address setting, as the OpenAI and Anthropic SDKs, "
                       "LangChain and LiteLLM do.")
        else:
            out.update(state=NEEDS, sentence="The address setting is not in place right now. Turn ExtraTunnel off and on again.")
    else:
        tool, term = _tool(status, app["cmd"])
        if not on:
            out.update(state=OFF, sentence="%s talks straight to its provider while ExtraTunnel is off." % app["name"])
        elif app["id"] == "cursor":
            watched = _surface(status, "everything").get("state") == "on"
            out.update(state=WATCHED if watched else UNCOVERED,
                       sentence="Cursor sends everything through its own servers, so it cannot be sealed. "
                       + ("ExtraTunnel notes its AI connections." if watched else "Right now nothing notes its connections either."))
        elif tool is None:
            if term.get("state") == "on":
                out.update(state=PROTECTED, sentence="Not found on this computer yet. Once installed it follows the address setting.")
            else:
                out.update(state=NEEDS, sentence="The address setting for coding tools is not in place yet.")
                out["todo"] = _todo(term.get("steps"), app["name"])
        elif tool.get("state") == "on" and tool.get("label") in ("Sealed", "On"):
            out.update(state=PROTECTED, sentence="%s goes through ExtraTunnel. Its own sign-in or key is passed through." % app["name"])
        elif tool.get("state") == "needs you":
            out.update(state=NEEDS, sentence=tool.get("sentence") or "One thing is left to do.")
            out["todo"] = _todo(tool.get("steps"), app["name"])
        elif tool.get("label") == "Blocked":
            out.update(state=WATCHED, sentence=tool.get("sentence") or "It cannot be sealed, so it is stopped.")
        else:
            out.update(state=UNCOVERED, sentence=tool.get("sentence") or "Not covered yet.")
    if observe and out["state"] == PROTECTED:
        out.update(state=WATCHED, sentence=out["sentence"] + " Observe mode: requests are sent as written, and receipts note what "
                   "would have been swapped.")
    if out["state"] in (PROTECTED, WATCHED) and on and CAVEATS.get(app["id"]):
        out["caveat"] = CAVEATS[app["id"]]
    out["label"] = {PROTECTED: "Protected", WATCHED: "Watched only", NEEDS: "Needs you", OFF: "Off", UNCOVERED: "Not covered yet"}[out["state"]]
    return out


def view(store, status, detected=None):
    """Every app in the catalogue with its state, the chosen ones first. `detected` defaults to a fresh look."""
    found = detect() if detected is None else list(detected)
    saved = read(store)
    chosen = saved["chosen"] if saved["asked"] else found
    apps = [dict(one(a, status, found), chosen=a["id"] in chosen) for a in CATALOGUE]
    todo = [{"app": a["name"], **a["todo"]} for a in apps if a["chosen"] and a["todo"]]
    return {"apps": apps, "chosen": chosen, "detected": found, "done": saved["done"], "todo": todo}
