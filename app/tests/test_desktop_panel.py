# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The menu-bar panel: what it is told to draw, the feed it draws requests from, and the page itself.
Nothing here opens a window. The route is the real FastAPI app; the switch is in its sandbox."""
import json
import re
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "desktop"))

from extratunnel import switch  # noqa: E402
from extratunnel_desktop import core, panel  # noqa: E402

NOW = 1_800_000_000


def status(on=False, state="off", **more):
    surfaces = [{"id": "web", "name": "Browser chat sites", "label": "Sealed" if on else "Off", "state": "on" if on else "off"},
                {"id": "desktop", "name": "Desktop AI apps", "label": "Sealed (experimental)" if on else "Off", "state": "on" if on else "off"},
                {"id": "phones", "name": "Phones and tablets", "label": "Separate set-up", "state": "not covered"}]
    return {"on": on, "state": state, "surfaces": surfaces, "can_flip": True, "today": {"requests": 12, "kept": 30, "blocked": 1}, **more}


def snap(**kw):
    return {"reachable": True, "status": status(**kw), "error": None}


def event(n, age=0, **more):
    return {"n": n, "ts": NOW - age, "surface": "terminal", "app": "claude-code", "host": "api.anthropic.com", "verdict": "pass",
            "kept": 2, "by_type": {"NAME": 2}, **more}


# ---------------------------------------------------------------------------- what the panel is told
def test_the_panel_says_what_the_menu_says():
    for snapshot, extra, state, on in ((None, None, "Starting", False), (snap(), None, "Not connected", False),
                                       (snap(on=True, state="on"), None, "Connected", True),
                                       (snap(), {"failed": "port in use"}, "Could not start", False)):
        model = core.panel_model(snapshot, extra=extra, now=NOW)
        assert model["state"] == state == core.desktop_menu(snapshot, extra=extra)["state"]
        assert model["icon"] == core.desktop_menu(snapshot, extra=extra)["icon"] and model["on"] is on


def test_the_switch_can_be_flipped_only_when_there_is_something_to_flip():
    assert core.panel_model(None, now=NOW)["can_flip"] is False
    assert core.panel_model(snap(), now=NOW)["can_flip"] is True
    assert core.panel_model(snap(can_flip=False), now=NOW)["can_flip"] is False
    first_run = core.panel_model(dict(snap(), setup_needed=True), now=NOW)
    assert first_run["can_flip"] is False and first_run["setup"] is True and "account" in first_run["sub"]


def test_what_needs_you_is_named():
    st = status(on=True, state="needs you")
    st["surfaces"][0].update(state="needs you", label="Needs you")
    model = core.panel_model({"reachable": True, "status": st}, now=NOW)
    assert model["state"] == "Needs you" and model["icon"] == "alert" and "Browser chat sites" in model["sub"]


def test_surfaces_are_listed_without_phones_and_with_labels_that_fit():
    model = core.panel_model(snap(on=True, state="on"), now=NOW)
    assert [s["id"] for s in model["surfaces"]] == ["web", "desktop"]
    assert model["surfaces"][1] == {"id": "desktop", "name": "Desktop apps", "label": "Experimental", "state": "on"}
    assert core.short_label("Sealed") == "Sealed" and core.short_label("Sealing and blocking") == "Sealing and blocking"


def test_today_and_the_last_half_hour():
    feed = [event(1, age=29 * 60 + 30), event(2, age=61), event(3, age=5), event(4, age=1), event(5, age=31 * 60)]
    model = core.panel_model(snap(on=True, state="on"), activity=feed, now=NOW)
    assert model["today"] == {"requests": 12, "kept": 30, "blocked": 1}
    assert len(model["bins"]) == 30 and sum(model["bins"]) == 4          # the one from 31 minutes ago is off the end
    assert model["bins"][-1] == 2 and model["bins"][-2] == 1 and model["bins"][0] == 1


def test_a_request_reaches_the_panel_as_a_name_and_a_count_and_nothing_else():
    feed = [event(7, examples=[{"type": "NAME", "real": "Dana Whitfield", "sent": "Rohan Malhotra"}], receipt="r_1", user="u_1"),
            event(8, app=None, host="api.openai.com", kept=0), event(9, app=None, host=None, surface="extension", verdict="refused", kept=0)]
    model = core.panel_model(snap(on=True, state="on"), activity=feed, now=NOW)
    assert model["events"] == [{"n": 7, "ts": NOW, "who": "Claude Code", "kept": 2, "verdict": "sealed"},
                               {"n": 8, "ts": NOW, "who": "OpenAI", "kept": 0, "verdict": "sealed"},
                               {"n": 9, "ts": NOW, "who": "Browser", "kept": 0, "verdict": "stopped"}]
    assert model["last"] == 9 and "Dana" not in json.dumps(model) and "Rohan" not in json.dumps(model)


def test_the_panel_passes_on_what_went_wrong_and_what_only_the_app_knows():
    model = core.panel_model(snap(sandbox=True), busy="Connecting…", problem=core.CANCELLED, now=NOW,
                             extra={"login": True, "cli": False, "addon": True, "model": "Getting the names model: 40%", "adopted": "127.0.0.1:8787"})
    assert model["busy"] == "Connecting…" and model["problem"] == core.CANCELLED and model["sandbox"] is True
    assert (model["login"], model["cli"], model["addon"]) == (True, False, True)
    assert model["model"].startswith("Getting") and "127.0.0.1:8787" in model["notes"][0]
    assert core.panel_model(snap(), problem="The proxy setting could not be put back.", now=NOW)["problem"].startswith("Not done: ")
    json.dumps(model)                                                    # it is handed to the page as JSON


# ---------------------------------------------------------------------------- following the feed
class Session:
    def menu_extra(self):
        return {}


def controller(answers):
    calls = []

    def call(url, path, body, timeout):
        calls.append(path)
        if path == "/api/state":
            return 200, {"setup_needed": False}
        if path == "/api/phones":
            return 200, {"enabled": False, "listening": None, "devices": []}
        return answers.pop(0) if answers else (200, {"events": [], "last": 0})
    c = core.DesktopController("http://127.0.0.1:1", Session(), fetch=lambda url: snap(on=True, state="on"), call=call)
    return c, calls


def test_the_controller_adds_what_is_new_and_asks_only_for_what_it_has_not_seen():
    c, calls = controller([(200, {"events": [event(1), event(2)], "last": 2}), (200, {"events": [event(2), event(3)], "last": 3})])
    c.refresh()
    c.refresh_activity()
    assert [e["n"] for e in c.activity] == [1, 2, 3]
    assert [p for p in calls if "activity" in p] == ["/api/switch/activity?after=0", "/api/switch/activity?after=2"]
    assert [e["n"] for e in c.panel()["events"]] == [1, 2, 3]


def test_an_older_gateway_without_the_feed_is_asked_once():
    c, calls = controller([(404, {"error": "Not found"})])
    for _ in range(3):
        c.refresh_activity()
    assert len(calls) == 1 and c.activity == []


def test_a_broken_feed_does_not_take_the_state_with_it():
    def call(url, path, body, timeout):
        if path == "/api/state":
            return 200, {"setup_needed": False}
        raise OSError("connection reset")
    c = core.DesktopController("http://127.0.0.1:1", Session(), fetch=lambda url: snap(on=True, state="on"), call=call)
    assert c.refresh()["reachable"] is True and c.panel()["state"] == "Connected"


def test_the_feed_is_kept_short():
    c, _ = controller([(200, {"events": [event(n) for n in range(1, 201)], "last": 200}),
                       (200, {"events": [event(n) for n in range(201, 401)], "last": 400}),
                       (200, {"events": [event(n) for n in range(401, 451)], "last": 450})])
    for _ in range(3):
        c.refresh_activity()
    assert len(c.activity) == c.ACTIVITY_KEPT and c.activity[-1]["n"] == 450


# ---------------------------------------------------------------------------- the page
def test_the_page_carries_everything_it_needs_and_asks_the_network_for_nothing():
    page = panel.page()
    assert page.count("data:font/woff2;base64,") == 3
    without_fonts = re.sub(r"base64,[A-Za-z0-9+/=]+", "base64,", page)
    assert not re.search(r"https?://|//[a-z]|\bfetch\(|XMLHttpRequest|EventSource|WebSocket|<link|<img|src=", without_fonts)
    assert "ETPanel" in page and "etpanel" in page


def test_the_page_falls_back_to_the_system_typeface_when_the_files_are_missing(tmp_path):
    assert "@font-face" not in panel.page(tmp_path) and "ETPanel" in panel.page(tmp_path)


def test_everything_the_page_can_ask_for_is_something_the_app_does():
    asked = set(re.findall(r'data-do="([a-z]+)"', panel.PAGE)) | set(re.findall(r'more\.push\(\["([a-z]+)"', panel.PAGE))
    asked |= set(re.findall(r'action: "([a-z]+)"', panel.PAGE)) | set(re.findall(r'\? \["[^"]+", "([a-z]+)"\]', panel.PAGE))
    assert asked and asked <= set(panel.ACTIONS), asked - set(panel.ACTIONS)
    source = (ROOT / "desktop" / "extratunnel_desktop" / "core.py").read_text(encoding="utf-8")
    for action in set(panel.ACTIONS) - {"close"}:                       # "close" is the popover's own
        assert 'action == "%s"' % action in source, action


def test_the_page_uses_the_palette_of_the_web_app():
    css = (ROOT / "app" / "extratunnel" / "web" / "assets" / "app.css").read_text(encoding="utf-8")
    for colour in ("#09090a", "#f4f3ef", "#ff5a1f"):
        assert colour in panel.PAGE and colour in css.lower(), colour


# ---------------------------------------------------------------------------- the route the feed comes from
@pytest.fixture()
def sapp(home, monkeypatch, tmp_path):
    def refuse(args, **kw):
        raise AssertionError("a test tried to run a real command: %r" % (args,))
    monkeypatch.setattr(switch.subprocess, "run", refuse)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "user"))       # Windows finds the home folder here
    monkeypatch.setenv("EXTRATUNNEL_SWITCH_SYSTEM", "sandbox")
    (tmp_path / "user").mkdir()
    from extratunnel.server import create_app
    return create_app(allowed_hosts=["*"])


@pytest.fixture()
def admin(sapp):
    with TestClient(sapp) as c:
        c.headers.update({"X-ET": "1"})
        assert c.post("/api/auth/signup", json={"email": "owner@example.com", "name": "Owner", "password": "correct horse battery"}).status_code == 200
        yield c


def seal(client, text):
    token = client.post("/api/tokens", json={"name": "t", "profile": "chat"}).json()["token"]
    r = client.post("/api/x/seal", json={"text": text, "conversation": "panel"}, headers={"Authorization": "Bearer " + token})
    assert r.status_code == 200, r.text


def test_the_feed_gives_counts_and_names_and_never_a_value(sapp, admin, home):
    seal(admin, "Email john.doe@acme.com about SSN 123-45-6789")
    seal(admin, "Refactor the retry loop")
    body = admin.get("/api/switch/activity").json()
    first, second = [e["n"] for e in body["events"]]
    assert first < second == body["last"]
    assert all(set(e) == set(switch.ACTIVITY_FIELDS) for e in body["events"])
    assert body["events"][0]["kept"] >= 1 and body["events"][0]["verdict"] == "pass" and abs(body["events"][0]["ts"] - time.time()) < 60
    assert "john.doe" not in json.dumps(body) and "123-45-6789" not in json.dumps(body)
    assert [e["n"] for e in admin.get("/api/switch/activity?after=%d" % first).json()["events"]] == [second]
    assert admin.get("/api/switch/activity?after=%d" % second).json() == {"events": [], "last": second}
    assert admin.get("/api/switch/activity?after=nonsense").status_code == 200


def test_the_feed_is_for_this_computers_owner_or_someone_signed_in(sapp, admin, home):
    seal(admin, "Call Marcus Reyes on +1 415 555 0142")
    key = (home / "switch-local.key").read_text()
    here = TestClient(sapp, client=("127.0.0.1", 50000))
    assert here.get("/api/switch/activity").status_code == 401
    assert here.get("/api/switch/activity", headers={"X-ET-Local": "wrong"}).status_code == 401
    assert len(here.get("/api/switch/activity", headers={"X-ET-Local": key}).json()["events"]) == 1
    elsewhere = TestClient(sapp, client=("10.0.0.9", 50000))
    assert elsewhere.get("/api/switch/activity", headers={"X-ET-Local": key}).status_code == 401


def test_a_member_sees_only_their_own_requests(sapp, admin):
    seal(admin, "Email john.doe@acme.com")
    code = admin.post("/api/admin/invites", json={"email": "m@example.com"}).json()["code"]
    member = TestClient(sapp)
    member.headers.update({"X-ET": "1"})
    assert member.post("/api/auth/signup", json={"email": "m@example.com", "password": "another long pass", "invite": code}).status_code == 200
    assert member.get("/api/switch/activity").json() == {"events": [], "last": 0}
    seal(member, "Email jane.roe@acme.com")
    theirs = [e["n"] for e in member.get("/api/switch/activity").json()["events"]]
    everyones = [e["n"] for e in admin.get("/api/switch/activity").json()["events"]]
    assert len(theirs) == 1 and len(everyones) == 2 and everyones[1] == theirs[0]
