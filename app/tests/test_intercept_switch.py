# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Connect and Disconnect through the Switch, in interception mode. The machine is a SandboxSystem (a JSON
file); a guard fixture makes any stray real command fail the test instead of running."""
import json
import os
import stat

import pytest
from fastapi.testclient import TestClient

from extratunnel import cli, intercept, switch
from extratunnel.guard import system as guard_system
from extratunnel.intercept import ca, engine
from extratunnel.store import Store

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
# They also connect tools the intercept way, which is an admin's opt-in, not the default (tests/test_default_way.py).
pytestmark = pytest.mark.usefixtures("enforce", "intercept_way")


GW = "http://127.0.0.1:8787"
PROXY = "http://127.0.0.1:8788"


@pytest.fixture(autouse=True)
def nothing_real(monkeypatch, home, tmp_path):
    def refuse(args, **kw):
        if args[:2] == ["security", "find-certificate"]:
            raise OSError("not in tests")
        raise AssertionError("a test tried to run a real command: %r" % (args,))
    monkeypatch.setattr(switch.subprocess, "run", refuse)
    monkeypatch.setattr(guard_system.subprocess, "run", refuse)
    monkeypatch.setattr(ca.subprocess, "run", refuse)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "user"))       # Windows finds the home folder here
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.setenv("EXTRATUNNEL_SWITCH_SYSTEM", "sandbox")
    monkeypatch.setattr(switch, "find_tool", lambda cmd: None)
    (tmp_path / "user").mkdir()


@pytest.fixture()
def sw(home):
    store = Store()
    store.run("INSERT INTO users(id,email,name,pw,role,created) VALUES('u_admin','owner@example.com','Owner','x','admin',1)")
    return switch.Switch(store, system=switch.SandboxSystem(), live=switch.Live(server=True, guard_running=True, intercept=True))


def surface(status, sid):
    return next(s for s in status["surfaces"] if s["id"] == sid)


def test_connect_makes_the_certificate_trusts_it_and_sends_tools_through_the_tunnel(sw, home):
    plan = sw.turn_on(GW, "u_admin", dry_run=True)
    assert not (home / "intercept-ca.pem").exists() and sw.system.load() == {}                  # a dry run changes nothing at all
    what = [p["what"] for p in plan["plan"]]
    assert any(w.startswith("Create the ExtraTunnel certificate") for w in what) and any("asks for your password once" in w for w in what)

    result = sw.turn_on(GW, "u_admin")
    assert result["ok"] and "Certificate created in %s" % home in result["changed"] and "Certificate trusted for your user" in result["changed"]
    machine = sw.system.load()
    assert machine["env"] == {"HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY, "NO_PROXY": "localhost,127.0.0.1,::1", "NODE_USE_ENV_PROXY": "1",
                              "NODE_EXTRA_CA_CERTS": str(home / "intercept-ca-extra.pem"), "SSL_CERT_FILE": str(home / "intercept-ca-bundle.pem"),
                              "REQUESTS_CA_BUNDLE": str(home / "intercept-ca-bundle.pem"), "CURL_CA_BUNDLE": str(home / "intercept-ca-bundle.pem")}
    assert not any(k in machine["env"] for k in switch.BASE_VARS + ("GIT_SSL_CAINFO",))           # no per-tool address, and git is left alone
    assert machine["pac"] == {"url": GW + "/proxy.pac", "enabled": True} and len(machine["trusted"]) == 1
    assert stat.S_IMODE(os.stat(home / "intercept-ca.key").st_mode) == (0o600 if os.name != "nt" else 0o666)
    assert "export HTTPS_PROXY='%s'" % PROXY in (home / "env.sh").read_text() and "ANTHROPIC_BASE_URL" not in (home / "env.sh").read_text()
    assert engine.read_settings(sw.store)["on"] is True
    setting = sw.store.get_setting("switch")
    assert setting["mode"] == "intercept" and setting["vars"] == list(switch.INTERCEPT_VARS)
    kinds = [e["kind"] for e in sw.store.all("SELECT kind FROM events ORDER BY id")]
    assert "certificate_created" in kinds and "certificate_trusted" in kinds and kinds[-1] == "switch_on"


def test_status_gains_certificate_and_intercept_and_new_sentences(sw):
    off = sw.status(GW)
    assert off["mode"] is None and off["certificate"]["created"] is False and off["certificate"]["state"] == "needs you"
    assert off["intercept"]["on"] is False and off["intercept"]["requests"]["sealed"] == 0
    sw.turn_on(GW, "u_admin")
    sw.live.intercept = True
    st = sw.status(GW)
    cert, icpt = st["certificate"], st["intercept"]
    assert st["mode"] == "intercept" and cert["created"] and cert["trusted"] is True and cert["state"] == "on" and cert["expires_days"] >= 728
    assert len(cert["fingerprint"]) == 95 and cert["covers_all"] and "api.anthropic.com" in cert["limited_to"] and "key" not in cert.get("path", "")
    assert set(icpt) >= {"on", "running", "requests", "hosts", "last_error", "sites", "learn"} and icpt["on"] is True
    assert set(icpt["hosts"]) == {"sealed", "passed", "refused"}
    term, sdk, desktop = surface(st, "terminal"), surface(st, "sdk"), surface(st, "desktop")
    assert "ANTHROPIC_BASE_URL" not in term["sentence"] and "did not start the part that opens traffic" in term["sentence"]
    assert "does not do" not in desktop["sentence"] and "experimental and switched off" in desktop["sentence"]
    assert "pin certificates" in st["not_covered"] and "Firefox" in st["not_covered"]
    # no interceptor is running inside this test, and the status says so instead of claiming to seal
    assert icpt["running"] is False and term["state"] == "needs you" and sdk["state"] == "needs you" and "fail" in term["sentence"]


def test_status_when_it_is_really_running(sw, monkeypatch):
    sw.turn_on(GW, "u_admin")
    cert, info = intercept.status(sw.store, sw.system.trust_store())
    info.update(running=True, requests={"sealed": 12, "passed": 30, "refused": 2})
    monkeypatch.setattr(sw, "_intercept_now", lambda: (cert, info))
    monkeypatch.setattr(switch, "find_tool", lambda cmd: "/usr/local/bin/" + cmd)
    st = sw.status(GW)
    term, sdk, everything = surface(st, "terminal"), surface(st, "sdk"), surface(st, "everything")
    assert (sdk["state"], sdk["label"]) == ("on", "Sealed") and "whatever address is written in its code" in sdk["sentence"]
    assert (everything["state"], everything["label"]) == ("on", "Sealing and blocking") and "12 sealed, 30 passed unread, 2 refused" in everything["sentence"]
    tools = {t["cmd"]: t for t in term["tools"]}
    assert "HTTPS_PROXY" in term["sentence"] and "no tool needs its own setting" in term["sentence"]
    assert tools["claude"]["state"] == "on" and "NODE_EXTRA_CA_CERTS" in tools["claude"]["sentence"]
    assert tools["codex"]["state"] == "needs you" and tools["codex"]["label"] == "Check once" and tools["cursor-agent"]["label"] == "Blocked"
    assert term["label"] == "Partly covered" and "Codex" in term["sentence"]
    # the certificate stops being trusted (someone removed it by hand): the status asks for the one step
    sw.system.save(trusted=[])
    sw._cache.clear()
    cert2, _ = intercept.status(sw.store, sw.system.trust_store())
    monkeypatch.setattr(sw, "_intercept_now", lambda: (cert2, info))
    st = sw.status(GW)
    assert st["certificate"]["state"] == "needs you" and st["certificate"]["steps"] and st["state"] == "needs you" and "the certificate" in st["sub"]
    assert surface(st, "everything")["state"] == "needs you" and surface(st, "everything")["steps"]
    # with a chat-site adapter on and trusted, the browser and the desktop app say so, marked experimental
    sw.system.trust_store().install(intercept.authority().cert_path)
    cert3, _ = intercept.status(sw.store, sw.system.trust_store())
    info["sites"] = {"chatgpt": False, "claude": True, "gemini": False}
    monkeypatch.setattr(sw, "_intercept_now", lambda: (cert3, info))
    st = sw.status(GW)
    assert surface(st, "browser")["label"] == "Sealed (experimental)" and "Claude" in surface(st, "browser")["sentence"]
    assert surface(st, "desktop")["label"] == "Sealed (experimental)"


def test_disconnect_undoes_everything_exactly_and_keeps_the_certificate(sw, home):
    sw.system.save(env={"SSL_CERT_FILE": "/etc/corp/roots.pem", "NO_PROXY": "intranet.corp"}, pac={"url": "http://corp/wpad.dat", "enabled": True})
    before = sw.system.load()
    sw.turn_on(GW, "u_admin")
    assert sw.system.load()["env"]["NO_PROXY"] == "localhost,127.0.0.1,::1,intranet.corp"      # what was there is kept alongside
    off = sw.turn_off("u_admin")
    assert "AI traffic is no longer opened on this device" in off["changed"] and any("remove-certificate" in n for n in off["notes"])
    after = sw.system.load()
    assert after["env"] == before["env"] and after["pac"] == before["pac"]
    assert engine.read_settings(sw.store)["on"] is False and not (home / "env.sh").exists() and not (home / "switch-state.json").exists()
    assert (home / "intercept-ca.pem").exists() and len(after["trusted"]) == 1                      # trust is a separate, explicit action
    fp = intercept.authority().fingerprints()
    sw.turn_on(GW, "u_admin")
    assert intercept.authority().fingerprints() == fp                                             # the second Connect reuses it: no new prompt
    assert "Certificate trusted for your user" not in sw.turn_on(GW, "u_admin")["changed"]


def test_a_company_root_named_by_the_environment_stays_trusted(sw, home, tmp_path):
    corp = ca.Authority(tmp_path / "corp")
    corp.folder.mkdir()
    corp.create(["corp.example"])
    sw.system.save(env={"REQUESTS_CA_BUNDLE": str(corp.cert_path), "NODE_EXTRA_CA_CERTS": str(corp.cert_path)})
    sw.turn_on(GW, "u_admin")
    block = corp.cert_path.read_bytes().strip()
    assert block in (home / "intercept-ca-bundle.pem").read_bytes() and block in (home / "intercept-ca-extra.pem").read_bytes()
    sw.turn_off("u_admin")
    assert sw.system.load()["env"] == {"REQUESTS_CA_BUNDLE": str(corp.cert_path), "NODE_EXTRA_CA_CERTS": str(corp.cert_path)}


def test_cancelling_the_password_dialog_leaves_nothing_half_on(sw, home):
    sw.system.save(fail_trust=True)
    with pytest.raises(switch.SwitchError, match="cancelled.*Nothing is left half on"):
        sw.turn_on(GW, "u_admin")
    machine = sw.system.load()
    assert not machine.get("env") and not machine.get("trusted") and not machine.get("pac", {}).get("enabled")
    assert engine.read_settings(sw.store)["on"] is False and not sw.setting().get("on") and not (home / "switch-state.json").exists()
    assert sw.status(GW)["certificate"]["state"] == "needs you"


def test_remove_certificate_is_separate_and_refused_while_on(sw, home):
    assert sw.remove_certificate()["notes"] == ["There is no ExtraTunnel certificate on this computer."]
    sw.turn_on(GW, "u_admin")
    with pytest.raises(switch.SwitchError, match="Turn the switch off first"):
        sw.remove_certificate()
    sw.turn_off("u_admin")
    plan = sw.remove_certificate(dry_run=True)
    assert plan["dry_run"] and (home / "intercept-ca.key").exists() and "untrust-certificate" in json.dumps(plan["plan"])
    done = sw.remove_certificate("u_admin")
    assert done["changed"] == ["Certificate no longer trusted", "Certificate and key deleted"]
    assert not (home / "intercept-ca.key").exists() and not (home / "intercept-ca.pem").exists() and sw.system.load()["trusted"] == []
    assert (home / "intercept-ca-bundle.pem").exists()                 # still a bundle of public roots, for terminals that are still open
    old = sw.status(GW)["certificate"]
    assert old["created"] is False
    sw.turn_on(GW, "u_admin")                                          # the next Connect makes a new one
    assert sw.status(GW)["certificate"]["created"] is True


def test_fallbacks_keep_the_base_url_way_working(sw, home):
    sw.turn_on(GW, "u_admin", mode="gateway")                           # asked for explicitly
    env = sw.system.load()["env"]
    assert set(env) == set(switch.BASE_VARS) and not (home / "intercept-ca.pem").exists() and engine.read_settings(sw.store)["on"] is False
    assert sw.status(GW)["mode"] == "gateway" and "ANTHROPIC_BASE_URL" in surface(sw.status(GW), "terminal")["sentence"]
    assert sw.way() == "gateway"                                        # a way asked for by name is the one kept for next time
    sw.turn_on(GW, "u_admin")
    assert set(sw.system.load()["env"]) == set(switch.BASE_VARS)
    sw.turn_on(GW, "u_admin", mode="intercept")                         # switching over drops the old variables and puts nothing back wrong
    env = sw.system.load()["env"]
    assert "HTTPS_PROXY" in env and not any(k in env for k in switch.BASE_VARS) and sw.way() == "intercept"
    sw.turn_off("u_admin")
    assert not sw.system.load().get("env")
    # a server that cannot open traffic (no interceptor): "auto" quietly uses the old way, "intercept" says why not
    sw.live = switch.Live(server=True, guard_running=True, intercept=False)
    with pytest.raises(switch.SwitchError, match="cannot open AI traffic"):
        sw.turn_on(GW, "u_admin", mode="intercept")
    sw.turn_on(GW, "u_admin")
    assert set(sw.system.load()["env"]) == set(switch.BASE_VARS)
    sw.turn_off("u_admin")
    # a terminal proxy that something else set is left alone; terminals then get the gateway address, the rest is still opened
    sw.live = switch.Live(server=True, guard_running=True, intercept=True)
    sw.system.save(env={"HTTPS_PROXY": "http://corp-proxy:3128"})
    result = sw.turn_on(GW, "u_admin")
    env = sw.system.load()["env"]
    assert env["HTTPS_PROXY"] == "http://corp-proxy:3128" and "ANTHROPIC_BASE_URL" in env and any("already sends terminals" in n for n in result["notes"])
    assert engine.read_settings(sw.store)["on"] is True
    with pytest.raises(switch.SwitchError):
        sw.turn_on(GW, "u_admin", mode="nonsense")


def test_trust_stores_per_platform_and_the_environment_is_scrubbed(home):
    assert isinstance(switch.MacSystem().trust_store(), ca.MacTrust) and isinstance(switch.WindowsSystem().trust_store(), ca.WindowsTrust)
    assert switch.LinuxSystem().trust_store().manual
    home.mkdir(parents=True, exist_ok=True)
    (home / switch.STATE_FILE).write_text(json.dumps({"set": {"HTTPS_PROXY": PROXY}}))
    env = {"HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY, "NODE_USE_ENV_PROXY": "1", "PATH": "/bin"}
    switch.scrub_own_environment(env)
    assert env == {"PATH": "/bin"}                                      # the server never sends its own calls back through itself


# ---------------------------------------------------------------------------- over HTTP and from the command line
@pytest.fixture()
def admin(home, monkeypatch):
    from extratunnel.server import create_app
    app = create_app(allowed_hosts=["*"])
    real = switch.live_from_ctx

    def live(ctx, client=None):
        out = real(ctx, client)
        out.guard_running, out.intercept = True, True
        return out
    monkeypatch.setattr(switch, "live_from_ctx", live)
    with TestClient(app) as c:
        c.headers.update({"X-ET": "1"})
        assert c.post("/api/auth/signup", json={"email": "owner@example.com", "name": "Owner", "password": "correct horse battery"}).status_code == 200
        c.app_ = app
        yield c


def test_routes(admin, home):
    app = admin.app_
    paths = [getattr(r, "path", "") for r in app.router.routes]
    assert paths.index("/api/intercept") < paths.index("/{path:path}") and "/api/switch/remove-certificate" in paths
    intercept.register(app, app.state.ctx)                               # calling it again (from create_app, say) is harmless
    assert [getattr(r, "path", "") for r in app.router.routes].count("/api/intercept/table") == 1
    assert TestClient(app).get("/api/intercept").status_code == 401
    assert TestClient(app).post("/api/intercept", json={"learn": True}, headers={"X-ET": "1"}).status_code == 401

    body = admin.get("/api/switch").json()
    assert body["certificate"]["created"] is False and body["intercept"]["on"] is False
    r = admin.post("/api/switch", json={"on": True})
    assert r.status_code == 200, r.text
    st = r.json()["status"]
    assert st["mode"] == "intercept" and st["certificate"]["trusted"] is True and st["intercept"]["on"] is True
    assert app.state.switch.system.load()["env"]["HTTPS_PROXY"].startswith("http://127.0.0.1:")

    got = admin.get("/api/intercept").json()
    assert got["certificate"]["fingerprint"] == st["certificate"]["fingerprint"] and got["intercept"]["sites"] == {"chatgpt": False, "claude": False, "gemini": False}   # every site is off until switched on
    assert "BEGIN CERTIFICATE" in admin.get("/api/intercept/ca.pem").text and "PRIVATE" not in admin.get("/api/intercept/ca.pem").text
    table = admin.get("/api/intercept/table").json()
    assert {"Anthropic API", "OpenAI API", "Google Gemini API"} <= {e["name"] for e in table["api"]} and len(table["sites"]) == 3
    assert any("Bedrock" in e["name"] for e in table["not_sealed"]) and all(s["verify"] for s in table["sites"])

    r = admin.post("/api/intercept", json={"sites": {"claude": True}, "learn": True})
    assert r.json()["intercept"]["sites"]["claude"] is True and r.json()["intercept"]["learn"] is True
    assert admin.post("/api/intercept", json={"sites": {"bing": True}}).status_code == 400
    assert admin.get("/api/intercept/learn").json()["summary"]["endpoints"] == 0
    assert admin.delete("/api/intercept/learn").json() == {"ok": True}

    r = admin.post("/api/switch/remove-certificate", json={})
    assert r.status_code == 409 and "Turn the switch off first" in r.json()["error"]
    assert admin.post("/api/intercept/certificate", json={"action": "remove"}).status_code == 409
    paused = admin.post("/api/switch", json={"on": False}).json()                         # Disconnect: sealing stops, and off means off
    assert paused["paused"] is True and paused["status"]["intercept"]["on"] is False and paused["status"]["paused"] is True
    assert "HTTPS_PROXY" not in app.state.switch.system.load()["env"]                     # nothing is left sending every program's traffic here
    r = admin.post("/api/switch/remove-certificate", json={})
    assert r.status_code == 409 and "still set up" in r.json()["error"]
    again = admin.post("/api/switch", json={"on": True}).json()                           # Connect again: no password, the variables come back
    assert again["resumed"] is True and again["status"]["on"] is True and again["status"]["intercept"]["on"] is True
    assert app.state.switch.system.load()["env"]["HTTPS_PROXY"].startswith("http://127.0.0.1:")
    gone = admin.post("/api/switch/remove", json={}).json()                               # and the explicit way to take it all off
    assert gone["status"]["on"] is False and gone["status"]["installed"] is False
    assert "HTTPS_PROXY" not in app.state.switch.system.load()["env"]
    r = admin.post("/api/switch/remove-certificate", json={})
    assert r.status_code == 200 and r.json()["status"]["certificate"]["created"] is False and not (home / "intercept-ca.key").exists()
    assert admin.post("/api/intercept/certificate", json={"action": "install"}).json()["certificate"]["trusted"] is True
    assert admin.post("/api/intercept/certificate", json={"action": "what"}).status_code == 409
    assert admin.post("/api/switch", json={"on": True, "mode": "gateway"}).json()["status"]["mode"] == "gateway"


def test_command_line(home, capsys, monkeypatch):
    def run(*argv):
        try:
            cli.main(list(argv))
        except SystemExit as exc:
            return exc.code or 0, capsys.readouterr()
        return 0, capsys.readouterr()
    code, out = run("switch", "certificate", "--gateway", "http://127.0.0.1:9")          # no server: read straight from this computer
    assert code == 0 and "NEEDS YOU" in out.out and "has not been created yet" in out.out
    code, out = run("switch", "remove-certificate", "--gateway", "http://127.0.0.1:9")
    assert code == 0 and "no certificate to remove" in out.out
    for words in (("sites",), ("learn", "on")):
        code, out = run("switch", *words, "--gateway", "http://127.0.0.1:9")
        assert code == 1 and "not answering" in out.err
    code, out = run("switch", "on", "--dry-run", "--base-url", "--gateway", "http://127.0.0.1:9")
    assert code == 0 and "ANTHROPIC_BASE_URL" in out.out and "certificate" not in out.out.lower()
    code, out = run("switch", "--help")
    assert "remove-certificate" in out.out
