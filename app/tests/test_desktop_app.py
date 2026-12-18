# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The desktop app's parts run for real, from source: the gateway as a child process, the roles one program
plays, the smoke test the builds run, the icons, and the files the installers are made from.
Nothing here opens a window or changes this computer (the switch is in its sandbox and is never turned on)."""
import json
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "desktop"
sys.path.insert(0, str(DESKTOP))
sys.path.insert(0, str(DESKTOP / "icons"))

from extratunnel_desktop import core, smoke  # noqa: E402


def listening(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        return True
    except OSError:
        return False


def free_port():
    while True:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        if core.port_free(port + 1):
            return port


@pytest.fixture()
def sandbox(home, tmp_path, monkeypatch):
    monkeypatch.setenv("EXTRATUNNEL_DESKTOP_BIN", str(tmp_path / "bin"))
    monkeypatch.setenv("EXTRATUNNEL_SWITCH_SYSTEM", "sandbox")
    monkeypatch.setenv("EXTRATUNNEL_DESKTOP_LOGS", str(tmp_path / "logs"))
    monkeypatch.setenv("EXTRATUNNEL_MODELS", str(tmp_path / "models"))
    monkeypatch.delenv("EXTRATUNNEL_DESKTOP_PORT", raising=False)
    return home


def run_self(*args, env=None, **kw):
    full = {**os.environ, "PYTHONPATH": os.pathsep.join([str(DESKTOP), str(ROOT / "app")]), **(env or {})}
    return subprocess.run([sys.executable, "-m", "extratunnel_desktop", *args], capture_output=True, text=True, timeout=120, env=full, **kw)


# ---------------------------------------------------------------------------- the gateway as a child
def test_smoke_start_sign_up_read_the_switch_quit(sandbox):
    result = smoke.run(port=free_port())
    assert result["ok"], json.dumps(result, indent=1)
    names = [s["name"] for s in result["steps"]]
    assert names == ["one copy", "port", "own files", "healthz", "state", "sign up", "switch (signed in)", "switch (local key)",
                     "interception present", "connect (sandbox)", "the add-on folder is shown",
                     "connect, opening traffic (sandbox)", "the tunnel answers for an AI provider",
                     "disconnect (sandbox)", "web app", "quit", "no process left"]
    assert (sandbox / "extratunnel.db").exists()
    assert not (sandbox / "switch-state.json").exists()           # connected in the sandbox, and put back
    machine = json.loads((sandbox / "switch-sandbox.json").read_text())
    assert machine["env"] == {} and machine["pac"]["enabled"] is False
    signed_by = [s["detail"] for s in result["steps"] if s["name"] == "the tunnel answers for an AI provider"][0]
    assert signed_by == "ExtraTunnel local tunnel (this device only)"


def test_smoke_never_connects_outside_the_sandbox(sandbox, monkeypatch):
    """Without the sandbox the check must not turn the switch on: it would change this computer."""
    posted = []
    real = smoke._send

    def watching(opener, url, body=None):
        if url.endswith("/api/switch") and body is not None:
            posted.append(body)
        return real(opener, url, body)
    monkeypatch.setattr(smoke, "_send", watching)
    environ = {k: v for k, v in os.environ.items() if k != "EXTRATUNNEL_SWITCH_SYSTEM"}
    names = [s["name"] for s in smoke.run(port=free_port(), environ=environ)["steps"]]       # the child itself still runs sandboxed
    assert posted == [] and "connect (sandbox)" not in names and "interception present" in names


def test_the_tunnel_check_trusts_only_the_file_it_is_given(sandbox):
    import certifi
    port = free_port()
    gateway = core.Gateway(port, port + 1)
    gateway.start()
    try:
        assert gateway.wait_healthy(), gateway.tail()
        opener = smoke._client()
        smoke._send(opener, gateway.url + "/api/auth/signup", {"email": "a@example.com", "name": "A", "password": "a long password 1"})
        code, body = smoke._send(opener, gateway.url + "/api/switch", {"on": True})
        assert code == 200 and body["status"]["mode"] == "gateway", body       # the default way opens nothing and makes no certificate
        assert not (sandbox / "intercept-ca.pem").exists()
        code, body = smoke._send(opener, gateway.url + "/api/switch", {"on": True, "mode": "intercept"})      # asked for by name
        assert code == 200 and body["status"]["mode"] == "intercept", body
        ok, who = smoke.answered_by_tunnel(port + 1, "api.anthropic.com", str(sandbox / "intercept-ca.pem"))
        assert ok and "ExtraTunnel" in who
        ok, why = smoke.answered_by_tunnel(port + 1, "api.anthropic.com", certifi.where())      # the public roots do not vouch for it
        assert not ok and "CERTIFICATE_VERIFY_FAILED" in why
        smoke._send(opener, gateway.url + "/api/switch", {"on": False, "remove": True})
    finally:
        gateway.stop()
    assert "ExtraTunnel" in (Path(os.environ["EXTRATUNNEL_DESKTOP_LOGS"]) / "gateway.log").read_text()


def test_smoke_as_a_command_writes_its_result(sandbox, tmp_path):
    out = tmp_path / "result.json"
    done = run_self("--smoke", "--port", str(free_port()), "--out", str(out))
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(out.read_text())["ok"] is True and json.loads(done.stdout)["frozen"] is False


def test_a_running_gateway_of_this_data_folder_is_recognised_and_left_running(sandbox):
    port = free_port()
    gateway = core.Gateway(port, port + 1)
    gateway.start()
    try:
        assert gateway.wait_healthy(), gateway.tail()
        assert core.is_our_gateway(port) is True
        assert core.choose_ports(sandbox, {"EXTRATUNNEL_DESKTOP_PORT": str(port)}) == (port, port + 1, True)
        other = core.Gateway(port, port + 1, adopted=True)
        other.start()
        assert other.healthy() and other.stop() == "not ours" and gateway.healthy()
        (sandbox / "switch-local.key").write_text("somebody-elses-key")           # as if it belonged to another data folder
        assert core.is_our_gateway(port) is False
    finally:
        pid = gateway.proc.pid
        assert gateway.stop().startswith(("stopped", "killed"))
    assert not core.pid_alive(pid) and (core.port_free(port) or (os.name == "nt" and not listening(port)))
    # Windows keeps a port that just served connections unbindable for a while (TIME_WAIT) unless the socket asks to
    # reuse it, so there the question is whether anything still answers on it.


def test_nothing_answering_is_not_our_gateway(sandbox):
    assert core.is_our_gateway(free_port()) is False


def test_the_gateway_child_stops_when_its_app_is_gone(sandbox):
    """Started with the id of a process that has already ended, as if the app had been force-quit."""
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait()
    port = free_port()
    env = {**core.child_env(parent=gone.pid)}
    child = subprocess.Popen([sys.executable, "-m", "extratunnel_desktop", "serve", "--guard", "--port", str(port), "--guard-port", str(port + 1)],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert child.wait(timeout=30) is not None
    finally:
        if child.poll() is None:
            child.kill()
    assert core.port_free(port)


def test_asking_a_copy_that_is_not_running_to_quit_returns_at_once(sandbox):
    started = time.time()
    done = run_self("--quit")
    assert done.returncode == 0 and time.time() - started < 15


# ---------------------------------------------------------------------------- one program, several roles
def test_version_and_help(sandbox):
    from extratunnel.config import VERSION
    assert run_self("--version").stdout.strip() == "ExtraTunnel " + VERSION
    helped = run_self("--help")
    assert helped.returncode == 0 and "--background" in helped.stdout
    assert run_self("--nonsense").returncode == 2


def test_it_is_also_the_command_line_tool(sandbox):
    done = run_self("dry", "Send the invoice to Rajesh Kumar")
    assert done.returncode == 0 and "WOULD LEAVE THIS MACHINE" in done.stdout and "Rajesh" in done.stdout.split("STAYS HERE")[1]
    status = run_self("switch", "status", "--gateway", "http://127.0.0.1:%d" % free_port())
    assert "ExtraTunnel switch: Off" in status.stdout and "sandbox" in status.stdout


def test_it_stands_in_for_python_dash_m(sandbox):
    done = run_self("-m", "extratunnel.engine.detect.pull", "--status")
    assert done.returncode == 0 and "fast" in done.stdout and "missing" in done.stdout
    assert "usage: extratunnel dry" in run_self("-m", "extratunnel", "dry", "--help").stdout


def test_it_runs_the_engines_table_runner(sandbox):
    from extratunnel.engine import blindtable
    job = {"code": 'def analyze(rows, H):\n    return "rows: %d, total %s" % (len(rows), money(sum(r["amt"] for r in rows)))',
           "rows": [{"amt": 1200.5}, {"amt": 300}], "types": {"amt": "float"}, "handles": {}, "symbol": "$"}
    done = run_self("-I", "-B", blindtable.RUNNER, input=json.dumps(job))
    assert json.loads(done.stdout.strip().splitlines()[-1]) == {"ok": True, "report": "rows: 2, total $1,500.50"}, done.stderr


# ---------------------------------------------------------------------------- icons
def test_the_mark_is_read_from_the_brand_file():
    import make_icons
    if not Path(make_icons.MARK).is_file():
        pytest.skip("the brand file is not in this repository; the icons are committed ready-made")
    mark = make_icons.read_mark()
    assert mark is not make_icons.FALLBACK and mark["square"] == (13.0, 13.0, 19.0, 19.0) and len(mark["brackets"]) == 6
    assert make_icons.read_mark("/no/such/file.svg") is make_icons.FALLBACK


def test_icons_use_the_palette_and_are_well_formed():
    import make_icons
    rows = make_icons.draw(64, margin=0.098)
    assert len(rows) == 64 and all(len(r) == 64 * 4 for r in rows)
    assert rows[0][:4] == b"\0\0\0\0"                                               # the corner is empty
    assert tuple(rows[32][32 * 4:32 * 4 + 4]) == (0xFF, 0x5A, 0x1F, 0xFF)            # the square, in the accent
    assert tuple(rows[12][32 * 4:32 * 4 + 4]) == (0x09, 0x09, 0x0A, 0xFF)            # the body, in the background
    png = make_icons.png(rows)
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", png[16:24]) == (64, 64)
    ico = make_icons.ico()
    reserved, kind, count = struct.unpack("<HHH", ico[:6])
    assert (reserved, kind, count) == (0, 1, 6)
    sizes = [ico[6 + 16 * n] or 256 for n in range(count)]
    assert sizes == [16, 24, 32, 48, 64, 256]
    size, offset = struct.unpack("<II", ico[6 + 16 * 5 + 8:6 + 16 * 6])
    assert ico[offset:offset + 8] == b"\x89PNG\r\n\x1a\n" and offset + size == len(ico)


def test_the_icon_files_in_the_repository_are_current_formats():
    icns = (DESKTOP / "icons" / "ExtraTunnel.icns").read_bytes()
    assert icns[:4] == b"icns" and struct.unpack(">I", icns[4:8])[0] == len(icns) and b"ic10" in icns
    assert (DESKTOP / "icons" / "ExtraTunnel.ico").read_bytes()[:4] == b"\0\0\1\0"


def test_the_tray_picture_is_square():
    from extratunnel import menubar
    for state in ("on", "off", "alert"):
        png = menubar.tray_png(state, 32)
        assert struct.unpack(">II", png[16:24]) == (32, 32)
    assert struct.unpack(">II", menubar.mark_png("on")[16:24]) == (36, 26)           # the menu-bar picture is unchanged
    assert len({menubar.tray_png(s) for s in ("on", "off", "alert")}) == 3


# ---------------------------------------------------------------------------- what the installers are made from
def test_the_build_files_agree_with_each_other():
    spec = (DESKTOP / "extratunnel.spec").read_text(encoding="utf-8")
    compile(spec, "extratunnel.spec", "exec")
    iss = (DESKTOP / "windows" / "extratunnel.iss").read_text(encoding="utf-8")
    assert 'name="extratunnel-cli"' in spec and "extratunnel-cli.exe" in iss and "ExtraTunnel.exe" in iss
    assert "PrivilegesRequired=lowest" in iss                                         # no admin rights
    assert "switch off" in iss and "remove-certificate" in iss and "--quit" in iss
    from extratunnel_desktop import login, win
    assert login.RUN_KEY in iss and win.MUTEX in iss                                  # the same Run value and the same mutex
    assert "_runner.py" in spec and "NSAllowsLocalNetworking" in spec
    assert '"extension"' in spec and 'collect_data_files("certifi")' in spec          # the browser add-on and the public roots
    assert iss.index("switch off") < iss.index("switch remove-certificate")           # the certificate goes after disconnecting
    assert ".local\\bin\\extratunnel.cmd" in iss                                      # the command-line launcher is removed too
    for name in ("build-macos.sh", "build-windows.ps1", "README.md", "RELEASING.md", "launcher.py", "macos/entitlements.plist"):
        assert (DESKTOP / name).is_file(), name


def test_the_workflow_builds_and_checks_both_systems():
    yaml = pytest.importorskip("yaml")
    flow = yaml.safe_load((ROOT / ".github" / "workflows" / "desktop.yml").read_text(encoding="utf-8"))
    jobs = flow["jobs"]
    systems = {job["runs-on"] for job in jobs.values()}
    assert systems == {"macos-latest", "windows-latest"}
    for job in jobs.values():
        text = json.dumps(job)
        assert "pytest" in text and "--smoke" in text and "upload-artifact" in text
    triggers = flow.get("on") or flow.get(True)
    assert "workflow_dispatch" in triggers


@pytest.mark.skipif(sys.platform != "darwin", reason="AppKit")
def test_objective_c_objects_can_be_made_from_python():
    """The piece of menubar.MacBar the desktop window is built on: a class whose methods are Python functions."""
    import ctypes

    from extratunnel import menubar
    bar = menubar.MacBar(controller=None)
    got = []

    def tap(_self, _cmd, value):
        got.append(value)
        return 7
    name = "ETTestObject%d" % os.getpid()
    obj = bar.new_object(name, {"tap:": (tap, ctypes.c_long, [ctypes.c_long], b"q@:q")})
    assert bar.send(obj, "tap:", 41, restype=ctypes.c_long, argtypes=[ctypes.c_long]) == 7 and got == [41]
    assert bar.send(obj, "respondsToSelector:", bar.sel("tap:"), restype=ctypes.c_bool, argtypes=[ctypes.c_void_p]) is True
    with pytest.raises(RuntimeError):
        bar.new_object(name, {})


@pytest.mark.skipif(sys.platform != "darwin", reason="AppKit")
def test_the_mac_shell_knows_its_own_pages_from_the_web():
    from extratunnel_desktop import mac
    shell = mac.MacShell.__new__(mac.MacShell)
    shell.session = type("S", (), {"gateway": type("G", (), {"url": "http://127.0.0.1:8787"})()})()
    assert shell.inside("http://127.0.0.1:8787/receipts") and shell.inside("http://localhost:8787/") and shell.inside("about:blank")
    assert shell.inside("blob:http://127.0.0.1:8787/abc")
    assert not shell.inside("http://127.0.0.1:9999/") and not shell.inside("https://example.com/") and not shell.inside("file:///etc/hosts")
