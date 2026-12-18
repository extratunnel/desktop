# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The operating-system side of `extratunnel guard on / off / status`.

No test here changes a real setting. subprocess, winreg and ctypes are replaced by fakes, and a
guard fixture makes any stray real command fail the test instead of running.
"""
import subprocess
import sys
import types

import pytest

from extratunnel import guardcli
from extratunnel.guard import system

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")


PAC = "http://127.0.0.1:8787/proxy.pac"


class FakeRun:
    """Stands in for subprocess.run. Answers from a table; records every command."""

    def __init__(self, answers=None, fail=()):
        self.calls, self.answers, self.fail = [], answers or {}, set(fail)

    def __call__(self, args, **kw):
        self.calls.append(list(args))
        key = " ".join(args)
        if key in self.fail:
            return subprocess.CompletedProcess(args, 1, "", "** Error: Command requires admin privileges.")
        for prefix, out in self.answers.items():
            if key.startswith(prefix):
                return subprocess.CompletedProcess(args, 0, out(args) if callable(out) else out, "")
        return subprocess.CompletedProcess(args, 0, "", "")

    @property
    def changes(self):
        return [c for c in self.calls if any(a.startswith("-set") or a == "set" for a in c)]


@pytest.fixture(autouse=True)
def no_real_commands(monkeypatch, home):
    """Anything that reaches the real subprocess.run fails loudly."""
    def refuse(args, **kw):
        raise AssertionError("a test tried to run a real command: %r" % (args,))
    monkeypatch.setattr(system.subprocess, "run", refuse)


# ---------------------------------------------------------------------------- macOS
SERVICES = "An asterisk (*) denotes that a network service is disabled.\nUSB 10/100 LAN\n*Old Dongle\nWi-Fi\n"


def mac(monkeypatch, state=None, fail=()):
    state = state if state is not None else {"USB 10/100 LAN": ("(null)", "No"), "Wi-Fi": ("http://corp.example/wpad.dat", "Yes")}
    run = FakeRun({"networksetup -listallnetworkservices": SERVICES,
                   "networksetup -getautoproxyurl": lambda a: "URL: %s\nEnabled: %s\n" % state[a[2]]}, fail)
    monkeypatch.setattr(system.subprocess, "run", run)
    return system.MacOS(), run


def test_macos_reads_each_enabled_service(monkeypatch):
    be, run = mac(monkeypatch)
    assert be.services() == ["USB 10/100 LAN", "Wi-Fi"]                 # the disabled service and the note are skipped
    assert be.read() == {"USB 10/100 LAN": {"url": None, "enabled": False},
                         "Wi-Fi": {"url": "http://corp.example/wpad.dat", "enabled": True}}
    assert run.changes == []


def test_macos_on_sets_url_and_state_for_each_service(monkeypatch):
    be, run = mac(monkeypatch)
    assert be.apply(PAC) == []
    assert run.changes == [
        ["networksetup", "-setautoproxyurl", "USB 10/100 LAN", PAC], ["networksetup", "-setautoproxystate", "USB 10/100 LAN", "on"],
        ["networksetup", "-setautoproxyurl", "Wi-Fi", PAC], ["networksetup", "-setautoproxystate", "Wi-Fi", "on"]]


def test_macos_off_restores_exactly(monkeypatch):
    be, run = mac(monkeypatch)
    saved = be.read()
    run.calls.clear()
    assert be.restore(saved) == []
    assert run.calls == [
        ["networksetup", "-setautoproxyurl", "USB 10/100 LAN", " "], ["networksetup", "-setautoproxystate", "USB 10/100 LAN", "off"],
        ["networksetup", "-setautoproxyurl", "Wi-Fi", "http://corp.example/wpad.dat"], ["networksetup", "-setautoproxystate", "Wi-Fi", "on"]]
    # an address that was saved but switched off comes back switched off
    assert be.plan_restore({"Wi-Fi": {"url": "http://old/x.pac", "enabled": False}})[-1] == ["networksetup", "-setautoproxystate", "Wi-Fi", "off"]


def test_macos_reports_a_refused_command(monkeypatch):
    be, run = mac(monkeypatch, fail=["networksetup -setautoproxyurl Wi-Fi " + PAC])
    problems = be.apply(PAC)
    assert len(problems) == 1 and "admin privileges" in problems[0]
    assert be.points_at({"Wi-Fi": {"url": PAC, "enabled": True}}, PAC) is True
    assert be.points_at({"Wi-Fi": {"url": PAC, "enabled": True}, "LAN": {"url": None, "enabled": False}}, PAC) is False
    assert be.points_at({}, PAC) is False


# ---------------------------------------------------------------------------- Windows
class FakeWinreg(types.ModuleType):
    HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ = "HKCU", 1, 2, 1

    def __init__(self, values=None):
        super().__init__("winreg")
        self.values, self.opened, self.log = dict(values or {}), [], []

    class _Key:
        def __init__(self, reg):
            self.reg = reg

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def OpenKey(self, root, path, reserved, access):
        self.opened.append((root, path, access))
        return self._Key(self)

    def QueryValueEx(self, key, name):
        if name not in self.values:
            raise FileNotFoundError(name)
        return self.values[name], self.REG_SZ

    def SetValueEx(self, key, name, reserved, kind, value):
        self.log.append(("set", name, kind, value))
        self.values[name] = value

    def DeleteValue(self, key, name):
        self.log.append(("delete", name))
        if name not in self.values:
            raise FileNotFoundError(name)
        del self.values[name]


def windows(monkeypatch, values=None, refresh_ok=1):
    reg = FakeWinreg(values)
    calls = []

    def InternetSetOptionW(handle, option, buffer, length):
        calls.append((handle, option, buffer, length))
        return refresh_ok
    fake_ctypes = types.SimpleNamespace(windll=types.SimpleNamespace(wininet=types.SimpleNamespace(InternetSetOptionW=InternetSetOptionW)))
    monkeypatch.setitem(sys.modules, "winreg", reg)
    monkeypatch.setitem(sys.modules, "ctypes", fake_ctypes)
    return system.Windows(), reg, calls


def test_windows_on_writes_autoconfigurl_and_refreshes_wininet(monkeypatch):
    be, reg, calls = windows(monkeypatch)
    assert be.read() == {"AutoConfigURL": None}
    assert be.apply(PAC) == []
    assert reg.values == {"AutoConfigURL": PAC} and reg.log == [("set", "AutoConfigURL", reg.REG_SZ, PAC)]
    assert reg.opened[-1] == ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", reg.KEY_SET_VALUE)
    assert calls == [(0, 39, 0, 0), (0, 37, 0, 0)]                      # SETTINGS_CHANGED, then REFRESH
    assert be.points_at(be.read(), PAC)


def test_windows_off_restores_the_old_value_or_removes_it(monkeypatch):
    be, reg, calls = windows(monkeypatch, {"AutoConfigURL": "http://corp.example/wpad.dat", "ProxyEnable": 0})
    saved = be.read()
    be.apply(PAC)
    assert be.restore(saved) == []
    assert reg.values == {"AutoConfigURL": "http://corp.example/wpad.dat", "ProxyEnable": 0}
    be, reg, calls = windows(monkeypatch, {"ProxyEnable": 0})
    saved = be.read()
    be.apply(PAC)
    assert be.restore(saved) == []
    assert reg.values == {"ProxyEnable": 0} and reg.log[-1] == ("delete", "AutoConfigURL")
    assert be.restore(saved) == []                                      # removing a value that is already gone is fine
    assert len(calls) == 6


def test_windows_says_so_when_the_refresh_fails(monkeypatch):
    be, reg, calls = windows(monkeypatch, refresh_ok=0)
    assert "refresh" in be.apply(PAC)[0]
    assert reg.values["AutoConfigURL"] == PAC


# ---------------------------------------------------------------------------- Linux
def test_gnome_sets_and_restores_both_keys(monkeypatch):
    run = FakeRun({"gsettings get org.gnome.system.proxy mode": "'none'\n", "gsettings get org.gnome.system.proxy autoconfig-url": "''\n"})
    monkeypatch.setattr(system.subprocess, "run", run)
    be = system.Gnome()
    saved = be.read()
    assert saved == {"mode": "none", "autoconfig-url": ""}
    assert be.apply(PAC) == []
    assert run.changes == [["gsettings", "set", "org.gnome.system.proxy", "autoconfig-url", PAC],
                           ["gsettings", "set", "org.gnome.system.proxy", "mode", "auto"]]
    run.calls.clear()
    assert be.restore(saved) == []
    assert run.calls == [["gsettings", "set", "org.gnome.system.proxy", "mode", "none"],
                         ["gsettings", "set", "org.gnome.system.proxy", "autoconfig-url", ""]]
    assert be.points_at({"mode": "auto", "autoconfig-url": PAC}, PAC) and not be.points_at(saved, PAC)


def test_backend_choice(monkeypatch):
    assert isinstance(system.backend("darwin"), system.MacOS)
    assert isinstance(system.backend("win32"), system.Windows)
    monkeypatch.setattr(system.shutil, "which", lambda name: None)
    assert isinstance(system.backend("linux"), system.Manual)
    monkeypatch.setattr(system.shutil, "which", lambda name: "/usr/bin/gsettings")
    monkeypatch.setattr(system.subprocess, "run", FakeRun({"gsettings get": "'none'\n"}))
    assert isinstance(system.backend("linux"), system.Gnome)
    monkeypatch.setattr(system.subprocess, "run", FakeRun(fail=["gsettings get org.gnome.system.proxy mode"]))
    assert isinstance(system.backend("linux"), system.Manual)          # gsettings without the GNOME proxy schema
    steps = "\n".join(system.Manual().steps(PAC))
    assert PAC in steps and "KDE" in steps and "Firefox" in steps


# ---------------------------------------------------------------------------- the command line
def run_cli(argv):
    from extratunnel.cli import main
    with pytest.raises(SystemExit) as exit_:
        main(["guard"] + argv)
    return exit_.value.code


@pytest.fixture()
def on_mac(monkeypatch):
    state = {"USB 10/100 LAN": ("(null)", "No"), "Wi-Fi": ("http://corp.example/wpad.dat", "Yes")}

    def setter(args):
        if args[1] == "-setautoproxyurl":
            state[args[2]] = ("(null)" if args[3] == " " else args[3], "Yes")
        else:
            state[args[2]] = (state[args[2]][0], "Yes" if args[3] == "on" else "No")
        return ""
    run = FakeRun({"networksetup -listallnetworkservices": SERVICES,
                   "networksetup -getautoproxyurl": lambda a: "URL: %s\nEnabled: %s\n" % state[a[2]],
                   "networksetup -set": setter})
    monkeypatch.setattr(system.subprocess, "run", run)
    monkeypatch.setattr(system, "backend", lambda platform=None: system.MacOS())
    monkeypatch.setattr(guardcli, "_fetch", lambda url, timeout=3: (200, {"X-ET-Guard": "proxy"}, "function FindProxyForURL(url, host) {}"))
    return state, run


def test_cli_on_then_off_puts_everything_back(on_mac, capsys):
    state, run = on_mac
    before = dict(state)
    assert run_cli(["on"]) == 0
    assert state == {"USB 10/100 LAN": (PAC, "Yes"), "Wi-Fi": (PAC, "Yes")}
    assert "Guard is on" in capsys.readouterr().out
    saved = system.load_saved()
    assert saved["pac_url"] == PAC and saved["previous"]["Wi-Fi"] == {"url": "http://corp.example/wpad.dat", "enabled": True}
    assert run_cli(["on"]) == 0                                         # a second "on" must keep the original setting saved
    assert system.load_saved()["previous"] == saved["previous"]
    assert run_cli(["off"]) == 0
    assert state == before
    assert system.load_saved() is None
    assert "back to what it was" in capsys.readouterr().out
    run.calls.clear()
    assert run_cli(["off"]) == 0                                        # nothing saved: change nothing
    assert run.changes == [] and "changed nothing" in capsys.readouterr().out


def test_cli_dry_run_changes_nothing(on_mac, capsys):
    state, run = on_mac
    before = dict(state)
    assert run_cli(["on", "--dry-run", "--gateway", "http://10.0.0.5:8787"]) == 0
    out = capsys.readouterr().out
    assert "networksetup -setautoproxyurl Wi-Fi http://10.0.0.5:8787/proxy.pac" in out
    assert state == before and run.changes == [] and system.load_saved() is None


def test_cli_on_refuses_when_the_gateway_is_down(on_mac, monkeypatch, capsys):
    state, run = on_mac
    monkeypatch.setattr(guardcli, "_fetch", lambda url, timeout=3: (None, {}, "Connection refused"))
    assert run_cli(["on"]) == 1
    assert run.changes == [] and system.load_saved() is None
    assert "Nothing was changed" in capsys.readouterr().err
    assert run_cli(["on", "--force"]) == 0
    assert state["Wi-Fi"] == (PAC, "Yes")


def test_cli_on_keeps_the_saved_setting_when_a_command_is_refused(on_mac, monkeypatch, capsys):
    state, run = on_mac
    run.fail.add("networksetup -setautoproxystate Wi-Fi on")
    assert run_cli(["on"]) == 1
    assert "partly on" in capsys.readouterr().err
    assert system.load_saved()["previous"]["Wi-Fi"]["url"] == "http://corp.example/wpad.dat"


def test_cli_status_reads_only(on_mac, capsys):
    state, run = on_mac
    from extratunnel.store import Store
    store = Store()
    store.event("guard", user_id=None, host="api.openai.com", klass="api", action="block", count=3)
    store.event("guard", user_id=None, host="claude.ai", klass="web", action="allow", count=1)
    assert run_cli(["status"]) == 0
    out = capsys.readouterr().out
    assert "Guard mode        enforce" in out and "does not point at Guard" in out
    assert "Gateway           http://127.0.0.1:8787  answering" in out and "Guard proxy       127.0.0.1:8788  answering" in out
    assert "api.openai.com" in out and "blocked  x3" in out and "claude.ai" not in out
    assert run.changes == []


def test_cli_hosts_and_pac(on_mac, capsys):
    assert run_cli(["hosts", "--check", "api.openai.com"]) == 0
    assert "api.openai.com -> blocked (api class" in capsys.readouterr().out
    assert run_cli(["hosts", "--mode", "monitor", "--add", "llm.example.com=api", "--ignore", "*.deepl.com", "--set-class", "block=allow"]) == 0
    out = capsys.readouterr().out
    assert "mode: monitor" in out and "llm.example.com" in out and "block: allow" in out
    assert run_cli(["pac", "--proxy", "10.0.0.5:8788"]) == 0
    text = capsys.readouterr().out
    assert 'var P = "PROXY 10.0.0.5:8788; DIRECT";' in text and '"llm.example.com":1' in text
    assert run_cli(["pac", "--mode", "enforce"]) == 0
    assert 'var P = "PROXY 127.0.0.1:8788";' in capsys.readouterr().out
    assert run_cli(["hosts", "--remove", "llm.example.com"]) == 0
    assert "Nothing was changed" in str(run_cli(["hosts", "--add", "*.com=block"]))
    assert "Nothing was changed" in str(run_cli(["hosts", "--mode", "enforce", "--set-class", "web=sometimes"]))
    assert run_cli(["hosts", "--reset", "--list", "--class", "api", "--sources"]) == 0
    out = capsys.readouterr().out
    assert "mode: enforce" in out and "[api]" in out and "[block]" not in out and "from: brief" in out


def test_cli_profile(on_mac, tmp_path, capsys):
    import plistlib
    out = tmp_path / "g.mobileconfig"
    assert "the phone itself" in str(run_cli(["profile", "-o", str(out)]))
    assert not out.exists()
    assert run_cli(["profile", "--gateway", "http://192.168.1.20:8787", "--kind", "wifi", "--ssid", "Office", "-o", str(out)]) == 0
    inner = plistlib.loads(out.read_bytes())["PayloadContent"][0]
    assert inner["ProxyPACURL"] == "http://192.168.1.20:8787/proxy.pac" and inner["ProxyPACFallbackAllowed"] is False
    assert "has not been tried on real devices" in capsys.readouterr().out
    assert "needs the network name" in str(run_cli(["profile", "--gateway", "http://192.168.1.20:8787", "--kind", "wifi", "-o", str(out)]))


def test_guard_alone_prints_help(capsys):
    assert run_cli([]) == 2
    assert "status" in capsys.readouterr().out
