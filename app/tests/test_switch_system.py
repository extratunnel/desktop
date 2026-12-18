# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import os
"""What the Switch does to each operating system. Nothing here changes a real setting: subprocess, winreg
and ctypes are replaced by fakes, and a guard fixture makes any stray real command fail the test."""
import subprocess
import sys
import types

import pytest

from extratunnel import switch
from extratunnel.guard import system as guard_system
from extratunnel.store import Store

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")


GW = "http://127.0.0.1:8787"
PAC = GW + "/proxy.pac"


@pytest.fixture(autouse=True)
def nothing_real(monkeypatch, home, tmp_path):
    def refuse(args, **kw):
        raise AssertionError("a test tried to run a real command: %r" % (args,))
    monkeypatch.setattr(switch.subprocess, "run", refuse)
    monkeypatch.setattr(guard_system.subprocess, "run", refuse)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "user"))       # Windows finds the home folder here
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.delenv("EXTRATUNNEL_SWITCH_SYSTEM", raising=False)
    monkeypatch.setattr(switch, "find_tool", lambda cmd: None)
    (tmp_path / "user").mkdir()


def make_switch(system):
    store = Store()
    store.run("INSERT INTO users(id,email,name,pw,role,created) VALUES('u_admin','owner@example.com','Owner','x','admin',1)")
    return switch.Switch(store, system=system, live=switch.Live(server=True, guard_running=True))


# ---------------------------------------------------------------------------- macOS
class FakeMac:
    """Stands in for subprocess.run on a Mac: launchctl's environment and networksetup's proxy setting."""

    def __init__(self, env=None, proxy=None, fail=()):
        self.env = dict(env or {})
        self.proxy = proxy or {"Wi-Fi": ["(null)", "No"], "USB 10/100 LAN": ["http://corp.example/wpad.dat", "Yes"]}
        self.fail, self.calls = set(fail), []

    def __call__(self, args, **kw):
        args = list(args)
        self.calls.append(args)
        done = lambda out="", code=0, err="": subprocess.CompletedProcess(args, code, out, err)  # noqa: E731
        if " ".join(args[:2]) in self.fail or " ".join(args[:3]) in self.fail:
            return done(code=1, err="Operation not permitted")
        if args[0] == "launchctl":
            if args[1] == "getenv":
                return done(self.env.get(args[2], "") + "\n" if args[2] in self.env else "")
            if args[1] == "setenv":
                self.env[args[2]] = args[3]
            elif args[1] == "unsetenv":
                self.env.pop(args[2], None)
            return done()
        if args[1] == "-listallnetworkservices":
            return done("An asterisk (*) denotes that a network service is disabled.\n%s\n*Old Dongle\n" % "\n".join(self.proxy))
        if args[1] == "-getautoproxyurl":
            return done("URL: %s\nEnabled: %s\n" % tuple(self.proxy[args[2]]))
        if args[1] == "-setautoproxyurl":
            self.proxy[args[2]][0] = args[3] if args[3].strip() else "(null)"
            self.proxy[args[2]][1] = "Yes"
        elif args[1] == "-setautoproxystate":
            self.proxy[args[2]][1] = "Yes" if args[3] == "on" else "No"
        return done()

    @property
    def changes(self):
        return [c for c in self.calls if c[1] in ("setenv", "unsetenv") or c[1].startswith("-set")]


@pytest.fixture()
def mac(monkeypatch):
    fake = FakeMac(env={"OPENAI_BASE_URL": "https://old.example/v1"})
    monkeypatch.setattr(switch.subprocess, "run", fake)
    monkeypatch.setattr(guard_system.subprocess, "run", fake)
    return fake


def test_macos_on_runs_launchctl_setenv_and_the_same_networksetup_commands_as_guard_on(mac):
    sw = make_switch(switch.MacSystem())
    sw.turn_on(GW)
    base = "%s/t/%s" % (GW, sw.tokens()["agent"])
    assert mac.changes == [
        ["launchctl", "setenv", "ANTHROPIC_BASE_URL", base],
        ["launchctl", "setenv", "OPENAI_BASE_URL", base + "/v1"],
        ["launchctl", "setenv", "OPENAI_API_BASE", base + "/v1"],
        ["networksetup", "-setautoproxyurl", "Wi-Fi", PAC], ["networksetup", "-setautoproxystate", "Wi-Fi", "on"],
        ["networksetup", "-setautoproxyurl", "USB 10/100 LAN", PAC], ["networksetup", "-setautoproxystate", "USB 10/100 LAN", "on"]]
    st = sw.status(GW)
    assert st["platform"] == "macOS"
    assert {s["id"]: s["state"] for s in st["surfaces"]}["everything"] == "on"
    assert "quit and reopened" in next(s for s in st["surfaces"] if s["id"] == "terminal")["sentence"]


def test_macos_off_restores_the_old_variable_and_the_old_proxy_setting(mac):
    sw = make_switch(switch.MacSystem())
    sw.turn_on(GW)
    mac.calls.clear()
    sw.turn_off()
    assert mac.changes == [
        ["launchctl", "unsetenv", "ANTHROPIC_BASE_URL"],
        ["launchctl", "setenv", "OPENAI_BASE_URL", "https://old.example/v1"],
        ["launchctl", "unsetenv", "OPENAI_API_BASE"],
        ["networksetup", "-setautoproxyurl", "Wi-Fi", " "], ["networksetup", "-setautoproxystate", "Wi-Fi", "off"],
        ["networksetup", "-setautoproxyurl", "USB 10/100 LAN", "http://corp.example/wpad.dat"],
        ["networksetup", "-setautoproxystate", "USB 10/100 LAN", "on"]]
    assert mac.env == {"OPENAI_BASE_URL": "https://old.example/v1"}
    assert mac.proxy == {"Wi-Fi": ["(null)", "No"], "USB 10/100 LAN": ["http://corp.example/wpad.dat", "Yes"]}


def test_macos_dry_run_prints_the_commands_and_runs_none(mac):
    sw = make_switch(switch.MacSystem())
    plan = sw.turn_on(GW, dry_run=True)
    assert mac.changes == []
    cmds = [p["cmd"] for p in plan["plan"] if p.get("cmd")]
    assert ["launchctl", "setenv", "ANTHROPIC_BASE_URL", GW + "/t/<new token>"] in cmds
    assert ["networksetup", "-setautoproxyurl", "Wi-Fi", PAC] in cmds


def test_macos_a_refused_proxy_command_rolls_the_variables_back(monkeypatch):
    fake = FakeMac(fail={"networksetup -setautoproxyurl"})
    monkeypatch.setattr(switch.subprocess, "run", fake)
    monkeypatch.setattr(guard_system.subprocess, "run", fake)
    sw = make_switch(switch.MacSystem())
    with pytest.raises(switch.SwitchError, match="could not be pointed at Guard"):
        sw.turn_on(GW)
    assert fake.env == {} and not (sw.store.get_setting("switch") or {}).get("on")


def test_macos_a_refused_launchctl_changes_nothing_else(monkeypatch):
    fake = FakeMac(fail={"launchctl setenv"})
    monkeypatch.setattr(switch.subprocess, "run", fake)
    monkeypatch.setattr(guard_system.subprocess, "run", fake)
    sw = make_switch(switch.MacSystem())
    with pytest.raises(switch.SwitchError, match="launchctl setenv"):
        sw.turn_on(GW)
    assert [c for c in fake.calls if c[1].startswith("-set")] == []          # Guard was never touched
    assert fake.proxy["Wi-Fi"] == ["(null)", "No"]


# ---------------------------------------------------------------------------- Windows
class FakeWinreg(types.ModuleType):
    HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, REG_EXPAND_SZ = "HKCU", 1, 2, 1, 2

    def __init__(self, values=None):
        super().__init__("winreg")
        self.keys = {"Environment": dict(values or {}), guard_system.INTERNET_SETTINGS: {}}
        self.writes = []

    def OpenKey(self, root, path, reserved=0, access=0):
        fake = self

        class Key:
            def __enter__(self_inner):
                return path

            def __exit__(self_inner, *a):
                return False
        assert root == "HKCU" and path in fake.keys
        return Key()

    def QueryValueEx(self, key, name):
        if name not in self.keys[key]:
            raise FileNotFoundError(name)
        return self.keys[key][name]

    def SetValueEx(self, key, name, reserved, kind, value):
        self.keys[key][name] = (value, kind)
        self.writes.append((key, name, value, kind))

    def DeleteValue(self, key, name):
        if name not in self.keys[key]:
            raise FileNotFoundError(name)
        del self.keys[key][name]
        self.writes.append((key, name, None, None))


@pytest.fixture()
def windows(monkeypatch):
    reg = FakeWinreg({"OPENAI_BASE_URL": ("%CORP%\\v1", FakeWinreg.REG_EXPAND_SZ), "Path": ("C:\\bin", FakeWinreg.REG_EXPAND_SZ)})
    sent = []

    def SendMessageTimeoutW(hwnd, msg, wparam, lparam, flags, timeout, result):
        sent.append((hwnd, msg, wparam, lparam, flags, timeout))
        return 1
    fake_ctypes = types.SimpleNamespace(
        c_size_t=lambda: object(), byref=lambda x: x,
        windll=types.SimpleNamespace(user32=types.SimpleNamespace(SendMessageTimeoutW=SendMessageTimeoutW),
                                     wininet=types.SimpleNamespace(InternetSetOptionW=lambda *a: 1)))
    monkeypatch.setitem(sys.modules, "winreg", reg)
    monkeypatch.setitem(sys.modules, "ctypes", fake_ctypes)
    reg.sent = sent
    return reg


def test_windows_on_writes_the_user_environment_and_broadcasts_the_change(windows):
    sw = make_switch(switch.WindowsSystem())
    sw.turn_on(GW)
    base = "%s/t/%s" % (GW, sw.tokens()["agent"])
    env = windows.keys["Environment"]
    assert env["ANTHROPIC_BASE_URL"] == (base, windows.REG_SZ) and env["OPENAI_BASE_URL"] == (base + "/v1", windows.REG_SZ)
    assert env["Path"] == ("C:\\bin", windows.REG_EXPAND_SZ)                           # nothing else in the key is touched
    assert windows.sent == [(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000)]           # HWND_BROADCAST, WM_SETTINGCHANGE
    assert windows.keys[guard_system.INTERNET_SETTINGS]["AutoConfigURL"] == (PAC, windows.REG_SZ)
    assert sw.status(GW)["platform"] == "Windows"


def test_windows_off_restores_value_and_type_and_removes_the_rest(windows):
    sw = make_switch(switch.WindowsSystem())
    sw.turn_on(GW)
    sw.turn_off()
    assert windows.keys["Environment"] == {"OPENAI_BASE_URL": ("%CORP%\\v1", windows.REG_EXPAND_SZ), "Path": ("C:\\bin", windows.REG_EXPAND_SZ)}
    assert "AutoConfigURL" not in windows.keys[guard_system.INTERNET_SETTINGS]
    assert len(windows.sent) == 2


def test_windows_plan_and_a_failed_broadcast(windows, monkeypatch):
    system = switch.WindowsSystem()
    assert system.env_plan("X", "1") == ["setx", "X", "1"] and system.env_plan("X", None) == ["reg", "delete", "HKCU\\Environment", "/v", "X", "/f"]
    sys.modules["ctypes"].windll.user32.SendMessageTimeoutW = lambda *a: 0
    assert "Sign out and in again" in system.announce()[0]
    monkeypatch.setitem(sys.modules, "ctypes", types.SimpleNamespace(c_size_t=lambda: None, byref=lambda x: x))   # no windll: not Windows
    assert "could not be told" in system.announce()[0]


# ---------------------------------------------------------------------------- Linux
class FakeGnome:
    def __init__(self):
        self.values, self.calls = {"mode": "none", "autoconfig-url": ""}, []

    def __call__(self, args, **kw):
        self.calls.append(list(args))
        if args[:2] == ["gsettings", "get"]:
            return subprocess.CompletedProcess(args, 0, "'%s'\n" % self.values[args[3]], "")
        if args[:2] == ["gsettings", "set"]:
            self.values[args[3]] = args[4]
        return subprocess.CompletedProcess(args, 0, "", "")


@pytest.mark.skipif(os.name == "nt", reason="Linux paths; the Linux system is tested on Linux and macOS")
def test_linux_writes_the_env_file_and_says_which_line_to_add(monkeypatch, home, tmp_path):
    gnome = FakeGnome()
    monkeypatch.setattr(guard_system.subprocess, "run", gnome)
    monkeypatch.setattr(guard_system.shutil, "which", lambda name: "/usr/bin/gsettings")
    monkeypatch.setattr(switch.sys, "platform", "linux")
    sw = make_switch(switch.LinuxSystem())
    result = sw.turn_on(GW)
    line = '[ -f "%s" ] && . "%s"' % (home / "env.sh", home / "env.sh")
    assert any(line in n for n in result["notes"])
    assert "ANTHROPIC_BASE_URL" in (home / "env.sh").read_text()
    assert gnome.values == {"mode": "auto", "autoconfig-url": PAC}
    term = next(s for s in sw.status(GW)["surfaces"] if s["id"] == "terminal")
    assert term["state"] == "needs you" and term["steps"][0]["copy"] == line and "no shell profile loads" in term["sentence"]
    rc = tmp_path / "user" / ".zshrc"
    assert not rc.exists()                                                   # never written without --install-shell
    rc.write_text("# mine\n" + line + "\n")                                  # the person added the line by hand
    term = next(s for s in sw.status(GW)["surfaces"] if s["id"] == "terminal")
    assert term["state"] == "on"
    sw.turn_off()
    assert not (home / "env.sh").exists() and gnome.values == {"mode": "none", "autoconfig-url": ""}
    assert rc.read_text() == "# mine\n" + line + "\n"                        # their own line is theirs; it does nothing now


def test_linux_without_a_known_desktop_gives_the_steps_instead_of_pretending(monkeypatch, home):
    monkeypatch.setattr(guard_system.shutil, "which", lambda name: None)
    sw = make_switch(switch.LinuxSystem())
    result = sw.turn_on(GW)
    assert any("Guard cannot change the proxy setting on this system" in n for n in result["notes"])
    assert sw.store.get_setting("switch")["guard"] == "manual"
    everything = next(s for s in sw.status(GW)["surfaces"] if s["id"] == "everything")
    assert everything["state"] == "needs you" and everything["steps"][0]["copy"] == PAC
    assert sw.status(GW)["state"] == "needs you"


def test_make_system(monkeypatch):
    assert isinstance(switch.make_system("darwin"), switch.MacSystem)
    assert isinstance(switch.make_system("win32"), switch.WindowsSystem)
    assert isinstance(switch.make_system("linux"), switch.LinuxSystem)
    monkeypatch.setenv("EXTRATUNNEL_SWITCH_SYSTEM", "sandbox")
    assert isinstance(switch.make_system("darwin"), switch.SandboxSystem)
