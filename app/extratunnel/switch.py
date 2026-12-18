# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The Switch: one action turns every piece of ExtraTunnel on for this computer, one turns it off,
and the status says, surface by surface, what is really happening.

    turn on    1. make sure two gateway tokens exist (tools: `agent` profile, browser: `chat` profile)
               2. point command-line and desktop tools at the gateway (ANTHROPIC_BASE_URL, OPENAI_BASE_URL,
                  OPENAI_API_BASE): the operating system's per-user environment, plus env.sh / env.ps1 / env.fish
               3. turn Guard on (the same code as `extratunnel guard on`)
               4. record it (settings table, key "switch", and an event)
    turn off   undo 2 and 3 exactly; tokens stay
    status     browser, terminal tools, SDK apps, desktop apps, everything else, phones

There are two ways to do step 2, picked by `mode`:

    gateway    (the default) only the AI tools are pointed at ExtraTunnel, by address: ANTHROPIC_BASE_URL,
               OPENAI_BASE_URL, OPENAI_API_BASE. Nothing else on the computer is sent anywhere new: git, npm, pip
               and curl do not know ExtraTunnel exists, so a stopped or crashed ExtraTunnel cannot cut them off.
    intercept  an explicit choice by an admin (`extratunnel switch on --intercept`, {"mode": "intercept"}): the
               switch makes sure the device certificate exists and is trusted for this user, sends terminal tools
               through the local proxy (HTTPS_PROXY, HTTP_PROXY) and tells them about the certificate
               (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE), and turns interception on
               for provider APIs. No tool needs its own setting; the price is that every program that follows
               those variables depends on ExtraTunnel running.
    auto       the way this installation chose last time it was given one by name; "gateway" until then.

Separately from that choice, a chat site the owner has switched on (chatgpt.com, claude.ai, gemini.google.com)
is opened on this device for browsers. That needs the certificate too, and nothing in any shell.

    disconnect (pause)   sealing stops at once and nothing that is open is cut. Whatever sends more than AI
                         tools' own calls to ExtraTunnel (the proxy and certificate variables, Claude Code's
                         proxy settings) is taken off the computer; the proxy rules answer DIRECT for
                         everything; requests still arriving from programs opened earlier are handed on untouched.
    stop (park)          every setting comes off, so nothing points at an address that no longer answers.
    start (unpark)       what was there is put back, checking each setting first and writing only what differs.

Turning off undoes either way exactly. The certificate stays trusted until `extratunnel switch remove-certificate`.

What the server calls:      switch.register(app, ctx)
What the command line uses: Switch(store, system=..., live=...) directly when the server is not running

Every change to the machine goes through a "system" object (MacSystem, WindowsSystem, LinuxSystem), so
tests and --dry-run can stand in for it. SandboxSystem is a pretend machine kept in a file; it is used when
EXTRATUNNEL_SWITCH_SYSTEM=sandbox, which is how the HTTP behaviour is tested without touching a real setting.
Nothing in this module runs at import time. Details per platform are in app/SWITCH.md.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from .config import home, package_dir

SETTING = "switch"
TOKENS_FILE = "switch-tokens.json"     # the two raw tokens; environment variables need the raw value
STATE_FILE = "switch-state.json"       # what was changed and what was there before, so Off can undo it
LOCAL_KEY_FILE = "switch-local.key"    # lets `extratunnel switch` and the menu-bar item talk to the local server
SANDBOX_FILE = "switch-sandbox.json"
ENV_FILES = ("env.sh", "env.ps1", "env.fish")
TOKEN_NAMES = {"agent": "This computer's tools (the Switch)", "chat": "Browser extension (the Switch)"}
BASE_VARS = ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE")
PROXY_VARS = ("HTTPS_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY")
# Interception: which variable tells which tool about the device certificate (sources in app/INTERCEPT.md).
#   NODE_EXTRA_CA_CERTS  Node, Claude Code, Gemini CLI: ADDS the file to the built-in roots
#   SSL_CERT_FILE        OpenSSL-based tools: Python (ssl, httpx), curl, Codex: REPLACES the default roots, so it
#   REQUESTS_CA_BUNDLE   Python requests           points at a bundle of public roots + the device certificate
#   CURL_CA_BUNDLE       curl
# GIT_SSL_CAINFO is deliberately not set: git never talks to a host the tunnel opens, so it needs nothing.
CA_VARS = ("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")
INTERCEPT_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY") + CA_VARS
MODES = ("auto", "intercept", "gateway")
WAY_SETTING = "switch_way"             # the way an admin chose by name ("intercept" or "gateway"); "auto" follows it
DEFAULT_WAY = "gateway"
NO_PROXY = "localhost,127.0.0.1,::1"
PROFILE_BEGIN = "# >>> ExtraTunnel switch >>>"
PROFILE_END = "# <<< ExtraTunnel switch <<<"
ON, OFF, NEEDS, NOT_COVERED = "on", "off", "needs you", "not covered"
_OWN_BASE = re.compile(r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?/t/et_")
_LOOPBACK = ("127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1")


from . import protection, toolconfig  # noqa: E402
from . import apps as apps_mod  # noqa: E402
from . import stance as stance_mod  # noqa: E402


# Who flipped the switch, kept on switch_paused / switch_resumed so an unexpected switch-off can be traced.
SOURCES = ("menu", "panel", "web", "cli", "quit", "startup", "other")


def switch_source(value):
    """One of SOURCES; anything unknown or missing is "other"."""
    return value if isinstance(value, str) and value in SOURCES else "other"


class SwitchError(RuntimeError):
    """The switch could not be flipped. The message is written for the person at the computer."""


def reason_code(exc) -> str:
    """A short, stable word for why a change did not happen, so a screen need not read the sentence."""
    code = getattr(exc, "code", None)
    if code:
        return str(code)
    text = str(exc).lower()
    if "dialog was cancelled" in text or "was refused or the dialog" in text:
        return "permission_cancelled"
    if "was not answered" in text:
        return "permission_not_answered"
    return "failed"


def _run(args, timeout=15):
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SwitchError("Could not run %s: %s" % (args[0], exc))
    if done.returncode != 0:
        raise SwitchError("%s failed: %s" % (" ".join(args[:3]), (done.stderr or done.stdout or "").strip()[:300]))
    return done.stdout


def _write_private(path, text):
    """Write a file only this user can read (0600), replacing it in one step."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def mask(value):
    """A token as it may be printed: enough to recognise, not enough to use."""
    return re.sub(r"et_[A-Za-z0-9_-]{6,}", lambda m: m.group(0)[:9] + "…", value or "")


# ---------------------------------------------------------------------------- the machine
class MacSystem:
    """launchd's per-user environment: apps and terminals opened afterwards inherit it. It lasts until
    the user logs out or restarts, which is why the status checks it instead of trusting the record."""
    name = "macOS"
    session_wide = True
    reopen = "Apps and terminal apps opened from now on have it. One that was already open keeps its old setting until it is quit and reopened"

    def env_read(self, name):
        value = _run(["launchctl", "getenv", name]).rstrip("\n")
        return {"value": value} if value else None

    def env_write(self, name, record):
        if record and record.get("value"):
            _run(["launchctl", "setenv", name, record["value"]])
        else:
            _run(["launchctl", "unsetenv", name])

    def env_plan(self, name, value):
        return ["launchctl", "setenv", name, value] if value else ["launchctl", "unsetenv", name]

    def announce(self):
        return []

    def guard_backend(self):
        from .guard import system as guard_system
        return guard_system.backend("darwin")

    def trust_store(self):
        from .intercept import ca
        return ca.trust_store("darwin")


class WindowsSystem:
    """The user's environment in the registry (HKCU\\Environment), then a WM_SETTINGCHANGE broadcast so that
    Explorer and new consoles read it again. This is what `setx` does; the registry is used directly
    because setx cannot delete a variable or keep its type."""
    name = "Windows"
    session_wide = True
    reopen = "Programs and consoles opened from now on have it. One that was already open keeps its old setting until it is closed and reopened"
    KEY = "Environment"

    def _winreg(self):
        import winreg
        return winreg

    def env_read(self, name):
        winreg = self._winreg()
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.KEY, 0, winreg.KEY_READ) as key:
                value, kind = winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise SwitchError("Could not read the user environment in the registry: %s" % exc)
        return {"value": value, "type": kind}

    def env_write(self, name, record):
        winreg = self._winreg()
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.KEY, 0, winreg.KEY_SET_VALUE) as key:
                if record and record.get("value") is not None:
                    winreg.SetValueEx(key, name, 0, record.get("type") or winreg.REG_SZ, record["value"])
                else:
                    try:
                        winreg.DeleteValue(key, name)
                    except FileNotFoundError:
                        pass
        except OSError as exc:
            raise SwitchError("Could not write the user environment in the registry: %s" % exc)

    def env_plan(self, name, value):
        return ["setx", name, value] if value else ["reg", "delete", "HKCU\\Environment", "/v", name, "/f"]

    def announce(self):
        """Tell running programs that the environment changed (HWND_BROADCAST, WM_SETTINGCHANGE, "Environment")."""
        try:
            import ctypes
            result = ctypes.c_size_t()
            ok = ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result))
        except (AttributeError, OSError) as exc:
            return ["The variables were written, but Windows could not be told to re-read them (%s). Sign out and in again." % exc]
        return [] if ok else ["The variables were written, but the change broadcast reported a failure. Sign out and in again if a new console does not have them."]

    def guard_backend(self):
        from .guard import system as guard_system
        return guard_system.backend("win32")

    def trust_store(self):
        from .intercept import ca
        return ca.trust_store("win32")


class LinuxSystem:
    """Linux has no per-user environment that every desktop reads, so the switch writes env.sh and the
    shell profile has to load it: one line, added by hand or with --install-shell."""
    name = "Linux"
    session_wide = False
    reopen = "Shells started after the line is in your shell profile have it"

    def env_read(self, name):
        return None

    def env_write(self, name, record):
        return None

    def env_plan(self, name, value):
        return None

    def announce(self):
        return []

    def guard_backend(self):
        from .guard import system as guard_system
        return guard_system.backend("linux")

    def trust_store(self):
        from .intercept import ca
        return ca.trust_store("linux")


class _SandboxGuard:
    name = "the sandbox"

    def __init__(self, system):
        self.system = system

    def read(self):
        return {"pac": dict(self.system.load().get("pac") or {"url": None, "enabled": False})}

    def plan_apply(self, url):
        return [["(sandbox)", "set-auto-proxy", url]]

    def plan_restore(self, saved):
        return [["(sandbox)", "restore-auto-proxy", json.dumps(saved.get("pac"))]]

    def apply(self, url):
        if self.system.load().get("fail_guard"):
            return ["The sandbox was told to refuse the proxy setting."]
        self.system.save(pac={"url": url, "enabled": True})
        return []

    def restore(self, saved):
        self.system.save(pac=saved.get("pac") or {"url": None, "enabled": False})
        return []

    def points_at(self, state, url):
        from .guard.system import same_pac
        return bool(state.get("pac", {}).get("enabled")) and same_pac(state["pac"].get("url"), url)

    def describe(self, state):
        pac = state.get("pac") or {}
        return ["sandbox: %s%s" % (pac.get("url") or "no address", " (on)" if pac.get("enabled") else " (off)")]


class _SandboxTrust:
    """A pretend trust store: which certificate fingerprints the pretend machine trusts."""
    name = "the sandbox"
    manual = False

    def __init__(self, system):
        self.system = system

    @staticmethod
    def _print(cert_path):
        import hashlib
        try:
            return hashlib.sha256(Path(cert_path).read_bytes()).hexdigest()
        except OSError:
            return None

    def is_trusted(self, cert_path, sha1=None):
        fp = self._print(cert_path)
        return bool(fp) and fp in (self.system.load().get("trusted") or [])

    def plan_install(self, cert_path):
        return [["(sandbox)", "trust-certificate", str(cert_path)]]

    def plan_remove(self, cert_path, sha1):
        return [["(sandbox)", "untrust-certificate", str(cert_path)]]

    def install(self, cert_path):
        from .intercept.ca import CAError
        if self.system.load().get("fail_trust"):
            raise CAError("The certificate was not trusted because the password dialog was cancelled. Nothing was changed.")
        self.system.save(trusted=sorted(set(self.system.load().get("trusted") or []) | {self._print(cert_path)}))
        return ["(sandbox) the certificate is trusted"]

    def remove(self, cert_path, sha1):
        fp = self._print(cert_path)
        self.system.save(trusted=[t for t in (self.system.load().get("trusted") or []) if t != fp])
        return []

    def steps(self, cert_path):
        return ["(sandbox) trust-certificate %s" % cert_path]


class SandboxSystem:
    """A pretend machine in one JSON file. Nothing outside that file changes."""
    name = "the sandbox"
    session_wide = True
    reopen = "This is a sandbox, so no real program sees these variables"

    def __init__(self, path=None):
        self.path = Path(path) if path else home() / SANDBOX_FILE
        self.calls = []

    def load(self):
        return _read_json(self.path) or {}

    def save(self, **changes):
        data = self.load()
        data.update(changes)
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def env_read(self, name):
        value = (self.load().get("env") or {}).get(name)
        return {"value": value} if value else None

    def env_write(self, name, record):
        data = self.load()
        if name in (data.get("fail_env") or []):
            raise SwitchError("The sandbox was told to refuse %s." % name)
        env = dict(data.get("env") or {})
        if record and record.get("value"):
            env[name] = record["value"]
        else:
            env.pop(name, None)
        self.calls.append((name, record.get("value") if record else None))
        self.save(env=env)

    def env_plan(self, name, value):
        return ["(sandbox)", "setenv", name, value] if value else ["(sandbox)", "unsetenv", name]

    def announce(self):
        return []

    def guard_backend(self):
        return _SandboxGuard(self)

    def trust_store(self):
        return _SandboxTrust(self)


def make_system(platform=None):
    if os.environ.get("EXTRATUNNEL_SWITCH_SYSTEM") == "sandbox":
        return SandboxSystem()
    platform = platform or sys.platform
    if platform == "darwin":
        return MacSystem()
    if platform in ("win32", "cygwin"):
        return WindowsSystem()
    return LinuxSystem()


# ---------------------------------------------------------------------------- values
def env_values(gateway, agent_token):
    base = gateway.rstrip("/") + "/t/" + agent_token
    return {"ANTHROPIC_BASE_URL": base, "OPENAI_BASE_URL": base + "/v1", "OPENAI_API_BASE": base + "/v1"}


def proxy_values(proxy_address):
    """The optional "terminal proxy": command-line tools that do not ask the operating system for a proxy
    are sent through Guard as well. NODE_USE_ENV_PROXY makes Node programs read HTTPS_PROXY."""
    return {"HTTPS_PROXY": "http://" + proxy_address, "NO_PROXY": NO_PROXY, "NODE_USE_ENV_PROXY": "1"}


def intercept_values(proxy_address, authority, no_proxy=None):
    """Interception mode: terminal tools go through the local proxy and are told about the device certificate.
    Nothing here names a provider or a tool; whatever the tool calls is sealed, passed or refused by host."""
    proxy = "http://" + proxy_address
    keep = [p for p in (no_proxy or "").split(",") if p.strip() and p.strip() not in NO_PROXY.split(",")]
    return {"HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "NO_PROXY": ",".join(NO_PROXY.split(",") + keep), "NODE_USE_ENV_PROXY": "1",
            "NODE_EXTRA_CA_CERTS": str(authority.extra_path), "SSL_CERT_FILE": str(authority.bundle_path),
            "REQUESTS_CA_BUNDLE": str(authority.bundle_path), "CURL_CA_BUNDLE": str(authority.bundle_path)}


def _q(value):
    return "'" + str(value).replace("'", "'\\''") + "'"


def env_file_text(kind, values):
    head = "ExtraTunnel switch: sends this shell's AI tools through the gateway. Written by `extratunnel switch on`; removed by `switch off`."
    if kind == "env.ps1":
        return "# %s\n%s\n" % (head, "\n".join("$env:%s = '%s'" % (k, str(v).replace("'", "''")) for k, v in values.items()))
    if kind == "env.fish":
        return "# %s\n%s\n" % (head, "\n".join("set -gx %s %s" % (k, _q(v)) for k, v in values.items()))
    return "# %s\n%s\n" % (head, "\n".join("export %s=%s" % (k, _q(v)) for k, v in values.items()))


def _tilde(path):
    path, user = str(path), os.path.expanduser("~")
    return "$HOME" + path[len(user):] if user not in ("", "~") and path.startswith(user + os.sep) else path


def shell_line(kind="sh"):
    """The one line a shell profile needs. It does nothing while the switch is off (the file is not there)."""
    path = _tilde(home() / ("env.fish" if kind == "fish" else "env.sh"))
    if kind == "fish":
        return 'test -f "%s"; and source "%s"' % (path, path)
    return '[ -f "%s" ] && . "%s"' % (path, path)


def shell_profiles():
    """(path, kind) of the profile files of the shell this user runs."""
    user = Path(os.path.expanduser("~"))
    shell = os.path.basename(os.environ.get("SHELL") or "")
    if shell == "fish":
        return [(user / ".config" / "fish" / "config.fish", "fish")]
    if shell == "bash":
        return [(user / (".bash_profile" if sys.platform == "darwin" and (user / ".bash_profile").exists() else ".bashrc"), "sh")]
    if shell == "zsh" or sys.platform == "darwin":
        return [(user / ".zshrc", "sh")]
    return [(user / ".profile", "sh")]


def open_terminal_hint():
    """What to type in a terminal that was open before the switch was turned on."""
    if os.name == "nt":
        return ". " + str(home() / "env.ps1")
    return "source " + _tilde(home() / "env.sh")


def profile_block(kind):
    return "\n%s\n%s\n%s\n" % (PROFILE_BEGIN, shell_line(kind), PROFILE_END)


def profile_has_line(path):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(str(p) in text for p in (_tilde(home() / "env.sh"), home() / "env.sh", _tilde(home() / "env.fish"), home() / "env.fish"))


# ---------------------------------------------------------------------------- what the server knows right now
class Live:
    """Facts only a running server has. With server=False the status says so instead of guessing."""

    def __init__(self, server=False, guard_running=False, guard_error=None, proxy_address="127.0.0.1:8788", extension_age=None,
                 intercept=False, gateway=None):
        self.server, self.guard_running, self.guard_error = server, guard_running, guard_error
        self.proxy_address, self.extension_age = proxy_address, extension_age
        self.intercept = intercept          # can the running server open AI traffic on this device?
        self.gateway = dict(gateway or {})  # requests tools sent to the gateway since the server started, by outcome


def live_from_ctx(ctx, client=None):
    from . import guard
    host = guard.STATE.host
    host = "127.0.0.1" if host in _LOOPBACK or host in ("0.0.0.0", "::") else ("[%s]" % host if ":" in host else host)
    try:
        from . import intercept
        can_open = guard.running() and intercept.current() is not None and intercept.current() is getattr(guard.STATE.proxy, "interceptor", None)
    except ImportError:
        can_open = False
    return Live(server=True, guard_running=guard.running(), guard_error=guard.STATE.error,
                proxy_address="%s:%d" % (host, guard.STATE.port), extension_age=guard.heartbeat_age(ctx, client),
                intercept=can_open, gateway=getattr(ctx, "gateway", None))


# ---------------------------------------------------------------------------- coding tools (sources in app/SWITCH.md)
TOOLS = (("claude", "Claude Code"), ("codex", "Codex"), ("aider", "aider"), ("gemini", "Gemini CLI"), ("cursor-agent", "Cursor CLI"))
TOOL_NAMES = {"claude": "Claude Code"}
RUNNING_TOOLS = {"claude": "Claude Code", "codex": "Codex", "aider": "aider", "gemini": "Gemini CLI", "cursor-agent": "Cursor CLI",
                 "opencode": "opencode", "goose": "Goose", "amp": "Amp"}
_EXTRA_BIN = ("~/.local/bin", "/opt/homebrew/bin", "/usr/local/bin", "~/.npm-global/bin", "~/.bun/bin", "~/.cargo/bin", "~/.volta/bin")


def find_tool(cmd):
    found = shutil.which(cmd)
    if found:
        return found
    for folder in _EXTRA_BIN:
        candidate = Path(os.path.expanduser(folder)) / cmd
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _claude_settings():
    """Claude Code settings files whose `env` block wins over the environment (see SWITCH.md)."""
    user = Path(os.path.expanduser("~"))
    paths = [user / ".claude" / "settings.json"]
    if sys.platform == "darwin":
        paths.append(Path("/Library/Application Support/ClaudeCode/managed-settings.json"))
    elif sys.platform in ("win32", "cygwin"):
        paths.append(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode" / "managed-settings.json")
    else:
        paths.append(Path("/etc/claude-code/managed-settings.json"))
    out = []
    for path in paths:
        data = _read_json(path)
        if isinstance(data, dict) and isinstance(data.get("env"), dict):
            out.append((path, data["env"]))
    return out


def _codex_base():
    try:
        text = (Path(os.path.expanduser("~")) / ".codex" / "config.toml").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    hit = re.search(r'^\s*openai_base_url\s*=\s*["\']([^"\']*)["\']', text, re.M)
    return hit.group(1) if hit else None


def _codex_signed_in_with_chatgpt():
    """Is Codex signed in with a ChatGPT account (no API key)? Then it posts to chatgpt.com/backend-api/codex and
    ignores openai_base_url. Read from its auth.json; only the shape is looked at, never a value."""
    root = Path(os.environ.get("CODEX_HOME") or os.path.join(os.path.expanduser("~"), ".codex"))
    data = _read_json(root / "auth.json")
    if not isinstance(data, dict):
        return False
    mode = str(data.get("auth_mode") or "").lower()
    if mode:
        return mode == "chatgpt"
    return bool(data.get("tokens")) and not data.get("OPENAI_API_KEY")


def tool_report(cmd, name, path, values, secrets_ok, proxied, chat_sites=None):
    """One found tool: does it follow what the switch set? `values` are the variables as they should be.
    `chat_sites`: the chat sites that are opened and sealed right now (Codex signed in with ChatGPT goes to one)."""
    out = {"cmd": cmd, "name": name, "path": path, "state": ON, "label": "Sealed", "sentence": "", "steps": []}
    anthropic, openai = values["ANTHROPIC_BASE_URL"], values["OPENAI_BASE_URL"]
    if cmd == "claude":
        out["sentence"] = "Follows ANTHROPIC_BASE_URL. Its own sign-in or API key is passed through."
        for file, env in _claude_settings():
            other = env.get("ANTHROPIC_BASE_URL")
            cloud = [k for k in env if k.startswith("CLAUDE_CODE_USE_") and str(env[k]).lower() not in ("", "0", "false")]
            if cloud:
                out.update(state=NOT_COVERED, label="Not covered", sentence="%s sets %s, which sends Claude Code to a cloud provider "
                           "the gateway does not seal. For Claude Code a settings file wins over the switch." % (file, cloud[0]))
            elif other and other != anthropic:
                out.update(state=NEEDS, label="Needs you", sentence="%s sets its own ANTHROPIC_BASE_URL, and for Claude Code a settings "
                           "file wins over the environment. Remove that line, or set it to the gateway address." % file)
                out["steps"] = [{"text": "Value for ANTHROPIC_BASE_URL in that file", "copy": anthropic if secrets_ok else None, "secret": True}]
    elif cmd == "codex":
        if _codex_signed_in_with_chatgpt():
            if proxied and (chat_sites or {}).get("chatgpt"):
                out["sentence"] = ("Signed in with ChatGPT, so Codex talks to chatgpt.com. It goes through the terminal proxy and "
                                   "ChatGPT's sealing, which is on. Not checked with a real ChatGPT sign-in yet.")
            else:
                out.update(state=NOT_COVERED, label="Not covered", sentence="Signed in with ChatGPT, so Codex talks to chatgpt.com "
                           "and skips its address setting: what you send is not sealed. Sign Codex in with an API key "
                           "(codex login --with-api-key) to have it sealed.")
        elif _codex_base() == openai:
            out["sentence"] = "Its settings file points at the gateway. Tested with an API key only, not with a ChatGPT sign-in."
        else:
            out.update(state=NEEDS, label="Needs you", sentence="Codex takes its address from its own settings file, not from the "
                       "environment. Add one line to ~/.codex/config.toml. Not tested with a ChatGPT sign-in.")
            out["steps"] = [{"text": "Line for ~/.codex/config.toml", "copy": 'openai_base_url = "%s"' % openai if secrets_ok else None, "secret": True}]
    elif cmd == "aider":
        out["sentence"] = ("Follows OPENAI_API_BASE for OpenAI-format models, and reaches Claude models through LiteLLM, which reads "
                           "ANTHROPIC_BASE_URL. Any other provider it is pointed at is not covered.")
    elif cmd == "gemini":
        out.update(state=NOT_COVERED, label="Not covered", sentence="Speaks only Google's own API format, which the gateway does not "
                   "seal. " + ("Guard refuses Google's AI addresses for tools that follow HTTPS_PROXY; Google's settings page does not say "
                               "whether this one does." if proxied else "As a command-line tool it does not ask the operating system for a "
                               "proxy either, so Guard does not see it."))
    elif cmd == "cursor-agent":
        if proxied:
            out.update(label="Blocked", sentence="Cannot be sealed: it sends everything through Cursor's own servers. With the terminal "
                       "proxy on, it follows HTTPS_PROXY and Guard refuses Cursor's addresses.")
        else:
            out.update(state=NOT_COVERED, label="Not covered", sentence="Cannot be sealed: it sends everything through Cursor's own "
                       "servers and has no address setting. As a command-line tool it does not ask the operating system for a proxy "
                       "either, so Guard does not see it.")
    return out


# ---------------------------------------------------------------------------- the switch
class Switch:
    def __init__(self, store, system=None, live=None):
        self.store = store
        self.system = system or make_system()
        self.live = live or Live()
        self._lock = threading.RLock()
        self._cache = {}

    # --- records ---------------------------------------------------------------
    def setting(self):
        return self.store.get_setting(SETTING) or {"on": False}

    def state(self):
        return _read_json(home() / STATE_FILE)

    def first_admin(self):
        row = self.store.one("SELECT id FROM users WHERE role='admin' AND disabled=0 ORDER BY created LIMIT 1")
        return row["id"] if row else None

    def way(self):
        """How coding tools are connected when nobody says: "gateway" (by address) unless an admin chose "intercept",
        on the command line or the API, or for a whole installation with EXTRATUNNEL_WAY=intercept."""
        saved = self.store.get_setting(WAY_SETTING) or {}
        if isinstance(saved, dict) and saved.get("way") in ("intercept", "gateway"):
            return saved["way"]
        env = (os.environ.get("EXTRATUNNEL_WAY") or "").strip().lower()
        return env if env in ("intercept", "gateway") else DEFAULT_WAY

    def stance(self):
        return stance_mod.read(self.store)

    def token_ids(self):
        """The ids of the Switch's own two tokens (the gateway treats these as off while not connected)."""
        def read():
            saved = _read_json(home() / TOKENS_FILE) or {}
            return frozenset(v.get("id") for v in saved.values() if isinstance(v, dict) and v.get("id"))
        return self._cached("token-ids", read)

    @staticmethod
    def _opening(state):
        """Does this set-up open AI traffic on this device (certificate in use)? Records written before chat
        sites could be opened on their own say so by their mode."""
        return bool(state.get("opening", state.get("mode") == "intercept"))

    def _sites_on(self):
        try:
            from .intercept import engine as intercept_engine
            return [n for n, on in intercept_engine.read_settings(self.store)["sites"].items() if on]
        except ImportError:
            return []

    # --- tokens ----------------------------------------------------------------
    def _token_ok(self, raw):
        from .crypto import token_hash
        if not raw:
            return False
        row = self.store.one("SELECT user_id FROM tokens WHERE token_hash=? AND revoked=0", (token_hash(raw),))
        if not row:
            return False
        user = self.store.one("SELECT disabled FROM users WHERE id=?", (row["user_id"],))
        return bool(user) and not user["disabled"]

    def tokens(self):
        """The raw tokens that still work, by profile: {"agent": "et_...", "chat": "et_..."}."""
        saved = _read_json(home() / TOKENS_FILE) or {}
        return {kind: saved[kind]["token"] for kind in TOKEN_NAMES
                if isinstance(saved.get(kind), dict) and self._token_ok(saved[kind].get("token"))}

    def ensure_tokens(self, user_id=None):
        from .crypto import new_id, new_token, token_hash
        have = self.tokens()
        if len(have) == len(TOKEN_NAMES):
            return have
        user_id = user_id or self.first_admin()
        if not user_id:
            raise SwitchError("Nobody has an account on this ExtraTunnel yet. Open it, create the first account, then turn the switch on.")
        saved = {k: v for k, v in (_read_json(home() / TOKENS_FILE) or {}).items() if k in have}
        for kind, name in TOKEN_NAMES.items():
            if kind in have:
                continue
            raw, tid = new_token("et"), new_id("t_")
            self.store.run("INSERT INTO tokens(id,user_id,name,token_hash,prefix,profile,created) VALUES(?,?,?,?,?,?,?)",
                           (tid, user_id, name, token_hash(raw), raw[:9], kind, int(time.time())))
            self.store.event("token_created", user_id, token=tid, profile=kind, by="switch")
            saved[kind] = {"id": tid, "token": raw, "user": user_id}
            have[kind] = raw
        _write_private(home() / TOKENS_FILE, json.dumps(saved, indent=2))
        return have

    # --- reading the machine (cached briefly: the screen and the menu-bar item both poll) ----------
    def _cached(self, key, fn, ttl=2.0):
        hit = self._cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        value = fn()
        self._cache[key] = (time.time(), value)
        return value

    def _env_now(self, names):
        def read():
            out = {}
            for name in names:
                try:
                    rec = self.system.env_read(name)
                    out[name] = rec["value"] if rec else None
                except SwitchError as exc:
                    out[name] = None
                    out["!"] = str(exc)
            return out
        return self._cached(("env",) + tuple(names), read)

    def _guard_now(self, pac_url):
        def read():
            from .guard import catalogue
            cat = catalogue.current(self.store)
            info = {"mode": cat.mode, "classes": dict(cat.class_modes), "patterns": sum(cat.counts().values()),
                    "pinned": cat.mode_setting != catalogue.FOLLOW,       # an admin set Guard's mode; else it follows the stance
                    "points": False, "lines": [], "manual": False, "error": None}
            try:
                be = self.system.guard_backend()
                info["backend"] = be.name
                if getattr(be, "manual", False):
                    info["manual"], info["lines"] = True, be.steps(pac_url)
                else:
                    current = be.read()
                    info["points"], info["lines"] = bool(be.points_at(current, pac_url)), be.describe(current)
            except Exception as exc:  # the setting could not be read; say so rather than assume
                info["error"] = str(exc)
            return info
        return self._cached(("guard", pac_url), read)

    # --- on ----------------------------------------------------------------------
    def turn_on(self, gateway, user_id=None, dry_run=False, install_shell=None, terminal_proxy=False, mode="auto", source="other"):
        """Returns {"ok", "changed": [...], "notes": [...], "plan": [...]}. Raises SwitchError, having
        put back whatever it had already changed, if any step fails.
        `mode`: "gateway" points the AI tools at the gateway by address (the default way), "intercept" opens AI
        traffic on this device for every program (an admin's explicit choice), "auto" is the way this
        installation chose last time one was named, "gateway" until then.
        `install_shell`: None means yes when opening traffic for terminal tools (so a new terminal tab has the
        setting without its app being reopened), no otherwise.
        After pause() this only switches sealing back on and puts back what the pause took off.
        `source`: who asked (one of SOURCES), kept on the switch_resumed event so a change can be traced."""
        if mode not in MODES:
            raise SwitchError("mode must be one of: %s." % ", ".join(MODES))
        with self._lock:
            result = self._turn_on(gateway.rstrip("/"), user_id, dry_run, install_shell, terminal_proxy, mode, source=source)
            if mode != "auto" and not dry_run and self.way() != mode:
                self.store.set_setting(WAY_SETTING, {"way": mode})     # a way named by an admin is kept for next time
                self.store.event("switch_way", user_id, way=mode)
            return result

    def _intercept_parts(self):
        from . import intercept
        try:
            return intercept.authority(), self.system.trust_store(), intercept.names()
        except ImportError as exc:
            raise SwitchError("This ExtraTunnel cannot open AI traffic on this device (%s). Turn the switch on with --base-url instead." % exc)

    def _certificate_plan(self, plan, notes):
        """What the certificate still needs, added to `plan` and `notes`. Returns (authority, trust store, names)."""
        from .intercept import ca as ca_mod
        auth, trust, names = self._intercept_parts()
        try:
            have_cert = auth.load() is not None
            trusted = trust.is_trusted(auth.cert_path, (auth.fingerprints() or {}).get("sha1")) if have_cert else False
        except ca_mod.CAError as exc:
            raise SwitchError("%s Nothing was changed." % exc)
        if not have_cert:
            plan.append({"what": "Create the ExtraTunnel certificate for this device in %s (its key readable only by you; "
                                 "valid only for %d AI host names, for %d days)" % (home(), len(names), ca_mod.ROOT_DAYS)})
        elif not all(ca_mod.covered(n, auth.names()) for n in names):
            notes.append("The certificate on this computer was made before some AI hosts could be sealed. Those hosts stay "
                         "blocked until you run `extratunnel switch remove-certificate` and turn the switch on again.")
        if trusted is not True:
            if getattr(trust, "manual", False):
                notes.extend(trust.steps(auth.cert_path))
            else:
                plan.append({"what": "Trust that certificate for your user, for TLS servers only (%s asks for your password once)" % trust.name,
                             "cmd": list(trust.plan_install(auth.cert_path)[0])})
        return auth, trust, names

    def _certificate_ready(self, auth, trust, names, user_id, changed, also=()):
        """Make the device certificate if it is missing and have this user trust it if they do not yet (the operating
        system's dialog is the consent). Raises SwitchError when that does not happen."""
        from .intercept import ca as ca_mod
        try:
            _, created = auth.ensure(names)
            if created:
                changed.append("Certificate created in %s" % home())
                self.store.event("certificate_created", user_id, fingerprint=(auth.fingerprints() or {}).get("sha256"))
            sha1 = (auth.fingerprints() or {}).get("sha1")
            if not getattr(trust, "manual", False) and trust.is_trusted(auth.cert_path, sha1) is not True:
                trust.install(auth.cert_path)
                if trust.is_trusted(auth.cert_path, sha1) is not True:
                    raise ca_mod.CAError("The certificate was added but %s still does not trust it." % trust.name)
                changed.append("Certificate trusted for your user")
                self.store.event("certificate_trusted", user_id, fingerprint=(auth.fingerprints() or {}).get("sha256"))
            # keep whatever certificate files these variables already named (a company root, say) trusted too
            auth.write_bundles([a for a in also if a])
        except ca_mod.CAError as exc:
            raise SwitchError(str(exc))

    def _turn_on(self, gateway, user_id, dry_run, install_shell, terminal_proxy, mode="auto", source="other"):
        from .guard import system as guard_system
        system, pac_url = self.system, gateway + "/proxy.pac"
        can_open = bool(getattr(self.live, "intercept", False))
        notes, plan = [], []
        way = self.way() if mode == "auto" else mode
        if way == "intercept" and self.live.server and self.live.guard_running and not can_open:
            if mode == "intercept":
                raise SwitchError("This ExtraTunnel server cannot open AI traffic on this device, so nothing was changed. "
                                  "Turn the switch on with --base-url to use the per-tool address setting instead.")
            way = "gateway"
            notes.append("This ExtraTunnel server cannot open AI traffic on this device, so the tools are pointed at the "
                         "gateway by address instead.")
        intercepting = way == "intercept"
        if not self.live.server:
            raise SwitchError("ExtraTunnel is not running, so there is nothing to switch on. Start it with: extratunnel up")
        if not self.live.guard_running:
            raise SwitchError("ExtraTunnel is running without Guard%s, so the switch would only be half on. Nothing was changed. "
                              "Stop the server and start it with: extratunnel up   (or: extratunnel serve --guard)"
                              % (" (%s)" % self.live.guard_error.rstrip(".") if self.live.guard_error else ""))
        # A chat site the owner switched on is opened for browsers whichever way the tools are connected.
        sites_on = self._sites_on() if can_open else []
        opening = intercepting or bool(sites_on)
        sandbox = isinstance(system, SandboxSystem)
        if install_shell is None:
            install_shell = intercepting and not sandbox
        setting_now, old_state = self.setting(), self.state() or {}
        if not dry_run and setting_now.get("paused") and old_state.get("mode") == way and self._opening(old_state) == opening \
                and not terminal_proxy and self._ready(old_state, pac_url):
            return self._resume(user_id, setting_now, old_state, source)
        be = system.guard_backend()
        manual = getattr(be, "manual", False)
        try:
            guard_before = {} if manual else be.read()
        except Exception as exc:
            raise SwitchError("Could not read this computer's proxy setting, so nothing was changed. %s" % exc)

        have = self.tokens()
        tokens = have if dry_run else self.ensure_tokens(user_id)
        agent = tokens.get("agent") or "<new token>"
        values = env_values(gateway, agent)
        for kind in TOKEN_NAMES:
            if kind not in have:
                plan.append({"what": "Create a gateway token: %s (%s profile)" % (TOKEN_NAMES[kind], kind)})
        if len(have) < len(TOKEN_NAMES):
            plan.append({"what": "Keep both tokens in %s, readable only by you" % (home() / TOKENS_FILE)})

        ours = dict(old_state.get("set") or {})
        held = set(old_state.get("held") or [])          # taken off by a pause: not on the computer right now
        previous = dict(old_state.get("previous") or {})
        auth = trust = names = None
        if opening:
            auth, trust, names = self._certificate_plan(plan, notes)
        if intercepting:
            current = system.env_read("HTTPS_PROXY")
            if current and current["value"] != ours.get("HTTPS_PROXY"):
                notes.append("This computer already sends terminals through a proxy (%s). The switch left it alone, so terminal "
                             "tools are pointed at the gateway address instead of being opened on this device." % current["value"])
            else:
                no_proxy = system.env_read("NO_PROXY")
                values = intercept_values(self.live.proxy_address, auth,
                                          no_proxy["value"] if no_proxy and no_proxy["value"] != ours.get("NO_PROXY") else None)
            plan.append({"what": "Open and seal calls to AI providers on this device (interception on)"})
        elif terminal_proxy:
            current = system.env_read("HTTPS_PROXY")
            if current and current["value"] != ours.get("HTTPS_PROXY"):
                notes.append("This computer already sends terminals through a proxy (%s). The switch left it alone, so the "
                             "terminal proxy is not on." % current["value"])
            else:
                values.update(proxy_values(self.live.proxy_address))
        if sites_on and not intercepting:
            plan.append({"what": "Open and seal the chat sites you switched on, for browsers on this device (%s)" % ", ".join(sites_on)})
        for name, value in values.items():
            cmd = system.env_plan(name, value)
            plan.append({"what": "Set %s for programs opened from now on" % name if cmd else "Put %s in the env files" % name,
                         "cmd": [mask(c) for c in cmd] if cmd else None})
        dropped = [n for n in ours if n not in values]         # e.g. the terminal proxy was on and is now left out
        for kind in ENV_FILES:
            plan.append({"what": "Write %s" % (home() / kind)})
        tool_path = toolconfig.claude_settings_path(sandbox)
        tool_values = toolconfig.wanted(values) if (intercepting and "HTTPS_PROXY" in values and toolconfig.claude_present(sandbox)) else {}
        if tool_values:
            plan.append({"what": "Add the tunnel's address and certificate to Claude Code's own settings (%s), so Claude Code sessions "
                                 "that are already open are covered without being reopened" % tool_path})
        profiles = shell_profiles() if install_shell else []
        for path, kind in profiles:
            plan.append({"what": "Add one line to %s that loads %s" % (path, "env.fish" if kind == "fish" else "env.sh")})
        if manual:
            notes.extend(be.steps(pac_url))
        else:
            for cmd in be.plan_apply(pac_url):
                plan.append({"what": "Point the automatic proxy setting at Guard", "cmd": list(cmd)})
        plan.append({"what": "Record that the switch is on"})
        if dry_run:
            return {"ok": True, "dry_run": True, "plan": plan, "notes": notes, "changed": []}

        # 1. remember what was there, before touching anything (a second "on" keeps the first memory)
        for name in values:
            if name not in previous:
                rec = system.env_read(name)
                previous[name] = None if (rec and rec["value"] == ours.get(name)) else rec
        state = {"platform": system.name, "gateway": gateway, "set": {**ours, **values}, "previous": previous,
                 "files": [str(home() / k) for k in ENV_FILES], "profiles": list(old_state.get("profiles") or []),
                 "guard": bool(old_state.get("guard")), "terminal_proxy": "HTTPS_PROXY" in values, "saved_at": int(time.time()),
                 "mode": way, "opening": opening, "held": [], "tool_files": list(old_state.get("tool_files") or [])}
        was_opening = self._opening(old_state)
        if opening:
            from .intercept import engine as intercept_engine
            state["intercept_before"] = old_state.get("intercept_before", intercept_engine.read_settings(self.store)["on"])
        elif "intercept_before" in old_state:
            state["intercept_before"] = old_state["intercept_before"]
        _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
        changed = []
        try:
            # 1b. the device certificate: made if missing, trusted if not (the operating system's dialog is the consent)
            if opening:
                self._certificate_ready(auth, trust, names, user_id, changed, [(previous.get(n) or {}).get("value") for n in CA_VARS])
            # 2. the environment
            for name, value in values.items():
                system.env_write(name, {"value": value})
            for name in dropped:
                if name not in held:
                    system.env_write(name, previous.get(name))
                state["set"].pop(name, None)
            notes.extend(system.announce())
            for kind in ENV_FILES:
                _write_private(home() / kind, env_file_text(kind, values))
            changed.append("%s set%s" % (", ".join(values), " for programs opened from now on" if system.session_wide else " in the env files"))
            # 2b. tools that read the address from their own settings file, and so need no reopening
            before_rec = next((r for r in state["tool_files"] if r.get("tool") == "claude"), None)
            if tool_values:
                try:
                    rec = toolconfig.apply(tool_path, tool_values, before_rec)
                    state["tool_files"] = [r for r in state["tool_files"] if r.get("tool") != "claude"] + [rec]
                    _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
                    changed.append("Claude Code's own settings point at the tunnel, so its open sessions are covered too")
                except toolconfig.ToolConfigError as exc:
                    notes.append("Claude Code's settings were not changed. %s Claude Code sessions opened from now on are still covered." % exc)
            elif before_rec:
                notes.extend(toolconfig.restore(before_rec))
                state["tool_files"] = [r for r in state["tool_files"] if r.get("tool") != "claude"]
            # 3. the shell profile (a new terminal tab then has the setting without its app being reopened)
            for path, kind in profiles:
                if not profile_has_line(path):
                    block = profile_block(kind)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with open(path, "a", encoding="utf-8") as fh:
                        fh.write(block)
                    state["profiles"].append({"path": str(path), "block": block})
                    changed.append("One line added to %s" % path)
            # 4. Guard
            if not manual:
                guard_system.save_previous(be, guard_before, pac_url)
                state["guard"] = True
                _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
                problems = be.apply(pac_url)
                if problems:
                    raise SwitchError("This computer's proxy setting could not be pointed at Guard: " + " ".join(problems))
                changed.append("Automatic proxy setting points at %s" % pac_url)
                self._note_pac(pac_url)
            # 5. interception: provider APIs only when the tools are sent through the proxy; chat sites whenever one is on
            if opening:
                self._set_intercept(True, apis=intercepting)
                changed.append("AI traffic is opened and sealed on this device" if intercepting else
                               "The chat sites you switched on are opened and sealed on this device (%s)" % ", ".join(sites_on))
            elif was_opening:
                self._set_intercept(bool(old_state.get("intercept_before")))
            _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
        except Exception as exc:
            undo = self._undo(state)
            if not undo:
                self._forget_state()
            if self.setting().get("on"):
                self.store.set_setting(SETTING, {"on": False, "since": int(time.time()), "by": user_id})
                self.store.event("switch_off", user_id, platform=system.name, reason="turning it on again failed")
            self._cache.clear()
            raise SwitchError("%s Nothing is left half on: what had been changed was put back%s." % (
                str(exc).rstrip(".") + ".", "" if not undo else ", except: " + " ".join(undo)))
        self._cache.clear()
        self.store.set_setting(SETTING, {"on": True, "since": int(time.time()), "by": user_id, "gateway": gateway,
                                         "pac_url": pac_url, "platform": system.name, "vars": list(values),
                                         "terminal_proxy": "HTTPS_PROXY" in values, "guard": "manual" if manual else "set",
                                         "mode": state["mode"], "installed": True, "paused": False})
        self._proxy_mode_changed(resumed=bool(setting_now.get("paused")))
        self.store.event("switch_on", user_id, gateway=gateway, platform=system.name, vars=list(values),
                         guard="manual" if manual else "set", shell=[str(p) for p, _ in profiles], mode=state["mode"])
        notes.append(system.reopen + ". In a terminal that is already open, run:  " + open_terminal_hint())
        if not system.session_wide and not any(profile_has_line(p) for p, _ in shell_profiles()):
            notes.append("Add this line to %s so every new shell has it:  %s" % (shell_profiles()[0][0], shell_line(shell_profiles()[0][1])))
        return {"ok": True, "changed": changed, "notes": notes, "plan": plan}

    # --- pause and resume: sealing stops and starts at once, and nothing that is open is cut --------------
    def _proxy_mode_changed(self, resumed=False):
        """Tell the running proxy to forget what it remembered. Open connections are left alone, with one
        exception: when sealing comes back on under the stance Enforce they are closed, so that nothing keeps
        flowing over a connection that was opened unread."""
        try:
            from . import guard
            proxy = guard.STATE.proxy
            if proxy is not None:
                proxy.mode_changed(drop=bool(resumed) and stance_mod.refuses(self.stance()))
        except Exception:
            pass
        self._repoint_pac()

    PAC_SETTING = "switch_pac"

    def _pac_fingerprint(self):
        """What the proxy rules say right now, as a short hash (the rules themselves are made by guard/routes.py)."""
        import hashlib
        from .guard import catalogue, pac
        paused = bool(self.setting().get("paused"))
        body = pac.render(catalogue.current(self.store), "127.0.0.1:1", paused=paused)
        return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]

    def _repoint_pac(self):
        """Browsers keep the proxy rules they fetched until the address of the rules changes, so after a change of
        rules (connect, disconnect, a chat site or the stance changed) the setting is pointed at the same rules with a
        new `?v=`. Never asks for a password: if the setting cannot be changed, `stale` is kept and the status says
        to reload the browser instead. Returns the new address, or None when nothing was done."""
        from .guard import system as guard_system
        try:
            state = self.state() or {}
            gateway = (self.setting().get("gateway") or state.get("gateway") or "").rstrip("/")
            if not state.get("guard") or not gateway:
                return None
            saved = dict(self.store.get_setting(self.PAC_SETTING) or {})
            fp = self._pac_fingerprint()
            if saved.get("fp") == fp:
                return None
            be = self.system.guard_backend()
            if getattr(be, "manual", False):
                return None
            base = gateway + "/proxy.pac"
            if not be.points_at(be.read(), base):
                return None
            n = int(saved.get("n") or 0) + 1
            url = guard_system.versioned(base, n)
            problems = be.apply(url)
            self.store.set_setting(self.PAC_SETTING, {"fp": fp, "n": n, "url": url, "at": int(time.time()), "stale": bool(problems)})
            return None if problems else url
        except Exception:
            import logging
            logging.getLogger("extratunnel").debug("the proxy rules could not be pointed at again", exc_info=True)
            return None

    def _note_pac(self, url):
        """The setting was just pointed at the rules (a fresh address, so browsers fetch them): remember what they say."""
        try:
            saved = dict(self.store.get_setting(self.PAC_SETTING) or {})
            self.store.set_setting(self.PAC_SETTING, dict(saved, fp=self._pac_fingerprint(), url=url, at=int(time.time()), stale=False))
        except Exception:
            pass

    def _trusted(self):
        auth, trust, _ = self._intercept_parts()
        return bool(auth.load()) and trust.is_trusted(auth.cert_path, (auth.fingerprints() or {}).get("sha1")) is True

    def _ready(self, state, pac_url):
        """After a pause: is everything the pause left in place still there? Then connecting again only needs the
        held settings put back, and no password."""
        try:
            if not state or not state.get("set"):
                return False
            if self._opening(state) and not self._trusted():
                return False
            held = set(state.get("held") or [])
            kept = {n: v for n, v in (state.get("set") or {}).items() if n not in held}
            for name, value in kept.items():
                rec = self.system.env_read(name)
                if self.system.session_wide and (not rec or rec.get("value") != value):
                    return False
            if kept and not all(os.path.exists(path) for path in state.get("files") or []):
                return False
            self._cache.clear()
            guard = self._guard_now(pac_url)
            return bool(guard["points"]) or bool(getattr(self.system.guard_backend(), "manual", False))
        except Exception:
            return False

    def _hold(self, state):
        """Pause: take off this computer whatever sends more than the AI tools' own calls to ExtraTunnel: the proxy
        and certificate variables, and the proxy settings in Claude Code's own file. The gateway address variables
        stay (only AI tools read them, and the gateway hands their requests on untouched while paused).
        Returns the problems; the names taken off are remembered in state["held"]."""
        system, problems = self.system, []
        ours, previous = state.get("set") or {}, state.get("previous") or {}
        held = [n for n in ours if n in INTERCEPT_VARS]
        for name in held:
            try:
                rec = system.env_read(name)
                now, was = (rec or {}).get("value"), (previous.get(name) or {}).get("value")
                if now == was or (now is not None and now != ours.get(name)):
                    continue                                   # already as it was, or changed by something else: leave it
                system.env_write(name, previous.get(name))
            except SwitchError as exc:
                problems.append(str(exc))
        if held:
            problems.extend(system.announce())
            kept = {n: v for n, v in ours.items() if n not in held}
            for path in state.get("files") or []:
                try:
                    if kept:
                        _write_private(path, env_file_text(os.path.basename(path), kept))
                    elif os.path.exists(path):
                        os.unlink(path)
                except OSError as exc:
                    problems.append("Could not rewrite %s: %s" % (path, exc))
        for rec in state.get("tool_files") or []:
            problems.extend(toolconfig.restore(rec))
        state["held"] = held
        _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
        return problems

    def _release(self, state):
        """Connect after a pause: put back what _hold() took off. Each setting is read first and written only if it differs."""
        system, ours = self.system, state.get("set") or {}
        held = [n for n in state.get("held") or [] if n in ours]
        for name in held:
            rec = system.env_read(name)
            if not rec or rec.get("value") != ours[name]:
                system.env_write(name, {"value": ours[name]})
        notes = list(system.announce()) if held else []
        if held:
            for path in state.get("files") or []:
                _write_private(path, env_file_text(os.path.basename(path), ours))
        records = []
        for rec in state.get("tool_files") or []:
            try:
                records.append(toolconfig.apply(rec.get("path"), rec.get("set") or {}, rec) if not toolconfig.in_place(rec) else rec)
            except toolconfig.ToolConfigError as exc:
                records.append(rec)
                notes.append("Claude Code's settings were not changed. %s" % exc)
        state["tool_files"], state["held"] = records, []
        _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
        return notes

    def _resume(self, user_id, setting, state, source="other"):
        notes = self._release(state)
        if self._opening(state):
            self._set_intercept(True, apis=state.get("mode") == "intercept")
        self.store.set_setting(SETTING, dict(setting, on=True, paused=False, installed=True, since=int(time.time()),
                                             by=user_id or setting.get("by")))
        self._proxy_mode_changed(resumed=True)
        self._cache.clear()
        self.store.event("switch_resumed", user_id, source=switch_source(source))
        return {"ok": True, "resumed": True, "changed": ["Sealing is back on for this computer"], "plan": [],
                "notes": notes + ["Connections that were open were not cut. Each new request is sealed from now on."]}

    def pause(self, user_id=None, dry_run=False, source="other"):
        """Disconnect. Sealing stops at once, and off means off: nothing is sealed, recorded or refused, the proxy
        rules answer DIRECT for everything, and whatever sends more than AI tools' own calls to ExtraTunnel (the
        proxy and certificate variables) is taken off the computer. Connections that are open are not cut: a
        request still arriving here, from a program opened earlier, is handed on untouched.
        `source`: who asked (one of SOURCES), kept on the switch_paused event so an unexpected switch-off can be traced."""
        with self._lock:
            state, setting = self.state() or {}, self.setting()
            if not state or not (setting.get("on") or setting.get("paused")):
                return self._turn_off(user_id, dry_run)
            catch_all = [n for n in (state.get("set") or {}) if n in INTERCEPT_VARS]
            if dry_run:
                plan = [{"what": "Stop sealing. Requests that still arrive are handed on untouched, and open connections are not cut"}]
                if catch_all:
                    plan.append({"what": "Take %s off this computer, so nothing but AI tools' own calls is sent to ExtraTunnel" % ", ".join(catch_all)})
                plan.append({"what": "Leave the rest of the set-up in place, so Connect needs no password. While disconnected "
                                     "this computer's proxy setting sends nothing to ExtraTunnel"})
                return {"ok": True, "dry_run": True, "changed": [], "notes": [], "plan": plan}
            if self._opening(state):
                self._set_intercept(False)
            self.store.set_setting(SETTING, dict(setting, on=False, paused=True, installed=True, since=int(time.time()),
                                                 by=setting.get("by") or user_id))
            problems = self._hold(state) if not setting.get("paused") or catch_all != (state.get("held") or []) else []
            self._proxy_mode_changed()
            self._cache.clear()
            self.store.event("switch_paused", user_id, source=switch_source(source), held=state.get("held") or [], problems=problems[:5])
            changed = ["Sealing is off: AI requests from this computer are no longer sealed, recorded or refused"]
            if state.get("held"):
                changed.append("%s taken off this computer" % ", ".join(state["held"]))
            return {"ok": True, "paused": True, "plan": [], "changed": changed,
                    "notes": problems + ["Connections that were open were not cut. The rest of the set-up stays, so Connect needs no "
                                         "password. To take ExtraTunnel's settings off this computer altogether, use Remove from this computer."]}

    def park(self):
        """The server is stopping. Put this computer's settings back so nothing is left pointing at an address
        that no longer answers. What was set up is remembered, and unpark() puts it back when the server starts."""
        with self._lock:
            state, setting = self.state(), self.setting()
            if not state or not (setting.get("on") or setting.get("paused")) or setting.get("parked"):
                return []
            problems = self._undo(state, park=True)
            self.store.set_setting(SETTING, dict(setting, parked=True))
            _standby_open(True)                 # closed on purpose: apps still holding the proxy address go direct
            self._cache.clear()
            self.store.event("switch_parked", None, problems=problems[:5])
            return problems

    def _put_back(self, state, gateway, sealing):
        """After a stop: set this computer up again as the saved record says, connected (`sealing`) or disconnected.
        Every setting is read first and written only when it differs, so a start changes nothing that is already
        right. Returns what it changed. Never asks for a password: an untrusted certificate is an error here."""
        from .guard import system as guard_system
        system, pac_url, changed = self.system, gateway + "/proxy.pac", []
        opening = self._opening(state)
        if opening and sealing and not self._trusted():
            raise SwitchError("This computer no longer trusts the ExtraTunnel certificate.")
        ours = state.get("set") or {}
        held = [n for n in ours if n in INTERCEPT_VARS] if not sealing else []
        wanted = {n: v for n, v in ours.items() if n not in held}
        for name, value in wanted.items():
            rec = system.env_read(name)
            if not rec or rec.get("value") != value:
                system.env_write(name, {"value": value})
                changed.append(name)
        if changed:
            system.announce()
        for path in state.get("files") or []:
            text = env_file_text(os.path.basename(path), wanted) if wanted else None
            try:
                now = Path(path).read_text(encoding="utf-8") if os.path.exists(path) else None
            except OSError:
                now = None
            if text is not None and now != text:
                _write_private(path, text)
                changed.append(os.path.basename(path))
            elif text is None and now is not None:
                os.unlink(path)
        records = []
        for rec in state.get("tool_files") or []:
            if sealing and not toolconfig.in_place(rec):
                try:
                    rec = toolconfig.apply(rec.get("path"), rec.get("set") or {}, rec)
                    changed.append("Claude Code's settings")
                except toolconfig.ToolConfigError:
                    pass
            records.append(rec)
        state["tool_files"], state["held"] = records, held
        if state.get("guard"):
            be = system.guard_backend()
            if not getattr(be, "manual", False):
                current = be.read()
                if not be.points_at(current, pac_url):
                    guard_system.save_previous(be, current, pac_url)
                    problems = be.apply(pac_url)
                    if problems:
                        raise SwitchError("This computer's proxy setting could not be pointed at Guard: " + " ".join(problems))
                    changed.append("the automatic proxy setting")
                    self._note_pac(pac_url)
        _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
        self._set_intercept(bool(opening and sealing), apis=state.get("mode") == "intercept")
        return changed

    def unpark(self):
        _standby_open(False)
        return self._unpark()

    def _unpark(self):
        """The server has started. If this computer was set up when the server last stopped, set it up again the
        same way (connected, or disconnected), writing only the settings that are not already as they should be.
        Never asks for a password: an untrusted certificate ends the set-up instead."""
        with self._lock:
            setting, state = self.setting(), self.state() or {}
            if not setting.get("parked"):
                return None
            was_on, by = bool(setting.get("on")), setting.get("by")
            gateway = (setting.get("gateway") or state.get("gateway") or "").rstrip("/")
            try:
                if not state or not gateway:
                    raise SwitchError("Nothing to put back.")
                if state.get("mode") == "intercept" and self.way() != "intercept":
                    # Set up by a version that opened traffic for every terminal without being asked. Nobody chose
                    # that here, so the tools are connected the default way now: by address, with no proxy variables.
                    if not self._trusted() and self._sites_on():
                        raise SwitchError("This computer no longer trusts the ExtraTunnel certificate.")
                    self.store.set_setting(SETTING, dict(setting, parked=False, paused=False))
                    result = self._turn_on(gateway, by, False, None, False, "auto")
                    if not was_on:
                        self.pause(by, source="startup")
                    self.store.event("switch_unparked", by, sealing=was_on, changed=["connected by address"])
                    return result
                changed = self._put_back(state, gateway, sealing=was_on)
                self.store.set_setting(SETTING, dict(setting, parked=False))
                self._proxy_mode_changed()
                self._cache.clear()
                self.store.event("switch_unparked", by, sealing=was_on, changed=changed[:20])
                return {"ok": True, "changed": changed, "notes": [], "plan": []}
            except Exception as exc:
                if state:
                    self._undo(state)
                    self._forget_state()
                self.store.set_setting(SETTING, {"on": False, "since": int(time.time()), "by": by})
                self._cache.clear()
                self.store.event("switch_off", by, platform=self.system.name, reason="could not be set up again at start: %s" % str(exc)[:200])
                return None

    def sites_changed(self, user_id=None):
        """A chat site was switched on or off. While connected, opening traffic for browsers starts when the first
        site goes on (the certificate is made and trusted if it is not yet: the operating system asks) and stops
        when the last goes off, unless the tools are connected the intercept way. Raises SwitchError if the
        certificate could not be trusted; the caller then switches the site back off."""
        with self._lock:
            setting, state = self.setting(), self.state()
            if not state or not setting.get("on") or setting.get("paused") or setting.get("parked"):
                return {"ok": True, "changed": []}
            want = state.get("mode") == "intercept" or bool(self._sites_on())
            have, changed = self._opening(state), []
            if want and not have:
                if not getattr(self.live, "intercept", False):
                    raise SwitchError("This ExtraTunnel server cannot open AI traffic on this device, so a chat site cannot be "
                                      "sealed in the browser. Nothing was changed.")
                auth, trust, names = self._intercept_parts()
                from .intercept import engine as intercept_engine
                before = intercept_engine.read_settings(self.store)["on"]
                self._certificate_ready(auth, trust, names, user_id, changed)
                state.update(opening=True, intercept_before=state.get("intercept_before", before))
                _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
                self._set_intercept(True, apis=False)
                changed.append("Chat sites that are switched on are opened and sealed on this device")
            elif have and not want:
                self._set_intercept(False)
                state["opening"] = False
                _write_private(home() / STATE_FILE, json.dumps(state, indent=2))
                changed.append("No chat site is switched on, so nothing is opened on this device")
            self._proxy_mode_changed()
            self._cache.clear()
            return {"ok": True, "changed": changed}

    # --- off: take everything back off this computer --------------------------------
    def turn_off(self, user_id=None, dry_run=False):
        with self._lock:
            return self._turn_off(user_id, dry_run)

    def _set_intercept(self, on, apis=None):
        """`apis`: are provider APIs opened too (the intercept way), or only chat sites that are switched on?"""
        from . import intercept
        from .intercept import engine as intercept_engine
        intercept_engine.write_settings(self.store, on=bool(on), apis=apis)
        if intercept.current() is not None:
            intercept.current().refresh()

    def remove_certificate(self, user_id=None, dry_run=False):
        """Take the device certificate out of the trust store and delete it and its key. A separate, explicit
        action: the operating system asks for the password again, and the next Connect makes a new one."""
        from .intercept import ca as ca_mod
        with self._lock:
            if self.setting().get("on") and self._opening(self.state() or {}):
                raise SwitchError("The switch is on and using this certificate. Turn the switch off first, then remove the certificate.")
            if self.setting().get("paused") and self._opening(self.state() or {}):
                raise SwitchError("This computer is still set up to use this certificate. Remove ExtraTunnel from this computer "
                                  "first, then remove the certificate.")
            auth, trust, _ = self._intercept_parts()
            try:
                root = auth.load()
            except ca_mod.CAError:
                root = True                      # unreadable files: still delete them
            if not root and not auth.cert_path.is_file():
                return {"ok": True, "changed": [], "plan": [], "notes": ["There is no ExtraTunnel certificate on this computer."]}
            sha1 = (auth.fingerprints() or {}).get("sha1") if root is not True else None
            plan = [{"what": "Stop trusting the ExtraTunnel certificate (%s asks for your password)" % trust.name, "cmd": list(cmd)}
                    for cmd in (trust.plan_remove(auth.cert_path, sha1) if sha1 else [])]
            plan.append({"what": "Delete %s and %s" % (auth.cert_path, auth.key_path)})
            if dry_run:
                return {"ok": True, "dry_run": True, "plan": plan, "changed": [], "notes": []}
            try:
                problems = trust.remove(auth.cert_path, sha1) if sha1 else []
            except ca_mod.CAError as exc:
                problems = [str(exc)]
            if problems:
                raise SwitchError("The certificate is still trusted, so it was not deleted. %s" % " ".join(problems))
            auth.forget()
            self._set_intercept(False)
            self._cache.clear()
            self.store.event("certificate_removed", user_id)
            notes = ["A terminal that is still open may carry SSL_CERT_FILE and the other certificate variables until it is closed. "
                     "They point at a bundle of ordinary public roots, which keeps working."]
            if getattr(trust, "manual", False):
                notes += ["If you added the certificate to this system's trust store by hand, remove it there too:"] + trust.steps(auth.cert_path)[-1:]
            return {"ok": True, "changed": ["Certificate no longer trusted", "Certificate and key deleted"], "plan": [], "notes": notes}

    def _forget_state(self):
        try:
            os.unlink(home() / STATE_FILE)
        except OSError:
            pass

    def _undo(self, state, dry_run=False, park=False):
        """Put back what `state` says was changed. Returns the problems (empty when everything is back).
        With dry_run it returns the plan instead. With park the shell profile line (harmless once the env
        files are gone) and the sealing setting are left for unpark()."""
        from .guard import system as guard_system
        system, problems, plan = self.system, [], []
        ours, previous = state.get("set") or {}, state.get("previous") or {}
        for name in ours:
            before = previous.get(name)
            try:
                rec = system.env_read(name)
                now, was = (rec or {}).get("value"), (before or {}).get("value")
                if now == was:
                    continue                                   # already as it was before the switch
                if now is not None and now != ours.get(name):
                    problems.append("%s was changed by something else since (now %s), so it was left as it is." % (name, mask(now)))
                    continue
                cmd = system.env_plan(name, before["value"] if before else None)
                plan.append({"what": ("Put %s back to %s" % (name, mask(before["value"]))) if before else "Remove %s" % name,
                             "cmd": [mask(c) for c in cmd] if cmd else None})
                if not dry_run:
                    system.env_write(name, before)
            except SwitchError as exc:
                problems.append(str(exc))
        if not dry_run:
            problems.extend(system.announce())
        for path in state.get("files") or []:
            if os.path.exists(path):
                plan.append({"what": "Delete %s" % path})
                if not dry_run:
                    try:
                        os.unlink(path)
                    except OSError as exc:
                        problems.append("Could not delete %s: %s" % (path, exc))
        for rec in state.get("tool_files") or []:
            plan.append({"what": "Take the tunnel's address out of Claude Code's own settings (%s)" % rec.get("path")})
            if not dry_run:
                problems.extend(toolconfig.restore(rec))
        for item in [] if park else state.get("profiles") or []:
            plan.append({"what": "Take the ExtraTunnel line out of %s" % item["path"]})
            if not dry_run:
                try:
                    text = Path(item["path"]).read_text(encoding="utf-8")
                    if item["block"] in text:
                        Path(item["path"]).write_text(text.replace(item["block"], "", 1), encoding="utf-8")
                except OSError as exc:
                    problems.append("Could not edit %s: %s" % (item["path"], exc))
        if self._opening(state) and not park:
            plan.append({"what": "Stop opening AI traffic on this device (interception off; the certificate stays until you remove it)"})
            if not dry_run:
                try:
                    self._set_intercept(bool(state.get("intercept_before")))
                except Exception as exc:
                    problems.append("Interception could not be switched off: %s" % exc)
        if state.get("guard"):
            be = system.guard_backend()
            saved = guard_system.load_saved()
            if saved and saved.get("backend") == be.name and not getattr(be, "manual", False):
                before = saved.get("previous") or {}
                for cmd in be.plan_restore(before):
                    plan.append({"what": "Put the automatic proxy setting back as it was", "cmd": list(cmd)})
                if not dry_run:
                    failed = be.restore(before)
                    problems.extend(failed)
                    if not failed:
                        guard_system.forget_saved()
        return plan if dry_run else problems

    def _turn_off(self, user_id, dry_run):
        state = self.state()
        was_on = bool(self.setting().get("on"))
        if not state:
            if (was_on or self.setting().get("paused")) and not dry_run:
                self.store.set_setting(SETTING, {"on": False, "since": int(time.time()), "by": user_id})
                self._proxy_mode_changed()
            return {"ok": True, "changed": [], "plan": [], "dry_run": dry_run,
                    "notes": ["The switch has nothing saved to undo, so it changed nothing on this computer."]}
        if dry_run:
            return {"ok": True, "dry_run": True, "plan": self._undo(state, dry_run=True) + [{"what": "Record that the switch is off"}],
                    "notes": [], "changed": []}
        problems = self._undo(state)
        self._cache.clear()
        left = [p for p in problems if "left as it is" in p]
        hard = [p for p in problems if p not in left]
        if hard:
            raise SwitchError("The switch is not fully off. %s The saved copy is kept; fix the problem and turn it off again." % " ".join(hard))
        self._forget_state()
        self.store.set_setting(SETTING, {"on": False, "since": int(time.time()), "by": user_id})
        self._proxy_mode_changed()
        self.store.event("switch_off", user_id, platform=self.system.name, left=left)
        notes = left + ["The two tokens are kept, so anything still using them keeps working while the server runs.",
                        "A terminal opened while the switch was on still carries the setting until it is closed. To clear one now:  "
                        + ("unset " + " ".join(state.get("set") or BASE_VARS) if os.name != "nt"
                           else "Remove-Item " + ", ".join("Env:" + n for n in (state.get("set") or BASE_VARS)))]
        if self._opening(state):
            notes.append("The ExtraTunnel certificate is still trusted on this computer, so the next Connect needs no password. "
                         "To remove it:  extratunnel switch remove-certificate")
        return {"ok": True, "changed": ["Environment variables put back", "Env files removed"]
                + (["Automatic proxy setting put back"] if state.get("guard") else [])
                + (["AI traffic is no longer opened on this device"] if self._opening(state) else []), "notes": notes, "plan": []}

    # --- status ------------------------------------------------------------------
    def today(self, user_id=None):
        """Counts since midnight, local time. `user_id` None means everyone."""
        start = int(time.mktime(time.localtime()[:3] + (0, 0, 0, 0, 0, -1)))
        sql, args = "SELECT verdict, body FROM receipts WHERE ts>=?", [start]
        if user_id:
            sql += " AND user_id=?"
            args.append(user_id)
        out = {"requests": 0, "kept": 0, "stopped": 0, "refused": 0}
        for row in self.store.all(sql, args):
            out["requests"] += 1
            out["stopped"] += row["verdict"] != "pass"
            try:
                out["kept"] += sum((json.loads(row["body"]).get("sealed") or {}).values())
            except (ValueError, TypeError, AttributeError):
                pass
        for row in self.store.all("SELECT detail FROM events WHERE kind='guard' AND ts>=?", (start,)):
            d = json.loads(row["detail"] or "{}")
            if d.get("action") == "block":
                out["refused"] += int(d.get("count") or 1)
        out["blocked"] = out["stopped"] + out["refused"]
        return out

    def setup(self, gateway, secrets_ok=True):
        """The copy-ready values the screen needs. Raw tokens only when `secrets_ok`."""
        setting = self.setting()
        gateway = (setting.get("gateway") if setting.get("on") else None) or gateway.rstrip("/")
        tokens = self.tokens() if secrets_ok else {}
        out = {"gateway": gateway, "pac_url": gateway + "/proxy.pac", "has_tokens": bool(tokens), "browser_token": tokens.get("chat"),
               "env": None, "env_lines": {}, "files": {k: str(home() / k) for k in ENV_FILES},
               "shell_line": shell_line(), "shell_profile": str(shell_profiles()[0][0]), "extension_folder": extension_folder(),
               "commands": {"on": "extratunnel up", "off": "extratunnel down", "status": "extratunnel switch status"}}
        if tokens.get("agent"):
            values = env_values(gateway, tokens["agent"])
            out["env"] = values
            out["env_lines"] = {"sh": "\n".join("export %s=%s" % (k, _q(v)) for k, v in values.items()),
                                "powershell": "\n".join("$env:%s = '%s'" % (k, v) for k, v in values.items()),
                                "fish": "\n".join("set -gx %s %s" % (k, _q(v)) for k, v in values.items()),
                                "codex": 'openai_base_url = "%s"' % values["OPENAI_BASE_URL"]}
        if not secrets_ok:
            out["note"] = "The tokens belong to the admin who turned the switch on. Ask them, or create your own on the Connect page."
        return out

    def status(self, gateway, user=None, local=True, secrets_ok=None):
        """The honest picture. `user` is the signed-in user (None for the command line, which is the owner)."""
        admin = user is None or user.get("role") == "admin"
        secrets_ok = admin if secrets_ok is None else secrets_ok
        setting, state, live, system = self.setting(), self.state() or {}, self.live, self.system
        on = bool(setting.get("on"))
        gateway = (setting.get("gateway") if on else None) or gateway.rstrip("/")
        pac_url = gateway + "/proxy.pac"
        tokens = self.tokens()
        values = env_values(gateway, tokens["agent"]) if tokens.get("agent") else {}
        guard = self._guard_now(pac_url)
        proxied = bool(state.get("terminal_proxy"))
        expected = dict(values, **(proxy_values(live.proxy_address) if proxied else {}))
        mode = (state.get("mode") or setting.get("mode") or "gateway") if on else None
        opened = mode == "intercept" and "ANTHROPIC_BASE_URL" not in (state.get("set") or {})   # terminals go through the proxy
        if opened:
            expected = dict(state.get("set") or {})
        certificate, intercept_info = self._intercept_now()

        # is the environment really there?
        if not values and not opened:
            env_ok, env_missing = False, list(BASE_VARS)
        elif system.session_wide:
            now = self._env_now(tuple(expected))
            env_missing = [n for n in expected if now.get(n) != expected[n]]
            env_ok = not env_missing
        else:
            sh = home() / "env.sh"
            written = sh.is_file() and all("%s=%s" % (k, _q(v)) in sh.read_text(encoding="utf-8", errors="replace")
                                           for k, v in (expected if opened else values).items())
            sourced = any(profile_has_line(p) for p, _ in shell_profiles())
            env_ok, env_missing = written and sourced, [] if written else list(values)
        fresh = live.extension_age is not None and live.extension_age < 90
        stance = self.stance()
        strict = stance_mod.refuses(stance)             # may anything be refused or stopped? Only under Enforce
        enforcing = guard["mode"] == "enforce"
        reaches = bool(live.server and live.guard_running and guard["points"])      # browsers' AI traffic comes to Guard
        guard_active = reaches and enforcing
        run_hint = "Start it with: extratunnel up"
        surfaces = []

        # 1. browser chat sites
        web_rule = guard["classes"].get("web")
        closed = guard_active and web_rule in ("require-extension", "block")
        if not live.server:
            s = {"state": NEEDS if on else OFF, "label": "Needs you" if on else "Off",
                 "sentence": "ExtraTunnel is not running, so nothing typed into ChatGPT, Claude or Gemini is sealed." + (" " + run_hint if on else "")}
        elif fresh:
            s = {"state": ON, "label": "Sealed", "sentence": "The browser extension is checking in. What you type into ChatGPT, Claude "
                 "and Gemini is sealed before it is sent. This covers the browser the extension is in, not other browsers or "
                 "private windows where it is absent."}
        elif on and not enforcing:
            s = {"state": OFF, "label": "Left alone", "sentence": "ChatGPT, Claude and Gemini in the browser are left exactly as they "
                 "are: not opened, not sealed, not refused. What you type there goes to the site as you typed it. Sealing a site "
                 "is your choice, one site at a time.",
                 "steps": [{"text": "Turn a site on from the command line", "copy": "extratunnel switch sites --enable chatgpt"}]}
        elif on:
            s = {"state": NEEDS, "label": "Needs you", "sentence": "The browser extension is not checking in, so nothing in the browser is "
                 "sealed. " + ("Until it does, Guard keeps ChatGPT, Claude and Gemini closed in browsers that follow the system proxy."
                               if closed else "Nothing is closing these sites either: they open and send what you type as it is."),
                 "steps": extension_steps(gateway, tokens.get("chat") if secrets_ok else None, bool(tokens.get("chat")))}
        else:
            s = {"state": OFF, "label": "Off", "sentence": "ChatGPT, Claude and Gemini in the browser send what you type straight to the provider."}
        surfaces.append({"id": "browser", "name": "Browser chat sites", "detail": "ChatGPT, Claude, Gemini", **s})

        # 2. terminal and coding agents
        tools = [tool_report(cmd, name, path, values, secrets_ok, proxied and env_ok,
                             chat_sites=(intercept_info or {}).get("sites") if (intercept_info or {}).get("running") else {})
                 for cmd, name in TOOLS for path in [find_tool(cmd)] if path] if (on and env_ok) else []   # no claims while it is off
        looked = ", ".join(cmd for cmd, _ in TOOLS)
        open_hint = "%s, or until you run `%s` in it" % (system.reopen, open_terminal_hint())
        if on and env_ok:
            # Outside Enforce a tool that cannot be sealed by design (Cursor, Gemini CLI, Codex signed in with ChatGPT)
            # is said on its own line and is not something to fix, so it does not make the surface need you.
            bad = [t for t in tools if t["state"] != ON and (strict or t["state"] == NEEDS)]
            uncovered = [t for t in tools if t["state"] == NOT_COVERED] if not strict else []
            good = [t for t in tools if t["state"] == ON]
            if not tools:
                s = {"state": ON, "label": "On", "sentence": "The gateway address is set (%s). None of the tools looked for (%s) is on this "
                     "computer's PATH; one added later is covered if it follows these variables. %s." % (", ".join(BASE_VARS), looked, open_hint)}
            elif not bad and uncovered:
                s = {"state": ON, "label": "Partly covered", "sentence": "The gateway address is set. %sNot covered by design: %s "
                     "(each says why). %s." % ("Sealed: %s. " % ", ".join(t["name"] for t in good) if good else "",
                                              ", ".join(t["name"] for t in uncovered), open_hint)}
            elif not bad:
                s = {"state": ON, "label": "Sealed", "sentence": "The gateway address is set and every tool found here follows it: %s. %s."
                     % (", ".join(t["name"] for t in good), open_hint)}
            else:
                s = {"state": NEEDS, "label": "Partly covered" if good else "Needs you",
                     "sentence": "The gateway address is set. %s%s. %s." % (
                         "Sealed: %s. " % ", ".join(t["name"] for t in good) if good else "",
                         "Not sealed yet: " + ", ".join(t["name"] for t in bad), open_hint)}
                if any(t["state"] == NOT_COVERED for t in bad) and not proxied and strict:
                    s["steps"] = [{"text": "To block the command-line tools that cannot be sealed, turn the switch on with the terminal proxy",
                                   "copy": "extratunnel switch on --terminal-proxy"}]
        elif on and system.session_wide:
            s = {"state": NEEDS, "label": "Needs you", "sentence": "The switch is recorded as on, but this computer no longer has the "
                 "setting (%s). It is lost when you log out or restart. Tools started now go straight to the provider. Turn the "
                 "switch off and on again." % ", ".join(env_missing)}
        elif on and env_missing:
            s = {"state": NEEDS, "label": "Needs you", "sentence": "The switch is recorded as on, but %s is missing or out of date, so "
                 "no terminal has the gateway address. Turn the switch off and on again." % _tilde(home() / "env.sh")}
        elif on:
            s = {"state": NEEDS, "label": "Needs you", "sentence": "The variables are written to %s, but no shell profile loads that "
                 "file yet, so no terminal has them." % _tilde(home() / "env.sh"),
                 "steps": [{"text": "Add this line to %s" % shell_profiles()[0][0], "copy": shell_line(shell_profiles()[0][1])}]}
        else:
            s = {"state": OFF, "label": "Off", "sentence": "Coding tools and agents in the terminal talk straight to their provider."}
        surfaces.append({"id": "terminal", "name": "Terminal and coding agents", "detail": "Claude Code, Codex, aider and others",
                         "tools": tools, "looked_for": looked, **s})

        # 3. apps built on an SDK
        if on and env_ok:
            s = {"state": ON, "label": "On", "sentence": "Covered when the app reads the standard variables, as the OpenAI and Anthropic SDKs, "
                 "LangChain, LiteLLM and the Vercel AI SDK do. An app that writes a provider's address into its own code, or uses "
                 "another provider, is not sealed%s." % (", but with the terminal proxy on Guard refuses it if it follows HTTPS_PROXY"
                                                         if proxied else ", and Guard does not see it unless it asks the system for a proxy")}
        elif on:
            s = {"state": NEEDS, "label": "Needs you", "sentence": "The gateway address is not set right now, so SDK apps call the provider directly. Turn the switch off and on again."}
        else:
            s = {"state": OFF, "label": "Off", "sentence": "Apps that call an AI API send their requests straight to the provider."}
        surfaces.append({"id": "sdk", "name": "Apps that call an AI API", "detail": "Scripts and apps built on an SDK", **s})

        # 4. desktop AI apps
        block_rule = guard["classes"].get("block")
        if guard_active and block_rule == "block" and web_rule == "block":
            s = {"state": ON, "label": "Blocked", "sentence": "These apps cannot be sealed without opening encrypted traffic, which ExtraTunnel "
                 "does not do. So they are blocked: Guard refuses the ChatGPT, Claude and Copilot apps' connections."}
        elif guard_active and block_rule == "block" and web_rule == "require-extension" and not fresh:
            s = {"state": ON, "label": "Blocked", "sentence": "These apps cannot be sealed without opening encrypted traffic, which ExtraTunnel "
                 "does not do. So they are blocked while the switch is on: Guard refuses the ChatGPT, Claude and Copilot apps' "
                 "connections. Once the browser extension checks in, the ChatGPT and Claude apps get through, because they use the "
                 "same addresses as the websites."}
        elif guard_active and block_rule == "block" and web_rule == "require-extension":
            s = {"state": NOT_COVERED, "label": "Not covered", "sentence": "Copilot is blocked. The ChatGPT and Claude desktop apps are not: "
                 "they use the same addresses as the websites, and those are open while the browser extension is checking in. "
                 "Guard cannot tell the app from the browser, so right now these two apps send what you type unsealed. "
                 "To close this, do not install them, or have an admin set the chat sites to always blocked."}
        elif guard_active:
            s = {"state": NOT_COVERED, "label": "Not covered", "sentence": "An admin has set Guard to let %s through, so desktop AI apps "
                 "connect unsealed." % ("chat sites and uncovered apps" if block_rule != "block" and web_rule == "allow"
                                         else "chat sites" if web_rule == "allow" else "uncovered apps")}
        elif on and not enforcing:
            s = {"state": NOT_COVERED, "label": "Left alone", "sentence": "The ChatGPT, Claude and Copilot desktop apps connect "
                 "straight to their providers. They are not sealed, and nothing is refused unless ExtraTunnel is set to "
                 "Enforce, so they keep working as they did."}
        else:
            s = {"state": NEEDS if on else OFF, "label": "Needs you" if on else "Off",
                 "sentence": "The ChatGPT, Claude and Copilot desktop apps connect straight to their providers. They cannot be sealed, "
                             "and nothing is blocking them" + (" because Guard is not in place (see Everything else)." if on else ".")}
        surfaces.append({"id": "desktop", "name": "Desktop AI apps", "detail": "ChatGPT, Claude, Copilot", **s})

        # 5. everything else (Guard)
        if guard_active:
            s = {"state": ON, "label": "Blocking", "sentence": "Guard is enforcing and this computer's automatic proxy setting points at it. "
                 "Connections to about %d known AI addresses that skip the tunnel are refused, for browsers and apps that follow "
                 "the system proxy. Most command-line tools do not." % guard["patterns"]}
        elif on and reaches and guard["mode"] == "monitor" and not strict:
            s = {"state": ON, "label": "Watching", "sentence": "Guard is watching, not refusing. This computer's automatic proxy "
                 "setting points at it, so connections to about %d known AI addresses that skip the tunnel are written down "
                 "(which address, how often), for browsers and apps that follow the system proxy. Nothing is turned away, "
                 "and if ExtraTunnel is not running those connections go straight out. Refusing them is what the Enforce setting does."
                 % guard["patterns"]}
        else:
            if not live.server:
                why = "ExtraTunnel is not running. " + run_hint
            elif not live.guard_running:
                why = "The server is running without Guard%s. Stop it and start it with: extratunnel up" % (
                    " (%s)" % live.guard_error.rstrip(".") if live.guard_error else "")
            elif not enforcing and (strict or guard["mode"] == "off" or guard.get("pinned")):
                why = "Guard is set to %s%s, so it %s." % (
                    guard["mode"], " by an admin" if guard.get("pinned") else " (ExtraTunnel is set to %s)" % stance.capitalize(),
                    "records what it would block and blocks nothing" if guard["mode"] == "monitor" else "does nothing")
            elif guard["manual"]:
                why = "This computer's proxy setting cannot be changed from here. Set it by hand to the address below."
            elif guard["error"]:
                why = "This computer's proxy setting could not be read: %s" % guard["error"]
            else:
                why = "This computer's automatic proxy setting does not point at Guard (%s)." % "; ".join(guard["lines"])
            s = {"state": NEEDS if on else OFF, "label": "Needs you" if on else "Off",
                 "sentence": (("Nothing that skips the tunnel is being blocked. " if strict or guard["mode"] == "off" else
                               "Nothing that skips the tunnel is being written down. ") + why) if on else
                             "Nothing is blocked. Other AI sites and apps connect directly."}
            if on and guard["manual"]:
                s["steps"] = [{"text": "Automatic proxy configuration address", "copy": pac_url}]
        surfaces.append({"id": "everything", "name": "Everything else", "detail": "Other AI sites and apps",
                         "guard": {"mode": guard["mode"], "os_points_at_guard": guard["points"], "proxy_running": live.guard_running,
                                   "setting": guard["lines"], "pac_url": pac_url, "follows_stance": not guard.get("pinned")}, **s})

        # 6. phones (phones.py): each paired phone has its own switch in the phone app
        try:
            from . import phones as phones_mod
            paired = phones_mod.devices(self.store)
        except Exception:
            paired = {}
        live_phones = [d for did, d in paired.items() if d.get("connected") and phones_mod.STATE.leases.get(did)]
        if paired:
            names = ", ".join(sorted(d.get("name") or "Phone" for d in paired.values())[:3])
            p = {"state": ON if live_phones and on else NOT_COVERED,
                 "label": ("%d connected" % len(live_phones)) if live_phones else "Paired, not connected",
                 "sentence": "Paired with this computer: %s. Each phone has its own switch in the ExtraTunnel app; while it is on, "
                             "the phone's AI calls are sealed here. See Devices." % names}
        else:
            p = {"state": NOT_COVERED, "label": "Add a phone",
                 "sentence": "Phones pair with this computer: open Devices, choose Add a phone and scan the code with the "
                             "ExtraTunnel app on the phone. Its AI calls are then sealed here while it is on the same Wi-Fi."}
        surfaces.append({"id": "phones", "name": "Phones and tablets", "detail": "Paired with this computer", **p,
                         "steps": [{"text": "Or, for phones under device management, a profile",
                                    "copy": "extratunnel guard profile --gateway http://<this computer's address>:%d" % (urlsplit(gateway).port or 80)}]})

        opening = on and self._opening(state)
        if on and (mode == "intercept" or opening):
            self._intercept_view(surfaces, certificate, intercept_info, opened, env_ok, env_missing, guard_active, fresh, secrets_ok,
                                 open_hint, reaches=reaches, strict=strict)
        elif on and live.server and live.intercept and not enforcing:
            # nothing is opened: offer the per-site switches (each is off until the owner turns it on)
            from .intercept import page as page_mod
            by_id = {x["id"]: x for x in surfaces}
            if by_id["browser"]["state"] != ON:
                by_id["browser"]["choices"] = page_mod.choices(page_mod.idle_pages(intercept_info))
        if on and stance == stance_mod.OBSERVE:
            for x in surfaces:                       # watching only: nothing on any surface is changed on its way out
                if x["state"] == ON and x.get("label", "").startswith(("Sealed", "On", "Ready")):
                    x["label"] = "Watching"
                    x["sentence"] += (" ExtraTunnel is set to Observe: requests are sent exactly as written, and receipts record "
                                      "what would have been swapped.")
        core = [x for x in surfaces if x["id"] != "phones"]
        # Under Enforce every surface has to be sealed or blocked. Under Protect and Observe the promise is smaller:
        # the tools that were connected go through the tunnel and Guard is watching. A chat site that was never
        # switched on, or a desktop app that is left alone, is the owner's choice and not something to fix.
        need = core if strict else [x for x in core if x["id"] in ("terminal", "sdk", "everything") or x["state"] == NEEDS]
        gaps = [x["name"] for x in need if x["state"] != ON]
        if opening and certificate.get("trusted") is False:
            gaps.append("the certificate")
        paused = bool(setting.get("paused")) and not on
        if paused:
            headline, top = "Off", OFF
            sub = ("Not connected. AI requests from this computer go to their providers as they are: nothing is sealed, "
                   "written down or refused. Connect turns sealing back on, with no password.")
        elif not on:
            headline, top = "Off", OFF
            sub = ("AI on this computer goes straight to the providers." if not fresh else
                   "Only the browser extension is sealing. Everything else on this computer goes straight to the providers.")
        elif gaps:
            headline, top = "On, but not everything is covered yet", NEEDS
            sub = "Needs a look: %s." % ", ".join(gaps)
        elif strict:
            headline, top, sub = "On: AI on this computer goes through ExtraTunnel", ON, "Sealed where it can be, blocked where it cannot."
        elif stance == stance_mod.OBSERVE:
            headline, top = "On: watching only", ON
            sub = "Requests are sent exactly as written. Receipts record what would have been swapped. Nothing is refused."
        else:
            headline, top = "On: your AI tools go through ExtraTunnel", ON
            sub = ("Private values are swapped before they leave. Nothing is refused: what cannot be sealed is let through "
                   "and written down.")
        out = {"on": on, "state": top, "headline": headline, "sub": sub, "since": setting.get("since"),
                "stance": {k: v for k, v in stance_mod.describe(self.store).items() if k in ("id", "name", "summary")},
                "way": state.get("mode") if (on or setting.get("paused")) else None, "way_default": self.way(),
                "gateway_requests": dict(getattr(live, "gateway", None) or {}),
                "platform": system.name, "computer": _computer_name(), "sandbox": isinstance(system, SandboxSystem),
                "local": bool(local), "can_flip": bool(admin), "server": live.server, "gateway": gateway,
                "terminal_proxy": proxied, "surfaces": surfaces, "mode": mode,
                "certificate": certificate, "intercept": intercept_info,
                "paused": paused, "installed": bool(state) and bool(on or paused),
                "pac_refresh": {k: v for k, v in (self.store.get_setting(self.PAC_SETTING) or {}).items() if k in ("n", "stale", "at")},
                "protection": {k: v for k, v in protection.describe(self.store).items() if k in ("level", "name", "types", "custom")},
                "live_tools": [TOOL_NAMES.get(r.get("tool"), r.get("tool")) for r in state.get("tool_files") or []
                               if (on or paused) and toolconfig.in_place(r)],
                "unprotected": self.running_unprotected(state) if (on and opened) else [],
                "today": self.today(None if admin else (user or {}).get("id")),
                "not_covered": (NOT_COVERED_INTERCEPT if mode == "intercept" else NOT_COVERED_LINE)
                + ("" if strict else " " + NOT_REFUSED_LINE)}
        # Your apps: the tools the person said they use, each with one state (apps.py)
        out["apps"] = apps_mod.view(self.store, out, self._cached("apps-detect", apps_mod.detect, ttl=30))
        return out

    # --- programs that were opened before the set-up and cannot be reached without reopening ----------
    def running_unprotected(self, state):
        """AI tools running right now that the tunnel cannot reach: they were opened before this computer was
        set up, so they do not carry the tunnel's address, and they do not read it from a settings file either.
        Each item: {"tool", "count", "since"}. Claude Code is never listed while its settings file points here."""
        if os.name == "nt" or isinstance(self.system, SandboxSystem):
            return []

        def read():
            proxy = (state.get("set") or {}).get("HTTPS_PROXY")
            if not proxy:
                return []
            covered_by_file = {r.get("tool") for r in state.get("tool_files") or [] if toolconfig.in_place(r)}
            try:
                listing = subprocess.run(["ps", "-U", str(os.getuid()), "-o", "pid=,etime=,command="], capture_output=True,
                                         text=True, timeout=5).stdout
            except (OSError, subprocess.TimeoutExpired):
                return []
            found = {}
            for line in listing.splitlines():
                parts = line.split(None, 2)
                if len(parts) < 3 or not parts[0].isdigit():
                    continue
                words = parts[2].split()
                names = [os.path.basename(w) for w in words[:2]]
                cmd = names[0] if names[0] in RUNNING_TOOLS else (
                    names[1] if len(names) > 1 and names[0] in ("node", "bun", "deno", "python", "python3") and names[1] in RUNNING_TOOLS else None)
                if not cmd or cmd in covered_by_file or int(parts[0]) == os.getpid():
                    continue
                try:
                    env = subprocess.run(["ps", "eww", "-p", parts[0], "-o", "command="], capture_output=True, text=True, timeout=5).stdout
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if ("HTTPS_PROXY=" + proxy) in env:
                    continue
                slot = found.setdefault(cmd, {"tool": RUNNING_TOOLS[cmd], "count": 0, "since": parts[1]})
                slot["count"] += 1
                if len(parts[1]) > len(slot["since"]) or (len(parts[1]) == len(slot["since"]) and parts[1] > slot["since"]):
                    slot["since"] = parts[1]                      # the longest-running one, as ps prints it ([[dd-]hh:]mm:ss)
            return list(found.values())
        return self._cached("unprotected", read, ttl=10.0)

    # --- interception: the two status objects and the sentences that change with it ----------
    def _intercept_now(self):
        def read():
            try:
                from . import intercept
                cert, info = intercept.status(self.store, self.system.trust_store())
            except ImportError as exc:
                return ({"created": False, "trusted": False, "state": NOT_COVERED, "sentence": "Not available: %s." % exc},
                        {"available": False, "on": False, "running": False, "last_error": str(exc),
                         "requests": {"sealed": 0, "passed": 0, "refused": 0}, "hosts": {"sealed": [], "passed": [], "refused": []}})
            except Exception as exc:
                return ({"created": False, "trusted": None, "state": NEEDS, "sentence": "The certificate could not be checked: %s" % exc},
                        {"available": True, "on": False, "running": False, "last_error": str(exc),
                         "requests": {"sealed": 0, "passed": 0, "refused": 0}, "hosts": {"sealed": [], "passed": [], "refused": []}})
            info["running"] = bool(info.get("running") and self.live.server and self.live.guard_running)
            return cert, info
        return self._cached(("intercept",), read, ttl=3.0)

    def _intercept_view(self, surfaces, cert, info, opened, env_ok, env_missing, guard_active, fresh, secrets_ok, open_hint,
                        reaches=None, strict=True):
        """Rewrite the surfaces for what is opened and sealed on this device, and what is not: provider APIs when
        the tools are connected the intercept way (`opened`), and the chat sites that are switched on.
        `reaches`: browsers' AI traffic comes to the tunnel. `strict`: the stance is Enforce."""
        from .intercept import routes as intercept_routes
        by_id = {x["id"]: x for x in surfaces}
        reaches = guard_active if reaches is None else reaches
        unsealable = ("A call to an AI address that cannot be sealed is refused." if strict else
                      "A call that cannot be sealed is sent on as written and written down; nothing is refused.")
        running, trusted = bool(info.get("running")), cert.get("trusted")
        providers = len(intercept_routes.API)
        sites_on = [name for name, on_ in (info.get("sites") or {}).items() if on_]
        site_names = {"chatgpt": "ChatGPT", "claude": "Claude", "gemini": "Gemini"}
        trust_steps = [{"text": line.strip()} if not line.startswith("  ") else {"text": "Run this once", "copy": line.strip()}
                       for line in cert.get("steps") or []]
        why_not = ("ExtraTunnel is not running. Start it with: extratunnel up" if not self.live.server else
                   "The server is running without Guard, so nothing is being opened. Stop it and start it with: extratunnel up" if not self.live.guard_running else
                   "The certificate for this device is missing, so nothing can be opened. Turn the switch off and on again." if not cert.get("created") else
                   "Interception is switched off. Turn the switch off and on again." if not info.get("on") else
                   "This server did not start the part that opens traffic%s. Restart it with: extratunnel down --stop, then extratunnel up"
                   % (" (%s)" % str(info["last_error"]).rstrip(".") if info.get("last_error") else ""))

        # terminal and coding agents
        term = by_id["terminal"]
        if opened:
            tools = [tool_report_opened(cmd, name, path, sites_on) for cmd, name in TOOLS for path in [find_tool(cmd)] if path] if env_ok else []
            term["tools"] = tools
            if running and env_ok:
                bad = [t for t in tools if t["state"] != ON]
                term.update(state=ON if not bad else NEEDS, label="Sealed" if not bad else "Partly covered",
                            sentence="Terminal tools are sent through the tunnel on this computer (HTTPS_PROXY) and told to accept its certificate "
                            "(NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE). Their calls to %d AI providers are opened, "
                            "sealed and sent on; no tool needs its own setting. %s Every program that follows HTTPS_PROXY depends on "
                            "ExtraTunnel running while this is on. %s%s."
                            % (providers, unsealable, ("Needs a look: %s. " % ", ".join(t["name"] for t in bad)) if bad else "", open_hint))
                term.pop("steps", None)
            elif env_ok:
                term.update(state=NEEDS, label="Needs you", sentence="Terminal tools are pointed at the tunnel, but it is not opening anything, so "
                            "their AI calls %s. " % ("fail (nothing leaves unsealed)" if strict else "pass through unsealed") + why_not)
            else:
                term.update(state=NEEDS, label="Needs you", tools=[], sentence="The switch is recorded as on, but this computer no longer has the "
                            "setting (%s). %s Tools started now go straight to the provider. Turn the switch off and on again."
                            % (", ".join(env_missing[:4]) or "HTTPS_PROXY", "It is lost when you log out or restart." if self.system.session_wide else ""))

        # apps that call an AI API
        sdk = by_id["sdk"]
        if opened and running and env_ok:
            sdk.update(state=ON, label="Sealed", sentence="An app's calls to %d AI providers are opened and sealed on this computer, whatever "
                       "address is written in its code, as long as it follows HTTPS_PROXY or the system proxy and accepts the certificate: "
                       "Python (requests, httpx), Node (with NODE_USE_ENV_PROXY, set here), curl, and apps that use the operating system's "
                       "trust store. An app that brings its own certificate list or pins the provider's certificate fails to connect "
                       "instead; it never goes out unsealed through the tunnel." % providers)
        elif opened:
            sdk.update(state=NEEDS, label="Needs you", sentence="Apps are pointed at the tunnel but it is not opening anything. " + why_not
                       if env_ok else "The tunnel setting is not on this computer right now, so apps call the provider directly. Turn the switch off and on again.")

        # browser chat sites
        browser = by_id["browser"]
        from .intercept import page as page_mod          # chat sites sealed with no browser add-on: its own wording
        if page_mod.browser_surface(browser, info, trusted, running, reaches, fresh, trust_steps, strict=strict):
            pass
        elif sites_on and not (running and reaches):
            browser.update(state=NEEDS, label="Needs you", sentence="%s: switched on, but nothing is being opened right now, so what you "
                           "type there is not sealed. %s" % (", ".join(site_names.get(n, n) for n in sites_on), why_not if not running else
                                                              "This computer's automatic proxy setting does not point at ExtraTunnel."))
        elif sites_on and running and guard_active:
            names = ", ".join(site_names.get(n, n) for n in sites_on)
            rest = [site_names[n] for n in site_names if n not in sites_on]
            if trusted is True:
                browser.update(state=ON, label="Sealed (experimental)", sentence="%s: what you type is opened and sealed on this computer before it "
                               "is sent, in any browser that follows the system proxy and trusts the certificate, and in the desktop app. This "
                               "is experimental: it is written from the site's known request shape and must be checked once (see INTERCEPT.md). "
                               "Uploads are refused.%s" % (names, (" %s: %s." % (", ".join(rest), "sealed by the browser extension" if fresh
                                                                                  else "closed until the browser extension checks in")) if rest else ""))
                browser.pop("steps", None)
            else:
                browser.update(state=NEEDS, label="Needs you", sentence="%s would be opened and sealed on this computer, but the browser does not "
                               "trust the ExtraTunnel certificate yet, so the site fails to load (nothing leaves unsealed)." % names, steps=trust_steps)
        elif browser["state"] == ON:
            browser["sentence"] += " Opening the chat sites on this computer instead (no extension) is experimental and switched off."

        # desktop AI apps
        desktop = by_id["desktop"]
        if sites_on and running and reaches and trusted is True and [n for n in sites_on if n != "gemini"]:
            desktop.update(state=ON, label="Sealed (experimental)", sentence="The %s desktop app uses the website's address, so it is opened and "
                           "sealed the same experimental way as the website. Copilot and the other desktop assistants are %s. An app that "
                           "pins its certificate fails to connect instead." % (
                               " and ".join(site_names.get(n, n) for n in sites_on if n != "gemini"),
                               "blocked" if guard_active else "left alone"))
        else:
            desktop["sentence"] = desktop["sentence"].replace(
                "These apps cannot be sealed without opening encrypted traffic, which ExtraTunnel does not do. So they are blocked",
                "Opening the ChatGPT and Claude apps on this computer is experimental and switched off, so they are blocked").replace(
                "They cannot be sealed, and nothing is blocking them", "Opening them is experimental and switched off, and nothing is blocking them")

        # everything else
        everything = by_id["everything"]
        everything["intercept"] = {"running": running, "requests": info.get("requests"), "last_error": info.get("last_error")}
        if guard_active and running and info.get("apis", True):
            req = info.get("requests") or {}
            everything.update(state=ON if trusted is not False else NEEDS, label="Sealing and blocking" if trusted is not False else "Needs you",
                              sentence="This computer's automatic proxy setting points at the tunnel. For browsers and apps that follow it, calls to "
                              "%d AI providers are opened and sealed on this computer, and the other known AI addresses that cannot be sealed "
                              "are refused. Addresses that are not AI are never opened and never pass through. Since it started: %d sealed, "
                              "%d passed unread, %d refused.%s" % (providers, req.get("sealed", 0), req.get("passed", 0), req.get("refused", 0),
                                                                    "" if trusted is not False else " Browsers and desktop apps do not trust the "
                                                                    "certificate yet, so for them those calls fail instead of being sealed."))
            if trusted is False:
                everything["steps"] = trust_steps
        elif reaches and running and not guard_active and info.get("apis", True):
            req = info.get("requests") or {}
            everything.update(state=ON if trusted is not False else NEEDS, label="Sealing and watching" if trusted is not False else "Needs you",
                              sentence="This computer's automatic proxy setting points at the tunnel. For browsers and apps that follow it, calls to "
                              "%d AI providers are opened and sealed on this computer. The other known AI addresses are written down, not "
                              "refused. Addresses that are not AI are never opened and never pass through. Since it started: %d sealed, "
                              "%d passed unread, %d let through as written.%s"
                              % (providers, req.get("sealed", 0), req.get("passed", 0), req.get("let_through", 0),
                                 "" if trusted is not False else " Browsers and desktop apps do not trust the certificate yet, so for "
                                 "them those calls fail instead of being sealed."))
            if trusted is False:
                everything["steps"] = trust_steps
        elif guard_active and not info.get("apis", True):
            pass                                        # only chat sites are opened: Guard's own sentence stands
        elif guard_active:
            everything.update(state=NEEDS, label="Needs you", sentence="Guard is blocking known AI addresses, but nothing is being opened and sealed. " + why_not)


NOT_COVERED_INTERCEPT = ("Not sealed and not blocked even now: tools that ignore both HTTPS_PROXY and the system proxy, AI built into apps you "
                         "already use (Copilot in Office, Gemini in Gmail), AI services too new to be in the catalogue, phones, and this "
                         "computer once it is on a VPN or after someone with admin rights turns it off. Fail to connect rather than "
                         "leak: apps that pin certificates, and Firefox until it is told to use the system's certificates. File and "
                         "audio uploads to AI providers are refused when ExtraTunnel is set to Enforce and sent as written otherwise.")


def tool_report_opened(cmd, name, path, sites_on=()):
    """One found tool under interception: no setting of its own is needed, so the question is only where it calls."""
    out = {"cmd": cmd, "name": name, "path": path, "state": ON, "label": "Sealed", "sentence": "", "steps": []}
    if cmd == "claude":
        out["sentence"] = ("Follows HTTPS_PROXY and NODE_EXTRA_CA_CERTS (its documentation says so). Its calls to api.anthropic.com are opened "
                           "and sealed; its own sign-in passes through. Checked with the real tool.")
        for file, env in _claude_settings():
            other = env.get("ANTHROPIC_BASE_URL")
            cloud = [k for k in env if k.startswith("CLAUDE_CODE_USE_") and str(env[k]).lower() not in ("", "0", "false")]
            if cloud:
                out.update(label="Blocked", sentence="%s sets %s, which sends Claude Code to a cloud provider whose requests cannot be "
                           "sealed. Those calls are refused." % (file, cloud[0]))
            elif other and not _OWN_BASE.match(other):
                out.update(state=NOT_COVERED, label="Not covered", sentence="%s sets its own ANTHROPIC_BASE_URL (%s). If that address is not "
                           "an AI address ExtraTunnel knows, Claude Code's requests pass through unread. Remove that line." % (file, urlsplit(other).netloc))
    elif cmd == "codex":
        chat = "chatgpt" in sites_on
        out.update(state=NEEDS, label="Check once", sentence="With an API key it calls api.openai.com, which is opened and sealed. Its documentation "
                   "says it accepts the certificate through SSL_CERT_FILE, but does not say whether it follows HTTPS_PROXY, and it was not on this "
                   "computer to try. Signed in with a ChatGPT account it calls chatgpt.com, which is %s."
                   % ("opened and sealed by the experimental ChatGPT adapter" if chat else "not opened (experimental, switched off), so it is blocked unless the browser extension is checking in"))
        out["steps"] = [{"text": "Run one Codex request, then look at the request counts", "copy": "extratunnel switch status"}]
    elif cmd == "aider":
        out["sentence"] = ("A Python tool (LiteLLM over httpx): follows HTTPS_PROXY and SSL_CERT_FILE. Calls to the providers ExtraTunnel can "
                           "seal are sealed; any other AI provider it is pointed at is refused. Not tried with the real tool.")
    elif cmd == "gemini":
        out.update(state=NEEDS, label="Check once", sentence="With a Gemini API key it calls generativelanguage.googleapis.com, which is opened and "
                   "sealed (tested against a stand-in for Google, not with the real tool). Signed in with a Google account it calls "
                   "Google's Code Assist address, which cannot be sealed and is refused. Its documentation does not say whether it follows HTTPS_PROXY.")
        out["steps"] = [{"text": "Run one Gemini CLI request, then look at the request counts", "copy": "extratunnel switch status"}]
    elif cmd == "cursor-agent":
        out.update(label="Blocked", sentence="Cannot be sealed: it sends everything through Cursor's own servers in Cursor's own format. If it "
                   "follows HTTPS_PROXY, Cursor's addresses are refused.")
    return out


NOT_REFUSED_LINE = ("ExtraTunnel is not set to Enforce, so nothing is refused: a request that cannot be sealed is sent as it was "
                    "written, and written down.")


NOT_COVERED_LINE = ("One switch cannot cover everything. Not sealed and not blocked: tools that ignore both the address setting and the "
                    "system proxy, AI built into apps you already use (Copilot in Office, Gemini in Gmail), AI services too new to be "
                    "in the catalogue, phones, and this computer once it is on a VPN or after someone with admin rights turns it off.")


def extension_folder():
    """Where the browser extension's files are: beside the source tree, or shipped inside the installed app
    (the desktop shell sets EXTRATUNNEL_EXTENSION_DIR to its copy)."""
    for folder in (os.environ.get("EXTRATUNNEL_EXTENSION_DIR"), package_dir() / "extension", package_dir().parents[1] / "extension"):
        if folder and (Path(folder) / "manifest.json").is_file():
            return str(folder)
    return None


def extension_steps(gateway, token, has_token):
    folder = extension_folder()
    return [
        {"text": "In Chrome, Edge, Brave or Arc open the extensions page, turn on Developer mode, choose Load unpacked and pick the ExtraTunnel extension folder",
         "copy": folder},
        {"text": "Click the ExtraTunnel icon, open Gateway and token, and paste the gateway address", "copy": gateway},
        {"text": "Paste the token, then press Save and check" if has_token else "Turn the switch on once to create the browser token, then paste it there",
         "copy": token, "secret": True},
    ]


# ---------------------------------------------------------------------------- the server side
def local_key(create=True):
    """A secret only this user can read. The command line and the menu-bar item send it to the local server."""
    path = home() / LOCAL_KEY_FILE
    try:
        key = path.read_text(encoding="utf-8").strip()
        if key:
            return key
    except OSError:
        pass
    if not create:
        return None
    key = secrets.token_urlsafe(32)
    _write_private(path, key)
    return key


def scrub_own_environment(environ=None):
    """A gateway started from a terminal that has the switch's variables would send its own upstream calls
    (and the `claude` it runs as a fallback provider) back to itself. Take them out of this process."""
    environ = os.environ if environ is None else environ
    removed = [n for n in BASE_VARS + ("ANTHROPIC_API_BASE",) if _OWN_BASE.match(environ.get(n) or "")]
    ours = ((_read_json(home() / STATE_FILE) or {}).get("set") or {}).get("HTTPS_PROXY")
    if ours and ours in (environ.get("HTTPS_PROXY"), environ.get("https_proxy"), environ.get("HTTP_PROXY"), environ.get("http_proxy")):
        removed += [n for n in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NODE_USE_ENV_PROXY") if n in environ]
    for name in removed:
        environ.pop(name, None)
    return removed


ACTIVITY_FIELDS = ("n", "ts", "surface", "app", "host", "verdict", "kept", "by_type", "would", "device")   # counts and names of things, never a value
ACTIVITY_LIMIT = 200


def _computer_name():
    """The computer's own name as people know it ("Alex's MacBook Pro"), the same one the phone apps show."""
    from .phones import computer_name
    return computer_name()


def register(app, ctx):
    """Add the Switch's routes. Safe to call from anywhere in create_app, and more than once."""
    import asyncio

    from fastapi import HTTPException, Request
    from fastapi.responses import JSONResponse

    from .crypto import token_hash

    if getattr(app.state, "switch", None) is not None:
        return app.state.switch
    switch = Switch(ctx.store)
    app.state.switch = switch
    key = local_key()
    scrub_own_environment()
    cookie = "et_session"                 # the same cookie server.py sets; kept in step with server.COOKIE
    first = len(app.router.routes)

    def session_user(request: Request):
        raw = request.cookies.get(cookie)
        if not raw:
            return None
        row = ctx.store.one("SELECT user_id, expires FROM sessions WHERE id_hash=?", (token_hash(raw),))
        if not row or row["expires"] < time.time():
            return None
        user = ctx.store.one("SELECT id,email,name,role,created,disabled FROM users WHERE id=?", (row["user_id"],))
        return user if user and not user["disabled"] else None

    def is_local(request: Request):
        return bool(request.client) and request.client.host in _LOOPBACK

    def owner(request: Request):
        """The person at this computer, proved by the local key (command line, menu-bar item)."""
        sent = request.headers.get("x-et-local") or ""
        return bool(sent) and is_local(request) and hmac.compare_digest(sent.encode(), key.encode())

    def need_user(request: Request):
        if owner(request):
            return None
        user = session_user(request)
        if not user:
            raise HTTPException(401, "Sign in first.")
        return user

    def need_admin(request: Request):
        user = need_user(request)
        if user is not None and user["role"] != "admin":
            raise HTTPException(403, "Only an admin can do this.")
        return user

    app.state.switch_auth = (need_user, need_admin)     # the interception routes use the same sign-in rules

    def gateway_of(request: Request):
        """The gateway as this computer's own tools reach it."""
        server = request.scope.get("server") or ("127.0.0.1", 8787)
        host = server[0] if server[0] not in ("0.0.0.0", "::", "", None) and server[0] not in _LOOPBACK else "127.0.0.1"
        host = "[%s]" % host if ":" in host else host
        return "http://%s%s" % (host, ":%d" % server[1] if server[1] and server[1] != 80 else "")

    def view(request: Request, user):
        switch.live = live_from_ctx(ctx)   # any heartbeat on this computer counts, as it does for Guard
        return switch.status(gateway_of(request), user, local=is_local(request))

    async def get_status(request: Request):
        user = need_user(request)
        return await asyncio.to_thread(view, request, user)

    async def get_setup(request: Request):
        user = need_user(request)
        return await asyncio.to_thread(switch.setup, gateway_of(request), user is None or user["role"] == "admin")

    async def get_activity(request: Request):
        """What just went through the tunnel, as counts only, for this computer's own menu-bar panel:
        {"events": [{n, ts, surface, app, host, verdict, kept, by_type}], "last": n}. No value is in it, real
        or stand-in. `after` is the last n already seen. Members see their own requests, the owner sees all."""
        user = need_user(request)
        try:
            after = int(request.query_params.get("after") or 0)
        except ValueError:
            after = 0
        everything = list(getattr(getattr(ctx, "svc", None), "live", None) or [])
        seen = [e for e in everything if user is None or user["role"] == "admin" or e.get("user") in (None, user["id"])]
        fresh = [e for e in seen if e["n"] > after][-ACTIVITY_LIMIT:]
        out = [{k: e.get(k) for k in ACTIVITY_FIELDS} for e in fresh]
        if any(e.get("device") for e in out):            # a paired phone's request: name the phone (phones.py)
            from . import phones
            names = {k: v.get("name") for k, v in phones.devices(ctx.store).items()}
            for e in out:
                if e.get("device"):
                    e["device_name"] = names.get(e["device"]) or "a phone"
        return {"events": out, "last": seen[-1]["n"] if seen else 0}

    async def flip(request: Request):
        user = need_admin(request)
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not isinstance(body.get("on"), bool):
            return JSONResponse({"error": 'Send {"on": true} or {"on": false}.'}, status_code=400)
        uid = user["id"] if user else switch.first_admin()

        def work():
            switch.live = live_from_ctx(ctx)
            try:
                if body["on"]:
                    result = switch.turn_on(gateway_of(request), uid, dry_run=bool(body.get("dry_run")),
                                            install_shell=None if body.get("install_shell") is None else bool(body["install_shell"]),
                                            terminal_proxy=bool(body.get("terminal_proxy")),
                                            mode=body.get("mode") if body.get("mode") in MODES else "auto",
                                            source=switch_source(body.get("source")))
                elif body.get("remove"):
                    result = switch.turn_off(uid, dry_run=bool(body.get("dry_run")))
                else:                                     # Disconnect: stop sealing at once, leave the set-up in place
                    result = switch.pause(uid, dry_run=bool(body.get("dry_run")), source=switch_source(body.get("source")))
            except SwitchError as exc:
                return 409, {"ok": False, "error": str(exc), "code": reason_code(exc), "status": view(request, user)}
            return 200, {**result, "status": view(request, user)}
        code, payload = await asyncio.to_thread(work)
        return JSONResponse(payload, status_code=code)

    async def shutdown(request: Request):
        """Stop this server the clean way (its settings are taken off this computer first). Only for this computer's
        owner, proved by the local key. The desktop app uses it on Windows, where it cannot send a signal that waits."""
        if not owner(request):
            return JSONResponse({"error": "Only this computer's own ExtraTunnel app may stop the server."}, status_code=403)
        server = getattr(request.app.state, "uvicorn", None)
        if server is None:
            return JSONResponse({"error": "This server was not started by extratunnel serve, so it cannot stop itself."}, status_code=409)
        server.should_exit = True
        return {"ok": True}

    async def remove_certificate(request: Request):
        user = need_admin(request)
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = {}
        uid = user["id"] if user else switch.first_admin()

        def work():
            try:
                result = switch.remove_certificate(uid, dry_run=bool((body or {}).get("dry_run")))
            except SwitchError as exc:
                return 409, {"ok": False, "error": str(exc), "code": reason_code(exc), "status": view(request, user)}
            return 200, {**result, "status": view(request, user)}
        code, payload = await asyncio.to_thread(work)
        return JSONResponse(payload, status_code=code)

    async def remove_all(request: Request):
        """Take every ExtraTunnel setting off this computer (the certificate stays until it is removed by name)."""
        user = need_admin(request)
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = {}
        uid = user["id"] if user else switch.first_admin()

        def work():
            switch.live = live_from_ctx(ctx)
            try:
                result = switch.turn_off(uid, dry_run=bool((body or {}).get("dry_run")))
            except SwitchError as exc:
                return 409, {"ok": False, "error": str(exc), "code": reason_code(exc), "status": view(request, user)}
            return 200, {**result, "status": view(request, user)}
        code, payload = await asyncio.to_thread(work)
        return JSONResponse(payload, status_code=code)

    async def set_stance(request: Request):
        """Choose how firmly ExtraTunnel acts: {"stance": "observe" | "protect" | "enforce"} (stance.py). The same as
        PUT /api/settings/stance, here so that the command line (the local key) can do it too."""
        user = need_admin(request)
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = None
        try:
            stance_mod.write(ctx.store, (body or {}).get("stance") if isinstance(body, dict) else None)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        now = ctx.apply_stance() if hasattr(ctx, "apply_stance") else stance_mod.read(ctx.store)
        switch._proxy_mode_changed()
        switch._cache.clear()
        ctx.store.event("stance_changed", user["id"] if user else None, stance=now)
        return await asyncio.to_thread(view, request, user)

    async def get_apps(request: Request):
        """Your apps and their states, plus what is found on this computer (for the "Which do you use?" step)."""
        user = need_user(request)
        status = await asyncio.to_thread(view, request, user)
        return {**status["apps"], "catalogue": [{"id": a["id"], "name": a["name"], "kind": a["kind"], "mark": a["mark"],
                                                 "today": apps_mod.TODAY[a["id"]][0], "says": apps_mod.TODAY[a["id"]][1]}
                                                for a in apps_mod.CATALOGUE],
                "can_change": user is None or user["role"] == "admin", "status": status}

    async def post_apps(request: Request):
        """Choose your apps: {"chosen": [ids], "done": bool, "dry_run": bool}. Chat sites in the list have their sealing
        switched on and the others off; coding tools and API apps follow the switch. Returns the plan and the new picture."""
        user = need_admin(request)
        if request.headers.get("x-et") != "1":
            return JSONResponse({"error": "Missing the X-ET header."}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not isinstance(body.get("chosen", []), list):
            return JSONResponse({"error": 'Send {"chosen": ["claude-code", "chatgpt"]}.'}, status_code=400)
        chosen = body.get("chosen")
        unknown = [i for i in chosen or [] if i not in apps_mod.BY_ID]
        if unknown:
            return JSONResponse({"error": "Unknown app %r." % unknown[0]}, status_code=400)
        try:
            from .intercept import engine as intercept_engine
        except ImportError:
            intercept_engine = None
        sites_now = intercept_engine.read_settings(ctx.store)["sites"] if intercept_engine else {}
        try:
            from .intercept import page as page_mod
            signed_in_now = page_mod.read_options(ctx.store)["signed_in"]
        except ImportError:
            page_mod, signed_in_now = None, {}
        cert = (await asyncio.to_thread(view, request, user)).get("certificate") or {}
        the_plan = apps_mod.plan(chosen or [], sites_now, cert, signed_in_now)
        if body.get("dry_run"):
            return {"plan": the_plan}
        uid = user["id"] if user else switch.first_admin()

        def work():
            # Choosing a chat site means the person's own use of it, and most people are signed in: its signed-in
            # part follows the choice, also when the site itself was already on, so a signed-in chat is not left unsealed.
            if the_plan["signed_in"] and page_mod is not None:
                try:
                    page_mod.write_options(ctx.store, signed_in=the_plan["signed_in"])
                except Exception:
                    import logging
                    logging.getLogger("extratunnel").exception("could not set the signed-in part of a chat site")
            if the_plan["sites"] and intercept_engine is not None:
                intercept_engine.write_settings(ctx.store, sites=the_plan["sites"])
                try:
                    switch.live = live_from_ctx(ctx)
                    switch.sites_changed(uid)
                except SwitchError as exc:
                    intercept_engine.write_settings(ctx.store, sites={k: bool(sites_now.get(k)) for k in the_plan["sites"]})
                    if the_plan["signed_in"] and page_mod is not None:
                        page_mod.write_options(ctx.store, signed_in={k: bool(signed_in_now.get(k)) for k in the_plan["signed_in"]})
                    return 409, {"ok": False, "error": str(exc), "code": reason_code(exc), "plan": the_plan}
            if the_plan["sites"] or the_plan["signed_in"]:
                try:
                    from . import intercept as intercept_pkg
                    if intercept_pkg.STATE.interceptor is not None:
                        intercept_pkg.STATE.interceptor.refresh()
                except (ImportError, AttributeError):
                    pass
            apps_mod.write(ctx.store, chosen=chosen if chosen is not None else None,
                           done=body.get("done") if isinstance(body.get("done"), bool) else None)
            switch._cache.clear()
            ctx.store.event("apps_chosen", uid, chosen=chosen, sites=the_plan["sites"])
            status = view(request, user)
            return 200, {"ok": True, "plan": the_plan, **status["apps"], "status": status}
        code, payload = await asyncio.to_thread(work)
        return JSONResponse(payload, status_code=code)

    for path, fn, method in (("/api/apps", get_apps, "GET"), ("/api/apps", post_apps, "POST"), ("/api/switch", get_status, "GET"), ("/api/switch", flip, "POST"), ("/api/switch/setup", get_setup, "GET"),
                             ("/api/switch/stance", set_stance, "POST"),
                             ("/api/switch/activity", get_activity, "GET"), ("/api/switch/remove", remove_all, "POST"),
                             ("/api/switch/remove-certificate", remove_certificate, "POST"), ("/api/shutdown", shutdown, "POST")):
        fn.__annotations__ = {"request": Request}   # FastAPI is imported inside this function, so name the type for it
        app.add_api_route(path, fn, methods=[method])
    # Keep these ahead of the web app's catch-all, wherever register() was called from.
    added = app.router.routes[first:]
    del app.router.routes[first:]
    app.router.routes[0:0] = added
    try:                                   # the interception routes (/api/intercept...), under the same sign-in rules
        from . import intercept
        intercept.register(app, ctx)
    except ImportError:
        pass
    return switch


def _standby_open(is_open):
    try:
        from . import standby
        standby.mark_open(is_open)
    except Exception:
        pass


# ---------------------------------------------------------------------------- one function each, for callers that have a ctx
def turn_on(ctx, gateway, **kw):
    sw = Switch(ctx.store, live=live_from_ctx(ctx))
    return sw.turn_on(gateway, **kw)


def turn_off(ctx, **kw):
    return Switch(ctx.store, live=live_from_ctx(ctx)).turn_off(**kw)


def status(ctx, gateway, **kw):
    return Switch(ctx.store, live=live_from_ctx(ctx)).status(gateway, **kw)
