# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Which app made the call.

A connection to the local proxy comes from a port on this computer. The operating system knows which
process owns that port, so the receipt and the live feed can say "Claude Code" or "Google Chrome"
instead of nothing.

    macOS, Linux   lsof -nP -iTCP:<port> -sTCP:ESTABLISHED -Fpc, then ps for the full path and arguments
    Windows        GetExtendedTcpTable (iphlpapi) through ctypes, then QueryFullProcessImageNameW

The look-up runs in a worker thread and is started when the connection opens. A request never waits
for it: if the answer is not there yet, the app is named from the User-Agent header instead.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

KNOWN = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "aider": "aider", "cursor-agent": "Cursor CLI",
         "curl": "curl", "wget": "wget", "git": "git", "ollama": "Ollama", "opencode": "opencode", "goose": "Goose",
         "ChatGPT": "ChatGPT app", "Claude": "Claude app", "Code": "Visual Studio Code", "Electron": "Electron app"}
INTERPRETERS = re.compile(r"^(node|nodejs|bun|deno|python[\d.]*|ruby|java|dotnet|php)$", re.I)
_UA = (("claude-cli", "Claude Code"), ("claude-code", "Claude Code"), ("codex", "Codex"), ("geminicli", "Gemini CLI"),
       ("aider", "aider"), ("litellm", "LiteLLM"), ("openai/python", "OpenAI SDK (Python)"), ("openai/js", "OpenAI SDK (JS)"),
       ("anthropic/python", "Anthropic SDK (Python)"), ("anthropic/js", "Anthropic SDK (JS)"), ("google-genai-sdk", "Google Gen AI SDK"),
       ("python-requests", "Python (requests)"), ("python-httpx", "Python (httpx)"), ("python-urllib", "Python"), ("aiohttp", "Python (aiohttp)"),
       ("curl/", "curl"), ("node", "Node"), ("bun/", "Bun"), ("deno/", "Deno"), ("go-http-client", "Go program"), ("okhttp", "Java/Kotlin app"),
       ("edg/", "Microsoft Edge"), ("firefox/", "Firefox"), ("chrome/", "Chrome"), ("safari/", "Safari"))
_pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="et-whoami")
_names = {}                      # pid -> (name, looked up at)
_names_lock = threading.Lock()


def from_user_agent(ua):
    low = (ua or "").lower()
    for needle, name in _UA:
        if needle in low:
            return name
    first = (ua or "").split("/")[0].split(" ")[0].strip()
    return first[:40] if first else "unknown app"


def friendly(path, args=""):
    """A process's executable path and command line -> the name a person knows it by."""
    path = (path or "").strip()
    bundles = re.findall(r"([^/\\]+)\.app(?:/|$)", path)
    if bundles:
        return KNOWN.get(bundles[0], bundles[0])
    base = re.split(r"[/\\]", path)[-1]
    if base.lower().endswith(".exe"):
        base = base[:-4]
    if INTERPRETERS.match(base):
        for word in (args or "").split()[1:6]:
            if word.startswith("-"):
                continue
            script = re.split(r"[/\\]", word)[-1]
            stem = re.sub(r"\.(js|mjs|cjs|ts|py|rb)$", "", script)
            if stem in KNOWN:
                return KNOWN[stem]
            for tool, name in KNOWN.items():
                if ("/%s/" % tool) in word.replace("\\", "/") or ("@%s" % tool) in word or ("%s-code" % tool) in word:
                    return name
            return "%s (%s)" % (base, script[:40]) if script else base
        return base
    return KNOWN.get(base, base or "unknown app")


# ---------------------------------------------------------------------------- per platform (each call blocks; run it in a thread)
def _unix(port, proxy_port=None):
    try:
        done = subprocess.run(["lsof", "-nP", "-iTCP:%d" % port, "-sTCP:ESTABLISHED", "-Fpc"], capture_output=True, text=True, timeout=4)
    except (OSError, subprocess.TimeoutExpired):
        return None
    me, pid = os.getpid(), None
    for line in done.stdout.splitlines():
        if line.startswith("p"):
            try:
                found = int(line[1:])
            except ValueError:
                continue
            if found != me:
                pid = found
                break
    return pid


def _unix_name(pid):
    try:
        path = subprocess.run(["ps", "-p", str(pid), "-o", "comm="], capture_output=True, text=True, timeout=3).stdout.strip()
        args = subprocess.run(["ps", "-p", str(pid), "-o", "args="], capture_output=True, text=True, timeout=3).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    return friendly(path, args) if path else None


def parse_tcp_table(buf, port, proxy_port=None, me=None):
    """MIB_TCPTABLE_OWNER_PID: a row count, then rows of six DWORDs (state, local address, local port,
    remote address, remote port, owning pid). Ports are in network byte order in the low 16 bits."""
    if len(buf) < 4:
        return None
    count = struct.unpack_from("<I", buf, 0)[0]
    for i in range(min(count, (len(buf) - 4) // 24)):
        _state, _laddr, lport, _raddr, rport, pid = struct.unpack_from("<6I", buf, 4 + i * 24)
        local, remote = struct.unpack(">H", struct.pack("<H", lport & 0xFFFF))[0], struct.unpack(">H", struct.pack("<H", rport & 0xFFFF))[0]
        if local == port and pid != me and (proxy_port is None or remote == proxy_port):
            return pid
    return None


def _windows(port, proxy_port=None):
    try:
        import ctypes
        iphlpapi = ctypes.windll.iphlpapi
        size = ctypes.c_ulong(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)       # AF_INET, TCP_TABLE_OWNER_PID_ALL
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = ctypes.c_ulong(len(buf))
        if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 5, 0) != 0:
            return None
        return parse_tcp_table(buf.raw[:size.value], port, proxy_port, os.getpid())
    except (AttributeError, OSError, ValueError):
        return None


def _windows_name(pid):
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)                            # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            buf, size = ctypes.create_unicode_buffer(1024), ctypes.c_ulong(1024)
            if not kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return None
            return friendly(buf.value)
        finally:
            kernel32.CloseHandle(handle)
    except (AttributeError, OSError):
        return None


def lookup(port, proxy_port=None, platform=None):
    """The friendly name of the process that owns local TCP port `port`, or None. Blocks for up to a few
    hundred milliseconds, so it is only ever called from the worker pool."""
    platform = platform or sys.platform
    windows = platform in ("win32", "cygwin")
    pid = _windows(port, proxy_port) if windows else _unix(port, proxy_port)
    if not pid:
        return None
    with _names_lock:
        hit = _names.get(pid)
        if hit and time.time() - hit[1] < 120:
            return hit[0]
    name = _windows_name(pid) if windows else _unix_name(pid)
    with _names_lock:
        if len(_names) > 2000:
            _names.clear()
        _names[pid] = (name, time.time())
    return name


class Caller:
    """One connection's answer. `name()` never waits."""

    def __init__(self, future=None):
        self._future = future

    def name(self, user_agent=None):
        if self._future is not None and self._future.done():
            try:
                found = self._future.result()
            except Exception:
                found = None
            if found:
                return found
        return from_user_agent(user_agent)


def start(peer, proxy_port=None, finder=lookup):
    """Begin finding out who owns the other end of a connection. `peer` is the socket's peer name."""
    try:
        port = int(peer[1])
    except (TypeError, ValueError, IndexError):
        return Caller()
    try:
        return Caller(_pool.submit(finder, port, proxy_port))
    except RuntimeError:          # the interpreter is shutting down
        return Caller()
