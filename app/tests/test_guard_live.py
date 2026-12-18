# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""End-to-end checks against the real internet. Off by default; run with

    GUARD_LIVE=1 .venv/bin/python -m pytest -q tests/test_guard_live.py

They start the real server (`extratunnel serve --guard`, so uvicorn and uvloop as in production) on
free loopback ports with its own data folder, then drive curl and, when it is already on disk,
Playwright's Chromium with --proxy-pac-url. No operating-system setting is touched and nothing is downloaded.
"""
import glob
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = [pytest.mark.skipif(os.environ.get("GUARD_LIVE") != "1", reason="set GUARD_LIVE=1 to run checks that use the internet"),
              pytest.mark.usefixtures("enforce")]
APP = Path(__file__).resolve().parents[1]
CURL = shutil.which("curl")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http(method, url, body=None, headers=None, cookie=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"content-type": "application/json", "X-ET": "1", **(headers or {}),
                                          **({"cookie": cookie} if cookie else {})})
    with opener.open(req, timeout=10) as resp:
        return resp, resp.read().decode()


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    home = tmp_path_factory.mktemp("guard-live-home")
    port, guard_port = free_port(), free_port()
    proc = subprocess.Popen([sys.executable, "-m", "extratunnel", "serve", "--port", str(port), "--guard", "--guard-port", str(guard_port)],
                            cwd=APP, env={**os.environ, "EXTRATUNNEL_HOME": str(home)}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:%d" % port
    try:
        for _ in range(100):
            try:
                http("GET", base + "/healthz")
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("the server did not start")
        resp, _ = http("POST", base + "/api/auth/signup", {"email": "owner@example.com", "name": "Owner", "password": "correct horse battery"})
        cookie = resp.headers["set-cookie"].split(";")[0]
        token = json.loads(http("POST", base + "/api/tokens", {"name": "ext", "profile": "chat"}, cookie=cookie)[1])["token"]
        yield {"base": base, "proxy": "http://127.0.0.1:%d" % guard_port, "cookie": cookie, "token": token}
    finally:
        proc.terminate()
        proc.wait(10)


def curl(live, url):
    """(status of the CONNECT to the proxy, status from the site, curl's exit code)"""
    done = subprocess.run([CURL, "-sS", "--noproxy", "", "--proxy", live["proxy"], "-m", "25", "-o", os.devnull,
                           "-w", "%{http_connect} %{http_code} %{exitcode}", url], capture_output=True, text=True)
    connect, code, exit_ = done.stdout.split()
    return int(connect), int(code), int(exit_)


@pytest.mark.skipif(not CURL, reason="curl is not installed")
def test_curl_through_the_proxy(live):
    assert curl(live, "https://api.openai.com/v1/models") == (403, 0, 56)          # refused before any connection is made
    connect, code, exit_ = curl(live, "https://example.com/")
    assert (connect, code, exit_) == (200, 200, 0)                                  # an ordinary site passes
    assert curl(live, "https://claude.ai/")[0] == 403                               # chat site, extension off
    http("GET", live["base"] + "/api/x/status", headers={"x-extratunnel-token": live["token"]})   # the extension's heartbeat
    assert curl(live, "https://claude.ai/")[0] == 200                               # now the tunnel to the site opens
    assert curl(live, "https://api.anthropic.com/v1/messages")[0] == 403            # the heartbeat does not open APIs
    assert curl(live, "https://www.perplexity.ai/")[0] == 403
    status = json.loads(http("GET", live["base"] + "/api/guard/status", cookie=live["cookie"])[1])
    assert status["proxy"]["running"] and status["extension"]["fresh"]
    assert {b["host"] for b in status["blocks"]["by_host"]} >= {"api.openai.com", "claude.ai", "api.anthropic.com", "www.perplexity.ai"}


def chromium():
    cache = Path.home() / "Library" / "Caches" / "ms-playwright"
    found = sorted(glob.glob(str(cache / "chromium_headless_shell-*" / "*" / "chrome-headless-shell"))) or \
        sorted(glob.glob(str(Path.home() / ".cache" / "ms-playwright" / "chromium_headless_shell-*" / "*" / "chrome-headless-shell")))
    return found[-1] if found else None


@pytest.mark.skipif(not chromium(), reason="Playwright's Chromium is not on this machine (it is never downloaded here)")
def test_chromium_with_the_pac(live, tmp_path):
    def load(url):
        done = subprocess.run([chromium(), "--user-data-dir=%s" % (tmp_path / "profile"), "--no-first-run", "--disable-gpu",
                               "--disk-cache-size=1", "--proxy-pac-url=%s/proxy.pac" % live["base"], "--timeout=30000",
                               "--dump-dom", url], capture_output=True, text=True, timeout=90)
        return done.stdout, done.stderr
    dom, _ = load("https://example.com/")
    assert "<title>Example Domain</title>" in dom                                   # a normal site loads, directly
    dom, err = load("https://api.openai.com/v1/models")
    assert "net::ERR_TUNNEL_CONNECTION_FAILED" in err and "error" not in dom        # the AI host fails closed
    dom, err = load("https://www.perplexity.ai/")
    assert "net::ERR_TUNNEL_CONNECTION_FAILED" in err
