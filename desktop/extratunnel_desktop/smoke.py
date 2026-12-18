# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The check a build runs on the frozen app, with no window and nobody at the keyboard.

    ExtraTunnel --smoke [--port N] [--out result.json]

It starts the gateway child exactly as the app does, waits for /healthz, creates the first account, reads
the switch (through the session and through the local key), checks that a frozen app has its files (the web
app, the host catalogue, the public roots, the browser add-on), stops the child, and confirms the process is
gone and the port is free. It uses the data folder in EXTRATUNNEL_HOME, which must be an empty one.

It turns the switch on only when EXTRATUNNEL_SWITCH_SYSTEM=sandbox, where Connect changes a pretend machine
kept in a file. Then it also connects, asks the tunnel to answer for an AI provider through the proxy port,
checks that the answer is signed by this data folder's own certificate, and disconnects. No request is sent
to any provider. Without the sandbox those steps are left out, so the check can never change a real computer.

The result is printed as JSON (and written to --out, for a windowed program on Windows that has nowhere to
print). Exit code 0 means every step passed.
"""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request


def _client():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))


def _send(opener, url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"X-ET": "1", "Content-Type": "application/json"},
                                 method="POST" if body is not None else "GET")
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8") or "{}")
        except ValueError:
            return exc.code, {}


def own_files():
    """(name, path) for the files a frozen app must carry. Empty when run from source."""
    import sys as _sys
    bundle = getattr(_sys, "_MEIPASS", None)
    if not bundle:
        return []
    import certifi

    from extratunnel.config import package_dir
    from extratunnel.engine import blindtable

    from . import tools
    return [("the web app", str(package_dir() / "web" / "index.html")),
            ("the host catalogue", str(package_dir() / "guard" / "hosts.json")),
            ("the word lists", str(package_dir() / "data" / "en_50k.txt")),
            ("the table runner", blindtable.RUNNER),
            ("the public roots", certifi.where()),
            ("the browser add-on", os.path.join(tools.extension_folder({}) or "(missing)", "manifest.json"))]


def answered_by_tunnel(proxy_port, host, cafile):
    """Ask the proxy for a connection to `host` and complete the handshake trusting ONLY `cafile`.
    (True, who signed the answer) when the tunnel answered in the host's name; nothing is sent to the host."""
    import socket
    import ssl
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=15)
    try:
        sock.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk:
                break
            head += chunk
        first = head.split(b"\r\n")[0].decode("latin-1")
        if " 200" not in first:
            return False, first or "the proxy closed the connection"
        context = ssl.create_default_context(cafile=cafile)          # this file and nothing else
        with context.wrap_socket(sock, server_hostname=host) as tls:
            issuer = dict(pair[0] for pair in tls.getpeercert()["issuer"])
            return True, issuer.get("commonName") or issuer.get("organizationName") or "?"
    except (OSError, ValueError) as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)
    finally:
        sock.close()


def run(port=None, environ=None):
    """{"ok": bool, "steps": [{"name", "ok", "detail"}], ...}"""
    from extratunnel.config import home

    from . import core
    environ = dict(os.environ if environ is None else environ)
    if port:
        environ["EXTRATUNNEL_DESKTOP_PORT"] = str(port)
    steps, t0 = [], time.time()

    def step(name, ok, detail=""):
        steps.append({"name": name, "ok": bool(ok), "detail": str(detail)[:300], "at": round(time.time() - t0, 2)})
        return bool(ok)

    folder = home()
    instance = core.SingleInstance(folder)
    if not step("one copy", instance.acquire(), "data folder %s" % folder):
        return {"ok": False, "steps": steps}
    gateway = None
    try:
        from . import tools
        addon = tools.extension_folder(environ)
        gateway = core.gateway_for(folder, environ, addon)
        chosen, guard_port, adopted = gateway.port, gateway.guard_port, gateway.adopted
        step("port", not adopted, "gateway %d, Guard %d%s" % (chosen, guard_port, " (something of ours already runs there)" if adopted else ""))
        missing = [name for name, path in own_files() if not os.path.isfile(path)]
        step("own files", not missing, "missing: " + ", ".join(missing) if missing else
             "%d checked" % len(own_files()) if core.frozen() else "run from source, nothing to check")
        gateway.start()
        healthy = gateway.wait_healthy()
        step("healthz", healthy, "ready after %.1f s" % (time.time() - t0) if healthy else gateway.tail(4))
        if healthy:
            opener = _client()
            code, body = _send(opener, gateway.url + "/api/state")
            step("state", code == 200 and body.get("setup_needed") is True, "%s %s" % (code, body))
            code, body = _send(opener, gateway.url + "/api/auth/signup",
                               {"email": "smoke@example.com", "name": "Smoke Test", "password": "smoke test password 1"})
            step("sign up", code == 200 and (body.get("user") or {}).get("role") == "admin", "%s %s" % (code, body))
            code, body = _send(opener, gateway.url + "/api/switch")
            step("switch (signed in)", code == 200 and body.get("on") is False and "surfaces" in body,
                 "%s on=%s state=%s" % (code, body.get("on"), body.get("state")))
            from extratunnel import switchcli
            code, body = switchcli.call(gateway.url, "/api/switch", timeout=20)
            step("switch (local key)", code == 200 and body.get("on") is False, "%s %s" % (code, body.get("headline")))
            cert, tunnel = body.get("certificate") or {}, body.get("intercept") or {}
            step("interception present", bool(tunnel.get("available")) and "trusted" in cert,
                 "available=%s, certificate trusted=%s" % (tunnel.get("available"), cert.get("trusted")))
            if environ.get("EXTRATUNNEL_SWITCH_SYSTEM") == "sandbox":
                # Connect, the default way: the AI tools are pointed at the gateway by address. No certificate is made,
                # and nothing is put into any shell that would send other programs' traffic here.
                code, body = _send(opener, gateway.url + "/api/switch", {"on": True})
                st = body.get("status") or {}
                step("connect (sandbox)", code == 200 and st.get("on") is True and st.get("mode") == "gateway"
                     and (st.get("stance") or {}).get("id") == "protect",
                     "%s mode=%s stance=%s error=%s" % (code, st.get("mode"), (st.get("stance") or {}).get("id"), body.get("error")))
                copies = [step_.get("copy") for surface in st.get("surfaces") or [] for step_ in surface.get("steps") or []]
                # A chat site that is sealed with nothing to install offers on/off choices instead of the add-on steps.
                no_addon_needed = any(surface.get("choices") for surface in st.get("surfaces") or [] if surface.get("id") == "browser")
                step("the add-on folder is shown", (not addon and not core.frozen()) or addon in copies or no_addon_needed,
                     addon or "no add-on folder next to this program")
                # The other way, which an admin has to ask for by name: open AI traffic on this device for every program.
                code, body = _send(opener, gateway.url + "/api/switch", {"on": True, "mode": "intercept"})
                st = body.get("status") or {}
                step("connect, opening traffic (sandbox)", code == 200 and st.get("mode") == "intercept"
                     and (st.get("certificate") or {}).get("trusted") is True,
                     "%s mode=%s error=%s" % (code, st.get("mode"), body.get("error")))
                root = (st.get("certificate") or {}).get("path") or str(folder / "intercept-ca.pem")
                ok, who = answered_by_tunnel(guard_port, "api.anthropic.com", root)
                step("the tunnel answers for an AI provider", ok and "ExtraTunnel" in who, who)
                code, body = _send(opener, gateway.url + "/api/switch", {"on": False, "remove": True})
                step("disconnect (sandbox)", code == 200 and (body.get("status") or {}).get("on") is False, "%s %s" % (code, body.get("error")))
            code, page = None, ""
            try:
                with opener.open(gateway.url + "/", timeout=20) as resp:
                    code, page = resp.status, resp.read().decode("utf-8", "replace")
            except OSError as exc:
                page = str(exc)
            step("web app", code == 200 and "/assets/js/main.js" in page, "%s, %d bytes" % (code, len(page)))
    except Exception as exc:
        step("unexpected", False, "%s: %s" % (type(exc).__name__, exc))
    finally:
        pid = getattr(getattr(gateway, "proc", None), "pid", None)
        how = gateway.stop() if gateway is not None else "never started"
        step("quit", how.startswith(("stopped", "already gone", "killed")), how)
        if pid:
            gone = not core.pid_alive(pid)
            for _ in range(20):
                if gone and core.port_free(gateway.port):
                    break
                time.sleep(0.2)
                gone = not core.pid_alive(pid)
            step("no process left", gone and core.port_free(gateway.port), "pid %s, port %s" % (pid, gateway.port))
        instance.release()
    return {"ok": all(s["ok"] for s in steps), "seconds": round(time.time() - t0, 2), "frozen": core.frozen(),
            "executable": sys.executable, "steps": steps}


def main(argv=None):
    from . import core
    core.fix_streams()
    ap = argparse.ArgumentParser(prog="ExtraTunnel --smoke")
    ap.add_argument("--port", type=int)
    ap.add_argument("--out")
    ns = ap.parse_args(argv)
    core.setup_logging()
    result = run(ns.port)
    text = json.dumps(result, indent=1)
    if ns.out:
        with open(ns.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    print(text)
    return 0 if result["ok"] else 1
