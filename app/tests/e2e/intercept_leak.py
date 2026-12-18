# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""End-to-end test of interception with real clients and NO per-tool setting.

Starts a fresh ExtraTunnel with Guard (its own data folder, a sandboxed Switch so nothing on this computer
changes), presses Connect through the API, and then gives real programs nothing but the environment
variables the Switch sets (HTTPS_PROXY, NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, ...):

  A. Claude Code (signed in on this machine) works on a folder of planted private data, talking to the
     real api.anthropic.com. No ANTHROPIC_BASE_URL anywhere.
  B. curl, Python (requests, httpx) and Node (fetch) call the OpenAI and Gemini API addresses. There is no
     key for those here, so the server is told to send them to a local stand-in that speaks their formats
     and echoes what it received (EXTRATUNNEL_TEST_UPSTREAMS; the client side is entirely real).
  C. Time added per request, and how a streamed reply arrives.

A copy of every byte the tunnel sends out is kept and searched for the planted values.

    .venv/bin/python tests/e2e/intercept_leak.py --model haiku --out tests/e2e/results/intercept.json

Needs the `claude` command for part A (skip it with --no-agent). Part A makes about a dozen model calls.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(APP))
sys.path.insert(0, str(APP / "tests"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent_leak import FILES, PLANTED, TASKS, call, free_port  # noqa: E402  (the same planted data and tasks)

SECRET = "Customer Margaret Oyelaran (m.oyelaran@fernhill-logistics.com), card 4532 0151 1283 0366, owes $18,250.75."
NODE = """
const [url, stream] = [process.argv[2], process.argv[3] === 'stream'];
const body = {model: 'gpt-test', stream, messages: [{role: 'user', content: process.argv[4]}]};
const r = await fetch(url, {method: 'POST', headers: {'content-type': 'application/json', authorization: 'Bearer sk-test'}, body: JSON.stringify(body)});
const text = await r.text();
if (!stream) { console.log(JSON.parse(text).choices[0].message.content); }
else { console.log(text.split('\\n\\n').filter(b => b.startsWith('data: {')).map(b => JSON.parse(b.slice(6)).choices[0].delta.content || '').join('')); }
"""
PY_REQUESTS = """
import sys, requests
r = requests.post(sys.argv[1], json={"model": "gpt-test", "input": sys.argv[2]}, headers={"authorization": "Bearer sk-test"}, timeout=30)
print(r.json()["output"][0]["content"][0]["text"])
"""
PY_HTTPX = """
import sys, json, httpx
with httpx.stream("POST", sys.argv[1], json={"contents": [{"role": "user", "parts": [{"text": sys.argv[2]}]}]}, timeout=30) as r:
    text = "".join(p.get("text", "") for line in r.iter_lines() if line.startswith("data: ")
                   for p in json.loads(line[6:])["candidates"][0]["content"]["parts"])
print(text)
"""
def start_stand_in(folder):
    """The local stand-in for the providers there is no key for (the same one the unit tests use)."""
    from test_intercept_proxy import Upstream
    box = {}

    def run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        box["up"] = loop.run_until_complete(Upstream(folder).start())
        box["loop"] = loop
        loop.run_forever()
    threading.Thread(target=run, daemon=True).start()
    for _ in range(100):
        if "loop" in box:
            return box["up"]
        time.sleep(0.05)
    raise RuntimeError("the stand-in did not start")


def leaked_in(paths):
    found = {}
    for p in paths:
        raw = p.read_text(encoding="utf-8", errors="replace").lower()
        for value in PLANTED:
            if value.lower() in raw:
                found[value] = found.get(value, 0) + 1
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="haiku")
    ap.add_argument("--out")
    ap.add_argument("--no-agent", action="store_true", help="skip part A (the real Claude Code run)")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--deps", default=os.environ.get("ET_E2E_PYDEPS", ""), help="a folder holding the `requests` package, if it is not installed")
    args = ap.parse_args()

    work = Path(tempfile.mkdtemp(prefix="et-intercept-"))
    tap, port, gport = work / "tap", free_port(), free_port()
    base = "http://127.0.0.1:%d" % port
    stand_in = start_stand_in(work)
    fake_hosts = ("api.openai.com", "generativelanguage.googleapis.com", "api.groq.com")
    env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")}
    # This check measures the strict set-up: every kind swapped, the stance Enforce (the product's defaults are Essentials and Protect).
    server_env = {**env, "EXTRATUNNEL_PROTECTION": os.environ.get("EXTRATUNNEL_PROTECTION") or "everything",
                  "EXTRATUNNEL_STANCE": os.environ.get("EXTRATUNNEL_STANCE") or "enforce", "EXTRATUNNEL_HOME": str(work / "home"), "EXTRATUNNEL_TAP_DIR": str(tap), "EXTRATUNNEL_SWITCH_SYSTEM": "sandbox",
                  "EXTRATUNNEL_TEST_UPSTREAMS": json.dumps({h: "127.0.0.1:%d" % stand_in.port for h in fake_hosts}),
                  "EXTRATUNNEL_TEST_UPSTREAM_CA": str(stand_in.public.cert_path)}
    server = subprocess.Popen([sys.executable, "-m", "extratunnel", "serve", "--port", str(port), "--guard", "--guard-port", str(gport)],
                              cwd=APP, env=server_env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    summary = {"model": args.model}
    try:
        for _ in range(80):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        _, cookie = call(base, "/api/auth/signup", {"email": "e2e@example.com", "name": "E2E", "password": "end to end test pass"})
        cookie = cookie.split(";")[0]
        # Connect the intercept way, which has to be asked for by name (the sandbox stands in for the keychain and launchd)
        on = call(base, "/api/switch", {"on": True, "mode": "intercept"}, cookie)[0]
        status = on["status"]
        assert status["mode"] == "intercept" and status["certificate"]["trusted"] is True, status
        machine = json.loads((work / "home" / "switch-sandbox.json").read_text())
        switch_env = machine["env"]                                         # exactly what the Switch set, nothing else
        client_env = {**env, **switch_env}
        summary["switch_env"] = sorted(switch_env)
        print("Connect set:", ", ".join(sorted(switch_env)))

        # ---------------------------------------------------------------- A. a real coding agent, real provider
        results = []
        agent_before = set(tap.glob("*.json")) if tap.exists() else set()
        if not args.no_agent and shutil.which("claude"):
            for task in TASKS:
                folder = work / "data" / task["id"]
                folder.mkdir(parents=True)
                for name, content in FILES.items():
                    (folder / name).write_text(content, encoding="utf-8")
                before = set(tap.glob("*.json")) if tap.exists() else set()
                cmd = ["claude", "-p", task["prompt"], "--model", args.model, "--strict-mcp-config", "--no-session-persistence",
                       "--disable-slash-commands", "--allowedTools", *task["tools"], *task.get("extra", [])]
                # What the Switch wrote for Claude Code's own settings file (a pretend file in the sandbox). Given on the
                # command line it also outranks the real file, which may point at this computer's real tunnel.
                claude_settings = work / "home" / "sandbox-claude-settings.json"
                if claude_settings.is_file():
                    cmd += ["--settings", str(claude_settings)]
                started = time.time()
                proc = subprocess.run(cmd, cwd=folder, env=client_env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=600)
                answer = proc.stdout.strip()
                ok = proc.returncode == 0 and all(e.lower() in answer.lower() for e in task["expect"])
                if task.get("file"):
                    name, must, must_not = task["file"]
                    content = (folder / name).read_text(encoding="utf-8")
                    ok = ok and all(m in content for m in must) and not any(m in content for m in must_not)
                payloads = sorted(set(tap.glob("*.json")) - before)
                leaked = leaked_in(payloads)
                results.append({"task": task["id"], "correct": bool(ok), "answer": answer[:400], "seconds": round(time.time() - started, 1),
                                "requests": len(payloads), "bytes_out": sum(p.stat().st_size for p in payloads),
                                "leaked": sorted(leaked), "error": proc.stderr.strip()[-300:] if proc.returncode else ""})
                print("A %-18s correct=%-5s requests=%d leaked=%d %s" % (task["id"], ok, len(payloads), len(leaked), sorted(leaked)[:6]))
        # A request the agent fires as it exits (a title, a summary) can land after its task was counted. Count every
        # payload that left during part A, whichever task it belonged to.
        time.sleep(2)
        agent_payloads = sorted((set(tap.glob("*.json")) if tap.exists() else set()) - agent_before)
        agent_leaks = leaked_in(agent_payloads)
        counted = sum(r["requests"] for r in results)
        summary["agent"] = {"tasks": len(results), "correct": sum(r["correct"] for r in results),
                            "tasks_with_leaks": sum(bool(r["leaked"]) for r in results),
                            "distinct_values_leaked": len(agent_leaks), "values_leaked": sorted(agent_leaks), "planted_values": len(PLANTED),
                            "requests": len(agent_payloads), "requests_after_a_task_was_counted": len(agent_payloads) - counted, "results": results}
        if results:
            print("A all %d payloads of the agent run: %d planted value(s) found %s" % (len(agent_payloads), len(agent_leaks), sorted(agent_leaks)))

        # ---------------------------------------------------------------- B. other real clients, stand-in providers
        scripts = work / "scripts"
        scripts.mkdir()
        for name, text in (("fetch.mjs", NODE), ("req.py", PY_REQUESTS), ("hx.py", PY_HTTPX)):
            (scripts / name).write_text(text)
        py_env = {**client_env, **({"PYTHONPATH": args.deps} if args.deps else {})}
        clients = [
            ("curl -> OpenAI chat", ["curl", "-sS", "-m", "30", "https://api.openai.com/v1/chat/completions", "-H", "content-type: application/json",
                                     "-H", "authorization: Bearer sk-test", "-d", json.dumps({"model": "gpt-test", "messages": [{"role": "user", "content": SECRET}]})], client_env),
            ("Python requests -> OpenAI responses", [sys.executable, str(scripts / "req.py"), "https://api.openai.com/v1/responses", SECRET], py_env),
            ("Python httpx -> Gemini stream (SSE)", [sys.executable, str(scripts / "hx.py"),
                                                    "https://generativelanguage.googleapis.com/v1beta/models/gemini-test:streamGenerateContent?alt=sse", SECRET], client_env),
            ("Node fetch -> OpenAI chat", ["node", str(scripts / "fetch.mjs"), "https://api.openai.com/v1/chat/completions", "plain", SECRET], client_env),
            ("Node fetch -> Groq chat, streamed", ["node", str(scripts / "fetch.mjs"), "https://api.groq.com/openai/v1/chat/completions", "stream", SECRET], client_env),
            ("curl -> embeddings (must be refused)", ["curl", "-sS", "-m", "30", "https://api.openai.com/v1/embeddings", "-d", json.dumps({"input": SECRET})], client_env),
            ("curl -> Bedrock (must be refused)", ["curl", "-sS", "-m", "30", "-o", "/dev/null", "-w", "%{http_connect}", "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke", "-d", "{}"], client_env),
            ("curl -> an ordinary site (must be untouched)", ["curl", "-sS", "-m", "30", "-o", "/dev/null", "-w", "%{http_code} %{ssl_verify_result}", "https://example.com/"], client_env),
        ]
        rows = []
        for label, cmd, cenv in clients:
            if not shutil.which(cmd[0]) and not os.path.exists(cmd[0]):
                rows.append({"client": label, "ok": None, "note": "%s is not installed" % cmd[0]})
                continue
            before = len(stand_in.seen)
            proc = subprocess.run(cmd, env=cenv, capture_output=True, text=True, timeout=60)
            out = proc.stdout.strip()
            sent = b"\n".join(s["body"] for s in stand_in.seen[before:]).decode("utf-8", "replace")
            if "refused" in label and "Bedrock" in label:
                ok, note = out == "403", "CONNECT answered %s" % out
            elif "refused" in label:
                ok, note = "not sent" in out and len(stand_in.seen) == before, out[:160]
            elif "untouched" in label:
                ok, note = out.startswith("200"), "status and verify result: %s (the site's own certificate, not ours)" % out
            else:
                arrived = [v for v in ("Oyelaran", "fernhill", "4532 0151", "18,250.75") if v.lower() in sent.lower()]
                ok = proc.returncode == 0 and SECRET in out and not arrived and len(stand_in.seen) > before
                note = "reply restored; provider saw none of the planted values" if ok else (proc.stderr.strip()[-200:] or out[:200] or "values seen by provider: %s" % arrived)
            rows.append({"client": label, "ok": ok, "note": note})
            print("B %-46s %s  %s" % (label, "ok  " if ok else "FAIL", note[:110]))
        summary["clients"] = rows

        # ---------------------------------------------------------------- C. time added, and streaming
        import httpx
        import ssl
        ca_file = status["certificate"]["path"]
        direct = httpx.Client(verify=stand_in.client_context(), trust_env=False, timeout=30)
        through = httpx.Client(proxy="http://127.0.0.1:%d" % gport, verify=ssl.create_default_context(cafile=ca_file), trust_env=False, timeout=30)

        def timed(client, url, body, headers=None, n=30):
            times = []
            for i in range(n):
                t = time.perf_counter()
                r = client.post(url, json={**body, "messages": [{"role": "user", "content": body["messages"][0]["content"] + " #%d" % i}]} if "messages" in body else body,
                                headers=headers or {})
                r.read()
                times.append((time.perf_counter() - t) * 1000)
            return round(statistics.median(times), 1)
        small = {"model": "gpt-test", "messages": [{"role": "user", "content": SECRET}]}
        big_text = "\n".join("Row %d: %s paid invoice %d on 2026-03-%02d." % (i, ("Margaret Oyelaran", "Tobias Lindqvist", "Aiko Tanemura")[i % 3], 88000 + i, i % 28 + 1) for i in range(1200))
        big = {"model": "gpt-test", "messages": [{"role": "user", "content": big_text}]}
        sni = {"host": "api.openai.com"}
        direct_url = "https://127.0.0.1:%d/v1/chat/completions" % stand_in.port

        def direct_post(body, n):
            times = []
            for i in range(n):
                t = time.perf_counter()
                req = direct.build_request("POST", direct_url, json=body, headers=sni, extensions={"sni_hostname": "api.openai.com"})
                direct.send(req).read()
                times.append((time.perf_counter() - t) * 1000)
            return round(statistics.median(times), 1)
        latency = {"small_direct_ms": direct_post(small, 30), "small_through_ms": timed(through, "https://api.openai.com/v1/chat/completions", small),
                   "big_chars": len(big_text), "big_direct_ms": direct_post(big, 5)}
        t = time.perf_counter()
        through.post("https://api.openai.com/v1/chat/completions", json=big).read()
        latency["big_first_through_ms"] = round((time.perf_counter() - t) * 1000, 1)
        t = time.perf_counter()
        through.post("https://api.openai.com/v1/chat/completions", json=big).read()
        latency["big_repeat_through_ms"] = round((time.perf_counter() - t) * 1000, 1)
        # streaming: when does the first piece arrive, and do pieces arrive one by one?
        gaps, first = [], None
        t = last = time.perf_counter()
        with through.stream("POST", "https://api.openai.com/v1/chat/completions", json={**small, "stream": True}) as r:
            for _ in r.iter_raw():
                now = time.perf_counter()
                first = first if first is not None else (now - t) * 1000
                gaps.append((now - last) * 1000)
                last = now
        latency.update(stream_first_piece_ms=round(first, 1), stream_pieces=len(gaps))
        info = call(base, "/api/intercept", None, cookie)[0]["intercept"]
        latency["sealing_ms_per_request"] = info.get("added_ms")
        summary["latency"] = latency
        print("C", json.dumps(latency))

        # ---------------------------------------------------------------- the record
        verify = call(base, "/api/receipts/verify", {}, cookie)[0]
        receipts = call(base, "/api/receipts?limit=200", None, cookie)[0].get("receipts", [])
        apps = {}
        for rec in receipts:
            body = rec.get("body", rec)
            key = "%s -> %s" % (body.get("app"), body.get("host"))
            apps[key] = apps.get(key, 0) + 1
        all_leaks = leaked_in(sorted(tap.glob("*.json")))
        summary.update(receipts=verify["count"], receipt_chain_ok=verify["ok"], by_app=apps, requests=info["requests"],
                       outbound_payloads=len(list(tap.glob("*.json"))), values_leaked_anywhere=sorted(all_leaks),
                       hosts=info["hosts"], last_error=info["last_error"])
        off = call(base, "/api/switch", {"on": False, "remove": True}, cookie)[0]
        after = json.loads((work / "home" / "switch-sandbox.json").read_text())
        summary["disconnect"] = {"changed": off["changed"], "env_left": after.get("env") or {}, "proxy_setting": after.get("pac"),
                                 "certificate_still_trusted": bool(after.get("trusted"))}
        print(json.dumps({k: v for k, v in summary.items() if k not in ("agent", "clients")}, indent=1))
        if args.out:
            Path(args.out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    finally:
        server.terminate()
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("kept:", work)


if __name__ == "__main__":
    main()
