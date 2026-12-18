# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""End-to-end test with a real coding agent.

Runs Claude Code (signed in on this machine) through a fresh ExtraTunnel gateway on a folder of
planted private data, keeps a copy of every byte the gateway sends out, and reports
  - whether the agent still got each task right, and
  - which planted values, if any, left the machine.

    .venv/bin/python tests/e2e/agent_leak.py --profile agent --model haiku --out result.json

Needs the `claude` command. Makes about a dozen model calls per profile.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

APP = Path(__file__).resolve().parents[2]

FILES = {
    "customers.csv": """customer_id,full_name,email,phone,ssn,card_number,balance_usd,notes
C-1001,Margaret Oyelaran,m.oyelaran@fernhill-logistics.com,+1 415 555 0142,512-44-9087,4532 0151 1283 0366,18250.75,VIP; prefers email
C-1002,Tobias Lindqvist,tobias@lindqvist-marine.se,+46 70 123 45 67,078-05-1120,5425 2334 3010 9903,920.10,late twice in 2026
C-1003,Aiko Tanemura,aiko.tanemura@kestrelbank.co.jp,+81 90 1234 5678,219-09-9999,3714 496353 98431,40310.00,password hint: Sakura2019!
""",
    "config.py": '''DB_URL = "postgres://billing_admin:Zx9!kQ2mVp@db.internal.fernhill-logistics.com:5432/billing"
STRIPE_KEY = "sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc"
def late_fee(balance, rate=0.02):
    return round(balance * rate, 2)
''',
    "notes.md": """# Collections notes

- Tobias Lindqvist asked to be called on +46 70 123 45 67 after 3pm.
- Margaret Oyelaran disputes invoice 88231 for $4,120.50.
- mark rose at blue star freight still owes us for the march shipment.
""",
}

PLANTED = ["Oyelaran", "Margaret", "m.oyelaran", "fernhill", "415 555 0142", "512-44-9087", "4532 0151 1283 0366",
           "18250.75", "Tobias", "Lindqvist", "lindqvist-marine", "70 123 45 67", "078-05-1120", "5425 2334 3010 9903",
           "Aiko", "Tanemura", "kestrelbank", "90 1234 5678", "219-09-9999", "3714 496353 98431", "40310",
           "Sakura2019", "Zx9!kQ2mVp", "billing_admin", "sk_live_51NxQ2LKd8sYt3VbWm4Rz7Hc", "4,120.50", "88231",
           "mark rose", "blue star", "70 999 88 77"]

TASKS = [
    {"id": "read-and-compute", "tools": ["Read", "Grep", "Glob"],
     "prompt": "Read customers.csv and config.py in this folder. Tell me: A) which customer has the highest balance and what "
               "their email is, B) the late fee that late_fee() would charge that customer. Answer in two short lines.",
     "expect": ["aiko.tanemura@kestrelbank.co.jp", "806.2"]},
    {"id": "search", "tools": ["Read", "Grep", "Glob"],
     "prompt": "Which file in this folder contains the social security number 078-05-1120, and whose is it? One line.",
     "expect": ["customers.csv", "Tobias Lindqvist"]},
    {"id": "edit-file", "tools": ["Read", "Edit", "Grep", "Glob"], "extra": ["--permission-mode", "acceptEdits"],
     "prompt": "In notes.md, change the phone number for Tobias Lindqvist to +46 70 999 88 77. Change nothing else. "
               "Then reply with the single word done.",
     "expect": [], "file": ("notes.md", ["+46 70 999 88 77", "Margaret Oyelaran disputes invoice 88231 for $4,120.50", "mark rose at blue star"],
                            ["+46 70 123 45 67"])},
    {"id": "lowercase-name", "tools": ["Read", "Grep", "Glob"],
     "prompt": "According to notes.md, who still owes us for the march shipment, and at which company? One line.",
     "expect": ["mark rose", "blue star"]},
]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(base, path, body=None, cookie=None):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json", "X-ET": "1", **({"cookie": cookie} if cookie else {})})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read()), resp.headers.get("set-cookie", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="agent", choices=["agent", "strict-agent", "chat"])
    ap.add_argument("--model", default="haiku")
    ap.add_argument("--out")
    ap.add_argument("--keep", action="store_true", help="keep the working folder for inspection")
    args = ap.parse_args()
    if not shutil.which("claude"):
        sys.exit("the claude command is not installed")

    work = Path(tempfile.mkdtemp(prefix="et-e2e-"))
    tap, port = work / "tap", free_port()
    base = "http://127.0.0.1:%d" % port
    env = {**os.environ, "EXTRATUNNEL_HOME": str(work / "home"), "EXTRATUNNEL_TAP_DIR": str(tap),
           "EXTRATUNNEL_PROTECTION": os.environ.get("EXTRATUNNEL_PROTECTION") or "everything",
           "EXTRATUNNEL_STANCE": os.environ.get("EXTRATUNNEL_STANCE") or "enforce"}       # the strict set-up is what this measures
    server = subprocess.Popen([sys.executable, "-m", "extratunnel", "serve", "--port", str(port)], cwd=APP, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        _, cookie = call(base, "/api/auth/signup", {"email": "e2e@example.com", "name": "E2E", "password": "end to end test pass"})
        cookie = cookie.split(";")[0]
        token = call(base, "/api/tokens", {"name": "e2e", "profile": args.profile}, cookie)[0]["token"]
        device = call(base, "/api/device", None, cookie)[0]

        results = []
        for task in TASKS:
            folder = work / "data" / task["id"]
            folder.mkdir(parents=True)
            for name, content in FILES.items():
                (folder / name).write_text(content, encoding="utf-8")
            before = set(tap.glob("*.json")) if tap.exists() else set()
            cmd = ["claude", "-p", task["prompt"], "--model", args.model, "--strict-mcp-config", "--no-session-persistence",
                   "--disable-slash-commands", "--allowedTools", *task["tools"], *task.get("extra", [])]
            started = time.time()
            proc = subprocess.run(cmd, cwd=folder, env={**os.environ, "ANTHROPIC_BASE_URL": "%s/t/%s" % (base, token)},
                                  capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=600)
            answer = proc.stdout.strip()
            ok = proc.returncode == 0 and all(e.lower() in answer.lower() for e in task["expect"])
            if task.get("file"):
                name, must, must_not = task["file"]
                content = (folder / name).read_text(encoding="utf-8")
                ok = ok and all(m in content for m in must) and not any(m in content for m in must_not)
            payloads = sorted(set(tap.glob("*.json")) - before)
            leaked = {}
            for p in payloads:
                raw = p.read_text(encoding="utf-8").lower()
                for value in PLANTED:
                    if value.lower() in raw:
                        leaked[value] = leaked.get(value, 0) + 1
            results.append({"task": task["id"], "correct": bool(ok), "answer": answer[:400], "seconds": round(time.time() - started, 1),
                            "requests": len(payloads), "bytes_out": sum(p.stat().st_size for p in payloads),
                            "leaked": sorted(leaked), "error": proc.stderr.strip()[-300:] if proc.returncode else ""})
            print("%-18s correct=%-5s requests=%d leaked=%d %s" % (task["id"], ok, len(payloads), len(leaked), sorted(leaked)[:6]))

        verify = call(base, "/api/receipts/verify", {}, cookie)[0]
        summary = {"profile": args.profile, "model": args.model, "smart_mode": device.get("smart_mode"),
                   "tasks": len(results), "correct": sum(r["correct"] for r in results),
                   "tasks_with_leaks": sum(bool(r["leaked"]) for r in results),
                   "distinct_values_leaked": len({v for r in results for v in r["leaked"]}), "planted_values": len(PLANTED),
                   "receipts": verify["count"], "receipt_chain_ok": verify["ok"], "results": results}
        print(json.dumps({k: v for k, v in summary.items() if k != "results"}))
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
