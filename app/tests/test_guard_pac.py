# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The PAC file: its shape per mode, and its behaviour when a real JavaScript engine (Node) evaluates it."""
import json
import random
import shutil
import subprocess

import pytest

from extratunnel.guard import pac
from extratunnel.guard.catalogue import build

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")


NODE = shutil.which("node")
PROXY = "127.0.0.1:8788"

RUNNER = """
const vm = require('vm');
let src = ''; process.stdin.on('data', d => src += d); process.stdin.on('end', () => {
  const input = JSON.parse(src);
  const box = {}; vm.createContext(box); vm.runInContext(input.pac, box);
  const out = input.urls.map(u => {
    let host; try { host = new URL(u).hostname; } catch (e) { host = u; }
    return vm.runInContext('FindProxyForURL(' + JSON.stringify(u) + ',' + JSON.stringify(host) + ')', box);
  });
  process.stdout.write(JSON.stringify(out));
});
"""


def evaluate(text, urls):
    done = subprocess.run([NODE, "-e", RUNNER], input=json.dumps({"pac": text, "urls": urls}), capture_output=True,
                          text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_modes_change_the_fallback():
    enforce = pac.render(build({}), PROXY)
    assert 'var P = "PROXY 127.0.0.1:8788";' in enforce and "; DIRECT" not in enforce
    monitor = pac.render(build({"mode": "monitor"}), PROXY)
    assert 'var P = "PROXY 127.0.0.1:8788; DIRECT";' in monitor
    off = pac.render(build({"mode": "off"}), PROXY)
    assert "PROXY" not in off and 'return "DIRECT"' in off
    assert pac.CONTENT_TYPE == "application/x-ns-proxy-autoconfig"


def test_the_proxy_address_cannot_inject_script():
    for bad in ['127.0.0.1:8788"; alert(1); "', "host name:80", "a:b", "", "10.0.0.1", "x:1;DIRECT"]:
        with pytest.raises(ValueError):
            pac.render(build({}), bad)
    assert "PROXY 10.0.0.5:9000" in pac.render(build({}), "10.0.0.5:9000")
    assert "PROXY [fd00::1]:8788" in pac.render(build({}), "[fd00::1]:8788")


def test_the_file_is_plain_old_javascript():
    text = pac.render(build({}), PROXY)
    for modern in ("=>", "const ", "let ", "`", ".endsWith(", ".includes("):
        assert modern not in text, "old PAC engines do not know %r" % modern
    assert len(text) < 64 * 1024


TABLE = [
    # url, expected in enforce mode
    ("https://api.openai.com/v1/chat/completions", "PROXY"),
    ("https://api.anthropic.com/v1/messages", "PROXY"),
    ("https://generativelanguage.googleapis.com/v1beta/models", "PROXY"),
    ("https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke", "PROXY"),
    ("https://bedrock-runtime-fips.us-gov-west-1.amazonaws.com/", "PROXY"),
    ("https://myfirm.openai.azure.com/openai/deployments", "PROXY"),
    ("https://europe-west4-aiplatform.googleapis.com/v1/projects", "PROXY"),
    ("https://openrouter.ai/api/v1/chat/completions", "PROXY"),
    ("https://chatgpt.com/", "PROXY"),
    ("wss://ws.chatgpt.com/socket", "PROXY"),
    ("https://files.oaiusercontent.com/file-abc", "PROXY"),
    ("https://claude.ai/new", "PROXY"),
    ("https://gemini.google.com/app", "PROXY"),
    ("http://chatgpt.com/", "PROXY"),
    ("https://copilot.microsoft.com/", "PROXY"),
    ("https://www.perplexity.ai/search", "PROXY"),
    ("https://chat.deepseek.com/", "PROXY"),
    ("https://grok.com/", "PROXY"),
    ("https://poe.com/", "PROXY"),
    ("https://www.meta.ai/", "PROXY"),
    ("https://api2.cursor.sh/aiserver", "PROXY"),
    ("https://api.business.githubcopilot.com/chat", "PROXY"),
    ("https://q.us-east-1.amazonaws.com/", "PROXY"),
    ("https://CHATGPT.COM/", "PROXY"),
    ("https://example.com/", "DIRECT"),
    ("https://www.google.com/search?q=chatgpt.com", "DIRECT"),
    ("https://accounts.google.com/signin", "DIRECT"),
    ("https://mail.google.com/", "DIRECT"),
    ("https://github.com/copilot", "DIRECT"),
    ("https://api.github.com/user", "DIRECT"),
    ("https://s3.us-east-1.amazonaws.com/bucket", "DIRECT"),
    ("https://sts.amazonaws.com/", "DIRECT"),
    ("https://storage.googleapis.com/x", "DIRECT"),
    ("https://huggingface.co/models", "DIRECT"),
    ("https://platform.openai.com/api-keys", "DIRECT"),
    ("https://openai.azure.com/", "DIRECT"),
    ("https://chatgpt.com.example.org/", "DIRECT"),
    ("https://notchatgpt.com/", "DIRECT"),
    ("http://localhost:8787/", "DIRECT"),
    ("http://127.0.0.1:8787/proxy.pac", "DIRECT"),
    ("http://intranet/", "DIRECT"),
    ("https://[::1]:8443/", "DIRECT"),
]


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_node_evaluates_the_table_in_every_mode():
    urls = [u for u, _ in TABLE]
    got = evaluate(pac.render(build({}), PROXY), urls)
    for (url, want), result in zip(TABLE, got):
        assert result == ("PROXY 127.0.0.1:8788" if want == "PROXY" else "DIRECT"), url
    got = evaluate(pac.render(build({"mode": "monitor"}), PROXY), urls)
    for (url, want), result in zip(TABLE, got):
        assert result == ("PROXY 127.0.0.1:8788; DIRECT" if want == "PROXY" else "DIRECT"), url
    assert set(evaluate(pac.render(build({"mode": "off"}), PROXY), urls)) == {"DIRECT"}


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_node_agrees_with_python_on_every_pattern_and_on_noise():
    """The JavaScript lookup and Catalogue.rule_for must give the same answer, including for admin overrides."""
    cat = build({"hosts": {"status.cursor.com": "ignore", "*.deepl.com": "ignore", "llm.intranet.example.com": "api",
                           "*.newai.example.org": "block", "svc-*.newai.example.org": "ignore"}})
    rng = random.Random(7)
    hosts = set()
    for rule in cat.rules:
        concrete = rule.pattern.replace("*", "x1")
        hosts.update([concrete, "a." + concrete, concrete + ".evil.org", "x" + concrete, concrete.split(".", 1)[-1],
                      concrete.upper(), concrete + "."])
    hosts.update(["status.cursor.com", "www.deepl.com", "svc-eu.newai.example.org", "app.newai.example.org", "constructor",
                  "__proto__", "tostring", "hasownproperty", "a", "com", "..", "example.com"])
    labels = ["api", "chat", "www", "openai", "com", "ai", "amazonaws", "us-east-1", "bedrock-runtime", "google", "x", "q"]
    for _ in range(600):
        hosts.add(".".join(rng.choice(labels) for _ in range(rng.randint(1, 5))))
    hosts = sorted(hosts)
    got = evaluate(pac.render(cat, PROXY), ["https://%s/" % h for h in hosts])
    # Node's URL parser rejects or rewrites a few odd names; the runner then passes the string through as the host.
    for host, result in zip(hosts, got):
        if "/" in host or not host:
            continue
        want = "PROXY 127.0.0.1:8788" if cat.match(host) else "DIRECT"
        assert result == want, host
    assert sum(1 for r in got if r != "DIRECT") > 300


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_overrides_show_up_in_the_evaluated_pac():
    cat = build({"hosts": {"llm.intranet.example.com": "api", "claude.ai": "ignore"}})
    got = evaluate(pac.render(cat, "10.0.0.5:8788"), ["https://llm.intranet.example.com/v1", "https://claude.ai/", "https://x.claude.ai/"])
    assert got == ["PROXY 10.0.0.5:8788", "DIRECT", "PROXY 10.0.0.5:8788"]
