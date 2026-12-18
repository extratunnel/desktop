# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The untrusted side: cloud models.

Three ways to reach a model:
  claude-cli   the Claude Code command-line tool already signed in on this machine
               (no API key needed; the default until keys are added)
  anthropic    the Anthropic API with a key
  openai       any OpenAI-compatible API with a key: OpenAI, Gemini's compatible
               endpoint, Mistral, Groq, a local Ollama, and so on

Every provider gets only sealed text. `OUTBOUND_TAP` lets tests record exactly
what was handed over.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile

import httpx

from . import netcfg

OUTBOUND_TAP = []      # tests append a list here to capture (provider, system, messages)

DEFAULT_PROVIDERS = [
    {"id": "claude-cli", "kind": "claude-cli", "label": "Claude (this computer's Claude Code sign-in)",
     "models": ["haiku", "sonnet", "opus"], "enabled": True},
]

KNOWN_BASES = {
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "anthropic": "https://api.anthropic.com",
}


class ProviderError(Exception):
    pass


def _tap(name, system, messages):
    for sink in OUTBOUND_TAP:
        sink.append((name, system, [dict(m) for m in messages]))


def _transcript(messages):
    """Flatten a chat into one prompt for providers that take a single turn."""
    if len(messages) == 1:
        return messages[0]["content"]
    lines = ["The conversation so far is below. Reply to the last user message only.\n"]
    for m in messages:
        lines.append("%s: %s\n" % ("User" if m["role"] == "user" else "Assistant", m["content"]))
    return "\n".join(lines)


async def _claude_cli(cfg, system, messages, model):
    exe = shutil.which("claude")
    if not exe:
        raise ProviderError("The Claude Code command-line tool is not installed on this computer.")
    cmd = [exe, "-p", "--model", model, "--system-prompt", system, "--tools", "", "--strict-mcp-config",
           "--no-session-persistence", "--disable-slash-commands",
           "--output-format", "stream-json", "--verbose", "--include-partial-messages",
           # The switch may have written the tunnel's address into Claude Code's own settings file. This call is
           # already sealed by the gateway, so it must not come back in through the tunnel and be sealed twice.
           "--settings", json.dumps({"env": {"HTTPS_PROXY": "", "HTTP_PROXY": ""}})]
    # The local command must reach the provider directly. If the switch has pointed this machine's
    # tools at the gateway, passing those settings on would make the gateway call itself.
    env = {k: v for k, v in os.environ.items() if k not in (
        "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
        "https_proxy", "http_proxy", "all_proxy", "NODE_USE_ENV_PROXY")}
    with tempfile.TemporaryDirectory() as cwd:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, cwd=cwd, env=env, limit=16 * 1024 * 1024)
        proc.stdin.write(_transcript(messages).encode())
        await proc.stdin.drain()
        proc.stdin.close()
        streamed, final = False, None
        try:
            async for raw in proc.stdout:
                try:
                    event = json.loads(raw)
                except ValueError:
                    continue
                if event.get("type") == "stream_event":
                    inner = event.get("event", {})
                    delta = inner.get("delta", {})
                    if inner.get("type") == "content_block_delta" and delta.get("type") == "text_delta":
                        streamed = True
                        yield delta.get("text", "")
                elif event.get("type") == "result":
                    final = event
            await proc.wait()
        finally:
            if proc.returncode is None:
                proc.kill()
        if final is None or final.get("is_error"):
            err = (final or {}).get("result") or (await proc.stderr.read()).decode()[-400:]
            raise ProviderError("The model call failed: %s" % (err or "no output").strip())
        if not streamed and final.get("result"):
            yield final["result"]


async def _openai(cfg, system, messages, model):
    base = (cfg.get("base_url") or KNOWN_BASES["openai"]).rstrip("/")
    body = {"model": model, "stream": True,
            "messages": [{"role": "system", "content": system}] + [
                {"role": m["role"], "content": m["content"]} for m in messages]}
    headers = {"Authorization": "Bearer %s" % cfg.get("api_key", ""), "Content-Type": "application/json"}
    async with netcfg.async_client(timeout=netcfg.UPSTREAM_TIMEOUT) as client:
        async with client.stream("POST", base + "/chat/completions", json=body, headers=headers) as resp:
            if resp.status_code >= 400:
                raise ProviderError("The provider answered %d: %s" % (
                    resp.status_code, (await resp.aread()).decode(errors="replace")[:400]))
            async for line in resp.aiter_lines():
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    piece = json.loads(data)["choices"][0]["delta"].get("content")
                except (ValueError, KeyError, IndexError):
                    continue
                if piece:
                    yield piece


async def _anthropic(cfg, system, messages, model):
    base = (cfg.get("base_url") or KNOWN_BASES["anthropic"]).rstrip("/")
    body = {"model": model, "stream": True, "max_tokens": int(cfg.get("max_tokens", 4096)), "system": system,
            "messages": [{"role": m["role"], "content": m["content"]} for m in messages]}
    headers = {"x-api-key": cfg.get("api_key", ""), "anthropic-version": "2023-06-01",
               "Content-Type": "application/json"}
    async with netcfg.async_client(timeout=netcfg.UPSTREAM_TIMEOUT) as client:
        async with client.stream("POST", base + "/v1/messages", json=body, headers=headers) as resp:
            if resp.status_code >= 400:
                raise ProviderError("The provider answered %d: %s" % (
                    resp.status_code, (await resp.aread()).decode(errors="replace")[:400]))
            async for line in resp.aiter_lines():
                if not line.startswith("data:"):
                    continue
                try:
                    event = json.loads(line[5:])
                except ValueError:
                    continue
                if event.get("type") == "content_block_delta" and event["delta"].get("type") == "text_delta":
                    yield event["delta"]["text"]


_KINDS = {"claude-cli": _claude_cli, "openai": _openai, "anthropic": _anthropic}


def provider_list(store):
    return store.get_setting("providers") or [dict(p) for p in DEFAULT_PROVIDERS]


def public_view(providers):
    """Provider settings as shown in the app: keys are never sent back to the browser."""
    out = []
    for p in providers:
        item = {k: v for k, v in p.items() if k not in ("api_key", "api_key_enc")}
        item["has_key"] = bool(p.get("api_key_enc") or p.get("api_key"))
        out.append(item)
    return out


def models(store):
    out = []
    for p in provider_list(store):
        if not p.get("enabled", True):
            continue
        for m in p.get("models", []):
            out.append({"id": "%s/%s" % (p["id"], m), "provider": p["id"], "model": m,
                        "label": "%s · %s" % (p.get("label", p["id"]), m)})
    return out


def resolve(store, keys, model_id=None):
    """Return (provider config with the key decrypted, upstream model name)."""
    providers = [p for p in provider_list(store) if p.get("enabled", True)]
    if not providers:
        raise ProviderError("No AI provider is switched on. Add one in Settings.")
    chosen, model = None, None
    if model_id and "/" in model_id:
        pid, model = model_id.split("/", 1)
        chosen = next((p for p in providers if p["id"] == pid), None)
    if chosen is None:
        chosen = providers[0]
        model = (chosen.get("models") or [model_id or "default"])[0]
    cfg = dict(chosen)
    if cfg.get("api_key_enc"):
        cfg["api_key"] = keys.decrypt(bytes.fromhex(cfg["api_key_enc"]))
    return cfg, model


async def stream_chat(cfg, system, messages, model):
    """Yield the model's reply as text pieces. `messages` hold sealed text only."""
    _tap(cfg["id"], system, messages)
    fn = _KINDS.get(cfg["kind"])
    if fn is None:
        raise ProviderError("Unknown provider type: %s" % cfg["kind"])
    async for piece in fn(cfg, system, messages, model):
        yield piece


async def complete(cfg, system, messages, model):
    return "".join([piece async for piece in stream_chat(cfg, system, messages, model)])


async def upstream_models(cfg):
    """Ask a provider which models the key can use (for the Settings page)."""
    if cfg["kind"] == "claude-cli":
        return ["haiku", "sonnet", "opus"]
    async with netcfg.async_client(timeout=20) as client:
        if cfg["kind"] == "anthropic":
            base = (cfg.get("base_url") or KNOWN_BASES["anthropic"]).rstrip("/")
            resp = await client.get(base + "/v1/models", headers={
                "x-api-key": cfg.get("api_key", ""), "anthropic-version": "2023-06-01"})
        else:
            base = (cfg.get("base_url") or KNOWN_BASES["openai"]).rstrip("/")
            resp = await client.get(base + "/models", headers={"Authorization": "Bearer %s" % cfg.get("api_key", "")})
    if resp.status_code >= 400:
        raise ProviderError("The provider answered %d: %s" % (resp.status_code, resp.text[:300]))
    return sorted(m["id"].split("/")[-1] for m in resp.json().get("data", []))
