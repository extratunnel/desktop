# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Which requests are sealed, which pass, which are refused: (host, method, path) -> treatment.

Only hosts listed here are ever opened. Every other host, catalogued or not, is handled by Guard exactly
as before (relayed unread, or refused by name).

For an API host the rule is:
    1. a `seal` rule matches   -> the adapter seals the request and unseals the reply
    2. a `refuse` rule matches -> refused with the reason given (it carries content the tunnel cannot seal)
    3. a `pass` rule matches   -> forwarded untouched (sign-in, model lists, telemetry switches: no prompt content)
    4. GET, HEAD, OPTIONS, DELETE with no body -> forwarded untouched
    5. anything else (an unknown POST, PUT or PATCH) -> refused

"Refused" is what this table says. Whether the app actually gets a refusal is decided by the stance (stance.py,
engine.py): only under Enforce. Under Protect and Observe a request the table refuses is sent on exactly as the
app wrote it, and written down.

Each entry says where its path shape was read. "docs" means the provider's own page, read 24 Nov 2026;
"known" means written from general knowledge and not confirmed on a page that day.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .adapters import AnthropicAdapter, ChatAdapter, GeminiAdapter, ResponsesAdapter

ADAPTERS = {a.name: a for a in (AnthropicAdapter(), AnthropicAdapter(count=True), ChatAdapter(), ResponsesAdapter(),
                                GeminiAdapter("generate"), GeminiAdapter("stream"), GeminiAdapter("count"))}

# Path endings shared by every OpenAI-compatible host. The prefix in front differs per provider
# (/v1, /openai/v1, /inference/v1, /api/paas/v4, /openai/deployments/<name>, ...), so rules match the ending.
CHAT = ("POST", r"/chat/completions$", "openai-chat")
RESPONSES = [("POST", r"/responses$", "openai-responses"), ("POST", r"/responses/compact$", "openai-responses"),
             ("POST", r"/responses/input_tokens$", "openai-responses")]
MESSAGES = [("POST", r"/v1/messages$", "anthropic"), ("POST", r"/v1/messages/count_tokens$", "anthropic-count")]

NO_FILES = "It uploads a file. ExtraTunnel cannot seal a file sent this way, so it was not sent."
NO_AUDIO = "It carries audio. ExtraTunnel cannot seal audio, so it was not sent."
NO_EMBED = "It sends raw text to be embedded. Sealed text would give meaningless vectors and unsealed text would leak, so it was not sent."
NO_IMAGE = "It sends a prompt or picture to an image model, which ExtraTunnel does not seal yet, so it was not sent."
NO_BATCH = "It queues a batch of prompts, which ExtraTunnel does not seal yet, so it was not sent."
NO_LEGACY = "It uses an old text-completion format that ExtraTunnel does not seal. Use the chat or messages endpoint. It was not sent."
NO_NATIVE = "It uses this provider's own request format, which ExtraTunnel does not seal yet. Use the provider's OpenAI-compatible endpoint. It was not sent."

OPENAI_REFUSE = [("*", r"/embeddings$", NO_EMBED), ("*", r"/audio/", NO_AUDIO), ("*", r"/files($|/)", NO_FILES), ("*", r"/uploads($|/)", NO_FILES),
                 ("*", r"/images/", NO_IMAGE), ("*", r"/videos($|/)", NO_IMAGE), ("*", r"/batches($|/)", NO_BATCH),
                 ("POST", r"/completions$", NO_LEGACY), ("*", r"/moderations$", NO_EMBED), ("*", r"/realtime", NO_AUDIO)]

API = [
    {"name": "Anthropic API", "hosts": ["api.anthropic.com"], "seal": MESSAGES,
     "refuse": [("POST", r"^/v1/messages/batches", NO_BATCH), ("*", r"^/v1/files", NO_FILES), ("POST", r"^/v1/complete$", NO_LEGACY)],
     # What Claude Code itself sends besides prompts (seen on this host on 24 Nov 2026 by path only, see INTERCEPT.md):
     # sign-in, account and feature-flag calls. They carry tokens and settings, not prompt text.
     "pass": [("POST", r"^/v1/oauth/token$"), ("POST", r"^/api/oauth/"), ("POST", r"^/api/claude_code/"), ("POST", r"^/api/claude_cli_feedback$"),
              ("POST", r"^/api/eval/"), ("POST", r"^/v1/mcp_servers"), ("POST", r"^/api/hello$")],
     "refuse_quiet": [("POST", r"^/api/event_logging/")],
     "src": "docs: https://platform.claude.com/docs/en/api/messages (POST /v1/messages, /v1/messages/count_tokens, /v1/messages/batches, /v1/files)"},
    {"name": "OpenAI API", "hosts": ["api.openai.com", "eu.api.openai.com", "us.api.openai.com"], "seal": [CHAT] + RESPONSES, "refuse": OPENAI_REFUSE,
     "src": "docs: https://developers.openai.com/api/reference/resources/responses/methods/create (POST /responses; /v1/responses/compact is named there). "
            "/v1/chat/completions and /v1/responses/input_tokens: known"},
    {"name": "Google Gemini API", "hosts": ["generativelanguage.googleapis.com"],
     "seal": [("POST", r":generateContent$", "gemini"), ("POST", r":streamGenerateContent$", "gemini-stream"), ("POST", r":countTokens$", "gemini-count"), CHAT],
     "refuse": [("*", r"^/upload/", NO_FILES), ("*", r"/files($|/|:)", NO_FILES), ("POST", r":(embedContent|batchEmbedContents|embedText|batchEmbedText)$", NO_EMBED),
                ("POST", r":batchGenerateContent$", NO_BATCH), ("POST", r":(predict|predictLongRunning)$", NO_IMAGE), ("POST", r"/embeddings$", NO_EMBED),
                ("POST", r"/images/", NO_IMAGE), ("POST", r"/cachedContents", "It stores prompt content in a cache on Google's side, which ExtraTunnel does not seal yet, so it was not sent."),
                ("POST", r"/interactions", NO_NATIVE)],
     "src": "docs: https://ai.google.dev/api/generate-content (…/v1beta/models/{model}:generateContent, :streamGenerateContent, ?alt=sse), "
            "https://ai.google.dev/api/tokens (:countTokens with contents or generateContentRequest), https://ai.google.dev/gemini-api/docs/openai (/v1beta/openai/chat/completions)"},
    {"name": "OpenRouter", "hosts": ["openrouter.ai", "*.openrouter.ai"], "seal": [CHAT] + RESPONSES + MESSAGES, "refuse": OPENAI_REFUSE,
     "src": "docs: https://openrouter.ai/docs/api-reference/overview (https://openrouter.ai/api/v1/chat/completions, /api/v1/responses). /api/v1/messages: known"},
    {"name": "Groq API", "hosts": ["api.groq.com"], "seal": [CHAT] + RESPONSES, "refuse": OPENAI_REFUSE,
     "src": "docs: https://console.groq.com/docs/openai (base https://api.groq.com/openai/v1), https://console.groq.com/docs/responses-api (/openai/v1/responses)"},
    {"name": "Mistral API", "hosts": ["api.mistral.ai", "codestral.mistral.ai"], "seal": [("POST", r"^/v1/chat/completions$", "openai-chat")],
     "refuse": OPENAI_REFUSE + [("POST", r"/fim/completions$", NO_LEGACY), ("POST", r"/agents/completions$", NO_NATIVE), ("POST", r"/conversations", NO_NATIVE),
                                ("POST", r"/ocr$", NO_FILES)],
     "src": "docs: https://docs.mistral.ai/api/ (https://api.mistral.ai/v1/chat/completions; FIM at /v1/fim/completions). codestral.mistral.ai: known"},
    {"name": "DeepSeek API", "hosts": ["api.deepseek.com"], "seal": [CHAT, ("POST", r"^/anthropic/v1/messages$", "anthropic"),
                                                                     ("POST", r"^/anthropic/v1/messages/count_tokens$", "anthropic-count")],
     "refuse": OPENAI_REFUSE,
     "src": "docs: https://api-docs.deepseek.com/ (https://api.deepseek.com/chat/completions), https://api-docs.deepseek.com/guides/anthropic_api (POST /anthropic/v1/messages)"},
    {"name": "xAI API", "hosts": ["api.x.ai"], "seal": [CHAT] + RESPONSES + MESSAGES, "refuse": OPENAI_REFUSE,
     "src": "docs: https://docs.x.ai/docs/api-reference (https://api.x.ai/v1/responses). /v1/chat/completions and /v1/messages: known"},
    {"name": "Together AI API", "hosts": ["api.together.xyz", "api.together.ai"], "seal": [CHAT] + RESPONSES + MESSAGES, "refuse": OPENAI_REFUSE,
     "src": "docs: https://docs.together.ai/docs/openai-api-compatibility (https://api.together.ai/v1/chat/completions, POST /v1/responses, /v1/messages)"},
    {"name": "Fireworks AI API", "hosts": ["api.fireworks.ai"], "seal": [CHAT] + RESPONSES + [("POST", r"^/inference/v1/messages$", "anthropic")], "refuse": OPENAI_REFUSE,
     "src": "docs: https://docs.fireworks.ai/tools-sdks/openai-compatibility (base https://api.fireworks.ai/inference/v1), "
            "https://docs.fireworks.ai/tools-sdks/anthropic-compatibility (/inference/v1/messages)"},
    {"name": "Perplexity API", "hosts": ["api.perplexity.ai"], "seal": [CHAT],
     "refuse": OPENAI_REFUSE + [("POST", r"^/v1/(sonar|agent)", "Perplexity's newer /v1/sonar and /v1/agent endpoints are not sealed yet; their body shape "
                                 "was not confirmed. Use /chat/completions. It was not sent."), ("POST", r"^/search", NO_NATIVE)],
     "src": "known: /chat/completions. docs (https://docs.perplexity.ai/api-reference/chat-completions-post) now show /v1/sonar and /v1/agent, which are refused"},
    {"name": "Azure OpenAI and Azure AI Foundry", "hosts": ["*.openai.azure.com", "*.services.ai.azure.com", "*.inference.ai.azure.com", "*.cognitiveservices.azure.com"],
     "seal": [CHAT] + RESPONSES + [("POST", r"^/anthropic/v1/messages$", "anthropic")], "refuse": OPENAI_REFUSE,
     "src": "docs: https://learn.microsoft.com/en-us/azure/ai-foundry/openai/reference (…openai.azure.com/openai/deployments/{name}/chat/completions?api-version=…, "
            "/openai/v1/chat/completions, /openai/v1/responses; *.services.ai.azure.com as a base). *.cognitiveservices.azure.com, *.inference.ai.azure.com "
            "and /anthropic/v1/messages: known"},
    {"name": "Cerebras API", "hosts": ["api.cerebras.ai"], "seal": [CHAT], "refuse": OPENAI_REFUSE,
     "src": "docs: https://inference-docs.cerebras.ai/api-reference/chat-completions (https://api.cerebras.ai/v1/chat/completions)"},
    {"name": "SambaNova API", "hosts": ["api.sambanova.ai"], "seal": [CHAT], "refuse": OPENAI_REFUSE, "src": "known: /v1/chat/completions (the docs page did not load)"},
    {"name": "DeepInfra API", "hosts": ["api.deepinfra.com"], "seal": [CHAT] + RESPONSES, "refuse": OPENAI_REFUSE,
     "src": "docs: https://docs.deepinfra.com/chat/overview (https://api.deepinfra.com/v1/openai/chat/completions)"},
    {"name": "Hugging Face router", "hosts": ["router.huggingface.co"], "seal": [CHAT], "refuse": OPENAI_REFUSE,
     "src": "docs: https://huggingface.co/docs/inference-providers/index (https://router.huggingface.co/v1/chat/completions)"},
    {"name": "Nvidia NIM API", "hosts": ["integrate.api.nvidia.com"], "seal": [CHAT], "refuse": OPENAI_REFUSE,
     "src": "docs: https://docs.api.nvidia.com/nim/reference/create_chat_completion_v1_chat_completions_post (https://integrate.api.nvidia.com/v1/chat/completions)"},
    {"name": "Vercel AI Gateway", "hosts": ["ai-gateway.vercel.sh"], "seal": [CHAT], "refuse": OPENAI_REFUSE,
     "src": "docs: https://vercel.com/docs/ai-gateway/openai-compat (https://ai-gateway.vercel.sh/v1/chat/completions)"},
    {"name": "Cohere API (OpenAI-compatible endpoint only)", "hosts": ["api.cohere.com", "api.cohere.ai"], "seal": [("POST", r"^/compatibility/v1/chat/completions$", "openai-chat")],
     "refuse": [("POST", r"^/v[12]/(chat|generate|summarize|classify|tokenize|detokenize)$", NO_NATIVE), ("POST", r"/(embed|rerank|embeddings)$", NO_EMBED)],
     "src": "docs: https://docs.cohere.com/docs/compatibility-api (https://api.cohere.ai/compatibility/v1/chat/completions). Cohere's own /v2/chat is refused"},
    {"name": "Moonshot (Kimi) API", "hosts": ["api.moonshot.ai", "api.moonshot.cn"], "seal": [CHAT], "refuse": OPENAI_REFUSE,
     "src": "docs: https://platform.kimi.ai/docs/api/chat (https://api.moonshot.ai/v1/chat/completions)"},
    {"name": "Z.ai API", "hosts": ["api.z.ai", "open.bigmodel.cn"], "seal": [CHAT], "refuse": OPENAI_REFUSE,
     "src": "docs: https://docs.z.ai/api-reference/llm/chat-completion (https://api.z.ai/api/paas/v4/chat/completions). open.bigmodel.cn: known"},
    {"name": "Novita AI API", "hosts": ["api.novita.ai"], "seal": [CHAT], "refuse": OPENAI_REFUSE,
     "src": "docs: https://docs.novita.ai/guides/llm-api (https://api.novita.ai/openai/v1/chat/completions)"},
]

# Catalogued API hosts that are NOT opened and stay refused by Guard, with the reason.
NOT_SEALED = [
    {"name": "Amazon Bedrock", "why": "Requests are signed with the caller's AWS secret key over the body (Signature Version 4), so the tunnel cannot change the "
     "body without breaking the signature, and replies stream in a binary format (application/vnd.amazon.eventstream)."},
    {"name": "Google Vertex AI", "why": "Uses the Gemini JSON for Google models and the Anthropic JSON for Claude (…:rawPredict), so the adapters would fit, "
     "but the generateContent address on Vertex was not confirmed on Google's page and nothing was tested. Left refused."},
    {"name": "Cohere's own API (/v2/chat), GitHub Models, Replicate, Hugging Face inference endpoints, AI21, Hyperbolic, Baseten, fal, SiliconFlow, "
     "Alibaba Model Studio, MiniMax, Volcengine Ark, Baidu Qianfan, Cloudflare AI Gateway, Portkey, Jina, Voyage",
     "why": "Their request shape was not confirmed from documentation on the day this was written (GitHub Models' page says the service was retired)."},
    {"name": "ElevenLabs, Stability AI, AssemblyAI, Deepgram", "why": "Audio and image services. There is no text to seal in a way they could still use."},
]


@dataclass(frozen=True)
class Plan:
    action: str                 # seal | pass | refuse
    adapter: object = None
    reason: str = ""
    rule: str = ""
    quiet: bool = False         # a refusal the app is expected to shrug off (telemetry): not counted as an error


class Spec:
    """One provider (or chat site): its hosts and compiled rules."""

    def __init__(self, entry, klass="api", adapters=ADAPTERS):
        self.name, self.klass, self.hosts, self.src = entry["name"], klass, list(entry["hosts"]), entry.get("src", "")
        self.api = entry.get("api") or self._style(entry)
        self.default = entry.get("default", "refuse" if klass == "api" else "pass")
        self.learn_only = False
        self.site = entry.get("site")
        self.seal = [(m, re.compile(p), adapters[a] if isinstance(a, str) else a) for m, p, a in entry.get("seal", [])]
        self.refuse = [(m, re.compile(p), why, False) for m, p, why in entry.get("refuse", [])] + \
                      [(m, re.compile(p), "ExtraTunnel does not forward this app's usage reporting. Nothing was sent.", True) for m, p in entry.get("refuse_quiet", [])]
        self.passes = [(m, re.compile(p)) for m, p in entry.get("pass", [])]

    @staticmethod
    def _style(entry):
        names = [a if isinstance(a, str) else a.name for _, _, a in entry.get("seal", [])]
        return "anthropic" if names and names[0].startswith("anthropic") else "gemini" if names and names[0].startswith("gemini") else "openai"

    def classify(self, method, path, has_body=True) -> Plan:
        method = method.upper()
        if self.learn_only:
            return Plan("pass", rule="learn")
        for m, rx, adapter in self.seal:
            if m == method and rx.search(path):
                return Plan("seal", adapter, rule=adapter.name)
        for m, rx, why, quiet in self.refuse:
            if m in ("*", method) and (method not in ("GET", "HEAD", "OPTIONS", "DELETE") or m != "*" or has_body) and rx.search(path):
                return Plan("refuse", reason=why, rule="refuse:" + rx.pattern, quiet=quiet)
        for m, rx in self.passes:
            if m in ("*", method) and rx.search(path):
                return Plan("pass", rule="pass:" + rx.pattern)
        if method in ("GET", "HEAD", "OPTIONS") or (method == "DELETE" and not has_body):
            return Plan("pass", rule="read")
        if self.default == "pass":
            return Plan("pass", rule="default")
        return Plan("refuse", reason="ExtraTunnel does not know this endpoint, so it cannot tell whether the body holds private text. "
                    "Unknown requests to an AI provider are not sent.", rule="unknown")


def _matches(pattern, host):
    return host == pattern or (pattern.startswith("*.") and host.endswith(pattern[1:]) and len(host) > len(pattern) - 1)


_API_SPECS = [Spec(e) for e in API]


def api_spec(host):
    host = (host or "").lower().rstrip(".")
    best = None
    for spec in _API_SPECS:
        for pattern in spec.hosts:
            if _matches(pattern, host) and (best is None or len(pattern) > best[0]):
                best = (len(pattern), spec)
    return best[1] if best else None


def api_patterns():
    return [h for e in API for h in e["hosts"]]


def table():
    """The whole treatment table as plain data, for the doc, the status and the tests."""
    out = []
    for spec in _API_SPECS:
        out.append({"name": spec.name, "hosts": spec.hosts, "src": spec.src,
                    "sealed": ["%s %s (%s)" % (m, rx.pattern, a.name) for m, rx, a in spec.seal],
                    "refused": ["%s %s" % (m, rx.pattern) for m, rx, _, _ in spec.refuse] + ["any other POST, PUT or PATCH"],
                    "passed": ["%s %s" % (m, rx.pattern) for m, rx in spec.passes] + ["GET, HEAD, OPTIONS (no body)"]})
    return out
