# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Guard's host catalogue: matching, precedence, modes, admin overrides, and the shipped list itself."""
import pytest

from extratunnel.guard import catalogue
from extratunnel.guard.catalogue import Catalogue, Rule, build, clean, valid_pattern

# These tests are about the strict behaviour (refusing, blocking, stopping), which is the stance Enforce.
# The default stance, Protect, refuses nothing; it is covered in tests/test_stance.py.
pytestmark = pytest.mark.usefixtures("enforce")



def cat(**kw):
    return build(kw)


@pytest.mark.parametrize("host,klass", [
    ("api.openai.com", "api"), ("api.anthropic.com", "api"), ("generativelanguage.googleapis.com", "api"),
    ("api.mistral.ai", "api"), ("api.groq.com", "api"), ("api.cohere.com", "api"), ("api.x.ai", "api"),
    ("api.deepseek.com", "api"), ("openrouter.ai", "api"), ("aiplatform.googleapis.com", "api"),
    ("us-central1-aiplatform.googleapis.com", "api"), ("bedrock-runtime.eu-west-1.amazonaws.com", "api"),
    ("myfirm.openai.azure.com", "api"),
    ("chatgpt.com", "web"), ("ws.chatgpt.com", "web"), ("chat.openai.com", "web"), ("ios.chat.openai.com", "web"),
    ("files.oaiusercontent.com", "web"), ("claude.ai", "web"), ("gemini.google.com", "web"),
    ("copilot.microsoft.com", "block"), ("www.perplexity.ai", "block"), ("perplexity.ai", "block"),
    ("chat.deepseek.com", "block"), ("grok.com", "block"), ("poe.com", "block"), ("meta.ai", "block"),
    ("chat.mistral.ai", "block"), ("you.com", "block"), ("character.ai", "block"),
    ("api.individual.githubcopilot.com", "block"), ("api2.cursor.sh", "block"), ("server.codeium.com", "block"),
    ("codewhisperer.us-east-1.amazonaws.com", "block"), ("q.eu-central-1.amazonaws.com", "block"),
])
def test_known_ai_hosts_are_catalogued(host, klass):
    assert cat().match(host).klass == klass


@pytest.mark.parametrize("host", [
    "example.com", "google.com", "www.google.com", "accounts.google.com", "mail.google.com", "docs.google.com",
    "github.com", "api.github.com", "raw.githubusercontent.com", "s3.us-east-1.amazonaws.com", "amazonaws.com",
    "ec2.us-east-1.amazonaws.com", "storage.googleapis.com", "oauth2.googleapis.com", "www.bing.com",
    "login.microsoftonline.com", "outlook.office.com", "huggingface.co", "openai.azure.com", "azure.com",
    "notopenai.com", "evilchatgpt.com", "chatgpt.com.example.org", "127.0.0.1", "localhost", "::1", "",
])
def test_ordinary_hosts_are_left_alone(host):
    c = cat()
    assert c.match(host) is None
    assert c.decide(host).action == "pass"


def test_most_specific_pattern_wins():
    c = cat()
    assert c.match("sora.chatgpt.com").klass == "block"       # exact beats *.chatgpt.com (web)
    assert c.match("api.perplexity.ai").klass == "api"        # exact beats *.perplexity.ai (block)
    assert c.match("api.elevenlabs.io").klass == "api"
    c = Catalogue([Rule("*.example.com", "block"), Rule("*.dev.example.com", "api"), Rule("a.dev.example.com", "web"),
                   Rule("svc-*.example.com", "web")])
    assert c.match("x.example.com").klass == "block"
    assert c.match("x.dev.example.com").klass == "api"
    assert c.match("deep.x.dev.example.com").klass == "api"
    assert c.match("a.dev.example.com").klass == "web"
    assert c.match("svc-eu.example.com").klass == "web"       # the longer literal wins over *.example.com
    assert c.match("example.com") is None                     # a wildcard does not cover the bare suffix


def test_wildcards_inside_a_label_stay_inside_it():
    c = Catalogue([Rule("bedrock-runtime.*.amazonaws.com", "api")])
    assert c.match("bedrock-runtime.us-east-1.amazonaws.com")
    assert not c.match("bedrock-runtime.amazonaws.com")
    assert not c.match("bedrock-runtime.a.b.amazonaws.com")
    assert not c.match("xbedrock-runtime.us-east-1.amazonaws.com")
    assert not c.match("bedrock-runtime.us-east-1.amazonaws.com.evil.org")


def test_host_names_are_normalised():
    c = cat()
    assert c.match("API.OpenAI.COM.").klass == "api"
    assert c.decide(" ChatGPT.com ").host == "chatgpt.com"


def test_default_modes():
    c = cat()
    assert c.mode == "enforce" and c.class_modes == {"web": "require-extension", "api": "block", "block": "block"}
    assert c.decide("api.openai.com").action == "block"
    assert c.decide("api.openai.com", extension_fresh=True).action == "block"   # the extension does not open APIs
    assert c.decide("poe.com", extension_fresh=True).action == "block"
    assert c.decide("claude.ai").action == "block"
    assert c.decide("claude.ai", extension_fresh=True).action == "allow"
    assert "extension" in c.decide("claude.ai").reason and "gateway" in c.decide("api.openai.com").reason


def test_monitor_never_blocks_and_off_does_nothing():
    c = cat(mode="monitor")
    d = c.decide("api.openai.com")
    assert d.action == "monitor" and not d.blocked and d.klass == "api"
    assert c.decide("claude.ai", extension_fresh=True).action == "allow"
    c = cat(mode="off")
    assert c.decide("api.openai.com").action == "pass" and c.decide("api.openai.com").klass is None


def test_class_modes_can_be_changed():
    c = cat(classes={"web": "allow", "api": "require-extension", "block": "allow"})
    assert c.decide("claude.ai").action == "allow"
    assert c.decide("poe.com").action == "allow"
    assert c.decide("api.openai.com").action == "block"
    assert c.decide("api.openai.com", extension_fresh=True).action == "allow"
    c = cat(classes={"web": "block"})
    assert c.decide("claude.ai", extension_fresh=True).action == "block"


def test_admin_overrides_add_reclass_and_ignore():
    c = cat(hosts={"llm.intranet.example.com": "api", "*.deepl.com": "ignore", "deepl.com": "ignore",
                   "claude.ai": "block", "*.NewAI.example": "block"})
    assert c.match("llm.intranet.example.com").klass == "api"
    assert c.match("www.deepl.com") is None and c.match("deepl.com") is None
    assert c.decide("claude.ai", extension_fresh=True).action == "block"
    assert c.match("app.newai.example").klass == "block"
    # an ignore on an exact host carves it out of a wider wildcard
    c = cat(hosts={"status.cursor.com": "ignore"})
    assert c.match("status.cursor.com") is None and c.match("www.cursor.com").klass == "block"


def test_bad_settings_are_reported_and_dropped():
    cfg, problems = clean({"mode": "strict", "classes": {"web": "maybe", "nope": "allow"},
                           "hosts": {"*.com": "block", "*": "block", "a b.com": "api", "ok.example.com": "sometimes",
                                     "http://x.example.com/path": "api", "fine.example.com": "api"},
                           "advertise": "not an address"})
    assert cfg["mode"] == "follow" and cfg["classes"] == {}          # only an admin's own choices are kept; the rest follows the stance
    assert cfg["hosts"] == {"fine.example.com": "api"} and cfg["advertise"] is None
    assert len(problems) == 9
    assert clean({"advertise": "10.0.0.5:8788"})[0]["advertise"] == "10.0.0.5:8788"
    assert clean("nonsense") == (clean({})[0], [])


@pytest.mark.parametrize("pattern,ok", [
    ("api.openai.com", True), ("*.openai.azure.com", True), ("bedrock-runtime.*.amazonaws.com", True),
    ("*-aiplatform.googleapis.com", True), ("*.com", False), ("*", False), ("com", False), ("a.*.com", False),
    ("a.b.*", False), ("exa mple.com", False), ("example.com/path", False), ("EXAMPLE.com", False), ("", False),
    ("-bad.example.com", False), (None, False),
])
def test_pattern_validation(pattern, ok):
    assert valid_pattern(pattern) is ok


def test_shipped_catalogue_is_well_formed_and_sourced():
    data = catalogue.builtin()
    seen = {}
    for entry in data["entries"]:
        assert entry["class"] in catalogue.CLASSES
        assert entry["hosts"] and entry["name"]
        assert entry.get("src"), "%s has no source" % entry["name"]
        for src in entry["src"]:
            assert src in data["sources"], "%s cites an unknown source %r" % (entry["name"], src)
        for host in entry["hosts"]:
            assert valid_pattern(host), host
            assert host not in seen, "%s is listed under both %s and %s" % (host, seen.get(host), entry["name"])
            seen[host] = entry["name"]
    assert len(seen) > 250
    # The brief's named hosts are all there.
    c = cat()
    for host in ["chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com", "api.openai.com", "api.anthropic.com",
                 "generativelanguage.googleapis.com", "api.mistral.ai", "api.groq.com", "api.cohere.com", "api.x.ai",
                 "api.deepseek.com", "openrouter.ai", "aiplatform.googleapis.com", "copilot.microsoft.com",
                 "perplexity.ai", "chat.deepseek.com", "grok.com", "poe.com", "meta.ai", "chat.mistral.ai", "you.com",
                 "character.ai"]:
        assert c.match(host), host


def test_hosts_that_must_stay_direct_are_not_catalogued():
    """Shared sign-in, CDN and search hosts listed under left_direct must never be caught by a catalogue pattern."""
    c = cat()
    data = catalogue.builtin()
    for group in data["left_direct"]:
        for host in group["hosts"]:
            probe = host.replace("*.", "x.") if host.startswith("*.") else host
            assert c.match(probe) is None, "%s is catalogued but documented as left direct" % probe
    for item in data["consider"]:
        for host in item["hosts"]:
            if "*" not in host:
                assert c.match(host) is None, host


def test_current_follows_the_settings_table(home):
    from extratunnel.store import Store
    store = Store()
    assert catalogue.current(store).mode == "enforce"
    first = catalogue.current(store)
    assert catalogue.current(store) is first                   # not rebuilt while nothing changed
    catalogue.save(store, {"mode": "monitor", "hosts": {"llm.example.com": "api"}})
    now = catalogue.current(store)
    assert now.mode == "monitor" and now.match("llm.example.com").klass == "api"
    with pytest.raises(ValueError):
        catalogue.save(store, {"mode": "sideways"})
    store.run("INSERT OR REPLACE INTO settings(key,value) VALUES('guard_hosts','{broken')")
    assert catalogue.current(store).mode == "enforce"          # unreadable settings fall back to the defaults
