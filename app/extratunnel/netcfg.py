# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The company network: an upstream (corporate) proxy and the company's root certificate.

Owners set these when ExtraTunnel runs behind Zscaler, Netskope, Palo Alto Prisma Access, Cisco Umbrella and the
like. They apply to ExtraTunnel's own outbound connections: the gateway's calls to AI providers, Guard's onward
connections, the interceptor's upstream requests, the fleet link and outbound events.

Setting "network":
    {"proxy": {"mode": "off" | "manual" | "system", "url": "http://proxy.corp:8080",
               "username": "", "password": <encrypted hex>, "bypass": ["*.corp.example"]},
     "trust": {"system": bool, "pem": "-----BEGIN CERTIFICATE-----..."}}

"system" uses the address this computer's own proxy settings give (read-only, via urllib.getproxies). A PAC file
is not evaluated: when the computer uses PAC, put the proxy address in "manual".
Loopback addresses never go through the upstream proxy.

The state is kept per process (load() is called when the app starts and whenever the owner saves).
"""
from __future__ import annotations

import asyncio
import base64
import ssl
import urllib.parse
import urllib.request

import httpx

SETTING = "network"
MODES = ("off", "manual", "system")
LOCAL = ("127.0.0.1", "localhost", "[::1]", "::1")

# Provider calls: 30 s to connect, 120 s to the first byte (and between bytes), no cap on the whole of a stream
# that keeps sending. A provider that accepts the connection but never answers is let go after two minutes.
CONNECT_S, FIRST_BYTE_S = 30, 120
UPSTREAM_TIMEOUT = httpx.Timeout(connect=CONNECT_S, read=FIRST_BYTE_S, write=FIRST_BYTE_S, pool=30)


def upstream_failure(exc, who="The AI provider"):
    """(status, code, sentence) for a provider call that failed: a clear reason a tool can show its user."""
    if isinstance(exc, httpx.ConnectTimeout):
        return 504, "extratunnel_upstream_timeout", "%s did not accept the connection within %d seconds." % (who, CONNECT_S)
    if isinstance(exc, httpx.PoolTimeout):
        return 504, "extratunnel_upstream_timeout", "%s is busy: no connection was free within 30 seconds." % who
    if isinstance(exc, httpx.TimeoutException):
        return 504, "extratunnel_upstream_timeout", "%s accepted the request but did not answer within %d seconds." % (who, FIRST_BYTE_S)
    return 502, "extratunnel_upstream_unreachable", "ExtraTunnel could not reach %s (%s)." % (
        who[0].lower() + who[1:] if who.startswith("The ") else who, type(exc).__name__)

_state = {"gen": 0, "proxy": None, "auth": None, "bypass": [], "ctx": None, "note": None}


def read(store) -> dict:
    s = store.get_setting(SETTING) or {}
    p, t = s.get("proxy") or {}, s.get("trust") or {}
    return {"proxy": {"mode": p.get("mode") if p.get("mode") in MODES else "off", "url": p.get("url") or "",
                      "username": p.get("username") or "", "password": p.get("password") or "",
                      "bypass": list(p.get("bypass") or []), "product": p.get("product") or ""},
            "trust": {"system": bool(t.get("system")), "pem": t.get("pem") or "", "product": t.get("product") or ""}}


def public(store) -> dict:
    s = read(store)
    s["proxy"]["has_password"] = bool(s["proxy"].pop("password"))
    s["trust"]["certificates"] = len(_pem_names(s["trust"]["pem"]))
    s["trust"]["subjects"] = _pem_names(s["trust"]["pem"])
    s["active"] = {"proxy": _redact(_state["proxy"]), "note": _state["note"], "extra_trust": _state["ctx"] is not None}
    return s


def _redact(url):
    if not url:
        return None
    u = urllib.parse.urlsplit(url)
    return "%s://%s" % (u.scheme, u.hostname + (":%d" % u.port if u.port else ""))


def _pem_names(pem):
    if not pem:
        return []
    from cryptography import x509
    out = []
    for block in pem.split("-----END CERTIFICATE-----"):
        if "-----BEGIN CERTIFICATE-----" in block:
            try:
                cert = x509.load_pem_x509_certificate((block.strip() + "\n-----END CERTIFICATE-----\n").encode())
                out.append(cert.subject.rfc4514_string()[:200])
            except ValueError:
                out.append("(unreadable)")
    return out


def check_proxy_url(url):
    u = urllib.parse.urlsplit(url or "")
    if u.scheme not in ("http", "https") or not u.hostname or u.path not in ("", "/"):
        raise ValueError("The proxy address looks like http://proxy.example.com:8080")
    return "%s://%s%s" % (u.scheme, u.hostname if ":" not in u.hostname else "[%s]" % u.hostname, ":%d" % u.port if u.port else "")


def write(store, keys, body) -> dict:
    """Validate and save what the owner sent, then apply it. Raises ValueError with a readable message."""
    now = read(store)
    p, t = dict(body.get("proxy") or {}), dict(body.get("trust") or {})
    mode = p.get("mode", now["proxy"]["mode"])
    if mode not in MODES:
        raise ValueError("Choose off, a proxy address, or this computer's proxy settings.")
    proxy = {"mode": mode, "url": "", "username": str(p.get("username", now["proxy"]["username"]) or "")[:200],
             "password": now["proxy"]["password"], "product": str(p.get("product", now["proxy"]["product"]) or "")[:60],
             "bypass": [str(b).strip()[:120] for b in (p.get("bypass", now["proxy"]["bypass"]) or []) if str(b).strip()][:50]}
    if mode == "manual":
        proxy["url"] = check_proxy_url(p.get("url", now["proxy"]["url"]))
    if "password" in p:
        proxy["password"] = keys.encrypt(p["password"]).hex() if p["password"] else ""
    pem = t.get("pem", now["trust"]["pem"]) or ""
    if pem:
        names = _pem_names(pem)
        if not names or "(unreadable)" in names:
            raise ValueError("The certificate must be PEM text (-----BEGIN CERTIFICATE----- ...).")
        if len(pem) > 200_000:
            raise ValueError("That certificate file is too large.")
    trust = {"system": bool(t.get("system", now["trust"]["system"])), "pem": pem,
             "product": str(t.get("product", now["trust"]["product"]) or "")[:60]}
    store.set_setting(SETTING, {"proxy": proxy, "trust": trust})
    load(store, keys)
    return public(store)


def system_proxy():
    """The HTTPS proxy this computer's settings name, or None. Read-only."""
    found = urllib.request.getproxies()
    return found.get("https") or found.get("http") or None


def load(store, keys=None):
    s = read(store)
    p, t = s["proxy"], s["trust"]
    proxy, note = None, None
    if p["mode"] == "manual" and p["url"]:
        proxy = p["url"]
    elif p["mode"] == "system":
        try:
            found = system_proxy()
            proxy = check_proxy_url(found) if found else None
            note = None if proxy else "This computer has no proxy address set (a PAC file is not read). Connecting directly."
        except ValueError:
            note = "This computer's proxy setting could not be read. Connecting directly."
    auth = None
    if proxy and p["username"]:
        pw = ""
        if p["password"] and keys is not None:
            try:
                pw = keys.decrypt(bytes.fromhex(p["password"]))
            except Exception:
                note = "The proxy password could not be read. Enter it again."
        auth = (p["username"], pw)
        u = urllib.parse.urlsplit(proxy)
        proxy = "%s://%s:%s@%s" % (u.scheme, urllib.parse.quote(p["username"], safe=""), urllib.parse.quote(pw, safe=""), u.netloc)
    ctx = None
    if t["system"] or t["pem"]:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
        if t["system"]:
            from .intercept.ca import system_roots
            blocks = system_roots()
            if blocks:
                try:
                    ctx.load_verify_locations(cadata=b"".join(blocks).decode("ascii", "ignore"))
                except ssl.SSLError:
                    pass
        if t["pem"]:
            ctx.load_verify_locations(cadata=t["pem"])
    _state.update(proxy=proxy, auth=auth, bypass=p["bypass"], ctx=ctx, note=note)
    _state["gen"] += 1


def reset():
    _state.update(proxy=None, auth=None, bypass=[], ctx=None, note=None)
    _state["gen"] += 1


def generation():
    return _state["gen"]


def ssl_context():
    """The context with the company root added, or None when nothing extra is trusted."""
    return _state["ctx"]


def _bypassed(host):
    host = (host or "").strip("[]").lower()
    if host in ("127.0.0.1", "localhost", "::1") or host.endswith(".localhost"):
        return True
    for b in _state["bypass"]:
        b = b.lower().lstrip("*")
        if b and (host == b.lstrip(".") or host.endswith(b if b.startswith(".") else "." + b)):
            return True
    return False


def proxy_for(host):
    """The upstream proxy URL to use for `host`, or None for a direct connection."""
    return None if not _state["proxy"] or _bypassed(host) else _state["proxy"]


def client_args(kw, sync=False) -> dict:
    """httpx client arguments with the company proxy and trust added. Loopback stays direct."""
    kw = dict(kw)
    verify = kw.get("verify", True)
    if _state["ctx"] is not None and verify is True:
        kw["verify"] = verify = _state["ctx"]
    if _state["proxy"]:
        kw["trust_env"] = False
        transport = httpx.HTTPTransport if sync else httpx.AsyncHTTPTransport
        extra = {k: kw[k] for k in ("http2", "limits") if k in kw}
        mounts = {"all://": transport(proxy=_state["proxy"], verify=verify, **extra)}
        for h in ("127.0.0.1", "localhost", "[::1]"):
            mounts["all://%s" % h] = None
        for b in _state["bypass"]:
            mounts["all://%s" % (b if b.startswith("*") else b)] = None
        kw["mounts"] = mounts
    return kw


def async_client(**kw):
    return httpx.AsyncClient(**client_args(kw))


def sync_client(**kw):
    return httpx.Client(**client_args(kw, sync=True))


class ProxyError(OSError):
    pass


async def open_tunnel(proxy, host, port, limit=65536, timeout=20):
    """Open a TCP connection to host:port through an HTTP CONNECT proxy. Returns (reader, writer)."""
    u = urllib.parse.urlsplit(proxy)
    pctx = None
    if u.scheme == "https":
        pctx = _state["ctx"] or ssl.create_default_context()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(u.hostname, u.port or (443 if pctx else 8080), ssl=pctx, limit=limit), timeout)
    target = "%s:%d" % ("[%s]" % host if ":" in host and not host.startswith("[") else host, port)
    head = "CONNECT %s HTTP/1.1\r\nHost: %s\r\n" % (target, target)
    if u.username:
        cred = "%s:%s" % (urllib.parse.unquote(u.username), urllib.parse.unquote(u.password or ""))
        head += "Proxy-Authorization: Basic %s\r\n" % base64.b64encode(cred.encode()).decode()
    writer.write((head + "\r\n").encode("latin-1"))
    await writer.drain()
    try:
        answer = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
        writer.close()
        raise ProxyError("The company proxy closed the connection.") from exc
    status = answer.split(b"\r\n", 1)[0].split(b" ")
    if len(status) < 2 or status[1] != b"200":
        writer.close()
        raise ProxyError("The company proxy answered %s." % b" ".join(status[1:]).decode("latin-1", "replace")[:80])
    return reader, writer
