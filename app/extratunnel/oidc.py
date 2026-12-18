# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Company sign-in with OpenID Connect: authorization code flow with PKCE (S256), ID token checked here.

ID tokens are verified with the provider's published keys (JWKS): RS256 or ES256 only (no "none", no HMAC),
then iss, aud (and azp when there are several audiences), exp, iat/nbf with a minute of leeway, and the nonce
this server put in the sign-in request. Uses `cryptography`; no JWT library.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ALGS = ("RS256", "ES256")
LEEWAY = 60
_cache = {}          # url -> (expires, json)


class OIDCError(Exception):
    """Something about the sign-in is not right. The message is safe to show."""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(s: str) -> bytes:
    s = s.encode() if isinstance(s, str) else s
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def pkce_pair():
    verifier = b64url(secrets.token_bytes(32))
    return verifier, b64url(hashlib.sha256(verifier.encode()).digest())


def jwk_key(jwk):
    kty = jwk.get("kty")
    if kty == "RSA":
        n, e = (int.from_bytes(unb64url(jwk[k]), "big") for k in ("n", "e"))
        return rsa.RSAPublicNumbers(e, n).public_key()
    if kty == "EC" and jwk.get("crv") == "P-256":
        x, y = (int.from_bytes(unb64url(jwk[k]), "big") for k in ("x", "y"))
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    raise OIDCError("The provider's key type is not supported (RSA or P-256 only).")


def decode_unverified(token):
    try:
        head_b, body_b, sig_b = token.split(".")
        return json.loads(unb64url(head_b)), json.loads(unb64url(body_b)), unb64url(sig_b), (head_b + "." + body_b).encode()
    except (ValueError, AttributeError):
        raise OIDCError("The ID token is not a valid JWT.")


def verify(token, jwks, issuer, client_id, nonce, now=None):
    """The claims of a verified ID token, or OIDCError."""
    head, claims, sig, signed = decode_unverified(token)
    alg = head.get("alg")
    if alg not in ALGS:
        raise OIDCError("The ID token uses %s; only RS256 and ES256 are accepted." % str(alg)[:20])
    keys = [k for k in (jwks or {}).get("keys", []) if (not head.get("kid") or k.get("kid") == head.get("kid"))
            and k.get("use", "sig") == "sig" and (k.get("alg") in (None, alg))]
    if not keys:
        raise OIDCError("No published key matches the ID token.")
    ok = False
    for jwk in keys:
        try:
            key = jwk_key(jwk)
        except (OIDCError, KeyError, ValueError):
            continue
        try:
            if alg == "RS256" and isinstance(key, rsa.RSAPublicKey):
                key.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
                ok = True
            elif alg == "ES256" and isinstance(key, ec.EllipticCurvePublicKey) and len(sig) == 64:
                der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
                key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
                ok = True
        except InvalidSignature:
            pass
        if ok:
            break
    if not ok:
        raise OIDCError("The ID token's signature is not valid.")
    now = int(now or time.time())
    if claims.get("iss") != issuer:
        raise OIDCError("The ID token was issued by someone else.")
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if client_id not in auds or (len(auds) > 1 and claims.get("azp") not in (None, client_id)):
        raise OIDCError("The ID token is for a different application.")
    try:
        exp = int(claims["exp"])
    except (KeyError, TypeError, ValueError):
        raise OIDCError("The ID token has no expiry.")
    if exp < now - LEEWAY:
        raise OIDCError("The ID token has expired. Sign in again.")
    for k in ("iat", "nbf"):
        if k in claims and int(claims[k]) > now + LEEWAY:
            raise OIDCError("The ID token is dated in the future. Check this computer's clock.")
    if not nonce or not secrets.compare_digest(str(claims.get("nonce") or ""), nonce):
        raise OIDCError("The sign-in does not match the one this page started. Try again.")
    return claims


async def get_json(client, url, ttl=3600):
    hit = _cache.get(url)
    if hit and hit[0] > time.time():
        return hit[1]
    r = await client.get(url, headers={"accept": "application/json"})
    if r.status_code != 200:
        raise OIDCError("%s answered %d." % (urllib.parse.urlsplit(url).netloc, r.status_code))
    body = r.json()
    _cache[url] = (time.time() + ttl, body)
    return body


async def discover(client, discovery_url):
    meta = await get_json(client, discovery_url)
    for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not meta.get(k):
            raise OIDCError("The discovery document has no %s." % k)
    return meta


async def keys_for(client, meta, kid):
    jwks = await get_json(client, meta["jwks_uri"])
    if kid and not any(k.get("kid") == kid for k in jwks.get("keys", [])):
        _cache.pop(meta["jwks_uri"], None)               # the provider rotated its keys
        jwks = await get_json(client, meta["jwks_uri"])
    return jwks


def authorize_url(meta, client_id, redirect_uri, state, nonce, challenge, scopes="openid email profile"):
    q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "scope": scopes, "state": state,
         "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
    sep = "&" if "?" in meta["authorization_endpoint"] else "?"
    return meta["authorization_endpoint"] + sep + urllib.parse.urlencode(q)


async def exchange(client, meta, code, verifier, redirect_uri, client_id, client_secret):
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "code_verifier": verifier,
            "client_id": client_id}
    auth = None
    if client_secret:
        methods = meta.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        if "client_secret_basic" in methods:
            auth = (client_id, client_secret)
        else:
            data["client_secret"] = client_secret
    r = await client.post(meta["token_endpoint"], data=data, auth=auth, headers={"accept": "application/json"})
    if r.status_code != 200:
        try:
            why = r.json().get("error_description") or r.json().get("error")
        except ValueError:
            why = None
        raise OIDCError("The company sign-in refused the code (%s)." % (str(why)[:120] if why else r.status_code))
    body = r.json()
    if not body.get("id_token"):
        raise OIDCError("The company sign-in sent no ID token. Add the openid scope to the application.")
    return body
