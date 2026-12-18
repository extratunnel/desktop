# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Keys and primitives.

Three secrets live on the customer's side and nowhere else:
  master.key   encrypts the vault (the Codebook) and stored messages at rest
  signing.key  Ed25519 key that signs every receipt (the "device key")
  passwords    stored only as scrypt hashes

In this software build the two key files sit in the ExtraTunnel home folder
with owner-only permissions. With the ExtraTunnel Dongle switched on (dongle.py),
receipts are signed by the key inside the Dongle instead, and the signing key
file is not used.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import home

_SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}


def _read_or_create(name: str, make) -> bytes:
    path = home() / name
    if path.exists():
        return path.read_bytes()
    data = make()
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return data


class Keys:
    """The device's keys. One instance per running gateway."""

    def __init__(self):
        self._master = _read_or_create("master.key", lambda: secrets.token_bytes(32))
        raw = _read_or_create("signing.key", lambda: Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        self._signer = Ed25519PrivateKey.from_private_bytes(raw)
        self._aead = AESGCM(self._master)
        self.public_key = self._signer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self._local_key_id = hashlib.sha256(self.public_key).hexdigest()[:16]

    def _dongle(self):
        from . import dongle
        return dongle.get()

    @property
    def key_id(self) -> str:
        d = self._dongle()
        if d is not None:
            return d.key_id or "dongle-not-ready"
        return self._local_key_id

    # --- encryption at rest -------------------------------------------------
    def encrypt(self, plaintext: str | bytes, aad: bytes = b"") -> bytes:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        nonce = secrets.token_bytes(12)
        return nonce + self._aead.encrypt(nonce, plaintext, aad)

    def decrypt(self, blob: bytes, aad: bytes = b"") -> str:
        return self._aead.decrypt(blob[:12], blob[12:], aad).decode("utf-8")

    # --- signatures ---------------------------------------------------------
    def sign(self, message: bytes, n=0, verdict="pass", info=None) -> str:
        d = self._dongle()
        if d is not None:                       # the hardware key signs; the file key is not used
            return d.sign(message, n=n, verdict=verdict, info=info)
        return base64.b64encode(self._signer.sign(message)).decode()

    @property
    def public_key_b64(self) -> str:
        d = self._dongle()
        if d is not None and d.pub_b64:
            return d.pub_b64
        return base64.b64encode(self.public_key).decode()


def verify_signature(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(
            base64.b64decode(signature_b64), message)
        return True
    except Exception:
        return False


# --- passwords and tokens ---------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, maxmem=128 * 1024 * 1024, dklen=32, **_SCRYPT)
    return "scrypt$%d$%d$%d$%s$%s" % (_SCRYPT["n"], _SCRYPT["r"], _SCRYPT["p"],
                                     base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def check_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, digest = stored.split("$")
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                             maxmem=128 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(got, base64.b64decode(digest))
    except Exception:
        return False


def new_token(prefix: str = "et") -> str:
    return "%s_%s" % (prefix, secrets.token_urlsafe(32))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_id(prefix: str = "") -> str:
    return prefix + secrets.token_hex(8)
