# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The device certificate authority. Everything happens in the test's own folder; the commands that would
touch a real trust store are replaced, and any stray real command fails the test."""
import datetime
import os
import socket
import ssl
import stat
import threading

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from extratunnel.intercept import ca, engine

NAMES = ["api.openai.com", "openai.azure.com", "claude.ai"]


@pytest.fixture(autouse=True)
def nothing_real(monkeypatch):
    def refuse(args, **kw):
        if args[:2] == ["security", "find-certificate"]:           # read-only: lists the system's public roots
            raise OSError("not in tests")
        raise AssertionError("a test tried to run a real command: %r" % (args,))
    monkeypatch.setattr(ca.subprocess, "run", refuse)


@pytest.fixture()
def auth(tmp_path):
    a = ca.Authority(tmp_path)
    a.create(NAMES)
    return a


def test_the_root_is_limited_and_its_key_is_private(auth, tmp_path):
    assert stat.S_IMODE(os.stat(auth.key_path).st_mode) == (0o600 if os.name != "nt" else 0o666)
    cert = x509.load_pem_x509_certificate(auth.cert_path.read_bytes())
    assert "ExtraTunnel local tunnel (this device only)" in cert.subject.rfc4514_string()
    days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
    assert 729 <= days <= 731
    basic = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert basic.critical and basic.value.ca and basic.value.path_length == 0          # cannot create another authority
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.key_cert_sign and not usage.digital_signature
    assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]
    names = cert.extensions.get_extension_for_class(x509.NameConstraints)
    assert names.critical and sorted(n.value for n in names.value.permitted_subtrees) == sorted(NAMES)
    assert auth.names() == sorted(NAMES) and auth.covers("api.openai.com") and auth.covers("foo.openai.azure.com")
    assert not auth.covers("openai.com") and not auth.covers("mybank.example") and not auth.covers("evilapi.openai.com.example")
    info = auth.info()
    assert info["created"] and info["key_mode"] == ("600" if os.name != "nt" else "666") and info["expires_days"] >= 728 and len(info["fingerprint"]) == 95
    assert "PRIVATE" not in str(info)
    again = ca.Authority(tmp_path)                                                       # a new process reads the same root
    assert again.ensure(NAMES) == (again.load()[1], False) and again.fingerprints() == auth.fingerprints()


def test_constraint_names_and_wildcards():
    got = ca.constraint_names(["api.openai.com", "*.openai.azure.com", "openrouter.ai", "*.openrouter.ai", "bedrock-runtime.*.amazonaws.com"])
    assert got == ["amazonaws.com", "api.openai.com", "openai.azure.com", "openrouter.ai"]
    assert all("*" not in n for n in engine.all_names()) and "api.anthropic.com" in engine.all_names()
    assert "googleapis.com" not in engine.all_names() and "google.com" not in engine.all_names()      # never a whole vendor


def _handshake(context, host, cafile):
    """A real TLS handshake over a socket pair. Returns None on success, or the client's error."""
    a, b = socket.socketpair()
    errors = []

    def serve():
        try:
            with context.wrap_socket(a, server_side=True) as s:
                s.recv(1)
        except (ssl.SSLError, OSError) as exc:
            errors.append(exc)
    thread = threading.Thread(target=serve)
    thread.start()
    client = ssl.create_default_context(cafile=str(cafile))
    try:
        with client.wrap_socket(b, server_hostname=host) as s:
            assert s.selected_alpn_protocol() in (None, "http/1.1")
            s.send(b"x")
        return None
    except ssl.SSLError as exc:
        return exc
    finally:
        b.close()
        thread.join(5)


def test_leaf_certificates_work_for_permitted_names_only(auth):
    ctx = auth.context("api.openai.com")
    assert auth.context("API.openai.com.") is ctx                                        # cached per host
    assert _handshake(ctx, "api.openai.com", auth.cert_path) is None
    assert _handshake(auth.context("foo.openai.azure.com"), "foo.openai.azure.com", auth.cert_path) is None
    with pytest.raises(ca.CAError):
        auth.context("mybank.example")
    # Even if the key were stolen and used to sign a certificate for another name, a client rejects it.
    pem, _ = auth._mint("mybank.example")
    path = auth.folder / "stolen.pem"
    path.write_bytes(pem)
    rogue = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    rogue.load_cert_chain(path)
    err = _handshake(rogue, "mybank.example", auth.cert_path)
    assert err is not None and ("permitted" in str(err).lower() or "certificate verify failed" in str(err).lower())
    assert not list(auth.folder.glob(".leaf-*"))                                          # no leaf key is left on disk


def test_leaves_are_short_lived_and_carry_the_host_name(auth):
    pem, expires = auth._mint("claude.ai")
    leaf = x509.load_pem_x509_certificate(pem)
    life = leaf.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)
    assert datetime.timedelta(days=2) < life <= datetime.timedelta(days=ca.LEAF_DAYS)
    assert leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == ["claude.ai"]
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    leaf.verify_directly_issued_by(auth.load()[1])


def test_bundles_hold_public_roots_plus_ours_and_keep_a_company_root(auth, tmp_path):
    ours = auth.cert_path.read_bytes().strip()
    bundle = auth.bundle_path.read_bytes()
    assert ours in bundle and bundle.count(b"BEGIN CERTIFICATE") > 50                    # certifi's public roots are in there
    assert auth.extra_path.read_bytes().strip() == ours
    company = ca.Authority(tmp_path / "corp")
    company.folder.mkdir()
    company.create(["corp.example"])
    auth.write_bundles([str(company.cert_path), str(auth.bundle_path), "/no/such/file"])
    assert company.cert_path.read_bytes().strip() in auth.bundle_path.read_bytes()
    assert auth.extra_path.read_bytes().count(b"BEGIN CERTIFICATE") == 2
    auth.forget()
    assert not auth.key_path.exists() and not auth.cert_path.exists() and auth.load() is None
    assert auth.bundle_path.is_file() and ours not in auth.bundle_path.read_bytes()       # still a usable bundle of public roots


def test_macos_trust_commands(auth, monkeypatch):
    calls = []

    class Done:
        def __init__(self, code=0, err=""):
            self.returncode, self.stdout, self.stderr = code, "", err
    state = {"trusted": False}

    def run(args, timeout=30):
        calls.append(args)
        if args[1] == "verify-cert":
            return Done(0 if state["trusted"] else 1)
        if args[1] == "add-trusted-cert":
            state["trusted"] = True
        if args[1] == "remove-trusted-cert":
            state["trusted"] = False
        return Done()
    monkeypatch.setattr(ca, "_run", run)
    mac = ca.MacTrust()
    sha1 = auth.fingerprints()["sha1"]
    assert mac.is_trusted(auth.cert_path) is False
    assert ca.status(auth, mac)["state"] == "needs you" and "add-trusted-cert" in " ".join(ca.status(auth, mac)["steps"])
    mac.install(auth.cert_path)
    keychain = os.path.expanduser("~/Library/Keychains/login.keychain-db")
    assert ["security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k", keychain, str(auth.cert_path)] in calls
    assert not any("-d" in c for c in calls)                                              # the user's own store, never the admin one
    assert ca.status(auth, mac)["state"] == "on" and ca.status(auth, mac)["trusted"] is True
    assert mac.remove(auth.cert_path, sha1) == []
    assert ["security", "remove-trusted-cert", str(auth.cert_path)] in calls and ["security", "delete-certificate", "-Z", sha1, keychain] in calls

    def cancelled(args, timeout=30):
        return Done(1, "SecTrustSettingsSetTrustSettings: The authorization was canceled by the user.")
    monkeypatch.setattr(ca, "_run", cancelled)
    with pytest.raises(ca.CAError, match="cancelled"):
        mac.install(auth.cert_path)


def test_windows_and_linux_trust(auth, monkeypatch):
    calls = []

    class Done:
        returncode, stdout, stderr = 0, "", ""
    monkeypatch.setattr(ca, "_run", lambda args, timeout=30: calls.append(args) or Done())
    win, sha1 = ca.WindowsTrust(), auth.fingerprints()["sha1"]
    win.install(auth.cert_path)
    assert win.is_trusted(auth.cert_path, sha1) is True and win.remove(auth.cert_path, sha1) == []
    assert calls == [["certutil", "-user", "-addstore", "Root", str(auth.cert_path)], ["certutil", "-user", "-verifystore", "Root", sha1],
                     ["certutil", "-user", "-delstore", "Root", sha1]]
    linux = ca.trust_store("linux")
    assert linux.manual and linux.is_trusted(auth.cert_path) is None and "update-ca-certificates" in "\n".join(linux.steps(auth.cert_path))
    status = ca.status(auth, linux)
    assert status["trusted"] is None and status["state"] == "needs you" and status["steps"]
    assert isinstance(ca.trust_store("darwin"), ca.MacTrust) and isinstance(ca.trust_store("win32"), ca.WindowsTrust)
