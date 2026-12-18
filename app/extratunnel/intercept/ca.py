# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The device certificate authority.

To seal a request that an app sends straight to an AI provider over HTTPS, the tunnel has to answer
in that provider's name on this computer. It does that with certificates signed by a root that is
created here, never leaves here, and is only good for the AI hosts the tunnel can seal.

    intercept-ca.key          the root's private key (EC P-256, PEM, mode 0600). Never copied anywhere.
    intercept-ca.pem          the root certificate (public)
    intercept-ca-bundle.pem   public roots + the root above, for command-line tools (SSL_CERT_FILE and friends)
    intercept-ca-extra.pem    the root above (+ whatever NODE_EXTRA_CA_CERTS already named), for Node

All four are in config.home(). The root:
  - is valid for two years and can only sign TLS server certificates (extended key usage serverAuth,
    path length 0, so it cannot create another authority);
  - carries a critical name constraint listing the AI hosts the tunnel can seal. A certificate it signs
    for any other name (a bank, a mail server) is rejected by the operating system and by OpenSSL, even
    if the key were stolen.

Leaf certificates are minted per host name when a connection needs one, live for a few days, share
one key that exists only in this process's memory, and are never written to disk for longer than it
takes OpenSSL to load them.

Trusting the root for the current user is a separate step done by a "trust store" object, so tests and
the Switch's sandbox can stand in for the operating system:

    macOS    security add-trusted-cert -r trustRoot -p ssl -k <login keychain> <root>   (password dialog)
    Windows  certutil -user -addstore Root <root>                                       (confirmation dialog)
    Linux    manual steps are printed

Nothing in this module runs at import time.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from ..config import home

KEY_FILE = "intercept-ca.key"
CERT_FILE = "intercept-ca.pem"
BUNDLE_FILE = "intercept-ca-bundle.pem"
EXTRA_FILE = "intercept-ca-extra.pem"
SUBJECT = "ExtraTunnel local tunnel (this device only)"
ORG = "ExtraTunnel"
ROOT_DAYS = 730
LEAF_DAYS = 3
LEAF_RENEW = 12 * 3600          # a cached leaf is replaced when it has less than this left
INSTALL_TIMEOUT = 180           # seconds the person has to answer the operating system's dialog


class CAError(RuntimeError):
    """The certificate could not be made, read, trusted or removed. Written for the person at the computer."""


def _x509():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    return x509, hashes, serialization, ec


def _now():
    return _dt.datetime.now(_dt.timezone.utc)


def _write(path, data, mode):
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


def constraint_names(patterns):
    """Host patterns -> the DNS subtrees a name constraint can express. '*.openai.azure.com' and
    'openai.azure.com' both become 'openai.azure.com' (a subtree covers the name and everything under it).
    A pattern with '*' inside a label is cut down to the part after the last wildcard label."""
    out = set()
    for pattern in patterns:
        labels = pattern.lower().strip(".").split(".")
        while labels and "*" in labels[0]:
            labels = labels[1:]
        if any("*" in label for label in labels):
            labels = labels[max(i for i, label in enumerate(labels) if "*" in label) + 1:]
        if len(labels) >= 2:
            out.add(".".join(labels))
    return sorted(out)


def covered(host, names):
    host = (host or "").lower().rstrip(".")
    return any(host == n or host.endswith("." + n) for n in names)


# ---------------------------------------------------------------------------- the authority
class Authority:
    """The root (loaded or created on first use) and a cache of TLS contexts, one per host name."""

    def __init__(self, folder=None):
        self.folder = Path(folder) if folder else home()
        self._lock = threading.RLock()
        self._root = None            # (key, cert)
        self._leaf_key = None
        self._contexts = {}          # host -> (ssl context, expires at)

    # --- paths -------------------------------------------------------------------
    @property
    def key_path(self):
        return self.folder / KEY_FILE

    @property
    def cert_path(self):
        return self.folder / CERT_FILE

    @property
    def bundle_path(self):
        return self.folder / BUNDLE_FILE

    @property
    def extra_path(self):
        return self.folder / EXTRA_FILE

    # --- the root ----------------------------------------------------------------
    def exists(self):
        return self.key_path.is_file() and self.cert_path.is_file()

    def load(self):
        """(key, certificate) or None. A root that has expired, or whose key is unreadable, counts as absent."""
        with self._lock:
            if self._root:
                return self._root
            if not self.exists():
                return None
            x509, _, serialization, _ = _x509()
            try:
                key = serialization.load_pem_private_key(self.key_path.read_bytes(), None)
                cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
            except (OSError, ValueError, TypeError) as exc:
                raise CAError("The ExtraTunnel certificate files in %s cannot be read (%s). Remove the certificate and "
                              "create it again." % (self.folder, exc))
            if cert.public_key().public_numbers() != key.public_key().public_numbers():
                raise CAError("The ExtraTunnel certificate and its key in %s do not belong together. Remove the "
                              "certificate and create it again." % self.folder)
            self._root = (key, cert)
            return self._root

    def create(self, names, days=ROOT_DAYS):
        """Make a new root limited to `names` (DNS subtrees). Replaces any root already on disk, so call
        this only when there is none or after the old one was removed from the trust store."""
        x509, hashes, serialization, ec = _x509()
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        names = sorted(set(names))
        if not names:
            raise CAError("The certificate needs at least one host name to be limited to.")
        with self._lock:
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SUBJECT),
                                 x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG)])
            now = _now()
            builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - _dt.timedelta(hours=1)).not_valid_after(now + _dt.timedelta(days=days))
                       .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                       .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                                    crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                       .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                       .add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName(n) for n in names],
                                                           excluded_subtrees=None), critical=True)
                       .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
            cert = builder.sign(key, hashes.SHA256())
            _write(self.key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()), 0o600)
            _write(self.cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o644)
            self._root, self._contexts = (key, cert), {}
        self.write_bundles()
        return cert

    def ensure(self, names):
        """The root, created if there is none (or it has expired). Returns (certificate, created now?)."""
        root = self.load()
        if root and root[1].not_valid_after_utc > _now() + _dt.timedelta(days=1):
            if not self.bundle_path.is_file() or not self.extra_path.is_file():
                self.write_bundles()
            return root[1], False
        return self.create(names), True

    def forget(self):
        """Delete the root and its key from disk. The bundle is rewritten without it rather than deleted, so a
        terminal that still has SSL_CERT_FILE pointing at it keeps working for ordinary hosts."""
        with self._lock:
            self._root, self._contexts, self._leaf_key = None, {}, None
            for path in (self.key_path, self.cert_path, self.extra_path):
                try:
                    path.unlink()
                except OSError:
                    pass
        try:
            self.write_bundles()
        except OSError:
            pass

    # --- facts ---------------------------------------------------------------------
    def names(self):
        """The DNS subtrees the root is limited to ([] when there is no root)."""
        x509, _, _, _ = _x509()
        root = self.load()
        if not root:
            return []
        try:
            ext = root[1].extensions.get_extension_for_class(x509.NameConstraints).value
        except x509.ExtensionNotFound:
            return []
        return sorted(n.value for n in (ext.permitted_subtrees or []) if isinstance(n, x509.DNSName))

    def covers(self, host):
        return covered(host, self.names())

    def fingerprints(self):
        _, hashes, serialization, _ = _x509()
        root = self.load()
        if not root:
            return None
        der = root[1].public_bytes(serialization.Encoding.DER)
        return {"sha256": hashlib.sha256(der).hexdigest().upper(), "sha1": hashlib.sha1(der).hexdigest().upper()}

    def info(self):
        """What the status shows about the root. Never includes the key."""
        try:
            root = self.load()
        except CAError as exc:
            return {"created": False, "error": str(exc), "path": str(self.cert_path), "key_path": str(self.key_path)}
        out = {"created": bool(root), "path": str(self.cert_path), "key_path": str(self.key_path),
               "bundle_path": str(self.bundle_path), "subject": SUBJECT}
        if root:
            fp = self.fingerprints()
            sha = fp["sha256"]
            out.update(fingerprint=":".join(sha[i:i + 2] for i in range(0, len(sha), 2)), sha1=fp["sha1"],
                       not_before=int(root[1].not_valid_before_utc.timestamp()),
                       expires=int(root[1].not_valid_after_utc.timestamp()),
                       expires_days=max(0, int((root[1].not_valid_after_utc - _now()).total_seconds() // 86400)),
                       limited_to=self.names(), key_mode="%o" % (os.stat(self.key_path).st_mode & 0o777))
        return out

    # --- leaves --------------------------------------------------------------------
    def _mint(self, host):
        x509, hashes, serialization, ec = _x509()
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        root = self.load()
        if not root:
            raise CAError("There is no ExtraTunnel certificate yet.")
        key, cert = root
        if self._leaf_key is None:
            self._leaf_key = ec.generate_private_key(ec.SECP256R1())
        try:
            alt = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            alt = x509.DNSName(host)
        now = _now()
        expires = min(now + _dt.timedelta(days=LEAF_DAYS), cert.not_valid_after_utc)
        leaf = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
                .issuer_name(cert.subject).public_key(self._leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - _dt.timedelta(hours=1)).not_valid_after(expires)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([alt]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
                .sign(key, hashes.SHA256()))
        pem = (leaf.public_bytes(serialization.Encoding.PEM)
               + self._leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        return pem, expires.timestamp()

    def context(self, host):
        """A server-side TLS context that presents a certificate for `host`. HTTP/1.1 only, so nothing
        behind it has to speak HTTP/2. Raises CAError if the root does not cover that name."""
        host = host.lower().rstrip(".")
        with self._lock:
            hit = self._contexts.get(host)
            if hit and hit[1] - time.time() > LEAF_RENEW:
                return hit[0]
            if not self.covers(host):
                raise CAError("The ExtraTunnel certificate on this computer is not valid for %s. Remove the certificate "
                              "and turn the switch on again to make one that is." % host)
            pem, expires = self._mint(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(["http/1.1"])
            # OpenSSL only loads a certificate from a file. It is written inside the private data folder,
            # readable by this user alone, and removed as soon as it is loaded.
            fd, tmp = tempfile.mkstemp(prefix=".leaf-", suffix=".pem", dir=str(self.folder))
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(pem)
                ctx.load_cert_chain(tmp)
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            if len(self._contexts) > 512:
                self._contexts.clear()
            self._contexts[host] = (ctx, expires)
            return ctx

    # --- bundles for command-line tools ----------------------------------------------
    def write_bundles(self, also=()):
        """Write the two files terminal tools are pointed at. `also` are files whose certificates must stay
        trusted too (what SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE or NODE_EXTRA_CA_CERTS named
        before the switch took them over, typically a company's own root)."""
        ours = self.cert_path.read_bytes() if self.cert_path.is_file() else b""
        extra = [_pem_blocks(_read(p)) for p in also if p and Path(p).resolve() not in (self.bundle_path.resolve(), self.extra_path.resolve())]
        seen, blocks = set(), []
        for block in system_roots() + [b for group in extra for b in group] + _pem_blocks(ours):
            digest = hashlib.sha256(block).digest()
            if digest not in seen:
                seen.add(digest)
                blocks.append(block)
        head = b"# Public certificate roots plus the ExtraTunnel root for this device. Written by ExtraTunnel; safe to delete while the switch is off.\n"
        _write(self.bundle_path, head + b"\n".join(blocks) + b"\n", 0o644)
        seen, blocks = set(), []
        for block in [b for group in extra for b in group] + _pem_blocks(ours):
            digest = hashlib.sha256(block).digest()
            if digest not in seen:
                seen.add(digest)
                blocks.append(block)
        if blocks:
            _write(self.extra_path, b"\n".join(blocks) + b"\n", 0o644)
        return self.bundle_path


def _read(path):
    try:
        return Path(path).read_bytes()
    except OSError:
        return b""


def _pem_blocks(data):
    out, cur = [], None
    for line in data.splitlines():
        line = line.strip()
        if line == b"-----BEGIN CERTIFICATE-----":
            cur = [line]
        elif line == b"-----END CERTIFICATE-----" and cur is not None:
            cur.append(line)
            out.append(b"\n".join(cur))
            cur = None
        elif cur is not None and line:
            cur.append(line)
    return out


def system_roots():
    """Public roots as PEM blocks: certifi's list (what httpx and requests use) plus the roots this
    operating system has, so a company root that is already trusted stays trusted. Read-only."""
    blocks = []
    try:
        import certifi
        blocks += _pem_blocks(_read(certifi.where()))
    except ImportError:
        pass
    if sys.platform == "darwin":
        for keychain in ("/System/Library/Keychains/SystemRootCertificates.keychain", "/Library/Keychains/System.keychain"):
            try:
                done = subprocess.run(["security", "find-certificate", "-a", "-p", keychain], capture_output=True, timeout=20)
                if done.returncode == 0:
                    blocks += _pem_blocks(done.stdout)
            except (OSError, subprocess.TimeoutExpired):
                pass
    elif sys.platform in ("win32", "cygwin"):
        try:
            for der, encoding, _trust in ssl.enum_certificates("ROOT"):
                if encoding == "x509_asn":
                    blocks += _pem_blocks(ssl.DER_cert_to_PEM_cert(der).encode())
        except (AttributeError, OSError):
            pass
    else:
        for path in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"):
            if os.path.isfile(path):
                blocks += _pem_blocks(_read(path))
                break
    return blocks


# ---------------------------------------------------------------------------- trusting the root
def _run(args, timeout=30):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise CAError("%s did not finish within %d seconds. If a password dialog was open, it was not answered." % (args[0], timeout))
    except OSError as exc:
        raise CAError("Could not run %s: %s" % (args[0], exc))


class MacTrust:
    """The current user's trust settings and login keychain. No administrator rights are used; macOS asks
    for the user's own password (or Touch ID) each time trust is added or removed. That dialog is the consent."""
    name = "macOS"
    manual = False

    def keychain(self):
        return os.path.expanduser("~/Library/Keychains/login.keychain-db")

    def plan_install(self, cert_path):
        return [["security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k", self.keychain(), str(cert_path)]]

    def plan_remove(self, cert_path, sha1):
        return [["security", "remove-trusted-cert", str(cert_path)],
                ["security", "delete-certificate", "-Z", sha1, self.keychain()]]

    def is_trusted(self, cert_path, sha1=None):
        """True when macOS accepts the root for TLS servers for this user. Read-only."""
        done = _run(["security", "verify-cert", "-c", str(cert_path), "-p", "ssl", "-l", "-L", "-q"], timeout=20)
        return done.returncode == 0

    def install(self, cert_path):
        done = _run(self.plan_install(cert_path)[0], timeout=INSTALL_TIMEOUT)
        if done.returncode != 0:
            text = (done.stderr or done.stdout or "").strip()
            if "cancel" in text.lower() or "authorization" in text.lower():
                raise CAError("The certificate was not trusted because the password dialog was cancelled. Nothing was changed.")
            raise CAError("macOS did not trust the certificate: %s" % (text[:300] or "security add-trusted-cert failed"))
        return ["The ExtraTunnel certificate is trusted for this user (login keychain, for TLS servers only)."]

    def remove(self, cert_path, sha1):
        problems = []
        if cert_path and os.path.isfile(str(cert_path)):
            done = _run(["security", "remove-trusted-cert", str(cert_path)], timeout=INSTALL_TIMEOUT)
            if done.returncode != 0 and self.is_trusted(cert_path):
                problems.append("macOS did not remove the trust setting: %s" % (done.stderr or done.stdout or "").strip()[:300])
        done = _run(["security", "delete-certificate", "-Z", sha1, self.keychain()])
        if done.returncode != 0 and "could not be found" not in (done.stderr or "").lower() and "unable to delete" not in (done.stderr or "").lower():
            problems.append("macOS did not delete the certificate from the login keychain: %s" % (done.stderr or "").strip()[:300])
        return problems

    def steps(self, cert_path):
        return ["Trust the ExtraTunnel certificate for your user (macOS asks for your password once):",
                "  security add-trusted-cert -r trustRoot -p ssl -k %s %s" % (self.keychain(), cert_path)]


class WindowsTrust:
    """The current user's Root store. Windows shows its own "install this certificate?" warning."""
    name = "Windows"
    manual = False

    def plan_install(self, cert_path):
        return [["certutil", "-user", "-addstore", "Root", str(cert_path)]]

    def plan_remove(self, cert_path, sha1):
        return [["certutil", "-user", "-delstore", "Root", sha1]]

    def is_trusted(self, cert_path, sha1=None):
        if not sha1:
            return False
        return _run(["certutil", "-user", "-verifystore", "Root", sha1], timeout=20).returncode == 0

    def install(self, cert_path):
        done = _run(self.plan_install(cert_path)[0], timeout=INSTALL_TIMEOUT)
        if done.returncode != 0:
            raise CAError("Windows did not add the certificate (it was refused or the dialog was cancelled): %s"
                          % (done.stdout or done.stderr or "").strip()[-300:])
        return ["The ExtraTunnel certificate is in your user's Trusted Root store."]

    def remove(self, cert_path, sha1):
        done = _run(self.plan_remove(cert_path, sha1)[0], timeout=INSTALL_TIMEOUT)
        return [] if done.returncode == 0 else ["Windows did not remove the certificate: %s" % (done.stdout or done.stderr or "").strip()[-300:]]

    def steps(self, cert_path):
        return ["Trust the ExtraTunnel certificate for your user (Windows asks you to confirm once):",
                "  certutil -user -addstore Root \"%s\"" % cert_path]


class ManualTrust:
    """Linux has no one trust store. Command-line tools get the bundle through the environment, which needs
    nothing installed; browsers and desktop apps need one of these steps done by hand."""
    name = "this system"
    manual = True

    def is_trusted(self, cert_path, sha1=None):
        return None      # cannot be told from here

    def plan_install(self, cert_path):
        return []

    def plan_remove(self, cert_path, sha1):
        return []

    def install(self, cert_path):
        return self.steps(cert_path)

    def remove(self, cert_path, sha1):
        return []

    def steps(self, cert_path):
        return ["ExtraTunnel cannot add a certificate to this system's trust store by itself. Command-line tools are "
                "covered through the environment. For browsers and desktop apps, do one of these once:",
                "  Debian/Ubuntu:  sudo cp %s /usr/local/share/ca-certificates/extratunnel.crt && sudo update-ca-certificates" % cert_path,
                "  Fedora/RHEL:    sudo cp %s /etc/pki/ca-trust/source/anchors/extratunnel.pem && sudo update-ca-trust" % cert_path,
                "  Chrome/Chromium (per user):  certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n ExtraTunnel -i %s" % cert_path,
                "To undo: delete that file and run the update command again, or  certutil -d sql:$HOME/.pki/nssdb -D -n ExtraTunnel"]


def trust_store(platform=None):
    platform = platform or sys.platform
    if platform == "darwin":
        return MacTrust()
    if platform in ("win32", "cygwin"):
        return WindowsTrust()
    return ManualTrust()


def status(authority, trust):
    """The `certificate` object of the Switch's status."""
    info = authority.info()
    info["store"] = trust.name
    info["trusted"] = False
    if info.get("created"):
        try:
            info["trusted"] = trust.is_trusted(authority.cert_path, info.get("sha1"))
        except CAError as exc:
            info["trusted"], info["error"] = None, str(exc)
    if info["trusted"] is True:
        info["state"], info["sentence"] = "on", ("This computer trusts the ExtraTunnel certificate for your user. It is limited to "
                                                 "%d AI host names and expires in %d days." % (len(info.get("limited_to") or []), info.get("expires_days", 0)))
    elif info["trusted"] is None and info.get("created"):
        info["state"], info["sentence"] = "needs you", ("The certificate exists. Command-line tools get it through the environment. "
                                                         "Whether browsers and desktop apps trust it cannot be checked on this system.")
        info["steps"] = trust.steps(authority.cert_path)
    else:
        info["state"] = "needs you"
        info["sentence"] = ("The ExtraTunnel certificate %s. Until this computer trusts it, apps refuse the tunnel's "
                            "answer and their AI calls fail (nothing leaves unsealed). Turning the switch on installs it; "
                            "the operating system asks for your password once." % ("is not trusted yet" if info.get("created") else "has not been created yet"))
        info["steps"] = trust.steps(authority.cert_path)
    return info
