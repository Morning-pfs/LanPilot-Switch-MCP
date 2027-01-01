"""Keep the TLS key under the same file guards as the Agent configuration."""

import base64
import hashlib
import os
import re
import secrets
import ssl
import stat
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

import psutil
import win32crypt
import win32file
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from lanpilot_switch.storage import restrict_path_to_user, restrict_to_user
from lanpilot_switch.tls import NAME


def create():
    private = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, NAME)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(private, hashes.SHA256())
    )
    raw = private.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return {
        "certificate": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii"),
        "private": base64.b64encode(win32crypt.CryptProtectData(raw, None, None, None, None, 1)).decode(
            "ascii"
        ),
    }


def key_folder():
    # Keep TLS scratch data out of portable, synced and roaming config paths.
    base = Path(os.environ["LOCALAPPDATA"])
    if (
        not base.is_absolute()
        or base.drive.startswith("\\\\")
        or ".." in base.parts
        or win32file.GetDriveType(base.anchor) != win32file.DRIVE_FIXED
    ):
        raise ValueError("Expected a local user data directory")
    folder = base / "LanPilot Switch" / "TLS"
    for part in (*reversed(folder.parents), folder):
        if not part.exists():
            part.mkdir(exist_ok=True)
        if part.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Unexpected link in TLS directory")
    restrict_path_to_user(folder)
    return folder


def temporary_prefix(cert):
    return ".lanpilot-tls-" + hashlib.sha256(cert.encode("ascii")).hexdigest()[:24] + "-"


def cleanup_stale(folder, cert):
    # Only remove an encrypted, matching public certificate/key bundle left
    # by a terminated instance. Never follow links or touch another profile.
    prefix = temporary_prefix(cert)
    expected = ssl.DER_cert_to_PEM_cert(base64.b64decode(cert, validate=True)).encode()
    for path in folder.glob(prefix + "*"):
        match = re.fullmatch(re.escape(prefix) + r"([0-9]{1,10})-[a-z0-9_]{8}", path.name)
        if not match or int(match[1]) > 0x7FFFFFFF or psutil.pid_exists(int(match[1])):
            continue
        with suppress(OSError):
            meta = path.lstat()
            if (
                meta.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or meta.st_nlink != 1
                or meta.st_size > 8192
                or not path.is_file()
            ):
                continue
            payload = path.read_bytes()
            if payload.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") and payload.endswith(expected):
                path.unlink()


def configure(config, state):
    with state.settings_lock:
        if "tls" not in state.cfg:
            updated = dict(state.cfg, tls=create())
            state.save_settings(updated)
            state.cfg = updated
        record = state.cfg["tls"]
    cert = record["certificate"]
    raw = win32crypt.CryptUnprotectData(
        base64.b64decode(record["private"], validate=True), None, None, None, 1
    )[1]
    private = serialization.load_der_private_key(raw, None)
    password = secrets.token_hex(32)
    # CPython SSL accepts a certificate chain only by path. Encrypt the temporary
    # key with a memory-only password and remove the file before listening.
    folder = key_folder()
    cleanup_stale(folder, cert)
    prefix = temporary_prefix(cert) + str(os.getpid()) + "-"
    file = NamedTemporaryFile(dir=folder, prefix=prefix, delete=False)
    try:
        os.set_inheritable(file.fileno(), False)
        restrict_to_user(file)
        file.write(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password.encode()),
            )
        )
        file.write(ssl.DER_cert_to_PEM_cert(base64.b64decode(cert, validate=True)).encode())
        file.close()
        config.ssl_certfile = file.name
        config.ssl_keyfile_password = password
        config.load()
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
    finally:
        config.ssl_keyfile_password = None
        file.close()
        Path(file.name).unlink(missing_ok=True)
    return cert
