"""A creates an ephemeral OPAQUE registration locally. Only KE1, KE2 and KE3 go over TLS.

Bind the locally observed TLS identity to both the password input and
the authenticated envelope for the long-term credential.
"""

import base64
import hashlib
import re
import secrets

import opaque_ke_py as opaque
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DOMAIN = b"LanPilot/v1/OPAQUE/B-agent-client/A-setup-server"
SID, KE1, KE2, KE3 = 16, 96, 320, 64
NONCE = 12
TOKEN = 43


def normalize(code):
    digits = "".join(code.split())
    if not re.fullmatch("[0-9]{6}", digits):
        raise ValueError
    return digits


def context(session, certificate):
    if len(session) != SID:
        raise ValueError
    return DOMAIN + session + hashlib.sha256(base64.b64decode(certificate, validate=True)).digest()


def register(code, identity):
    setup = opaque.server_setup()
    password = identity + normalize(code).encode("ascii")
    request = opaque.client_registration_start(password)
    reply = opaque.server_registration_start(setup, request.get_message(), identity)
    upload = opaque.client_registration_finish(password, request.get_state(), reply.get_message())
    record = opaque.server_registration_finish(upload.get_message()).get_password_file()
    return setup, record


def envelope(key, transcript):
    # All fields after the fixed domain have protocol-defined fixed lengths.
    digest = hashlib.sha256(transcript).digest()
    secret = HKDF(hashes.SHA256(), 32, digest, DOMAIN + b"/token/B-to-A").derive(key)
    return AESGCM(secret)


def usable(token):
    return (
        bool(re.fullmatch(r"[A-Za-z0-9_-]{43}", token))
        and base64.urlsafe_b64encode(base64.urlsafe_b64decode(token + "=")).decode("ascii").rstrip("=")
        == token
    )


def seal(key, transcript, token):
    if not usable(token):
        raise ValueError
    nonce = secrets.token_bytes(NONCE)
    return nonce + envelope(key, transcript).encrypt(nonce, token.encode("ascii"), transcript)


def unseal(key, transcript, data):
    token = envelope(key, transcript).decrypt(data[:NONCE], data[NONCE:], transcript)
    text = token.decode("ascii")
    if not usable(text):
        raise ValueError
    return text


def self_check():
    """Offline native-extension and AEAD smoke check. No settings or sockets."""
    identity = DOMAIN + secrets.token_bytes(3 * SID + 32)
    code = f"{secrets.randbelow(1000000):06d}"
    setup, record = register(code, identity)
    password = identity + code.encode()
    client = opaque.client_login_start(password)
    server = opaque.server_login_start(setup, record, client.get_message(), identity)
    a = opaque.client_login_finish(password, client.get_state(), server.get_message())
    b = opaque.server_login_finish(server.get_state(), a.get_message())
    transcript = identity + client.get_message() + server.get_message() + a.get_message()
    token = secrets.token_urlsafe(32)
    data = seal(a.get_session_key(), transcript, token)
    return 0 if unseal(b.get_session_key(), transcript, data) == token else 1
