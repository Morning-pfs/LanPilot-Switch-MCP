"""Single-attempt PAKE client. Never send a stored credential during bootstrap."""

import base64
import ipaddress
import secrets
import socket
import ssl
import time

import httpx

from lanpilot_switch import pairing as protocol
from lanpilot_switch.tls import NAME, options

PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/32")))


def origin(address, port):
    ip = ipaddress.IPv4Address(address)
    if not any(ip in net for net in PRIVATE) or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError
    return f"https://{ip}:{port}"


def request(http, route, length, body=None):
    with http.stream("GET" if body is None else "POST", route, content=body) as result:
        if result.status_code != 200 or result.headers.get("content-length") != str(length):
            raise ValueError
        payload = b"".join(result.iter_raw())
        if len(payload) != length:
            raise ValueError
        return payload


def exchange(http, code, certificate, expected=None):
    session = request(http, "session", protocol.SID)
    if expected is not None and session != expected:
        raise ValueError
    # A holds a one-use OPAQUE server record for the typed PIN. No
    # registration data leaves A. B checks KE2 before returning KE3.
    nonce = secrets.token_bytes(protocol.SID)
    reply = request(http, "start", protocol.SID + protocol.KE1, session + nonce)
    ticket, first = reply[: protocol.SID], reply[protocol.SID :]
    identity = protocol.context(session, certificate) + nonce + ticket
    setup, record = protocol.register(code, identity)
    server = protocol.opaque.server_login_start(setup, record, first, identity)
    second = server.get_message()
    result = request(
        http, "finish", protocol.KE3 + protocol.NONCE + protocol.TOKEN + 16, session + ticket + second
    )
    last, encrypted = result[: protocol.KE3], result[protocol.KE3 :]
    auth = protocol.opaque.server_login_finish(server.get_state(), last)
    return protocol.unseal(auth.get_session_key(), identity + first + second + last, encrypted)


def observe(address, port, timeout=3):
    # Bootstrap only. No HTTP bytes, PIN or bearer cross this socket. Require
    # the same TLS version and service name as all authenticated connections.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    deadline = time.monotonic() + timeout
    with socket.create_connection((address, port), timeout=timeout) as sock:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        with context.wrap_socket(sock, server_hostname=NAME) as candidate:
            return base64.b64encode(candidate.getpeercert(binary_form=True)).decode("ascii")


def pair(address, port, code, expected=None):
    code = protocol.normalize(code)
    url = origin(address, port)
    cert = observe(address, port)
    with httpx.Client(
        base_url=url + "/v1/pair/",
        trust_env=False,
        follow_redirects=False,
        timeout=5,
        **options(httpx.URL(url), cert),
    ) as client:
        token = exchange(client, code, cert, expected)
    return url, token, cert
