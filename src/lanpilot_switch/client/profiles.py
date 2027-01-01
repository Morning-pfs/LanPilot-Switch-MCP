"""CurrentUser credential store and unique host selection for all A-side operations."""

import base64
import hashlib
import ipaddress
import os
import re
import secrets
import unicodedata
from dataclasses import dataclass, field

import httpx
import win32crypt

from lanpilot_switch import pairing as protocol
from lanpilot_switch import storage
from lanpilot_switch.tls import options


def alias(name):
    if not isinstance(name, str) or name in (".", "..") or not re.fullmatch(r"[\w.-]{1,64}", name):
        raise ValueError("Invalid alias")
    return name


def pairing(name, url, token):
    alias(name)
    if not isinstance(url, str) or any(c.isspace() or c == "\\" for c in url):
        raise ValueError("Invalid URL")
    try:
        uri = httpx.URL(url)
    except httpx.InvalidURL as exc:
        raise ValueError("Invalid URL") from exc
    if (
        uri.scheme not in ("http", "https")
        or not uri.host
        or ":" in uri.host
        or uri.userinfo
        or uri.path != "/"
        or uri.query
        or uri.fragment
        or (uri.port is not None and not 1 <= uri.port <= 65535)
    ):
        raise ValueError("Use a bare HTTP(S) origin")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{32,512}", token):
        raise ValueError("Invalid token")
    if uri.scheme == "http":
        options(uri, None)
    return name, str(uri).rstrip("/"), token


def key(name):
    return unicodedata.normalize("NFKC", alias(name)).casefold()


def _entropy(profile):
    ident = profile.get("host_id")
    if not isinstance(ident, str) or not re.fullmatch("[0-9a-f]{32}", ident):
        raise ValueError("Invalid host ID")
    pin = profile.get("certificate") or ""
    return hashlib.sha256(("LanPilot Switch/client/" + ident + "/" + pin).encode("ascii")).digest()


def protect(profile, token):
    # CRYPTPROTECT_UI_FORBIDDEN only. Never set CRYPTPROTECT_LOCAL_MACHINE.
    encrypted = win32crypt.CryptProtectData(token.encode("ascii"), None, _entropy(profile), None, None, 1)
    profile["token_dpapi"] = base64.b64encode(encrypted).decode("ascii")
    if unlock(profile) != token:
        raise ValueError("Cannot verify protected credential")


def unlock(profile):
    try:
        if "token" in profile:
            raise ValueError
        blob = base64.b64decode(profile["token_dpapi"], validate=True)
        return win32crypt.CryptUnprotectData(blob, _entropy(profile), None, None, 1)[1].decode("ascii")
    except Exception:
        raise ValueError("Cannot decrypt credential. Pair again as the original Windows user.") from None


def validate(hosts):
    selectors = set()
    for name, profile in hosts.items():
        _entropy(profile)
        for value in (key(name), profile["host_id"]):
            if value in selectors:
                raise ValueError("Ambiguous host selector")
            selectors.add(value)


def settings(path):
    raw = storage.snapshot(path)
    data = storage.parse(raw) if raw is not None else {}
    hosts = data.get("hosts", {})
    if "mcpServers" in data or "token" in data or not isinstance(hosts, dict):
        raise ValueError("Unexpected client file")
    dirty = False
    for name, profile in hosts.items():
        if not isinstance(profile, dict):
            raise ValueError("Invalid host profile")
        if "token" in profile:
            if "token_dpapi" in profile or "host_id" in profile:
                raise ValueError("Mixed credentials")
            token = profile.pop("token")
            if not isinstance(token, str) or not re.fullmatch(r"[!-~]{32,512}", token):
                raise ValueError("Invalid legacy credential")
            profile["host_id"] = secrets.token_hex(16)
            protect(profile, token)
            dirty = True
    validate(hosts)
    if dirty:
        # One compare-and-swap for the entire file, no plaintext backup or temporary.
        storage.commit(path, data, raw)
        return settings(path)
    return raw, data


def choose(hosts, host):
    if host is None and len(hosts) == 1:
        return next(iter(hosts))
    if not host:
        raise ValueError("Specify host explicitly. Use remote_list_hosts to select a device.")
    value = key(host)
    matches = [name for name, p in hosts.items() if value in (key(name), p["host_id"])]
    if len(matches) != 1:
        raise ValueError("Unknown or ambiguous host")
    return matches[0]


def public_alias(name, profile):
    # Never substitute an address or an Agent-provided hostname for a label.
    normalized = key(name)
    if re.search(r"(?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9_-]{32,}", normalized):
        return profile["host_id"]
    return name


@dataclass(frozen=True)
class Target:
    host_id: str
    url: str
    token: str = field(repr=False)
    certificate: str | None = field(default=None, repr=False)
    overlay_url: str | None = None
    external: bool = False


def from_profile(name, p):
    from lanpilot_switch.overlay import tunnel_ip

    _, url, token = pairing(name, p.get("url"), unlock(p))
    cert = p.get("certificate")
    if (p.get("require_pin") or url.startswith("https:")) and not cert:
        raise ValueError("Agent certificate missing")
    if cert:
        ipaddress.IPv4Address(httpx.URL(url).host)
    other = p.get("overlay_url")
    if other is not None:
        _, other, _ = pairing(name, other, token)
        addr = httpx.URL(other)
        tunnel_ip(addr.host)
        if (
            not cert
            or addr.scheme != "https"
            or not protocol.usable(token)
            or addr.host == httpx.URL(url).host
        ):
            raise ValueError("Invalid overlay profile")
    return Target(p["host_id"], url, token, cert, other)


def resolve(host, config):
    _, data = settings(config)
    hosts = data.get("hosts", {})
    if hosts:
        name = choose(hosts, host)
        if "LANPILOT_URL" in os.environ or "LANPILOT_TOKEN" in os.environ:
            raise ValueError("Use a separate empty config for environment credentials")
        return from_profile(name, hosts[name]), data.get("client")
    if host is not None:
        raise ValueError("Unknown host")
    _, url, token = pairing("external", os.getenv("LANPILOT_URL"), os.getenv("LANPILOT_TOKEN"))
    ident = hashlib.sha256(url.encode("utf8")).hexdigest()[:32]
    return Target(ident, url, token, external=True), None
