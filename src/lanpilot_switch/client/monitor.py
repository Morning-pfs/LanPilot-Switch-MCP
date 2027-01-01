"""Cancellable read-only probes. Each task owns a fresh pinned TLS socket and an absolute deadline."""

import http.client
import json
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress

import httpx

from lanpilot_switch.storage import config_path
from lanpilot_switch.tls import NAME, certificate_context

from .profiles import from_profile, public_alias, settings

TIMEOUT = 1.6


def abort(sock):
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)
    sock.close()


class Monitor:
    def __init__(self):
        self.lock = threading.Lock()
        self.closed = False
        self.sockets = set()
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="LanPilot status")

    def close(self):
        with self.lock:
            self.closed = True
            for sock in self.sockets:
                abort(sock)
        self.pool.shutdown(wait=True, cancel_futures=True)

    def submit(self, data):
        return {
            name: self.pool.submit(self.check, name, profile, name == data.get("default_host"))
            for name, profile in data.get("hosts", {}).items()
        }

    def check(self, name, profile, default):
        status = "offline"
        read_only = None
        try:
            target = from_profile(name, profile)
            context = certificate_context(target.certificate)
            for url in filter(None, (target.url, target.overlay_url)):
                if self.closed:
                    break
                try:
                    status, read_only = self.request(context, httpx.URL(url), target.token)
                    if status != "error":
                        break
                except ssl.SSLError:
                    status = "error"
                except (OSError, http.client.HTTPException):
                    continue
        except Exception:
            status = "error"
        return dict(
            host_id=profile["host_id"],
            alias=public_alias(name, profile),
            is_default=default,
            status=status,
            read_only=read_only,
            has_overlay=bool(profile.get("overlay_url")),
        )

    def request(self, context, uri, token):
        if uri.scheme != "https":
            raise ValueError
        # PinnedSocket.do_handshake checks the leaf before even the first header.
        with (
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw,
            context.wrap_socket(raw, server_hostname=NAME, do_handshake_on_connect=False) as sock,
        ):
            sock.settimeout(TIMEOUT)
            with self.lock:
                if self.closed:
                    raise InterruptedError
                self.sockets.add(sock)
            deadline = threading.Timer(TIMEOUT, abort, (sock,))
            deadline.start()
            try:
                sock.connect((uri.host, uri.port or 443))
                sock.do_handshake()
                sock.sendall(
                    (
                        f"GET /v1/status HTTP/1.1\r\nHost: {NAME}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii")
                )
                with http.client.HTTPResponse(sock) as response:
                    response.begin()
                    if response.status != 200 or not response.length or response.length > 512:
                        return "error", None
                    result = json.loads(response.read(513))
                    if any(type(result[key]) is not bool for key in ("paused", "busy")) or (
                        "read_only" in result and type(result["read_only"]) is not bool
                    ):
                        return "error", None
                    status = "paused" if result["paused"] else "busy" if result["busy"] else "online"
                    return status, result.get("read_only")
            finally:
                deadline.cancel()
                deadline.join()
                with self.lock:
                    self.sockets.discard(sock)


def list_hosts():
    _, data = settings(config_path("client"))
    monitor = Monitor()
    try:
        # The local Setup panel uses the additional flag. Keep the MCP projection minimal.
        fields = ("host_id", "alias", "is_default", "status", "has_overlay")
        return [
            {key: item[key] for key in fields}
            for item in (job.result() for job in monitor.submit(data).values())
        ]
    finally:
        monitor.close()
