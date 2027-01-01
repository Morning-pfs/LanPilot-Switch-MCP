"""Untrusted IPv4 hints. No credential exchange, DNS, redirects or port scanning."""

import ctypes
import ipaddress
import re
import secrets
import select
import socket
import struct
import subprocess
import threading
import time
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from pathlib import Path

import psutil
import win32api

PORT = 18766
MAGIC = b"LPS\x01"
SIZE = 128
HEADER = struct.Struct("!4s16s16sHB")
LAN = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


# Winsock ws2ipdef.h (not exposed by CPython on Windows).
IP_IFLIST, IP_ADD_IFLIST, IP_UNICAST_IF = 28, 29, 31


class InterfaceRow(ctypes.Structure):
    """MIB_IF_ROW2 from netioapi.h. Only the first fields are inspected."""

    _fields_ = [
        ("luid", ctypes.c_uint64),
        ("index", ctypes.c_uint32),
        ("guid", ctypes.c_uint32 * 4),
        ("alias", ctypes.c_wchar * 257),
        ("description", ctypes.c_wchar * 257),
        ("length", ctypes.c_uint32),
        ("addresses", ctypes.c_ubyte * 64),
        ("mtu", ctypes.c_uint32),
        ("kind", ctypes.c_uint32),
        ("tunnel", ctypes.c_uint32),
        ("media", ctypes.c_uint32 * 2),
        ("access", ctypes.c_uint32),
        ("direction", ctypes.c_uint32),
        ("flags", ctypes.c_ubyte),
        ("status", ctypes.c_uint32),
        ("admin", ctypes.c_uint32),
        ("connected", ctypes.c_uint32),
        ("network", ctypes.c_uint32 * 4),
        ("connection", ctypes.c_uint32),
        ("statistics", ctypes.c_uint64 * 20),
    ]


def lan_index(name):
    api = ctypes.WinDLL("iphlpapi")
    row = InterfaceRow()
    if api.ConvertInterfaceAliasToLuid(name, ctypes.byref(row)) or api.GetIfEntry2(ctypes.byref(row)):
        return None
    # IF_TYPE_ETHERNET_CSMACD or IF_TYPE_IEEE80211, hardware, up, not a tunnel.
    if row.kind in (6, 71) and row.flags & 1 and row.status == 1 and not row.tunnel:
        return row.index
    return None


class Adapter(ipaddress.IPv4Interface):
    def __init__(self, address, index):
        super().__init__(address)
        self.index = index


def interfaces(host="0.0.0.0"):
    stats = psutil.net_if_stats()
    results = []
    for name, addresses in psutil.net_if_addrs().items():
        if (
            name not in stats
            or not stats[name].isup
            or re.search(
                r"virtual|vethernet|vpn|wireguard|tailscale|zerotier|loopback|vmware|docker|tap-|tunnel",
                name,
                re.I,
            )
        ):
            continue
        index = lan_index(name)
        if not index:
            continue
        for row in addresses:
            if (
                row.family != socket.AF_INET
                or not row.netmask
                or getattr(row, "ptp", None)
                or host not in ("0.0.0.0", row.address)
            ):
                continue
            with suppress(ValueError):
                adapter = Adapter((row.address, row.netmask), index)
                if adapter.network.prefixlen <= 30 and any(adapter.network.subnet_of(net) for net in LAN):
                    results.append(adapter)
    return results[:16]


def local(address, adapters):
    ip = ipaddress.IPv4Address(address)
    return any(
        ip in a.network and ip not in (a.ip, a.network.network_address, a.network.broadcast_address)
        for a in adapters
    )


def display_name(settings):
    alias = settings.get("discovery_name")
    if isinstance(alias, str) and alias.isprintable() and alias.strip() and len(alias) <= 32:
        return alias.strip()
    return "LanPilot"


def probe(nonce):
    return (MAGIC + nonce).ljust(SIZE, b"\x00")


def reply(packet, port, session, display):
    if len(packet) != SIZE or packet != probe(packet[4:20]):
        return None
    name = display.encode("utf8")[: SIZE - HEADER.size].decode("utf8", "ignore")
    return HEADER.pack(MAGIC, packet[4:20], session, port, 1) + name.encode("utf8")


@dataclass(frozen=True)
class Candidate:
    host: str
    address: str
    port: int
    session: bytes


def candidate(packet, source, nonce, adapter):
    ip, port = source
    if port != PORT or not HEADER.size < len(packet) <= SIZE or not local(ip, [adapter]):
        return None
    magic, echo, session, tcp, active = HEADER.unpack_from(packet)
    if magic != MAGIC or echo != nonce or not tcp or active != 1:
        return None
    try:
        name = packet[HEADER.size :].decode("utf8")
    except UnicodeError:
        return None
    if not name.isprintable() or not name.strip():
        return None
    return Candidate(name, ip, tcp, session)


def private_indices():
    powershell = Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"
    script = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath=[Environment]::SystemDirectory+'\WindowsPowerShell\v1.0\Modules'
Get-NetConnectionProfile | Where-Object { [string]$_.NetworkCategory -eq 'Private' } | ForEach-Object { $_.InterfaceIndex }
"""
    try:
        result = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
            timeout=4,
            check=True,
            capture_output=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return {int(s) for s in result.stdout.splitlines()}
    except (ValueError, OSError, subprocess.SubprocessError):
        return set()


def scan():
    nonce = secrets.token_bytes(16)
    found = {}
    with ExitStack() as resources:
        sockets = {}
        private = private_indices()
        for adapter in interfaces():
            if adapter.index not in private:
                continue
            with suppress(OSError):
                sock = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.setblocking(False)
                sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", adapter.index))
                sock.bind((str(adapter.ip), 0))
                sockets[sock] = adapter
        deadline = time.monotonic() + 1.4
        next_send = 0
        while sockets and time.monotonic() < deadline and len(found) < 32:
            if time.monotonic() >= next_send:
                for sock, adapter in sockets.items():
                    with suppress(OSError):
                        sock.sendto(probe(nonce), (str(adapter.network.broadcast_address), PORT))
                next_send = time.monotonic() + 0.75
            for sock in select.select(list(sockets), [], [], 0.12)[0]:
                with suppress(OSError):
                    data, peer = sock.recvfrom(SIZE + 1)
                    item = candidate(data, peer, nonce, sockets[sock])
                    if item and len(found) < 32:
                        found[item.address, item.port] = item
    return list(found.values())


class Listener:
    def __init__(self, state, window, port, adapters, *, bind=("", PORT)):
        self.state = state
        self.window = window
        self.port = port
        self.adapters = adapters
        self.display = display_name(state.cfg)
        self.hits = {}
        self.total = self.reset = 0
        self.closed = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.sock.setsockopt(socket.IPPROTO_IP, IP_IFLIST, 1)
            for index in {a.index for a in adapters}:
                self.sock.setsockopt(socket.IPPROTO_IP, IP_ADD_IFLIST, index)
            self.sock.settimeout(0.2)
            self.sock.bind(bind)
        except Exception:
            self.sock.close()
            raise

    def respond(self, packet, peer):
        ip, source = peer
        if source < 1024 or not self.state.allowed(ip) or not local(ip, self.adapters):
            return None
        now = time.monotonic()
        if now >= self.reset:
            self.total = 0
            self.hits.clear()
            self.reset = now + 1
        if self.total >= 32 or self.hits.get(ip, 0) >= 4:
            return None
        self.total += 1
        self.hits[ip] = self.hits.get(ip, 0) + 1
        with self.state.lock:
            if (
                self.state.pairing is not self.window
                or self.window.expired()
                or self.state.paused
                or self.state.closing
            ):
                return None
            return reply(packet, self.port, self.window.session, self.display)

    def run(self):
        try:
            while not self.closed.is_set():
                try:
                    data, peer = self.sock.recvfrom(SIZE + 1)
                    if result := self.respond(data, peer):
                        # Never let the default route choose a VPN for the reply.
                        matches = {a.index for a in self.adapters if local(peer[0], [a])}
                        if len(matches) == 1:
                            self.sock.setsockopt(
                                socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", matches.pop())
                            )
                            self.sock.sendto(result, peer)
                except (TimeoutError, ConnectionResetError):
                    pass
                except OSError as exc:
                    if getattr(exc, "winerror", None) != 10040:
                        break
                with self.state.lock:
                    if self.window.expired():
                        break
        finally:
            self.stop()

    def stop(self):
        self.closed.set()
        self.sock.close()


def listen(service, window):
    adapters = [a for a in interfaces(service.host) if str(a.ip) in service.bound_addresses]
    if not adapters:
        return False
    state = service.state
    listener = Listener(state, window, service.port, adapters)
    with state.lock:
        if state.pairing is not window:
            listener.stop()
            return False
        window.listener = listener
    threading.Thread(target=listener.run, daemon=True, name="LanPilot discovery").start()
    return True
