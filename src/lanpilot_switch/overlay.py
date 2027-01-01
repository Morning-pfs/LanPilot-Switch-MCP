"""Local-only IPv4 tunnel selection. An adapter name alone is never proof of its type."""

import ctypes
import ipaddress
import re
import socket
from dataclasses import dataclass

import psutil

from . import discovery

RANGES = (*discovery.LAN, ipaddress.IPv4Network("100.64.0.0/10"))


def tunnel_ip(value):
    if not isinstance(value, str):
        raise ValueError("Expected a tunnel IPv4 address")
    ip = ipaddress.IPv4Address(value)
    if str(ip) != value or not any(
        ip in net and ip not in (net.network_address, net.broadcast_address) for net in RANGES
    ):
        raise ValueError("Expected a single private unicast address")
    return value


def exact_alias(value):
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 256
        or value != value.strip()
        or not value.isprintable()
        or re.search(r"[*?\[\]\x60,;|\\/\"']", value)
        or value.casefold() in {"any", "all", "*"}
    ):
        raise ValueError("Expected an exact interface alias")
    return value


@dataclass(frozen=True)
class Tunnel:
    platform: str
    alias: str
    local: str
    index: int
    prefix: int

    def __str__(self):
        return f"{self.platform}  ·  {self.alias}  ·  {self.local}"


@dataclass(frozen=True)
class Link:
    alias: str
    local: str
    peer: str

    def __post_init__(self):
        exact_alias(self.alias)
        if tunnel_ip(self.local) == tunnel_ip(self.peer):
            raise ValueError("Peer must differ from local address")

    def check(self):
        matches = [a for a in tunnels() if a.local == self.local]
        if len(matches) != 1 or matches[0].alias != self.alias:
            raise ValueError("Tunnel has changed")
        tunnel = matches[0]
        network = ipaddress.IPv4Network((self.local, tunnel.prefix), strict=False)
        if network.prefixlen <= 30 and ipaddress.IPv4Address(self.peer) in (
            network.network_address,
            network.broadcast_address,
        ):
            raise ValueError("Not a unicast peer")
        addresses = psutil.net_if_addrs()
        owners = [name for name, rows in addresses.items() for a in rows if a.address == self.local]
        if owners != [self.alias]:
            raise ValueError("Tunnel address must belong exclusively to the selected adapter")
        if any(self.peer == a.address for rows in addresses.values() for a in rows):
            raise ValueError("Peer cannot be local")
        if any(
            ipaddress.IPv4Address(ip) in a.network
            for a in discovery.interfaces()
            for ip in (self.local, self.peer)
        ):
            raise ValueError("Ambiguous physical and tunnel addresses")
        return tunnel.index


def platform_for(row):
    if row.status != 1 or row.flags & 1 or not row.index:
        return None
    description = row.description.casefold()
    for platform in ("Tailscale", "ZeroTier", "WireGuard"):
        if platform.lower() in description:
            return platform
    if "wintun" in description:
        return "Wintun"
    return None


def tunnels():
    api = ctypes.WinDLL("iphlpapi")
    results = []
    for name, addresses in psutil.net_if_addrs().items():
        row = discovery.InterfaceRow()
        if api.ConvertInterfaceAliasToLuid(name, ctypes.byref(row)) or api.GetIfEntry2(ctypes.byref(row)):
            continue
        platform = platform_for(row)
        if not platform or name != row.alias:
            continue
        for addr in addresses:
            if addr.family != socket.AF_INET or not addr.netmask:
                continue
            try:
                network = ipaddress.IPv4Network((addr.address, addr.netmask), strict=False)
                if network.prefixlen <= 30 and ipaddress.IPv4Address(addr.address) in (
                    network.network_address,
                    network.broadcast_address,
                ):
                    continue
                results.append(
                    Tunnel(platform, exact_alias(name), tunnel_ip(addr.address), row.index, network.prefixlen)
                )
            except ValueError:
                continue
    return results
