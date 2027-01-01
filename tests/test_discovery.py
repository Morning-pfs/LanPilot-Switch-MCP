"""Simulated adapters and isolated loopback only. Never modify firewall rules or send LAN traffic."""

import ipaddress
import secrets
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock

from lanpilot_switch import discovery as udp
from lanpilot_switch.agent import identity


def test_network_boundaries(monkeypatch):
    def row(address):
        return SimpleNamespace(address=address, netmask="255.255.255.0", family=socket.AF_INET)

    adapters = {
        "Ethernet": [row("10.0.1.1")],
        "Wi-Fi": [row("10.0.2.1")],
        "Ethernet 2": [row("10.0.3.1")],
        "renamed": [row("10.0.5.1")],
        "VirtualBox": [row("10.0.4.1")],
        "other": [row("127.0.0.1"), row("169.254.1.1"), row("192.0.2.5")],
    }
    monkeypatch.setattr(udp.psutil, "net_if_addrs", lambda: adapters)
    monkeypatch.setattr(udp, "lan_index", lambda name: None if name == "renamed" else 2)
    monkeypatch.setattr(
        udp.psutil, "net_if_stats", lambda: {k: SimpleNamespace(isup=k != "Ethernet 2") for k in adapters}
    )
    assert len(udp.interfaces()) == 2
    (adapter,) = udp.interfaces("10.0.2.1")
    assert udp.local("10.0.2.2", [adapter])
    for ip in ("10.0.2.1", "10.0.2.0", "10.0.2.255", "127.0.0.1", "10.0.3.2", "224.0.0.1"):
        assert not udp.local(ip, [adapter])


def test_discovery_lifetime_and_bounds(state, monkeypatch):
    window = state.open_pairing(identity.create()["certificate"])
    sock = MagicMock()
    monkeypatch.setattr(udp.socket, "socket", lambda *args: sock)
    monkeypatch.setattr(udp.socket, "gethostname", lambda: "Demo")
    adapter = udp.Adapter("10.0.0.1/24", 2)
    listener = window.listener = udp.Listener(state, window, 18765, [adapter])
    sock.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    sock.setsockopt.assert_any_call(socket.IPPROTO_IP, udp.IP_IFLIST, 1)
    sock.setsockopt.assert_any_call(socket.IPPROTO_IP, udp.IP_ADD_IFLIST, 2)
    sock.bind.assert_called_once_with(("", udp.PORT))
    nonce = secrets.token_bytes(16)
    packet = udp.probe(nonce)
    source = ("10.0.0.2", 51000)
    for invalid in [packet[:-1], packet + b"x", b"x" + packet[1:], packet[:-1] + b"x"]:
        assert listener.respond(invalid, ("10.0.0.3", 51000)) is None
    assert listener.respond(packet, ("10.0.1.3", 51000)) is None
    assert listener.respond(packet, ("10.0.0.2", 53)) is None
    before = state.nets
    state.nets = []
    assert not listener.respond(packet, source)
    state.nets = before
    result = listener.respond(packet, source)
    assert len(result) <= len(packet) and b"Demo" not in result
    assert state.cfg["token"].encode() not in result and window.code.encode() not in result
    sender = ("10.0.0.1", udp.PORT)
    local = ipaddress.IPv4Interface("10.0.0.2/24")
    assert udp.candidate(result, sender, nonce, local) == udp.Candidate(
        "LanPilot", sender[0], 18765, window.session
    )
    assert not udp.candidate(result, sender, b"z" * 16, local)
    assert not udp.candidate(result, sender, nonce, adapter)
    assert not udp.candidate(result, source, nonce, local)
    assert not udp.candidate(result + b"\0", sender, nonce, local)
    for _ in range(3):
        assert listener.respond(packet, source)
    assert not listener.respond(packet, source)
    state.pause()
    assert listener.closed.is_set() and not listener.respond(packet, ("10.0.0.5", 51000))
    sock.close.assert_called_once()


def test_scan_duplicate_and_interfaces(monkeypatch):
    adapter = udp.Adapter("10.0.0.1/24", 2)
    monkeypatch.setattr(udp, "interfaces", lambda: [adapter])
    monkeypatch.setattr(udp, "private_indices", lambda: {2})
    sock = MagicMock()
    monkeypatch.setattr(udp.socket, "socket", lambda *args: sock)
    sock.__enter__.return_value = sock
    monkeypatch.setattr(udp.select, "select", lambda *args: ([sock], [], []))
    nonce = secrets.token_bytes(16)
    monkeypatch.setattr(udp.secrets, "token_bytes", lambda _: nonce)
    monkeypatch.setattr(udp, "time", SimpleNamespace(monotonic=lambda: sock.recvfrom.call_count * 0.7))
    packet = udp.reply(udp.probe(nonce), 18765, nonce, "pc")
    sock.recvfrom.return_value = packet, ("10.0.0.2", udp.PORT)
    assert udp.scan() == [udp.Candidate("pc", "10.0.0.2", 18765, nonce)]
    sock.sendto.assert_called_once_with(udp.probe(nonce), ("10.0.0.255", udp.PORT))
    sock.bind.assert_called_once_with(("10.0.0.1", 0))


def test_udp_alias_and_real_loopback(state):
    import ctypes
    import threading

    assert udp.display_name({"discovery_name": " Meeting room "}) == "Meeting room"
    assert udp.display_name({"discovery_name": "bad\nname"}) == "LanPilot"
    state.cfg["discovery_name"] = "Studio"
    state.nets = [ipaddress.IPv4Network("127.0.0.0/8")]
    window = state.open_pairing(identity.create()["certificate"])
    index = ctypes.c_uint32()
    assert ctypes.windll.iphlpapi.GetBestInterface(0x0100007F, ctypes.byref(index)) == 0
    adapter = udp.Adapter("127.0.0.1/8", index.value)
    listener = window.listener = udp.Listener(state, window, 18765, [adapter], bind=("127.0.0.1", 0))
    thread = threading.Thread(target=listener.run, daemon=True)
    thread.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(("127.0.0.2", 0))
            client.settimeout(2)
            packet = udp.probe(secrets.token_bytes(16))
            client.sendto(packet, listener.sock.getsockname())
            response, source = client.recvfrom(udp.SIZE + 1)
            assert source == listener.sock.getsockname()
            assert response == udp.reply(packet, 18765, window.session, "Studio")
            assert len(response) <= len(packet)
    finally:
        state.cancel_pairing()
        thread.join(3)
    assert not thread.is_alive() and listener.sock.fileno() == -1
