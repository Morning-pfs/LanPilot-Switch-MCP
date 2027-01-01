"""No live adapters, firewall modifications or connections outside loopback."""

import asyncio
import socket
import time
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

from lanpilot_switch import discovery, overlay
from lanpilot_switch.agent import config, server
from lanpilot_switch.agent.config import Permit
from lanpilot_switch.tls import options


@pytest.mark.parametrize(
    "value",
    [
        "100.64.0.0/10",
        "192.168.0.0/16",
        "10.0.0.1/32",
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "169.254.10.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.2",
        "100.127.255.255",
        "::1",
        "::ffff:10.0.0.1",
        1,
        None,
        "100.64.0.2 ",
    ],
)
def test_peer_must_be_one_private_unicast(value):
    with pytest.raises(ValueError):
        overlay.tunnel_ip(value)


@pytest.mark.parametrize(
    "value", ["Any", "ALL", "*", "vpn*", "a?b", "[ab]", "abc,bar", "example\n", "tail\x60", "VPN "]
)
def test_exact_alias(value):
    with pytest.raises(ValueError):
        overlay.Link(value, "10.1.0.2", "10.1.0.3")


def test_adapter_metadata_and_scope(monkeypatch):
    row = SimpleNamespace(description="WireGuard Tunnel", status=1, flags=0, index=4)
    assert overlay.platform_for(row) == "WireGuard"
    row.flags = 1
    assert overlay.platform_for(row) is None
    row.flags = 0
    row.description = "Ethernet"
    assert overlay.platform_for(row) is None
    tunnel = overlay.Tunnel("WireGuard", "work", "10.42.0.2", 4, 24)
    monkeypatch.setattr(overlay, "tunnels", lambda: [tunnel])
    addresses = {tunnel.alias: [SimpleNamespace(address=tunnel.local)]}
    monkeypatch.setattr(overlay.psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(discovery, "interfaces", lambda: [])
    valid = overlay.Link("work", tunnel.local, "10.42.0.3")
    assert valid.check() == 4
    addresses["other"] = addresses[tunnel.alias]
    with pytest.raises(ValueError):
        valid.check()
    del addresses["other"]
    for peer in ("10.42.0.0", "10.42.0.255", "10.42.0.2"):
        with pytest.raises(ValueError):
            overlay.Link("work", tunnel.local, peer).check()
    with pytest.raises(ValueError):
        overlay.Link("WORK", tunnel.local, "10.42.0.3").check()
    monkeypatch.setattr(discovery, "interfaces", lambda: [discovery.Adapter("10.42.0.9/24", 2)])
    with pytest.raises(ValueError):
        valid.check()


def test_split_policies(state):
    local = "192.168.55.1"
    state.lan = {local: discovery.Adapter(local + "/24", 2)}
    link = overlay.Link("VPN", "10.99.0.1", "10.99.0.2")
    assert not state.source(link.local, link.peer)
    state.overlay = link
    assert state.source(local, "192.168.55.3", pair=True) == "lan"
    assert state.source(link.local, link.peer) == "overlay"
    assert not state.source(link.local, link.peer, pair=True)
    assert not state.source(link.local, "10.99.0.3")
    assert not state.source(link.local, "192.168.55.3")
    assert not state.source(local, link.peer)
    assert not state.source("0.0.0.0", link.peer)
    state.nets = []
    assert state.source(link.local, link.peer) == "overlay"
    assert not state.source(local, "192.168.55.3")
    state.overlay = None
    assert not state.source(link.local, link.peer)


def test_idle_initial_control_and_resume(state):
    link = overlay.Link("VPN", "100.99.0.1", "100.99.0.2")
    state._transition("overlay", link)
    assert config.IDLE_LIMIT == 900
    state.idle_since -= 901
    state.check_idle()
    assert state.paused
    state.resume_local()
    assert not state.paused and not state.idle_due()
    permit = Permit(state)
    state.begin(permit, "qa", link.peer, "overlay")
    state.idle_since -= 901
    state.check_idle()
    assert not state.paused
    state.finish(permit, 200)
    assert state.idle_since == state.last_activity
    state.idle_since -= 901
    state.check_idle()
    assert state.paused
    state.resume_local()
    state.idle_since -= 901
    failed = Permit(state)
    state.begin(failed, "qa", link.peer, "overlay")
    state.finish(failed, 400)
    state.check_idle()
    assert state.paused


def test_socket_switch_with_mock_interface(state, monkeypatch):
    # The OS sees two loopback addresses. The only peer is another loopback socket.
    link = SimpleNamespace(local="127.0.0.2", peer="127.0.0.1", check=lambda: 2)
    service = server.Service(state, "127.0.0.1", 0, tls=True)
    service.start()
    url = httpx.URL(f"https://{link.local}:{service.port}/v1/")
    try:
        monkeypatch.setattr(server.sys_ops, "admin", lambda: True)
        with pytest.raises(PermissionError):
            service.switch_overlay(link)
        monkeypatch.setattr(server.sys_ops, "admin", lambda: False)
        service.switch_overlay(link)
        with httpx.Client(
            base_url=url, trust_env=False, timeout=2, **options(url, service.certificate)
        ) as http:
            window = state.open_pairing(service.certificate)
            for path, method in server.PAIR.items():
                assert (
                    http.request(method, path, headers={"X-Forwarded-For": "192.168.55.3"}).status_code == 403
                )
            assert window is state.pairing and not window.nonces
            state.cancel_pairing()
            http.headers["Authorization"] = "Bearer " + state.cfg["token"]
            start = state.idle_since
            assert not http.get("status").json()["busy"] and start == state.idle_since
            time.sleep(0.03)
            assert http.get("info").status_code == 200
            assert state.idle_since > start and http.get("status").json()["busy"]
            state.idle_since -= 901
            assert http.get("status").json()["paused"]
            assert http.get("info").status_code == 423
            state.resume_local()
            permit = Permit(state)
            service.switch_overlay(None)
            assert not state.overlay and service.server.overlay is None
            with pytest.raises(HTTPException):
                permit.check()
            with pytest.raises(httpx.TransportError):
                http.get("status")
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            probe.bind((link.local, service.port))
        service.switch_overlay(link)
        service.switch_overlay(None)
    finally:
        assert service.stop()


def test_no_public_broadcast(monkeypatch):
    monkeypatch.setattr(discovery, "private_indices", lambda: set())
    monkeypatch.setattr(discovery, "interfaces", lambda: [discovery.Adapter("10.81.4.2/24", 2)])
    monkeypatch.setattr(discovery.socket, "socket", lambda *_: pytest.fail("unexpected broadcast"))
    assert discovery.scan() == []


@pytest.mark.parametrize(
    ("operation", "path", "status"),
    [("close", "info", 403), ("close", "status", 403), ("resume", "info", 423)],
)
def test_local_transition_during_interface_validation(state, operation, path, status):
    def change():
        if operation == "close":
            state._transition("overlay", None)
        else:
            state.pause()
            state.resume_local()

    link = SimpleNamespace(local="10.71.0.2", peer="10.71.0.3", check=change)
    state._transition("overlay", link)
    request = dict(
        type="http",
        scheme="https",
        client=(link.peer, 1234),
        server=(link.local, 18765),
        path="/v1/" + path,
        method="GET",
        state={"listener": link},
        headers=[(b"authorization", b"Bearer " + state.cfg["token"].encode("ascii"))],
    )
    sent = []

    async def dispatch(*_):
        pytest.fail("Request crossed a local revocation")

    async def send(message):
        sent.append(message)

    asyncio.run(server.Boundary(dispatch, state)(request, None, send))
    assert sent[0]["status"] == status
    assert "permit" not in request["state"] and state.last_activity is None and not state.active
