"""Protocol interoperability, session revocation and a real loopback TLS service."""

import base64
import os
import secrets
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from fastapi import HTTPException

from lanpilot_switch import discovery, pairing, storage
from lanpilot_switch.agent import identity, pair_window
from lanpilot_switch.agent.capabilities import gui_ops
from lanpilot_switch.agent.capabilities import input_win32 as inputs
from lanpilot_switch.agent.config import Permit, State, unprotect_token
from lanpilot_switch.agent.gui_window import Panel
from lanpilot_switch.agent.server import Service
from lanpilot_switch.client import installer_core, pair
from lanpilot_switch.client.client import Remote
from lanpilot_switch.client.setup_gui import Setup
from lanpilot_switch.tls import options


@pytest.fixture
def secure(state, monkeypatch):
    # Production only permits PIN exchange on a physical LAN. Supply that role locally for PAKE tests.
    real_source = state.source
    monkeypatch.setattr(
        state, "source", lambda local, peer, *, pair=False: real_source(local, peer, pair=False)
    )
    service = Service(state, "127.0.0.1", 0, tls=True)
    service.start()
    try:
        yield service
    finally:
        assert service.stop()


def client(service):
    url = httpx.URL(pair.origin("127.0.0.1", service.port))
    return httpx.Client(base_url=str(url) + "/v1/", trust_env=False, **options(url, service.certificate))


def open_attempt(state, window, peer, code=None):
    # Exercise the actual Rust binding as A, independently of the Setup transport.
    nonce = secrets.token_bytes(pairing.SID)
    reply = pair_window.start(state, window.session + nonce, peer)
    ticket, first = reply[: pairing.SID], reply[pairing.SID :]
    identity = window.identity + nonce + ticket
    setup, record = pairing.register(code or window.code, identity)
    server = pairing.opaque.server_login_start(setup, record, first, identity)
    second = server.get_message()
    return window.session + ticket + second, server.get_state(), identity + first + second


def test_tls_encrypted_flow(secure, tmp_path, monkeypatch):
    s = secure.state
    token = s.cfg["token"]
    old = Permit(s)
    with client(secure) as http:
        assert http.get("pair/session").status_code == 403
        for route in ("pair/open", "pair/code", "pair/cancel", "pair/read"):
            assert http.post(route, headers={"Authorization": "Bearer " + token}).status_code == 403
        window = s.open_pairing(secure.certificate)
        code = window.code
        assert len(code) == 6 and code.isdigit()
        with pytest.raises(HTTPException):
            old.check()
        assert http.get("pair/session").content == window.session
        assert http.post("pair/start", content=b"x").status_code == 403 and not window.failures
        assert http.post("pair/start?extra=1").status_code == 403
        for route in ("gui/screenshot", "gui/ui_tree", "gui/mouse", "gui/keyboard", "gui/sequence", "exec"):
            assert http.post(route, headers={"Authorization": "Bearer " + token}).status_code == 403
    capture = []
    real = pair.request

    def observe(http, route, length, body=None):
        result = real(http, route, length, body)
        capture.extend([body or b"", result])
        assert "authorization" not in http.headers
        return result

    monkeypatch.setattr(pair, "request", observe)
    url, credential, cert = pair.pair("127.0.0.1", secure.port, code[:3] + " " + code[3:], window.session)
    assert cert == secure.certificate and token == credential and not s.pairing and not window.code
    assert len(capture[-1]) == pairing.KE3 + pairing.NONCE + 43 + 16
    assert all(token.encode() not in packet and code.encode() not in packet for packet in capture)
    with client(secure) as http:
        assert http.post("pair/finish", content=capture[-2]).status_code == 403
    config = tmp_path / "client.json"
    fields = ("b", url, token)
    installer_core.save_pairing(config, *fields, "ja_JP", cert)
    assert installer_core.parse_pairing(config.read_text("utf8"), full=True) == (*fields, cert)
    remote = Remote(config=config)
    try:
        assert remote.call("info")["version"] == "1.0.0"
    finally:
        remote.close()
    with pytest.raises(httpx.ConnectError):
        installer_core.probe(*fields, identity.create()["certificate"])
    with pytest.raises(ValueError):
        installer_core.save_pairing(config, *fields, "en_US")
    with pytest.raises(ValueError):
        Remote(pairing=(url.replace("https:", "http:"), token, cert))
    with pytest.raises(ValueError):
        Remote(pairing=("http://192.0.2.1", token))
    assert s.pair_notice == "pair_success"
    log = s.log.read_text("utf8")
    assert token not in log and code not in log and base64.b64encode(capture[-1]).decode() not in log
    assert "tls" in storage.read(s.path)
    svc = Service(State(s.path), "127.0.0.1", 0, tls=True)
    try:
        assert svc.certificate == cert
    finally:
        svc._close_sockets()
        svc.app.state.desktop.uia.close()


def test_wrong_code_three_strikes(secure):
    s = secure.state
    window = s.open_pairing(secure.certificate)
    wrong = f"{(int(window.code) + 1) % 1000000:06d}"
    for count in range(1, 4):
        with pytest.raises(ValueError):
            pair.pair("127.0.0.1", secure.port, wrong)
        assert window.failures == count
        assert bool(s.pairing) == (count < 3)
    assert not window.code and not window.pending and s.pair_notice == "pair_locked"
    with client(secure) as http:
        assert http.get("pair/session").status_code == 403


def test_concurrent_single_delivery(state):
    window = state.open_pairing(identity.create()["certificate"])
    packet, private, transcript = open_attempt(state, window, "a")
    with pytest.raises(ValueError):
        pair_window.finish(state, packet, "b")

    def claim(_):
        try:
            return pair_window.finish(state, packet, "a")
        except ValueError:
            return None

    with ThreadPoolExecutor(6) as pool:
        deliveries = [data for data in pool.map(claim, range(12)) if data]
    assert len(deliveries) == 1
    (result,) = deliveries
    last, envelope = result[: pairing.KE3], result[pairing.KE3 :]
    transcript += last
    key = pairing.opaque.server_login_finish(private, last).get_session_key()
    assert pairing.unseal(key, transcript, envelope) == state.cfg["token"]
    with pytest.raises(InvalidTag):
        pairing.unseal(key, transcript + b"x", envelope)
    with pytest.raises(InvalidTag):
        pairing.unseal(key, transcript, envelope[:-1] + bytes([envelope[-1] ^ 1]))
    state.open_pairing(identity.create()["certificate"])
    assert claim(0) is None


def test_abandoned_or_malformed_starts_do_not_spend_budget(state):
    now = [0.0]
    window = state.open_pairing(identity.create()["certificate"], lambda: now[0])

    def attempt(n):
        try:
            return pair_window.start(state, window.session + secrets.token_bytes(pairing.SID), str(n))
        except ValueError:
            return None

    for packet in (window.session, b"", window.session + b"x" * 96, b"x" * 32):
        with pytest.raises(ValueError):
            pair_window.start(state, packet, "a")
    with ThreadPoolExecutor(8) as pool:
        assert sum(bool(r) for r in pool.map(attempt, range(15))) == 3
    assert len(window.pending) == 3 and window.failures == 0
    now[0] = 8
    with state.lock:
        assert pair_window.current(state) is window
        assert not window.pending and window.failures == 0
    valid, _, _ = open_attempt(state, window, "a")
    assert attempt("a") is None
    with pytest.raises(ValueError):
        pair_window.finish(state, valid[:-1], "a")
    assert window.failures == 0
    assert pair_window.finish(state, valid, "a")
    assert state.pair_notice == "pair_success"


def test_concurrent_finish_budget_and_replays(state):
    win = state.open_pairing(identity.create()["certificate"])
    wrong = f"{(int(win.code) + 1) % 1000000:06d}"

    def reject(item):
        packet, peer = item
        with pytest.raises(ValueError):
            pair_window.finish(state, packet, peer)

    first = open_attempt(state, win, "a", wrong)[0]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(reject, [(first, "a")] * 8))
        assert state.pairing is win and win.failures == 1 and not win.verifying
        attempts = [(open_attempt(state, win, p, wrong)[0], p) for p in "bcd"]
        list(pool.map(reject, attempts * 4))
    assert win.failures == 3 and state.pair_notice == "pair_locked"
    assert not state.pairing and not win.pending and not win.verifying and not win.code


@pytest.mark.parametrize("outcome", ["failure", "cancel", "expiry", "pause", "rotate", "success"])
def test_existing_credentials_and_permit_epochs(state, outcome):
    token = state.cfg["token"]
    old = [b"Bearer " + token.encode()]
    active = state.authorize(old)
    now = [0.0]
    window = state.open_pairing(identity.create()["certificate"], lambda: now[0])
    with pytest.raises(HTTPException) as denied:
        state.authorize(old)
    assert denied.value.status_code == 403
    with pytest.raises(HTTPException):
        active.check()
    if outcome == "failure":
        for _ in range(3):
            reply = pair_window.start(state, window.session + secrets.token_bytes(pairing.SID), "p")
            packet = window.session + reply[: pairing.SID] + bytes(pairing.KE2)
            with pytest.raises(ValueError):
                pair_window.finish(state, packet, "p")
        assert state.pair_notice == "pair_locked"
    elif outcome == "cancel":
        state.cancel_pairing()
    elif outcome == "expiry":
        now[0] = 60
    elif outcome == "pause":
        state.pause()
        with pytest.raises(HTTPException) as denied:
            state.authorize(old)
        assert denied.value.status_code == 423
        state.resume_local()
    elif outcome == "rotate":
        state.rotate()
        assert state.token_epoch == 1
        with pytest.raises(HTTPException) as denied:
            state.authorize(old)
        assert denied.value.status_code == 401
    else:
        packet, _, _ = open_attempt(state, window, "p")
        assert pair_window.finish(state, packet, "p")
        assert state.pair_notice == "pair_success"
    new = unprotect_token(storage.read(state.path))
    assert state.cfg["token"] == new and (new != token) == (outcome == "rotate")
    state.authorize([b"Bearer " + new.encode()]).check()
    assert not state.pairing
    with pytest.raises(HTTPException):
        active.check()


@pytest.mark.parametrize("end", ["pause", "stop", "cancel_pairing", "rotate", "timeout", "token_epoch"])
def test_revoke_in_flight(state, end, monkeypatch):
    now = [10.0]
    cert = identity.create()["certificate"]
    window = state.open_pairing(cert, lambda: now[0])
    packet, _, _ = open_attempt(state, window, "a")
    ready = threading.Event()
    release = threading.Event()
    actual = pairing.seal

    def delayed(*args):
        ready.set()
        assert release.wait(4)
        return actual(*args)

    monkeypatch.setattr(pairing, "seal", delayed)
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(pair_window.finish, state, packet, "a")
        assert ready.wait(4)
        if end == "timeout":
            assert window.seconds() == 60
            now[0] += 60
        elif end == "token_epoch":
            # Even if a future caller reuses the same value, the generation changed.
            with state.lock:
                state.token_epoch += 1
        else:
            getattr(state, end)()
        release.set()
        with pytest.raises(ValueError):
            pending.result(4)
    if end == "token_epoch":
        state.cancel_pairing()
    assert not window.pending and not window.code and not state.pairing
    if end in ("stop", "pause"):
        with pytest.raises(ValueError):
            state.open_pairing(cert)


def test_expired_or_paused(secure):
    state = secure.state
    now = [0.0]
    with client(secure) as http:
        w = state.open_pairing(secure.certificate, lambda: now[0])
        now[0] = 59.99
        assert http.get("pair/session").content == w.session
        now[0] = 60
        assert http.get("pair/session").status_code == 403
        assert not state.pairing and state.pair_notice == "pair_timeout"
        state.open_pairing(secure.certificate)
        state.pause()
        assert http.get("pair/session").status_code == 403
        state.resume_local()
        assert http.get("pair/session").status_code == 403
        state.nets = []
        state.open_pairing(secure.certificate)
        assert http.get("pair/session").status_code == 403


def test_panel_protection(http, monkeypatch):
    monkeypatch.setattr(inputs.win32process, "GetWindowThreadProcessId", lambda hwnd: (1, os.getpid()))
    monkeypatch.setattr(gui_ops.win32gui, "IsWindow", lambda hwnd: True)
    monkeypatch.setattr(inputs.win32gui, "WindowFromPoint", lambda pos: 1)
    monkeypatch.setattr(inputs.win32gui, "GetForegroundWindow", lambda: 1)
    for op, d in [
        ("window_action", dict(hwnd=1, action="close")),
        ("screenshot", dict(hwnd=1)),
        ("ui_tree", dict(hwnd=1)),
        ("click_element", dict(name="test", hwnd=1)),
        ("mouse", dict(x=1, y=1)),
        ("keyboard", dict(key="enter")),
        ("sequence", dict(steps=[dict(op="keyboard", key="enter")])),
    ]:
        assert http.post("gui/" + op, json=d).status_code == 403


def test_tk_pair_and_batch(secure, tmp_path, monkeypatch):
    root = tk.Tk()
    root.withdraw()
    second = tk.Toplevel(root)
    second.withdraw()
    state = secure.state
    monkeypatch.setattr(discovery, "listen", lambda *_: False)
    monkeypatch.setattr(secrets, "randbelow", lambda n: 123)
    try:
        panel = Panel(second, secure, SimpleNamespace(binding="example"))
        assert state.pairing is None
        copied = []
        monkeypatch.setattr(panel, "copy_text", copied.append)
        monkeypatch.setattr(panel, "ask", lambda title, key: False)
        panel.copy()
        assert not copied
        monkeypatch.setattr(panel, "ask", lambda title, key: key == "copy_confirm")
        panel.copy()
        assert installer_core.parse_pairing(copied[0], full=True)[-1] == secure.certificate
        panel.pair_button.invoke()
        assert panel.digits["text"] == "000 123"
        panel.pair_button.invoke()
        assert not state.pairing and not panel.digits["text"]
        panel.pair_button.invoke()
        paths = installer_core.targets(tmp_path, tmp_path)
        for path in paths.values():
            path.parent.mkdir(parents=True, exist_ok=True)
        ui = Setup(root, tmp_path / "client.json", paths)
        ui.toggle_advanced()
        ui.toggle_advanced()
        assert all(ui.selected[k].get() for k in paths)
        monkeypatch.setattr(
            discovery,
            "scan",
            lambda: [discovery.Candidate("PC", "127.0.0.1", secure.port, state.pairing.session)],
        )
        monkeypatch.setattr(ui, "ask", lambda *_: True)
        ui.scan()

        def wait_for(check):
            deadline = time.monotonic() + 10
            while check() and time.monotonic() < deadline:
                root.update()
                time.sleep(0.01)
            assert not check()

        wait_for(lambda: ui.scanning)
        assert ui.expected == state.pairing.session and ui.address.get() == "127.0.0.1"
        ui.code.set(panel.digits["text"])
        ui.primary.invoke()
        wait_for(lambda: ui.pending)
        assert ui.message == "connected" and set(ui.outcomes.values()) == {"written"}
        assert not ui.code.get() and not state.pairing
        panel.render()
        assert not panel.digits["text"] and not state.pin_visible
        assert storage.read(ui.path)["hosts"]["b"]["certificate"] == secure.certificate
        assert all(state.cfg["token"] not in path.read_text("utf8") for path in paths.values())
        ui.primary.invoke()
        wait_for(lambda: ui.pending)
        assert set(ui.outcomes.values()) == {"skipped"}
        ui.change("remove")
        assert set(ui.outcomes.values()) == {"removed"}
    finally:
        if "ui" in locals():
            ui.shutdown()
        for timer in root.tk.call("after", "info"):
            second.after_cancel(timer)
        root.destroy()


def test_only_chosen_adapters_and_identical_tls_sni(state, monkeypatch):
    import ssl

    from lanpilot_switch.tls import NAME

    # Both addresses are local to this process and the port is ephemeral.
    monkeypatch.setattr(discovery, "interfaces", lambda: [discovery.Adapter("127.0.0.2/8", 1)])
    svc = Service(state, "0.0.0.0", 0, tls=True)
    assert svc.bound_addresses == ["127.0.0.2", "127.0.0.1"]
    assert all(sock.getsockname()[0] != "0.0.0.0" for sock in svc.sockets)
    observed = []
    context = svc.server.config.ssl
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_3
    context.set_servername_callback(lambda sock, name, ctx: observed.append(name))
    svc.start()
    try:
        for address in svc.bound_addresses:
            assert pair.observe(address, svc.port) == svc.certificate
        with client(svc) as http:
            assert http.get("health").is_success
        assert observed == [NAME] * 3
    finally:
        assert svc.stop()


def test_certificate_observation_timeout():
    import inspect
    import socket

    assert inspect.signature(pair.observe).parameters["timeout"].default == 3
    with socket.socket() as stalled:
        stalled.bind(("127.0.0.1", 0))
        stalled.listen(1)
        endpoint = stalled.getsockname()
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            pair.observe(*endpoint, timeout=0.25)
        assert time.monotonic() - started < 2
    with pytest.raises(OSError):
        pair.observe(*endpoint, timeout=0.25)


@pytest.mark.parametrize("defect", ["ca", "eku", "san", "expired", "future", "curve", "unsigned"])
def test_invalid_leaf_rejected(defect):
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID as Purpose

    from lanpilot_switch.tls import NAME, certificate_context

    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP384R1() if defect == "curve" else ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, NAME)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=1 if defect == "future" else -2))
        .not_valid_after(now + timedelta(days=-1 if defect == "expired" else 2))
        .add_extension(x509.BasicConstraints(ca=defect == "ca", path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([Purpose.CLIENT_AUTH if defect == "eku" else Purpose.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("other.invalid" if defect == "san" else NAME)]),
            critical=False,
        )
        .sign(ec.generate_private_key(ec.SECP256R1()) if defect == "unsigned" else key, hashes.SHA256())
    )
    data = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
    with pytest.raises((ValueError, InvalidSignature)):
        certificate_context(data)


def test_no_token_downgrade(tmp_path, monkeypatch):
    import ssl
    from unittest.mock import MagicMock

    from lanpilot_switch.tls import certificate_context

    config = tmp_path / "remote.json"
    token = secrets.token_urlsafe(32)
    cert = identity.create()["certificate"]
    installer_core.save_pairing(config, "b", "https://127.0.0.1", token, "en_US", cert)
    saved = storage.read(config)
    with pytest.raises(ValueError):
        certificate_context(ssl.DER_cert_to_PEM_cert(base64.b64decode(cert)))
    client = MagicMock()
    monkeypatch.setattr(httpx, "Client", client)
    for changed in ("http://127.0.0.1", "http://other.invalid", "https://other.invalid"):
        data = storage.read(config)
        profile = data["hosts"]["b"]
        profile.pop("certificate")
        profile["url"] = changed
        storage.commit(config, data, storage.snapshot(config))
        with pytest.raises(ValueError):
            Remote(config=config)
        with pytest.raises(ValueError):
            installer_core.parse_pairing(config.read_text(), full=True)
        storage.commit(config, saved, storage.snapshot(config))
    with pytest.raises(ValueError):
        Remote(pairing=("https://other.invalid", token))
    monkeypatch.setenv("LANPILOT_URL", "https://other.invalid")
    monkeypatch.setenv("LANPILOT_TOKEN", token)
    with pytest.raises(ValueError):
        Remote(config=config)
    client.assert_not_called()


def test_encrypted_private_scratch_acl_and_crash_cleanup(state, tmp_path, monkeypatch):
    from pathlib import Path

    import win32security

    handles = []
    real = identity.restrict_to_user

    def checked(file):
        handles.append(os.get_inheritable(file.fileno()))
        real(file)

    monkeypatch.setattr(identity, "restrict_to_user", checked)
    captures = []

    class Broken:
        def load(self):
            path = Path(self.ssl_certfile)
            assert path.parent.is_relative_to(tmp_path / "Local")
            assert path.parent != state.path.parent
            for item in (path.parent, path):
                acl = win32security.GetFileSecurity(
                    str(item), win32security.DACL_SECURITY_INFORMATION
                ).GetSecurityDescriptorDacl()
                assert acl.GetAceCount() == 1
            encrypted = path.read_bytes()
            assert b"ENCRYPTED PRIVATE KEY" in encrypted
            captures.append((path, encrypted))
            raise OSError("Simulated TLS load interruption")

    broken = Broken()
    with pytest.raises(OSError):
        identity.configure(broken, state)
    assert not broken.ssl_keyfile_password and handles == [False]
    path, data = captures[0]
    assert not path.exists()
    prefix = identity.temporary_prefix(state.cfg["tls"]["certificate"])
    stale = path.with_name(prefix + "123456-abcdefgh")
    protected = path.with_name(prefix + "123456-abcdefgh.old")
    stale.write_bytes(data)
    protected.write_bytes(data)
    monkeypatch.setattr(identity.psutil, "pid_exists", lambda pid: pid != 123456)
    with pytest.raises(OSError):
        identity.configure(broken, state)
    assert not stale.exists() and protected.exists() and not captures[1][0].exists()
