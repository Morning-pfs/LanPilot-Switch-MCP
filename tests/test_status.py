"""Use loopback only, with real TLS handshakes and isolated credentials."""

import json
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fastapi import HTTPException

from lanpilot_switch import storage
from lanpilot_switch.agent import config, listeners
from lanpilot_switch.client import installer_core, monitor
from lanpilot_switch.client.client import Remote


def test_readonly_status_even_paused(http, state, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("read-only probe acquired a permit")

    monkeypatch.setattr(state, "authorize", forbidden)
    for paused in [False, True]:
        if paused:
            state.pause()
        expected = dict(paused=paused, busy=False, read_only=False, last_activity_age_sec=None)
        for _ in range(4):
            assert http.get("status").json() == expected
            assert http.get("health").json() == dict(ok=True, paused=paused, version="1.0.0")
        assert http.get("status", headers={"Authorization": "Bearer invalid"}).status_code == 401
        assert not state.active and state.last_activity is None
    state.nets = []
    assert http.get("status").status_code == 403


def test_activity_during_request_success_only(http, state):
    assert http.post("gui/sequence", json={"steps": "bad"}).status_code == 400
    assert http.get("missing").status_code == 404
    assert not http.get("status").json()["busy"]
    with ThreadPoolExecutor(1) as pool:
        task = pool.submit(
            http.post,
            "gui/sequence",
            json={"steps": [{"op": "sleep_ms", "ms": 650}]},
            headers={"X-Client-Name": "qa<>", "X-Forwarded-For": "192.0.2.123"},
        )
        for _ in range(80):
            if state.active:
                break
            time.sleep(0.005)
        assert http.get("status").json() == dict(
            paused=False, busy=True, read_only=False, last_activity_age_sec=None
        )
        assert state.activity()[1] == ("qa", "127.0.0.1", "lan")
        assert task.result().status_code == 200
    assert http.get("status").json()["busy"]
    with state.lock:
        state.last_activity -= 16
        last = state.last_activity
    for _ in range(5):
        assert http.get("health").status_code == 200
        assert http.get("status").json()["busy"] is False
        assert http.get("status").json()["last_activity_age_sec"] >= 16
    assert state.last_activity == last
    assert state.activity()[1] == ("qa", "127.0.0.1", "lan")
    assert set(http.get("status").json()) == {"busy", "paused", "read_only", "last_activity_age_sec"}
    state.rotate()
    assert state.last_activity is None and state.activity()[1] is None
    assert config.clean("x" * 32) == "[redacted]"
    assert config.clean("a\u202e\nb") == "ab"


def test_status_failure_limits_and_rotation(http, state, monkeypatch):
    for _ in range(6):
        assert http.get("status", headers={"Authorization": "bad"}).status_code == 401
    assert http.get("status", headers={"Authorization": "bad"}).status_code == 429
    assert not state.paused and state.auth_alert > time.monotonic()
    state.authenticate([b"Bearer " + state.cfg["token"].encode()], "192.0.2.1")
    records = state.log.read_text("utf8").splitlines()
    assert len(records) == 1 and json.loads(records[0])["status"] == 401
    monkeypatch.setattr(config, "AUDIT_LIMIT", 700)
    for i in range(32):
        state.audit("tester", "127.0.0.1", "GET", "/v1/info", 200, i)
    logs = list(state.log.parent.glob("audit.jsonl*"))
    assert len(logs) == 4 and all(f.stat().st_size <= 700 for f in logs)


def test_remote_health_has_no_identifying_headers(live, client_env, monkeypatch):
    remote = Remote(pairing=(client_env["LANPILOT_URL"], client_env["LANPILOT_TOKEN"]))
    seen = []
    remote.http.event_hooks["request"].append(lambda r: seen.append(r.headers))
    try:
        assert remote.call("health")["ok"]
        assert "authorization" not in seen[0] and "x-client-name" not in seen[0]
        assert not remote.call("status")["busy"]
        assert "authorization" in seen[1] and "x-client-name" in seen[1]
    finally:
        remote.close()


def test_pinned_list_hosts_is_minimal_and_passive(pinned, state):
    path = storage.config_path("client")
    installer_core.save_pairing(
        path, "lab", f"https://127.0.0.1:{pinned.port}", state.cfg["token"], "en_US", pinned.certificate
    )
    ident = storage.read(path)["hosts"]["lab"]["host_id"]
    for expected in ["online", "online", "busy", "paused"]:
        if expected == "busy":
            remote = Remote()
            try:
                remote.call("info")
            finally:
                remote.close()
        if expected == "paused":
            state.pause()
        stamp = state.last_activity
        assert monitor.list_hosts() == [
            dict(alias="lab", host_id=ident, is_default=True, has_overlay=False, status=expected)
        ]
        assert state.last_activity == stamp
    state.rotate()
    assert monitor.list_hosts()[0]["status"] == "error"
    assert not any(t.name.startswith("LanPilot status") for t in threading.enumerate())


def test_cancel_pending_handshakes(pinned, state):
    path = storage.config_path("client")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        url = f"https://127.0.0.1:{listener.getsockname()[1]}"
        installer_core.save_pairing(path, "lab", url, state.cfg["token"], "en_US", pinned.certificate)
        record = storage.read(path)["hosts"]["lab"]
        poller = monitor.Monitor()
        jobs = poller.submit({"hosts": {str(i): record for i in range(20)}})
        listener.settimeout(3)
        with listener.accept()[0]:
            start = time.monotonic()
            poller.close()
            assert time.monotonic() - start < 1.4
        assert not poller.sockets and all(job.done() for job in jobs.values())
        assert any(job.cancelled() for job in jobs.values())


def test_deadlines_stalled_headers(live, monkeypatch):
    monkeypatch.setattr(listeners, "HEADERS", 0.18)
    with socket.create_connection(("127.0.0.1", live.port), timeout=1.5) as sock:
        sock.sendall(b"GET /v1/health HTTP/1.1\r\nHo")
        with pytest.raises((ConnectionResetError, EOFError)):
            if not sock.recv(1):
                raise EOFError
    budget = listeners.Budget(2)
    assert budget.admit("a") and budget.admit("a") and not budget.admit("a") and budget.admit("b")


def test_deadline_before_tls(pinned, monkeypatch):
    monkeypatch.setattr(listeners, "HANDSHAKE", 0.2)
    with socket.create_connection(("127.0.0.1", pinned.port), timeout=1.6) as sock:
        try:
            assert sock.recv(8) == b""
        except ConnectionResetError:
            pass


def test_process_cannot_pair_over_loopback(pinned, state):
    from lanpilot_switch.tls import options

    url = httpx.URL(f"https://127.0.0.1:{pinned.port}")
    state.open_pairing(pinned.certificate)
    with httpx.Client(base_url=url, trust_env=False, **options(url, pinned.certificate)) as http:
        assert http.get("/v1/pair/session").status_code == 403
        assert not state.active and state.last_activity is None


def test_pause_cancels_busy(state):
    permit = config.Permit(state)
    state.begin(permit, "x", "127.0.0.1", "lan")
    assert state.activity()[0]["busy"]
    state.pause()
    assert state.activity()[0] == dict(paused=True, busy=False, read_only=False, last_activity_age_sec=None)
    state.resume_local()
    state.finish(permit, 200)
    assert not state.activity()[0]["busy"]
    with pytest.raises(HTTPException):
        permit.check()
