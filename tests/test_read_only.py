"""Local-only authorization and the SDK hints consumed by A. No input or real devices."""

import asyncio
import inspect
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext

import pytest
from fastapi import HTTPException
from fastapi.responses import Response

from lanpilot_switch import storage
from lanpilot_switch.agent import config, server
from lanpilot_switch.agent.capabilities import exec_ops, fs_ops, gui_ops, sys_ops
from lanpilot_switch.client import client, installer_core, monitor

from .test_entries import READ_TOOLS, check_annotations

READS = {
    ("GET", path) for path in "info sys/overview sys/processes gui/windows gui/clipboard fs/download".split()
} | {
    ("POST", path)
    for path in "sys/eventlog sys/diag_crash fs/list fs/stat fs/read fs/search gui/screenshot gui/ui_tree".split()
}
MUTATIONS = {
    ("POST", path)
    for path in (
        "exec sys/kill_process fs/write fs/edit fs/mkdir fs/move fs/delete fs/upload "
        "gui/window_action gui/mouse gui/keyboard gui/clipboard gui/click_element gui/sequence"
    ).split()
}


def test_every_method_and_path(http, live, state, monkeypatch):
    actual = {(verb, r.path) for r in live.app.routes for verb in r.methods}
    assert actual == server.BUSINESS | {("GET", "/v1/health"), ("GET", "/v1/status")}
    assert server.BUSINESS == {(m, "/v1/" + p) for m, p in READS | MUTATIONS}
    assert server.READ_ONLY == {(m, "/v1/" + p) for m, p in READS}
    assert not state.read_only
    state.set_read_only(True)
    seen = []

    def dispatch(route, data, permit, desktop):
        seen.append((route, data))
        return {"ok": True}

    def download(path, permit):
        seen.append(("fs/download", path))
        return Response(b"ok")

    monkeypatch.setattr(server, "dispatch", dispatch)
    monkeypatch.setattr(fs_ops, "download", download)
    monkeypatch.setattr(fs_ops, "upload", lambda *_: pytest.fail("upload reached the handler"))
    assert http.post("exec", headers={"Authorization": "invalid"}).status_code == 401
    for verb, path in MUTATIONS | {
        ("POST", "read_only"),
        ("POST", "status"),
        ("GET", "exec"),
        ("PUT", "fs/read"),
        ("POST", "gui/clipboard/"),
        ("POST", "future"),
    }:
        # Malformed payload must never reach JSON parsing or staging.
        r = http.request(verb, path, content=b"{")
        assert r.status_code == 403 and r.json() == {"detail": "只读模式已开启"}, path
    assert not seen and not state.active and state.last_activity is None
    assert http.get("health").json() == {"ok": True, "version": "1.0.0", "paused": False}
    assert http.get("status").json() == dict(
        paused=False, busy=False, read_only=True, last_activity_age_sec=None
    )
    for verb, path in READS:
        result = http.request(verb, path, params={"path": "fixture", "text": "ignored"})
        assert result.status_code == 200, path
        assert seen[-1][0] == path
        if path == "gui/clipboard":
            assert seen[-1][1] == {}
    assert len(seen) == len(READS)
    state.pause()
    assert http.get("info").status_code == http.post("exec").status_code == 423
    assert http.get("status").json()["read_only"] is True


def test_read_only_actual_read_paths(http, state, tmp_path, monkeypatch):
    state.set_read_only(True)
    example = tmp_path / "example.txt"
    example.write_text("keep", encoding="utf8")
    assert http.get("fs/download", params={"path": str(example)}).content == b"keep"
    assert http.post("fs/read", json={"path": str(example)}).json()["text"] == "keep"
    monkeypatch.setattr(gui_ops.inputs, "clipboard", nullcontext)
    monkeypatch.setattr(gui_ops.inputs, "read_clip", lambda: "fixture")
    monkeypatch.setattr(gui_ops.inputs, "set_clip", lambda _: pytest.fail("clipboard modified"))
    assert http.get("gui/clipboard?text=change").json() == {"text": "fixture"}
    assert http.post("gui/clipboard", json={"text": "change"}).status_code == 403
    monkeypatch.setattr(exec_ops, "execute", lambda *_: pytest.fail("external program launched"))
    monkeypatch.setattr(gui_ops, "windows", lambda: [])
    monkeypatch.setattr(sys_ops, "eventlog", lambda *_: {"events": []})
    assert http.get("sys/overview").json()["gpu"] == []
    assert http.post("sys/diag_crash", json={}).json()["gpu"] == []
    assert http.post("fs/write", json={"path": str(example), "text": "change"}).status_code == 403
    assert example.read_text("utf8") == "keep"


def test_toggle_revokes_writer_not_reader(http, state):
    reader = config.Permit(state, read=True)
    state.begin(reader, "read", "127.0.0.1", "lan")
    old = state.epoch
    with ThreadPoolExecutor(1) as pool:
        task = pool.submit(http.post, "gui/sequence", json={"steps": [{"op": "sleep_ms", "ms": 8000}]})
        for _ in range(150):
            if len(state.active) == 2:
                break
            time.sleep(0.01)
        assert len(state.active) == 2
        state.set_read_only(True)
        assert state.active.keys() == {reader}
        assert old.is_set() and state.epoch is not old
        state.set_read_only(False)
        assert task.result(timeout=2).status_code == 423
    reader.check()
    state.finish(reader, 200)
    assert state.activity()[1][0] == "read"
    state.pause()
    with pytest.raises(HTTPException):
        reader.check()


def test_local_persistence_rotation_and_save_failure(state, monkeypatch):
    state.set_read_only(True)
    state.language("zh_TW")
    state.rotate()
    restarted = config.State(state.path)
    assert restarted.read_only and restarted.activity()[1] is None
    restarted.set_read_only(False)
    assert not config.State(state.path).read_only
    with pytest.raises(ValueError):
        restarted.set_read_only("false")

    def fail(*args, **kwargs):
        raise OSError

    monkeypatch.setattr(config, "commit", fail)
    for enabled in (True, False):
        with pytest.raises(OSError):
            restarted.set_read_only(enabled)
        assert restarted.read_only
    before = storage.snapshot(state.path)
    storage.commit(state.path, dict(storage.parse(before), read_only=1), before)
    with pytest.raises(ValueError, match="read_only"):
        config.State(state.path)


def test_passive_panel_read_only(pinned, state):
    path = storage.config_path("client")
    installer_core.save_pairing(
        path, "lab", f"https://127.0.0.1:{pinned.port}", state.cfg["token"], "en_US", pinned.certificate
    )
    mon = monitor.Monitor()
    try:
        for flag in (False, True, False):
            state.set_read_only(flag)
            result = mon.submit(storage.read(path))["lab"].result(5)
            assert result["status"] == "online" and result["read_only"] is flag
            assert state.activity()[1] is None
    finally:
        mon.close()


def test_annotations_match_dispatched_methods(monkeypatch):
    from lanpilot_switch.client import mcp_server

    tools = asyncio.run(mcp_server.server.list_tools())
    check_annotations(tools)
    # Exercise the registered functions without constructing a client or using a socket.
    monkeypatch.setattr(mcp_server, "call", lambda route, args: route)
    routed = {}
    for tool in tools:
        if tool.name == "remote_list_hosts":
            continue
        func = getattr(mcp_server, tool.name)
        required = {
            key: "fixture"
            for key, p in inspect.signature(func).parameters.items()
            if p.default is inspect.Parameter.empty
        }
        route = func(**required)
        verb = "GET" if route in client.GET or route == "fs/download" else "POST"
        routed[tool.name] = (verb, "/v1/" + route)
    clipboard = ("GET", "/v1/gui/clipboard")
    download = ("GET", "/v1/fs/download")
    assert routed["remote_gui_clipboard"] == ("POST", clipboard[1])
    assert routed["remote_fs_download"] == download
    health = routed.pop("remote_health")
    assert health == ("GET", "/v1/health")
    assert set(routed.values()) | {clipboard} == server.BUSINESS
    # B may serve reads that save files on A. Clipboard can also write on B.
    local_writes = {download, ("POST", "/v1/gui/screenshot"), ("POST", "/v1/sys/diag_crash")}
    assert {
        routed[name] for name in ("remote_fs_download", "remote_gui_screenshot", "remote_diag_crash")
    } == local_writes
    assert {routed[t] for t in READ_TOOLS - {"remote_list_hosts", "remote_health"}} == (
        server.READ_ONLY - {clipboard} - local_writes
    )
    assert {routed[t] for t in routed.keys() - READ_TOOLS} == (
        (server.BUSINESS - server.READ_ONLY) | local_writes
    )


def test_restriction_is_live_during_cleanup(http, state):
    entered = threading.Event()
    release = threading.Event()

    def slow_release():
        entered.set()
        release.wait(5)

    state.cleanup.append(slow_release)
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(state.set_read_only, True)
        try:
            assert entered.wait(2)
            assert http.get("status").json()["read_only"]
            assert http.get("info").status_code == 200
            denied = http.post("fs/mkdir", json={})
            assert denied.status_code == 403 and denied.json()["detail"] == "只读模式已开启"
        finally:
            release.set()
            pending.result(timeout=3)
            state.cleanup.remove(slow_release)


@pytest.mark.parametrize(("route", "exe"), [("sys/overview", "fixture"), ("sys/diag_crash", None)])
@pytest.mark.parametrize("transition", ["restrict", "restrict_then_unlock", "pause", "deny"])
def test_gpu_probe_has_separate_revocation(http, state, monkeypatch, route, exe, transition):
    # Force a transition after the initial mode check and before job creation.
    original = exec_ops.execute
    calls = []

    def during_probe(request, permit):
        calls.append(permit)
        if transition == "deny":
            raise HTTPException(403, "other denial")
        if transition == "pause":
            state.pause()
        else:
            state.set_read_only(True)
            if transition == "restrict_then_unlock":
                state.set_read_only(False)
        return original(request, permit)

    monkeypatch.setattr(sys_ops.shutil, "which", lambda _: exe)
    monkeypatch.setattr(sys_ops, "eventlog", lambda *_: {"events": []})
    monkeypatch.setattr(gui_ops, "windows", lambda: [])
    monkeypatch.setattr(exec_ops, "execute", during_probe)
    monkeypatch.setattr(exec_ops, "Job", lambda: pytest.fail("revoked probe created a job"))
    result = http.get(route) if route == "sys/overview" else http.post(route, json={})
    assert len(calls) == 1
    if transition == "pause":
        assert result.status_code == 423
    elif transition == "deny":
        assert result.status_code == 403 and result.json()["detail"] == "other denial"
    else:
        assert calls[0].cancelled.is_set()
        assert result.status_code == 200 and result.json()["gpu"] == []
        assert result.json()["memory"]["total"] > 0
