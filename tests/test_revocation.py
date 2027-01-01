"""Fault injection confined to our own service, child processes and tmp_path."""

import asyncio
import hashlib
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import psutil
import pytest
from fastapi import HTTPException

from lanpilot_switch.agent.capabilities import exec_ops, fs_ops, gui_ops, uia_worker
from lanpilot_switch.agent.config import Permit
from lanpilot_switch.client.client import Remote


def test_pause_during_cleanup(http, state):
    reached = threading.Event()
    finish = threading.Event()

    def slow_release():
        reached.set()
        finish.wait(5)

    state.cleanup.append(slow_release)
    with ThreadPoolExecutor(1) as pool:
        paused = pool.submit(state.pause)
        try:
            assert reached.wait(2)
            t = time.monotonic()
            assert http.get("health", timeout=2).json()["paused"]
            assert http.get("info", timeout=2).status_code == 423
            print(f"health and 423 during blocked cleanup {(time.monotonic() - t) * 1000:.0f}ms")
        finally:
            finish.set()
            paused.result(2)
            state.cleanup.remove(slow_release)


def test_cancel_pending_screenshot(http, state, monkeypatch):
    capturing = threading.Event()
    done = threading.Event()

    def capture(_):
        capturing.set()
        done.wait(4)
        return {"image_base64": "stale_frame"}

    monkeypatch.setattr(gui_ops, "screenshot", capture)
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(http.post, "gui/screenshot", json={})
        try:
            assert capturing.wait(2)
            state.pause()
            state.resume_local()
        finally:
            done.set()
        r = pending.result(3)
        assert r.status_code == 423 and "stale_frame" not in r.text


def test_stop_recursive_delete(state, tmp_path, monkeypatch):
    directory = tmp_path / "fixture"
    directory.mkdir()
    files = [directory / f"{i}.txt" for i in range(8)]
    for path in files:
        path.write_text("test", encoding="utf8")
    original = fs_ops.Path.unlink

    def remove_first(self):
        assert self.parent == directory
        original(self)
        state.pause()

    with monkeypatch.context() as mp:
        mp.setattr(fs_ops.Path, "unlink", remove_first)
        with pytest.raises(HTTPException) as exc:
            fs_ops.operate("delete", {"path": str(directory), "recursive": True}, Permit(state))
    assert exc.value.status_code == 423 and sum(p.exists() for p in files) == 7 and not state.writing
    state.resume_local()
    fs_ops.operate("delete", {"path": str(directory), "recursive": True}, Permit(state))
    assert not directory.exists()


@pytest.mark.parametrize("reason", ["assignment-failed", "paused-during-create"])
def test_suspended_child_never_resumed(state, monkeypatch, reason):
    started = []
    real_create = exec_ops.win32process.CreateProcess

    def create(*args):
        result = real_create(*args)
        started.append(psutil.Process(result[2]))
        if reason == "paused-during-create":
            state.pause()
        return result

    resume = Mock(side_effect=AssertionError("a suspended process must not run"))
    assign = Mock(side_effect=OSError("mock job assignment failure"))
    monkeypatch.setattr(exec_ops.win32process, "CreateProcess", create)
    monkeypatch.setattr(exec_ops.win32process, "ResumeThread", resume)
    monkeypatch.setattr(exec_ops.win32job, "AssignProcessToJobObject", assign)
    try:
        with pytest.raises(HTTPException if reason == "paused-during-create" else OSError):
            exec_ops.execute(
                {"shell": "program", "program": sys.executable, "args": ["-c", "pass"]}, Permit(state)
            )
        assert len(started) == 1
        started[0].wait(3)
        assert not started[0].is_running()
        assert assign.call_count == int(reason == "assignment-failed")
        resume.assert_not_called()
        assert not state.cleanup
    finally:
        for proc in started:
            if proc.is_running():
                proc.kill()
                proc.wait(3)


def blocked_provider(conn):
    assert conn.recv_bytes() == b"assigned"
    conn.recv()
    time.sleep(30)


@pytest.mark.parametrize("reason", ["pause", "timeout", "close"])
def test_stalled_provider(state, monkeypatch, reason):
    monkeypatch.setattr(uia_worker, "worker", blocked_provider)
    uia = uia_worker.UIA()
    if reason == "timeout":
        uia.timeout = 0.5
    with ThreadPoolExecutor(1) as pool:
        try:
            future = pool.submit(uia.query, Permit(state), 1, 1, 1)
            for _ in range(200):
                if uia.child is not None or future.done():
                    break
                time.sleep(0.01)
            if future.done():
                future.result()
            proc = psutil.Process(uia.child.pid)
            if reason == "pause":
                state.pause()
            if reason == "close":
                state.stop()
            with pytest.raises(HTTPException) as exc:
                future.result(6)
            assert exc.value.status_code == (504 if reason == "timeout" else 423)
            proc.wait(2)
            assert not proc.is_running() and uia.child is None
        finally:
            state.stop()
            uia.close()


def test_cancel_backpressured_download(state, tmp_path):
    source = tmp_path / "stream.bin"
    source.write_bytes(b"x" * 2 * fs_ops.CHUNK)
    response = fs_ops.download(source, Permit(state))

    async def exercise():
        entered = asyncio.Event()

        async def slow_send(message):
            if message["type"] == "http.response.body":
                entered.set()
                await asyncio.Event().wait()

        task = asyncio.create_task(
            response({"type": "http", "asgi": {"spec_version": "2.4"}}, None, slow_send)
        )
        await asyncio.wait_for(entered.wait(), 2)
        state.pause()
        with pytest.raises(ConnectionAbortedError):
            await asyncio.wait_for(task, 2)

    asyncio.run(exercise())
    assert response.stream.closed
    assert all(state.transfers.acquire(False) for _ in range(4))


def test_same_length_corruption(tmp_path, monkeypatch):
    monkeypatch.setenv("LANPILOT_URL", "http://127.0.0.1")
    monkeypatch.setenv("LANPILOT_TOKEN", secrets.token_urlsafe(32))
    dest = tmp_path / "original.bin"
    dest.write_bytes(b"unchanged")
    remote = Remote()
    remote.close()

    def corrupt(request):
        return httpx.Response(
            200,
            content=b"bad",
            headers={"Content-Length": "3", "X-Content-SHA256": hashlib.sha256(b"abc").hexdigest()},
        )

    remote.http = httpx.Client(
        transport=httpx.MockTransport(corrupt), base_url="http://127.0.0.1/", trust_env=False
    )
    try:
        with pytest.raises(ValueError, match="SHA-256"):
            remote.pull("remote", dest)
        assert dest.read_bytes() == b"unchanged" and not list(tmp_path.glob(".lanpilot-*"))
    finally:
        remote.close()


def test_upload_limits_recover(http, state, tmp_path, monkeypatch):
    dest = tmp_path / "data.bin"
    dest.write_bytes(b"unchanged")

    def upload():
        return http.post(
            "fs/upload",
            params={"path": str(dest), "sha256": hashlib.sha256(b"new").hexdigest()},
            content=b"new",
        )

    with monkeypatch.context() as mp:
        mp.setattr(fs_ops.shutil, "disk_usage", lambda _path: SimpleNamespace(free=2))
        assert upload().status_code == 507
    with monkeypatch.context() as mp:
        mp.setitem(state.cfg, "upload_timeout_sec", 0)
        assert upload().status_code == 408
    for _ in range(4):
        assert state.transfers.acquire(False)
    try:
        assert upload().status_code == 429
    finally:
        for _ in range(4):
            state.transfers.release()
    assert not state.writing and not list(tmp_path.glob(".lanpilot-*"))
    assert dest.read_bytes() == b"unchanged"
    assert upload().status_code == 200 and dest.read_bytes() == b"new"
