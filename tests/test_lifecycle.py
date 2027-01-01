"""Exercise Tk + Uvicorn in a short-lived process. Only the fixture window can exit."""

import json
import socket
import subprocess
import sys
import time

import httpx
import psutil
import pytest

from lanpilot_switch.agent.config import unprotect_token

from .conftest import ROOT, exclusive


@pytest.mark.parametrize("action", ["X", "button", "deadline"])
def test_panel_exit(tmp_path, action):
    cfg = tmp_path / "cfg" / "config.json"
    port = exclusive(0)
    cmd = [sys.executable, "-B", "-m", "tests.panel_probe", str(cfg), str(port), action]
    process = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.PIPE)
    job = None
    peer = None
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}/v1/", trust_env=False, timeout=5) as client:
            for _ in range(120):
                assert process.poll() is None
                if cfg.exists():
                    try:
                        assert client.get("health").json()["ok"]
                        break
                    except httpx.ConnectError:
                        pass
                time.sleep(0.1)
            else:
                pytest.fail("Tk service startup timeout")
            if action == "deadline":
                job = psutil.Process(int(cfg.with_suffix(".pid").read_text(encoding="ascii")))
            if action == "X":
                client.headers["Authorization"] = "Bearer " + unprotect_token(
                    json.loads(cfg.read_text("utf8"))
                )
                started = client.post(
                    "exec",
                    json={
                        "shell": "program",
                        "program": sys.executable,
                        "args": ["-c", "import time;time.sleep(45)"],
                        "detached": True,
                    },
                )
                assert started.status_code == 200
                job = psutil.Process(started.json()["pid"])
                dest = tmp_path / "unfinished.bin"
                req = client.build_request(
                    "POST", "fs/upload", params={"path": str(dest), "sha256": "0" * 64}, content=b"x" * 1000
                )
                peer = socket.create_connection(("127.0.0.1", port), timeout=6)
                head = b"POST " + req.url.raw_path + b" HTTP/1.1\r\n"
                peer.sendall(
                    head + b"".join(k + b": " + v + b"\r\n" for k, v in req.headers.raw) + b"\r\nxyz"
                )
                for _ in range(60):
                    if list(tmp_path.glob(".lanpilot-*")):
                        break
                    time.sleep(0.05)
                assert list(tmp_path.glob(".lanpilot-*"))
        start = time.monotonic()
        process.stdin.close()
        if peer:
            try:
                peer.recv(1024)
            except ConnectionResetError:
                pass
            peer.close()
        expected = 1 if action == "deadline" else 0
        assert process.wait(12) == expected
        elapsed = time.monotonic() - start
        if job:
            job.wait(4)
            assert not job.is_running()
            if action == "X":
                assert not dest.exists() and not list(tmp_path.glob(".lanpilot-*"))
            else:
                assert elapsed < 6
        assert not psutil.pid_exists(process.pid)
        assert exclusive(port) == port
        print(f"Tk {action}, exit={expected} after {elapsed:.2f}s, port {port} rebound, no live job")
    finally:
        if peer:
            peer.close()
        process.stdin.close()
        if process.poll() is None:
            children = psutil.Process(process.pid).children(recursive=True)
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                for child in reversed(children):
                    if child.is_running():
                        child.kill()
                process.kill()
                process.wait(4)
                psutil.wait_procs(children, 4)
        if job and job.is_running():
            job.kill()
            job.wait(4)
