import gc
import os
import socket
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from lanpilot_switch.agent.capabilities.dpi_win32 import enable_dpi

enable_dpi()
from lanpilot_switch.agent.capabilities import input_win32
from lanpilot_switch.agent.config import State
from lanpilot_switch.agent.server import Service

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def deny_real_input(monkeypatch, tmp_path):
    for name in list(os.environ):
        if name.startswith("LANPILOT_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    monkeypatch.setenv("LANPILOT_CONFIG", str(tmp_path / "client" / "config.json"))

    def fail(*_args, **_kwargs):
        pytest.fail("real user input and clipboard changes are forbidden in tests")

    monkeypatch.setattr(input_win32, "send_input", fail)
    monkeypatch.setattr(input_win32.clip, "OpenClipboard", fail)
    yield
    # Tcl variables must be collected on the GUI thread, not a later ASGI worker.
    if "tkinter" in sys.modules:
        gc.collect()


@pytest.fixture(scope="session")
def target():
    process = subprocess.Popen(
        [sys.executable, "-B", "-m", "tests.desktop_target"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        cwd=ROOT,
    )
    try:
        hwnd = int(process.stdout.readline())
        yield hwnd
    finally:
        process.stdin.close()
        process.stdout.close()
        try:
            process.wait(8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)
        assert process.returncode == 0


def exclusive(port):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", port))
        return sock.getsockname()[1]


@pytest.fixture
def state(tmp_path):
    return State(tmp_path / "cfg" / "config.json")


@pytest.fixture
def live(state):
    svc = Service(state, "127.0.0.1", 0)
    svc.start()
    try:
        yield svc
    finally:
        assert svc.stop()
        assert svc.error is None
        assert exclusive(svc.port) == svc.port


@pytest.fixture
def http(live):
    with httpx.Client(
        base_url=f"http://127.0.0.1:{live.port}/v1/",
        trust_env=False,
        timeout=60,
        headers={"Authorization": "Bearer " + live.state.cfg["token"], "X-Client-Name": "local-qa"},
    ) as c:
        yield c


@pytest.fixture
def client_env(live):
    return dict(
        os.environ,
        LANPILOT_URL=f"http://127.0.0.1:{live.port}",
        LANPILOT_TOKEN=live.state.cfg["token"],
        LANPILOT_CLIENT="entry-qa",
    )


@pytest.fixture
def pinned(state):
    service = Service(state, "127.0.0.1", 0, tls=True)
    service.start()
    try:
        yield service
    finally:
        assert service.stop()
