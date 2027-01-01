import ctypes
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from lanpilot_switch.agent.capabilities import dpi_win32 as dpi
from lanpilot_switch.agent.capabilities import exec_ops, fs_ops, gui_ops, hotkey, sys_ops
from lanpilot_switch.agent.capabilities import input_win32 as inp
from lanpilot_switch.agent.config import Permit, State


@pytest.mark.parametrize("size", [1, 2, 3, 1920, 3840, 7680, 32768, 32769, 49151, 65534, 65535, 65536])
def test_bin_midpoints(size):
    positions = [dpi.normalize(p - 2000, -2000, size) for p in range(size)]
    assert positions == sorted(positions)
    assert all(0 <= v <= 65535 and v * size // 65536 == p for p, v in enumerate(positions))


def test_physical():
    topology = {"monitors": [dpi.rect(-1920, -300, 0, 780), dpi.rect(0, 0, 2560, 1440)]}
    meta = {"capture_rect": dpi.rect(-1920, -300, 0, 780), "image_size": {"width": 960, "height": 540}}
    assert dpi.physical(0, 0, topology, meta) == (-1919, -299)
    assert dpi.physical(959, 539, topology, meta) == (-1, 779)
    assert dpi.physical(8, 6, topology, window=dpi.rect(-91, 20, 0, 40)) == (-83, 26)
    with pytest.raises(ValueError):
        dpi.physical(-1, 800, topology)
    with pytest.raises(ValueError):
        dpi.physical(0, 0, topology, dict(meta, monitors=[]))
    with pytest.raises(ValueError):
        dpi.normalize(0, 0, 65537)


def test_mouse_and_abi(state, monkeypatch):
    monkeypatch.setattr(inp.win32gui, "GetCursorPos", lambda: (10, 10))
    monkeypatch.setattr(inp.win32gui, "WindowFromPoint", lambda point: 0)
    assert ctypes.sizeof(inp.INPUT) == (40 if ctypes.sizeof(ctypes.c_void_p) == 8 else 28)
    assert inp.INPUT.payload.offset == ctypes.sizeof(ctypes.c_void_p)
    events = []

    def send(n, pointer, size):
        assert n == 1 and size == ctypes.sizeof(inp.INPUT)
        m = pointer._obj.mi
        events.append((m.dx, m.dy, m.flags))
        return 1

    monkeypatch.setattr(inp, "send_input", send)
    monkeypatch.setattr(
        inp,
        "displays",
        lambda: {
            "virtual_screen": dpi.rect(-1920, -240, 1920, 1080),
            "monitors": [dpi.rect(-1920, -240, 0, 840), dpi.rect(0, 0, 1920, 1080)],
        },
    )
    driver = inp.Inputs(state)
    permit = Permit(state)
    driver.mouse(dict(action="double_click", x=-1920, y=-240), permit)
    assert events[0] == (8, 24, 0xC001)
    assert [e[2] for e in events[1:]] == [2, 4, 2, 4]
    driver.mouse(dict(action="drag", x=-1900, y=0, to_x=50, to_y=100, duration_ms=0), permit)
    assert events[-1][2] == 4 and not driver.held
    for action in ("wheel", "right_click", "middle_click"):
        driver.mouse({"action": action}, permit)
    monkeypatch.setattr(inp, "send_input", lambda *_: 0)
    with pytest.raises(OSError):
        driver.mouse({"action": "move", "x": 1, "y": 2}, permit)


def test_keyboard_clipboard(state, monkeypatch):
    keyboard = inp.Inputs(state)
    permit = Permit(state)
    sent = []
    monkeypatch.setattr(inp, "send", lambda e: sent.append((e.ki.vk, e.ki.scan, e.ki.flags)))
    fake = SimpleNamespace(value="原剪贴板", serial=1)

    def write(text, _):
        fake.value = text
        fake.serial += 1

    monkeypatch.setattr(
        inp,
        "clip",
        SimpleNamespace(
            OpenClipboard=lambda: None,
            CloseClipboard=lambda: None,
            GetClipboardSequenceNumber=lambda: fake.serial,
            EnumClipboardFormats=lambda _: 0,
            IsClipboardFormatAvailable=lambda _: True,
            GetClipboardData=lambda _: fake.value,
            EmptyClipboard=lambda: None,
            SetClipboardText=write,
        ),
    )
    keyboard.type_text({"text": "中文输入"}, permit)
    assert fake.value == "原剪贴板" and fake.serial == 3
    assert [vk for vk, _, _ in sent] == [17, 86, 86, 17]
    keyboard.type_text({"text": "汉🐇", "method": "direct"}, permit)
    assert [flags for _, _, flags in sent[4:]] == [4, 6] * 3
    keyboard.keyboard({"key": "ctrl", "action": "down"}, permit)
    state.pause()
    assert not keyboard.held and sent[-1] == (17, 0, 2)
    assert inp.keys("ctrl+shift+esc") == [17, 16, 27]
    assert inp.keys("win+r") == [91, 82]
    assert hotkey.parse("Ctrl+Alt+F12") == (0x4003, 123)


@pytest.mark.parametrize("fallback", [False, True])
def test_mock_hotkey_thread(state, monkeypatch, fallback):
    ids = []
    bindings = []

    def register(*args):
        ids.append(threading.get_native_id())
        bindings.append(args[-1])
        return not fallback or len(bindings) > 1

    observed = []
    pending = Permit(state, read=True)

    def get_message(msg, *_):
        observed.append(state.paused)
        if len(observed) > 2:
            return 0
        msg._obj.message = hotkey.WM_HOTKEY
        msg._obj.wParam = hotkey.HOTKEY_ID
        return 1

    def api(name, *_):
        fn = {
            "RegisterHotKey": register,
            "PeekMessageW": lambda *_: 1,
            "GetMessageW": get_message,
            "UnregisterHotKey": lambda *_: ids.append(threading.get_native_id()),
        }
        return fn[name]

    monkeypatch.setattr(hotkey, "api", api)
    hk = hotkey.Hotkey(state)
    hk.start()
    hk.thread.join(1)
    assert bindings == ([123, 122] if fallback else [123])
    assert hk.binding == ("ctrl+alt+f11" if fallback else "ctrl+alt+f12")
    assert len(ids) == len(bindings) + 1 and len(set(ids)) == 1
    assert observed == [False, True, True] and state.paused
    state.resume_local()
    assert not state.paused
    with pytest.raises(HTTPException):
        pending.check()


def test_empty_desktop_clears_stale_win32_error(monkeypatch):
    import win32api

    def empty(callback, data):
        assert win32api.GetLastError() == 0

    monkeypatch.setattr(gui_ops.win32gui, "EnumWindows", empty)
    win32api.SetLastError(18)
    assert gui_ops.windows() == []


def test_window_close_only_mock(state, monkeypatch):
    mock = Mock()
    monkeypatch.setattr(gui_ops, "target", lambda *_a, **_k: 245)
    monkeypatch.setattr(gui_ops, "win32process", SimpleNamespace(GetWindowThreadProcessId=lambda _: (0, 0)))
    monkeypatch.setattr(gui_ops, "win32gui", SimpleNamespace(PostMessage=mock))
    gui_ops.window_action({"action": "close"}, Permit(state))
    mock.assert_called_once_with(245, 16, 0, 0)


def test_hotkey_unavailable_stays_paused(state, monkeypatch):
    state.pause()
    monkeypatch.setattr(hotkey, "api", lambda *_: lambda *_args: 0)
    hk = hotkey.Hotkey(state)
    hk.start()
    hk.thread.join(1)
    assert hk.binding is None and state.paused and not hk.thread.is_alive()


def test_sequence_revocation(state, monkeypatch):
    gui = gui_ops.Desktop(state)
    calls = []

    def step(op, _, permit):
        calls.append(op)
        state.pause()
        state.resume_local()

    monkeypatch.setattr(gui, "one", step)
    with pytest.raises(HTTPException) as e:
        gui.sequence({"steps": [{"op": "keyboard"}, {"op": "mouse"}]}, Permit(state))
    assert e.value.status_code == 423 and e.value.detail["completed"] == 1 and calls == ["keyboard"]


@pytest.mark.parametrize(
    "s",
    [
        "format X:",
        "diskpart",
        "rd /s /q C:\\",
        "Remove-Item -Recurse -Force 'C:\\'",
        "bcdedit /delete {test}",
        r"C:\Windows\System32\diskpart.exe",
        "echo 1 & rd /s /q C:\\*",
    ],
)
def test_command_guard_without_execution(s):
    with pytest.raises(HTTPException) as exc:
        exec_ops.command_line({"command": s}, True)
    assert exc.value.status_code == 403


@pytest.mark.parametrize(
    "s",
    [
        "C:\\",
        "D:\\",
        r"C:\Windows",
        r"C:\Users",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\Windows\System32",
        r"C:\Windows\System32\drivers\etc\hosts",
        r"C:\Program Files\Example\foo",
        r"C:\Program Files (x86)\Example",
        r"C:\temp\..\Windows",
        r"\\?\C:\Users",
        r"C:\Users.",
    ],
)
def test_protected_directories(state, s):
    with pytest.raises(HTTPException) as e:
        fs_ops.checked(state, s, True)
    assert e.value.status_code == 403


def test_core_processes(state, monkeypatch):
    for name in (
        "System",
        "csrss.exe",
        "lsass.exe",
        "smss.exe",
        "wininit.exe",
        "services.exe",
        "winlogon.exe",
    ):
        p = Mock(pid=987654)
        p.name.return_value = name
        monkeypatch.setattr(sys_ops.psutil, "Process", lambda _pid: p)
        with pytest.raises(HTTPException) as e:
            sys_ops.kill({"pid": p.pid, "tree": True}, Permit(state))
        assert e.value.status_code == 403
        p.kill.assert_not_called()


def test_state(state):
    assert state.cfg["token"] == State(state.path).cfg["token"]
    assert state.allowed("::ffff:127.0.0.1") and not state.allowed("203.0.113.5")
    assert not state.allowed("100.64.0.1")
    assert not state.allowed("localhost")
    assert not state.allowed("")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("min_free_bytes", -1),
        ("upload_timeout_sec", False),
        ("max_upload_bytes", 0),
        ("max_upload_bytes", 2**63),
    ],
)
def test_transfer_limits(state, key, value):
    import json

    assert state.cfg["max_upload_bytes"] == 2**30
    state.path.write_text(json.dumps({**json.loads(state.raw), key: value}), encoding="utf8")
    with pytest.raises(ValueError, match=key):
        type(state)(state.path)


def test_rotated_token_is_not_a_label(state):
    import secrets

    old = state.cfg["token"]
    state.cfg["token"] = secrets.token_urlsafe()
    state.audit(old, "127.0.0.1", "GET", "/v1/info", 200, 0)
    assert old not in state.log.read_text(encoding="utf8")
