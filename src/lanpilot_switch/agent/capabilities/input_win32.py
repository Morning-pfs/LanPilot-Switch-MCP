"""Win32 input and text clipboard. Tests replace the platform functions."""

import ctypes as C
import os
import time
from contextlib import contextmanager, suppress
from ctypes import wintypes as W

import pywintypes
import win32clipboard as clip
import win32con as wc
import win32gui
import win32process
from fastapi import HTTPException

from lanpilot_switch.agent.config import integer

from .dpi_win32 import api, displays, normalize, physical


class MOUSEINPUT(C.Structure):
    _fields_ = [
        ("dx", W.LONG),
        ("dy", W.LONG),
        ("data", W.DWORD),
        ("flags", W.DWORD),
        ("time", W.DWORD),
        ("extra", C.c_size_t),
    ]


class KEYBDINPUT(C.Structure):
    _fields_ = [
        ("vk", W.WORD),
        ("scan", W.WORD),
        ("flags", W.DWORD),
        ("time", W.DWORD),
        ("extra", C.c_size_t),
    ]


class HARDWAREINPUT(C.Structure):
    _fields_ = [("message", W.DWORD), ("low", W.WORD), ("high", W.WORD)]


class Payload(C.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]


class INPUT(C.Structure):
    _anonymous_ = ("payload",)
    _fields_ = [("type", W.DWORD), ("payload", Payload)]


send_input = api("SendInput", W.UINT, W.UINT, C.POINTER(INPUT), C.c_int)


def send(event):
    C.set_last_error(0)
    if send_input(1, C.byref(event), C.sizeof(INPUT)) != 1:
        raise OSError(f"SendInput 失败 ({C.get_last_error()})，请检查前台窗口和权限")


def key_event(vk, up=False, scan=0, unicode=False):
    extra = 1 if vk in (33, 34, 35, 36, 37, 38, 39, 40, 45, 46, 91, 92, 111, 163, 165) else 0
    return INPUT(type=1, ki=KEYBDINPUT(vk, scan, (4 if unicode else extra) | (2 if up else 0), 0, 0))


def mouse_event(flags, x=0, y=0, data=0):
    return INPUT(type=0, mi=MOUSEINPUT(x, y, data, flags, 0, 0))


KEYS = {
    "ctrl": 17,
    "control": 17,
    "shift": 16,
    "alt": 18,
    "win": 91,
    "windows": 91,
    "esc": 27,
    "escape": 27,
    "return": 13,
    "enter": 13,
    "backspace": 8,
    "space": 32,
    "tab": 9,
    "del": 46,
    "delete": 46,
    "insert": 45,
    "pageup": 33,
    "pagedown": 34,
    "home": 36,
    "end": 35,
    "left": 37,
    "up": 38,
    "right": 39,
    "down": 40,
    "capslock": 20,
    "printscreen": 44,
    "pause": 19,
    "plus": 187,
    "minus": 189,
}
KEYS.update({f"f{i}": 111 + i for i in range(1, 25)})
KEYS.update({k: ord(k.upper()) for k in "abcdefghijklmnopqrstuvwxyz0123456789"})


def keys(spec):
    parts = spec if isinstance(spec, list) else spec.split("+")
    if not 1 <= len(parts) <= 8:
        raise ValueError("按键组合长度无效")
    try:
        return [KEYS[s.lower().strip()] for s in parts]
    except KeyError as exc:
        raise ValueError("未知按键") from exc


@contextmanager
def clipboard():
    for i in range(10):
        try:
            clip.OpenClipboard()
            break
        except pywintypes.error:
            if i == 9:
                raise
            time.sleep(0.01)
    try:
        yield
    finally:
        clip.CloseClipboard()


def read_clip():
    return (
        clip.GetClipboardData(wc.CF_UNICODETEXT)
        if clip.IsClipboardFormatAvailable(wc.CF_UNICODETEXT)
        else None
    )


def set_clip(text):
    clip.EmptyClipboard()
    if text is not None:
        clip.SetClipboardText(text, wc.CF_UNICODETEXT)


def text_only():
    fmt = clip.EnumClipboardFormats(0)
    while fmt:
        if fmt not in (wc.CF_UNICODETEXT, wc.CF_TEXT, wc.CF_OEMTEXT, 16):
            return False
        fmt = clip.EnumClipboardFormats(fmt)
    return True


def guard(hwnd):
    if hwnd and win32process.GetWindowThreadProcessId(hwnd)[1] == os.getpid():
        raise HTTPException(403, "Local panel only")


def guard_pointer(point=None):
    guard(win32gui.WindowFromPoint(point if point is not None else win32gui.GetCursorPos()))


class Inputs:
    def __init__(self, state):
        self.held = {}
        self.lock = state.lock
        state.cleanup.append(self.release)

    def release(self):
        with self.lock:
            events = list(reversed(self.held.values()))
            self.held.clear()
        for event in events:
            with suppress(OSError):
                send(event)

    def down(self, permit, ident, event, up):
        with permit.step():
            if isinstance(ident, str):
                guard_pointer()
            else:
                guard(win32gui.GetForegroundWindow())
            send(event)
            self.held[ident] = up

    def up(self, permit, ident, event):
        with permit.step():
            send(event)
            self.held.pop(ident, None)

    def chord(self, permit, combo):
        try:
            for vk in combo:
                self.down(permit, vk, key_event(vk), key_event(vk, True))
            for vk in reversed(combo):
                self.up(permit, vk, key_event(vk, True))
        except BaseException:
            self.release()
            raise

    def direct(self, permit, text):
        data = text.encode("utf-16-le")
        for i in range(0, len(data), 2):
            unit = data[i] + data[i + 1] * 256
            with permit.step():
                guard(win32gui.GetForegroundWindow())
                send(key_event(0, False, unit, True))
                send(key_event(0, True, unit, True))

    def type_text(self, d, permit):
        guard(win32gui.GetForegroundWindow())
        text = d["text"]
        if not isinstance(text, str) or len(text) > 65536 or "\x00" in text:
            raise ValueError("文本无效或过长")
        method = d.get("method", "clipboard")
        if method not in ("clipboard", "direct"):
            raise ValueError("method 必须为 clipboard 或 direct")
        if method == "clipboard":
            with clipboard():
                if text_only():
                    previous = read_clip()
                    with permit.step():
                        try:
                            set_clip(text)
                        except pywintypes.error:
                            set_clip(previous)
                            raise
                    serial = clip.GetClipboardSequenceNumber()
                else:
                    method = "direct"
        if method == "direct":
            self.direct(permit, text)
        else:
            try:
                self.chord(permit, [17, 86])
                permit.sleep(0.18)
            finally:
                with clipboard():
                    if clip.GetClipboardSequenceNumber() == serial:
                        set_clip(previous)
        return {"typed": len(text), "method": method}

    def keyboard(self, d, permit):
        action = d.get("action", "press")
        if action == "type_text":
            return self.type_text(d, permit)
        combo = keys(d.get("keys", d.get("key", "")))
        if action in ("press", "tap", "hotkey"):
            self.chord(permit, combo)
        elif len(combo) == 1 and action in ("down", "up"):
            k = combo[0]
            if action == "down":
                self.down(permit, k, key_event(k), key_event(k, True))
            else:
                self.up(permit, k, key_event(k, True))
        else:
            raise ValueError("无效键盘动作")
        return {"ok": True}

    def mouse(self, d, permit, window=None):
        topo = displays()
        v = topo["virtual_screen"]

        def point(x, y):
            return physical(x, y, topo, d.get("capture_meta"), window)

        def move(x, y):
            dx = normalize(x, v["left"], v["width"])
            dy = normalize(y, v["top"], v["height"])
            with permit.step():
                guard_pointer((x, y))
                send(mouse_event(0xC001, dx, dy))

        action = d.get("action", "click")
        if action not in {"move", "click", "double_click", "right_click", "middle_click", "drag", "wheel"}:
            raise ValueError("无效鼠标动作")
        button = {"right_click": "right", "middle_click": "middle"}.get(action, d.get("button", "left"))
        down, up = {"left": (2, 4), "right": (8, 16), "middle": (32, 64)}[button]
        target = point(d["to_x"], d["to_y"]) if action == "drag" else None
        if "x" in d or "y" in d or action in ("move", "drag"):
            x, y = point(d["x"], d["y"])
            move(x, y)
        if action == "wheel":
            with permit.step():
                guard_pointer()
                send(mouse_event(0x800, data=integer(d.get("delta", 120), -12000, 12000)))
        elif action != "move":
            for n in range(2 if action == "double_click" else 1):
                if n:
                    permit.sleep(0.06)
                self.down(permit, button, mouse_event(down), mouse_event(up))
                try:
                    if target:
                        delay = integer(d.get("duration_ms", 300), 0, 10000) / 20000
                        for step in range(1, 21):
                            permit.sleep(delay)
                            pos = point_on_line(x, y, target, step)
                            physical(*pos, topo)
                            move(*pos)
                finally:
                    with permit.state.lock:
                        if button in self.held:
                            send(self.held.pop(button))
        return {"ok": True}


def point_on_line(x, y, target, step):
    return (round(x + (target[0] - x) * step / 20), round(y + (target[1] - y) * step / 20))
