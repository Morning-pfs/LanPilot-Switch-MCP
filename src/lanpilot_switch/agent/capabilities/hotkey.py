import ctypes as C
import threading
from ctypes import wintypes as W

from .dpi_win32 import api

MOD = {"ctrl": 2, "alt": 1, "shift": 4, "win": 8}
WM_HOTKEY = 0x0312
WM_QUIT = 0x0012
HOTKEY_ID = 1307


def parse(binding):
    *mods, key = binding.lower().split("+")
    flags = 0x4000
    for part in mods:
        flags |= MOD[part]
    if not mods or key not in [f"f{i}" for i in range(1, 25)]:
        raise ValueError("急停热键需要修饰键和功能键")
    return flags, 111 + int(key[1:])


class Hotkey:
    def __init__(self, state):
        self.state = state
        self.binding = None
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self.run, name="Hotkey", daemon=True)

    def start(self):
        self.thread.start()
        if not self.ready.wait(2):
            self.state.pause()

    def stop(self):
        if self.ready.is_set() and self.thread.is_alive():
            api("PostThreadMessageW", W.BOOL, W.DWORD, W.UINT, W.WPARAM, W.LPARAM)(self.tid, WM_QUIT, 0, 0)
            self.thread.join(1)

    def run(self):
        msg = W.MSG()
        self.tid = threading.get_native_id()
        api("PeekMessageW", W.BOOL, C.POINTER(W.MSG), W.HWND, W.UINT, W.UINT, W.UINT)(
            C.byref(msg), None, 0, 0, 0
        )
        register = api("RegisterHotKey", W.BOOL, W.HWND, C.c_int, W.UINT, W.UINT)
        for binding in (self.state.cfg["hotkey"], "ctrl+alt+f11"):
            try:
                if register(None, HOTKEY_ID, *parse(binding)):
                    self.binding = binding
                    break
            except (KeyError, ValueError, AttributeError):
                continue
        if not self.binding:
            self.state.pause()
        self.ready.set()
        if not self.binding:
            return
        get = api("GetMessageW", C.c_int, C.POINTER(W.MSG), W.HWND, W.UINT, W.UINT)
        try:
            while True:
                code = get(C.byref(msg), None, 0, 0)
                if code <= 0:
                    if code == -1:
                        self.binding = None
                        self.state.pause()
                    break
                if msg.message == WM_HOTKEY and msg.wParam == HOTKEY_ID:
                    self.state.pause()
        finally:
            api("UnregisterHotKey", W.BOOL, W.HWND, C.c_int)(None, HOTKEY_ID)
