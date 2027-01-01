"""All rectangles are half-open and in physical virtual-desktop pixels."""

import ctypes as C
from ctypes import wintypes as W

user32 = C.WinDLL("user32", use_last_error=True)


def api(name, result, *args, lib=user32):
    function = getattr(lib, name)
    function.restype = result
    function.argtypes = args
    return function


def enable_dpi():
    try:
        if api("SetProcessDpiAwarenessContext", W.BOOL, W.HANDLE)(-4) or dpi_mode() == "PMv2":
            return "PMv2"
    except AttributeError:
        pass
    try:
        api("SetProcessDpiAwareness", C.c_long, C.c_int, lib=C.windll.shcore)(2)
    except (AttributeError, OSError):
        pass
    return dpi_mode()


def dpi_mode():
    try:
        current = api("GetThreadDpiAwarenessContext", W.HANDLE)()
        same = api("AreDpiAwarenessContextsEqual", W.BOOL, W.HANDLE, W.HANDLE)
        return "PMv2" if same(current, -4) else "PMv1" if same(current, -3) else "unknown"
    except AttributeError:
        return "unknown"


def rect(left, top, right, bottom):
    return dict(left=left, top=top, right=right, bottom=bottom, width=right - left, height=bottom - top)


def displays():
    import win32api

    monitors = []
    for handle, _, bounds in win32api.EnumDisplayMonitors():
        info = win32api.GetMonitorInfo(handle)
        x, y = W.UINT(), W.UINT()
        try:
            hr = api(
                "GetDpiForMonitor",
                C.c_long,
                W.HANDLE,
                C.c_int,
                C.POINTER(W.UINT),
                C.POINTER(W.UINT),
                lib=C.windll.shcore,
            )(int(handle), 0, C.byref(x), C.byref(y))
        except (AttributeError, OSError):
            hr = -1
        monitors.append(
            dict(
                **rect(*bounds),
                primary=bool(info["Flags"] & 1),
                device=info["Device"],
                dpi=x.value if hr == 0 else None,
            )
        )
    monitors.sort(key=lambda m: (not m["primary"], m["device"]))
    for i, m in enumerate(monitors, 1):
        m["index"] = i
    left, top, w, h = (win32api.GetSystemMetrics(i) for i in (76, 77, 78, 79))
    return dict(monitors=monitors, virtual_screen=rect(left, top, left + w, top + h), dpi_mode=dpi_mode())


def normalize(pixel, origin, size):
    p = pixel - origin
    if not 0 <= p < size or size > 65536:
        raise ValueError("坐标超出桌面或桌面跨度超过 65536")
    # floor(v * size / 65536) must equal p. For narrow bins the
    # floored midpoint can be below the first representable integer.
    first = (p * 65536 + size - 1) // size
    midpoint = (p * 65536 + 32768) // size
    return max(first, midpoint)


def physical(x, y, topology, meta=None, window=None):
    x, y = int(x), int(y)
    if meta is not None and window is not None:
        raise ValueError("截图坐标与窗口坐标不可混用")
    if meta is not None:
        if meta.get("monitors", topology["monitors"]) != topology["monitors"]:
            raise ValueError("屏幕布局已变化，请重新截图")
        r = meta["capture_rect"]
        size = meta["image_size"]
        w, h = int(size["width"]), int(size["height"])
        if not 0 <= x < w or not 0 <= y < h:
            raise ValueError("超出截图边界")
        x = int(r["left"]) + (2 * x + 1) * int(r["width"]) // (2 * w)
        y = int(r["top"]) + (2 * y + 1) * int(r["height"]) // (2 * h)
    elif window is not None:
        if not 0 <= x < window["width"] or not 0 <= y < window["height"]:
            raise ValueError("超出窗口边界")
        x += window["left"]
        y += window["top"]
    if not any(m["left"] <= x < m["right"] and m["top"] <= y < m["bottom"] for m in topology["monitors"]):
        raise ValueError("坐标不在任何显示器上")
    return x, y
