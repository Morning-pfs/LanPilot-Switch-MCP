import base64
import io
import os
import threading

import mss
import psutil
import pywintypes
import win32api
import win32con as wc
import win32gui
import win32process
from fastapi import HTTPException
from mss.exception import ScreenShotError
from PIL import Image, ImageGrab

from lanpilot_switch.agent.config import integer

from . import input_win32 as inputs
from .dpi_win32 import W, api, displays, rect
from .uia_worker import UIA


def window_info(hwnd):
    _, pid = win32process.GetWindowThreadProcessId(hwnd)
    try:
        name = psutil.Process(pid).name()
    except psutil.Error:
        name = ""
    return dict(
        hwnd=hwnd,
        title=win32gui.GetWindowText(hwnd)[:512],
        pid=pid,
        process_name=name,
        class_name=win32gui.GetClassName(hwnd),
        rect=rect(*win32gui.GetWindowRect(hwnd)),
        is_minimized=bool(win32gui.IsIconic(hwnd)),
        is_maximized=win32gui.GetWindowPlacement(hwnd)[1] == wc.SW_SHOWMAXIMIZED,
        is_foreground=hwnd == win32gui.GetForegroundWindow(),
    )


def windows():
    result = []

    def visit(hwnd, _):
        try:
            if win32gui.IsWindowVisible(hwnd):
                result.append(window_info(hwnd))
        except pywintypes.error:
            pass
        return True

    # An empty desktop can leave GetLastError unchanged. pywin32 would
    # otherwise report an unrelated error from the preceding operation.
    win32api.SetLastError(0)
    win32gui.EnumWindows(visit, None)
    return result


def target(d, explicit=False):
    if d.get("hwnd"):
        hwnd = int(d["hwnd"])
    elif d.get("title"):
        matches = [w["hwnd"] for w in windows() if d["title"].casefold() in w["title"].casefold()]
        if len(matches) != 1:
            raise HTTPException(409, "标题未匹配唯一窗口，请使用 hwnd")
        hwnd = matches[0]
    elif not explicit:
        hwnd = win32gui.GetForegroundWindow()
    else:
        raise ValueError("请指定 hwnd 或 title")
    if not hwnd or not win32gui.IsWindow(hwnd):
        raise HTTPException(404, "未找到窗口")
    inputs.guard(hwnd)
    return hwnd


def screenshot(d):
    topo = displays()
    hwnd = None
    if d.get("hwnd") or d.get("title"):
        hwnd = target(d)
        if win32gui.IsIconic(hwnd):
            raise HTTPException(409, "窗口已最小化")
        region = rect(*win32gui.GetWindowRect(hwnd))
    elif d.get("monitor"):
        region = topo["monitors"][integer(d["monitor"], 1, len(topo["monitors"])) - 1]
    else:
        region = topo["virtual_screen"]
    w, h = region["width"], region["height"]
    if min(w, h) < 1 or w * h > 64_000_000:
        raise ValueError("无效截图尺寸或像素过多")
    backend = "mss"
    try:
        with mss.MSS() as capture:
            pic = capture.grab({k: region[k] for k in ("left", "top", "width", "height")})
            im = Image.frombytes("RGB", pic.size, pic.bgra, "raw", "BGRX")
    except ScreenShotError as exc:
        if not hwnd:
            raise HTTPException(409, "桌面无法读取，请检查亮屏会话或指定可见窗口 hwnd") from exc
        backend = "PrintWindow"
        im = ImageGrab.grab(window=hwnd).convert("RGB")
        # Pillow's window capture returns the client area, excluding non-client borders.
        _, _, w, h = win32gui.GetClientRect(hwnd)
        left, top = win32gui.ClientToScreen(hwnd, (0, 0))
        region = rect(left, top, left + w, top + h)
    if im.size != (w, h):
        raise HTTPException(409, "截图尺寸变化，请重试")
    dim = integer(d.get("max_dim", 1600), 1, 8192)
    im.thumbnail((dim, dim), Image.Resampling.LANCZOS)
    fmt = d.get("format", "jpeg").lower()
    if fmt not in ("jpeg", "png"):
        raise ValueError("仅支持 jpeg/png")
    buffer = io.BytesIO()
    im.save(buffer, format=fmt, quality=integer(d.get("quality", 85), 1, 100))
    if buffer.tell() > 16 * 1024 * 1024:
        raise HTTPException(413, "请降低截图尺寸")
    return dict(
        image_base64=base64.b64encode(buffer.getbuffer()).decode("ascii"),
        format=fmt,
        mime_type="image/" + fmt,
        backend=backend,
        capture_rect=region,
        image_size=dict(width=im.width, height=im.height),
        scale_x=w / im.width,
        scale_y=h / im.height,
        monitors=topo["monitors"],
    )


def window_action(d, permit):
    hwnd = target(d, explicit=True)
    action = d["action"]
    if win32process.GetWindowThreadProcessId(hwnd)[1] == os.getpid():
        raise HTTPException(403, "控制面板只允许本地操作")
    show = api("ShowWindowAsync", W.BOOL, W.HWND, W.INT)
    with permit.step():
        if action == "activate":
            if win32gui.IsIconic(hwnd):
                show(hwnd, wc.SW_RESTORE)
            api("BringWindowToTop", W.BOOL, W.HWND)(hwnd)
            api("SetForegroundWindow", W.BOOL, W.HWND)(hwnd)
        elif action in ("minimize", "maximize", "restore"):
            show(
                hwnd,
                {"minimize": wc.SW_MINIMIZE, "maximize": wc.SW_MAXIMIZE, "restore": wc.SW_RESTORE}[action],
            )
        elif action in ("move", "resize"):
            r = rect(*win32gui.GetWindowRect(hwnd))
            win32gui.SetWindowPos(
                hwnd,
                0,
                int(d.get("x", r["left"])),
                int(d.get("y", r["top"])),
                integer(d.get("width", r["width"]), 1, 65536),
                integer(d.get("height", r["height"]), 1, 65536),
                wc.SWP_NOZORDER | wc.SWP_NOACTIVATE | 0x4000,
            )
        elif action == "close":
            win32gui.PostMessage(hwnd, wc.WM_CLOSE, 0, 0)
        else:
            raise ValueError("未知窗口动作")
    if action == "activate" and hwnd != win32gui.GetForegroundWindow():
        permit.sleep(0.12)
        if hwnd != win32gui.GetForegroundWindow():
            raise HTTPException(409, "Windows 拒绝切换前台窗口，请在 B 机激活")
    return {"ok": True, "hwnd": hwnd}


class Desktop:
    def __init__(self, state):
        self.uia = UIA()
        self.input = inputs.Inputs(state)
        self.actions = threading.Lock()
        self.captures = threading.BoundedSemaphore(2)

    def tree(self, d, permit):
        return self.uia.query(
            permit,
            target(d),
            integer(d.get("max_depth", 4), 0, 16),
            integer(d.get("max_nodes", 120), 1, 1000),
        )

    def click_element(self, d, permit):
        conditions = {k: d[k] for k in ("name", "automation_id", "control_type") if d.get(k)}
        if not conditions:
            raise ValueError("至少指定一个定位条件")
        hwnd = target(d)
        if win32process.GetWindowThreadProcessId(hwnd)[1] == os.getpid():
            raise HTTPException(403, "控制面板只允许本地操作")

        def locate(node):
            if all(node[k] == val for k, val in conditions.items()):
                yield node
            for child in node["children"]:
                yield from locate(child)

        result = self.tree(dict(d, hwnd=hwnd), permit)
        found = list(locate(result["tree"]))
        if len(found) != 1 or not found[0]["enabled"]:
            raise HTTPException(409, "控件不唯一、不可用或未找到，请检查控件树")
        if win32gui.GetForegroundWindow() != hwnd:
            raise HTTPException(409, "请先激活目标窗口")
        r = found[0]["rect"]
        if min(r["width"], r["height"]) < 1:
            raise HTTPException(409, "控件没有可点击区域")
        x, y = r["left"] + r["width"] // 2, r["top"] + r["height"] // 2
        hit = win32gui.WindowFromPoint((x, y))
        if hit != hwnd and not win32gui.IsChild(hwnd, hit):
            raise HTTPException(409, "控件被遮挡")
        self.input.mouse({"x": x, "y": y}, permit)
        if "text" in d:
            permit.sleep(0.1)
            self.input.type_text(d, permit)
        return {"clicked": True, "rect": r}

    def one(self, op, d, permit):
        permit.check()
        if d.get("hwnd") and op in {"keyboard", "type_text"}:
            target(d)
        if op == "windows":
            return {"windows": windows()}
        if op == "screenshot":
            with self.captures:
                permit.check()
                image = screenshot(d)
                permit.check()
                return image
        if op == "ui_tree":
            return self.tree(d, permit)
        if op == "window_action":
            return window_action(d, permit)
        if op == "mouse":
            window = None
            if d.get("hwnd") or d.get("title"):
                window = rect(*win32gui.GetWindowRect(target(d)))
            return self.input.mouse(d, permit, window)
        if op == "keyboard":
            return self.input.keyboard(d, permit)
        if op == "type_text":
            return self.input.type_text(d, permit)
        if op == "clipboard":
            with inputs.clipboard():
                if "text" in d:
                    with permit.step():
                        inputs.set_clip(d["text"])
                return {"text": inputs.read_clip()}
        if op == "click_element":
            return self.click_element(d, permit)
        if op == "sleep_ms":
            permit.sleep(integer(d["ms"], 0, 30000) / 1000)
            return {"ok": True}
        raise ValueError("未知步骤")

    def sequence(self, d, permit):
        steps = d["steps"]
        if not isinstance(steps, list) or not 1 <= len(steps) <= 100:
            raise ValueError("步骤数量需为 1..100")
        result = {"steps": [], "completed": 0}
        images = 1 if d.get("final_screenshot") else 0
        trees = 0
        try:
            for step in steps:
                permit.check()
                op = step["op"]
                images += int(op == "screenshot")
                trees += int(op == "ui_tree")
                if images > 3 or trees > 5:
                    raise ValueError("单序列最多三张截图、五次控件树")
                response = self.one(op, step, permit)
                result["steps"].append({"op": op, "result": response})
                result["completed"] += 1
            if d.get("final_screenshot"):
                result["screenshot"] = self.one("screenshot", d.get("screen", {}), permit)
        except HTTPException as exc:
            if exc.status_code == 423:
                raise HTTPException(423, dict(completed=result["completed"], aborted=True)) from exc
            raise
        return result

    def execute(self, op, d, permit):
        if op in {"windows", "screenshot", "ui_tree"}:
            return self.one(op, d, permit)
        with self.actions:
            permit.check()
            if op == "sequence":
                return self.sequence(d, permit)
            return self.one(op, d, permit)
