"""One STA executor in a disposable child. Only plain values cross the pipe."""

import gc
import multiprocessing
import threading
import time
from contextlib import suppress

import win32job
from fastapi import HTTPException

from .dpi_win32 import enable_dpi, rect
from .exec_ops import Job


def walk(uia, types, hwnd, depth, budget):
    import comtypes

    root = uia.ElementFromHandle(hwnd)
    walker = uia.ControlViewWalker
    labels = {
        getattr(types, k): k[4:-13]
        for k in dir(types)
        if k.startswith("UIA_") and k.endswith("ControlTypeId")
    }
    count = 0

    def visit(el, level):
        nonlocal count
        count += 1
        box = el.CurrentBoundingRectangle
        value = ""
        if not el.CurrentIsPassword:
            with suppress(comtypes.COMError):
                val = el.GetCurrentPropertyValue(types.UIA_ValueValuePropertyId)
                if isinstance(val, str):
                    value = val[:256]
        node = dict(
            name=(el.CurrentName or "")[:256],
            control_type=labels.get(el.CurrentControlType, str(el.CurrentControlType)),
            automation_id=(el.CurrentAutomationId or "")[:128],
            enabled=bool(el.CurrentIsEnabled),
            rect=rect(box.left, box.top, box.right, box.bottom),
            value=value,
            children=[],
        )
        if level < depth and count < budget:
            child = walker.GetFirstChildElement(el)
            while child and count < budget:
                try:
                    node["children"].append(visit(child, level + 1))
                    child = walker.GetNextSiblingElement(child)
                except comtypes.COMError:
                    break
        return node

    result = visit(root, 0)
    return {"tree": result, "nodes": count, "truncated": count >= budget, "apartment": "STA"}


def worker(conn):
    # A spawned process may start before its parent has assigned the Job.
    # Do no COM work unless assignment succeeded. EOF also covers an early parent exit.
    try:
        if not conn.poll(10) or conn.recv_bytes() != b"assigned":
            return
    except (EOFError, OSError):
        return
    enable_dpi()
    import comtypes  # implicit main-thread initialization belongs to this process

    try:
        from comtypes.gen import UIAutomationClient as types
    except ImportError:
        import comtypes.client

        types = comtypes.client.GetModule("UIAutomationCore.dll")

    def serve():
        import win32gui

        comtypes.CoInitialize()
        uia = None
        try:
            uia = comtypes.CoCreateInstance(types.CUIAutomation8._reg_clsid_, interface=types.IUIAutomation2)
            uia.ConnectionTimeout = 2000
            uia.TransactionTimeout = 2000
            while True:
                win32gui.PumpWaitingMessages()
                if not conn.poll(0.08):
                    continue
                args = conn.recv()
                if args is None:
                    return
                try:
                    reply = walk(uia, types, *args)
                except Exception as exc:
                    reply = {"error": type(exc).__name__}
                conn.send(reply)
        except (EOFError, BrokenPipeError):
            pass
        finally:
            uia = None
            gc.collect()
            comtypes.CoUninitialize()
            conn.close()

    threading.current_thread().name = "UIA-STA"
    serve()


class UIA:
    def __init__(self):
        self.lock = threading.Lock()
        self.capacity = threading.BoundedSemaphore(12)
        self.child = None
        self.job = None
        self.timeout = 40

    def _start(self):
        ctx = multiprocessing.get_context("spawn")
        pipe, end = ctx.Pipe()
        job = Job()
        child = ctx.Process(target=worker, args=(end,), daemon=True)
        try:
            child.start()
            # CPython on Windows exposes the process HANDLE as the sentinel.
            # KILL_ON_JOB_CLOSE also covers abrupt exit of the owning application.
            win32job.AssignProcessToJobObject(job.handle, child.sentinel)
            pipe.send_bytes(b"assigned")
        except BaseException:
            if child.pid is not None and child.is_alive():
                child.terminate()
                child.join(2)
            job.close()
            pipe.close()
            raise
        finally:
            end.close()
        self.pipe, self.child, self.job = pipe, child, job

    def abort(self):
        # Do not wait for the COM worker or take the query lock in the shutdown watchdog.
        job = self.job
        if job is not None:
            job.close()

    def _dispose(self):
        if self.child is None:
            return
        with suppress(OSError):
            self.pipe.send(None)
        self.pipe.close()
        self.child.join(0.5)
        self.abort()
        self.child.join(2)
        if self.child.is_alive():
            self.child.terminate()
            self.child.join(1)
        self.child.close()
        self.child = self.job = None

    def close(self):
        with self.lock:
            self._dispose()

    def query(self, permit, hwnd, depth, nodes):
        if not self.capacity.acquire(False):
            raise HTTPException(429, "UIA 队列已满")
        try:
            with self.lock:
                permit.check()
                if self.child is None:
                    self._start()
                try:
                    self.pipe.send((hwnd, depth, nodes))
                    deadline = time.monotonic() + self.timeout
                    while not self.pipe.poll(0.05):
                        permit.check()
                        if time.monotonic() > deadline:
                            raise HTTPException(504, "UIA 提供程序超时")
                    result = self.pipe.recv()
                    permit.check()
                except BaseException:
                    self._dispose()
                    raise
                if "error" in result:
                    raise HTTPException(409, "UIA 不可用 " + result["error"])
                return result
        finally:
            self.capacity.release()
