import csv
import ctypes
import heapq
import json
import os
import platform
import shutil
import socket
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import psutil
import pywintypes
import win32evtlog
import win32gui
from fastapi import HTTPException

from lanpilot_switch.agent import VERSION
from lanpilot_switch.agent.config import Permit, integer

from . import dpi_win32, exec_ops

CORE = {
    "system",
    "system idle process",
    "csrss.exe",
    "lsass.exe",
    "smss.exe",
    "wininit.exe",
    "services.exe",
    "winlogon.exe",
    "registry",
    "secure system",
    "dwm.exe",
    "memory compression",
}


def admin():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def addresses():
    stats = psutil.net_if_stats()
    result = []
    for name, addrs in psutil.net_if_addrs().items():
        if name in stats and not stats[name].isup:
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith(("127.", "169.254.")):
                result.append({"adapter": name, "ipv4": addr.address})
    result.sort(key=lambda a: not a["ipv4"].startswith(("192.168.", "10.")))
    return result


def info(permit):
    return dict(
        hostname=socket.gethostname(),
        os=platform.platform() + " " + platform.version(),
        is_admin=admin(),
        state="active",
        uptime_sec=round(time.monotonic() - permit.state.started, 2),
        version=VERSION,
        **dpi_win32.displays(),
    )


def processes(d, permit):
    key = d.get("sort", "memory")
    if key not in ("memory", "cpu", "pid"):
        raise ValueError("sort 支持 memory/cpu/pid")
    limit = integer(d.get("limit", 100), 1, 1000)
    name = d.get("name", "").casefold()
    procs = []
    for p in psutil.process_iter(["pid", "name"]):
        if name in (p.info["name"] or "").casefold():
            try:
                p.cpu_percent()
                procs.append(p)
            except psutil.Error:
                pass
    permit.sleep(0.1)
    entries = []
    for p in procs:
        try:
            entries.append(
                dict(pid=p.pid, name=p.info["name"], cpu=p.cpu_percent(), memory=p.memory_info().rss)
            )
        except psutil.Error:
            pass
    return {"processes": heapq.nlargest(limit, entries, key=lambda item: item[key])}


def protect(p):
    if p.pid in (0, 4, os.getpid(), os.getppid()) or p.name().casefold() in CORE:
        raise HTTPException(403, "禁止结束系统核心进程或本服务")


def kill(d, permit):
    pid = integer(d["pid"], 0, 2**32 - 1)
    if pid in {0, 4, os.getpid()}:
        raise HTTPException(403, "禁止结束系统核心进程或本服务")
    p = psutil.Process(pid)
    protect(p)
    victims = ([*reversed(p.children(recursive=True))] if d.get("tree") else []) + [p]
    for victim in victims:
        protect(victim)
    for victim in victims:
        with permit.step():
            if victim.is_running():
                victim.kill()
    return {"terminated": [v.pid for v in victims]}


def gpu(permit):
    # Both probes launch programs. Give them a revocable write permit of their own
    # so even a quick restrict/unrestrict cannot resume a pending launch.
    with permit.state.lock:
        permit.check()
        if permit.state.read_only:
            return []
        probe = Permit(permit.state)
    try:
        return _query_gpu(probe)
    except HTTPException as exc:
        if exc.status_code != 423 or not probe.cancelled.is_set():
            raise
        permit.check()  # Pause, rotation and shutdown cancel the parent report too.
        return []


def _query_gpu(permit):
    exe = shutil.which("nvidia-smi.exe")
    if exe:
        try:
            result = exec_ops.execute(
                dict(
                    shell="program",
                    program=exe,
                    timeout_sec=4,
                    args=[
                        "--query-gpu=name,driver_version,memory.total,memory.used,temperature.gpu,utilization.gpu",
                        "--format=csv,noheader,nounits",
                    ],
                ),
                permit,
            )
            if not result["exit_code"]:
                cols = ("name", "driver", "total_mib", "used_mib", "temperature_c", "utilization_pct")
                return [
                    dict(zip(cols, row))
                    for row in csv.reader(result["stdout"].splitlines(), skipinitialspace=True)
                ]
        except (OSError, pywintypes.error):
            pass
    try:
        result = exec_ops.execute(
            dict(
                timeout_sec=6,
                command=(
                    "Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,AdapterRAM | ConvertTo-Json -Compress"
                ),
            ),
            permit,
        )
        value = json.loads(result["stdout"])
        return value if isinstance(value, list) else [value]
    except (OSError, pywintypes.error, ValueError):
        return []


def overview(permit):
    disks = []
    for p in psutil.disk_partitions():
        try:
            disks.append({"path": p.mountpoint, **psutil.disk_usage(p.mountpoint)._asdict()})
        except OSError:
            pass
    hwnd = win32gui.GetForegroundWindow()
    return dict(
        cpu_percent=psutil.cpu_percent(0.1),
        memory=psutil.virtual_memory()._asdict(),
        disks=disks,
        network=addresses(),
        gpu=gpu(permit),
        foreground=dict(hwnd=hwnd, title=win32gui.GetWindowText(hwnd) if hwnd else ""),
        is_admin=admin(),
    )


HIGHLIGHTS = {
    1000: "应用崩溃",
    1001: "WER / 错误报告",
    1002: "应用挂起",
    4101: "显示驱动重置",
    7031: "服务异常终止",
    7034: "服务异常终止",
}


def eventlog(d, permit):
    limit = integer(d.get("limit", 50), 1, 300)
    minutes = integer(d.get("minutes", 30), 1, 43200)
    filters = [f"TimeCreated[timediff(@SystemTime) <= {minutes * 60000}]"]
    for key, label, maximum in (("levels", "Level", 5), ("event_ids", "EventID", 65535)):
        if values := d.get(key):
            filters.append("(" + " or ".join(f"{label}={integer(n, 0, maximum)}" for n in values) + ")")
    if provider := d.get("provider"):
        if not isinstance(provider, str) or "'" in provider:
            raise ValueError("无效 provider")
        filters.append(f"Provider[@Name='{provider}']")
    query = "*[System[" + " and ".join(filters) + "]]"
    events = []
    errors = []
    for channel in d.get("logs", ["Application", "System"]):
        if channel not in {"Application", "System"}:
            raise ValueError("logs 仅支持 Application/System")
        try:
            handle = win32evtlog.EvtQuery(
                channel, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection, query
            )
            for _ in range(limit):
                permit.check()
                batch = win32evtlog.EvtNext(handle, 1)
                if not batch:
                    break
                root = ET.fromstring(win32evtlog.EvtRender(batch[0], win32evtlog.EvtRenderEventXml))
                sys = root.find("{*}System")
                eid = int(sys.findtext("{*}EventID"))
                fields = [x.text for x in root.findall(".//{*}Data") if x.text]
                events.append(
                    dict(
                        log=channel,
                        event_id=eid,
                        level=int(sys.findtext("{*}Level")),
                        time=sys.find("{*}TimeCreated").get("SystemTime"),
                        provider=sys.find("{*}Provider").get("Name"),
                        data=" | ".join(fields)[:2048],
                        highlight=HIGHLIGHTS.get(eid),
                    )
                )
        except pywintypes.error as e:
            if e.winerror != 259:
                errors.append({"log": channel, "winerror": e.winerror})
    return {"events": sorted(events, key=lambda e: e["time"], reverse=True)[:limit], "errors": errors}


def diagnose(d, permit, gui):
    minutes = integer(d.get("minutes", 30), 1, 43200)
    events = eventlog(dict(minutes=minutes, levels=[1, 2], limit=d.get("limit", 80)), permit)
    cutoff = time.time() - minutes * 60
    dumps = []
    for folder in [
        Path(os.environ["LOCALAPPDATA"]) / "CrashDumps",
        Path(os.environ["SystemRoot"]) / "Minidump",
    ]:
        try:
            for path in folder.glob("*.dmp"):
                permit.check()
                st = path.stat()
                if st.st_mtime >= cutoff:
                    dumps.append(dict(path=str(path), mtime=st.st_mtime, size=st.st_size))
        except OSError:
            continue
    windows = []
    for w in gui.windows():
        permit.check()
        if w["class_name"] == "#32770" or any(
            s in w["title"].casefold()
            for s in ("错误", "异常", "崩溃", "停止工作", "error", "crash", "failed", "exception")
        ):
            lines = []

            def child(hwnd, _):
                if win32gui.GetClassName(hwnd) == "Static" and len(lines) < 12:
                    lines.append(win32gui.GetWindowText(hwnd)[:512])
                return True

            try:
                win32gui.EnumChildWindows(w["hwnd"], child, None)
            except pywintypes.error:
                continue
            windows.append(dict(title=w["title"], hwnd=w["hwnd"], text=lines))
    result = dict(
        **events,
        minutes=minutes,
        dumps=dumps[:200],
        dialogs=windows[:32],
        memory=psutil.virtual_memory()._asdict(),
        gpu=gpu(permit),
    )
    if d.get("screenshot"):
        permit.check()
        result["screenshot"] = gui.screenshot(d)
    return result
