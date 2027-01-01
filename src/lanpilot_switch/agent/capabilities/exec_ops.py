"""Run trusted operator commands with a lifetime bounded by a Windows Job."""

import msvcrt
import os
import re
import subprocess
import threading
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

import win32event
import win32job
import win32process
from fastapi import HTTPException

CAP = 256 * 1024
SPAWN = threading.Lock()
SYSTEM = Path(os.environ["SystemRoot"]) / "System32"
PS = SYSTEM / "WindowsPowerShell" / "v1.0" / "powershell.exe"
UTF8 = "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);$OutputEncoding=[Console]::OutputEncoding;"
DANGEROUS = re.compile(
    r"(?i)(?:^|[\s;&|(/\\])(?:format(?:-volume)?|diskpart|clear-disk|remove-partition)(?:\.exe)?(?:\s|$)"
    r"|\bbcdedit(?:\.exe)?\s+/delete"
    r"|(?:^|[\s;&|(/\\])(?:rd|rmdir|del|erase|rm|ri|remove-item)\s+[^;&|\r\n]*?"
    r"(?:[a-z]:|%systemdrive%|\$env:systemdrive)[\\/]+(?:[*.]*)(?=\s|[;&|)]|$)"
)


def guard(command):
    if DANGEROUS.search(command.translate(str.maketrans("", "", "'\"^" + chr(96)))):
        raise HTTPException(403, "命令触发毁灭性操作防误触规则")


def command_line(d, protect):
    shell = d.get("shell", "powershell")
    cmd = d.get("command", "")
    if shell == "program":
        program = d.get("program") or cmd
        args = d.get("args", [])
        if not isinstance(args, list) or not program:
            raise ValueError("program 需要程序路径和 args 数组")
        argv = [program, *map(str, args)]
        if protect:
            guard(" ".join(argv))
        return subprocess.list2cmdline(argv)
    if not isinstance(cmd, str) or not cmd.strip():
        raise ValueError("缺少 command")
    if protect:
        guard(cmd)
    if shell == "powershell":
        return subprocess.list2cmdline(
            [str(PS), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", UTF8 + cmd]
        )
    if shell == "cmd":
        return f'"{SYSTEM / "cmd.exe"}" /d /u /s /c "{cmd}"'
    raise ValueError("shell 需为 powershell、cmd 或 program")


def drain(fd, buf):
    with os.fdopen(fd, "rb", buffering=0) as f:
        while block := f.read(32768):
            buf.extend(block[: max(0, CAP + 1 - len(buf))])


def decode(buf, *, unicode_pipe=False):
    data = buf[:CAP]
    if unicode_pipe and b"\x00" in data and len(data) % 2 == 0:
        return data.decode("utf-16-le", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeError:
        return data.decode("oem", errors="replace")


class Job:
    def __init__(self):
        self._lock = threading.Lock()
        self.handle = win32job.CreateJobObject(None, "LanPilot Switch-" + uuid.uuid4().hex)
        kind = win32job.JobObjectExtendedLimitInformation
        info = win32job.QueryInformationJobObject(self.handle, kind)
        info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(self.handle, kind, info)

    def close(self):
        with self._lock:
            if self.handle is not None:
                self.handle.Close()
                self.handle = None

    def active(self):
        with self._lock:
            return (
                self.handle is not None
                and win32job.QueryInformationJobObject(
                    self.handle, win32job.JobObjectBasicAccountingInformation
                )["ActiveProcesses"]
            )

    def start(self, line, d, permit, outputs):
        # Only inheritable pipe ends exist during this serialized CreateProcess.
        readers = []
        with SPAWN, ExitStack() as stack:
            si = win32process.STARTUPINFO()
            si.dwFlags = win32process.STARTF_USESTDHANDLES

            def inherit(fd):
                handle = msvcrt.get_osfhandle(fd)
                os.set_handle_inheritable(handle, True)
                return handle

            si.hStdInput = inherit(stack.enter_context(open(os.devnull, "rb")).fileno())
            for attr, buf in zip(("hStdOutput", "hStdError"), outputs):
                if d.get("detached"):
                    end = stack.enter_context(open(os.devnull, "wb")).fileno()
                else:
                    read, end = os.pipe()
                    stack.callback(os.close, end)
                    reader = threading.Thread(target=drain, args=(read, buf), daemon=True)
                    reader.start()
                    readers.append(reader)
                setattr(si, attr, inherit(end))
            env = {**os.environ, **d.get("env", {})}
            for key in list(env):
                if key.upper().startswith("_PYI_") or key.upper() == "_MEIPASS2":
                    del env[key]
            env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
            permit.check()
            proc, thread, pid, _ = win32process.CreateProcess(
                None,
                line,
                None,
                None,
                True,
                0x00000004 | subprocess.CREATE_NO_WINDOW | 0x00000400,
                env,
                d.get("cwd"),
                si,
            )
            try:
                with permit.step():
                    win32job.AssignProcessToJobObject(self.handle, proc)
                    win32process.ResumeThread(thread)
            except BaseException:
                try:
                    win32process.TerminateProcess(proc, 1)
                    win32event.WaitForSingleObject(proc, 2000)
                finally:
                    proc.Close()
                raise
            finally:
                thread.Close()
        return proc, pid, readers


def reap_detached(job, proc, state):
    try:
        while job.active():
            time.sleep(0.4)
    finally:
        job.close()
        with state.lock:
            state.cleanup.remove(job.close)
        proc.Close()


def execute(d, permit):
    cfg = permit.state.cfg
    timeout = float(d.get("timeout_sec", 30))
    if not 0 < timeout <= cfg["max_timeout_sec"]:
        raise ValueError("超时超出配置范围")
    line = command_line(d, cfg["guard_commands"])
    outputs = [bytearray(), bytearray()]
    with permit.step():
        job = Job()
        permit.state.cleanup.append(job.close)
    handed_off = False
    proc = None
    try:
        proc, pid, readers = job.start(line, d, permit, outputs)
        if d.get("detached"):
            threading.Thread(target=reap_detached, args=(job, proc, permit.state), daemon=True).start()
            handed_off = True
            return dict(pid=pid, detached=True)
        timed_out = (
            win32event.WaitForSingleObject(proc, max(1, int(timeout * 1000))) == win32event.WAIT_TIMEOUT
        )
        job.close()
        win32event.WaitForSingleObject(proc, 2000)
        for reader in readers:
            reader.join(1)
        permit.check()
        is_cmd = d.get("shell") == "cmd"
        return dict(
            pid=pid,
            exit_code=win32process.GetExitCodeProcess(proc),
            timed_out=timed_out,
            stdout=decode(outputs[0], unicode_pipe=is_cmd),
            stderr=decode(outputs[1], unicode_pipe=is_cmd),
            stdout_truncated=len(outputs[0]) > CAP,
            stderr_truncated=len(outputs[1]) > CAP,
        )
    finally:
        if not handed_off:
            job.close()
            with permit.state.lock:
                permit.state.cleanup.remove(job.close)
            if proc is not None:
                proc.Close()
