"""Bounded text operations and streamed, atomic transfers."""

import asyncio
import codecs
import fnmatch
import hashlib
import os
import shutil
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import regex
from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool
from starlette.responses import StreamingResponse

from lanpilot_switch.agent.config import integer
from lanpilot_switch.storage import publish_file, restrict_to_user, system_tree

CHUNK = 256 * 1024
TEXT_LIMIT = 4 * 1024 * 1024
STAGING = ".lanpilot-"


def check_root(path):
    system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    if path.parent == path or path == system.parent / "Users" or system_tree(path):
        raise HTTPException(403, "禁止修改卷根目录或受保护的系统目录")


def checked(state, raw, mutate=False):
    s = os.fspath(raw).replace("/", os.sep)
    if not s.strip() or s.startswith(("\\\\", "//")) or ":" in os.path.splitdrive(s)[1]:
        raise HTTPException(403, "不接受设备、UNC 或备用数据流路径")
    p = Path(os.path.abspath(s))
    for part in p.parts[1:]:
        if part.endswith((" ", ".")) or part.lower().startswith(STAGING):
            raise HTTPException(403, "拒绝歧义路径或内部临时文件")
    if p.is_reserved():
        raise HTTPException(403, "禁止设备名")
    if mutate:
        check_root(p)
    for component in (p, *p.parents):
        if component.is_symlink() or component.is_junction():
            raise HTTPException(403, "拒绝通过符号链接或目录联接访问")
    p = p.resolve()
    if mutate:
        check_root(p)
    if (
        p == state.path
        or p == state.log.parent
        or state.log.parent in p.parents
        or (mutate and (p in state.path.parents or p in state.log.parents))
    ):
        raise HTTPException(403, "配置及审计目录受保护")
    if p.is_file() and p.stat().st_nlink > 1:
        raise HTTPException(403, "拒绝多重硬链接文件")
    return p


@contextmanager
def writing(permit, p):
    state = permit.state
    with permit.step():
        if any(p == busy or busy in p.parents or p in busy.parents for busy in state.writing):
            raise HTTPException(409, "目标已有写入任务")
        state.writing.add(p)
    try:
        yield
    finally:
        with state.lock:
            state.writing.discard(p)


def flush_file(f):
    f.flush()
    os.fsync(f.fileno())


@contextmanager
def staged(permit, p, *, flushed_by_caller=False):
    with writing(permit, p):
        with permit.step():
            p.parent.mkdir(parents=True, exist_ok=True)
            replace = p.exists()
            f = tempfile.NamedTemporaryFile(dir=p.parent, prefix=STAGING, delete=False)
        tmp = Path(f.name)
        try:
            with f:
                if replace:
                    restrict_to_user(f)
                yield f
                if not flushed_by_caller:
                    flush_file(f)
            if checked(permit.state, p, True) != p:
                raise HTTPException(409, "目标已变化")
            with permit.step():
                publish_file(tmp, p, replace=replace)
        finally:
            tmp.unlink(missing_ok=True)


def decode(data, partial=False):
    if b"\x00" in data:
        raise ValueError("疑似二进制文件")
    for enc in ("utf-8-sig",) if data.startswith(codecs.BOM_UTF8) else ("utf-8", "gb18030"):
        try:
            return codecs.getincrementaldecoder(enc)().decode(data, final=not partial), enc
        except UnicodeError:
            pass
    raise ValueError("不是有效的 UTF-8 或 GB18030 文本")


def stat(p):
    info = {"path": str(p), "name": p.name, "exists": p.exists()}
    if info["exists"]:
        st = p.stat()
        info.update(type="dir" if p.is_dir() else "file", size=st.st_size, mtime=st.st_mtime)
    return info


def entries(permit, p, depth, glob):
    if not p.is_dir():
        raise NotADirectoryError(str(p))

    def walk(folder, level):
        for f in folder.iterdir():
            permit.check()
            try:
                f = checked(permit.state, f)
                if fnmatch.fnmatch(f.name, glob):
                    yield f
                if level > 1 and f.is_dir():
                    yield from walk(f, level - 1)
            except HTTPException as exc:
                if exc.status_code != 403:
                    raise
            except OSError:
                continue

    yield from walk(p, depth)


def browse(permit, p, d, search):
    depth = integer(d.get("depth", 10 if search else 1), 1, 32)
    limit = integer(d.get("limit", 100 if search else 500), 1, 5000)
    items = []
    needle = d.get("text")
    pattern = None
    if search and needle is not None:
        pattern = regex.compile(
            needle if d.get("regex") else regex.escape(needle),
            0 if d.get("case_sensitive") else regex.IGNORECASE,
        )
    deadline = time.monotonic() + 30
    for f in entries(permit, p, depth, d.get("glob", "*")):
        if time.monotonic() > deadline:
            return {"items": items, "truncated": True}
        try:
            if pattern is None:
                items.append(stat(f))
            elif f.is_file() and f.stat().st_size <= TEXT_LIMIT:
                with f.open("rb") as stream:
                    data = stream.read(TEXT_LIMIT + 1)
                if len(data) > TEXT_LIMIT:
                    continue
                text, _ = decode(data)
                for n, line in enumerate(text.splitlines(), 1):
                    permit.check()
                    if pattern.search(line, timeout=0.1):
                        items.append({"path": str(f), "line": n, "text": line[:512]})
                        if len(items) >= limit:
                            break
        except (OSError, ValueError):
            continue
        if len(items) >= limit:
            break
    return {"items": items, "truncated": len(items) >= limit}


def delete_path(permit, p, recursive):
    # Never follow directory links. Check cancellation between individual removals.
    permit.check()
    if p.is_dir():
        if recursive:
            with os.scandir(p) as items:
                for item in items:
                    permit.check()
                    child = checked(permit.state, item.path, True)
                    if child.parent != p:
                        raise HTTPException(409, "目录项已变化")
                    delete_path(permit, child, True)
        with permit.step():
            p.rmdir()
    else:
        with permit.step():
            p.unlink()


def operate(op, d, permit):
    change = op in {"write", "edit", "delete", "move", "mkdir"}
    p = checked(permit.state, d["path"], change)
    permit.check()
    if op == "stat":
        return stat(p)
    if op in {"list", "search"}:
        return browse(permit, p, d, op == "search")
    if op in {"read", "edit"}:
        cap = integer(d.get("max_bytes", TEXT_LIMIT), 1, TEXT_LIMIT)
        with p.open("rb") as f:
            data = f.read(cap + 1)
        partial = len(data) > cap
        text, enc = decode(data[:cap], partial)
        if op == "read":
            start = integer(d.get("start_line", 1), 1, 2**31)
            end = integer(d.get("end_line", 2**31), start, 2**31)
            return dict(text="".join(text.splitlines(True)[start - 1 : end]), encoding=enc, truncated=partial)
        if partial:
            raise HTTPException(413, "文件超过编辑上限")
        old = d["old"]
        if not old or old not in text:
            raise HTTPException(409, "未找到待替换文本")
        count = text.count(old)
        if count > 1 and not d.get("replace_all", False):
            raise HTTPException(409, "存在多个匹配，请明确 replace_all")
        if len(text) + count * (len(d["new"]) - len(old)) > TEXT_LIMIT:
            raise HTTPException(413, "替换结果过大")
        result = text.replace(old, d["new"]).encode(enc)
        with staged(permit, p) as out:
            out.write(result)
        return {"replaced": count, "bytes": len(result)}
    if op == "write":
        data = d["text"].encode("utf-8")
        if d.get("append"):
            with writing(permit, p):
                with permit.step():
                    p.parent.mkdir(parents=True, exist_ok=True)
                    stream = p.open("ab", buffering=0)
                with stream:
                    for start in range(0, len(data), CHUNK):
                        with permit.step():
                            stream.write(data[start : start + CHUNK])
        else:
            with staged(permit, p) as out:
                out.write(data)
        return {"bytes": len(data)}
    if op == "mkdir":
        with permit.step():
            p.mkdir(parents=True, exist_ok=True)
    elif op == "move":
        dst = checked(permit.state, d["dest"], True)
        if dst.exists():
            raise HTTPException(409, "目标已存在")
        with writing(permit, p), writing(permit, dst):
            with permit.step():
                dst.parent.mkdir(parents=True, exist_ok=True)
                p.rename(dst)
        p = dst
    elif op == "delete":
        with writing(permit, p):
            delete_path(permit, p, d.get("recursive", False))
    else:
        raise ValueError("未知操作")
    return stat(p)


async def chunks(request, permit, deadline=None):
    # Keep a single pending read. Poll cancellation even for a stalled sender.
    pending = None
    try:
        stream = request.stream()
        while True:
            pending = asyncio.create_task(anext(stream))
            started = time.monotonic()
            while not pending.done():
                await asyncio.wait([pending], timeout=0.15)
                permit.check()
                if deadline is not None and time.monotonic() >= deadline:
                    raise HTTPException(408, "上传总时长超限")
                if time.monotonic() - started > 30:
                    raise HTTPException(408, "请求体超时")
            try:
                yield pending.result()
            except StopAsyncIteration:
                break
    finally:
        if pending is not None:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)


async def upload(request, permit):
    p = checked(permit.state, request.query_params["path"], True)
    digest = hashlib.sha256()
    size = 0
    cfg = permit.state.cfg
    maximum = cfg["max_upload_bytes"]
    deadline = time.monotonic() + cfg["upload_timeout_sec"]
    expected = request.headers.get("content-length")
    if expected is None:
        raise HTTPException(411, "Content-Length required")
    if not expected.isascii() or not expected.isdecimal():
        raise HTTPException(400, "Invalid Content-Length")
    expected = int(expected)
    hashes = request.query_params.getlist("sha256")
    if len(hashes) != 1 or not regex.fullmatch("[0-9a-fA-F]{64}", hashes[0]):
        raise HTTPException(400, "Exactly one SHA-256 digest required")
    if expected > maximum:
        raise HTTPException(413, "超过上传上限")
    if not permit.state.transfers.acquire(False):
        raise HTTPException(429, "传输任务已满")
    try:
        with staged(permit, p, flushed_by_caller=True) as f:
            next_check = 0
            async for block in chunks(request, permit, deadline):
                if size >= next_check:
                    free = (await run_in_threadpool(shutil.disk_usage, p.parent)).free
                    needed = expected - size
                    if free - needed < cfg["min_free_bytes"]:
                        raise HTTPException(507, "目标磁盘可用空间不足")
                    next_check = size + 8 * 1024 * 1024
                permit.check()
                size += len(block)
                if size > maximum:
                    raise HTTPException(413, "超过上传上限")
                digest.update(block)
                await run_in_threadpool(f.write, block)
            if size != expected:
                raise HTTPException(400, "长度不符")
            if hashes[0].lower() != digest.hexdigest():
                raise HTTPException(409, "SHA-256 不匹配")
            await run_in_threadpool(flush_file, f)
            if time.monotonic() >= deadline:
                raise HTTPException(408, "上传总时长超限")
        return {"bytes": size, "sha256": digest.hexdigest()}
    finally:
        permit.state.transfers.release()


class Download(StreamingResponse):
    async def __call__(self, scope, receive, send):
        task = None
        try:
            self.permit.check()
            task = asyncio.create_task(super().__call__(scope, receive, send))
            # A non-reading client can block send() before the next generator check.
            while not task.done():
                await asyncio.wait([task], timeout=0.15)
                if self.permit.cancelled.is_set():
                    raise ConnectionAbortedError("下载已撤销")
            await task
        finally:
            try:
                if task is not None:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            finally:
                self.stream.close()
                self.slots.release()


def download(path, permit):
    p = checked(permit.state, path)
    slots = permit.state.transfers
    if not slots.acquire(False):
        raise HTTPException(429, "传输任务已满")
    f = None
    try:
        permit.check()
        f = p.open("rb")
        size = os.fstat(f.fileno()).st_size
        # Same handle for checksum and payload. Memory stays bounded by CHUNK.
        digest = hashlib.sha256()
        while data := f.read(CHUNK):
            permit.check()
            digest.update(data)
        if f.tell() != size:
            raise HTTPException(409, "下载文件大小已变化")
        f.seek(0)

        async def pieces():
            remaining = size
            while remaining:
                if permit.cancelled.is_set():
                    raise ConnectionAbortedError("下载已撤销")
                block = await run_in_threadpool(f.read, min(CHUNK, remaining))
                if not block or permit.cancelled.is_set():
                    raise ConnectionAbortedError("下载已中止")
                remaining -= len(block)
                yield block

        response = Download(
            pieces(),
            media_type="application/octet-stream",
            headers={"Content-Length": str(size), "X-Content-SHA256": digest.hexdigest()},
        )
        response.stream = f
        response.slots = slots
        response.permit = permit
        return response
    except BaseException:
        if f is not None:
            f.close()
        slots.release()
        raise
