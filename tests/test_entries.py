"""Exercise installed entry points and frozen clients with a real loopback service."""

import asyncio
import base64
import hashlib
import io
import json
import os
import subprocess
import sysconfig
from pathlib import Path

import psutil
from mcp import ClientSession, StdioServerParameters, types
from mcp.client import stdio
from PIL import Image

CLIENT = Path(sysconfig.get_path("scripts"))


def test_lanpilot(client_env, tmp_path, target):
    exercise_cli(client_env, tmp_path, target, CLIENT)


def exercise_cli(client_env, tmp_path, target, folder, token=None):
    token = token or client_env["LANPILOT_TOKEN"]

    def invoke(*args, success=True):
        with subprocess.Popen(
            [str(folder / "lanpilot.exe"), *map(str, args)],
            cwd=tmp_path,
            env=client_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            try:
                out, err = proc.communicate(timeout=50)
            except subprocess.TimeoutExpired:
                children = psutil.Process(proc.pid).children(recursive=True)
                for child in reversed(children):
                    if child.is_running():
                        child.kill()
                proc.kill()
                proc.communicate(timeout=5)
                psutil.wait_procs(children, timeout=4)
                raise
        assert (proc.returncode == 0) == success, (proc.returncode, err[:200], out[:200])
        assert token.encode() not in out + err
        return json.loads(out.decode("utf-8"))

    assert invoke("health")["ok"]
    assert invoke("info")["state"] == "active"
    assert "命令行中文" in invoke("exec", "Write-Output '命令行中文'")["stdout"]
    src = tmp_path / "源文件 加载.bin"
    dest = tmp_path / "接收目录" / "上传.bin"
    out = tmp_path / "下载.bin"
    src.write_bytes(os.urandom(10 * 1024 * 1024 + 79))
    with src.open("rb") as stream:
        expected = hashlib.file_digest(stream, "sha256").hexdigest()
    assert invoke("fs", "push", src, dest)["sha256"] == expected
    assert invoke("fs", "pull", dest, out)["sha256"] == expected
    with out.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == expected
    assert "events" in invoke("sys", "diag-crash", "--minutes", "30")
    filename = tmp_path / "真实窗口.png"
    metadata = invoke("gui", "screen", "--hwnd", target, "--out", filename)
    assert metadata["saved_path"] == str(filename) and "image_base64" not in metadata
    with Image.open(filename) as picture:
        assert picture.format == "PNG" and picture.width == metadata["image_size"]["width"]
        picture.verify()
    assert invoke("fs", "read", tmp_path / "absent", success=False)["status"] == 404
    print(
        f"lanpilot.exe health/info/exec UTF-8/push/pull ({src.stat().st_size} bytes)/diag-crash/screen/error OK"
    )


TOOLS = {
    "remote_" + s
    for s in (
        "list_hosts health info exec fs_list fs_stat fs_read fs_write fs_edit fs_search fs_mkdir fs_move fs_delete "
        "fs_upload fs_download sys_overview sys_processes sys_kill_process sys_eventlog diag_crash gui_windows "
        "gui_screenshot gui_ui_tree gui_window_action gui_mouse gui_keyboard gui_type_text gui_clipboard "
        "gui_click_element gui_sequence"
    ).split()
}


READ_TOOLS = {
    "remote_" + s
    for s in (
        "list_hosts health info fs_list fs_stat fs_read fs_search sys_overview sys_processes "
        "sys_eventlog gui_windows gui_ui_tree"
    ).split()
}
DESTRUCTIVE = {
    "remote_" + s for s in "exec fs_delete fs_move fs_write fs_edit fs_upload sys_kill_process".split()
}


def check_annotations(tools):
    assert len(tools) == 30 and {tool.name for tool in tools} == TOOLS
    assert len(READ_TOOLS) == 12 and len(DESTRUCTIVE) == 7
    assert len(TOOLS - READ_TOOLS - DESTRUCTIVE) == 11
    for tool in tools:
        hints = tool.annotations
        assert isinstance(hints, types.ToolAnnotations), tool.name
        assert hints.readOnlyHint is (tool.name in READ_TOOLS), tool.name
        assert hints.idempotentHint is (tool.name in READ_TOOLS), tool.name
        assert hints.destructiveHint is (tool.name in DESTRUCTIVE), tool.name
        assert hints.openWorldHint is False, tool.name


def test_mcp_stdio(monkeypatch, client_env, target, tmp_path):
    exercise_mcp(monkeypatch, client_env, target, tmp_path, CLIENT)


def exercise_mcp(monkeypatch, client_env, target, tmp_path, folder, token=None):
    token = token or client_env["LANPILOT_TOKEN"]
    # Observe every decoded chunk *before* the SDK splits, parses, or discards any frame.
    chunks = []
    original = stdio.TextReceiveStream

    async def capture(*args, **kwargs):
        async for text in original(*args, **kwargs):
            chunks.append(text)
            yield text

    monkeypatch.setattr(stdio, "TextReceiveStream", capture)
    params = StdioServerParameters(
        command=str(folder / "lanpilot-mcp.exe"),
        cwd=tmp_path,
        env={
            k: v
            for k, v in client_env.items()
            if k.startswith("LANPILOT_") or k in ("TMP", "TEMP", "PATH", "PYTHONNOUSERSITE")
        },
    )

    async def exercise(stderr):
        async with asyncio.timeout(90):
            async with stdio.stdio_client(params, errlog=stderr) as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    assert init.serverInfo.name == "LanPilot Switch"
                    listing = await session.list_tools()
                    assert init.serverInfo.version == "1.0.0"
                    check_annotations(listing.tools)

                    async def call(name, **kwargs):
                        response = await session.call_tool("remote_" + name, kwargs)
                        assert not response.isError, response.content[0].text[:160]
                        assert isinstance(response.content[0], types.TextContent)
                        return json.loads(response.content[0].text), response.content[1:]

                    assert (await call("health"))[0]["ok"]
                    assert (await call("info"))[0]["state"] == "active"
                    result, _ = await call("exec", command="Write-Output '协议中文'")
                    assert result["exit_code"] == 0 and "协议中文" in result["stdout"]
                    overview, _ = await call("sys_overview")
                    assert overview["memory"]["total"] > 0
                    devices, _ = await call("list_hosts")
                    if "LANPILOT_URL" in client_env:
                        assert devices == []
                        ident = hashlib.sha256(client_env["LANPILOT_URL"].encode()).hexdigest()[:32]
                    else:
                        assert len(devices) == 1 and devices[0]["alias"] == "b"
                        ident = devices[0]["host_id"]
                    folder_a = Path(client_env["LANPILOT_CONFIG"]).parent / "LanPilot-Transfers" / ident
                    folder_a.mkdir(parents=True)
                    sent = folder_a / "发送.bin"
                    sent.write_bytes(os.urandom(8195))
                    remote = str(tmp_path / "中转.bin")
                    uploaded, _ = await call("fs_upload", local=sent.name, remote=remote)
                    downloaded, _ = await call("fs_download", remote=remote, local="接收.bin")
                    assert downloaded["sha256"] == uploaded["sha256"]
                    assert (folder_a / "接收.bin").read_bytes() == sent.read_bytes()
                    for dst in (sent.name, client_env["LANPILOT_CONFIG"]):
                        response = await session.call_tool(
                            "remote_fs_download", {"local": dst, "remote": remote}
                        )
                        assert response.isError
                    path = folder_a / "MCP 结果.png"
                    meta, pics = await call("gui_screenshot", hwnd=target, out=str(path))
                    assert (
                        meta["saved_path"] == str(path) and meta["scale_x"] > 0 and "image_base64" not in meta
                    )
                    assert len(pics) == 1 and isinstance(pics[0], types.ImageContent)
                    data = base64.b64decode(pics[0].data, validate=True)
                    assert data == path.read_bytes() and pics[0].mimeType == "image/png"
                    with Image.open(io.BytesIO(data)) as image:
                        assert image.width == meta["image_size"]["width"]
                        image.verify()
                    seq, images = await call(
                        "gui_sequence",
                        steps=[{"op": "sleep_ms", "ms": 5}],
                        final_screenshot=True,
                        screen={"hwnd": target},
                    )
                    assert seq["completed"] == 1 and seq["screenshot"]["image_index"] == 1
                    assert isinstance(images[0], types.ImageContent) and images[0].mimeType == "image/jpeg"
                    failed = await session.call_tool("remote_fs_read", {"path": str(tmp_path / "absent")})
                    assert failed.isError
                    print(
                        f"MCP initialize {init.protocolVersion}, {len(listing.tools)} tools, native PNG/JPEG and tool error OK"
                    )

    with (tmp_path / "mcp-stderr.txt").open("w+", encoding="utf-8") as stderr:
        asyncio.run(exercise(stderr))
        stderr.seek(0)
        assert token not in stderr.read()
    raw = "".join(chunks)
    assert raw.endswith("\n") and token not in raw
    frames = raw.split("\n")[:-1]
    assert len(frames) == 14
    for frame in frames:
        assert frame.startswith("{") and frame.rstrip("\r").endswith("}")
        msg = json.loads(frame)
        assert msg["jsonrpc"] == "2.0" and "id" in msg and "result" in msg
        types.JSONRPCMessage.model_validate_json(frame)
    print(f"lanpilot-mcp.exe stdout {len(frames)} JSON-RPC frames, zero stray lines")
    # The SDK may cancel a reader as the session closes. Check startup through EOF independently.
    result = subprocess.run(
        [folder / "lanpilot-mcp.exe"],
        cwd=tmp_path,
        env=client_env,
        input=b"",
        capture_output=True,
        timeout=30,
        check=True,
    )
    assert result.stdout == b"" and token.encode() not in result.stderr
