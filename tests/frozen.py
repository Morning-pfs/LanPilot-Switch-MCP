"""Explicit post-build checks against the exact two release ZIP files."""

import asyncio
import json
import os
import secrets
import socket
import struct
import subprocess
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from zipfile import ZipFile

import httpx
import pefile
import psutil
import win32api
import win32event
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from lanpilot_switch.agent.config import unprotect_token
from lanpilot_switch.client.installer_core import save_pairing
from lanpilot_switch.tls import options
from scripts.hygiene import check_executable, distribution

from .conftest import ROOT, exclusive
from .test_entries import check_annotations, exercise_cli, exercise_mcp


def environment(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LANPILOT_", "PYTHON", "_PYI_"))}
    system = Path(os.environ["SystemRoot"])
    env.update(
        PATH=os.pathsep.join(map(str, [system / "System32", system])), TMP=str(tmp_path), TEMP=str(tmp_path)
    )
    return env


def unpack(tmp_path, role):
    dest = tmp_path / ("绿色 包 " + role)
    with ZipFile(ROOT / "dist" / f"LanPilot-Switch-{role}-Win64.zip") as archive:
        for item in archive.namelist():
            assert (dest / item).resolve().is_relative_to(dest)
        archive.extractall(dest)
    return dest


@contextmanager
def running_bundle(tmp_path, *, tls=False, read_only=False):
    bundle = unpack(tmp_path, "Agent")
    exe = bundle / "LanPilot-Agent.exe"
    assert exe.is_file() and (bundle / "QUICKSTART.txt").is_file()
    assert not (bundle / "config.json").exists() and not (bundle / "logs").exists()
    port = exclusive(0)
    name = r"Local\LanPilot SwitchStop-" + uuid.uuid4().hex
    event = win32event.CreateEvent(None, True, False, name)
    cfg = tmp_path / "冒烟 测试" / "config.json"
    if read_only:
        # Supply a disposable legacy configuration to exercise migration in the frozen Agent.
        cfg.parent.mkdir()
        legacy = secrets.token_urlsafe(32)
        cfg.write_text(json.dumps(dict(token=legacy, read_only=True)), encoding="utf8")
    process = subprocess.Popen(
        [
            exe,
            "--headless",
            *(["--tls"] if tls else []),
            "--config",
            cfg,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--stop-event",
            name,
        ],
        cwd=tmp_path,
        env=environment(tmp_path),
    )
    children = []
    try:
        url = httpx.URL(f"{'https' if tls else 'http'}://127.0.0.1:{port}/v1/")
        certificate = None
        if tls:
            for _ in range(200):
                assert process.poll() is None
                if cfg.is_file():
                    certificate = json.loads(cfg.read_text("utf8")).get("tls", {}).get("certificate")
                    if certificate:
                        break
                time.sleep(0.1)
            assert certificate
        with httpx.Client(base_url=url, trust_env=False, timeout=100, **options(url, certificate)) as c:
            for _ in range(160):
                assert process.poll() is None
                try:
                    r = c.get("health")
                    break
                except httpx.ConnectError:
                    time.sleep(0.08)
            else:
                raise AssertionError("packaged server not ready")
            assert r.json() == dict(ok=True, paused=False, version="1.0.0")
            if read_only:
                data = json.loads(cfg.read_text("utf8"))
                assert "token" not in data and unprotect_token(data) == legacy
                assert legacy.encode() not in cfg.read_bytes() and not list(cfg.parent.glob("*.bak*"))
            yield exe, process, cfg, c, port
    finally:
        if process.poll() is None:
            children = psutil.Process(process.pid).children(recursive=True)
        win32event.SetEvent(event)
        event.Close()
        try:
            process.wait(12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)
        _, alive = psutil.wait_procs(children, timeout=3)
        for proc in alive:
            proc.kill()
            proc.wait(4)
        assert process.returncode == 0 and not alive
        assert not psutil.pid_exists(process.pid)
        assert exclusive(port) == port
        assert not (bundle / "config.json").exists() and not (bundle / "logs").exists()
        assert not any(
            p.name.lower() in {"config.json", "audit.jsonl", "runtime.log"} for p in bundle.rglob("*")
        )
        print(f"bundle exit=0, children={len(children)}, survivors=0, port {port} rebound")


def test_archives():
    print(*distribution(ROOT / "dist"), sep="\n")


def check_native_icon(pe):
    # Compare the group directory and every referenced RT_ICON to the source ICO.
    ico = (ROOT / "src/lanpilot_switch/assets/lanpilot.ico").read_bytes()
    resources = {entry.id: entry.directory.entries for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries}

    def resource(entry):
        info = entry.directory.entries[0].data.struct
        return pe.get_data(info.OffsetToData, info.Size)

    (group,) = resources[14]
    table = resource(group)
    frames = {entry.id: resource(entry) for entry in resources[3]}
    count = struct.unpack_from("<H", ico, 4)[0]
    assert table[:6] == ico[:6] and len(frames) == count == 7
    for index in range(count):
        src = 6 + 16 * index
        dst = 6 + 14 * index
        assert table[dst : dst + 12] == ico[src : src + 12]
        size, offset = struct.unpack_from("<II", ico, src + 8)
        ident = struct.unpack_from("<H", table, dst + 12)[0]
        assert frames.pop(ident) == ico[offset : offset + size]


def test_bundled_agent(tmp_path, target, monkeypatch):
    folder = unpack(tmp_path, "Client")
    env = environment(tmp_path)
    with running_bundle(tmp_path) as (exe, process, cfg, c, port):
        assert c.get("info").status_code == 401
        # A second copy must report an error and exit without a modal dialog.
        conflict = subprocess.run(
            [exe, "--headless", "--config", cfg, "--port", str(port)], cwd=tmp_path, env=env, timeout=20
        )
        assert conflict.returncode == 1
        profile = json.loads(cfg.read_text("utf8"))
        assert "token" not in profile
        token = unprotect_token(profile)
        assert token.encode() not in cfg.read_bytes()
        c.headers["Authorization"] = "Bearer " + token
        info = c.get("info")
        assert info.status_code == 200 and info.json()["dpi_mode"] == "PMv2"
        result = c.post("exec", json={"command": "Write-Output '打包测试'"}).json()
        assert result["exit_code"] == 0 and "打包测试" in result["stdout"]
        assert c.post("gui/screenshot", json={"hwnd": target}).json()["image_base64"]
        tree = c.post("gui/ui_tree", json={"hwnd": target, "max_nodes": 5})
        assert tree.status_code == 200, tree.text[:180]
        assert tree.json()["nodes"] >= 1
        path = tmp_path / "A settings" / "config.json"
        save_pairing(path, "b", f"http://127.0.0.1:{port}", token, "ja_JP")
        env.update(LANPILOT_CONFIG=str(path), LANPILOT_HOST="b", LANPILOT_CLIENT="frozen-qa")
        exercise_cli(env, tmp_path, target, folder, token)
        exercise_mcp(monkeypatch, env, target, tmp_path, folder, token)
        for launch in [exe, *folder.glob("*.exe")]:
            modules = check_executable(launch)
            for field in ("ProductVersion", "FileVersion"):
                assert (
                    win32api.GetFileVersionInfo(str(launch), "\\StringFileInfo\\040904B0\\" + field)
                    == "1.0.0"
                )
            if launch != exe:
                assert modules == 0 and launch.stat().st_size < 2 * 1024**2
            with pefile.PE(str(launch), fast_load=True) as pe:
                gui = launch.name.lower() in ("lanpilot-agent.exe", "lanpilot-setup.exe")
                assert pe.OPTIONAL_HEADER.Subsystem == (2 if gui else 3)
                pe.parse_data_directories(
                    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
                )
                check_native_icon(pe)
                print(f"{launch.name}: 7 native icon frames match lanpilot.ico")
            if gui:
                for filename in ("lanpilot.ico", "lanpilot.png"):
                    asset = "lanpilot_switch/assets/" + filename
                    assert (launch.parent / "_internal" / asset).read_bytes() == (
                        ROOT / "src" / asset
                    ).read_bytes()
                subprocess.run([launch, "--check-pairing"], env=env, cwd=tmp_path, timeout=25, check=True)
                subprocess.run([launch, "--check-locales"], env=env, cwd=tmp_path, timeout=25, check=True)
        assert not (folder / "config.json").exists()
        assert not any(
            p.info["exe"] and Path(p.info["exe"]).is_relative_to(folder) for p in psutil.process_iter(["exe"])
        )
        print("Two windowed EXEs loaded four locales each, both consoles and clean client exit verified")
        print(f"bundle PID {process.pid}, port {port}: health=200 info=200 screenshot=200 UIA=200")


def test_frozen_agent_rejects_damaged_credentials(tmp_path):
    from lanpilot_switch.agent.config import protect_token

    exe = unpack(tmp_path, "Agent") / "LanPilot-Agent.exe"
    cfg = tmp_path / "bad.json"
    protected = protect_token(secrets.token_urlsafe(32))
    damaged = dict(protected)
    encoded = protected["token_dpapi"]
    damaged["token_dpapi"] = encoded[:24] + ("A" if encoded[24] != "A" else "B") + encoded[25:]
    for record in (damaged, dict(protected, token=secrets.token_urlsafe(32))):
        original = json.dumps(record).encode()
        cfg.write_bytes(original)
        result = subprocess.run(
            [exe, "--headless", "--config", cfg, "--port", "0"],
            cwd=tmp_path,
            env=environment(tmp_path),
            capture_output=True,
            timeout=25,
        )
        assert result.returncode == 1 and cfg.read_bytes() == original
        assert not (tmp_path / "logs").exists() and not list(tmp_path.glob("*.bak*"))
    print("Frozen agent rejected damaged and mixed credentials without rewriting settings")


def test_pinned_frozen_client(tmp_path):
    folder = unpack(tmp_path, "Client")
    env = environment(tmp_path)
    with running_bundle(tmp_path, tls=True, read_only=True) as (_, process, cfg, http, port):
        assert http.get("pair/session").status_code == 403
        profile = json.loads(cfg.read_text("utf8"))
        assert "token" not in profile
        token = unprotect_token(profile)
        assert token.encode() not in cfg.read_bytes()
        http.headers["Authorization"] = "Bearer " + token
        assert http.get("status").json() == dict(
            paused=False, busy=False, read_only=True, last_activity_age_sec=None
        )
        for path in ("exec", "fs/upload", "sys/kill_process", "gui/clipboard", "gui/sequence"):
            result = http.post(path, json={})
            assert result.status_code == 403 and result.json()["detail"] == "只读模式已开启"
        assert http.get("status").json()["busy"] is False
        path = tmp_path / "pin" / "settings.json"
        # Exercise automatic migration inside the frozen CLI itself.
        path.parent.mkdir()
        path.write_text(
            json.dumps(
                {
                    "hosts": {
                        "b": dict(
                            url=f"https://127.0.0.1:{port}",
                            token=token,
                            certificate=profile["tls"]["certificate"],
                        )
                    }
                }
            ),
            encoding="utf8",
        )
        env.update(LANPILOT_CONFIG=str(path))
        result = subprocess.run(
            [folder / "lanpilot.exe", "info"], cwd=tmp_path, env=env, capture_output=True, timeout=45
        )
        assert result.returncode == 0 and json.loads(result.stdout)["version"] == "1.0.0"
        assert token.encode() not in result.stdout + result.stderr
        assert token.encode() not in path.read_bytes()
        assert "token_dpapi" in json.loads(path.read_text("utf8"))["hosts"]["b"]
        assert not list(path.parent.glob("*.bak*"))
        print("Frozen CLI migrated DPAPI and authenticated info via pinned TLS 1.3")


def test_frozen_all_tools_require_selection(tmp_path):
    from lanpilot_switch.agent.identity import create

    folder = unpack(tmp_path, "Client")
    env = environment(tmp_path)
    path = tmp_path / "devices.json"
    env.update(LANPILOT_CONFIG=str(path), LANPILOT_HOST="one")
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        url = f"https://127.0.0.1:{reserved.getsockname()[1]}"
        for name in ("one", "two"):
            save_pairing(path, name, url, secrets.token_urlsafe(32), "en_US", create()["certificate"])
        params = StdioServerParameters(command=str(folder / "lanpilot-mcp.exe"), cwd=tmp_path, env=env)

        async def run():
            async with (
                asyncio.timeout(60),
                stdio_client(params) as (read, write),
                ClientSession(read, write) as session,
            ):
                assert (await session.initialize()).serverInfo.version == "1.0.0"
                tools = (await session.list_tools()).tools
                check_annotations(tools)
                for tool in tools:
                    if tool.name == "remote_list_hosts":
                        result = await session.call_tool(tool.name, {})
                        assert not result.isError
                        hosts = json.loads(result.content[0].text)
                        assert {h["alias"] for h in hosts} == {"one", "two"}
                        assert all(
                            set(h) == {"alias", "host_id", "is_default", "status", "has_overlay"}
                            for h in hosts
                        )
                        continue
                    schema = tool.inputSchema
                    values = {"string": "fixture", "integer": 0, "array": []}
                    args = {k: values[schema["properties"][k]["type"]] for k in schema.get("required", [])}
                    result = await session.call_tool(tool.name, args)
                    assert result.isError and "Specify host explicitly" in result.content[0].text

        asyncio.run(run())
        for args in (["health"], ["--host", "", "info"]):
            run_cli = subprocess.run(
                [folder / "lanpilot.exe", *args], cwd=tmp_path, env=env, capture_output=True, timeout=30
            )
            assert run_cli.returncode == 2 and b"Specify host explicitly" in run_cli.stdout
    print("Frozen multi-host guard verified through all 30 SDK tools and CLI")
