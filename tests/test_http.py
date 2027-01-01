import base64
import hashlib
import io
import ipaddress
import json
import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import psutil
import pytest
from PIL import Image

from lanpilot_switch.agent.capabilities import exec_ops, fs_ops
from lanpilot_switch.agent.server import GET, POST, Service
from lanpilot_switch.client.client import Remote


def ok(response):
    assert response.status_code == 200, response.text[:240]
    return response.json()


def test_authorization_audit(http, state, live):
    token = state.cfg["token"]
    with httpx.Client(base_url=http.base_url, trust_env=False) as other:
        assert ok(other.get("health")) == dict(ok=True, paused=False, version="1.0.0")
        assert other.get("info").status_code == 401
        assert other.post("health").status_code == 401
        assert other.get("info", headers={"Authorization": "Bearer bad"}).status_code == 401
        assert other.get("info", headers=[("Authorization", "Bearer " + token)] * 2).status_code == 401
    assert ok(http.get("info", headers={"X-Forwarded-For": "203.0.113.7"}))["state"] == "active"
    assert http.get("/openapi.json").status_code == 404
    assert http.post("resume").status_code == 404
    routes = {r.path for r in live.app.routes}
    assert routes == {"/v1/" + op for op in [*GET, *POST, "health", "status"]}
    assert not any("resume" in path or "pause" in path or "shutdown" in path for path in routes)
    state.rotate()
    assert http.get("info").status_code == 401
    http.headers["Authorization"] = "Bearer " + state.cfg["token"]
    assert http.get("info").status_code == 200
    state.nets = []
    assert http.get("health").status_code == 403
    assert http.get("info", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 403
    state.nets = [ipaddress.ip_network("192.168.0.0/16")]
    assert http.get("info", headers={"X-Forwarded-For": "192.0.2.19"}).status_code == 403
    time.sleep(0.05)
    text = state.log.read_text("utf8")
    rows = [json.loads(line) for line in text.splitlines()]
    assert token not in text and state.cfg["token"] not in text
    assert any(
        r["client"] == "local-qa" and r["path"] == "/v1/info" and r["status"] == 200 and r["elapsed_ms"] >= 0
        for r in rows
    )


def test_paused(http, state):
    state.pause()
    assert ok(http.get("health"))["paused"]
    for route in GET:
        assert http.get(route).status_code == 423
    for route in POST:
        assert http.post(route).status_code == 423
    assert http.post("resume").status_code == 423
    assert state.paused


def test_sequence_real_cancellation(http, state):
    steps = [dict(op="sleep_ms", ms=10), dict(op="sleep_ms", ms=12000), dict(op="windows")]
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(http.post, "gui/sequence", json=dict(steps=steps))
        time.sleep(0.35)
        start = time.monotonic()
        state.pause()
        state.resume_local()
        r = pending.result(2)
        assert time.monotonic() - start < 2 and r.status_code == 423
        assert r.json()["detail"] == {"completed": 1, "aborted": True}


def test_exec(http, state, tmp_path, monkeypatch):
    def run(**data):
        return ok(http.post("exec", json=data))

    ps = run(command="Write-Output ('中文测试' + $env:LP_QA)", cwd=str(tmp_path), env={"LP_QA": "成功"})
    assert "中文测试成功" in ps["stdout"] and ps["exit_code"] == 0
    cmd = run(command="echo 命令中文", shell="cmd")
    assert "命令中文" in cmd["stdout"]
    py = dict(shell="program", program=sys.executable)
    r = run(**py, args=["-c", "import sys;print('a'*600000);print('b'*600000,file=sys.stderr)"])
    assert r["stdout_truncated"] and r["stderr_truncated"] and len(r["stdout"]) == exec_ops.CAP
    sleeper = dict(**py, args=["-c", "import time;time.sleep(40)"])
    r = run(**sleeper, timeout_sec=0.2)
    assert r["timed_out"] and not psutil.pid_exists(r["pid"])
    child = run(**sleeper, detached=True)
    proc = psutil.Process(child["pid"])
    state.pause()
    proc.wait(4)
    state.resume_local()
    with monkeypatch.context() as mp:
        mp.setattr(exec_ops.Job, "start", lambda *_: pytest.fail("guard did not stop unsafe command"))
        assert http.post("exec", json={"command": "diskpart"}).status_code == 403
    assert "中文测试" not in state.log.read_text("utf8")


def test_files(http, state, tmp_path, monkeypatch):
    base = tmp_path / "资料"
    p = base / "记事.txt"

    def req(op, path=p, **d):
        return http.post("fs/" + op, json=dict(path=str(path), **d))

    assert ok(req("mkdir", base))["exists"]
    assert ok(req("write", text="甲\n乙\n甲\n"))["bytes"] > 0
    ok(req("write", text="丙", append=True))
    assert ok(req("read", start_line=2, end_line=2))["text"] == "乙\n"
    assert ok(req("stat"))["size"] == p.stat().st_size
    assert req("edit", old="甲", new="丁").status_code == 409
    assert req("edit", old="无", new="丁").status_code == 409
    assert ok(req("edit", old="甲", new="丁", replace_all=True))["replaced"] == 2
    assert len(ok(req("list", base, glob="*.txt"))["items"]) == 1
    assert len(ok(req("search", base, glob="*.txt", text="^丁", regex=True))["items"]) == 2
    p.write_bytes("国标汉字".encode("gbk"))
    assert ok(req("read"))["text"] == "国标汉字"
    p.write_bytes("带 BOM".encode("utf-8-sig"))
    assert ok(req("read"))["text"] == "带 BOM"
    dst = p.with_name("新.txt")
    assert ok(req("move", dest=str(dst)))["path"] == str(dst)
    assert not ok(req("delete", dst))["exists"]
    ok(req("delete", base))
    assert req("read", state.path).status_code == 403
    assert req("write", state.log, text="no").status_code == 403
    with monkeypatch.context() as mp:

        def never(*_a, **_k):
            pytest.fail("attempted access to protected paths")

        mp.setattr(fs_ops.shutil, "rmtree", never)
        mp.setattr(fs_ops.Path, "rename", never)
        mp.setattr(fs_ops.Path, "unlink", never)
        mp.setattr(fs_ops.Path, "rmdir", never)
        for root in ["C:\\", r"C:\Windows", r"C:\Program Files", r"C:\Users"]:
            assert req("delete", root, recursive=True).status_code == 403
            assert req("move", root, dest=str(dst)).status_code == 403


def test_streaming(http, state, tmp_path, live, monkeypatch):
    source = tmp_path / "source.bin"
    dest = tmp_path / "dir" / "已传.bin"
    out = tmp_path / "pulled.bin"
    count = 16 * 1024**2 + 17
    source.write_bytes(os.urandom(count))
    with source.open("rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    monkeypatch.setenv("LANPILOT_URL", str(http.base_url).split("/v1")[0])
    monkeypatch.setenv("LANPILOT_TOKEN", state.cfg["token"])
    remote = Remote()
    try:
        pushed = remote.push(source, dest)
        pulled = remote.pull(dest, out)
        assert pushed["bytes"] == pulled["bytes"] == count
        assert pushed["sha256"] == pulled["sha256"] == sha
        with out.open("rb") as f:
            assert hashlib.file_digest(f, "sha256").hexdigest() == sha
        print(f"stream {count} bytes SHA-256 {sha} verified")
    finally:
        remote.close()
    assert (
        http.post("fs/upload", params={"path": str(dest), "sha256": "0" * 64}, content=b"bad").status_code
        == 409
    )
    assert dest.stat().st_size == count
    state.cfg["max_upload_bytes"] = 1024
    assert (
        http.post(
            "fs/upload", params={"path": str(dest), "sha256": "0" * 64}, content=b"x" * 1100
        ).status_code
        == 413
    )
    assert not list(dest.parent.glob(".lanpilot-*"))


def test_stalled_upload(http, state, tmp_path, live):
    path = tmp_path / "pending.bin"
    path.write_bytes(b"original")
    req = http.build_request(
        "POST", "fs/upload", params={"path": str(path), "sha256": "0" * 64}, content=b"x" * 500
    )
    with socket.create_connection(("127.0.0.1", live.port), timeout=4) as peer:
        raw = (
            b"POST "
            + req.url.raw_path
            + b" HTTP/1.1\r\n"
            + b"".join(k + b": " + v + b"\r\n" for k, v in req.headers.raw)
        )
        peer.sendall(raw + b"\r\nxxx")
        for _ in range(80):
            if state.writing:
                break
            time.sleep(0.03)
        assert state.writing
        state.pause()
        assert b"423" in peer.recv(1024)
    assert path.read_bytes() == b"original" and not list(tmp_path.glob(".lanpilot-*"))


def test_disconnect_and_same_target_conflict(http, state, tmp_path, live):
    path = tmp_path / "preserved.bin"
    path.write_bytes(b"keep me")
    request = http.build_request(
        "POST",
        "fs/upload",
        params={"path": str(path), "sha256": "0" * 64},
        headers={"Content-Length": str(2**30)},
    )
    block = os.urandom(1024 * 1024)
    with socket.create_connection(("127.0.0.1", live.port), timeout=5) as peer:
        head = b"POST " + request.url.raw_path + b" HTTP/1.1\r\n"
        peer.sendall(head + b"".join(k + b": " + v + b"\r\n" for k, v in request.headers.raw) + b"\r\n")
        peer.sendall(block)
        # Observe real bytes on disk while the declared 1 GiB body is still incomplete.
        for _ in range(100):
            files = list(tmp_path.glob(".lanpilot-*"))
            if files and files[0].stat().st_size > 0:
                break
            time.sleep(0.025)
        else:
            pytest.fail("no streamed bytes before upload completion")
        assert (
            http.post(
                "fs/upload",
                params={"path": str(path), "sha256": hashlib.sha256(b"conflict").hexdigest()},
                content=b"conflict",
            ).status_code
            == 409
        )
    for _ in range(100):
        if not state.writing:
            break
        time.sleep(0.025)
    assert not state.writing and not list(tmp_path.glob(".lanpilot-*"))
    assert path.read_bytes() == b"keep me"
    assert (
        http.post(
            "fs/upload",
            params={"path": str(path), "sha256": hashlib.sha256(b"again").hexdigest()},
            content=b"again",
        ).status_code
        == 200
    )


def test_boolean_flags_and_hard_links(http, tmp_path):
    data = tmp_path / "do-not-delete"
    data.mkdir()
    source = data / "test.txt"
    source.write_text("safe", encoding="utf8")
    assert http.post("fs/delete", json={"path": str(data), "recursive": "false"}).status_code == 400
    assert source.exists()
    link = tmp_path / "test-link.txt"
    link.hardlink_to(source)
    assert http.post("fs/write", json={"path": str(link), "text": "bad"}).status_code == 403
    assert source.read_text() == "safe"


def test_system(http):
    info = ok(http.get("info"))
    assert info["monitors"] and info["virtual_screen"]["width"] > 0 and info["dpi_mode"] == "PMv2"
    overview = ok(http.get("sys/overview"))
    assert overview["memory"]["total"] > 0 and overview["disks"]
    ps = ok(http.get("sys/processes", params={"sort": "cpu", "limit": 10}))["processes"]
    assert 0 < len(ps) <= 10
    events = ok(http.post("sys/eventlog", json={"minutes": 1440, "limit": 5}))
    assert not events["errors"] and isinstance(events["events"], list)
    diag = ok(http.post("sys/diag_crash", json={"minutes": 60}))
    assert not diag["errors"] and {"dumps", "events", "dialogs", "memory", "gpu"} <= diag.keys()
    print("real system: processes", len(ps), "events", len(events["events"]), "gpu", len(overview["gpu"]))


def test_desktop_readonly(http, target):
    assert any(w["hwnd"] == target for w in ok(http.get("gui/windows"))["windows"])
    shot = ok(http.post("gui/screenshot", json={"hwnd": target, "format": "png", "max_dim": 240}))
    pic = Image.open(io.BytesIO(base64.b64decode(shot["image_base64"])))
    assert pic.width == shot["image_size"]["width"] == 240
    assert pic.width * shot["scale_x"] == pytest.approx(shot["capture_rect"]["width"])
    assert pic.height * shot["scale_y"] == pytest.approx(shot["capture_rect"]["height"])
    assert any(lo != hi for lo, hi in pic.getextrema())

    def query(_):
        data = ok(
            http.post("gui/ui_tree", json={"hwnd": target, "max_nodes": 8, "max_depth": 2}, timeout=145)
        )
        assert data["apartment"] == "STA" and 1 <= data["nodes"] <= 8
        assert {"rect", "name", "value", "control_type", "enabled", "automation_id"} <= data["tree"].keys()
        return data["nodes"]

    with ThreadPoolExecutor(4) as pool:
        counts = list(pool.map(query, range(4)))
    print(f"real screenshot {shot['backend']} {pic.size}, concurrent STA trees {counts}")


def test_port_conflict(live, state):
    with pytest.raises(OSError):
        Service(state, "127.0.0.1", live.port)


def test_required_digest_and_length(http, tmp_path):
    path = tmp_path / "test.bin"
    digest = hashlib.sha256(b"ok").hexdigest()
    for extra in ({}, {"sha256": "bad"}, {"sha256": [digest, digest]}):
        assert http.post("fs/upload", params={"path": str(path), **extra}, content=b"ok").status_code == 400
    assert (
        http.post(
            "fs/upload", params={"path": str(path), "sha256": digest}, content=iter([b"ok"])
        ).status_code
        == 411
    )
    assert not path.exists() and not list(tmp_path.glob(".lanpilot-*"))


def test_synthetic_system_tree(http, tmp_path, monkeypatch):
    root = tmp_path / "Windows"
    file = root / "System32/drivers/etc/hosts"
    file.parent.mkdir(parents=True)
    file.write_bytes(b"keep")
    monkeypatch.setenv("SystemRoot", str(root))
    for op, payload in (
        ("write", dict(path=str(file), text="new")),
        ("edit", dict(path=str(file), old="keep", new="new")),
        ("move", dict(path=str(file), dest=str(tmp_path / "moved"))),
        ("delete", dict(path=str(root / "System32"), recursive=True)),
    ):
        assert http.post("fs/" + op, json=payload).status_code == 403
    assert (
        http.post(
            "fs/upload", params={"path": str(file), "sha256": hashlib.sha256(b"x").hexdigest()}, content=b"x"
        ).status_code
        == 403
    )
    assert file.read_bytes() == b"keep"


def test_replacement_preserves_dacl(http, tmp_path):
    import win32security as security

    from lanpilot_switch.client.client import destination
    from lanpilot_switch.storage import commit

    path = tmp_path / "private.json"
    commit(path, {"local": True}, None)

    def acl():
        flag = security.DACL_SECURITY_INFORMATION
        sd = security.GetFileSecurity(str(path), flag)
        return security.ConvertSecurityDescriptorToStringSecurityDescriptor(sd, 1, flag)

    old = acl()
    assert "D:P" in old
    ok(http.post("fs/write", json=dict(path=str(path), text="one")))
    assert acl() == old
    ok(http.post("fs/edit", json=dict(path=str(path), old="one", new="two")))
    assert acl() == old
    ok(
        http.post(
            "fs/upload", params={"path": str(path), "sha256": hashlib.sha256(b"x").hexdigest()}, content=b"x"
        )
    )
    assert acl() == old
    with destination(path) as f:
        f.write(b"final")
    assert acl() == old and path.read_bytes() == b"final"
