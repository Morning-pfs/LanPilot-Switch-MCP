import json
import secrets
import sys
import time
import tkinter as tk
from pathlib import Path

import httpx
import pytest
import win32security

from lanpilot_switch import storage
from lanpilot_switch.client import installer_core as core
from lanpilot_switch.client.client import RemoteError
from lanpilot_switch.client.setup_gui import Setup


def test_pairing(tmp_path, live, monkeypatch):
    config = tmp_path / "my settings.json"
    url = f"http://127.0.0.1:{live.port}"
    token = live.state.cfg["token"]
    record = {"url": url, "token": token}
    for data in (record, {"hosts": {"b": record}, "default_host": "b"}):
        assert core.parse_pairing(json.dumps(data)) == ("b", url, token)
    core.save_pairing(config, "other", url, token, "en_US")
    core.save_pairing(config, "b", url, token, "ja_JP")
    assert set(storage.read(config)["hosts"]) == {"other", "b"}
    monkeypatch.setenv("LANPILOT_URL", "http://127.0.0.1:1")
    info = core.probe("b", url, token)
    assert info["host"] and info["screens"] >= 1 and isinstance(info["admin"], bool)
    with pytest.raises(RemoteError) as e:
        core.probe("b", url, secrets.token_urlsafe())
    assert e.value.status == 401
    live.state.pause()
    with pytest.raises(RemoteError) as e:
        core.probe("b", url, token)
    assert e.value.status == 423


@pytest.mark.parametrize(
    "url",
    [
        "file:///abc",
        "http://u:p@localhost",
        "http:///",
        "http://x?q",
        "http://x/path",
        "http://x:0",
        "http://x#token",
        "http://x:99999",
    ],
)
def test_reject_url(url):
    with pytest.raises(ValueError):
        core.pairing("x", url, secrets.token_urlsafe())


def test_entry_and_discovery(tmp_path, monkeypatch):
    paths = core.targets(tmp_path, tmp_path)
    assert len(paths) == 5 and all(p.is_relative_to(tmp_path) for p in paths.values())
    assert paths["Antigravity"] == tmp_path / ".gemini/config/mcp_config.json"
    config = tmp_path / "config.json"
    item = core.entry(config, "b", "Cursor")
    assert item["command"] == sys.executable
    assert item["args"] == ["-B", "-u", "-X", "utf8", "-m", "lanpilot_switch.client.mcp_server"]
    monkeypatch.setattr(sys, "executable", str(Path(sys.executable).with_name("pythonw.exe")))
    assert core.entry(config, "b", "Cursor") == item
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "LanPilot-Setup.exe"))
    with pytest.raises(FileNotFoundError):
        core.entry(config, "b", "Cursor")
    exe = tmp_path / "lanpilot-mcp.exe"
    exe.touch()
    item = core.entry(config, "b", "Cursor")
    assert item == {
        "command": str(exe),
        "args": [],
        "env": {"LANPILOT_CONFIG": str(config), "LANPILOT_CLIENT": "Cursor"},
    }


def test_merge_preserves_backups(tmp_path):
    path = tmp_path / "target" / "config.json"
    item = core.entry(storage.config_path("client"), "b", "Cursor")
    assert core.status(path) == "missing" and core.merge(path, None) is None and not path.exists()
    assert core.merge(path, item) is None and core.status(path) == "installed"
    before = {"other": {"hello": "测试"}, "mcpServers": {"example": {"args": ["-x"], "command": "example"}}}
    raw = json.dumps(before, ensure_ascii=False).encode("utf-8-sig") + b"\r\n"
    path.write_bytes(raw)
    assert core.status(path) == "exists"
    backup = core.merge(path, item)
    assert (
        backup.parent == path.parent
        and backup.read_bytes() == raw
        and backup.name.startswith("config.json.bak.")
    )
    for p in (path, backup):
        acl = win32security.GetFileSecurity(
            str(p), win32security.DACL_SECURITY_INFORMATION
        ).GetSecurityDescriptorDacl()
        assert acl.GetAceCount() == 1
    assert storage.read(path)["mcpServers"] == dict(before["mcpServers"], lanpilot=item)
    assert core.merge(path, item) is None
    second = core.merge(path, None)
    assert second != backup and storage.read(path) == before
    assert "lanpilot" in storage.parse(second.read_bytes())["mcpServers"]
    assert len(list(path.parent.glob("*.bak.*"))) == 2


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "[1]",
        "{",
        "//jsonc\n{}",
        '{"k":{"a":1,"a":2}}',
        '{"x":NaN}',
        '{"x":1e999}',
        '{"x":1.0000000000000000003}',
        '{"x":Infinity}',
        '{"mcpServers":[]}',
        '{"mcpServers":null}',
        '{"mcpServers":{"lanpilot":{"command":"other"}}}',
    ],
)
def test_refuse_corrupt_and_conflicts(tmp_path, bad):
    path = tmp_path / "data.json"
    path.write_bytes(bad.encode())
    assert core.status(path) == "invalid"
    for item in (None, core.entry(storage.config_path("client"), "b", "Cursor")):
        with pytest.raises(ValueError):
            core.merge(path, item)
        assert path.read_bytes() == bad.encode() and len(list(tmp_path.iterdir())) == 1


def test_failure_and_concurrent_write(tmp_path, monkeypatch):
    path = tmp_path / "mcp.json"
    path.write_bytes(b"{}")
    item = core.entry(storage.config_path("client"), "b", "Cursor")

    def fail(*args):
        raise OSError

    with monkeypatch.context() as patch:
        patch.setattr(storage.os, "replace", fail)
        with pytest.raises(OSError):
            core.merge(path, item)
    assert path.read_bytes() == b"{}" and not list(tmp_path.glob(".lanpilot-*"))
    original = storage._write_private

    def edit(*args):
        original(*args)
        path.write_bytes(b'{"new":1}')

    monkeypatch.setattr(storage, "_write_private", edit)
    with pytest.raises(FileExistsError):
        core.merge(path, item)
    assert path.read_bytes() == b'{"new":1}' and not list(tmp_path.glob(".lanpilot-*"))
    (tmp_path / "other.json").hardlink_to(path)
    assert core.status(path) == "invalid"


def test_setup_end_to_end(tmp_path, pinned, monkeypatch):
    root = tk.Tk()
    root.withdraw()
    try:
        other = tmp_path / "custom.json"
        config = tmp_path / "config.json"
        ui = Setup(root, config, {"Only fixture": other})
        copied = []
        errors = []
        monkeypatch.setattr(ui, "error", errors.append)
        monkeypatch.setattr(ui, "copy_text", copied.append)
        ui.change("install")
        assert errors == ["first_test"] and not other.exists()
        secret = pinned.state.cfg["token"]
        monkeypatch.setattr(
            root,
            "clipboard_get",
            lambda: json.dumps(
                {
                    "host": "b",
                    "token": secret,
                    "certificate": pinned.certificate,
                    "url": f"https://127.0.0.1:{pinned.port}/",
                }
            ),
        )
        ui.paste()

        def connect():
            ui.connect()
            deadline = time.monotonic() + 10
            while ui.pending and time.monotonic() < deadline:
                root.update()
                time.sleep(0.02)
            assert not ui.pending

        connect()
        assert ui.message == "connected"
        ui.change("copy")
        ui.change("install")
        assert storage.read(other) == json.loads(copied[0]) and secret not in copied[0]
        ui.change("remove")
        assert storage.read(other) == {"mcpServers": {}}
        verified = config.read_bytes()
        ui.fields[2].set(secrets.token_urlsafe())
        connect()
        assert ui.message == "unauthorized" and not ui.session

        def offline(*_):
            raise httpx.ConnectError("offline")

        monkeypatch.setattr(core, "probe", offline)
        connect()
        assert ui.message == "offline"
        assert config.read_bytes() == verified
        broken = tmp_path / "damaged.json"
        broken.write_bytes(b"{")
        monkeypatch.setattr(ui, "browse", lambda *_: str(broken))
        ui.choose_config()
        assert ui.message == "save_error" and broken.read_bytes() == b"{"
    finally:
        root.destroy()


@pytest.mark.parametrize("frozen", [False, True])
@pytest.mark.parametrize("field", ["command", "config"])
def test_foreign_launcher(tmp_path, monkeypatch, frozen, field):
    if frozen:
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(tmp_path / "LanPilot-Setup.exe"))
        (tmp_path / "lanpilot-mcp.exe").touch()
    config = tmp_path / "pair.json"
    expected = core.entry(config, "b", "test")
    item = core.entry(config, "b", "test")
    if field == "command":
        item["command"] = str(tmp_path / "another" / Path(item["command"]).name)
    else:
        item["env"]["LANPILOT_CONFIG"] = str(tmp_path / "other" / config.name)
    path = tmp_path / "ai.json"
    raw = json.dumps({"mcpServers": {"lanpilot": item}}).encode()
    path.write_bytes(raw)
    assert core.status(path, config) == "invalid"
    for change in (None, expected):
        with pytest.raises(ValueError):
            core.merge(path, change, config=config)
        assert path.read_bytes() == raw and not list(tmp_path.glob("*.bak.*"))
    with pytest.raises(ValueError):
        core.merge(config, expected, config=config)


def test_invalid_unicode_and_ip():
    for text in [r'{"a":["\ud800"]}', r'{"\udfff":true}']:
        with pytest.raises(ValueError):
            storage.parse(text)
    with pytest.raises(ValueError):
        core.pairing("b", "http://[::1]", secrets.token_urlsafe())
