import json
import tomllib

import pytest

from lanpilot_switch.client import installer_core as core


def test_independent_batch_backup(tmp_path):
    paths = core.targets(tmp_path, tmp_path)
    config = tmp_path / "client.json"
    assert not core.detected(paths, check_apps=False)
    for path in paths.values():
        path.parent.mkdir(parents=True, exist_ok=True)
    assert core.detected(paths, check_apps=False) == set(paths)
    paths["custom"] = tmp_path / "custom.json"
    original = b'# keep comments\r\nmodel = "example"\r\n[mcp_servers.other]\r\ncommand = "existing"\r\n'
    paths["Codex"].write_bytes(original)
    paths["Cursor"].write_bytes(b"{")
    previous = b'{"mcpServers":{"other":{"command":"existing"}}}'
    paths["Antigravity"].write_bytes(previous)
    results = core.batch(paths, config, "b")
    assert results.pop("Cursor") == "failed" and set(results.values()) == {"written"}
    assert paths["Cursor"].read_bytes() == b"{"
    assert next(paths["Codex"].parent.glob("*.bak.*")).read_bytes() == original
    assert next(paths["Antigravity"].parent.glob("*.bak.*")).read_bytes() == previous
    for name, path in paths.items():
        if name == "Cursor":
            continue
        assert core.status(path, config) == "installed"
        assert "token" not in path.read_text("utf8").lower()
    assert core.batch(paths, config, "b")["Codex"] == "skipped"
    assert core.batch(paths, config, "b", remove=True)["Codex"] == "removed"
    actual = paths["Codex"].read_text("utf8")
    assert "keep comments" in actual and tomllib.loads(actual) == tomllib.loads(original.decode())
    assert json.loads(paths["Antigravity"].read_bytes()) == json.loads(previous)


def test_conflict_codex_and_custom(tmp_path):
    codex = tmp_path / "config.toml"
    config = tmp_path / "config.json"
    for bad in [b"[", b"mcp_servers = 3", b'[mcp_servers.lanpilot]\ncommand = "other"']:
        codex.write_bytes(bad)
        assert core.status(codex, config) == "invalid"
        for remove in (True, False):
            assert core.batch({"Codex": codex, "custom": config}, config, "b", remove=remove) == {
                "Codex": "failed",
                "custom": "failed",
            }
            assert codex.read_bytes() == bad and not list(tmp_path.glob("*.bak.*"))


def test_private_backup_retention_and_locked_file(tmp_path):
    import win32file
    import win32security

    from lanpilot_switch import storage

    original = tmp_path / "settings.json"
    original.write_bytes(b"{}")
    unrelated = tmp_path / "settings.json.bak.keep"
    unrelated.write_bytes(b"preserve")
    entry = core.entry(tmp_path / "client.json", "b", "Cursor")
    for index in range(storage.BACKUP_LIMIT + 3):
        latest = core.merge(original, entry if not index % 2 else None, config=tmp_path / "client.json")
    owned = list(tmp_path.glob("settings.json.bak.lanpilot-*"))
    assert latest in owned and len(owned) == storage.BACKUP_LIMIT
    assert unrelated.read_bytes() == b"preserve"
    for path in owned:
        acl = win32security.GetFileSecurity(
            str(path), win32security.DACL_SECURITY_INFORMATION
        ).GetSecurityDescriptorDacl()
        assert acl.GetAceCount() == 1
        assert (
            acl.GetAce(0)[2]
            == win32security.GetFileSecurity(str(original), win32security.DACL_SECURITY_INFORMATION)
            .GetSecurityDescriptorDacl()
            .GetAce(0)[2]
        )
    before = original.read_bytes()
    handle = win32file.CreateFile(
        str(original), win32file.GENERIC_READ, 0, None, win32file.OPEN_EXISTING, 0, None
    )
    try:
        assert core.batch(
            {"Cursor": original, "custom": tmp_path / "other.json"}, tmp_path / "client.json", "b"
        ) == {"Cursor": "failed", "custom": "written"}
    finally:
        handle.Close()
    assert original.read_bytes() == before


@pytest.mark.parametrize("mode", ["writes", "approve", "auto"])
def test_approval_roundtrip_and_json_isolation(tmp_path, mode):
    config = tmp_path / "client.json"
    paths = core.targets(tmp_path, tmp_path)
    paths["custom"] = tmp_path / "other.json"
    path = paths["Codex"]
    path.parent.mkdir()
    before = '# preserve me\r\n[other]\r\nvalue = "例"\r\n[mcp_servers.keep]\r\ncommand = "keep"\r\n'
    path.write_bytes(before.encode("utf-8-sig"))
    assert core.status(path, config, with_mode=True) == ("exists", None)
    assert set(core.batch(paths, config, "b", approval_mode=mode).values()) == {"written"}
    item = core.entry(config, "b", "Codex", approval_mode=mode)
    assert core.managed(item, config)
    assert item["default_tools_approval_mode"] == mode
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig")
    assert raw.startswith(b"\xef\xbb\xbf") and "# preserve me" in text
    assert tomllib.loads(text)["mcp_servers"]["lanpilot"] == item
    assert core.status(path, config, with_mode=True) == ("installed", mode)
    assert set(core.batch(paths, config, "b", approval_mode=mode).values()) == {"skipped"}
    assert path.read_bytes() == raw and len(list(path.parent.glob("*.bak.*"))) == 1
    for client, other in paths.items():
        if client != "Codex":
            assert "default_tools_approval_mode" not in other.read_text("utf8")
            with pytest.raises(ValueError):
                core.merge(other, item, config=config)
    assert set(core.batch(paths, config, "b", remove=True).values()) == {"removed"}
    after = path.read_text("utf-8-sig")
    assert "lanpilot" not in after.lower() and "default_tools_approval_mode" not in after
    assert tomllib.loads(after) == tomllib.loads(before)
    assert core.status(path, config, with_mode=True) == ("exists", None)


def test_legacy_toml_upgrade_mode_changes_and_clean_removal(tmp_path):
    config = tmp_path / "client.json"
    path = tmp_path / "config.toml"
    legacy = core.entry(config, "b", "Codex")
    assert legacy.pop(core.APPROVAL_KEY) == "writes"
    core.merge(path, legacy, config=config)
    assert core.status(path, config, with_mode=True) == ("installed", None)
    for mode in ("writes", "approve", "auto", "writes"):
        assert core.batch({"Codex": path}, config, "b", approval_mode=mode) == {"Codex": "written"}
        assert core.status(path, config, with_mode=True) == ("installed", mode)
        assert path.read_text("utf8").count("[mcp_servers.lanpilot]") == 1
    core.merge(path, None, config=config)
    assert not path.read_text("utf8").strip()


@pytest.mark.parametrize(
    "extra",
    [{"default_tools_approval_mode": "other"}, {"default_tools_approval_mode": True}, {"unexpected": "keep"}],
)
def test_codex_preserves_foreign_entries(tmp_path, extra):
    import tomlkit

    config = tmp_path / "client.json"
    path = tmp_path / "config.toml"
    item = dict(core.entry(config, "b", "Codex"), **extra)
    path.write_text(tomlkit.dumps({"mcp_servers": {"lanpilot": item}}), "utf8")
    original = path.read_bytes()
    assert not core.managed(item, config)
    assert core.status(path, config) == "invalid"
    for remove in (True, False):
        assert core.batch({"Codex": path}, config, "b", remove=remove) == {"Codex": "failed"}
        assert path.read_bytes() == original and not list(tmp_path.glob("*.bak.*"))
    with pytest.raises(ValueError):
        core.entry(config, "b", "Codex", approval_mode="unknown")
