"""Check B credentials and logs only inside disposable test directories."""

import base64
import hashlib
import json
import logging
import secrets
from unittest.mock import Mock

import pytest
import win32api
import win32security as security
from fastapi import HTTPException

from lanpilot_switch import storage
from lanpilot_switch.agent import config
from lanpilot_switch.agent.app import RuntimeLogHandler


def assert_private(path):
    info = security.GetFileSecurity(str(path), security.DACL_SECURITY_INFORMATION)
    assert info.GetSecurityDescriptorControl()[0] & security.SE_DACL_PROTECTED
    acl = info.GetSecurityDescriptorDacl()
    assert acl.GetAceCount() == 1
    (kind, flags), rights, sid = acl.GetAce(0)
    assert kind == security.ACCESS_ALLOWED_ACE_TYPE and flags == 0 and rights == 0x1F01FF
    token = security.OpenProcessToken(win32api.GetCurrentProcess(), security.TOKEN_QUERY)
    try:
        assert sid == security.GetTokenInformation(token, security.TokenUser)[0]
    finally:
        token.Close()


def check_protected(state):
    raw = state.path.read_bytes()
    data = storage.parse(raw)
    assert raw == state.raw and "token" not in data and state.cfg["token"].encode() not in raw
    assert config.unprotect_token(data) == state.cfg["token"]
    assert not list(state.path.parent.glob("*.bak*"))
    assert_private(state.path)


def test_agent_token_writes_and_rotation(state):
    check_protected(state)
    old = state.cfg["token"]
    state.language("zh_TW")
    check_protected(state)
    state.remember_rule({"name": "test"})
    check_protected(state)
    state.set_read_only(True)
    check_protected(state)
    state.rotate()
    check_protected(state)
    assert old != state.cfg["token"] and old.encode() not in state.raw
    restarted = config.State(state.path)
    assert restarted.cfg == state.cfg and restarted.raw == state.raw
    with pytest.raises(HTTPException) as rejected:
        restarted.authenticate([b"Bearer " + old.encode()])
    assert rejected.value.status_code == 401
    restarted.authenticate([b"Bearer " + state.cfg["token"].encode()])


def test_agent_tls_setup_keeps_token_private(pinned):
    assert "tls" in pinned.state.cfg
    check_protected(pinned.state)


def test_atomic_legacy_migration(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    secret = secrets.token_urlsafe(32)
    path.write_text(json.dumps(dict(token=secret, read_only=True, language="ja_JP")))
    original = path.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(storage.os, "replace", Mock(side_effect=OSError))
        with pytest.raises(OSError):
            config.State(path)
        assert path.read_bytes() == original and list(tmp_path.iterdir()) == [path]
    migrated = config.State(path)
    assert migrated.cfg["token"] == secret and migrated.read_only and migrated.cfg["language"] == "ja_JP"
    check_protected(migrated)
    assert config.State(path).raw == migrated.raw


@pytest.mark.parametrize(
    "invalid", ["base64", "ciphertext", "checksum", "incomplete", "account", "mixed", "legacy", "missing"]
)
def test_invalid_agent_credential_preserved(state, monkeypatch, invalid):
    data = storage.parse(state.raw)
    if invalid == "base64":
        data["token_dpapi"] = "!"
    elif invalid == "ciphertext":
        broken = bytearray(base64.b64decode(data["token_dpapi"]))
        broken[-1] ^= 1
        data["token_dpapi"] = base64.b64encode(broken).decode()
        data["token_dpapi_sha256"] = hashlib.sha256(broken).hexdigest()
    elif invalid == "checksum":
        data["token_dpapi_sha256"] = "0" * 64
        monkeypatch.setattr(
            config.win32crypt, "CryptUnprotectData", lambda *_: pytest.fail("checksum ignored")
        )
    elif invalid == "incomplete":
        del data["token_dpapi_sha256"]
    elif invalid == "account":
        monkeypatch.setattr(config.win32crypt, "CryptUnprotectData", Mock(side_effect=OSError))
    elif invalid == "mixed":
        data["token"] = secrets.token_urlsafe(32)
    else:
        del data["token_dpapi"], data["token_dpapi_sha256"]
        if invalid == "legacy":
            data["token"] = "too short"
    original = json.dumps(data).encode()
    state.path.write_bytes(original)
    with pytest.raises(ValueError, match="token_dpapi|密钥"):
        config.State(state.path)
    assert state.path.read_bytes() == original and not list(state.path.parent.glob("*.bak*"))


def test_private_logs_before_and_after_rotation(tmp_path, monkeypatch):
    folder = tmp_path / "logs"
    folder.mkdir()
    names = ("audit.jsonl", "runtime.log")
    for name in names:
        for suffix in ("", ".1", ".2", ".3"):
            (folder / (name + suffix)).write_bytes(b"old")
    state = config.State(tmp_path / "config.json")
    handler = RuntimeLogHandler(folder / "runtime.log")
    try:
        assert handler.maxBytes == 2 * 1024**2 and handler.backupCount == 3
        assert_private(folder)
        for path in folder.iterdir():
            assert_private(path)
        monkeypatch.setattr(config, "AUDIT_LIMIT", 512)
        handler.maxBytes = 100
        for i in range(20):
            state.audit("tester", "127.0.0.1", "GET", "/v1/info", 200, i)
            handler.handle(logging.LogRecord("test", logging.WARNING, "", 0, "日志" * 12, (), None))
    finally:
        handler.close()
    assert not state.audit_error
    assert_private(folder)
    assert len(list(folder.iterdir())) == 8
    for path in folder.iterdir():
        assert_private(path)
        expected = "日志" if path.name.startswith("runtime") else "/v1/info"
        assert expected in path.read_text("utf8")


def test_log_hardlink_rejected(tmp_path):
    other = tmp_path / "other.txt"
    other.write_bytes(b"keep")
    folder = tmp_path / "logs"
    folder.mkdir()
    (folder / "audit.jsonl").hardlink_to(other)

    def permissions():
        flag = security.DACL_SECURITY_INFORMATION
        info = security.GetFileSecurity(str(other), flag)
        return security.ConvertSecurityDescriptorToStringSecurityDescriptor(info, 1, flag)

    before = permissions()
    try:
        with pytest.raises(OSError, match="Unsafe log"):
            config.State(tmp_path / "config.json")
        assert permissions() == before and other.read_bytes() == b"keep"
    finally:
        # Keep this disposable fixture removable even on a permission regression.
        storage.restrict_path_to_user(other)
