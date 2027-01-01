"""Selection, credential migration and transport invariants, without live remote hosts."""

import inspect
import json
import secrets
import time
import tkinter as tk
from unittest.mock import MagicMock

import httpx
import pytest
import win32security

from lanpilot_switch import storage
from lanpilot_switch.agent import identity
from lanpilot_switch.client import cli, profiles
from lanpilot_switch.client import installer_core as core
from lanpilot_switch.client.client import Remote
from lanpilot_switch.client.local_files import transfer_path
from lanpilot_switch.client.setup_gui import Setup


@pytest.fixture
def two_hosts():
    path = storage.config_path("client")
    for alias in ["one", "two"]:
        core.save_pairing(
            path,
            alias,
            "https://127.0.0.1:1",
            secrets.token_urlsafe(32),
            "en_US",
            identity.create()["certificate"],
        )
    return path


def test_legacy_dpapi_migration_and_fail_closed(tmp_path, monkeypatch):
    path = tmp_path / "client.json"
    raw = {
        "default_host": "b",
        "hosts": {
            name: dict(
                token=secrets.token_urlsafe(32),
                url="https://127.0.0.1",
                certificate=identity.create()["certificate"],
            )
            for name in ("a", "b")
        },
    }
    path.write_text(json.dumps(raw))
    old = path.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(storage.os, "replace", MagicMock(side_effect=OSError))
        with pytest.raises(OSError):
            profiles.settings(path)
        assert path.read_bytes() == old and list(tmp_path.iterdir()) == [path]
    encrypted, data = profiles.settings(path)
    assert data["default_host"] == "b"
    assert list(tmp_path.iterdir()) == [path]
    acl = win32security.GetFileSecurity(
        str(path), win32security.DACL_SECURITY_INFORMATION
    ).GetSecurityDescriptorDacl()
    assert acl.GetAceCount() == 1
    for name, p in data["hosts"].items():
        secret = raw["hosts"][name]["token"]
        assert "token" not in p and "token_dpapi" in p and secret.encode() not in encrypted
        assert profiles.unlock(p) == secret
        r = Remote(name, config=path)
        assert r.host_id == p["host_id"]
        r.close()
    assert path.read_bytes() == encrypted
    a, b = data["hosts"].values()
    a["token_dpapi"] = b["token_dpapi"]
    storage.commit(path, data, encrypted)
    with pytest.raises(ValueError, match="decrypt"):
        Remote("a", config=path)
    a["token"] = raw["hosts"]["a"]["token"]
    storage.commit(path, data, path.read_bytes())
    with pytest.raises(ValueError, match="Mixed"):
        Remote("a", config=path)


def test_all_mcp_and_cli_routes_require_host(two_hosts, monkeypatch, capsys):
    from lanpilot_switch.client import mcp_server

    monkeypatch.setenv("LANPILOT_HOST", "two")
    monkeypatch.setattr(httpx, "Client", lambda **_: pytest.fail("Network before selection"))
    for host in (None, "", " ", "unknown"):
        with pytest.raises(ValueError):
            Remote(host=host)
    tools = [
        f
        for name, f in vars(mcp_server).items()
        if name.startswith("remote_") and name != "remote_list_hosts"
    ]
    assert len(tools) == 29
    for func in tools:
        required = {
            name: "fixture"
            for name, param in inspect.signature(func).parameters.items()
            if param.default is inspect.Parameter.empty
        }
        with pytest.raises(ValueError, match="Specify host"):
            func(**required)
    for args in [
        ["status"],
        ["health"],
        ["--host", "", "info"],
        ["--host", "wrong", "exec", "dummy"],
        ["fs", "push", "unset", "other"],
    ]:
        assert cli.main(args) == 2
        assert json.loads(capsys.readouterr().out)["ok"] is False


def test_alias_collisions_and_default_are_not_authority(two_hosts, monkeypatch):
    data = storage.read(two_hosts)
    for name, p in data["hosts"].items():
        for host in (name, p["host_id"]):
            remote = Remote(host)
            assert remote.host_id == p["host_id"]
            remote.close()
    a, b = data["hosts"].values()
    for invalid in ({"one": a, "ONE": b}, {"one": a, "ｏｎｅ": b}, {"one": a, a["host_id"]: b}):
        with pytest.raises(ValueError):
            profiles.validate(invalid)
    assert profiles.public_alias("192.0.2.1", a) == a["host_id"]
    assert profiles.public_alias(secrets.token_urlsafe(32), a) == a["host_id"]
    for key, value in (
        ("LANPILOT_URL", "https://example.invalid"),
        ("LANPILOT_TOKEN", secrets.token_urlsafe(32)),
    ):
        with monkeypatch.context() as patch:
            patch.setenv(key, value)
            with pytest.raises(ValueError):
                Remote("one")
    core.forget(two_hosts, "two", two_hosts.read_bytes())
    assert storage.read(two_hosts)["default_host"] == "one"
    remote = Remote()
    assert remote.host_id == a["host_id"]
    remote.close()


def test_staging_is_bound_to_selected_profile(two_hosts):
    first, second = (p["host_id"] for p in storage.read(two_hosts)["hosts"].values())
    a = transfer_path("doc.txt", host_id=first)
    b = transfer_path("doc.txt", host_id=second)
    assert a.parent.name == first and b.parent.name == second and a != b
    a.parent.mkdir(parents=True)
    a.write_text("only one")
    assert transfer_path(a.name, upload=True, host_id=first) == a
    for raw in (str(a), a.name):
        with pytest.raises(ValueError):
            transfer_path(raw, upload=True, host_id=second)
    with pytest.raises(ValueError):
        transfer_path("doc.txt", host_id="..")


def test_same_alias_pin_change_requires_confirmation_and_fresh_snapshot(two_hosts):
    old = two_hosts.read_bytes()
    previous = storage.parse(old)["hosts"]["one"]
    args = (
        two_hosts,
        "one",
        previous["url"],
        secrets.token_urlsafe(32),
        "en_US",
        identity.create()["certificate"],
    )
    with pytest.raises(ValueError):
        core.save_pairing(*args)
    assert two_hosts.read_bytes() == old
    with pytest.raises(FileExistsError):
        core.save_pairing(*args, expected=None, confirmed=True)
    assert two_hosts.read_bytes() == old
    core.save_pairing(*args, expected=old, confirmed=True)
    assert storage.read(two_hosts)["hosts"]["one"]["host_id"] != previous["host_id"]


def test_dual_pin_probe_only_no_replay(two_hosts, monkeypatch):
    data = storage.read(two_hosts)
    p = data["hosts"]["one"]
    p["overlay_url"] = "https://100.90.8.2:1234"
    storage.commit(two_hosts, data, two_hosts.read_bytes())
    remote = Remote("one")
    calls = []

    def respond(req):
        calls.append((req.url.host, req.method, req.url.path))
        if req.url.host == "127.0.0.1":
            raise httpx.ConnectTimeout("unreachable")
        if req.method == "POST":
            raise httpx.ReadTimeout("unknown outcome")
        return httpx.Response(200, json={"busy": False})

    try:
        for c in remote.clients:
            assert c._transport._pool._ssl_context.sslsocket_class.__name__ == "PinnedSocket"
            monkeypatch.setattr(c, "_transport", httpx.MockTransport(respond))
        with pytest.raises(httpx.ReadTimeout):
            remote.call("fs/write", {"path": "fixture"})
        assert calls == [
            ("127.0.0.1", "GET", "/v1/status"),
            ("100.90.8.2", "GET", "/v1/status"),
            ("100.90.8.2", "POST", "/v1/fs/write"),
        ]
    finally:
        remote.close()
    for bad in ["http://127.0.0.1", "https://example.invalid", "http://100.90.8.2", "https://100.0.0.2/32"]:
        p["overlay_url"] = bad
        with pytest.raises(ValueError):
            profiles.from_profile("one", p)


def test_tk_rejected_repair_preserves_config_and_stops_polling(two_hosts, monkeypatch):
    import threading

    root = tk.Tk()
    root.withdraw()
    old = two_hosts.read_bytes()
    ui = Setup(root, two_hosts, {})
    try:
        ui.fields[0].set("one")
        ui.certificate = identity.create()["certificate"]
        ui.fields[2].set(secrets.token_urlsafe(32))

        def run():
            ui.connect()
            deadline = time.monotonic() + 5
            while ui.pending and time.monotonic() < deadline:
                root.update()
                time.sleep(0.02)
            assert not ui.pending and two_hosts.read_bytes() == old and ui.session is None

        prompt = MagicMock(return_value=True)
        monkeypatch.setattr(ui, "ask", prompt)
        probe = MagicMock(side_effect=OSError)
        monkeypatch.setattr(core, "probe", probe)
        run()
        assert ui.message == "offline"
        prompt.assert_called_once()
        probe.assert_called_once()
        prompt.reset_mock()
        probe.reset_mock()
        prompt.return_value = False
        run()
        prompt.assert_called_once()
        probe.assert_not_called()
    finally:
        ui.close()
    assert ui.mon.closed and not ui.mon.sockets
    assert not any(t.name.startswith("LanPilot status") for t in threading.enumerate())


def test_tk_alias_edit_cannot_override_device_selection(two_hosts):
    root = tk.Tk()
    root.withdraw()
    ui = Setup(root, two_hosts, {})
    try:
        root.update()
        ui.fields[0].set("one")
        ui.devices.selection_set(ui.profiles["one"]["host_id"])
        root.update()
        assert ui.certificate == ui.profiles["one"]["certificate"]
        assert ui.fields[2].get() == profiles.unlock(ui.profiles["one"])
    finally:
        ui.close()
