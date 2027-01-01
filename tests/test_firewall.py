"""Never invoke NetSecurity. Inspect argv, JSON payload and PowerShell syntax."""

import base64
import json
import re
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import win32api

from lanpilot_switch.agent import firewall
from lanpilot_switch.overlay import Link


@pytest.mark.parametrize("port", [0, -1, 65536, True, None, 1.5, "80", "9;echo", "1&echo", "2\r\n"])
def test_port(port):
    with pytest.raises(ValueError):
        firewall.parameters("add", port, r"C:\Example\LanPilot-Agent.exe")


@pytest.mark.parametrize(
    "folder",
    [
        ".",
        r"\\server\share",
        r"C:\bad&dir",
        r"C:\x|y",
        r"C:\%TEMP%",
        r"C:\semi;colon",
        "C:\\bad\nline",
        r"C:\bad'path",
        r"C:\bad$(echo)",
        r"C:\bad^path",
        r"C:\wrong\..",
    ],
)
def test_program(folder):
    with pytest.raises(ValueError):
        firewall.parameters("add", 443, Path(folder) / "LanPilot-Agent.exe")


@pytest.fixture
def packaged(tmp_path, monkeypatch):
    path = tmp_path / "测试 向导" / "LanPilot-Agent.exe"
    path.parent.mkdir()
    path.touch()
    monkeypatch.setattr(sys, "executable", str(path))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(firewall, "admin", lambda: False)
    monkeypatch.setattr(Link, "check", lambda _: 5)
    monkeypatch.setattr(
        firewall.shell, "ShellExecuteEx", MagicMock(side_effect=AssertionError("Never request UAC"))
    )
    return path


def test_refuse_source_and_admin_tunnel(packaged, monkeypatch):
    link = Link("Example", "100.100.0.2", "100.100.0.3")
    monkeypatch.setattr(firewall, "admin", lambda: True)
    with pytest.raises(PermissionError):
        firewall.manage_rules("add", 18765, link=link)
    with pytest.raises(ValueError):
        firewall.parameters("add", 18766, packaged, "UDP", link)
    with pytest.raises(ValueError):
        firewall.parameters("add", 18765, packaged, "UDP")
    with pytest.raises(ValueError):
        firewall.parameters("query", 18765, packaged)
    stop = threading.Event()
    stop.set()
    with pytest.raises(InterruptedError):
        firewall.manage_rules("remove", 18765, stop)
    monkeypatch.setattr(sys, "frozen", False)
    with pytest.raises(PermissionError):
        firewall.manage_rules("remove", 18765)
    firewall.shell.ShellExecuteEx.assert_not_called()


@pytest.mark.parametrize("op", ["add", "remove"])
@pytest.mark.parametrize("tunnel", [True, False])
def test_single_uac_command_and_syntax_only(packaged, tunnel, op):
    from .test_release_hygiene import powershell_parse

    link = Link("Example 2", "100.100.0.2", "100.100.0.3") if tunnel else None
    command = firewall.elevated_command(op, 18765, link)
    assert (
        Path(command["lpFile"])
        == Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"
    )
    assert command["lpVerb"] == "runas" and command["nShow"] == 0
    args = command["lpParameters"].split()
    assert args[:4] == ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"]
    body = base64.b64decode(args[4]).decode("utf-16-le")
    powershell_parse(body)
    assert str(packaged) not in body and "18765" not in body and "Invoke-Expression" not in body
    assert "WaitOne(35000)" in body and "Set-NetConnectionProfile" not in body
    encoded = re.search(r"FromBase64String\('([a-zA-Z0-9+/=]+)'\)", body)[1]
    rules = json.loads(base64.b64decode(encoded))["rules"]
    assert all(item["operation"] == op and item["program"] == str(packaged) for item in rules)
    assert "Remove-NetFirewallRule -Confirm:$false" in body
    assert (
        "PersistentStore" in body
        and "ActiveStore -TracePolicyStore" in body
        and "PolicyStoreSourceType" in body
    )
    assert "-Direction Inbound -Action Allow -EdgeTraversalPolicy Block" in body
    assert "Test-LanPilotRule | Out-Null" in body
    if tunnel:
        assert len(rules) == 1 and rules[0]["name"] == "LanPilot-Switch-Overlay-TCP-18765"
        assert (
            rules[0]["alias"] == link.alias
            and rules[0]["peer"] == link.peer
            and rules[0]["local"] == link.local
        )
        assert "LocalSubnet" not in body and "UDP" not in body and "-Protocol TCP" in body
        assert "-InterfaceAlias $p.alias -LocalAddress $p.local -RemoteAddress ($p.peer + '/32')" in body
        assert "Get-NetFirewallInterfaceFilter" in body and "Get-NetIPAddress" in body
    else:
        assert [r["name"] for r in rules] == [
            "LanPilot-Switch-Agent-TCP-18765",
            "LanPilot-Switch-Agent-UDP-18766",
        ]
        assert "-Profile Private" in body and "-RemoteAddress LocalSubnet" in body
        assert "-InterfaceType Wired,Wireless" in body and "Public" not in body


@pytest.mark.parametrize("tunnel", [True, False])
def test_scope_using_only_synthetic_objects(tunnel):
    original = firewall.script(tunnel)
    body = original[original.index("    if ($r.Group") : original.index("function Get-LanPilotActive")]
    assert "Firewall" not in body and "Import-Module" not in body
    fixture = """
$ErrorActionPreference='Stop'
$p = [pscustomobject]@{program='example';title='title';port=1234;name='rule';operation='add';protocol='TCP'
    alias='Example';peer='100.100.0.3';local='100.100.0.2'}
function Compare-Fixture {
    $r = $app = $address = $ports = $kind = $interface = $service = $security = [pscustomobject]@{
        Name='rule'; Group='LanPilot Switch'; DisplayName='title'; Profile='Private'; Direction='Inbound'
        Action='Allow'; Enabled='True'; EdgeTraversalPolicy='Block'; Program='example'
        Service='Any'; InterfaceType=@('Wireless','Wired'); RemoteMachine='Any'; Protocol='TCP'
        LocalPort=1234; RemotePort='Any'; LocalAddress='Any'; RemoteAddress='LocalSubnet';InterfaceAlias='Any'
    }
"""
    if tunnel:
        fixture += """
    $r.Profile='Any'
    $r.InterfaceAlias=$p.alias
    $r.InterfaceType='Any'
    $r.LocalAddress=$p.local
    $r.RemoteAddress=$p.peer + '/32'
"""
    fixture += (
        """
    if ($args[0]) { $r.($args[0])='other' }
"""
        + body
        + """
Compare-Fixture
foreach ($attr in 'Profile','EdgeTraversalPolicy','RemotePort','LocalAddress','RemoteAddress',
    'Protocol','Program','InterfaceAlias','InterfaceType','Service','RemoteMachine','LocalPort','Direction','Group','Name','DisplayName') {
    try { Compare-Fixture $attr } catch { continue }
    exit 2
}
exit 0
"""
    )
    run_fixture(fixture)


def test_tunnel_address_owner_must_be_unique():
    # Use only the comparison with synthetic objects. No network cmdlet is run.
    comparison = firewall._ADAPTER[firewall._ADAPTER.index("    if ($ips.Count") :]
    assert "Get-" not in comparison and "Where-Object" not in firewall._ADAPTER
    fixture = (
        """
$ErrorActionPreference='Stop'
$p = [pscustomobject]@{alias='Example'}
function Compare-Adapter {
    $ips = @($args | ForEach-Object { [pscustomobject]@{InterfaceAlias=$_} })
"""
        + comparison
        + """
}
Compare-Adapter 'Example'
try { Compare-Adapter 'example'; exit 2 } catch {}
try { Compare-Adapter; exit 3 } catch {}
try { Compare-Adapter 'Example' 'other'; exit 4 } catch {}
try { Compare-Adapter 'Example' 'Example'; exit 5 } catch {}
exit 0
"""
    )
    run_fixture(fixture)


def run_fixture(fixture):
    subprocess.run(
        [
            str(Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            fixture,
        ],
        timeout=12,
        check=True,
    )


def test_single_operation_handle_lifetime(packaged, monkeypatch):
    process = MagicMock()
    spawn = MagicMock(return_value={"hProcess": process})
    monkeypatch.setattr(firewall.shell, "ShellExecuteEx", spawn)
    monkeypatch.setattr(firewall.win32event, "WaitForSingleObject", lambda *_: 0)
    monkeypatch.setattr(firewall.win32process, "GetExitCodeProcess", lambda _: 0)
    assert firewall.manage_rules("add", 18765)
    spawn.assert_called_once()
    process.Close.assert_called_once()
    monkeypatch.setattr(firewall.win32process, "GetExitCodeProcess", lambda _: 3)
    with pytest.raises(FileExistsError):
        firewall.manage_rules("remove", 18765)
    assert process.Close.call_count == 2
