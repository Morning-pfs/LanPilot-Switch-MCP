"""Explicit local actions only. Never interpret path, name or port as PowerShell code."""

import base64
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pythoncom
import win32api
import win32event
import win32process
from win32com.shell import shell, shellcon

from lanpilot_switch.overlay import Link

from .capabilities.sys_ops import admin

# NetSecurity identifies a rule by Name within a store. DisplayName alone is not unique.
# Elevate only the system PowerShell binary. No Python, bundle DLLs, writable
# script files, user module paths, environment-provided command or shell parsing.
_COMMON = r"""
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [Environment]::SystemDirectory + '\WindowsPowerShell\v1.0\Modules'
Import-Module ($env:PSModulePath + '\NetSecurity\NetSecurity.psd1')
$store = 'PersistentStore'
function Assert-LanPilotRule($r) {
    $app = $r | Get-NetFirewallApplicationFilter
    $ports = $r | Get-NetFirewallPortFilter
    $address = $r | Get-NetFirewallAddressFilter
    $kind = $r | Get-NetFirewallInterfaceTypeFilter
    $interface = $r | Get-NetFirewallInterfaceFilter
    $service = $r | Get-NetFirewallServiceFilter
    $security = $r | Get-NetFirewallSecurityFilter
    if ($r.Group -ne 'LanPilot Switch' -or $r.Name -ne $p.name -or $r.DisplayName -ne $p.title -or
        [string]$r.Direction -ne 'Inbound' -or [string]$r.Action -ne 'Allow' -or
        [string]$r.Enabled -ne 'True' -or [string]$r.EdgeTraversalPolicy -ne 'Block' -or
        ($service.Service -join ',') -ne 'Any' -or ($security.RemoteMachine -join ',') -ne 'Any' -or
        ![string]::Equals($app.Program,$p.program,[StringComparison]::OrdinalIgnoreCase) -or
        [string]$ports.Protocol -ne $p.protocol -or
        ($ports.LocalPort -join ',') -ne [string]$p.port -or
        ($ports.RemotePort -join ',') -ne 'Any') { throw 'Conflict' }
    # CHECK_SCOPE
}
function Get-LanPilotActive {
    Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore | Where-Object { $_.Name -eq $p.name }
}
function Get-LanPilotPersistent {
    Get-NetFirewallRule -PolicyStore $store | Where-Object { $_.Name -eq $p.name }
}
function Test-LanPilotRule {
    $rules = @(Get-LanPilotPersistent)
    $active = @(Get-LanPilotActive)
    if ($rules.Count -gt 1 -or $active.Count -gt $rules.Count) { throw 'Conflict' }
    if ($active.Count -eq 1) {
        if ([string]$active[0].PolicyStoreSourceType -ne 'Local') { throw 'Conflict' }
        Assert-LanPilotRule $active[0]
    }
    if ($rules.Count -eq 1) {
        Assert-LanPilotRule $rules[0]
        if (!$active.Count -and $p.operation -eq 'add') { throw 'Inactive' }
        return $rules[0]
    }
}
$payload = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('DATA64')) | ConvertFrom-Json
$created = @()
try {
    foreach ($p in $payload.rules) {
        if ($p.operation -eq 'add') {
            # Do not apply a delayed consent prompt after the Agent has exited.
            $owner = Get-Process -Id $payload.owner
            if (![string]::Equals($owner.Path,$p.program,[StringComparison]::OrdinalIgnoreCase)) { throw 'Owner' }
            # CHECK_ADAPTER
        }
        Test-LanPilotRule | Out-Null
    }
    foreach ($p in $payload.rules) {
        $existing = Test-LanPilotRule
        if ($p.operation -eq 'remove') {
            if ($existing) { $existing | Remove-NetFirewallRule -Confirm:$false }
            if (@(Get-LanPilotPersistent).Count -or @(Get-LanPilotActive).Count) { throw 'Removal failed' }
        } elseif ($p.operation -eq 'add' -and !$existing) {
            $created += New-NetFirewallRule -PolicyStore $store -Name $p.name -DisplayName $p.title -Group 'LanPilot Switch' -Enabled True -Direction Inbound -Action Allow -EdgeTraversalPolicy Block -RemotePort Any -Service Any ADD_SCOPE
            if (!(Test-LanPilotRule)) { throw 'Verification failed' }
        }
    }
} catch {
    foreach ($item in $created) { $item | Remove-NetFirewallRule -Confirm:$false -ErrorAction SilentlyContinue }
    throw
}
"""

_LAN = r"""
    if ([string]$r.Profile -ne 'Private' -or
        ($interface.InterfaceAlias -join ',') -ne 'Any' -or
        (((($kind.InterfaceType -join ',') -split ',\s*' | Sort-Object) -join ',') -ne 'Wired,Wireless' -and
         !($p.operation -eq 'remove' -and ($kind.InterfaceType -join ',') -eq 'Any')) -or
        ($address.LocalAddress -join ',') -ne 'Any' -or
        ($address.RemoteAddress -join ',') -ne 'LocalSubnet') { throw 'Conflict' }
"""

_OVERLAY = r"""
    if ([string]$r.Profile -ne 'Any' -or ($kind.InterfaceType -join ',') -ne 'Any' -or
        $p.protocol -ne 'TCP' -or @($interface.InterfaceAlias).Count -ne 1 -or
        ![string]::Equals(($interface.InterfaceAlias -join ','),$p.alias,[StringComparison]::Ordinal) -or
        ($address.LocalAddress -join ',') -notin @($p.local, ($p.local + '/32')) -or
        ($address.RemoteAddress -join ',') -notin @($p.peer, ($p.peer + '/32'))) { throw 'Conflict' }
"""

_ADAPTER = r"""
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $p.local)
    if ($ips.Count -ne 1 -or
        ![string]::Equals($ips[0].InterfaceAlias,$p.alias,[StringComparison]::Ordinal)) { throw 'Adapter changed' }
"""


def script(overlay=False):
    scope = (
        "-Profile Any -Protocol TCP -LocalPort $p.port -Program $p.program "
        "-InterfaceAlias $p.alias -LocalAddress $p.local -RemoteAddress ($p.peer + '/32')"
        if overlay
        else "-Profile Private -Protocol $p.protocol -LocalPort $p.port -Program $p.program "
        "-RemoteAddress LocalSubnet -LocalAddress Any -InterfaceType Wired,Wireless"
    )
    return (
        _COMMON.replace("# CHECK_SCOPE", _OVERLAY if overlay else _LAN)
        .replace("ADD_SCOPE", scope)
        .replace("# CHECK_ADAPTER", _ADAPTER if overlay else "")
    )


def parameters(operation, port, program, protocol="TCP", link=None):
    if protocol not in ("TCP", "UDP") or (protocol == "UDP" and port != 18766):
        raise ValueError("Invalid protocol or discovery port")
    if operation not in ("add", "remove"):
        raise ValueError("Invalid operation")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    path = Path(program)
    if (
        not path.is_absolute()
        or path.drive.startswith("\\\\")
        or path.name.casefold() != "lanpilot-agent.exe"
        or re.search(r'[\x00-\x1f"<>|&;^%$\x27\x60*?:]', str(path)[2:])
        or any(part in (".", "..") or part.endswith((" ", ".")) for part in path.parts)
    ):
        raise ValueError("Unsafe program path")
    extra = {}
    if link is not None:
        if not isinstance(link, Link) or protocol != "TCP":
            raise ValueError("Invalid overlay scope")
        extra = dict(alias=link.alias, local=link.local, peer=link.peer)
    role = "Overlay" if link else "Agent"
    return {
        **extra,
        "protocol": protocol,
        "operation": operation,
        "name": f"LanPilot-Switch-{role}-{protocol}-{port}",
        "title": f"LanPilot Switch {role} ({protocol} {port})",
        "port": port,
        "program": str(path),
    }


def elevated_command(operation, port, link=None):
    from lanpilot_switch.discovery import PORT

    if not getattr(sys, "frozen", False):
        raise PermissionError("Requires packaged Agent")
    path = Path(sys.executable)
    rules = [parameters(operation, port, path, link=link)]
    if link is None:
        rules.append(parameters(operation, PORT, path, "UDP"))
    elif operation == "add":
        if admin():
            raise PermissionError("Standard user required")
        link.check()
    if (
        not path.is_file()
        or path.resolve(strict=True) != path
        or any(p.is_symlink() or p.is_junction() for p in (path, *path.parents))
    ):
        raise ValueError("Untrusted executable path")
    blob = base64.b64encode(
        json.dumps(dict(owner=os.getpid(), rules=rules), ensure_ascii=False).encode()
    ).decode("ascii")
    command = script(link is not None).replace("DATA64", blob)
    # Bound the elevated process itself, even if the unelevated caller exits or
    # Windows denies the parent a PROCESS_TERMINATE handle. The block is fixed,
    # with only base64 data in its literal. Never read script text from disk.
    command = (
        """$ErrorActionPreference='Stop'
$runner = [System.Management.Automation.PowerShell]::Create()
$body = {
"""
        + command
        + """
}
[void]$runner.AddScript($body.ToString())
$pending = $runner.BeginInvoke()
if (!$pending.AsyncWaitHandle.WaitOne(35000)) { [Environment]::Exit(4) }
try { [void]$runner.EndInvoke($pending) } catch { exit 3 }
if ($runner.HadErrors) { exit 3 }
exit 0
"""
    )
    encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
    if len(encoded) > 31000:
        raise ValueError("Path too long")
    system = Path(win32api.GetSystemDirectory())
    return dict(
        fMask=shellcon.SEE_MASK_NOCLOSEPROCESS | shellcon.SEE_MASK_FLAG_DDEWAIT,
        lpVerb="runas",
        lpFile=str(system / "WindowsPowerShell/v1.0/powershell.exe"),
        lpDirectory=str(system),
        lpParameters=subprocess.list2cmdline(
            ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
        ),
        nShow=0,
    )


def manage_rules(operation, port, stopping=None, *, link=None):
    command = elevated_command(operation, port, link)
    if stopping is not None and stopping.is_set():
        raise InterruptedError
    pythoncom.CoInitializeEx(pythoncom.COINIT_APARTMENTTHREADED)
    try:
        process = shell.ShellExecuteEx(**command)["hProcess"]
    finally:
        pythoncom.CoUninitialize()
    try:
        deadline = time.monotonic() + 40
        while win32event.WaitForSingleObject(process, 100) == win32event.WAIT_TIMEOUT:
            if time.monotonic() >= deadline or (stopping is not None and stopping.is_set()):
                win32api.TerminateProcess(process, 1)
                raise TimeoutError("Firewall operation interrupted")
        result = win32process.GetExitCodeProcess(process)
    finally:
        process.Close()
    if result == 3:
        raise FileExistsError("Conflicting firewall rule")
    if result != 0:
        raise OSError("NetSecurity failed")
    return operation == "add"
