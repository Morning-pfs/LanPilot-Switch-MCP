"""Disposable files only. No desktop, UAC, registry or firewall changes."""

import hashlib
import os
import subprocess
from pathlib import Path
from zipfile import ZipFile

import pytest
import pythoncom
from win32com.shell import shell

from .conftest import ROOT


def run_install(tmp_path, source, role="agent", *, script=None, directory=None):
    desktop = tmp_path / "links"
    desktop.mkdir(exist_ok=True)
    dest = directory or tmp_path / ("安装 " + role)
    args = [
        str(Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"),
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script or ROOT / "scripts/install_lanpilot.ps1"),
        "-Role",
        role,
        "-InstallDir",
        str(dest),
        "-ShortcutDir",
        str(desktop),
        "-LocalDist",
        str(source),
        "-NoLaunch",
    ]
    result = subprocess.run(args, cwd=tmp_path, timeout=120, capture_output=True)
    return result, dest, desktop / f"LanPilot Switch - {role.title()}.lnk"


def verify(tmp_path, source, role, script=None):
    result, folder, link = run_install(tmp_path, source, role, script=script)
    assert result.returncode == 0, (result.stdout, result.stderr)
    shortcut = pythoncom.CoCreateInstance(
        shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink
    )
    shortcut.QueryInterface(pythoncom.IID_IPersistFile).Load(str(link))
    program = folder / ("LanPilot-Agent.exe" if role == "agent" else "LanPilot-Setup.exe")
    assert program.is_file() and Path(shortcut.GetPath(0)[0]) == program
    assert Path(shortcut.GetWorkingDirectory()) == folder and not shortcut.GetArguments()
    assert not (folder / "config.json").exists()
    assert not list(tmp_path.rglob(".lanpilot-*"))
    return folder, link


def fixture(tmp_path, extra=None):
    source = tmp_path / "local"
    source.mkdir()
    archive = source / "LanPilot-Switch-Agent-Win64.zip"
    with ZipFile(archive, "x") as z:
        z.writestr("LanPilot-Agent.exe", b"fixture")
        z.writestr("_internal/python312.dll", b"fixture")
        if extra:
            z.writestr(extra, b"x")
    manifest = source / "SHA256SUMS.txt"
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest.write_text(
        f"{checksum}  {archive.name}\n"
        + "".join(
            f"{'0' * 64}  {name}\n"
            for name in ["LanPilot-Switch-Client-Win64.zip", "install_lanpilot.cmd", "install_lanpilot.ps1"]
        ),
        "ascii",
    )
    return source, archive, manifest


def test_install(tmp_path):
    source, _, _ = fixture(tmp_path)
    folder, link = verify(tmp_path, source, "agent")
    prev = link.read_bytes()
    marker = folder / "user.data"
    marker.write_bytes(b"private")
    assert run_install(tmp_path, source)[0].returncode
    assert link.read_bytes() == prev and marker.read_bytes() == b"private"


@pytest.mark.parametrize(
    "error",
    [
        "tamper",
        "missing",
        "duplicate",
        "../escape",
        "_internal/../escape",
        "_internal/nul.txt",
        "_internal/foo:bar",
        "_internal/PYTHON312.DLL",
    ],
)
def test_rejected(tmp_path, error):
    source, archive, manifest = fixture(tmp_path, error if "/" in error else None)
    if error == "tamper":
        with archive.open("ab") as f:
            f.write(b"bad")
    if error == "duplicate":
        manifest.write_bytes(manifest.read_bytes() * 2)
    if error == "missing":
        manifest.unlink()
    result, folder, link = run_install(tmp_path, source)
    assert result.returncode and not folder.exists() and not link.exists()
    assert not list(tmp_path.rglob(".lanpilot-*"))
    assert not list(tmp_path.rglob("escape"))
