"""Install the exact two release ZIPs and verify the shortcuts in isolation."""

import hashlib
import shutil
from pathlib import Path

import pytest
import pythoncom
from win32com.shell import shell

from .conftest import ROOT
from .test_offline import run_install, verify


@pytest.mark.parametrize("role", ["agent", "client"])
def test_offline_release(tmp_path, role):
    source = ROOT / "dist"
    folder, link = verify(tmp_path, source, role, source / "install_lanpilot.ps1")
    assert (folder / "_internal/python312.dll").is_file()
    shortcut = pythoncom.CoCreateInstance(
        shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink
    )
    shortcut.QueryInterface(pythoncom.IID_IPersistFile).Load(str(link))
    icon, index = shortcut.GetIconLocation()
    assert Path(icon) == folder / "_internal/lanpilot_switch/assets/lanpilot.ico"
    assert index == 0
    print(role, "offline installation, checksum, shortcut and NoLaunch verified")


def test_installer_embedded_pin(tmp_path):
    # Replacing a ZIP and its matching manifest still fails with the trusted installer.
    source = ROOT / "dist"
    dist = tmp_path / "dist"
    dist.mkdir()
    name = "LanPilot-Switch-Agent-Win64.zip"
    shutil.copyfile(source / name, dist / name)
    with (dist / name).open("ab") as archive:
        archive.write(b"changed")
    with (dist / name).open("rb") as archive:
        replacement = hashlib.file_digest(archive, "sha256").hexdigest()
    manifest = "SHA256SUMS.txt"
    rows = (source / manifest).read_text("ascii").splitlines()
    rows = [f"{replacement}  {name}" if row.endswith(name) else row for row in rows]
    (dist / manifest).write_text("\n".join(rows) + "\n", "ascii")
    result, target, link = run_install(tmp_path, dist, script=source / "install_lanpilot.ps1")
    assert result.returncode and b"SHA-256" in result.stderr
    assert not target.exists() and not link.exists()
