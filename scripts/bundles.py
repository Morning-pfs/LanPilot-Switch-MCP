"""Build only from a fresh staging tree. No configuration is copied from an installed app."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from importlib.metadata import distribution
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / ".work"
DIST = ROOT / "dist"


def licenses():
    """Include notices for the locked build and runtime components, a superset per role."""
    pieces = [
        "LanPilot Switch · Third-party notices\nBuild and runtime components (some apply to one role only).\n",
        "CPython\n" + (Path(sys.base_prefix) / "LICENSE.txt").read_text("utf8"),
    ]
    for requirement in (ROOT / "requirements.lock").read_text("utf8").splitlines():
        if "==" not in requirement:
            continue
        name, version = requirement.split()[0].split("==")
        pkg = distribution(name)
        if pkg.version != version:
            raise ValueError(f"Locked version mismatch for {name}")
        start = len(pieces)
        for file in pkg.files or ():
            if ".dist-info/" in str(file) and (
                "/licenses/" in str(file) or file.name.lower().startswith(("license", "notice", "copying"))
            ):
                notice = file.read_text(encoding="utf8")
                if notice.strip():
                    pieces.append(f"{pkg.name} {pkg.version} / {file.name}\n" + notice)
        if len(pieces) == start:
            raise ValueError(f"No license found for {name}")
    return "\n\n".join(pieces)


def build():
    if sys.platform != "win32" or sys.maxsize < 2**32 or sys.version_info[:2] != (3, 12):
        raise RuntimeError("Use Windows x64 with CPython 3.12")
    DIST.mkdir(exist_ok=True)
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK, prefix="release-") as directory:
        stage = Path(directory)
        env = dict(
            os.environ,
            PYINSTALLER_CONFIG_DIR=str(WORK / "pyi"),
            TMP=directory,
            TEMP=directory,
            PYTHONUTF8="1",
            PYTHONNOUSERSITE="1",
            PYTHONDONTWRITEBYTECODE="1",
        )

        def python(*args):
            subprocess.run([sys.executable, "-B", *args], check=True, cwd=ROOT, env=env)

        python("-c", "import comtypes.client as c; c.GetModule('UIAutomationCore.dll')")
        python(
            "-m",
            "PyInstaller",
            "--log-level=WARN",
            "--distpath",
            directory,
            "--workpath",
            str(stage / "build"),
            "scripts/bundles.spec",
        )
        notices = licenses()
        outputs = []
        hashes = []
        for role in ("Agent", "Client"):
            folder = stage / role
            shutil.copyfile(ROOT / "LICENSE", folder / "LICENSE")
            shutil.copyfile(ROOT / "scripts" / "QUICKSTART.txt", folder / "QUICKSTART.txt")
            (folder / "THIRD-PARTY.txt").write_text(notices, encoding="utf8")
            path = stage / f"LanPilot-Switch-{role}-Win64.zip"
            with ZipFile(path, "x", compression=ZIP_DEFLATED, compresslevel=7) as archive:
                for file in sorted(folder.rglob("*")):
                    if file.is_file():
                        archive.write(file, file.relative_to(folder).as_posix())
            with path.open("rb") as src:
                digest = hashlib.file_digest(src, "sha256").hexdigest()
            hashes.append(f"{digest}  {path.name}\n")
            outputs.append(path)
            print(f"{path.name}  {path.stat().st_size} bytes  {digest}")
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        if repository and not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}", repository
        ):
            raise ValueError("Invalid release repository")
        version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf8"))["project"]["version"]
        for ext in ("ps1", "cmd"):
            path = stage / f"install_lanpilot.{ext}"
            source = (ROOT / "scripts" / path.name).read_text("ascii")
            if ext == "ps1":
                if f"$tag = 'v{version}'" not in source:
                    raise ValueError("Installer version mismatch")
                source = source.replace("$Repository = ''", f"$Repository = '{repository}'")
                languages = {}
                for resource in sorted((ROOT / "src/lanpilot_switch/locales").glob("*.json")):
                    values = json.loads(resource.read_text("utf8"))
                    languages[resource.stem] = {
                        key: value for key, value in values.items() if key.startswith("installer_")
                    }
                encoded = json.dumps(languages, ensure_ascii=True, separators=(",", ":")).replace(
                    "'", r"\u0027"
                )
                source = source.replace("$translations = '{}'", f"$translations = '{encoded}'")
                for role, row in zip(("Agent", "Client"), hashes):
                    marker = f"{role} = ''"
                    if source.count(marker) != 1:
                        raise ValueError("Missing archive pin")
                    source = source.replace(marker, f"{role} = '{row[:64]}'")
            path.write_text(source, encoding="ascii", newline="\r\n")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            hashes.append(f"{digest}  {path.name}\n")
            outputs.append(path)
            print(f"{path.name}  {path.stat().st_size} bytes  {digest}")
        sums = stage / "SHA256SUMS.txt"
        sums.write_text("".join(hashes), encoding="ascii", newline="\n")
        for path in [*outputs, sums]:
            os.replace(path, DIST / path.name)


if __name__ == "__main__":
    build()
