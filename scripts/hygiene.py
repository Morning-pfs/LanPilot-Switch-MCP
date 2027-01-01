"""Fail closed on runtime files, known private identifiers and credential literals."""

import hashlib
import io
import os
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
NAMES = {
    "Agent": {"LanPilot-Agent.exe"},
    "Client": {"LanPilot-Setup.exe", "lanpilot.exe", "lanpilot-mcp.exe"},
}
FILES = {role: f"LanPilot-Switch-{role}-Win64.zip" for role in NAMES}
LOCAL = {"dist", "build", ".git", ".venv", ".work", ".ruff_cache", ".pytest_cache", "__pycache__"}
# Match exact migration denylist tokens without publishing the identifiers.
DENIED = {
    "b4be6ea777b0aa3d0f236138bc3d56562c2153489682b0aee82e2dd8ac51e247",
    "a87d5dd3b04143dd74070574ab22160263739b477118c6aa7d259027a972150e",
    "e877ab611e112d3d1d4a0727ac3e47328cf232b6c105c8db5c60d8db38fca37c",
    "492947696ddc7dd9b968b927e0c8116a63687f033ffe2ca56b57c865372f946c",
    "9323455e5aa9dbff4fbfaf3d0d34d84cebd72aa0fd45a996de47c0731a21f77d",
    "3d56985a7fb178e8eb469ddb59bb65505aef642e7047e5cd54e1597e11ede3e8",
    "121c5057f37f1539ff24a879878a7ba3f3a04c869d532aa3281bbb0f93dbca5f",
}
CREDENTIAL = re.compile(
    rb"""(?i)(?:\b(?:lanpilot_token|token|api_key|password|secret|client_secret|aws_secret_access_key)["']?\s*[:=]\s*["']?[a-z0-9_+~-]{24,}|bearer\s+[a-z0-9._~-]{24,}|(?:gh[pousr]_|github_pat_)[a-z0-9_-]{28,}|\bsk-(?:proj-)?[a-z0-9]{32,}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{18,}|\beyJ[a-z0-9_-]{10,}\.eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{12,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"""
)
LOCAL_DRIVE = re.compile(rb"""(?i)[a-z]:/+(?:users/+[^/\\\s'"]+|cod[e]x(?:/|\b)|python\d+(?:/|\b))""")
BUILD_PATHS = tuple(
    str(p).lower().replace("\\", "/").encode()
    for p in (ROOT, Path.home())
    if len(str(p)) > 5 and p.name.lower() != "runneradmin"
)


def files():
    paths = set()
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in LOCAL and not d.endswith(".egg-info")]
        paths.update(Path(folder) / file for file in names)
    if (ROOT / ".git").exists() and shutil.which("git"):
        tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        paths.update(ROOT / os.fsdecode(p) for p in tracked.split(b"\0") if p)
    return sorted(paths)


def inspect(name, data, *, project=True):
    path = PurePosixPath(name.lower().replace("\\", "/"))
    if (
        path.is_absolute()
        or ".." in path.parts
        or ":" in name
        or (path.suffix == ".json" and path.name.startswith(("config", "mcp", "claude_desktop_config")))
        or path.name.startswith((".env", ".lanpilot-"))
        or "lanpilot-transfers" in path.parts
        or (
            not project
            and any(
                part.split(".")[0] in {"tests", "pytest", "_pytest", "ruff", "pip"} for part in path.parts
            )
        )
        or ".bak." in path.name
        or path.suffix in (".log", ".jsonl", ".bak", ".key", ".pdb", ".tmp")
        or (path.suffix == ".pem" and path.as_posix() != "_internal/certifi/cacert.pem")
        or "logs" in path.parts
        or (project and path.suffix in (".pyc", ".exe", ".zip", ".whl", ".dll", ".pyd"))
    ):
        raise ValueError(f"Unexpected runtime or build file: {name}")
    raw = name.encode() + b"\n" + data
    # CPython 3.12 stores the SSH parser's two empty delimiters as adjacent
    # marshalled bytes constants. Never exempt a module or a populated PEM.
    if not project and name == "cryptography.hazmat.primitives.serialization.ssh.pyc":
        markers = b"".join(
            b"\xf3" + len(line).to_bytes(4, "little") + line
            for line in (b"-----" + verb + b" OPENSSH PRIVATE KEY-----" for verb in (b"BEGIN", b"END"))
        )
        raw = raw.replace(markers, b"\x00", 1)
    flat = raw.replace(b"\0", b"").lower().replace(b"\\", b"/")
    # Preserve C string boundaries. Removing every NUL concatenates unrelated library constants.
    credential = CREDENTIAL.search(raw) or (
        b"\0" in data
        and any(
            CREDENTIAL.search(m[0][::2]) for m in re.finditer(rb"(?:[\x09-\x0d\x20-\x7e]\x00){16,}", data)
        )
    )
    # Vendor PDBs may contain upstream CI paths. Check build paths and secrets
    # everywhere, apply generic drive heuristics only to first-party content.
    owned = project or "lanpilot_switch" in path.parts or name.startswith("lanpilot_switch.")
    if any(p in flat for p in BUILD_PATHS) or (owned and LOCAL_DRIVE.search(flat)) or credential:
        raise ValueError(f"Local path or credential pattern: {name}")
    if owned:
        tokens = set(re.findall(rb"\d+(?:\.\d+){3}|[a-z0-9]+", flat))
        if any(hashlib.sha256(t).hexdigest() in DENIED for t in tokens):
            raise ValueError(f"Private identifier: {name}")


def inspect_index():
    """Check staged bytes, even when a clean file has replaced them in the working tree."""
    if not (ROOT / ".git").exists():
        return
    staged = subprocess.check_output(["git", "ls-files", "--stage", "-z"], cwd=ROOT)
    records = []
    for row in staged.split(b"\0"):
        if row:
            meta, path = row.split(b"\t", 1)
            mode, oid, stage = meta.split()
            if stage != b"0" or mode not in (b"100644", b"100755"):
                raise ValueError("Unsupported Git index entry")
            records.append((oid, os.fsdecode(path)))
    with io.BytesIO(
        subprocess.check_output(
            ["git", "cat-file", "--batch"], cwd=ROOT, input=b"".join(oid + b"\n" for oid, _ in records)
        )
    ) as blobs:
        for oid, name in records:
            key, kind, size = blobs.readline().split()
            if oid != key or kind != b"blob":
                raise ValueError("Invalid index object")
            inspect(name, blobs.read(int(size)))
            if blobs.read(1) != b"\n":
                raise ValueError("Invalid index stream")


def repository():
    inspect_index()
    items = files()
    for path in items:
        inspect(path.relative_to(ROOT).as_posix(), path.read_bytes())
    return len(items)


def check_executable(path):
    from PyInstaller.archive.readers import CArchiveReader

    archive = CArchiveReader(str(path))
    for name in archive.toc:
        if name != "PYZ.pyz":
            inspect(name, archive.extract(name), project=False)
    pyz = archive.open_embedded_archive("PYZ.pyz")
    for name in pyz.toc:
        if name.split(".")[0] in ("pytest", "_pytest", "tests", "ruff"):
            raise ValueError("Development module in package")
        if path.name == "LanPilot-Agent.exe" and name.split(".")[0] == "mcp":
            raise ValueError("MCP should not be on B")
        raw = pyz.extract(name, raw=True)
        if raw:
            inspect(name + ".pyc", raw, project=False)
    return len(pyz.toc)


def check_notices(notices):
    def normalize(name):
        return re.sub("[-_.]+", "-", name.lower())

    locked = {
        (normalize(name), version)
        for name, version in re.findall(
            r"(?m)^([\w.-]+)==(\S+)", (ROOT / "requirements.lock").read_text("utf8")
        )
    }
    found = {
        (normalize(name), version)
        for name, version in re.findall(r"(?m)^([\w.-]+) ([\w.+-]+) / .+\n", notices)
    }
    if not locked or locked - found or "\nCPython\n" not in notices:
        raise ValueError("Missing third-party attribution")
    return len(locked)


def distribution(dist):
    manifest = (dist / "SHA256SUMS.txt").read_text("ascii").splitlines()
    if len(manifest) != 4:
        raise ValueError("Expected four SHA-256 digests")
    summaries = []
    for filename in ("install_lanpilot.ps1", "install_lanpilot.cmd"):
        data = (dist / filename).read_bytes()
        inspect(filename, data)
        digest = hashlib.sha256(data).hexdigest()
        if f"{digest}  {filename}" not in manifest:
            raise ValueError("Installer digest mismatch")
        summaries.append(f"{filename}: {len(data)} bytes, {digest}")
    for role, filename in FILES.items():
        path = dist / filename
        with path.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        if f"{digest}  {filename}" not in manifest:
            raise ValueError("Digest mismatch")
        if f"{role} = '{digest}'" not in (dist / "install_lanpilot.ps1").read_text("ascii"):
            raise ValueError("Missing embedded ZIP pin")
        with ZipFile(path) as archive:
            names = archive.namelist()
            roots = {n.split("/")[0] for n in names}
            if len(names) != len(set(n.lower() for n in names)) or roots != NAMES[role] | {
                "_internal",
                "QUICKSTART.txt",
                "LICENSE",
                "THIRD-PARTY.txt",
            }:
                raise ValueError(f"Bad bundle layout: {role}")
            if "_internal/python312.dll" not in names:
                raise ValueError("Missing embedded Python")
            for name in names:
                payload = archive.read(name)
                inspect(name, payload, project=False)
                if name == "THIRD-PARTY.txt":
                    check_notices(payload.decode("utf8").replace("\r\n", "\n"))
                if name.endswith("base_library.zip"):
                    with ZipFile(io.BytesIO(payload)) as library:
                        for entry in library.namelist():
                            inspect(entry, library.read(entry), project=False)
        summaries.append(f"{filename}: {len(names)} files, {path.stat().st_size} bytes, {digest}")
    return summaries


if __name__ == "__main__":
    print("Scanned project files:", repository())
    print(*distribution(ROOT / "dist"), sep="\n")
