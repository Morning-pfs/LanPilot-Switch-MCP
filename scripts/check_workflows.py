"""Verify workflows and scan Git history with pinned, checksum-verified tools."""

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from zipfile import ZipFile

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".work"


def fetch(name, url, digest, archive=None):
    cached = CACHE / name
    if cached.is_file() and hashlib.sha256(cached.read_bytes()).hexdigest() == digest:
        return cached
    with urllib.request.urlopen(url, timeout=60) as src:
        data = src.read()
    if archive:
        if hashlib.sha256(data).hexdigest() != archive:
            raise ValueError(f"Invalid archive for {name}")
        with ZipFile(io.BytesIO(data)) as bundle:
            data = bundle.read(name)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Invalid digest for {name}")
    cached.write_bytes(data)
    return cached


def main():
    CACHE.mkdir(exist_ok=True)
    schema = fetch(
        "workflow-schema.json",
        "https://raw.githubusercontent.com/SchemaStore/schemastore/50e00682aeff3489cdde9c856bd0c01b1108b25f/src/schemas/json/github-workflow.json",
        "dc7058e3ec7d8bd25530d63120544f2b0b8331c0ca34db0ec0850fe8e8aa5560",
    )
    workflows = sorted((ROOT / ".github/workflows").glob("*.y*ml"))
    for path in workflows:
        jsonschema.validate(yaml.safe_load(path.read_text("utf8")), json.loads(schema.read_bytes()))
    lint = fetch(
        "actionlint.exe",
        "https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_windows_amd64.zip",
        "54ca21be3de4c7cfa26914aa8b61bd76bf573ef3caac5f80d110558cdf241718",
        "6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9",
    )
    subprocess.run([lint, "-no-color", *workflows], cwd=ROOT, check=True, timeout=60)
    print("Schema and actionlint passed:", len(workflows))
    scanner = fetch(
        "gitleaks.exe",
        "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip",
        "17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c",
        "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
    )
    if (ROOT / ".git").exists():
        subprocess.run(
            [scanner, "git", "--no-banner", "--redact=100", "--log-opts=--all", "."],
            cwd=ROOT,
            timeout=180,
            check=True,
        )

    # Scan the same publishable working files even in a source archive without Git.
    sys.path.insert(0, str(ROOT))
    from scripts.hygiene import files

    with tempfile.TemporaryDirectory(dir=CACHE, prefix="gitleaks-") as scratch:
        for source in files():
            dest = Path(scratch) / source.relative_to(ROOT)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
        subprocess.run(
            [scanner, "dir", "--no-banner", "--redact=100", scratch], cwd=ROOT, timeout=180, check=True
        )


if __name__ == "__main__":
    main()
