import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from zipfile import ZipFile

import pytest
import yaml

from lanpilot_switch import __version__
from lanpilot_switch.i18n import LANGUAGES
from scripts import hygiene

ROOT = hygiene.ROOT


def test_source():
    assert {"LICENSE", "README.md", "README_ZH.md", "README_JA.md", "SECURITY.md", "CONTRIBUTING.md"} <= {
        p.name for p in ROOT.iterdir() if p.is_file() and p.stat().st_size > 500
    }
    assert "MIT License" in (ROOT / "LICENSE").read_text(encoding="utf8")
    assert tomllib.loads((ROOT / "pyproject.toml").read_text("utf8"))["project"]["version"] == __version__
    for readme in ("README.md", "README_ZH.md", "README_JA.md"):
        start = (ROOT / readme).read_text("utf8")[:300]
        assert all(nav in start for nav in ("English", "简体中文", "日本語"))
    assert __version__ == "1.0.0"
    assert "$tag = 'v" + __version__ + "'" in (ROOT / "scripts/install_lanpilot.ps1").read_text("ascii")
    assert "v" + __version__ in (ROOT / "scripts/QUICKSTART.txt").read_text("utf8").splitlines()[0]
    module = (ROOT / "src/lanpilot_switch/client/mcp_server.py").read_text("utf8")
    names = set(re.findall(r"^def (remote_\w+)\(", module, re.M))
    assert len(names) == 30
    for doc in ROOT.glob("README*.md"):
        text = doc.read_text("utf8")
        assert "v" + __version__ in text and all("`" + name + "`" in text for name in names)
    print("Scanned project files:", hygiene.repository())


@pytest.mark.parametrize(
    ("path", "data"),
    [
        ("config.json", b"{}"),
        ("logs/foo.txt", b""),
        ("settings.json.bak.1", b""),
        ("README.md", str(ROOT).encode("utf-16-le")),
        ("key.txt", b"Bearer " + b"x" * 38),
        ("test.py", json.dumps({"token": "x" * 42}).encode()),
        ("binary.key", b""),
        ("config.local.json", b"{}"),
        ("mcp_private.json", b"{}"),
        (".lanpilot-token", b""),
        ("draft.tmp", b""),
        ("utf16.dat", ("secret=" + "a" * 38).encode("utf-16-le")),
        ("cloud.txt", b"AKIA" + b"A" * 16),
        ("chat.txt", b"xoxb-" + b"a" * 22),
        ("session.txt", b".".join([b"eyJ" + b"x" * 20] * 3)),
    ],
)
def test_negative_controls(path, data):
    with pytest.raises(ValueError):
        hygiene.inspect(path, data)


def powershell_parse(code):
    # Parse as data only. No workflow commands run.
    parser = (
        "$tokens=$errors=$null; [void][System.Management.Automation.Language.Parser]::ParseInput("
        "[Console]::In.ReadToEnd(),[ref]$tokens,[ref]$errors); $errors | ForEach-Object Message; exit $errors.Count"
    )
    subprocess.run(
        [
            os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            parser,
        ],
        input=code.encode("ascii"),
        check=True,
        timeout=15,
    )


def test_workflows():
    for kind in ("ci", "release"):
        raw = (ROOT / ".github/workflows" / (kind + ".yml")).read_text("utf8")
        doc = yaml.safe_load(raw)
        assert doc["permissions"] == {"contents": "read"}
        jobs = doc["jobs"]
        if kind == "ci":
            assert set(doc["on"]) == {"push", "pull_request"}
        else:
            assert doc["on"]["push"]["tags"] == ["v*"] and "workflow_dispatch" in doc["on"]
            build = jobs["build"]
            assert build["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
            steps = build["steps"]
            freeze = next(i for i, s in enumerate(steps) if "build_release_bundles.ps1" in s.get("run", ""))
            (attest,) = [
                i
                for i, s in enumerate(steps)
                if s.get("uses", "").startswith("actions/attest-build-provenance@")
            ]
            upload = next(
                i for i, s in enumerate(steps) if s.get("uses", "").startswith("actions/upload-artifact@")
            )
            assert freeze < attest < upload
            assert (
                steps[attest]["uses"]
                == "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
            )
            subjects = steps[attest]["with"]["subject-path"].splitlines()
            assert len(subjects) == 5 and set(subjects) == {
                "dist/" + name
                for name in [
                    *hygiene.FILES.values(),
                    "install_lanpilot.ps1",
                    "install_lanpilot.cmd",
                    "SHA256SUMS.txt",
                ]
            }
            assert subjects == steps[upload]["with"]["path"].splitlines()
            assert jobs["publish"]["permissions"] == {"contents": "write"}
            assert not any("actions/checkout" in s.get("uses", "") for s in jobs["publish"]["steps"])
            assert "gh release create" in raw and "--verify-tag" in raw and "--clobber" not in raw
            assert all(name in raw for name in [*hygiene.FILES.values(), "SHA256SUMS.txt"])
            assert raw.count("scripts/build_release_bundles.ps1") == 1
            assert jobs["publish"]["concurrency"]["cancel-in-progress"] is False
            assert raw.index("--draft ") < raw.index(".digest") < raw.index("--draft=false")
        assert "fetch-depth: 0" in raw
        assert raw.count("scripts/ci.ps1") == 1 and "python-version: '3.12'" in raw
        for name, job in jobs.items():
            if (kind, name) != ("release", "build"):
                assert not {"id-token", "attestations"} & job.get("permissions", {}).keys()
            assert job["runs-on"] == "windows-latest"
            for step in job["steps"]:
                if "uses" in step:
                    assert re.fullmatch(r"actions/[\w-]+@[a-f0-9]{40}", step["uses"])
                if "run" in step:
                    assert step["shell"] == "pwsh"
                    powershell_parse(step["run"])
    for script in (ROOT / "scripts").glob("*.ps1"):
        powershell_parse(script.read_text("utf8"))


def test_wheel(tmp_path):
    source = tmp_path / "source"
    shutil.copytree(
        ROOT / "src" / "lanpilot_switch",
        source / "src" / "lanpilot_switch",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copyfile(ROOT / name, source / name)

    def pip(*args):
        subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pip",
                "--disable-pip-version-check",
                "--no-cache-dir",
                *args,
                "--no-index",
                "--no-deps",
            ],
            cwd=source,
            check=True,
            timeout=120,
            capture_output=True,
        )

    pip("wheel", "--no-build-isolation", "-w", str(tmp_path), ".")
    (wheel,) = tmp_path.glob("*.whl")
    with ZipFile(wheel) as package:
        files = package.namelist()
        entries = package.read(next(n for n in files if n.endswith("entry_points.txt"))).decode()
        for name in ("lanpilot", "lanpilot-agent", "lanpilot-mcp", "lanpilot-setup"):
            assert name + " = lanpilot_switch." in entries
        assert {p.split("/")[-1] for p in files if "/locales/" in p} == {k + ".json" for k in LANGUAGES}
        assert {p.split("/")[-1] for p in files if "/assets/" in p} == {"lanpilot.ico", "lanpilot.png"}
        for name in files:
            hygiene.inspect(name, package.read(name))
    site = tmp_path / "wheel"
    pip("install", "--target", str(site), str(wheel))
    subprocess.run(
        [
            sys.executable,
            "-B",
            "-I",
            "-c",
            "import sys,pathlib; sys.path.insert(0,sys.argv[1]); import lanpilot_switch.i18n as i; "
            "assert pathlib.Path(i.__file__).is_relative_to(sys.argv[1]); assert i.check_locales()==0",
            str(site),
        ],
        cwd=tmp_path,
        check=True,
        timeout=30,
    )


def test_notices_and_noarchive(monkeypatch):
    from types import SimpleNamespace

    from scripts import bundles

    count = sum("==" in line for line in (ROOT / "requirements.lock").read_text().splitlines())
    assert hygiene.check_notices(bundles.licenses()) == count
    with pytest.raises(ValueError):
        hygiene.check_notices("CPython")
    real = bundles.distribution
    monkeypatch.setattr(
        bundles, "distribution", lambda name: SimpleNamespace(version=real(name).version, files=[])
    )
    with pytest.raises(ValueError, match="No license"):
        bundles.licenses()
    hygiene.inspect("_internal/test.dll", b"secret=\x00" + b"X" * 36, project=False)
    for path in ["_internal/tests/a.pyc", "_internal/_pytest/b.pyc", "_internal/pytest.pyc"]:
        with pytest.raises(ValueError):
            hygiene.inspect(path, b"", project=False)


def test_staged_content(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(hygiene, "ROOT", tmp_path)
    (tmp_path / "safe.md").write_bytes(b"clean")
    data = b"Bearer " + b"x" * 42
    responses = iter([b"100644 aa 0\tsafe.md\0", b"aa blob %d\n%s\n" % (len(data), data)])
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: next(responses))
    with pytest.raises(ValueError, match="credential"):
        hygiene.repository()


def test_ssh_parser_delimiters_only():
    module = "cryptography.hazmat.primitives.serialization.ssh.pyc"
    first, last = [b"-----" + word + b" OPENSSH PRIVATE KEY-----" for word in (b"BEGIN", b"END")]
    empty = b"\xf3#\0\0\0" + first + b"\xf3!\0\0\0" + last
    hygiene.inspect(module, empty, project=False)
    for data in [empty + empty, first + b"\ncontent\n" + last, empty + b"Bearer " + b"y" * 44]:
        with pytest.raises(ValueError):
            hygiene.inspect(module, data, project=False)
    with pytest.raises(ValueError):
        hygiene.inspect("other.pyc", empty, project=False)
