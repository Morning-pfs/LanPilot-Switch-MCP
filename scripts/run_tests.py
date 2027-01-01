"""A new workspace-local temporary root on each run. Never reuse a caller's directory."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
scratch = root / ".work" / "tmp"
scratch.mkdir(exist_ok=True, parents=True)
with tempfile.TemporaryDirectory(dir=scratch, prefix="qa-") as work:
    env = dict(
        {k: v for k, v in os.environ.items() if not k.startswith("LANPILOT_")},
        TMP=work,
        TEMP=work,
        PYTHONUTF8="1",
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
    )
    result = subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "--basetemp", str(Path(work) / "pytest"), *sys.argv[1:]],
        cwd=root,
        env=env,
    )
sys.exit(result.returncode)
