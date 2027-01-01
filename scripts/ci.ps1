[CmdletBinding()]
param([string]$Python = 'python.exe')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    function Invoke-LanPilotPython {
        & $Python @args
        if ($LASTEXITCODE) { throw "Python check failed ($LASTEXITCODE)" }
    }
    Invoke-LanPilotPython -m pip install --only-binary=:all: --require-hashes -r requirements.lock
    Invoke-LanPilotPython -m pip install --no-deps --no-build-isolation -e .
    Invoke-LanPilotPython -m pip check
    Invoke-LanPilotPython -B -X utf8 scripts/check_workflows.py
    Invoke-LanPilotPython -m ruff check .
    Invoke-LanPilotPython -m ruff format --check .
    Invoke-LanPilotPython -B -X utf8 scripts/run_tests.py -q
} finally {
    Pop-Location
}
