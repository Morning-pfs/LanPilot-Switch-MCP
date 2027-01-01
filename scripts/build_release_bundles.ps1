[CmdletBinding()]
param([string]$Python)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Python) {
    $Python = Join-Path $root '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $Python)) { $Python = (Get-Command python.exe).Source }
}
Push-Location $root
try {
    & $Python -B -X utf8 scripts\bundles.py
    if ($LASTEXITCODE) { throw 'Bundle creation failed.' }
    & $Python -B -X utf8 scripts\run_tests.py tests\frozen.py tests\test_release_hygiene.py tests\offline_release.py -q -s
    if ($LASTEXITCODE) { throw 'Bundle verification failed. Do not distribute.' }
} finally {
    Pop-Location
}
