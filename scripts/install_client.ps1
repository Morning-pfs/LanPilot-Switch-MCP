[CmdletBinding()]
param([switch]$LaunchSetup, [string]$Python)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$venv = Join-Path $root '.venv'
$exe = Join-Path $venv 'Scripts\python.exe'
$uv = Get-Command uv.exe -ErrorAction SilentlyContinue
Push-Location $root
try {
    if (-not (Test-Path -LiteralPath $exe)) {
        if ($uv) {
            if (-not $Python) { $Python = '3.12' }
            & $uv.Source venv --python $Python $venv
        } elseif ($Python) {
            & $Python -m venv $venv
        } elseif (Get-Command py.exe -ErrorAction SilentlyContinue) {
            & py.exe -3.12 -m venv $venv
        } else {
            & python.exe -m venv $venv
        }
        if ($LASTEXITCODE) { throw 'Install CPython 3.12 x64 with Tk or install uv.' }
    }
    & $exe -c 'import sys, tkinter; assert sys.version_info >= (3, 12)'
    if ($LASTEXITCODE) { throw 'Python 3.12+ with Tk is required.' }
    if ($uv) {
        & $uv.Source pip install --python $exe .
    } else {
        & $exe -m pip install .
    }
    if ($LASTEXITCODE) { throw 'Client installation failed.' }
    Write-Output 'Ready: .\.venv\Scripts\lanpilot.exe --help'
    if ($LaunchSetup) { & $exe -m lanpilot_switch.client.setup_gui }
} finally {
    Pop-Location
}
