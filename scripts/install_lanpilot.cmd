@echo off
setlocal
set "LP_POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%~dp0SHA256SUMS.txt" (
    "%LP_POWERSHELL%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_lanpilot.ps1" -LocalDist "%~dp0."
) else (
    "%LP_POWERSHELL%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_lanpilot.ps1"
)
if errorlevel 1 (
    pause
    exit /b 1
)
