@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

:: Check Administrator privileges and self-elevate if needed
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges for SplitRoute...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" app.py
) else if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" app.py
) else (
    echo Virtual environment not found. Run: py -3.12 -m venv .venv
    pause
    exit /b 1
)
exit /b 0
