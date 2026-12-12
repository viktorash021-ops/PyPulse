@echo off
setlocal
title PyPulse
cd /d "%~dp0"

where py >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python Launcher "py" was not found.
    echo Install Python from https://www.python.org/downloads/
    pause
    exit /b 1
)

if not exist "pypulse.py" (
    echo [ERROR] pypulse.py not found in this folder.
    pause
    exit /b 1
)

echo Starting PyPulse...
py -3 pypulse.py
if errorlevel 1 (
    echo.
    echo [ERROR] PyPulse exited with an error.
    echo If dependencies are missing, run install_windows.bat first.
    pause
)

endlocal
