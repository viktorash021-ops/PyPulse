@echo off
setlocal
title PyPulse - Install dependencies
cd /d "%~dp0"

echo ========================================
echo   PyPulse - Installing dependencies
echo ========================================
echo.

where py >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python Launcher "py" was not found.
    echo Install Python from https://www.python.org/downloads/
    echo and make sure "Add python.exe to PATH" / py launcher is enabled.
    echo.
    pause
    exit /b 1
)

echo Using Python Launcher:
py -3 --version
echo.
echo Installing packages from requirements.txt ...
echo.

py -3 -m pip install --upgrade pip
if errorlevel 1 (
    echo [ERROR] Failed to upgrade pip.
    pause
    exit /b 1
)

py -3 -m pip install -r requirements.txt
if errorlevel 1 (
    echo.
    echo [ERROR] Dependency installation failed.
    pause
    exit /b 1
)

echo.
echo ========================================
echo   Installation completed successfully.
echo   You can now run the app with run_windows.bat
echo ========================================
echo.
pause
endlocal
