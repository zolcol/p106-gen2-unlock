@echo off
setlocal
title Install P106-100 PCIe Gen2 x16

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Administrator privileges required.
    echo Right-click Install-P106-Gen2.cmd and select "Run as administrator".
    echo.
    pause
    exit /b 1
)

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python 3.8+ not found in PATH.
    echo Install Python 3 from python.org and check "Add Python to PATH".
    echo.
    pause
    exit /b 1
)

python "%~dp0p106_gen2.py" install
echo.
pause
