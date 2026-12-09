@echo off
setlocal
title Status P106-100 PCIe Gen2 x16

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Administrator privileges required for BAR0 hardware check.
    echo Right-click Status-P106-Gen2.cmd and select "Run as administrator".
    echo.
    pause
    exit /b 1
)

python "%~dp0p106_gen2.py" status --bw
echo.
pause
