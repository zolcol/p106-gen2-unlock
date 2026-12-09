@echo off
setlocal
title Enable P106-100 PCIe Gen2 x16 (One-Shot)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Administrator privileges required.
    echo Right-click Enable-P106-Gen2-Once.cmd and select "Run as administrator".
    echo.
    pause
    exit /b 1
)

python "%~dp0p106_gen2.py" kick
echo.
pause
