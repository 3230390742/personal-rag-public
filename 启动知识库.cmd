@echo off
chcp 65001 >nul
cd /d "%~dp0"

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start_personal_rag_web.ps1"
set "exit_code=%errorlevel%"

if not "%exit_code%"=="0" pause
exit /b %exit_code%
