@echo off
chcp 65001 >nul
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\stop_personal_rag.ps1"
set "exit_code=%errorlevel%"

if /i "%~1" neq "--no-pause" pause
exit /b %exit_code%
