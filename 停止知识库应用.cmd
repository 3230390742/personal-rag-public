@echo off
chcp 65001 >nul
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\stop_personal_rag.ps1"
set "rag_exit=%errorlevel%"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\stop_local_llm.ps1"
set "llm_exit=%errorlevel%"

if %rag_exit% neq 0 (
    set "exit_code=%rag_exit%"
) else (
    set "exit_code=%llm_exit%"
)

if /i "%~1" neq "--no-pause" pause
exit /b %exit_code%
