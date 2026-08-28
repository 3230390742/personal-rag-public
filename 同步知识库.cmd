@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo 尚未安装环境，请先运行: uv sync --python 3.12 --extra dev
  pause
  exit /b 1
)
rem personal_rag index --profile ai_research is executed by scripts\sync_personal_rag.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\sync_personal_rag.ps1"
set "exit_code=%errorlevel%"
pause
exit /b %exit_code%
