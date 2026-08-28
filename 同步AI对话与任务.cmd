@echo off
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\sync_ai_activity.ps1" -Apply -ExtractTasks
pause
