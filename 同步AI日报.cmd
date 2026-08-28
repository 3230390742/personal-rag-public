@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "REPORT_DATE="
for /f "delims=" %%I in ('powershell.exe -NoProfile -Command "Get-Date -Format yyyy-MM-dd"') do set "REPORT_DATE=%%I"
if "%REPORT_DATE%"=="" (
  echo 无法生成日报日期，预览已停止。
  exit /b 2
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\sync_horizon.ps1" -Hours 24 -ReportDate "%REPORT_DATE%" -ReportOrigin original -DryRun
set "SYNC_EXIT=%ERRORLEVEL%"
if "%SYNC_EXIT%"=="0" goto :preview_success
  echo AI 日报同步失败，请查看 .tools\logs\horizon-日期.log
  echo 如果 05_Review\每日简报 生成了“抓取失败”诊断日报，请先修复网络或源配置，再手动补跑。
  pause
  exit /b %SYNC_EXIT%
:preview_success
echo 同步预览完成
echo 未写入业务数据
pause
