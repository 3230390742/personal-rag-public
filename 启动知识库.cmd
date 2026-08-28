@echo off
chcp 65001 >nul
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo 尚未安装环境，请先运行: uv sync --python 3.12 --extra dev
  pause
  exit /b 1
)

where npm >nul 2>nul
if errorlevel 1 goto no_npm

if exist "web\node_modules" goto build
echo 正在安装前端依赖（首次较慢）...
call npm --prefix web install
if errorlevel 1 (
  echo 前端依赖安装失败，请检查网络或 Node.js 版本。
  pause
  exit /b 1
)

:build
echo 正在构建 React 网页界面...
call npm --prefix web run build
if errorlevel 1 (
  echo React 网页界面构建失败。
  pause
  exit /b 1
)
goto run

:no_npm
if exist "web\dist\index.html" (
  echo 未找到 npm，使用现有 web\dist 构建。
  goto run
)
echo 未找到 npm，且 web\dist 不存在。请先安装 Node.js。
pause
exit /b 1

:run
echo 唯一主界面: http://127.0.0.1:8010
".venv\Scripts\python.exe" -m personal_rag serve --host 127.0.0.1 --port 8010
