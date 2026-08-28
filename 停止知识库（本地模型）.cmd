@echo off
chcp 65001 >nul
call "%~dp0停止知识库应用.cmd" %*
exit /b %errorlevel%
