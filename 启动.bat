@echo off
chcp 65001 >nul
rem dkly IP Terminal - 控制台模式启动（出错时能看见信息）
cd /d "%~dp0"
start "" pythonw.exe "ip_terminal.py" %*
