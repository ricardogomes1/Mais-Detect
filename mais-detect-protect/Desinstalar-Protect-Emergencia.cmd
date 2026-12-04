@echo off
rem Mais Detect Protect - desinstalacao de emergencia (remove tarefas e desbloqueia todos os IPs)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Desinstalar-Protect-Emergencia.ps1"
if errorlevel 1 pause
