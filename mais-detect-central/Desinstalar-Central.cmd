@echo off
rem Mais Detect Central - remove a tarefa agendada (os dados ficam)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Instalar-Central.ps1" -Desinstalar
