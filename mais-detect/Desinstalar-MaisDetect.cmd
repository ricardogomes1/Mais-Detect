@echo off
rem Mais Detect - remove a instalacao em segundo plano
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0MaisDetect.ps1" -Desinstalar
if errorlevel 1 pause
