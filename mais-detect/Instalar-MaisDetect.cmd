@echo off
rem Mais Detect - instala para rodar sempre em segundo plano, ao ligar o Windows
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0MaisDetect.ps1" -Instalar
if errorlevel 1 pause
