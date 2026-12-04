@echo off
rem Mais Detect - inicia o monitor e abre o painel no navegador
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0MaisDetect.ps1"
if errorlevel 1 pause
