@echo off
rem Mais Detect - remove o envio desta maquina para o Central
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enviar-Central.ps1" -Remover
