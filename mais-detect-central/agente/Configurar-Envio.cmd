@echo off
rem Mais Detect - configura o envio desta maquina para o Central. Uso: Configurar-Envio.cmd https://endereco md_token
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enviar-Central.ps1" -Configurar -Url "%~1" -Token "%~2"
