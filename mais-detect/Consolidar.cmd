@echo off
rem Mais Detect - gera o painel geral de varias maquinas e clientes
powershell.exe -NoProfile -ExecutionPolicy Bypass -NoExit -File "%~dp0Consolidar.ps1" %*
