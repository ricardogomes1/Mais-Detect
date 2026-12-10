@echo off
rem Mais Detect - testa o monitor em segundo plano (Sentinela): forca bruta e criptografia em massa
powershell.exe -NoProfile -ExecutionPolicy Bypass -NoExit -File "%~dp0tests\Testar-Sentinela.ps1"
