@echo off
rem Mais Detect - abre a janela do painel, sem navegador. O Mais Detect precisa estar instalado ou rodando.
if not exist "%~dp0MaisDetect.Janela.ps1" goto semzip
start "" /min powershell.exe -NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0MaisDetect.Janela.ps1"
goto :eof

:semzip
echo.
echo  Nao encontrei os outros arquivos do Mais Detect nesta pasta.
echo  Extraia o zip inteiro primeiro: botao direito no zip, Extrair Tudo.
echo.
pause
