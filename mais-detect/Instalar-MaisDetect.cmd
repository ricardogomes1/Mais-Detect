@echo off
rem Mais Detect - instala para rodar sempre em segundo plano, ao ligar o Windows
if not exist "%~dp0MaisDetect.ps1" goto semzip
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0MaisDetect.ps1" -Instalar
if errorlevel 1 goto erro
goto :eof

:semzip
echo.
echo  Nao encontrei os outros arquivos do Mais Detect nesta pasta.
echo  Extraia o zip inteiro primeiro: botao direito no zip, Extrair Tudo.
echo  Depois abra este arquivo dentro da pasta extraida.
echo.
pause
goto :eof

:erro
echo.
echo  O Mais Detect nao terminou. Tire um print desta janela com o texto acima.
pause
