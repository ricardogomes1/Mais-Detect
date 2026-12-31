@echo off
rem Mais Detect SOC: para quem perdeu a senha ou o celular. Rode no servidor do SOC.
set "SOC=%ProgramFiles%\MaisDetectSOC\MaisDetectSOC.exe"
if not exist "%SOC%" echo O Mais Detect SOC nao esta instalado neste servidor.
if not exist "%SOC%" pause
if exist "%SOC%" "%SOC%" recuperar
