@echo off
rem Mais Detect - agente de analise (Mais Dados)
rem So LE esta maquina e a rede: nao instala nada, nao muda configuracao, firewall nem servico.
rem De dois cliques: ele pede administrador, analisa, envia o resultado para a Central e mostra o resumo.
setlocal
title Mais Detect - analise
set "MD_ARQ=%~f0"
net session >nul 2>&1
if errorlevel 1 (
    echo Pedindo permissao de administrador...
    powershell.exe -NoProfile -Command "Start-Process -FilePath $env:MD_ARQ -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$t=[IO.File]::ReadAllText($env:MD_ARQ);$k='#MDPS'+'#';$i=$t.IndexOf($k);$j=$t.IndexOf($k,$i+6);Invoke-Expression $t.Substring($i+6,$j-$i-6)"
echo.
echo Pronto. Pode fechar esta janela.
pause >nul
exit /b

#MDPS#
# Extrai o Mais Detect numa pasta temporaria, roda a analise e apaga tudo no fim
$ErrorActionPreference = 'Stop'
$t = [IO.File]::ReadAllText($env:MD_ARQ)
$k = '#MDZIP' + '#'
$i = $t.IndexOf($k)
$j = -1
if ($i -ge 0) { $j = $t.IndexOf($k, $i + $k.Length) }
if ($i -lt 0 -or $j -lt 0) { Write-Host 'Arquivo incompleto: baixe de novo pela Central.' -ForegroundColor Red; exit 1 }
$b = [Convert]::FromBase64String(($t.Substring($i + $k.Length, $j - $i - $k.Length) -replace '[^A-Za-z0-9+/=]', ''))
$dir = Join-Path $env:TEMP ('MaisDetect-analise-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $dir -Force | Out-Null
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = Join-Path $dir 'pacote.zip'
    [IO.File]::WriteAllBytes($z, $b)
    [IO.Compression.ZipFile]::ExtractToDirectory($z, $dir)
    Remove-Item -LiteralPath $z -Force
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dir 'mais-detect\MaisDetect.ps1') -Analise
} catch {
    Write-Host "Erro: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    Start-Sleep -Seconds 1
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
#MDPS#
