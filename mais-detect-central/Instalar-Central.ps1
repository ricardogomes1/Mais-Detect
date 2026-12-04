<#
.SYNOPSIS
    Instala o Mais Detect Central para rodar sempre em segundo plano (tarefa agendada como SYSTEM).

.EXAMPLE
    .\Instalar-Central.ps1              # instala (pede a senha do painel na primeira vez)
.EXAMPLE
    .\Instalar-Central.ps1 -Desinstalar # remove a tarefa (os dados em C:\ProgramData\MaisDetectCentral ficam)
#>
[CmdletBinding()]
param([switch]$Desinstalar)

$NomeTarefa = 'Mais Detect Central'
$Raiz = $PSScriptRoot
if (-not $Raiz) { $Raiz = Split-Path -Parent $MyInvocation.MyCommand.Path }
$Script = $PSCommandPath
if (-not $Script) { $Script = $MyInvocation.MyCommand.Path }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $extra = ''
    if ($Desinstalar) { $extra = ' -Desinstalar' }
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Script`"$extra"
    exit 0
}

if ($Desinstalar) {
    Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $NomeTarefa -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $env:PUBLIC 'Desktop\Mais Detect Central.url') -Force -ErrorAction SilentlyContinue
    Write-Host 'Mais Detect Central removido. Os dados continuam em C:\ProgramData\MaisDetectCentral.' -ForegroundColor Green
    Start-Sleep -Seconds 6
    exit 0
}

$destDir = Join-Path $env:ProgramFiles 'MaisDetectCentral'
if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
foreach ($f in @('Servidor-Central.ps1', 'painel.html', 'relatorio-modelo.html')) {
    Copy-Item -LiteralPath (Join-Path $Raiz $f) -Destination (Join-Path $destDir $f) -Force
}
$servidor = Join-Path $destDir 'Servidor-Central.ps1'

# Dados só para SYSTEM e Administradores (tem os hashes dos tokens e a senha do painel)
$dados = Join-Path $env:ProgramData 'MaisDetectCentral'
if (-not (Test-Path -LiteralPath $dados)) { New-Item -ItemType Directory -Path $dados -Force | Out-Null }
& icacls.exe "$dados" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

$cfg = $null
$arqCfg = Join-Path $dados 'config.json'
if (Test-Path -LiteralPath $arqCfg) { try { $cfg = Get-Content -LiteralPath $arqCfg -Raw -Encoding UTF8 | ConvertFrom-Json } catch {} }
if (-not $cfg -or -not $cfg.SenhaHash) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $servidor -DefinirSenha
    if ($LASTEXITCODE -ne 0) { Write-Host 'Instalação cancelada: a senha não foi definida.' -ForegroundColor Red; Start-Sleep -Seconds 8; exit 1 }
    $cfg = Get-Content -LiteralPath $arqCfg -Raw -Encoding UTF8 | ConvertFrom-Json
}
$porta = 8800
if ($cfg.Porta) { $porta = [int]$cfg.Porta }

$acao = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$servidor`""
$gatilho = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$conf = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $NomeTarefa -Action $acao -Trigger $gatilho -Principal $principal -Settings $conf -Description 'Servidor central do Mais Detect (painel de todos os clientes)' -Force | Out-Null
Start-ScheduledTask -TaskName $NomeTarefa

$url = "http://localhost:$porta/"
"[InternetShortcut]`r`nURL=$url`r`n" | Set-Content -Path (Join-Path $env:PUBLIC 'Desktop\Mais Detect Central.url') -Encoding ASCII
Write-Host "Mais Detect Central instalado. Painel: $url (atalho na Área de Trabalho)." -ForegroundColor Green
Write-Host 'Para as máquinas dos clientes enviarem pela internet, configure o Cloudflare Tunnel (veja o LEIAME.md).'
Start-Sleep -Seconds 4
Start-Process $url
Start-Sleep -Seconds 4
