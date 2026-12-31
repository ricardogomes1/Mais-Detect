<#
.SYNOPSIS
    Liga esta máquina ao Mais Detect SOC, ou desliga com -Desligar. O arquivo Ligar-ao-SOC.cmd, gerado no SOC, já traz tudo preenchido.
#>
param([string]$Url, [string]$Codigo, [string]$Pin, [switch]$Desligar, [switch]$SemPausa)
$ErrorActionPreference = 'Stop'
$eu = $PSCommandPath
if (-not $eu) { $eu = $MyInvocation.MyCommand.Path }
$admin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    # Só passa adiante o que tem o formato certo: isto vira linha de comando de administrador
    if ($Url -and $Url -notmatch '^https://[A-Za-z0-9.\-\[\]:]+/?$') { Write-Host 'Endereço do SOC inválido.' -ForegroundColor Red; Start-Sleep 6; exit 1 }
    if (($Codigo -and $Codigo -notmatch '^\w+$') -or ($Pin -and $Pin -notmatch '^\w+$')) { Write-Host 'Código do SOC inválido.' -ForegroundColor Red; Start-Sleep 6; exit 1 }
    $a = "-NoProfile -ExecutionPolicy Bypass -File `"$eu`""
    if ($Desligar) { $a += ' -Desligar' } else { $a += " -Url `"$Url`" -Codigo `"$Codigo`" -Pin `"$Pin`"" }
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $a
    exit 0
}
$cod = 0
try {
    $dir = Split-Path -Parent $eu
    $mod = Join-Path $dir 'protect\MaisDetect.Protect.psd1'
    if (-not (Test-Path -LiteralPath $mod)) { $mod = Join-Path (Split-Path -Parent $dir) 'mais-detect-protect\MaisDetect.Protect.psd1' }
    if (-not (Test-Path -LiteralPath $mod)) { throw 'Instale o Mais Detect nesta máquina antes de ligar ao SOC.' }
    Import-Module $mod -Force
    if ($Desligar) {
        if (Disconnect-MDSoc) { Write-Host 'Esta máquina não envia mais nada ao SOC.' -ForegroundColor Green } else { Write-Host 'Esta máquina não estava ligada ao SOC.' }
    } else {
        $cliente = Connect-MDSoc -Url $Url -Codigo $Codigo -Pin $Pin
        Write-Host "Pronto: esta máquina está ligada ao SOC, no cliente $cliente. Ela aparece com dados em até 1 minuto." -ForegroundColor Green
        if (-not (Get-MDSentinelStatus).Rodando) { Write-Host 'Atenção: a proteção não está rodando, e é ela que envia. Ligue pela aba Proteção do Mais Detect.' -ForegroundColor Yellow }
    }
} catch { Write-Host "Não deu certo: $($_.Exception.Message)" -ForegroundColor Red; $cod = 1 }
if (-not $SemPausa) { Start-Sleep -Seconds 8 }
exit $cod
