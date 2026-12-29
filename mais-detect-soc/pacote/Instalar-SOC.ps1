<#
.SYNOPSIS
    Instala ou atualiza o Mais Detect SOC neste servidor. Pode rodar por cima: os dados e a equipe ficam.
#>
param([string]$Endereco, [string]$Usuario, [switch]$SemPausa, [switch]$Desinstalar)
$ErrorActionPreference = 'Stop'
$eu = $PSCommandPath
if (-not $eu) { $eu = $MyInvocation.MyCommand.Path }
$admin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    $a = "-NoProfile -ExecutionPolicy Bypass -File `"$eu`""
    if ($Desinstalar) { $a += ' -Desinstalar' }
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $a
    exit 0
}
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$cod = 0
try {
    if ([Environment]::OSVersion.Version.Major -lt 10) { throw 'O servidor do SOC precisa ser Windows Server 2016 ou mais novo (ou Windows 10/11). As máquinas dos clientes podem ser mais antigas.' }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'O servidor do SOC precisa ser um Windows de 64 bits.' }
    $exe = Join-Path (Split-Path -Parent $eu) 'MaisDetectSOC.exe'
    $pasta = Join-Path $env:ProgramFiles 'MaisDetectSOC'
    if ($Desinstalar) {
        & $exe desinstalar
        if ($LASTEXITCODE -ne 0) { throw 'A remoção não terminou.' }
        Start-Sleep -Seconds 1
        Remove-Item -LiteralPath (Join-Path $pasta 'MaisDetectSOC.exe') -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $pasta -ErrorAction SilentlyContinue
        Write-Host 'Para apagar também os dados recebidos, apague a pasta acima.'
    } else {
        $cfg = Join-Path $env:ProgramData 'MaisDetectSOC\config.json'
        $atual = ''
        if (Test-Path -LiteralPath $cfg) { try { $atual = [string]([IO.File]::ReadAllText($cfg) | ConvertFrom-Json).EnderecoPublico } catch { } }
        if (-not $Endereco) {
            Write-Host 'As máquinas dos clientes chegam a este servidor pelo IP público ou por um nome (exemplo: soc.suaempresa.com.br).'
            $dica = ''
            if ($atual) { $dica = " [Enter mantém $atual]" }
            while (-not $Endereco) {
                $Endereco = ([string](Read-Host "IP ou nome deste servidor$dica")).Trim()
                if (-not $Endereco) { $Endereco = $atual }
            }
        }
        Write-Host 'Instalando, leva alguns segundos...'
        & $exe instalar $Endereco
        if ($LASTEXITCODE -ne 0) { throw 'A instalação não terminou.' }
        & $exe primeiro
        if ($LASTEXITCODE -eq 0) {
            while (-not $Usuario) { $Usuario = ([string](Read-Host 'Seu nome de usuário no SOC (exemplo: ricardo)')).Trim() }
            $link = & $exe convite $Usuario
            if ($LASTEXITCODE -ne 0) { throw 'Não consegui criar o primeiro acesso.' }
            Write-Host ''
            Write-Host 'Abra este endereço neste servidor para criar a sua senha (vale 48 horas, uma vez só):' -ForegroundColor Green
            Write-Host "  $link"
            if (-not $SemPausa) { Start-Process $link }
        } else {
            $porta = 9444
            try { $porta = [int]([IO.File]::ReadAllText($cfg) | ConvertFrom-Json).PortaPainel } catch { }
            Write-Host "Atualizado. O painel abre em https://localhost:$porta" -ForegroundColor Green
        }
        Write-Host ''
        Write-Host 'Falta só liberar a porta 9443 (TCP) no roteador ou no firewall da nuvem, apontando para este servidor.' -ForegroundColor Yellow
        Write-Host 'A porta 9444, do painel, NÃO deve ser aberta para a internet.' -ForegroundColor Yellow
    }
} catch { Write-Host "Não deu certo: $($_.Exception.Message)" -ForegroundColor Red; $cod = 1 }
if (-not $SemPausa) { [void](Read-Host 'Aperte Enter para fechar') }
exit $cod
