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
    $atalho = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Recuperar acesso do Mais Detect SOC.lnk'
    if ($Desinstalar) {
        & $exe desinstalar
        if ($LASTEXITCODE -ne 0) { throw 'A remoção não terminou.' }
        Start-Sleep -Seconds 1
        Remove-Item -LiteralPath (Join-Path $pasta 'MaisDetectSOC.exe') -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $pasta 'Recuperar-Acesso.cmd') -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $atalho -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $pasta -ErrorAction SilentlyContinue
        Write-Host 'Para apagar também os dados recebidos, apague a pasta acima.'
    } else {
        $cfg = Join-Path $env:ProgramData 'MaisDetectSOC\config.json'
        Write-Host 'Instalando, leva alguns segundos...'
        if ($Endereco) { & $exe instalar $Endereco } else { & $exe instalar }
        if ($LASTEXITCODE -ne 0) { throw 'A instalação não terminou.' }
        # Para quem perder a senha ou o celular: um atalho no menu Iniciar, sem comando para digitar.
        try {
            Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $eu) 'Recuperar-Acesso.cmd') -Destination $pasta -Force
            $l = (New-Object -ComObject WScript.Shell).CreateShortcut($atalho)
            $l.TargetPath = Join-Path $pasta 'MaisDetectSOC.exe'
            $l.Arguments = 'recuperar'
            $l.Description = 'Refaz a senha ou o celular de quem não consegue entrar no SOC'
            $l.Save()
        } catch { Write-Host "Aviso: o atalho de recuperar acesso não foi criado. Use o Recuperar-Acesso.cmd deste zip. $($_.Exception.Message)" -ForegroundColor Yellow }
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
            Write-Host 'Perdeu a senha ou o celular? No menu Iniciar deste servidor, abra Recuperar acesso do Mais Detect SOC.'
        }
        Write-Host ''
        Write-Host 'Depois de entrar, informe em Sistema o IP ou o nome deste servidor. É ele que você digita no Mais Detect das máquinas.' -ForegroundColor Yellow
        Write-Host 'Para máquinas de fora da rede, libere a porta 9443 (TCP) no roteador ou no firewall da nuvem, apontando para este servidor.' -ForegroundColor Yellow
        Write-Host 'A porta 9444, do painel, NÃO deve ser aberta para a internet.' -ForegroundColor Yellow
    }
} catch { Write-Host "Não deu certo: $($_.Exception.Message)" -ForegroundColor Red; $cod = 1 }
if (-not $SemPausa) { [void](Read-Host 'Aperte Enter para fechar') }
exit $cod
