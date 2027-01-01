<#
.SYNOPSIS
    Mais Detect Protect - desinstalação de emergência.
    Use se o painel não abrir ou se algum bloqueio estiver atrapalhando: remove as tarefas automáticas
    e desbloqueia todos os IPs bloqueados pelo Protect. Não mexe nas correções aplicadas pelo painel.
#>
$ErrorActionPreference = 'Stop'

# $PSScriptRoot pode vir vazio no Windows PowerShell 5.1 dependendo de como o script é chamado
$Script = $PSCommandPath
if (-not $Script) { $Script = $MyInvocation.MyCommand.Path }
$Pasta = Split-Path -Parent $Script

# Elevação pelo próprio PowerShell (elevar dentro do .cmd fechava a janela)
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$ehAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ehAdmin) {
    Write-Host 'Pedindo permissão de administrador...' -ForegroundColor Yellow
    try {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$Script`"" -ErrorAction Stop
    } catch {
        Write-Host 'Sem permissão de administrador não é possível desinstalar.' -ForegroundColor Red
        Read-Host 'Tecle Enter para sair' | Out-Null
    }
    return
}

$Host.UI.RawUI.WindowTitle = 'Mais Detect Protect - Desinstalação de emergência'
Write-Host ''
Write-Host '=== Mais Detect Protect - Desinstalação de emergência ===' -ForegroundColor Cyan
Write-Host ''

try {
    $modulo = Join-Path $Pasta 'MaisDetect.Protect.psd1'
    if (-not (Test-Path -LiteralPath $modulo)) {
        $modulo = Join-Path $env:ProgramData 'MaisDetect\modulo\MaisDetect.Protect\MaisDetect.Protect.psd1'
    }
    Import-Module $modulo -Force -DisableNameChecking

    $status = Get-MDProtectionStatus
    $nBloq = @($status.Bloqueios).Count
    $nTar = @($status.Tarefas).Count
    Write-Host "  Cliente ............. $($status.ClientName) ($($status.ClientId))"
    Write-Host "  Tarefas automáticas . $nTar"
    Write-Host "  IPs bloqueados ...... $nBloq"
    foreach ($b in @($status.Bloqueios)) { Write-Host ("      {0,-40} {1}" -f $b.Ip, $b.Motivo) -ForegroundColor DarkGray }
    Write-Host ''
    Write-Host 'Isto vai remover as tarefas e desbloquear TODOS esses IPs.'
    Write-Host 'As correções aplicadas pelo painel e as portas fechadas continuam como estão.'
    $r = (Read-Host 'Confirmar? [s/N]').Trim().ToLower()
    if ($r -notin 's', 'sim') { Write-Host 'Nada foi alterado.' -ForegroundColor Yellow; return }

    # Mesma senha do Desinstalar-MaisDetect: só o hash fica aqui
    $sal = 'EXyur+RUMrOrxPnsasbXtA=='
    $hash = 'ZOkwH/ljig1klkxD9okfZVnPKDbBh9ZWOnyXKAKDNUE='
    $ok = $false
    $ver = $false
    for ($t = 1; $t -le 5 -and -not $ok; $t++) {
        if ($t -gt 1 -and -not $ver) { $ver = ((Read-Host 'Mostrar a senha enquanto digita? [s/N]').Trim() -in 's', 'sim') }
        if ($ver) { $txt = [string](Read-Host 'Senha para desinstalar (visível)') }
        else { $txt = (New-Object System.Net.NetworkCredential('', (Read-Host 'Senha para desinstalar' -AsSecureString))).Password }
        # Senha colada costuma trazer espaço, fim de linha ou um caractere invisível
        foreach ($s in $txt, ($txt -replace '[\p{C}]', '').Trim()) {
            if ($ok -or -not $s) { continue }
            $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes -ArgumentList $s, ([Convert]::FromBase64String($sal)), 200000
            $ok = ([Convert]::ToBase64String($kdf.GetBytes(32)) -ceq $hash)
            $kdf.Dispose()
        }
        if (-not $ok) { Write-Host "Senha incorreta (tentativa $t de 5). Confira Caps Lock e Num Lock. Para colar, use o botão direito do mouse." -ForegroundColor Red; Start-Sleep -Seconds 2 }
    }
    if (-not $ok) { Write-Host 'Nada foi alterado.' -ForegroundColor Yellow; return }

    $res = Uninstall-MDProtection -RemoverBloqueios -Confirm:$false
    # Desliga "Manter a proteção sempre ativa" do Mais Detect, senão ele reinstala a proteção em até 30 min
    $arqCfg = Join-Path $env:ProgramData 'MaisDetect\config.json'
    if (Test-Path -LiteralPath $arqCfg) {
        try {
            $cfgMD = Get-Content -LiteralPath $arqCfg -Raw -Encoding UTF8 | ConvertFrom-Json
            $cfgMD | Add-Member NoteProperty ProtecaoAutomatica $false -Force
            $cfgMD | ConvertTo-Json -Compress | Set-Content -LiteralPath $arqCfg -Encoding UTF8
            Write-Host 'Opção "Manter a proteção sempre ativa" desligada no Mais Detect (religue na aba Bloqueio).' -ForegroundColor Yellow
        } catch { Write-Host "Aviso: não consegui desligar a proteção sempre ativa em ${arqCfg}: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    Write-Host ''
    Write-Host "Pronto: $($res.AcoesDesfeitas) ações desfeitas." -ForegroundColor Green
    foreach ($e in @($res.Erros)) { Write-Host "  Erro: $e" -ForegroundColor Red }
} catch {
    Write-Host ''
    Write-Host "ERRO: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Em: $($_.InvocationInfo.PositionMessage)" -ForegroundColor DarkGray
}
