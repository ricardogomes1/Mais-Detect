<#
.SYNOPSIS
    Mais Detect - envia o estado desta máquina para o Mais Detect Central.

.DESCRIPTION
    Lê C:\ProgramData\MaisDetect\estado.json (gravado pelo MaisDetect.ps1 a cada verificação) e os
    bloqueios de IP ativos do módulo de proteção (journal.json), e manda tudo por HTTPS para o servidor
    central, com o token do cliente.

    Configurar (uma vez por máquina, como administrador):
        .\Enviar-Central.ps1 -Configurar -Url https://central.suaempresa.com.br -Token md_xxxxx
    Isso grava a configuração (só SYSTEM e Administradores leem) e cria a tarefa agendada
    "Mais Detect - Envio Central", que roda a cada 5 minutos como SYSTEM.

    Outros usos:
        .\Enviar-Central.ps1            # envia agora (mostra o resultado)
        .\Enviar-Central.ps1 -Remover   # remove a tarefa e a configuração
#>
[CmdletBinding()]
param(
    [switch]$Configurar,
    [string]$Url,
    [string]$Token,
    [string]$Pin,          # SHA-256 do certificado da Central (CertPin em central.json), quando ela usa certificado próprio
    [switch]$Remover,
    [switch]$Forcar
)

$VersaoEnvio = '0.2.1'
$NomeTarefa = 'Mais Detect - Envio Central'
$DirDados = Join-Path $env:ProgramData 'MaisDetect'
$ArqCfg = Join-Path $DirDados 'central-envio.json'
$ArqUlt = Join-Path $DirDados 'central-envio-estado.json'
$ArqLog = Join-Path $DirDados 'central-envio.log'
$Utf8 = New-Object System.Text.UTF8Encoding($false)

# Não usar $PSScriptRoot no valor padrão do param: no Windows PowerShell 5.1 ele pode vir vazio
$Script = $PSCommandPath
if (-not $Script) { $Script = $MyInvocation.MyCommand.Path }

function Log([string]$msg) {
    $linha = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $msg
    try {
        if ((Test-Path -LiteralPath $ArqLog) -and ((Get-Item -LiteralPath $ArqLog).Length -gt 1MB)) { Move-Item -LiteralPath $ArqLog -Destination "$ArqLog.1" -Force }
        [IO.File]::AppendAllText($ArqLog, $linha + "`r`n", $Utf8)
    } catch {}
    if ([Environment]::UserInteractive) { Write-Host $linha }
}

function Eh-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Elevar([string]$argumentos) {
    if (Eh-Admin) { return $false }
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Script`" $argumentos"
    return $true
}

function Proteger-Arquivo([string]$arq) {
    # Só SYSTEM (S-1-5-18) e Administradores (S-1-5-32-544): o token não fica legível para usuários comuns
    & icacls.exe "$arq" /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
}

if (-not (Test-Path -LiteralPath $DirDados)) { New-Item -ItemType Directory -Path $DirDados -Force | Out-Null }

# ---------------------------------------------------------------------------
# Remover
# ---------------------------------------------------------------------------
if ($Remover) {
    if (Elevar '-Remover') { exit 0 }
    Unregister-ScheduledTask -TaskName $NomeTarefa -Confirm:$false -ErrorAction SilentlyContinue
    foreach ($a in @($ArqCfg, $ArqUlt)) { if (Test-Path -LiteralPath $a) { Remove-Item -LiteralPath $a -Force } }
    Write-Host 'Envio para o Mais Detect Central removido desta máquina.' -ForegroundColor Green
    Start-Sleep -Seconds 4
    exit 0
}

# ---------------------------------------------------------------------------
# Configurar
# ---------------------------------------------------------------------------
if ($Configurar) {
    if (-not $Url) { $Url = Read-Host 'Endereço do Mais Detect Central (ex.: https://central.suaempresa.com.br)' }
    if (-not $Token) { $Token = Read-Host 'Token do cliente (começa com md_)' }
    $Url = $Url.Trim().TrimEnd('/')
    $Token = $Token.Trim()
    if ($Url -notmatch '^https?://') { Write-Host 'O endereço precisa começar com https://' -ForegroundColor Red; Start-Sleep 6; exit 1 }
    if ($Url -match '^http://' -and $Url -notmatch '^http://(localhost|127\.0\.0\.1)(:|/|$)') {
        Write-Host 'Atenção: endereço sem HTTPS. O token iria aberto pela rede. Use o endereço https do Cloudflare Tunnel.' -ForegroundColor Red
        Start-Sleep 8; exit 1
    }
    if ($Token -notmatch '^md_[A-Za-z0-9_-]{20,}$') { Write-Host 'Token inválido. Copie de novo do painel central.' -ForegroundColor Red; Start-Sleep 6; exit 1 }
    if (Elevar "-Configurar -Url `"$Url`" -Token `"$Token`" -Pin `"$Pin`"") { exit 0 }

    # Copia este script para a pasta do Mais Detect, para a tarefa não depender da pasta de onde foi rodado
    $destDir = Join-Path $env:ProgramFiles 'MaisDetect'
    if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    $dest = Join-Path $destDir 'Enviar-Central.ps1'
    if ($Script -ne $dest) { Copy-Item -LiteralPath $Script -Destination $dest -Force }

    $cfg = [ordered]@{ Url = $Url; Token = $Token; Pin = ("$Pin" -replace '[^0-9A-Fa-f]', '').ToUpperInvariant(); ConfiguradoEm = (Get-Date).ToString('s') }
    [IO.File]::WriteAllText($ArqCfg, (ConvertTo-Json -Compress -InputObject $cfg), $Utf8)
    Proteger-Arquivo $ArqCfg

    try {
    $acao = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$dest`""
    # Server 2012/2012 R2 não aceitam repetição sem duração (usa 10 anos); do Windows 10 em diante, sem duração = sem fim
    $rep = @{ Once = $true; At = (Get-Date).AddMinutes(1); RepetitionInterval = (New-TimeSpan -Minutes 5) }
    if ([Environment]::OSVersion.Version.Major -lt 10) { $rep['RepetitionDuration'] = New-TimeSpan -Days 3650 }
    $g1 = New-ScheduledTaskTrigger @rep
    $g2 = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $conf = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $NomeTarefa -Action $acao -Trigger @($g1, $g2) -Principal $principal -Settings $conf -Description 'Envia o estado do Mais Detect para o servidor central' -Force -ErrorAction Stop | Out-Null
    } catch { Write-Host "O envio NÃO foi configurado: o Agendador de Tarefas recusou ($($_.Exception.Message))." -ForegroundColor Red; Start-Sleep 15; exit 1 }

    Write-Host "Envio configurado para $Url (a cada 5 minutos)." -ForegroundColor Green
    if (-not (Test-Path -LiteralPath (Join-Path $DirDados 'estado.json'))) {
        Write-Host 'Atenção: o Mais Detect ainda não gerou estado.json nesta máquina. Instale com Instalar-MaisDetect.cmd.' -ForegroundColor Yellow
    }
    Write-Host 'Testando o envio agora...'
    $Forcar = $true
    # segue para o envio abaixo
}

# ---------------------------------------------------------------------------
# Envio
# ---------------------------------------------------------------------------
$cfgLida = $null
if (Test-Path -LiteralPath $ArqCfg) { try { $cfgLida = [IO.File]::ReadAllText($ArqCfg, $Utf8) | ConvertFrom-Json } catch { $cfgLida = $null } }
if (-not $cfgLida -or -not $cfgLida.Url -or -not $cfgLida.Token) {
    Log '[Erro] Envio não configurado. Rode Configurar-Envio.cmd com o endereço e o token do cliente.'
    exit 1
}

$arqEstado = Join-Path $DirDados 'estado.json'
if (-not (Test-Path -LiteralPath $arqEstado)) { Log '[Erro] estado.json não existe: o Mais Detect está instalado e rodando?'; exit 1 }

try { $estado = [IO.File]::ReadAllText($arqEstado, $Utf8) | ConvertFrom-Json }
catch { Log "[Erro] Lendo estado.json: $($_.Exception.Message)"; exit 1 }

# Sentinela (monitor contínuo do Protect) e alertas da proteção das últimas 24 h
$sentRodando = $false; $sentPulso = ''; $sentVersao = ''; $sentUltima = ''
$arqSent = Join-Path $DirDados 'sentinela.json'
if (Test-Path -LiteralPath $arqSent) {
    try {
        $sj = [IO.File]::ReadAllText($arqSent, $Utf8) | ConvertFrom-Json
        $sentPulso = [string]$sj.Pulso; $sentVersao = [string]$sj.Versao; $sentUltima = [string]$sj.UltimaDeteccao
        $pulsoDt = [datetime]::Parse($sentPulso, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
        $sentRodando = ([string]$sj.Estado -eq 'Rodando') -and (((Get-Date) - $pulsoDt).TotalMinutes -le 3)
    } catch {}
}
$sentinela = [pscustomobject]@{ Rodando = $sentRodando; Pulso = $sentPulso; Versao = $sentVersao; UltimaDeteccao = $sentUltima }
$alertasProt = New-Object System.Collections.ArrayList
$arqAl = Join-Path $DirDados 'protect-alertas.jsonl'
if (Test-Path -LiteralPath $arqAl) {
    $limiteAl = (Get-Date).AddHours(-24)
    foreach ($l in @(Get-Content -LiteralPath $arqAl -Tail 300 -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        $t = "$l".Trim([char]0xFEFF, ' ')
        if (-not $t) { continue }
        $a = $null
        try { $a = $t | ConvertFrom-Json } catch { continue }
        $grav = [string]$a.Gravidade
        if ($grav -ne 'Critico' -and $grav -ne 'Alerta') { continue }
        $q = $null
        try { $q = [datetime]::Parse([string]$a.Quando, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) } catch { continue }
        if ($q -lt $limiteAl) { continue }
        $item = [ordered]@{ Id = [string]$a.Id; Quando = [string]$a.Quando; Tipo = [string]$a.Tipo; Gravidade = $grav; Mensagem = [string]$a.Mensagem }
        [void]$alertasProt.Add([pscustomobject]$item)
    }
}
$alArr = @($alertasProt.ToArray() | Select-Object -Last 20)
$ultimoAlertaId = ''
if ($alArr.Count -gt 0) { $ultimoAlertaId = [string]$alArr[-1].Id }

# Não reenvia a mesma coleta, mas manda pelo menos a cada 30 min (para o central saber que está viva).
# Alerta novo da proteção (ex.: ransomware) vai na hora, mesmo sem coleta nova.
$ult = $null
if (Test-Path -LiteralPath $ArqUlt) { try { $ult = [IO.File]::ReadAllText($ArqUlt, $Utf8) | ConvertFrom-Json } catch { $ult = $null } }
if (-not $Forcar -and $ult -and $ult.DataColeta -eq $estado.DataColeta -and [string]$ult.UltimoAlerta -eq $ultimoAlertaId) {
    $quando = [datetime]::MinValue
    try { $quando = [datetime]$ult.EnviadoEm } catch {}
    if (((Get-Date) - $quando).TotalMinutes -lt 30) { exit 0 }
}

# DataColeta é hora local sem fuso: converte para UTC aqui, onde o fuso é conhecido
$coletaUtc = ''
try { $coletaUtc = ([datetime]$estado.DataColeta).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch {}

# Bloqueios de IP ativos (módulo mais-detect-protect)
$protInstalada = Test-Path -LiteralPath (Join-Path $DirDados 'policy.json')
$bloqueios = New-Object System.Collections.ArrayList
$arqJournal = Join-Path $DirDados 'journal.json'
if (Test-Path -LiteralPath $arqJournal) {
    try {
        $j = @([IO.File]::ReadAllText($arqJournal, $Utf8) | ConvertFrom-Json | ForEach-Object { $_ })
        foreach ($a in $j) {
            if ($a.Tipo -ne 'BloqueioIP' -or $a.Status -ne 'Ativa') { continue }
            $motivo = [string]$a.Motivo
            $auto = $motivo.StartsWith('[auto]')
            $b = [ordered]@{ Id = [string]$a.Id; Ip = [string]$a.Alvo; Motivo = $motivo; CriadoEm = [string]$a.CriadoEm; ExpiraEm = [string]$a.ExpiraEm; Automatico = $auto }
            [void]$bloqueios.Add([pscustomobject]$b)
        }
    } catch { Log "[Aviso] Não consegui ler journal.json: $($_.Exception.Message)" }
}
$bloqArr = $bloqueios.ToArray()
$protecao = [pscustomobject]@{ Instalada = $protInstalada; Bloqueios = $bloqArr; Sentinela = $sentinela; Alertas = $alArr }

$estado | Add-Member NoteProperty DataColetaUtc $coletaUtc -Force
$estado | Add-Member NoteProperty Protecao $protecao -Force
$estado | Add-Member NoteProperty Enviador $VersaoEnvio -Force
# Garante o nome desta máquina mesmo que o estado.json tenha vindo de outra (imagem clonada)
$estado | Add-Member NoteProperty Maquina $env:COMPUTERNAME -Force

$corpo = ConvertTo-Json -InputObject $estado -Depth 10 -Compress
$bytes = $Utf8.GetBytes($corpo)

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$destino = "$($cfgLida.Url)/api/coleta"
if ("$($cfgLida.Pin)" -and -not ('MaisDetectPin' -as [type])) {
    # Certificado próprio da Central: confere a impressão digital, só para o endereço dela
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class MaisDetectPin {
    static string host;
    static string pin;
    public static void Ativar(string h, string p) {
        host = h.ToLowerInvariant();
        pin = p.Replace(":", "").Replace(" ", "").ToUpperInvariant();
        ServicePointManager.ServerCertificateValidationCallback = Validar;
    }
    static bool Validar(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors erros) {
        HttpWebRequest req = sender as HttpWebRequest;
        if (req != null && host != null && string.Equals(req.RequestUri.Host, host, StringComparison.OrdinalIgnoreCase)) {
            if (cert == null) { return false; }
            using (SHA256 sha = SHA256.Create()) {
                string h = BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "");
                return h == pin;
            }
        }
        return erros == SslPolicyErrors.None;
    }
}
'@
        [MaisDetectPin]::Ativar(([Uri][string]$cfgLida.Url).Host, [string]$cfgLida.Pin)
    } catch { Log "[Aviso] Conferência do certificado da Central não foi ativada: $($_.Exception.Message)" }
}
$cab = @{ Authorization = "Bearer $($cfgLida.Token)" }
$ok = $false
for ($t = 1; $t -le 3 -and -not $ok; $t++) {
    try {
        $resp = Invoke-WebRequest -Uri $destino -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8' -Headers $cab -UseBasicParsing -TimeoutSec 60
        $ok = $true
        Log "Enviado para o central ($([math]::Round($bytes.Length / 1KB)) KB, coleta $($estado.DataColeta)): HTTP $($resp.StatusCode)"
    } catch {
        $cod = $null
        if ($_.Exception.Response) { try { $cod = [int]$_.Exception.Response.StatusCode } catch {} }
        Log "[Erro] Envio para $destino (tentativa $t): $($_.Exception.Message)"
        if ($cod -eq 401 -or $cod -eq 403 -or $cod -eq 400) { break }   # token errado ou cliente desativado: não adianta repetir
        Start-Sleep -Seconds (5 * $t)
    }
}

if ($ok) {
    $enviadoEm = (Get-Date).ToString('s')
    $u = [ordered]@{ DataColeta = [string]$estado.DataColeta; EnviadoEm = $enviadoEm; UltimoAlerta = $ultimoAlertaId }
    [IO.File]::WriteAllText($ArqUlt, (ConvertTo-Json -Compress -InputObject $u), $Utf8)
    if ($Configurar) { Write-Host 'Teste OK: a máquina já aparece no painel central.' -ForegroundColor Green; Start-Sleep -Seconds 6 }
    exit 0
}
if ($Configurar) { Write-Host 'O teste de envio falhou. Veja C:\ProgramData\MaisDetect\central-envio.log' -ForegroundColor Red; Start-Sleep -Seconds 10 }
exit 1
