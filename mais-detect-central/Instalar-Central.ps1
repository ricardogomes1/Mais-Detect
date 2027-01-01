<#
.SYNOPSIS
    Instala o Mais Detect Central para rodar sempre em segundo plano (tarefa agendada como SYSTEM).

.EXAMPLE
    .\Instalar-Central.ps1              # instala ou atualiza (o painel sempre pede a senha)
.EXAMPLE
    .\Instalar-Central.ps1 -Desinstalar # remove a tarefa (os dados em C:\ProgramData\MaisDetectCentral ficam)
#>
[CmdletBinding()]
param([switch]$Desinstalar, [switch]$SemHttps, [int]$PortaHttps = 8443, [string]$UrlPublica = '')

# Endereço público da Central que vai dentro dos agentes gerados (IP externo do servidor da Mais Dados).
# Para outro servidor: Instalar-Central.ps1 -UrlPublica https://OUTRO-IP:8443
$IpPublicoPadrao = ''   # coloque aqui o IP público da sua Central, ou use -UrlPublica

$NomeTarefa = 'Mais Detect Central'
$AtalhoSenha = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Trocar senha da Mais Detect Central.lnk'
$Raiz = $PSScriptRoot
if (-not $Raiz) { $Raiz = Split-Path -Parent $MyInvocation.MyCommand.Path }
$Script = $PSCommandPath
if (-not $Script) { $Script = $MyInvocation.MyCommand.Path }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $extra = ''
    if ($Desinstalar) { $extra = ' -Desinstalar' }
    if ($SemHttps) { $extra += ' -SemHttps' }
    if ($UrlPublica) { $extra += " -UrlPublica `"$UrlPublica`"" }
    if ($PortaHttps -ne 8443) { $extra += " -PortaHttps $PortaHttps" }
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Script`"$extra"
    exit 0
}

if ($Desinstalar) {
    Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $NomeTarefa -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $env:PUBLIC 'Desktop\Mais Detect Central.url') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $AtalhoSenha -Force -ErrorAction SilentlyContinue
    Write-Host 'Mais Detect Central removido. Os dados continuam em C:\ProgramData\MaisDetectCentral.' -ForegroundColor Green
    Start-Sleep -Seconds 6
    exit 0
}

# Dados só para SYSTEM e Administradores (tem os hashes dos tokens e a senha do painel)
$dados = Join-Path $env:ProgramData 'MaisDetectCentral'
if (-not (Test-Path -LiteralPath $dados)) { New-Item -ItemType Directory -Path $dados -Force | Out-Null }
& icacls.exe "$dados" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

$cfg = $null
$arqCfg = Join-Path $dados 'config.json'
if (Test-Path -LiteralPath $arqCfg) { try { $cfg = Get-Content -LiteralPath $arqCfg -Raw -Encoding UTF8 | ConvertFrom-Json } catch {} }
if (-not $cfg) {
    if (Test-Path -LiteralPath $arqCfg) { Copy-Item -LiteralPath $arqCfg -Destination "$arqCfg.ruim" -Force }   # não deu para ler: guarda antes de refazer
    $cfg = New-Object psobject
}
# O painel sempre pede a senha, também no próprio servidor. Isto vem antes de parar a Central antiga: se desistir aqui, nada muda.
$jaPedia = $cfg.PSObject.Properties['SenhaNoServidor'] -and [bool]$cfg.SenhaNoServidor
$temSenha = $cfg.PSObject.Properties['SenhaHash'] -and $cfg.SenhaHash
$novaSenha = -not $temSenha
if ($temSenha -and -not $jaPedia) {
    Write-Host 'A Central agora pede a senha do painel também neste servidor. Já existe uma senha criada nela.' -ForegroundColor Cyan
    $resp = ''
    try { $resp = Read-Host 'Aperte Enter para manter essa senha, ou digite N e Enter para criar outra' } catch { }
    $novaSenha = "$resp".Trim() -like 'n*'
}
if ($novaSenha) {
    $env:MD_INSTALANDO = '1'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Raiz 'Servidor-Central.ps1') -DefinirSenha
    $saiu = $LASTEXITCODE
    $env:MD_INSTALANDO = $null
    if ($saiu -ne 0) { Write-Host 'Instalação cancelada: a senha não foi criada. Nada foi mudado.' -ForegroundColor Red; Start-Sleep -Seconds 8; exit 1 }
    $cfg = Get-Content -LiteralPath $arqCfg -Raw -Encoding UTF8 | ConvertFrom-Json
}
$cfg | Add-Member NoteProperty SenhaNoServidor $true -Force
[IO.File]::WriteAllText($arqCfg, (ConvertTo-Json -Compress -InputObject $cfg), (New-Object System.Text.UTF8Encoding($false)))

$destDir = Join-Path $env:ProgramFiles 'MaisDetectCentral'
if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
# Para qualquer Central antiga ainda rodando (senão ela segura a porta e o painel antigo continua aparecendo)
try {
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop |
        Where-Object { $_.ProcessId -ne $PID -and "$($_.CommandLine)" -like '*Servidor-Central.ps1*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
} catch {}
Start-Sleep -Seconds 2
foreach ($f in @('Servidor-Central.ps1', 'painel.html', 'relatorio-modelo.html', 'relatorio-maquina.html')) {
    try { Copy-Item -LiteralPath (Join-Path $Raiz $f) -Destination (Join-Path $destDir $f) -Force -ErrorAction Stop }
    catch { Write-Host "A Central NÃO foi instalada: não consegui copiar $f ($($_.Exception.Message))." -ForegroundColor Red; Start-Sleep -Seconds 15; exit 1 }
}
$servidor = Join-Path $destDir 'Servidor-Central.ps1'

# Arquivos usados para gerar os instaladores por cliente (Windows e Linux) pelo painel
$pacote = Join-Path $destDir 'pacote'
if (Test-Path -LiteralPath $pacote) { Remove-Item -LiteralPath $pacote -Recurse -Force }
New-Item -ItemType Directory -Path $pacote -Force | Out-Null
$pai = Split-Path -Parent $Raiz
$faltando = @()
foreach ($par in @(@($Raiz, 'modelos'), @($pai, 'mais-detect'), @($pai, 'mais-detect-linux'))) {
    $orig = Join-Path $par[0] $par[1]
    if (Test-Path -LiteralPath $orig) { Copy-Item -LiteralPath $orig -Destination (Join-Path $pacote $par[1]) -Recurse -Force }
    else { $faltando += $par[1] }
}
# O agente gerado é só de análise: o motor da aba Limpeza não vai no pacote.
$limpPac = Join-Path (Join-Path $pacote 'mais-detect') 'limpeza'
if (Test-Path -LiteralPath $limpPac) { Remove-Item -LiteralPath $limpPac -Recurse -Force -ErrorAction SilentlyContinue }
if ($faltando.Count -gt 0) {
    Write-Host "Aviso: não achei $($faltando -join ', ') ao lado desta pasta. Para gerar os clientes de análise pelo painel, instale a partir do MaisDetect.zip completo." -ForegroundColor Yellow
}

# ---- HTTPS direto pelo IP público (padrão: porta 8443). Certificado próprio; os clientes de análise conferem o pin.
if (-not $SemHttps -and $PortaHttps -gt 0) {
    try {
        $cert = $null
        if ($cfg.CertThumbprint) { $cert = Get-ChildItem -Path Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq [string]$cfg.CertThumbprint } | Select-Object -First 1 }
        if (-not $cert) {
            Write-Host 'Criando o certificado HTTPS da Central...'
            $nomes = @($env:COMPUTERNAME, 'mais-detect-central')
            try { $cert = New-SelfSignedCertificate -DnsName $nomes -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter (Get-Date).AddYears(20) -KeyLength 2048 -FriendlyName 'Mais Detect Central' -ErrorAction Stop }
            catch { $cert = New-SelfSignedCertificate -DnsName $nomes -CertStoreLocation 'Cert:\LocalMachine\My' -ErrorAction Stop }
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $pin = [BitConverter]::ToString($sha.ComputeHash($cert.GetRawCertData())).Replace('-', '') } finally { $sha.Dispose() }
        $ipPorta = "0.0.0.0:$PortaHttps"
        & netsh.exe http delete sslcert ipport=$ipPorta 2>&1 | Out-Null
        $saida = & netsh.exe http add sslcert ipport=$ipPorta certhash=$($cert.Thumbprint) appid='{6f1d3c2a-8b47-4e1a-9a55-4d2b7c3e9f10}' certstorename=MY 2>&1
        if ($LASTEXITCODE -ne 0) { throw "netsh http add sslcert: $saida" }
        $nomeRegra = "Mais Detect Central (HTTPS $PortaHttps)"
        if (Get-Command New-NetFirewallRule -ErrorAction SilentlyContinue) {
            Get-NetFirewallRule -DisplayName $nomeRegra -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            New-NetFirewallRule -DisplayName $nomeRegra -Direction Inbound -Protocol TCP -LocalPort $PortaHttps -Action Allow -Profile Any | Out-Null
        } else {
            & netsh.exe advfirewall firewall delete rule name="$nomeRegra" | Out-Null
            & netsh.exe advfirewall firewall add rule name="$nomeRegra" dir=in action=allow protocol=TCP localport=$PortaHttps | Out-Null
        }
        $cfgTxt = Get-Content -LiteralPath $arqCfg -Raw -Encoding UTF8 | ConvertFrom-Json
        $urlPub = $UrlPublica.Trim().TrimEnd('/')
        if (-not $urlPub -and $cfgTxt.PSObject.Properties['UrlPublica'] -and $cfgTxt.UrlPublica) { $urlPub = [string]$cfgTxt.UrlPublica }
        if (-not $urlPub -and -not $IpPublicoPadrao) {
            $ipLocal = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress } | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notlike '127.*' -and $_ -notlike '169.254.*' } | Select-Object -First 1
            $IpPublicoPadrao = if ($ipLocal) { $ipLocal } else { 'localhost' }
            Write-Host "Sem -UrlPublica: usando $IpPublicoPadrao. Se os clientes acessam por outro IP, rode de novo com -UrlPublica https://SEU-IP:$PortaHttps" -ForegroundColor Yellow
        }
        if (-not $urlPub) { $urlPub = "https://$($IpPublicoPadrao):$PortaHttps" }
        foreach ($par in @(@('PortaHttps', $PortaHttps), @('CertThumbprint', $cert.Thumbprint), @('CertPin', $pin), @('UrlPublica', $urlPub))) {
            $cfgTxt | Add-Member NoteProperty $par[0] $par[1] -Force
        }
        [IO.File]::WriteAllText($arqCfg, (ConvertTo-Json -Compress -InputObject $cfgTxt), (New-Object System.Text.UTF8Encoding($false)))
        $cfg = $cfgTxt
        Write-Host "HTTPS ligado na porta $PortaHttps (regra no firewall do Windows criada)." -ForegroundColor Green
        Write-Host "Libere a TCP $PortaHttps de entrada também no firewall da nuvem (na Oracle Cloud: Security List da VCN)." -ForegroundColor Yellow
        Write-Host "Impressão digital do certificado (SHA-256): $pin" -ForegroundColor DarkGray
        Write-Host "Endereço gravado nos agentes: $urlPub" -ForegroundColor Green
    } catch {
        Write-Host "Não consegui ligar o HTTPS: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host 'A Central continua funcionando em http://localhost, mas as máquinas não conseguem enviar pela internet.' -ForegroundColor Yellow
    }
}
$porta = 8800
if ($cfg.Porta) { $porta = [int]$cfg.Porta }

try {
$acao = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$servidor`""
$gatilho = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$conf = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $NomeTarefa -Action $acao -Trigger $gatilho -Principal $principal -Settings $conf -Description 'Servidor central do Mais Detect (painel de todos os clientes)' -Force -ErrorAction Stop | Out-Null
Start-ScheduledTask -TaskName $NomeTarefa -ErrorAction Stop
} catch {
    Write-Host "A Central NÃO foi instalada: o Agendador de Tarefas recusou ($($_.Exception.Message))." -ForegroundColor Red
    Start-Sleep -Seconds 15
    exit 1
}

$url = "http://localhost:$porta/"
"[InternetShortcut]`r`nURL=$url`r`n" | Set-Content -Path (Join-Path $env:PUBLIC 'Desktop\Mais Detect Central.url') -Encoding ASCII
try {
    $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($AtalhoSenha)
    $lnk.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$servidor`" -DefinirSenha"
    $lnk.Save()
} catch { Write-Host "Não consegui criar o atalho de trocar a senha: $($_.Exception.Message)" -ForegroundColor Yellow }
Write-Host "Mais Detect Central instalado. Painel: $url (atalho na Área de Trabalho)." -ForegroundColor Green
Write-Host 'No painel, use "Baixar agente de análise" (Windows ou Linux) e rode o arquivo na máquina do cliente.' -ForegroundColor Cyan
Start-Sleep -Seconds 4
# Navegador para abrir o painel. O Internet Explorer (padrão no Server 2012/2012 R2) não abre o painel:
# se houver Chrome, Edge ou Firefox instalado, usa ele; senão, o navegador padrão mostra o aviso do que instalar.
function Open-Painel([string]$Endereco) {
    if ([Environment]::OSVersion.Version.Major -lt 10) {
        foreach ($n in 'chrome.exe', 'msedge.exe', 'firefox.exe') {
            foreach ($raiz in 'HKLM:', 'HKCU:') {
                $exe = ''
                try { $exe = [string](Get-Item -LiteralPath "$raiz\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$n" -ErrorAction Stop).GetValue('') } catch { }
                $exe = $exe.Trim('"')
                if ($exe -and (Test-Path -LiteralPath $exe)) { Start-Process -FilePath $exe -ArgumentList "`"$Endereco`""; return }
            }
        }
    }
    Start-Process $Endereco
}
Open-Painel $url
Start-Sleep -Seconds 4
