<#
.SYNOPSIS
    Mais Detect - monitor contínuo de vulnerabilidades para Windows.

.DESCRIPTION
    Fica rodando na máquina e verifica a segurança de tempos em tempos:
    atualizações, Defender, firewall, portas, serviços, softwares, contas,
    configurações e eventos de segurança do Windows (força bruta, novas contas,
    novos administradores, novos serviços, ameaças do Defender, log apagado).

    Enquanto roda, mostra um painel ao vivo em janela própria (ou no navegador, em http://localhost:8787)
    O painel atualiza sozinho e registra o que mudou entre uma verificação e outra.

    Só muda algo na máquina quando você pede pelo painel (correções, fechar portas,
    proteção automática), e tudo pode ser desfeito. Também avisa na hora por
    e-mail, Telegram ou WhatsApp e mostra o inventário de hardware.

    Dados ficam em C:\ProgramData\MaisDetect (configuração, histórico, eventos, log).

.EXAMPLE
    .\MaisDetect.ps1                       # inicia o monitor e abre o painel
.EXAMPLE
    .\MaisDetect.ps1 -Instalar             # instala para rodar sempre, ao ligar a máquina
.EXAMPLE
    .\MaisDetect.ps1 -UmaVez -Central "\\servidor\maisdetect"   # uma coleta só (para RMM/GPO)
#>
[CmdletBinding()]
param(
    [string]$Cliente,
    [int]$Intervalo = 0,          # minutos entre verificações rápidas (padrão 5)
    [int]$IntervaloCompleto = 0,  # minutos entre verificações completas: Windows Update e winget (padrão 15)
    [int]$Porta = 0,              # porta do painel (padrão 8787)
    [string]$Central,             # pasta central (ex.: \\servidor\maisdetect) para consolidar vários clientes
    [switch]$UmaVez,              # faz uma verificação completa, grava o JSON e sai
    [switch]$Instalar,            # instala como tarefa agendada (SYSTEM, ao iniciar o Windows)
    [switch]$LigarModulos,        # com -Instalar: liga os módulos que estiverem desligados, sem perguntar
    [switch]$Desinstalar,
    [switch]$Servico,             # uso interno: modo sem janela, iniciado pela tarefa agendada
    [switch]$SemNavegador,
    [string]$Resultado,           # com -Instalar: grava aqui, em JSON, como a instalação terminou (implantação em rede)
    [securestring]$SenhaPronta,   # com -Desinstalar: senha já digitada no controlador (implantação em rede)
    [switch]$Analise              # cliente de análise: só lê esta máquina e a rede, não instala nem altera nada
)

$VersaoAgente = '0.37.0'
$ErrorActionPreference = 'Continue'

# $PSScriptRoot pode vir vazio no Windows PowerShell 5.1 dependendo de como o script é chamado
$Script = $PSCommandPath
if (-not $Script) { $Script = $MyInvocation.MyCommand.Path }
$Pasta = Split-Path -Parent $Script

# Navegadores que mostram o painel (o Internet Explorer não mostra), procurados no registro e nas pastas de costume.
function Get-NavegadorPainel {
    $achados = @()
    foreach ($n in 'chrome.exe', 'msedge.exe', 'firefox.exe') {
        $cands = @()
        foreach ($raiz in 'HKLM:', 'HKCU:') {
            try { $cands += ([string](Get-Item -LiteralPath "$raiz\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$n" -ErrorAction Stop).GetValue('')).Trim('"') } catch { }
        }
        foreach ($base in $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA) {
            if (-not $base) { continue }
            foreach ($sub in 'Google\Chrome\Application', 'Microsoft\Edge\Application', 'Mozilla Firefox') { $cands += (Join-Path (Join-Path $base $sub) $n) }
        }
        foreach ($c in $cands) { if ($c -and [IO.File]::Exists($c) -and $achados -notcontains $c) { $achados += $c } }
    }
    return $achados
}
# Navegador padrão do usuário é o Internet Explorer (ou nenhum)?
function Test-PadraoNaoServe {
    try {
        $id = [string](Get-ItemProperty -LiteralPath 'HKCU:\SOFTWARE\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice' -ErrorAction Stop).ProgId
        return (-not $id -or $id -like 'IE.*')
    } catch { return $true }
}
# Quantas vezes um navegador já pediu a página do painel (-1 = o painel não respondeu)
function Get-AberturasPainel([string]$Endereco) {
    try {
        $r = [Net.HttpWebRequest]::Create($Endereco + 'api/status')
        $r.Proxy = $null; $r.Timeout = 5000
        $resp = $r.GetResponse()
        $n = [string]$resp.Headers['X-MaisDetect-Aberturas']
        $resp.Close()
        if ($n) { return [int]$n }
    } catch { }
    return -1
}
# Janela própria (não usa navegador): a instalada ou a que está ao lado deste script
function Get-JanelaPainel {
    foreach ($d in $Pasta, (Join-Path $env:ProgramFiles 'MaisDetect')) {
        $j = Join-Path $d 'MaisDetect.Janela.ps1'
        if ([IO.File]::Exists($j) -and [IO.File]::Exists((Join-Path $d 'janela\Janela.cs'))) { return $j }
    }
    return $null
}
function Get-ArgumentosJanela([string]$Arquivo, [string]$Endereco) {
    return "-NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Arquivo`" -Url `"$Endereco`""
}
# A janela abre sempre pelo Windows PowerShell: o programa com nome próprio foi barrado num servidor (DNSAPI.dll, 0xc0000022).
function Get-ProgramaJanela([string]$Janela) {
    return (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
}
$FiltroMd = "Name='powershell.exe' OR Name='MaisDetect.exe' OR Name='MaisDetect-Janela.exe'"
# Atalho da Área de Trabalho: abre a janela própria. Sem ela, ou se o Windows não criar o atalho, vale o endereço do painel.
function New-AtalhoPainel([string]$Janela, [string]$Endereco) {
    $area = Join-Path $env:PUBLIC 'Desktop'
    $lnk = Join-Path $area 'Mais Detect.lnk'
    $url = Join-Path $area 'Mais Detect.url'
    if ($Janela -and [IO.File]::Exists($Janela)) {
        try {
            $sh = New-Object -ComObject WScript.Shell
            $a = $sh.CreateShortcut($lnk)
            $a.TargetPath = Get-ProgramaJanela $Janela
            $a.Arguments = Get-ArgumentosJanela $Janela $Endereco
            $a.WorkingDirectory = Split-Path -Parent $Janela
            $a.IconLocation = (Join-Path (Split-Path -Parent $Janela) 'janela\maisdetect.ico') + ',0'
            $a.WindowStyle = 7
            $a.Description = 'Mais Detect: situação e proteção desta máquina'
            $a.Save()
            if ([IO.File]::Exists($lnk)) { Remove-Item -LiteralPath $url -Force -ErrorAction SilentlyContinue; return $lnk }
        } catch { Write-Host "Aviso: atalho da janela não foi criado: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue
    "[InternetShortcut]`r`nURL=$Endereco`r`n" | Set-Content -Path $url -Encoding ASCII
    return $url
}
# Fecha as janelas próprias abertas: elas seguram arquivos da pasta e, na atualização, a antiga aberta impede a nova de abrir
function Stop-JanelaPainel {
    $filtro = { $_.ProcessId -ne $PID -and "$($_.CommandLine)" -like '*MaisDetect.Janela.ps1*' }
    $ids = @()
    try { $ids = @(Get-CimInstance Win32_Process -Filter $FiltroMd -ErrorAction Stop | Where-Object $filtro | ForEach-Object { [int]$_.ProcessId }) }
    catch { try { $ids = @(Get-WmiObject Win32_Process -Filter $FiltroMd -ErrorAction Stop | Where-Object $filtro | ForEach-Object { [int]$_.ProcessId }) } catch { } }
    foreach ($id in $ids) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    if ($ids.Count) { Start-Sleep -Seconds 1 }
}
# Abre o painel, primeiro na janela própria e depois nos navegadores, e confere pelo próprio painel se algum deles carregou.
function Open-Painel([string]$Endereco, [switch]$Conferir, [string]$Atalho) {
    $janela = $null
    if (-not $Analise) { $janela = Get-JanelaPainel }
    $navs = @(Get-NavegadorPainel)
    $formas = @()
    foreach ($n in $navs) { $formas += , @($n, "`"$Endereco`"") }
    $padrao = , @($Endereco, '')
    if (Test-PadraoNaoServe) { $formas = @($formas + $padrao) } else { $formas = @($padrao + $formas) }
    $formas += , @((Join-Path $env:SystemRoot 'explorer.exe'), "`"$Endereco`"")
    $formas += , @((Join-Path $env:SystemRoot 'System32\rundll32.exe'), "url.dll,FileProtocolHandler $Endereco")
    $antes = -1
    if ($Conferir) {
        $antes = Get-AberturasPainel $Endereco
        if ($antes -lt 0) { $Conferir = $false }   # painel de versão antiga ou ocupado: não dá para conferir
    }
    if ($janela) {
        # Sem conferência (o painel ainda está subindo) vale a primeira forma: se a janela falhar, ela mesma abre o navegador.
        # Pelo atalho a janela abre como o usuário comum, e não como administrador
        $daJanela = @()
        if ($Atalho -like '*.lnk') { $daJanela += , @((Join-Path $env:SystemRoot 'explorer.exe'), "`"$Atalho`"", 'janela') }
        $daJanela += , @((Get-ProgramaJanela $janela), (Get-ArgumentosJanela $janela $Endereco), 'janela')
        if ($daJanela[-1][0] -like '*MaisDetect-Janela.exe') { $daJanela += , @((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'), (Get-ArgumentosJanela $janela $Endereco), 'janela') }
        $formas = @($daJanela + $formas)
    }
    foreach ($f in $formas) {
        $ehJanela = ($f.Count -gt 2)
        $espera = 12
        if ($ehJanela) { $espera = 25 }
        try {
            if ($ehJanela -and $f[0] -notlike '*\explorer.exe') { Start-Process -FilePath $f[0] -ArgumentList $f[1] -WindowStyle Hidden -ErrorAction Stop }
            elseif ($f[1]) { Start-Process -FilePath $f[0] -ArgumentList $f[1] -ErrorAction Stop } else { Start-Process -FilePath $f[0] -ErrorAction Stop }
        } catch { Write-Host "Não abriu por $($f[0]): $($_.Exception.Message)" -ForegroundColor DarkGray; continue }
        if (-not $Conferir) { return $true }
        # Só tenta outro caminho se o painel está respondendo: ocupado não quer dizer que o navegador falhou
        $livres = 0
        $fim = (Get-Date).AddSeconds(60)
        while ($livres -lt $espera -and (Get-Date) -lt $fim) {
            Start-Sleep -Seconds 1
            $agora = Get-AberturasPainel $Endereco
            if ($agora -gt $antes) { return $true }
            if ($agora -ge 0) { $livres++ }
        }
        if ($ehJanela) { Write-Host "A janela própria não abriu por $($f[0]) (motivo em %LOCALAPPDATA%\MaisDetect\janela.log)." -ForegroundColor DarkGray }
        Write-Host "Mandei abrir por $($f[0]), mas o painel não foi carregado. Tentando de outro jeito..." -ForegroundColor DarkGray
    }
    return $false
}

# O painel responde neste endereço? (sem proxy). Com -Versao, só vale se for essa versão respondendo.
function Test-Painel([string]$Endereco, [string]$Versao) {
    try {
        $r = [Net.HttpWebRequest]::Create($Endereco)
        $r.Proxy = $null
        $r.Timeout = 5000
        $resp = $r.GetResponse()
        $leitor = New-Object IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)
        $txt = $leitor.ReadToEnd()
        $verResp = [string]$resp.Headers['X-MaisDetect-Versao']
        $leitor.Dispose(); $resp.Close()
        if ($Versao -and $verResp -ne $Versao) { return $false }
        return ($txt -like '*Mais Detect*')
    } catch { return $false }
}
function Wait-Painel([string]$Endereco, [int]$Segundos, [string]$Versao) {
    $fim = (Get-Date).AddSeconds($Segundos)
    do { if (Test-Painel $Endereco $Versao) { return $true }; Start-Sleep -Seconds 1 } while ((Get-Date) -lt $fim)
    return $false
}

# Fecha qualquer Mais Detect aberto (tarefa ou janela), menos este. Três buscas, porque numa máquina com o WMI ruim a primeira falha.
function Stop-PainelAntigo([int]$PortaPainel) {
    $ids = @()
    $filtro = { $_.ProcessId -ne $PID -and "$($_.CommandLine)" -like '*MaisDetect.ps1*' -and "$($_.CommandLine)" -notlike '*-Analise*' -and "$($_.CommandLine)" -notlike '*-Instalar*' }
    try { $ids += @(Get-CimInstance Win32_Process -Filter $FiltroMd -ErrorAction Stop | Where-Object $filtro | ForEach-Object { [int]$_.ProcessId }) }
    catch { try { $ids += @(Get-WmiObject Win32_Process -Filter $FiltroMd -ErrorAction Stop | Where-Object $filtro | ForEach-Object { [int]$_.ProcessId }) } catch {} }
    # Quem segura a porta do painel no HTTP do Windows, mesmo que o WMI não responda
    try {
        $pids = @()
        foreach ($l in @(& netsh.exe http show servicestate view=requestq 2>$null)) {
            if ($l -match '^\S') { $pids = @() }
            elseif ($l -match '^\s+(?:ID:\s*)?(\d+)\s*(?:,|$)') { $pids += [int]$Matches[1] }
            elseif ($l -match "HTTP://[^/]*:$PortaPainel(:[^/]*)?/") { $ids += $pids }
        }
    } catch {}
    foreach ($id in @($ids | Sort-Object -Unique)) {
        if ($id -eq $PID) { continue }
        $p = Get-Process -Id $id -ErrorAction SilentlyContinue
        if ($p -and $p.ProcessName -in 'powershell', 'MaisDetect', 'MaisDetect-Janela') { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    }
}

# Em servidor de Terminal Server a pasta temporária da sessão some no logoff, e sem ela o PowerShell falha
foreach ($vt in 'TEMP', 'TMP') {
    $pt = [Environment]::GetEnvironmentVariable($vt)
    try { if ($pt -and -not [IO.Directory]::Exists($pt)) { [void][IO.Directory]::CreateDirectory($pt) } }
    catch { [Environment]::SetEnvironmentVariable($vt, (Join-Path $env:SystemRoot 'Temp')) }
}

$DirDados = Join-Path $env:ProgramData 'MaisDetect'
# Cliente de análise: os dados ficam na pasta 'resultado' do pacote (nada em ProgramData, nada instalado)
$AnaliseCentral = $null
if ($Analise) {
    $raizPacote = Split-Path -Parent $Pasta
    $DirDados = Join-Path $raizPacote 'resultado'
    $arqCliAnalise = Join-Path $raizPacote 'cliente.json'
    if (Test-Path -LiteralPath $arqCliAnalise) {
        try { $AnaliseCentral = [IO.File]::ReadAllText($arqCliAnalise, (New-Object Text.UTF8Encoding($false))) | ConvertFrom-Json } catch { $AnaliseCentral = $null }
    }
    if ($AnaliseCentral -and -not $Cliente) { $Cliente = [string]$AnaliseCentral.Cliente }
    if ($Porta -le 0) { $Porta = 8789 }
    $SemNavegador = $true   # roda sozinho: analisa, envia e sai (o resultado aparece na Central)
}
$ArqConfig = Join-Path $DirDados 'config.json'
$ArqAlertas = Join-Path $DirDados 'alertas.json'
$NomeTarefa = 'Mais Detect'

# ---------------------------------------------------------------- Elevação
$EhAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $EhAdmin -and -not $Servico) {
    Write-Host 'Pedindo permissão de administrador. Confirme na janela do Windows...' -ForegroundColor Yellow
    # Pasta de rede ou disco redirecionado (Área de Trabalho Remota) some na janela de administrador, que fecharia sem dizer nada
    $rede = $Script.StartsWith('\\')
    if (-not $rede) { try { $rede = ((New-Object IO.DriveInfo($Script.Substring(0, 1))).DriveType -eq [IO.DriveType]::Network) } catch { } }
    if ($rede) {
        try {
            $local = Join-Path ([IO.Path]::GetTempPath()) ('MaisDetect-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
            Write-Host 'Os arquivos estão em uma pasta de rede. Copiando para este computador...'
            [void][IO.Directory]::CreateDirectory($local)
            Copy-Item -LiteralPath $Pasta -Destination (Join-Path $local 'mais-detect') -Recurse -Force -ErrorAction Stop
            $protRede = Join-Path (Split-Path -Parent $Pasta) 'mais-detect-protect'
            if (Test-Path -LiteralPath $protRede) { Copy-Item -LiteralPath $protRede -Destination (Join-Path $local 'mais-detect-protect') -Recurse -Force -ErrorAction Stop }
            $Script = Join-Path (Join-Path $local 'mais-detect') (Split-Path -Leaf $Script)
        } catch { Write-Host "Não consegui copiar: $($_.Exception.Message). Copie a pasta do zip para o disco C: e tente de novo." -ForegroundColor Red; Read-Host 'Tecle Enter para sair' | Out-Null; exit 1 }
    }
    $argsLista = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$Script`"")
    foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { if ($v) { $argsLista += "-$k" } }
        else { $argsLista += "-$k"; $argsLista += "`"$v`"" }
    }
    try {
        $elevado = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ($argsLista -join ' ') -PassThru -ErrorAction Stop
        # Essa janela fica aberta. Se sumir logo, algo a impediu de rodar.
        Start-Sleep -Seconds 4
        if ($elevado -and $elevado.HasExited) {
            Write-Host 'A janela de administrador abriu e fechou sozinha. O antivírus ou uma regra do Windows impediu o Mais Detect de rodar.' -ForegroundColor Red
            Read-Host 'Tecle Enter para sair' | Out-Null
            exit 1
        }
    } catch {
        Write-Host 'Sem permissão de administrador, o Mais Detect não pode continuar.' -ForegroundColor Red
        Read-Host 'Tecle Enter para sair'
    }
    return
}

# ---------------------------------------------------------------- Configuração
if (-not (Test-Path $DirDados)) { New-Item -ItemType Directory -Path $DirDados -Force | Out-Null }
if (-not $Analise) {
    # Só Administradores e SYSTEM gravam: o que está aqui é carregado com privilégio total.
    # Componente deixado por usuário comum (antes desta trava) é descartado e feito de novo.
    # Troca a lista inteira: a leitura de Usuários que versões antigas davam precisa sair.
    try {
        $ds = New-Object Security.AccessControl.DirectorySecurity
        $ds.SetSecurityDescriptorSddlForm('D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)', [Security.AccessControl.AccessControlSections]::Access)
        (New-Object IO.DirectoryInfo($DirDados)).SetAccessControl($ds)
    } catch { try { & icacls.exe $DirDados /inheritance:r /remove:g '*S-1-5-32-545' /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1 | Out-Null } catch {} }
    foreach ($sub in 'nativo', 'modulo', 'reserva', 'guarda') {
        $ps = Join-Path $DirDados $sub
        if (-not (Test-Path -LiteralPath $ps)) { continue }
        foreach ($i in @(Get-Item -LiteralPath $ps -Force) + @(Get-ChildItem -LiteralPath $ps -Recurse -Force -ErrorAction SilentlyContinue)) {
            try {
                $dono = (Get-Acl -LiteralPath $i.FullName -ErrorAction Stop).GetOwner([Security.Principal.SecurityIdentifier])
                $nomeConta = $dono.Value
                if ($nomeConta -in 'S-1-5-18', 'S-1-5-32-544') { continue }
                # Administrador que instalou também pode ser o dono
                $grupo = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                if ($nomeConta -eq $grupo) { continue }
                & icacls.exe $i.FullName /setowner '*S-1-5-32-544' 2>&1 | Out-Null
                if ($i.Extension -eq '.dll' -or $i.Extension -eq '.exe') { Remove-Item -LiteralPath $i.FullName -Force -ErrorAction SilentlyContinue }
            } catch {}
        }
    }
}
$cfg = [ordered]@{ Cliente = ''; Intervalo = 5; IntervaloCompleto = 15; Porta = 8787; Central = ''; ProtecaoAutomatica = $true; SenhaAbrir = $true; ConfigVersao = 2 }
if (Test-Path $ArqConfig) {
    try {
        # Outro processo pode estar gravando agora: tenta de novo antes de cair nos padrões, que apagariam as escolhas
        $lido = $null
        foreach ($vez in 1..5) {
            try { $lido = Get-Content $ArqConfig -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json } catch { if ($vez -eq 5) { throw } }
            if ($lido) { break }
            Start-Sleep -Milliseconds 400
        }
        if (-not $lido) { throw 'arquivo vazio' }
        foreach ($p in $lido.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
        # Configuração da v0.2 (15 min / 6 h): passa para o novo padrão (5 min / 15 min)
        if ([int]$cfg.ConfigVersao -lt 2) {
            if ([int]$cfg.Intervalo -eq 15) { $cfg.Intervalo = 5 }
            if ([int]$cfg.IntervaloCompleto -eq 360) { $cfg.IntervaloCompleto = 15 }
            $cfg.ConfigVersao = 2
        }
    } catch { Write-Host "Configuração inválida em $ArqConfig, usando padrões." -ForegroundColor Yellow }
}
if ($Cliente) { $cfg.Cliente = $Cliente }
if ($Analise) { $cfg.ProtecaoAutomatica = $false; $cfg.Central = '' }
if ($Intervalo -gt 0) { $cfg.Intervalo = $Intervalo }
if ($IntervaloCompleto -gt 0) { $cfg.IntervaloCompleto = $IntervaloCompleto }
if ($Porta -gt 0) { $cfg.Porta = $Porta }
if ($PSBoundParameters.ContainsKey('Central')) { $cfg.Central = $Central }
if (-not $cfg.Cliente -and $Instalar -and $SemNavegador) {
    # Instalação à distância: ninguém para responder
    Write-Host 'Informe o nome do cliente com -Cliente.' -ForegroundColor Red
    if ($Resultado) { [IO.File]::WriteAllText($Resultado, '{"Codigo":25,"Mensagem":"O pacote está sem o nome do cliente."}', (New-Object Text.UTF8Encoding($false))) }
    exit 25
}
if (-not $cfg.Cliente -and -not $Servico -and -not $Desinstalar) {
    while (-not $cfg.Cliente) { $cfg.Cliente = (Read-Host 'Nome do cliente').Trim() }
}
if (-not $cfg.Cliente) { $cfg.Cliente = 'SemCliente' }
$cfg | ConvertTo-Json -Compress | Set-Content -Path $ArqConfig -Encoding UTF8
$Url = "http://localhost:$($cfg.Porta)/"

# Senha para desinstalar: só o hash fica aqui (PBKDF2-SHA1, 200.000 rodadas, salt aleatório). A senha não fica em nenhum arquivo.
$SenhaDesinstalarSalt = 'EXyur+RUMrOrxPnsasbXtA=='
$SenhaDesinstalarHash = 'ZOkwH/ljig1klkxD9okfZVnPKDbBh9ZWOnyXKAKDNUE='
function Test-SenhaDesinstalar([string]$Senha) {
    # Senha colada costuma trazer espaço, fim de linha ou um caractere invisível (Ctrl+V no console grava o próprio código da tecla)
    $tentar = @($Senha); $limpa = ($Senha -replace '[\p{C}]', '').Trim(); if ($limpa.Length -ne $Senha.Length) { $tentar += $limpa }
    foreach ($s in $tentar) {
        if (-not $s) { continue }
        $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes -ArgumentList $s, ([Convert]::FromBase64String($SenhaDesinstalarSalt)), 200000
        $calc = $kdf.GetBytes(32)
        $kdf.Dispose()
        $esperado = [Convert]::FromBase64String($SenhaDesinstalarHash)
        $dif = 0
        for ($i = 0; $i -lt $esperado.Length; $i++) { $dif = $dif -bor ($calc[$i] -bxor $esperado[$i]) }
        if ($dif -eq 0) { return $true }
    }
    return $false
}
# Pergunta no console, até 5 vezes. Depois de um erro, dá para ver o que está sendo digitado.
function Confirm-SenhaDesinstalar {
    if ($SenhaPronta) { return (Test-SenhaDesinstalar (New-Object System.Net.NetworkCredential('', $SenhaPronta)).Password) }
    $ver = $false
    for ($t = 1; $t -le 5; $t++) {
        $seg = $null
        try {
            if ($t -gt 1 -and -not $ver) { $ver = ((Read-Host 'Mostrar a senha enquanto digita? [s/N]' -ErrorAction Stop).Trim() -in 's', 'sim') }
            if ($ver) { $txt = [string](Read-Host 'Senha para desinstalar (visível)' -ErrorAction Stop) }
            else {
                $seg = Read-Host 'Senha para desinstalar' -AsSecureString -ErrorAction Stop
                if (-not $seg) { return $false }
                $txt = (New-Object System.Net.NetworkCredential('', $seg)).Password
            }
        } catch { return $false }
        if (Test-SenhaDesinstalar $txt) { return $true }
        Write-Host "Senha incorreta (tentativa $t de 5). Confira Caps Lock e Num Lock. Para colar, use o botão direito do mouse." -ForegroundColor Red
        Start-Sleep -Seconds 2
    }
    return $false
}

# Módulo de correções (Mais Detect Protect): junto do script, na pasta irmã do zip, ou instalado
function Find-ProtectDir {
    $cands = @((Join-Path $Pasta 'protect'), (Join-Path (Split-Path -Parent $Pasta) 'mais-detect-protect'), (Join-Path $DirDados 'modulo\MaisDetect.Protect'))
    foreach ($c in $cands) {
        if ($c -and (Test-Path (Join-Path $c 'MaisDetect.Protect.psd1'))) { return $c }
    }
    return $null
}

# ---------------------------------------------------------------- Instalação
if ($Desinstalar) {
    if (-not (Confirm-SenhaDesinstalar)) {
        Write-Host 'Nada foi removido: a senha de desinstalação não foi confirmada.' -ForegroundColor Yellow
        Start-Sleep -Seconds 3
        exit 1
    }
    $protDir = Find-ProtectDir
    if ($protDir) {
        # Autoproteção primeiro, senão ela refaz o que for removido
        try { Import-Module (Join-Path $protDir 'MaisDetect.Protect.psd1') -Force -ErrorAction Stop; Disable-MDSelfGuard -Tudo }
        catch { Write-Host "Aviso: autoproteção não foi desligada: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    # Um painel aberto em janela reinstalaria a proteção sozinho
    $cfg.ProtecaoAutomatica = $false
    try { $cfg | ConvertTo-Json -Compress | Set-Content -Path $ArqConfig -Encoding UTF8 } catch {}
    if ($protDir) { try { Stop-MDTask $NomeTarefa; Unregister-MDTask $NomeTarefa } catch { Write-Host "Aviso: $($_.Exception.Message)" -ForegroundColor Yellow } }
    Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $NomeTarefa -Confirm:$false -ErrorAction SilentlyContinue
    Stop-PainelAntigo $cfg.Porta
    Stop-JanelaPainel
    foreach ($a in 'Mais Detect.url', 'Mais Detect.lnk') { Remove-Item (Join-Path $env:PUBLIC "Desktop\$a") -Force -ErrorAction SilentlyContinue }
    # Proteção automática: sem o Mais Detect não há painel para controlá-la, então sai junto
    # (tarefas, listas, iscas e IPs bloqueados). Correções e portas fechadas ficam como estão.
    if ($protDir) {
        try {
            $resProt = Uninstall-MDProtection -RemoverBloqueios -Confirm:$false -ErrorAction Stop
            Write-Host "Proteção automática removida ($($resProt.AcoesDesfeitas) ações desfeitas)." -ForegroundColor Green
            foreach ($e in @($resProt.Erros)) { Write-Host "  Erro: $e" -ForegroundColor Red }
        } catch { Write-Host "Não consegui remover a proteção automática: $($_.Exception.Message). Use Desinstalar-Protect-Emergencia.cmd." -ForegroundColor Yellow }
    }
    # Envio para o Mais Detect Central, se configurado nesta máquina
    if (Get-ScheduledTask -TaskName 'Mais Detect - Envio Central' -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName 'Mais Detect - Envio Central' -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $DirDados 'central-envio.json') -Force -ErrorAction SilentlyContinue
        Write-Host 'Envio para o Mais Detect Central removido.' -ForegroundColor Green
    }
    foreach ($n in 'soc-envio.json', 'soc-resumo.json', 'soc-agora.json', 'registros\soc-estado-envio.json') { Remove-Item -LiteralPath (Join-Path $DirDados $n) -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath (Join-Path $DirDados 'soc-ordens') -Recurse -Force -ErrorAction SilentlyContinue
    $instDir = Join-Path $env:ProgramFiles 'MaisDetect'
    if ((Test-Path -LiteralPath $instDir) -and ($Pasta -ne $instDir)) { Remove-Item -LiteralPath $instDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $instDir) { Write-Host "Sobraram arquivos em $instDir (nada mais roda deles). Pode apagar essa pasta." -ForegroundColor Yellow }
    Write-Host 'Mais Detect desinstalado. Os dados e o histórico continuam em' $DirDados -ForegroundColor Green
    Write-Host 'Correções aplicadas e portas fechadas pelo painel continuam valendo (desfaça pelo painel antes, se quiser).' -ForegroundColor DarkGray
    Start-Sleep -Seconds 5
    return
}
# Tudo o que aparece na janela da instalação fica gravado. Se der errado, a cópia vai para a Área de Trabalho e abre sozinha.
$ArqInstalacao = Join-Path $DirDados 'instalacao.log'
function Stop-Instalacao([bool]$Falhou) {
    try { Stop-Transcript -ErrorAction Stop | Out-Null } catch { }
    if (Get-Command Set-MDPanelPause -ErrorAction SilentlyContinue) { Set-MDPanelPause -Fim }
    if (-not $Falhou) { return }
    try {
        $txt = ''
        foreach ($a in 'instalacao.log', 'maisdetect.log', 'auto.log') {
            $c = Join-Path $DirDados $a
            if ([IO.File]::Exists($c)) { $txt += "===== $a`r`n" + ((Get-Content -LiteralPath $c -ErrorAction SilentlyContinue | Select-Object -Last 200) -join "`r`n") + "`r`n`r`n" }
        }
        $erroTxt = Join-Path ([Environment]::GetFolderPath('Desktop')) 'MaisDetect-erro.txt'
        [IO.File]::WriteAllText($erroTxt, $txt, (New-Object Text.UTF8Encoding($true)))
        Write-Host "Gravei os detalhes em $erroTxt. Mande esse arquivo." -ForegroundColor Yellow
        if (-not $SemNavegador) { Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$erroTxt`"" }
    } catch { Write-Host "Não consegui gravar o arquivo de erro: $($_.Exception.Message)" -ForegroundColor Yellow }
}

function Save-Resultado([int]$Codigo, [string]$Mensagem) {
    if (-not $Resultado) { return }
    try { [IO.File]::WriteAllText($Resultado, (ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ Codigo = $Codigo; Mensagem = $Mensagem; Versao = $VersaoAgente })), (New-Object Text.UTF8Encoding($false))) } catch { }
}

function Get-ModuloDesligado($Politica, $Config) {
    # Módulos que alguém desligou nesta máquina. Atualizar mantém a escolha, por isso o instalador pergunta.
    $l = @()
    if ($Politica) {
        if ($Politica.ListasAmeacas -and $Politica.ListasAmeacas.Ativo -eq $false) { $l += 'Listas de IPs atacantes' }
        if ($Politica.Ransomware -and $Politica.Ransomware.Ativo -eq $false) { $l += 'Vigia de ransomware' }
        if ($Politica.Mineracao -and $Politica.Mineracao.Ativo -eq $false) { $l += 'Vigia de mineração' }
        if ($Politica.BloqueioPausado -eq $true) { $l += 'Bloqueio de IPs (parado)' }
    }
    if ($Config.ProtecaoAutomatica -ne $true) { $l += 'Proteção automática' }
    return , $l
}

function Enable-TodosModulos($Config) {
    # Liga tudo e mantém o resto: redes liberadas, limites, estágio das regras e listas escolhidas.
    $arqPol = Join-Path $DirDados 'policy.json'
    if (Test-Path -LiteralPath $arqPol) {
        if ((Import-MDPolicy).BloqueioPausado -eq $true) { Start-MDBlocking -Confirm:$false -ErrorAction Stop | Out-Null }
        $p = Import-MDPolicy
        foreach ($g in 'ListasAmeacas', 'Ransomware', 'Mineracao') { $p.$g.Ativo = $true }
        $tmpPol = Join-Path $DirDados 'politica-ligar.json'
        try { $p | ConvertTo-Json -Compress -Depth 8 | Set-Content -LiteralPath $tmpPol -Encoding UTF8 -ErrorAction Stop; Install-MDPolicy -Path $tmpPol -Confirm:$false -ErrorAction Stop }
        finally { Remove-Item -LiteralPath $tmpPol -Force -ErrorAction SilentlyContinue }
    }
    $Config.ProtecaoAutomatica = $true
    $Config | ConvertTo-Json -Compress | Set-Content -Path $ArqConfig -Encoding UTF8
    # O serviço refaz a proteção ao iniciar, mesmo que a versão seja a mesma.
    [IO.File]::WriteAllText((Join-Path $DirDados 'refazer-protecao.txt'), (Get-Date).ToString('o'))
}

if ($Instalar) {
    try { Start-Transcript -Path $ArqInstalacao -Force -ErrorAction Stop | Out-Null } catch { }
    Write-Host "Instalando o Mais Detect $VersaoAgente. Não feche esta janela." -ForegroundColor Cyan
    Write-Host "Windows $([Environment]::OSVersion.Version), PowerShell $($PSVersionTable.PSVersion), pasta $Pasta" -ForegroundColor DarkGray
    $destDir = Join-Path $env:ProgramFiles 'MaisDetect'
    if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    $dest = Join-Path $destDir 'MaisDetect.ps1'
    # O vigia religa o motor que para: avisa que desta vez é de propósito
    $protPausa = Find-ProtectDir
    if ($protPausa) { try { Import-Module (Join-Path $protPausa 'MaisDetect.Protect.psd1') -Force -ErrorAction Stop; Set-MDPanelPause } catch { } }
    # Para a versão que estiver rodando (tarefa e janelas abertas), senão ela segura a porta e o painel antigo continua aparecendo
    Stop-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
    Stop-PainelAntigo $cfg.Porta
    # Instalação silenciosa não abre janela nenhuma: lá a que está aberta fica, e avisa que há versão nova
    if (-not $SemNavegador) { Stop-JanelaPainel }
    Start-Sleep -Seconds 2
    # Autoproteção: guarda primeiro a versão nova, para os vigias que já rodam aqui não devolverem a antiga
    $protNovo = Find-ProtectDir
    if ($protNovo) {
        try {
            Import-Module (Join-Path $protNovo 'MaisDetect.Protect.psd1') -Force -ErrorAction Stop
            $vigiar = @(, @($Script, $dest))
            foreach ($n in 'Ligar-SOC.ps1', 'MaisDetect.Rede.ps1', 'MaisDetect.Limpeza.ps1', 'MaisDetect.Implantacao.ps1', 'implantacao\Instalar-Remoto.ps1', 'MaisDetect.Janela.ps1', 'janela\Janela.cs', 'janela\Janela.Telas.cs', 'janela\Janela.Protecao.cs', 'janela\Janela.Regras.cs', 'janela\Janela.Pdf.cs', 'janela\Janela.Implantacao.cs', 'janela\logo.jpg', 'janela\maisdetect.ico') { $vigiar += , @((Join-Path $Pasta $n), (Join-Path $destDir $n)) }
            foreach ($n in 'MaisDetect.Protect.psd1', 'MaisDetect.Protect.psm1') { $vigiar += , @((Join-Path $protNovo $n), (Join-Path (Join-Path $destDir 'protect') $n)) }
            Save-MDGuardFile -Grupo 'painel' -Arquivos $vigiar
        } catch { Write-Host "Aviso: autoproteção dos arquivos não foi ligada: $($_.Exception.Message)" -ForegroundColor Yellow }
        # Instalação por cima com módulo desligado
        try {
            $polAtual = $null
            if (Test-Path -LiteralPath (Join-Path $DirDados 'policy.json')) { $polAtual = Import-MDPolicy }
            $desl = Get-ModuloDesligado $polAtual $cfg
            if ($desl.Count -gt 0) {
                Write-Host "Módulos desligados nesta máquina: $($desl -join ', ')." -ForegroundColor Yellow
                $ligar = [bool]$LigarModulos
                if (-not $ligar -and -not $SemNavegador) {
                    try { $ligar = (Read-Host 'Ligar todos os módulos? As redes liberadas e a configuração continuam iguais. (S/N)').Trim() -match '^(?i)(s|sim|y|yes)$' } catch { $ligar = $false }
                }
                if ($ligar) { Enable-TodosModulos $cfg; Write-Host 'Módulos ligados.' -ForegroundColor Green }
                else { Write-Host 'Continuam desligados. Para ligar depois, use as abas Proteção e Bloqueio.' }
            }
        } catch { Write-Host "Aviso: não consegui ligar os módulos: $($_.Exception.Message). Ligue pelas abas Proteção e Bloqueio." -ForegroundColor Yellow }
    }
    if ($Script -ne $dest) { Copy-Item -LiteralPath $Script -Destination $dest -Force }
    $redeOrig = Join-Path $Pasta 'MaisDetect.Rede.ps1'
    if ((Test-Path -LiteralPath $redeOrig) -and ($Pasta -ne $destDir)) { Copy-Item -LiteralPath $redeOrig -Destination (Join-Path $destDir 'MaisDetect.Rede.ps1') -Force }
    $socOrig = Join-Path $Pasta 'Ligar-SOC.ps1'
    if ((Test-Path -LiteralPath $socOrig) -and ($Pasta -ne $destDir)) { Copy-Item -LiteralPath $socOrig -Destination (Join-Path $destDir 'Ligar-SOC.ps1') -Force }
    $implOrig = Join-Path $Pasta 'MaisDetect.Implantacao.ps1'
    if ((Test-Path -LiteralPath $implOrig) -and ($Pasta -ne $destDir)) {
        $implDir = Join-Path $destDir 'implantacao'
        if (-not (Test-Path -LiteralPath $implDir)) { New-Item -ItemType Directory -Path $implDir -Force | Out-Null }
        Copy-Item -LiteralPath $implOrig -Destination (Join-Path $destDir 'MaisDetect.Implantacao.ps1') -Force
        Copy-Item -Path (Join-Path (Join-Path $Pasta 'implantacao') '*') -Destination $implDir -Recurse -Force
    }
    $limpOrig = Join-Path $Pasta 'MaisDetect.Limpeza.ps1'
    if ((Test-Path -LiteralPath $limpOrig) -and ($Pasta -ne $destDir)) {
        Copy-Item -LiteralPath $limpOrig -Destination (Join-Path $destDir 'MaisDetect.Limpeza.ps1') -Force
        $limpDirOrig = Join-Path $Pasta 'limpeza'
        $limpDirDest = Join-Path $destDir 'limpeza'
        if (Test-Path -LiteralPath $limpDirOrig) {
            if (-not (Test-Path -LiteralPath $limpDirDest)) { New-Item -ItemType Directory -Path $limpDirDest -Force | Out-Null }
            try { Copy-Item -Path (Join-Path $limpDirOrig '*') -Destination $limpDirDest -Recurse -Force -ErrorAction Stop }
            catch { Write-Host "Aviso: a aba Limpeza pode não funcionar. Não consegui copiar tudo: $($_.Exception.Message). O antivírus pode ter bloqueado." -ForegroundColor Yellow }
        }
    }
    # Janela própria do painel. Compila agora, para abrir rápido depois; se não der, ela compila ao abrir.
    $janOrig = Join-Path $Pasta 'MaisDetect.Janela.ps1'
    $janDest = Join-Path $destDir 'MaisDetect.Janela.ps1'
    if (Test-Path -LiteralPath $janOrig) {
        try {
            if ($Pasta -ne $destDir) {
                $janDirDest = Join-Path $destDir 'janela'
                if (-not (Test-Path -LiteralPath $janDirDest)) { New-Item -ItemType Directory -Path $janDirDest -Force -ErrorAction Stop | Out-Null }
                Copy-Item -Path (Join-Path (Join-Path $Pasta 'janela') '*') -Destination $janDirDest -Recurse -Force -Exclude '*.dll' -ErrorAction Stop
                Copy-Item -LiteralPath $janOrig -Destination $janDest -Force -ErrorAction Stop
            }
            Write-Host 'Preparando a janela do painel...'
            $saida = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $janDest -Compilar 2>&1)
            if ($LASTEXITCODE -ne 0) { Write-Host "Aviso: a janela não ficou pronta agora e será montada ao abrir. $($saida -join ' ')" -ForegroundColor Yellow }
        } catch { Write-Host "Aviso: a janela própria pode não abrir (o painel no navegador continua valendo): $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    # Os programas com nome próprio saíram: onde o Windows ou o antivírus os barra, nada abre. Tudo roda pelo powershell.exe.
    foreach ($f in @(Get-ChildItem -Path (Join-Path $destDir 'programa') -Filter 'MaisDetect*' -ErrorAction SilentlyContinue)) {
        try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop } catch { try { [IO.File]::Move($f.FullName, "$($f.FullName).$([Guid]::NewGuid().ToString('N')).velho") } catch { } }
    }
    $protOrig = Find-ProtectDir
    $protDest = Join-Path $destDir 'protect'
    if ($protOrig -and ($protOrig -ne $protDest)) {
        if (-not (Test-Path $protDest)) { New-Item -ItemType Directory -Path $protDest -Force | Out-Null }
        Copy-Item -Path (Join-Path $protOrig '*') -Destination $protDest -Recurse -Force
    }
    # Confere a cópia: antivírus ou arquivo preso pode deixar a versão velha no lugar, sem aviso
    $conferir = @(, @($Script, $dest))
    if ($protOrig) { $conferir += , @((Join-Path $protOrig 'MaisDetect.Protect.psm1'), (Join-Path $protDest 'MaisDetect.Protect.psm1')) }
    foreach ($par in $conferir) {
        if ($par[0] -eq $par[1] -or -not [IO.File]::Exists($par[0])) { continue }
        if (-not [IO.File]::Exists($par[1]) -or [IO.File]::ReadAllText($par[0]) -cne [IO.File]::ReadAllText($par[1])) {
            Write-Host "Não consegui gravar a versão nova em $($par[1]). Um antivírus pode estar bloqueando. Nada foi instalado." -ForegroundColor Red
            Stop-Instalacao $true
            Save-Resultado 20 'O antivírus bloqueou um arquivo. Crie a exclusão e tente de novo.'
            if (-not $SemNavegador) { Read-Host 'Tecle Enter para sair' | Out-Null }
            return
        }
    }
    # O Windows pode ter religado a versão antiga durante a cópia: fecha de novo. Daqui em diante só existe a nova.
    Stop-PainelAntigo $cfg.Porta
    Write-Host "Versão $VersaoAgente copiada."
    # Registro para iniciar com o Windows: Agendador ou, se ele não funcionar nesta máquina, o serviço de reserva.
    $argsTarefa = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$dest`" -Servico"
    $registro = ''
    $temReserva = $false
    $psdInst = Join-Path $protDest 'MaisDetect.Protect.psd1'
    try {
        if (Test-Path -LiteralPath $psdInst) {
            Import-Module $psdInst -Force -ErrorAction Stop
            $temReserva = $true
            [void](Test-MDProgram -Novo)   # sem os programas, deixa marcado: tudo pelo powershell.exe
            Stop-MDTask $NomeTarefa
            $registro = Register-MDTask -Nome $NomeTarefa -Argumentos $argsTarefa -AoLigar -Minutos 5 -Descricao 'Monitor de vulnerabilidades Mais Detect'
            Start-MDTask $NomeTarefa
        } else {
            $acao = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argsTarefa -ErrorAction Stop
            $gatilho = New-ScheduledTaskTrigger -AtStartup -ErrorAction Stop
            $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest -ErrorAction Stop
            $config = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ErrorAction Stop
            Register-ScheduledTask -TaskName $NomeTarefa -Action $acao -Trigger $gatilho -Principal $principal -Settings $config -Description 'Monitor de vulnerabilidades Mais Detect' -Force -ErrorAction Stop | Out-Null
            $registro = 'Agendador'
            Start-ScheduledTask -TaskName $NomeTarefa -ErrorAction Stop
        }
    } catch { Write-Host "Aviso: $($_.Exception.Message)" -ForegroundColor Yellow }
    $atalho = New-AtalhoPainel $janDest $Url

    # Só diz que está pronto depois que o painel responder
    Write-Host 'Iniciando o painel (pode levar até um minuto)...'
    $abriu = $false
    if ($registro) { $abriu = Wait-Painel $Url 60 $VersaoAgente }
    if (-not $abriu -and $temReserva -and $registro -eq 'Agendador') {
        Write-Host 'O Agendador de Tarefas não iniciou o Mais Detect. Tentando o serviço de reserva...' -ForegroundColor Yellow
        try {
            $registro = Register-MDTask -Nome $NomeTarefa -Argumentos $argsTarefa -AoLigar -Minutos 0 -SoServico
            Start-MDTask $NomeTarefa
            $abriu = Wait-Painel $Url 60 $VersaoAgente
        } catch { Write-Host "Aviso: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    $soAgora = $false
    if (-not $abriu) {
        Start-Process -FilePath 'powershell.exe' -ArgumentList $argsTarefa -WindowStyle Hidden
        $abriu = Wait-Painel $Url 60 $VersaoAgente
        $soAgora = $abriu
    }
    if (-not $abriu) {
        if (Test-Painel $Url) { Write-Host "A versão $VersaoAgente foi copiada, mas um Mais Detect antigo continua aberto e não fechou. Reinicie o Windows: a versão nova abre sozinha." -ForegroundColor Red }
        else { Write-Host "O Mais Detect foi copiado, mas o painel não respondeu em $Url." -ForegroundColor Red }
        Write-Host "Veja o motivo em $(Join-Path $DirDados 'maisdetect.log') e $(Join-Path $DirDados 'auto.log')."
        Stop-Instalacao $true
        Save-Resultado 21 'Os arquivos foram copiados, mas o Mais Detect não respondeu. Reiniciar a máquina costuma resolver.'
        if (-not $SemNavegador) { Read-Host 'Tecle Enter para sair' | Out-Null }
        return
    }
    Save-Resultado 0 'Instalado.'
    Write-Host "Mais Detect $VersaoAgente instalado para o cliente '$($cfg.Cliente)'. Painel: $Url (atalho na Área de Trabalho)." -ForegroundColor Green
    if ($soAgora) { Write-Host 'ATENÇÃO: ele está rodando agora, mas não vai iniciar sozinho quando o Windows reiniciar. O motivo está nos avisos acima.' -ForegroundColor Yellow }
    elseif ($registro -eq 'Servico') { Write-Host 'O Agendador de Tarefas desta máquina não funcionou: ele vai iniciar com o Windows pelo serviço "Mais Detect Reserva".' }
    else { Write-Host 'Ele roda em segundo plano sempre que o Windows inicia.' }
    if (-not $SemNavegador) {
        Write-Host 'Abrindo o painel...'
        $abriuNav = Open-Painel $Url -Conferir -Atalho $atalho
        if ($abriuNav) { Write-Host 'Painel aberto. Pode fechar esta janela.' -ForegroundColor Green }
        else {
            Write-Host 'O Mais Detect está instalado e funcionando, mas nem a janela própria nem um navegador abriu o painel.' -ForegroundColor Red
            if (@(Get-NavegadorPainel).Count -eq 0) { Write-Host 'Não encontrei Chrome, Edge nem Firefox nesta máquina. Instale um deles (Server 2012: Chrome 109 ou Firefox ESR 115).' -ForegroundColor Yellow }
            Write-Host "Abra o navegador e digite este endereço: $Url" -ForegroundColor Yellow
        }
        Stop-Instalacao (-not $abriuNav)
        Read-Host 'Tecle Enter para sair' | Out-Null
    } else { Stop-Instalacao $false }
    return
}

# ---------------------------------------------------------------- Alertas (e-mail, Telegram, WhatsApp)
# Usadas pelo motor (envio a cada verificação) e pelo painel (configurar e testar).
$FuncoesAlerta = {
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
$script:CamposSecretos = @('Email.Senha', 'Telegram.Token', 'WhatsApp.ApiKey', 'WhatsApp.Url')
$script:AlertasPadraoJson = '{"Ativo":false,"SilencioMinutos":60,"Tipos":{"ForcaBruta":true,"Administrador":true,"Defender":true,"Ransomware":true,"Mineracao":true,"Recursos":true,"Regras":true,"Criticos":true,"Alertas":false},"Recursos":{"Cpu":90,"Ram":90,"Minutos":5},"Email":{"Ativo":false,"Servidor":"","Porta":587,"Ssl":true,"Usuario":"","Senha":"","De":"","Para":""},"Telegram":{"Ativo":false,"Token":"","ChatId":""},"WhatsApp":{"Ativo":false,"Modo":"callmebot","Telefone":"","ApiKey":"","Url":""}}'

# Segredos cifrados com DPAPI da máquina: só esta máquina consegue ler
function Protect-MDSegredo([string]$Texto) {
    if (-not $Texto -or $Texto.StartsWith('dpapi:')) { return $Texto }
    $b = [Text.Encoding]::UTF8.GetBytes($Texto)
    $c = [Security.Cryptography.ProtectedData]::Protect($b, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    return ('dpapi:' + [Convert]::ToBase64String($c))
}
function Unprotect-MDSegredo([string]$Texto) {
    if (-not $Texto) { return '' }
    if (-not $Texto.StartsWith('dpapi:')) { return $Texto }
    try {
        $c = [Convert]::FromBase64String($Texto.Substring(6))
        $b = [Security.Cryptography.ProtectedData]::Unprotect($c, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
        return [Text.Encoding]::UTF8.GetString($b)
    } catch { return '' }
}
function Get-CampoAlerta($cfg, [string]$caminho) { $a = $caminho.Split('.'); return $cfg.($a[0]).($a[1]) }
function Set-CampoAlerta($cfg, [string]$caminho, $valor) { $a = $caminho.Split('.'); $cfg.($a[0]).($a[1]) = $valor }

# Copia de $novo para $base só as chaves conhecidas (dois níveis)
function Merge-ConfigAlertas($base, $novo) {
    if ($null -eq $novo) { return $base }
    foreach ($p in @($base.PSObject.Properties)) {
        $n = $novo.PSObject.Properties[$p.Name]
        if ($null -eq $n) { continue }
        if ($p.Value -is [System.Management.Automation.PSCustomObject]) {
            if ($null -eq $n.Value) { continue }
            foreach ($q in @($p.Value.PSObject.Properties)) {
                $nq = $n.Value.PSObject.Properties[$q.Name]
                if ($null -ne $nq) { $p.Value.($q.Name) = $nq.Value }
            }
        } else { $base.($p.Name) = $n.Value }
    }
    return $base
}
function Read-ConfigAlertas([string]$arq) {
    $c = $script:AlertasPadraoJson | ConvertFrom-Json
    if ($arq -and (Test-Path -LiteralPath $arq)) {
        try {
            $lido = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
            $c = Merge-ConfigAlertas $c $lido
        } catch {}
    }
    return $c
}

function Enable-MDTls {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
}
function Get-TrechoMD([string]$t, [int]$n) { if ($t.Length -gt $n) { return $t.Substring(0, $n) } return $t }

function Send-AlertaEmail($c, [string]$assunto, [string]$texto) {
    $e = $c.Email
    if (-not "$($e.Servidor)" -or -not "$($e.Para)") { throw 'Preencha o servidor SMTP e o destinatário.' }
    $de = "$($e.De)"
    if (-not $de) { $de = "$($e.Usuario)" }
    if (-not $de) { throw 'Preencha o remetente.' }
    Enable-MDTls
    $msg = New-Object System.Net.Mail.MailMessage
    $msg.From = New-Object System.Net.Mail.MailAddress($de)
    foreach ($d in ("$($e.Para)" -split '[;,\s]+')) { if ($d) { $msg.To.Add($d) } }
    $msg.Subject = $assunto
    $msg.Body = $texto
    $msg.BodyEncoding = [Text.Encoding]::UTF8
    $msg.SubjectEncoding = [Text.Encoding]::UTF8
    $smtp = New-Object System.Net.Mail.SmtpClient("$($e.Servidor)", [int]$e.Porta)
    $smtp.EnableSsl = ($e.Ssl -eq $true)
    $smtp.Timeout = 20000
    if ("$($e.Usuario)") {
        $senha = Unprotect-MDSegredo "$($e.Senha)"
        $smtp.Credentials = New-Object System.Net.NetworkCredential("$($e.Usuario)", $senha)
    }
    try { $smtp.Send($msg) } finally { $msg.Dispose(); $smtp.Dispose() }
}

function Send-AlertaTelegram($c, [string]$texto) {
    $t = $c.Telegram
    $token = Unprotect-MDSegredo "$($t.Token)"
    if (-not $token -or -not "$($t.ChatId)") { throw 'Preencha o token do bot e o chat ID.' }
    Enable-MDTls
    $o = New-Object PSObject
    $o | Add-Member NoteProperty chat_id "$($t.ChatId)"
    $o | Add-Member NoteProperty text (Get-TrechoMD $texto 4000)
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject $o))
    Invoke-RestMethod -Uri "https://api.telegram.org/bot$token/sendMessage" -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8' -TimeoutSec 20 | Out-Null
}

function Send-AlertaWhatsApp($c, [string]$texto) {
    $w = $c.WhatsApp
    Enable-MDTls
    if ("$($w.Modo)" -eq 'webhook') {
        # Serviço próprio (Z-API, Evolution, Twilio via Make/n8n...): recebe um POST com JSON
        $url = Unprotect-MDSegredo "$($w.Url)"
        if ($url -notmatch '^https://') { throw 'Informe a URL (https://) do seu serviço de WhatsApp.' }
        $o = New-Object PSObject
        $o | Add-Member NoteProperty phone "$($w.Telefone)"
        $o | Add-Member NoteProperty message $texto
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject $o))
        Invoke-RestMethod -Uri $url -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8' -TimeoutSec 20 | Out-Null
    } else {
        # CallMeBot (gratuito, para o seu próprio número): https://www.callmebot.com
        $chave = Unprotect-MDSegredo "$($w.ApiKey)"
        $fone = "$($w.Telefone)" -replace '[^\d+]', ''
        if (-not $fone -or -not $chave) { throw 'Preencha o telefone com DDI (ex.: +5511999998888) e a apikey do CallMeBot.' }
        $u = 'https://api.callmebot.com/whatsapp.php?phone=' + [Uri]::EscapeDataString($fone) + '&text=' + [Uri]::EscapeDataString((Get-TrechoMD $texto 1500)) + '&apikey=' + [Uri]::EscapeDataString($chave)
        $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30
        $resp = "$($r.Content)"
        if ($resp -match 'APIKey is invalid|ERROR|Error') {
            $limpo = (($resp -replace '<[^>]+>', ' ') -replace '\s+', ' ').Trim()
            throw ('O CallMeBot recusou: ' + (Get-TrechoMD $limpo 200))
        }
    }
}

# Envia por todos os canais ativos; devolve um resultado por canal
function Send-Alerta($c, [string]$assunto, [string]$texto) {
    $res = New-Object System.Collections.Generic.List[object]
    foreach ($canal in @('Email', 'Telegram', 'WhatsApp')) {
        if ($c.$canal.Ativo -ne $true) { continue }
        $ok = $true
        $m = 'Enviado.'
        try {
            if ($canal -eq 'Email') { Send-AlertaEmail $c $assunto $texto }
            elseif ($canal -eq 'Telegram') { Send-AlertaTelegram $c ($assunto + "`n`n" + $texto) }
            else { Send-AlertaWhatsApp $c ($assunto + "`n`n" + $texto) }
        } catch {
            $ok = $false
            $m = "$($_.Exception.Message)"
            if ($_.Exception.InnerException) { $m += ' ' + $_.Exception.InnerException.Message }
        }
        $o = New-Object PSObject
        $o | Add-Member NoteProperty Canal $canal
        $o | Add-Member NoteProperty Ok $ok
        $o | Add-Member NoteProperty Mensagem $m
        $res.Add($o)
    }
    return $res.ToArray()
}

# Em que tipo de alerta um evento se encaixa ('' = nenhum)
function Get-CategoriaAlerta($e) {
    $tipo = "$($e.Tipo)"
    $msg = "$($e.Mensagem)"
    if ($tipo -eq 'Proteção: ransomware') { return 'Ransomware' }
    if ($tipo -eq 'Proteção: mineração') { return 'Mineracao' }
    if ($tipo -like 'Recursos: * no limite') { return 'Recursos' }
    if ($tipo -like 'Proteção: IP bloqueado*') { return 'ForcaBruta' }
    if ($tipo -like 'Possível força bruta*') { return 'ForcaBruta' }
    if ($msg -like 'Novo ADMINISTRADOR*') { return 'Administrador' }
    if ($tipo -like 'Regra *') { return 'Regras' }
    if ($tipo -eq 'Ameaça detectada' -or $tipo -eq 'Proteção em tempo real desligada') { return 'Defender' }
    if ($tipo -eq 'Novo problema' -and $msg -match 'tempo real|Defender|Assinaturas|adulteração') { return 'Defender' }
    if ("$($e.Status)" -eq 'Critico') { return 'Criticos' }
    if ("$($e.Status)" -eq 'Alerta') { return 'Alertas' }
    return ''
}
}

# ---------------------------------------------------------------- Falso positivo (lista Ignorados)
# Usadas pelo motor e pelo painel. Um achado ignorado volta sozinho se a situação mudar.
$FuncoesIgnorar = {
function Get-ChaveAchado([string]$Categoria, [string]$Item) {
    return "$Categoria|" + ($Item -replace '^Possível força bruta lenta:', 'Possível força bruta:')
}
# O que, dentro do achado, faz dele "a mesma situação". Números que mudam sozinhos (dias, espaço livre) não contam.
function Get-AssinaturaAchado($f) {
    $cat = "$($f.Categoria)"; $item = "$($f.Item)"; $det = "$($f.Detalhe)"
    if ($item -like 'Possível força bruta*') {
        $m = [regex]::Match($det, '^(\d+) senha')
        if ($m.Success) { return 'fb:' + $m.Groups[1].Value }
        return 'fb:0'
    }
    if ($item -eq 'Membros do grupo Administradores') { return 'lista:' + (@(($det -replace '^\d+:\s*', '') -split ',\s*' | Where-Object { $_ } | Sort-Object) -join '|') }
    if ($cat -eq 'Portas abertas') { return 'processo:' + [regex]::Match($det, '^Processo: (.*?)\. Endereços').Groups[1].Value }
    if ($cat -eq 'Atualizações' -or $cat -eq 'Desempenho' -or $cat -eq 'Discos' -or $item -eq 'Softwares desatualizados' -or $item -eq 'Windows Defender sem resposta') { return '' }
    return 'texto:' + ($det -replace '\d+', '#')
}
# Devolve o motivo para voltar a avisar, ou '' se continua a mesma situação
function Test-IgnoradoMudou($Reg, $f) {
    $peso = @{ OK = 0; Info = 0; Erro = 0; Alerta = 1; Critico = 2 }
    $antes = "$($Reg.Status)"; $agora = "$($f.Status)"
    if ([int]$peso[$agora] -gt [int]$peso[$antes]) { return 'passou de Alerta para Crítico' }
    $a = "$($Reg.Assinatura)"; $b = Get-AssinaturaAchado $f
    if ($a -eq $b) { return '' }
    if ($b -like 'fb:*') {
        $n1 = [int]$b.Substring(3)
        $n0 = 0; [void][int]::TryParse(($a -replace '^fb:', ''), [ref]$n0)
        if ($n1 -ge 50 -and $n1 -ge 3 * $n0) { return "as tentativas subiram de $n0 para $n1 por hora" }
        return ''
    }
    if ($b -like 'lista:*') {
        $ja = @(($a -replace '^lista:', '') -split '\|')
        $novos = @($b.Substring(6) -split '\|' | Where-Object { $_ -and $ja -notcontains $_ })
        if ($novos.Count -gt 0) { return "entrou no grupo: $($novos -join ', ')" }
        return ''
    }
    if ($b -like 'processo:*') { return "outro programa abriu a porta: $($b.Substring(9))" }
    return "a situação mudou: $($f.Detalhe)"
}
# Separa os achados. Só esconde Crítico e Alerta: o que está em ordem ou só informa continua na lista.
function Split-Achados($Achados, $Regs) {
    $mapa = @{}
    foreach ($r in @($Regs)) { if ($r) { $mapa[(Get-ChaveAchado $r.Categoria $r.Item)] = $r } }
    $vis = New-Object System.Collections.ArrayList
    $ign = New-Object System.Collections.ArrayList
    $vol = New-Object System.Collections.ArrayList
    $chaves = @{}
    foreach ($f in @($Achados)) {
        if ($null -eq $f) { continue }
        $k = Get-ChaveAchado $f.Categoria $f.Item
        $r = $mapa[$k]
        if (-not $r -or ($f.Status -ne 'Critico' -and $f.Status -ne 'Alerta')) { [void]$vis.Add($f); continue }
        $porque = Test-IgnoradoMudou $r $f
        if ($porque) { [void]$vis.Add($f); [void]$vol.Add([pscustomobject]@{ Registro = $r; Achado = $f; Porque = $porque }); continue }
        $chaves[$k] = $f
        [void]$ign.Add($f)
    }
    return @{ Visiveis = $vis.ToArray(); Ignorados = $ign.ToArray(); Voltaram = $vol.ToArray(); Chaves = $chaves }
}
# Lista da tela: os registros com a situação de agora
function Get-ListaIgnorados($Regs, $Chaves) {
    $l = New-Object System.Collections.ArrayList
    foreach ($r in @($Regs)) {
        if (-not $r) { continue }
        $o = New-Object PSObject
        foreach ($k in 'Id', 'Categoria', 'Item', 'Status', 'Detalhe', 'Motivo', 'Em') { $o | Add-Member NoteProperty $k "$($r.$k)" }
        $f = $Chaves[(Get-ChaveAchado $r.Categoria $r.Item)]
        $o | Add-Member NoteProperty Presente ([bool]$f)
        if ($f) { $o.Status = "$($f.Status)"; $o.Detalhe = "$($f.Detalhe)" }
        [void]$l.Add($o)
    }
    return , $l.ToArray()
}
function Read-Ignorados([string]$Arq) {
    if (-not (Test-Path -LiteralPath $Arq)) { return @() }
    try { $x = [IO.File]::ReadAllText($Arq) | ConvertFrom-Json; return @(@($x.Itens) | Where-Object { $_ -and $_.Item }) } catch { return @() }
}
# Troca a lista inteira, no arquivo e na memória. Quem chama já está com a trava.
function Set-Ignorados($Sync, [string]$Arq, $Regs) {
    $itens = [object[]]@(@($Regs) | Where-Object { $_ })
    $txt = ConvertTo-Json -Compress -Depth 4 -InputObject ([pscustomobject]@{ Itens = $itens })
    $tmp = "$Arq.tmp"
    [IO.File]::WriteAllText($tmp, $txt, (New-Object Text.UTF8Encoding($false)))
    if ([IO.File]::Exists($Arq)) { [IO.File]::Replace($tmp, $Arq, [Management.Automation.Language.NullString]::Value) } else { [IO.File]::Move($tmp, $Arq) }
    $Sync.Ignorados = $itens
}
}

. $FuncoesAlerta
. $FuncoesIgnorar
# Configuração de alertas por cliente: um alertas.json ao lado do script é importado na primeira vez.
# Segredos escritos em texto puro (ex.: arquivo distribuído por RMM) são cifrados ao iniciar.
try {
    $arqAlertasPasta = Join-Path $Pasta 'alertas.json'
    if (-not (Test-Path $ArqAlertas) -and (Test-Path $arqAlertasPasta)) { Copy-Item -LiteralPath $arqAlertasPasta -Destination $ArqAlertas -Force }
    if (Test-Path $ArqAlertas) {
        $cfgAl = Read-ConfigAlertas $ArqAlertas
        $precisaCifrar = $false
        foreach ($campo in $script:CamposSecretos) {
            $v = "$(Get-CampoAlerta $cfgAl $campo)"
            if ($v -and -not $v.StartsWith('dpapi:')) { $precisaCifrar = $true }
        }
        if ($precisaCifrar) {
            foreach ($campo in $script:CamposSecretos) { Set-CampoAlerta $cfgAl $campo (Protect-MDSegredo "$(Get-CampoAlerta $cfgAl $campo)") }
            [IO.File]::WriteAllText($ArqAlertas, (ConvertTo-Json -Compress -InputObject $cfgAl -Depth 4), (New-Object Text.UTF8Encoding($false)))
            try { & icacls.exe $ArqAlertas /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' 2>&1 | Out-Null } catch {}
        }
    }
} catch { Write-Host "Configuração de alertas: $($_.Exception.Message)" -ForegroundColor Yellow }

# ---------------------------------------------------------------- CPU e memória no limite
# Um vigia leve, em thread própria, mede a cada 30 s. A CPU sai do tempo ocioso do Windows entre duas medidas
# (Win32_Process 0), sem contador de desempenho nem compilação: igual em qualquer Windows e idioma.
$FuncoesRecursos = {
function New-EstadoRecursos {
    return @{ Ocioso = $null; Relogio = $null; Nucleos = 0; Procs = $null; ProcsRelogio = $null
        Amostras = (New-Object System.Collections.ArrayList); Horas = @{}; CpuAlta = $false; RamAlta = $false; CpuDesde = ''; RamDesde = '' }
}

# Limites válidos, mesmo com arquivo de configuração incompleto ou errado
function Get-LimitesRecursos($c) {
    $l = @{ Cpu = 90; Ram = 90; Minutos = 5 }
    foreach ($k in @('Cpu', 'Ram', 'Minutos')) {
        $v = 0
        try { $v = [int]$c.Recursos.$k } catch { $v = 0 }
        $min = 50; $max = 99
        if ($k -eq 'Minutos') { $min = 2; $max = 60 }
        if ($v -ge $min -and $v -le $max) { $l[$k] = $v }
    }
    return $l
}

# Uso de CPU (%) entre duas leituras do tempo ocioso (em unidades de 100 ns, soma de todos os núcleos)
function Get-UsoCpu([double]$ociosoAntes, [double]$ociosoAgora, [double]$segundos, [int]$nucleos) {
    if ($segundos -le 0 -or $nucleos -le 0) { return $null }
    $livre = 100.0 * ($ociosoAgora - $ociosoAntes) / 1e7 / ($segundos * $nucleos)
    if ($livre -lt -5) { return $null }
    return [math]::Round([math]::Max(0, [math]::Min(100, 100 - $livre)), 1)
}

# Lê o Windows. Devolve $null se ainda não dá para calcular (primeira leitura, máquina voltando da suspensão).
function Read-AmostraRecursos($est, $lim) {
    if ($est.Nucleos -le 0) {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -Property NumberOfLogicalProcessors -OperationTimeoutSec 30 -ErrorAction Stop
        $est.Nucleos = [int]$cs.NumberOfLogicalProcessors
        if ($est.Nucleos -le 0) { $est.Nucleos = [Environment]::ProcessorCount }
    }
    $oc = Get-CimInstance -Query 'SELECT Handle, KernelModeTime FROM Win32_Process WHERE ProcessId = 0' -OperationTimeoutSec 30 -ErrorAction Stop | Select-Object -First 1
    $agora = [Diagnostics.Stopwatch]::GetTimestamp() / [double][Diagnostics.Stopwatch]::Frequency
    $ocioso = 0.0
    if ($oc) { $ocioso = [double]$oc.KernelModeTime }
    $antes = $est.Ocioso
    $relAntes = $est.Relogio
    $est.Ocioso = $ocioso
    $est.Relogio = $agora
    if ($null -eq $relAntes) { return $null }
    $seg = $agora - $relAntes
    # Intervalo grande demais: a máquina dormiu ou ficou pausada, e o tempo parado pareceria CPU cheia
    if ($seg -gt 180) { return $null }
    $cpu = $null
    if ($ocioso -gt 0) { $cpu = Get-UsoCpu $antes $ocioso $seg $est.Nucleos }
    else {
        $m = Get-CimInstance -ClassName Win32_Processor -Property LoadPercentage -OperationTimeoutSec 30 -ErrorAction Stop | Measure-Object -Property LoadPercentage -Average
        if ($null -ne $m.Average) { $cpu = [math]::Round([double]$m.Average, 1) }
    }
    $so = Get-CimInstance -ClassName Win32_OperatingSystem -Property TotalVisibleMemorySize, FreePhysicalMemory -OperationTimeoutSec 30 -ErrorAction Stop
    $total = [double]$so.TotalVisibleMemorySize
    if ($null -eq $cpu -or $total -le 0) { return $null }
    $livre = [double]$so.FreePhysicalMemory
    $am = @{ Fim = (Get-Date); Segundos = $seg; Cpu = $cpu; Ram = [math]::Round(100 * ($total - $livre) / $total, 1)
        LivreGB = [math]::Round($livre / 1MB, 1); TotalGB = [math]::Round($total / 1MB, 1); TopCpu = @{}; TopRam = @{} }

    # Quem está usando: só lista os programas quando há aperto, para não gastar CPU à toa
    if ($am.Cpu -ge $lim.Cpu -or $am.Ram -ge $lim.Ram) {
        try {
            $atual = @{}
            $lista = @(Get-CimInstance -Query 'SELECT Handle, ProcessId, Name, KernelModeTime, UserModeTime, WorkingSetSize FROM Win32_Process' -OperationTimeoutSec 30 -ErrorAction Stop)
            $relP = [Diagnostics.Stopwatch]::GetTimestamp() / [double][Diagnostics.Stopwatch]::Frequency
            $segP = 0.0
            if ($null -ne $est.ProcsRelogio) { $segP = $relP - $est.ProcsRelogio }
            foreach ($p in $lista) {
                if ([int64]$p.ProcessId -eq 0) { continue }
                $nome = "$($p.Name)"
                $chave = "$($p.ProcessId)|$nome"
                $tempo = [double]$p.KernelModeTime + [double]$p.UserModeTime
                $atual[$chave] = $tempo
                $am.TopRam[$nome] = [double]$am.TopRam[$nome] + [double]$p.WorkingSetSize / 1GB
                if ($segP -gt 0 -and $segP -le 180 -and $est.Procs.ContainsKey($chave)) {
                    $d = $tempo - $est.Procs[$chave]
                    if ($d -gt 0) { $am.TopCpu[$nome] = [double]$am.TopCpu[$nome] + 100.0 * $d / 1e7 / ($segP * $est.Nucleos) }
                }
            }
            $est.Procs = $atual
            $est.ProcsRelogio = $relP
        } catch {}
    } else { $est.Procs = $null; $est.ProcsRelogio = $null }
    return $am
}

# Os 3 programas que mais usam, ex.: "chrome.exe 45%, sqlservr.exe 30%"
function Get-TextoTop($amostras, [string]$campo) {
    $soma = @{}; $n = 0
    foreach ($a in $amostras) {
        if ($a[$campo].Count -eq 0) { continue }
        $n++
        foreach ($k in $a[$campo].Keys) { $soma[$k] = [double]$soma[$k] + $a[$campo][$k] }
    }
    if ($n -eq 0) { return '' }
    $partes = @()
    foreach ($x in @($soma.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3)) {
        $v = $x.Value / $n
        if ($campo -eq 'TopCpu') { if ($v -ge 1) { $partes += ('{0} {1:N0}%' -f $x.Key, $v) } }
        elseif ($v -ge 0.1) { $partes += ('{0} {1:N1} GB' -f $x.Key, $v) }
    }
    return ($partes -join ', ')
}

# Junta a amostra, decide se passou do limite e devolve @{ Eventos; Resumo }.
# Entra em alerta quando a média dos últimos N minutos chega ao limite; só sai 5 pontos abaixo, para não ficar piscando.
function Add-AmostraRecursos($est, $am, $lim) {
    $eventos = @()
    $agora = $am.Fim
    [void]$est.Amostras.Add($am)
    $corte = $agora.AddMinutes(-1 * $lim.Minutos)
    while ($est.Amostras.Count -gt 1 -and $est.Amostras[0].Fim -le $corte) { $est.Amostras.RemoveAt(0) }
    $jan = @($est.Amostras.ToArray())
    $seg = 0.0; $sc = 0.0; $sr = 0.0
    foreach ($a in $jan) { $seg += $a.Segundos; $sc += $a.Cpu * $a.Segundos; $sr += $a.Ram * $a.Segundos }
    $mCpu = [math]::Round($sc / $seg, 0)
    $mRam = [math]::Round($sr / $seg, 0)
    # Só decide com a janela quase toda medida (logo ao ligar, a CPU cheia é normal)
    $cheia = $seg -ge (60 * $lim.Minutos * 0.9)
    $topCpu = Get-TextoTop $jan 'TopCpu'
    $topRam = Get-TextoTop @($am) 'TopRam'
    $detCpu = "Média de $mCpu% nos últimos $($lim.Minutos) min (limite $($lim.Cpu)%)."
    if ($topCpu) { $detCpu += " Quem mais usa: $topCpu." }
    $detRam = "Média de $mRam% nos últimos $($lim.Minutos) min (limite $($lim.Ram)%). Livre agora: {0:N1} de {1:N1} GB." -f $am.LivreGB, $am.TotalGB
    if ($topRam) { $detRam += " Quem mais usa: $topRam." }

    foreach ($q in @(@('Cpu', $mCpu, 'CPU', $detCpu), @('Ram', $mRam, 'memória', $detRam))) {
        $alta = $q[0] + 'Alta'
        $desde = $q[0] + 'Desde'
        if (-not $est[$alta] -and $cheia -and $q[1] -ge $lim[$q[0]]) {
            $est[$alta] = $true
            $est[$desde] = $agora.ToString('s')
            $eventos += [pscustomobject]@{ Data = $agora.ToString('s'); Status = 'Alerta'; Tipo = "Recursos: $($q[2]) no limite"; Mensagem = $q[3] }
        } elseif ($est[$alta] -and $cheia -and $q[1] -lt ($lim[$q[0]] - 5)) {
            $est[$alta] = $false
            $est[$desde] = ''
            $eventos += [pscustomobject]@{ Data = $agora.ToString('s'); Status = 'OK'; Tipo = "Recursos: $($q[2]) voltou ao normal"; Mensagem = "Média de $($q[1])% nos últimos $($lim.Minutos) min." }
        }
    }

    # Resumo das últimas 24 h, guardado por hora
    $hk = $agora.ToString('yyyy-MM-dd HH')
    if (-not $est.Horas.ContainsKey($hk)) { $est.Horas[$hk] = @{ Seg = 0.0; Cpu = 0.0; Ram = 0.0; MaxCpu = 0.0; MaxRam = 0.0; LimCpu = 0.0; LimRam = 0.0 } }
    $h = $est.Horas[$hk]
    $h.Seg += $am.Segundos; $h.Cpu += $am.Cpu * $am.Segundos; $h.Ram += $am.Ram * $am.Segundos
    if ($am.Cpu -gt $h.MaxCpu) { $h.MaxCpu = $am.Cpu }
    if ($am.Ram -gt $h.MaxRam) { $h.MaxRam = $am.Ram }
    if ($am.Cpu -ge $lim.Cpu) { $h.LimCpu += $am.Segundos }
    if ($am.Ram -ge $lim.Ram) { $h.LimRam += $am.Segundos }
    $velha = $agora.AddHours(-23).ToString('yyyy-MM-dd HH')
    foreach ($k in @($est.Horas.Keys)) { if ([string]::CompareOrdinal($k, $velha) -lt 0) { $est.Horas.Remove($k) } }
    $t = @{ Seg = 0.0; Cpu = 0.0; Ram = 0.0; MaxCpu = 0.0; MaxRam = 0.0; LimCpu = 0.0; LimRam = 0.0 }
    foreach ($x in $est.Horas.Values) {
        foreach ($k in @('Seg', 'Cpu', 'Ram', 'LimCpu', 'LimRam')) { $t[$k] += $x[$k] }
        if ($x.MaxCpu -gt $t.MaxCpu) { $t.MaxCpu = $x.MaxCpu }
        if ($x.MaxRam -gt $t.MaxRam) { $t.MaxRam = $x.MaxRam }
    }
    $resumo = [pscustomobject]@{
        Em = $agora.ToString('s'); Cpu = [int]$am.Cpu; Ram = [int]$am.Ram; LivreGB = $am.LivreGB; TotalGB = $am.TotalGB
        LimiteCpu = $lim.Cpu; LimiteRam = $lim.Ram; Minutos = $lim.Minutos
        CpuAlta = $est.CpuAlta; CpuDesde = $est.CpuDesde; CpuDetalhe = $detCpu
        RamAlta = $est.RamAlta; RamDesde = $est.RamDesde; RamDetalhe = $detRam
        Horas = [math]::Round($t.Seg / 3600, 1)
        CpuMedia = [int]($t.Cpu / $t.Seg); CpuMax = [int]$t.MaxCpu; CpuMinLimite = [int]($t.LimCpu / 60)
        RamMedia = [int]($t.Ram / $t.Seg); RamMax = [int]$t.MaxRam; RamMinLimite = [int]($t.LimRam / 60)
    }
    return @{ Eventos = $eventos; Resumo = $resumo }
}
}

$VigiaRecursos = {
param($sync, $opts)
. ([scriptblock]::Create($opts.FuncoesAlerta))
. ([scriptblock]::Create($opts.FuncoesRecursos))
$est = New-EstadoRecursos
$falhou = $false
while (-not $sync.Parar) {
    try {
        $lim = Get-LimitesRecursos (Read-ConfigAlertas $opts.ArqAlertas)
        $am = Read-AmostraRecursos $est $lim
        if ($am) {
            $res = Add-AmostraRecursos $est $am $lim
            $sync.Recursos = $res.Resumo
            # O envio ao SOC (Sentinela) aproveita esta medida, sem medir de novo
            if ([IO.File]::Exists((Join-Path $opts.DirDados 'soc-envio.json'))) {
                $ic = [Globalization.CultureInfo]::InvariantCulture
                try { [IO.File]::WriteAllText((Join-Path $opts.DirDados 'soc-agora.json'), ('{"Cpu":' + ([double]$am.Cpu).ToString($ic) + ',"Ram":' + ([double]$am.Ram).ToString($ic) + '}')) } catch {}
            }
            foreach ($e in $res.Eventos) { $sync.EventosExternos.Enqueue($e) }
        }
        $falhou = $false
    } catch {
        if (-not $falhou) { $sync.Log.Enqueue(('[{0}] [Erro] Medindo CPU e memória: {1}' -f (Get-Date -Format 'dd/MM HH:mm:ss'), $_.Exception.Message)) }
        $falhou = $true
    }
    for ($i = 0; $i -lt 30 -and -not $sync.Parar; $i++) { Start-Sleep -Seconds 1 }
}
}

# =================================================================== MOTOR
# Roda em uma thread separada para o painel continuar respondendo durante a verificação.
$Motor = {
param($sync, $opts)

$ErrorActionPreference = 'Continue'
$script:Cache = @{}
$script:AvisosFb = @{}
$script:ForcaBruta = @()
$EhAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$ArqLog = Join-Path $opts.DirDados 'maisdetect.log'

function Log([string]$msg) {
    $linha = '[{0}] {1}' -f (Get-Date -Format 'dd/MM HH:mm:ss'), $msg
    $sync.Log.Enqueue($linha)
    try {
        if ((Test-Path $ArqLog) -and (Get-Item $ArqLog).Length -gt 5MB) { Move-Item $ArqLog "$ArqLog.1" -Force }
        Add-Content -Path $ArqLog -Value $linha -Encoding UTF8
    } catch {}
}

# Alertas na hora (e-mail, Telegram, WhatsApp): um envio por verificação, juntando os eventos novos
. ([scriptblock]::Create($opts.FuncoesAlerta))
. ([scriptblock]::Create($opts.FuncoesIgnorar))
$script:AlertasEnviados = @{}
function Invoke-AlertasCiclo($novos) {
    $c = Read-ConfigAlertas $opts.ArqAlertas
    if ($c.Ativo -ne $true) { return }
    $agora = Get-Date
    $silencio = 60
    try { $silencio = [int]$c.SilencioMinutos } catch {}
    $linhas = New-Object System.Collections.Generic.List[string]
    $nCrit = 0
    foreach ($e in @($novos)) {
        if ($null -eq $e) { continue }
        $cat = Get-CategoriaAlerta $e
        if (-not $cat) { continue }
        if ($c.Tipos.$cat -ne $true) { continue }
        $quando = $agora
        try { if ($e.Data) { $quando = [datetime]$e.Data } } catch {}
        if (($agora - $quando).TotalMinutes -gt 60) { continue }   # não avisa coisa antiga (ex.: máquina estava desligada)
        $chave = "$($e.Tipo)|$($e.Mensagem)"
        if ($cat -eq 'Recursos') { $chave = "$($e.Tipo)" }   # a mensagem muda a cada vez (percentual e programas)
        if ($script:AlertasEnviados.ContainsKey($chave) -and (($agora - $script:AlertasEnviados[$chave]).TotalMinutes -lt $silencio)) { continue }
        $script:AlertasEnviados[$chave] = $agora
        $rot = "$($e.Status)"
        if ($rot -eq 'Critico') { $rot = 'CRÍTICO'; $nCrit++ }
        $linhas.Add(('[{0}] {1}: {2} ({3})' -f $rot, $e.Tipo, $e.Mensagem, $quando.ToString('dd/MM HH:mm')))
    }
    foreach ($k in @($script:AlertasEnviados.Keys)) { if (($agora - $script:AlertasEnviados[$k]).TotalHours -gt 24) { $script:AlertasEnviados.Remove($k) } }
    if ($linhas.Count -eq 0) { return }

    $assunto = 'Mais Detect: {0} em {1}, {2} alerta(s)' -f $opts.Cliente, $env:COMPUTERNAME, $linhas.Count
    if ($nCrit -gt 0) { $assunto = '[CRÍTICO] ' + $assunto }
    $mostrar = @($linhas | Select-Object -First 15)
    $texto = $mostrar -join "`n"
    if ($linhas.Count -gt 15) { $texto += "`n... e mais $($linhas.Count - 15). Veja o painel da máquina." }
    $texto += "`n`nCliente: $($opts.Cliente) | Máquina: $env:COMPUTERNAME"
    $res = @(Send-Alerta $c $assunto $texto)
    $partes = @()
    foreach ($r in $res) {
        if ($r.Ok) { $partes += "$($r.Canal): enviado" }
        else { $partes += "$($r.Canal): FALHOU ($($r.Mensagem))"; Log "[Erro] Alerta por $($r.Canal): $($r.Mensagem)" }
    }
    if ($partes.Count -gt 0) {
        $sync.AlertaUltimo = ('{0}: {1} alerta(s). {2}' -f (Get-Date -Format 'dd/MM HH:mm'), $linhas.Count, ($partes -join '; '))
        Log "Alertas: $($sync.AlertaUltimo)"
    }
}

function Add-Finding {
    param([string]$Categoria, [string]$Item, [string]$Status, [string]$Detalhe = '', [string]$Recomendacao = '')
    $script:Findings.Add([pscustomobject]@{ Categoria = $Categoria; Item = $Item; Status = $Status; Detalhe = $Detalhe; Recomendacao = $Recomendacao })
}

function Get-RegValue([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

# Comandos que nem todo Windows tem (Server 2012/2012 R2, edições Home, recursos não instalados).
function Test-Comando([string]$Nome) { return [bool](Get-Command -Name $Nome -ErrorAction SilentlyContinue) }

# BitLocker do disco do sistema: 'On', 'Off' ou $null (não disponível). Cmdlet, senão WMI (não depende do idioma).
function Get-BitLockerSistema {
    if (Test-Comando 'Get-BitLockerVolume') {
        try {
            $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
            if ($bl) { if ("$($bl.ProtectionStatus)" -eq 'On') { return 'On' } else { return 'Off' } }
        } catch { }
    }
    try {
        $v = Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume `
            -Filter "DriveLetter='$($env:SystemDrive)'" -OperationTimeoutSec 30 -ErrorAction Stop | Select-Object -First 1
        if ($v) { if ([int]$v.ProtectionStatus -eq 1) { return 'On' } else { return 'Off' } }
    } catch { }
    return $null
}

function Invoke-Check([string]$Nome, [scriptblock]$Bloco) {
    $sync.Etapa = $Nome
    try { & $Bloco }
    catch {
        Add-Finding $Nome 'Falha na verificação' 'Erro' $_.Exception.Message
        Log "[Erro] ${Nome}: $($_.Exception.Message)"
    }
}

# Verificações demoradas: só rodam no ciclo completo; nos outros reaproveitam o último resultado
function Invoke-Pesado([string]$Nome, [scriptblock]$Bloco) {
    if (-not $script:Completo) {
        if ($script:Cache.ContainsKey($Nome)) {
            foreach ($f in $script:Cache[$Nome].Achados) { $script:Findings.Add($f) }
            foreach ($k in $script:Cache[$Nome].Inv.Keys) { $script:Inventario[$k] = $script:Cache[$Nome].Inv[$k] }
        } else {
            Add-Finding $Nome 'Aguardando verificação completa' 'Info' 'Este item é verificado na verificação completa, que roda logo após a primeira verificação.'
        }
        return
    }
    $n0 = $script:Findings.Count
    $invAntes = @($script:Inventario.Keys)
    Invoke-Check $Nome $Bloco
    $novos = @()
    for ($i = $n0; $i -lt $script:Findings.Count; $i++) { $novos += $script:Findings[$i] }
    $inv = @{}
    foreach ($k in @($script:Inventario.Keys)) { if ($k -notin $invAntes) { $inv[$k] = $script:Inventario[$k] } }
    $script:Cache[$Nome] = @{ Achados = $novos; Inv = $inv }
}

function Invoke-Verificacao {
    $script:Findings = New-Object System.Collections.Generic.List[object]
    $script:Inventario = [ordered]@{}
    $Findings = $script:Findings
    $Inventario = $script:Inventario

    if (-not $EhAdmin) {
        Add-Finding 'Agente' 'Execução sem administrador' 'Alerta' 'Várias verificações exigem administrador.' 'Execute como administrador.'
    }

    # ------------------------------------------------------------ Sistema
    Invoke-Check 'Sistema' {
        $os = Get-CimInstance Win32_OperatingSystem
        $cs = Get-CimInstance Win32_ComputerSystem
        $build = [int]$os.BuildNumber
        $ubr = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
        $displayVer = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'DisplayVersion'
        $uptime = (Get-Date) - $os.LastBootUpTime
        $Inventario.Sistema = [ordered]@{
            Maquina = $env:COMPUTERNAME; Dominio = $cs.Domain; ParteDeDominio = [bool]$cs.PartOfDomain
            SO = $os.Caption; Versao = $displayVer; Build = "$build.$ubr"; Arquitetura = $os.OSArchitecture
            UltimoBoot = $os.LastBootUpTime.ToString('s'); Fabricante = $cs.Manufacturer; Modelo = $cs.Model
            MemoriaGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        }
        # Ciclo de vida do Windows (conferido em 12/2026; revisar periodicamente)
        $caption = $os.Caption
        $ehEnterprise = $caption -match 'Enterprise|Education|IoT'
        if ($os.ProductType -eq 1) {
            if ($build -lt 22000) {
                Add-Finding 'Sistema' 'Windows 10 fora de suporte' 'Critico' "$caption (build $build). O suporte do Windows 10 terminou em 14/10/2025 (exceto ESU/LTSC)." 'Migrar para Windows 11 ou contratar ESU.'
            } elseif ($build -lt 26100) {
                Add-Finding 'Sistema' "Windows 11 $displayVer fora de suporte" 'Critico' "$caption (build $build)." 'Atualizar para a versão mais recente do Windows 11.'
            } elseif ($build -lt 26200 -and -not $ehEnterprise) {
                Add-Finding 'Sistema' "Windows 11 $displayVer fora de suporte" 'Alerta' "$caption (build $build). As edições Home/Pro do 24H2 saíram de suporte em 13/10/2026." 'Atualizar para 25H2 ou mais recente.'
            } else {
                Add-Finding 'Sistema' 'Versão do Windows' 'OK' "$caption $displayVer (build $build.$ubr)"
            }
        } else {
            Add-Finding 'Sistema' 'Versão do Windows Server' 'Info' "$caption (build $build.$ubr)" 'Confira o ciclo de vida em learn.microsoft.com/lifecycle.'
        }
        if ($uptime.TotalDays -gt 30) {
            Add-Finding 'Sistema' 'Máquina sem reiniciar' 'Alerta' ("Ligada há {0:N0} dias." -f $uptime.TotalDays) 'Reinicie para aplicar atualizações.'
        }
    }

    # ------------------------------------------------------------ Atualizações
    Invoke-Check 'Atualizações' {
        $hf = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($hf) {
            $dias = ((Get-Date) - $hf.InstalledOn).Days
            $st = if ($dias -gt 60) { 'Critico' } elseif ($dias -gt 35) { 'Alerta' } else { 'OK' }
            $rec = if ($st -ne 'OK') { 'Rodar o Windows Update.' } else { '' }
            Add-Finding 'Atualizações' 'Última atualização instalada' $st "$($hf.HotFixID) em $($hf.InstalledOn.ToString('dd/MM/yyyy')) (há $dias dias)" $rec
        }
        $rebootPend = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                      (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
        if ($rebootPend) { Add-Finding 'Atualizações' 'Reinicialização pendente' 'Alerta' 'Há atualizações aguardando reinício.' 'Reiniciar a máquina.' }
    }

    Invoke-Pesado 'Windows Update' {
        Log 'Consultando o Windows Update (pode demorar alguns minutos)...'
        $job = Start-Job -ScriptBlock {
            $session = New-Object -ComObject Microsoft.Update.Session
            $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            foreach ($u in $result.Updates) {
                $kb = (@($u.KBArticleIDs) | ForEach-Object { "KB$_" }) -join ','
                [pscustomobject]@{ Titulo = "$($u.Title)"; Severidade = "$($u.MsrcSeverity)"; KB = $kb }
            }
        }
        if (-not (Wait-Job $job -Timeout 900)) {
            Stop-Job $job; Remove-Job $job -Force
            Add-Finding 'Atualizações' 'Windows Update não respondeu' 'Erro' 'A consulta passou de 15 minutos e foi cancelada.' 'Verifique o serviço Windows Update.'
            return
        }
        $pend = @(Receive-Job $job -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Titulo = "$($_.Titulo)"; Severidade = "$($_.Severidade)"; KB = "$($_.KB)" } })
        Remove-Job $job -Force
        $Inventario.AtualizacoesPendentes = @($pend)
        if ($pend.Count -eq 0) {
            Add-Finding 'Atualizações' 'Atualizações pendentes' 'OK' 'Nenhuma atualização pendente.'
        } else {
            $crit = @($pend | Where-Object { $_.Severidade -in 'Critical', 'Important' })
            $st = if ($crit.Count -gt 0) { 'Critico' } else { 'Alerta' }
            $lista = ($pend | Select-Object -First 10 | ForEach-Object { $_.Titulo }) -join '; '
            Add-Finding 'Atualizações' 'Atualizações pendentes' $st "$($pend.Count) pendente(s), $($crit.Count) crítica(s)/importante(s). $lista" 'Instalar as atualizações pelo Windows Update.'
        }
    }

    # ------------------------------------------------------------ Antivírus
    Invoke-Check 'Antivírus' {
        $avs = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue)
        if ($avs.Count -gt 0) {
            $Inventario.Antivirus = @($avs | ForEach-Object { $_.displayName })
            $outros = @($avs | Where-Object { $_.displayName -notmatch 'Defender' })
            if ($outros.Count -gt 0) { Add-Finding 'Antivírus' 'Antivírus de terceiros' 'Info' ((@($outros | ForEach-Object { $_.displayName })) -join ', ') }
        }
        $temOutro = @($avs | Where-Object { $_.displayName -notmatch 'Defender' }).Count -gt 0
        if (-not (Test-Comando 'Get-MpComputerStatus')) {
            if ($temOutro) { Add-Finding 'Antivírus' 'Windows Defender' 'Info' 'Não instalado nesta máquina; outro antivírus está ativo.' }
            elseif ($avs.Count -eq 0) { Add-Finding 'Antivírus' 'Antivírus não identificado' 'Alerta' 'Windows Defender não está instalado e o Windows não informou outro antivírus (servidores não informam).' 'Confira se há antivírus instalado.' }
            return
        }
        $mp = $null
        try { $mp = Get-MpComputerStatus -ErrorAction Stop }
        catch {
            # Defender desligado (serviço parado), comum quando há outro antivírus.
            if ($temOutro) { Add-Finding 'Antivírus' 'Windows Defender' 'Info' 'Desligado; outro antivírus está ativo.' }
            else { Add-Finding 'Antivírus' 'Windows Defender sem resposta' 'Alerta' "O Defender não respondeu: $($_.Exception.Message)" 'Confira se há antivírus ativo.' }
            return
        }
        $Inventario.Defender = [ordered]@{
            Antivirus = $mp.AntivirusEnabled; TempoReal = $mp.RealTimeProtectionEnabled; Comportamento = $mp.BehaviorMonitorEnabled
            ProtecaoAdulteracao = $mp.IsTamperProtected; IdadeAssinaturas = $mp.AntivirusSignatureAge
            UltimaVarreduraDias = $mp.QuickScanAge; Modo = "$($mp.AMRunningMode)"
        }
        if ("$($mp.AMRunningMode)" -match 'Passive|EDR') { Add-Finding 'Antivírus' 'Defender em modo passivo' 'Info' 'Outro antivírus está ativo como principal.'; return }
        if ($temOutro -and -not $mp.AntivirusEnabled) { Add-Finding 'Antivírus' 'Windows Defender' 'Info' 'Desligado; outro antivírus está ativo.'; return }
        if (-not $mp.AntivirusEnabled -or -not $mp.RealTimeProtectionEnabled) {
            Add-Finding 'Antivírus' 'Proteção em tempo real desativada' 'Critico' "Antivírus: $($mp.AntivirusEnabled), tempo real: $($mp.RealTimeProtectionEnabled)" 'Ativar a proteção em tempo real do Defender.'
        } else { Add-Finding 'Antivírus' 'Proteção em tempo real' 'OK' 'Ativa.' }
        if ($mp.AntivirusSignatureAge -gt 3) { Add-Finding 'Antivírus' 'Assinaturas desatualizadas' 'Alerta' "Assinaturas com $($mp.AntivirusSignatureAge) dias." 'Atualizar as definições do Defender.' }
        if (-not $mp.IsTamperProtected) { Add-Finding 'Antivírus' 'Proteção contra adulteração desligada' 'Alerta' 'Malware pode desativar o Defender.' 'Ativar Tamper Protection.' }
        if ($mp.QuickScanAge -gt 14) { Add-Finding 'Antivírus' 'Varredura antiga' 'Info' "Última varredura rápida há $($mp.QuickScanAge) dias." }
    }

    # ------------------------------------------------------------ Firewall
    Invoke-Check 'Firewall' {
        $perfis = Get-NetFirewallProfile -ErrorAction Stop
        $Inventario.Firewall = @($perfis | ForEach-Object { [ordered]@{ Perfil = $_.Name; Ativo = [bool]$_.Enabled; EntradaPadrao = "$($_.DefaultInboundAction)" } })
        foreach ($p in $perfis) {
            if (-not $p.Enabled) {
                Add-Finding 'Firewall' "Perfil $($p.Name) desativado" 'Critico' 'Firewall desligado neste perfil.' "Ativar: Set-NetFirewallProfile -Name $($p.Name) -Enabled True"
            } elseif ("$($p.DefaultInboundAction)" -eq 'Allow') {
                Add-Finding 'Firewall' "Perfil $($p.Name) permite entrada por padrão" 'Alerta' 'Conexões de entrada são aceitas por padrão.' 'Definir ação padrão de entrada como Block.'
            } else { Add-Finding 'Firewall' "Perfil $($p.Name)" 'OK' 'Ativo, bloqueando entrada por padrão.' }
        }
    }

    # ------------------------------------------------------------ Portas
    Invoke-Check 'Portas abertas' {
        $risco = @{ 21 = 'FTP'; 23 = 'Telnet'; 69 = 'TFTP'; 135 = 'RPC'; 137 = 'NetBIOS'; 138 = 'NetBIOS'; 139 = 'NetBIOS'
            445 = 'SMB'; 1433 = 'SQL Server'; 1434 = 'SQL Browser'; 3306 = 'MySQL'; 3389 = 'RDP'; 5432 = 'PostgreSQL'
            5900 = 'VNC'; 5985 = 'WinRM HTTP'; 5986 = 'WinRM HTTPS'; 161 = 'SNMP'; 1900 = 'SSDP/UPnP'; 5357 = 'WSD' }
        $procs = @{}
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
        $loop = '^(127\.|::1$)'
        $tcp = Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -notmatch $loop }
        $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -notmatch $loop -and $_.LocalPort -lt 49152 }
        $lista = @()
        # Portas que o Mais Detect já fechou no firewall (diário do módulo Protect)
        $bloq = @{}
        $arqJ = Join-Path $opts.DirDados 'journal.json'
        if (Test-Path $arqJ) {
            try {
                $diario = Get-Content $arqJ -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ }
                foreach ($a in $diario) {
                    if ("$($a.Status)" -eq 'Ativa' -and "$($a.Tipo)" -eq 'BloqueioPorta') { $bloq["$($a.Desfazer.Protocolo)/$($a.Desfazer.Porta)"] = "$($a.Id)" }
                }
            } catch {}
        }
        foreach ($c in $tcp) {
            $k = "TCP/$([int]$c.LocalPort)"
            $lista += [pscustomobject]@{ Protocolo = 'TCP'; Endereco = "$($c.LocalAddress)"; Porta = [int]$c.LocalPort; Processo = $procs[[int]$c.OwningProcess]; Bloqueada = $bloq.ContainsKey($k); AcaoId = "$($bloq[$k])" }
        }
        foreach ($c in $udp) {
            $k = "UDP/$([int]$c.LocalPort)"
            $lista += [pscustomobject]@{ Protocolo = 'UDP'; Endereco = "$($c.LocalAddress)"; Porta = [int]$c.LocalPort; Processo = $procs[[int]$c.OwningProcess]; Bloqueada = $bloq.ContainsKey($k); AcaoId = "$($bloq[$k])" }
        }
        $lista = @($lista | Sort-Object Protocolo, Porta, Endereco -Unique)
        $Inventario.Portas = $lista
        $tcpPortas = @($lista | Where-Object { $_.Protocolo -eq 'TCP' } | ForEach-Object { $_.Porta } | Sort-Object -Unique)
        Add-Finding 'Portas abertas' 'Portas TCP escutando na rede' 'Info' ($tcpPortas -join ', ')
        foreach ($g in ($lista | Where-Object { $risco.ContainsKey($_.Porta) } | Group-Object Protocolo, Porta)) {
            $x = $g.Group[0]
            if ($x.Bloqueada) {
                Add-Finding 'Portas abertas' "$($x.Protocolo) $($x.Porta) ($($risco[$x.Porta])) fechada no firewall" 'OK' "O serviço continua rodando, mas a entrada pela rede está bloqueada pelo Mais Detect." ''
                continue
            }
            $st = if ($x.Porta -in 21, 23, 69, 5900) { 'Critico' } else { 'Alerta' }
            Add-Finding 'Portas abertas' "$($x.Protocolo) $($x.Porta) ($($risco[$x.Porta])) exposta" $st "Processo: $($x.Processo). Endereços: $((@($g.Group | ForEach-Object { $_.Endereco }) | Select-Object -Unique) -join ', ')" 'Desative o serviço se não for necessário ou restrinja no firewall.'
        }
    }

    # ------------------------------------------------------------ Serviços
    Invoke-Check 'Serviços' {
        $smb = $null
        if (Test-Comando 'Get-SmbServerConfiguration') { try { $smb = Get-SmbServerConfiguration -ErrorAction Stop } catch { } }
        if (-not $smb) {
            # Plano B pelo registro (sem o valor, o SMBv1 vem ligado nas versões antigas).
            $parSmb = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            $v1 = Get-RegValue $parSmb 'SMB1'
            $ass = Get-RegValue $parSmb 'RequireSecuritySignature'
            $smb1Lig = ($null -eq $v1) -or ([int]$v1 -ne 0)
            $assLig = ([int]$ass -eq 1)
            $smb = New-Object PSObject
            $smb | Add-Member -NotePropertyName EnableSMB1Protocol -NotePropertyValue $smb1Lig
            $smb | Add-Member -NotePropertyName RequireSecuritySignature -NotePropertyValue $assLig
        }
        if ($smb) {
            if ($smb.EnableSMB1Protocol) { Add-Finding 'Serviços' 'SMBv1 habilitado' 'Critico' 'Protocolo explorado pelo WannaCry/EternalBlue.' 'Set-SmbServerConfiguration -EnableSMB1Protocol $false' }
            else { Add-Finding 'Serviços' 'SMBv1' 'OK' 'Desabilitado.' }
            if (-not $smb.RequireSecuritySignature) { Add-Finding 'Serviços' 'Assinatura SMB não exigida' 'Alerta' 'Permite ataques de retransmissão (NTLM relay).' 'Exigir assinatura SMB via GPO.' }
        }
        if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0) {
            if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication') -eq 1) {
                Add-Finding 'Serviços' 'Área de Trabalho Remota ativa' 'Alerta' 'RDP habilitado com NLA.' 'Não expor o RDP à internet; usar VPN.'
            } else { Add-Finding 'Serviços' 'RDP ativo sem NLA' 'Critico' 'RDP aceita conexões sem autenticação de rede.' 'Ativar NLA ou desativar RDP.' }
        }
        $arriscados = @{ 'RemoteRegistry' = 'Registro Remoto'; 'TlntSvr' = 'Telnet'; 'SNMP' = 'SNMP'; 'FTPSVC' = 'Servidor FTP (IIS)'; 'SSDPSRV' = 'Descoberta SSDP'; 'upnphost' = 'Host UPnP' }
        foreach ($n in $arriscados.Keys) {
            $s = Get-Service -Name $n -ErrorAction SilentlyContinue
            if ($s -and $s.Status -eq 'Running') { Add-Finding 'Serviços' "$($arriscados[$n]) em execução" 'Alerta' "Serviço $n ativo." 'Desativar se não for usado.' }
        }
        $svc = Get-CimInstance Win32_Service -ErrorAction Stop
        foreach ($s in $svc) {
            $p = "$($s.PathName)"
            if ($p -and $p -notmatch '^\s*"' -and $p -match '^\s*(.+?\.exe)' -and $Matches[1] -match ' ' -and $p -notmatch '^\s*[A-Za-z]:\\Windows\\') {
                Add-Finding 'Serviços' "Caminho sem aspas: $($s.Name)" 'Alerta' $p 'Colocar o caminho do executável entre aspas no registro do serviço.'
            }
        }
    }

    # ------------------------------------------------------------ Softwares
    Invoke-Check 'Softwares' {
        $chaves = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
        $sw = @(Get-ItemProperty $chaves -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } |
            ForEach-Object { [pscustomobject]@{ Nome = "$($_.DisplayName)"; Versao = "$($_.DisplayVersion)"; Fabricante = "$($_.Publisher)" } } |
            Sort-Object Nome -Unique)
        $Inventario.Softwares = $sw
        Add-Finding 'Softwares' 'Softwares instalados' 'Info' "$($sw.Count) programas encontrados."
        $fimDeVida = @(
            @{ R = 'Adobe Flash'; M = 'Flash Player sem suporte desde 2020' },
            @{ R = 'Silverlight'; M = 'Silverlight sem suporte desde 2021' },
            @{ R = 'QuickTime'; M = 'QuickTime para Windows sem suporte' },
            @{ R = '^Python 2\.'; M = 'Python 2 sem suporte desde 2020' },
            @{ R = 'Microsoft Office.*(2007|2010|2013|2016)'; M = 'Versão do Office sem suporte' },
            @{ R = 'Java.*(6|7) Update'; M = 'Java 6/7 sem atualizações públicas' },
            @{ R = 'Internet Explorer'; M = 'Internet Explorer sem suporte' })
        foreach ($s in $sw) {
            foreach ($f in $fimDeVida) {
                if ($s.Nome -match $f.R) { Add-Finding 'Softwares' "Sem suporte: $($s.Nome)" 'Critico' "$($f.M). Versão $($s.Versao)." 'Desinstalar ou substituir.' }
            }
        }
    }

    Invoke-Pesado 'Softwares desatualizados' {
        $winget = Get-Command winget -ErrorAction SilentlyContinue
        if (-not $winget) {
            Add-Finding 'Softwares' 'Verificação de versões indisponível' 'Info' 'winget não encontrado (normal quando o Mais Detect roda como serviço).'
            return
        }
        Log 'Consultando softwares desatualizados (winget)...'
        $tmpOut = Join-Path $env:TEMP "maisdetect_winget_$PID.txt"
        $proc = Start-Process -FilePath $winget.Source -ArgumentList 'upgrade --include-unknown --accept-source-agreements --disable-interactivity' -NoNewWindow -RedirectStandardOutput $tmpOut -RedirectStandardError "$tmpOut.err" -PassThru
        if (-not $proc.WaitForExit(180000)) {
            try { $proc.Kill() } catch {}
            Add-Finding 'Softwares' 'winget não respondeu' 'Erro' 'A consulta passou de 3 minutos e foi cancelada.'
            return
        }
        $saida = @(Get-Content $tmpOut -Encoding UTF8 -ErrorAction SilentlyContinue)
        Remove-Item $tmpOut, "$tmpOut.err" -Force -ErrorAction SilentlyContinue
        $linhas = @($saida | ForEach-Object { "$_" } | Where-Object { $_ -notmatch '^\s*[-\\|/]\s*$' })
        $iSep = -1
        for ($i = 0; $i -lt $linhas.Count; $i++) { if ($linhas[$i] -match '^-{10,}') { $iSep = $i; break } }
        if ($iSep -lt 1) { Add-Finding 'Softwares' 'Softwares desatualizados' 'OK' 'O winget não listou atualizações.'; return }
        $cols = @([regex]::Matches($linhas[$iSep - 1], '\S+') | ForEach-Object { $_.Index })
        if ($cols.Count -lt 4) { return }
        $desat = @()
        for ($i = $iSep + 1; $i -lt $linhas.Count; $i++) {
            $l = $linhas[$i]
            if ($l.Length -le $cols[3] -or $l -match '^\d+ (upgrade|atualiza)') { continue }
            $fim = if ($cols.Count -gt 4 -and $l.Length -gt $cols[4]) { $cols[4] } else { $l.Length }
            $desat += [pscustomobject]@{
                Nome = $l.Substring($cols[0], $cols[1] - $cols[0]).Trim()
                Id = $l.Substring($cols[1], $cols[2] - $cols[1]).Trim()
                Versao = $l.Substring($cols[2], $cols[3] - $cols[2]).Trim()
                Disponivel = $l.Substring($cols[3], $fim - $cols[3]).Trim()
            }
        }
        $desat = @($desat | Where-Object { $_.Id })
        $Inventario.SoftwaresDesatualizados = $desat
        if ($desat.Count -eq 0) { Add-Finding 'Softwares' 'Softwares desatualizados' 'OK' 'Nenhum encontrado pelo winget.' }
        else {
            $txt = ($desat | Select-Object -First 15 | ForEach-Object { "$($_.Nome) $($_.Versao) -> $($_.Disponivel)" }) -join '; '
            Add-Finding 'Softwares' 'Softwares desatualizados' 'Alerta' "$($desat.Count) programa(s): $txt" 'Atualizar com: winget upgrade --all'
        }
    }

    # ------------------------------------------------------------ Contas
    Invoke-Check 'Contas' {
        if (Test-Comando 'Get-LocalUser') { $users = @(Get-LocalUser -ErrorAction Stop) }
        else {
            # Server 2012/2012 R2: sem o módulo de contas locais, usa WMI (sem data do último logon).
            $users = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -OperationTimeoutSec 30 -ErrorAction Stop | ForEach-Object {
                $sidW = New-Object Security.Principal.SecurityIdentifier($_.SID)
                $ativaW = -not [bool]$_.Disabled
                $uw = New-Object PSObject
                $uw | Add-Member -NotePropertyName Name -NotePropertyValue ([string]$_.Name)
                $uw | Add-Member -NotePropertyName Enabled -NotePropertyValue $ativaW
                $uw | Add-Member -NotePropertyName SID -NotePropertyValue $sidW
                $uw | Add-Member -NotePropertyName PasswordRequired -NotePropertyValue ([bool]$_.PasswordRequired)
                $uw | Add-Member -NotePropertyName LastLogon -NotePropertyValue $null
                $uw
            })
        }
        $Inventario.Contas = @($users | ForEach-Object {
            $ul = ''
            if ($_.LastLogon) { $ul = $_.LastLogon.ToString('s') }
            [ordered]@{ Nome = "$($_.Name)"; Ativa = [bool]$_.Enabled; UltimoLogon = $ul }
        })
        foreach ($u in $users) {
            $rid = $u.SID.Value.Split('-')[-1]
            if ($rid -eq '501' -and $u.Enabled) { Add-Finding 'Contas' 'Conta Convidado ativa' 'Critico' $u.Name 'Desativar: Disable-LocalUser -Name Guest' }
            if ($rid -eq '500' -and $u.Enabled) { Add-Finding 'Contas' 'Administrador interno ativo' 'Alerta' "Conta $($u.Name) é alvo comum de força bruta." 'Desativar e usar contas nominais.' }
            if (-not $u.Enabled) { continue }
            if (-not $u.PasswordRequired) { Add-Finding 'Contas' "Conta sem senha obrigatória: $($u.Name)" 'Critico' 'A conta pode não ter senha.' 'Definir senha forte.' }
            if ($u.LastLogon -and ((Get-Date) - $u.LastLogon).Days -gt 90) { Add-Finding 'Contas' "Conta ativa sem uso: $($u.Name)" 'Alerta' "Último logon em $($u.LastLogon.ToString('dd/MM/yyyy'))." 'Desativar contas que não são usadas.' }
        }
        $admins = @()
        try { $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) }
        catch {
            # Get-LocalGroupMember falha com SIDs órfãos; usa ADSI
            $nomeGrupo = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
            $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$nomeGrupo,group"
            $admins = @($grp.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
        }
        $Inventario.Administradores = $admins
        $st = if ($admins.Count -gt 3) { 'Alerta' } else { 'Info' }
        $recAdm = ''
        if ($st -eq 'Alerta') { $recAdm = 'Reduzir o número de administradores.' }
        Add-Finding 'Contas' 'Membros do grupo Administradores' $st "$($admins.Count): $($admins -join ', ')" $recAdm
        if ($EhAdmin) {
            $tmp = Join-Path $env:TEMP "maisdetect_sec_$PID.inf"
            $sec = Start-Process -FilePath "$env:SystemRoot\System32\secedit.exe" -ArgumentList "/export /cfg `"$tmp`" /areas SECURITYPOLICY /quiet" -WindowStyle Hidden -PassThru
            if (-not $sec.WaitForExit(60000)) { try { $sec.Kill() } catch { }; throw 'o Windows não respondeu em 1 minuto ao ler a política de senhas' }
            if (Test-Path $tmp) {
                $pol = @{}
                Get-Content $tmp | ForEach-Object { if ($_ -match '^\s*(\w+)\s*=\s*(.+?)\s*$') { $pol[$Matches[1]] = $Matches[2] } }
                Remove-Item $tmp -Force -ErrorAction SilentlyContinue
                $min = [int]$pol['MinimumPasswordLength']
                if ($min -lt 8) { Add-Finding 'Contas' 'Tamanho mínimo de senha baixo' 'Alerta' "Mínimo atual: $min caracteres." 'Exigir pelo menos 12 caracteres.' }
                if ($pol['PasswordComplexity'] -eq '0') { Add-Finding 'Contas' 'Complexidade de senha desligada' 'Alerta' '' 'Ativar a exigência de complexidade.' }
                if ([int]$pol['LockoutBadCount'] -eq 0) { Add-Finding 'Contas' 'Sem bloqueio por tentativas erradas' 'Alerta' 'Contas não são bloqueadas após senhas erradas (força bruta).' 'Configurar bloqueio após 5 a 10 tentativas.' }
            }
        }
    }

    # ------------------------------------------------------------ Configurações
    Invoke-Check 'Configurações' {
        $pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        if ((Get-RegValue $pol 'EnableLUA') -eq 0) { Add-Finding 'Configurações' 'UAC desativado' 'Critico' 'Programas rodam com privilégio total sem aviso.' 'Ativar o Controle de Conta de Usuário.' }
        elseif ((Get-RegValue $pol 'ConsentPromptBehaviorAdmin') -eq 0) { Add-Finding 'Configurações' 'UAC sem confirmação para administradores' 'Alerta' 'Elevação acontece sem aviso.' 'Restaurar o nível padrão do UAC.' }
        else { Add-Finding 'Configurações' 'UAC' 'OK' 'Ativo.' }

        $bl = Get-BitLockerSistema
        if ($bl -eq 'On') { Add-Finding 'Configurações' 'BitLocker' 'OK' "Ativo em $($env:SystemDrive)." }
        elseif ($bl -eq 'Off') { Add-Finding 'Configurações' 'Disco do sistema sem criptografia' 'Alerta' "BitLocker desligado em $($env:SystemDrive)." 'Ativar o BitLocker (importante em notebooks).' }
        elseif ($EhAdmin) { Add-Finding 'Configurações' 'BitLocker' 'Info' 'BitLocker não disponível (edição do Windows ou recurso não instalado no servidor).' }

        try {
            if (Confirm-SecureBootUEFI -ErrorAction Stop) { Add-Finding 'Configurações' 'Secure Boot' 'OK' 'Ativo.' }
            else { Add-Finding 'Configurações' 'Secure Boot desativado' 'Alerta' '' 'Ativar o Secure Boot na UEFI.' }
        } catch { Add-Finding 'Configurações' 'Secure Boot' 'Info' 'Não suportado (BIOS legado) ou sem permissão.' }

        # No Server 2012 (6.2) o Windows guarda a senha também quando o valor não existe
        $wdg = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
        if ($wdg -eq 1 -or ($null -eq $wdg -and [Environment]::OSVersion.Version -lt [version]'6.3')) {
            Add-Finding 'Configurações' 'WDigest guardando senhas em memória' 'Critico' 'Ferramentas como Mimikatz conseguem ler senhas.' 'Definir UseLogonCredential = 0.'
        }
        if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL') -notin 1, 2) {
            Add-Finding 'Configurações' 'Proteção do LSA desligada' 'Info' 'Credenciais na memória ficam menos protegidas.' 'Considerar ativar RunAsPPL.'
        }
        if ((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -ne 0) {
            Add-Finding 'Configurações' 'LLMNR habilitado' 'Info' 'Permite captura de credenciais na rede local (Responder).' 'Desativar via GPO "Desativar resolução de nomes multicast".'
        }
        if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun') -ne 255) {
            Add-Finding 'Configurações' 'AutoRun não totalmente desativado' 'Info' 'Mídias removíveis podem executar conteúdo automaticamente.' 'Definir NoDriveTypeAutoRun = 255.'
        }
    }
    Invoke-Pesado 'PowerShell 2.0' {
        if ($EhAdmin) {
            $ps2 = $null
            if (Test-Comando 'Get-WindowsOptionalFeature') { try { $ps2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction Stop } catch { } }
            if ($ps2 -and "$($ps2.State)" -eq 'Enabled') { Add-Finding 'Configurações' 'PowerShell 2.0 habilitado' 'Alerta' 'Versão antiga usada para burlar o AMSI e logs.' 'Desabilitar o recurso PowerShell 2.0.' }
        }
    }

    # ------------------------------------------------------------ Discos (espaço livre)
    Invoke-Check 'Discos' {
        $vols = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)
        $lista = New-Object System.Collections.Generic.List[object]
        $problemas = 0
        foreach ($v in $vols) {
            if (-not $v.Size) { continue }
            $uni = "$($v.DeviceID)"
            $tam = [math]::Round($v.Size / 1GB, 1)
            $livre = [math]::Round($v.FreeSpace / 1GB, 1)
            $pct = [int][math]::Round(100 * $v.FreeSpace / $v.Size, 0)
            $d = New-Object System.Collections.Specialized.OrderedDictionary
            $d.Add('Unidade', $uni)
            $d.Add('Rotulo', "$($v.VolumeName)")
            $d.Add('Sistema', "$($v.FileSystem)")
            $d.Add('TamanhoGB', $tam)
            $d.Add('LivreGB', $livre)
            $d.Add('PctLivre', $pct)
            $lista.Add($d)
            $letra = $uni.TrimEnd(':')
            if ($pct -lt 5 -or $livre -lt 2) {
                Add-Finding 'Discos' "Disco quase cheio: $letra" 'Critico' "$livre GB livres de $tam GB ($pct%) em $uni." 'Liberar espaço já: sem espaço o Windows não atualiza e programas podem falhar.'
                $problemas++
            } elseif ($pct -lt 10) {
                Add-Finding 'Discos' "Pouco espaço em disco: $letra" 'Alerta' "$livre GB livres de $tam GB ($pct%) em $uni." 'Liberar espaço (Limpeza de Disco, arquivos temporários, lixeira).'
                $problemas++
            }
        }
        $Inventario.Discos = $lista.ToArray()
        if ($problemas -eq 0 -and $lista.Count -gt 0) { Add-Finding 'Discos' 'Espaço em disco' 'OK' 'Todas as unidades com 10% ou mais livres.' }
    }

    # ------------------------------------------------------------ Hardware e garantia (inventário)
    Invoke-Pesado 'Hardware' {
        $hw = New-Object System.Collections.Specialized.OrderedDictionary
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        $fab = "$($cs.Manufacturer)".Trim()
        $modelo = "$($cs.Model)".Trim()
        $serie = "$($bios.SerialNumber)".Trim()

        $codigos = @()
        foreach ($en in @(Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue)) { $codigos += @($en.ChassisTypes) }
        $tipo = 'Desconhecido'
        foreach ($cod in $codigos) {
            $n = [int]$cod
            if ($n -in @(8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32)) { $tipo = 'Notebook' }
            elseif ($n -in @(3, 4, 5, 6, 7, 13, 15, 16, 24, 35, 36)) { $tipo = 'Desktop' }
            elseif ($n -in @(17, 23, 28)) { $tipo = 'Servidor' }
        }
        $ehVm = "$modelo $fab" -match 'Virtual|VMware|KVM|QEMU|Hyper-V|VirtualBox|Xen|Parallels'
        if ($ehVm) { $tipo = 'Máquina virtual' }

        $cpus = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue)
        $nomesCpu = @()
        $nucleos = 0
        $threads = 0
        foreach ($cpu in $cpus) {
            $nm = "$($cpu.Name)".Trim()
            if ($nm -and $nomesCpu -notcontains $nm) { $nomesCpu += $nm }
            $nucleos += [int]$cpu.NumberOfCores
            $threads += [int]$cpu.NumberOfLogicalProcessors
        }

        $mods = New-Object System.Collections.Generic.List[object]
        foreach ($m in @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)) {
            $d = New-Object System.Collections.Specialized.OrderedDictionary
            $d.Add('Slot', "$($m.DeviceLocator)")
            $d.Add('GB', [math]::Round([double]$m.Capacity / 1GB, 1))
            $d.Add('MHz', [int]$m.Speed)
            $d.Add('Fabricante', "$($m.Manufacturer)".Trim())
            $mods.Add($d)
        }

        $placa = @(Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue) | Select-Object -First 1
        $biosData = ''
        try { if ($bios.ReleaseDate) { $biosData = ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') } } catch {}
        $instalado = ''
        try { if ($os.InstallDate) { $instalado = ([datetime]$os.InstallDate).ToString('yyyy-MM-dd') } } catch {}

        # Discos físicos e saúde
        $fis = New-Object System.Collections.Generic.List[object]
        $pds = @()
        try { $pds = @(Get-PhysicalDisk -ErrorAction Stop) } catch { $pds = @() }
        if ($pds.Count -gt 0) {
            foreach ($pd in $pds) {
                $d = New-Object System.Collections.Specialized.OrderedDictionary
                $nomePd = "$($pd.FriendlyName)".Trim()
                $saude = "$($pd.HealthStatus)"
                $d.Add('Nome', $nomePd)
                $d.Add('Tipo', "$($pd.MediaType)")
                $d.Add('TamanhoGB', [math]::Round([double]$pd.Size / 1GB, 0))
                $d.Add('Saude', $saude)
                $d.Add('Barramento', "$($pd.BusType)")
                $fis.Add($d)
                if ($saude -and $saude -ne 'Healthy' -and $saude -ne '0') {
                    Add-Finding 'Discos' "Disco com problema: $nomePd" 'Critico' "O Windows informa a saúde do disco como '$saude'." 'Faça backup agora e troque o disco.'
                }
            }
        } else {
            foreach ($dd in @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue)) {
                $d = New-Object System.Collections.Specialized.OrderedDictionary
                $d.Add('Nome', "$($dd.Model)".Trim())
                $d.Add('Tipo', '')
                $d.Add('TamanhoGB', [math]::Round([double]$dd.Size / 1GB, 0))
                $d.Add('Saude', "$($dd.Status)")
                $d.Add('Barramento', "$($dd.InterfaceType)")
                $fis.Add($d)
            }
        }

        $video = @()
        foreach ($vc in @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)) { if ($vc.Name) { $video += "$($vc.Name)" } }

        $rede = New-Object System.Collections.Generic.List[object]
        foreach ($na in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })) {
            $ips = @()
            foreach ($ip in @(Get-NetIPAddress -InterfaceIndex $na.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { $ips += "$($ip.IPAddress)" }
            $d = New-Object System.Collections.Specialized.OrderedDictionary
            $d.Add('Nome', "$($na.Name)")
            $d.Add('Descricao', "$($na.InterfaceDescription)")
            $d.Add('MAC', "$($na.MacAddress)")
            $d.Add('Velocidade', "$($na.LinkSpeed)")
            $d.Add('IPs', ($ips -join ', '))
            $rede.Add($d)
        }

        $tpmTxt = 'Não encontrado'
        $tpm = Get-CimInstance -Namespace 'root/cimv2/security/microsofttpm' -ClassName Win32_Tpm -ErrorAction SilentlyContinue
        if ($tpm) { $tpmTxt = 'Sim, versão ' + ("$($tpm.SpecVersion)" -split ',')[0].Trim() }

        # Garantia: a data exata depende da API de cada fabricante (com chave); aqui vai o link de consulta
        $serieOk = $serie -and ($serie -notmatch '^(To be filled|Default|System Serial|None|0+$)')
        $serieUrl = ''
        if ($serieOk) { $serieUrl = [Uri]::EscapeDataString($serie) }
        $link = ''
        $obs = 'Consulte a garantia no site do fabricante com o número de série.'
        if ($ehVm) { $obs = 'Máquina virtual: sem garantia de hardware.' }
        elseif ($fab -match 'Dell') {
            $link = 'https://www.dell.com/support/home/pt-br'
            if ($serieOk) { $link = "https://www.dell.com/support/home/pt-br/product-support/servicetag/$serieUrl/overview" ; $obs = 'O link já abre a página desta máquina (service tag).' }
        }
        elseif ($fab -match 'Lenovo') { $link = 'https://pcsupport.lenovo.com/br/pt/warrantylookup' }
        elseif ($fab -match 'HP|Hewlett') { $link = 'https://support.hp.com/br-pt/check-warranty' }
        elseif ($fab -match 'ASUS') { $link = 'https://www.asus.com/br/support/warranty-status-inquiry/' }
        elseif ($fab -match 'Acer') { $link = 'https://www.acer.com/br-pt/support/warranty' }
        elseif ($fab -match 'Positivo') { $link = 'https://www.meupositivo.com.br/suporte' }
        $gar = New-Object System.Collections.Specialized.OrderedDictionary
        $gar.Add('Fabricante', $fab)
        $gar.Add('NumeroSerie', $serie)
        $gar.Add('Link', $link)
        $gar.Add('Observacao', $obs)

        $hw.Add('Fabricante', $fab)
        $hw.Add('Modelo', $modelo)
        $hw.Add('NumeroSerie', $serie)
        $hw.Add('Tipo', $tipo)
        $hw.Add('Processador', ($nomesCpu -join ' + '))
        $hw.Add('Nucleos', $nucleos)
        $hw.Add('Threads', $threads)
        $hw.Add('MemoriaGB', [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 1))
        $hw.Add('Memorias', $mods.ToArray())
        $hw.Add('PlacaMae', ("$($placa.Manufacturer) $($placa.Product)").Trim())
        $hw.Add('BIOS', "$($bios.SMBIOSBIOSVersion)".Trim())
        $hw.Add('BIOSData', $biosData)
        $hw.Add('DiscosFisicos', $fis.ToArray())
        $hw.Add('Video', [string[]]$video)
        $hw.Add('Rede', $rede.ToArray())
        $hw.Add('TPM', $tpmTxt)
        $hw.Add('WindowsInstaladoEm', $instalado)
        $hw.Add('Garantia', $gar)
        $Inventario.Hardware = $hw
    }

    # Sem valor de retorno: o resultado fica em $script:Findings e $script:Inventario
}

# ---------------------------------------------------------------- Alertas da proteção automática (módulo Protect)
# O Protect grava cada alerta em protect-alertas.jsonl; aqui eles viram eventos do painel e entram nos avisos.
$script:ProtectDesde = Get-Date
$script:ProtectVistos = @{}
function Get-EventosProtect {
    $arq = Join-Path $opts.DirDados 'protect-alertas.jsonl'
    if (-not (Test-Path -LiteralPath $arq)) { return @() }
    $agora = Get-Date
    $limite = $script:ProtectDesde
    if ($limite -lt $agora.AddHours(-25)) { $limite = $agora.AddHours(-25) }
    foreach ($k in @($script:ProtectVistos.Keys)) { if ($script:ProtectVistos[$k] -lt $agora.AddHours(-26)) { $script:ProtectVistos.Remove($k) } }
    $ev = @()
    foreach ($linha in @(Get-Content -LiteralPath $arq -Tail 300 -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        $t = "$linha".Trim([char]0xFEFF, ' ')
        if (-not $t) { continue }
        $a = $null
        try { $a = $t | ConvertFrom-Json } catch { continue }
        if (-not $a -or -not $a.Quando) { continue }
        $quando = $null
        try { $quando = [datetime]$a.Quando } catch { continue }
        if ($quando -le $limite) { continue }
        $id = "$($a.Id)"
        if (-not $id) { $id = "$($a.Quando)|$($a.Mensagem)" }
        if ($script:ProtectVistos.ContainsKey($id)) { continue }
        $script:ProtectVistos[$id] = $quando
        $st = "$($a.Gravidade)"
        if ($st -ne 'Info' -and $st -ne 'Alerta' -and $st -ne 'Critico') { $st = 'Alerta' }
        $tp = "$($a.Tipo)"
        if ($tp -eq 'Bloqueio') { continue }   # iniciar/parar já vira evento pelo painel
        $tipo = 'Proteção: ' + $tp
        if ($tp -eq 'ForcaBruta') { $tipo = 'Proteção: IP bloqueado (força bruta)' }
        elseif ($tp -eq 'Ransomware') { $tipo = 'Proteção: ransomware' }
        elseif ($tp -eq 'Mineracao') { $tipo = 'Proteção: mineração' }
        elseif ($tp -eq 'Autoprotecao') { $tipo = 'Proteção: tentativa de desativar o Mais Detect' }
        elseif ($tp -eq 'ListaAmeaca') { $tipo = 'Proteção: lista de ameaças' }
        elseif ($tp -eq 'Regra') {
            $tipo = "Regra $($a.Regra)"
            $nome = $sync.NomesRegras[[int]$a.Regra]
            if ($nome) { $tipo += ": $nome" }
        }
        $ev += Novo-Evento $st $tipo "$($a.Mensagem)" $quando.ToString('s')
    }
    return $ev
}

# ---------------------------------------------------------------- Eventos de segurança do Windows
function Novo-Evento([string]$Status, [string]$Tipo, [string]$Mensagem, [string]$Data) {
    if (-not $Data) { $Data = (Get-Date).ToString('s') }
    [pscustomobject]@{ Data = $Data; Status = $Status; Tipo = $Tipo; Mensagem = $Mensagem }
}

function Get-EventosSeguranca([datetime]$Desde) {
    $ev = @()
    $prop = { param($e, $i) try { "$($e.Properties[$i].Value)" } catch { '' } }

    # Falhas de logon (4625) por conta + origem, em duas janelas, para pegar ataques rápidos e lentos:
    #   última hora: 5+ alerta, 20+ crítico | últimas 24 h: 15+ alerta (força bruta lenta), 50+ crítico
    $script:ForcaBruta = @()
    $agoraFb = Get-Date
    $limite1h = $agoraFb.AddHours(-1)
    $falhas = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $agoraFb.AddHours(-24) } -MaxEvents 5000 -ErrorAction SilentlyContinue)
    foreach ($g in ($falhas | Group-Object { "$(& $prop $_ 5)|$(& $prop $_ 19)" })) {
        $partes = $g.Name.Split('|')
        $conta = $partes[0]
        $ip = $partes[1]
        if (-not $ip -or $ip -eq '-' -or $ip -eq '127.0.0.1' -or $ip -eq '::1') { $ip = 'local' }
        $total24 = $g.Count
        $total1h = @($g.Group | Where-Object { $_.TimeCreated -ge $limite1h }).Count
        $nivel = 0
        $titulo = ''
        if ($total1h -ge 20 -or $total24 -ge 50) { $nivel = 2 }
        elseif ($total1h -ge 5 -or $total24 -ge 15) { $nivel = 1 }
        if ($nivel -eq 0) { continue }
        if ($total1h -ge 5) { $titulo = 'Possível força bruta' } else { $titulo = 'Possível força bruta lenta' }
        $st = 'Alerta'
        if ($nivel -eq 2) { $st = 'Critico' }
        $msg = "$total1h senha(s) errada(s) na última hora e $total24 nas últimas 24 h para '$conta' vindas de $ip."
        if ($ip -eq 'local') { $msg = "$total1h senha(s) errada(s) na última hora e $total24 nas últimas 24 h para '$conta', sem o IP de quem tentou." }
        $script:ForcaBruta += [pscustomobject]@{ Status = $st; Titulo = $titulo; Mensagem = $msg; Chave = "$conta|$ip" }

        # Evita repetir o mesmo aviso a cada 5 minutos: avisa de novo só se piorar de nível,
        # ou depois de 1 hora se continuarem chegando tentativas.
        $chaveFb = "$conta|$ip"
        $antes = $script:AvisosFb[$chaveFb]
        $avisar = $false
        if (-not $antes) { $avisar = $true }
        elseif ($nivel -gt $antes.Nivel) { $avisar = $true }
        elseif ((($agoraFb - $antes.Hora).TotalMinutes -ge 60) -and ($total24 -gt $antes.Total)) { $avisar = $true }
        if ($avisar) {
            $evFb = Novo-Evento $st $titulo $msg
            $evFb | Add-Member NoteProperty Achado (Get-ChaveAchado 'Contas' "${titulo}: $chaveFb")
            $ev += $evFb
            $script:AvisosFb[$chaveFb] = [pscustomobject]@{ Nivel = $nivel; Hora = $agoraFb; Total = $total24 }
        }
    }

    $regras = @(
        @{ Log = 'Security'; Id = 4720; Status = 'Alerta';  Tipo = 'Conta criada';         Msg = { "Conta '$(& $prop $_ 0)' criada por '$(& $prop $_ 4)'." } },
        @{ Log = 'Security'; Id = 4732; Status = 'Alerta';  Tipo = 'Adicionado a grupo';   Msg = { $s = & $prop $_ 1; try { $s = (New-Object Security.Principal.SecurityIdentifier($s)).Translate([Security.Principal.NTAccount]).Value } catch {}; $grp = & $prop $_ 2; "'$s' adicionado ao grupo '$grp' por '$(& $prop $_ 6)'." } },
        @{ Log = 'Security'; Id = 4740; Status = 'Alerta';  Tipo = 'Conta bloqueada';      Msg = { "Conta '$(& $prop $_ 0)' bloqueada por excesso de tentativas." } },
        @{ Log = 'Security'; Id = 1102; Status = 'Critico'; Tipo = 'Log de segurança apagado'; Msg = { "O log de segurança foi apagado por '$(& $prop $_ 1)'." } },
        @{ Log = 'System';   Id = 7045; Status = 'Alerta';  Tipo = 'Novo serviço instalado'; Msg = { "Serviço '$(& $prop $_ 0)': $(& $prop $_ 1)" } },
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116; Status = 'Critico'; Tipo = 'Ameaça detectada'; Msg = { "Defender detectou '$(& $prop $_ 7)' em $(& $prop $_ 21)" } },
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1117; Status = 'Info';    Tipo = 'Ameaça tratada'; Msg = { "Defender agiu sobre '$(& $prop $_ 7)'." } },
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001; Status = 'Critico'; Tipo = 'Proteção em tempo real desligada'; Msg = { 'A proteção em tempo real do Defender foi desativada.' } }
    )
    # Contas de domínio: os grupos Admins. do Domínio, Administradores de Empresa e de Esquema geram 4728 e 4756
    foreach ($idG in 4728, 4756) { $regras += @{ Log = 'Security'; Id = $idG; Status = 'Critico'; Tipo = 'Adicionado a grupo'; Msg = $regras[1].Msg } }
    # Regras 28 a 31 da aba Regras. Desligada: o evento não é nem lido.
    $numRegra = @{ 4720 = 28; 4740 = 30; 1102 = 31 }
    foreach ($r in $regras) {
        $nr = [int]$numRegra[[int]$r.Id]
        if ($nr -gt 0 -and "$($sync.EstagiosRegras[$nr])" -eq 'Desligado') { continue }
        $lista = @(Get-WinEvent -FilterHashtable @{ LogName = $r.Log; Id = $r.Id; StartTime = $Desde } -MaxEvents 200 -ErrorAction SilentlyContinue)
        foreach ($e in $lista) {
            $msg = "$($e.Id)"
            try { $msg = "$($e | ForEach-Object $r.Msg)" } catch {}
            $st = $r.Status
            if ($r.Id -eq 4732 -and (& $prop $e 4) -eq 'S-1-5-32-544') { $st = 'Critico'; $nr = 29; $msg = "Novo ADMINISTRADOR: $msg" } elseif ($r.Id -eq 4732) { $nr = 0 }
            if ($r.Id -eq 4728 -or $r.Id -eq 4756) {
                if ((& $prop $e 4) -notmatch '^S-1-5-21-.*-(512|518|519)$') { continue }
                $nr = 29; $msg = "Novo ADMINISTRADOR DO DOMÍNIO: $msg"
            }
            if ($nr -eq 29 -and "$($sync.EstagiosRegras[29])" -eq 'Desligado') { continue }
            # Serviço instalado em pasta de programas ou do Windows é normal (atualizações); fora delas é suspeito
            if ($r.Id -eq 7045 -and (& $prop $e 1) -match '^\s*"?[A-Za-z]:\\(Program Files|Program Files \(x86\)|Windows)\\') { $st = 'Info' }
            # Serviço do próprio Mais Detect (a pasta só aceita administrador)
            if ($r.Id -eq 7045 -and (& $prop $e 0) -eq 'Mais Detect Reserva' -and (& $prop $e 1) -like '*\MaisDetect\reserva\MaisDetectReserva.exe*') { continue }
            # Toda conta nova entra em Usuários: já foi avisada como conta criada
            if ($r.Id -eq 4732 -and (& $prop $e 4) -eq 'S-1-5-32-545') { $st = 'Info' }
            $novoEv = Novo-Evento $st $r.Tipo "$msg" $e.TimeCreated.ToString('s')
            if ($nr -gt 0) { $novoEv | Add-Member NoteProperty Regra $nr }
            $ev += $novoEv
        }
    }
    return $ev
}

# ---------------------------------------------------------------- Persistência
function Ler-Json([string]$arq) {
    if (Test-Path $arq) { try { return (Get-Content $arq -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { Log "Não consegui ler $arq" } }
    return $null
}
function Gravar-Json($obj, [string]$arq, [int]$prof = 8) {
    try {
        $json = ConvertTo-Json -Compress -InputObject $obj -Depth $prof -ErrorAction Stop
        [IO.File]::WriteAllText($arq, $json, (New-Object Text.UTF8Encoding($false)))
    } catch { Log "[Erro] Ao gravar ${arq}: $($_.Exception.Message)" }
}

# Resumo que a Sentinela manda ao Mais Detect SOC: só o que não está em ordem e a ficha da máquina, sem datas, para mudar pouco
function Gravar-ResumoSoc($r) {
    if (-not [IO.File]::Exists((Join-Path $opts.DirDados 'soc-envio.json'))) { return }
    $ach = @()
    foreach ($a in @($r['Achados'])) {
        if (-not $a -or "$($a.Status)" -notin 'Critico', 'Alerta') { continue }
        $x = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($k in 'Categoria', 'Item', 'Status', 'Detalhe', 'Recomendacao') { $x.Add($k, "$($a.$k)") }
        $ach += [pscustomobject]$x
        if ($ach.Count -ge 100) { break }
    }
    $inv = $r['Inventario']
    $sis = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($k in 'SO', 'Versao', 'Build', 'Dominio', 'Fabricante', 'Modelo', 'MemoriaGB', 'UltimoBoot') { $sis.Add($k, $inv['Sistema'].$k) }
    $portas = @()
    foreach ($p in @($inv['Portas'])) { if ($p -and [int]$p.Porta -lt 49152) { $portas += "$($p.Porta) $($p.Processo)" } }
    $portas = @($portas | Select-Object -Unique | Select-Object -First 100)
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Agente', "$($opts.Versao)")
    $o.Add('Pontuacao', $r['Pontuacao'])
    $o.Add('Resumo', $r['Resumo'])
    $o.Add('Sistema', $sis)
    $o.Add('Achados', [object[]]$ach)
    $o.Add('Portas', [object[]]$portas)
    $o.Add('Administradores', [object[]]@($inv['Administradores'] | ForEach-Object { "$_" }))
    # Sem a chave quando a consulta ao Windows Update não funcionou: zero diria que está tudo em dia
    if ($null -ne $inv['AtualizacoesPendentes']) { $o.Add('Atualizacoes', @($inv['AtualizacoesPendentes'] | Where-Object { $_ }).Count) }
    Gravar-Json $o (Join-Path $opts.DirDados 'soc-resumo.json') 5
}

$ArqEstado = Join-Path $opts.DirDados 'estado.json'
$ArqHist = Join-Path $opts.DirDados 'historico.json'
$ArqEventos = Join-Path $opts.DirDados 'eventos.json'

$anterior = Ler-Json $ArqEstado
$historico = New-Object System.Collections.ArrayList
foreach ($h in @(Ler-Json $ArqHist)) { if ($h) { [void]$historico.Add($h) } }
$eventos = New-Object System.Collections.ArrayList
foreach ($e in @(Ler-Json $ArqEventos)) { if ($e) { [void]$eventos.Add($e) } }

$ultimoCompleto = [datetime]::MinValue
$ciclos = 0
$desdeEventos = if ($anterior -and $anterior.DataColeta) { try { [datetime]$anterior.DataColeta } catch { (Get-Date).AddHours(-24) } } else { (Get-Date).AddHours(-24) }
if (((Get-Date) - $desdeEventos).TotalDays -gt 7) { $desdeEventos = (Get-Date).AddDays(-7) }

function Publicar-Estado($rel) {
    # Monta o JSON do painel em partes, para um problema em uma parte não esvaziar o painel inteiro
    $sync.ErroPainel = ''
    $histUlt = @($historico | Select-Object -Last 500)
    $evUlt = @($eventos | Select-Object -Last 300)
    $partes = [ordered]@{ Relatorio = $rel; Historico = $histUlt; Eventos = $evUlt }
    $json = @()
    foreach ($k in $partes.Keys) {
        try {
            $v = ConvertTo-Json -Depth 8 -Compress -InputObject $partes[$k] -ErrorAction Stop
            if (-not $v) { throw 'resultado vazio' }
            $json += '"' + $k + '":' + $v
        } catch {
            Log "[Erro] Painel: falha ao preparar '$k': $($_.Exception.Message)"
            $sync.ErroPainel = "Falha ao preparar '$k': $($_.Exception.Message)"
        }
    }
    $sync.JsonEstado = '{' + ($json -join ',') + '}'
    Log ("Painel atualizado ({0:N0} KB)." -f ($sync.JsonEstado.Length / 1KB))
}
# Nota e contagens. Cada crítico tira 10 (até 50) e cada alerta tira 2 (até 40).
function Get-ResumoAchados($Lista) {
    $n = @{ Critico = 0; Alerta = 0; Info = 0; OK = 0; Erro = 0 }
    foreach ($f in @($Lista)) { if ($f -and $n.ContainsKey("$($f.Status)")) { $n["$($f.Status)"]++ } }
    $perdaCrit = 10 * $n.Critico; if ($perdaCrit -gt 50) { $perdaCrit = 50 }
    $perdaAlerta = 2 * $n.Alerta; if ($perdaAlerta -gt 40) { $perdaAlerta = 40 }
    $resumo = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($k in 'Critico', 'Alerta', 'Info', 'OK', 'Erro') { $resumo.Add($k, $n[$k]) }
    return @{ Resumo = $resumo; Pontuacao = (100 - $perdaCrit - $perdaAlerta); Critico = $n.Critico; Alerta = $n.Alerta }
}
# Alguém marcou ou desmarcou um falso positivo: refaz a lista na hora, sem esperar a próxima verificação
function Update-Ignorados {
    if ($null -eq $rel -or $null -eq $sync.AchadosAtuais) { return }
    $s = Split-Achados $sync.AchadosAtuais $sync.Ignorados
    $c = Get-ResumoAchados $s.Visiveis
    $rel['Achados'] = [object[]]$s.Visiveis
    $rel['Ignorados'] = Get-ListaIgnorados $sync.Ignorados $s.Chaves
    $rel['Resumo'] = $c.Resumo
    $rel['Pontuacao'] = [int]$c.Pontuacao
    Gravar-Json $rel $ArqEstado
    Publicar-Estado $rel
}
# Todo evento do motor também vai para a tela Logs (o laço principal grava; o que vem do Protect já está lá)
function Add-Registro($e) {
    $t = "$($e.Tipo)"; $nr = [int]$e.Regra
    $tipo = 'Verificação'; $acao = 'Avisou'
    if ($nr -gt 0) { $tipo = 'Regra' }
    elseif ($t -like 'Possível força bruta*') { $tipo = 'Força bruta' }
    elseif ($t -like 'Recursos:*') { $tipo = 'Recursos' }
    elseif ($t -eq 'Ameaça detectada' -or $t -eq 'Ameaça tratada' -or $t -eq 'Proteção em tempo real desligada') { $tipo = 'Antivírus' }
    if ("$($e.Status)" -eq 'OK' -or "$($e.Status)" -eq 'Info') { $acao = 'Só registrou' }
    $sync.Registros.Enqueue([pscustomobject]@{ Data = "$($e.Data)"; Status = "$($e.Status)"; Tipo = $tipo; Regra = $nr; Acao = $acao; Mensagem = "${t}: $($e.Mensagem)" })
}
$rel = $null
if ($anterior) { try { Publicar-Estado $anterior } catch { Log "[Erro] Painel: $($_.Exception.Message)" } }
# O que estava ignorado também é "já conhecido": sem isso, viraria "Resolvido" ao reiniciar
if ($anterior -and $anterior.Ignorados) {
    foreach ($g in @($anterior.Ignorados)) { if ($g.Presente) { $anterior.Achados = [object[]](@($anterior.Achados) + $g) } }
}

Log "Motor iniciado. Verificação rápida a cada $($opts.Intervalo) min, completa a cada $($opts.IntervaloCompleto) min."

# Corpo de cada verificação. Fica fora do try do laço (e é chamado com ". $Ciclo")
# porque o PowerShell 5.1 compila errado literais de hashtable dentro de try em laços.
$Ciclo = {

    Invoke-Verificacao | Out-Null
    $achadosLista = [object[]]$script:Findings.ToArray()
    $invAtual = $script:Inventario
    $sync.Etapa = 'Comparando resultados'
    if ($script:Completo) { $ultimoCompleto = $inicio }

    # Eventos do log do Windows desde a última verificação
    $sync.Etapa = 'Eventos de segurança'
    $novosEventos = @()
    $ext = $null
    while ($sync.EventosExternos.TryDequeue([ref]$ext)) { $novosEventos += $ext }
    $consulta = Get-Date
    try { $novosEventos += @(Get-EventosSeguranca $desdeEventos) } catch { Log "Falha lendo eventos: $($_.Exception.Message)" }
    try { $novosEventos += @(Get-EventosProtect) } catch { Log "Falha lendo alertas da proteção: $($_.Exception.Message)" }
    $desdeEventos = $consulta

    # Força bruta em andamento também entra nos achados (e na pontuação) enquanto durar
    $fbAchados = @()
    foreach ($fb in @($script:ForcaBruta)) {
        $recFb = 'Confira se a origem é conhecida. Bloqueie o IP no firewall (módulo Protect) e use senhas fortes.'
        if ("$($fb.Chave)" -like '*|local') { $recFb = 'O Windows não registrou o IP. A regra 20 cruza os horários com os registros de Área de Trabalho Remota, FTP e conexões para achar quem é: veja o resultado na tela Logs. Ative o NLA do RDP na aba Correções e confira serviços e tarefas com senha antiga.' }
        $fbAchados += [pscustomobject]@{ Categoria = 'Contas'; Item = "$($fb.Titulo): $($fb.Chave)"; Status = $fb.Status; Detalhe = $fb.Mensagem; Recomendacao = $recFb }
    }
    # CPU ou memória no limite também, enquanto durar
    $rec = $sync.Recursos
    if ($rec) {
        $invAtual['Recursos'] = $rec
        if ($rec.CpuAlta) { $fbAchados += [pscustomobject]@{ Categoria = 'Desempenho'; Item = 'CPU no limite'; Status = 'Alerta'; Detalhe = $rec.CpuDetalhe; Recomendacao = 'Veja se o programa que mais usa é esperado. Se acontece sempre, a máquina precisa de mais processador ou de menos carga.' } }
        if ($rec.RamAlta) { $fbAchados += [pscustomobject]@{ Categoria = 'Desempenho'; Item = 'Memória no limite'; Status = 'Alerta'; Detalhe = $rec.RamDetalhe; Recomendacao = 'Feche o que não é usado. Se acontece sempre, aumente a memória. Banco de dados (SQL Server) costuma reservar quase toda a memória: nesse caso, limite a memória dele ou suba o limite na aba Alertas.' } }
    }
    # Falsos positivos: ficam fora da lista e dos avisos. Se a situação mudou, saem dos Ignorados e avisam de novo.
    $sep = Split-Achados ([object[]]($achadosLista + $fbAchados)) $sync.Ignorados
    if ($sep.Voltaram.Count -gt 0) {
        $ids = @($sep.Voltaram | ForEach-Object { $_.Registro.Id })
        [Threading.Monitor]::Enter($sync.TravaIgnorados)
        try { Set-Ignorados $sync $opts.ArqIgnorados @(@($sync.Ignorados) | Where-Object { $_ -and $ids -notcontains $_.Id }) }
        catch { Log "[Erro] Ao gravar os Ignorados: $($_.Exception.Message)" }
        finally { [Threading.Monitor]::Exit($sync.TravaIgnorados) }
        foreach ($v in $sep.Voltaram) {
            $novosEventos += Novo-Evento $v.Achado.Status 'Novo problema' "$($v.Achado.Item) estava nos Ignorados e voltou: $($v.Porque)."
        }
    }
    $novosEventos = @($novosEventos | Where-Object {
            $kEv = "$($_.Achado)"
            if ("$($_.Tipo)" -like 'Recursos: *') { $kEv = 'Desempenho|' + ("$($_.Tipo)".Substring(10) -replace ' voltou ao normal$', ' no limite') }
            -not ($kEv -and $sep.Chaves.ContainsKey($kEv))
        })
    $voltou = @{}
    foreach ($v in $sep.Voltaram) { $voltou[(Get-ChaveAchado $v.Achado.Categoria $v.Achado.Item)] = 1 }

    # O que mudou desde a última verificação
    if ($anterior -and $anterior.Achados) {
        $chave = { param($f) "$($f.Categoria)|$($f.Item)" }
        $antes = @{}; foreach ($f in @($anterior.Achados)) { $antes[(& $chave $f)] = $f }
        $agora = @{}; foreach ($f in $achadosLista) { $agora[(& $chave $f)] = $f }
        foreach ($k in $agora.Keys) {
            $f = $agora[$k]
            if ("$($f.Item)" -like 'Possível força bruta*') { continue }   # já avisada pelos eventos
            if ($sep.Chaves.ContainsKey($k) -or $voltou.ContainsKey($k)) { continue }
            if ($f.Status -in 'Critico', 'Alerta' -and (-not $antes.ContainsKey($k) -or $antes[$k].Status -notin 'Critico', 'Alerta')) {
                $novosEventos += Novo-Evento $f.Status 'Novo problema' "$($f.Item). $($f.Detalhe)"
            }
        }
        # Verificação que falhou agora não prova que o problema acabou
        $semLeitura = @{}
        foreach ($f in $achadosLista) { if ($f.Status -eq 'Erro') { $semLeitura["$($f.Categoria)"] = 1 } }
        foreach ($k in $antes.Keys) {
            $f = $antes[$k]
            if ($semLeitura.ContainsKey("$($f.Categoria)")) { continue }
            if ("$($f.Item)" -like 'Possível força bruta*') { continue }   # já avisada pelos eventos
            if ("$($f.Categoria)" -eq 'Desempenho') { continue }   # o vigia de recursos já avisa quando normaliza
            if ($f.Status -in 'Critico', 'Alerta' -and (-not $agora.ContainsKey($k) -or $agora[$k].Status -notin 'Critico', 'Alerta')) {
                $novosEventos += Novo-Evento 'OK' 'Resolvido' "$($f.Item)"
            }
        }
        $portasAntes = @{}; foreach ($p in @($anterior.Inventario.Portas)) { if ($p) { $portasAntes["$($p.Protocolo)$($p.Porta)"] = 1 } }
        if ($portasAntes.Count -gt 0) {
            foreach ($p in @($invAtual['Portas'])) {
                if ($p -and [int]$p.Porta -ge 49152) { continue }   # portas sorteadas pelo Windows a cada reinício
                if ($p -and -not $portasAntes.ContainsKey("$($p.Protocolo)$($p.Porta)")) {
                    $novosEventos += Novo-Evento 'Alerta' 'Nova porta aberta' "$($p.Protocolo) $($p.Porta) em $($p.Endereco) ($($p.Processo))"
                }
            }
        }
    }
    # Evento do Windows lido em duas verificações seguidas (caiu na virada): fica só uma vez
    $jaVi = @{}
    foreach ($e in @($eventos | Select-Object -Last 300)) { if ($e) { $jaVi["$($e.Data)|$($e.Tipo)|$($e.Mensagem)"] = 1 } }
    $novosEventos = @($novosEventos | Where-Object { $_ -and -not $jaVi.ContainsKey("$($_.Data)|$($_.Tipo)|$($_.Mensagem)") })
    # A regra 10 já descreve o serviço suspeito: não repete como "Novo serviço instalado"
    $txt10 = @($novosEventos | Where-Object { "$($_.Tipo)" -like 'Regra 10:*' } | ForEach-Object { "$($_.Mensagem)" })
    if ($txt10.Count -gt 0) {
        $novosEventos = @($novosEventos | Where-Object {
                $m7 = [regex]::Match("$($_.Mensagem)", "^Serviço '(.+?)':")
                $dup = $false
                if ("$($_.Tipo)" -eq 'Novo serviço instalado' -and $m7.Success) { foreach ($x in $txt10) { if ($x.Contains($m7.Groups[1].Value)) { $dup = $true } } }
                -not $dup
            })
    }
    foreach ($e in $novosEventos) {
        if ("$($e.Tipo)" -like 'Proteção: *' -or "$($e.Tipo)" -like 'Regra *' -or $e.JaRegistrado) { continue }
        Add-Registro $e
    }
    foreach ($e in $novosEventos) { foreach ($k in 'Achado', 'JaRegistrado') { if ($e.PSObject.Properties[$k]) { $e.PSObject.Properties.Remove($k) } } }
    foreach ($e in ($novosEventos | Sort-Object Data)) {
        [void]$eventos.Add($e)
        if ($e.Status -in 'Critico', 'Alerta') { Log "[$($e.Status)] $($e.Tipo): $($e.Mensagem)" }
    }
    while ($eventos.Count -gt 1000) { $eventos.RemoveAt(0) }

    $sync.Etapa = 'Enviando alertas'
    try { Invoke-AlertasCiclo $novosEventos } catch { Log "[Erro] Alertas: $($_.Exception.Message)" }

    $sync.Etapa = 'Montando relatório'
    if ($fbAchados.Count -gt 0) { $achadosLista = [object[]]($achadosLista + $fbAchados) }
    # Contagens calculadas antes: nada de pipeline ou if dentro dos literais (o PowerShell 5.1 falha com isso)
    $todosAchados = $achadosLista
    $sync.ReaplicarIgnorados = $false
    $sync.AchadosAtuais = $todosAchados
    $sep = Split-Achados $todosAchados $sync.Ignorados
    $achadosLista = [object[]]$sep.Visiveis
    $cont = Get-ResumoAchados $achadosLista
    $resumo = $cont.Resumo; $score = $cont.Pontuacao; $crit = $cont.Critico; $alerta = $cont.Alerta
    $agoraTxt = (Get-Date).ToString('s')
    $ultCompTxt = ''
    if ($ultimoCompleto -ne [datetime]::MinValue) { $ultCompTxt = $ultimoCompleto.ToString('s') }
    $eventosRecentes = @($eventos | Select-Object -Last 50)

    $rel = New-Object System.Collections.Specialized.OrderedDictionary
    $rel.Add('Agente', "$($opts.Versao)")
    $rel.Add('Cliente', "$($opts.Cliente)")
    $rel.Add('Maquina', "$env:COMPUTERNAME")
    $rel.Add('DataColeta', $agoraTxt)
    $rel.Add('Admin', [bool]$EhAdmin)
    $rel.Add('Pontuacao', [int]$score)
    $rel.Add('Resumo', $resumo)
    $rel.Add('UltimaCompleta', $ultCompTxt)
    $rel.Add('Achados', $achadosLista)
    $rel.Add('Ignorados', (Get-ListaIgnorados $sync.Ignorados $sep.Chaves))
    $rel.Add('Inventario', $invAtual)
    $rel.Add('EventosRecentes', $eventosRecentes)
    $ponto = New-Object PSObject
    $ponto | Add-Member NoteProperty Data $agoraTxt
    $ponto | Add-Member NoteProperty Pontuacao ([int]$score)
    $ponto | Add-Member NoteProperty Critico ([int]$crit)
    $ponto | Add-Member NoteProperty Alerta ([int]$alerta)
    [void]$historico.Add($ponto)
    while ($historico.Count -gt 3000) { $historico.RemoveAt(0) }

    $sync.Etapa = 'Gravando arquivos'
    Gravar-Json $rel $ArqEstado
    try { Gravar-ResumoSoc $rel } catch { Log "[Erro] Resumo para o SOC: $($_.Exception.Message)" }
    Gravar-Json @($historico) $ArqHist 3
    Gravar-Json @($eventos) $ArqEventos 3
    # Cópia para consolidação (local e pasta central)
    $nomeArq = ('{0}_{1}.json' -f $opts.Cliente, $env:COMPUTERNAME) -replace '[\\/:*?"<>|\s]', '-'
    $dirRel = Join-Path $opts.DirDados 'relatorios'
    if (-not (Test-Path $dirRel)) { New-Item -ItemType Directory -Path $dirRel -Force | Out-Null }
    Gravar-Json $rel (Join-Path $dirRel $nomeArq)
    if ($opts.Central) {
        try {
            $dirC = Join-Path $opts.Central (($opts.Cliente) -replace '[\\/:*?"<>|]', '-')
            if (-not (Test-Path $dirC)) { New-Item -ItemType Directory -Path $dirC -Force -ErrorAction Stop | Out-Null }
            Gravar-Json $rel (Join-Path $dirC $nomeArq)
        } catch { Log "Não consegui gravar na pasta central $($opts.Central): $($_.Exception.Message)" }
    }

    $anterior = New-Object PSObject -Property @{ Achados = $todosAchados; Inventario = $invAtual; DataColeta = $agoraTxt }
    $sync.Etapa = 'Atualizando painel'
    Publicar-Estado $rel
    $sync.UltimaVerificacao = $agoraTxt
    Log ("Verificação concluída em {0:N0}s. Pontuação {1} | críticos {2} | alertas {3}" -f ((Get-Date) - $inicio).TotalSeconds, $score, $crit, $alerta)
}

while (-not $sync.Parar) {
    $inicio = Get-Date
    $script:Completo = $opts.UmaVez -or $sync.ForcarCompleto -or ($ciclos -gt 0 -and (($inicio - $ultimoCompleto).TotalMinutes -ge $opts.IntervaloCompleto))
    $ciclos++
    $sync.ForcarCompleto = $false
    $sync.Status = 'Verificando'
    $sync.Completa = [bool]$script:Completo
    $msgInicio = 'Iniciando verificação rápida...'
    if ($script:Completo) { $msgInicio = 'Iniciando verificação completa...' }
    Log $msgInicio
    try { . $Ciclo }
    catch {
        $er = $_
        Log ("[Erro] Falha na verificação durante '{0}': {1}" -f $sync.Etapa, $er.Exception.Message)
        $tF = 'nulo'; if ($null -ne $script:Findings) { $tF = $script:Findings.GetType().FullName }
        $tI = 'nulo'; if ($null -ne $script:Inventario) { $tI = $script:Inventario.GetType().FullName }
        $detalhe = @(
            '==== ' + (Get-Date).ToString('s') + ' etapa: ' + $sync.Etapa
            'Tipo: ' + $er.Exception.GetType().FullName
            'Linha: ' + $er.InvocationInfo.ScriptLineNumber + ': ' + "$($er.InvocationInfo.Line)".Trim()
            'Pilha do script:'
            "$($er.ScriptStackTrace)"
            'Exceção completa:'
            $er.Exception.ToString()
            'Tipos: Findings=' + $tF + ' Inventario=' + $tI
        ) -join "`r`n"
        try { Add-Content -Path (Join-Path $opts.DirDados 'erro-detalhe.txt') -Value $detalhe -Encoding UTF8 } catch {}
        foreach ($linhaDet in ($detalhe -split "`r`n" | Select-Object -First 25)) { $sync.Log.Enqueue("    $linhaDet") }
        $sync.ErroPainel = "Falha na verificação ($($sync.Etapa)): $($er.Exception.Message)"
    }
    $sync.Etapa = ''

    if ($opts.UmaVez) { break }

    # Depois da primeira verificação (rápida), a completa começa em seguida
    $proxima = if ($ultimoCompleto -eq [datetime]::MinValue) { Get-Date } else { $inicio.AddMinutes($opts.Intervalo) }
    $sync.Proxima = $proxima.ToString('s')
    $sync.Status = 'Aguardando'
    $faltaSoc = $true
    while ((Get-Date) -lt $proxima -and -not $sync.Parar -and -not $sync.VerificarAgora -and -not $sync.ForcarCompleto) {
        if ($sync.ReaplicarIgnorados) { $sync.ReaplicarIgnorados = $false; try { Update-Ignorados } catch { Log "[Erro] Ignorados: $($_.Exception.Message)" } }
        # Acabou de ser ligada ao SOC: manda o resultado da última verificação já, sem esperar a próxima
        if ($faltaSoc -and $rel -and [IO.File]::Exists((Join-Path $opts.DirDados 'soc-envio.json')) -and -not [IO.File]::Exists((Join-Path $opts.DirDados 'soc-resumo.json'))) {
            try { Gravar-ResumoSoc $rel } catch { $faltaSoc = $false; Log "[Erro] Resumo para o SOC: $($_.Exception.Message)" }
        }
        Start-Sleep -Seconds 1
    }
    $sync.VerificarAgora = $false
}
$sync.Status = 'Parado'
}
# =================================================================== FIM DO MOTOR

$sync = [hashtable]::Synchronized(@{
    Log = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
    Status = 'Iniciando'; Proxima = ''; UltimaVerificacao = ''; Completa = $false
    JsonEstado = ''; Parar = $false; VerificarAgora = $false; ForcarCompleto = $false; Etapa = ''; ErroPainel = ''; AlertaUltimo = ''; Recursos = $null
    EventosExternos = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
    Buscas = @{}; BuscaEspacos = (New-Object System.Collections.ArrayList)
    Fila = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'; Sinal = (New-Object System.Threading.AutoResetEvent($false))
    Registros = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'; EstagiosRegras = @{}; NomesRegras = @{}
    Ignorados = @(); TravaIgnorados = (New-Object object); ReaplicarIgnorados = $false; AchadosAtuais = $null
    Aberturas = 0; Tarefa = ''; TarefaDesde = (Get-Date)
    ArqEstado = (Join-Path $DirDados 'estado.json')
})
$opts = @{
    Versao = $VersaoAgente; Cliente = $cfg.Cliente; DirDados = $DirDados; Central = $cfg.Central
    Intervalo = [int]$cfg.Intervalo; IntervaloCompleto = [int]$cfg.IntervaloCompleto; UmaVez = [bool]$UmaVez
    ArqAlertas = $ArqAlertas; FuncoesAlerta = $FuncoesAlerta.ToString(); FuncoesRecursos = $FuncoesRecursos.ToString()
    ArqIgnorados = (Join-Path $DirDados 'ignorados.json'); FuncoesIgnorar = $FuncoesIgnorar.ToString()
}
$sync.Ignorados = @(Read-Ignorados $opts.ArqIgnorados)

function Show-Log {
    $linha = $null
    while ($sync.Log.TryDequeue([ref]$linha)) {
        $cor = if ($linha -match '\[Critico\]') { 'Red' } elseif ($linha -match '\[Alerta\]') { 'Yellow' } else { 'Gray' }
        if (-not $Servico) { Write-Host $linha -ForegroundColor $cor }
    }
}

if ($UmaVez) {
    Write-Host "Mais Detect v$VersaoAgente - coleta única para '$($cfg.Cliente)'" -ForegroundColor Cyan
    $opts.IntervaloCompleto = 0
    & ([scriptblock]::Create($Motor.ToString())) $sync $opts
    Show-Log
    Write-Host "Relatório em $(Join-Path $DirDados 'relatorios')"
    return
}

# ---------------------------------------------------------------- Painel (HTML)
$PainelHtml = @'
<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mais Detect · Mais Dados</title>
<script>(function(){var t="";try{t=localStorage.getItem("md-tema")||""}catch(e){}if(t!=="claro"&&t!=="escuro")t=window.matchMedia&&matchMedia("(prefers-color-scheme:dark)").matches?"escuro":"claro";document.documentElement.setAttribute("data-tema",t)})()</script>
<style>
/* ===== Visual Mais Dados (0.25.3): o mesmo da janela do Windows. Este bloco é igual no Mais Detect e na Central: mudou num, mude no outro. ===== */
:root{color-scheme:light;--bg:#f7f9fd;--pan:#eef3fa;--card:#fff;--tx:#14203d;--mut:#5d6b87;--bd:#dde5f1;--acc:#1e44d8;--acc2:#19b8e6;--link:#1e44d8;--sel:#eaf0ff;--th:#f6f8fc;--hv:#f4f7fe;--trk:#e3e9f4;--seg:#fff;--lon:#1a37b8;--lonb:#dfe7fb;
 --critico:#d92d20;--alerta:#b54f02;--info:#1e6fd9;--ok:#0b8542;--erro:#7a5af8;--critico-s:#feeceb;--alerta-s:#fff3e2;--info-s:#e8f1fd;--ok-s:#e5f7ed;--erro-s:#f0ecff;--cinza-s:#eef1f6;
 --critico-b:rgba(217,45,32,.3);--alerta-b:rgba(181,79,2,.3);--info-b:rgba(30,111,217,.3);--ok-b:rgba(11,133,66,.3);--erro-b:rgba(122,90,248,.3);
 --gcr:#e5484d;--gal:#eda100;--gin:#4a8cf0;--gok:#2fae74;--ger:#7a5af8;--m1:#0a1659;--m2:#1a37a8;--m3:#1b6fc4;--botao:#fff;--campo:#fff;--bdcampo:#aab5ca;--rol:#c3cbdc;--pri:var(--acc);--hover:var(--hv);--sombra:none}
:root[data-tema=escuro]{color-scheme:dark;--bg:#2b3753;--pan:#32405f;--card:#394867;--tx:#f6f8fd;--mut:#ccd6ea;--bd:#52648c;--acc:#3a66fa;--acc2:#22c3f0;--link:#a9c4ff;--sel:#435c9e;--th:#334160;--hv:#445477;--trk:#52648c;--seg:#435c9e;--lon:#fff;--lonb:#52648c;
 --critico:#ffb3ab;--alerta:#ffd27a;--info:#a9d4ff;--ok:#7deeb8;--erro:#d6c9ff;--critico-s:#6a3a46;--alerta-s:#5e4e32;--info-s:#345683;--ok-s:#2b5c4b;--erro-s:#504a88;--cinza-s:#4b5b80;
 --critico-b:rgba(255,179,171,.35);--alerta-b:rgba(255,210,122,.35);--info-b:rgba(169,212,255,.35);--ok-b:rgba(125,238,184,.35);--erro-b:rgba(214,201,255,.35);
 --gcr:#ff8a80;--gal:#ffd27a;--gin:#7fb6ff;--gok:#5fd6a0;--ger:#d6c9ff;--m1:#0d1a4d;--m2:#1c3590;--m3:#1f5ea6;--botao:#46577c;--campo:#303d5c;--bdcampo:#7a8cb5;--rol:#7f91ba}
*{box-sizing:border-box}
body{margin:0;font:13.5px/1.42 "Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--tx);-webkit-font-smoothing:antialiased}
b,strong,th,h1,h2,h3{font-weight:600}a{color:var(--link);text-decoration:none;cursor:pointer}a:hover{text-decoration:underline}
.oculto{display:none!important}.sub{color:var(--mut);font-size:13px}.det{color:var(--mut);font-size:12.5px;overflow-wrap:anywhere}.nw{white-space:nowrap}.num{text-align:right;font-variant-numeric:tabular-nums}
.ic{width:17px;height:17px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
:focus-visible{outline:2px solid var(--acc2);outline-offset:2px}
@keyframes p{50%{opacity:.35}}
/* botões, campos */
button{font:inherit;font-size:13px;padding:6px 13px;border-radius:9px;border:1px solid var(--bd);background:var(--botao);color:var(--tx);cursor:pointer}
button:hover:not(:disabled){background:var(--hv)}button:disabled{opacity:.5;cursor:default}
button.pri{background:var(--acc);border-color:var(--acc);color:#fff;font-weight:600}button.pri:hover:not(:disabled){background:var(--acc);filter:brightness(1.1)}
button.per{color:var(--critico);border-color:var(--critico-b)}button.per:hover:not(:disabled){background:var(--critico-s)}
.lnk{border:0!important;background:none!important;color:var(--link)!important;padding:0;font:inherit;font-size:inherit;font-weight:600;cursor:pointer}.lnk:hover{text-decoration:underline}
input,select,textarea{font:inherit;color:var(--tx)}
input:not([type=checkbox]):not([type=radio]),select,textarea{max-width:100%;padding:7px 10px;border-radius:9px!important;border:1px solid var(--bdcampo)!important;background:var(--campo)!important}
input:focus-visible,select:focus-visible,textarea:focus-visible{outline-offset:-1px}input::placeholder,textarea::placeholder{color:var(--mut);opacity:.8}
input[type=checkbox],input[type=radio]{width:16px;height:16px;accent-color:var(--acc);flex:none}
/* moldura: menu azul à esquerda e folha clara à direita */
.app{display:grid;grid-template-columns:236px minmax(0,1fr);background-color:var(--m1);background-image:radial-gradient(420px 420px at 60px 46%,var(--m3),transparent),radial-gradient(420px 380px at 180px 90%,#3429a3,transparent),linear-gradient(150deg,var(--m1),var(--m2))}
.lado{color:#d6e0fb;display:flex;flex-direction:column;min-width:0;min-height:0;padding:8px 0 2px 12px}
.lado .marca{display:flex;gap:11px;align-items:center;padding:4px 12px 6px 6px;color:#fff}.lado .marca img{width:36px;height:36px;border-radius:9px;flex:none}
.lado .marca div{flex:1;min-width:0}.lado .marca b{display:block;font-size:16px;line-height:1.2;white-space:nowrap}.lado .marca small{display:block;font-size:12px;color:#c3d0f5}
.lado .rec{all:unset;box-sizing:border-box;width:26px;height:26px;display:grid;place-items:center;border-radius:8px;border:1px solid rgba(255,255,255,.2);background:rgba(255,255,255,.09);color:#fff;cursor:pointer;flex:none}
.lado .rec:hover{background:rgba(255,255,255,.2)}.lado .rec:focus-visible,.lado nav button:focus-visible,.lado nav a:focus-visible{outline:2px solid var(--acc2);outline-offset:-2px}.lado .rec .ic{width:14px;height:14px}
.lado nav{flex:1;min-height:0;overflow-y:auto;overflow-x:hidden;scrollbar-width:none;display:flex;flex-direction:column;padding-bottom:16px}.lado nav::-webkit-scrollbar{display:none}
.lado .grupo{font-size:11px;letter-spacing:.05em;text-transform:uppercase;color:#b3c2ee;padding:9px 0 3px 12px;flex:none}
.lado nav button,.lado nav a{all:unset;box-sizing:border-box;flex:none;height:32px;display:flex;align-items:center;gap:11px;padding:0 12px;position:relative;font-size:13.5px;color:#d6e0fb;cursor:pointer;border-radius:16px 0 0 16px;min-width:0}
.lado nav span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.lado nav button:hover:not(.on),.lado nav a:hover:not(.on){background:rgba(255,255,255,.1);color:#fff}
.lado nav .on{background:var(--bg);color:var(--lon);font-weight:600;z-index:1}
.lado nav .on::before,.lado nav .on::after{content:"";position:absolute;right:0;width:16px;height:16px;pointer-events:none;background:radial-gradient(circle at 0 0,transparent 15.5px,var(--bg) 16px)}
.lado nav .on::before{top:-16px}.lado nav .on::after{bottom:-16px;transform:scaleY(-1)}
.lado nav i{font-style:normal;font-size:11.5px;font-weight:600;border-radius:9px;background:rgba(255,255,255,.17);color:#fff;padding:0 7px;line-height:18px;flex:none}.lado nav .on i{background:var(--lonb);color:inherit}
.lado nav a .pt{width:9px;height:9px;border-radius:50%;flex:none;margin:0 4px;box-shadow:0 0 0 2px rgba(255,255,255,.25)}.lado nav a.off{opacity:.55}
.maq{margin:6px 14px 4px 0;border:1px solid rgba(255,255,255,.17);background:rgba(255,255,255,.09);border-radius:14px;padding:8px 11px;display:flex;gap:11px;align-items:center;color:#fff}
.maq>div{flex:1;min-width:0}.maq b,.maq small{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.maq small{color:#c8d4f7;font-size:12px}
.principal{min-width:0;min-height:0;background:var(--bg);display:flex;flex-direction:column}
.barra{display:flex;align-items:center;gap:8px;margin:0 22px;padding:11px 0 10px;border-bottom:1px solid var(--bd);flex:none}
.trilha{flex:1;min-width:0;display:flex;align-items:center;gap:8px;color:var(--mut);white-space:nowrap;overflow:hidden}.trilha b{color:var(--tx);overflow:hidden;text-overflow:ellipsis}.trilha a{color:inherit}.trilha .ic{width:12px;height:12px}
.pill{border:1px solid var(--bd);background:var(--card);border-radius:16px;min-height:32px;display:inline-flex;align-items:center;gap:8px;padding:0 13px;color:var(--tx);font-size:13px;min-width:0}
.pill>span:last-child{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.vivo{width:8px;height:8px;border-radius:50%;background:var(--gok);flex:none}.run .vivo{background:var(--gal);animation:p 1s infinite}.off .vivo{background:var(--gcr)}
.redondo{width:32px;height:32px;padding:0;border-radius:50%;display:grid;place-items:center;flex:none;background:var(--card)}.redondo .ic{width:16px;height:16px}
.corpo{padding:16px 22px 24px;flex:1;min-width:0}
.cabp{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px}.cabp>div:first-child{flex:1;min-width:200px}.cabp h1{margin:0;font-size:20px;line-height:1.25}.cabp .sub{font-size:12.5px}
.acoes{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.acoes button,.btx{display:inline-flex;align-items:center;gap:7px;white-space:nowrap}.acoes .ic{width:14px;height:14px}
@media (min-width:901px){
 .app{height:100vh;padding:10px 10px 10px 0;overflow:hidden}.principal{border-radius:22px;overflow:hidden}.corpo{overflow-y:auto;scrollbar-width:thin;scrollbar-color:var(--rol) transparent}
 .estreito .app{grid-template-columns:72px minmax(0,1fr)}.estreito .lado .marca{flex-direction:column;gap:7px;padding:4px 12px 6px 0}.estreito .lado .marca div,.estreito .lado nav i,.estreito .maq>div{display:none}.estreito .lado nav span:not(.pt){display:none}
 .estreito .rec .ic{transform:scaleX(-1)}.estreito .lado .grupo{height:1px;padding:0;margin:8px 22px 8px 8px;background:rgba(255,255,255,.2);font-size:0}.estreito .lado nav button,.estreito .lado nav a{padding:0 0 0 16px}.estreito .maq{justify-content:center;margin-right:12px}
}
/* painel: moldura azulada com o miolo branco */
.pn,.box,.scroll,.cards{border:1px solid var(--bd);border-radius:14px;margin:0 0 16px;min-width:0}
.pn{background:var(--pan);padding:0 6px 6px}
.pcab{display:flex;align-items:center;gap:9px;flex-wrap:wrap;min-height:44px;padding:6px 10px}.pcab h2,.pcab h3,.pcab>b{margin:0!important;font-size:15px;line-height:1.3;white-space:normal}.pcab h2,.pcab h3{flex:1 1 auto}.pcab .fim{margin-left:auto}.pcab .chips{margin:0}
.pcab .sec-h{margin:0;flex:1 1 auto}.pcab .linha{flex:1}
.box,.scroll,.cards,.cx{background:var(--card)}
.cx{border:1px solid var(--bd);border-radius:10px;min-width:0}
.box{padding:14px 16px}
.box,.scroll,.cards{border-width:6px;border-color:var(--pan);box-shadow:0 0 0 1px var(--bd);margin:1px 1px 17px;border-radius:14px}
.pn .box,.pn .scroll,.pn .cards,.box .scroll,.box .box,.modal .scroll{border-width:1px;border-color:var(--bd);box-shadow:none;border-radius:10px;margin:0}
.pn>*+.box,.pn>*+.scroll,.pn>.box+*,.pn>.scroll+*{margin-top:8px}.pn>.pcab+*{margin-top:0!important}
.pn>p,.pn>.linha,.pn>.det,.pn>.sub,.pn>label,.pn>details,.pn>.bts{margin:0 10px 8px}.pn>.vazio{background:var(--card);border-radius:10px;border:1px solid var(--bd)}
.pn>.aviso,.pn>.msg{margin:0 0 8px}.pn>.aviso:last-child,.pn>.msg:last-child{margin-bottom:0}
h2,h3{font-size:15px;margin:16px 0 8px}
#conteudo>*+.pn,#conteudo>div>*+.pn{margin-top:16px}#conteudo>p:first-child{margin-top:0}.pn>.cards+*{margin-top:8px!important}.chips+.chips{margin-left:10px}
.box>p:first-child,.box>label:first-child{margin-top:0}.box>p:last-child{margin-bottom:0}
/* números lado a lado, separados por riscos */
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px 0;padding:14px 0;overflow:hidden}
.card{padding:0 16px;border-left:1px solid var(--bd);margin-left:-1px;min-width:0}
.card .l{display:flex;align-items:center;gap:9px;color:var(--mut);font-size:13px;min-height:26px}.card .n{font-size:24px;font-weight:600;line-height:1.25;margin-top:4px;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}.card .ks{font-size:12.5px;color:var(--mut)}
.ki{--k:var(--info);--ks:var(--info-s);width:26px;height:26px;border-radius:8px;display:grid;place-items:center;background:var(--ks);color:var(--k);flex:none}.ki .ic{width:15px;height:15px}
.k-cr .ki,.ki.Critico{--k:var(--critico);--ks:var(--critico-s)}.k-al .ki,.ki.Alerta{--k:var(--alerta);--ks:var(--alerta-s)}.k-ok .ki,.ki.OK{--k:var(--ok);--ks:var(--ok-s)}.k-er .ki,.ki.Erro{--k:var(--erro);--ks:var(--erro-s)}
/* selos, avisos, filtros */
.tag{display:inline-block;padding:1px 8px;border-radius:7px;font-size:12px;font-weight:600;white-space:nowrap;border:1px solid var(--bd);background:var(--cinza-s);color:var(--mut)}
.tag.Critico{background:var(--critico-s);color:var(--critico);border-color:var(--critico-b)}.tag.Alerta{background:var(--alerta-s);color:var(--alerta);border-color:var(--alerta-b)}.tag.Info{background:var(--info-s);color:var(--info);border-color:var(--info-b)}.tag.OK{background:var(--ok-s);color:var(--ok);border-color:var(--ok-b)}.tag.Erro{background:var(--erro-s);color:var(--erro);border-color:var(--erro-b)}
.aviso,.msg{border-radius:11px;padding:11px 14px;margin:0 0 14px;border:1px solid var(--bd);background:var(--card)}.aviso>b:first-child{display:block;margin-bottom:2px}
.aviso.ok,.msg.ok{background:var(--ok-s);border-color:var(--ok-b)}.aviso.al,.msg.aviso{background:var(--alerta-s);border-color:var(--alerta-b)}.aviso.er,.msg.erro{background:var(--critico-s);border-color:var(--critico-b)}.aviso.in{background:var(--info-s);border-color:var(--info-b)}
.aviso.ok>b:first-child,.msg.ok{color:var(--ok)}.aviso.al>b:first-child,.msg.aviso{color:var(--alerta)}.aviso.er>b:first-child,.msg.erro{color:var(--critico)}.aviso.in>b:first-child{color:var(--info)}.aviso .det{color:var(--tx)}
.chips,.seg,.est{display:inline-flex;flex-wrap:wrap;gap:2px;border:1px solid var(--bd);border-radius:10px;padding:2px;background:var(--pan)}.chips{margin-bottom:12px}
.chips button,.seg button,.est button{border:1px solid transparent;background:transparent;color:var(--mut);font-size:12.5px;padding:3px 11px;border-radius:8px}
.chips button:hover:not(:disabled),.seg button:hover:not(:disabled),.est button:hover:not(:disabled){color:var(--tx);background:var(--hv)}
.chips button.on,.seg button.on{background:var(--seg);border-color:var(--bd);color:var(--tx);font-weight:600}
/* tabelas */
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}.scroll>table{min-width:620px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 14px;vertical-align:top;border-top:1px solid var(--bd)}thead tr:first-child>th{border-top:0}
th{font-size:12.5px;font-weight:400;color:var(--mut);white-space:nowrap}th.num,td.num{text-align:right}
tbody tr:hover>td{background:var(--hv)}tr.cli,tr.clic{cursor:pointer}tr.cli:focus-visible{outline-offset:-2px}
.vazio{color:var(--mut);padding:18px;text-align:center}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:5px 18px}.kv div{overflow-wrap:anywhere;min-width:0}.kv div:nth-child(odd){color:var(--mut)}
.linha{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
summary{cursor:pointer}
/* visão geral */
.dois{display:grid;grid-template-columns:minmax(0,1.9fr) minmax(250px,1.05fr);gap:16px}.dois>.pn,.pn.enche{display:flex;flex-direction:column}.dois .cx{flex:1;display:flex;flex-direction:column}
.mini3{display:grid;grid-template-columns:repeat(3,1fr);margin:0 14px;border-bottom:1px solid var(--bd);padding:10px 0 9px}.mini3 div+div{border-left:1px solid var(--bd);padding-left:14px}.mini3 span{display:block;color:var(--mut);font-size:12.5px}.mini3 b{font-size:17px}
.legl{display:flex;gap:16px;justify-content:flex-end;padding:8px 14px 2px;color:var(--mut);font-size:12.5px}.legl svg{vertical-align:middle;margin-right:5px}
.graf{position:relative;padding:0 14px 8px}.graf svg{display:block;width:100%}.graf svg text{font-size:11px;fill:var(--mut)}
.dica{position:absolute;pointer-events:none;background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:5px 10px;font-size:12px;white-space:nowrap;color:var(--mut)}.dica b{display:block;color:var(--tx)}
.rosca{display:block;width:170px;height:170px;margin:auto}.rosca text{text-anchor:middle}
.leg{display:grid;grid-template-columns:auto 1fr auto 42px;gap:6px 9px;align-items:center;padding:9px 14px;border-top:1px solid var(--bd)}.leg i{width:9px;height:9px;border-radius:50%}.leg span:last-child,.leg .pc{text-align:right;color:var(--mut);font-size:12.5px}
.pede{margin:0 10px 10px;border-radius:9px;padding:7px 11px;display:flex;gap:8px;align-items:center}.pede .lnk{margin-left:auto}.pede.er{background:var(--critico-s)}.pede.al{background:var(--alerta-s)}.pede.ok{background:var(--ok-s)}.pede.er .ic,.pede.er .lnk{color:var(--critico)!important}.pede.al .ic,.pede.al .lnk{color:var(--alerta)!important}.pede.ok .ic{color:var(--ok)}
.barra-m{margin-bottom:10px}.barra-m div{display:flex;justify-content:space-between;color:var(--mut);margin-bottom:4px}.barra-m div b{color:var(--tx);font-variant-numeric:tabular-nums}
.barra-m i{display:block;height:7px;border-radius:7px;background:var(--trk);overflow:hidden}.barra-m i s{display:block;height:100%;border-radius:7px;background:var(--gin)}
.evs{display:grid;grid-template-columns:26px minmax(0,1fr) auto;gap:0 10px;padding:12px 13px 2px}.evs .f{display:flex;flex-direction:column;align-items:center}.evs .f:not(:nth-last-child(3))::after{content:"";flex:1;width:1px;background:var(--bd)}
.evs .ki{border-radius:50%;border:1px solid var(--k)}.evs .ki .ic{width:13px;height:13px}.evs .t{padding-bottom:10px}.evs .t b{display:block}.evs .t span,.evs .h{color:var(--mut);font-size:12.5px}
.ipl{padding:6px 13px 7px;display:flex;gap:8px}.ipl+.ipl{border-top:1px solid var(--bd)}.ipl div{flex:1;min-width:0}.ipl b,.ipl div span{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.ipl span{color:var(--mut);font-size:12.5px}
/* diálogos */
.mod,.modal{position:fixed;inset:0;background:rgba(8,14,40,.55);display:flex;align-items:center;justify-content:center;z-index:900;padding:16px;overflow:auto}
.mod-c,.modal>.box{background:var(--card);color:var(--tx);border:1px solid var(--bd);border-radius:16px;padding:20px 22px;width:min(560px,100%);max-height:90vh;overflow:auto;box-shadow:0 18px 50px rgba(8,14,40,.35);margin:0}
@media (max-width:1100px){.dois{grid-template-columns:1fr;gap:0}}
@media (max-width:900px){
 .app{grid-template-columns:minmax(0,1fr)}.lado{padding:10px 12px 0;position:relative}.lado .rec,.lado .grupo,.lado nav .on::before,.lado nav .on::after{display:none}.maq{position:absolute;top:8px;right:0;padding:6px 10px;max-width:46%}
 .lado nav{flex-direction:row;overflow-x:auto;gap:4px;padding:6px 0 10px}.lado nav button,.lado nav a{border-radius:16px;flex:none}
 .principal{border-radius:20px 20px 0 0;min-height:80vh}.barra{margin:0 14px;flex-wrap:wrap}.trilha{flex-basis:100%}.corpo{padding:14px 14px 24px}
}
@media (max-width:600px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.kv{grid-template-columns:1fr;gap:0}.kv div:nth-child(odd){margin-top:8px;font-size:12px}th,td{padding:7px 10px}.scroll>table{min-width:560px}.card .n{font-size:21px}}
/* entrada com senha */
.trava{position:fixed;inset:0;height:auto!important;z-index:10000;display:flex;align-items:center;justify-content:center;padding:16px!important}
.trava .mod-c{width:min(340px,100%);padding:26px 28px;text-align:center;border:0}.trava img{width:56px;height:56px;border-radius:12px;display:block;margin:0 auto 12px}.trava b{font-size:18px}.trava .sub{margin:4px 0 14px}
.trava input,.trava button{width:100%;padding:9px 12px!important;font-size:14px}.trava [role=alert]{color:var(--critico);min-height:20px;margin:8px 0;font-size:13px}
/* ===== Só do Mais Detect ===== */
.painel-geral,.col-dir{display:none}.pronto[data-aba=achados] .cabp{display:none}
.pronto[data-aba=achados] .postura-p,.pronto[data-aba=achados] .dois-p,.pronto[data-aba=achados] .col-dir{display:block}
.area{display:grid;grid-template-columns:minmax(0,1fr)}
.pronto[data-aba=achados] .area{grid-template-columns:minmax(0,1fr) 306px;grid-template-rows:auto auto 1fr;grid-template-areas:"p d" "g d" "c d";column-gap:18px}
.pronto[data-aba=achados] .postura-p{grid-area:p}.pronto[data-aba=achados] .dois-p{grid-area:g}.pronto[data-aba=achados] .area>.cont{grid-area:c}
.pronto[data-aba=achados] .col-dir{grid-area:d;border-left:1px solid var(--bd);padding-left:18px}
.quando{flex:1;min-width:0;color:var(--mut);font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.postura-p .pcab{flex-wrap:nowrap}.postura-p .pcab>b{white-space:nowrap}#posAc{margin-left:auto}@media (min-width:761px){#posAc .acoes{flex-wrap:nowrap}}@media (min-width:1171px) and (max-width:1420px),(min-width:761px) and (max-width:1100px){.quando{display:none}}
.postura-p .cards{grid-template-columns:repeat(4,minmax(0,1fr))}
#rodape{margin:14px 0 0;font-size:12px}
@media (max-width:1380px){.pronto[data-aba=achados] .area{grid-template-columns:minmax(0,1fr) 264px;column-gap:12px}.pronto[data-aba=achados] .col-dir{padding-left:12px}}
@media (max-width:1170px){.pronto[data-aba=achados] .area{grid-template-columns:minmax(0,1fr);grid-template-rows:none;grid-template-areas:"p" "d" "g" "c"}.pronto[data-aba=achados] .col-dir{border:0;padding:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0 16px;align-items:start}}
@media (max-width:760px){.postura-p .pcab{flex-wrap:wrap}#posAc{margin:0}.pronto[data-aba=achados] .col-dir{grid-template-columns:minmax(0,1fr)}.postura-p .cards{grid-template-columns:repeat(2,minmax(0,1fr))}.quando{flex-basis:100%}}
.box div[style*="max-width:620px"]{max-width:1100px!important;align-items:start;column-gap:24px!important}
@media (min-width:900px){.box div[style*="max-width:620px"]{grid-template-columns:repeat(2,minmax(0,1fr))}}
.box div[style*="max-width:620px"] textarea{min-height:72px;max-height:180px;resize:vertical}
.it{display:flex;gap:12px;padding:12px 14px;border-top:1px solid var(--bd)}.it:first-child{border-top:0}.it>.ic{width:18px;height:18px;margin-top:3px;color:var(--link)}.it>div:nth-of-type(1){flex:1;min-width:0;overflow-wrap:anywhere}.it p{margin:3px 0}.it code{display:inline-block;margin-top:5px;padding:4px 8px;border:1px solid var(--bd);border-radius:6px;font-size:12px}.it .bts,.bts{display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start}
.imp{display:grid;grid-template-columns:minmax(0,1fr) 290px;gap:16px}.imp label{display:block;margin:8px 0}.imp aside label.ck{display:flex;gap:8px}.imp input[type=text],.imp textarea,.mod-c input:not([type=checkbox]){width:100%;margin-top:4px}
@media (max-width:1100px){.imp{grid-template-columns:minmax(0,1fr)}}@media (max-width:760px){.it{flex-wrap:wrap}.it>div:nth-of-type(1){flex-basis:80%}}
.sec-h{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.sec-h b{font-size:15px}.sec-h>span:not(.tag){color:var(--mut);font-size:12.5px;flex:1}
/* aba Limpeza */
.lp-ini{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(240px,1fr);gap:24px}.lp-lado{border-left:1px solid var(--bd);padding-left:24px}.lp-lado select{width:100%;margin-top:4px}
.lp-fer{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px}.lp-fer input[type=search]{flex:1 1 200px}
.lp-onde{min-width:270px}.lp-op{display:flex;gap:9px;align-items:flex-start;margin:8px 0}.lp-op input{margin-top:2px}.lp-op .det{display:block}
@media (max-width:1000px){.lp-ini{grid-template-columns:1fr}.lp-lado{border-left:0;padding-left:0}}
/* abas Regras e Logs, detalhes do achado */
.fp{margin-top:14px;border-top:1px solid var(--bd);padding-top:10px}.fp summary{color:var(--mut);font-size:12.5px}
.mod-c textarea,#rgEss{width:100%;max-width:520px;margin-top:4px}
.exp-r{display:flex;gap:8px 26px;flex-wrap:wrap;color:var(--mut)}.exp-r b{color:var(--tx)}.exp-r i{display:inline-block;width:9px;height:9px;border-radius:9px;margin-right:7px}
.tr-r small{display:block;color:var(--mut);font-size:12.5px;margin-top:2px}.tr-r .gr td{background:var(--pan)!important;font-weight:600}.n-r{color:var(--mut);width:38px}.c-r{text-align:center}
.obs-o,.tr-r small.obs-o{color:var(--alerta)}.obs-d{color:var(--critico)}
.est{flex-wrap:nowrap}.est .onA{background:var(--ok-s)!important;color:var(--ok)!important;border-color:var(--ok-b);font-weight:600}.est .onO{background:var(--alerta-s)!important;color:var(--alerta)!important;border-color:var(--alerta-b);font-weight:600}.est .onD{background:var(--critico-s)!important;color:var(--critico)!important;border-color:var(--critico-b);font-weight:600}
.lg-f{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;margin-bottom:12px}.lg-f label{font-size:12.5px;color:var(--mut);display:block}.lg-f select,.lg-f input{display:block;margin-top:3px;height:34px;padding:5px 8px;font-size:13px;max-width:230px}
.lg-f .bus{flex:1 1 190px}.lg-f .bus input{width:100%;max-width:none}.lg-f .dt{display:none}.lg-f.datas .dt{display:block}.lg-f .bts{display:flex;gap:8px}
#impressao{display:none}
/* ===== Relatório exportado (PDF) v0.12.1: mesmo visual do painel, segue o tema claro/escuro do Windows ===== */
@media print{
 @page{size:A4;margin:0}
 html,body,*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 html,body{background:var(--bg)!important;color:var(--tx)}
 body{font-size:9.6pt;line-height:1.42}
 .app{display:none!important}#impressao{display:block;padding:11mm 10mm;-webkit-box-decoration-break:clone;box-decoration-break:clone}
 #impressao .cab{position:relative;display:flex;align-items:center;gap:16px;margin:0 0 12px;padding:16px 20px 18px;border:0;border-radius:14px;overflow:hidden;color:#fff;
  background:radial-gradient(circle at 92% 0%,rgba(34,195,240,.35),transparent 45%),linear-gradient(120deg,#0a1659 0%,#132a9c 60%,#1e44d8 100%)}
 #impressao .cab::after{content:"";position:absolute;left:0;right:0;bottom:0;height:4px;background:linear-gradient(90deg,#1e44d8,#19b8e6)}
 #impressao .cab img{width:58px;height:58px;border-radius:12px;flex:none;box-shadow:0 0 0 2px rgba(255,255,255,.25)}
 #impressao .cab .t{flex:1;min-width:0}
 #impressao .empresa{color:#8fe3fa;font-size:8.5pt;letter-spacing:.14em}
 #impressao h1{color:#fff;font-size:19pt;margin:1px 0 3px;font-weight:700;letter-spacing:-.01em}
 #impressao .meta{color:#cdd7f7;font-size:8.8pt}#impressao .meta b{color:#fff}
 #impressao .nota{flex:none;text-align:center;background:rgba(255,255,255,.1);border:1px solid rgba(255,255,255,.22);border-radius:12px;padding:8px 16px}
 #impressao .nota span{display:block;font-size:7.5pt;text-transform:uppercase;letter-spacing:.1em;color:#cdd7f7}
 #impressao .nota b{display:block;font-size:26pt;line-height:1.05;color:#fff}
 #impressao .nota i{font-style:normal;font-size:8pt;color:#cdd7f7}
 #impressao .resumo{display:grid;grid-template-columns:repeat(auto-fit,minmax(0,1fr));gap:8px;margin:0 0 6px}
 #impressao .resumo div{background:var(--card);border:1px solid var(--bd);border-left:4px solid var(--k,var(--acc));border-radius:10px;padding:8px 12px;font-size:7.8pt;text-transform:uppercase;letter-spacing:.07em;color:var(--mut);break-inside:avoid}
 #impressao .resumo b{display:block;font-size:17pt;line-height:1.2;letter-spacing:0;text-transform:none;color:var(--k,var(--tx))}
 #impressao h2{font-size:12pt;color:var(--tx);margin:18px 0 8px;padding-left:10px;border-left:4px solid var(--acc2);break-after:avoid;font-weight:650}
 #impressao p{margin:6px 0}
 #impressao .det{color:var(--mut);font-size:8.8pt}
 #impressao table{width:100%;border-collapse:separate;border-spacing:0;background:var(--card);border:1px solid var(--bd);border-radius:10px;margin:0 0 4px}
 #impressao th{background:var(--th);color:var(--mut);font-size:7.6pt;letter-spacing:.07em;text-transform:uppercase;font-weight:650;padding:7px 9px;border-bottom:1px solid var(--bd)}
 #impressao th:first-child{border-top-left-radius:10px}#impressao th:last-child{border-top-right-radius:10px}
 #impressao td{padding:6px 9px;border-bottom:1px solid var(--bd);vertical-align:top}
 #impressao tbody tr:last-child>td{border-bottom:0}
 #impressao tbody tr:last-child>td:first-child{border-bottom-left-radius:10px}#impressao tbody tr:last-child>td:last-child{border-bottom-right-radius:10px}
 #impressao tbody tr:nth-child(even)>td{background:var(--hv)}
 #impressao tbody tr:hover>td{background:inherit}
 #impressao tr{break-inside:avoid}#impressao thead{display:table-header-group}
 #impressao td b{color:var(--tx)}
 #impressao .tag{font-size:7.8pt;padding:1px 7px}
 #impressao .aviso-rel{background:var(--alerta-s);border:1px solid var(--bd);border-left:4px solid var(--alerta);border-radius:10px;padding:8px 12px;margin:8px 0}
 #impressao .rod{margin-top:22px;padding-top:8px;border-top:1px solid var(--bd);color:var(--mut);font-size:8pt;display:flex;justify-content:space-between;gap:12px}
 #impressao .rod b{color:var(--acc)}
}
</style></head><body data-aba="achados"><div class="app">
<aside class="lado">
 <div class="marca"><img src="data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAQDAwMDAgQDAwMEBAQFBgoGBgUFBgwICQcKDgwPDg4MDQ0PERYTDxAVEQ0NExoTFRcYGRkZDxIbHRsYHRYYGRj/2wBDAQQEBAYFBgsGBgsYEA0QGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBj/wAARCACAAIADASIAAhEBAxEB/8QAHAAAAgMBAQEBAAAAAAAAAAAAAQIAAwYFBwQI/8QANxAAAQMDAwIEBQEFCQAAAAAAAQACAwQFEQYSITFBBxNRYRQiMnGBoRUWYpHBCCMkQlNyscLw/8QAGwEAAgMBAQEAAAAAAAAAAAAAAgMAAQQFBgf/xAAsEQACAgEDAwIEBwEAAAAAAAABAgADEQQhMQUSQVFxBhOB8FKRobHB0fHh/9oADAMBAAIRAxEAPwD8U5Kiii+nETi5xK3bhwl57q0jISEbeqqGDFQIRI9Sp3woYWYhGQVURgq8hIW57KpcrTtd2SkEIKSS4HumB45VTXdASnypJLA70ThxwqspgVJJaHHCdryFSCnBRAyRQUUgOUwKYyxbLCgRlFRLIgcSpwIPPRDkq0gEcpCCDjsqBjBF7coEInqooYQMrc3I4VZBCvIwkc3KqXK07XcdUinQqSS7KcH3VLXZTgqSSwH3TtVQPdM0qSQ9UUqbj1H5W5lkIhzwiDlICCeqbpwUhhFssKBGRhFQ8BKIggysjHGEpAwrSARykI2nB5VCGDF7oEI91O+FUIGVuaDk90hGCrSgRnspLlSdrueiQjBwjg5wOqkktB7phyqmu7EpwVJJYvSfAu22m5+LAp7zbaWvphQ1D/JqohIzcA3BweMjleaDhaHR02qoNTNfo8yi5+S/Bi2Z2YG76+MdF0rE7h2zD1ihrtDdUj9hKkdxOANuc+J+hLjX+E7deO0c3StrbcgduBbGCPOzfjfj0WI1z4c2Ooo5a3TlKygrGAu8iMnypvYA/SfTHHsvOJ6jWI8TH1NQ+b95PNySdm4P2Y/2/T+F6Ja7nfRp5o1BI51cJHZLtudufl+nhdHpegXUH5RU+/35nhX6Xf0g1X6fUFtlyCxPcfJA/D6Tyez0D7lfaeh6b3/OT2aOT+i9BuOlbRLaqhtHQRQz7CY3tByHDkd/wvk0rbmOvN1u4aNjp3ww+mN2XEfldO3X2Ov1LX21paBBjyz3djh36rqdN0FFdPbqACXJA9t+PT/J2Opay6y4mgkCsAn9Pz/2eXUzN1bDHI3IMjQ5p9yMhepTac03EC6W20jGZwC84H25Kxeord+z9asLG7Yp5GSsx2JcMj+ef5rUa7AOl3ZAP+IZ1H3WPptC6WvUm1AxT1Hv+8f1C1tQ9AqcqH9Pp+0quGi7NXUTnW4MpZerJInboyfQjJ4+yw1FY66t1AbRs8uZriJC7owDqf8A3XK1mgY61rKtz2vFIcbd3A398fhdSgMB8RrsGbd/w8Qz3J/zf9U19Fp9atN4Ts7jgj15/qCmtv0bXUlu/tGQfy/uSHTGmrVTNFVFTyEjBmq3DJPtk4C+K96Kt9ZROqbMxtPOBuaxhzHL7D0+4XC14yr/AHlEk4cYDG0QHHyj1H3z/RaTQUdYzTTviWvERl/uA7sMc49sp1Z0+o1L6A0AKM7+dvP2YlxqNPp11wuJJxt438fYma0fpmmu0k9XcGudDA8RiEHbvdjJz7D0Wimg0CKqWgmjt0UrDtfkOZtI7blxqLU8Fj1TdIXxOloZqpzt0fVrs4yB3BWj8rS2rI3ujZBPIBl7mtMcrPQk9f8AlK6emnNHyqQhsBOQw59v+Zjdc94uNt3cKyBjtPHvPLro2jZe6lluc51IJCInHnLV87XepXQv9qNmv81CJDIxoD2OPBLT0z7rmLyd6MljKwwQTt6T1FLB61ZTkEDefQth4aXKkteuRU1lTFTx/Cys3yuDW5IGBkrHDqiuojdrBvSXrNMNTS9DHAYEfnPXa+XSL9VP1Cy5wmtJ3ZFWCzO3bnb9lnL9q2B0T4rfN5sjsjzAPlZ757rDDHojnK6g6xZWhSlAufPmcqjoVdbK1jF+0YGfQcCehRaoslq0uyit9S6eojiLWDy3DLz1cSR68rG2e5SWy+U9w+Z5Y75x3cDw5c9HjoubqNdbayE7dnGJqo6dVSHUZPfzmbnUd6sN1paSWmqz8RTzNcA6NwJaSNwPH5Xddq/Thc5prSRknmFx/ovKs9kQcDCeOuXo7WBVy2M7Hx9ZhfodDIqFjhc43Hn6T0W4a5t0NK5lta+eYj5S5mxjffnk/ZYqku9bR3v9psk3Tlxc8u5D89QfYrReFGm7XrHxv0tpa9Cd1vuVwjpqgQSeW8sOSdrux46rf6f0BoDXc+j75Z7NetP22v1jSaXr7fU3H4sVLJvmMtNP5bXBzQ0te0ghu5hB5wuP1Hrt1loNhx27jHA/nO02aTpVNKEIOec+ZmqbWOn6ynHxkgp39THNHuGfYgEFc+964pGUT6azOdLK5u0SuaWtZ7jPJK2Wm9A6CotOaeq9T2uru82pbncKKCV97baaW3R0sgZtMpjeH1L87g12G4LODu45N20NprQ2kqq9amsdwuVTbdZ11gq7e24iAvghpWva3zGMcGvD3ZLmgg4IAwtD/Ft9imsYzxkDc/r/ABEV/DunRw5yQPBO0wmlLjZaCpqTeYQ/zQAx7ovMDeuc/fjlaqLUGi7UJZ6B0TXvHLaeJwc/25GFu6/ws0RqD+0fR+HGkdIX6lordTMu93qWXN1dNPSfBRVT44o/LbskzIImnnLnt4XJvng1bLB4m66tNworxS26j0hPqmxx1jjFUMa4ROiZPkcuYXyRvHGXRlZ9J8SnTItaoM4yMjff6/YmjU9FTUOXZmweQDttPGr5cn3m9T172eXvIDGZztaOgXLPBV2QeWkEHuDlKW57BIssaxi7HJM2oi1qEUYAjA+iOUiZdBWzNEZEFKCimcyRuqiUHHCZAywCIR+qn3QHBR68pDLAIn3Wm73OxXulvNmr6iguFJKJqeqp3bJInjo5p7Fdy6+I+vb7f7Ze7xrG9VtxtcgloKmapcXUjw4ODouzDuAOQM5AWVBTDqsz1KTkjeASQMAzT6d8RdeaSiqYtMavvFpjqpfiJmUlQWNfL/qEdA/+IYPuuRVXy9Vtofa6y7VtTRvq3174JpnPa6oe0NfMc8l5aAC48lfAolfKUHIG8HvbgmdafV+qp57nNUaiuT5LpBFS10hnIdVRRbPLjeRyWt8uPA/gb6L67T4i68sU9HPZ9X3iikoaaWjpXxVBzDDK/fJE0nOGOd8xb0zys6QD1SEEHnoh+UhGCojA59Z09Ram1Bq29G76nvFXda90bYjU1T9zyxv0tz6Dlckj0RxzhQZ7owoUYEmc8ytRAEFFa1aNBjBHKRMtCtCjKDhAIpnMkbqolHBTIGWARCDlTPOEEQkMsAiMD2RS55RBSWWLZYUCMjBRUSiIGcSsjHHZKQFaRkKst2qowGfMCR0Tg5SKA4KMGNlimUAcjKK0K0IGMD6I5SZwmT1aFGUycoAopnMkZRLnCZLIgEQ9fuj90vTkJh0SmWARCD6opAmBSGWLZYVCAeqiiURABn//2Q==" alt="Mais Dados"><div><b>Mais Detect</b><small>Mais Dados</small></div><button class="rec" id="bMenu" title="Recolher o menu" aria-label="Recolher ou abrir o menu"><svg class="ic" viewBox="0 0 24 24"><path d="M15 6l-6 6 6 6"/></svg></button></div>
 <nav id="tabs"></nav>
 <div class="maq" id="maqCx"><svg class="ic" viewBox="0 0 24 24"><path d="M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.1M8 16.5h.1"/></svg><div><b id="maqNome">-</b><small id="cliNome">-</small></div></div>
</aside>
<main class="principal">
<header class="barra">
 <div class="trilha">Mais Detect <svg class="ic" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg> <span id="trilha">Monitoramento</span> <svg class="ic" viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg> <b id="trilhaAba">Visão geral</b></div>
 <span class="pill" id="pillSt"><span class="vivo"></span><span id="status">...</span></span>
 <button class="redondo" id="bTema" aria-label="Trocar entre tema claro e escuro"></button>
 <button class="redondo" id="bSino" title="Ver eventos" aria-label="Ver eventos"><svg class="ic" viewBox="0 0 24 24"><path d="M6 16v-5a6 6 0 0112 0v5l2 2H4zM10 21h4"/></svg></button>
</header>
<div class="corpo">
<div id="errP"></div>
<div class="cabp"><div><h1 id="titulo">Mais Detect</h1><div class="sub" id="subtitulo">Carregando...</div></div>
 <div class="acoes" id="acoes">
  <button id="bPdf"><svg class="ic" viewBox="0 0 24 24"><path d="M12 4v11M7 10l5 5 5-5M4 20h16"/></svg>Exportar PDF</button>
  <button id="bCompleta">Verificação completa</button>
  <button id="bRapida" class="pri"><svg class="ic" viewBox="0 0 24 24"><path d="M20 11a8 8 0 10-2 6M20 5v6h-6"/></svg>Verificar agora</button>
 </div></div>
<div class="area">
<div class="painel-geral postura-p" id="postura"></div>
<div class="painel-geral dois-p"><div class="dois">
 <div class="pn"><div class="pcab"><b>Pontuação ao longo do tempo</b><div class="seg fim" id="gPer"><button data-p="24">24 h</button><button data-p="168" class="on">7 dias</button><button data-p="0">Tudo</button></div></div><div class="cx" id="grafico"></div></div>
 <div class="pn"><div class="pcab"><b>Achados por situação</b></div><div class="cx" id="situacao"></div></div>
</div></div>
<aside class="col-dir"><div class="pn"><div class="pcab"><b>Saúde da máquina</b><button class="lnk fim" data-ir="inventario">Inventário</button></div><div class="cx" id="saude" style="padding:12px 14px"></div></div>
 <div class="pn"><div class="pcab"><b>Últimos eventos</b><button class="lnk fim" data-ir="eventos">Ver todos</button></div><div class="cx" id="ultEv"></div></div>
 <div class="pn" id="pnIps"><div class="pcab"><b id="ipsT">IPs bloqueados</b><button class="lnk fim" data-ir="protecao" id="ipsV">Ver proteção</button></div><div class="cx" id="ipsBl"></div></div></aside>
<div class="cont"><div id="conteudo"></div><p class="sub" id="rodape"></p></div>
</div>
</div>
</main>
</div>
<div id="impressao"></div>
<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const arr=x=>Array.isArray(x)?x:(x==null?[]:[x]);
const ordem={Critico:0,Erro:1,Alerta:2,Info:3,OK:4};
const nomeSt={Critico:'Crítico',Alerta:'Alerta',Info:'Info',OK:'OK',Erro:'Erro'};
const tag=s=>`<span class="tag ${esc(s)}">${esc(nomeSt[s]||s)}</span>`;
const fmt=d=>{if(!d)return'-';const x=new Date(d);return isNaN(x)?esc(d):x.toLocaleString('pt-BR',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})};
const corScore=s=>s>=80?'var(--ok)':s>=50?'var(--alerta)':'var(--critico)';
let E=null,st=null,aba='achados',filtro='*',ultVista=null;
const MODO_ANALISE=/*MD_ANALISE*/false;
const abas=[['achados','Visão geral'],['rede','Análise da rede'],['eventos','Eventos'],['portas','Portas'],['softwares','Softwares'],['updates','Atualizações'],['inventario','Inventário'],['correcoes','Correções'],['protecao','Proteção'],['implantacao','Implantação em rede'],['regras','Regras'],['recomendacoes','Recomendações'],['bloqueio','Bloqueio'],['limpeza','Limpeza'],['alertas','Alertas'],['logs','Logs'],['sistema','Sistema']].filter(a=>!MODO_ANALISE||!['correcoes','protecao','implantacao','recomendacoes','regras','logs','bloqueio','limpeza','alertas'].includes(a[0]));
if(MODO_ANALISE){document.addEventListener('DOMContentLoaded',()=>{const t=document.querySelector('.cabp');if(t){const d=document.createElement('div');d.className='aviso in';d.innerHTML='<b>Cliente de análise</b>Só leitura: o Mais Detect analisa esta máquina e a rede e manda o resultado para a Central. Nada é instalado nem alterado. Ao terminar, feche a janela preta.';t.parentNode.insertBefore(d,t)}})}

const ICP={recomendacoes:'M9 18h6M10 21h4M12 3a6.5 6.5 0 00-4 11.6c.7.6 1 1.4 1 2.4h6c0-1 .3-1.8 1-2.4A6.5 6.5 0 0012 3z',implantacao:'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',certo:'M5 12l5 5 9-10',achados:'M4 10l8-6 8 6v10H4zM10 20v-6h4v6',rede:'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',eventos:'M4 6h16M4 12h16M4 18h10',portas:'M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0zM12 17v4',softwares:'M3 7l9-4 9 4-9 4zM3 7v10l9 4 9-4V7M12 11v10',updates:'M12 3v12M7 10l5 5 5-5M4 20h16',inventario:'M7 7h10v10H7zM4 10h3M4 14h3M17 10h3M17 14h3M10 4v3M14 4v3M10 17v3M14 17v3',correcoes:'M14.5 5.5a4 4 0 005 5L11 19a2.1 2.1 0 01-3-3zM14.5 5.5L17 3l4 4-2.5 2.5',protecao:'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4',regras:'M4 6h9M17 6h3M4 12h3M11 12h9M4 18h9M17 18h3M15 4v4M9 10v4M15 16v4',logs:'M6 3h9l4 4v14H6zM9 11h7M9 15h7M9 7h3',bloqueio:'M12 3a9 9 0 100 18 9 9 0 000-18zM5.6 5.6l12.8 12.8',limpeza:'M20 4l-8.5 8.5M9 10l5 5M9 10c-3 0-4.5 2-6 6 2 .5 3 0 3 0s0 2 1 4c3 0 5.5-1.5 7-5',alertas:'M21 3L10 14M21 3l-7 18-4-7-7-4z',sistema:'M12 9a3 3 0 100 6 3 3 0 000-6zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2'};
const icone=d=>`<svg class="ic" viewBox="0 0 24 24"><path d="${d}"/></svg>`;
const GRUPOS=[['Monitoramento',['achados','eventos','rede','portas']],['Inventário',['softwares','updates','inventario']],['Proteção',['correcoes','protecao','implantacao','regras','recomendacoes','bloqueio','limpeza','alertas']],['Sistema',['logs','sistema']]];
let gPer=168;

function tabela(cab,linhas){return linhas.length?`<div class="scroll"><table><thead><tr>${cab.map(c=>`<th>${c}</th>`).join('')}</tr></thead><tbody>${linhas.join('')}</tbody></table></div>`:'<div class="vazio">Nada para mostrar.</div>'}

// Dá às telas a moldura da janela do Windows: cada título abre um painel e o que vem depois entra nele
function moldar(R){
 const at=document.activeElement,foco=at&&at!==document.body&&R.contains(at)?at:null;let a=0,b=0;try{if(foco){a=foco.selectionStart;b=foco.selectionEnd}}catch(e){}
 const cab=x=>{const p=document.createElement('div'),c=document.createElement('div');p.className='pn';c.className='pcab';x.parentNode.insertBefore(p,x);p.appendChild(c);c.appendChild(x);return[p,c]};
 const abre=x=>/^H[23]$/.test(x.tagName)||x.classList.contains('sec-h');
 [R,...R.querySelectorAll('.imp>div,.imp>aside')].forEach(q=>{let p=null,c=null;[...q.children].forEach(x=>{
  const cx=x.classList.contains('box')&&x.firstElementChild&&/^H[23]$/.test(x.firstElementChild.tagName);
  if(abre(x))[p,c]=cab(x);
  else if(cx){const h=x.firstElementChild,m=document.createElement('div');p=null;while(h.nextSibling)m.appendChild(h.nextSibling);if(m.childNodes.length===1&&m.firstElementChild&&m.firstElementChild.classList.contains('scroll')&&!x.id){q.insertBefore(h,x);x.remove();cab(h)[0].appendChild(m.firstElementChild);return}m.className='box';if(x.id)m.id=x.id;if(x.getAttribute('style'))m.setAttribute('style',x.getAttribute('style'));q.insertBefore(h,x);x.remove();cab(h)[0].appendChild(m)}
  else if(x.classList.contains('imp')||x.classList.contains('pn'))p=null;
  else if(p){if(x.classList.contains('chips')&&p.children.length===1){x.classList.add('fim');c.appendChild(x)}else p.appendChild(x)}
 })});
 if(foco&&document.activeElement!==foco){foco.focus({preventScroll:true});try{if(a!=null)foco.setSelectionRange(a,b)}catch(e){}}
}
const olho=new MutationObserver(()=>{olho.disconnect();try{moldar($('#conteudo'))}finally{olho.observe($('#conteudo'),{childList:true})}});olho.observe($('#conteudo'),{childList:true});
// Tema, menu recolhido e atalhos do topo. A escolha fica guardada neste navegador
const guarda=(k,v)=>{try{if(v===undefined)return localStorage.getItem(k)||'';localStorage.setItem(k,v)}catch(e){return''}};
const pintaTema=()=>{const e=document.documentElement.dataset.tema==='escuro';$('#bTema').innerHTML=icone(e?'M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M5 19l1.5-1.5M17.5 6.5L19 5':'M20 14A8.5 8.5 0 1110 4a7 7 0 0010 10z');$('#bTema').title=e?'Usar tema claro':'Usar tema escuro'};pintaTema();
$('#bTema').onclick=()=>{const n=document.documentElement.dataset.tema==='escuro'?'claro':'escuro';document.documentElement.dataset.tema=n;guarda('md-tema',n);pintaTema()};
if(window.matchMedia)matchMedia('(prefers-color-scheme:dark)').onchange=e=>{if(!guarda('md-tema')){document.documentElement.dataset.tema=e.matches?'escuro':'claro';pintaTema()}};
if(guarda('md-menu')==='1')document.body.classList.add('estreito');
const redesenha=()=>{if(E&&aba==='achados')grafico(arr(E.Historico))};
$('#bMenu').onclick=()=>{guarda('md-menu',document.body.classList.toggle('estreito')?'1':'0');redesenha()};
const ir=a=>{if(!abas.some(x=>x[0]===a))return;aba=a;render();$('.corpo').scrollTop=0};
$('#bSino').onclick=()=>ir('eventos');document.querySelectorAll('[data-ir]').forEach(b=>b.onclick=()=>ir(b.dataset.ir));

function render(){
 if(!E||!E.Relatorio)return;
 const R=E.Relatorio,I=R.Inventario||{},S=I.Sistema||{};
 const nomeAba=(abas.find(a=>a[0]===aba)||[0,''])[1];document.body.dataset.aba=aba;document.body.classList.add('pronto');
 $('#titulo').textContent=$('#trilhaAba').textContent=nomeAba;$('#trilha').textContent=(GRUPOS.find(g=>g[1].includes(aba))||['Monitoramento'])[0];
 $('#maqNome').textContent=R.Maquina||'-';$('#cliNome').textContent=R.Cliente||'-';$('#maqCx').title=[R.Maquina,R.Cliente].filter(Boolean).join(' · ');
 $('#subtitulo').innerHTML=`${esc(S.SO||'')} ${esc(S.Versao||'')}${R.Admin?'':' · <b style="color:var(--alerta)">sem administrador</b>'}`;
 const ev=arr(E.Eventos),limite=Date.now()-864e5;
 const ev24=ev.filter(e=>new Date(e.Data)>limite&&(e.Status==='Critico'||e.Status==='Alerta'));
 $('#rodape').textContent=`Agente v${R.Agente} · Pontuação = 100 − 10 por crítico (até 50) − 2 por alerta (até 40)`;
 const nos=$('#acoes');
 if(aba==='achados'){painelGeral(R,S,ev,ev24);$('#posAc').appendChild(nos);grafico(arr(E.Historico))}else $('.cabp').appendChild(nos);
 const nCr=R.Resumo.Critico,evCr=ev24.some(e=>e.Status==='Critico');
 const cnt={achados:[nCr+R.Resumo.Alerta,nCr?'cr':'al'],eventos:[ev24.length,evCr?'cr':'al'],recomendacoes:[recNovas(),'al']};
 $('#tabs').innerHTML=GRUPOS.map(([g,ks])=>{const it=ks.map(k=>abas.find(a=>a[0]===k)).filter(a=>a&&(a[0]!=='implantacao'||(st&&st.Controlador)));return it.length?`<div class="grupo">${g}</div>`+it.map(([k,n])=>{const c=cnt[k];return`<button data-a="${k}" title="${n}" ${k===aba?'aria-current="page"':''} class="${k===aba?'on':''}">${icone(ICP[k])}<span>${n}</span>${c&&c[0]?`<i class="${c[1]}">${c[0]}</i>`:''}</button>`}).join(''):''}).join('');
 document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>ir(b.dataset.a));
 const C=$('#conteudo');
 if(aba==='achados'){
  const ach=arr(R.Achados).slice().sort((a,b)=>(ordem[a.Status]-ordem[b.Status])||a.Categoria.localeCompare(b.Categoria));
  const cont={};ach.forEach(a=>cont[a.Status]=(cont[a.Status]||0)+1);
  const ign=arr(R.Ignorados);if(filtro==='ign'&&!ign.length)filtro='*';
  const chips=['*','Critico','Alerta','Info','OK','Erro'].filter(s=>s==='*'||cont[s]).map(s=>`<button data-f="${s}" class="${filtro===s?'on':''}">${s==='*'?'Todos':nomeSt[s]} ${s==='*'?ach.length:cont[s]}</button>`).join('')+(ign.length?`<button data-f="ign" class="${filtro==='ign'?'on':''}">Ignorados ${ign.length}</button>`:'');
  const vis=ach.filter(a=>filtro==='*'||a.Status===filtro);
  const linhas=vis.map((a,i)=>`<tr class="cli" tabindex="0" data-i="${i}" title="Ver detalhes"><td>${tag(a.Status)}</td><td class="nw">${esc(a.Categoria)}</td><td><b>${esc(a.Item)}</b><div class="det">${esc(a.Detalhe)}</div></td><td class="det">${esc(a.Recomendacao)}</td></tr>`);
  C.innerHTML=`<h3>Achados</h3><div class="chips">${chips}</div>${ignMsg}`+(filtro==='ign'?htmlIgnorados(ign):tabela(['Status','Categoria','Achado','Recomendação'],linhas));
  C.querySelectorAll('.chips button').forEach(b=>b.onclick=()=>{filtro=b.dataset.f;ignMsg='';render()});
  C.querySelectorAll('tr.cli').forEach(l=>{const f=()=>abrirAchado(vis[+l.dataset.i]);l.onclick=()=>{if(!String(getSelection()))f()};l.onkeydown=e=>{if(e.key==='Enter')f()}});
  C.querySelectorAll('button[data-volta]').forEach(b=>b.onclick=()=>{b.disabled=true;voltarIgnorado(b.dataset.volta)});
 }else if(aba==='eventos'){
  C.innerHTML='<p class="sub">Eventos de segurança do Windows e mudanças entre verificações, do mais novo para o mais antigo.</p>'+tabela(['Quando','Status','Tipo','Detalhe'],ev.slice().reverse().map(e=>`<tr><td class="nw">${fmt(e.Data)}</td><td>${tag(e.Status)}</td><td class="nw">${esc(e.Tipo)}</td><td class="det">${esc(e.Mensagem)}</td></tr>`));
 }else if(aba==='portas'){
  viewPortas(C,R);
 }else if(aba==='softwares'){
  const d=arr(I.SoftwaresDesatualizados);
  C.innerHTML=avisoSoftwares(R)+`<h3>Desatualizados (${d.length})</h3>`+tabela(['Programa','Versão','Disponível'],d.map(s=>`<tr><td>${esc(s.Nome)}</td><td>${esc(s.Versao)}</td><td>${esc(s.Disponivel)}</td></tr>`))+
   `<h3>Instalados (${arr(I.Softwares).length})</h3>`+tabela(['Programa','Versão','Fabricante'],arr(I.Softwares).map(s=>`<tr><td>${esc(s.Nome)}</td><td>${esc(s.Versao)}</td><td class="det">${esc(s.Fabricante)}</td></tr>`));
 }else if(aba==='updates'){
  const pend=arr(I.AtualizacoesPendentes);
  C.innerHTML=avisoUpdates(R)+(pend.length?tabela(['Atualização','Severidade','KB'],pend.map(u=>`<tr><td>${esc(u.Titulo)}</td><td>${esc(u.Severidade)}</td><td>${esc(u.KB)}</td></tr>`)):'');
 }else if(aba==='correcoes'){
  viewCorr(C);
 }else if(aba==='protecao'){
  viewProt(C);
 }else if(aba==='regras'){
  viewRegras(C);
 }else if(aba==='recomendacoes'){
  viewRec(C);
 }else if(aba==='implantacao'){
  viewImp(C);
 }else if(aba==='logs'){
  viewLogs(C);
 }else if(aba==='bloqueio'){
  viewBloq(C);
 }else if(aba==='inventario'){
  viewInv(C,R);
 }else if(aba==='rede'){
  viewRede(C);
 }else if(aba==='limpeza'){
  viewLimp(C);
 }else if(aba==='alertas'){
  viewAlertas(C);
 }else{
  const NM={Maquina:'Máquina',Dominio:'Domínio',ParteDeDominio:'Faz parte de domínio',SO:'Windows',Versao:'Versão',UltimoBoot:'Ligada desde',MemoriaGB:'Memória (GB)',Antivirus:'Antivírus',TempoReal:'Tempo real',ProtecaoAdulteracao:'Proteção contra adulteração',IdadeAssinaturas:'Idade das assinaturas (dias)',UltimaVarreduraDias:'Última varredura (dias)'},vl=v=>Array.isArray(v)?v.join(', '):v===true?'Sim':v===false?'Não':v==null||v===''?'-':/^\d{4}-\d\d-\d\dT/.test(v)?fmt(v):v;
  const kv=o=>`<div class="kv">${Object.entries(o||{}).map(([k,v])=>`<div>${NM[k]||esc(k)}</div><div>${esc(vl(v))}</div>`).join('')}</div>`;
  C.innerHTML=(MODO_ANALISE?'':`${saMsg}<div class="box"><h3>Senha para abrir</h3><label style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="saLig" ${(saQuer!==null?saQuer:!(st&&st.SenhaAbrir===false))?'checked':''} ${saQuer!==null?'disabled':''}> <span>Pedir a senha para abrir o Mais Detect nesta máquina</span></label><p class="det">Ligar ou desligar pede a senha. Desligada, a tela abre direto, mas toda mudança pede a senha.</p></div>${htmlSoc()}`)+`<div class="box"><h3>Sistema</h3>${kv(S)}</div><div class="box"><h3>Defender</h3>${kv(I.Defender)}</div>`+
   `<div class="box"><h3>Firewall</h3>${tabela(['Perfil','Ativo','Entrada padrão'],arr(I.Firewall).map(f=>`<tr><td>${esc(f.Perfil)}</td><td>${f.Ativo?'Sim':'Não'}</td><td>${esc(f.EntradaPadrao)}</td></tr>`))}</div>`+
   `<div class="box"><h3>Administradores</h3>${esc(arr(I.Administradores).join(', '))}</div>`+
   `<div class="box"><h3>Contas locais</h3>${htmlContas(arr(I.Contas))}</div>`;
  ligarContas(C);ligarSoc();if($('#saLig'))$('#saLig').onchange=async e=>{const v=e.target.checked;saQuer=v;e.target.disabled=true;const r=await postJson('/api/senhaabrir',{Ligada:v});saQuer=null;if(r.Ok&&st)st.SenhaAbrir=v;saMsg=caixaMsg(r,v?'Senha para abrir ligada':'Senha para abrir desligada','Nada foi alterado');render()};
 }
}
let saMsg='',saQuer=null;
// ---------- Envio ao Mais Detect SOC
let socMsg='',socOcup=false,socEnd='',marcaSoc='';
function htmlSoc(){
 const s=(st&&st.Soc)||{};let h=`${socMsg}<div class="box"><h3>Mais Detect SOC</h3>`;
 if(s.Isolada)h=`<div class="aviso er"><b>Esta máquina está fora da rede</b><span class="det">Isolada pela equipe do SOC (${esc(s.IsoladaPor)}). Volta sozinha em ${esc(fmt(s.Isolada))}.</span><p style="margin-bottom:0"><button id="socVoltar" ${socOcup?'disabled':''}>Voltar à rede agora</button></p></div>`+h;
 if(!s.Ligado)h+=`<p class="det">Para acompanhar esta máquina pelo SOC, informe o IP ou o nome do servidor dele. Ela entra no cliente com o nome dado na instalação.</p><div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"><input type="text" id="socEnd" aria-label="Endereço do SOC" placeholder="Exemplo: 200.10.20.30" value="${esc(socEnd)}" ${socOcup?'disabled':''} style="width:280px"><button class="pri" id="socLigar" ${socOcup?'disabled':''}>${socOcup?'Ligando...':'Ligar ao SOC'}</button></div>`;
 else h+=`<div class="kv"><div>Endereço</div><div>${esc(s.Url.replace('https://',''))}</div><div>Cliente</div><div>${esc(s.Cliente||'-')}</div><div>Situação</div><div>${s.Erro?'Sem enviar: '+esc(s.Erro):s.Aguardando?'Esperando a equipe do SOC aceitar':s.UltimoOk?'Enviando. Último envio em '+esc(fmt(s.UltimoOk)):'Ligado, primeiro envio em até 1 minuto'}</div>${s.Codigo?`<div>Código de conferência</div><div><b>${esc(s.Codigo)}</b> <span class="det">igual ao da ficha desta máquina no SOC</span></div>`:''}</div><p style="margin-bottom:0"><button id="socSair" ${socOcup?'disabled':''}>${socOcup?'Aguarde...':'Desligar do SOC'}</button> <label style="margin-left:12px"><input type="checkbox" id="socAcoes" ${s.RecusarAcoes?'':'checked'} ${socOcup?'disabled':''}> Aceitar ações pedidas pelo SOC</label></p>`;
 return h+'</div>';
}
function ligarSoc(){
 const e=$('#socEnd'),vai=async(corpo,bom)=>{socOcup=true;socMsg='';render();const r=await postJson('/api/soc',corpo);socOcup=false;if(r.Ok)socEnd='';socMsg=caixaMsg(r,bom,'Nada foi alterado');try{st=await (await fetch('/api/status')).json()}catch(x){}render()};
 if(e){e.oninput=()=>{socEnd=e.value};const f=()=>{if(socEnd.trim())vai({Endereco:socEnd},'Ligada ao SOC')};e.onkeydown=k=>{if(k.key==='Enter')f()};$('#socLigar').onclick=f}
 if($('#socVoltar'))$('#socVoltar').onclick=()=>vai({Voltar:true},'De volta à rede');
 if($('#socAcoes'))$('#socAcoes').onchange=k=>{const v=k.target.checked;vai({Aceitar:v},v?'O SOC pode agir nesta máquina':'O SOC só recebe informações')};
 if($('#socSair'))$('#socSair').onclick=()=>vai({Desligar:true},'Desligada do SOC');
}

// ---------- Detalhes do achado e falso positivo. A opção fica dentro dos detalhes, de propósito: não é para clicar sem pensar.
const chAch=a=>a.Categoria+'|'+a.Item;
let ignMsg='';
function abrirAchado(a){
 const pode=!MODO_ANALISE&&(a.Status==='Critico'||a.Status==='Alerta');
 const irmaos=a.Categoria==='Firewall'?arr(E.Relatorio.Achados).filter(x=>x.Categoria==='Firewall'&&x.Item!==a.Item&&x.Item.replace(/^Perfil \S+/,'')===a.Item.replace(/^Perfil \S+/,'')&&(x.Status==='Critico'||x.Status==='Alerta')):[];
 const d=document.createElement('div');d.className='mod';
 d.innerHTML=`<div class="mod-c" role="dialog" aria-label="Detalhes do achado"><div style="display:flex;gap:10px;align-items:center;margin-bottom:8px">${tag(a.Status)}<span class="det">${esc(a.Categoria)}</span></div><b style="font-size:16px">${esc(a.Item)}</b><p style="margin:8px 0;overflow-wrap:anywhere">${esc(a.Detalhe||'Sem mais detalhes.')}</p>${a.Recomendacao?`<p class="det" style="margin:8px 0"><b style="display:inline">O que fazer:</b> ${esc(a.Recomendacao)}</p>`:''}
 ${pode?`<details class="fp"><summary>Não é um problema nesta máquina?</summary><p class="det">Marque como falso positivo para tirar este achado da lista, da pontuação e dos avisos, só nesta máquina. Pede a senha, fica registrado nos Logs e volta sozinho se a situação mudar. Os bloqueios da proteção continuam funcionando.</p>
 <label>Motivo<br><textarea id="fpMot" rows="2" maxlength="300" placeholder="Ex.: o firewall fica desligado por causa do sistema X"></textarea></label>
 ${irmaos.length?`<label style="display:flex;gap:8px;margin-top:8px"><input type="checkbox" id="fpIrm" checked> <span>Marcar também: ${irmaos.map(x=>esc(x.Item)).join(', ')}</span></label>`:''}
 <div id="fpErro" style="color:var(--critico);margin-top:6px"></div><button id="fpOk" disabled style="margin-top:8px">Marcar como falso positivo</button></details>`:''}
 <div style="display:flex;justify-content:flex-end;margin-top:14px"><button class="pri" id="fpFecha">Fechar</button></div></div>`;
 const q=s=>d.querySelector(s),fim=()=>d.remove();
 d.onclick=e=>{if(e.target===d)fim()};d.onkeydown=e=>{if(e.key==='Escape')fim()};q('#fpFecha').onclick=fim;
 if(pode){
  q('#fpMot').oninput=()=>{q('#fpOk').disabled=q('#fpMot').value.trim().length<5};
  q('#fpOk').onclick=async()=>{
   const it=[a].concat(irmaos.length&&q('#fpIrm').checked?irmaos:[]).map(x=>({Categoria:x.Categoria,Item:x.Item}));
   q('#fpOk').disabled=true;const r=await postJson('/api/ignorar',{Itens:it,Motivo:q('#fpMot').value.trim()});
   if(!r.Ok){q('#fpErro').textContent=r.Mensagem;q('#fpOk').disabled=false;return}
   fim();ignMsg=`<div class="aviso ok"><b>Marcado como falso positivo</b><span class="det">${esc(r.Mensagem)}</span></div>`;recarregarJa();
  };
 }
 document.body.appendChild(d);q('#fpFecha').focus();
}
function recarregarJa(){render();setTimeout(carregar,1300);setTimeout(carregar,3500)}
function htmlIgnorados(l){
 return '<p class="sub">Achados marcados como falso positivo nesta máquina. Não entram na pontuação nem nos avisos. Se a situação mudar (outro programa na porta, conta nova, piora), o achado volta sozinho para a lista.</p>'+tabela(['Status','Achado','Motivo','Desde','Situação',''],l.map(a=>`<tr><td>${tag(a.Status)}</td><td><b>${esc(a.Item)}</b><div class="det">${esc(a.Categoria)} · ${esc(a.Detalhe)}</div></td><td class="det">${esc(a.Motivo)}</td><td class="nw">${fmt(a.Em)}</td><td class="det">${a.Presente?'continua igual':'não aparece mais'}</td><td><button data-volta="${esc(a.Id)}" style="padding:3px 10px;font-size:12px;white-space:nowrap">Voltar a avisar</button></td></tr>`));
}
async function voltarIgnorado(id){const r=await postJson('/api/ignorar/voltar',{Id:id});ignMsg=`<div class="aviso ${r.Ok?'ok':'er'}"><b>${esc(r.Mensagem)}</b></div>`;recarregarJa()}

// ---------- Regras
let reg=null,regF='*',regMsg='',regOcup=false,regTeste=null,regEss=null,regWt=null,regMem=null,regLendo=false;
const EST=[['Ativado','A'],['Observar','O'],['Desligado','D']];
async function carregarRegras(){
 if(regLendo)return;regLendo=true;
 try{reg=await (await fetch('/api/regras',{cache:'no-store'})).json()}catch(e){reg={Disponivel:false,Motivo:'Sem resposta do Mais Detect: '+e.message}}
 reg._t=Date.now();regLendo=false;if(aba==='regras')render();
}
const acaoRegra=r=>r.Estagio==='Desligado'?'<span class="obs-d">Não faz nada</span>':r.Estagio==='Observar'?(/^Avisa$/.test(r.Acao)?'<span class="obs-o">Só avisa</span>':`<span class="obs-o">Só avisa</span><small>se ativada: ${esc(r.Acao.charAt(0).toLowerCase()+r.Acao.slice(1))}</small>`):esc(r.Acao);
function viewRegras(C){
 if(!reg){C.innerHTML='<div class="vazio">Lendo as regras...</div>';carregarRegras();return}
 if(document.activeElement&&['rgEss','rgWp','rgWd','rgWa'].includes(document.activeElement.id))return;
 if(!reg.Disponivel){C.innerHTML=`<div class="aviso er"><b>Regras indisponíveis</b><span class="det">${esc(reg.Motivo||'Módulo Protect não encontrado.')}</span></div>`;return}
 const l=arr(reg.Regras),q=e=>l.filter(r=>r.Estagio===e).length;
 let h=`<div class="box exp-r"><span><i style="background:var(--ok)"></i><b>Ativado:</b> detecta, avisa e bloqueia onde a regra prevê bloqueio.</span><span><i style="background:var(--alerta)"></i><b>Observar:</b> detecta e avisa, mas nunca bloqueia.</span><span><i style="background:var(--critico)"></i><b>Desligado:</b> não faz nada.</span></div>`+regMsg;
 if(!reg.Instalada)h+='<div class="aviso al"><b>A proteção não está instalada nesta máquina</b><span class="det">As regras só funcionam com ela. Instale na aba Proteção.</span></div>';
 h+=`<div class="chips">${[['*','Todas',l.length],['Ativado','Ativadas',q('Ativado')],['Observar','Observando',q('Observar')],['Desligado','Desligadas',q('Desligado')]].map(([k,n,c])=>`<button data-f="${k}" class="${regF===k?'on':''}">${n} ${c}</button>`).join('')}</div>`;
 const rf=reg.Reforco||{};
 h+=`<div class="box"><h3 style="margin-top:0">Modo reforçado <span class="tag ${rf.Ligado?'Alerta':'Info'}">${rf.Ligado?'Ligado':'Desligado'}</span></h3><p class="det">${rf.Ligado?`Até ${fmt(rf.Ate)}, as regras em Observar agem como Ativadas. ${rf.Sozinho?'Ligou sozinho: '+esc(rf.Motivo)+'.':''}`:'Por 24 horas, as regras em Observar passam a agir como Ativadas. Liga sozinho quando o Mais Detect retira uma infecção confirmada. Use quando desconfiar de um ataque.'} Pede a senha.</p><button id="rgRef" class="${rf.Ligado?'':'pri'}" ${regOcup?'disabled':''}>${rf.Ligado?'Desligar agora':'Reforçar por 24 horas'}</button></div>`;
 const gs=[...new Set(l.map(r=>r.Grupo))];let linhas='';
 gs.forEach(g=>{const rs=l.filter(r=>r.Grupo===g&&(regF==='*'||r.Estagio===regF));if(!rs.length)return;linhas+=`<tr class="gr"><td colspan="5">${esc(g)}</td></tr>`+rs.map(r=>`<tr><td class="n-r">${r.Id}</td><td><b>${esc(r.Titulo)}</b><small>${esc(r.Descricao)}</small>${r.Nota?`<small class="obs-o">${esc(r.Nota)}</small>`:''}</td><td>${acaoRegra(r)}</td><td class="c-r">${r.Em30Dias?`<button class="lnk" data-log="${r.Id}" title="Ver nos Logs">${r.Em30Dias}</button>`:0}</td><td><div class="est" role="group" aria-label="Estágio da regra ${r.Id}">${EST.map(([e,c])=>`<button data-r="${r.Id}" data-e="${e}" aria-pressed="${r.Estagio===e}" class="${r.Estagio===e?'on'+c:''}" ${regOcup?'disabled':''}>${e}</button>`).join('')}</div></td></tr>`).join('')});
 h+=linhas?`<div class="scroll"><table class="tr-r"><thead><tr><th>Nº</th><th>Regra</th><th>O que faz agora</th><th class="c-r">30 dias</th><th>Estágio</th></tr></thead><tbody>${linhas}</tbody></table></div>`:'<div class="vazio">Nenhuma regra neste estágio.</div>';
 const fora=l.filter(r=>r.Estagio!==r.Padrao);
 h+=`<p class="det">Diminuir uma regra (de Ativado para Observar ou Desligado) pede a senha de desinstalação. A mudança vale só nesta máquina, em até 30 segundos, e fica nos Logs.${fora.length?` <button id="rgPad" class="lnk">Voltar ${fora.length===1?'1 regra':fora.length+' regras'} ao padrão</button>`:''}</p>`;
 const es=arr(reg.Essenciais),man=es.filter(x=>x.Manual).map(x=>x.Ip);
 h+=`<div class="box" style="margin-top:16px"><h3 style="margin-top:0">Máquinas essenciais</h3><p class="det">Nunca são bloqueadas sozinhas: se uma delas se comportar mal, você recebe um alerta crítico e decide na tela Logs. Achadas nesta rede: ${esc(es.filter(x=>!x.Manual).map(x=>x.Ip+' ('+x.Motivo+')').join(', ')||'nenhuma')}.</p><label>Outras, um IP por linha<br><textarea id="rgEss" rows="3">${esc(regEss===null?man.join('\n'):regEss)}</textarea></label><div style="margin-top:8px"><button id="rgEssOk" ${regOcup?'disabled':''}>Salvar máquinas essenciais</button></div></div>`;
 const W=reg.Winthor||{},wp=arr(W.Pastas),wv=regWt||{P:wp.join('\n'),D:W.De>=0?W.De:'',A:W.Ate>=0?W.Ate:''};
 h+=`<div class="box"><h3 style="margin-top:0">Winthor (regra 59)</h3><p class="det">A regra 59 avisa quando um programa da pasta do Winthor é trocado ou aparece um novo. Achadas nesta máquina: ${esc(arr(W.Achadas).join(', ')||'nenhuma')}. Dentro do horário de atualização, a troca só fica registrada nos Logs. Mudar aqui pede a senha.</p><label>Pastas, uma por linha (vazio: usa as achadas)<br><textarea id="rgWp" rows="2">${esc(wv.P)}</textarea></label><div class="bts" style="margin-top:8px;align-items:center"><label>Atualização das <input type="text" id="rgWd" size="3" maxlength="2" inputmode="numeric" value="${esc(wv.D)}"> às <input type="text" id="rgWa" size="3" maxlength="2" inputmode="numeric" value="${esc(wv.A)}"> horas</label><button id="rgWok" ${regOcup?'disabled':''}>Salvar</button></div></div>`;
 h+=`<div class="box"><h3 style="margin-top:0">Exame da memória (recurso 114)</h3><p class="det">Uma vez por dia, procura famílias de malware conhecidas na memória dos programas, um por vez e em prioridade baixa. Mudar o horário pede a senha.</p><div class="bts" style="align-items:center"><label>Todos os dias às <input type="text" id="rgMem" size="3" maxlength="2" inputmode="numeric" value="${esc(regMem===null?reg.HoraMemoria:regMem)}"> horas</label><button id="rgMemOk" ${regOcup?'disabled':''}>Salvar</button></div></div>`;
 const t=regTeste,and=t&&t.Andamento;
 h+=`<div class="box"><h3 style="margin-top:0">Teste inofensivo</h3><p class="det">Confere se o monitor enxerga os ataques nesta máquina: roda comandos que não fazem nada e simula um ataque de senha com endereço de exemplo. Ninguém é bloqueado. Leva até 90 segundos.</p><button class="pri" id="rgTeste" ${and?'disabled':''}>${and?'Testando...':'Testar as regras'}</button>`;
 if(t){
  if(t.Mensagem)h+=`<div class="aviso er" style="margin-top:10px"><b>O teste não rodou</b><span class="det">${esc(t.Mensagem)}</span></div>`;
  const it=arr(t.Itens),nm={Pego:'<span class="tag OK">Pego</span>',Falhou:'<span class="tag Critico">Não pegou</span>',Barrado:'<span class="tag Alerta">Outro programa agiu</span>'};
  if(it.length)h+='<div style="margin-top:10px">'+tabela(['Regra','Resultado','Tempo','Detalhe'],it.map(i=>`<tr><td>${esc(i.Rotulo)}</td><td>${nm[i.Resultado]||'<span class="tag Info">Aguardando</span>'}</td><td class="nw">${i.Resultado&&i.Segundos?esc(i.Segundos)+' s':'-'}</td><td class="det">${esc(i.Detalhe||'')}</td></tr>`))+'</div>';
 }
 h+='</div>';C.innerHTML=h;
 C.querySelectorAll('.chips button').forEach(b=>b.onclick=()=>{regF=b.dataset.f;render()});
 C.querySelectorAll('.est button').forEach(b=>b.onclick=()=>{const r=l.find(x=>x.Id===+b.dataset.r);if(r.Estagio!==b.dataset.e)salvarRegras({Estagios:{[r.Id]:b.dataset.e}},`Regra ${r.Id}: ${b.dataset.e}`)});
 C.querySelectorAll('button[data-log]').forEach(b=>b.onclick=()=>{Object.assign(lgF,{Per:'30',Tipo:'',Gravidade:'',Regra:b.dataset.log,Texto:''});lg=null;aba='logs';render()});
 const g=id=>document.getElementById(id);
 g('rgRef').onclick=()=>salvarRegras({Reforco:!rf.Ligado},rf.Ligado?'Modo reforçado desligado':'Modo reforçado ligado');
 if(g('rgPad'))g('rgPad').onclick=()=>{const e={};fora.forEach(r=>e[r.Id]=r.Padrao);salvarRegras({Estagios:e},'Regras no padrão')};
 g('rgEss').oninput=()=>{regEss=g('rgEss').value};
 g('rgEssOk').onclick=()=>salvarRegras({Essenciais:g('rgEss').value.split(/[\s,;]+/).filter(Boolean)},'Máquinas essenciais salvas');
 const wl=()=>{regWt={P:g('rgWp').value,D:g('rgWd').value,A:g('rgWa').value}};['rgWp','rgWd','rgWa'].forEach(i=>g(i).oninput=wl);
 g('rgWok').onclick=()=>{const n=v=>v.trim()===''?-1:/^\d+$/.test(v.trim())?+v:99;salvarRegras({Winthor:{Pastas:g('rgWp').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean),De:n(g('rgWd').value),Ate:n(g('rgWa').value)}},'Pasta e horário do Winthor salvos')};
 g('rgMem').oninput=()=>{regMem=g('rgMem').value};
 g('rgMemOk').onclick=()=>{const v=g('rgMem').value.trim();salvarRegras({HoraMemoria:/^\d+$/.test(v)?+v:99},'Horário do exame da memória salvo')};
 g('rgTeste').onclick=testarRegras;
}
// ---------- Recomendações
let rec=null,recF='Nova',recMsg='',recOcup=false,recLendo=false;
const pl=(n,a,b)=>n+' '+(n===1?a:b),cartao=(r,v,s)=>`<div class="card"><div class="l">${r}</div><div class="n">${v}</div><div class="det">${s}</div></div>`;
const recNovas=()=>rec?arr(rec.Itens).filter(i=>i.Estado==='Nova').length:0;
const caixaMsg=(r,ok,ruim)=>`<div class="aviso ${r.Ok?'ok':'er'}"><b>${esc(r.Ok?ok:ruim)}</b><span class="det">${esc(r.Mensagem||'')}</span></div>`;
async function carregarRec(procurar){
 if(recLendo)return;recLendo=true;if(procurar){recOcup=true;render()}
 try{rec=await (await fetch('/api/recomendacoes'+(procurar?'?procurar=1':''),{cache:'no-store'})).json()}catch(e){rec={Disponivel:false,Motivo:'Sem resposta do Mais Detect: '+e.message}}
 rec._t=Date.now();recLendo=false;if(procurar){recOcup=false;const n=recNovas();recMsg=rec.Disponivel?`<div class="aviso ok"><b>${n?pl(n,'sugestão nova','sugestões novas'):'Nenhuma sugestão nova'}</b></div>`:''}
 render();
}
async function decidirRec(i,acao){
 if(recOcup)return;
 if(acao==='Aplicar'&&!await janelaOk({tit:'Aplicar esta sugestão?',texto:i.Titulo,ok:'Aplicar',corpo:`<p><b style="display:inline">O que muda:</b> ${esc(i.Efeito)}</p><p class="det">${i.Afrouxa?'Isso diminui a proteção, por isso pede a senha. ':''}Dá para desfazer nesta mesma tela.</p>`}))return;
 recOcup=true;render();const r=await postJson('/api/recomendacoes',{Id:i.Id,Acao:acao});recOcup=false;recMsg=caixaMsg(r,r.Titulo,'Nada foi alterado');reg=null;await carregarRec();
}
function viewRec(C){
 if(!rec){C.innerHTML='<div class="vazio">Lendo o que esta máquina aprendeu...</div>';carregarRec();return}
 if(!rec.Disponivel){C.innerHTML=`<div class="aviso er"><b>Recomendações indisponíveis</b><span class="det">${esc(rec.Motivo||'Módulo Protect não encontrado.')}</span></div>`;return}
 const a=rec.Aprendizado,l=arr(rec.Itens),q=(...e)=>l.filter(i=>e.includes(i.Estado)),ap=q('Aplicada'),dis=recOcup?'disabled':'',vis=recF==='Ignorada'?q('Ignorada','Desfeita'):q(recF);
 let h=recMsg+`<div class="sec-h"><b>O normal desta máquina</b><span class="tag ${a.Pronto?'OK':'Info'}">${a.Pronto?'Aprendizado pronto':a.Falta===1?'Aprendendo, falta 1 dia':`Aprendendo, faltam ${esc(a.Falta)} dias`}</span><span>${a.Inicio?`Observando desde ${esc(String(a.Inicio).slice(0,10).split('-').reverse().slice(0,2).join('/'))}, só`:'Só'} nesta máquina</span></div>
 <div class="cards">${cartao('Dias aprendidos',`${esc(a.Dias)} de ${esc(a.De)}`,`${esc(a.Ligada)} com a máquina ligada`)}${cartao('Programas conhecidos',esc(a.Programas),`${esc(a.NaRede)} usam a internet`)}${cartao('Sugestões novas',recNovas(),'nada muda sem você aplicar')}${cartao('Aplicadas',ap.length,'dá para desfazer')}</div><p><button id="rcProc" ${dis}>${recOcup?'Procurando...':'Procurar sugestões agora'}</button></p>`;
 if(a.Sujo)h+=`<div class="aviso al"><b>Houve sinal de ataque há pouco</b><span class="det">${esc(a.Motivo)}</span></div>`;
 h+=`<h3>Sugestões</h3><div class="chips">${[['Nova','Novas',q('Nova').length],['Adiada','Adiadas',q('Adiada').length],['Ignorada','Ignoradas',q('Ignorada','Desfeita').length]].map(([k,n,c])=>`<button data-f="${k}" class="${recF===k?'on':''}">${n} ${c}</button>`).join('')}</div>`;
 const bt=(i,ac,n,c)=>`<button data-id="${esc(i.Id)}" data-ac="${ac}" class="${c||''}" ${dis}>${n}</button>`;
 h+=vis.length?'<div class="box" style="padding:0">'+vis.map(i=>{const tr=(i.Dados&&i.Dados.Rotulo)||(i.Tipo==='limite'?i.Alvo:'');return`<div class="it">${icone(i.Afrouxa?ICP.regras:ICP.protecao)}<div><b style="display:inline">${esc(i.Titulo)}</b> <span class="tag ${i.Afrouxa?'Alerta':'OK'}">${i.Afrouxa?'Diminui a proteção · pede senha':'Aumenta a proteção'}</span><p>${esc(i.Motivo)}</p><p class="det"><b style="display:inline">O que muda:</b> ${esc(i.Efeito)}</p>${tr?`<code>${esc(tr)}</code>`:''}${recF!=='Nova'&&i.VoltaEm?`<p class="det">Volta a aparecer em ${fmt(i.VoltaEm)}.</p>`:''}</div><div class="bts">${bt(i,'Aplicar','Aplicar','pri')}${recF==='Nova'?bt(i,'Adiar','Lembrar depois'):''}${recF!=='Ignorada'?bt(i,'Ignorar','Ignorar'):''}</div></div>`}).join('')+'</div>'
  :`<div class="vazio">${recF!=='Nova'?'Nada aqui.':a.Pronto?'Nenhuma sugestão agora. O Mais Detect confere de novo todo dia.':`O Mais Detect ainda está aprendendo o normal desta máquina. As sugestões aparecem quando os ${esc(a.De)} dias terminarem.`}</div>`;
 if(ap.length)h+='<h3>Aplicadas</h3><p class="det">Tudo o que foi decidido também fica em Logs.</p><div class="box" style="padding:0">'+ap.map(i=>`<div class="it">${icone(ICP.certo)}<div><b>${esc(i.Titulo)}</b><p class="det">Aplicada em ${fmt(i.Mudada)}${i.Usuario?', '+esc(i.Usuario).toLowerCase():''}.</p></div><div class="bts">${bt(i,'Desfazer','Desfazer')}</div></div>`).join('')+'</div>';
 C.innerHTML=h;$('#rcProc').onclick=()=>carregarRec(true);
 C.querySelectorAll('.chips button').forEach(b=>b.onclick=()=>{recF=b.dataset.f;render()});
 C.querySelectorAll('button[data-ac]').forEach(b=>b.onclick=()=>decidirRec(l.find(i=>i.Id===b.dataset.id),b.dataset.ac));
}
// Confirmação com campos. Devolve null se a pessoa cancelar; senão, os valores dos campos (todos obrigatórios).
function janelaOk(o){return new Promise(ok=>{
 const d=document.createElement('div');d.className='mod';
 d.innerHTML=`<form class="mod-c" role="dialog" aria-label="${esc(o.tit)}"><b style="font-size:16px">${esc(o.tit)}</b><p style="margin:8px 0;overflow-wrap:anywhere">${esc(o.texto)}</p>${o.corpo||''}<div class="bts" style="justify-content:flex-end;margin-top:14px"><button type="button">Cancelar</button><button type="submit" class="pri">${esc(o.ok)}</button></div></form>`;
 const f=d.querySelector('form'),cs=[...d.querySelectorAll('input')],b=d.querySelector('[type=submit]'),fim=v=>{cs.forEach(c=>{if(c.type==='password')c.value=''});d.remove();ok(v)},ve=()=>{b.disabled=cs.some(c=>!c.value.trim())};
 f.oninput=ve;ve();f.onsubmit=e=>{e.preventDefault();const v={};cs.forEach(c=>v[c.name]=c.value);fim(v)};
 d.querySelector('[type=button]').onclick=()=>fim(null);d.onkeydown=e=>{if(e.key==='Escape')fim(null)};
 document.body.appendChild(d);(cs.find(c=>!c.value)||b).focus();
})}

// ---------- Implantação em rede (só no controlador de domínio)
let imp=null,impMsg='',impOcup=false,impLendo=false,impF='*',impPasta='',impConta='',impCfg=null,impRodava=false;const impSel=new Set();
const COR_SIT={'Instalada':'OK','Desatualizada':'Alerta','Sem Mais Detect':'Info','Com erro':'Critico','Instalando':'Info','Desinstalando':'Info','Desligada':'Alerta','Sem contato':'Alerta'};
async function carregarImp(forcar){
 if(impLendo)return;impLendo=true;
 try{imp=await (await fetch('/api/implantacao'+(forcar?'?atualizar=1':''),{cache:'no-store'})).json()}catch(e){if(!imp)imp={Disponivel:false,Motivo:'Sem resposta do Mais Detect: '+e.message}}
 imp._t=Date.now();impLendo=false;const t=imp.Trabalho||{};if(impRodava&&!t.Andamento)impMsg=caixaMsg(t,t.Titulo,t.Titulo);impRodava=!!t.Andamento;
 if(aba==='implantacao')render();
}
const IMP_TXT={
 politica:(n)=>['Instalar pela política em '+n,'Criar a política e instalar',['O pacote é montado e guardado numa pasta que só os computadores do domínio leem.','A política "Mais Detect - Implantação" é criada ou atualizada para estas máquinas.','Depois de reiniciar, cada máquina confere o pacote, instala sozinha e responde aqui com o resultado.']],
 todas:()=>['Liberar a política para todas','Liberar para todas',['A política passa a valer para o domínio inteiro, e não só para o piloto.','Cada máquina instala sozinha em até 2 horas, ou quando for ligada.'],'Todos os computadores do domínio, menos os controladores.'],
 direto:(n)=>['Instalar agora em '+n,'Instalar agora',['O Mais Detect entra em cada máquina pelo PowerShell remoto, 5 por vez.','O pacote é copiado, conferido e instalado. Leva alguns minutos por máquina.','O Windows 10 e o 11 costumam vir com esse acesso desligado. Nesses, use a política.']],
 atualizar:(n,pol)=>pol?['Atualizar pela política','Atualizar',['Um pacote novo é montado com a versão deste servidor.','As máquinas da política atualizam sozinhas em até 2 horas, mantendo a configuração de cada uma.'],'Todas as máquinas que já recebem a política.']:['Atualizar '+n,'Atualizar',['As máquinas marcadas recebem agora a versão deste servidor, mantendo a configuração de cada uma.']],
 desinstalar:(n)=>['Desinstalar de '+n,'Desinstalar',['O Mais Detect e a proteção automática saem dessas máquinas.','Também será pedida a senha de desinstalação do Mais Detect.']],
 parar:()=>['Parar a política','Parar',['A política é apagada do domínio e nenhuma máquina nova instala.','Quem já tem o Mais Detect continua protegido.'],'Mais Detect - Implantação']};
async function agirImp(acao,alvos){
 if(impOcup)return;const t=IMP_TXT[acao](pl(alvos.length,'máquina','máquinas'),imp.Politica.Ligada);
 const v=await janelaOk({tit:t[0],texto:t[3]||alvos.slice(0,8).join(', ')+(alvos.length>8?' e mais '+(alvos.length-8):''),ok:t[1],corpo:`<label>Administrador do domínio<br><input name="u" autocomplete="off" value="${esc(impConta)}"></label><label style="display:block;margin-top:8px">Senha<br><input name="s" type="password" autocomplete="off"></label><p class="det">Usada só agora. Não fica gravada em arquivo, log nem na política.</p><b>O que vai acontecer</b><ol style="margin:6px 0;padding-left:20px">${t[2].map(x=>`<li>${esc(x)}</li>`).join('')}</ol>`});
 if(!v)return;impConta=v.u.trim();impOcup=true;impMsg='';render();
 const r=await postJson('/api/implantacao',{Acao:acao,Alvos:alvos,Usuario:impConta,Senha:v.s,Config:Object.assign({},impCfg,{Redes:impCfg.Redes.split(/[\s,;]+/).filter(Boolean)})});
 impOcup=false;if(r.Ok){impRodava=true;impSel.clear()}else impMsg=caixaMsg(r,'','Não começou');await carregarImp();
}
function viewImp(C){
 if(!imp){C.innerHTML='<div class="vazio">Lendo os computadores do domínio...</div>';carregarImp();return}
 if(document.activeElement&&['ipCli','ipRed','ipPasta'].includes(document.activeElement.id))return;
 if(!imp.Disponivel){C.innerHTML=`<div class="aviso er"><b>Implantação indisponível</b><span class="det">${esc(imp.Motivo)}</span></div>`;return}
 if(!impCfg){const c=imp.Config||{};impCfg={Cliente:c.Cliente||'',Redes:arr(c.Redes).join('\n'),MesmosEstagios:!!c.MesmosEstagios,Central:!!c.Central,Alertas:!!c.Alertas,Chaves:!!c.Chaves}}
 const l=arr(imp.Computadores),q=s=>l.filter(c=>c.Situacao===s).length,T=imp.Trabalho||{},P=imp.Politica||{},livre=!T.Andamento&&!impOcup,pastas=[...new Set(l.map(c=>c.OU).filter(Boolean))].sort(),and=q('Instalando')+q('Desinstalando');
 if(!pastas.includes(impPasta))impPasta='';[...impSel].forEach(n=>{if(!l.some(c=>c.Nome===n))impSel.delete(n)});
 const vis=l.filter(c=>(impF==='*'||c.Situacao===impF)&&(!impPasta||c.OU===impPasta||String(c.OU).startsWith(impPasta+' / '))),mv=vis.filter(c=>!c.Esta&&c.Tipo!=='Controlador').map(c=>c.Nome),tem=livre&&impSel.size>0,d=x=>x?'':'disabled';
 const nEst=l.filter(c=>c.Tipo!=='Estação').length;
 let h=impMsg+(imp.Erro?`<div class="aviso er"><b>Não consegui ler o domínio</b><span class="det">${esc(imp.Erro)}</span></div>`:'')+(T.Andamento?`<div class="aviso in"><b>${esc(T.Titulo)}</b><span class="det">Em andamento. O resultado de cada máquina aparece na tabela assim que ela termina.</span></div>`:'');
 h+=`<div class="imp"><div><div class="sec-h"><b>Domínio ${esc(String(imp.Dominio).toUpperCase())}</b><span>${imp.ListaEm?'Lista atualizada às '+new Date(imp.ListaEm).toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'}):'Lendo a lista...'}</span><button id="ipAt">Atualizar lista</button></div>
 <div class="cards">${cartao('Computadores',l.length,pl(nEst,'servidor','servidores'))}${cartao('Instaladas',q('Instalada'),'na versão '+esc(imp.Versao))}${cartao('Desatualizadas',q('Desatualizada'),'podem atualizar')}${cartao('Sem Mais Detect',q('Sem Mais Detect'),and?and+' em andamento':'&nbsp;')}${cartao('Com erro',q('Com erro'),'veja o motivo')}</div>`;
 if(!imp.PilotoOk)h+='<div class="aviso in"><b>Comece por um grupo piloto</b><span class="det">Marque de 1 a 5 máquinas, instale e confira. Depois que uma delas der certo, o botão "Liberar para todas" é liberado.</span></div>';
 h+=`<h3>Computadores do domínio${impSel.size?` <span class="tag Info">${pl(impSel.size,'marcada','marcadas')}</span>`:''}</h3><div class="chips">${[['*','Todas',l.length],['Sem Mais Detect','Sem Mais Detect',q('Sem Mais Detect')],['Com erro','Com erro',q('Com erro')]].map(([k,n,c])=>`<button data-f="${k}" class="${impF===k?'on':''}">${n} ${c}</button>`).join('')}<select id="ipPasta" aria-label="Pasta do domínio"><option value="">Pasta do domínio: todas</option>${pastas.map(p=>`<option ${p===impPasta?'selected':''} value="${esc(p)}">${esc(p)}</option>`).join('')}</select></div>`;
 h+=tabela([`<input type="checkbox" id="ipTodas" aria-label="Marcar todas da lista, menos os controladores" ${mv.length&&mv.every(n=>impSel.has(n))?'checked':''} ${d(livre&&mv.length)}>`,'Computador','Pasta do domínio','Windows','Situação','Versão','Detalhe'],vis.map(c=>`<tr><td><input type="checkbox" data-n="${esc(c.Nome)}" aria-label="Marcar ${esc(c.Nome)}" ${impSel.has(c.Nome)?'checked':''} ${d(livre&&!c.Esta)}></td><td><b>${esc(c.Nome)}</b></td><td class="det">${esc(c.OU)}</td><td class="nw">${esc(c.Windows)}</td><td class="nw"><span class="tag ${COR_SIT[c.Situacao]||'Info'}">${esc(c.Situacao)}</span></td><td>${esc(c.Versao||'-')}</td><td class="det">${esc(c.Detalhe)}</td></tr>`));
 h+=`<div class="bts" style="margin:10px 0"><button class="pri" data-ip="politica" ${d(tem&&imp.Recurso)}>Instalar pela política (recomendado)</button><button data-ip="direto" ${d(tem)}>Instalar agora</button><button data-ip="atualizar" ${d(livre&&(P.Ligada||tem))}>Atualizar</button><button data-ip="desinstalar" style="color:var(--critico)" ${d(tem)}>Desinstalar</button></div><p class="det">Toda ação pede um administrador do domínio.</p></div>`;
 const ck=(k,n)=>`<label class="ck"><input type="checkbox" data-c="${k}" ${impCfg[k]?'checked':''}> <span>${n}</span></label>`,todas=P.Modo==='todas',av=((((E.Relatorio||{}).Inventario||{}).Defender||{}).Antivirus)||'',tx=/Trellix|McAfee/i.test(av);
 h+=`<aside><div class="box"><h3 style="margin-top:0">O que vai no pacote</h3><label>Nome do cliente<br><input type="text" id="ipCli" value="${esc(impCfg.Cliente)}"></label><label>Redes liberadas<br><textarea id="ipRed" rows="3">${esc(impCfg.Redes)}</textarea></label>${ck('MesmosEstagios','Mesmos estágios das regras deste servidor')}${ck('Central','Enviar para a Mais Detect Central')}${ck('Alertas','Alertas por e-mail, Telegram e WhatsApp')}${ck('Chaves','Chaves do AbuseIPDB e VirusTotal')}<p class="det">Os três últimos vêm desmarcados: um administrador de qualquer máquina do domínio consegue ler o que vai no pacote.</p></div>
 <div class="box"><h3 style="margin-top:0">Política do domínio <span class="tag ${P.Ligada?'OK':'Info'}">${P.Ligada?'Ligada':'Desligada'}</span></h3><p>${!P.Ligada?'Nenhuma política criada.':todas?'Vale para todos os computadores do domínio.':`Vale para o grupo piloto, ${pl(P.Maquinas,'máquina','máquinas')}.`}</p><p class="det">${!P.Ligada?'Marque as máquinas do piloto e use Instalar pela política.':todas?'Instala sozinha em até 2 horas com a máquina ligada. Quem estava desligado instala depois.':'Instala sozinha quando cada máquina reiniciar. Quem estava desligado instala depois.'}</p>${P.Ligada?`<div class="bts">${todas?'':`<button data-ip="todas" ${d(livre&&imp.PilotoOk)}>Liberar para todas</button>`}<button data-ip="parar" ${d(livre)}>Parar</button></div>`:''}</div>
 <div class="box"><h3 style="margin-top:0">Antes de começar</h3><p>Este servidor é o controlador.</p><p>${imp.Recurso?'Recurso de políticas instalado.':'<b>Falta o recurso Gerenciamento de Política de Grupo.</b> Ative em Gerenciador do Servidor, Adicionar recursos.'}</p><p>${tx?'<b>Trellix no domínio: crie a exclusão no ePO antes.</b>':'Se as máquinas usam Trellix, crie a exclusão no ePO antes.'}</p></div></aside></div>`;
 C.innerHTML=h;const g=id=>document.getElementById(id);
 g('ipAt').onclick=()=>carregarImp(true);g('ipCli').oninput=e=>{impCfg.Cliente=e.target.value};g('ipRed').oninput=e=>{impCfg.Redes=e.target.value};g('ipPasta').onchange=e=>{impPasta=e.target.value;e.target.blur();render()};
 g('ipTodas').onchange=e=>{mv.forEach(n=>e.target.checked?impSel.add(n):impSel.delete(n));render()};
 C.querySelectorAll('input[data-n]').forEach(b=>b.onchange=()=>{b.checked?impSel.add(b.dataset.n):impSel.delete(b.dataset.n);render()});
 C.querySelectorAll('input[data-c]').forEach(b=>b.onchange=()=>{impCfg[b.dataset.c]=b.checked});
 C.querySelectorAll('.chips button').forEach(b=>b.onclick=()=>{impF=b.dataset.f;render()});
 C.querySelectorAll('button[data-ip]').forEach(b=>b.onclick=()=>agirImp(b.dataset.ip,['todas','parar'].includes(b.dataset.ip)?[]:[...impSel].sort()));
}
async function salvarRegras(corpo,tit){
 regOcup=true;render();const r=await postJson('/api/regras',corpo);regOcup=false;
 if(r.Ok&&corpo.Essenciais)regEss=null;if(r.Ok&&corpo.Winthor)regWt=null;if(r.Ok&&'HoraMemoria' in corpo)regMem=null;
 regMsg=`<div class="aviso ${r.Ok?'ok':'er'}"><b>${esc(r.Ok?tit:'Não foi alterado')}</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 await carregarRegras();
}
async function testarRegras(){
 regTeste={Andamento:true,Itens:[]};render();regTeste=await postJson('/api/regras/testar',{});if(aba==='regras')render();
 while(regTeste&&regTeste.Andamento){await new Promise(r=>setTimeout(r,3000));try{regTeste=await (await fetch('/api/regras/testar',{cache:'no-store'})).json()}catch(e){}if(aba==='regras')render()}
}

// ---------- Logs
let lg=null,lgF={Per:'7',De:'',Ate:'',Tipo:'',Gravidade:'',Regra:'',Texto:''},lgLendo=false,lgMsg='',lgConf='',lgN=200;
const LG_TIPOS=['Regra','Força bruta','Listas','Ransomware','Mineração','Autoproteção','Antivírus','Porta aberta','Verificação','Recursos','Bloqueio','Ação','Configuração','Instalacao','Auditoria','Teste'];
const nomeTipoLg=t=>t==='Instalacao'?'Instalação':t;
const tipoLg=x=>x.Regra&&x.Tipo!=='Configuração'?'Regra '+x.Regra:nomeTipoLg(x.Tipo);
const acaoLg=x=>x.Acao==='Configuração'?'Alterou a configuração':(x.Acao||'-');
const diaIso=d=>`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
function lgUrl(n){const p=new URLSearchParams(),f=lgF;
 if(f.Per==='x'){if(f.De)p.set('De',f.De);if(f.Ate)p.set('Ate',f.Ate)}else{const d=new Date();p.set('Ate',diaIso(d));d.setDate(d.getDate()-(+f.Per-1));p.set('De',diaIso(d))}
 ['Tipo','Gravidade','Regra','Texto'].forEach(k=>{if(f[k])p.set(k,f[k])});p.set('Quantos',n);return'/api/logs?'+p}
async function carregarLogs(){
 if(lgLendo)return;lgLendo=true;const u=lgUrl(lgN);
 try{lg=await (await fetch(u,{cache:'no-store'})).json()}catch(e){lg={Erro:'Sem resposta do Mais Detect: '+e.message}}
 lg._t=Date.now();lgLendo=false;if(aba==='logs')render();if(u!==lgUrl(lgN))carregarLogs();
}
const ehIp=s=>/^[0-9a-f.:]+$/i.test(s||'')&&/[.:]/.test(s||'');
function viewLogs(C){
 const g=id=>document.getElementById(id);
 if(!g('lgF')){
  const op=(l,v)=>l.map(([k,n])=>`<option value="${esc(k)}" ${v===k?'selected':''}>${esc(n)}</option>`).join('');
  C.innerHTML=`<p class="sub">Tudo o que o Mais Detect viu e fez nesta máquina, do mais novo para o mais antigo. Guarda 90 dias.</p><div class="lg-f" id="lgF">
  <label>Período<select data-k="Per">${op([['1','Hoje'],['7','7 dias'],['30','30 dias'],['90','90 dias'],['x','Escolher datas']],lgF.Per)}</select></label>
  <label class="dt">De<input type="date" data-k="De" value="${esc(lgF.De)}"></label><label class="dt">Até<input type="date" data-k="Ate" value="${esc(lgF.Ate)}"></label>
  <label>Tipo<select data-k="Tipo">${op([['','Todos']].concat(LG_TIPOS.map(t=>[t,nomeTipoLg(t)])),lgF.Tipo)}</select></label>
  <label>Gravidade<select data-k="Gravidade">${op([['','Todas'],['Critico','Crítico'],['Alerta','Alerta'],['Info','Info']],lgF.Gravidade)}</select></label>
  <label>Regra<select data-k="Regra" id="lgR"></select></label>
  <label class="bus">Procurar<input type="search" data-k="Texto" value="${esc(lgF.Texto)}" placeholder="IP, usuário, programa..."></label>
  <span class="bts"><button id="lgCsv">Exportar CSV</button><button id="lgPdf">Exportar PDF</button></span></div><div id="lgLista"></div>`;
  let t=0;
  C.querySelectorAll('#lgF [data-k]').forEach(e=>{const m=()=>{lgF[e.dataset.k]=e.value;lgN=200;lgMsg='';lgConf='';g('lgF').classList.toggle('datas',lgF.Per==='x');clearTimeout(t);t=setTimeout(carregarLogs,e.type==='search'?400:0)};e.type==='search'?e.oninput=m:e.onchange=m});
  g('lgF').classList.toggle('datas',lgF.Per==='x');g('lgCsv').onclick=logsCsv;g('lgPdf').onclick=logsPdf;
  if(!reg)carregarRegras().then(()=>{if(aba==='logs')lgRegras()});
  lgRegras();if(!lg||Date.now()-lg._t>5000)carregarLogs();
 }
 const L=g('lgLista');
 if(!lg){L.innerHTML='<div class="vazio">Lendo os Logs...</div>';return}
 if(lg.Erro){L.innerHTML=`<div class="aviso er"><b>Não consegui ler os Logs</b><span class="det">${esc(lg.Erro)}</span></div>`;return}
 const it=arr(lg.Itens);
 L.innerHTML=lgMsg+`<p class="det">${lg.Cortado?'Mais de ':''}${(+lg.Total||0).toLocaleString('pt-BR')} registro(s)${it.length<lg.Total?`, mostrando ${it.length}`:''}</p>`+tabela(['Quando','Gravidade','Tipo','O que aconteceu','O que foi feito'],it.map(x=>`<tr><td class="nw">${fmtS(x.Quando)}</td><td>${tag(x.Gravidade)}</td><td class="nw">${esc(tipoLg(x))}</td><td style="overflow-wrap:anywhere">${esc(x.Mensagem)}${x.Origem||x.Usuario?`<div class="det">${[x.Origem?'Origem: '+esc(x.Origem):'',x.Usuario?'Usuário: '+esc(x.Usuario):''].filter(Boolean).join(' · ')}</div>`:''}</td><td>${esc(acaoLg(x))}${x.Acao==='Aguarda decisão'&&ehIp(x.Origem)?`<br><button data-blq="${esc(x.Id)}" style="padding:3px 10px;font-size:12px;margin-top:4px;white-space:nowrap" class="${lgConf===x.Id?'pri':''}">${lgConf===x.Id?'Confirmar bloqueio':'Bloquear agora'}</button>`:''}</td></tr>`))+(it.length<lg.Total&&lgN<5000?'<div style="margin-top:10px"><button id="lgMais">Mostrar mais</button></div>':'');
 L.querySelectorAll('button[data-blq]').forEach(b=>b.onclick=async()=>{const x=it.find(i=>i.Id===b.dataset.blq);if(lgConf!==x.Id){lgConf=x.Id;render();return}b.disabled=true;const r=await postJson('/api/logs/bloquear',{Ip:x.Origem,Regra:x.Regra});lgConf='';lgMsg=`<div class="aviso ${r.Ok?'ok':'er'}"><b>${esc(r.Mensagem)}</b></div>`;prot=null;carregarLogs()});
 if(g('lgMais'))g('lgMais').onclick=()=>{lgN=Math.min(5000,lgN+500);carregarLogs()};
}
const fmtS=d=>{const x=new Date(d);return isNaN(x)?esc(d):x.toLocaleString('pt-BR',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'})};
function lgRegras(){const s=document.getElementById('lgR');if(!s)return;const l=reg&&reg.Disponivel?arr(reg.Regras).map(r=>[String(r.Id),r.Id+'. '+r.Titulo]):Array.from({length:117},(_,i)=>[String(i+1),'Regra '+(i+1)]);s.innerHTML=[['','Todas']].concat(l).map(([k,n])=>`<option value="${k}" ${String(lgF.Regra)===k?'selected':''}>${esc(n)}</option>`).join('')}
async function lgTudo(n){try{const r=await (await fetch(lgUrl(n),{cache:'no-store'})).json();if(r.Erro)throw new Error(r.Erro);return r}catch(e){lgMsg=`<div class="aviso er"><b>Não consegui exportar</b><span class="det">${esc(e.message)}</span></div>`;render();return null}}
const lgNome=()=>`MaisDetect_Logs_${E&&E.Relatorio?E.Relatorio.Maquina:''}_${diaIso(new Date())}`.replace(/[^\w.-]+/g,'-');
async function logsCsv(){
 const r=await lgTudo(5000);if(!r)return;
 /* célula que começa com = + - @ viraria fórmula no Excel */
 const c=v=>{let s=String(v??'').replace(/\r?\n/g,' ');if(/^[=+\-@\t]/.test(s))s="'"+s;return'"'+s.replace(/"/g,'""')+'"'};
 const l=[['Quando','Gravidade','Regra','Tipo','O que aconteceu','O que foi feito','Origem','Usuário']].concat(arr(r.Itens).map(x=>[new Date(x.Quando).toLocaleString('pt-BR').replace(',',''),nomeSt[x.Gravidade]||x.Gravidade,x.Regra||'',nomeTipoLg(x.Tipo),x.Mensagem,acaoLg(x),x.Origem,x.Usuario]));
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\ufeff'+l.map(x=>x.map(c).join(';')).join('\r\n')],{type:'text/csv;charset=utf-8'}));a.download=lgNome()+'.csv';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),5000);
 lgMsg=r.Total>arr(r.Itens).length?`<div class="aviso al"><b>Exportados os ${arr(r.Itens).length.toLocaleString('pt-BR')} registros mais recentes</b><span class="det">Para o resto, escolha um período menor.</span></div>`:'';render();
}
async function logsPdf(){
 const r=await lgTudo(1000);if(!r)return;const R=(E&&E.Relatorio)||{},it=arr(r.Itens),u=new URLSearchParams(lgUrl(1).split('?')[1]);
 const dia=s=>s?s.split('-').reverse().join('/'):'';
 $('#impressao').innerHTML=`<div class="cab"><img src="${$('.marca img').src}" alt="Mais Dados"><div class="t"><div class="empresa">Mais Dados · Mais Detect</div><h1>Logs da máquina</h1><div class="meta">Cliente <b>${esc(R.Cliente)}</b> · Máquina <b>${esc(R.Maquina)}</b><br>De ${dia(u.get('De'))||'7 dias atrás'} a ${dia(u.get('Ate'))||'hoje'} · Emitido em ${new Date().toLocaleString('pt-BR')}</div></div></div><p>${it.length.toLocaleString('pt-BR')} registro(s)${r.Total>it.length?`, os mais recentes de ${r.Cortado?'mais de ':''}${(+r.Total).toLocaleString('pt-BR')}`:''}.</p><table><thead><tr><th>Quando</th><th>Gravidade</th><th>Tipo</th><th>O que aconteceu</th><th>O que foi feito</th></tr></thead><tbody>${it.map(x=>`<tr><td>${fmtS(x.Quando)}</td><td>${tag(x.Gravidade)}</td><td>${esc(tipoLg(x))}</td><td style="overflow-wrap:anywhere">${esc(x.Mensagem)}</td><td>${esc(acaoLg(x))}</td></tr>`).join('')}</tbody></table>`;
 const tit=document.title;document.title=lgNome();window.print();setTimeout(()=>{document.title=tit},1000);
}

// ---------- Contas locais: caixinha para desabilitar cada usuário
let contas=null,contasLendo=false,contasMud=new Map(),contasMsg='',contasOcup=false;
async function carregarContas(){
 if(contasLendo)return;contasLendo=true;
 try{contas=await (await fetch('/api/contas',{cache:'no-store'})).json()}catch(e){contas={Disponivel:false,Motivo:'Sem resposta do Mais Detect: '+e.message}}
 contas._t=Date.now();contasLendo=false;
 if(aba==='sistema')render();
}
function htmlContas(inv){
 const simples=tabela(['Conta','Ativa','Último logon'],inv.map(c=>`<tr><td>${esc(c.Nome)}</td><td>${c.Ativa?'Sim':'Não'}</td><td>${fmt(c.UltimoLogon)}</td></tr>`));
 if(MODO_ANALISE)return simples;
 if(!contas||(Date.now()-contas._t>60000&&!contasOcup))carregarContas();
 if(!contas)return simples;
 if(!contas.Disponivel)return`<div class="aviso in"><b>Não dá para desabilitar contas aqui</b><span class="det">${esc(contas.Motivo)}</span></div>`+simples;
 const l=arr(contas.Contas);
 for(const[s,a]of[...contasMud]){const c=l.find(x=>x.Sid===s);if(!c||c.Ativa===a)contasMud.delete(s)}
 let h=`<p class="sub">Marque a caixinha para desabilitar o usuário e clique em Aplicar. Desmarque para habilitar de novo. Nada é apagado.</p>`+contasMsg;
 h+=tabela(['Desabilitar','Conta','Situação','Último logon'],l.map(c=>{
  const novo=contasMud.has(c.Sid)?contasMud.get(c.Sid):c.Ativa;
  const det=[c.Admin?'Administrador':'',c.Sessao?'Com sessão aberta agora':'',c.Servicos?'Usada pelos serviços: '+c.Servicos:'',c.Trava].filter(Boolean).map(esc).join('<br>');
  return`<tr><td><input type="checkbox" data-conta="${esc(c.Sid)}" aria-label="Desabilitar ${esc(c.Nome)}" ${novo?'':'checked'} ${c.Trava||contasOcup?'disabled':''}></td><td><b>${esc(c.Nome)}</b><div class="det">${det}</div></td><td>${c.Ativa?'<span class="tag OK">Ativa</span>':'<span class="tag Info">Desabilitada</span>'}</td><td>${fmt(c.UltimoLogon)}</td></tr>`}));
 if(contasMud.size){
  const m=l.filter(c=>contasMud.has(c.Sid)),des=m.filter(c=>c.Ativa),hab=m.filter(c=>!c.Ativa),nm=x=>x.map(c=>esc(c.Nome)).join(', ');
  const av=des.filter(c=>c.Sessao).map(c=>`${esc(c.Nome)} está com sessão aberta: ela continua até sair, depois não entra mais.`).concat(des.filter(c=>c.Servicos).map(c=>`Os serviços que usam ${esc(c.Nome)} param de iniciar: ${esc(c.Servicos)}.`));
  h+=`<div class="aviso al" style="margin-top:12px"><b>${[des.length?'Desabilitar: '+nm(des):'',hab.length?'Habilitar: '+nm(hab):''].filter(Boolean).join(' · ')}</b><span class="det">${av.concat(des.length?['Quem estiver desabilitado não entra mais nesta máquina, nem pela Área de Trabalho Remota.']:[]).join('<br>')}</span>
  <div style="margin-top:10px;display:flex;gap:8px"><button class="pri" id="ctAplicar" ${contasOcup?'disabled':''}>${contasOcup?'Aplicando...':'Aplicar'}</button><button id="ctCancelar" ${contasOcup?'disabled':''}>Cancelar</button></div></div>`;
 }
 return h;
}
function ligarContas(C){
 C.querySelectorAll('input[data-conta]').forEach(i=>i.onchange=()=>{contasMud.set(i.dataset.conta,!i.checked);contasMsg='';render()});
 const a=$('#ctAplicar');if(a)a.onclick=aplicarContas;
 const b=$('#ctCancelar');if(b)b.onclick=()=>{contasMud.clear();render()};
}
async function aplicarContas(){
 contasOcup=true;render();
 const r=await postJson('/api/contas/alterar',{Contas:[...contasMud].map(([Sid,Ativa])=>({Sid,Ativa}))});
 contasMsg=(r.Feitas?`<div class="aviso ok"><b>Pronto</b><span class="det">${esc(r.Feitas)}.</span></div>`:'')+(r.Ok?'':`<div class="aviso er"><b>Não foi possível alterar</b><span class="det">${esc(r.Mensagem)}</span></div>`);
 contasOcup=false;if(r.Ok||r.Feitas)contasMud.clear();
 await carregarContas();render();
}

// ---------- Atualizações: diz claramente se está atualizado, aguardando ou com erro
function infoUpdates(R){
 const ach=arr(R.Achados),I=R.Inventario||{};
 const pend=arr(I.AtualizacoesPendentes);
 const erro=ach.find(a=>(a.Categoria==='Windows Update'||a.Categoria==='Atualizações')&&a.Status==='Erro');
 const aguard=ach.find(a=>a.Categoria==='Windows Update'&&a.Item==='Aguardando verificação completa');
 const res=ach.find(a=>a.Item==='Atualizações pendentes');
 const ult=ach.find(a=>a.Item==='Última atualização instalada');
 const quando=R.UltimaCompleta?fmt(R.UltimaCompleta):'-';
 const extra=ult?` Última atualização instalada: ${esc(ult.Detalhe)}.`:'';
 if(pend.length)return{c:res&&res.Status==='Critico'?'er':'al',t:`${pend.length} atualização(ões) pendente(s)`,d:`Consultado no Windows Update em ${quando}.${extra}`};
 if(erro)return{c:'er',t:'Não foi possível consultar o Windows Update',d:esc(erro.Detalhe||erro.Item)+extra};
 if(aguard)return{c:'in',t:'Aguardando a verificação completa',d:'As atualizações são consultadas na verificação completa, que roda logo após a primeira verificação.'+extra};
 if(res&&res.Status==='OK')return{c:'ok',t:'Sistema atualizado',d:`Nenhuma atualização pendente no Windows Update (consultado em ${quando}).${extra}`};
 return{c:'in',t:'Situação das atualizações ainda desconhecida',d:extra};
}
function avisoUpdates(R){const i=infoUpdates(R);return`<div class="aviso ${i.c}"><b>${i.t}</b><span class="det">${i.d}</span></div>`}
function avisoSoftwares(R){
 const ach=arr(R.Achados),d=arr((R.Inventario||{}).SoftwaresDesatualizados);
 const res=ach.find(a=>a.Categoria==='Softwares'&&(a.Item==='Softwares desatualizados'||a.Item==='Verificação de versões indisponível'||a.Item==='winget não respondeu'));
 const aguard=ach.find(a=>a.Categoria==='Softwares desatualizados'&&a.Item==='Aguardando verificação completa');
 if(d.length)return`<div class="aviso al"><b>${d.length} programa(s) com versão nova disponível</b><span class="det">Atualize com: winget upgrade --all</span></div>`;
 if(aguard)return`<div class="aviso in"><b>Aguardando a verificação completa</b><span class="det">As versões são consultadas na verificação completa.</span></div>`;
 if(res&&res.Status==='OK')return`<div class="aviso ok"><b>Programas atualizados</b><span class="det">O winget não encontrou versões novas.</span></div>`;
 if(res)return`<div class="aviso in"><b>${esc(res.Item)}</b><span class="det">${esc(res.Detalhe)}</span></div>`;
 return'';
}

// ---------- Correções (Mais Detect Protect)
let corr=null,corrCarregando=false,corrMsg='',corrSel=null,corrConfirmar=false,corrAplicando=false,desfazerId='';
async function carregarCorr(){
 if(corrCarregando)return;corrCarregando=true;
 try{corr=await (await fetch('/api/correcoes',{cache:'no-store'})).json()}catch(e){corr={Disponivel:false,Motivo:'Sem resposta do Mais Detect: '+e.message}}
 corr._t=Date.now();corrCarregando=false;
 if(!corrSel){corrSel=new Set(arr(corr.Reforcos).filter(r=>r.Conforme===false).map(r=>r.Reforco))}
 if(aba==='correcoes'||aba==='portas')render();
}
function viewCorr(C){
 if(!corr){C.innerHTML='<div class="vazio">Verificando o que pode ser corrigido...</div>';carregarCorr();return}
 if(Date.now()-corr._t>60000)carregarCorr();
 if(!corr.Disponivel){C.innerHTML=`<div class="aviso er"><b>Correções indisponíveis</b><span class="det">${esc(corr.Motivo)}</span></div>`;return}
 const ref=arr(corr.Reforcos),pend=ref.filter(r=>r.Conforme===false);
 const nomes=Object.fromEntries(ref.map(r=>[r.Reforco,r.Titulo]));
 const sel=pend.filter(r=>corrSel.has(r.Reforco));
 let h=`<p class="sub">Cada correção muda uma configuração do Windows, fica registrada e pode ser desfeita abaixo. Portas abertas não são fechadas aqui, só avisadas, porque podem estar abertas de propósito.</p>`;
 if(corrMsg)h+=corrMsg;
 h+=tabela(['','Correção','Situação atual','Status'],ref.map(r=>{
  const st=r.Conforme===true?'<span class="tag OK">Correto</span>':r.Conforme===false?'<span class="tag Alerta">Pendente</span>':'<span class="tag Erro">Não verificado</span>';
  const cb=r.Conforme===false?`<input type="checkbox" data-r="${esc(r.Reforco)}" ${corrSel.has(r.Reforco)?'checked':''} ${corrAplicando?'disabled':''}>`:'';
  return`<tr><td>${cb}</td><td><b>${esc(r.Titulo)}</b><div class="det">${esc(r.Descricao)}</div></td><td class="det">${esc(r.Atual)}</td><td>${st}</td></tr>`}));
 if(pend.length){
  if(corrConfirmar){
   h+=`<div class="aviso al" style="margin-top:12px"><b>Confirmar ${sel.length} correção(ões)?</b><span class="det">Vai alterar nesta máquina: ${sel.map(r=>esc(r.Titulo)).join('; ')}. Tudo pode ser desfeito depois.</span>
   <div style="margin-top:10px;display:flex;gap:8px"><button class="pri" id="bConf" ${corrAplicando?'disabled':''}>${corrAplicando?'Aplicando...':'Sim, aplicar'}</button><button id="bCanc" ${corrAplicando?'disabled':''}>Cancelar</button></div></div>`;
  }else{
   h+=`<div style="margin-top:12px"><button class="pri" id="bAplicar" ${sel.length?'':'disabled'}>Aplicar correções selecionadas (${sel.length})</button></div>`;
  }
 }else{
  h=`<div class="aviso ok"><b>Nada para corrigir</b><span class="det">Todas as configurações que o Mais Detect sabe corrigir já estão corretas.</span></div>`+h;
 }
 const ac=arr(corr.Acoes);
 h+=`<h3 style="margin-top:24px">Correções aplicadas (${ac.length})</h3>`+tabela(['Quando','Ação','Por',''],ac.slice().reverse().map(a=>`<tr><td class="nw">${fmt(a.CriadoEm)}</td><td><b>${esc(nomes[a.Alvo]||(a.Tipo==='BloqueioPorta'?'Porta '+a.Alvo+' fechada':a.Alvo))}</b><div class="det">${esc(a.Tipo)}${a.Motivo?' · '+esc(a.Motivo):''}</div></td><td class="det">${esc(a.Usuario)}</td><td><button data-u="${esc(a.Id)}">${desfazerId===a.Id?'Confirmar desfazer':'Desfazer'}</button></td></tr>`));
 C.innerHTML=h;
 C.querySelectorAll('input[data-r]').forEach(c=>c.onchange=()=>{c.checked?corrSel.add(c.dataset.r):corrSel.delete(c.dataset.r);corrConfirmar=false;render()});
 const b=$('#bAplicar');if(b)b.onclick=()=>{corrConfirmar=true;corrMsg='';render()};
 const bc=$('#bCanc');if(bc)bc.onclick=()=>{corrConfirmar=false;render()};
 const bf=$('#bConf');if(bf)bf.onclick=()=>aplicarCorr(sel.map(r=>r.Reforco));
 C.querySelectorAll('button[data-u]').forEach(x=>x.onclick=()=>{if(desfazerId!==x.dataset.u){desfazerId=x.dataset.u;render();return}desfazer(x.dataset.u)});
}
async function aplicarCorr(lista){
 corrAplicando=true;render();
 const r=await postJson('/api/corrigir',{Reforcos:lista});if(!r.Resultados)r.Resultados=[{Ok:false,Reforco:'Aviso',Mensagem:r.Mensagem||'Sem resposta.'}];
 const res=arr(r.Resultados),ok=res.filter(x=>x.Ok),fal=res.filter(x=>!x.Ok);
 corrMsg=(ok.length?`<div class="aviso ok"><b>${ok.length} correção(ões) aplicada(s)</b><span class="det">Uma nova verificação foi iniciada para atualizar os achados.</span></div>`:'')+
  (fal.length?`<div class="aviso er"><b>${fal.length} correção(ões) falharam</b><span class="det">${fal.map(x=>esc(x.Reforco+': '+x.Mensagem)).join('<br>')}</span></div>`:'');
 corrAplicando=false;corrConfirmar=false;corrSel=null;corr=null;carregarCorr();render();
}
async function desfazer(id){
 const naPortas=aba==='portas';
 const r=await postJson('/api/desfazer',{Id:id});
 const m=r.Ok?'<div class="aviso ok"><b>Desfeito</b><span class="det">'+(naPortas?'A porta foi reaberta no firewall.':'A configuração voltou ao valor anterior.')+'</span></div>':`<div class="aviso er"><b>Não foi possível desfazer</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 if(naPortas)portMsg=m;else corrMsg=m;
 desfazerId='';corrSel=null;corr=null;carregarCorr();render();
}

// ---------- Portas: fechar no firewall (módulo Protect), com desfazer
const NOMES_PORTA={21:'FTP',22:'SSH',23:'Telnet',53:'DNS',69:'TFTP',80:'HTTP',135:'RPC do Windows',137:'NetBIOS',138:'NetBIOS',139:'NetBIOS/SMB',161:'SNMP',443:'HTTPS',445:'Compartilhamento de arquivos (SMB)',1433:'SQL Server',1434:'SQL Browser',1900:'SSDP/UPnP',3306:'MySQL',3389:'Área de Trabalho Remota (RDP)',5353:'mDNS',5355:'LLMNR',5357:'Descoberta de rede (WSD)',5432:'PostgreSQL',5900:'VNC',5985:'WinRM (gerenciamento remoto)',5986:'WinRM HTTPS',7680:'Otimização de Entrega do Windows'};
const PORTA_RISCO=new Set([21,23,69,135,137,138,139,161,445,1433,1434,1900,3306,3389,5357,5432,5900,5985,5986]);
const PORTA_REMOTA={22:'SSH',3389:'Área de Trabalho Remota',5900:'VNC',5985:'WinRM',5986:'WinRM'};
const PORTA_REDE={135:'serviços do Windows na rede',139:'compartilhamento de arquivos',445:'compartilhamento de arquivos e impressoras'};
let portSel=new Set(),portConfirmar=false,portCiente=false,portFechando=false,portMsg='';
function viewPortas(C,R){
 const I=R.Inventario||{};
 if(!corr&&!corrCarregando)carregarCorr();
 const acoes=arr(corr&&corr.Acoes).filter(a=>a.Tipo==='BloqueioPorta');
 const bloqAcao={};acoes.forEach(a=>bloqAcao[a.Alvo]=a.Id);
 const grupos={};
 arr(I.Portas).forEach(p=>{const k=p.Protocolo+'/'+p.Porta;(grupos[k]=grupos[k]||{k,Protocolo:p.Protocolo,Porta:+p.Porta,Proc:new Set(),End:new Set(),Bloq:false,Acao:''});const g=grupos[k];if(p.Processo)g.Proc.add(p.Processo);g.End.add(p.Endereco);if(p.Bloqueada){g.Bloq=true;g.Acao=g.Acao||p.AcaoId}});
 // bloqueios do diário que já não aparecem escutando (serviço parado) continuam listados para poder desfazer
 acoes.forEach(a=>{if(!grupos[a.Alvo]){const [pr,po]=a.Alvo.split('/');grupos[a.Alvo]={k:a.Alvo,Protocolo:pr,Porta:+po,Proc:new Set(),End:new Set(),Bloq:true,Acao:a.Id}}});
 Object.values(grupos).forEach(g=>{if(bloqAcao[g.k]){g.Bloq=true;g.Acao=bloqAcao[g.k]}else if(corr&&corr.Disponivel){g.Bloq=false;g.Acao=''}});
 const lista=Object.values(grupos).sort((a,b)=>(PORTA_RISCO.has(b.Porta)-PORTA_RISCO.has(a.Porta))||a.Protocolo.localeCompare(b.Protocolo)||a.Porta-b.Porta);
 const podeFechar=corr&&corr.Disponivel;
 const fwOff=arr(I.Firewall).filter(f=>!f.Ativo).map(f=>f.Perfil);
 let h=`<p class="sub">Portas que recebem conexões da rede. Fechar cria uma regra de bloqueio de entrada no Firewall do Windows: o programa continua rodando, mas ninguém de fora consegue se conectar. Dá para desfazer a qualquer momento.</p>`;
 if(corr&&!corr.Disponivel)h+=`<div class="aviso er"><b>Fechar portas indisponível</b><span class="det">${esc(corr.Motivo)}</span></div>`;
 if(fwOff.length)h+=`<div class="aviso er"><b>Firewall desligado (${esc(fwOff.join(', '))})</b><span class="det">Com o firewall desligado, a porta fechada não fica bloqueada nesses perfis. Ligue o firewall na aba Correções.</span></div>`;
 if(portMsg)h+=portMsg;
 h+=tabela(['','Porta','Serviço','Processo','Endereços','Situação'],lista.map(g=>{
  const nome=NOMES_PORTA[g.Porta]||'';
  const risco=PORTA_RISCO.has(g.Porta);
  const avisoRem=PORTA_REMOTA[g.Porta]?'<div class="det" style="color:var(--critico)">Acesso remoto: fechar pode cortar seu acesso a esta máquina.</div>':(PORTA_REDE[g.Porta]?`<div class="det" style="color:var(--alerta)">Usada para ${PORTA_REDE[g.Porta]}.</div>`:'');
  const cb=(!g.Bloq&&podeFechar)?`<input type="checkbox" data-p="${esc(g.k)}" ${portSel.has(g.k)?'checked':''} ${portFechando?'disabled':''}>`:'';
  const sit=g.Bloq?`<span class="tag OK">Fechada no firewall</span> ${g.Acao&&podeFechar?`<button data-u="${esc(g.Acao)}" style="margin-left:6px;padding:3px 10px;font-size:12px">${desfazerId===g.Acao?'Confirmar reabrir':'Desfazer'}</button>`:''}`:(risco?'<span class="tag Alerta">Aberta · risco</span>':'<span class="tag Info">Aberta</span>');
  return`<tr><td>${cb}</td><td class="nw"><b>${esc(g.Protocolo)} ${esc(g.Porta)}</b></td><td>${esc(nome)}${avisoRem}</td><td class="det">${esc([...g.Proc].join(', '))}</td><td class="det">${esc([...g.End].join(', '))}</td><td class="nw">${sit}</td></tr>`}));
 const sel=lista.filter(g=>portSel.has(g.k)&&!g.Bloq);
 if(podeFechar){
  if(portConfirmar&&sel.length){
   const rem=sel.filter(g=>PORTA_REMOTA[g.Porta]),rede=sel.filter(g=>PORTA_REDE[g.Porta]);
   let aviso='';
   if(rem.length)aviso+=`<div style="color:var(--critico);margin-top:6px"><b style="display:inline">Atenção:</b> ${rem.map(g=>esc(g.k+' ('+PORTA_REMOTA[g.Porta]+')')).join(', ')} é usada para acesso remoto. Se você estiver acessando esta máquina por ela, a conexão cai e só volta desfazendo pela própria máquina.</div>`;
   if(rede.length)aviso+=`<div style="color:var(--alerta);margin-top:6px">${rede.map(g=>esc(g.k)).join(', ')}: outras máquinas deixam de acessar pastas e impressoras compartilhadas desta máquina.</div>`;
   const precisaCiente=rem.length>0;
   h+=`<div class="aviso ${rem.length?'er':'al'}" style="margin-top:12px"><b>Fechar ${sel.length} porta(s)?</b><span class="det">Vai bloquear a entrada em: ${sel.map(g=>esc(g.k+(NOMES_PORTA[g.Porta]?' ('+NOMES_PORTA[g.Porta]+')':''))).join('; ')}. Tudo pode ser desfeito depois.</span>${aviso}
   ${precisaCiente?`<label style="display:flex;gap:8px;align-items:center;margin-top:10px"><input type="checkbox" id="pCiente" ${portCiente?'checked':''}> Entendo que posso perder o acesso remoto a esta máquina.</label>`:''}
   <div style="margin-top:10px;display:flex;gap:8px"><button class="pri" id="pConf" ${(portFechando||(precisaCiente&&!portCiente))?'disabled':''}>${portFechando?'Fechando...':'Sim, fechar'}</button><button id="pCanc" ${portFechando?'disabled':''}>Cancelar</button></div></div>`;
  }else{
   h+=`<div style="margin-top:12px"><button class="pri" id="pFechar" ${sel.length?'':'disabled'}>Fechar portas selecionadas (${sel.length})</button></div>`;
  }
 }
 C.innerHTML=h;
 C.querySelectorAll('input[data-p]').forEach(c=>c.onchange=()=>{c.checked?portSel.add(c.dataset.p):portSel.delete(c.dataset.p);portConfirmar=false;portCiente=false;render()});
 const pf=$('#pFechar');if(pf)pf.onclick=()=>{portConfirmar=true;portCiente=false;portMsg='';render()};
 const pc=$('#pCanc');if(pc)pc.onclick=()=>{portConfirmar=false;render()};
 const pci=$('#pCiente');if(pci)pci.onchange=()=>{portCiente=pci.checked;render()};
 const pk=$('#pConf');if(pk)pk.onclick=()=>fecharPortas(sel.map(g=>({Protocolo:g.Protocolo,Porta:g.Porta})));
 C.querySelectorAll('button[data-u]').forEach(x=>x.onclick=()=>{if(desfazerId!==x.dataset.u){desfazerId=x.dataset.u;render();return}desfazer(x.dataset.u)});
}
async function fecharPortas(lista){
 portFechando=true;render();
 const r=await postJson('/api/fecharportas',{Portas:lista});if(!r.Resultados)r.Resultados=[{Ok:false,Porta:'Aviso',Mensagem:r.Mensagem||'Sem resposta.'}];
 const res=arr(r.Resultados),ok=res.filter(x=>x.Ok),fal=res.filter(x=>!x.Ok);
 portMsg=(ok.length?`<div class="aviso ok"><b>${ok.length} porta(s) fechada(s) no firewall</b><span class="det">${ok.map(x=>esc(x.Porta+': '+x.Mensagem)).join('; ')}. Para reabrir, use "Desfazer" na linha da porta.</span></div>`:'')+
  (fal.length?`<div class="aviso er"><b>${fal.length} porta(s) não foram fechadas</b><span class="det">${fal.map(x=>esc(x.Porta+': '+x.Mensagem)).join('<br>')}</span></div>`:'');
 portFechando=false;portConfirmar=false;portCiente=false;portSel=new Set();corr=null;carregarCorr();render();
}

// ---------- Proteção automática (módulo Protect)
const idDe=s=>{const x=String(s||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').trim().replace(/[^A-Za-z0-9_.-]+/g,'-').replace(/^-+|-+$/g,'');return x.length>40?x.slice(0,40).replace(/^-+|-+$/g,''):x};
let prot=null,protCarregando=false,protMsg='',protForm=null,protIdMao=false,protConfirmar='',protOcupado=false,protEditar=false,protRemBloq=false,protDesc=null,protDescOcupado=false,protDescSel={};
async function carregarProt(){
 if(protCarregando)return;protCarregando=true;
 try{prot=await (await fetch('/api/protecao',{cache:'no-store'})).json()}catch(e){prot={Disponivel:false,Motivo:'Sem resposta do Mais Detect: '+e.message}}
 prot._t=Date.now();protCarregando=false;
 if(aba==='protecao'||aba==='bloqueio')render();else if(aba==='achados'&&E&&E.Relatorio)painelIps();
}
function viewProt(C){
 if(!prot){C.innerHTML='<div class="vazio">Consultando a proteção...</div>';carregarProt();return}
 const S=prot.Status||null,inst=!!(S&&S.Instalada);
 let h=`<div class="aviso in"><b>O que a proteção automática faz</b><span class="det">Roda em segundo plano como SYSTEM, mesmo sem o painel aberto. Quando um IP erra a senha muitas vezes (força bruta), ele é bloqueado no firewall na hora e liberado sozinho depois do prazo. Um monitor em segundo plano (Sentinela) fica sempre ligado: lê os registros do Windows (logon, RDP, SMB, SSH, SQL Server) e bloqueia força bruta em segundos, e vigia as pastas de dados para pegar criptografia em massa (arquivos com conteúdo cifrado, extensões trocadas, bilhetes de resgate, arquivos-isca, cópias de sombra apagadas): se aparecer, suspende o processo suspeito, isola a máquina na rede e, se o ataque vier de outro computador pela pasta compartilhada, bloqueia esse computador. Também bloqueia redes de atacantes conhecidos, tiradas de listas públicas atualizadas sozinhas. Avisa sobre portas de risco abertas, mas <b style="display:inline">nunca fecha portas sozinha</b>. IPs da rede liberada nunca são bloqueados. Tudo fica registrado e pode ser desfeito.</span></div>`;
 if(protMsg)h+=protMsg;
 if(!prot.Disponivel||!prot.Suportado||prot.Motivo){
  h+=`<div class="aviso er"><b>Proteção indisponível</b><span class="det">${esc(prot.Motivo||'Módulo Protect não encontrado.')}</span></div>`;
  if(!S){C.innerHTML=h;return}
 }
 if(!inst||protEditar){
  const sug=prot.Sugestao||{};
  if(!protForm)protForm={ClientName:(S&&S.ClientName)||sug.ClientName||'',ClientId:(S&&S.ClientId&&S.ClientId!=='padrao'?S.ClientId:'')||sug.ClientId||'',Allowlist:arr((S&&arr(S.Allowlist).length?S.Allowlist:sug.Allowlist)).filter(x=>x!=='127.0.0.1/32'&&x!=='::1/128').join('\n'),Intervalo:(S&&S.IntervaloMinutos)||5,Listas:!(inst&&S.ListasAmeacas&&S.ListasAmeacas.Ativo===false),Ransom:!(inst&&S.Ransomware&&S.Ransomware.Ativo===false),Miner:!(inst&&S.Mineracao&&S.Mineracao.Ativo===false)};
  if(!inst&&!protIdMao)protForm.ClientId=idDe(protForm.ClientName)||idDe(protForm.ClientId);
  const f=protForm,idOk=/^[A-Za-z0-9_.-]{1,40}$/.test(f.ClientId);
  h+=`<div class="box"><h3 style="margin-top:0">${inst?'Alterar a proteção':'Instalar a proteção automática'}</h3>
  <div style="display:grid;gap:12px;max-width:620px">
   <label>Nome do cliente<br><input id="fNome" value="${esc(f.ClientName)}" style="width:100%;padding:7px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx)"></label>
   <label>Identificador (sem acento nem espaço)<br><input id="fId" value="${esc(f.ClientId)}" style="width:100%;padding:7px;border-radius:8px;border:1px solid ${idOk?'var(--bd)':'var(--critico)'};background:var(--card);color:var(--tx)">${idOk?'':'<span class="det" style="color:var(--critico)">Escreva pelo menos uma letra ou número.</span>'}${idOk&&!inst?'<span class="det">Preenchido sozinho pelo nome do cliente.</span>':''}</label>
   <label>Rede liberada: IPs ou redes que nunca serão bloqueados, um por linha (ex.: 192.168.0.0/24)<br><textarea id="fRede" rows="3" style="width:100%;padding:7px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit">${esc(f.Allowlist)}</textarea><span class="det">Já preenchido com a rede desta máquina. Inclua o IP de onde você acessa remotamente.</span></label>
   <label>Verificar a cada <select id="fInt" style="padding:6px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx)">${[1,5,10,15].map(n=>`<option ${+f.Intervalo===n?'selected':''}>${n}</option>`).join('')}</select> minuto(s) <span class="det">(o bloqueio também acontece na hora, a cada senha errada)</span></label>
   <label style="display:flex;gap:8px;align-items:flex-start"><input type="checkbox" id="fListas" ${f.Listas?'checked':''}> <span>Bloquear redes de atacantes conhecidos (listas públicas, atualizadas sozinhas)</span></label>
   <label style="display:flex;gap:8px;align-items:flex-start"><input type="checkbox" id="fRansom" ${f.Ransom?'checked':''}> <span>Vigiar ransomware e criptografia em massa: confere os arquivos alterados, cria arquivos-isca e, com sinal de ataque, isola a máquina na rede e fecha e exclui sozinho o programa que está cifrando (na dúvida, só suspende)</span></label>
   <label style="display:flex;gap:8px;align-items:flex-start"><input type="checkbox" id="fMiner" ${f.Miner?'checked':''}> <span>Vigiar mineração de criptomoeda: minerador encontrado é fechado e excluído sozinho, junto com o serviço ou a tarefa que o inicia; suspeita sem confirmação só suspende ou alerta</span></label>
  </div>`;
  if(protConfirmar==='instalar'){
   h+=`<div class="aviso al" style="margin-top:12px"><b>Confirmar a instalação?</b><span class="det">Vai criar tarefas agendadas como SYSTEM que bloqueiam IPs de força bruta sem perguntar, e ligar a auditoria de falhas de logon.${f.Listas?' Redes de atacantes conhecidos também serão bloqueadas.':''}${f.Ransom?' Com sinal de ransomware, o programa suspeito é fechado e excluído (ou suspenso, na dúvida) e a máquina fica isolada na rede até você desfazer aqui.':''}${f.Miner?' Minerador de criptomoeda é fechado e excluído sem perguntar.':''} O que for excluído fica guardado por alguns dias para restaurar em caso de engano. Rede liberada: ${esc(f.Allowlist.split(/\s+/).filter(Boolean).join(', ')||'nenhuma')}.</span>
   <div style="margin-top:10px;display:flex;gap:8px"><button class="pri" id="prConf" ${protOcupado?'disabled':''}>${protOcupado?'Instalando (até 3 minutos)...':'Sim, instalar'}</button><button id="prCanc" ${protOcupado?'disabled':''}>Cancelar</button></div></div>`;
  }else{
   h+=`<div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap"><button class="pri" id="prInst" ${idOk&&prot.Suportado?'':'disabled'}>${inst?'Salvar alterações':'Instalar proteção'}</button><button id="prDesc" ${protDescOcupado?'disabled':''}>${protDescOcupado?'Procurando IPs...':'Descobrir IPs que acessam esta máquina'}</button>${inst?'<button id="prVoltar">Cancelar</button>':''}</div>`;
  }
  h+=viewDescobrir(f);
  h+=`</div>`;
 }
 if(inst&&!protEditar){
  const tar=arr(S.Tarefas);
  h+=`<div class="cards cards-prot" style="margin-top:4px">
   <div class="card"><div class="l">Proteção</div><div class="n" style="font-size:20px;padding-top:6px;color:var(--ok)">Ativa</div></div>
   <div class="card"><div class="l">Cliente</div><div class="n" style="font-size:16px;padding-top:8px">${esc(S.ClientName||S.ClientId)}</div></div>
   <div class="card"><div class="l">IPs bloqueados</div><div class="n">${arr(S.Bloqueios).length}</div></div>
   <div class="card"><div class="l">Portas de risco</div><div class="n" style="color:${arr(S.AlertasPortas).length?'var(--alerta)':''}">${arr(S.AlertasPortas).length}</div></div>
   ${S.ListasAmeacas?`<div class="card"><div class="l">Redes de atacantes bloqueadas</div><div class="n">${S.ListasAmeacas.Ativo?esc(S.ListasAmeacas.RedesBloqueadas??0):'<span style="font-size:16px">desligado</span>'}</div></div>`:''}
   ${S.Sentinela?`<div class="card"><div class="l">Monitor em segundo plano</div><div class="n" style="font-size:18px;padding-top:6px;color:${S.Sentinela.Rodando?'var(--ok)':snIni(S.Sentinela)?'var(--alerta)':'var(--critico)'}">${S.Sentinela.Rodando?'Rodando':snIni(S.Sentinela)?'Iniciando':S.Sentinela.Instalada?'Parado':'Não instalado'}</div>${!S.Sentinela.Rodando&&S.Sentinela.Instalada?`<div class="det">Tarefa: ${esc(S.Sentinela.Tarefa)} · ${esc(S.Sentinela.Estado)}${S.Sentinela.Etapa?' ('+esc(S.Sentinela.Etapa)+')':''}${S.Sentinela.SegundosDesdePulso>=0?` · sinal há ${esc(S.Sentinela.SegundosDesdePulso)} s`:''}${S.Sentinela.Erro?`<br><span style="color:var(--critico)">${esc(S.Sentinela.Erro)}</span>`:''}</div>`:''}</div>`:''}
   ${S.Ransomware?`<div class="card"><div class="l">Ransomware</div><div class="n" style="font-size:18px;padding-top:6px;color:${arr(S.Ransomware.RespostasAtivas).length?'var(--critico)':S.Ransomware.Ativo?'var(--ok)':'var(--mut)'}">${arr(S.Ransomware.RespostasAtivas).length?'Resposta ativa':S.Ransomware.Ativo?'Vigiando':'Desligado'}</div></div>`:''}
   ${S.Mineracao?`<div class="card"><div class="l">Mineração</div><div class="n" style="font-size:18px;padding-top:6px;color:${arr(S.Mineracao.RespostasAtivas).length||(S.Mineracao.Ativo&&minParado(S.Mineracao))?'var(--critico)':S.Mineracao.Ativo?'var(--ok)':'var(--mut)'}">${arr(S.Mineracao.RespostasAtivas).length?'Resposta ativa':S.Mineracao.Ativo?(minParado(S.Mineracao)?'Sem verificar':'Vigiando'):'Desligado'}</div></div>`:''}
  </div>
  <div class="box"><div class="kv"><div>Identificador</div><div>${esc(S.ClientId)}</div><div>Verifica a cada</div><div>${esc(S.IntervaloMinutos)} min</div>${S.Autoprotecao?`<div>Autoproteção</div><div>${S.Autoprotecao.Ativa?'Ligada: se algo desativar o Mais Detect, ele volta sozinho'+(S.Autoprotecao.Servico==='Rodando'?' (com serviço de vigia)':''):'Desligada'}</div>`:''}<div>Rede liberada</div><div>${esc(arr(S.Allowlist).filter(x=>x!=='127.0.0.1/32'&&x!=='::1/128').join(', ')||'nenhuma')}</div></div>
  <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap"><button id="prEditar">Alterar configuração</button><button id="prRem">Remover proteção</button><button id="prAtual">Atualizar agora</button></div>`;
  if(protConfirmar==='remover'){
   h+=`<div class="aviso al" style="margin-top:12px"><b>Remover a proteção automática?</b><span class="det">As tarefas agendadas serão removidas e os IPs deixam de ser bloqueados automaticamente. As correções e as portas fechadas pelo painel continuam como estão.</span>
   <label style="display:flex;gap:8px;align-items:center;margin-top:10px"><input type="checkbox" id="prRemBloq" ${protRemBloq?'checked':''}> Também desbloquear os ${arr(S.Bloqueios).length} IP(s) bloqueado(s) agora (sem marcar, eles ficam bloqueados até você desbloquear)</label>
   <div style="margin-top:10px;display:flex;gap:8px"><button class="pri" id="prRemConf" ${protOcupado?'disabled':''}>${protOcupado?'Removendo...':'Sim, remover'}</button><button id="prCanc" ${protOcupado?'disabled':''}>Cancelar</button></div></div>`;
  }
  h+=`</div>`;
  h+=`<h3>Tarefas</h3>`+tabela(['Tarefa','Estado','Última execução','Próxima','Resultado'],tar.map(t=>`<tr><td>${esc(t.Nome)}</td><td>${esc(t.Estado)}</td><td class="nw">${fmt(t.UltimaExecucao)}</td><td class="nw">${fmt(t.ProximaExecucao)}</td><td class="det">${esc(t.UltimoResultado)}</td></tr>`));
 }
 if(S){
  const bl=arr(S.Bloqueios);
  h+=`<h3>IPs bloqueados (${bl.length})</h3>`+tabela(['IP','Motivo','Bloqueado em','Vale até',''],bl.slice().reverse().map(b=>`<tr><td class="nw"><b>${esc(b.Ip)}</b>${b.Automatico?' <span class="tag Info">automático</span>':''}</td><td class="det">${esc(b.Motivo)}</td><td class="nw">${fmt(b.CriadoEm)}</td><td class="nw">${b.ExpiraEm?fmt(b.ExpiraEm):'permanente'}</td><td><button data-u="${esc(b.Id)}" style="padding:3px 10px;font-size:12px">${desfazerId===b.Id?'Confirmar desbloqueio':'Desbloquear'}</button></td></tr>`));
  const RW=S.Ransomware;
  if(RW){
   const ra=arr(RW.RespostasAtivas);
   if(ra.length)h+=`<div class="aviso er" style="margin-top:14px"><b>Resposta a ransomware ativa</b><span class="det">A proteção reagiu a um sinal de ransomware. Confira a máquina (antivírus, arquivos alterados) antes de desfazer. "Desfazer" retoma o processo ou devolve a máquina à rede.</span></div>`+tabela(['Quando','Ação','Alvo','Motivo',''],ra.map(x=>`<tr><td class="nw">${fmt(x.CriadoEm)}</td><td>${x.Tipo==='IsolamentoRansomware'?'Máquina isolada na rede':x.Tipo==='ProcessoSuspenso'?'Processo suspenso':esc(x.Tipo)}</td><td><b>${esc(x.Alvo)}</b></td><td class="det">${esc(x.Motivo)}</td><td><button data-r="${esc(x.Id)}" style="padding:3px 10px;font-size:12px">${desfazerId===x.Id?'Confirmar':'Desfazer'}</button></td></tr>`));
   h+=`<h3>Vigia de ransomware</h3><div class="box"><div class="kv"><div>Situação</div><div>${RW.Ativo?'Ligada':'Desligada'}</div><div>Tarefa de vigia</div><div>${esc(RW.Vigia||'-')}</div><div>Arquivos-isca</div><div>${esc(RW.Iscas??0)}</div><div>Último alerta</div><div>${RW.UltimoAlerta?esc(typeof RW.UltimoAlerta==='object'?(RW.UltimoAlerta.Mensagem||'')+' ('+fmt(RW.UltimoAlerta.Quando)+')':RW.UltimoAlerta):'nenhum'}</div></div></div>`;
  }
  const MN=S.Mineracao;
  if(MN){
   const ma=arr(MN.RespostasAtivas);
   if(ma.length)h+=`<div class="aviso er" style="margin-top:14px"><b>Mineração de criptomoeda bloqueada</b><span class="det">Um programa suspeito de mineração foi suspenso e/ou teve a saída bloqueada. Confira a máquina (antivírus, quem instalou) antes de desfazer. "Desfazer" retoma o processo ou tira o bloqueio do firewall.</span></div>`+tabela(['Quando','Ação','Alvo','Motivo',''],ma.map(x=>`<tr><td class="nw">${fmt(x.CriadoEm)}</td><td>${x.Tipo==='BloqueioMineracao'?'Saída bloqueada':x.Tipo==='ProcessoSuspenso'?'Processo suspenso':esc(x.Tipo)}</td><td><b>${esc(x.Alvo)}</b></td><td class="det">${esc(x.Motivo)}</td><td><button data-r="${esc(x.Id)}" style="padding:3px 10px;font-size:12px">${desfazerId===x.Id?'Confirmar':'Desfazer'}</button></td></tr>`));
   h+=`<h3>Vigia de mineração</h3><div class="box"><div class="kv"><div>Situação</div><div>${MN.Ativo?'Ligada':'Desligada'}</div><div>Resposta automática</div><div>${S.Remocao&&S.Remocao.Ativo?'fecha e exclui o minerador; na dúvida, ':''}${MN.SuspenderProcesso||MN.BloquearPool?[MN.SuspenderProcesso?'suspende o processo':'',MN.BloquearPool?'bloqueia a saída no firewall':''].filter(Boolean).join(' e '):'só alerta'}</div><div>Limite de CPU</div><div>${esc(MN.CpuLimite)}%. O exame por dentro dos programas não depende da CPU</div><div>Programas liberados</div><div>${esc(arr(MN.ProcessosPermitidos).join(', ')||'nenhum')}</div><div>Último alerta</div><div>${MN.UltimoAlerta?esc((MN.UltimoAlerta.Mensagem||'')+' ('+fmt(MN.UltimoAlerta.Quando)+')'):'nenhum'}</div></div></div>`;
  }
  if(MN)h+=htmlVigiaMin(MN,S);
  const RM=S.Remocao;
  if(RM){
   const ri=arr(RM.Itens),vc=RM.ArquivosCifrados;
   h+=`<h3>Removidos automaticamente (${ri.length})</h3><p class="sub">${RM.Ativo?'Ransomware e mineradores confirmados são fechados e excluídos sem perguntar.':'A remoção automática está desligada na política.'}${RM.GuardarCopiaDias>0?` Uma cópia que não executa fica trancada por ${esc(RM.GuardarCopiaDias)} dias. Restaure só se tiver certeza de que foi engano.`:' Os arquivos são apagados de vez, sem cópia.'}</p>`;
   if(ri.length)h+=tabela(['Quando','Tipo','Programa','Motivo','Guardado até',''],ri.map(x=>`<tr><td class="nw">${fmt(x.CriadoEm)}</td><td class="nw">${x.Categoria==='Ransomware'?'Ransomware':'Mineração'}</td><td style="overflow-wrap:anywhere"><b>${esc(x.Alvo)}</b>${x.Itens?`<br><span class="det">e ${esc(x.Itens)} serviço, tarefa ou inicialização</span>`:''}</td><td class="det" style="overflow-wrap:anywhere">${esc(x.Motivo)}</td><td class="nw">${x.ExpiraEm?fmt(x.ExpiraEm):'-'}</td><td><button data-q="${esc(x.Id)}" style="padding:3px 10px;font-size:12px">${desfazerId===x.Id?'Confirmar: restaurar':'Restaurar'}</button></td></tr>`));
   if(vc&&(vc.Total>0||arr(vc.Bilhetes).length))h+=`<div class="aviso er" style="margin-top:14px"><b>${esc(vc.Total)} arquivo(s) cifrado(s) por ransomware no disco</b><span class="det">Extensões: ${esc(arr(vc.Extensoes).join(', ')||'-')}. Bilhetes de resgate: ${esc(arr(vc.Bilhetes).length)}. Os arquivos não são apagados, porque sem eles não há como recuperar os dados. Verificado em ${fmt(vc.GeradoEm)}.</span></div><details style="margin-top:10px"><summary>Ver exemplos</summary><p class="det" style="overflow-wrap:anywhere">${arr(vc.Exemplos).concat(arr(vc.Bilhetes)).map(esc).join('<br>')}</p></details>`;
   else if(vc)h+=`<p class="det">Busca diária por arquivos já cifrados: nenhum em ${esc(vc.Verificados)} arquivos${vc.Completa===false?' (busca parcial, limite de 4 minutos)':''}, ${fmt(vc.GeradoEm)}.</p>`;
  }
  const SN=S.Sentinela;
  if(SN){
   const ct=SN.Contadores||{},fo=arr(SN.Fontes);
   if(S.PrecisaAtualizar)h+=`<div class="aviso al" style="margin-top:14px"><b>Proteção desatualizada</b><span class="det">A proteção instalada é de uma versão anterior. O Mais Detect atualiza sozinho em até 30 minutos (mantendo a configuração), ou clique em Alterar configuração e Salvar.</span></div>`;
   if(SN.Instalada&&!SN.Rodando&&!snIni(SN))h+=`<div class="aviso er" style="margin-top:14px"><b>Monitor em segundo plano parado</b><span class="det">${esc(SN.Erro||'Sem sinal de vida há '+(SN.SegundosDesdePulso>=0?SN.SegundosDesdePulso+' s':'muito tempo')+'.')} O Mais Detect tenta religar a cada 2 minutos.</span></div>`;
   h+=`<h3>Monitor em segundo plano (Sentinela)</h3><div class="box"><div class="kv"><div>Situação</div><div>${SN.Rodando?tag('OK')+' rodando':SN.Instalada?tag('Critico')+' '+esc(SN.Tarefa):'não instalado'}${SN.Versao?' · v'+esc(SN.Versao):''}${SN.Modo?' · modo '+esc(SN.Modo):''}</div><div>Último sinal</div><div>${SN.Pulso?fmt(SN.Pulso)+(SN.SegundosDesdePulso>=0?' (há '+esc(SN.SegundosDesdePulso)+' s)':''):'-'}</div><div>Senhas erradas vistas</div><div>${esc(ct.FalhasLogin??0)}</div><div>IPs bloqueados em tempo real</div><div>${esc(ct.IpsBloqueados??0)}</div><div>Arquivos conferidos</div><div>${esc(ct.ArquivosVerificados??0)} (cifrados: ${esc(ct.ArquivosCifrados??0)})</div><div>Respostas a ransomware</div><div>${esc(ct.RespostasRansomware??0)}</div><div>Pastas vigiadas</div><div>${esc(arr(SN.Pastas).join(', ')||'-')}</div><div>Última detecção</div><div>${SN.UltimaDeteccao?esc(SN.UltimaDeteccao)+' ('+fmt(SN.UltimaDeteccaoEm)+')':'nenhuma'}</div></div>`;
   if(fo.length)h+=`<details style="margin-top:10px"><summary>Registros do Windows vigiados (${fo.filter(x=>x.Ok).length} de ${fo.length} ativos)</summary>`+tabela(['Fonte','Registro / pasta','Situação','Eventos'],fo.map(x=>`<tr><td>${esc(x.Nome)}</td><td class="det">${esc(x.Alvo)}</td><td>${x.Ok?tag('OK'):'<span class="tag Info">não disponível</span>'} <span class="det">${esc(x.Ok?'':(x.Erro||''))}</span></td><td class="num">${esc(x.Recebidos)}</td></tr>`))+`<p class="det">"Não disponível" é normal quando o serviço não existe nesta máquina (ex.: SSH ou SQL Server não instalados).</p></details>`;
   h+=`</div>`;
  }
  const LA=S.ListasAmeacas;
  if(LA)h+=`<div class="aviso in" style="margin-top:14px"><b>Listas de atacantes: ${LA.Ativo?esc(LA.RedesBloqueadas??0)+' redes bloqueadas':'desligadas'}${S.BloqueioPausado?' (bloqueios parados)':''}</b><span class="det">Listas próprias, regras de força bruta e os botões iniciar e parar ficam na aba Bloqueio.</span></div>`;
  const al=arr(S.Alertas);
  h+=`<h3>Alertas da proteção nas últimas 24 h (${al.length})</h3>`+tabela(['Quando','Gravidade','Tipo','Mensagem'],al.map(x=>`<tr><td class="nw">${fmt(x.Quando)}</td><td>${tag(x.Gravidade)}</td><td class="nw">${esc(x.Tipo==='ForcaBruta'?'Força bruta':x.Tipo==='ListaAmeaca'?'Lista de ameaças':x.Tipo)}</td><td class="det">${esc(x.Mensagem)}</td></tr>`));
  const ap=arr(S.AlertasPortas);
  h+=`<h3>Alertas de portas de risco (${ap.length})</h3><p class="sub">Só aviso: para fechar, use a aba Portas.${S.AlertasGeradoEm?' Atualizado em '+fmt(S.AlertasGeradoEm)+'.':''}</p>`+tabela(['Porta','Serviço','Risco','Processo','Motivo'],ap.map(a=>`<tr><td class="nw">${esc(a.Protocolo)} ${esc(a.Porta)}</td><td>${esc(a.Servico)}</td><td>${esc(a.Risco)}</td><td class="det">${esc(a.Processo)}</td><td class="det">${esc(a.Motivo)}</td></tr>`));
  const lg=arr(S.UltimasLinhasLog);
  const as=arr(prot.Assinaturas);
  if(as.length){const ok=as.filter(x=>x.Status==='Valid').length;h+=`<details style="margin-top:14px"><summary>Assinatura digital dos scripts: ${ok} de ${as.length} assinados e válidos</summary>`+tabela(['Arquivo','Situação','Assinante','Válido até'],as.map(x=>`<tr><td>${esc(x.Arquivo)}</td><td>${x.Status==='Valid'?tag('OK'):tag('Alerta')} ${esc(x.Status)}</td><td class="det">${esc(x.Assinante||'-')}</td><td class="nw">${fmt(x.ValidoAte)}</td></tr>`))+`<p class="det">Para assinar, rode assinatura\\Assinar-Scripts.ps1 (na pasta do módulo) com o seu certificado.</p></details>`}
  if(lg.length)h+=`<details style="margin-top:14px"><summary>Registro da proteção (últimas ${lg.length} linhas)</summary><pre style="white-space:pre-wrap;font-size:12px;background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:10px">${esc(lg.join('\n'))}</pre></details>`;
 }
 C.innerHTML=h;
 const g=id=>document.getElementById(id);
 const lerForm=()=>{if(g('fNome'))protForm={ClientName:g('fNome').value,ClientId:g('fId').value.trim(),Allowlist:g('fRede').value,Intervalo:+g('fInt').value,Listas:g('fListas').checked,Ransom:g('fRansom').checked,Miner:g('fMiner').checked}};
 const fno=g('fNome');if(fno)fno.addEventListener('input',()=>{if(!inst&&!protIdMao){g('fId').value=idDe(fno.value);lerForm();const b=g('prInst');if(b)b.disabled=!protForm.ClientId||!prot.Suportado}});
 ['fNome','fRede'].forEach(id=>{const e=g(id);if(e)e.oninput=lerForm});
 const fid=g('fId');if(fid)fid.onchange=()=>{const v=idDe(fid.value);protIdMao=!!v;fid.value=v;lerForm();render()};
 const fin=g('fInt');if(fin)fin.onchange=lerForm;
 ['fListas','fRansom','fMiner'].forEach(id=>{const e=g(id);if(e)e.onchange=lerForm});
 const bl2=g('prListas');if(bl2)bl2.onclick=atualizarListas;
 C.querySelectorAll('button[data-r]').forEach(x=>x.onclick=()=>{if(desfazerId!==x.dataset.r){desfazerId=x.dataset.r;render();return}desfazerResposta(x.dataset.r)});
 C.querySelectorAll('button[data-q]').forEach(x=>x.onclick=()=>{if(desfazerId!==x.dataset.q){desfazerId=x.dataset.q;render();return}desfazerResposta(x.dataset.q,true)});
 const bi=g('prInst');if(bi)bi.onclick=()=>{lerForm();protConfirmar='instalar';protMsg='';render()};
 const bv=g('prVoltar');if(bv)bv.onclick=()=>{protEditar=false;protForm=null;protDesc=null;render()};
 const bd=g('prDesc');if(bd)bd.onclick=()=>{lerForm();descobrirIps()};
 C.querySelectorAll('input[data-dip]').forEach(x=>x.onchange=()=>{protDescSel[x.dataset.dip]=x.checked;render()});
 const bdt=g('prDescTodos');if(bdt)bdt.onclick=()=>{arr(protDesc&&protDesc.Lista).forEach(x=>{if(x.Situacao==='Recomendado'&&!ipNaLista(x.Ip,protForm.Allowlist))protDescSel[x.Ip]=true});render()};
 const bdn=g('prDescNenhum');if(bdn)bdn.onclick=()=>{protDescSel={};render()};
 const bda=g('prDescAdd');if(bda)bda.onclick=()=>{lerForm();const atual=protForm.Allowlist.split(/\s+/).filter(Boolean);const novas=[];Object.keys(protDescSel).filter(k=>protDescSel[k]).forEach(ip=>{const r=redeLiberar(ip);if(!novas.includes(r)&&!atual.includes(r)&&!ipNaLista(r.split('/')[0],atual.concat(novas).filter(e=>!/^[\d.]+$/.test(e)).join(' ')))novas.push(r)});const fica=atual.filter(e=>!(/^[\d.]+$/.test(e)&&ipNaLista(e,novas.join(' '))));protForm.Allowlist=fica.concat(novas).join('\n');protMsg=`<div class="aviso ok"><b>${novas.length} rede(s) adicionadas à rede liberada</b><span class="det">${esc(novas.join(', ')||'Os IPs marcados já estavam cobertos.')}. Confira a lista e clique em ${inst?'Salvar alterações':'Instalar proteção'} para valer.</span></div>`;protDesc=null;protDescSel={};render()};
 const bdf=g('prDescFechar');if(bdf)bdf.onclick=()=>{protDesc=null;protDescSel={};render()};
 const bc=g('prCanc');if(bc)bc.onclick=()=>{protConfirmar='';render()};
 const bk=g('prConf');if(bk)bk.onclick=instalarProt;
 const be=g('prEditar');if(be)be.onclick=()=>{protEditar=true;protForm=null;protMsg='';render()};
 const br=g('prRem');if(br)br.onclick=()=>{protConfirmar='remover';protRemBloq=false;protMsg='';render()};
 const brb=g('prRemBloq');if(brb)brb.onchange=()=>{protRemBloq=brb.checked};
 const brc=g('prRemConf');if(brc)brc.onclick=removerProt;
 const bt=g('minTestar');if(bt)bt.onclick=testarMin;
 const bl3=g('minLimpeza');if(bl3)bl3.onclick=()=>{aba='limpeza';render()};
 const ba=g('prAtual');if(ba)ba.onclick=()=>{prot=null;carregarProt();render()};
 C.querySelectorAll('button[data-u]').forEach(x=>x.onclick=()=>{if(desfazerId!==x.dataset.u){desfazerId=x.dataset.u;render();return}desbloquearIp(x.dataset.u)});
}
// Vigia de mineração: o que foi conferido, quem usa a CPU e o teste com minerador falso
let minTeste=null;
const minParado=m=>!(m.VerificacaoSegundos>=0&&m.VerificacaoSegundos<=300);
function htmlVigiaMin(MN,S){
 if(!MN.Ativo)return'';
 const v=MN.Verificacao;let h='';
 if(!v||minParado(MN))h+=`<div class="aviso er" style="margin-top:12px"><b>${v?'A vigia de mineração parou de verificar':'A vigia de mineração ainda não verificou nada'}</b><span class="det">${v?'Última verificação: '+fmt(v.Quando)+'. ':'A primeira verificação sai até 1 minuto depois de instalar. '}Se continuar assim, confira o "Monitor em segundo plano" acima.</span></div>`;
 else{
  const sus=arr(v.Suspeitos),fal=arr(v.Falhas);
  h+=`<div class="aviso ${sus.length||fal.length?'al':'ok'}" style="margin-top:12px"><b>${sus.length?sus.length+' suspeita(s) na última verificação':fal.length?'Verificação incompleta':'Nenhum minerador na última verificação'}</b><span class="det">${fmt(v.Quando)}: ${esc(v.Processos)} processos, ${esc(v.Conexoes)} conexões com a internet, ${esc(v.Inicializacao)} serviços, tarefas e inicializações, e ${esc(v.Examinados)} programas examinados por dentro${v.NaFila?` (faltam ${esc(v.NaFila)}, continua no próximo minuto)`:''}. Repete a cada minuto.${sus.length?'<br>'+sus.map(esc).join('<br>')+'<br>O que era certeza já foi fechado e aparece em "Removidos automaticamente". O resto virou alerta.':''}${fal.length?'<br>Não consegui conferir: '+fal.map(esc).join('; '):''}</span></div>`;
  if(arr(v.Top).length)h+=`<h3>Quem mais usa a CPU agora${v.Cpu>=0?` (total ${esc(v.Cpu)}%)`:''}</h3>`+tabela(['Programa','CPU','Conexões com a internet','Onde está'],arr(v.Top).map(t=>`<tr><td><b>${esc(t.Nome)}</b> <span class="det">PID ${esc(t.Pid)}</span></td><td class="nw">${esc(t.Cpu)}%</td><td>${esc(t.Externas)}</td><td class="det">${esc(t.Caminho||'-')}</td></tr>`));
 }
 const t=minTeste,and=t&&t.Andamento;
 h+=`<div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap"><button class="pri" id="minTestar" ${and?'disabled':''}>${and?'Testando...':'Testar com minerador falso'}</button><button id="minLimpeza">Procurar a fundo (Limpeza)</button></div><p class="det" style="margin-top:6px">O teste abre dois programas inofensivos, que não mineram nem usam internet: um com nome de minerador e outro disfarçado. O Mais Detect tem que fechar e excluir os dois sozinho. Leva até 4 minutos e gera alerta marcado como TESTE.</p>`;
 if(t){
  if(t.Mensagem)h+=`<div class="aviso er" style="margin-top:8px"><b>O teste não rodou</b><span class="det">${esc(t.Mensagem)}</span></div>`;
  const it=arr(t.Itens);
  if(it.length){
   if(!and){const ok=it.every(i=>i.Resultado==='Pego'),fa=it.some(i=>i.Resultado==='Falhou');h+=`<div class="aviso ${ok?'ok':fa?'er':'al'}" style="margin-top:8px"><b>${ok?'Funcionou: os dois foram pegos':fa?'Atenção: o vigia deixou passar':'Teste sem conclusão'}</b></div>`}
   const nm={Pego:'<span class="tag OK">Pego</span>',Falhou:'<span class="tag Critico">Não pegou</span>',Barrado:'<span class="tag Alerta">Outro programa agiu</span>'};
   h+=tabela(['Teste','Resultado','Tempo','Detalhe'],it.map(i=>`<tr><td>${esc(i.Rotulo)}</td><td>${nm[i.Resultado]||'<span class="tag Info">Aguardando</span>'}</td><td class="nw">${i.Resultado?esc(i.Segundos)+' s':'-'}</td><td class="det">${esc(i.Detalhe||'')}</td></tr>`));
  }
 }
 return h;
}
async function testarMin(){
 minTeste={Andamento:true,Itens:[]};render();
 minTeste=await postJson('/api/protecao/testeminerador',{});if(aba==='protecao')render();
 while(minTeste&&minTeste.Andamento){
  await new Promise(r=>setTimeout(r,4000));
  try{minTeste=await (await fetch('/api/protecao/testeminerador',{cache:'no-store'})).json()}catch(e){}
  if(aba==='protecao'&&!protEditar&&!protConfirmar)render();
 }
 prot=null;await carregarProt();if(aba==='protecao')render();
}
async function postJson(url,corpo){
 let senha='';
 for(;;){
  let r;
  try{const h={'X-MaisDetect':'1','Content-Type':'application/json'};if(senha)h['X-MaisDetect-Senha']=encodeURIComponent(senha);
   r=await (await fetch(url,{method:'POST',headers:h,body:JSON.stringify(corpo)})).json()}catch(e){return{Ok:false,Mensagem:e.message}}
  const m=String((r&&r.Mensagem)||'');
  if(!m.startsWith('SENHA:'))return r;
  senha=await pedirSenha(m.slice(6));
  if(!senha)return{Ok:false,Mensagem:'Cancelado: a senha não foi informada. Nada foi alterado.'};
 }
}
// Mostrar o que foi digitado: é o jeito mais rápido de ver tecla trocada, Caps Lock ou Num Lock desligado
function verSenha(i){const l=document.createElement('label');l.style.cssText='display:flex;gap:8px;align-items:center;margin-top:10px;font-size:12px';l.innerHTML='<input type="checkbox" style="width:auto;margin:0"> Mostrar a senha';
 const c=l.querySelector('input');c.onchange=()=>{i.type=c.checked?'text':'password';i.focus()};i.after(l);
 const a=document.createElement('p');a.style.cssText='margin:6px 0 0;font-size:12px';l.after(a);
 const v=e=>{if(!e.getModifierState)return;a.textContent=(e.getModifierState('CapsLock')?'Caps Lock está ligado. ':'')+(e.code&&e.code.startsWith('Numpad')&&!e.getModifierState('NumLock')?'Num Lock está desligado: o teclado numérico não escreve números.':'')};i.addEventListener('keydown',v);i.addEventListener('keyup',v)}
// Janela de senha das ações que desligam a proteção. Devolve '' se a pessoa cancelar.
function pedirSenha(txt){return new Promise(ok=>{
 const d=document.createElement('div');d.id='mdSenha';d.style.cssText='position:fixed;inset:0;background:rgba(8,14,32,.6);display:flex;align-items:center;justify-content:center;z-index:9999';
 d.innerHTML=`<form style="background:var(--card);color:var(--tx);border-radius:14px;padding:22px 24px;width:min(360px,90vw);box-shadow:0 18px 50px rgba(0,0,0,.35)"><b>Senha necessária</b><p style="margin:8px 0 12px">${esc(txt)}</p><input type="password" autocomplete="off" aria-label="Senha de desinstalação" style="width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit"><div style="display:flex;gap:8px;margin-top:14px;justify-content:flex-end"><button type="button">Cancelar</button><button type="submit" class="pri">Confirmar</button></div></form>`;
 const f=d.querySelector('form'),i=d.querySelector('input'),fim=v=>{d.remove();ok(v)};verSenha(i);
 f.onsubmit=e=>{e.preventDefault();if(i.value)fim(i.value)};d.querySelector('button[type=button]').onclick=()=>fim('');
 d.onkeydown=e=>{if(e.key==='Escape')fim('')};
 document.body.appendChild(d);i.focus();
})}
async function instalarProt(){
 protOcupado=true;render();const f=protForm;
 let r=await postJson('/api/protecao/instalar',{ClientName:f.ClientName,ClientId:f.ClientId,Allowlist:f.Allowlist.split(/\s+/).filter(Boolean),IntervaloMinutos:+f.Intervalo,SemListas:f.Listas===false,SemRansomware:f.Ransom===false,SemMineracao:f.Miner===false});
 let sem=0;
 while(r.Ok&&r.Andamento){await new Promise(f=>setTimeout(f,2000));
  try{const x=await (await fetch('/api/protecao/instalacao',{cache:'no-store'})).json();sem=0;const b=document.getElementById('prConf');if(b&&x.Andamento&&x.Mensagem)b.textContent='Instalando. '+x.Mensagem;r=x.Andamento?{Ok:true,Andamento:true}:x}catch(e){sem++;r=sem<20?{Ok:true,Andamento:true}:{Ok:false,Mensagem:'O Mais Detect parou de responder durante a instalação. Veja o arquivo auto.log em C:\\ProgramData\\MaisDetect.'}}}
 protMsg=r.Ok?'<div class="aviso ok"><b>Proteção instalada</b><span class="det">Ela já está rodando em segundo plano.'+(r.Mensagem&&r.Mensagem.startsWith('Ficou')?'<br>'+esc(r.Mensagem):'')+'</span></div>':`<div class="aviso er"><b>Não foi possível instalar</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 protOcupado=false;protConfirmar='';if(r.Ok){protEditar=false;protForm=null}prot=null;carregarProt();render();
}
/* IP de rede local vira a rede /24 inteira; IP público fica sozinho, para não liberar vizinhos de fora */
function redeLiberar(ip){const n=ip4num(ip);if(n===null||!ipPrivado(ip))return ip;const p=ip.split('.');return `${p[0]}.${p[1]}.${p[2]}.0/24`}
function ipPrivado(ip){const p=ip.split('.').map(Number);return p[0]===10||(p[0]===172&&p[1]>=16&&p[1]<=31)||(p[0]===192&&p[1]===168)||(p[0]===100&&p[1]>=64&&p[1]<=127)||(p[0]===169&&p[1]===254)}
function snIni(sn){return !!sn&&!sn.Rodando&&sn.Estado==='Iniciando'&&sn.SegundosDesdePulso>=0&&sn.SegundosDesdePulso<=180}
function ip4num(ip){const p=ip.split('.');if(p.length!==4||p.some(x=>!/^\d{1,3}$/.test(x)||+x>255))return null;return((+p[0]<<24)>>>0)+(+p[1]<<16)+(+p[2]<<8)+(+p[3])}
function ipNaLista(ip,texto){
 const n=ip4num(ip);
 return String(texto||'').split(/\s+/).filter(Boolean).some(e=>{
  const [rede,bits]=e.split('/');if(rede===ip)return true;
  const r=ip4num(rede);if(n===null||r===null)return false;
  const b=bits===undefined?32:+bits;if(!(b>=0&&b<=32))return false;
  const m=b===0?0:((0xFFFFFFFF<<(32-b))>>>0);return ((n&m)>>>0)===((r&m)>>>0)});
}
function viewDescobrir(f){
 if(!protDesc)return '';
 if(!protDesc.Ok)return `<div class="aviso er" style="margin-top:12px"><b>Não foi possível descobrir os IPs</b><span class="det">${esc(protDesc.Mensagem)}</span><div style="margin-top:8px"><button id="prDescFechar">Fechar</button></div></div>`;
 const l=arr(protDesc.Lista),marcados=Object.keys(protDescSel).filter(k=>protDescSel[k]).length;
 const nomeSit={Recomendado:'Recomendado',Neutro:'Confira',Suspeito:'Suspeito'},corSit={Recomendado:'OK',Neutro:'Info',Suspeito:'Critico'};
 let h=`<div class="box" style="margin-top:12px"><h3 style="margin-top:0">IPs que conversam com esta máquina (${l.length})</h3>
 <p class="det">Conexões abertas agora, logons com senha certa e acessos por área de trabalho remota dos últimos ${esc(protDesc.Dias)} dias, mais gateway e DNS. <b style="display:inline">Atacante também aparece aqui</b>: marque só os IPs que você conhece. Os recomendados já entraram com a senha certa ou são da sua rede; os suspeitos erraram a senha várias vezes ou já estão bloqueados.</p>`;
 arr(protDesc.Avisos).forEach(a=>{h+=`<p class="det">Aviso: ${esc(a)}</p>`});
 if(!l.length)h+='<p>Nenhum IP de fora encontrado.</p>';
 else h+=tabela(['<span class="nw">Liberar</span>','IP','Situação','De onde','Detalhes','Último','<span class="nw">Senhas erradas 24 h</span>'],l.map(x=>{const ja=ipNaLista(x.Ip,f.Allowlist);return `<tr><td class="nw">${ja?'<span class="det">já liberado</span>':`<input type="checkbox" data-dip="${esc(x.Ip)}" ${protDescSel[x.Ip]?'checked':''}>`}</td><td class="nw"><b>${esc(x.Ip)}</b>${x.Privado?' <span class="det">rede local</span>':''}</td><td style="min-width:150px"><span class="tag ${corSit[x.Situacao]||'Info'}">${esc(nomeSit[x.Situacao]||x.Situacao)}</span><div class="det">${esc(x.Motivo)}</div></td><td class="det" style="min-width:120px">${esc(x.Origens)}</td><td class="det" style="min-width:260px">${esc(x.Detalhes)}</td><td class="nw">${x.Ultimo?fmt(x.Ultimo):'-'}</td><td class="num">${x.Falhas24h?`<span style="color:var(--critico)">${esc(x.Falhas24h)}</span>`:0}</td></tr>`}));
 h+=`<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap"><button class="pri" id="prDescAdd" ${marcados?'':'disabled'}>Adicionar ${marcados} marcado(s) à rede liberada (rede local entra como /24)</button><button id="prDescTodos">Marcar recomendados</button><button id="prDescNenhum">Desmarcar todos</button><button id="prDescFechar">Fechar</button></div></div>`;
 return h;
}
async function descobrirIps(){
 protDescOcupado=true;protDesc=null;render();
 const r=await postJson('/api/protecao/descobrir',{});
 protDesc=r;protDescSel={};
 if(r.Ok)arr(r.Lista).forEach(x=>{if(x.Situacao==='Recomendado'&&!ipNaLista(x.Ip,protForm?protForm.Allowlist:''))protDescSel[x.Ip]=true});
 protDescOcupado=false;render();
}
async function removerProt(){
 protOcupado=true;render();
 const r=await postJson('/api/protecao/remover',{RemoverBloqueios:protRemBloq});
 protMsg=r.Ok?'<div class="aviso ok"><b>Proteção removida</b><span class="det">As tarefas agendadas foram apagadas.</span></div>':`<div class="aviso er"><b>Não foi possível remover</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 protOcupado=false;protConfirmar='';prot=null;carregarProt();render();
}
async function atualizarListas(){
 protMsg='<div class="aviso in"><b>Baixando as listas de ameaças...</b><span class="det">Pode levar até um minuto.</span></div>';render();
 const r=await postJson('/api/protecao/listas',{});
 protMsg=r.Ok?'<div class="aviso ok"><b>Listas atualizadas</b></div>':`<div class="aviso er"><b>Não foi possível atualizar as listas</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 prot=null;carregarProt();render();
}
async function desfazerResposta(id,restaurar){
 const r=await postJson('/api/desfazer',{Id:id});
 protMsg=r.Ok?'<div class="aviso ok"><b>'+(restaurar?'Programa restaurado':'Resposta desfeita')+'</b><span class="det">'+(restaurar?'O arquivo voltou para o lugar e não será removido de novo.':'O processo foi retomado ou a máquina voltou à rede.')+'</span></div>':`<div class="aviso er"><b>Não foi possível desfazer</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 desfazerId='';prot=null;carregarProt();render();
}
async function desbloquearIp(id){
 const r=await postJson('/api/desfazer',{Id:id});
 protMsg=r.Ok?'<div class="aviso ok"><b>IP desbloqueado</b><span class="det">A regra de firewall foi removida.</span></div>':`<div class="aviso er"><b>Não foi possível desbloquear</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 desfazerId='';prot=null;carregarProt();render();
}

// ---------- Exportar PDF (usa a impressão do navegador: "Salvar como PDF")
// ---------- Bloqueio: proteção sempre ativa, iniciar/parar, força bruta, listas públicas e próprias
let bloqForm=null,bloqSujo=false,bloqMsg='',bloqOcupado=false,bloqNovo={Nome:'',Url:''};
// Sem nome digitado, usa o do arquivo da lista.
function nomeLista(u){const p=(u.split(/[?#]/)[0].split('/').filter(Boolean).pop()||'lista').normalize('NFD').replace(/[^A-Za-z0-9_.-]/g,'').slice(0,40);return p||'lista'}
const inpR='flex:1;min-width:220px;padding:6px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit';
function viewBloq(C){
 if(!prot){C.innerHTML='<div class="vazio">Consultando a proteção...</div>';carregarProt();return}
 const S=prot.Status||null,inst=!!(S&&S.Instalada),LA=(S&&S.ListasAmeacas)||{},RG=(S&&S.Regras)||{};
 const pausado=!!(S&&S.BloqueioPausado);
 let h=`<div class="aviso in"><b>Bloqueio de ataques</b><span class="det">Bloqueia no firewall do Windows, sem perguntar: IPs que erram a senha muitas vezes (força bruta) e qualquer IP que esteja nas listas de má reputação, já na primeira tentativa de acesso, mesmo sem errar a senha. As listas que você adicionar bloqueiam também a saída. A rede liberada (aba Proteção) nunca é bloqueada. As portas fechadas pelo painel não são afetadas aqui.</span></div>`;
 if(bloqMsg)h+=bloqMsg;
 if(!prot.Disponivel){C.innerHTML=h+`<div class="aviso er"><b>Proteção indisponível</b><span class="det">${esc(prot.Motivo||'Módulo Protect não encontrado.')}</span></div>`;return}
 // Sempre ativa
 h+=`<div class="box"><label style="display:flex;gap:8px;align-items:center;font-weight:600"><input type="checkbox" id="bAuto" ${prot.Automatica?'checked':''} ${bloqOcupado?'disabled':''}> Manter a proteção sempre ativa</label>
  <p class="det" style="margin:6px 0 0">Ao iniciar, e a cada 30 minutos, o Mais Detect confere se a proteção está instalada e instala sozinho se não estiver (com o nome do cliente e a rede local liberada). Ela continua protegendo mesmo com o painel fechado.${prot.AutoUltimo?'<br>Última conferência: '+esc(prot.AutoUltimo):''}</p></div>`;
 if(!inst){
  h+=`<div class="aviso al"><b>A proteção ainda não está instalada</b><span class="det">${prot.Automatica?'Ela será instalada sozinha em instantes.':'Ligue a opção acima ou instale na aba Proteção.'}</span></div>`;
  C.innerHTML=h;ligarBloq(C);return;
 }
 // Iniciar / parar
 const temPausa=prot.PausaSuportada;
 h+=`<div class="box" style="display:flex;gap:14px;align-items:center;flex-wrap:wrap"><div style="flex:1;min-width:220px"><div class="l" style="color:var(--mut);font-size:12px;text-transform:uppercase">Bloqueios</div><div style="font-size:20px;font-weight:700;color:${pausado?'var(--alerta)':'var(--ok)'}">${pausado?'Parados':'Ativos'}</div>${pausado&&S.PausadoEm?`<div class="det">Parados desde ${fmt(S.PausadoEm)}. Os ataques continuam sendo registrados, mas nada é bloqueado.</div>`:'<div class="det">Força bruta, listas públicas e suas listas.</div>'}</div>
  ${temPausa?(pausado?`<button class="pri" id="bIniciar" ${bloqOcupado?'disabled':''}>Iniciar bloqueios</button>`:`<button id="bParar" ${bloqOcupado?'disabled':''}>Parar bloqueios</button>`):'<span class="det">Para iniciar e parar, atualize a pasta mais-detect-protect.</span>'}</div>`;
 if(!bloqForm){
  const fp=arr(LA.FontesPersonalizadas).map(f=>({Nome:f.Nome,Url:f.Url}));
  bloqForm={ListasAtivas:LA.Ativo!==false,Prontas:arr(LA.Catalogo).filter(c=>c.Ativa).map(c=>c.Id),AbuseIPDB:{Ativo:repDe(LA,'AbuseIPDB').Ativo!==false,Chave:''},VirusTotal:{Ativo:repDe(LA,'VirusTotal').Ativo!==false,Chave:''},IntervaloPersonalizadasHoras:LA.IntervaloPersonalizadasHoras||6,LimiteFalhas:RG.LimiteFalhas??10,JanelaMinutos:RG.JanelaMinutos??60,DuracaoBloqueioHoras:RG.DuracaoBloqueioHoras??24,Fontes:fp};
 }
 const f=bloqForm,ok=prot.ConfigSuportada,dis=ok?'':'disabled';
 const inp=(id,v,w)=>`<input id="${id}" value="${esc(v)}" ${dis} style="width:${w||'80px'};padding:6px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit">`;
 if(!ok)h+=`<div class="aviso al"><b>Configuração pelo painel indisponível</b><span class="det">O módulo Protect desta pasta ainda não permite mudar o bloqueio pelo painel. Atualize a pasta mais-detect-protect.</span></div>`;
 h+=`<div class="box"><h3 style="margin-top:0">Força bruta</h3><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">Bloquear o IP depois de ${inp('bLim',f.LimiteFalhas,'70px')} senhas erradas em ${inp('bJan',f.JanelaMinutos,'70px')} minutos, por ${inp('bDur',f.DuracaoBloqueioHoras,'70px')} horas</div><p class="det" style="margin:6px 0 0">Rajadas muito rápidas (robôs) são bloqueadas na hora, mesmo antes desse limite.</p></div>`;
 h+=`<div class="box"><h3 style="margin-top:0">Listas de atacantes</h3>
  <label style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="bListas" ${f.ListasAtivas?'checked':''} ${dis}> Bloquear as redes das listas</label>
  <h4 style="margin:14px 0 6px">Listas prontas</h4>
  ${arr(LA.Catalogo).map(c=>`<label style="display:flex;gap:8px;align-items:flex-start;margin-top:8px"><input type="checkbox" data-pronta="${esc(c.Id)}" ${f.Prontas.includes(c.Id)?'checked':''} ${dis||(!f.ListasAtivas?'disabled':'')} style="margin-top:3px"><span><b>${esc(c.Titulo)}</b><span class="det" style="display:block">${esc(c.Descricao)}</span></span></label>`).join('')}
  <h4 style="margin:14px 0 6px">Minhas listas</h4><p class="det" style="margin:0 0 8px">Cole o endereço https de uma lista com um IP ou faixa por linha (ex.: 203.0.113.0/24). Linhas com # são ignoradas. Pode adicionar quantas quiser.</p>`+
  (f.Fontes.length?tabela(['Nome','Endereço',''],f.Fontes.map((x,i)=>`<tr><td class="nw"><b>${esc(x.Nome)}</b></td><td class="det" style="word-break:break-all">${esc(x.Url)}</td><td><button data-rm="${i}" ${dis} style="padding:3px 10px;font-size:12px">Remover</button></td></tr>`)):'<div class="det">Nenhuma lista própria.</div>')+
  `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;align-items:center">${inp('bNNome',bloqNovo.Nome,'160px').replace('<input','<input placeholder="nome (opcional)"')}${inp('bNUrl',bloqNovo.Url,'min(420px,100%)').replace('<input','<input placeholder="https://.../lista.txt"')}<button id="bAdd" ${dis}>Adicionar</button></div>
  <label style="display:block;margin-top:10px">Atualizar minhas listas a cada <select id="bInt" ${dis} style="padding:5px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit">${[1,2,6,12,24].map(v=>`<option value="${v}" ${+f.IntervaloPersonalizadasHoras===v?'selected':''}>${v} h</option>`).join('')}</select></label></div>`;
 h+=`<div class="box"><h3 style="margin-top:0">Consulta de reputação</h3><p class="det" style="margin:0 0 4px">Quando um IP de fora erra a senha e não está em nenhuma lista, o Mais Detect pergunta a estes sites se ele tem denúncias. Se tiver, bloqueia na hora. IPs da sua rede nunca são enviados.</p>`+
  ['AbuseIPDB','VirusTotal'].map(n=>{const r=repDe(LA,n);return `<label style="display:flex;gap:8px;align-items:center;margin-top:12px;font-weight:600"><input type="checkbox" id="bR${n}" ${f[n].Ativo?'checked':''} ${dis}> ${n}</label>
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:6px"><input type="password" autocomplete="new-password" id="bK${n}" value="${esc(f[n].Chave)}" ${dis} aria-label="Chave do ${n}" placeholder="${r.TemChave?'Chave salva (final '+esc(r.ChaveFinal)+'). Deixe em branco para manter':'Cole aqui a chave da API'}" style="${inpR}"></div>
  <div class="det" style="margin-top:4px">${r.Erro?'<span style="color:var(--critico)">'+esc(r.Erro)+'</span>':(!r.TemChave?'Sem chave: não consulta.':esc(r.ConsultasHoje||0)+' consultas hoje nesta máquina.')}</div>`}).join('')+`</div>`;
 h+=`<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="pri" id="bSalvar" ${dis} ${bloqOcupado?'disabled':''}>${bloqOcupado?'Aplicando...':'Salvar e aplicar'}</button>${bloqSujo?'<button id="bDesc">Descartar alterações</button><span class="det" style="align-self:center">Há alterações não salvas.</span>':''}</div>`;
 // Situação das listas
 const fo=arr(LA.Fontes);
 h+=`<h3>Situação das listas</h3><p class="sub">${LA.Ativo?`${esc((+LA.RedesBloqueadas||0).toLocaleString('pt-BR'))} IPs e redes nas listas.`:'Listas desligadas.'} <button id="prListas" style="padding:3px 10px;font-size:12px;margin-left:6px" ${LA.Ativo&&!pausado?'':'disabled'}>Atualizar listas agora</button></p>`+
  tabela(['Lista','Entradas','Bloqueio','Atualizada em','Situação'],fo.map(x=>`<tr><td><b>${esc(x.Titulo||x.Nome)}</b>${x.Personalizada?' <span class="tag Info">sua</span>':''}${x.Credito?`<div class="det">${esc(x.Credito)}</div>`:''}</td><td>${esc((+x.Entradas||0).toLocaleString('pt-BR'))}${x.Ignoradas?`<div class="det">${esc(x.Ignoradas)} ignoradas (inválidas ou rede liberada/local)</div>`:''}</td><td>${x.RegrasAtivas?(x.Modo==='Tentativa'?'Na 1ª tentativa':'No firewall'):'Não'}</td><td class="nw">${fmt(x.AtualizadoEm)}</td><td class="det">${x.Erro?'<span style="color:var(--critico)">'+esc(x.Erro)+'</span>':(x.AtualizadoEm?'OK':'Aguardando a primeira baixa')}</td></tr>`));
 C.innerHTML=h;ligarBloq(C);
}
function repDe(LA,n){return arr(LA.Reputacao).find(r=>r.Nome===n)||{}}
function lerBloq(){
 const g=id=>document.getElementById(id);if(!g('bLim')||!bloqForm)return;
 Object.assign(bloqForm,{LimiteFalhas:g('bLim').value.trim(),JanelaMinutos:g('bJan').value.trim(),DuracaoBloqueioHoras:g('bDur').value.trim(),ListasAtivas:g('bListas').checked,Prontas:[...document.querySelectorAll('input[data-pronta]')].filter(e=>e.checked).map(e=>e.dataset.pronta),IntervaloPersonalizadasHoras:+g('bInt').value});
 ['AbuseIPDB','VirusTotal'].forEach(n=>{bloqForm[n]={Ativo:g('bR'+n).checked,Chave:g('bK'+n).value.trim()}});
 bloqNovo={Nome:g('bNNome').value,Url:g('bNUrl').value};
}
function ligarBloq(C){
 const g=id=>document.getElementById(id);
 const a=g('bAuto');if(a)a.onchange=()=>autoBloq(a.checked);
 const bi=g('bIniciar');if(bi)bi.onclick=()=>pausarBloq(false);
 const bp=g('bParar');if(bp)bp.onclick=()=>pausarBloq(true);
 C.querySelectorAll('#bLim,#bJan,#bDur,#bNNome,#bNUrl,#bKAbuseIPDB,#bKVirusTotal').forEach(e=>e.oninput=()=>{lerBloq();if(e.id!=='bNNome'&&e.id!=='bNUrl')bloqSujo=true});
 C.querySelectorAll('#bListas,#bInt,#bRAbuseIPDB,#bRVirusTotal,input[data-pronta]').forEach(e=>e.onchange=()=>{lerBloq();bloqSujo=true;render()});
 const ad=g('bAdd');if(ad)ad.onclick=()=>{lerBloq();const u=bloqNovo.Url.trim(),n=bloqNovo.Nome.trim()||nomeLista(u);
  if(!/^[A-Za-z0-9_.-]{1,40}$/.test(n)){bloqMsg='<div class="aviso er"><b>Nome inválido</b><span class="det">Use só letras sem acento, números, ponto, hífen ou sublinhado.</span></div>';render();return}
  if(!/^https:\/\/\S+$/.test(u)){bloqMsg='<div class="aviso er"><b>Endereço inválido</b><span class="det">Precisa começar com https://</span></div>';render();return}
  if(bloqForm.Fontes.some(x=>x.Nome.toLowerCase()===n.toLowerCase())){bloqMsg='<div class="aviso er"><b>Já existe uma lista com esse nome</b></div>';render();return}
  bloqForm.Fontes.push({Nome:n,Url:u});bloqNovo={Nome:'',Url:''};bloqSujo=true;bloqMsg='<div class="aviso al"><b>Lista adicionada ao formulário</b><span class="det">Clique em "Salvar e aplicar" para começar a bloquear.</span></div>';render()};
 C.querySelectorAll('button[data-rm]').forEach(x=>x.onclick=()=>{lerBloq();bloqForm.Fontes.splice(+x.dataset.rm,1);bloqSujo=true;bloqMsg='<div class="aviso al"><b>Lista removida do formulário</b><span class="det">Ao salvar, os bloqueios dela são desfeitos.</span></div>';render()});
 const sv=g('bSalvar');if(sv)sv.onclick=salvarBloq;
 const dc=g('bDesc');if(dc)dc.onclick=()=>{bloqForm=null;bloqSujo=false;bloqMsg='';render()};
 const bl=g('prListas');if(bl)bl.onclick=atualizarListas;
}
async function salvarBloq(){
 lerBloq();const f=bloqForm;bloqOcupado=true;render();
 const r=await postJson('/api/bloqueio/salvar',{ListasAtivas:f.ListasAtivas,ListasProntas:f.Prontas,AbuseIPDBAtivo:f.AbuseIPDB.Ativo,AbuseIPDBChave:f.AbuseIPDB.Chave,VirusTotalAtivo:f.VirusTotal.Ativo,VirusTotalChave:f.VirusTotal.Chave,IntervaloPersonalizadasHoras:f.IntervaloPersonalizadasHoras,LimiteFalhas:f.LimiteFalhas,JanelaMinutos:f.JanelaMinutos,DuracaoBloqueioHoras:f.DuracaoBloqueioHoras,FontesPersonalizadas:f.Fontes});
 bloqOcupado=false;
 bloqMsg=r.Ok?'<div class="aviso ok"><b>Configuração salva e aplicada</b><span class="det">Listas novas são baixadas em instantes; veja a situação abaixo.</span></div>':`<div class="aviso er"><b>Não foi possível salvar</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 if(r.Ok){bloqForm=null;bloqSujo=false}
 prot=null;carregarProt();render();
}
async function autoBloq(v){
 bloqOcupado=true;bloqMsg=v?'<div class="aviso in"><b>Conferindo a proteção...</b><span class="det">Se não estiver instalada, a instalação leva alguns segundos.</span></div>':'';render();
 const r=await postJson('/api/bloqueio/automatica',{Ativa:v});
 bloqOcupado=false;
 bloqMsg=r.Ok?(v?`<div class="aviso ok"><b>Proteção sempre ativa ligada</b><span class="det">${esc(r.Mensagem||'')}</span></div>`:'<div class="aviso al"><b>Proteção sempre ativa desligada</b><span class="det">A proteção instalada continua como está. Para tirá-la, use "Remover proteção" na aba Proteção.</span></div>'):`<div class="aviso er"><b>Não foi possível alterar</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 prot=null;carregarProt();render();
}
async function pausarBloq(parar){
 bloqOcupado=true;render();
 const r=await postJson('/api/bloqueio/pausar',{Pausar:parar});
 bloqOcupado=false;
 bloqMsg=r.Ok?(parar?'<div class="aviso al"><b>Bloqueios parados</b><span class="det">As regras de bloqueio foram desativadas, sem apagar nada. Clique em "Iniciar bloqueios" para voltar.</span></div>':'<div class="aviso ok"><b>Bloqueios iniciados</b><span class="det">As regras voltaram a valer.</span></div>'):`<div class="aviso er"><b>Não foi possível ${parar?'parar':'iniciar'}</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 prot=null;carregarProt();render();
}

// ---------- Inventário: hardware, discos, rede, garantia
function barra(p){const c=p<5?'var(--critico)':p<10?'var(--alerta)':'var(--ok)';const usado=Math.max(0,Math.min(100,100-p));return`<div style="background:var(--bd);border-radius:99px;height:8px;min-width:120px"><div style="width:${usado}%;height:8px;border-radius:99px;background:${c}"></div></div>`}
function viewInv(C,R){
 const I=R.Inventario||{},H=I.Hardware,S=I.Sistema||{},dk=arr(I.Discos);
 let h='<p class="sub">Hardware, discos e rede desta máquina. O hardware é lido na verificação completa; o espaço em disco, em toda verificação.</p>';
 h+=`<h3>Espaço em disco</h3>`+tabela(['Unidade','Uso','Livre','Tamanho'],dk.map(d=>`<tr><td class="nw"><b>${esc(d.Unidade)}</b> <span class="det">${esc(d.Rotulo)}</span></td><td>${barra(+d.PctLivre)}<div class="det">${100-(+d.PctLivre)}% usado</div></td><td class="nw" style="color:${+d.PctLivre<5?'var(--critico)':+d.PctLivre<10?'var(--alerta)':'inherit'}"><b>${esc(d.LivreGB)} GB</b> (${esc(d.PctLivre)}%)</td><td class="nw">${esc(d.TamanhoGB)} GB</td></tr>`));
 h+=viewRecursos((st&&st.Recursos)||I.Recursos);
 if(!H){C.innerHTML=h+'<div class="aviso in"><b>Hardware ainda não lido</b><span class="det">Aparece depois da primeira verificação completa, que começa logo após a primeira verificação.</span></div>';return}
 const G=H.Garantia||{};
 h+=`<div class="cards" style="margin-top:14px"><div class="card"><div class="l">Tipo</div><div class="n" style="font-size:18px;padding-top:6px">${esc(H.Tipo)}</div></div><div class="card"><div class="l">Memória</div><div class="n" style="font-size:18px;padding-top:6px">${esc(H.MemoriaGB)} GB</div></div><div class="card"><div class="l">Núcleos / threads</div><div class="n" style="font-size:18px;padding-top:6px">${esc(H.Nucleos)} / ${esc(H.Threads)}</div></div><div class="card"><div class="l">Programas instalados</div><div class="n" style="font-size:18px;padding-top:6px">${arr(I.Softwares).length}</div></div></div>`;
 h+=`<div class="box"><h3 style="margin-top:0">Equipamento</h3><div class="kv"><div>Fabricante</div><div>${esc(H.Fabricante)}</div><div>Modelo</div><div>${esc(H.Modelo)}</div><div>Número de série</div><div><b>${esc(H.NumeroSerie||'-')}</b></div><div>Processador</div><div>${esc(H.Processador)}</div><div>Placa-mãe</div><div>${esc(H.PlacaMae||'-')}</div><div>BIOS</div><div>${esc(H.BIOS)}${H.BIOSData?' de '+esc(H.BIOSData.split('-').reverse().join('/')):''}</div><div>Vídeo</div><div>${esc(arr(H.Video).join(', ')||'-')}</div><div>TPM</div><div>${esc(H.TPM)}</div><div>Windows instalado em</div><div>${esc(H.WindowsInstaladoEm?H.WindowsInstaladoEm.split('-').reverse().join('/'):'-')}</div><div>Sistema</div><div>${esc(S.SO||'')} ${esc(S.Versao||'')}</div></div></div>`;
 h+=`<div class="aviso in"><b>Garantia</b><span class="det">${esc(G.Observacao||'')} Número de série: <strong>${esc(G.NumeroSerie||'-')}</strong>.</span>${G.Link?`<div style="margin-top:8px"><a href="${esc(G.Link)}" target="_blank" rel="noopener noreferrer"><button>Consultar garantia no site ${esc(G.Fabricante||'do fabricante')}</button></a></div>`:''}</div>`;
 h+=`<h3>Discos físicos</h3>`+tabela(['Disco','Tipo','Tamanho','Saúde'],arr(H.DiscosFisicos).map(d=>{const ok=!d.Saude||d.Saude==='Healthy'||d.Saude==='OK';return`<tr><td>${esc(d.Nome)}</td><td class="nw">${esc(d.Tipo==='Unspecified'?'-':d.Tipo)} <span class="det">${esc(d.Barramento)}</span></td><td class="nw">${esc(d.TamanhoGB)} GB</td><td>${ok?tag('OK'):tag('Critico')+' '+esc(d.Saude)}</td></tr>`}));
 h+=`<h3>Memória</h3>`+tabela(['Slot','Tamanho','Velocidade','Fabricante'],arr(H.Memorias).map(m=>`<tr><td>${esc(m.Slot)}</td><td>${esc(m.GB)} GB</td><td>${m.MHz?esc(m.MHz)+' MHz':'-'}</td><td class="det">${esc(m.Fabricante)}</td></tr>`));
 h+=`<h3>Rede (conectadas)</h3>`+tabela(['Placa','IP','MAC','Velocidade'],arr(H.Rede).map(n=>`<tr><td><b>${esc(n.Nome)}</b><div class="det">${esc(n.Descricao)}</div></td><td>${esc(n.IPs)}</td><td class="nw">${esc(n.MAC)}</td><td class="nw">${esc(n.Velocidade)}</td></tr>`));
 h+='<p class="sub">A lista completa de programas instalados está na aba Softwares.</p>';
 C.innerHTML=h;
}

// ---------- Análise da rede: vulnerabilidades do ambiente do cliente (só leitura)
let rede=null,redeCarregando=false,redeFaixas=null,redeTodas=false,redeFiltro='*',redeAberto={},redeMsg='',redeVer='vuln',redeIniciando=false;
async function carregarRede(comRes){
 if(redeCarregando)return;redeCarregando=true;
 let r=null;
 try{r=await (await fetch('/api/rede'+(comRes?'?resultado=1':''),{cache:'no-store'})).json()}catch(e){r={Disponivel:false,Motivo:'Sem resposta do Mais Detect: '+e.message}}
 const terminou=rede&&rede.Rodando&&r.Disponivel!==false&&!r.Rodando;
 if(!comRes&&rede&&r.Disponivel!==false)r.Resultado=rede.Resultado;
 rede=r;redeCarregando=false;
 if(redeFaixas===null&&rede.Sugeridas)redeFaixas=arr(rede.Sugeridas).join('\n');
 if(terminou){redeMsg='';redeAberto={};return carregarRede(true)}
 if(aba==='rede')render();
}
const pesoSt=s=>ordem[s]??9;
function listaHosts(hs,max){hs=arr(hs);if(hs.length<=max)return hs.map(esc).join('<br>');return hs.slice(0,max).map(esc).join('<br>')+`<br><span class="det">e mais ${hs.length-max}</span>`}
function redeDisps(R){return arr(R.Dispositivos).slice().sort((a,b)=>(pesoSt(a.Pior)-pesoSt(b.Pior))||((arr(b.Portas).length>0)-(arr(a.Portas).length>0))||(ip4num(a.IP)-ip4num(b.IP)))}
function viewRede(C){
 if(!rede){C.innerHTML='<div class="vazio">Carregando...</div>';carregarRede(true);return}
 if(rede.Disponivel===false){C.innerHTML=`<div class="aviso er"><b>Análise da rede indisponível</b><span class="det">${esc(rede.Motivo)}</span></div>`;return}
 const R=rede.Resultado;
 let h=`<div class="aviso in"><b>Análise do ambiente de rede</b><span class="det">A partir desta máquina, procura os outros aparelhos da rede (computadores, servidores, impressoras, câmeras, roteadores...) e mostra as vulnerabilidades encontradas. Só analisa: não muda nada nos aparelhos, não bloqueia nada e não tenta senhas. Só verifica redes internas. Leva de 1 a alguns minutos; o antivírus ou o firewall de outros aparelhos pode registrar a varredura, então avise o cliente antes.</span></div>`;
 const dis=rede.Rodando||redeIniciando?'disabled':'';
 h+=`<div class="box"><div style="display:flex;gap:16px;flex-wrap:wrap;align-items:flex-end">
  <label style="flex:1 1 340px">Redes a analisar <span class="det">(já vem com a rede desta máquina; uma por linha, como 192.168.0.0/24, 192.168.0.10-50 ou um IP)</span><br>
  <textarea id="redeFaixas" rows="3" ${dis} style="width:100%;padding:7px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit;resize:vertical">${esc(redeFaixas||'')}</textarea></label>
  <div style="display:flex;flex-direction:column;gap:8px;align-items:flex-start">
   <label class="det"><input type="checkbox" id="redeTodas" ${redeTodas?'checked':''} ${dis}> Verificar mais portas (mais lento)</label>
   <div style="display:flex;gap:8px;flex-wrap:wrap">${rede.Rodando?'<button id="redeParar">Parar análise</button>':`<button class="pri" id="redeIniciar" ${dis}>${R?'Analisar de novo':'Analisar a rede'}</button>`}${R&&!rede.Rodando?'<button id="redePdf">Exportar relatório (PDF)</button>':''}</div>
  </div></div>`;
 if(rede.Rodando){const p=Math.max(2,+rede.Progresso||0);h+=`<div style="margin-top:12px"><div class="sub" style="margin-bottom:6px"><span class="dot run" style="display:inline-block;margin-right:6px"></span>${esc(rede.Etapa||'Analisando')}... ${rede.Progresso?p+'%':''}</div><div style="background:var(--bd);border-radius:99px;height:8px"><div style="width:${p}%;height:8px;border-radius:99px;background:var(--acc);transition:width .6s"></div></div></div>`}
 h+=redeMsg;
 if(rede.Erro&&!rede.Rodando)h+=`<div class="aviso er" style="margin:12px 0 0"><b>A última análise não terminou</b><span class="det">${esc(rede.Erro)}</span></div>`;
 h+='</div>';
 if(!R){
  h+=rede.Rodando?'':'<div class="vazio">Nenhuma análise feita ainda. Clique em "Analisar a rede".</div>';
  C.innerHTML=h;ligarRede(C);return;
 }
 const ds=redeDisps(R),comPortas=ds.filter(d=>arr(d.Portas).length).length,ach=arr(R.Achados);
 const crit=ach.filter(a=>a.Status==='Critico').length,alr=ach.filter(a=>a.Status==='Alerta').length;
 const cards=[['Pontuação da rede',R.Pontuacao,corScore(R.Pontuacao)],['Dispositivos',ds.length,''],['Vulnerabilidades críticas',crit,crit?'var(--critico)':''],['Alertas',alr,alr?'var(--alerta)':''],['Analisada em',fmt(R.Fim),'']];
 h+=`<div class="cards" style="margin-top:4px">${cards.map(([l,n,c],i)=>`<div class="card"><div class="l">${l}</div><div class="n" style="${c?'color:'+c+';':''}${i===4?'font-size:18px;padding-top:8px':''}">${esc(n)}</div></div>`).join('')}</div>`;
 h+=`<p class="sub">${R.Cancelada?'<b style="color:var(--alerta)">Análise interrompida antes do fim: o resultado está incompleto.</b> ':''}Redes: <b>${esc(arr(R.Faixas).join(', '))}</b> · ${esc(R.EnderecosVerificados)} endereços verificados · ${comPortas} aparelho(s) com serviços abertos · duração ${esc(Math.round(R.Segundos))} s · feita a partir de ${esc(R.Maquina)}.</p>`;
 if(arr(R.Avisos).length)h+=`<div class="aviso al"><b>Observações</b><span class="det">${arr(R.Avisos).map(esc).join('<br>')}</span></div>`;
 h+=`<div class="chips" id="redeVer"><button data-v="vuln" class="${redeVer==='vuln'?'on':''}">Vulnerabilidades (${ach.length})</button><button data-v="disp" class="${redeVer==='disp'?'on':''}">Dispositivos (${ds.length})</button></div>`;
 if(redeVer==='vuln'){
  const cont={};ach.forEach(a=>cont[a.Status]=(cont[a.Status]||0)+1);
  h+=`<div class="chips" id="redeFiltro">${['*','Critico','Alerta','Info'].filter(s=>s==='*'||cont[s]).map(s=>`<button data-f="${s}" class="${redeFiltro===s?'on':''}">${s==='*'?'Todas':nomeSt[s]} ${s==='*'?ach.length:cont[s]}</button>`).join('')}</div>`;
  const lin=ach.filter(a=>redeFiltro==='*'||a.Status===redeFiltro).map(a=>`<tr><td>${tag(a.Status)}</td><td><b>${esc(a.Titulo)}</b><div class="det">${esc(a.Detalhe)}</div></td><td class="det nw">${listaHosts(a.Hosts,6)}</td><td class="det">${esc(a.Recomendacao)}</td></tr>`);
  h+=ach.length?tabela(['Status','Vulnerabilidade','Dispositivos','Recomendação'],lin):'<div class="aviso ok"><b>Nenhuma vulnerabilidade encontrada</b><span class="det">Nada inseguro apareceu nos aparelhos encontrados.</span></div>';
 }else{
  h+='<p class="sub">Clique num dispositivo para ver os serviços e as vulnerabilidades dele.</p>';
  const lin=[];
  ds.forEach(d=>{
   const ab=!!redeAberto[d.IP],sv=arr(d.Servicos).slice().sort((a,b)=>a.Porta-b.Porta);
   const nome=(d.Nome?`<b>${esc(d.Nome)}</b>`:'<span class="det">sem nome</span>')+(d.Dominio?`<div class="det">${esc(d.Dominio)}</div>`:'');
   const so=[d.SO,d.Fabricante,d.Descricao&&!(d.SO||'').toLowerCase().includes(d.Descricao.toLowerCase())?d.Descricao:''].filter(Boolean).map(esc).join('<br>');
   const st=arr(d.Achados).length?tag(d.Pior):(arr(d.Portas).length?tag('OK'):'<span class="det">-</span>');
   lin.push(`<tr data-ip="${esc(d.IP)}" style="cursor:pointer"><td>${st}</td><td class="nw"><b>${esc(d.IP)}</b>${d.EstaMaquina?'<div class="det">esta máquina</div>':d.Gateway?'<div class="det">gateway</div>':''}</td><td>${nome}</td><td>${esc(d.Tipo)}</td><td class="det">${so||'-'}${d.MAC?`<div class="det nw">${esc(d.MAC)}</div>`:''}</td><td class="det">${sv.map(s=>esc(s.Porta)).join(', ')||'nenhuma'}</td><td class="det nw">${arr(d.Achados).length?arr(d.Achados).length+' achado(s)':''} ${ab?'▲':'▼'}</td></tr>`);
   if(ab)lin.push(`<tr><td colspan="7" style="background:var(--bg)">${sv.length?tabela(['Porta','Serviço','Detalhes'],sv.map(s=>`<tr><td class="nw">${esc(s.Porta)}</td><td>${esc(s.Nome)}</td><td class="det">${esc(s.Detalhe)}</td></tr>`)):'<div class="det">Nenhuma porta aberta entre as verificadas.</div>'}${arr(d.Achados).length?'<div style="height:10px"></div>'+tabela(['Status','Vulnerabilidade','Recomendação'],arr(d.Achados).slice().sort((a,b)=>pesoSt(a.Status)-pesoSt(b.Status)).map(a=>`<tr><td>${tag(a.Status)}</td><td><b>${esc(a.Titulo)}</b><div class="det">${esc(a.Detalhe)}</div></td><td class="det">${esc(a.Recomendacao)}</td></tr>`)):''}</td></tr>`);
  });
  h+=tabela(['Status','IP','Nome','Tipo','Sistema / fabricante','Portas abertas',''],lin);
 }
 C.innerHTML=h;ligarRede(C);
}
function ligarRede(C){
 const ta=$('#redeFaixas');if(ta)ta.oninput=()=>{redeFaixas=ta.value};
 const ck=$('#redeTodas');if(ck)ck.onchange=()=>{redeTodas=ck.checked};
 const bi=$('#redeIniciar');if(bi)bi.onclick=iniciarRede;
 const bp=$('#redeParar');if(bp)bp.onclick=async()=>{bp.disabled=true;try{await fetch('/api/rede/parar',{method:'POST',headers:{'X-MaisDetect':'1'}})}catch(e){}carregarRede(false)};
 const bf=$('#redePdf');if(bf)bf.onclick=exportarRedePdf;
 C.querySelectorAll('#redeVer button').forEach(b=>b.onclick=()=>{redeVer=b.dataset.v;render()});
 C.querySelectorAll('#redeFiltro button').forEach(b=>b.onclick=()=>{redeFiltro=b.dataset.f;render()});
 C.querySelectorAll('tr[data-ip]').forEach(tr=>tr.onclick=()=>{const ip=tr.dataset.ip;redeAberto[ip]=!redeAberto[ip];render()});
}
async function iniciarRede(){
 redeIniciando=true;redeMsg='';render();
 let r;
 try{r=await (await fetch('/api/rede/iniciar',{method:'POST',headers:{'X-MaisDetect':'1','Content-Type':'application/json'},body:JSON.stringify({Faixas:redeFaixas||'',Todas:redeTodas})})).json()}catch(e){r={Ok:false,Mensagem:'Sem resposta do Mais Detect: '+e.message}}
 redeIniciando=false;
 if(!r.Ok)redeMsg=`<div class="aviso er" style="margin:12px 0 0"><b>Não foi possível iniciar</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 if(rede)rede.Rodando=!!r.Ok;
 carregarRede(false);
}
function exportarRedePdf(){
 const R=rede&&rede.Resultado;if(!R)return;
 const ds=redeDisps(R),ach=arr(R.Achados);
 const t=(cab,l)=>l.length?`<table><thead><tr>${cab.map(c=>`<th>${c}</th>`).join('')}</tr></thead><tbody>${l.join('')}</tbody></table>`:'<p class="det">Nada a relatar.</p>';
 const cnt=s=>ach.filter(a=>a.Status===s).length;
 const tipos={};ds.forEach(d=>{tipos[d.Tipo]=(tipos[d.Tipo]||0)+1});
 let h=`<div class="cab"><img src="${$('.marca img').src}" alt="Mais Dados"><div class="t"><div class="empresa">Mais Dados · Mais Detect</div><h1>Análise do ambiente de rede</h1><div class="meta">Cliente <b>${esc(R.Cliente||'')}</b> · Redes ${esc(arr(R.Faixas).join(', '))}<br>Análise de ${fmt(R.Fim)} feita a partir de ${esc(R.Maquina)} · Emitido em ${new Date().toLocaleString('pt-BR')}</div></div><div class="nota"><span>Pontuação</span><b>${esc(R.Pontuacao)}</b><i>de 100</i></div></div>
 <div class="resumo"><div style="--k:var(--acc)">Dispositivos<b>${ds.length}</b></div><div style="--k:var(--critico)">Críticas<b>${cnt('Critico')}</b></div><div style="--k:var(--alerta)">Alertas<b>${cnt('Alerta')}</b></div><div style="--k:var(--info)">Informativas<b>${cnt('Info')}</b></div><div style="--k:var(--ok)">Endereços verificados<b>${esc(R.EnderecosVerificados??'-')}</b></div></div>
 ${R.Cancelada?'<div class="aviso-rel"><b>Atenção:</b> a análise foi interrompida antes do fim; o resultado está incompleto.</div>':''}
 <h2>Vulnerabilidades encontradas</h2>`+t(['Status','Vulnerabilidade','Dispositivos','Recomendação'],ach.map(a=>`<tr><td>${tag(a.Status)}</td><td><b>${esc(a.Titulo)}</b><div class="det">${esc(a.Detalhe)}</div></td><td class="det">${arr(a.Hosts).map(esc).join('<br>')}</td><td class="det">${esc(a.Recomendacao)}</td></tr>`))+
 `<h2>Dispositivos encontrados (${ds.length})</h2><p class="det">${Object.entries(tipos).sort((a,b)=>b[1]-a[1]).map(([k,v])=>`${esc(k)}: ${v}`).join(' · ')}</p>`+
 t(['IP','Nome','Tipo','Sistema / fabricante','Portas abertas','Status'],ds.map(d=>`<tr><td>${esc(d.IP)}</td><td>${esc(d.Nome||'-')}${d.Dominio?'<div class="det">'+esc(d.Dominio)+'</div>':''}</td><td>${esc(d.Tipo)}</td><td class="det">${[d.SO,d.Fabricante].filter(Boolean).map(esc).join('<br>')||'-'}</td><td class="det">${arr(d.Portas).join(', ')||'-'}</td><td>${arr(d.Achados).length?tag(d.Pior):'-'}</td></tr>`))+
 `<h2>Como a análise foi feita</h2><p class="det">A partir de uma máquina da rede do cliente, o Mais Detect procurou os aparelhos ligados (ping, portas comuns e tabela ARP), verificou ${esc(R.EnderecosVerificados)} endereços e as portas mais usadas de cada aparelho, e identificou os serviços (SMB, Área de Trabalho Remota, web, SNMP, bancos de dados, acesso remoto e outros). A análise só lê: nada foi alterado nos aparelhos, nenhuma senha foi testada além dos acessos anônimos ou padrão (FTP anônimo e SNMP "public"), e nenhuma falha foi explorada. Pontuação = 100 − 10 por ocorrência crítica (até 50) − 2 por alerta (até 40).</p>`+
 (arr(R.Avisos).length?`<p class="det">${arr(R.Avisos).map(esc).join('<br>')}</p>`:'')+
 `<div class="rod"><span>Análise só de leitura: nada foi alterado nos aparelhos da rede.</span><span><b>Mais Detect</b> · Análise de rede v${esc(R.Versao)} · Mais Dados</span></div>`;
 $('#impressao').innerHTML=h;
 const tit=document.title,dt=new Date();
 document.title=`MaisDetect_Rede_${R.Cliente||''}_${dt.getFullYear()}-${String(dt.getMonth()+1).padStart(2,'0')}-${String(dt.getDate()).padStart(2,'0')}`.replace(/[^\w.-]+/g,'-');
 window.print();
 setTimeout(()=>{document.title=tit},1000);
}

// ---------- Limpeza: varredura de malware, limpeza com cópia guardada e recuperação de arquivos criptografados
let limp=null,limpBusy=false,limpT=0,limpAn=null,limpSel=new Set(),limpQuar=new Set(),limpVer='achados',limpNivel='*',limpBusca='',limpAberto={},limpMsg='',limpConf=false,limpRest=false,limpOcupado=false,limpPedida='';
let limpF={Onde:'tudo',Pasta:'',Profunda:false},limpO={ApagarDeVez:false,Defender:'Nao',Reparar:false,Blindar:false,IsolarRede:false,Entendo:false},limpR={Chave:'',Decriptador:''};
const LIMP_AC=Object.fromEntries('nao=não ja=já so=só esta=está sera=será ate=até tambem=também numero=número padrao=padrão usuario=usuário publica=pública publico=público temporaria=temporária memoria=memória codigo=código politica=política execucao=execução inicializacao=inicialização extensao=extensão extensoes=extensões conteudo=conteúdo maquina=máquina maquinas=máquinas familia=família familias=famílias mineracao=mineração endereco=endereço copias=cópias copia=cópia seguranca=segurança servico=serviço servicos=serviços tecnica=técnica configuracao=configuração parametros=parâmetros valida=válida invalida=inválida possivel=possível provavel=provável injecao=injeção conexao=conexão exclusao=exclusão executavel=executável execucoes=execuções disfarcado=disfarçado vulneravel=vulnerável area=área antivirus=antivírus virus=vírus alteracao=alteração restauracao=restauração recuperacao=recuperação verificacao=verificação historico=histórico analise=análise atualizacoes=atualizações protecao=proteção indicios=indícios indicio=indício ultimos=últimos ultimo=último remocao=remoção acao=ação binario=binário logica=lógica gravacoes=gravações gravacao=gravação integras=íntegras integro=íntegro impressao=impressão sessao=sessão responsavel=responsável codigos=códigos pagina=página invalido=inválido valido=válido historia=história varias=várias unico=único apos=após alem=além ha=há sao=são voce=você nucleo=núcleo permissao=permissão automatico=automático automatica=automática padroes=padrões serao=serão proprio=próprio propria=própria autenticacao=autenticação vigilancia=vigilância minerio=minério proxima=próxima proximo=próximo relatorio=relatório midia=mídia sensivel=sensível sensiveis=sensíveis inicio=início nivel=nível possiveis=possíveis invisivel=invisível verificavel=verificável versao=versão versoes=versões atencao=atenção binaria=binária basica=básica politicas=políticas eletronico=eletrônico dominio=domínio trafego=tráfego diretorio=diretório sinonimo=sinônimo intrusao=intrusão reinicio=reinício decriptacao=decriptação estao=estão entao=então porem=porém poderao=poderão instalacao=instalação atualizacao=atualização manutencao=manutenção descricao=descrição proximas=próximas'.split(' ').map(p=>p.split('=')));
// O motor escreve sem acentos (funciona em qualquer Windows); aqui eles voltam. Caminhos e nomes de arquivo ficam como estão.
const acen=t=>String(t??'').replace(/(?<![\w\\/.:-])[A-Za-z]+(?![\w\\/-]|:[\\/]|\.\w)/g,m=>{const v=LIMP_AC[m.toLowerCase()];return v?(m[0]!==m[0].toLowerCase()?v[0].toUpperCase()+v.slice(1):v):m});
const limpNv={CONFIRMADO:['Critico','Confirmado'],SUSPEITO:['Alerta','Suspeito'],INFO:['Info','Conferir']};
const limpTag=n=>{const x=limpNv[n]||['Info',n];return`<span class="tag ${x[0]}">${esc(x[1])}</span>`};
const limpPl=(n,a,b)=>`${(+n||0).toLocaleString('pt-BR')} ${+n===1?a:b}`;
const limpAlvo=a=>String(a??'').replace(/^1 arquivo\(s\) com /,'1 arquivo com ').replace(/^(\d+) arquivo\(s\) com /,'$1 arquivos com ');
const limpPode=a=>a.Nivel!=='INFO'&&!!a.Acao&&a.Acao!=='manual';
const limpAchados=()=>arr(limpAn&&limpAn.Relatorio&&limpAn.Relatorio.achados).map((a,i)=>({...a,i}));
async function carregarLimp(){
 if(limpBusy)return;limpBusy=true;let r;
 try{r=await (await fetch('/api/limpeza',{cache:'no-store'})).json()}catch(e){r=null}
 limpBusy=false;limpT=Date.now();
 if(!r){if(!limp)limp={Disponivel:false,Motivo:'Sem resposta do Mais Detect.'};if(aba==='limpeza')render();return}
 const rodava=limp&&limp.Rodando,mudou=JSON.stringify(r)!==JSON.stringify(limp);
 limp=r;
 if(rodava&&!r.Rodando){
  const u=r.Ultima||{};
  if(u.Mensagem)limpMsg=`<div class="aviso ${!u.Ok||u.Status==='Critico'?'er':{OK:'ok',Alerta:'al'}[u.Status]||'in'}"><b>${esc(u.Mensagem.replace(' Abra a aba Limpeza para tratar.',''))}</b>${u.Detalhe?`<span class="det" style="white-space:pre-line">${esc(acen(u.Detalhe))}</span>`:''}</div>`;
  if(u.Nome){if(u.Tipo==='varrer'||u.Tipo==='limpar')limpVer='achados';await abrirLimp(u.Nome);return}
 }else if(!limpAn&&!r.Rodando&&!limpPedida&&arr(r.Analises).length){await abrirLimp(r.Analises[0].Nome);return}
 if(aba==='limpeza'&&(mudou||rodava))render();
}
async function abrirLimp(nome){
 limpPedida=nome;let r;
 try{r=await (await fetch('/api/limpeza/analise?nome='+encodeURIComponent(nome),{cache:'no-store'})).json()}catch(e){r={Ok:false,Mensagem:'Não consegui ler a análise: '+e.message}}
 if(r.Ok){limpAn=r;limpSel=new Set(limpAchados().filter(limpPode).map(a=>a.i))}
 else{limpAn=null;if(!limpMsg)limpMsg=`<div class="aviso er"><b>Não foi possível abrir a análise</b><span class="det">${esc(r.Mensagem)}</span></div>`}
 limpQuar=new Set();limpAberto={};limpConf=false;limpRest=false;limpNivel='*';
 if(aba==='limpeza')render();
}
async function pedirLimp(rota,corpo){
 limpOcupado=true;limpMsg='';render();
 const r=await postJson('/api/limpeza/'+rota,corpo||{});limpOcupado=false;
 if(!r.Ok)limpMsg=`<div class="aviso er"><b>Não deu certo</b><span class="det">${esc(r.Mensagem)}</span></div>`;
 else limpConf=false;
 if(r.Ok&&limp&&rota!=='parar')limp.Rodando=true;
 await carregarLimp();render();return r.Ok;
}
function limpTempo(s){s=+s||0;const h=Math.floor(s/3600),m=Math.floor(s/60)%60,p=x=>String(x).padStart(2,'0');return h?`${h}:${p(m)}:${p(s%60)}`:`${p(m)}:${p(s%60)}`}
function viewLimp(C){
 if(!limp){C.innerHTML='<div class="vazio">Carregando...</div>';carregarLimp();return}
 if(limp.Disponivel===false){C.innerHTML=`<div class="aviso er"><b>Limpeza indisponível</b><span class="det">${esc(limp.Motivo)}</span></div>`;return}
 if(Date.now()-limpT>15000&&!limp.Rodando)carregarLimp();
 // Não perde o que está sendo digitado nem a posição do cursor quando o painel se atualiza
 const f=document.activeElement,fid=f&&C.contains(f)?f.id:'',ini=fid&&'selectionStart' in f?f.selectionStart:null;
 let h='';
 if(limp.RedeIsolada&&!limp.Rodando)h+=`<div class="aviso al"><b>A rede desta máquina está desligada pela limpeza</b><span class="det">Religue quando terminar de conferir.</span><div style="margin-top:8px"><button id="lpRede">Religar a rede</button></div></div>`;
 h+=limpMsg;
 h+=limp.Rodando?limpAndamento():limpInicio();
 if(!limp.Rodando&&limpAn)h+=limpResultado();
 C.innerHTML=h;ligarLimp(C);
 if(fid){const n=document.getElementById(fid);if(n){n.focus();if(ini!==null)try{n.setSelectionRange(ini,ini)}catch(e){}}}
}
function limpAndamento(){
 const t=limp.Tipo,v=arr(limp.AoVivo).slice().reverse();
 const nome={varrer:'Varrendo a máquina. Nada é alterado.',limpar:'Limpando. Não desligue a máquina.',recuperar:'Tentando recuperar arquivos',restaurar:'Restaurando itens',rede:'Religando a rede',regras:'Baixando as regras novas'}[t]||'Começando';
 let h=`<div class="box"><div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center"><div style="min-width:0;flex:1 1 320px"><b><span class="dot run" style="display:inline-block;margin-right:8px"></span>${nome}</b><div class="det" style="margin-top:4px">${esc(acen(limp.Fase||'Preparando'))}</div>${limp.Arquivos?`<div class="det">${limpPl(limp.Arquivos,'arquivo lido','arquivos lidos')}${limp.Atual?' · '+esc(limp.Atual):''}</div>`:''}</div><div style="display:flex;gap:12px;align-items:center"><b style="font-size:20px;font-variant-numeric:tabular-nums">${limpTempo(limp.Segundos)}</b>${limp.PodeParar?`<button id="lpParar" ${limp.Parando||limpOcupado?'disabled':''}>${limp.Parando?'Parando...':'Parar'}</button>`:''}</div></div></div>`;
 if(t==='varrer'||t==='limpar')h+=`<h3>Encontrado até agora</h3>`+(v.length?tabela(['Nível','Tipo','Onde','Por quê'],v.map(a=>`<tr><td>${limpTag(a.Nivel)}</td><td>${esc(acen(a.Categoria))}</td><td class="det lp-onde">${esc(limpAlvo(a.Alvo))}</td><td class="det">${esc(acen(a.Motivo))}</td></tr>`)):'<div class="vazio">Nada até agora.</div>');
 return h;
}
function limpInicio(){
 const G=limp.Regras||{},dias=G.Data?Math.floor((Date.now()-new Date(G.Data+'T00:00:00'))/864e5):null,ls=arr(limp.Analises),dis=limpOcupado?'disabled':'';
 const dt=G.Data?G.Data.split('-').reverse().join('/'):'data desconhecida';
 return `<div class="box"><div class="lp-ini"><div><b>Procurar mineradores, ransomware e outros malwares</b><p class="det" style="margin:4px 0 12px">A varredura olha arquivos, processos, memória, tarefas, serviços, registro e WMI. Ela não altera nada: no fim, você escolhe o que limpar.</p>
 <div style="display:flex;gap:16px;flex-wrap:wrap;align-items:center"><label><input type="radio" name="lpOnde" value="tudo" ${limpF.Onde==='tudo'?'checked':''}> Máquina inteira</label><label><input type="radio" name="lpOnde" value="pasta" ${limpF.Onde==='pasta'?'checked':''}> Só uma pasta</label><label><input type="checkbox" id="lpProf" ${limpF.Profunda?'checked':''}> Incluir os componentes do Windows (mais lento)</label></div>
 ${limpF.Onde==='pasta'?campo('lpPasta','Caminho da pasta',limpF.Pasta,'placeholder="D:\\Dados"','520px'):''}
 <div style="margin-top:14px"><button class="pri" id="lpVarrer" ${dis}>${ls.length?'Varrer de novo':'Começar a varredura'}</button></div></div>
 <div class="lp-lado"><label class="det">Análises guardadas<br><select id="lpHist" ${ls.length?'':'disabled'}>${ls.length?ls.map(a=>`<option value="${esc(a.Nome)}" ${limpAn&&limpAn.Nome===a.Nome?'selected':''}>${fmt(a.Data)} · ${a.Limpeza?'Limpeza':'Varredura'} · ${limpPl(a.confirmados,'confirmado','confirmados')}</option>`).join(''):'<option>Nenhuma ainda</option>'}</select></label>
 <div class="det" style="margin-top:12px">Regras de detecção: <b style="color:var(--tx)">${esc(dt)}</b>${dias!==null&&dias>14?` <span style="color:var(--alerta)">(${dias} dias, atualize antes de varrer)</span>`:''}</div>${G.Yara===false?'<div class="det" style="color:var(--alerta)">O arquivo yara64.exe não está na pasta: o antivírus pode ter removido. A varredura roda, mas sem reconhecer as famílias de malware.</div>':''}<button id="lpRegras" style="margin-top:8px" ${dis}>Atualizar regras</button></div></div></div>`;
}
function limpFiltrados(){const q=limpBusca.trim().toLowerCase();return limpAchados().filter(a=>(limpNivel==='*'||a.Nivel===limpNivel)&&(!q||`${a.Categoria} ${a.Alvo} ${acen(a.Motivo)} ${a.Motivo}`.toLowerCase().includes(q)))}
function limpResultado(){
 const R=limpAn.Relatorio,ehL=R.modo==='Limpeza',ach=limpAchados(),n=k=>ach.filter(a=>a.Nivel===k).length;
 const cf=n('CONFIRMADO'),su=n('SUSPEITO'),inf=n('INFO'),cr=+R.criptografados||0,g=arr(limpAn.Guardados),hi=arr(R.historico).filter(Boolean),av=arr(R.avisos).filter(Boolean);
 let h=`<div class="sec-h" style="margin-top:18px"><b>${ehL?'Limpeza':'Varredura'} de ${fmt(R.data)}</b><span>${limpPl(R.arquivosLidos,'arquivo lido','arquivos lidos')}</span><a href="/api/limpeza/relatorio?nome=${encodeURIComponent(limpAn.Nome)}" target="_blank" rel="noopener" style="margin-left:auto">Abrir relatório</a></div>`;
 if(R.incompleto)h+=`<div class="aviso al"><b>Parte da análise não terminou. Não considere a máquina limpa.</b>${av.length?`<span class="det">${av.map(x=>esc(acen(x))).join('<br>')}</span>`:''}</div>`;
 else if(ehL&&+R.restantes)h+=`<div class="aviso er"><b>${limpPl(R.restantes,'item continua','itens continuam')} na máquina</b><span class="det">Reinicie e limpe de novo. Se voltarem, salve os dados e formate.</span></div>`;
 else if(!cf&&!su&&!cr)h+=`<div class="aviso ok"><b>Nada malicioso encontrado</b>${inf?`<span class="det">${limpPl(inf,'item ficou','itens ficaram')} para você conferir.</span>`:''}</div>`;
 if(!R.incompleto&&av.length)h+=`<div class="aviso in"><b>Observações da análise</b><span class="det">${av.map(x=>esc(acen(x))).join('<br>')}</span></div>`;
 if(R.reiniciar)h+='<div class="aviso al"><b>Reinicie a máquina para concluir</b><span class="det">Depois, varra de novo.</span></div>';
 h+=`<div class="cards">${[['Confirmados',cf,cf?'var(--critico)':''],['Suspeitos',su,su?'var(--alerta)':''],['Para conferir',inf,''],['Arquivos criptografados',cr,cr?'var(--critico)':''],['Recuperados',+limpAn.NRecuperados||0,'']].map(([l,v,c])=>`<div class="card"><div class="l">${l}</div><div class="n" ${c?`style="color:${c}"`:''}>${v.toLocaleString('pt-BR')}</div></div>`).join('')}</div>`;
 const vs=[['achados',`Achados (${ach.length})`],['cripto',`Arquivos criptografados (${cr.toLocaleString('pt-BR')})`],['tempo',`Linha do tempo (${hi.length})`],['quar',`Guardados (${g.filter(x=>!x.Restaurado).length})`]];
 h+=`<div class="chips" id="lpVer">${vs.map(([k,t])=>`<button data-v="${k}" class="${limpVer===k?'on':''}">${t}</button>`).join('')}</div>`;
 return h+(limpVer==='cripto'?limpCripto(R,cr):limpVer==='tempo'?limpLinha(hi):limpVer==='quar'?limpGuardados(g,ehL):limpTabela(ehL,ach));
}
function limpTabela(ehL,ach){
 const fs=limpFiltrados(),max=500,vis=fs.slice(0,max),mk=ach.filter(limpPode),ns=limpSel.size;
 let h=`<div class="lp-fer"><div class="chips" id="lpNivel" style="margin:0">${[['*','Todos'],['CONFIRMADO','Confirmados'],['SUSPEITO','Suspeitos'],['INFO','Para conferir']].map(([k,t])=>`<button data-n="${k}" class="${limpNivel===k?'on':''}">${t}</button>`).join('')}</div><input id="lpBusca" type="search" placeholder="Buscar nos achados" aria-label="Buscar nos achados" value="${esc(limpBusca)}">${ehL||!mk.length?'':`<button class="pri" id="lpLimpar" ${ns&&!limpOcupado?'':'disabled'}>Limpar ${limpPl(ns,'selecionado','selecionados')}</button>`}</div>`;
 if(limpConf&&!ehL)h+=limpConfirma(ns,mk.length);
 if(!fs.length)return h+'<div class="vazio">Nada para mostrar.</div>';
 const lin=[];
 vis.forEach(a=>{const p=limpPode(a),ab=limpAberto[a.i],r=a.Resultado&&a.Resultado!=='nao tratado'?acen(a.Resultado):'',ruim=/^(FALHOU|AINDA|precisa de acao)/.test(a.Resultado||'');
  lin.push(`<tr data-i="${a.i}" style="cursor:pointer">${ehL?'':`<td>${p?`<input type="checkbox" id="lps${a.i}" data-s="${a.i}" aria-label="Selecionar" ${limpSel.has(a.i)?'checked':''}>`:''}</td>`}<td>${limpTag(a.Nivel)}</td><td><b>${esc(acen(a.Categoria))}</b></td><td class="det lp-onde">${esc(limpAlvo(a.Alvo))}</td><td class="det">${esc(acen(a.Motivo))}</td>${ehL?`<td class="det" ${ruim?'style="color:var(--critico)"':''}>${esc(r||'-')}</td>`:''}<td class="det">${ab?'▲':'▼'}</td></tr>`);
  if(ab)lin.push(`<tr><td colspan="${6}" style="background:var(--bg)">${limpDetalhe(a)}</td></tr>`)});
 h+=tabela([...(ehL?[]:[`<input type="checkbox" id="lpTodos" aria-label="Selecionar todos" ${mk.length&&ns===mk.length?'checked':''} ${mk.length?'':'disabled'}>`]),'Nível','Tipo','Onde','Por quê',...(ehL?['Resultado']:[]),''],lin);
 if(fs.length>max)h+=`<p class="sub">Mostrando os primeiros ${max} de ${fs.length}. Use a busca para achar os outros.</p>`;
 return h;
}
function limpDetalhe(a){
 const d=a.Detalhes||{},as={SemAssinatura:'Nenhuma',Invalida:'Inválida',Valida:'Válida',Microsoft:'Microsoft',Erro:'Não foi possível verificar'};
 const kb=n=>n>=1048576?(n/1048576).toFixed(1)+' MB':n>=1024?(n/1024).toFixed(1)+' KB':n+' bytes';
 const l=[['Caminho',d.Caminho],['Assinatura digital',as[d.Assinatura]],['Uso durante a varredura',d.Uso],['Conectado a',d.Rede],['Linha de comando',d.Comando],['Iniciado em',d.Iniciado&&fmt(d.Iniciado)],['Tamanho',d.Tamanho!=null?kb(+d.Tamanho):''],['Modificado em',d.Modificado&&fmt(d.Modificado)],['SHA-256',d.Sha256]].filter(x=>x[1]);
 const que={arquivo:'Vai para a quarentena, embaralhado para não executar.',processo:'O programa é encerrado.',regvalor:'O valor do registro é removido ou corrigido, com cópia.',regchave:'A chave do registro é removida, com cópia.',tarefa:'A tarefa agendada é removida, com cópia.',servico:'O serviço é parado e removido, com cópia.',wmi:'A assinatura WMI é removida. Não dá para desfazer pelo painel.',bits:'O download em segundo plano é cancelado.',defexc:'A exclusão do Defender é removida. Não dá para desfazer pelo painel.',hosts:'As linhas que bloqueiam sites de segurança saem do arquivo hosts.',cripto:'Os arquivos vão para a pasta _LimpaMaquina do mesmo disco. Nenhum é apagado.',isolar:'A nota de resgate vai para a pasta _LimpaMaquina do mesmo disco.',reparo:'A defesa do Windows é religada, se houver malware confirmado.',manual:'Precisa de ação manual.'}[a.Acao];
 if(que&&limpAn.Relatorio.modo!=='Limpeza')l.push(['Se limpar',que]);
 return l.length?`<div class="kv">${l.map(([k,v])=>`<div>${k}</div><div style="word-break:break-word">${esc(v)}</div>`).join('')}</div>`:'<div class="det">Sem mais detalhes deste item.</div>';
}
function limpConfirma(ns,tot){
 const o=limpO,semSis=!!(limpAn.Relatorio&&limpPedSem()),ck=(k,t,d)=>`<label class="lp-op"><input type="checkbox" id="lpo${k}" data-o="${k}" ${o[k]?'checked':''}><span>${t}${d?`<span class="det">${d}</span>`:''}</span></label>`;
 return `<div class="box lp-conf"><b>Limpar ${limpPl(ns,'item','itens')}?</b><p class="det" style="margin:4px 0 10px">Programas maliciosos são encerrados e removidos. ${tot-ns?`${limpPl(tot-ns,'item que você desmarcou fica como está','itens que você desmarcou ficam como estão')}. `:''}A limpeza confere tudo de novo antes: se achar algo novo do mesmo tipo, trata também. Depois de começar, ela não pode ser interrompida.</p>
 ${ck('ApagarDeVez','Apagar de vez os confirmados','Sem marcar, tudo fica guardado e pode ser restaurado na aba Guardados.')}
 ${semSis?'':`<label class="lp-op" style="align-items:center"><span>Varredura do Defender no fim: <select id="lpDef">${[['Nao','não fazer'],['Rapido','rápida'],['Completo','completa (pode levar horas)'],['Offline','offline (reinicia a máquina)']].map(([k,t])=>`<option value="${k}" ${o.Defender===k?'selected':''}>${t}</option>`).join('')}</select></span></label>
 ${ck('Reparar','Reparar os arquivos do Windows','DISM e SFC, cerca de 30 minutos.')}
 ${ck('Blindar','Reforçar as defesas','Liga as regras do Defender contra ransomware e desliga o SMB 1. Pode afetar macros do Office e impressoras ou NAS antigos. Não dá para desfazer pelo painel.')}
 ${ck('IsolarRede','Desligar a rede desta máquina durante a limpeza','')}
 ${o.IsolarRede?`<div class="aviso er" style="margin:4px 0 10px"><b>Você perde o acesso remoto</b><span class="det">A rede continua desligada depois da limpeza e só volta por este painel, na frente da máquina.</span><label style="display:block;margin-top:6px"><input type="checkbox" data-o="Entendo" ${o.Entendo?'checked':''}> Estou na frente da máquina</label></div>`:''}`}
 <div style="display:flex;gap:8px;margin-top:10px"><button class="pri" id="lpSim" ${limpOcupado||!ns||(o.IsolarRede&&!o.Entendo&&!semSis)?'disabled':''}>Limpar agora</button><button id="lpNao">Cancelar</button></div></div>`;
}
function limpPedSem(){return !!limpAn.SoPasta}
function limpCripto(R,cr){
 if(!cr)return'<div class="vazio">Nenhum arquivo criptografado encontrado.</div>';
 const fam=arr(R.familias).filter(Boolean).sort((a,b)=>(b.Arquivos+b.Notas)-(a.Arquivos+a.Notas)),l=arr(limpAn.Cripto),rc=arr(limpAn.Recuperados),cp=arr(limpAn.Copias),nr=+limpAn.NRecuperados||0,ehL=R.modo==='Limpeza';
 let h=`<p class="sub">${ehL?`${nr.toLocaleString('pt-BR')} de ${limpPl(cr,'arquivo recuperado','arquivos recuperados')}. Os originais criptografados continuam guardados na pasta _LimpaMaquina de cada disco.`:'Nenhum é apagado. Na limpeza, vão para a pasta _LimpaMaquina do mesmo disco e o Mais Detect tenta recuperar com as chaves e as cópias de sombra que encontrar.'}</p>`;
 fam.slice(0,3).forEach(f=>h+=`<div class="aviso in"><b>Família provável: ${esc(f.Nome)}</b><span class="det">${esc(acen(f.Dica))}</span></div>`);
 if(ehL&&nr<cr)h+=`<div class="box"><b>Conseguiu a chave ou um decriptador?</b><p class="det" style="margin:4px 0 6px">Procure o decriptador da família em <a href="https://www.nomoreransom.org/pt/decryption-tools.html" target="_blank" rel="noopener">No More Ransom</a>. Ele é usado só em cópias dos arquivos.</p>${campo('lpChave','Chave, senha ou caminho do arquivo da chave',limpR.Chave,'autocomplete="off"','520px')}${limp.Servico?'':campo('lpDec','Decriptador (caminho completo do .exe)',limpR.Decriptador,'','520px')}<button class="pri" id="lpRec" ${limpOcupado?'disabled':''} style="margin-top:6px">Tentar recuperar</button></div>`;
 if(rc.length)h+=`<h3>Recuperados</h3>`+tabela(['Arquivo','Como'],rc.map(x=>`<tr><td>${esc(x.Arquivo)}</td><td class="det">${esc(acen(x.Metodo))}</td></tr>`));
 if(cp.length)h+=`<h3>Cópias com o mesmo nome em outras pastas</h3><p class="sub">Podem ser outra versão do arquivo, então nada foi copiado.</p>`+tabela(['Arquivo perdido','Cópia encontrada','Modificada em'],cp.map(x=>`<tr><td>${esc(x.Perdido)}</td><td>${esc(x.Copia)}</td><td class="nw">${fmt(x.Modificada)}</td></tr>`));
 h+=`<h3>Arquivos criptografados</h3>`+tabela(['Arquivo','Extensão','Situação'],l.map(x=>`<tr><td class="det">${esc(x.Caminho)}</td><td class="nw">${esc(x.Ext)}</td><td class="nw">${x.Recuperado?tag('OK').replace('>OK<','>Recuperado<'):x.Isolado?'Guardado':'No lugar'}</td></tr>`));
 if(cr>l.length)h+=`<p class="sub">Mostrando ${l.length} de ${cr.toLocaleString('pt-BR')}. A lista completa está em ${esc(limp.PastaDados)}\\${esc(limpAn.Nome)}\\arquivos-criptografados.csv.</p>`;
 return h;
}
function limpLinha(hi){return hi.length?'<p class="sub">Montada com os registros do Windows dos últimos 30 dias.</p>'+tabela(['Quando','O que aconteceu','Detalhe'],hi.slice(-300).reverse().map(x=>`<tr><td class="nw">${fmt(x.data)}</td><td><b>${esc(acen(x.evento))}</b></td><td class="det">${esc(x.detalhe)}</td></tr>`)):'<div class="vazio">Os registros do Windows não mostraram eventos ligados a um ataque.</div>'}
function limpGuardados(g,ehL){
 if(!g.length)return`<div class="vazio">${ehL?'Esta limpeza não guardou itens.':'Esta análise foi só uma varredura: nada foi removido.'}</div>`;
 const nt={arquivo:'Arquivo',registro:'Registro',servico:'Serviço',tarefa:'Tarefa'},n=limpQuar.size;
 return`<div class="lp-fer"><p class="sub" style="margin:0;flex:1">Itens removidos que podem voltar ao lugar. Os arquivos ficam embaralhados e não executam.</p><button id="lpRest" ${n&&!limpOcupado?'':'disabled'}>Restaurar ${limpPl(n,'selecionado','selecionados')}</button></div>${limpRest&&n?`<div class="aviso al"><b>Restaurar ${limpPl(n,'item','itens')}?</b><span class="det">Se algum for malware de verdade, ele volta para a máquina.</span><div style="display:flex;gap:8px;margin-top:8px"><button class="pri" id="lpRestSim">Restaurar</button><button id="lpRestNao">Cancelar</button></div></div>`:''}`+tabela(['','Tipo','Onde','Por quê','Quando','Situação'],g.map(x=>`<tr><td>${x.Restaurado?'':`<input type="checkbox" id="lpq${x.N}" data-q="${x.N}" aria-label="Selecionar" ${limpQuar.has(x.N)?'checked':''}>`}</td><td>${nt[x.Tipo]||esc(x.Tipo)}</td><td class="det lp-onde">${esc(x.Onde)}</td><td class="det">${esc(acen(x.Motivo))}</td><td class="nw">${fmt(x.Hora)}</td><td class="nw">${x.Restaurado?'Restaurado':'Guardado'}</td></tr>`));
}
function ligarLimp(C){
 const on=(id,ev,f)=>{const e=document.getElementById(id);if(e)e[ev]=()=>f(e)};
 C.querySelectorAll('input[name=lpOnde]').forEach(r=>r.onchange=()=>{limpF.Onde=r.value;render()});
 on('lpPasta','oninput',e=>limpF.Pasta=e.value);on('lpProf','onchange',e=>limpF.Profunda=e.checked);
 on('lpVarrer','onclick',()=>{if(limpF.Onde==='pasta'&&!limpF.Pasta.trim()){limpMsg='<div class="aviso al"><b>Escreva o caminho da pasta</b></div>';render();return}pedirLimp('iniciar',{Pasta:limpF.Onde==='pasta'?limpF.Pasta:'',Profunda:limpF.Profunda})});
 on('lpParar','onclick',()=>pedirLimp('parar'));on('lpRegras','onclick',()=>pedirLimp('regras'));on('lpRede','onclick',()=>pedirLimp('rede'));
 on('lpHist','onchange',e=>{limpMsg='';abrirLimp(e.value)});
 C.querySelectorAll('#lpVer button').forEach(b=>b.onclick=()=>{limpVer=b.dataset.v;render()});
 C.querySelectorAll('#lpNivel button').forEach(b=>b.onclick=()=>{limpNivel=b.dataset.n;render()});
 on('lpBusca','oninput',e=>{limpBusca=e.value;render()});
 C.querySelectorAll('tr[data-i]').forEach(t=>t.onclick=e=>{if(e.target.tagName==='INPUT')return;const i=t.dataset.i;limpAberto[i]=!limpAberto[i];render()});
 C.querySelectorAll('input[data-s]').forEach(b=>b.onchange=()=>{const i=+b.dataset.s;b.checked?limpSel.add(i):limpSel.delete(i);render()});
 on('lpTodos','onchange',e=>{limpSel=new Set(e.checked?limpAchados().filter(limpPode).map(a=>a.i):[]);render()});
 on('lpLimpar','onclick',()=>{limpConf=true;render()});on('lpNao','onclick',()=>{limpConf=false;render()});
 C.querySelectorAll('input[data-o]').forEach(b=>b.onchange=()=>{limpO[b.dataset.o]=b.checked;if(b.dataset.o==='IsolarRede')limpO.Entendo=false;render()});
 on('lpDef','onchange',e=>limpO.Defender=e.value);
 on('lpSim','onclick',()=>pedirLimp('limpar',{Nome:limpAn.Nome,Selecionados:[...limpSel],ApagarDeVez:limpO.ApagarDeVez,Defender:limpO.Defender,Reparar:limpO.Reparar,Blindar:limpO.Blindar,IsolarRede:limpO.IsolarRede}).then(ok=>{if(ok)limpO={ApagarDeVez:false,Defender:'Nao',Reparar:false,Blindar:false,IsolarRede:false,Entendo:false}}));
 C.querySelectorAll('input[data-q]').forEach(b=>b.onchange=()=>{const i=+b.dataset.q;b.checked?limpQuar.add(i):limpQuar.delete(i);render()});
 on('lpRest','onclick',()=>{limpRest=true;render()});on('lpRestNao','onclick',()=>{limpRest=false;render()});on('lpRestSim','onclick',()=>{limpRest=false;pedirLimp('restaurar',{Nome:limpAn.Nome,Itens:[...limpQuar]})});
 on('lpChave','oninput',e=>limpR.Chave=e.value);on('lpDec','oninput',e=>limpR.Decriptador=e.value);
 on('lpRec','onclick',()=>pedirLimp('recuperar',{Nome:limpAn.Nome,Chave:limpR.Chave,Decriptador:limpR.Decriptador}).then(ok=>{if(ok)limpR={Chave:'',Decriptador:''}}));
}

// ---------- Alertas na hora: e-mail, Telegram e WhatsApp
let alr=null,alrMsg='',alrTeste=null,alrOcupado=false,alrSujo=false,alrDig={};
async function carregarAlr(){
 try{alr=await (await fetch('/api/alertas',{cache:'no-store'})).json()}catch(e){alr={Erro:'Sem resposta do Mais Detect: '+e.message}}
 alrSujo=false;if(aba==='alertas')render();
}
const TIPOS_AL=[['ForcaBruta','Força bruta (muitas senhas erradas)'],['Administrador','Novo administrador criado'],['Defender','Defender desligado ou ameaça detectada'],['Ransomware','Suspeita de ransomware (proteção automática)'],['Mineracao','Mineração de criptomoeda (proteção automática)'],['Recursos','CPU ou memória no limite (máquina com pouco recurso)'],['Regras','Regras de ataque: senha, execução remota, pivô, roubo de senhas (aba Regras)'],['Criticos','Qualquer outro problema crítico novo'],['Alertas','Também problemas de nível Alerta (mais mensagens)']];
function campo(id,rot,val,extra,larg){return`<label style="display:block;margin:6px 0">${rot}<br><input id="${id}" value="${esc(val??'')}" ${extra||''} style="width:100%;max-width:${larg||'420px'};padding:7px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit"></label>`}
function numAl(id,v,min,max){return`<input id="${id}" type="number" min="${min}" max="${max}" value="${esc(v)}" style="width:64px;padding:5px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit">`}
function segredo(id,rot,salvo){return campo(id,rot+(salvo?' <span class="det">(salvo; deixe em branco para manter)</span>':''),'',`type="password" autocomplete="new-password" placeholder="${salvo?'••••••••':''}"`)}
function viewAlertas(C){
 if(alrSujo&&document.getElementById('aSalvar'))return; // não apaga o que está sendo digitado
 if(!alr){C.innerHTML='<div class="vazio">Carregando...</div>';carregarAlr();return}
 if(alr.Erro){C.innerHTML=`<div class="aviso er"><b>Não consegui ler a configuração</b><span class="det">${esc(alr.Erro)}</span></div>`;return}
 const c=alr.Config,s=alr.Salvos||{};
 let h=`<p class="sub">Avisa você na hora quando algo grave acontece nesta máquina. Junta tudo o que aconteceu em cada verificação numa mensagem só e não repete o mesmo aviso dentro do intervalo escolhido. Cada máquina guarda a própria configuração, então dá para usar contatos diferentes para cada cliente.</p>`;
 if(alr.Ultimo)h+=`<div class="aviso in"><b>Último envio</b><span class="det">${esc(alr.Ultimo)}</span></div>`;
 h+=`<div class="box"><label style="display:flex;gap:8px;align-items:center;font-weight:600"><input type="checkbox" id="aAtivo" ${c.Ativo?'checked':''}> Enviar alertas desta máquina (${esc(alr.Cliente)} · ${esc(alr.Maquina)})</label>
  <div style="margin-top:10px;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(330px,100%),1fr));gap:0 24px">${TIPOS_AL.map(([k,n])=>`<label style="display:flex;gap:8px;align-items:center;margin:4px 0"><input type="checkbox" data-tipo="${k}" ${c.Tipos[k]?'checked':''}> ${n}</label>`).join('')}</div>
  <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:8px">Avisar quando a CPU passar de ${numAl('rCpu',c.Recursos.Cpu,50,99)}% ou a memória de ${numAl('rRam',c.Recursos.Ram,50,99)}%, na média de ${numAl('rMin',c.Recursos.Minutos,2,60)} minutos</div>
  <label style="display:block;margin-top:8px">Não repetir o mesmo aviso por <select id="aSil" style="padding:5px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit">${[15,30,60,180,720,1440].map(v=>`<option value="${v}" ${+c.SilencioMinutos===v?'selected':''}>${v<60?v+' min':v/60+' h'}</option>`).join('')}</select></label></div>`;
 h+=`<div class="box"><label style="display:flex;gap:8px;align-items:center;font-weight:600"><input type="checkbox" id="eAtivo" ${c.Email.Ativo?'checked':''}> E-mail</label>
  ${campo('eServ','Servidor SMTP (ex.: smtp.gmail.com, smtp.office365.com)',c.Email.Servidor)}${campo('ePorta','Porta (587 com STARTTLS; a porta 465 não é suportada)',c.Email.Porta,'type="number" min="1" max="65535"','120px')}
  <label style="display:flex;gap:8px;align-items:center;margin:6px 0"><input type="checkbox" id="eSsl" ${c.Email.Ssl?'checked':''}> Usar criptografia (STARTTLS)</label>
  ${campo('eUser','Usuário',c.Email.Usuario,'autocomplete="off"')}${segredo('eSenha','Senha (no Gmail e no Microsoft 365, use uma senha de app)',s['Email.Senha'])}${campo('eDe','Remetente (vazio = o usuário)',c.Email.De)}${campo('ePara','Destinatários, separados por vírgula',c.Email.Para)}</div>`;
 h+=`<div class="box"><label style="display:flex;gap:8px;align-items:center;font-weight:600"><input type="checkbox" id="tAtivo" ${c.Telegram.Ativo?'checked':''}> Telegram</label>
  <p class="det">Crie um bot com o @BotFather e copie o token. Mande uma mensagem para o bot (ou adicione-o ao grupo) e pegue o chat ID, por exemplo com o @userinfobot.</p>
  ${segredo('tToken','Token do bot',s['Telegram.Token'])}${campo('tChat','Chat ID (número, ou @canal)',c.Telegram.ChatId)}</div>`;
 const wh=c.WhatsApp.Modo==='webhook';
 h+=`<div class="box"><label style="display:flex;gap:8px;align-items:center;font-weight:600"><input type="checkbox" id="wAtivo" ${c.WhatsApp.Ativo?'checked':''}> WhatsApp</label>
  <label style="display:block;margin:6px 0">Como enviar<br><select id="wModo" style="padding:6px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--tx);font:inherit"><option value="callmebot" ${wh?'':'selected'}>CallMeBot (gratuito, só para o seu próprio número)</option><option value="webhook" ${wh?'selected':''}>Meu serviço de WhatsApp (URL que recebe um POST)</option></select></label>
  <div id="wCmb" style="display:${wh?'none':'block'}"><p class="det">No callmebot.com, siga o passo a passo para liberar o seu número e receber a apikey. O WhatsApp não tem API oficial gratuita; para mandar a vários números, use um serviço pago (Z-API, Twilio, etc.) na outra opção.</p>${campo('wFone','Telefone com DDI e DDD (ex.: +5511999998888)',c.WhatsApp.Telefone)}${segredo('wKey','apikey do CallMeBot',s['WhatsApp.ApiKey'])}</div>
  <div id="wHook" style="display:${wh?'block':'none'}"><p class="det">O Mais Detect faz um POST com JSON {"phone": telefone, "message": texto} nessa URL.</p>${segredo('wUrl','URL (https://)',s['WhatsApp.Url'])}${campo('wFone2','Telefone de destino (opcional, vai no campo phone)',c.WhatsApp.Telefone)}</div></div>`;
 h+=`<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="pri" id="aSalvar" ${alrOcupado?'disabled':''}>Salvar</button><button id="aTestar" ${alrOcupado?'disabled':''}>Enviar mensagem de teste</button></div>`;
 if(alrMsg)h+=`<div class="aviso ${alrMsg.ok?'ok':'er'}" style="margin-top:12px"><b>${esc(alrMsg.t)}</b></div>`;
 if(alrTeste)h+=`<div style="margin-top:12px">`+tabela(['Canal','Resultado'],arr(alrTeste).map(r=>`<tr><td>${esc(r.Canal==='Email'?'E-mail':r.Canal)}</td><td>${r.Ok?tag('OK')+' Enviado':tag('Erro')+' <span class="det">'+esc(r.Mensagem)+'</span>'}</td></tr>`))+`</div>`;
 h+='<p class="sub" style="margin-top:14px">Senhas, tokens e chaves ficam cifrados nesta máquina e só administradores leem o arquivo. Para o teste, os dados do formulário são usados mesmo antes de salvar.</p>';
 C.innerHTML=h;
 const g=id=>document.getElementById(id);
 g('wModo').onchange=()=>{const w=g('wModo').value==='webhook';g('wCmb').style.display=w?'none':'block';g('wHook').style.display=w?'block':'none'};
 for(const k in alrDig){if(g(k)&&alrDig[k])g(k).value=alrDig[k]}
 C.querySelectorAll('input,select').forEach(el=>{el.addEventListener('change',()=>{alrSujo=true});el.addEventListener('input',()=>{alrSujo=true})});
 g('aSalvar').onclick=()=>enviarAlr('/api/alertas/salvar');
 g('aTestar').onclick=()=>enviarAlr('/api/alertas/testar');
}
function lerAlr(){
 const g=id=>document.getElementById(id),tipos={};
 document.querySelectorAll('[data-tipo]').forEach(x=>tipos[x.dataset.tipo]=x.checked);
 const wh=g('wModo').value==='webhook';
 return{Ativo:g('aAtivo').checked,SilencioMinutos:+g('aSil').value,Tipos:tipos,Recursos:{Cpu:+g('rCpu').value,Ram:+g('rRam').value,Minutos:+g('rMin').value},
  Email:{Ativo:g('eAtivo').checked,Servidor:g('eServ').value.trim(),Porta:+g('ePorta').value||587,Ssl:g('eSsl').checked,Usuario:g('eUser').value.trim(),Senha:g('eSenha').value,De:g('eDe').value.trim(),Para:g('ePara').value.trim()},
  Telegram:{Ativo:g('tAtivo').checked,Token:g('tToken').value.trim(),ChatId:g('tChat').value.trim()},
  WhatsApp:{Ativo:g('wAtivo').checked,Modo:wh?'webhook':'callmebot',Telefone:(wh?g('wFone2'):g('wFone')).value.trim(),ApiKey:g('wKey').value.trim(),Url:g('wUrl').value.trim()}};
}
async function enviarAlr(url){
 const corpo=lerAlr(),testar=url.endsWith('testar');
 alrDig={eSenha:corpo.Email.Senha,tToken:corpo.Telegram.Token,wKey:corpo.WhatsApp.ApiKey,wUrl:corpo.WhatsApp.Url};alrSujo=false;
 alrOcupado=true;alrMsg={ok:true,t:testar?'Enviando mensagem de teste...':'Salvando...'};alrTeste=null;
 // mantém o que foi digitado enquanto espera
 alr.Config=Object.assign({},alr.Config,{Ativo:corpo.Ativo,SilencioMinutos:corpo.SilencioMinutos,Tipos:corpo.Tipos,Recursos:corpo.Recursos,Email:Object.assign({},corpo.Email,{Senha:''}),Telegram:Object.assign({},corpo.Telegram,{Token:''}),WhatsApp:Object.assign({},corpo.WhatsApp,{ApiKey:'',Url:''})});
 render();
 const r=await postJson(url,corpo);
 alrOcupado=false;
 if(testar){
  if(r.Ok){alrTeste=arr(r.Resultados);const falhas=alrTeste.filter(x=>!x.Ok).length;alrMsg={ok:!falhas,t:falhas?`${falhas} canal(is) falharam. Veja abaixo.`:'Mensagem de teste enviada. Confira se chegou.'}}
  else alrMsg={ok:false,t:r.Mensagem||'Falha no teste.'};
  render();
 }else{
  alrMsg={ok:!!r.Ok,t:r.Mensagem||(r.Ok?'Salvo.':'Falha ao salvar.')};
  if(r.Ok){alrDig={};const m=alrMsg;await carregarAlr();alrMsg=m;render()}else render();
 }
}

function exportarPdf(){
 if(!E||!E.Relatorio)return;
 const R=E.Relatorio,I=R.Inventario||{},S=I.Sistema||{};
 const ach=arr(R.Achados).slice().sort((a,b)=>(ordem[a.Status]-ordem[b.Status])||a.Categoria.localeCompare(b.Categoria));
 const up=infoUpdates(R),d=arr(I.SoftwaresDesatualizados),ev=arr(E.Eventos).slice(-30).reverse();
 const t=(cab,l)=>l.length?`<table><thead><tr>${cab.map(c=>`<th>${c}</th>`).join('')}</tr></thead><tbody>${l.join('')}</tbody></table>`:'<p class="det">Nada a relatar.</p>';
 let h=`<div class="cab"><img src="${$('.marca img').src}" alt="Mais Dados"><div class="t"><div class="empresa">Mais Dados · Mais Detect</div><h1>Relatório de segurança da máquina</h1><div class="meta">Cliente <b>${esc(R.Cliente)}</b> · Máquina <b>${esc(R.Maquina)}</b> · ${esc(S.SO||'')} ${esc(S.Versao||'')}<br>Verificação de ${fmt(R.DataColeta)} · Emitido em ${new Date().toLocaleString('pt-BR')}</div></div><div class="nota"><span>Pontuação</span><b>${R.Pontuacao}</b><i>de 100</i></div></div>
 <div class="resumo"><div style="--k:var(--critico)">Críticos<b>${R.Resumo.Critico}</b></div><div style="--k:var(--alerta)">Alertas<b>${R.Resumo.Alerta}</b></div><div style="--k:var(--info)">Informativos<b>${R.Resumo.Info}</b></div><div style="--k:var(--ok)">OK<b>${R.Resumo.OK}</b></div><div style="--k:${corScore(R.Pontuacao)}">Situação<b style="font-size:12pt;padding-top:5px">${R.Pontuacao>=80?'Boa':R.Pontuacao>=50?'Atenção':'Crítica'}</b></div></div>
 <h2>Achados</h2>`+t(['Status','Categoria','Achado','Recomendação'],ach.map(a=>`<tr><td>${tag(a.Status)}</td><td>${esc(a.Categoria)}</td><td><b>${esc(a.Item)}</b><div class="det">${esc(a.Detalhe)}</div></td><td class="det">${esc(a.Recomendacao)}</td></tr>`))+
 (arr(R.Ignorados).length?`<h2>Ignorados nesta máquina</h2>`+t(['Achado','Motivo','Desde'],arr(R.Ignorados).map(a=>`<tr><td><b>${esc(a.Item)}</b><div class="det">${esc(a.Categoria)}</div></td><td class="det">${esc(a.Motivo)}</td><td>${fmt(a.Em)}</td></tr>`)):'')+
 `<h2>Atualizações do Windows</h2><p><b>${up.t}.</b> <span class="det">${up.d}</span></p>`+
 (arr(I.AtualizacoesPendentes).length?t(['Atualização','Severidade','KB'],arr(I.AtualizacoesPendentes).map(u=>`<tr><td>${esc(u.Titulo)}</td><td>${esc(u.Severidade)}</td><td>${esc(u.KB)}</td></tr>`)):'')+
 `<h2>Softwares desatualizados (${d.length})</h2>`+t(['Programa','Versão','Disponível'],d.map(s=>`<tr><td>${esc(s.Nome)}</td><td>${esc(s.Versao)}</td><td>${esc(s.Disponivel)}</td></tr>`))+
 `<h2>Portas escutando na rede</h2>`+t(['Protocolo','Porta','Endereço','Processo'],arr(I.Portas).map(p=>`<tr><td>${esc(p.Protocolo)}</td><td>${esc(p.Porta)}</td><td>${esc(p.Endereco)}</td><td>${esc(p.Processo)}</td></tr>`))+
 (()=>{const H=I.Hardware,dk=arr(I.Discos);let x=`<h2>Inventário</h2>`;if(H)x+=`<p>${esc(H.Fabricante)} ${esc(H.Modelo)} · série <b>${esc(H.NumeroSerie||'-')}</b> · ${esc(H.Tipo)} · ${esc(H.Processador)} · ${esc(H.MemoriaGB)} GB de memória · TPM: ${esc(H.TPM)}</p>`;return x+t(['Unidade','Livre','Tamanho'],dk.map(d=>`<tr><td>${esc(d.Unidade)}</td><td>${esc(d.LivreGB)} GB (${esc(d.PctLivre)}%)</td><td>${esc(d.TamanhoGB)} GB</td></tr>`))})()+
 `<h2>Eventos recentes</h2>`+t(['Quando','Status','Tipo','Detalhe'],ev.map(e=>`<tr><td>${fmt(e.Data)}</td><td>${tag(e.Status)}</td><td>${esc(e.Tipo)}</td><td class="det">${esc(e.Mensagem)}</td></tr>`));
 if(corr&&corr.Disponivel)h+=`<h2>Correções aplicadas</h2>`+t(['Quando','Ação','Por'],arr(corr.Acoes).map(a=>`<tr><td>${fmt(a.CriadoEm)}</td><td>${esc(a.Alvo)}</td><td>${esc(a.Usuario)}</td></tr>`));
 h+=`<div class="rod"><span>Pontuação = 100 − 10 por crítico (até 50) − 2 por alerta (até 40)</span><span><b>Mais Detect</b> v${esc(R.Agente)} · Mais Dados</span></div>`;
 $('#impressao').innerHTML=h;
 const tit=document.title,dt=new Date();
 document.title=`MaisDetect_${R.Cliente}_${R.Maquina}_${dt.getFullYear()}-${String(dt.getMonth()+1).padStart(2,'0')}-${String(dt.getDate()).padStart(2,'0')}`.replace(/[^\w.-]+/g,'-');
 window.print();
 setTimeout(()=>{document.title=tit},1000);
}

const bar=(n,v,txt,k)=>`<div class="barra-m"><div><span>${n}</span><b>${txt}</b></div><i><s style="width:${Math.max(0,Math.min(100,v))}%;background:${k}"></s></i></div>`;
const corRec=(v,lim,alta)=>alta?'var(--gcr)':v>=lim?'var(--gal)':'var(--gin)';
// CPU e memória ao vivo (o vigia mede a cada 30 s)
function barrasRecursos(){const e=document.getElementById('barRec'),q=st&&st.Recursos;if(!e||!q)return;
 e.innerHTML=bar('CPU em uso',q.Cpu,q.Cpu+'%',corRec(q.Cpu,q.LimiteCpu,q.CpuAlta))+bar('Memória em uso',q.Ram,q.Ram+'%',corRec(q.Ram,q.LimiteRam,q.RamAlta))}
function viewRecursos(q){if(!q)return'';
 const ln=(n,a,m,x,t,alta,desde)=>`<tr><td><b>${n}</b></td><td class="nw">${a}%</td><td class="nw">${m}%</td><td class="nw">${x}%</td><td class="nw">${t} min</td><td>${alta?tag('Alerta')+' <span class="det">desde '+fmt(desde)+'</span>':tag('OK')}</td></tr>`;
 return`<h3>CPU e memória</h3><p class="sub">Resumo ${q.Horas>=23?'das últimas 24 h':'desde que o monitor ligou'}. Muitos minutos no limite indicam máquina com pouco recurso. Limites: CPU ${q.LimiteCpu}% e memória ${q.LimiteRam}%, na média de ${q.Minutos} min (mude na aba Alertas).</p>`+tabela(['Recurso','Agora','Média','Pico','Tempo no limite','Situação'],[ln('CPU',q.Cpu,q.CpuMedia,q.CpuMax,q.CpuMinLimite,q.CpuAlta,q.CpuDesde),ln('Memória',q.Ram,q.RamMedia,q.RamMax,q.RamMinLimite,q.RamAlta,q.RamDesde)])}

const curta=d=>{const x=new Date(d);return isNaN(x)?'':x.toDateString()===new Date().toDateString()?x.toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'}):x.toLocaleDateString('pt-BR',{day:'2-digit',month:'2-digit'})};
const encurta=(s,m)=>{s=String(s||'');if(s.length<=m)return s;const k=s.lastIndexOf(' ',m-1);return s.slice(0,k>m/2?k:m-1).replace(/[ ,.;]+$/,'')+'…'};
const IC_AV='M12 3L2 20h20zM12 10v4M12 17v.5',IC_SINO='M6 16v-5a6 6 0 0112 0v5l2 2H4zM10 21h4',IC_INFO='M12 3a9 9 0 100 18 9 9 0 000-18zM12 11v5M12 7.5v.5';
function painelGeral(R,S,ev,ev24){
 const ach=arr(R.Achados),qt=s=>ach.filter(a=>a.Status===s).length,cr=R.Resumo.Critico,al=R.Resumo.Alerta,sc=R.Pontuacao,I=R.Inventario||{};
 const nv=cr?['Critico','Crítica']:(al||sc<80)?['Alerta','Atenção']:['OK','Protegida'],evc=ev24.filter(e=>e.Status==='Critico').length;
 const h7=arr(E.Historico).filter(x=>new Date(x.Data)>Date.now()-6048e5),antes=h7.length>1&&h7[0].Pontuacao!==sc?`era ${h7[0].Pontuacao} em ${new Date(h7[0].Data).toLocaleDateString('pt-BR',{day:'2-digit',month:'2-digit'})}`:qt('OK')+' em ordem';
 const quando='Última verificação '+fmt(R.DataColeta)+(R.UltimaCompleta?' · completa '+fmt(R.UltimaCompleta):'');
 const k=(ic,c,t,v,s)=>`<div class="card"><div class="l"><span class="ki ${c}">${icone(ic)}</span>${t}</div><div class="n">${v}</div><div class="ks">${s}</div></div>`;
 const ac=$('#acoes');if($('#postura').contains(ac))$('.cabp').appendChild(ac);
 $('#postura').innerHTML=`<div class="pn"><div class="pcab"><b>Postura de segurança</b><span class="tag ${nv[0]}">${nv[1]}</span><span class="quando" title="${quando}">${quando}</span><span id="posAc"></span></div><div class="cards">${k('M12 3a9 9 0 100 18 9 9 0 000-18zM12 8a4 4 0 100 8 4 4 0 000-8z','','Pontuação',esc(sc),(sc>=80?'Boa':sc>=50?'Regular':'Ruim')+' · '+antes)}${k(IC_AV,'Critico','Críticos',cr,cr?'pedem ação imediata':'nenhum item crítico')}${k(IC_SINO,'Alerta','Alertas',al,`${pl(qt('Info'),'informativo','informativos')} · ${qt('Erro')} sem leitura`)}${k(ICP.eventos,'','Eventos 24 h',ev24.length,`${pl(evc,'crítico','críticos')} · ${ev.length} no histórico`)}</div></div>`;
 // Achados por situação
 const ps=[['Críticos',qt('Critico'),'gcr'],['Alertas',qt('Alerta'),'gal'],['Informativos',qt('Info'),'gin'],['Em ordem',qt('OK'),'gok'],['Sem leitura',qt('Erro'),'ger']].filter(x=>x[1]||x[2]!=='ger'),tot=ach.length,ch=ps.filter(x=>x[1]);let ini=0,arcos='';
 if(ch.length<2)arcos=`<circle cx="90" cy="90" r="75" fill="none" stroke="var(--${ch.length?ch[0][2]:'trk'})" stroke-width="15"/>`;
 else ch.forEach(x=>{const f=2*Math.PI*x[1]/tot,g=Math.min(.03,f/4),P=a=>`${(90+75*Math.sin(a)).toFixed(2)} ${(90-75*Math.cos(a)).toFixed(2)}`;arcos+=`<path d="M${P(ini+g)}A75 75 0 ${f-2*g>Math.PI?1:0} 1 ${P(ini+f-g)}" fill="none" stroke="var(--${x[2]})" stroke-width="15"/>`;ini+=f});
 const pd=cr?['er',pl(cr,'item crítico','itens críticos'),'Corrigir']:al?['al',pl(al,'alerta para revisar','alertas para revisar'),'Ver']:['ok','Nada para corrigir',''];
 $('#situacao').innerHTML=`<div style="flex:1;display:flex;padding:12px 0"><svg class="rosca" viewBox="0 0 180 180" role="img" aria-label="${ps.map(x=>x[0]+' '+x[1]).join(', ')}">${arcos}<text x="90" y="83" fill="var(--mut)" font-size="12.5">Itens verificados</text><text x="90" y="112" fill="var(--tx)" font-size="27" font-weight="600">${tot}</text></svg></div><div class="leg">${ps.map(x=>`<i style="background:var(--${x[2]})"></i><span>${x[0]}</span><b>${x[1]}</b><span class="pc">${Math.round(100*x[1]/Math.max(1,tot))}%</span>`).join('')}</div><div class="pede ${pd[0]}">${icone(cr||al?IC_AV:ICP.protecao)}${pd[1]}${pd[2]&&!(cr&&MODO_ANALISE)?`<button class="lnk" id="sitIr">${pd[2]}</button>`:''}</div>`;
 if($('#sitIr'))$('#sitIr').onclick=()=>{if(cr)ir('correcoes');else{filtro='Alerta';render()}};
 // Saúde da máquina
 const dk=arr(I.Discos),c=dk.find(d=>/^C/i.test(d.Unidade))||dk[0],okp=Math.round(100*qt('OK')/Math.max(1,tot));
 let up='';if(S.UltimoBoot){const h=(Date.now()-new Date(S.UltimoBoot))/36e5;if(h>0)up='Ligada há '+(h<48?h.toFixed(1).replace('.',',')+' h':Math.floor(h/24)+' dias')}
 const us=c?Math.round((100-c.PctLivre)*10)/10:0;
 $('#saude').innerHTML=`<div id="barRec"></div>${c?bar('Disco '+esc(c.Unidade)+' em uso',us,String(us).replace('.',',')+'%',c.PctLivre<10?'var(--gcr)':c.PctLivre<20?'var(--gal)':'var(--gin)'):''}${bar('Itens em ordem',okp,okp+'%','var(--gok)')}<div class="det">${[up,S.MemoriaGB!=null?S.MemoriaGB+' GB de memória':'',S.Dominio?'Domínio '+S.Dominio:'',S.Modelo].filter(Boolean).map(esc).join(' · ')}</div>`;
 barrasRecursos();
 // Últimos eventos
 $('#ultEv').innerHTML=ev.length?`<div class="evs">${ev.slice(-4).reverse().map(e=>`<div class="f"><span class="ki ${esc(e.Status)}">${icone(/Critico|Erro/.test(e.Status)?IC_AV:e.Status==='Alerta'?IC_SINO:e.Status==='OK'?ICP.protecao:IC_INFO)}</span></div><div class="t" title="${esc(e.Mensagem)}"><b>${esc(e.Tipo)}</b><span>${esc(encurta(e.Mensagem,58))}</span></div><span class="h" title="${fmt(e.Data)}">${curta(e.Data)}</span>`).join('')}</div>`:'<div class="det" style="padding:11px 13px">Nenhum evento registrado ainda.</div>';
 painelIps();
}
function painelIps(){
 if(MODO_ANALISE){$('#pnIps').style.display='none';return}
 const S=prot&&prot.Status,l=arr(S&&S.Bloqueios);
 $('#ipsT').textContent='IPs bloqueados'+(l.length>3?` (${l.length})`:'');$('#ipsV').textContent=l.length?'Ver todos':'Ver proteção';
 $('#ipsBl').innerHTML=l.length?l.slice(-3).reverse().map(b=>`<div class="ipl"><div title="${esc(b.Motivo||'')}"><b>${esc(b.Ip)}</b><span>${esc(b.Motivo||'Bloqueado')}</span></div><span title="${fmt(b.CriadoEm)}">${curta(b.CriadoEm)}</span></div>`).join(''):`<div class="det" style="padding:11px 13px">${!prot?'Consultando a proteção...':!S?'Não consegui consultar a proteção.':!S.Instalada?'A proteção não está instalada nesta máquina.':'Nenhum IP bloqueado agora.'}</div>`;
}
document.querySelectorAll('#gPer button').forEach(b=>b.onclick=()=>{gPer=+b.dataset.p;document.querySelectorAll('#gPer button').forEach(x=>x.classList.toggle('on',x===b));redesenha()});
window.addEventListener('resize',()=>{clearTimeout(window._rz);window._rz=setTimeout(redesenha,150)});
function grafico(h){
 const g=$('#grafico'),todos=arr(h).length;h=arr(h).filter(d=>!isNaN(new Date(d.Data)));
 if(gPer){const lim=Date.now()-gPer*36e5;h=h.filter(d=>new Date(d.Data)>=lim)}
 h=h.slice(-300);const v=h.map(d=>+d.Pontuacao),nm=x=>h.length?x:'-';
 g.innerHTML=`<div class="mini3"><div><span>Agora</span><b>${nm(v[v.length-1])}</b></div><div><span>Mais baixa</span><b>${nm(Math.min(...v))}</b></div><div><span>Mais alta</span><b>${nm(Math.max(...v))}</b></div></div><div class="legl"><span><svg width="16" height="8"><path d="M0 4h16" stroke="var(--link)" stroke-width="2"/></svg>Pontuação</span><span><svg width="16" height="8"><path d="M0 4h16" stroke="var(--mut)" stroke-width="1.5" stroke-dasharray="4 3"/></svg>Nível bom (80)</span></div><div class="graf"></div>`;
 const q=g.querySelector('.graf');if(h.length<2){q.innerHTML=`<div class="vazio" style="padding:80px 10px">${gPer&&todos>1?'Poucas verificações neste período.':'O gráfico aparece a partir da segunda verificação.'}</div>`;return}
 const n=h.length,W=Math.max(260,q.clientWidth-28),H=235,pl=30,pr=6,pt=8,pb=24,X=i=>pl+(W-pl-pr)*i/(n-1),Y=x=>pt+(H-pt-pb)*(1-Math.max(0,Math.min(100,x))/100);
 let d=`M${X(0)} ${Y(v[0])}`;for(let i=1;i<n;i++){const m=(X(i-1)+X(i))/2;d+=n>80?`L${X(i).toFixed(1)} ${Y(v[i]).toFixed(1)}`:`C${m} ${Y(v[i-1])} ${m} ${Y(v[i])} ${X(i)} ${Y(v[i])}`}
 const dias=(new Date(h[n-1].Data)-new Date(h[0].Data))/864e5>3,nx=Math.min(n,Math.max(2,Math.floor(W/(dias?80:110))));let ult='',lx='';
 const fx=x=>new Date(x).toLocaleString('pt-BR',gPer===24?{hour:'2-digit',minute:'2-digit'}:dias?{day:'2-digit',month:'2-digit'}:{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}).replace(',','');
 for(let k=0;k<nx;k++){const i=Math.round(k*(n-1)/(nx-1)),s=fx(h[i].Data);if(s===ult)continue;ult=s;lx+=`<text x="${X(i)}" y="${H-6}" text-anchor="${k===0?'start':k===nx-1?'end':'middle'}">${s}</text>`}
 q.innerHTML=`<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="Pontuação ao longo do tempo, agora ${v[n-1]}">${[0,25,50,75,100].map(x=>`<path d="M${pl} ${Y(x)}H${W-pr}" stroke="var(--bd)"/><text x="2" y="${Y(x)+4}">${x}</text>`).join('')}<path d="${d}L${X(n-1)} ${Y(0)}L${X(0)} ${Y(0)}Z" fill="var(--link)" opacity=".14"/><path d="M${pl} ${Y(80)}H${W-pr}" stroke="var(--mut)" stroke-width="1.5" stroke-dasharray="4 3"/><path d="${d}" fill="none" stroke="var(--link)" stroke-width="2" stroke-linejoin="round"/>${lx}<circle r="4.5" fill="var(--card)" stroke="var(--link)" stroke-width="2" style="display:none"/></svg><div class="dica" style="display:none"></div>`;
 const bo=q.querySelector('circle'),di=q.querySelector('.dica');
 q.onmousemove=e=>{const x=e.clientX-q.getBoundingClientRect().left-14,i=Math.max(0,Math.min(n-1,Math.round((x-pl)/(W-pl-pr)*(n-1)))),t=new Date(h[i].Data);bo.setAttribute('cx',X(i));bo.setAttribute('cy',Y(v[i]));bo.style.display=di.style.display='';di.innerHTML=`<b>${t.toLocaleDateString('pt-BR',{day:'2-digit',month:'2-digit'})} às ${t.toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'})}</b>Pontuação: ${v[i]}`;const w=di.offsetWidth;di.style.left=(14+(X(i)+12+w>W?X(i)-12-w:X(i)+12))+'px';di.style.top=Math.min(H-50,Y(v[i])+8)+'px'};
 q.onmouseleave=()=>{bo.style.display=di.style.display='none'};
}

let erroJs='';
/* Senha para abrir: qualquer resposta 401 (sem sessão) cobre a tela com o pedido de senha */
const fetchMd=window.fetch.bind(window);
window.fetch=async(...a)=>{const r=await fetchMd(...a);if(r.status===401)trancar();return r};
function trancar(){
 if(document.getElementById('mdTrava'))return;
 const v=document.getElementById('mdSenha');if(v)v.remove();
 const d=document.createElement('div');d.id='mdTrava';d.className='app trava';
 d.innerHTML=`<form class="mod-c"><img src="${document.querySelector('.marca img').src}" alt=""><b>Mais Detect</b><p class="sub">Digite a senha para abrir.</p><input type="password" autocomplete="current-password" aria-label="Senha"><p role="alert"></p><button class="pri" type="submit">Entrar</button></form>`;
 const f=d.querySelector('form'),i=d.querySelector('input'),m=d.querySelector('[role=alert]'),b=d.querySelector('button');verSenha(i);
 f.onsubmit=async e=>{e.preventDefault();if(!i.value)return;b.disabled=true;m.textContent='';let r;
  for(let t0=Date.now();!r;){
   try{const c=new AbortController(),lim=setTimeout(()=>c.abort(),30000);r=await (await fetchMd('/api/entrar',{method:'POST',signal:c.signal,headers:{'X-MaisDetect':'1','X-MaisDetect-Senha':encodeURIComponent(i.value)}})).json();clearTimeout(lim)}
   catch(x){if(Date.now()-t0>360000)r={Rede:1,Mensagem:'O Mais Detect não respondeu, então a senha não foi conferida. Reinicie o Windows ou rode o Instalar-MaisDetect de novo.'};
    else{m.textContent=x&&x.name==='AbortError'?'A máquina está lenta e o Mais Detect ainda não respondeu. A senha não foi recusada: a tela continua tentando.':'O Mais Detect parou e está sendo religado. A senha não foi recusada e não precisa digitar de novo: ele abre sozinho assim que voltar.';await new Promise(k=>setTimeout(k,3000))}}
   if(r&&r.Espera>0){for(let n=Math.min(+r.Espera,90);n>0;n--){m.textContent=r.Mensagem+' Tento de novo sozinho em '+n+' s.';await new Promise(k=>setTimeout(k,1000))}m.textContent='Conferindo...';r=null}
  }
  if(r.Ok){location.reload();return}
  b.disabled=false;m.textContent=r.Mensagem||'O Mais Detect não conseguiu conferir a senha. Tente de novo.';if(!r.Rede)i.select();i.focus()};
 document.body.appendChild(d);i.focus();
}
async function carregar(){
 let t='';
 try{const r=await fetch('/api/estado',{cache:'no-store'});t=await r.text()}catch(e){erroJs='Sem resposta do Mais Detect: '+e.message;mostrarErro();return}
 if(!t){erroJs='';mostrarErro();return}
 try{E=JSON.parse(t);erroJs=''}catch(e){erroJs='Dados do painel inválidos: '+e.message+' (tamanho '+t.length+')';mostrarErro();return}
 try{render()}catch(e){erroJs='Erro ao desenhar o painel: '+e.message;mostrarErro()}
}
function mostrarErro(){
 if(E&&E.Relatorio){$('#errP').innerHTML=erroJs?`<div class="aviso er"><b>${esc(erroJs)}</b></div>`:'';return}
 const run=st&&st.Status==='Verificando';
 $('#subtitulo').innerHTML=erroJs?`<b style="color:var(--critico)">${esc(erroJs)}</b>`:(st&&st.Erro?`<b style="color:var(--critico)">${esc(st.Erro)}</b>`:(run?'Primeira verificação em andamento, os resultados aparecem em instantes...':'Aguardando a primeira verificação...'));
}
async function status(){
 try{
  st=await (await fetch('/api/status',{cache:'no-store'})).json();
  if(st.Trancado){trancar();return}
  const run=st.Status==='Verificando';
  $('#pillSt').className='pill'+(run?' run':'');
  let txt=run?((st.Completa?'Verificação completa':'Verificando')+(st.Etapa?': '+st.Etapa:'')+'...'):'Monitorando';
  if(!run&&st.Proxima){const s=Math.max(0,Math.round((new Date(st.Proxima)-Date.now())/1000));txt+=` · próxima em ${Math.floor(s/60)}:${String(s%60).padStart(2,'0')}`}
  $('#status').textContent=txt;$('#bRapida').disabled=$('#bCompleta').disabled=run;
  if(rede&&rede.Rodando)carregarRede(false);
  if(limp&&limp.Rodando)carregarLimp();
  if(st.UltimaVerificacao!==ultVista||!E){ultVista=st.UltimaVerificacao;carregar();if(corr&&(aba==='correcoes'||aba==='portas'))carregarCorr()}
  mostrarErro();barrasRecursos();
  const ms=JSON.stringify(st.Soc||0);if(ms!==marcaSoc){marcaSoc=ms;if(aba==='sistema'&&!socOcup)render()}
  if(aba==='regras'&&reg&&Date.now()-reg._t>30000&&!regOcup)carregarRegras();
  if(!MODO_ANALISE&&!recOcup&&(!rec||Date.now()-rec._t>(aba==='recomendacoes'?60000:900000)))carregarRec();
  if(aba==='implantacao'&&imp&&!impOcup&&Date.now()-imp._t>(imp.Lendo||(imp.Trabalho&&imp.Trabalho.Andamento)?3000:20000))carregarImp();
  if(aba==='logs'&&lg&&!lgConf&&Date.now()-lg._t>15000)carregarLogs();
  if(!MODO_ANALISE&&aba==='achados'&&(!prot||Date.now()-prot._t>300000))carregarProt();
  if(prot&&Date.now()-prot._t>30000&&((aba==='protecao'&&!protEditar&&!protConfirmar)||(aba==='bloqueio'&&!bloqSujo&&!bloqOcupado)))carregarProt();
 }catch(e){$('#pillSt').className='pill off';$('#status').textContent='Mais Detect parado ou inacessível'}
}
async function pedir(completo){await fetch('/api/verificar'+(completo?'?completo=1':''),{method:'POST',headers:{'X-MaisDetect':'1'}});status()}
$('#bRapida').onclick=()=>pedir(false);$('#bCompleta').onclick=()=>pedir(true);$('#bPdf').onclick=()=>aba==='logs'?logsPdf():exportarPdf();
carregar();status();setInterval(status,2000);
</script></body></html>
'@
if ($Analise) { $PainelHtml = $PainelHtml.Replace('/*MD_ANALISE*/false', 'true') }

# ---------------------------------------------------------------- Aviso para navegador antigo
# O Internet Explorer não roda o painel: em vez de tela em branco, mostra o que instalar (página sem script).
function Test-NavegadorAntigo([string]$Agente) { return ($Agente -match 'MSIE |Trident/') }
$NavegadorAntigoHtml = @'
<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Mais Detect</title></head>
<body style="margin:0;background:#f1f4fa;color:#14203d;font:16px/1.5 'Segoe UI',sans-serif">
<div style="max-width:620px;margin:60px auto;background:#fff;border:1px solid #dfe5f0;border-top:6px solid #1e44d8;padding:28px 32px">
<h1 style="margin:0 0 10px;font-size:24px">Abra o painel em outro navegador</h1>
<p>O Internet Explorer n&atilde;o consegue mostrar este painel. O monitoramento continua funcionando normalmente.</p>
<p>Instale um destes e abra este mesmo endere&ccedil;o nele:</p>
<ul><li><b>Google Chrome 109</b> ou <b>Microsoft Edge 109</b>: &uacute;ltimas vers&otilde;es para o Windows Server 2012 e 2012 R2.</li>
<li><b>Firefox ESR 115</b>: &uacute;ltima vers&atilde;o do Firefox para eles.</li></ul>
</div></body></html>
'@

# Conta do Windows do programa que fez o pedido, pela porta de onde ele veio. '' = não deu para saber.
function Get-ContaPedido($req) {
    try {
        $de = $req.RemoteEndPoint; $para = $req.LocalEndPoint; $id = 0
        foreach ($l in @(& "$env:windir\System32\netstat.exe" -ano 2>$null)) {
            $c = "$l".Trim() -split '\s+'
            if ($c.Count -lt 5 -or $c[0] -ne 'TCP' -or -not $c[1].EndsWith(":$($de.Port)") -or -not $c[2].EndsWith(":$($para.Port)")) { continue }
            if ([int]$c[4] -gt 4) { $id = [int]$c[4]; break }
        }
        if ($id -eq 0) { return '' }
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$id" -OperationTimeoutSec 5 -ErrorAction Stop
        return [string](Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -OperationTimeoutSec 5 -ErrorAction Stop).Sid
    } catch { return '' }
}

# Confere a senha do pedido. Cinco erros seguidos fazem esperar 1 minuto, mas só a conta do Windows que errou: um vírus
# errando de propósito em outra conta não tranca quem administra a máquina. O contador é um só para todas as telas.
# Devolve Ok, Espera (segundos) e Falhas.
function Test-SenhaPedido($req) {
    $r = @{ Ok = $false; Espera = 0; Falhas = 0 }
    $t = $sync.Travas
    $conta = $null
    # Só procura a conta quando alguém errou: a senha certa de primeira não espera por isso
    if ($t.Count -gt 0) {
        $conta = "c$(Get-ContaPedido $req)"
        $v = $t[$conta]
        if ($v) { $falta = [Math]::Ceiling(($v.Ate - (Get-Date)).TotalSeconds); if ($falta -gt 0) { $r.Espera = [int]$falta; return $r } }
    }
    if (Test-SenhaDesinstalar ([Uri]::UnescapeDataString("$($req.Headers['X-MaisDetect-Senha'])"))) { if ($conta) { $t.Remove($conta) }; $r.Ok = $true; return $r }
    if (-not $conta) { $conta = "c$(Get-ContaPedido $req)" }
    [Threading.Monitor]::Enter($t.SyncRoot)
    try {
        $agora = Get-Date
        $v = $t[$conta]
        # Erro antigo não soma com o de agora
        if (-not $v -or ($agora - $v.Ultima).TotalMinutes -gt 10) { $v = @{ Falhas = 0; Ate = [datetime]::MinValue; Ultima = $agora }; $t[$conta] = $v }
        $v.Ultima = $agora
        $v.Falhas++
        $r.Falhas = $v.Falhas
        if ($v.Falhas -ge 5) { $v.Falhas = 0; $v.Ate = $agora.AddMinutes(1); $r.Espera = 60; $sync.SenhasErradas = $conta.Substring(1) + '|' }
        foreach ($k in @($t.Keys)) { if (($agora - $t[$k].Ultima).TotalMinutes -gt 10) { $t.Remove($k) } }
    } finally { [Threading.Monitor]::Exit($t.SyncRoot) }
    return $r
}

# O painel abre sem senha, então qualquer programa desta máquina consegue chamá-lo. O que desliga ou enfraquece a
# proteção pede a senha de desinstalação (vem no cabeçalho). "SENHA:" no começo da mensagem faz a página perguntar.
function Assert-SenhaPainel($req) {
    if (-not "$($req.Headers['X-MaisDetect-Senha'])") { throw 'SENHA:Digite a senha de desinstalação para continuar.' }
    $r = Test-SenhaPedido $req
    if ($r.Ok) { return }
    if ($r.Espera -gt 0) { throw "Foram 5 senhas erradas seguidas. Tente de novo em $($r.Espera) segundos: até lá nem a senha certa entra." }
    throw "SENHA:Senha incorreta (tentativa $($r.Falhas) de 5). Confira Caps Lock e Num Lock, ou marque Mostrar a senha."
}

# Com a senha para abrir desligada, todo pedido que muda algo pede a senha. Ficam livres só os que não mudam a proteção
# (verificar, procurar, testar) e a instalação, que já pede a senha quando a proteção existe. Rota nova nasce pedindo.
function Test-RotaPedeSenha([string]$metodo, [string]$rota, [bool]$semSenha) {
    if (-not $semSenha -or $metodo -ne 'POST') { return $false }
    $rota -notin '/api/verificar', '/api/protecao/descobrir', '/api/protecao/listas', '/api/protecao/instalar', '/api/protecao/testeminerador', '/api/regras/testar', '/api/rede/iniciar', '/api/rede/parar'
}

# ---------------------------------------------------------------- Servidor do painel
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($Url)
try { $listener.Start() }
catch {
    $erroPorta = $_.Exception.Message
    $instalado = Join-Path (Join-Path $env:ProgramFiles 'MaisDetect') 'MaisDetect.ps1'
    if (-not $Analise -and -not $Servico -and $EhAdmin -and (Test-Path -LiteralPath $instalado) -and ($Script -ne $instalado)) {
        $verInst = ''
        $mv = Select-String -LiteralPath $instalado -Pattern "^\`$VersaoAgente = '([^']+)'" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($mv) { $verInst = $mv.Matches[0].Groups[1].Value }
        $maisNova = $true
        try { $maisNova = ([version]$VersaoAgente -gt [version]$verInst) } catch {}
        if ($maisNova) {
            # Uma versão antiga instalada segura a porta: atualiza a instalação para esta versão e abre o painel novo
            Write-Host "Atualizando o Mais Detect instalado ($verInst para $VersaoAgente)..." -ForegroundColor Cyan
            Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$Script`"", '-Instalar')
            return
        }
    }
    if (-not (Wait-Painel $Url 15)) {
        Write-Host "O painel não abriu na porta $($cfg.Porta): $erroPorta" -ForegroundColor Red
        Write-Host 'Outro programa usa essa porta, ou um Mais Detect anterior travou. Reinicie o Windows, ou escolha outra porta: MaisDetect.ps1 -Porta 8790'
        try { Add-Content -LiteralPath (Join-Path $DirDados 'maisdetect.log') -Encoding UTF8 -Value ('[{0}] [Erro] Painel não abriu na porta {1}: {2}' -f (Get-Date -Format 'dd/MM HH:mm:ss'), $cfg.Porta, $erroPorta) } catch {}
        if (-not $SemNavegador -and -not $Servico) { Read-Host 'Tecle Enter para sair' | Out-Null }
        return
    }
    Write-Host 'O Mais Detect já está rodando nesta máquina.' -ForegroundColor Yellow
    Write-Host "Abrindo o painel: $Url"
    if (-not $SemNavegador -and -not $Servico -and -not (Open-Painel $Url -Conferir)) {
        Write-Host "Nem a janela própria nem um navegador abriu o painel. Abra o Chrome, o Edge ou o Firefox e digite: $Url" -ForegroundColor Yellow
        Read-Host 'Tecle Enter para sair' | Out-Null
    }
    return
}

# ---------------------------------------------------------------- Correções (via Mais Detect Protect)
$ProtectOk = $false
$ProtectErro = ''
$ProtectDir = Find-ProtectDir
if ($Analise) {
    $ProtectDir = $null
    $ProtectErro = 'Cliente de análise: o Mais Detect só lê esta máquina e a rede, não altera nada.'
} elseif ($ProtectDir) {
    try {
        Import-Module (Join-Path $ProtectDir 'MaisDetect.Protect.psd1') -Force -ErrorAction Stop
        $ProtectOk = $true
    } catch { $ProtectErro = "Não consegui carregar o módulo de correções: $($_.Exception.Message)" }
} elseif (-not $Analise) {
    $ProtectErro = 'Módulo de correções (pasta mais-detect-protect) não encontrado ao lado do Mais Detect.'
}

# ---------------------------------------------------------------- Implantação em rede (arquivo ao lado; só em controlador de domínio)
$ImplantaOk = $false
$ArqModuloImplanta = Join-Path $Pasta 'MaisDetect.Implantacao.ps1'
if ($ProtectOk -and $EhAdmin -and (Test-Path -LiteralPath $ArqModuloImplanta)) {
    try { . $ArqModuloImplanta; $ImplantaOk = Test-MDControlador } catch { Write-Host "Implantação em rede indisponível: $($_.Exception.Message)" -ForegroundColor Yellow }
}
$sync.Controlador = [bool]$ImplantaOk
$script:Implanta = $null       # ação em andamento ou a última
$script:ImplantaLer = $null    # leitura do domínio em segundo plano
$ImplantaCache = [hashtable]::Synchronized(@{ Lista = $null; ListaEm = [datetime]::MinValue; Json = '[]'; Em = [datetime]::MinValue; Erro = ''; PilotoOk = $false; Dominio = ''; Servidor = ''; Recurso = $true; Andamento = [hashtable]::Synchronized(@{}) })
$CodigoImplantaLer = {
    param($Arq, $Cache, $Versao)
    try {
        . $Arq
        $dom = Get-MDDomainInfo
        $Cache.Dominio = $dom.Dominio; $Cache.Servidor = $dom.Servidor
        if (-not $Cache.Lista -or ((Get-Date) - $Cache.ListaEm).TotalMinutes -ge 10) {
            $Cache.Recurso = [bool](Get-Module -ListAvailable GroupPolicy)
            $Cache.Lista = @(Get-MDDomainComputer -Dn $dom.Dn | Sort-Object Nome)
            $Cache.ListaEm = Get-Date
        }
        $e = Read-MDDeployState
        $l = @(Get-MDDeployStatus -Computadores $Cache.Lista -Resultados (Read-MDDeployResult) -Andamento $Cache.Andamento -Versao $Versao -Piloto @($e.Piloto) -Todas ([string]$e.Modo -eq 'todas'))
        $Cache.PilotoOk = Test-MDPilotoOk $l
        $Cache.Json = ConvertTo-Json -Compress -Depth 3 -InputObject ([object[]]@($l | Select-Object Nome, OU, Windows, Tipo, Situacao, Versao, Detalhe, Esta))
        $Cache.Erro = ''
    } catch { $Cache.Erro = "$($_.Exception.Message)" }
    $Cache.Em = Get-Date
}
$CodigoImplantaAgir = {
    param($Arq, $FuncoesAlerta, $Cache, $P)
    $ErrorActionPreference = 'Stop'
    . $Arq
    . ([scriptblock]::Create($FuncoesAlerta))
    $dom = Get-MDDomainInfo
    Assert-MDDomainAdmin $P.Credencial $dom
    if ($P.Acao -eq 'parar') { Remove-MDDeployGpo -Credencial $P.Credencial -Dominio $dom; return 'A política foi removida. Quem já instalou continua protegido.' }
    $alvos = @(Get-MDDomainComputer -Dn $dom.Dn | Where-Object { $P.Alvos -contains $_.Nome -and $_.Nome -ne $env:COMPUTERNAME })
    if ($P.Acao -eq 'desinstalar') {
        if ($alvos.Count -eq 0) { throw 'Marque pelo menos uma máquina.' }
        Invoke-MDDeployDirect -Credencial $P.Credencial -Dominio $dom -Alvos $alvos -Desinstalar -Senha $P.Senha -Andamento $Cache.Andamento
        $certas = @($alvos | Where-Object { $Cache.Andamento[$_.Nome.ToUpper()].Situacao -eq 'Sem Mais Detect' }).Count
        return "Desinstalado de $certas de $($alvos.Count)."
    }
    $est = Read-MDDeployState
    $porPolitica = $P.Acao -eq 'politica' -or $P.Acao -eq 'todas' -or ($P.Acao -eq 'atualizar' -and $est.GpoId)
    if (-not $porPolitica -and $alvos.Count -eq 0) { throw 'Marque pelo menos uma máquina.' }
    if ($P.Acao -eq 'politica' -and $alvos.Count -eq 0) { throw 'Marque pelo menos uma máquina para o grupo piloto.' }
    if ($P.Acao -eq 'todas' -and -not $Cache.PilotoOk) { throw 'Instale primeiro em pelo menos 1 máquina e confira se deu certo. Só depois dá para liberar para todas.' }
    $pac = New-MDDeployPackage -Config $P.Config -ProtectDir $P.ProtectDir -Versao $P.Versao -ClientId $P.ClientId -Politica $P.Politica -DirDados $P.DirDados -Dominio $dom
    $est = Read-MDDeployState
    $est.Config = $P.Config
    Save-MDDeployState $est
    if ($porPolitica) {
        $todas = $P.Acao -eq 'todas' -or ($P.Acao -eq 'atualizar' -and $est.Modo -eq 'todas')
        $dns = @()
        if ($P.Acao -eq 'politica') { $dns = [string[]]@($alvos | ForEach-Object { $_.Dn }) }
        $e = Set-MDDeployGpo -Credencial $P.Credencial -Dominio $dom -Pacote $pac -Alvos $dns -Todas:$todas -PilotoOk ($Cache.PilotoOk -or ($P.Acao -eq 'atualizar'))
        if ($P.Acao -eq 'atualizar') { return "Pacote novo na política ($($pac.Versao)). As máquinas atualizam sozinhas em até 2 horas." }
        if ($todas) { return 'A política agora vale para todos os computadores do domínio, menos os controladores.' }
        return "Política ligada para $(@($e.Piloto).Count) máquina(s) do grupo piloto. Ela começa a valer quando cada máquina reiniciar."
    }
    Invoke-MDDeployDirect -Credencial $P.Credencial -Dominio $dom -Alvos $alvos -Pacote $pac -Andamento $Cache.Andamento
    $certas = @($alvos | Where-Object { $Cache.Andamento[$_.Nome.ToUpper()].Situacao -eq 'Instalada' }).Count
    return "Instalado em $certas de $($alvos.Count)."
}
function Start-ImplantaLeitura {
    if ($script:ImplantaLer) {
        if (-not $script:ImplantaLer.Handle.IsCompleted) { return }
        $script:ImplantaLer.PS.Dispose(); $script:ImplantaLer = $null
    }
    if (((Get-Date) - $ImplantaCache.Em).TotalSeconds -lt 4) { return }
    $ps = [powershell]::Create()
    [void]$ps.AddScript($CodigoImplantaLer.ToString()).AddArgument($ArqModuloImplanta).AddArgument($ImplantaCache).AddArgument($VersaoAgente)
    $script:ImplantaLer = @{ PS = $ps; Handle = $ps.BeginInvoke() }
}
function Test-ImplantaConcluida {
    $i = $script:Implanta
    if (-not $i -or -not $i.Andamento -or -not $i.Handle.IsCompleted) { return }
    try {
        $i.Mensagem = [string](@($i.PS.EndInvoke($i.Handle) | Where-Object { $_ })[-1]); $i.Ok = $true
        Add-EventoExterno 'Info' 'Implantação em rede' "$($i.Titulo), com a conta $($i.Conta). $($i.Mensagem)"
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $i.Mensagem = "$($ex.Message)"; $i.Ok = $false
        Add-EventoExterno 'Erro' 'Implantação em rede' "$($i.Titulo), com a conta $($i.Conta): $($i.Mensagem)"
    }
    $i.PS.Dispose(); $i.PS = $null; $i.Andamento = $false
    $ImplantaCache.Em = [datetime]::MinValue
}
function Get-ImplantaJson([bool]$Forcar) {
    if (-not $ImplantaOk) { return '{"Disponivel":false,"Motivo":"A implantação em rede só funciona no controlador de domínio."}' }
    Test-ImplantaConcluida
    if ($Forcar) { $ImplantaCache.ListaEm = [datetime]::MinValue; $ImplantaCache.Em = [datetime]::MinValue }
    Start-ImplantaLeitura
    $e = Read-MDDeployState
    $redes = @(); $pol = $null
    try { $pol = Import-MDPolicy } catch { }
    if ($pol) { $redes = @($pol.Allowlist | ForEach-Object { "$_" } | Where-Object { $_ -and $_ -ne '127.0.0.1/32' -and $_ -ne '::1/128' }) }
    $conf = $e.Config
    if (-not $conf) { $conf = [pscustomobject]@{ Cliente = "$($cfg.Cliente)"; Redes = [string[]]$redes; MesmosEstagios = $true; Central = $false; Alertas = $false; Chaves = $false } }
    $trab = $null
    if ($script:Implanta) { $trab = [pscustomobject]@{ Andamento = [bool]$script:Implanta.Andamento; Ok = [bool]$script:Implanta.Ok; Titulo = $script:Implanta.Titulo; Mensagem = $script:Implanta.Mensagem } }
    $em = ''
    if ($ImplantaCache.ListaEm -ne [datetime]::MinValue) { $em = $ImplantaCache.ListaEm.ToString('s') }
    $o = [pscustomobject]@{ Disponivel = $true; Dominio = $ImplantaCache.Dominio; Servidor = $ImplantaCache.Servidor; Versao = $VersaoAgente; ListaEm = $em; Lendo = [bool]($em -eq ''); Erro = $ImplantaCache.Erro
        Recurso = [bool]$ImplantaCache.Recurso; PilotoOk = [bool]$ImplantaCache.PilotoOk; Politica = [pscustomobject]@{ Ligada = [bool]$e.GpoId; Modo = "$($e.Modo)"; Maquinas = @($e.Piloto | Where-Object { $_ }).Count; Versao = "$($e.Versao)" }; Config = $conf; Trabalho = $trab }
    $t = ConvertTo-Json -Compress -Depth 5 -InputObject $o
    return $t.Substring(0, $t.Length - 1) + ',"Computadores":' + $ImplantaCache.Json + '}'
}
function Invoke-ImplantaPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ImplantaOk) { throw 'A implantação em rede só funciona no controlador de domínio.' }
        Test-ImplantaConcluida
        if ($script:Implanta -and $script:Implanta.Andamento) { throw "Aguarde terminar: $($script:Implanta.Titulo)." }
        $c = Read-Corpo $req
        $nomes = @{ politica = 'Instalar pela política'; todas = 'Liberar a política para todas'; direto = 'Instalar agora'; atualizar = 'Atualizar'; desinstalar = 'Desinstalar'; parar = 'Parar a política' }
        $acao = "$($c.Acao)"
        if (-not $nomes.ContainsKey($acao)) { throw 'Ação desconhecida.' }
        $conta = "$($c.Usuario)".Trim()
        if (-not $conta -or -not "$($c.Senha)") { throw 'Informe a conta e a senha de um administrador do domínio.' }
        $senhaMd = $null
        if ($acao -eq 'desinstalar') {
            Assert-SenhaPainel $req
            $senhaMd = ConvertTo-SecureString ([Uri]::UnescapeDataString("$($req.Headers['X-MaisDetect-Senha'])")) -AsPlainText -Force
        }
        if ($conta -notmatch '[\\@]') { $conta = "$($ImplantaCache.Dominio)\$conta" }
        $cred = New-Object pscredential($conta, (ConvertTo-SecureString "$($c.Senha)" -AsPlainText -Force))
        $c.Senha = $null
        $conf = $null; $pol = $null; $id = ''
        if ($acao -in 'politica', 'todas', 'direto', 'atualizar') {
            $redes = [string[]]@($c.Config.Redes | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
            foreach ($r in $redes) { if ($r -notmatch '^[0-9a-fA-F.:]+(/\d{1,3})?$') { throw "Rede liberada inválida: '$r'. Use, por exemplo, 192.168.0.0/24." } }
            if ($redes.Count -eq 0) { throw 'Informe pelo menos uma rede liberada, por exemplo 192.168.0.0/24.' }
            $conf = [pscustomobject]@{ Cliente = "$($c.Config.Cliente)".Trim(); Redes = $redes; MesmosEstagios = [bool]$c.Config.MesmosEstagios; Central = [bool]$c.Config.Central; Alertas = [bool]$c.Config.Alertas; Chaves = [bool]$c.Config.Chaves }
            if (-not $conf.Cliente) { throw 'Informe o nome do cliente.' }
            try { $pol = Import-MDPolicy } catch { }
            $id = ConvertTo-IdCliente $conf.Cliente
        }
        $p = @{ Acao = $acao; Alvos = [string[]]@($c.Alvos | ForEach-Object { "$_" }); Credencial = $cred; Senha = $senhaMd; Config = $conf; ProtectDir = $ProtectDir; Versao = $VersaoAgente; ClientId = $id; Politica = $pol; DirDados = $DirDados }
        $ps = [powershell]::Create()
        [void]$ps.AddScript($CodigoImplantaAgir.ToString()).AddArgument($ArqModuloImplanta).AddArgument($FuncoesAlerta.ToString()).AddArgument($ImplantaCache).AddArgument($p)
        $tit = $nomes[$acao]
        if ($acao -in 'politica', 'direto', 'desinstalar') { $tit += " em $($p.Alvos.Count) máquina(s)" }
        $script:Implanta = @{ PS = $ps; Handle = $ps.BeginInvoke(); Andamento = $true; Ok = $false; Titulo = $tit; Conta = $conta; Mensagem = 'Em andamento...' }
        $ImplantaCache.Em = [datetime]::MinValue
        $o.Add('Ok', $true); $o.Add('Mensagem', "$tit começou.")
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

# ---------------------------------------------------------------- Análise do ambiente de rede (arquivo ao lado)
$RedeOk = $false
$RedeErro = ''
$ArqModuloRede = Join-Path $Pasta 'MaisDetect.Rede.ps1'
if (Test-Path -LiteralPath $ArqModuloRede) {
    try { . $ArqModuloRede; $RedeOk = $true } catch { $RedeErro = "Não consegui carregar a análise de rede: $($_.Exception.Message)" }
} else {
    $RedeErro = 'Arquivo MaisDetect.Rede.ps1 não encontrado ao lado do MaisDetect.ps1. Copie a pasta mais-detect inteira do zip.'
}

# ---------------------------------------------------------------- Limpeza de malware (arquivo ao lado + pasta limpeza)
$LimpezaOk = $false
$LimpezaErro = ''
$ArqModuloLimpeza = Join-Path $Pasta 'MaisDetect.Limpeza.ps1'
if (Test-Path -LiteralPath $ArqModuloLimpeza) {
    try { . $ArqModuloLimpeza; $LimpezaOk = $true } catch { $LimpezaErro = "Não consegui carregar a limpeza: $($_.Exception.Message)" }
} else {
    $LimpezaErro = 'Arquivo MaisDetect.Limpeza.ps1 não encontrado ao lado do MaisDetect.ps1. Copie a pasta mais-detect inteira do zip.'
}

# ---------------- Regras, Logs e Ignorados
# Tipos que o Protect já registra sozinho nos Logs: gravar de novo duplicaria a linha
$script:SemRegistro = @('Correção aplicada', 'Correção desfeita', 'Porta fechada', 'Bloqueios parados', 'Bloqueios iniciados', 'Regras alteradas')
function Write-RegistrosPendentes {
    $r = $null
    if (-not $ProtectOk -or -not (Get-Command Write-MDRegistro -ErrorAction SilentlyContinue)) { while ($sync.Registros.TryDequeue([ref]$r)) { }; return }
    for ($n = 0; $n -lt 200 -and $sync.Registros.TryDequeue([ref]$r); $n++) {
        $g = "$($r.Status)"
        if ($g -eq 'OK') { $g = 'Info' } elseif ($g -eq 'Erro') { $g = 'Alerta' }
        $q = ''
        try { $q = ([datetime]$r.Data).ToString('o') } catch { }
        Write-MDRegistro -Tipo $r.Tipo -Gravidade $g -Regra ([int]$r.Regra) -Acao $r.Acao -Mensagem $r.Mensagem -Quando $q
    }
}
# Estágio das regras 28 a 31 (feitas pelo motor) e nomes, para o motor ler sem carregar o Protect
function Update-RegrasMotor {
    if (-not $ProtectOk -or -not (Get-Command Get-MDRule -ErrorAction SilentlyContinue)) { return }
    $e = @{}; $n = @{}
    foreach ($r in @(Get-MDRule -SemContagem)) { $e[[int]$r.Id] = "$($r.Estagio)"; $n[[int]$r.Id] = "$($r.Titulo)" }
    $sync.EstagiosRegras = $e
    $sync.NomesRegras = $n
}

function Get-RegrasJson($Pre) {
    if (-not $Pre) { $Pre = @{ Erro = "$ProtectErro" } }
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Disponivel', [bool](-not $Pre.Erro))
    $o.Add('Motivo', "$($Pre.Erro)")
    $o.Add('Regras', @($Pre.Regras | Where-Object { $_ }))
    $o.Add('Essenciais', @($Pre.Essenciais | Where-Object { $_ }))
    $o.Add('Winthor', $Pre.Winthor)
    $o.Add('Reforco', $Pre.Reforco)
    $o.Add('HoraMemoria', [int]$Pre.HoraMemoria)
    $o.Add('Instalada', [bool]$Pre.Instalada)
    return (ConvertTo-Json -Compress -Depth 5 -InputObject $o)
}

# Recomendações: sugestões do aprendizado. Nada muda sem alguém aplicar.
function Get-RecomendacoesJson($Pre) {
    if (-not $Pre) { $Pre = @{ Erro = "$ProtectErro" } }
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Disponivel', [bool](-not $Pre.Erro)); $o.Add('Motivo', "$($Pre.Erro)")
    $o.Add('Aprendizado', $Pre.Aprendizado)
    $o.Add('Itens', @($Pre.Itens | Where-Object { $_ }))
    return (ConvertTo-Json -Compress -Depth 6 -InputObject $o)
}
function Invoke-RecomendacaoPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        $c = Read-Corpo $req
        $id = "$($c.Id)"; $acao = "$($c.Acao)"
        if ($id -notmatch '^[0-9A-Fa-f]{12}$' -or $acao -notin 'Aplicar', 'Ignorar', 'Adiar', 'Desfazer') { throw 'Pedido inválido.' }
        if (Test-MDRecommendationLowering -Id $id -Acao $acao) { Assert-SenhaPainel $req }
        $i = Set-MDRecommendation -Id $id -Acao $acao -Usuario 'Pelo painel' -ErrorAction Stop
        Update-RegrasMotor
        $m = @{ Aplicar = 'Aplicada. Vale em até 30 segundos.'; Ignorar = 'Ignorada. Só volta em 90 dias, ou antes se o caso dobrar.'; Adiar = 'Lembramos de novo em 7 dias.'; Desfazer = 'Desfeita. Voltou ao que era antes.' }[$acao]
        $o.Add('Ok', $true); $o.Add('Titulo', "$($i.Titulo)"); $o.Add('Mensagem', $m)
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-SalvarRegrasPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        $corpo = Read-Corpo $req
        if ($null -eq $corpo) { throw 'Pedido vazio.' }
        if ($corpo.PSObject.Properties['Reforco'] -and $null -ne $corpo.Reforco) {
            Assert-SenhaPainel $req
            $lig = [bool]$corpo.Reforco
            if ($lig) { Set-MDReinforced -Ligar -Horas 24 -Usuario 'Pelo painel' -ErrorAction Stop } else { Set-MDReinforced -Usuario 'Pelo painel' -ErrorAction Stop }
            $txt = 'Modo reforçado desligado: cada regra voltou ao estágio escolhido.'
            if ($lig) { $txt = 'Modo reforçado ligado por 24 horas: as regras em Observar passam a agir.' }
            Add-EventoExterno 'Info' 'Modo reforçado' $txt
            $o.Add('Ok', $true); $o.Add('Mensagem', $txt)
            return (ConvertTo-Json -Compress -InputObject $o)
        }
        if ($corpo.PSObject.Properties['HoraMemoria']) {
            Assert-SenhaPainel $req
            $h = 99; if ("$($corpo.HoraMemoria)" -match '^\d{1,2}$') { $h = [int]$corpo.HoraMemoria }
            Set-MDMemoryHour -Hora $h -Usuario 'Pelo painel' -ErrorAction Stop
            Add-EventoExterno 'Info' 'Regras alteradas' "Exame da memória: todos os dias às $h h."
            $o.Add('Ok', $true); $o.Add('Mensagem', "Todos os dias às $h h.")
            return (ConvertTo-Json -Compress -InputObject $o)
        }
        $est = @{}
        if ($corpo.Estagios) { foreach ($p in $corpo.Estagios.PSObject.Properties) { $est[[int]$p.Name] = "$($p.Value)" } }
        $params = @{ Estagios = $est }
        if ($corpo.PSObject.Properties['Essenciais'] -and $null -ne $corpo.Essenciais) { $params['Essenciais'] = [string[]]@(@($corpo.Essenciais) | Where-Object { $_ }) }
        $wt = $null
        if ($corpo.PSObject.Properties['Winthor'] -and $null -ne $corpo.Winthor) { $wt = $corpo.Winthor }
        # Horário maior ou pasta trocada também diminuem a vigia: pede a senha.
        if ($wt -or (Test-MDRuleLowering @params)) { Assert-SenhaPainel $req }
        if ($wt) { Set-MDWinthorConfig -Pastas ([string[]]@(@($wt.Pastas) | Where-Object { $_ })) -De ([int]$wt.De) -Ate ([int]$wt.Ate) -Usuario 'Pelo painel' -ErrorAction Stop }
        $m = @(Set-MDRule @params -Confirm:$false -ErrorAction Stop | Where-Object { $_ })
        Update-RegrasMotor
        $partes = @()
        foreach ($x in $m) { $partes += "regra $($x.Id): $($x.Antes) para $($x.Depois)" }
        if ($params.ContainsKey('Essenciais')) { $partes += 'máquinas essenciais' }
        if ($wt) { $partes += 'pasta e horário do Winthor' }
        if ($partes.Count -gt 0) { Add-EventoExterno 'Info' 'Regras alteradas' ('Alterado pelo painel: ' + ($partes -join '; ') + '.') }
        $o.Add('Ok', $true); $o.Add('Mensagem', 'Salvo. Vale em até 30 segundos.')
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

# Senha para abrir ligada ou desligada nesta máquina. Roda na recepção: no laço principal, o pedido esperava a verificação
# terminar e a chave voltava sozinha enquanto isso. Mudar pede a senha; as outras ações continuam pedindo sempre.
function Invoke-SenhaAbrirPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        $corpo = Read-Corpo $req
        if ($null -eq $corpo -or $corpo.Ligada -isnot [bool]) { throw 'Pedido inválido.' }
        Assert-SenhaPainel $req
        $antes = $cfg.SenhaAbrir
        $cfg.SenhaAbrir = $corpo.Ligada
        try { $cfg | ConvertTo-Json -Compress | Set-Content -Path $ArqConfig -Encoding UTF8 -ErrorAction Stop }
        catch { $cfg.SenhaAbrir = $antes; throw "Não consegui gravar a opção: $($_.Exception.Message)" }
        if ($corpo.Ligada) { $sync.Sessoes.Clear() }
        $sync.SemSenha = (-not $corpo.Ligada)
        $txt = 'Esta máquina abre o Mais Detect sem senha. O que muda ou desliga a proteção continua pedindo.'; $grav = 'Alerta'
        if ($corpo.Ligada) { $txt = 'O Mais Detect pede a senha para abrir nesta máquina.'; $grav = 'Info' }
        Add-EventoExterno $grav 'Senha para abrir' "Alterado pelo painel: $txt"
        $o.Add('Ok', $true); $o.Add('Mensagem', $txt)
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

$script:TesteRegras = $null
function Get-TesteRegrasJson([bool]$Iniciar) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $msg = ''
    $itens = New-Object System.Collections.ArrayList
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        if ($Iniciar -and (-not $script:TesteRegras -or $script:TesteRegras.Fim)) {
            $script:TesteRegras = $null
            $script:TesteRegras = Start-MDRuleTest
            $sync.Log.Enqueue(('[{0}] Teste das regras iniciado pelo painel.' -f (Get-Date -Format 'dd/MM HH:mm:ss')))
        } elseif ($script:TesteRegras) { $script:TesteRegras = Update-MDRuleTest -Teste $script:TesteRegras }
    } catch { $msg = "$($_.Exception.Message)" }
    if ($script:TesteRegras) {
        foreach ($t in @($script:TesteRegras.Itens)) {
            $i = New-Object System.Collections.Specialized.OrderedDictionary
            foreach ($k in 'Rotulo', 'Resultado', 'Segundos', 'Detalhe') { $i.Add($k, $t.$k) }
            [void]$itens.Add($i)
        }
    }
    $andamento = [bool]($script:TesteRegras -and -not $script:TesteRegras.Fim)
    $o.Add('Andamento', $andamento); $o.Add('Mensagem', $msg); $o.Add('Itens', $itens)
    return (ConvertTo-Json -Compress -InputObject $o -Depth 4)
}

function Get-FiltroLogs($q) {
    $f = @{}
    foreach ($k in 'De', 'Ate') { $v = "$($q[$k])"; if ($v -match '^\d{4}-\d\d-\d\d$') { $f[$k] = $v } }
    foreach ($k in 'Tipo', 'Gravidade', 'Texto') { $v = "$($q[$k])".Trim(); if ($v) { if ($v.Length -gt 120) { $v = $v.Substring(0, 120) }; $f[$k] = $v } }
    foreach ($k in 'Regra', 'Pular', 'Quantos') { $n = 0; if ([int]::TryParse("$($q[$k])", [ref]$n) -and $n -gt 0) { $f[$k] = $n } }
    if ($f.ContainsKey('Quantos') -and $f['Quantos'] -gt 5000) { $f['Quantos'] = 5000 }
    return $f
}

function Invoke-BloquearAgoraPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        $corpo = Read-Corpo $req
        $ip = "$($corpo.Ip)".Trim()
        $ipOk = $null
        if (-not [Net.IPAddress]::TryParse($ip, [ref]$ipOk)) { throw 'Este registro não tem o IP de uma máquina para bloquear.' }
        $regra = 0
        [void][int]::TryParse("$($corpo.Regra)", [ref]$regra)
        $porque = 'decisão tomada na tela Logs'
        if ($regra -gt 0) { $porque = "decisão tomada na tela Logs, regra $regra" }
        $r = Block-MDInternalMachine -Ip $ip -Regra $regra -Motivo $porque -Horas 24 -Manual
        $o.Add('Ok', $true)
        if ($r -eq 'Bloqueou') { $o.Add('Mensagem', "$ip bloqueado por 24 horas. Para liberar antes: aba Proteção, botão Desbloquear.") } else { $o.Add('Mensagem', "$ip já estava bloqueado.") }
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-IgnorarPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        $corpo = Read-Corpo $req
        $motivo = "$($corpo.Motivo)".Trim() -replace '\s+', ' '
        if ($motivo.Length -lt 5) { throw 'Escreva o motivo: ele fica guardado nos Logs.' }
        if ($motivo.Length -gt 300) { $motivo = $motivo.Substring(0, 300) }
        if ($null -eq $sync.AchadosAtuais) { throw 'Espere a primeira verificação terminar e tente de novo.' }
        $pedidos = @(@($corpo.Itens) | Where-Object { $_ })
        if ($pedidos.Count -eq 0 -or $pedidos.Count -gt 20) { throw 'Nenhum achado escolhido.' }
        $achou = New-Object System.Collections.ArrayList
        foreach ($p in $pedidos) {
            $k = Get-ChaveAchado "$($p.Categoria)" "$($p.Item)"
            $f = @($sync.AchadosAtuais | Where-Object { (Get-ChaveAchado $_.Categoria $_.Item) -eq $k -and ($_.Status -eq 'Critico' -or $_.Status -eq 'Alerta') })
            if ($f.Count -eq 0) { throw "O achado '$($p.Item)' não aparece mais nesta máquina." }
            [void]$achou.Add($f[0])
        }
        Assert-SenhaPainel $req
        $chaves = @{}
        $novos = New-Object System.Collections.ArrayList
        foreach ($f in $achou) {
            $k = Get-ChaveAchado $f.Categoria $f.Item
            if ($chaves.ContainsKey($k)) { continue }
            $chaves[$k] = 1
            [void]$novos.Add([pscustomobject]@{ Id = [guid]::NewGuid().ToString('N').Substring(0, 12); Categoria = "$($f.Categoria)"; Item = "$($f.Item)"; Status = "$($f.Status)"; Detalhe = "$($f.Detalhe)"; Assinatura = (Get-AssinaturaAchado $f); Motivo = $motivo; Em = (Get-Date).ToString('s') })
        }
        [Threading.Monitor]::Enter($sync.TravaIgnorados)
        try {
            $fica = @(@($sync.Ignorados) | Where-Object { $_ -and -not $chaves.ContainsKey((Get-ChaveAchado $_.Categoria $_.Item)) })
            Set-Ignorados $sync $opts.ArqIgnorados (@($fica) + $novos.ToArray())
        } finally { [Threading.Monitor]::Exit($sync.TravaIgnorados) }
        foreach ($n in $novos) { Add-EventoExterno 'Info' 'Marcado como falso positivo' "$($n.Categoria): $($n.Item). Motivo: $motivo" 'Configuração' }
        $sync.ReaplicarIgnorados = $true
        $o.Add('Ok', $true); $o.Add('Mensagem', 'Pronto. Saiu da lista e dos avisos desta máquina. Se a situação mudar, ele volta sozinho.')
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-VoltarIgnoradoPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        $corpo = Read-Corpo $req
        $id = "$($corpo.Id)"
        $r = $null
        [Threading.Monitor]::Enter($sync.TravaIgnorados)
        try {
            $r = @(@($sync.Ignorados) | Where-Object { $_ -and $_.Id -eq $id })
            if ($r.Count -eq 0) { throw 'Este item já não está nos Ignorados.' }
            Set-Ignorados $sync $opts.ArqIgnorados @(@($sync.Ignorados) | Where-Object { $_ -and $_.Id -ne $id })
        } finally { [Threading.Monitor]::Exit($sync.TravaIgnorados) }
        Add-EventoExterno 'Info' 'Voltou a avisar' "$($r[0].Categoria): $($r[0].Item) saiu dos Ignorados pelo painel." 'Configuração'
        $sync.ReaplicarIgnorados = $true
        $o.Add('Ok', $true); $o.Add('Mensagem', "'$($r[0].Item)' volta a aparecer na lista e nos avisos.")
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Add-EventoExterno([string]$Status, [string]$Tipo, [string]$Mensagem, [string]$TipoRegistro = 'Ação') {
    $ev = New-Object PSObject
    $ev | Add-Member NoteProperty Data ((Get-Date).ToString('s'))
    $ev | Add-Member NoteProperty Status $Status
    $ev | Add-Member NoteProperty Tipo $Tipo
    $ev | Add-Member NoteProperty Mensagem $Mensagem
    $ev | Add-Member NoteProperty JaRegistrado $true
    if ($script:SemRegistro -notcontains $Tipo) {
        $acaoR = 'Fez'
        if ($TipoRegistro -eq 'Configuração') { $acaoR = 'Configuração' }
        if ($Status -eq 'Erro' -or $Status -eq 'Alerta') { $acaoR = 'Avisou' }
        $sync.Registros.Enqueue([pscustomobject]@{ Data = $ev.Data; Status = $Status; Tipo = $TipoRegistro; Regra = 0; Acao = $acaoR; Mensagem = "${Tipo}: $Mensagem" })
    }
    $sync.EventosExternos.Enqueue($ev)
    $sync.Log.Enqueue(('[{0}] [{1}] {2}: {3}' -f (Get-Date -Format 'dd/MM HH:mm:ss'), $Status, $Tipo, $Mensagem))
}

function Get-PoliticaProtect {
    $pol = Import-MDPolicy
    if ("$($pol.ClientId)" -eq 'padrao') {
        # Sem política instalada: usa o nome do cliente do Mais Detect como identificador
        $id = ConvertTo-IdCliente $cfg.Cliente
        if ($id) { $pol.ClientId = $id; $pol.ClientName = "$($cfg.Cliente)" }
    }
    return $pol
}

function Read-Corpo($req) {
    $sr = New-Object IO.StreamReader($req.InputStream, [Text.Encoding]::UTF8)
    $t = $sr.ReadToEnd()
    $sr.Close()
    if (-not $t) { return $null }
    return ($t | ConvertFrom-Json)
}

function Get-CorrecoesJson($Pre) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $lista = New-Object System.Collections.ArrayList
    $acoes = New-Object System.Collections.ArrayList
    $motivo = "$ProtectErro"
    if ($ProtectOk) {
        try {
            if (-not $Pre) { $Pre = @{ Reforcos = @(Get-MDHardeningStatus); Acoes = @(Get-MDAction -Status Ativa); Erro = '' } }
            if ($Pre.Erro) { throw $Pre.Erro }
            foreach ($h in @($Pre.Reforcos)) {
                $i = New-Object System.Collections.Specialized.OrderedDictionary
                $i.Add('Reforco', "$($h.Reforco)")
                $i.Add('Titulo', "$($h.Titulo)")
                $i.Add('Conforme', $h.Conforme)
                $i.Add('Atual', "$($h.Atual)")
                $i.Add('Descricao', "$($h.Descricao)")
                [void]$lista.Add($i)
            }
            foreach ($a in @($Pre.Acoes)) {
                $i = New-Object System.Collections.Specialized.OrderedDictionary
                $i.Add('Id', "$($a.Id)")
                $i.Add('Tipo', "$($a.Tipo)")
                $i.Add('Alvo', "$($a.Alvo)")
                $i.Add('Motivo', "$($a.Motivo)")
                $i.Add('CriadoEm', "$($a.CriadoEm)")
                $i.Add('Usuario', "$($a.Usuario)")
                [void]$acoes.Add($i)
            }
        } catch { $motivo = "Erro ao verificar as correções: $($_.Exception.Message)" }
    }
    $o.Add('Disponivel', [bool]($ProtectOk -and -not $motivo))
    $o.Add('Motivo', $motivo)
    $o.Add('Reforcos', $lista.ToArray())
    $o.Add('Acoes', $acoes.ToArray())
    return (ConvertTo-Json -Depth 5 -Compress -InputObject $o)
}

function Invoke-CorrecoesPainel($req) {
    $res = New-Object System.Collections.ArrayList
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        $corpo = Read-Corpo $req
        $validos = @(Get-MDHardeningStatus | ForEach-Object { "$($_.Reforco)" })
        $pol = Get-PoliticaProtect
        foreach ($k in @($corpo.Reforcos)) {
            $k = "$k"
            $i = New-Object System.Collections.Specialized.OrderedDictionary
            $i.Add('Reforco', $k)
            if ($validos -notcontains $k) {
                $i.Add('Ok', $false); $i.Add('Mensagem', 'Correção desconhecida.')
                [void]$res.Add($i)
                continue
            }
            try {
                Set-MDHardening -Reforco $k -Policy $pol -Confirm:$false -ErrorAction Stop | Out-Null
                $i.Add('Ok', $true); $i.Add('Mensagem', 'Aplicada.')
                Add-EventoExterno 'OK' 'Correção aplicada' "$k aplicada pelo painel."
            } catch {
                $i.Add('Ok', $false); $i.Add('Mensagem', "$($_.Exception.Message)")
                Add-EventoExterno 'Erro' 'Falha ao corrigir' "${k}: $($_.Exception.Message)"
            }
            [void]$res.Add($i)
        }
    } catch {
        $i = New-Object System.Collections.Specialized.OrderedDictionary
        $i.Add('Reforco', ''); $i.Add('Ok', $false); $i.Add('Mensagem', "$($_.Exception.Message)")
        [void]$res.Add($i)
    }
    $sync.VerificarAgora = $true
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Resultados', $res.ToArray())
    return (ConvertTo-Json -Depth 4 -Compress -InputObject $o)
}

function Invoke-FecharPortasPainel($req) {
    $res = New-Object System.Collections.ArrayList
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        $corpo = Read-Corpo $req
        $pol = Get-PoliticaProtect
        foreach ($x in @($corpo.Portas)) {
            $porta = 0
            $proto = "$($x.Protocolo)".ToUpper()
            $i = New-Object System.Collections.Specialized.OrderedDictionary
            $i.Add('Porta', "$proto/$($x.Porta)")
            if (-not [int]::TryParse("$($x.Porta)", [ref]$porta) -or $porta -lt 1 -or $porta -gt 65535 -or ($proto -ne 'TCP' -and $proto -ne 'UDP')) {
                $i.Add('Ok', $false); $i.Add('Mensagem', 'Porta inválida.')
                [void]$res.Add($i)
                continue
            }
            $avisos = $null
            try {
                Block-MDPort -Porta $porta -Protocolo $proto -Policy $pol -Motivo 'Fechada pelo painel do Mais Detect' -Confirm:$false -ErrorAction Stop -WarningVariable avisos -WarningAction SilentlyContinue | Out-Null
                if ($avisos) { $i.Add('Ok', $true); $i.Add('Mensagem', 'Já estava fechada.') }
                else {
                    $i.Add('Ok', $true); $i.Add('Mensagem', 'Fechada.')
                    Add-EventoExterno 'OK' 'Porta fechada' "$proto $porta bloqueada no firewall pelo painel."
                }
            } catch {
                $i.Add('Ok', $false); $i.Add('Mensagem', "$($_.Exception.Message)")
                Add-EventoExterno 'Erro' 'Falha ao fechar porta' "$proto ${porta}: $($_.Exception.Message)"
            }
            [void]$res.Add($i)
        }
    } catch {
        $i = New-Object System.Collections.Specialized.OrderedDictionary
        $i.Add('Porta', ''); $i.Add('Ok', $false); $i.Add('Mensagem', "$($_.Exception.Message)")
        [void]$res.Add($i)
    }
    $sync.VerificarAgora = $true
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Resultados', $res.ToArray())
    return (ConvertTo-Json -Depth 4 -Compress -InputObject $o)
}

# ---------------- Proteção automática (módulo Protect): consultar, instalar, remover
function Get-RedeLocalSugerida {
    $redes = New-Object System.Collections.ArrayList
    try {
        foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop)) {
            $ip = "$($a.IPAddress)"
            if ($ip -like '127.*' -or $ip -like '169.254.*') { continue }
            $pref = [int]$a.PrefixLength
            if ($pref -lt 8 -or $pref -gt 32) { continue }
            $b = ([Net.IPAddress]::Parse($ip)).GetAddressBytes()
            [Array]::Reverse($b)
            $n = [BitConverter]::ToUInt32($b, 0)
            $mask = [uint32]0
            if ($pref -gt 0) { $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $pref)) }
            $rede = [BitConverter]::GetBytes([uint32]($n -band $mask))
            [Array]::Reverse($rede)
            $cidr = "$(([Net.IPAddress]$rede).ToString())/$pref"
            if (-not $redes.Contains($cidr)) { [void]$redes.Add($cidr) }
        }
    } catch {}
    return $redes.ToArray()
}

function Get-ProtecaoJson($Pre) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $pol = $null
    $motivo = "$ProtectErro"
    $suportado = $false
    if ($ProtectOk) { $suportado = [bool](Get-Command Get-MDProtectionStatus -ErrorAction SilentlyContinue) }
    $o.Add('Disponivel', [bool]$ProtectOk)
    $o.Add('Suportado', $suportado)
    if ($ProtectOk -and -not $suportado) { $motivo = 'O módulo Protect desta pasta ainda não tem a consulta da proteção (Get-MDProtectionStatus). Atualize a pasta mais-detect-protect.' }
    $status = $null
    if ($suportado) {
        try { if ($Pre) { if ($Pre.Erro) { throw $Pre.Erro }; $status = $Pre.Status } else { $status = Get-MDProtectionStatus -ErrorAction Stop } }
        catch { $motivo = "Erro ao consultar a proteção: $($_.Exception.Message)" }
    }
    $o.Add('Motivo', $motivo)
    $o.Add('Status', $status)
    try { $pol = Get-PoliticaProtect } catch {}
    $sug = New-Object System.Collections.Specialized.OrderedDictionary
    $sug.Add('ClientId', "$(if ($pol) { $pol.ClientId })")
    $sug.Add('ClientName', "$($cfg.Cliente)")
    $redesSug = @()
    if ($Pre) { $redesSug = @($Pre.Redes | Where-Object { $_ }) }
    elseif ($ProtectOk -and (Get-Command Get-MDSuggestedAllowlist -ErrorAction SilentlyContinue)) { try { $redesSug = @(Get-MDSuggestedAllowlist | ForEach-Object { "$_" }) } catch {} }
    if ($redesSug.Count -eq 0) { $redesSug = @(Get-RedeLocalSugerida) }
    $sug.Add('Allowlist', $redesSug)
    $o.Add('Sugestao', $sug)
    $o.Add('Automatica', ($cfg.ProtecaoAutomatica -eq $true))
    $o.Add('AutoUltimo', "$script:ProtAutoUltimo")
    $o.Add('PausaSuportada', [bool]($ProtectOk -and (Get-Command Stop-MDBlocking -ErrorAction SilentlyContinue) -and (Get-Command Start-MDBlocking -ErrorAction SilentlyContinue)))
    $o.Add('ConfigSuportada', [bool]($ProtectOk -and (Get-Command Set-MDBlockingConfig -ErrorAction SilentlyContinue)))
    # Assinatura digital dos scripts (consulta a cada 10 min, é mais lenta)
    if ($ProtectOk -and (Get-Command Get-MDSignatureStatus -ErrorAction SilentlyContinue)) {
        if ((-not $Pre -or $Pre.ContainsKey('Assinaturas')) -and (-not $script:AssinCache -or ((Get-Date) - $script:AssinCache.Quando).TotalMinutes -ge 9)) {
            $lista = @()
            if ($Pre) { $lista = @($Pre.Assinaturas | Where-Object { $_ }) } else { try { $lista = @(Get-MDSignatureStatus -ErrorAction Stop) } catch {} }
            $agoraAssin = Get-Date
            $script:AssinCache = @{ Quando = $agoraAssin; Lista = $lista }
        }
        $o.Add('Assinaturas', @(if ($script:AssinCache) { $script:AssinCache.Lista }))
    }
    return (ConvertTo-Json -Depth 6 -Compress -InputObject $o)
}

function Invoke-InstalarProtecaoPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        if (-not (Get-Command Install-MDProtection -ErrorAction SilentlyContinue)) { throw 'O módulo Protect desta pasta ainda não tem a instalação pelo painel (Install-MDProtection).' }
        $corpo = Read-Corpo $req
        $id = "$($corpo.ClientId)".Trim()
        if ($id -notmatch '^[A-Za-z0-9_.-]{1,40}$') { throw 'Identificador do cliente inválido: use só letras sem acento, números, ponto, hífen ou sublinhado (até 40).' }
        $nome = "$($corpo.ClientName)".Trim()
        if (-not $nome) { $nome = $id }
        $redes = @()
        foreach ($r in @($corpo.Allowlist)) { $t = "$r".Trim(); if ($t) { $redes += $t } }
        $intervalo = 5
        [void][int]::TryParse("$($corpo.IntervaloMinutos)", [ref]$intervalo)
        if ($intervalo -lt 1 -or $intervalo -gt 60) { $intervalo = 5 }
        $params = @{ ClientId = $id; ClientName = $nome; Allowlist = $redes; IntervaloMinutos = $intervalo; Confirm = $false; ErrorAction = 'Stop' }
        if (Test-Path -LiteralPath (Join-Path $DirDados 'policy.json')) {
            # Já instalada: é uma alteração. As portas liberadas não aparecem no formulário e continuam valendo.
            Assert-SenhaPainel $req
            $portasPol = @()
            try { foreach ($pp in @((Import-MDPolicy).PortasPermitidas)) { $np = 0; if ($pp -and [int]::TryParse("$($pp.Porta)", [ref]$np)) { $portasPol += $np } } } catch {}
            if ($portasPol.Count -gt 0) { $params['PortasPermitidas'] = [int[]]$portasPol }
        }
        $cmdInst = Get-Command Install-MDProtection
        $extras = @()
        if ($corpo.SemRansomware -eq $true -and $cmdInst.Parameters.ContainsKey('SemRansomware')) { $params['SemRansomware'] = $true; $extras += 'sem vigia de ransomware' }
        if ($corpo.SemListas -eq $true -and $cmdInst.Parameters.ContainsKey('SemListas')) { $params['SemListas'] = $true; $extras += 'sem listas de ameaças' }
        if ($corpo.SemMineracao -eq $true -and $cmdInst.Parameters.ContainsKey('SemMineracao')) { $params['SemMineracao'] = $true; $extras += 'sem vigia de mineração' }
        $txtExtras = ''
        if ($extras.Count -gt 0) { $txtExtras = ' (' + ($extras -join ', ') + ')' }
        $texto = "Proteção automática instalada para '$nome' ($id), a cada $intervalo min$txtExtras. Rede liberada: $($redes -join ', ')."
        Test-InstalacaoConcluida
        # Ao abrir depois de atualizar, ele já está instalando sozinho: o pedido entra na fila e roda em seguida, sem erro.
        if (Test-Instalando) { $script:InstalacaoFila = @{ Params = $params; Titulo = 'Proteção instalada'; Texto = $texto } }
        else { Start-InstalacaoProtecao $params 'painel' 'Proteção instalada' $texto }
        $o.Add('Ok', $true); $o.Add('Andamento', $true); $o.Add('Mensagem', 'Instalando...')
    } catch {
        $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)")
    }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-AtualizarListasPainel($Pre) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        if (-not (Get-Command Update-MDThreatList -ErrorAction SilentlyContinue)) { throw 'O módulo Protect desta pasta não tem as listas de ameaças. Atualize a pasta mais-detect-protect.' }
        if ($Pre) { if ($Pre.Erro) { throw $Pre.Erro } } else { Update-MDThreatList -Forcar -Confirm:$false -ErrorAction Stop | Out-Null }
        Add-EventoExterno 'Info' 'Listas de ameaças atualizadas' 'Listas públicas de atacantes baixadas de novo pelo painel.'
        $o.Add('Ok', $true); $o.Add('Mensagem', 'Listas atualizadas.')
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

# Teste do vigia de mineração com programas inofensivos
$script:TesteMin = $null
function Get-TesteMineradorJson([bool]$Iniciar) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $msg = ''
    $itens = New-Object System.Collections.ArrayList
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        if ($Iniciar -and (-not $script:TesteMin -or $script:TesteMin.Fim)) {
            $script:TesteMin = $null
            $script:TesteMin = Start-MDMinerTest
            $sync.Log.Enqueue(('[{0}] Teste do vigia de mineração iniciado pelo painel.' -f (Get-Date -Format 'dd/MM HH:mm:ss')))
        } elseif ($script:TesteMin) { $script:TesteMin = Update-MDMinerTest -Teste $script:TesteMin }
    } catch { $msg = "$($_.Exception.Message)" }
    if ($script:TesteMin) {
        foreach ($t in @($script:TesteMin.Itens)) {
            $i = New-Object System.Collections.Specialized.OrderedDictionary
            foreach ($k in 'Rotulo', 'Resultado', 'Segundos', 'Detalhe') { $i.Add($k, $t.$k) }
            [void]$itens.Add($i)
        }
    }
    $andamento = [bool]($script:TesteMin -and -not $script:TesteMin.Fim)
    $o.Add('Andamento', $andamento); $o.Add('Mensagem', $msg); $o.Add('Itens', $itens)
    return (ConvertTo-Json -Compress -InputObject $o -Depth 4)
}

function Invoke-RemoverProtecaoPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        if (-not (Get-Command Uninstall-MDProtection -ErrorAction SilentlyContinue)) { throw 'O módulo Protect desta pasta ainda não tem a remoção pelo painel (Uninstall-MDProtection).' }
        if (Test-Instalando) { throw 'A proteção está sendo instalada agora. Aguarde um minuto e tente de novo.' }
        $corpo = Read-Corpo $req
        Assert-SenhaPainel $req
        if ([bool]$corpo.RemoverBloqueios) { $resRem = Uninstall-MDProtection -RemoverBloqueios -Confirm:$false -ErrorAction Stop }
        else { $resRem = Uninstall-MDProtection -Confirm:$false -ErrorAction Stop }
        $extra = ''
        if ([bool]$corpo.RemoverBloqueios) { $extra = ' Os IPs bloqueados foram liberados.' }
        if ($cfg.ProtecaoAutomatica -eq $true) {
            $cfg.ProtecaoAutomatica = $false
            Save-ConfigMaisDetect
            $extra += ' A opção "manter a proteção sempre ativa" foi desligada.'
        }
        Add-EventoExterno 'Info' 'Proteção removida' "Proteção automática removida pelo painel.$extra"
        $falhas = @($resRem.Erros | Where-Object { $_ })
        if ($falhas.Count -gt 0) { throw "Removida em parte. Faltou: $($falhas -join '; ')" }
        $o.Add('Ok', $true); $o.Add('Mensagem', 'Proteção removida.')
    } catch {
        $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)")
    }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-DesfazerPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        $corpo = Read-Corpo $req
        $id = "$($corpo.Id)"
        if ($id -notmatch '^[0-9a-f]{12}$') { throw 'Identificador de ação inválido.' }
        Assert-SenhaPainel $req
        $acao = @(Get-MDAction -Id $id -Status Ativa)
        if ($acao.Count -eq 0) { throw 'Ação não encontrada ou já desfeita.' }
        Undo-MDAction -Id $id -Confirm:$false -ErrorAction Stop
        Add-EventoExterno 'Info' 'Correção desfeita' "$($acao[0].Alvo) voltou ao estado anterior (ação $id)."
        $o.Add('Ok', $true); $o.Add('Mensagem', 'Desfeita.')
    } catch {
        $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)")
    }
    $sync.VerificarAgora = $true
    return (ConvertTo-Json -Compress -InputObject $o)
}

# ---------------------------------------------------------------- Contas locais: desabilitar e habilitar pelo painel
function Get-ContasLocais {
    # Lê na hora (não usa o inventário da última verificação). Funciona com e sem o módulo de contas (Server 2012).
    if ([int](Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15 -ErrorAction Stop).ProductType -eq 2) {
        throw 'Esta máquina é controlador de domínio: as contas são do domínio inteiro. Use Usuários e Computadores do Active Directory.'
    }
    $brutas = @()
    if (Get-Command -Name 'Get-LocalUser' -ErrorAction SilentlyContinue) {
        $brutas = @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Nome = [string]$_.Name; Sid = [string]$_.SID.Value; Ativa = [bool]$_.Enabled; Ultimo = $_.LastLogon }
        })
    } else {
        $brutas = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -OperationTimeoutSec 15 -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Nome = [string]$_.Name; Sid = [string]$_.SID; Ativa = (-not [bool]$_.Disabled); Ultimo = $null }
        })
    }
    # Quem administra a máquina (pelo SID, porque o nome do grupo muda com o idioma)
    $admins = @(); $admOk = $true
    try { $admins = @(Get-SidsAdministradores) } catch { $admOk = $false }
    $locais = @($brutas | ForEach-Object { $_.Sid })
    $admFora = $false   # administrador que não é conta local (domínio ou Microsoft/Azure) e ainda existe
    foreach ($s in $admins) {
        if ($locais -contains $s) { continue }
        if ($s -like 'S-1-12-1-*') { $admFora = $true; continue }
        if ($s -notlike 'S-1-5-21-*') { continue }
        try { [void](New-Object Security.Principal.SecurityIdentifier($s)).Translate([Security.Principal.NTAccount]); $admFora = $true } catch {}
    }
    # Avisos: sessão aberta e serviços que entram com a conta
    $sessoes = @{}
    try {
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -OperationTimeoutSec 15 -ErrorAction Stop)) {
            $d = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction SilentlyContinue
            if ($d -and $d.Sid) { $sessoes["$($d.Sid)"] = $true }
        }
    } catch {}
    $servicos = @()
    try { $servicos = @(Get-CimInstance Win32_Service -OperationTimeoutSec 15 -ErrorAction Stop | Where-Object { $_.StartName }) } catch {}

    $admAtivos = @($brutas | Where-Object { $_.Ativa -and ($admins -contains $_.Sid) })
    foreach ($b in $brutas) {
        $rid = $b.Sid.Split('-')[-1]
        $adm = ($admins -contains $b.Sid)
        $trava = ''
        if ($b.Ativa) {
            if (-not $admOk) { $trava = 'Não consegui conferir quem são os administradores desta máquina.' }
            elseif ($adm -and -not $admFora -and $admAtivos.Count -le 1) { $trava = 'É o único administrador ativo. Sem ele ninguém administra mais a máquina.' }
        } elseif ($rid -in '501', '503', '504') { $trava = 'Conta interna do Windows: o correto é ficar desabilitada.' }
        $nomesConta = @(".\$($b.Nome)", "$env:COMPUTERNAME\$($b.Nome)")
        $svc = @($servicos | Where-Object { $nomesConta -contains "$($_.StartName)" } | ForEach-Object { "$($_.DisplayName)" })
        $ul = ''
        if ($b.Ultimo) { $ul = $b.Ultimo.ToString('s') }
        [pscustomobject]@{ Nome = $b.Nome; Sid = $b.Sid; Ativa = $b.Ativa; Admin = $adm; Sessao = [bool]$sessoes[$b.Sid]; Servicos = ($svc -join ', '); Trava = $trava; UltimoLogon = $ul }
    }
}

function Get-SidsAdministradores {
    if (Get-Command -Name 'Get-LocalGroupMember' -ErrorAction SilentlyContinue) {
        # Falha quando o grupo tem conta apagada; nesse caso segue pelo ADSI
        try { return @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [string]$_.SID.Value }) } catch {}
    }
    $nomeGrupo = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    try {
        $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$nomeGrupo,group"
        return @($grp.psbase.Invoke('Members') | ForEach-Object {
            $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
            (New-Object Security.Principal.SecurityIdentifier([byte[]]$bytes, 0)).Value
        })
    } catch {}
    # Último caminho: "net localgroup". Os nomes ficam entre a linha de traços e a frase final. Se um nome não puder
    # ser convertido, dá erro de propósito: é melhor travar a caixinha do que errar quem é administrador.
    $linhas = @(& net.exe localgroup $nomeGrupo 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $ini = -1
    for ($n = 0; $n -lt $linhas.Count; $n++) { if ($linhas[$n] -match '^-{10,}$') { $ini = $n } }
    if ($ini -lt 0) { throw 'Não consegui ler o grupo Administradores.' }
    $sids = @()
    for ($n = $ini + 1; $n -lt $linhas.Count - 1; $n++) {
        $sids += (New-Object Security.Principal.NTAccount($linhas[$n])).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    return $sids
}

function Set-ContaLocalAtiva($Conta, [bool]$Ativa) {
    # Cada Windows aceita um caminho; só vale quando a conta, lida de novo, está como pedido.
    $erro = ''
    $caminhos = @('Modulo', 'ADSI', 'Net')
    foreach ($c in $caminhos) {
        try {
            if ($c -eq 'Modulo') {
                if (-not (Get-Command -Name 'Disable-LocalUser' -ErrorAction SilentlyContinue)) { continue }
                if ($Ativa) { Enable-LocalUser -SID $Conta.Sid -ErrorAction Stop } else { Disable-LocalUser -SID $Conta.Sid -ErrorAction Stop }
            } elseif ($c -eq 'ADSI') {
                $u = [ADSI]"WinNT://$env:COMPUTERNAME/$($Conta.Nome),user"
                $flags = [int]$u.UserFlags.Value
                if ($Ativa) { $flags = $flags -band (-bnot 2) } else { $flags = $flags -bor 2 }   # 2 = conta desabilitada
                $u.UserFlags.Value = $flags
                $u.SetInfo()
            } else {
                $sn = 'no'
                if ($Ativa) { $sn = 'yes' }
                $saida = & net.exe user $Conta.Nome "/active:$sn" 2>&1
                if ($LASTEXITCODE -ne 0) { throw "$($saida -join ' ')".Trim() }
            }
        } catch { $erro = "$($_.Exception.Message)" }
        $agora = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND SID='$($Conta.Sid)'" -OperationTimeoutSec 15 -ErrorAction SilentlyContinue)
        if ($agora.Count -gt 0 -and ((-not [bool]$agora[0].Disabled) -eq $Ativa)) { return }
    }
    if (-not $erro) { $erro = 'O Windows não aplicou a mudança.' }
    throw $erro
}

function Get-ContasJson {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $lista = New-Object System.Collections.ArrayList
    $motivo = ''
    try {
        foreach ($c in @(Get-ContasLocais)) {
            $i = New-Object System.Collections.Specialized.OrderedDictionary
            foreach ($k in 'Nome', 'Sid', 'Ativa', 'Admin', 'Sessao', 'Servicos', 'Trava', 'UltimoLogon') { $i.Add($k, $c.$k) }
            [void]$lista.Add($i)
        }
    } catch { $motivo = "$($_.Exception.Message)" }
    $o.Add('Disponivel', (-not $motivo)); $o.Add('Motivo', $motivo); $o.Add('Contas', $lista)
    return (ConvertTo-Json -Compress -InputObject $o -Depth 4)
}

function Invoke-ContasPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $feitas = @(); $falhas = @()
    try {
        $corpo = Read-Corpo $req
        $pedidos = @($corpo.Contas | Where-Object { $_ })
        if ($pedidos.Count -eq 0) { throw 'Nenhuma conta escolhida.' }
        foreach ($p in $pedidos) { if ("$($p.Sid)" -notmatch '^S-1-5-21-[\d-]+$' -or $p.Ativa -isnot [bool]) { throw 'Pedido inválido.' } }
        Assert-SenhaPainel $req
        # Primeiro habilita, depois desabilita: assim dá para trocar de administrador num pedido só
        foreach ($p in @(@($pedidos | Where-Object { $_.Ativa }) + @($pedidos | Where-Object { -not $_.Ativa }))) {
            $nome = "$($p.Sid)"
            try {
                # Lê de novo a cada conta: a anterior pode ter deixado esta como único administrador
                $conta = @(Get-ContasLocais | Where-Object { $_.Sid -eq "$($p.Sid)" })
                if ($conta.Count -ne 1) { throw 'Conta não encontrada.' }
                $conta = $conta[0]; $nome = $conta.Nome
                if ($conta.Ativa -eq $p.Ativa) { continue }
                if ($conta.Trava) { throw $conta.Trava }
                Set-ContaLocalAtiva $conta $p.Ativa
                $verbo = 'desabilitada'
                if ($p.Ativa) { $verbo = 'habilitada' }
                $feitas += "$nome $verbo"
                Add-EventoExterno 'Info' "Conta $verbo" "Conta local '$nome' $verbo pelo painel."
            } catch { $falhas += "${nome}: $($_.Exception.Message)" }
        }
        $o.Add('Ok', ($falhas.Count -eq 0)); $o.Add('Mensagem', ($falhas -join ' | '))
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    $o.Add('Feitas', ($feitas -join ', '))
    if ($feitas.Count -gt 0) { $sync.VerificarAgora = $true }
    return (ConvertTo-Json -Compress -InputObject $o)
}

# ---------------------------------------------------------------- Alertas: configurar e testar pelo painel
function Save-ConfigAlertas($c) {
    foreach ($campo in $script:CamposSecretos) { Set-CampoAlerta $c $campo (Protect-MDSegredo "$(Get-CampoAlerta $c $campo)") }
    $json = ConvertTo-Json -Compress -InputObject $c -Depth 4
    [IO.File]::WriteAllText($ArqAlertas, $json, (New-Object Text.UTF8Encoding($false)))
    # Só administradores e SYSTEM leem o arquivo (os segredos cifrados só valem nesta máquina)
    try { & icacls.exe $ArqAlertas /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' 2>&1 | Out-Null } catch {}
}

function Get-AlertasJson {
    $c = Read-ConfigAlertas $ArqAlertas
    $salvos = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($campo in $script:CamposSecretos) {
        $tem = [bool]("$(Get-CampoAlerta $c $campo)")
        $salvos.Add($campo, $tem)
        Set-CampoAlerta $c $campo ''
    }
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Config', $c)
    $o.Add('Salvos', $salvos)
    $o.Add('Ultimo', "$($sync.AlertaUltimo)")
    $o.Add('Cliente', "$($cfg.Cliente)")
    $o.Add('Maquina', "$env:COMPUTERNAME")
    return (ConvertTo-Json -Compress -Depth 5 -InputObject $o)
}

# Monta a configuração a partir do formulário. Segredo em branco = mantém o que já estava salvo.
function Get-ConfigAlertasDoCorpo($corpo) {
    if ($null -eq $corpo) { throw 'Pedido vazio.' }
    $atual = Read-ConfigAlertas $ArqAlertas
    $novo = Merge-ConfigAlertas (Read-ConfigAlertas '') $corpo
    foreach ($campo in $script:CamposSecretos) {
        if (-not "$(Get-CampoAlerta $novo $campo)") { Set-CampoAlerta $novo $campo (Get-CampoAlerta $atual $campo) }
    }
    foreach ($campo in @($corpo.Limpar)) { if ($script:CamposSecretos -contains "$campo") { Set-CampoAlerta $novo "$campo" '' } }

    $novo.Ativo = ($novo.Ativo -eq $true)
    $sil = 60
    try { $sil = [int]$novo.SilencioMinutos } catch {}
    if ($sil -lt 0 -or $sil -gt 1440) { throw 'O intervalo para repetir o mesmo alerta deve ficar entre 0 e 1440 minutos.' }
    $novo.SilencioMinutos = $sil
    foreach ($k in @('Cpu', 'Ram', 'Minutos')) {
        $v = 0
        try { $v = [int]$novo.Recursos.$k } catch { $v = 0 }
        if ($k -eq 'Minutos') { if ($v -lt 2 -or $v -gt 60) { throw 'CPU e memória: o tempo deve ficar entre 2 e 60 minutos.' } }
        elseif ($v -lt 50 -or $v -gt 99) { throw 'CPU e memória: o limite deve ficar entre 50% e 99%.' }
        $novo.Recursos.$k = $v
    }
    foreach ($t in @($novo.Tipos.PSObject.Properties)) { $novo.Tipos.($t.Name) = ($t.Value -eq $true) }
    foreach ($canal in @('Email', 'Telegram', 'WhatsApp')) { $novo.$canal.Ativo = ($novo.$canal.Ativo -eq $true) }
    $novo.Email.Ssl = ($novo.Email.Ssl -eq $true)
    $porta = 587
    try { $porta = [int]$novo.Email.Porta } catch {}
    if ($porta -lt 1 -or $porta -gt 65535) { throw 'Porta SMTP inválida.' }
    $novo.Email.Porta = $porta
    foreach ($k in @('Servidor', 'Usuario', 'De', 'Para')) { $novo.Email.$k = "$($novo.Email.$k)".Trim() }
    $novo.Telegram.ChatId = "$($novo.Telegram.ChatId)".Trim()
    $novo.WhatsApp.Telefone = "$($novo.WhatsApp.Telefone)".Trim()
    if ("$($novo.WhatsApp.Modo)" -ne 'webhook') { $novo.WhatsApp.Modo = 'callmebot' }

    if ($novo.Email.Ativo) {
        if (-not $novo.Email.Servidor) { throw 'E-mail: informe o servidor SMTP.' }
        foreach ($d in ("$($novo.Email.Para)" -split '[;,\s]+')) { if ($d -and $d -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw "E-mail: destinatário inválido '$d'." } }
        if (-not $novo.Email.Para) { throw 'E-mail: informe pelo menos um destinatário.' }
    }
    if ($novo.Telegram.Ativo -and $novo.Telegram.ChatId -notmatch '^(-?\d+|@\w{4,})$') { throw 'Telegram: o chat ID deve ser um número (ex.: 123456789 ou -100123...) ou @canal.' }
    if ($novo.WhatsApp.Ativo -and $novo.WhatsApp.Modo -eq 'callmebot' -and ($novo.WhatsApp.Telefone -replace '[^\d]', '').Length -lt 10) { throw 'WhatsApp: informe o telefone com DDI e DDD (ex.: +5511999998888).' }
    return $novo
}

function Invoke-SalvarAlertasPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        $novo = Get-ConfigAlertasDoCorpo (Read-Corpo $req)
        Save-ConfigAlertas $novo
        $canais = @()
        foreach ($canal in @('Email', 'Telegram', 'WhatsApp')) { if ($novo.$canal.Ativo) { $canais += $canal } }
        $estado = 'desligados'
        if ($novo.Ativo) { $estado = 'ligados (' + ($canais -join ', ') + ')' }
        Add-EventoExterno 'Info' 'Alertas configurados' "Alertas na hora $estado pelo painel."
        $o.Add('Ok', $true); $o.Add('Mensagem', "Configuração salva. Alertas $estado.")
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-TestarAlertasPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        $c = Get-ConfigAlertasDoCorpo (Read-Corpo $req)
        $algum = $c.Email.Ativo -or $c.Telegram.Ativo -or $c.WhatsApp.Ativo
        if (-not $algum) { throw 'Ative pelo menos um canal para testar.' }
        $assunto = "Mais Detect: teste de alerta ($($cfg.Cliente) em $env:COMPUTERNAME)"
        $texto = "Se você recebeu esta mensagem, os alertas do Mais Detect estão funcionando.`n`nCliente: $($cfg.Cliente) | Máquina: $env:COMPUTERNAME | $((Get-Date).ToString('dd/MM/yyyy HH:mm'))"
        $res = @(Send-Alerta $c $assunto $texto)
        $o.Add('Ok', $true); $o.Add('Resultados', $res)
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)"); $o.Add('Resultados', @()) }
    return (ConvertTo-Json -Compress -Depth 4 -InputObject $o)
}

# ---------------------------------------------------------------- Bloqueio: proteção sempre ativa e configuração
function ConvertTo-IdCliente([string]$nome) {
    $t = "$nome".Normalize([Text.NormalizationForm]::FormD)
    $sb = New-Object Text.StringBuilder
    foreach ($ch in $t.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($ch) -ne [Globalization.UnicodeCategory]::NonSpacingMark) { [void]$sb.Append($ch) }
    }
    $id = ($sb.ToString() -replace '[^A-Za-z0-9_.-]+', '-').Trim('-')
    if ($id.Length -gt 40) { $id = $id.Substring(0, 40) }
    if (-not $id) { $id = 'cliente' }
    return $id
}

function Save-ConfigMaisDetect {
    try { $cfg | ConvertTo-Json -Compress | Set-Content -Path $ArqConfig -Encoding UTF8 } catch {}
}

$script:ProtAutoUltimo = ''

# A instalação da proteção pode levar minutos (compila o monitor, espera o Agendador): roda à parte, senão o painel fica sem responder.
$script:Instalacao = $null
$script:InstalacaoFila = $null
$script:InstalacaoFalhas = 0
$script:InstalacaoLimiteMin = 6   # sem mudar de etapa por esse tempo = presa
function Get-EtapaInstalacao {
    # A etapa em que a instalação está (o módulo grava) e desde quando.
    $i = $script:Instalacao
    $r = @{ Nome = 'preparando'; Desde = $i.Inicio }
    try {
        $f = New-Object IO.FileInfo (Join-Path $DirDados 'instalacao-etapa.txt')
        if ($f.Exists -and $f.LastWriteTime -ge $i.Inicio) { $r.Nome = ([IO.File]::ReadAllText($f.FullName)).Trim(); $r.Desde = $f.LastWriteTime }
    } catch { }
    return $r
}
function Start-InstalacaoProtecao([hashtable]$Params, [string]$Modo, [string]$Titulo, [string]$Texto) {
    try { [IO.File]::Delete((Join-Path $DirDados 'instalacao-etapa.txt')) } catch { }
    $ps = [powershell]::Create()
    [void]$ps.AddScript('param($m, $p) $ErrorActionPreference = "Stop"; Import-Module $m -Force; $r = @(Install-MDProtection @p)[-1]; if ($r -and $r.AvisosInstalacao) { $r.AvisosInstalacao }')
    [void]$ps.AddArgument((Join-Path $ProtectDir 'MaisDetect.Protect.psd1')).AddArgument($Params)
    $script:Instalacao = @{ PS = $ps; Handle = $ps.BeginInvoke(); Modo = $Modo; Titulo = $Titulo; Texto = $Texto; Andamento = $true; Ok = $false; Mensagem = 'Instalando...'; Inicio = (Get-Date) }
}
function Test-Instalando { return ($script:Instalacao -and $script:Instalacao.Andamento) }
function Test-InstalacaoConcluida {
    if (-not (Test-Instalando)) { return }
    $i = $script:Instalacao
    $hora = Get-Date -Format 'dd/MM HH:mm'
    if (-not $i.Handle.IsCompleted) {
        $et = Get-EtapaInstalacao
        if (((Get-Date) - $et.Desde).TotalMinutes -lt $script:InstalacaoLimiteMin) { return }
        # Presa: solta, para a vigia da proteção voltar a trabalhar, e tenta de novo.
        try { [void]$i.PS.BeginStop($null, $null) } catch { }
        $i.Mensagem = "A instalação parou de responder na etapa '$($et.Nome)' por mais de $($script:InstalacaoLimiteMin) minutos (Mais Detect $VersaoAgente). O Mais Detect vai tentar de novo sozinho."
        $script:ProtAutoUltimo = "${hora}: $($i.Mensagem)"
        Add-EventoExterno 'Erro' 'Instalação da proteção presa' $i.Mensagem
        $i.Andamento = $false
        Complete-Instalacao $false
        return
    }
    try {
        $avisos = @($i.PS.EndInvoke($i.Handle) | Where-Object { $_ } | ForEach-Object { "$_" })
        $i.Ok = $true
        $i.Mensagem = 'Proteção instalada.'
        if ($avisos.Count -gt 0) { $i.Mensagem = 'Ficou pendente: ' + ($avisos -join ' | '); $i.Texto += ' ' + $i.Mensagem }
        $script:ProtAutoUltimo = "${hora}: $($i.Texto)"
        Add-EventoExterno 'OK' $i.Titulo $i.Texto
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $i.Mensagem = "$($ex.Message) (Mais Detect $VersaoAgente, PowerShell $($PSVersionTable.PSVersion)). Os detalhes estão no arquivo MaisDetect-erro.txt, na Área de Trabalho."
        $script:ProtAutoUltimo = "${hora}: falha ao ativar a proteção: $($ex.Message)"
        Add-EventoExterno 'Erro' 'Falha ao ativar a proteção' "$($ex.Message)"
    }
    $i.PS.Dispose()
    $i.Andamento = $false
    Complete-Instalacao $i.Ok
}
function Complete-Instalacao([bool]$Ok) {
    # Falhou: tenta de novo em 1 minuto (até 3 vezes; depois, a cada 30 minutos). Pedido feito na tela durante a instalação: roda agora.
    if ($Ok) { $script:InstalacaoFalhas = 0 }
    else {
        $script:InstalacaoFalhas++
        if ($script:InstalacaoFalhas -le 3) { $script:GarantiaJa = (Get-Date).AddMinutes(1) }
    }
    $f = $script:InstalacaoFila
    $script:InstalacaoFila = $null
    if ($f) { Start-InstalacaoProtecao $f.Params 'painel' $f.Titulo $f.Texto }
}
function Get-InstalacaoJson {
    Test-InstalacaoConcluida
    $i = $script:Instalacao
    if (-not $i) { return '{"Andamento":false,"Ok":false,"Mensagem":"Nenhuma instalação em andamento."}' }
    $msg = $i.Mensagem
    if ($i.Andamento) { $msg = "Etapa: $((Get-EtapaInstalacao).Nome)" }
    $o = @{ Andamento = $i.Andamento; Ok = $i.Ok; Mensagem = $msg }
    return (ConvertTo-Json -Compress -InputObject $o)
}
# Botão "Descobrir IPs": quem conversa com esta máquina, para marcar na rede liberada
function Invoke-DescobrirIpsPainel($Pre) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        if (-not (Get-Command Get-MDConnectedIp -ErrorAction SilentlyContinue)) { throw 'O módulo Protect desta pasta ainda não descobre IPs. Atualize a pasta mais-detect-protect.' }
        if ($Pre) { if ($Pre.Erro) { throw $Pre.Erro }; $r = $Pre.R } else { $r = Get-MDConnectedIp -Dias 7 -ErrorAction Stop }
        $o.Add('Ok', $true)
        $o.Add('Dias', $r.Dias)
        $o.Add('Lista', @($r.Lista))
        $o.Add('Avisos', @($r.Avisos))
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -Depth 4 -InputObject $o)
}

# Instala a proteção automática se ela estiver ligada no painel e ainda não estiver instalada (ou se as tarefas sumiram)
function Invoke-GarantirProtecao {
    # Relê a opção do disco: a desinstalação de emergência do Protect desliga ProtecaoAutomatica no config.json
    try {
        $cfgDisco = Get-Content $ArqConfig -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($cfgDisco.PSObject.Properties.Name -contains 'ProtecaoAutomatica') { $cfg.ProtecaoAutomatica = ($cfgDisco.ProtecaoAutomatica -eq $true) }
    } catch {}
    if ($cfg.ProtecaoAutomatica -ne $true) { return }
    if (Test-Instalando) { return }
    $refazer = Join-Path $DirDados 'refazer-protecao.txt'   # o instalador ligou módulos que estavam desligados
    if (-not $ProtectOk) { $script:ProtAutoUltimo = "Módulo de proteção indisponível: $ProtectErro"; return }
    if (-not (Get-Command Install-MDProtection -ErrorAction SilentlyContinue)) { $script:ProtAutoUltimo = 'O módulo Protect desta pasta não tem a instalação automática. Atualize a pasta mais-detect-protect.'; return }
    try {
        $st = Get-MDProtectionStatus -ErrorAction Stop
        $atualizar = ($st.Instalada -eq $true) -and (($st.PrecisaAtualizar -eq $true) -or [IO.File]::Exists($refazer))
        if ($st.Instalada -eq $true -and -not $atualizar) { $script:ProtAutoUltimo = ('{0}: proteção conferida, ativa.' -f (Get-Date -Format 'dd/MM HH:mm')); return }
        $pol = $null
        try { $pol = Import-MDPolicy } catch {}
        $id = ''
        $nome = "$($cfg.Cliente)"
        $redes = @()
        # Reaproveita a configuração anterior, se houver (ex.: tarefas apagadas por engano)
        if ($pol -and "$($pol.ClientId)" -and "$($pol.ClientId)" -ne 'padrao') {
            $id = "$($pol.ClientId)"
            if ("$($pol.ClientName)") { $nome = "$($pol.ClientName)" }
            foreach ($r in @($pol.Allowlist)) { $t = "$r".Trim(); if ($t -and $t -ne '127.0.0.1/32' -and $t -ne '::1/128') { $redes += $t } }
        }
        if (-not $id) { $id = ConvertTo-IdCliente $cfg.Cliente }
        if ($redes.Count -eq 0) {
            if (Get-Command Get-MDSuggestedAllowlist -ErrorAction SilentlyContinue) { try { $redes = @(Get-MDSuggestedAllowlist | ForEach-Object { "$_" }) } catch {} }
            if ($redes.Count -eq 0) { $redes = @(Get-RedeLocalSugerida) }
        }
        if ($redes.Count -eq 0) { $redes = @('127.0.0.1/32') }
        $paramsInst = @{ ClientId = $id; ClientName = $nome; Allowlist = $redes; IntervaloMinutos = 5; Confirm = $false; ErrorAction = 'Stop' }
        if ($atualizar -and $pol) {
            # Atualização (ex.: chegou a Sentinela): mantém o que estava escolhido no painel
            $intPol = 0
            if ([int]::TryParse("$($pol.IntervaloMinutos)", [ref]$intPol) -and $intPol -ge 1) { $paramsInst['IntervaloMinutos'] = $intPol }
            if ($pol.ListasAmeacas -and $pol.ListasAmeacas.Ativo -eq $false) { $paramsInst['SemListas'] = $true }
            if ($pol.Ransomware -and $pol.Ransomware.Ativo -eq $false) { $paramsInst['SemRansomware'] = $true }
            if (($pol.PSObject.Properties.Name -contains 'Mineracao') -and $pol.Mineracao -and $pol.Mineracao.Ativo -eq $false -and (Get-Command Install-MDProtection).Parameters.ContainsKey('SemMineracao')) { $paramsInst['SemMineracao'] = $true }
            $portasPol = @()
            foreach ($pp in @($pol.PortasPermitidas)) { $np = 0; if ($pp -and [int]::TryParse("$($pp.Porta)", [ref]$np)) { $portasPol += $np } }
            if ($portasPol.Count -gt 0) { $paramsInst['PortasPermitidas'] = [int[]]$portasPol }
        }
        if ($atualizar) {
            $txt = "Proteção atualizada para a versão $($st.Versao): monitor em segundo plano (força bruta em tempo real e criptografia em massa) ligado, mantendo a configuração."
            Start-InstalacaoProtecao $paramsInst 'auto' 'Proteção atualizada' $txt
        } else {
            Start-InstalacaoProtecao $paramsInst 'auto' 'Proteção ativada' "Proteção automática instalada sozinha ao iniciar o Mais Detect (cliente '$id', rede liberada: $($redes -join ', '))."
        }
        if ([IO.File]::Exists($refazer)) { Remove-Item -LiteralPath $refazer -Force -ErrorAction SilentlyContinue }
        $script:ProtAutoUltimo = ('{0}: instalando a proteção em segundo plano...' -f (Get-Date -Format 'dd/MM HH:mm'))
    } catch {
        $script:ProtAutoUltimo = ('{0}: falha ao ativar a proteção: {1}' -f (Get-Date -Format 'dd/MM HH:mm'), $_.Exception.Message)
        Add-EventoExterno 'Erro' 'Falha ao ativar a proteção' "$($_.Exception.Message)"
    }
}

function Invoke-AutomaticaPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        $corpo = Read-Corpo $req
        $ativa = ($corpo.Ativa -eq $true)
        if (-not $ativa) { Assert-SenhaPainel $req }
        $cfg.ProtecaoAutomatica = $ativa
        Save-ConfigMaisDetect
        if ($ativa) {
            Add-EventoExterno 'Info' 'Proteção sempre ativa' 'Ligada pelo painel: o Mais Detect instala e confere a proteção sozinho.'
            Invoke-GarantirProtecao
        } else {
            Add-EventoExterno 'Info' 'Proteção sempre ativa' 'Desligada pelo painel. A proteção instalada continua como está.'
        }
        $o.Add('Ok', $true); $o.Add('Mensagem', "$script:ProtAutoUltimo")
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-PausarBloqueioPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        if (-not (Get-Command Stop-MDBlocking -ErrorAction SilentlyContinue)) { throw 'O módulo Protect desta pasta ainda não tem iniciar e parar bloqueios. Atualize a pasta mais-detect-protect.' }
        $corpo = Read-Corpo $req
        if ($corpo.Pausar -eq $true) {
            Assert-SenhaPainel $req
            Stop-MDBlocking -Confirm:$false -ErrorAction Stop | Out-Null
            Add-EventoExterno 'Alerta' 'Bloqueios parados' 'Os bloqueios de força bruta e de listas foram parados pelo painel.'
            $o.Add('Ok', $true); $o.Add('Mensagem', 'Bloqueios parados.')
        } else {
            Start-MDBlocking -Confirm:$false -ErrorAction Stop | Out-Null
            Add-EventoExterno 'OK' 'Bloqueios iniciados' 'Os bloqueios de força bruta e de listas foram iniciados pelo painel.'
            $o.Add('Ok', $true); $o.Add('Mensagem', 'Bloqueios iniciados.')
        }
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

function Invoke-SalvarBloqueioPainel($req) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not $ProtectOk) { throw $ProtectErro }
        $cmd = Get-Command Set-MDBlockingConfig -ErrorAction SilentlyContinue
        if (-not $cmd) { throw 'O módulo Protect desta pasta ainda não permite configurar o bloqueio pelo painel (Set-MDBlockingConfig). Atualize a pasta mais-detect-protect.' }
        $corpo = Read-Corpo $req
        if ($null -eq $corpo) { throw 'Pedido vazio.' }
        Assert-SenhaPainel $req
        $params = @{}
        foreach ($k in @('ListasAtivas', 'SpamhausAtivo', 'AbuseIPDBAtivo', 'VirusTotalAtivo')) {
            if ($null -ne $corpo.$k -and $cmd.Parameters.ContainsKey($k)) { $params[$k] = ($corpo.$k -eq $true) }
        }
        foreach ($k in @('AbuseIPDBChave', 'VirusTotalChave')) {
            if ("$($corpo.$k)".Trim() -and $cmd.Parameters.ContainsKey($k)) { $params[$k] = "$($corpo.$k)".Trim() }
        }
        if ($null -ne $corpo.ListasProntas -and $cmd.Parameters.ContainsKey('ListasProntas')) {
            $params['ListasProntas'] = [string[]]@(@($corpo.ListasProntas) | Where-Object { $_ })
        }
        foreach ($k in @('IntervaloPersonalizadasHoras', 'LimiteFalhas', 'JanelaMinutos', 'DuracaoBloqueioHoras')) {
            if ($null -ne $corpo.$k -and "$($corpo.$k)" -ne '' -and $cmd.Parameters.ContainsKey($k)) {
                $n = 0
                if (-not [int]::TryParse("$($corpo.$k)", [ref]$n)) { throw "Valor inválido em ${k}: '$($corpo.$k)'." }
                $params[$k] = $n
            }
        }
        if ($null -ne $corpo.FontesPersonalizadas -and $cmd.Parameters.ContainsKey('FontesPersonalizadas')) {
            $fontes = @()
            foreach ($f in @($corpo.FontesPersonalizadas)) {
                if ($null -eq $f) { continue }
                $nm = "$($f.Nome)".Trim()
                $url = "$($f.Url)".Trim()
                if (-not $nm -and -not $url) { continue }
                if ($nm -notmatch '^[A-Za-z0-9_.-]{1,40}$') { throw "Nome de lista inválido: '$nm'. Use só letras sem acento, números, ponto, hífen ou sublinhado." }
                if ($url -notmatch '^https://\S+$') { throw "A lista '$nm' precisa de um endereço https://." }
                $fo = New-Object PSObject
                $fo | Add-Member NoteProperty Nome $nm
                $fo | Add-Member NoteProperty Url $url
                $fontes += $fo
            }
            $params['FontesPersonalizadas'] = [object[]]$fontes
        }
        $params['Confirm'] = $false
        $params['ErrorAction'] = 'Stop'
        Set-MDBlockingConfig @params | Out-Null
        $nomes = @()
        foreach ($f in @($params['FontesPersonalizadas'])) { if ($f) { $nomes += $f.Nome } }
        $txt = 'Configuração de bloqueio alterada pelo painel.'
        if ($nomes.Count -gt 0) { $txt += ' Listas próprias: ' + ($nomes -join ', ') + '.' }
        Add-EventoExterno 'Info' 'Bloqueio configurado' $txt
        $o.Add('Ok', $true); $o.Add('Mensagem', 'Configuração salva e aplicada.')
    } catch { $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

if ($Analise) { $sync.ForcarCompleto = $true; $opts.Intervalo = 600 }
function Start-Motor {
    $ps = [powershell]::Create()
    [void]$ps.AddScript($Motor.ToString()).AddArgument($sync).AddArgument($opts)
    return @{ PS = $ps; Handle = $ps.BeginInvoke() }
}
$motorAtual = Start-Motor
function Start-VigiaRecursos {
    $ps = [powershell]::Create()
    [void]$ps.AddScript($VigiaRecursos.ToString()).AddArgument($sync).AddArgument($opts)
    return @{ PS = $ps; Handle = $ps.BeginInvoke() }
}
$vigiaAtual = $null
if (-not $Analise) { $vigiaAtual = Start-VigiaRecursos }

if (-not $Servico) {
    Clear-Host
    if ($Analise) {
        Write-Host "Mais Detect v$VersaoAgente - análise de '$($cfg.Cliente)' em $env:COMPUTERNAME" -ForegroundColor Cyan
        Write-Host 'Analisando esta máquina e a rede. Leva alguns minutos; a janela mostra o resultado e fecha sozinha.' -ForegroundColor DarkGray
    } else {
    Write-Host "Mais Detect v$VersaoAgente - monitorando '$($cfg.Cliente)' em $env:COMPUTERNAME" -ForegroundColor Cyan
    Write-Host "Painel: $Url" -ForegroundColor Cyan
    Write-Host "Deixe esta janela aberta. Para parar, feche a janela ou tecle Ctrl+C." -ForegroundColor DarkGray
    }
    if (-not $Analise) { Write-Host "Para rodar sempre em segundo plano, use Instalar-MaisDetect.cmd." -ForegroundColor DarkGray }
    Write-Host ''
    if (-not $SemNavegador) { [void](Open-Painel $Url) }
}

function Send-Resposta($ctx, [int]$codigo, [string]$tipo, [string]$corpo) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($corpo)
    $ctx.Response.StatusCode = $codigo
    $ctx.Response.ContentType = $tipo
    $ctx.Response.Headers.Add('Cache-Control', 'no-store')
    $ctx.Response.Headers.Add('X-MaisDetect-Versao', $VersaoAgente)
    $ctx.Response.Headers.Add('X-MaisDetect-Aberturas', "$($sync.Aberturas)")
    # Nenhum site pode abrir o painel dentro de uma página dele
    $ctx.Response.Headers.Add('X-Frame-Options', 'DENY')
    $ctx.Response.Headers.Add('X-Content-Type-Options', 'nosniff')
    if ($tipo -like 'text/html*') { $ctx.Response.Headers.Add('Content-Security-Policy', "frame-ancestors 'none'") }
    $ctx.Response.ContentLength64 = $bytes.Length
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.Close()
}

# ---------------------------------------------------------------- Recepção: o painel responde sempre
# Um processo à parte recebe os pedidos. Tela, estado e situação saem na hora; o resto vai para a fila do laço principal.
# Sem isso, uma consulta demorada (servidor grande) fazia a janela dizer que o Mais Detect estava parado.
$Recepcao = {
    param($listener, $sync, $d)
    function Enviar($ctx, [int]$codigo, [string]$tipo, [string]$corpo) {
        $bytes = [Text.Encoding]::UTF8.GetBytes($corpo)
        $h = $ctx.Response
        $h.StatusCode = $codigo
        $h.ContentType = $tipo
        $h.Headers.Add('Cache-Control', 'no-store')
        $h.Headers.Add('X-MaisDetect-Versao', $d.Versao)
        $h.Headers.Add('X-MaisDetect-Aberturas', "$($sync.Aberturas)")
        $h.Headers.Add('X-Frame-Options', 'DENY')
        $h.Headers.Add('X-Content-Type-Options', 'nosniff')
        if ($tipo -like 'text/html*') { $h.Headers.Add('Content-Security-Policy', "frame-ancestors 'none'") }
        $h.ContentLength64 = $bytes.Length
        $h.OutputStream.Write($bytes, 0, $bytes.Length)
        $h.Close()
    }
    # Senha para abrir: a mesma da desinstalação, conferida pelo hash. Quem acerta recebe uma chave de sessão, guardada só na memória.
    if ($d.Trancar) {
        $SenhaDesinstalarSalt = $d.Salt; $SenhaDesinstalarHash = $d.Hash
        Set-Item -Path function:Test-SenhaDesinstalar -Value ([scriptblock]::Create($d.TestSenha))
        # Ligar ou desligar a senha para abrir: a configuração é a mesma do laço principal, não uma cópia
        $cfg = $d.Cfg; $ArqConfig = $d.ArqConfig
        $script:SemRegistro = @()
        foreach ($n in @($d.Funcoes.Keys)) { Set-Item -Path "function:$n" -Value ([scriptblock]::Create($d.Funcoes[$n])) }
    }
    # Trabalho que demora roda à parte e responde sozinho, sem passar pela fila do laço principal nem segurar as outras telas.
    function Rodar-AParte([string]$script, $ctx, $extra) {
        $livre = $false
        [Threading.Monitor]::Enter($sync.SyncRoot)
        try {
            foreach ($k in @($sync.Buscas.Keys)) { if ($sync.Buscas[$k].Handle.IsCompleted) { try { $sync.Buscas[$k].PS.Dispose() } catch {}; $sync.Buscas.Remove($k) } }
            if ($sync.Buscas.Count -lt 3) {
                # Reaproveita o espaço da busca anterior, que já está com o módulo carregado
                $esp = $null
                foreach ($e in @($sync.BuscaEspacos)) { if ("$($e.RunspaceAvailability)" -eq 'Available') { $esp = $e; break } }
                if (-not $esp) { $esp = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace(); $esp.Open(); [void]$sync.BuscaEspacos.Add($esp) }
                $busca = [powershell]::Create()
                $busca.Runspace = $esp
                [void]$busca.AddScript($script).AddArgument($ctx).AddArgument($d).AddArgument($extra)
                $sync.Buscas[[guid]::NewGuid().ToString()] = @{ PS = $busca; Handle = $busca.BeginInvoke() }
                $livre = $true
            }
        } finally { [Threading.Monitor]::Exit($sync.SyncRoot) }
        return $livre
    }
    # Situação do envio ao SOC, para a aba Sistema. A chave da máquina nunca sai daqui.
    function Get-SocPainel {
        $o = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($n in 'Ligado', 'Aguardando', 'RecusarAcoes') { $o.Add($n, $false) }
        foreach ($n in 'Url', 'Cliente', 'Codigo', 'UltimoOk', 'Erro', 'Isolada', 'IsoladaPor') { $o.Add($n, '') }
        try {
            $a = Join-Path $d.DirDados 'soc-envio.json'
            if (-not [IO.File]::Exists($a)) { return $o }
            $c = [IO.File]::ReadAllText($a) | ConvertFrom-Json
            $o['Ligado'] = $true; $o['Url'] = "$($c.Url)"; $o['Cliente'] = "$($c.Cliente)"; $o['Aguardando'] = [bool]$c.Aguardando; $o['Codigo'] = "$($c.Codigo)"; $o['RecusarAcoes'] = [bool]$c.RecusarAcoes
            $a = Join-Path $d.DirDados 'isolamento.json'
            if ([IO.File]::Exists($a)) {
                $i = [IO.File]::ReadAllText($a) | ConvertFrom-Json
                $o['Isolada'] = [datetime]::ParseExact("$($i.AteTicks)", 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal').ToLocalTime().ToString('s'); $o['IsoladaPor'] = "$($i.Quem)".Replace('SOC: ', '')
            }
            $a = Join-Path $d.DirDados 'registros\soc-estado-envio.json'
            if ([IO.File]::Exists($a)) {
                $t = [IO.File]::ReadAllText($a); $e = $t | ConvertFrom-Json
                $o['Erro'] = "$($e.Erro)"
                if ($t -match '"UltimoOk":"([^"]+)"') { $o['UltimoOk'] = $Matches[1] }
            }
        } catch { $o['Erro'] = 'não consegui ler a situação do envio' }
        return $o
    }
    $rsaProva = $null
    function Test-Sessao($req) {
        $ch = "$($req.Headers['X-MaisDetect-Sessao'])"
        if (-not $ch) { $ck = $req.Cookies['mdsessao']; if ($ck) { $ch = "$($ck.Value)" } }
        if ($ch -notmatch '^[0-9a-f]{64}$') { return $false }
        $s = $sync.Sessoes[$ch]
        if (-not $s) { return $false }
        $agora = Get-Date
        # A tela aberta consulta sozinha a cada poucos segundos: 10 minutos sem consulta quer dizer que ela foi fechada
        if (($agora - $s.Uso).TotalMinutes -gt 10 -or ($agora - $s.Desde).TotalHours -gt 12) { $sync.Sessoes.Remove($ch); return $false }
        $s.Uso = $agora
        return $true
    }
    function Entrar($ctx) {
        $req = $ctx.Request
        if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Enviar $ctx 403 'text/plain' 'Proibido'; return }
        $agora = Get-Date
        if (-not "$($req.Headers['X-MaisDetect-Senha'])") { Enviar $ctx 200 'application/json; charset=utf-8' '{"Ok":false,"Mensagem":"A senha não chegou ao Mais Detect. Digite de novo."}'; return }
        $r = Test-SenhaPedido $req
        if (-not $r.Ok) {
            # "Espera" faz a tela aguardar e tentar de novo sozinha, com a senha que já foi digitada
            if ($r.Espera -gt 0 -and $r.Falhas -eq 0) { $txt = '{"Ok":false,"Espera":' + $r.Espera + ',"Mensagem":"Foram 5 senhas erradas seguidas. Até a espera acabar, nem a senha certa entra."}' }
            else { $txt = '{"Ok":false,"Mensagem":"Senha incorreta (tentativa ' + $r.Falhas + ' de 5). Confira Caps Lock e Num Lock, ou marque Mostrar a senha."}' }
            Enviar $ctx 200 'application/json; charset=utf-8' $txt
            return
        }
        foreach ($k in @($sync.Sessoes.Keys)) { $v = $sync.Sessoes[$k]; if ($v -and ($agora - $v.Uso).TotalMinutes -gt 10) { $sync.Sessoes.Remove($k) } }
        $b = New-Object byte[] 32
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
        try { $rng.GetBytes($b) } finally { $rng.Dispose() }
        $ch = [BitConverter]::ToString($b).Replace('-', '').ToLower()
        $sync.Sessoes[$ch] = @{ Desde = $agora; Uso = $agora }
        # O navegador guarda no cookie, que a página não consegue ler; a janela usa o cabeçalho
        if ($req.UserAgent -eq 'MaisDetect-Janela') { $ctx.Response.Headers.Add('X-MaisDetect-Sessao', $ch) } else { $ctx.Response.Headers.Add('Set-Cookie', "mdsessao=$ch; Path=/; HttpOnly; SameSite=Strict") }
        Enviar $ctx 200 'application/json; charset=utf-8' '{"Ok":true,"Mensagem":""}'
    }
    while ($listener.IsListening) {
        # Navegador que fecha no meio do pedido não pode derrubar o monitor
        $ctx = $null
        try { $ctx = $listener.GetContext() } catch { if ($listener.IsListening) { Start-Sleep -Milliseconds 200; continue } else { break } }
        try {
            $req = $ctx.Request
            if ($req.Headers['Host'] -notin @("localhost:$($d.Porta)", "127.0.0.1:$($d.Porta)")) { Enviar $ctx 403 'text/plain' 'Proibido'; continue }
            # Tudo que mostra ou muda alguma coisa só responde depois da senha. A tela em si não traz dado nenhum.
            $rota = $req.Url.AbsolutePath
            if ($rota -eq '/api/pulso') {
                # Para o vigia: há quantos segundos o laço principal deu sinal de vida. Não mostra mais nada.
                $laco = 0
                if ($sync.Pulso) { $laco = [int]((Get-Date) - $sync.Pulso).TotalSeconds }
                Enviar $ctx 200 'application/json; charset=utf-8' ('{"Laco":' + $laco + '}')
                continue
            }
            if ($rota -eq '/api/prova') {
                $n = "$($req.QueryString['n'])"; $ass = ''
                if ($d.Prova -and $n -match '^[0-9a-f]{64}$') {
                    if (-not $rsaProva) {
                        $csp = New-Object Security.Cryptography.CspParameters 24; $csp.Flags = [Security.Cryptography.CspProviderFlags]::UseMachineKeyStore; $csp.KeyContainerName = 'MaisDetect-' + [guid]::NewGuid().ToString('N')
                        $rsaProva = New-Object Security.Cryptography.RSACryptoServiceProvider(2048, $csp); $rsaProva.PersistKeyInCsp = $false; $rsaProva.FromXmlString($d.Prova)
                    }
                    $ass = [Convert]::ToBase64String($rsaProva.SignData([Text.Encoding]::ASCII.GetBytes("MaisDetect-painel|$n"), 'SHA256'))
                }
                Enviar $ctx 200 'application/json; charset=utf-8' ('{"Prova":"' + $ass + '"}')
                continue
            }
            if ($d.Trancar -and -not $sync.SemSenha -and $rota -ne '/') {
                if ($rota -eq '/api/entrar') { Entrar $ctx; continue }
                if (-not (Test-Sessao $req)) {
                    if ($rota -eq '/api/status') { Enviar $ctx 200 'application/json; charset=utf-8' '{"Trancado":true,"Status":"Trancado"}' } else { Enviar $ctx 401 'application/json; charset=utf-8' '{"Ok":false,"Trancado":true,"Erro":"Digite a senha para abrir o Mais Detect.","Mensagem":"Digite a senha para abrir o Mais Detect."}' }
                    continue
                }
            }
            switch ($rota) {
                '/' {
                    # O instalador usa esta conta para saber se a janela ou o navegador abriu mesmo (ele próprio não manda User-Agent)
                    if ($req.UserAgent) {
                        [Threading.Monitor]::Enter($sync.SyncRoot)
                        try { $sync.Aberturas = [int]$sync.Aberturas + 1 } finally { [Threading.Monitor]::Exit($sync.SyncRoot) }
                    }
                    if ("$($req.UserAgent)" -match 'MSIE |Trident/') { Enviar $ctx 200 'text/html; charset=utf-8' $d.HtmlAntigo } else { Enviar $ctx 200 'text/html; charset=utf-8' $d.Html }
                }
                '/api/estado' {
                    $corpo = $sync.JsonEstado
                    # Antes do motor publicar, usa o último estado gravado em disco
                    if (-not $corpo -and [IO.File]::Exists($sync.ArqEstado)) { $corpo = '{"Relatorio":' + [IO.File]::ReadAllText($sync.ArqEstado) + '}' }
                    Enviar $ctx 200 'application/json; charset=utf-8' $corpo
                }
                '/api/status' {
                    $tam = 0
                    if ($sync.JsonEstado) { $tam = $sync.JsonEstado.Length }
                    $ocupado = ''
                    $seg = 0
                    if ($sync.Tarefa) { $seg = [int]((Get-Date) - $sync.TarefaDesde).TotalSeconds; if ($seg -ge 5) { $ocupado = "$($sync.Tarefa)" } }
                    $obj = New-Object System.Collections.Specialized.OrderedDictionary
                    $obj.Add('Status', "$($sync.Status)"); $obj.Add('Proxima', "$($sync.Proxima)"); $obj.Add('UltimaVerificacao', "$($sync.UltimaVerificacao)")
                    $obj.Add('Completa', [bool]$sync.Completa); $obj.Add('Etapa', "$($sync.Etapa)"); $obj.Add('Erro', "$($sync.ErroPainel)"); $obj.Add('Tamanho', $tam)
                    $obj.Add('Ocupado', $ocupado); $obj.Add('OcupadoSegundos', $seg)
                    $obj.Add('Recursos', $sync.Recursos); $obj.Add('Controlador', [bool]$sync.Controlador); $obj.Add('SenhaAbrir', (-not $sync.SemSenha)); $obj.Add('Soc', (Get-SocPainel))
                    Enviar $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -Compress -InputObject $obj)
                }
                '/api/senhaabrir' {
                    if (-not $d.Trancar -or $req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Enviar $ctx 403 'text/plain' 'Proibido'; break }
                    Enviar $ctx 200 'application/json; charset=utf-8' (Invoke-SenhaAbrirPainel $req)
                }
                '/api/soc' {
                    if (-not $d.Trancar -or $req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Enviar $ctx 403 'text/plain' 'Proibido'; break }
                    $msg = ''; $quer = $null
                    try {
                        if (-not $d.ProtectOk) { throw 'A proteção não carregou nesta máquina, e é ela que envia. Instale o Mais Detect de novo.' }
                        $c = Read-Corpo $req
                        if ($null -eq $c -or -not ("$($c.Endereco)".Trim() -or $c.Desligar -eq $true -or $c.Voltar -eq $true -or $c.Aceitar -is [bool])) { throw 'Informe o endereço do SOC.' }
                        Assert-SenhaPainel $req
                        $quer = @{ Endereco = "$($c.Endereco)"; Desligar = ($c.Desligar -eq $true); Voltar = ($c.Voltar -eq $true); Aceitar = $c.Aceitar }
                    } catch { $msg = "$($_.Exception.Message)" }
                    if ($quer) { if (Rodar-AParte $d.LigaSoc $ctx $quer) { break }; $msg = 'O Mais Detect está ocupado com outro pedido. Tente de novo em alguns segundos.' }
                    $o = New-Object System.Collections.Specialized.OrderedDictionary
                    $o.Add('Ok', $false); $o.Add('Mensagem', $msg)
                    Enviar $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -Compress -InputObject $o)
                }
                '/api/verificar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Enviar $ctx 403 'text/plain' 'Proibido'; break }
                    if ($req.QueryString['completo'] -eq '1') { $sync.ForcarCompleto = $true } else { $sync.VerificarAgora = $true }
                    $sync.Log.Enqueue(('[{0}] Verificação pedida pelo painel.' -f (Get-Date -Format 'dd/MM HH:mm:ss')))
                    Enviar $ctx 202 'application/json' '{"ok":true}'
                }
                '/api/protecao/descobrir' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Enviar $ctx 403 'text/plain' 'Proibido'; break }
                    # Não passa pela fila: se o monitor estiver no meio de uma verificação, a busca começa na hora do mesmo jeito.
                    $livre = $false
                    if ($d.ProtectOk) { $livre = Rodar-AParte $d.BuscaIps $ctx $null }
                    if (-not $livre) { $sync.Fila.Enqueue(@{ Ctx = $ctx; Em = (Get-Date) }); [void]$sync.Sinal.Set() }
                }
                default {
                    $sync.Fila.Enqueue(@{ Ctx = $ctx; Em = (Get-Date) })
                    [void]$sync.Sinal.Set()
                }
            }
        } catch {
            try { $ctx.Response.Abort() } catch {}
        }
    }
}
# Liga ou desliga o envio ao SOC pela aba Sistema
$LigaSoc = {
    param($ctx, $d, $quer)
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        if (-not (Get-Module MaisDetect.Protect)) { Import-Module $d.Protect -ErrorAction Stop }
        if ($quer.Desligar) { [void](Disconnect-MDSoc -ErrorAction Stop); $m = 'Esta máquina não envia mais nada ao SOC.' }
        elseif ($quer.Voltar) { Restore-MDSocNetwork -ErrorAction Stop; $m = 'A máquina voltou à rede. O SOC foi avisado.' }
        elseif ($quer.Aceitar -is [bool]) {
            Set-MDSocAction -Aceitar $quer.Aceitar -ErrorAction Stop
            $m = 'A equipe do SOC não consegue mais agir nesta máquina. As informações continuam sendo enviadas.'
            if ($quer.Aceitar) { $m = 'A equipe do SOC já pode agir nesta máquina, sempre com motivo e código do celular.' }
        }
        else {
            $cli = "$($d.Cfg.Cliente)"
            if ($cli -eq 'SemCliente') { $cli = '' }
            [void](Connect-MDSoc -Endereco $quer.Endereco -Cliente $cli -ErrorAction Stop)
            $s = Get-MDSocStatus
            $m = "Esta máquina entrou no SOC, no cliente $($s.Cliente). Ela aparece lá com dados em até 1 minuto."
            if ($s.Aguardando) { $m = "O pedido chegou ao SOC. Falta a equipe aceitar lá. Código para conferir: $($s.Codigo)." }
            if (-not (Get-MDSentinelStatus).Rodando) { $m += ' Atenção: a proteção está desligada, e é ela que envia. Ligue na aba Proteção.' }
        }
        $o.Add('Ok', $true); $o.Add('Mensagem', $m)
    } catch { $o.Clear(); $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject $o))
        $h = $ctx.Response
        $h.ContentType = 'application/json; charset=utf-8'
        $h.Headers.Add('Cache-Control', 'no-store')
        $h.Headers.Add('X-MaisDetect-Versao', $d.Versao)
        $h.Headers.Add('X-Content-Type-Options', 'nosniff')
        $h.ContentLength64 = $bytes.Length
        $h.OutputStream.Write($bytes, 0, $bytes.Length)
        $h.Close()
    } catch { try { $ctx.Response.Abort() } catch {} }
}
# Busca de IPs do botão "Descobrir IPs": roda à parte e responde sozinha
$BuscaIps = {
    param($ctx, $d)
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $ini = Get-Date
    try {
        if (-not (Get-Module MaisDetect.Protect)) { Import-Module $d.Protect -ErrorAction Stop }
        $carga = ((Get-Date) - $ini).TotalSeconds
        $r = Get-MDConnectedIp -Dias 7 -ErrorAction Stop
        $o.Add('Ok', $true); $o.Add('Dias', $r.Dias); $o.Add('Lista', @($r.Lista)); $o.Add('Avisos', @($r.Avisos))
    } catch { $o.Clear(); $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    try {
        $seg = ((Get-Date) - $ini).TotalSeconds
        if ($seg -ge 10) { Add-Content -LiteralPath $d.Log -Encoding UTF8 -Value ('[{0}] [Demora] procura de IPs levou {1} s ({2} s só para carregar o módulo).' -f (Get-Date -Format 'dd/MM HH:mm:ss'), [int]$seg, [int]$carga) }
    } catch {}
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -Depth 4 -InputObject $o))
        $h = $ctx.Response
        $h.ContentType = 'application/json; charset=utf-8'
        $h.Headers.Add('Cache-Control', 'no-store')
        $h.Headers.Add('X-MaisDetect-Versao', $d.Versao)
        $h.Headers.Add('X-Content-Type-Options', 'nosniff')
        $h.ContentLength64 = $bytes.Length
        $h.OutputStream.Write($bytes, 0, $bytes.Length)
        $h.Close()
    } catch { try { $ctx.Response.Abort() } catch {} }
}
# O painel prova à janela que é o Mais Detect de verdade: com ele parado, outro programa poderia escutar na porta e pedir a senha.
# A chave particular só administrador lê; a pública e a porta ficam na pasta instalada, que só administrador grava.
function Get-ChaveProva {
    $pasta = Join-Path $env:ProgramFiles 'MaisDetect'
    if ($Analise -or -not [IO.File]::Exists((Join-Path $pasta 'MaisDetect.ps1'))) { return '' }
    $pub = Join-Path $pasta 'painel.json'
    try {
        $dir = Join-Path $pasta 'chave'; $arq = Join-Path $dir 'painel.xml'
        if (-not [IO.File]::Exists($arq)) {
            [void][IO.Directory]::CreateDirectory($dir)
            & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls devolveu $LASTEXITCODE" }
            $csp = New-Object Security.Cryptography.CspParameters 24; $csp.Flags = [Security.Cryptography.CspProviderFlags]::UseMachineKeyStore; $csp.KeyContainerName = 'MaisDetect-' + [guid]::NewGuid().ToString('N')
            $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider(2048, $csp); $rsa.PersistKeyInCsp = $false
            [IO.File]::WriteAllText($arq, $rsa.ToXmlString($true)); $rsa.Clear()
        }
        $xml = [IO.File]::ReadAllText($arq)
        $x = [xml]$xml
        $publica = "<RSAKeyValue><Modulus>$($x.RSAKeyValue.Modulus)</Modulus><Exponent>$($x.RSAKeyValue.Exponent)</Exponent></RSAKeyValue>"
        # Confere aqui o par de chaves: prova que não funciona trancaria a janela para todo mundo.
        $csp = New-Object Security.Cryptography.CspParameters 24; $csp.Flags = [Security.Cryptography.CspProviderFlags]::UseMachineKeyStore; $csp.KeyContainerName = 'MaisDetect-' + [guid]::NewGuid().ToString('N')
        $r1 = New-Object Security.Cryptography.RSACryptoServiceProvider(2048, $csp); $r1.PersistKeyInCsp = $false; $r1.FromXmlString($xml)
        $b = [Text.Encoding]::ASCII.GetBytes('teste'); $as = $r1.SignData($b, 'SHA256'); $r1.FromXmlString($publica)
        $certa = $r1.VerifyData($b, 'SHA256', $as); $r1.Clear()
        if (-not $certa) { throw 'o par de chaves não confere' }
        [IO.File]::WriteAllText($pub, (ConvertTo-Json -Compress -InputObject @{ Porta = [int]$cfg.Porta; Chave = $publica }))
        return $xml
    } catch {
        # Sem a prova a janela funciona como antes: melhor do que ninguém conseguir abrir.
        try { [IO.File]::Delete($pub) } catch { }
        try { Add-Content -LiteralPath (Join-Path $DirDados 'maisdetect.log') -Encoding UTF8 -Value ('[{0}] [Aviso] Prova do painel: {1}' -f (Get-Date -Format 'dd/MM HH:mm:ss'), $_.Exception.Message) } catch { }
        return ''
    }
}
$script:ChaveProva = $null
function Start-Recepcao {
    if ($null -eq $script:ChaveProva) { $script:ChaveProva = Get-ChaveProva }
    if (-not $sync.Sessoes) { $sync.Sessoes = [hashtable]::Synchronized(@{}) }
    if (-not $sync.Travas) { $sync.Travas = [hashtable]::Synchronized(@{}) }
    $sync.SemSenha = ($cfg.SenhaAbrir -eq $false)   # só o não escrito desliga: valor estranho no arquivo mantém a senha
    $funcoes = @{}
    foreach ($n in 'Invoke-SenhaAbrirPainel', 'Get-ContaPedido', 'Test-SenhaPedido', 'Assert-SenhaPainel', 'Read-Corpo', 'Add-EventoExterno') { $funcoes[$n] = (Get-Item -LiteralPath "function:$n").ScriptBlock.ToString() }
    $dados = @{ Prova = $script:ChaveProva; Cfg = $cfg; ArqConfig = $ArqConfig; Funcoes = $funcoes; Versao = $VersaoAgente; Porta = $cfg.Porta; Html = $PainelHtml; HtmlAntigo = $NavegadorAntigoHtml
        Trancar = (-not $Analise); Salt = $SenhaDesinstalarSalt; Hash = $SenhaDesinstalarHash; TestSenha = ${function:Test-SenhaDesinstalar}.ToString()
        ProtectOk = [bool]$ProtectOk; Protect = (Join-Path $ProtectDir 'MaisDetect.Protect.psd1'); BuscaIps = $BuscaIps.ToString(); LigaSoc = $LigaSoc.ToString(); DirDados = $DirDados; Log = (Join-Path $DirDados 'maisdetect.log') }
    $ps = [powershell]::Create()
    [void]$ps.AddScript($Recepcao.ToString()).AddArgument($listener).AddArgument($sync).AddArgument($dados)
    return @{ PS = $ps; Handle = $ps.BeginInvoke() }
}

# O que o laço principal está fazendo: aparece na janela, e o que passar de 10 segundos fica no maisdetect.log
function Write-Demora([string]$Nome, [double]$Segundos) {
    if ($Segundos -lt 10) { return }
    try { Add-Content -LiteralPath (Join-Path $DirDados 'maisdetect.log') -Encoding UTF8 -Value ('[{0}] [Demora] {1} levou {2} s.' -f (Get-Date -Format 'dd/MM HH:mm:ss'), $Nome, [int]$Segundos) } catch {}
}
function Enter-Tarefa([string]$Nome) { $sync.TarefaDesde = Get-Date; $sync.Tarefa = $Nome }
function Exit-Tarefa {
    if (-not $sync.Tarefa) { return }
    $nome = "$($sync.Tarefa)"
    $sync.Tarefa = ''
    Write-Demora $nome ((Get-Date) - $sync.TarefaDesde).TotalSeconds
}

# Consultas demoradas do Protect rodam à parte, cada uma no seu espaço. Pedidos iguais esperam a mesma resposta.
$script:Consultas = @{}
$script:EspacosConsulta = @{}
$CodigoConsulta = @{
    'consulta da proteção' = 'try { $r.Status = Get-MDProtectionStatus -ErrorAction Stop } catch { $r.Erro = "$($_.Exception.Message)" }; if (Get-Command Get-MDSuggestedAllowlist -ErrorAction SilentlyContinue) { try { $r.Redes = @(Get-MDSuggestedAllowlist | ForEach-Object { "$_" }) } catch {} }; if ($p.Assinaturas -and (Get-Command Get-MDSignatureStatus -ErrorAction SilentlyContinue)) { try { $r.Assinaturas = @(Get-MDSignatureStatus -ErrorAction Stop) } catch {} }'
    'consulta das correções' = 'try { $r.Reforcos = @(Get-MDHardeningStatus); $r.Acoes = @(Get-MDAction -Status Ativa) } catch { $r.Erro = "$($_.Exception.Message)" }'
    'procura de IPs' = 'try { $r.R = Get-MDConnectedIp -Dias 7 -ErrorAction Stop } catch { $r.Erro = "$($_.Exception.Message)" }'
    'consulta das regras' = 'try { $r.Regras = @(Get-MDRule); $r.Essenciais = @(Get-MDEssentialMachine); $r.Winthor = Get-MDWinthorConfig; $r.Reforco = Get-MDReinforced; $r.HoraMemoria = Get-MDMemoryHour (Import-MDPolicy); $r.Instalada = [bool](Get-MDSentinelStatus).Instalada } catch { $r.Erro = "$($_.Exception.Message)" }'
    'consulta das recomendações' = 'try { if ($p.Procurar) { [void](Update-MDRecommendation) }; $r.Aprendizado = Get-MDLearningStatus; $r.Itens = @(Get-MDRecommendation) } catch { $r.Erro = "$($_.Exception.Message)" }'
    'consulta dos logs' = 'try { $x = Get-MDRegistro @p; $r.Json = ConvertTo-Json -Compress -Depth 4 -InputObject $x } catch { $r.Erro = "$($_.Exception.Message)" }'
    'atualização das listas' = 'try { Update-MDThreatList -Forcar -Confirm:$false -ErrorAction Stop | Out-Null } catch { $r.Erro = "$($_.Exception.Message)" }'
}
# -Chave separa pedidos do mesmo tipo com filtros diferentes (Logs); até 4 por vez, cada um no seu espaço.
function Start-Consulta([string]$Nome, $ctx, [hashtable]$Params, [scriptblock]$Montar, [string]$Chave) {
    $id = $Nome
    if ($Chave) { $id = "$Nome|$Chave" }
    if ($script:Consultas.ContainsKey($id)) { [void]$script:Consultas[$id].Ctxs.Add($ctx); return }
    $esp = $Nome
    if ($Chave) {
        $usados = @($script:Consultas.Values | ForEach-Object { $_.Espaco })
        $esp = ''
        foreach ($n in 1..4) { if (-not $esp -and $usados -notcontains "$Nome $n") { $esp = "$Nome $n" } }
        if (-not $esp) { Send-Resposta $ctx 200 'application/json; charset=utf-8' '{"Erro":"Muitas consultas ao mesmo tempo. Tente de novo em instantes."}'; return }
    }
    $rs = $script:EspacosConsulta[$esp]
    if (-not $rs -or "$($rs.RunspaceStateInfo.State)" -ne 'Opened') {
        $rs = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
        $rs.Open()
        $script:EspacosConsulta[$esp] = $rs
    }
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript('param($m, $p) $r = @{ Erro = "" }; try { if (-not (Get-Module MaisDetect.Protect)) { Import-Module $m -ErrorAction Stop } } catch { $r.Erro = "$($_.Exception.Message)"; return $r }; ' + $CodigoConsulta[$Nome] + '; $r')
    [void]$ps.AddArgument((Join-Path $ProtectDir 'MaisDetect.Protect.psd1')).AddArgument($Params)
    $ctxs = New-Object System.Collections.ArrayList
    [void]$ctxs.Add($ctx)
    $script:Consultas[$id] = @{ PS = $ps; Handle = $ps.BeginInvoke(); Ctxs = $ctxs; Montar = $Montar; Desde = (Get-Date); Espaco = $esp }
}
function Complete-Consultas {
    foreach ($nome in @($script:Consultas.Keys)) {
        $c = $script:Consultas[$nome]
        if (-not $c.Handle.IsCompleted) { continue }
        $script:Consultas.Remove($nome)
        Write-Demora $nome.Split('|')[0] ((Get-Date) - $c.Desde).TotalSeconds
        $pre = $null
        try { $pre = @($c.PS.EndInvoke($c.Handle) | Where-Object { $_ -is [hashtable] })[-1] } catch { $pre = @{ Erro = "$($_.Exception.Message)" } }
        if (-not $pre) { $pre = @{ Erro = 'A consulta não terminou.' } }
        try { $c.PS.Dispose() } catch {}
        $json = ''
        try { $json = & $c.Montar $pre } catch { $json = ConvertTo-Json -Compress -InputObject @{ Ok = $false; Disponivel = $false; Motivo = "$($_.Exception.Message)"; Mensagem = "$($_.Exception.Message)" } }
        foreach ($x in $c.Ctxs) { try { Send-Resposta $x 200 'application/json; charset=utf-8' $json } catch { $sync.Log.Enqueue("[Aviso] $nome não foi entregue: $($_.Exception.Message)"); try { $x.Response.Abort() } catch {} } }
    }
}

# ---------------------------------------------------------------- Cliente de análise (só leitura)
# Começa a análise da rede sozinho e manda máquina + rede para o Mais Detect Central a cada resultado novo.
$script:AnaliseAssinatura = ''
$script:AnaliseEnvios = New-Object System.Collections.ArrayList
$script:AnaliseRedeIniciada = $false
$proxAnalise = (Get-Date).AddSeconds(25)

function Start-AnaliseRede {
    if (-not $RedeOk) { $script:AnaliseRedeErro = "$RedeErro"; $sync.Log.Enqueue("[Erro] Análise da rede: $RedeErro"); return }
    if ($RedeSync.Rodando) { return }
    $faixas = @(Get-RedeFaixasSugeridas)
    if ($faixas.Count -eq 0) { $script:AnaliseRedeErro = 'Esta máquina não tem endereço de rede interna (privada): não há rede do cliente para verificar.'; $sync.Log.Enqueue('[Alerta] Análise da rede: não achei rede privada nesta máquina.'); return }
    Write-Host ("Analisando a rede {0}: procurando máquinas (ping, portas TCP e ARP) e testando as vulnerabilidades de cada uma..." -f ($faixas -join ', ')) -ForegroundColor Cyan
    if ($RedeSync.PS) { try { $RedeSync.PS.Dispose() } catch { } ; $RedeSync.PS = $null }
    $RedeSync.Rodando = $true; $RedeSync.Erro = ''; $RedeSync.ErroAvisado = $false; $RedeSync.Cancelado = $false; $RedeSync.AvisoOui = ''; $RedeSync.Concluiu = ''
    $RedeSync.Fase = 'Preparando'; $RedeSync.Etapa = 'Iniciando'; $RedeSync.Inicio = (Get-Date).ToString('s'); $RedeSync.Fim = ''
    $ps = [powershell]::Create()
    [void]$ps.AddScript($RedeMotor.ToString())
    [void]$ps.AddArgument($RedeSync).AddArgument($RedeFonte).AddArgument($DirDados).AddArgument([string[]]$faixas).AddArgument([bool]$Analise).AddArgument("$($cfg.Cliente)").AddArgument($ArqRede).AddArgument($DirRedeHist)
    $RedeSync.PS = $ps
    $RedeSync.Handle = $ps.BeginInvoke()
    $sync.Log.Enqueue(('[{0}] Análise da rede iniciada: {1}' -f (Get-Date -Format 'dd/MM HH:mm:ss'), ($faixas -join ', ')))
}

if ($Analise -and $AnaliseCentral -and [string]$AnaliseCentral.Pin -and -not ('MaisDetectPin' -as [type])) {
    # A Central usa certificado próprio: em vez da cadeia, confere a impressão digital (SHA-256) que veio no cliente.json.
    # Só vale para o endereço da Central; o resto continua com a validação normal do Windows.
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
        [MaisDetectPin]::Ativar(([Uri][string]$AnaliseCentral.Url).Host, [string]$AnaliseCentral.Pin)
    } catch { Write-Host "Aviso: não consegui ativar a conferência do certificado da Central: $($_.Exception.Message)" -ForegroundColor Yellow }
}

function Send-AnaliseCentral {
    if (-not $AnaliseCentral -or -not $AnaliseCentral.Url -or -not $AnaliseCentral.Token) { return }
    $utf8 = New-Object Text.UTF8Encoding($false)
    if (-not (Test-Path -LiteralPath $sync.ArqEstado)) { return }
    $estadoTxt = [IO.File]::ReadAllText($sync.ArqEstado, $utf8).Trim([char]0xFEFF, ' ', "`r", "`n", "`t")
    if (-not $estadoTxt.StartsWith('{')) { return }
    $redeTxt = 'null'
    $redeFim = ''
    if (-not $RedeSync.Rodando -and (Test-Path -LiteralPath $ArqRede)) {
        $redeTxt = [IO.File]::ReadAllText($ArqRede, $utf8).Trim([char]0xFEFF, ' ', "`r", "`n", "`t")
        if (-not $redeTxt.StartsWith('{')) { $redeTxt = 'null' }
        $redeFim = "$((Get-Item -LiteralPath $ArqRede).LastWriteTimeUtc.Ticks)"
    }
    if ($redeTxt -eq 'null') {
        # a análise da rede falhou: a Central fica sabendo o motivo
        $errR = "$($RedeSync.Erro)"
        if (-not $errR) { $errR = "$($script:AnaliseRedeErro)" }
        if ($errR) { $redeTxt = '{"Erro":' + (ConvertTo-Json -InputObject $errR -Compress) + ',"Faixas":[],"Dispositivos":[],"Achados":[],"Pontuacao":0}' }
    }
    $coleta = ''
    $m = [regex]::Match($estadoTxt, '"DataColeta"\s*:\s*"([^"]+)"')
    if ($m.Success) { $coleta = $m.Groups[1].Value }
    $assin = "$coleta|$redeFim"
    if ($assin -eq $script:AnaliseAssinatura) { return }
    $script:AnaliseAssinatura = $assin
    $coletaUtc = ''
    try { $coletaUtc = ([datetime]::Parse($coleta, [Globalization.CultureInfo]::InvariantCulture)).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch {}
    $extra = '"Modo":"Analise","Plataforma":"Windows","Enviador":"analise-' + $VersaoAgente + '","DataColetaUtc":"' + $coletaUtc + '","Rede":' + $redeTxt + ','
    $corpo = '{' + $extra + $estadoTxt.Substring(1)
    $bytes = $utf8.GetBytes($corpo)
    $url = ([string]$AnaliseCentral.Url).TrimEnd('/') + '/api/coleta'
    $tok = [string]$AnaliseCentral.Token
    $envio = {
        param($u, $t, [byte[]]$b, $sy)
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            $cab = @{ Authorization = "Bearer $t" }
            $r = Invoke-WebRequest -Uri $u -Method Post -Body $b -ContentType 'application/json; charset=utf-8' -Headers $cab -UseBasicParsing -TimeoutSec 120
            $sy.Log.Enqueue(('[{0}] Resultado enviado para o Mais Detect Central ({1} KB, HTTP {2}).' -f (Get-Date -Format 'dd/MM HH:mm:ss'), [math]::Round($b.Length / 1KB), $r.StatusCode))
            $sy.AnaliseEnvio = 'ok'
        } catch {
            $sy.Log.Enqueue("[Erro] Envio para o Mais Detect Central: $($_.Exception.Message)")
            $sy.AnaliseEnvio = "erro: $($_.Exception.Message)"
        }
    }
    foreach ($ant in @($script:AnaliseEnvios)) { if ($ant.Handle.IsCompleted) { try { $ant.PS.Dispose() } catch {} ; $script:AnaliseEnvios.Remove($ant) } }
    $sync.AnaliseEnvio = 'enviando'
    $ps = [powershell]::Create()
    [void]$ps.AddScript($envio.ToString()).AddArgument($url).AddArgument($tok).AddArgument($bytes).AddArgument($sync)
    $h = $ps.BeginInvoke()
    [void]$script:AnaliseEnvios.Add(@{ PS = $ps; Handle = $h })
}

$script:AnaliseMaqOk = $false
$script:AnaliseFase = ''
$script:AnaliseTentativas = 0
$script:AnaliseSair = $false
$script:AnaliseEnviou = $false

function Show-AnaliseResumo {
    $utf8 = New-Object Text.UTF8Encoding($false)
    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor Cyan
    try {
        $e = [IO.File]::ReadAllText($sync.ArqEstado, $utf8) | ConvertFrom-Json
        $cr = 0; $al = 0
        if ($e.Resumo) { $cr = [int]$e.Resumo.Critico; $al = [int]$e.Resumo.Alerta }
        Write-Host (" Esta máquina ($env:COMPUTERNAME): pontuação {0}  ({1} crítico(s), {2} alerta(s))" -f $e.Pontuacao, $cr, $al) -ForegroundColor White
        foreach ($a in @($e.Achados | Where-Object { $_.Status -eq 'Critico' -or $_.Status -eq 'Alerta' } | Sort-Object { if ($_.Status -eq 'Critico') { 0 } else { 1 } } | Select-Object -First 20)) {
            $cor = 'Yellow'
            if ($a.Status -eq 'Critico') { $cor = 'Red' }
            Write-Host ("   [{0}] {1}" -f $a.Status, $a.Item) -ForegroundColor $cor
        }
    } catch { Write-Host " Não consegui ler o resultado desta máquina: $($_.Exception.Message)" -ForegroundColor Yellow }
    $errR = "$($RedeSync.Erro)"
    if (-not $errR) { $errR = "$($script:AnaliseRedeErro)" }
    if ($errR) {
        Write-Host ''
        Write-Host " Rede: a análise não rodou: $errR" -ForegroundColor Red
    } elseif (Test-Path -LiteralPath $ArqRede) {
        try {
            $r = [IO.File]::ReadAllText($ArqRede, $utf8) | ConvertFrom-Json
            $ds = @($r.Dispositivos)
            Write-Host ''
            Write-Host (" REDE: pontuação {0}" -f $r.Pontuacao) -ForegroundColor White
            $fd = @($r.FaixasDescricao | Where-Object { $_ })
            if ($fd.Count -eq 0) { $fd = @($r.Faixas) }
            foreach ($f in $fd) { Write-Host "   faixa $f" -ForegroundColor Gray }
            Write-Host ("   {0} endereço(s) verificados, {1} aparelho(s) responderam além desta máquina (ping {2}, portas TCP {3}, ARP {4}) em {5} s" -f $r.EnderecosVerificados, $r.Responderam, $r.PorPing, $r.PorPortas, $r.PorArp, $r.Segundos) -ForegroundColor Gray
            foreach ($d in $ds) {
                if ($d.EstaMaquina) { continue }
                $cor = 'Gray'
                if ($d.Pior -eq 'Critico') { $cor = 'Red' } elseif ($d.Pior -eq 'Alerta') { $cor = 'Yellow' }
                $nome = "$($d.Nome)"
                if (-not $nome) { $nome = "$($d.Fabricante)" }
                $portas = (@($d.Portas) | ForEach-Object { "$_" }) -join ','
                if (-not $portas) { $portas = 'nenhuma porta aberta' }
                Write-Host ("   {0,-15} {1,-28} {2,-24} portas: {3}" -f $d.IP, ($nome + ''), ("$($d.Tipo) $($d.SO)").Trim(), $portas) -ForegroundColor $cor
                foreach ($a in @($d.Achados | Where-Object { $_.Status -eq 'Critico' -or $_.Status -eq 'Alerta' })) {
                    $c2 = 'Yellow'
                    if ($a.Status -eq 'Critico') { $c2 = 'Red' }
                    Write-Host ("       [{0}] {1}" -f $a.Status, $a.Titulo) -ForegroundColor $c2
                }
            }
            foreach ($a in @($r.Achados | Where-Object { $_.Status -eq 'Critico' -or $_.Status -eq 'Alerta' } | Where-Object { $_.Codigo -in @('RedePlana', 'RiscoRelay') })) {
                Write-Host ("   [{0}] {1}" -f $a.Status, $a.Titulo) -ForegroundColor Yellow
            }
            foreach ($av in @($r.Avisos)) { if ($av) { Write-Host "   Aviso: $av" -ForegroundColor DarkYellow } }
        } catch {}
    }
    Write-Host ('=' * 70) -ForegroundColor Cyan
    if ($script:AnaliseEnviou) { Write-Host " Resultado enviado para a Central ($($AnaliseCentral.Url))." -ForegroundColor Green }
    elseif ($AnaliseCentral -and $AnaliseCentral.Url) { Write-Host " Não consegui enviar para a Central: $($sync.AnaliseEnvio)" -ForegroundColor Red }
    else { Write-Host ' Sem Central configurada: o resultado ficou só nesta tela.' -ForegroundColor Yellow }
}

# Cliente de análise: verificação completa -> análise da rede -> envio -> resumo na tela -> sai
function Step-Analise {
    if (-not $script:AnaliseRedeIniciada) {
        $script:AnaliseRedeIniciada = $true
        try { Start-AnaliseRede } catch { $sync.Log.Enqueue("[Erro] Análise da rede: $($_.Exception.Message)") }
    }
    if (-not $script:AnaliseMaqOk) {
        if ($sync.Completa -and $sync.UltimaVerificacao -and "$($sync.Status)" -ne 'Verificando') {
            $script:AnaliseMaqOk = $true
            if ($RedeSync.Rodando) { Write-Host 'Verificação desta máquina concluída. Terminando a análise da rede...' -ForegroundColor Cyan }
        }
        return
    }
    if ($RedeSync.Rodando) { return }
    if ($script:AnaliseFase -eq '') {
        if (-not $AnaliseCentral -or -not $AnaliseCentral.Url -or -not $AnaliseCentral.Token) { $script:AnaliseFase = 'fim' }
        else {
            $script:AnaliseTentativas++
            $script:AnaliseAssinatura = ''
            Write-Host 'Enviando o resultado para a Central...' -ForegroundColor Cyan
            Send-AnaliseCentral
            $script:AnaliseFase = 'enviando'
            return
        }
    }
    if ($script:AnaliseFase -eq 'enviando') {
        $st = "$($sync.AnaliseEnvio)"
        if ($st -eq 'ok') { $script:AnaliseEnviou = $true; $script:AnaliseFase = 'fim' }
        elseif ($st -like 'erro*') {
            if ($script:AnaliseTentativas -lt 3) { $script:AnaliseFase = ''; $sync.AnaliseEnvio = '' }
            else { $script:AnaliseFase = 'fim' }
        }
        if ($script:AnaliseFase -ne 'fim') { return }
    }
    Show-Log
    Show-AnaliseResumo
    $script:AnaliseSair = $true
}

if ($Analise) {
    Write-Host ''
    Write-Host 'CLIENTE DE ANÁLISE: só leitura. Nada é instalado nem alterado nesta máquina.' -ForegroundColor Green
    Write-Host "Resultados em $DirDados" -ForegroundColor DarkGray
    if ($AnaliseCentral -and $AnaliseCentral.Url) { Write-Host "Enviando para o Mais Detect Central: $($AnaliseCentral.Url)" -ForegroundColor DarkGray }
    else { Write-Host 'Sem cliente.json: o resultado fica só nesta pasta (não vai para a Central).' -ForegroundColor Yellow }
    Write-Host ''
}

# ---------------------------------------------------------------- Pedidos do SOC que são do painel: análise, limpeza e contas
# Chegam por arquivo, deixados pelo módulo Protect numa pasta onde só administrador grava (Send-MDSocPanelOrder).
$script:SocTarefa = $null
$script:SocProx = [datetime]::MinValue

function Get-ArqSoc([string]$nome) { Join-Path (Join-Path $DirDados 'soc-ordens') $nome }

function Step-PedidoSoc {
    $arq = Get-ArqSoc 'painel.pedido.json'
    if ([IO.File]::Exists($arq)) {
        $x = $null
        try { $x = [IO.File]::ReadAllText($arq) | ConvertFrom-Json } finally { [IO.File]::Delete($arq) }
        if ($x) {
            try { Invoke-PedidoSoc $x }
            catch { Write-MDSocResult -Id ([long]$x.Id) -Estado 'Falhou' -Texto "$($_.Exception.Message)" }
        }
    }
    if ($script:SocTarefa -and (Get-Date) -ge $script:SocProx) { $script:SocProx = (Get-Date).AddSeconds(8); Update-TarefaSoc }
}

function Set-TarefaSoc($t) {
    # Guardada em disco: se o Mais Detect reiniciar no meio da análise, o resultado ainda chega ao SOC.
    $script:SocTarefa = $t
    $script:SocProx = [datetime]::MinValue
    $a = Get-ArqSoc 'analise.json'
    if ($t) { [IO.File]::WriteAllText($a, (ConvertTo-Json -Compress -InputObject $t)) } else { [IO.File]::Delete($a) }
}

function Invoke-PedidoSoc($x) {
    $id = [long]$x.Id
    $de = "pelo $($x.Quem)"
    if ($x.Tipo -eq 'conta') {
        $p = "$($x.Par.Usuario)".Split('\\')
        $nome = $p[-1]
        if ($p.Count -gt 1 -and $p[0] -ne $env:COMPUTERNAME) { throw "$($x.Par.Usuario) é uma conta do domínio. Desative no controlador de domínio." }
        $c = @(Get-ContasLocais | Where-Object { $_.Nome -eq $nome })
        if ($c.Count -ne 1) { throw "Não existe a conta local '$nome' nesta máquina. Conta de domínio se desativa no controlador de domínio." }
        $ativa = [bool]$x.Par.Ativa
        $verbo = 'desativada'
        if ($ativa) { $verbo = 'ativada' }
        if ($c[0].Ativa -eq $ativa) { Write-MDSocResult -Id $id -Estado 'Feita' -Texto "A conta $nome já estava $verbo."; return }
        if ($c[0].Trava) { throw $c[0].Trava }
        Set-ContaLocalAtiva $c[0] $ativa
        $extra = ''
        if (-not $ativa -and $c[0].Sessao) { $extra = ' Ela está com sessão aberta: derrube a sessão para tirá-la agora.' }
        Add-EventoExterno 'Info' "Conta $verbo" "Conta local '$nome' $verbo $de."
        Write-MDSocResult -Id $id -Estado 'Feita' -Texto "Conta $nome $verbo.$extra"
        $sync.VerificarAgora = $true
        return
    }
    if (-not $LimpezaOk) { throw 'A Limpeza não está disponível nesta máquina.' }
    if ($x.Tipo -eq 'pararanalise') {
        if (-not (Stop-LimpezaVarredura)) { throw 'Não há análise em andamento.' }
        Write-MDSocResult -Id $id -Estado 'Feita' -Texto 'A análise está parando.'
        return
    }
    if ($x.Tipo -eq 'analise') {
        $ped = New-Object System.Collections.Specialized.OrderedDictionary
        $prof = [bool]$x.Par.Profunda
        $ped.Add('Caminho', ''); $ped.Add('SemSistema', $false); $ped.Add('Profunda', $prof)
        New-LimpezaAnalise 'varrer' $ped @() $null
        Add-EventoExterno 'Info' 'Limpeza de malware' "Varredura iniciada $de (não altera nada)."
    } else {
        Start-LimpezaItens ([pscustomobject]@{ Nome = "$($x.Par.Analise)"; Selecionados = @($x.Par.Itens); ApagarDeVez = $false; Defender = ''; Reparar = $false; Blindar = $false; IsolarRede = $false }) $de
    }
    $pasta = Split-Path -Leaf $script:LimpTarefa.Pasta
    Set-TarefaSoc ([pscustomobject]@{ Id = $id; Tipo = "$($x.Tipo)"; Nome = $pasta })
}

function Update-TarefaSoc {
    $t = $script:SocTarefa
    if ($script:LimpTarefa -and $script:LimpTarefa.Pasta -and (Split-Path -Leaf $script:LimpTarefa.Pasta) -eq $t.Nome) {
        $j = ConvertFrom-Json (Get-LimpezaJson)
        $txt = 'Análise em andamento'
        if ($t.Tipo -eq 'limpeza') { $txt = 'Limpeza em andamento' }
        if ([long]$j.Arquivos -gt 0) { $txt += ', ' + ([long]$j.Arquivos).ToString('N0', [Globalization.CultureInfo]::GetCultureInfo('pt-BR')) + ' arquivos vistos' }
        if ("$($j.Fase)") { $txt += ". $($j.Fase)" }
        Write-MDSocResult -Id ([long]$t.Id) -Estado 'Andamento' -Texto $txt
        return
    }
    $u = $script:LimpUltima
    $rel = Read-LimpezaTexto (Join-Path (Join-Path $LimpezaSaida "$($t.Nome)") 'relatorio.json')
    $r = $null
    if ($rel) { try { $r = ConvertFrom-LimpezaJson $rel } catch { $r = $null } }
    if (-not $r) {
        $m = 'A análise parou antes do fim. Não considere a máquina limpa.'
        if ($t.Tipo -eq 'limpeza') { $m = 'A limpeza parou antes do fim. Não considere a máquina limpa.' }
        if ($script:LimpMotivo) { $m += " Motivo: $($script:LimpMotivo)"; $script:LimpMotivo = '' }
        Write-MDSocResult -Id ([long]$t.Id) -Estado 'Falhou' -Texto $m
        Set-TarefaSoc $null
        return
    }
    $l = New-Object System.Collections.ArrayList
    $n = -1
    foreach ($a in @($r.achados)) {
        $n++
        if (-not $a -or $l.Count -ge 1000) { continue }
        $i = New-Object System.Collections.Specialized.OrderedDictionary
        $pode = ($a.Nivel -ne 'INFO' -and [bool]"$($a.Acao)" -and "$($a.Acao)" -ne 'manual')
        $i.Add('N', $n); $i.Add('Nivel', "$($a.Nivel)"); $i.Add('Categoria', "$($a.Categoria)"); $i.Add('Alvo', (Hide-MDSecret "$($a.Alvo)")); $i.Add('Motivo', "$($a.Motivo)"); $i.Add('Pode', $pode); $i.Add('Resultado', "$($a.Resultado)")
        [void]$l.Add($i)
    }
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Analise', "$($t.Nome)"); $o.Add('Limpeza', ($t.Tipo -eq 'limpeza')); $o.Add('Incompleto', [bool]$r.incompleto)
    foreach ($k in 'confirmados', 'suspeitos', 'criptografados') { $o.Add($k, [int]$r.$k) }
    $o.Add('Achados', $l.ToArray())
    $msg = "Terminou: $([int]$r.confirmados) confirmados, $([int]$r.suspeitos) suspeitos."
    if ($u -and $u['Nome'] -eq $t.Nome -and $u['Mensagem']) { $msg = "$($u['Mensagem'])".Replace(' Abra a aba Limpeza para tratar.', '') }
    Write-MDSocResult -Id ([long]$t.Id) -Estado 'Feita' -Texto $msg -Progresso 100 -Json (ConvertTo-Json -Compress -Depth 4 -InputObject $o)
    Set-TarefaSoc $null
}

if ($ProtectOk -and -not $Analise) {
    try { $a = Get-ArqSoc 'analise.json'; if ([IO.File]::Exists($a)) { $script:SocTarefa = [IO.File]::ReadAllText($a) | ConvertFrom-Json } } catch { }
}

# O Agendador abre o painel com prioridade baixa: com um minerador ocupando a CPU, ele nunca responderia.
if ($Servico) { try { (Get-Process -Id $PID).PriorityClass = 'AboveNormal' } catch { $sync.Log.Enqueue("[Aviso] Prioridade: $($_.Exception.Message)") } }
$script:AtalhoRefeito = $false
$recepcoes = @((Start-Recepcao), (Start-Recepcao))
$proxGarantia = (Get-Date).AddSeconds(5)
$proxSentinela = (Get-Date).AddSeconds(20)
try { Update-RegrasMotor } catch { $sync.Log.Enqueue("[Erro] Regras: $($_.Exception.Message)") }
try {
    while ($listener.IsListening) {
        $pedido = $null
        $sync.Pulso = Get-Date
        while (-not $sync.Fila.TryDequeue([ref]$pedido)) {
            $sync.Pulso = Get-Date
            try { Complete-Consultas } catch {}
            $esperaMs = 300
            if ($script:Consultas.Count -gt 0) { $esperaMs = 60 }
            if ($sync.Sinal.WaitOne($esperaMs)) { continue }
            if (-not $listener.IsListening) { break }
            Show-Log
            for ($ir = 0; $ir -lt $recepcoes.Count; $ir++) {
                if ($recepcoes[$ir].Handle.IsCompleted -and $listener.IsListening) {
                    foreach ($err in $recepcoes[$ir].PS.Streams.Error) { $sync.Log.Enqueue("[Erro] Painel: $err") }
                    $recepcoes[$ir].PS.Dispose()
                    $recepcoes[$ir] = Start-Recepcao
                }
            }
            if ($sync.SenhasErradas) {
                $sidErrou = "$($sync.SenhasErradas)".TrimEnd('|'); $sync.SenhasErradas = ''; $quemErrou = 'conta não identificada'
                if ($sidErrou) { $quemErrou = "conta $sidErrou"; try { $quemErrou = 'conta ' + (New-Object Security.Principal.SecurityIdentifier($sidErrou)).Translate([Security.Principal.NTAccount]).Value } catch {} }
                Add-EventoExterno 'Alerta' 'Senha errada no painel' "Cinco senhas erradas seguidas no Mais Detect, por um programa da $quemErrou. Se não foi a sua equipe, há um programa tentando entrar."
            }
            try { Write-RegistrosPendentes } catch {}
            if ($RedeOk) { try { Test-RedeConcluida } catch {} }
            if ($LimpezaOk) { try { Test-LimpezaConcluida } catch {} }
            if ($ProtectOk -and -not $Analise) { try { Step-PedidoSoc } catch { $sync.Log.Enqueue("[Erro] Pedido do SOC: $($_.Exception.Message)") } }
            try { Test-InstalacaoConcluida } catch {}
            if ($ImplantaOk) { try { Test-ImplantaConcluida } catch {} }
            # Proteção sempre ativa: confere logo ao iniciar e a cada 30 minutos
            if ($Analise -and (Get-Date) -ge $proxAnalise) {
                $proxAnalise = (Get-Date).AddSeconds(5)
                try { Step-Analise } catch { $sync.Log.Enqueue("[Erro] Análise: $($_.Exception.Message)"); $script:AnaliseFase = 'fim' }
                if ($script:AnaliseSair) { break }
            }
            if (-not $Analise -and ((Get-Date) -ge $proxGarantia -or ($script:GarantiaJa -and (Get-Date) -ge $script:GarantiaJa))) {
                $script:GarantiaJa = $null
                $proxGarantia = (Get-Date).AddMinutes(30)
                Enter-Tarefa 'conferência da proteção'
                try { Invoke-GarantirProtecao } catch {}
                Exit-Tarefa
            }
            # Monitor em segundo plano (Sentinela): religa se parou ou travou
            if (-not $Analise -and (Get-Date) -ge $proxSentinela) {
                $proxSentinela = (Get-Date).AddMinutes(2)
                try { Update-RegrasMotor } catch {}
                if ($ProtectOk -and -not (Test-Instalando) -and (Get-Command Invoke-MDSentinelWatchdog -ErrorAction SilentlyContinue)) {
                    Enter-Tarefa 'conferência do monitor'
                    try { Invoke-MDSentinelWatchdog | Out-Null } catch {}
                    Exit-Tarefa
                    Enter-Tarefa 'autoproteção'
                    try { Invoke-MDSelfGuard | Out-Null } catch {}
                    Exit-Tarefa
                    # O antivírus barrou os programas com o nome Mais Detect: o atalho também volta para o powershell.exe
                    if ($Servico -and -not $script:AtalhoRefeito -and [IO.File]::Exists((Join-Path $DirDados 'guarda\sem-programa.txt'))) {
                        $script:AtalhoRefeito = $true
                        try { [void](New-AtalhoPainel (Join-Path $env:ProgramFiles 'MaisDetect\MaisDetect.Janela.ps1') $Url) } catch {}
                    }
                }
            }
            if ($vigiaAtual -and $vigiaAtual.Handle.IsCompleted -and -not $sync.Parar) {
                $vigiaAtual.PS.Dispose()
                $vigiaAtual = Start-VigiaRecursos
            }
            if ($motorAtual.Handle.IsCompleted) {
                foreach ($err in $motorAtual.PS.Streams.Error) { $sync.Log.Enqueue("[Erro] Motor: $err") }
                $sync.Log.Enqueue('[Erro] O motor parou; reiniciando em 30 segundos.')
                Show-Log
                $motorAtual.PS.Dispose()
                Start-Sleep -Seconds 30
                $sync.Parar = $false
                $motorAtual = Start-Motor
            }
        }
        if ($script:AnaliseSair) { break }
        if (-not $pedido) { continue }
        $ctx = $pedido.Ctx
        try {
            $req = $ctx.Request
            # A janela já desistiu deste pedido: não gasta tempo com ele
            if ($req.UserAgent -eq 'MaisDetect-Janela' -and $req.HttpMethod -eq 'GET' -and ((Get-Date) - $pedido.Em).TotalSeconds -gt 280) { $ctx.Response.Abort(); continue }
            Enter-Tarefa "$($req.Url.AbsolutePath)"
            # Cliente de análise: nenhuma rota que altera a máquina responde
            if ($Analise -and $req.HttpMethod -eq 'POST' -and $req.Url.AbsolutePath -notin @('/api/verificar', '/api/rede/iniciar', '/api/rede/parar')) {
                Send-Resposta $ctx 403 'application/json; charset=utf-8' '{"Ok":false,"Mensagem":"Cliente de análise: nada é alterado nesta máquina."}'
                continue
            }
            # Sem senha para abrir, qualquer programa desta máquina alcança o painel: toda mudança pede a senha. Os pedidos do SOC
            # chegam por arquivo (Step-PedidoSoc), não por aqui.
            if (-not $Analise -and $req.Headers['X-MaisDetect'] -and (Test-RotaPedeSenha $req.HttpMethod $req.Url.AbsolutePath ([bool]$sync.SemSenha))) {
                $semOk = ''
                try { Assert-SenhaPainel $req } catch { $semOk = "$($_.Exception.Message)" }
                if ($semOk) { Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -Compress -InputObject @{ Ok = $false; Mensagem = $semOk }); continue }
            }
            switch ($req.Url.AbsolutePath) {
                '/api/correcoes' {
                    if ($ProtectOk) { Start-Consulta 'consulta das correções' $ctx @{} { param($pre) Get-CorrecoesJson $pre } }
                    else { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-CorrecoesJson) }
                }
                '/api/corrigir' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-CorrecoesPainel $req)
                }
                '/api/fecharportas' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-FecharPortasPainel $req)
                }
                '/api/protecao' {
                    if ($ProtectOk) { Start-Consulta 'consulta da proteção' $ctx @{ Assinaturas = [bool](-not $script:AssinCache -or ((Get-Date) - $script:AssinCache.Quando).TotalMinutes -ge 9) } { param($pre) Get-ProtecaoJson $pre } }
                    else { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-ProtecaoJson) }
                }
                '/api/regras' {
                    if ($req.HttpMethod -eq 'POST') {
                        if (-not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                        Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-SalvarRegrasPainel $req)
                    } elseif ($ProtectOk) { Start-Consulta 'consulta das regras' $ctx @{} { param($pre) Get-RegrasJson $pre } }
                    else { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-RegrasJson) }
                }
                '/api/recomendacoes' {
                    if ($req.HttpMethod -eq 'POST') {
                        if (-not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                        Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-RecomendacaoPainel $req)
                    } elseif ($ProtectOk) { $proc = ($req.QueryString['procurar'] -eq '1'); Start-Consulta 'consulta das recomendações' $ctx @{ Procurar = $proc } { param($pre) Get-RecomendacoesJson $pre } }
                    else { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-RecomendacoesJson) }
                }
                '/api/implantacao' {
                    if ($req.HttpMethod -eq 'POST') {
                        if (-not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                        Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-ImplantaPainel $req)
                    } else { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-ImplantaJson ($req.QueryString['atualizar'] -eq '1')) }
                }
                '/api/regras/testar' {
                    if ($req.HttpMethod -eq 'POST' -and -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-TesteRegrasJson ($req.HttpMethod -eq 'POST'))
                }
                '/api/logs' {
                    if ($ProtectOk) { Write-RegistrosPendentes; Start-Consulta 'consulta dos logs' $ctx (Get-FiltroLogs $req.QueryString) { param($pre) if ($pre.Json) { $pre.Json } else { ConvertTo-Json -Compress -InputObject @{ Erro = "$($pre.Erro)" } } } "$($req.Url.Query)" }
                    else { Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -Compress -InputObject @{ Erro = "$ProtectErro" }) }
                }
                '/api/logs/bloquear' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-BloquearAgoraPainel $req)
                }
                '/api/ignorar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-IgnorarPainel $req)
                }
                '/api/ignorar/voltar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-VoltarIgnoradoPainel $req)
                }
                '/api/protecao/instalacao' { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-InstalacaoJson) }
                '/api/protecao/instalar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-InstalarProtecaoPainel $req)
                }
                '/api/protecao/descobrir' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    if ($ProtectOk) { Start-Consulta 'procura de IPs' $ctx @{} { param($pre) Invoke-DescobrirIpsPainel $pre } } else { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-DescobrirIpsPainel) }
                }
                '/api/protecao/listas' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    if ($ProtectOk) { Start-Consulta 'atualização das listas' $ctx @{} { param($pre) Invoke-AtualizarListasPainel $pre } } else { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-AtualizarListasPainel) }
                }
                '/api/bloqueio/automatica' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-AutomaticaPainel $req)
                }
                '/api/bloqueio/pausar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-PausarBloqueioPainel $req)
                }
                '/api/bloqueio/salvar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-SalvarBloqueioPainel $req)
                }
                '/api/protecao/testeminerador' {
                    if ($req.HttpMethod -eq 'POST' -and -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-TesteMineradorJson ($req.HttpMethod -eq 'POST'))
                }
                '/api/protecao/remover' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-RemoverProtecaoPainel $req)
                }
                '/api/rede' {
                    if (-not $RedeOk) { Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -Compress -InputObject @{ Disponivel = $false; Motivo = $RedeErro }); break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-RedeJson ($req.QueryString['resultado'] -eq '1'))
                }
                '/api/rede/iniciar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    if (-not $RedeOk) { Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -Compress -InputObject @{ Ok = $false; Mensagem = $RedeErro }); break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-IniciarRedePainel $req)
                }
                '/api/rede/parar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    if ($RedeOk) { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-PararRedePainel) } else { Send-Resposta $ctx 200 'application/json' '{"Ok":false}' }
                }
                '/api/limpeza' {
                    if (-not $LimpezaOk) { Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -Compress -InputObject @{ Disponivel = $false; Motivo = $LimpezaErro }); break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-LimpezaJson)
                }
                '/api/limpeza/analise' {
                    $corpoL = ''
                    try { $corpoL = Get-LimpezaAnaliseJson "$($req.QueryString['nome'])" } catch { $corpoL = ConvertTo-Json -Compress -InputObject @{ Ok = $false; Mensagem = "$($_.Exception.Message)" } }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' $corpoL
                }
                '/api/limpeza/relatorio' {
                    $corpoL = ''
                    try { $corpoL = Read-LimpezaTexto (Join-Path (Get-LimpezaPasta "$($req.QueryString['nome'])") 'relatorio.html') } catch { $corpoL = '' }
                    if ($corpoL) { Send-Resposta $ctx 200 'text/html; charset=utf-8' $corpoL } else { Send-Resposta $ctx 404 'text/plain; charset=utf-8' 'Relatório não encontrado.' }
                }
                { $_ -in '/api/limpeza/iniciar', '/api/limpeza/limpar', '/api/limpeza/parar', '/api/limpeza/restaurar', '/api/limpeza/recuperar', '/api/limpeza/rede', '/api/limpeza/regras' } {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    if (-not $LimpezaOk) { Send-Resposta $ctx 200 'application/json; charset=utf-8' (ConvertTo-Json -Compress -InputObject @{ Ok = $false; Mensagem = $LimpezaErro }); break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-LimpezaPainel $req ($req.Url.AbsolutePath.Substring(13)))
                }
                '/api/alertas' { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-AlertasJson) }
                '/api/alertas/salvar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-SalvarAlertasPainel $req)
                }
                '/api/alertas/testar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-TestarAlertasPainel $req)
                }
                '/api/contas' { Send-Resposta $ctx 200 'application/json; charset=utf-8' (Get-ContasJson) }
                '/api/contas/alterar' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-ContasPainel $req)
                }
                '/api/desfazer' {
                    if ($req.HttpMethod -ne 'POST' -or -not $req.Headers['X-MaisDetect']) { Send-Resposta $ctx 403 'text/plain' 'Proibido'; break }
                    Send-Resposta $ctx 200 'application/json; charset=utf-8' (Invoke-DesfazerPainel $req)
                }
                default { Send-Resposta $ctx 404 'text/plain' 'Não encontrado' }
            }
        } catch {
            try { $sync.Log.Enqueue("[Erro] Pedido $($req.Url.AbsolutePath): $($_.Exception.Message)") } catch {}
            try { $ctx.Response.Abort() } catch {}
        } finally { Exit-Tarefa }
    }
} finally {
    $sync.Parar = $true
    if ($RedeOk) { try { Invoke-PararRedePainel | Out-Null } catch {} }
    if ($LimpezaOk) { try { Stop-LimpezaVarredura | Out-Null } catch {} }   # uma limpeza em andamento continua até o fim
    try { $listener.Stop(); $listener.Close() } catch {}
    try { [void]$motorAtual.PS.BeginStop($null, $null) } catch {}
    if ($vigiaAtual) { try { [void]$vigiaAtual.PS.BeginStop($null, $null) } catch {} }
    if (-not $Servico -and -not $Analise) { Write-Host 'Mais Detect parado.' -ForegroundColor Yellow }
}
if ($Analise) {
    $codigo = 0
    if ($AnaliseCentral -and $AnaliseCentral.Url -and -not $script:AnaliseEnviou) { $codigo = 2 }
    [Environment]::Exit($codigo)
}
