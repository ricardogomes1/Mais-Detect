#Requires -Version 5.1
<#
    Mais Detect - Módulo de proteção (v1)

    Princípios:
      * Toda ação que muda a máquina pede confirmação (ConfirmImpact = 'High').
        Use -WhatIf para só ver o que seria feito.
      * Toda ação é registrada num diário (journal.json) com os dados para desfazer.
        Undo-MDAction reverte uma ação, ou todas as ações de um cliente.
      * Tudo é marcado com o ClientId da política ativa, para gerir vários clientes.
#>

Set-StrictMode -Version 2.0

# ---------------------------------------------------------------------------
# Configuração e caminhos
# ---------------------------------------------------------------------------

$script:MDRuleGroup = 'MaisDetect'
$script:MDLogonAuditGuid = '{0CCE9215-69AE-11D9-BED3-08002B2CF623}'   # Logon (subcategoria de auditoria)
$script:MDProcessAuditGuid = '{0CCE922B-69AE-11D9-BED3-08002B2CF623}' # Criação de processo (evento 4688)

function Get-MDDataPath {
    if ($env:MAISDETECT_HOME) { $base = $env:MAISDETECT_HOME }
    else { $base = Join-Path $env:ProgramData 'MaisDetect' }
    if (-not (Test-Path -LiteralPath $base)) {
        New-Item -ItemType Directory -Path $base -Force | Out-Null
    }
    return $base
}

function Get-MDJournalPath { Join-Path (Get-MDDataPath) 'journal.json' }
function Get-MDPolicyPath  { Join-Path (Get-MDDataPath) 'policy.json' }

# Portas com histórico de ataques. Usado para classificar risco no inventário.
$script:MDRiskyPorts = @{
    21   = @{ Servico = 'FTP';               Risco = 'Alto';  Motivo = 'Credenciais em texto puro' }
    23   = @{ Servico = 'Telnet';            Risco = 'Alto';  Motivo = 'Credenciais em texto puro' }
    135  = @{ Servico = 'RPC';               Risco = 'Alto';  Motivo = 'Movimento lateral e exploits RPC' }
    137  = @{ Servico = 'NetBIOS-NS';        Risco = 'Médio'; Motivo = 'Vazamento de informação / spoofing' }
    138  = @{ Servico = 'NetBIOS-DGM';       Risco = 'Médio'; Motivo = 'Vazamento de informação' }
    139  = @{ Servico = 'NetBIOS-SSN';       Risco = 'Alto';  Motivo = 'SMB legado' }
    445  = @{ Servico = 'SMB';               Risco = 'Alto';  Motivo = 'Ransomware / EternalBlue / movimento lateral' }
    1433 = @{ Servico = 'SQL Server';        Risco = 'Alto';  Motivo = 'Força bruta em banco de dados' }
    3306 = @{ Servico = 'MySQL';             Risco = 'Alto';  Motivo = 'Força bruta em banco de dados' }
    3389 = @{ Servico = 'RDP';               Risco = 'Alto';  Motivo = 'Força bruta e ransomware' }
    5432 = @{ Servico = 'PostgreSQL';        Risco = 'Alto';  Motivo = 'Força bruta em banco de dados' }
    5900 = @{ Servico = 'VNC';               Risco = 'Alto';  Motivo = 'Acesso remoto com senha fraca' }
    5985 = @{ Servico = 'WinRM HTTP';        Risco = 'Médio'; Motivo = 'Execução remota' }
    5986 = @{ Servico = 'WinRM HTTPS';       Risco = 'Médio'; Motivo = 'Execução remota' }
}

# ---------------------------------------------------------------------------
# Política por cliente
# ---------------------------------------------------------------------------

function Get-MDDefaultPolicy {
    [pscustomobject]@{
        ClientId           = 'padrao'
        ClientName         = 'Sem cliente definido'
        Allowlist          = @('127.0.0.1/32', '::1/128')
        BruteForce         = [pscustomobject]@{
            JanelaMinutos   = 60
            LimiteFalhas    = 10
            DuracaoBloqueioHoras = 24     # 0 = permanente
            Automatico      = $true       # tarefa agendada bloqueia sem perguntar
            MaxBloqueiosPorRodada = 20    # trava de segurança por execução
            RajadaFalhas    = 2           # 2 ou mais falhas do mesmo IP...
            RajadaSegundos  = 3           # ...dentro de 3 segundos = bloqueio
        }
        PortasParaBloquear = @()          # ex.: @(@{Porta=445; Protocolo='TCP'})
        PortasPermitidas   = @()          # portas abertas de propósito: não geram aviso
        IntervaloMinutos   = 5            # rodada da tarefa periódica
        BloqueioPausado    = $false       # Stop-MDBlocking: força bruta e listas só registram
        PausadoEm          = $null
        Reforcos           = @()          # ex.: @('SMBv1Desligado','RdpNla')
        ListasAmeacas      = [pscustomobject]@{
            Ativo          = $true
            Fontes         = @('spamhaus-drop-v4', 'spamhaus-drop-v6')
            IntervaloHoras = 24           # Spamhaus pede no máximo 1 download por dia
            IntervaloPersonalizadasHoras = 6   # listas próprias (FontesPersonalizadas)
            FontesPersonalizadas = @()    # ex.: @(@{Nome='minha-lista'; Url='https://.../lista.txt'}) - uma IP/CIDR por linha
        }
        Ransomware         = [pscustomobject]@{
            Ativo                = $true
            IsolarSMB            = $true  # na detecção, bloqueia SMB (445/139) de saída para proteger pastas da rede
            SuspenderProcesso    = $true  # na detecção, suspende (pausa) o processo suspeito; reversível
            RenomeacoesLimite    = 100    # renomeações de arquivos em C:\Users...
            RenomeacoesSegundos  = 10     # ...dentro deste tempo = alerta
            RespostaEmRenomeacao = $false # renomeação em massa só alerta (pode ser o usuário)
            CifragemLimite       = 6      # Sentinela: arquivos com conteúdo cifrado...
            CifragemSegundos     = 60     # ...dentro deste tempo = criptografia em massa
            RespostaEmCifragem   = $true  # criptografia em massa confirmada = resposta automática
            BloquearOrigemRede   = $true  # cifrando pasta compartilhada: bloqueia o computador de origem (mesmo da rede liberada)
            VigiarTodosDiscos    = $true  # além de C:\Users, vigia os outros discos fixos e as pastas compartilhadas
            PastasExtras         = @()    # outras pastas de dados a vigiar
        }
    }
}

function Import-MDPolicy {
    <#
    .SYNOPSIS
        Lê uma política de cliente (JSON). Sem -Path, usa a política instalada na máquina,
        ou a política padrão se nenhuma foi instalada.
    #>
    [CmdletBinding()]
    param([string]$Path)

    if (-not $Path) { $Path = Get-MDPolicyPath }
    $default = Get-MDDefaultPolicy
    if (-not (Test-Path -LiteralPath $Path)) { return $default }

    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $raw.ClientId -or ($raw.ClientId -notmatch '^[A-Za-z0-9_.-]{1,40}$')) {
        throw "Política inválida em '$Path': ClientId é obrigatório e só pode ter letras, números, '.', '_' e '-' (até 40)."
    }

    foreach ($prop in 'ClientName', 'Allowlist', 'PortasParaBloquear', 'PortasPermitidas', 'IntervaloMinutos', 'BloqueioPausado', 'PausadoEm', 'Reforcos') {
        if (-not ($raw.PSObject.Properties.Name -contains $prop)) {
            $raw | Add-Member -NotePropertyName $prop -NotePropertyValue $default.$prop
        }
    }
    foreach ($grupo in 'BruteForce', 'ListasAmeacas', 'Ransomware') {
        if (-not ($raw.PSObject.Properties.Name -contains $grupo) -or $null -eq $raw.$grupo) {
            $raw | Add-Member -NotePropertyName $grupo -NotePropertyValue $default.$grupo -Force
            continue
        }
        foreach ($prop in $default.$grupo.PSObject.Properties.Name) {
            if (-not ($raw.$grupo.PSObject.Properties.Name -contains $prop)) {
                $raw.$grupo | Add-Member -NotePropertyName $prop -NotePropertyValue $default.$grupo.$prop
            }
        }
    }
    # Loopback sempre na lista de exceção.
    $raw.Allowlist = @(@($raw.Allowlist) + @('127.0.0.1/32', '::1/128') | Select-Object -Unique)
    foreach ($entry in $raw.Allowlist) {
        if (-not (Test-MDIpSpec $entry)) { throw "Allowlist: '$entry' não é um IP ou CIDR válido." }
    }
    foreach ($p in @($raw.PortasParaBloquear)) {
        $n = 0
        if (-not [int]::TryParse([string]$p.Porta, [ref]$n) -or $n -lt 1 -or $n -gt 65535) { throw "PortasParaBloquear: porta inválida '$($p.Porta)'." }
        if (($p.PSObject.Properties.Name -contains 'Protocolo') -and ($p.Protocolo -notin 'TCP', 'UDP')) { throw "PortasParaBloquear: protocolo inválido '$($p.Protocolo)'." }
    }
    foreach ($r in @($raw.Reforcos)) {
        if (-not $script:MDHardening.Contains($r)) {
            throw "Reforço desconhecido na política: '$r'. Válidos: $($script:MDHardening.Keys -join ', ')"
        }
    }
    return $raw
}

function Install-MDPolicy {
    <#
    .SYNOPSIS
        Instala a política de um cliente nesta máquina (copia para ProgramData\MaisDetect\policy.json).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Path)

    $policy = Import-MDPolicy -Path $Path   # valida antes de instalar
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Instalar política do cliente '$($policy.ClientId)'")) {
        Copy-Item -LiteralPath $Path -Destination (Get-MDPolicyPath) -Force
        Write-Verbose "Política '$($policy.ClientId)' instalada."
    }
}

# ---------------------------------------------------------------------------
# Utilitários de IP
# ---------------------------------------------------------------------------

function Test-MDIpSpec {
    param([string]$Spec)
    $parts = $Spec -split '/'
    if ($parts.Count -gt 2) { return $false }
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$ip)) { return $false }
    if ($parts.Count -eq 2) {
        $bits = 0
        if (-not [int]::TryParse($parts[1], [ref]$bits)) { return $false }
        $max = if ($ip.AddressFamily -eq 'InterNetworkV6') { 128 } else { 32 }
        if ($bits -lt 0 -or $bits -gt $max) { return $false }
    }
    return $true
}

function Test-MDIpInRange {
    <#
    .SYNOPSIS
        Verdadeiro se o IP está dentro do IP/CIDR informado (IPv4 e IPv6).
    #>
    param([Parameter(Mandatory)][string]$IpAddress, [Parameter(Mandatory)][string]$Range)

    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($IpAddress, [ref]$ip)) { return $false }
    $parts = $Range -split '/'
    $net = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$net)) { return $false }

    # Normaliza IPv4 mapeado em IPv6 (::ffff:1.2.3.4)
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ($net.IsIPv4MappedToIPv6) { $net = $net.MapToIPv4() }
    if ($ip.AddressFamily -ne $net.AddressFamily) { return $false }

    $ipBytes  = $ip.GetAddressBytes()
    $netBytes = $net.GetAddressBytes()
    $bits = if ($parts.Count -eq 2) { [int]$parts[1] } else { $ipBytes.Length * 8 }

    for ($i = 0; $i -lt $ipBytes.Length; $i++) {
        $remaining = $bits - ($i * 8)
        if ($remaining -le 0) { break }
        $mask = if ($remaining -ge 8) { 0xFF } else { (0xFF -shl (8 - $remaining)) -band 0xFF }
        if (($ipBytes[$i] -band $mask) -ne ($netBytes[$i] -band $mask)) { return $false }
    }
    return $true
}

function Test-MDAllowlisted {
    param([string]$IpAddress, [object[]]$Allowlist)
    foreach ($range in $Allowlist) {
        if (Test-MDIpInRange -IpAddress $IpAddress -Range $range) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------------
# Diário de ações (base do "desfazer")
# ---------------------------------------------------------------------------

function Read-MDJournal {
    $path = Get-MDJournalPath
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    $text = Get-Content -LiteralPath $path -Raw -Encoding UTF8
    if (-not $text -or -not $text.Trim()) { return @() }
    # ForEach-Object desembrulha o array (no PS 5.1 o ConvertFrom-Json emite o array como um só objeto)
    return @($text | ConvertFrom-Json | ForEach-Object { $_ })
}

function Write-MDJournal {
    param([object[]]$Entries)
    $path = Get-MDJournalPath
    $tmp  = "$path.tmp"
    $json = ConvertTo-Json -InputObject @($Entries) -Depth 8
    Set-Content -LiteralPath $tmp -Value $json -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $path -Force
}

$script:MDLockDepth = 0
$script:MDLockStream = $null

function Invoke-MDJournalLocked {
    # Trava por arquivo (journal.lock) para a tarefa periódica, a tarefa por evento e o administrador
    # não gravarem o diário ao mesmo tempo. Reentrante dentro do mesmo processo.
    param([Parameter(Mandatory)][scriptblock]$Script)
    if ($script:MDLockDepth -eq 0) {
        $lockPath = Join-Path (Get-MDDataPath) 'journal.lock'
        $deadline = (Get-Date).AddSeconds(30)
        while (-not $script:MDLockStream) {
            try {
                $script:MDLockStream = [System.IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
            } catch [System.IO.IOException] {
                if ((Get-Date) -gt $deadline) { throw "Diário ocupado há mais de 30 s ($lockPath)." }
                Start-Sleep -Milliseconds 200
            }
        }
    }
    $script:MDLockDepth++
    try { & $Script }
    finally {
        $script:MDLockDepth--
        if ($script:MDLockDepth -eq 0 -and $script:MDLockStream) { $script:MDLockStream.Dispose(); $script:MDLockStream = $null }
    }
}

function Add-MDJournalEntry {
    param(
        [Parameter(Mandatory)][string]$Tipo,
        [Parameter(Mandatory)][string]$Alvo,
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][hashtable]$Desfazer,
        [string]$Motivo,
        [Nullable[datetime]]$ExpiraEm
    )
    # PS 5.1: nada de if/pipeline/comando dentro de literal @{} (erro "tipos de argumento não correspondem").
    $expiraTxt = $null
    if ($ExpiraEm) { $expiraTxt = ([datetime]$ExpiraEm).ToString('o') }
    $newId  = New-MDId
    $agora  = (Get-Date).ToString('o')
    $undoObj = [pscustomobject]$Desfazer
    $entry = [pscustomobject]@{
        Id        = $newId
        CriadoEm  = $agora
        Maquina   = $env:COMPUTERNAME
        Usuario   = "$env:USERDOMAIN\$env:USERNAME"
        ClientId  = $ClientId
        Tipo      = $Tipo
        Alvo      = $Alvo
        Motivo    = $Motivo
        ExpiraEm  = $expiraTxt
        Desfazer  = $undoObj
        Status    = 'Ativa'
        DesfeitoEm = $null
    }
    Invoke-MDJournalLocked { Write-MDJournal (@(Read-MDJournal) + $entry) }
    return $entry
}

function Get-MDAction {
    <#
    .SYNOPSIS
        Lista as ações registradas (bloqueios e reforços), com filtro por cliente e status.
    #>
    [CmdletBinding()]
    param(
        [string]$ClientId,
        [ValidateSet('Ativa', 'Desfeita', 'Todas')][string]$Status = 'Ativa',
        [string]$Id
    )
    $items = @(Read-MDJournal)
    if ($Id)       { $items = @($items | Where-Object Id -eq $Id) }
    if ($ClientId) { $items = @($items | Where-Object ClientId -eq $ClientId) }
    if ($Status -ne 'Todas') { $items = @($items | Where-Object Status -eq $Status) }
    return $items
}

function New-MDId { ([guid]::NewGuid().ToString('N')).Substring(0, 12) }

function New-MDRuleName {
    param([string]$ClientId, [string]$Kind)
    "MaisDetect-$ClientId-$Kind-$(New-MDId)"
}

# ---------------------------------------------------------------------------
# 1) Portas expostas
# ---------------------------------------------------------------------------

function Get-MDExposedPort {
    <#
    .SYNOPSIS
        Lista portas escutando em interfaces de rede (não apenas localhost), com processo e risco.
    #>
    [CmdletBinding()]
    param([switch]$SomenteRisco)

    $procs = @{}
    Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }

    $loopback = @('127.0.0.1', '::1')
    $tcp = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $loopback -notcontains $_.LocalAddress } |
        ForEach-Object { [pscustomobject]@{ Protocolo = 'TCP'; Endereco = $_.LocalAddress; Porta = [int]$_.LocalPort; PID = $_.OwningProcess } }
    $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
        Where-Object { $loopback -notcontains $_.LocalAddress } |
        ForEach-Object { [pscustomobject]@{ Protocolo = 'UDP'; Endereco = $_.LocalAddress; Porta = [int]$_.LocalPort; PID = $_.OwningProcess } }

    $blocked = @(Get-MDAction -Status Ativa | Where-Object Tipo -eq 'BloqueioPorta')

    $result = foreach ($e in @($tcp) + @($udp) | Sort-Object Protocolo, Porta, Endereco -Unique) {
        if (-not $e) { continue }
        $info = $script:MDRiskyPorts[$e.Porta]
        $isBlocked = [bool]($blocked | Where-Object { $_.Desfazer.Porta -eq $e.Porta -and $_.Desfazer.Protocolo -eq $e.Protocolo })
        $servico = ''; $risco = 'Baixo'; $motivo = ''
        if ($info) { $servico = $info.Servico; $risco = $info.Risco; $motivo = $info.Motivo }
        $procName = $procs[[int]$e.PID]
        [pscustomobject]@{
            Protocolo   = $e.Protocolo
            Porta       = $e.Porta
            Endereco    = $e.Endereco
            Processo    = $procName
            PID         = $e.PID
            Servico     = $servico
            Risco       = $risco
            Motivo      = $motivo
            BloqueadaPorMaisDetect = $isBlocked
        }
    }
    if ($SomenteRisco) { $result = $result | Where-Object Risco -ne 'Baixo' }
    return @($result)
}

function Block-MDPort {
    <#
    .SYNOPSIS
        Cria regra de firewall de entrada bloqueando uma porta. Pede confirmação; reversível com Undo-MDAction.
    .EXAMPLE
        Block-MDPort -Porta 445 -Protocolo TCP -Motivo 'SMB exposto'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][ValidateRange(1, 65535)][int]$Porta,
        [Parameter(ValueFromPipelineByPropertyName)][ValidateSet('TCP', 'UDP')][string]$Protocolo = 'TCP',
        [string]$Motivo = 'Porta exposta',
        [object]$Policy
    )
    begin { if (-not $Policy) { $Policy = Import-MDPolicy } }
    process {
        $existing = Get-MDAction -Status Ativa -ClientId $Policy.ClientId |
            Where-Object { $_.Tipo -eq 'BloqueioPorta' -and $_.Desfazer.Porta -eq $Porta -and $_.Desfazer.Protocolo -eq $Protocolo }
        if ($existing) { Write-Warning "Porta $Protocolo/$Porta já está bloqueada (ação $($existing[0].Id))."; return }

        $target = "$Protocolo/$Porta"
        if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Bloquear entrada na porta $target (cliente $($Policy.ClientId))")) {
            $name = New-MDRuleName -ClientId $Policy.ClientId -Kind 'Porta'
            New-NetFirewallRule -Name $name -DisplayName "Mais Detect: bloqueio $target" -Group $script:MDRuleGroup `
                -Description "Cliente=$($Policy.ClientId); Motivo=$Motivo" `
                -Direction Inbound -Action Block -Protocol $Protocolo -LocalPort $Porta -Profile Any -ErrorAction Stop | Out-Null
            Add-MDJournalEntry -Tipo 'BloqueioPorta' -Alvo $target -ClientId $Policy.ClientId -Motivo $Motivo `
                -Desfazer @{ RegraFirewall = $name; Porta = $Porta; Protocolo = $Protocolo }
        }
    }
}

function Invoke-MDPortPolicy {
    <#
    .SYNOPSIS
        Bloqueia as portas listadas em PortasParaBloquear na política do cliente (pede confirmação por porta).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    foreach ($p in @($Policy.PortasParaBloquear)) {
        $proto = if ($p.PSObject.Properties.Name -contains 'Protocolo') { $p.Protocolo } else { 'TCP' }
        Block-MDPort -Porta $p.Porta -Protocolo $proto -Motivo 'Política do cliente' -Policy $Policy
    }
}

function Invoke-MDPortWatch {
    <#
    .SYNOPSIS
        Só AVISA: registra em auto.log e em alertas-portas.json as portas de risco expostas que não estão
        em PortasPermitidas da política. Nunca bloqueia (porta pode estar aberta de propósito).
    #>
    [CmdletBinding()]
    param([object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $allowed = @($Policy.PortasPermitidas | ForEach-Object {
        $proto = if ($_.PSObject.Properties.Name -contains 'Protocolo') { $_.Protocolo } else { 'TCP' }
        "$proto/$($_.Porta)"
    })
    $alerts = @(Get-MDExposedPort -SomenteRisco | Where-Object {
        -not $_.BloqueadaPorMaisDetect -and ($allowed -notcontains "$($_.Protocolo)/$($_.Porta)")
    })
    foreach ($a in $alerts) {
        Write-MDLog "AVISO porta exposta: $($a.Protocolo)/$($a.Porta) ($($a.Servico), risco $($a.Risco)) processo $($a.Processo) - $($a.Motivo)"
    }
    $out = [pscustomobject]@{ GeradoEm = (Get-Date).ToString('o'); ClientId = $Policy.ClientId; Maquina = $env:COMPUTERNAME; Portas = $alerts }
    $out | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path (Get-MDDataPath) 'alertas-portas.json') -Encoding UTF8
    return $alerts
}

# ---------------------------------------------------------------------------
# 2) Falhas de login e bloqueio de IP
# ---------------------------------------------------------------------------

function Get-MDMaxInWindow {
    # Janela deslizante: quantos horários (já ordenados) cabem no mesmo intervalo de N segundos.
    param([datetime[]]$Times, [double]$Segundos)
    $best = 0; $left = 0
    for ($right = 0; $right -lt $Times.Count; $right++) {
        while (($Times[$right] - $Times[$left]).TotalSeconds -gt $Segundos) { $left++ }
        $n = $right - $left + 1
        if ($n -gt $best) { $best = $n }
    }
    return $best
}

function Get-MDFailedLogon {
    <#
    .SYNOPSIS
        Agrupa falhas de login (evento 4625 do log Security) por IP de origem.
        Requer execução como Administrador e auditoria de "Logon com falha" ativa.
    #>
    [CmdletBinding()]
    param(
        [int]$JanelaMinutos = 60,
        [int]$Minimo = 1,
        [double]$RajadaSegundos = 3
    )
    $start = (Get-Date).AddMinutes(-$JanelaMinutos)
    try {
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $start } -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        throw
    }

    $rows = foreach ($ev in $events) {
        $xml = [xml]$ev.ToXml()
        $data = @{}
        foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.InnerText }
        $ip = $data['IpAddress']
        if (-not $ip -or $ip -eq '-' ) { continue }
        [pscustomobject]@{
            Ip        = $ip
            Usuario   = $data['TargetUserName']
            TipoLogon = $data['LogonType']
            Quando    = $ev.TimeCreated
        }
    }

    @($rows) | Where-Object { $_ } | Group-Object Ip | Where-Object Count -ge $Minimo | ForEach-Object {
        $sorted = @($_.Group | Sort-Object Quando)
        # Maior número de falhas deste IP dentro de qualquer intervalo de $RajadaSegundos segundos.
        $rajada   = Get-MDMaxInWindow -Times @($sorted.Quando) -Segundos $RajadaSegundos
        $usuarios = (@($_.Group.Usuario | Select-Object -Unique) -join ', ')
        $tipos    = (@($_.Group.TipoLogon | Select-Object -Unique) -join ', ')
        [pscustomobject]@{
            MaxEmRajada = $rajada
            Ip          = $_.Name
            Falhas      = $_.Count
            Usuarios    = $usuarios
            TiposLogon  = $tipos
            Primeira    = $sorted[0].Quando
            Ultima      = $sorted[-1].Quando
        }
    } | Sort-Object Falhas -Descending
}

function Block-MDRemoteIP {
    <#
    .SYNOPSIS
        Bloqueia todo tráfego de entrada de um IP. Pede confirmação; reversível com Undo-MDAction.
        IPs da allowlist do cliente nunca são bloqueados.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][Alias('IpAddress')][string]$Ip,
        [string]$Motivo = 'Bloqueio manual',
        [Nullable[int]]$DuracaoHoras,
        [object]$Policy,
        [switch]$IgnorarAllowlist   # só para ransomware vindo da rede: o computador infectado costuma estar na rede liberada
    )
    begin { if (-not $Policy) { $Policy = Import-MDPolicy } }
    process {
        if (-not (Test-MDIpSpec $Ip) -or $Ip -like '*/*') { Write-Error "IP inválido: '$Ip'"; return }
        if (-not $IgnorarAllowlist -and (Test-MDAllowlisted -IpAddress $Ip -Allowlist $Policy.Allowlist)) {
            Write-Warning "IP $Ip está na allowlist do cliente '$($Policy.ClientId)'. Não será bloqueado."
            return
        }
        $existing = Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' -and $_.Desfazer.Ip -eq $Ip }
        if ($existing) { Write-Verbose "IP $Ip já bloqueado (ação $($existing[0].Id))."; return }

        if ($null -eq $DuracaoHoras) { $DuracaoHoras = [int]$Policy.BruteForce.DuracaoBloqueioHoras }
        $expires = $null
        if ($DuracaoHoras -gt 0) { $expires = (Get-Date).AddHours($DuracaoHoras) }
        $when = if ($expires) { "até $($expires.ToString('dd/MM/yyyy HH:mm'))" } else { 'permanente' }

        if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Bloquear IP $Ip ($when) - $Motivo")) {
            $name = New-MDRuleName -ClientId $Policy.ClientId -Kind 'IP'
            New-NetFirewallRule -Name $name -DisplayName "Mais Detect: bloqueio IP $Ip" -Group $script:MDRuleGroup `
                -Description "Cliente=$($Policy.ClientId); Motivo=$Motivo" `
                -Direction Inbound -Action Block -RemoteAddress $Ip -Profile Any -ErrorAction Stop | Out-Null
            Add-MDJournalEntry -Tipo 'BloqueioIP' -Alvo $Ip -ClientId $Policy.ClientId -Motivo $Motivo -ExpiraEm $expires `
                -Desfazer @{ RegraFirewall = $name; Ip = $Ip }
        }
    }
}

function Write-MDLog {
    param([string]$Mensagem)
    $line = "{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $Mensagem
    Add-Content -LiteralPath (Join-Path (Get-MDDataPath) 'auto.log') -Value $line -Encoding UTF8
    Write-Verbose $Mensagem
}

function Invoke-MDBruteForceProtection {
    <#
    .SYNOPSIS
        Procura IPs com falhas de login acima do limite da política e bloqueia cada um.
        Sem -Automatico: pergunta IP a IP. Com -Automatico: bloqueia sem perguntar (uso da tarefa agendada),
        desde que a política permita (BruteForce.Automatico), sempre com prazo, allowlist e limite por rodada.
    .EXAMPLE
        Invoke-MDBruteForceProtection -WhatIf       # só mostra o que faria
        Invoke-MDBruteForceProtection               # pergunta IP a IP
        Invoke-MDBruteForceProtection -Automatico   # sem perguntar (tarefa agendada)
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([object]$Policy, [switch]$Automatico)

    if (-not $Policy) { $Policy = Import-MDPolicy }
    $bf = $Policy.BruteForce
    if ($Automatico -and -not [bool]$bf.Automatico) {
        Write-MDLog "Modo automático desligado na política do cliente '$($Policy.ClientId)'. Nada foi bloqueado."
        return
    }
    $rajadaN = [int]$bf.RajadaFalhas
    $rajadaS = [double]$bf.RajadaSegundos
    $minimo  = [int]$bf.LimiteFalhas
    if ($rajadaN -gt 0 -and $rajadaN -lt $minimo) { $minimo = $rajadaN }
    # Suspeito = passou do limite na janela OU teve rajada (ex.: 2 falhas em 3 s).
    $suspects = @(Get-MDFailedLogon -JanelaMinutos $bf.JanelaMinutos -Minimo $minimo -RajadaSegundos $rajadaS | Where-Object {
        $_.Falhas -ge [int]$bf.LimiteFalhas -or ($rajadaN -gt 0 -and $_.MaxEmRajada -ge $rajadaN)
    })
    $max = [int]$bf.MaxBloqueiosPorRodada
    $count = 0
    if ($Automatico -and (Test-MDPaused $Policy)) {
        foreach ($s in $suspects) {
            if (Test-MDAllowlisted -IpAddress $s.Ip -Allowlist $Policy.Allowlist) { continue }
            Write-MDLog "PAUSADO (não bloqueado): $($s.Ip) com $($s.Falhas) falhas em $($bf.JanelaMinutos) min, rajada máx. $($s.MaxEmRajada)."
        }
        return
    }

    foreach ($s in $suspects) {
        if (Test-MDAllowlisted -IpAddress $s.Ip -Allowlist $Policy.Allowlist) {
            Write-Warning "IP $($s.Ip) teve $($s.Falhas) falhas mas está na allowlist. Ignorado."
            continue
        }
        if ($Automatico -and $max -gt 0 -and $count -ge $max) {
            Write-MDLog "Limite de $max bloqueios por rodada atingido; restantes ficam para a próxima execução."
            break
        }
        if ($rajadaN -gt 0 -and $s.MaxEmRajada -ge $rajadaN) {
            $motivo = "$($s.MaxEmRajada) falhas de login em $rajadaS s ($($s.Falhas) em $($bf.JanelaMinutos) min; usuários: $($s.Usuarios))"
        } else {
            $motivo = "$($s.Falhas) falhas de login em $($bf.JanelaMinutos) min (usuários: $($s.Usuarios))"
        }
        if ($Automatico) {
            $a = Block-MDRemoteIP -Ip $s.Ip -Motivo "[auto] $motivo" -Policy $Policy -Confirm:$false
            if ($a) {
                $count++
                Write-MDAlert -Tipo 'ForcaBruta' -Gravidade 'Alerta' -Mensagem "IP $($s.Ip) bloqueado: $motivo" -Referencia $a.Id
                $a
            }
        } else {
            Block-MDRemoteIP -Ip $s.Ip -Motivo $motivo -Policy $Policy
        }
    }
    if (-not $suspects) { Write-Verbose 'Nenhum IP acima do limite.' }
}

function Install-MDAutoProtection {
    <#
    .SYNOPSIS
        Instala o modo automático nesta máquina: copia o módulo para ProgramData, liga a auditoria de
        falhas de logon e cria uma tarefa agendada (SYSTEM) que roda a cada N minutos:
        bloqueia força bruta e remove bloqueios vencidos. Pede confirmação; reversível com Undo-MDAction.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([ValidateRange(1, 1440)][int]$IntervaloMinutos = 5, [object]$Policy, [switch]$ComGatilhoEvento)
    # Desde a v0.7 a Sentinela bloqueia em tempo real; a tarefa por evento 4625 (um PowerShell por senha errada)
    # só é criada com -ComGatilhoEvento. A tarefa periódica fica como rede de segurança e religa a Sentinela.

    if (-not $Policy) { $Policy = Import-MDPolicy }
    $taskName = 'Protecao forca bruta'
    $taskPath = '\MaisDetect\'
    $moduleDir = Join-Path (Get-MDDataPath) 'modulo\MaisDetect.Protect'

    # Sem auditoria de falhas de logon não há eventos 4625 para detectar.
    Set-MDHardening -Reforco AuditoriaFalhaLogon -Policy $Policy

    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Criar tarefa agendada '$taskPath$taskName' (SYSTEM, a cada $IntervaloMinutos min) que bloqueia força bruta sem perguntar")) {
        if (-not (Test-Path -LiteralPath $moduleDir)) { New-Item -ItemType Directory -Path $moduleDir -Force | Out-Null }
        # ModuleBase em vez de $PSScriptRoot (pode vir vazio no PS 5.1).
        $origem = $ExecutionContext.SessionState.Module.ModuleBase
        Copy-Item -Path (Join-Path $origem 'MaisDetect.Protect.ps?1') -Destination $moduleDir -Force

        $cmd = "Import-Module '$moduleDir\MaisDetect.Protect.psd1'; Invoke-MDBruteForceProtection -Automatico | Out-Null; Remove-MDExpiredBlock -Confirm:`$false; Invoke-MDPortWatch | Out-Null; Update-MDThreatList -Confirm:`$false | Out-Null; Invoke-MDSentinelWatchdog | Out-Null"
        $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$cmd`""
        $trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $IntervaloMinutos)
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew -StartWhenAvailable
        Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings -Description "Mais Detect - cliente $($Policy.ClientId)" -Force -ErrorAction Stop | Out-Null

        Add-MDJournalEntry -Tipo 'TarefaAgendada' -Alvo "$taskPath$taskName" -ClientId $Policy.ClientId `
            -Motivo "Modo automático de força bruta a cada $IntervaloMinutos min" `
            -Desfazer @{ TaskName = $taskName; TaskPath = $taskPath; PastaModulo = $moduleDir }
    }

    # Segunda tarefa: disparada pelo próprio evento 4625, para bloquear em segundos em vez de esperar a rodada.
    $evtName = 'Protecao forca bruta (evento)'
    if ($ComGatilhoEvento -and $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Criar tarefa agendada '$taskPath$evtName' (SYSTEM) disparada a cada falha de login (evento 4625)")) {
        $evtCmd = "Import-Module '$moduleDir\MaisDetect.Protect.psd1'; Invoke-MDBruteForceProtection -Automatico | Out-Null"
        $evtAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$evtCmd`""
        $class = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace 'Root/Microsoft/Windows/TaskScheduler'
        $evtTrigger = New-CimInstance -CimClass $class -ClientOnly
        $evtTrigger.Enabled = $true
        $evtTrigger.Subscription = '<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[(EventID=4625)]]</Select></Query></QueryList>'
        # Queue: se chegar falha enquanto roda, roda de novo logo depois (não perde o fim de um ataque).
        $evtSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances Queue
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $evtName -TaskPath $taskPath -Action $evtAction -Trigger $evtTrigger `
            -Principal $principal -Settings $evtSettings -Description "Mais Detect - cliente $($Policy.ClientId) - disparo por evento 4625" -Force -ErrorAction Stop | Out-Null

        Add-MDJournalEntry -Tipo 'TarefaAgendada' -Alvo "$taskPath$evtName" -ClientId $Policy.ClientId `
            -Motivo 'Modo automático de força bruta disparado por evento 4625' `
            -Desfazer @{ TaskName = $evtName; TaskPath = $taskPath; PastaModulo = $moduleDir }
    }
}

function Remove-MDExpiredBlock {
    <#
    .SYNOPSIS
        Desfaz bloqueios de IP cujo prazo venceu. Pensado para rodar em tarefa agendada.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param()
    $now = Get-Date
    Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' -and $_.ExpiraEm -and ([datetime]$_.ExpiraEm) -le $now } |
        ForEach-Object { Undo-MDAction -Id $_.Id -Confirm:$false -WhatIf:$WhatIfPreference }
}

# ---------------------------------------------------------------------------
# 3) Reforço de configurações
# ---------------------------------------------------------------------------

function Get-MDRegistryValue {
    param([string]$Path, [string]$Name)
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item) { return [pscustomobject]@{ Existe = $false; Valor = $null } }
    return [pscustomobject]@{ Existe = $true; Valor = $item.$Name }
}

function Set-MDRegistryValue {
    param([string]$Path, [string]$Name, [object]$Value)
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

function New-MDRegistryHardening {
    # Reforço baseado em uma chave DWORD do registro. Os dados ficam em 'Registro';
    # Test/Atual/Aplicar são resolvidos por Invoke-MDHardeningStep.
    param([string]$Titulo, [string]$Descricao, [string]$Path, [string]$Name, [int]$Desejado, [bool]$AusenteOk = $false)
    @{
        Titulo    = $Titulo
        Descricao = $Descricao
        Registro  = @{ Caminho = $Path; Nome = $Name; Desejado = $Desejado; AusenteOk = $AusenteOk }
    }
}

function Invoke-MDHardeningStep {
    param([hashtable]$H, [ValidateSet('Testar', 'Atual', 'Aplicar')][string]$Passo)
    if (-not $H.ContainsKey('Registro')) { return (& $H[$Passo] | Select-Object -Last 1) }
    $r = $H.Registro
    $v = Get-MDRegistryValue $r.Caminho $r.Nome
    switch ($Passo) {
        'Testar'  { if (-not $v.Existe) { return $r.AusenteOk } else { return ([int]$v.Valor -eq $r.Desejado) } }
        'Atual'   { if ($v.Existe) { return "$($r.Nome)=$($v.Valor)" } else { return "$($r.Nome) ausente" } }
        'Aplicar' {
            Set-MDRegistryValue $r.Caminho $r.Nome $r.Desejado
            return @{ Mecanismo = 'Registro'; Caminho = $r.Caminho; Nome = $r.Nome; Existia = $v.Existe; ValorAnterior = $v.Valor }
        }
    }
}

$script:MDHardening = [ordered]@{
    'SMBv1Desligado' = @{
        Titulo    = 'Desligar SMBv1 (servidor)'
        Descricao = 'SMBv1 é explorado por ransomware (WannaCry/EternalBlue).'
        Testar    = { -not (Get-SmbServerConfiguration).EnableSMB1Protocol }
        Atual     = { "EnableSMB1Protocol=$((Get-SmbServerConfiguration).EnableSMB1Protocol)" }
        Aplicar   = {
            $prev = (Get-SmbServerConfiguration).EnableSMB1Protocol
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false
            @{ Mecanismo = 'SMB1'; ValorAnterior = [bool]$prev }
        }
    }
    'FirewallLigado' = @{
        Titulo    = 'Ligar o Firewall do Windows em todos os perfis'
        Descricao = 'Sem firewall, as regras de bloqueio não têm efeito.'
        Testar    = { -not (Get-NetFirewallProfile | Where-Object { -not $_.Enabled }) }
        Atual     = { (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join '; ' }
        Aplicar   = {
            $prev = @(Get-NetFirewallProfile | ForEach-Object { @{ Perfil = $_.Name; Ligado = [string]$_.Enabled } })
            Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled True
            @{ Mecanismo = 'FirewallPerfis'; Perfis = $prev }
        }
    }
    'AuditoriaFalhaLogon' = @{
        Titulo    = 'Auditar falhas de logon (evento 4625)'
        Descricao = 'Sem essa auditoria o Windows não registra tentativas de login com senha errada.'
        Testar    = { (Get-MDLogonAuditSetting) -band 2 }
        Atual     = { "SettingValue=$(Get-MDLogonAuditSetting) (0 nada, 1 sucesso, 2 falha, 3 ambos)" }
        Aplicar   = {
            $backup = Join-Path (Get-MDDataPath) ("auditpol-backup-{0:yyyyMMddHHmmss}.csv" -f (Get-Date))
            & auditpol.exe /backup "/file:$backup" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "auditpol /backup falhou ($LASTEXITCODE)" }
            & auditpol.exe /set "/subcategory:$script:MDLogonAuditGuid" /failure:enable | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "auditpol /set falhou ($LASTEXITCODE)" }
            @{ Mecanismo = 'Auditoria'; Backup = $backup }
        }
    }
    'AuditoriaCriacaoProcesso' = @{
        Titulo    = 'Auditar criação de processos (evento 4688)'
        Descricao = 'Permite ver quem tentou apagar as cópias de sombra (vssadmin/wmic), sinal clássico de ransomware.'
        Testar    = { (Get-MDLogonAuditSetting -Guid $script:MDProcessAuditGuid) -band 1 }
        Atual     = { "SettingValue=$(Get-MDLogonAuditSetting -Guid $script:MDProcessAuditGuid) (0 nada, 1 sucesso, 2 falha, 3 ambos)" }
        Aplicar   = {
            $backup = Join-Path (Get-MDDataPath) ("auditpol-backup-{0:yyyyMMddHHmmss}.csv" -f (Get-Date))
            & auditpol.exe /backup "/file:$backup" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "auditpol /backup falhou ($LASTEXITCODE)" }
            & auditpol.exe /set "/subcategory:$script:MDProcessAuditGuid" /success:enable | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "auditpol /set falhou ($LASTEXITCODE)" }
            @{ Mecanismo = 'Auditoria'; Backup = $backup }
        }
    }
    'ConvidadoDesligado' = @{
        Titulo    = 'Desabilitar a conta Convidado'
        Descricao = 'Conta Convidado ativa permite acesso sem senha.'
        Testar    = { $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }; -not $g -or -not $g.Enabled }
        Atual     = { $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }; if ($g) { "$($g.Name) Enabled=$($g.Enabled)" } else { 'sem conta' } }
        Aplicar   = {
            $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
            $prev = [bool]$g.Enabled
            Disable-LocalUser -SID $g.SID
            @{ Mecanismo = 'ContaLocal'; SID = $g.SID.Value; Habilitada = $prev }
        }
    }
}

# Itens de registro criados fora do literal @{} (PS 5.1 não gosta de comando dentro de literal).
$script:MDHardening['RdpNla'] = New-MDRegistryHardening -Titulo 'Exigir NLA no Área de Trabalho Remota' `
    -Descricao 'Autenticação antes da sessão RDP reduz força bruta e exploits pré-login.' `
    -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Desejado 1
$script:MDHardening['LlmnrDesligado'] = New-MDRegistryHardening -Titulo 'Desligar LLMNR' `
    -Descricao 'LLMNR permite roubo de hashes NTLM na rede local (Responder).' `
    -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast' -Desejado 0
$script:MDHardening['AutoRunDesligado'] = New-MDRegistryHardening -Titulo 'Desligar AutoRun em todas as unidades' `
    -Descricao 'Evita execução automática de malware em pendrives.' `
    -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun' -Desejado 255
$script:MDHardening['LinhaComandoNoEvento'] = New-MDRegistryHardening -Titulo 'Gravar a linha de comando no evento 4688' `
    -Descricao 'Sem isso não dá para diferenciar "vssadmin list" de "vssadmin delete shadows".' `
    -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name 'ProcessCreationIncludeCmdLine_Enabled' -Desejado 1
$script:MDHardening['WDigestDesligado'] = New-MDRegistryHardening -Titulo 'Não guardar senhas em texto (WDigest)' `
    -Descricao 'Impede que ferramentas como Mimikatz leiam senhas da memória.' `
    -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name 'UseLogonCredential' -Desejado 0 -AusenteOk $true

function Get-MDLogonAuditSetting {
    # Lê pelo GUID e pela coluna numérica "Setting Value" do backup do auditpol,
    # que não muda com o idioma do Windows. Retorna 0..3 (0 nada, 1 sucesso, 2 falha, 3 ambos).
    param([string]$Guid = $script:MDLogonAuditGuid)
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("md-audit-{0}.csv" -f (New-MDId))
    try {
        & auditpol.exe /backup "/file:$tmp" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol /backup falhou ($LASTEXITCODE)" }
        $row = Import-Csv -LiteralPath $tmp | Where-Object { $_.'Subcategory GUID' -eq $Guid } | Select-Object -First 1
        if (-not $row) { return 0 }
        return [int]$row.'Setting Value'
    } finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
}

function Get-MDHardeningStatus {
    <#
    .SYNOPSIS
        Verifica cada reforço e diz se a máquina está conforme. Não muda nada.
    #>
    [CmdletBinding()]
    param()
    foreach ($key in $script:MDHardening.Keys) {
        $h = $script:MDHardening[$key]
        $ok = $null; $atual = ''
        try { $ok = [bool](Invoke-MDHardeningStep $h 'Testar'); $atual = Invoke-MDHardeningStep $h 'Atual' }
        catch { $atual = "Erro ao verificar: $($_.Exception.Message)" }
        [pscustomobject]@{
            Reforco   = $key
            Titulo    = $h.Titulo
            Conforme  = $ok
            Atual     = $atual
            Descricao = $h.Descricao
        }
    }
}

function Set-MDHardening {
    <#
    .SYNOPSIS
        Aplica reforços. Sem -Reforco, aplica os listados na política do cliente.
        Pede confirmação para cada um; guarda o valor anterior para Undo-MDAction.
    .EXAMPLE
        Set-MDHardening -Reforco SMBv1Desligado, RdpNla
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [string[]]$Reforco,
        [object]$Policy
    )
    if (-not $Policy) { $Policy = Import-MDPolicy }
    if (-not $Reforco) { $Reforco = @($Policy.Reforcos) }
    if (-not $Reforco) { Write-Warning 'Nenhum reforço informado e a política não lista nenhum.'; return }

    foreach ($key in $Reforco) {
        if (-not $script:MDHardening.Contains($key)) {
            Write-Error "Reforço desconhecido: '$key'. Válidos: $($script:MDHardening.Keys -join ', ')"; continue
        }
        $h = $script:MDHardening[$key]
        if ([bool](Invoke-MDHardeningStep $h 'Testar')) { Write-Verbose "$key já está conforme."; continue }

        if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "$($h.Titulo) [atual: $(Invoke-MDHardeningStep $h Atual)]")) {
            $undo = Invoke-MDHardeningStep $h 'Aplicar'
            $undo['Reforco'] = $key
            Add-MDJournalEntry -Tipo 'Reforco' -Alvo $key -ClientId $Policy.ClientId -Motivo $h.Descricao -Desfazer $undo
        }
    }
}

# ---------------------------------------------------------------------------
# Desfazer
# ---------------------------------------------------------------------------

function Invoke-MDUndoEntry {
    param([object]$Entry)
    $u = $Entry.Desfazer
    switch ($Entry.Tipo) {
        { $_ -in 'BloqueioPorta', 'BloqueioIP' } {
            Remove-NetFirewallRule -Name $u.RegraFirewall -ErrorAction SilentlyContinue
        }
        'Reforco' {
            switch ($u.Mecanismo) {
                'Registro' {
                    if ($u.Existia) { Set-MDRegistryValue $u.Caminho $u.Nome ([int]$u.ValorAnterior) }
                    else { Remove-ItemProperty -LiteralPath $u.Caminho -Name $u.Nome -ErrorAction SilentlyContinue }
                }
                'SMB1' { Set-SmbServerConfiguration -EnableSMB1Protocol ([bool]$u.ValorAnterior) -Force -Confirm:$false }
                'FirewallPerfis' {
                    foreach ($p in @($u.Perfis)) { Set-NetFirewallProfile -Profile $p.Perfil -Enabled $p.Ligado }
                }
                'ContaLocal' { if ($u.Habilitada) { Enable-LocalUser -SID $u.SID } }
                'Auditoria'  {
                    & auditpol.exe /restore "/file:$($u.Backup)" | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "auditpol /restore falhou ($LASTEXITCODE)" }
                }
                default { throw "Mecanismo de desfazer desconhecido: $($u.Mecanismo)" }
            }
        }
        'TarefaAgendada' {
            # Parar antes: tirar o registro não encerra uma instância em execução (ex.: o vigia de ransomware).
            Stop-ScheduledTask -TaskName $u.TaskName -TaskPath $u.TaskPath -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $u.TaskName -TaskPath $u.TaskPath -Confirm:$false -ErrorAction SilentlyContinue
        }
        'ListaAmeaca' {
            foreach ($r in @($u.RegrasFirewall)) { if ($r) { Remove-NetFirewallRule -Name $r -ErrorAction SilentlyContinue } }
        }
        'IsolamentoRansomware' {
            foreach ($r in @($u.RegrasFirewall)) { if ($r) { Remove-NetFirewallRule -Name $r -ErrorAction SilentlyContinue } }
        }
        'Canario' {
            foreach ($f in @($u.Arquivos)) { if ($f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } }
            Remove-Item -LiteralPath (Join-Path (Get-MDDataPath) 'canarios.json') -Force -ErrorAction SilentlyContinue
        }
        'ProcessoSuspenso' {
            Resume-MDProcessById -ProcessId ([int]$u.Pid) -InicioTicks ([long]$u.InicioTicks)
        }
        default { throw "Tipo de ação desconhecido: $($Entry.Tipo)" }
    }
}

function Undo-MDAction {
    <#
    .SYNOPSIS
        Desfaz uma ação (por -Id) ou todas as ações ativas de um cliente (-ClientId -Todas). Pede confirmação.
    .EXAMPLE
        Undo-MDAction -Id 3f2a9c1b7d4e
        Undo-MDAction -ClientId cliente-acme -Todas
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'PorId')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'PorId', ValueFromPipelineByPropertyName)][string]$Id,
        [Parameter(Mandatory, ParameterSetName = 'PorCliente')][string]$ClientId,
        [Parameter(Mandatory, ParameterSetName = 'PorCliente')][switch]$Todas
    )
    process {
        $targets = @(if ($PSCmdlet.ParameterSetName -eq 'PorId') { Get-MDAction -Id $Id -Status Ativa }
                     else { Get-MDAction -ClientId $ClientId -Status Ativa })
        if (-not $targets) { Write-Warning 'Nenhuma ação ativa encontrada.'; return }

        # Desfaz do mais recente para o mais antigo.
        foreach ($t in @($targets | Sort-Object CriadoEm -Descending)) {
            if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Desfazer $($t.Tipo) '$($t.Alvo)' (ação $($t.Id), cliente $($t.ClientId))")) {
                Invoke-MDUndoEntry -Entry $t
                Invoke-MDJournalLocked {
                    $all = @(Read-MDJournal)
                    foreach ($e in $all) {
                        if ($e.Id -eq $t.Id) { $e.Status = 'Desfeita'; $e.DesfeitoEm = (Get-Date).ToString('o') }
                    }
                    Write-MDJournal $all
                }
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Relatório para gestão central
# ---------------------------------------------------------------------------

function Export-MDReport {
    <#
    .SYNOPSIS
        Gera um JSON com portas expostas, reforços e ações ativas desta máquina, para consolidar por cliente.
    #>
    [CmdletBinding()]
    param([string]$Path)
    $policy = Import-MDPolicy
    $agora    = (Get-Date).ToString('o')
    $portas   = @(Get-MDExposedPort)
    $reforcos = @(Get-MDHardeningStatus)
    $acoes    = @(Get-MDAction -Status Ativa)
    $report = [pscustomobject]@{
        GeradoEm  = $agora
        Maquina   = $env:COMPUTERNAME
        ClientId  = $policy.ClientId
        Cliente   = $policy.ClientName
        Portas    = $portas
        Reforcos  = $reforcos
        Acoes     = $acoes
    }
    if (-not $Path) { $Path = Join-Path (Get-MDDataPath) ("relatorio-{0}-{1:yyyyMMdd-HHmm}.json" -f $env:COMPUTERNAME, (Get-Date)) }
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Path -Encoding UTF8
    Get-Item -LiteralPath $Path
}

# ---------------------------------------------------------------------------
# Alertas (para o painel, e-mail/Telegram e RMM)
# Cada alerta vira uma linha JSON em C:\ProgramData\MaisDetect\protect-alertas.jsonl
# e um evento no log Application (origem "MaisDetect Protect"): 1001 Info, 2001 Alerta, 3001 Crítico.
# ---------------------------------------------------------------------------

function Write-MDAlert {
    param(
        [Parameter(Mandatory)][string]$Tipo,
        [ValidateSet('Info', 'Alerta', 'Critico')][string]$Gravidade = 'Alerta',
        [Parameter(Mandatory)][string]$Mensagem,
        [string]$Referencia
    )
    $policy = $null
    try { $policy = Import-MDPolicy } catch { $policy = Get-MDDefaultPolicy }
    $agora = (Get-Date).ToString('o')
    $novoId = New-MDId
    $alerta = [pscustomobject]@{
        Id         = $novoId
        Quando     = $agora
        Maquina    = $env:COMPUTERNAME
        ClientId   = $policy.ClientId
        Tipo       = $Tipo
        Gravidade  = $Gravidade
        Mensagem   = $Mensagem
        Referencia = $Referencia
    }
    $linha = $alerta | ConvertTo-Json -Compress -Depth 4
    $arq = Join-Path (Get-MDDataPath) 'protect-alertas.jsonl'
    Invoke-MDJournalLocked { Add-Content -LiteralPath $arq -Value $linha -Encoding UTF8 }
    Write-MDLog "ALERTA [$Gravidade] $Tipo - $Mensagem"

    $fonte = 'MaisDetect Protect'
    $idEvento = 2001
    $tipoEvento = 'Warning'
    if ($Gravidade -eq 'Info') { $idEvento = 1001; $tipoEvento = 'Information' }
    if ($Gravidade -eq 'Critico') { $idEvento = 3001; $tipoEvento = 'Error' }
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($fonte)) { New-EventLog -LogName Application -Source $fonte -ErrorAction Stop }
        Write-EventLog -LogName Application -Source $fonte -EventId $idEvento -EntryType $tipoEvento -Message "[$Tipo] $Mensagem" -ErrorAction Stop
    } catch { Write-Verbose "Não gravou no log do Windows: $($_.Exception.Message)" }
    return $alerta
}

function Get-MDProtectAlert {
    <#
    .SYNOPSIS
        Alertas do Protect (força bruta, ransomware, listas), mais recentes primeiro.
    .EXAMPLE
        Get-MDProtectAlert -Horas 24
        Get-MDProtectAlert -Desde '2026-12-04T10:00:00'   # para o envio por e-mail/Telegram pegar só os novos
    #>
    [CmdletBinding()]
    param([int]$Horas = 24, [string]$Desde, [ValidateSet('Info', 'Alerta', 'Critico')][string]$GravidadeMinima = 'Info')
    $arq = Join-Path (Get-MDDataPath) 'protect-alertas.jsonl'
    if (-not (Test-Path -LiteralPath $arq)) { return @() }
    $limite = (Get-Date).AddHours(-$Horas)
    if ($Desde) { $limite = [datetime]::Parse($Desde, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
    $ordem = @{ 'Info' = 0; 'Alerta' = 1; 'Critico' = 2 }
    $min = $ordem[$GravidadeMinima]
    $saida = New-Object System.Collections.Generic.List[object]
    foreach ($l in @(Get-Content -LiteralPath $arq -Encoding UTF8)) {
        if (-not $l -or -not $l.Trim()) { continue }
        $a = $null
        try { $a = $l | ConvertFrom-Json } catch { continue }
        $quando = [datetime]::Parse([string]$a.Quando, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        if ($quando -le $limite) { continue }
        if ($ordem[[string]$a.Gravidade] -lt $min) { continue }
        $saida.Add($a)
    }
    $arr = $saida.ToArray()
    [array]::Reverse($arr)
    return $arr
}

# ---------------------------------------------------------------------------
# 4) Listas públicas de atacantes (bloqueio preventivo)
# Padrão: Spamhaus DROP (IPv4 e IPv6), de uso livre, inclusive comercial, com crédito à Spamhaus e
# sem usar o nome Spamhaus em material de venda. Baixar no máximo 1 vez por dia.
# ---------------------------------------------------------------------------

$script:MDThreatSources = @{
    'spamhaus-drop-v4' = @{ Url = 'https://www.spamhaus.org/drop/drop_v4.json'; Formato = 'ndjson'; Credito = 'The Spamhaus Project - DROP (https://www.spamhaus.org/drop/)' }
    'spamhaus-drop-v6' = @{ Url = 'https://www.spamhaus.org/drop/drop_v6.json'; Formato = 'ndjson'; Credito = 'The Spamhaus Project - DROPv6 (https://www.spamhaus.org/drop/)' }
}

# Faixas que nunca entram no bloqueio (rede local, loopback, reservadas).
$script:MDNeverBlock = @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
    '192.168.0.0/16', '224.0.0.0/3', '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8')

function Test-MDRangeOverlap {
    # Dois CIDRs se sobrepõem se um contém o endereço de rede do outro.
    param([string]$A, [string]$B)
    $netA = ($A -split '/')[0]
    $netB = ($B -split '/')[0]
    return ((Test-MDIpInRange -IpAddress $netA -Range $B) -or (Test-MDIpInRange -IpAddress $netB -Range $A))
}

function ConvertFrom-MDThreatFeed {
    <#
        Extrai CIDRs do conteúdo baixado. 'ndjson' = Spamhaus (uma linha JSON com "cidr" por entrada);
        'texto' = um IP/CIDR por linha, comentários com # ou ;.
    #>
    param([string]$Conteudo, [string]$Formato)
    $lista = New-Object System.Collections.Generic.List[string]
    $meta = ''
    foreach ($linha in ($Conteudo -split "`r?`n")) {
        $l = $linha.Trim()
        if (-not $l) { continue }
        if ($Formato -eq 'ndjson') {
            $obj = $null
            try { $obj = $l | ConvertFrom-Json } catch { continue }
            $nomes = @($obj.PSObject.Properties.Name)
            if ($nomes -contains 'cidr') { $lista.Add([string]$obj.cidr) }
            elseif ($nomes -contains 'copyright') { $meta = "$($obj.copyright) (timestamp $($obj.timestamp))" }
        } else {
            if ($l.StartsWith('#') -or $l.StartsWith(';')) { if (-not $meta) { $meta = $l }; continue }
            $campo = ($l -split '[\s;#,]+')[0]
            if ($campo) { $lista.Add($campo) }
        }
    }
    return [pscustomobject]@{ Cidrs = $lista.ToArray(); Meta = $meta }
}

function Get-MDThreatListState {
    $arq = Join-Path (Get-MDDataPath) 'listas-estado.json'
    if (-not (Test-Path -LiteralPath $arq)) { return @{} }
    $h = @{}
    try {
        $lido = Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $lido.PSObject.Properties) { $h[$p.Name] = $p.Value }
    } catch { $h = @{} }
    return $h
}

function Save-MDThreatListState {
    param([hashtable]$Estado)
    $arq = Join-Path (Get-MDDataPath) 'listas-estado.json'
    ([pscustomobject]$Estado) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $arq -Encoding UTF8
}

function Get-MDThreatSourceList {
    param([object]$Policy)
    $fontes = New-Object System.Collections.Generic.List[object]
    foreach ($nome in @($Policy.ListasAmeacas.Fontes)) {
        if (-not $nome) { continue }
        if (-not $script:MDThreatSources.ContainsKey([string]$nome)) { Write-Warning "Fonte desconhecida: $nome"; continue }
        $def = $script:MDThreatSources[[string]$nome]
        $fontes.Add([pscustomobject]@{ Nome = [string]$nome; Url = $def.Url; Formato = $def.Formato; Credito = $def.Credito; Personalizada = $false })
    }
    foreach ($f in @($Policy.ListasAmeacas.FontesPersonalizadas)) {
        if ($null -eq $f) { continue }
        $props = @($f.PSObject.Properties.Name)
        if ($props -notcontains 'Nome' -or $props -notcontains 'Url' -or -not $f.Nome -or -not $f.Url) { continue }
        if ([string]$f.Nome -notmatch '^[A-Za-z0-9_.-]{1,40}$') { Write-Warning "Nome de lista inválido: $($f.Nome)"; continue }
        if (-not ([string]$f.Url).StartsWith('https://')) { Write-Warning "Lista $($f.Nome): só https é aceito."; continue }
        $credito = 'Lista personalizada (' + [string]$f.Url + ')'
        $fontes.Add([pscustomobject]@{ Nome = [string]$f.Nome; Url = [string]$f.Url; Formato = 'texto'; Credito = $credito; Personalizada = $true })
    }
    return $fontes.ToArray()
}

function Update-MDThreatList {
    <#
    .SYNOPSIS
        Baixa as listas de atacantes e atualiza as regras de firewall (entrada e saída).
        Respeita a lista liberada do cliente e nunca bloqueia redes locais/reservadas.
        Sem -Forcar, só baixa se a última atualização tiver mais de IntervaloHoras.
        Se o download falhar, mantém as regras anteriores.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([switch]$Forcar, [object]$Policy)

    if (-not $Policy) { $Policy = Import-MDPolicy }
    $cfg = $Policy.ListasAmeacas
    if (-not [bool]$cfg.Ativo) { Write-Verbose 'Listas de atacantes desligadas na política.'; return }
    if ((Test-MDPaused $Policy) -and -not $Forcar) { Write-Verbose 'Bloqueios pausados: listas não atualizadas.'; return (Get-MDThreatListStatus -Policy $Policy) }
    $intervalo = [math]::Max(1, [int]$cfg.IntervaloHoras)
    $estado = Get-MDThreatListState
    $pasta = Join-Path (Get-MDDataPath) 'listas'
    if (-not (Test-Path -LiteralPath $pasta)) { New-Item -ItemType Directory -Path $pasta -Force | Out-Null }
    $excluir = @($script:MDNeverBlock) + @($Policy.Allowlist)

    # PS 5.1 usa TLS 1.0 por padrão; os sites exigem TLS 1.2.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    foreach ($fonte in @(Get-MDThreatSourceList -Policy $Policy)) {
        $ant = $null
        if ($estado.ContainsKey($fonte.Nome)) { $ant = $estado[$fonte.Nome] }
        if (-not $Forcar -and $ant -and $ant.SucessoEm) {
            $ultimo = [datetime]::Parse([string]$ant.SucessoEm, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
            $intervaloFonte = $intervalo
            if ($fonte.Personalizada) { $intervaloFonte = [math]::Max(1, [int]$cfg.IntervaloPersonalizadasHoras) }
            if (((Get-Date) - $ultimo).TotalHours -lt $intervaloFonte) { continue }
        }
        if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Atualizar lista de atacantes '$($fonte.Nome)' e as regras de firewall")) { continue }

        $agora = (Get-Date).ToString('o')
        $novo = @{ Nome = $fonte.Nome; Credito = $fonte.Credito; Url = $fonte.Url; TentativaEm = $agora; SucessoEm = $null; Entradas = 0; Ignoradas = 0; Meta = ''; Erro = $null }
        if ($ant) { $novo.SucessoEm = $ant.SucessoEm; $novo.Entradas = $ant.Entradas; $novo.Meta = $ant.Meta }
        try {
            $resp = Invoke-WebRequest -Uri $fonte.Url -UseBasicParsing -TimeoutSec 60 -UserAgent 'MaisDetect-Protect/1.0' -ErrorAction Stop
            $conteudo = [string]$resp.Content
            if ($resp.Content -is [byte[]]) { $conteudo = [Text.Encoding]::UTF8.GetString($resp.Content) }
            $parse = ConvertFrom-MDThreatFeed -Conteudo $conteudo -Formato $fonte.Formato
            $validos = New-Object System.Collections.Generic.List[string]
            $ignoradas = 0
            foreach ($c in $parse.Cidrs) {
                if (-not (Test-MDIpSpec $c)) { $ignoradas++; continue }
                $bate = $false
                foreach ($x in $excluir) { if (Test-MDRangeOverlap -A $c -B $x) { $bate = $true; break } }
                if ($bate) { $ignoradas++; continue }
                if (-not $validos.Contains($c)) { $validos.Add($c) }
            }
            if ($validos.Count -eq 0) { throw 'A lista veio vazia ou sem nenhum endereço válido; regras anteriores mantidas.' }
            # Guarda a cópia baixada (com o aviso de copyright da fonte, como a Spamhaus pede).
            Set-Content -LiteralPath (Join-Path $pasta "$($fonte.Nome).txt") -Value $conteudo -Encoding UTF8

            Set-MDThreatListRules -Fonte $fonte -Cidrs $validos.ToArray() -Policy $Policy
            $novo.SucessoEm = $agora
            $novo.Entradas = $validos.Count
            $novo.Ignoradas = $ignoradas
            $novo.Meta = $parse.Meta
            Write-MDLog "Lista $($fonte.Nome) atualizada: $($validos.Count) redes bloqueadas ($ignoradas ignoradas pela lista liberada/redes locais)."
        } catch {
            $novo.Erro = $_.Exception.Message
            Write-MDAlert -Tipo 'ListaAmeaca' -Gravidade 'Info' -Mensagem "Falha ao atualizar a lista $($fonte.Nome): $($_.Exception.Message)" | Out-Null
        }
        $estado[$fonte.Nome] = [pscustomobject]$novo
    }
    Save-MDThreatListState -Estado $estado
    return (Get-MDThreatListStatus -Policy $Policy)
}

function Set-MDThreatListRules {
    # Troca as regras de uma fonte: cria as novas antes de apagar as antigas (sem janela desprotegida).
    param([object]$Fonte, [string[]]$Cidrs, [object]$Policy)
    $tamanhoBloco = 1000
    $novas = New-Object System.Collections.Generic.List[string]
    try {
        for ($i = 0; $i -lt $Cidrs.Count; $i += $tamanhoBloco) {
            $fim = [math]::Min($i + $tamanhoBloco, $Cidrs.Count) - 1
            $bloco = $Cidrs[$i..$fim]
            $n = [int]($i / $tamanhoBloco) + 1
            foreach ($dir in 'Inbound', 'Outbound') {
                $nome = New-MDRuleName -ClientId $Policy.ClientId -Kind "Lista-$($Fonte.Nome)-$dir-$n"
                New-NetFirewallRule -Name $nome -DisplayName "Mais Detect: lista $($Fonte.Nome) ($dir $n)" -Group $script:MDRuleGroup `
                    -Description "Cliente=$($Policy.ClientId); Fonte=$($Fonte.Credito)" `
                    -Direction $dir -Action Block -RemoteAddress $bloco -Profile Any -ErrorAction Stop | Out-Null
                $novas.Add($nome)
            }
        }
    } catch {
        foreach ($r in $novas) { Remove-NetFirewallRule -Name $r -ErrorAction SilentlyContinue }
        throw
    }

    $ativa = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ListaAmeaca' -and $_.Alvo -eq $Fonte.Nome })
    if ($ativa.Count -eq 0) {
        Add-MDJournalEntry -Tipo 'ListaAmeaca' -Alvo $Fonte.Nome -ClientId $Policy.ClientId -Motivo "Bloqueio preventivo: $($Cidrs.Count) redes de $($Fonte.Credito)" `
            -Desfazer @{ RegrasFirewall = $novas.ToArray() } | Out-Null
        return
    }
    $antigas = @($ativa[0].Desfazer.RegrasFirewall)
    $idAtiva = $ativa[0].Id
    $regrasNovas = $novas.ToArray()
    Invoke-MDJournalLocked {
        $all = @(Read-MDJournal)
        foreach ($e in $all) {
            if ($e.Id -eq $idAtiva) {
                $e.Desfazer.RegrasFirewall = $regrasNovas
                $e.Motivo = "Bloqueio preventivo: $($Cidrs.Count) redes de $($Fonte.Credito)"
            }
        }
        Write-MDJournal $all
    }
    foreach ($r in $antigas) { if ($r) { Remove-NetFirewallRule -Name $r -ErrorAction SilentlyContinue } }
}

function Get-MDThreatListStatus {
    [CmdletBinding()]
    param([object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $estado = Get-MDThreatListState
    $fontes = New-Object System.Collections.Generic.List[object]
    $total = 0
    foreach ($f in @(Get-MDThreatSourceList -Policy $Policy)) {
        $e = $null
        if ($estado.ContainsKey($f.Nome)) { $e = $estado[$f.Nome] }
        $entradas = 0; $suc = $null; $tent = $null; $erro = $null; $meta = ''; $ignoradas = 0
        if ($e) {
            $entradas = [int]$e.Entradas; $suc = ConvertTo-MDIsoText $e.SucessoEm; $tent = ConvertTo-MDIsoText $e.TentativaEm
            $erro = $e.Erro; $meta = [string]$e.Meta
            if ($e.PSObject.Properties.Name -contains 'Ignoradas') { $ignoradas = [int]$e.Ignoradas }
        }
        $ativa = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ListaAmeaca' -and $_.Alvo -eq $f.Nome }).Count -gt 0
        if ($ativa) { $total += $entradas }
        $fontes.Add([pscustomobject]@{ Nome = $f.Nome; Credito = $f.Credito; Personalizada = $f.Personalizada; Entradas = $entradas; Ignoradas = $ignoradas; RegrasAtivas = $ativa; AtualizadoEm = $suc; UltimaTentativa = $tent; Erro = $erro; Meta = $meta })
    }
    $ativo = [bool]$Policy.ListasAmeacas.Ativo
    $intervalo = [int]$Policy.ListasAmeacas.IntervaloHoras
    $arr = $fontes.ToArray()
    $spamhaus = @(@($Policy.ListasAmeacas.Fontes) | Where-Object { $_ -like 'spamhaus-*' }).Count -gt 0
    $intervaloPers = [int]$Policy.ListasAmeacas.IntervaloPersonalizadasHoras
    $pers = New-Object System.Collections.Generic.List[object]
    foreach ($fp in @($Policy.ListasAmeacas.FontesPersonalizadas)) {
        if ($null -eq $fp) { continue }
        $pers.Add([pscustomobject]@{ Nome = [string]$fp.Nome; Url = [string]$fp.Url })
    }
    $persArr = $pers.ToArray()
    return [pscustomobject]@{
        Ativo = $ativo; SpamhausAtivo = $spamhaus; IntervaloHoras = $intervalo; IntervaloPersonalizadasHoras = $intervaloPers
        FontesPersonalizadas = $persArr; RedesBloqueadas = $total; Fontes = $arr
    }
}

# ---------------------------------------------------------------------------
# 5) Ransomware: arquivos-isca, renomeação em massa, apagar cópias de sombra
# Resposta (reversível com Undo-MDAction): alerta crítico, bloqueio de SMB de saída
# (protege as pastas da rede) e suspensão (pausa) do processo suspeito.
# ---------------------------------------------------------------------------

$script:MDProtectedProcesses = @('Idle', 'System', 'Registry', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'lsaiso',
    'svchost', 'MsMpEng', 'NisSrv', 'MpDefenderCoreService', 'SecurityHealthService', 'explorer', 'dwm', 'fontdrvhost', 'Memory Compression',
    'spoolsv', 'taskhostw', 'sihost', 'ctfmon', 'RuntimeBroker', 'SearchIndexer', 'TrustedInstaller', 'TiWorker', 'conhost')

$script:MDShadowDeletePattern = 'delete\s+shadows|shadowcopy\s+delete|shadowcopy.+delete|resize\s+shadowstorage|delete\s+catalog|delete\s+systemstatebackup|recoveryenabled\s+(no|false)|bootstatuspolicy\s+ignoreallfailures|win32_shadowcopy.*(delete|remove)'
$script:MDShadowTools = @('vssadmin.exe', 'wmic.exe', 'wbadmin.exe', 'bcdedit.exe', 'powershell.exe', 'pwsh.exe', 'diskshadow.exe')

function Initialize-MDProcessApi {
    if ('MaisDetect.ProcCtl' -as [type]) { return }
    Add-Type -Namespace MaisDetect -Name ProcCtl -MemberDefinition @'
[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr handle);
[DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr handle);
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
'@
}

function Invoke-MDProcessCtl {
    param([int]$ProcessId, [ValidateSet('Suspender', 'Retomar')][string]$Acao)
    Initialize-MDProcessApi
    $h = [MaisDetect.ProcCtl]::OpenProcess(0x0800, $false, $ProcessId)   # PROCESS_SUSPEND_RESUME
    if ($h -eq [IntPtr]::Zero) { throw "Não foi possível abrir o processo $ProcessId." }
    try {
        $r = 0
        if ($Acao -eq 'Suspender') { $r = [MaisDetect.ProcCtl]::NtSuspendProcess($h) } else { $r = [MaisDetect.ProcCtl]::NtResumeProcess($h) }
        if ($r -ne 0) { throw ("NTSTATUS 0x{0:X8} ao {1} o processo {2}." -f $r, $Acao.ToLower(), $ProcessId) }
    } finally { [void][MaisDetect.ProcCtl]::CloseHandle($h) }
}

function Test-MDProtectedProcess {
    param([System.Diagnostics.Process]$Processo)
    if ($Processo.Id -eq $PID -or $Processo.Id -le 4) { return $true }
    return ($script:MDProtectedProcesses -contains $Processo.ProcessName)
}

function Suspend-MDProcess {
    <#
    .SYNOPSIS
        Suspende (pausa) um processo suspeito. Reversível: Undo-MDAction -Id <id> retoma o processo.
        Processos essenciais do Windows e o próprio Mais Detect nunca são suspensos.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][int]$ProcessId, [string]$Motivo = 'Suspeita de ransomware', [object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $proc) { Write-Warning "Processo $ProcessId não existe mais."; return }
    if (Test-MDProtectedProcess $proc) { Write-Warning "Processo $($proc.ProcessName) ($ProcessId) é protegido; não será suspenso."; return }
    $caminho = ''
    try { $caminho = $proc.Path } catch { $caminho = '' }
    $inicio = 0
    try { $inicio = $proc.StartTime.Ticks } catch { $inicio = 0 }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Suspender processo $($proc.ProcessName) ($ProcessId) - $Motivo")) {
        Invoke-MDProcessCtl -ProcessId $ProcessId -Acao Suspender
        Add-MDJournalEntry -Tipo 'ProcessoSuspenso' -Alvo "$($proc.ProcessName) ($ProcessId)" -ClientId $Policy.ClientId -Motivo $Motivo `
            -Desfazer @{ Pid = $ProcessId; Nome = $proc.ProcessName; Caminho = $caminho; InicioTicks = $inicio }
    }
}

function Resume-MDProcessById {
    param([int]$ProcessId, [long]$InicioTicks)
    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $proc) { return }   # já terminou (ou a máquina reiniciou): nada a retomar
    $t = 0
    try { $t = $proc.StartTime.Ticks } catch { $t = 0 }
    if ($InicioTicks -and $t -and $t -ne $InicioTicks) { return }   # PID reaproveitado por outro processo
    Invoke-MDProcessCtl -ProcessId $ProcessId -Acao Retomar
}

function Get-MDTopWriterProcess {
    # Processos que mais gravaram em disco nos últimos segundos (ransomware cifrando arquivos grava muito).
    param([int]$Segundos = 2, [long]$MinimoBytes = 5MB, [int]$Maximo = 3)
    $antes = @{}
    foreach ($p in @(Get-CimInstance Win32_Process -Property ProcessId, Name, WriteTransferCount -ErrorAction SilentlyContinue)) { $antes[[int]$p.ProcessId] = [long]$p.WriteTransferCount }
    Start-Sleep -Seconds $Segundos
    $lista = New-Object System.Collections.Generic.List[object]
    foreach ($p in @(Get-CimInstance Win32_Process -Property ProcessId, Name, WriteTransferCount -ErrorAction SilentlyContinue)) {
        $id = [int]$p.ProcessId
        if (-not $antes.ContainsKey($id)) { continue }
        $delta = [long]$p.WriteTransferCount - $antes[$id]
        if ($delta -lt $MinimoBytes) { continue }
        $lista.Add([pscustomobject]@{ ProcessId = $id; Nome = $p.Name; BytesGravados = $delta })
    }
    return @($lista.ToArray() | Sort-Object BytesGravados -Descending | Select-Object -First $Maximo)
}

function Invoke-MDRansomwareResponse {
    <#
    .SYNOPSIS
        Resposta a suspeita de ransomware: alerta crítico + isolamento de SMB + suspensão do processo.
        Tudo vai para o diário e pode ser desfeito com Undo-MDAction.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Motivo, [int[]]$ProcessId = @(), [object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $rw = $Policy.Ransomware
    Write-MDAlert -Tipo 'Ransomware' -Gravidade 'Critico' -Mensagem $Motivo | Out-Null

    if ([bool]$rw.IsolarSMB) {
        $jaIsolado = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'IsolamentoRansomware' }).Count -gt 0
        if (-not $jaIsolado -and $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Bloquear SMB de saída (445/139) para proteger as pastas da rede')) {
            $nome = New-MDRuleName -ClientId $Policy.ClientId -Kind 'IsolamentoSMB'
            New-NetFirewallRule -Name $nome -DisplayName 'Mais Detect: isolamento ransomware (SMB saída)' -Group $script:MDRuleGroup `
                -Description "Cliente=$($Policy.ClientId); Motivo=$Motivo" -Direction Outbound -Action Block -Protocol TCP -RemotePort @(445, 139) -Profile Any -ErrorAction Stop | Out-Null
            Add-MDJournalEntry -Tipo 'IsolamentoRansomware' -Alvo 'SMB saída 445/139' -ClientId $Policy.ClientId -Motivo $Motivo -Desfazer @{ RegrasFirewall = @($nome) } | Out-Null
            Write-MDLog 'Isolamento: SMB de saída bloqueado.'
        }
    }

    if ([bool]$rw.SuspenderProcesso) {
        $alvos = @($ProcessId | Where-Object { $_ -gt 4 })
        if ($alvos.Count -eq 0) { $alvos = @(Get-MDTopWriterProcess | ForEach-Object { $_.ProcessId }) }
        foreach ($id in $alvos) {
            try {
                $a = Suspend-MDProcess -ProcessId $id -Motivo $Motivo -Policy $Policy
                if ($a) { Write-MDAlert -Tipo 'Ransomware' -Gravidade 'Critico' -Mensagem "Processo suspenso: $($a.Alvo). Para retomar: Undo-MDAction -Id $($a.Id)" -Referencia $a.Id | Out-Null }
            } catch { Write-MDLog "Falha ao suspender processo ${id}: $($_.Exception.Message)" }
        }
    }
}

function Get-MDCanaryFolder {
    # Pastas Documentos dos usuários + Documentos Públicos.
    $pastas = New-Object System.Collections.Generic.List[string]
    $raiz = Join-Path $env:SystemDrive 'Users'
    foreach ($u in @(Get-ChildItem -LiteralPath $raiz -Directory -ErrorAction SilentlyContinue)) {
        if ($u.Name -in 'Default', 'Default User', 'All Users', 'defaultuser0') { continue }
        $doc = Join-Path $u.FullName 'Documents'
        if (Test-Path -LiteralPath $doc) { $pastas.Add($doc) }
    }
    return $pastas.ToArray()
}

function Install-MDCanary {
    <#
    .SYNOPSIS
        Cria arquivos-isca ("!MaisDetect-nao-apagar.docx/.xlsx") nas pastas Documentos. Ninguém deveria mexer neles;
        se forem alterados, renomeados ou apagados, é sinal forte de ransomware. Reversível (Undo-MDAction apaga as iscas).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $ativa = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'Canario' })
    if ($ativa.Count -gt 0) { Write-Verbose 'Iscas já instaladas.'; return }
    $pastas = @(Get-MDCanaryFolder)
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Criar arquivos-isca em $($pastas.Count) pastas Documentos")) { return }

    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $arquivos = New-Object System.Collections.Generic.List[string]
    $registro = New-Object System.Collections.Generic.List[object]
    foreach ($pasta in $pastas) {
        foreach ($ext in '.docx', '.xlsx') {
            $arq = Join-Path $pasta ('!MaisDetect-nao-apagar' + $ext)
            $bytes = New-Object byte[] (64KB)
            $rng.GetBytes($bytes)
            [IO.File]::WriteAllBytes($arq, $bytes)
            $hash = (Get-FileHash -LiteralPath $arq -Algorithm SHA256).Hash
            $arquivos.Add($arq)
            $registro.Add([pscustomobject]@{ Caminho = $arq; Hash = $hash })
        }
    }
    $rng.Dispose()
    $registro.ToArray() | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path (Get-MDDataPath) 'canarios.json') -Encoding UTF8
    Add-MDJournalEntry -Tipo 'Canario' -Alvo "$($arquivos.Count) arquivos-isca" -ClientId $Policy.ClientId -Motivo 'Detecção de ransomware por arquivos-isca' `
        -Desfazer @{ Arquivos = $arquivos.ToArray() }
}

function Get-MDCanaryList {
    $arq = Join-Path (Get-MDDataPath) 'canarios.json'
    if (-not (Test-Path -LiteralPath $arq)) { return @() }
    return @(Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })
}

function Test-MDCanaryIntegrity {
    # Devolve as iscas alteradas/apagadas.
    $ruins = New-Object System.Collections.Generic.List[string]
    foreach ($c in @(Get-MDCanaryList)) {
        if (-not (Test-Path -LiteralPath $c.Caminho)) { $ruins.Add("$($c.Caminho) (apagado ou renomeado)"); continue }
        $h = $null
        try { $h = (Get-FileHash -LiteralPath $c.Caminho -Algorithm SHA256 -ErrorAction Stop).Hash } catch { continue }   # em uso: tenta depois
        if ($h -ne $c.Hash) { $ruins.Add("$($c.Caminho) (conteúdo alterado)") }
    }
    return $ruins.ToArray()
}

function Get-MDShadowCopyCount {
    try { return @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop).Count } catch { return -1 }
}

function Test-MDShadowDeleteEvent {
    <#
        Analisa um evento 4688 (criação de processo). Devolve $null ou um objeto com o motivo e o processo criador.
    #>
    param([Parameter(Mandatory)][xml]$Xml)
    $d = @{}
    foreach ($x in $Xml.Event.EventData.Data) { $d[$x.Name] = $x.InnerText }
    $novo = [string]$d['NewProcessName']
    $exe = (Split-Path -Leaf $novo).ToLower()
    if ($script:MDShadowTools -notcontains $exe) { return $null }
    $cmd = [string]$d['CommandLine']
    if (-not $cmd) { return $null }
    if ($cmd -notmatch $script:MDShadowDeletePattern) { return $null }
    $criador = 0
    $hex = [string]$d['ProcessId']
    if ($hex) { try { $criador = [Convert]::ToInt32($hex, 16) } catch { $criador = 0 } }
    $novoPid = 0
    $hex2 = [string]$d['NewProcessId']
    if ($hex2) { try { $novoPid = [Convert]::ToInt32($hex2, 16) } catch { $novoPid = 0 } }
    $usuario = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"
    $pai = [string]$d['ParentProcessName']
    return [pscustomobject]@{
        Motivo     = "Tentativa de apagar cópias de sombra/backup: '$cmd' (usuário $usuario, processo pai $pai)"
        CriadorPid = $criador
        NovoPid    = $novoPid
    }
}

function Start-MDRansomwareWatch {
    <#
    .SYNOPSIS
        Vigia contínuo (roda na tarefa "Protecao ransomware (vigia)"): arquivos-isca, renomeação em massa em C:\Users,
        eventos 4688 de apagar cópias de sombra e queda no número de cópias de sombra.
    #>
    [CmdletBinding()]
    param([object]$Policy, [int]$DuracaoSegundos = 0)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $rw = $Policy.Ransomware
    if (-not [bool]$rw.Ativo) { Write-MDLog 'Vigia de ransomware desligado na política.'; return }

    $ids = New-Object System.Collections.Generic.List[string]
    $objetos = New-Object System.Collections.Generic.List[object]
    $canarios = @(Get-MDCanaryList)
    $nomesIsca = @($canarios | ForEach-Object { ([string]$_.Caminho).ToLower() })
    $i = 0
    foreach ($pasta in @($canarios | ForEach-Object { Split-Path -Parent $_.Caminho } | Select-Object -Unique)) {
        $i++
        $w = New-Object System.IO.FileSystemWatcher
        $w.Path = $pasta
        $w.Filter = '!MaisDetect-nao-apagar.*'
        $w.IncludeSubdirectories = $false
        $w.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, Size'
        foreach ($evt in 'Changed', 'Renamed', 'Deleted') {
            $sid = "MDIsca-$i-$evt"
            Register-ObjectEvent -InputObject $w -EventName $evt -SourceIdentifier $sid | Out-Null
            $ids.Add($sid)
        }
        $w.EnableRaisingEvents = $true
        $objetos.Add($w)
    }

    $wr = New-Object System.IO.FileSystemWatcher
    $wr.Path = Join-Path $env:SystemDrive 'Users'
    $wr.IncludeSubdirectories = $true
    $wr.InternalBufferSize = 65536
    $wr.NotifyFilter = [IO.NotifyFilters]'FileName'
    Register-ObjectEvent -InputObject $wr -EventName Renamed -SourceIdentifier 'MDRenomeou' | Out-Null
    Register-ObjectEvent -InputObject $wr -EventName Error -SourceIdentifier 'MDRenomeouErro' | Out-Null
    $ids.Add('MDRenomeou'); $ids.Add('MDRenomeouErro')
    $wr.EnableRaisingEvents = $true
    $objetos.Add($wr)

    $elw = $null
    try {
        $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, '*[System[(EventID=4688)]]')
        $elw = New-Object System.Diagnostics.Eventing.Reader.EventLogWatcher($q)
        Register-ObjectEvent -InputObject $elw -EventName EventRecordWritten -SourceIdentifier 'MD4688' | Out-Null
        $ids.Add('MD4688')
        $elw.Enabled = $true
        $objetos.Add($elw)
    } catch { Write-MDLog "Vigia: não foi possível assinar o evento 4688: $($_.Exception.Message)" }

    Write-MDLog "Vigia de ransomware iniciado ($($canarios.Count) iscas)."
    $renomeacoes = New-Object System.Collections.Generic.Queue[datetime]
    $limite = [int]$rw.RenomeacoesLimite
    $janela = [double]$rw.RenomeacoesSegundos
    $silencioAte = [datetime]::MinValue        # evita respostas repetidas em sequência
    $alertaRenomeacaoAte = [datetime]::MinValue
    $proximaChecagem = (Get-Date).AddSeconds(60)
    $sombras = Get-MDShadowCopyCount
    $inicio = Get-Date

    try {
        while ($true) {
            if ($DuracaoSegundos -gt 0 -and ((Get-Date) - $inicio).TotalSeconds -ge $DuracaoSegundos) { break }
            Wait-Event -Timeout 5 | Out-Null
            foreach ($e in @(Get-Event -ErrorAction SilentlyContinue)) {
                $sid = [string]$e.SourceIdentifier
                try {
                    if ($sid -like 'MDIsca-*') {
                        $caminho = [string]$e.SourceEventArgs.FullPath
                        if ((Get-Date) -gt $silencioAte) {
                            $silencioAte = (Get-Date).AddMinutes(2)
                            Invoke-MDRansomwareResponse -Motivo "Arquivo-isca mexido ($($e.SourceEventArgs.ChangeType)): $caminho" -Policy $Policy -Confirm:$false
                        }
                    } elseif ($sid -eq 'MDRenomeou' -or $sid -eq 'MDRenomeouErro') {
                        $agora = Get-Date
                        $peso = 1
                        if ($sid -eq 'MDRenomeouErro') { $peso = $limite }   # buffer estourou = muitas mudanças de uma vez
                        for ($k = 0; $k -lt $peso; $k++) { $renomeacoes.Enqueue($agora) }
                        $renomeado = ''
                        if ($sid -eq 'MDRenomeou') { $renomeado = ([string]$e.SourceEventArgs.OldFullPath).ToLower() }
                        if ($renomeado -and $nomesIsca -contains $renomeado -and $agora -gt $silencioAte) {
                            $silencioAte = $agora.AddMinutes(2)
                            Invoke-MDRansomwareResponse -Motivo "Arquivo-isca renomeado: $renomeado" -Policy $Policy -Confirm:$false
                        }
                        while ($renomeacoes.Count -gt 0 -and ($agora - $renomeacoes.Peek()).TotalSeconds -gt $janela) { [void]$renomeacoes.Dequeue() }
                        if ($renomeacoes.Count -ge $limite -and $agora -gt $alertaRenomeacaoAte) {
                            $alertaRenomeacaoAte = $agora.AddMinutes(5)
                            $msg = "Renomeação em massa: $($renomeacoes.Count) arquivos em $janela s em $($wr.Path)"
                            if ([bool]$rw.RespostaEmRenomeacao -and $agora -gt $silencioAte) {
                                $silencioAte = $agora.AddMinutes(2)
                                Invoke-MDRansomwareResponse -Motivo $msg -Policy $Policy -Confirm:$false
                            } else {
                                Write-MDAlert -Tipo 'Ransomware' -Gravidade 'Critico' -Mensagem "$msg (só alerta; confira se é o usuário renomeando fotos/arquivos)" | Out-Null
                            }
                        }
                    } elseif ($sid -eq 'MD4688') {
                        $rec = $e.SourceEventArgs.EventRecord
                        if ($rec) {
                            $achado = Test-MDShadowDeleteEvent -Xml ([xml]$rec.ToXml())
                            if ($achado) {
                                $pids = @(@($achado.CriadorPid, $achado.NovoPid) | Where-Object { $_ -gt 4 })
                                Invoke-MDRansomwareResponse -Motivo $achado.Motivo -ProcessId $pids -Policy $Policy -Confirm:$false
                            }
                        }
                    }
                } catch { Write-MDLog "Vigia: erro ao tratar evento ${sid}: $($_.Exception.Message)" }
                Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue
            }

            if ((Get-Date) -ge $proximaChecagem) {
                $proximaChecagem = (Get-Date).AddSeconds(60)
                try {
                    $ruins = @(Test-MDCanaryIntegrity)
                    if ($ruins.Count -gt 0 -and (Get-Date) -gt $silencioAte) {
                        $silencioAte = (Get-Date).AddMinutes(2)
                        Invoke-MDRansomwareResponse -Motivo "Arquivos-isca alterados: $($ruins -join '; ')" -Policy $Policy -Confirm:$false
                    }
                    $agoraSombras = Get-MDShadowCopyCount
                    if ($sombras -ge 2 -and $agoraSombras -ge 0 -and ($agoraSombras -eq 0 -or ($sombras - $agoraSombras) -ge 2)) {
                        Invoke-MDRansomwareResponse -Motivo "Cópias de sombra sumiram: eram $sombras, agora $agoraSombras." -Policy $Policy -Confirm:$false
                    }
                    if ($agoraSombras -ge 0) { $sombras = $agoraSombras }
                } catch { Write-MDLog "Vigia: erro na checagem periódica: $($_.Exception.Message)" }
            }
        }
    } finally {
        foreach ($sid in $ids) { Unregister-Event -SourceIdentifier $sid -ErrorAction SilentlyContinue }
        foreach ($o in $objetos) { try { if ($o -is [System.IO.FileSystemWatcher]) { $o.EnableRaisingEvents = $false } else { $o.Enabled = $false }; $o.Dispose() } catch { } }
        Write-MDLog 'Vigia de ransomware parado.'
    }
}

function Install-MDRansomwareProtection {
    <#
    .SYNOPSIS
        Liga a proteção contra ransomware: auditoria de criação de processo (com linha de comando),
        arquivos-isca e a tarefa "Protecao ransomware (vigia)" (SYSTEM, ao ligar o Windows, sempre rodando).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([object]$Policy, [switch]$SemVigia)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    Set-MDHardening -Reforco AuditoriaCriacaoProcesso, LinhaComandoNoEvento -Policy $Policy
    Install-MDCanary -Policy $Policy | Out-Null
    # Desde a v0.7 quem vigia é a Sentinela (Install-MDSentinel); a tarefa antiga só sem -SemVigia.
    if ($SemVigia) { return }

    $taskName = 'Protecao ransomware (vigia)'
    $taskPath = $script:MDTaskPath
    $moduleDir = Join-Path (Get-MDDataPath) 'modulo\MaisDetect.Protect'
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Criar tarefa '$taskPath$taskName' (SYSTEM, sempre rodando)")) {
        if (-not (Test-Path -LiteralPath $moduleDir)) { New-Item -ItemType Directory -Path $moduleDir -Force | Out-Null }
        $origem = $ExecutionContext.SessionState.Module.ModuleBase
        Copy-Item -Path (Join-Path $origem 'MaisDetect.Protect.ps?1') -Destination $moduleDir -Force
        $cmd = "Import-Module '$moduleDir\MaisDetect.Protect.psd1'; Start-MDRansomwareWatch"
        $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command `"$cmd`""
        $trigger   = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable `
            -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings -Description "Mais Detect - cliente $($Policy.ClientId) - vigia de ransomware" -Force -ErrorAction Stop | Out-Null
        Add-MDJournalEntry -Tipo 'TarefaAgendada' -Alvo "$taskPath$taskName" -ClientId $Policy.ClientId -Motivo 'Vigia de ransomware' `
            -Desfazer @{ TaskName = $taskName; TaskPath = $taskPath; PastaModulo = $moduleDir } | Out-Null
        Start-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction SilentlyContinue
    }
}

function Get-MDRansomwareStatus {
    [CmdletBinding()]
    param([object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $tarefa = Get-ScheduledTask -TaskPath $script:MDTaskPath -TaskName 'Protecao ransomware (vigia)' -ErrorAction SilentlyContinue
    $estado = 'Não instalada'
    if ($tarefa) { $estado = [string]$tarefa.State }
    $sent = Get-ScheduledTask -TaskPath $script:MDTaskPath -TaskName $script:MDSentinelTask -ErrorAction SilentlyContinue
    if ($sent) { $estado = "Sentinela: $([string]$sent.State)" }
    $iscas = @(Get-MDCanaryList).Count
    $acoes = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -in 'IsolamentoRansomware', 'ProcessoSuspenso' })
    $respostas = New-Object System.Collections.Generic.List[object]
    foreach ($a in $acoes) {
        $criado = ConvertTo-MDIsoText $a.CriadoEm
        $respostas.Add([pscustomobject]@{ Id = $a.Id; Tipo = $a.Tipo; Alvo = $a.Alvo; Motivo = $a.Motivo; CriadoEm = $criado })
    }
    $ultimo = @(Get-MDProtectAlert -Horas (24 * 30) | Where-Object { $_.Tipo -eq 'Ransomware' } | Select-Object -First 1)
    $ultimoAlerta = $null
    if ($ultimo.Count -gt 0) { $ultimoAlerta = $ultimo[0] }
    $ativo = [bool]$Policy.Ransomware.Ativo
    $arr = $respostas.ToArray()
    return [pscustomobject]@{ Ativo = $ativo; Vigia = $estado; Iscas = $iscas; RespostasAtivas = $arr; UltimoAlerta = $ultimoAlerta }
}

# ---------------------------------------------------------------------------
# 7) Sentinela: monitor sempre ligado em segundo plano
#    * força bruta em tempo real: assina os logs do Windows (logon 4625, Kerberos 4771, RDP 140,
#      SMB 551, OpenSSH, SQL Server 18456) e bloqueia o IP em segundos;
#    * criptografia em massa (ransomware): vigia as pastas de dados (C:\Users, outros discos e pastas
#      compartilhadas), confere o conteúdo dos arquivos alterados (cabeçalho e entropia), extensões
#      novas, bilhetes de resgate, arquivos-isca, apagar cópias de sombra (4688) e queda das cópias.
#    Um único processo (tarefa "Protecao sentinela", SYSTEM, ao ligar o Windows, reinicia sozinho).
#    A recepção dos eventos é em C# (fila em memória, sem custo de um PowerShell por evento);
#    decisão e resposta reaproveitam Block-MDRemoteIP, Invoke-MDRansomwareResponse, Write-MDAlert
#    e o diário: tudo aparece no painel, nos alertas e na Central, e pode ser desfeito.
# ---------------------------------------------------------------------------

$script:MDSentinelTask = 'Protecao sentinela'

$script:MDSentinelCs = @'
using System;
using System.IO;
using System.Threading;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using System.Diagnostics.Eventing.Reader;

namespace MaisDetect
{
    public class SentinelaFonte
    {
        public string Nome;
        public string Alvo;
        public bool Ok;
        public string Erro;
        public long Recebidos;
    }

    public class Sentinela : IDisposable
    {
        public ConcurrentQueue<string[]> Arquivos = new ConcurrentQueue<string[]>();
        public ConcurrentQueue<string[]> Eventos = new ConcurrentQueue<string[]>();
        public List<SentinelaFonte> Fontes = new List<SentinelaFonte>();
        public long Descartados;
        public long Estouros;
        public int MaxFila = 100000;
        private Regex ignorar;
        private List<FileSystemWatcher> pastas = new List<FileSystemWatcher>();
        private List<EventLogWatcher> logs = new List<EventLogWatcher>();

        public Sentinela(string ignorarRegex)
        {
            if (!String.IsNullOrEmpty(ignorarRegex))
            {
                ignorar = new Regex(ignorarRegex, RegexOptions.IgnoreCase | RegexOptions.Compiled);
            }
        }

        private void Arquivo(string tipo, string caminho, string antigo)
        {
            if (caminho == null) return;
            if (ignorar != null && ignorar.IsMatch(caminho)) return;
            if (Arquivos.Count >= MaxFila) { Interlocked.Increment(ref Descartados); return; }
            Arquivos.Enqueue(new string[] { tipo, caminho, antigo == null ? "" : antigo, DateTime.Now.Ticks.ToString() });
        }

        public SentinelaFonte VigiarPasta(string caminho)
        {
            SentinelaFonte f = new SentinelaFonte();
            f.Nome = "Pasta";
            f.Alvo = caminho;
            lock (Fontes) { Fontes.Add(f); }
            try
            {
                FileSystemWatcher w = new FileSystemWatcher(caminho);
                w.IncludeSubdirectories = true;
                w.InternalBufferSize = 65536;
                w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size;
                FileSystemEventHandler h = delegate(object s, FileSystemEventArgs e)
                {
                    Interlocked.Increment(ref f.Recebidos);
                    Arquivo(e.ChangeType.ToString(), e.FullPath, null);
                };
                w.Changed += h;
                w.Created += h;
                w.Deleted += h;
                w.Renamed += delegate(object s, RenamedEventArgs e)
                {
                    Interlocked.Increment(ref f.Recebidos);
                    Arquivo("Renamed", e.FullPath, e.OldFullPath);
                };
                w.Error += delegate(object s, ErrorEventArgs e)
                {
                    Interlocked.Increment(ref Estouros);
                    Arquivos.Enqueue(new string[] { "Estouro", caminho, "", DateTime.Now.Ticks.ToString() });
                };
                w.EnableRaisingEvents = true;
                pastas.Add(w);
                f.Ok = true;
            }
            catch (Exception ex) { f.Ok = false; f.Erro = ex.Message; }
            return f;
        }

        public SentinelaFonte VigiarLog(string nome, string log, string xpath)
        {
            SentinelaFonte f = new SentinelaFonte();
            f.Nome = nome;
            f.Alvo = log;
            lock (Fontes) { Fontes.Add(f); }
            try
            {
                EventLogQuery q = new EventLogQuery(log, PathType.LogName, xpath);
                EventLogWatcher w = new EventLogWatcher(q);
                w.EventRecordWritten += delegate(object s, EventRecordWrittenEventArgs e)
                {
                    if (e.EventRecord == null)
                    {
                        if (e.EventException != null) { f.Erro = e.EventException.Message; }
                        return;
                    }
                    try
                    {
                        Interlocked.Increment(ref f.Recebidos);
                        if (Eventos.Count >= MaxFila) { Interlocked.Increment(ref Descartados); return; }
                        Eventos.Enqueue(new string[] { nome, e.EventRecord.ToXml() });
                    }
                    catch (Exception ex) { f.Erro = ex.Message; }
                    finally { e.EventRecord.Dispose(); }
                };
                w.Enabled = true;
                logs.Add(w);
                f.Ok = true;
            }
            catch (Exception ex) { f.Ok = false; f.Erro = ex.Message; }
            return f;
        }

        public string[] ProximoArquivo()
        {
            string[] r;
            if (Arquivos.TryDequeue(out r)) return r;
            return null;
        }

        public string[] ProximoEvento()
        {
            string[] r;
            if (Eventos.TryDequeue(out r)) return r;
            return null;
        }

        public void Dispose()
        {
            foreach (FileSystemWatcher w in pastas) { try { w.EnableRaisingEvents = false; w.Dispose(); } catch { } }
            foreach (EventLogWatcher w in logs) { try { w.Enabled = false; w.Dispose(); } catch { } }
            pastas.Clear();
            logs.Clear();
        }
    }

    public static class Conteudo
    {
        // Lê até n bytes do início do arquivo (mesmo aberto por outro processo). null = não deu para ler.
        public static byte[] Inicio(string caminho, int n)
        {
            try
            {
                using (FileStream fs = new FileStream(caminho, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    byte[] b = new byte[n];
                    int lidos = 0;
                    int r = 0;
                    while (lidos < n)
                    {
                        r = fs.Read(b, lidos, n - lidos);
                        if (r <= 0) break;
                        lidos += r;
                    }
                    if (lidos < n) { Array.Resize(ref b, lidos); }
                    return b;
                }
            }
            catch { return null; }
        }

        // Entropia de Shannon em bits por byte (0 a 8). Arquivo cifrado fica perto de 8.
        public static double Entropia(byte[] b)
        {
            if (b == null || b.Length == 0) return 0;
            int[] c = new int[256];
            foreach (byte x in b) { c[x]++; }
            double h = 0;
            double n = b.Length;
            for (int i = 0; i < 256; i++)
            {
                if (c[i] == 0) continue;
                double p = c[i] / n;
                h -= p * Math.Log(p, 2);
            }
            return h;
        }
    }
}
'@

function Initialize-MDSentinelType {
    if ('MaisDetect.Sentinela' -as [type]) { return }
    $refs = @([System.Diagnostics.Eventing.Reader.EventLogWatcher].Assembly.Location)
    Add-Type -TypeDefinition $script:MDSentinelCs -ReferencedAssemblies $refs -ErrorAction Stop
}

# Fontes de falha de login. Cada fonte conta separada: a mesma tentativa pode aparecer em dois logs
# (ex.: RDP gera 4625 e 140), e somar faria 1 senha errada parecer 2.
$script:MDLoginSources = @(
    @{ Nome = 'Logon do Windows (4625)'; Log = 'Security'; XPath = '*[System[(EventID=4625)]]' }
    @{ Nome = 'Kerberos (4771)'; Log = 'Security'; XPath = "*[System[(EventID=4771)] and EventData[Data[@Name='Status']='0x18']]" }
    @{ Nome = 'RDP (140)'; Log = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; XPath = '*[System[(EventID=140)]]' }
    @{ Nome = 'SMB (551)'; Log = 'Microsoft-Windows-SMBServer/Security'; XPath = '*[System[(EventID=551)]]' }
    @{ Nome = 'SSH (OpenSSH)'; Log = 'OpenSSH/Operational'; XPath = '*[System[(EventID=4)]]' }
    @{ Nome = 'SQL Server (18456)'; Log = 'Application'; XPath = '*[System[(EventID=18456)]]' }
)

# Caminhos que mudam o tempo todo e não guardam documentos (cache, sistema, temporários).
$script:MDSentinelIgnore = '\\AppData\\|\\\$Recycle\.Bin\\|\\System Volume Information\\|\\Windows\\|\\Program Files|\\ProgramData\\|\\Temp\\|\\node_modules\\|\\\.git\\|\\~\$|\\\$|\.tmp$|\.temp$|\.log$|\.etl$|\.crdownload$|\.partial$|\.part$|\.download$|\.ldb$|\.laccdb$|\\pagefile\.sys$|\\swapfile\.sys$|\\hiberfil\.sys$|\\desktop\.ini$|\\thumbs\.db$'

# Assinatura (primeiros bytes, em hexa) dos tipos de arquivo mais comuns. Arquivo cifrado perde a assinatura.
$script:MDFileMagic = @{
    '.docx' = @('504B'); '.xlsx' = @('504B'); '.pptx' = @('504B'); '.docm' = @('504B'); '.xlsm' = @('504B'); '.pptm' = @('504B')
    '.xlsb' = @('504B'); '.odt' = @('504B'); '.ods' = @('504B'); '.odp' = @('504B'); '.zip' = @('504B'); '.vsdx' = @('504B'); '.epub' = @('504B')
    '.doc' = @('D0CF11E0'); '.xls' = @('D0CF11E0'); '.ppt' = @('D0CF11E0'); '.msg' = @('D0CF11E0'); '.vsd' = @('D0CF11E0')
    '.jpg' = @('FFD8FF'); '.jpeg' = @('FFD8FF'); '.png' = @('89504E47'); '.gif' = @('47494638'); '.bmp' = @('424D')
    '.tif' = @('49492A00', '4D4D002A'); '.tiff' = @('49492A00', '4D4D002A'); '.psd' = @('38425053')
    '.rar' = @('52617221'); '.7z' = @('377ABCAF'); '.rtf' = @('7B5C727466'); '.mdb' = @('00010000'); '.accdb' = @('00010000')
}
# Texto puro: cifrado = entropia alta.
$script:MDTextExt = @('.txt', '.csv', '.xml', '.json', '.html', '.htm', '.sql', '.eml', '.ofx', '.md', '.ini', '.cfg')
# Extensões que um usuário renomeia sem ser ataque (não contam como "extensão nova").
$script:MDBenignExt = @('.tmp', '.bak', '.old', '.orig', '.backup', '.swp', '.lnk', '.url', '.part', '.crdownload')
# Nome de bilhete de resgate.
$script:MDRansomNotePattern = '(?i)(decrypt|descriptograf|recover|recuperar|restore|restaurar|ransom|resgate|unlock|instruc|how[_ -]?to|read[_ -]?me|leia[_ -]?me|readme|your[_ -]?files|files[_ -]?encrypted|!!!).*\.(txt|html?|hta|rtf|url)$'

function ConvertTo-MDCleanIp {
    # Normaliza o IP de um evento (::ffff:1.2.3.4, \\1.2.3.4, [::1], fe80::1%3). $null se não for IP público de fora.
    param([string]$Texto)
    if (-not $Texto) { return $null }
    $t = $Texto.Trim().TrimStart('\').Trim('[', ']')
    $pct = $t.IndexOf('%')
    if ($pct -gt 0) { $t = $t.Substring(0, $pct) }
    if ($t -match '^::ffff:(\d{1,3}(\.\d{1,3}){3})$') { $t = $Matches[1] }
    $ehV4 = $t -match '^\d{1,3}(\.\d{1,3}){3}$'
    $ehV6 = ($t -match '^[0-9A-Fa-f:]+$') -and ($t.Contains(':'))
    if (-not $ehV4 -and -not $ehV6) { return $null }
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($t, [ref]$ip)) { return $null }
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return $null }
    $s = $ip.ToString()
    if ($s -eq '0.0.0.0' -or $s -eq '::') { return $null }
    return $s
}

function ConvertFrom-MDLoginEvent {
    <#
        Lê um evento de falha de login (XML) de uma das fontes da Sentinela.
        Devolve $null ou @{ Ip; Usuario; Quando; Fonte }.
    #>
    param([Parameter(Mandatory)][string]$Fonte, [Parameter(Mandatory)][string]$XmlTexto)
    $x = [xml]$XmlTexto
    $dados = @{}
    $textos = New-Object System.Collections.Generic.List[string]
    foreach ($n in @($x.SelectNodes("//*[local-name()='EventData' or local-name()='UserData']//*"))) {
        if ($null -eq $n) { continue }
        if ($n.HasChildNodes -and $n.FirstChild.NodeType -ne [System.Xml.XmlNodeType]::Text) { continue }
        $valor = [string]$n.InnerText
        $nome = [string]$n.GetAttribute('Name')
        if (-not $nome) { $nome = [string]$n.LocalName }
        if (-not $dados.ContainsKey($nome)) { $dados[$nome] = $valor }
        if ($valor) { $textos.Add($valor) }
    }
    $tudo = $textos.ToArray() -join ' | '
    $quando = Get-Date
    $st = $x.SelectSingleNode("//*[local-name()='TimeCreated']")
    if ($st -and $st.GetAttribute('SystemTime')) {
        # Windows novo grava 9 casas na fração de segundo; o .NET só lê 7.
        $sysTime = ([string]$st.GetAttribute('SystemTime')) -replace '(\.\d{7})\d+', '$1'
        try {
            $quando = [datetime]::Parse($sysTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
        } catch { $quando = Get-Date }
    }
    $ip = $null
    $usuario = ''
    switch -Wildcard ($Fonte) {
        'Logon do Windows*' { $ip = ConvertTo-MDCleanIp ([string]$dados['IpAddress']); $usuario = [string]$dados['TargetUserName'] }
        'Kerberos*'         { $ip = ConvertTo-MDCleanIp ([string]$dados['IpAddress']); $usuario = [string]$dados['TargetUserName'] }
        'RDP*' {
            $ip = ConvertTo-MDCleanIp ([string]$dados['IPString'])
            if (-not $ip -and $tudo -match '(\d{1,3}(\.\d{1,3}){3})') { $ip = ConvertTo-MDCleanIp $Matches[1] }
        }
        'SMB*' {
            $ip = ConvertTo-MDCleanIp ([string]$dados['ClientName'])
            if (-not $ip -and $tudo -match '(\d{1,3}(\.\d{1,3}){3})') { $ip = ConvertTo-MDCleanIp $Matches[1] }
            $usuario = [string]$dados['UserName']
        }
        'SSH*' {
            # Conta só senha errada (chave pública recusada é normal: o cliente tenta várias chaves).
            if ($tudo -match 'Failed (password|keyboard-interactive\S*) for (invalid user )?(?<u>\S+) from (?<ip>\S+) port') {
                $ip = ConvertTo-MDCleanIp $Matches['ip']
                $usuario = $Matches['u']
            }
        }
        'SQL Server*' {
            if ($tudo -match '\[CLIENT: (?<ip>[^\]]+)\]') { $ip = ConvertTo-MDCleanIp $Matches['ip'] }
            if ($textos.Count -gt 0) { $usuario = $textos[0] }
        }
        default { if ($tudo -match '(\d{1,3}(\.\d{1,3}){3})') { $ip = ConvertTo-MDCleanIp $Matches[1] } }
    }
    if (-not $ip) { return $null }
    if ($usuario -eq '-') { $usuario = '' }
    return [pscustomobject]@{ Ip = $ip; Usuario = $usuario; Quando = $quando; Fonte = $Fonte }
}

function New-MDBruteForceState {
    $falhas = @{}
    $usuarios = @{}
    $bloqueados = @{}
    $avisados = @{}
    $minuto = Get-Date
    # IPs desta própria máquina: nunca bloqueados (ex.: teste de senha errada contra si mesma).
    $locais = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.IPAddress })
    return @{ Falhas = $falhas; Usuarios = $usuarios; Bloqueados = $bloqueados; Avisados = $avisados; Minuto = $minuto; BloqueiosNoMinuto = 0; Locais = $locais }
}

function Test-MDLoginFailure {
    <#
        Registra uma falha de login no estado em memória e diz se o IP passou do limite.
        Regras da política: RajadaFalhas em RajadaSegundos (ex.: 2 em 3 s) ou LimiteFalhas em JanelaMinutos.
        Devolve $null ou @{ Ip; Fonte; Motivo }.
    #>
    param([Parameter(Mandatory)][hashtable]$Estado, [Parameter(Mandatory)][object]$Falha, [Parameter(Mandatory)][object]$Policy)
    $bf = $Policy.BruteForce
    $ip = [string]$Falha.Ip
    if ($Estado.Bloqueados.ContainsKey($ip)) { return $null }
    $chave = "$ip|$($Falha.Fonte)"
    $lista = $Estado.Falhas[$chave]
    if ($null -eq $lista) {
        $lista = New-Object System.Collections.Generic.List[datetime]
        $Estado.Falhas[$chave] = $lista
    }
    $lista.Add([datetime]$Falha.Quando)
    if ($Falha.Usuario) {
        $us = $Estado.Usuarios[$chave]
        if ($null -eq $us) { $us = New-Object System.Collections.Generic.List[string]; $Estado.Usuarios[$chave] = $us }
        if ($us.Count -lt 5 -and -not $us.Contains([string]$Falha.Usuario)) { $us.Add([string]$Falha.Usuario) }
    }
    $janelaS = [double]$bf.JanelaMinutos * 60
    $rajN = [int]$bf.RajadaFalhas
    $rajS = [double]$bf.RajadaSegundos
    $lim = [int]$bf.LimiteFalhas
    $ultima = [datetime]$Falha.Quando
    $vigentes = New-Object System.Collections.Generic.List[datetime]
    foreach ($t in $lista) { if (($ultima - $t).TotalSeconds -le $janelaS) { $vigentes.Add($t) } }
    $vigentes.Sort()
    $Estado.Falhas[$chave] = $vigentes
    $total = $vigentes.Count
    $raj = 0
    if ($rajN -gt 0) { $raj = Get-MDMaxInWindow -Times $vigentes.ToArray() -Segundos $rajS }
    $nomes = ''
    if ($Estado.Usuarios.ContainsKey($chave)) { $nomes = ($Estado.Usuarios[$chave].ToArray() -join ', ') }
    if (-not $nomes) { $nomes = 'não informado' }
    $motivo = $null
    if ($rajN -gt 0 -and $raj -ge $rajN) {
        $motivo = "$raj falhas de login em $rajS s via $($Falha.Fonte) (usuários: $nomes) - detectado em tempo real"
    } elseif ($lim -gt 0 -and $total -ge $lim) {
        $motivo = "$total falhas de login em $($bf.JanelaMinutos) min via $($Falha.Fonte) (usuários: $nomes) - detectado em tempo real"
    }
    if (-not $motivo) { return $null }
    return [pscustomobject]@{ Ip = $ip; Fonte = [string]$Falha.Fonte; Motivo = $motivo }
}

function Clear-MDBruteForceState {
    # Esquece falhas antigas e IPs bloqueados há mais de 10 min (se ainda atacarem, o bloqueio já existe).
    param([hashtable]$Estado, [object]$Policy)
    $agora = Get-Date
    $janelaS = [double]$Policy.BruteForce.JanelaMinutos * 60
    foreach ($k in @($Estado.Falhas.Keys)) {
        $l = $Estado.Falhas[$k]
        if ($l.Count -eq 0 -or ($agora - $l[$l.Count - 1]).TotalSeconds -gt $janelaS) {
            $Estado.Falhas.Remove($k)
            $Estado.Usuarios.Remove($k)
        }
    }
    foreach ($k in @($Estado.Bloqueados.Keys)) { if (($agora - $Estado.Bloqueados[$k]).TotalMinutes -gt 10) { $Estado.Bloqueados.Remove($k) } }
    foreach ($k in @($Estado.Avisados.Keys)) { if (($agora - $Estado.Avisados[$k]).TotalMinutes -gt 60) { $Estado.Avisados.Remove($k) } }
}

function Invoke-MDSentinelBlock {
    # Aplica a decisão de força bruta: allowlist, pausa, modo automático, limite por minuto.
    param([object]$Decisao, [object]$Policy, [hashtable]$Estado, [hashtable]$Contadores)
    $ip = $Decisao.Ip
    $agora = Get-Date
    if ($Estado.ContainsKey('Locais') -and @($Estado.Locais) -contains $ip) {
        if (-not $Estado.Avisados.ContainsKey($ip)) {
            $Estado.Avisados[$ip] = $agora
            Write-MDLog "Sentinela: $ip é desta própria máquina. Não bloqueado. $($Decisao.Motivo)"
        }
        return
    }
    if (Test-MDAllowlisted -IpAddress $ip -Allowlist $Policy.Allowlist) {
        if (-not $Estado.Avisados.ContainsKey($ip)) {
            $Estado.Avisados[$ip] = $agora
            Write-MDLog "Sentinela: $ip passou do limite mas está na rede liberada. Não bloqueado. $($Decisao.Motivo)"
        }
        return
    }
    if (Test-MDPaused $Policy) {
        $Estado.Bloqueados[$ip] = $agora
        Write-MDLog "Sentinela PAUSADO (não bloqueado): $ip - $($Decisao.Motivo)"
        return
    }
    if (-not [bool]$Policy.BruteForce.Automatico) {
        $Estado.Bloqueados[$ip] = $agora
        Write-MDAlert -Tipo 'ForcaBruta' -Gravidade 'Alerta' -Mensagem "Força bruta de $ip (não bloqueado: modo automático desligado). $($Decisao.Motivo)" | Out-Null
        return
    }
    if (($agora - $Estado.Minuto).TotalSeconds -ge 60) { $Estado.Minuto = $agora; $Estado.BloqueiosNoMinuto = 0 }
    $max = [int]$Policy.BruteForce.MaxBloqueiosPorRodada
    if ($max -gt 0 -and $Estado.BloqueiosNoMinuto -ge $max) {
        Write-MDLog "Sentinela: limite de $max bloqueios por minuto atingido; $ip fica para o próximo minuto."
        return
    }
    $a = Block-MDRemoteIP -Ip $ip -Motivo "[auto] $($Decisao.Motivo)" -Policy $Policy -Confirm:$false
    $Estado.Bloqueados[$ip] = $agora
    if ($a) {
        $Estado.BloqueiosNoMinuto++
        $Contadores.IpsBloqueados++
        Write-MDAlert -Tipo 'ForcaBruta' -Gravidade 'Alerta' -Mensagem "IP $ip bloqueado: $($Decisao.Motivo)" -Referencia $a.Id | Out-Null
        # Ataque por SMB pode continuar na mesma sessão já aberta: derruba as sessões desse IP.
        if ($Decisao.Fonte -like 'SMB*') {
            try { Get-SmbSession -ErrorAction Stop | Where-Object { $_.ClientComputerName -eq $ip } | Close-SmbSession -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
}

function Get-MDFileExtension {
    param([string]$Caminho)
    try { return ([IO.Path]::GetExtension($Caminho)).ToLower() } catch { return '' }
}

function Test-MDEncryptedBytes {
    <#
        Diz se o conteúdo parece cifrado para um arquivo com esta extensão.
        $true = cifrado, $false = normal, $null = não dá para saber (tipo desconhecido ou arquivo pequeno).
    #>
    param([byte[]]$Bytes, [string]$Extensao)
    if ($null -eq $Bytes -or $Bytes.Length -lt 64) { return $null }
    $ext = ([string]$Extensao).ToLower()
    Initialize-MDSentinelType
    $entropia = [MaisDetect.Conteudo]::Entropia($Bytes)
    if ($script:MDFileMagic.ContainsKey($ext)) {
        if ($ext -eq '.pdf') { return $null }
        $hex = [BitConverter]::ToString($Bytes, 0, [Math]::Min(8, $Bytes.Length)).Replace('-', '')
        foreach ($m in $script:MDFileMagic[$ext]) { if ($hex.StartsWith($m)) { return $false } }
        # Perdeu a assinatura e virou ruído: cifrado. (Sem ruído pode ser só arquivo com nome trocado.)
        return ($entropia -ge 7.2)
    }
    if ($ext -eq '.pdf') {
        $txt = [Text.Encoding]::ASCII.GetString($Bytes, 0, [Math]::Min(1024, $Bytes.Length))
        if ($txt.Contains('%PDF')) { return $false }
        return ($entropia -ge 7.2)
    }
    if ($script:MDTextExt -contains $ext) { return ($entropia -ge 7.2) }
    return $null
}

function Test-MDFileEncrypted {
    param([string]$Caminho, [string]$Extensao)
    Initialize-MDSentinelType
    $b = [MaisDetect.Conteudo]::Inicio($Caminho, 4096)
    if ($null -eq $b) { return $null }
    if (-not $Extensao) { $Extensao = Get-MDFileExtension $Caminho }
    return (Test-MDEncryptedBytes -Bytes $b -Extensao $Extensao)
}

function Test-MDKnownDataExtension {
    param([string]$Extensao)
    $e = ([string]$Extensao).ToLower()
    return ($script:MDFileMagic.ContainsKey($e) -or $e -eq '.pdf' -or $script:MDTextExt -contains $e)
}

function Get-MDSentinelFolder {
    # Pastas de dados vigiadas: C:\Users, outros discos fixos, pastas compartilhadas e as extras da política.
    param([object]$Policy)
    $rw = $Policy.Ransomware
    $lista = New-Object System.Collections.Generic.List[string]
    $lista.Add((Join-Path $env:SystemDrive 'Users'))
    if ([bool]$rw.VigiarTodosDiscos) {
        foreach ($d in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)) {
            $raiz = "$($d.DeviceID)\"
            if ($raiz -ieq "$env:SystemDrive\") { continue }
            $lista.Add($raiz)
        }
        try {
            foreach ($s in @(Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special -and $_.Path })) { $lista.Add([string]$s.Path) }
        } catch { }
    }
    foreach ($p in @($rw.PastasExtras)) { if ($p) { $lista.Add([string]$p) } }
    # Sem repetição e sem pasta que já está dentro de outra vigiada.
    $limpas = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($lista.ToArray() | Sort-Object Length)) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $norm = $p.TrimEnd('\') + '\'
        $dentro = $false
        foreach ($q in $limpas) { if ($norm.StartsWith($q.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $dentro = $true; break } }
        if (-not $dentro) { $limpas.Add($p) }
    }
    return $limpas.ToArray()
}

function New-MDRansomwareState {
    $cifrados = New-Object System.Collections.Generic.List[object]
    $extNovas = New-Object System.Collections.Generic.List[object]
    $notas = New-Object System.Collections.Generic.List[object]
    $renomes = New-Object System.Collections.Generic.Queue[datetime]
    $pendentes = New-Object System.Collections.Generic.List[object]
    $caminhos = New-Object System.Collections.Generic.List[string]
    $vistos = @{}
    $min = [datetime]::MinValue
    return @{ Cifrados = $cifrados; ExtNovas = $extNovas; Notas = $notas; Renomes = $renomes; Pendentes = $pendentes; Vistos = $vistos
        SilencioAte = $min; AlertaAte = $min; AlertaRenomeAte = $min; Caminhos = $caminhos }
}

function Add-MDRansomwareIndicator {
    # Guarda um indicador (sem repetir caminho) com hora, para a janela de decisão.
    param([System.Collections.Generic.List[object]]$Lista, [string]$Chave, [datetime]$Quando)
    if ($Lista.Count -ge 2000) { return }   # já é ataque; não precisa guardar mais
    foreach ($i in $Lista) { if ($i.Chave -eq $Chave) { return } }
    $Lista.Add([pscustomobject]@{ Chave = $Chave; Quando = $Quando })
}

function Get-MDIndicatorCount {
    param([System.Collections.Generic.List[object]]$Lista, [double]$Segundos, [datetime]$Agora)
    $n = 0
    foreach ($i in $Lista) { if (($Agora - $i.Quando).TotalSeconds -le $Segundos) { $n++ } }
    return $n
}

function New-MDPendingCheck {
    # Arquivo a conferir daqui a 1,5 s (dá tempo de o programa terminar de gravar).
    param([string]$Caminho, [string]$Extensao, [datetime]$Quando)
    $apos = $Quando.AddSeconds(1.5)
    return [pscustomobject]@{ Caminho = $Caminho; Extensao = $Extensao; Apos = $apos; Tentativas = 0 }
}

function Read-MDFileEvent {
    <#
        Trata um evento de arquivo da fila da Sentinela: iscas, renomeação em massa, extensões novas,
        bilhetes de resgate e agenda a conferência do conteúdo. Devolve um motivo de resposta imediata ou $null.
    #>
    param([string[]]$Evento, [hashtable]$Estado, [object]$Policy, [string[]]$Iscas)
    $tipo = $Evento[0]
    $caminho = $Evento[1]
    $antigo = $Evento[2]
    $quando = New-Object datetime ([long]$Evento[3])
    $rw = $Policy.Ransomware
    $cl = $caminho.ToLower()
    $al = ([string]$antigo).ToLower()
    if ($tipo -eq 'Estouro') {
        # Buffer estourou: muitas mudanças de uma vez (conta como rajada de renomeações).
        for ($k = 0; $k -lt [int]$rw.RenomeacoesLimite; $k++) { $Estado.Renomes.Enqueue($quando) }
        return $null
    }
    if ($Iscas -contains $cl -or ($al -and $Iscas -contains $al)) {
        if ($tipo -ne 'Created') { return "Arquivo-isca mexido ($tipo): $caminho" }
    }
    $ext = Get-MDFileExtension $caminho
    if ($tipo -eq 'Renamed') {
        $Estado.Renomes.Enqueue($quando)
        $extAntiga = Get-MDFileExtension $antigo
        $nomeNovo = [IO.Path]::GetFileName($caminho)
        if ((Test-MDKnownDataExtension $extAntiga) -and $ext -ne $extAntiga -and -not (Test-MDKnownDataExtension $ext) -and $script:MDBenignExt -notcontains $ext -and -not $nomeNovo.StartsWith('~')) {
            Add-MDRansomwareIndicator -Lista $Estado.ExtNovas -Chave $cl -Quando $quando
            $Estado.Caminhos.Add($caminho)
            # Confere o conteúdo pelo tipo original (ex.: relatorio.docx.lockbit deveria começar com PK).
            $Estado.Pendentes.Add((New-MDPendingCheck -Caminho $caminho -Extensao $extAntiga -Quando $quando))
        } elseif (Test-MDKnownDataExtension $ext) {
            $Estado.Pendentes.Add((New-MDPendingCheck -Caminho $caminho -Extensao $ext -Quando $quando))
        }
        return $null
    }
    if ($tipo -eq 'Created' -and ([IO.Path]::GetFileName($caminho)) -match $script:MDRansomNotePattern) {
        $pasta = ''
        try { $pasta = ([IO.Path]::GetDirectoryName($caminho)).ToLower() } catch { $pasta = $cl }
        Add-MDRansomwareIndicator -Lista $Estado.Notas -Chave $pasta -Quando $quando
        return $null
    }
    if (($tipo -eq 'Changed' -or $tipo -eq 'Created') -and (Test-MDKnownDataExtension $ext)) {
        if ($Estado.Vistos.ContainsKey($cl) -and ($quando - $Estado.Vistos[$cl]).TotalSeconds -lt 20) { return $null }
        $Estado.Vistos[$cl] = $quando
        $Estado.Pendentes.Add((New-MDPendingCheck -Caminho $caminho -Extensao $ext -Quando $quando))
    }
    return $null
}

function Invoke-MDPendingFileCheck {
    # Confere o conteúdo dos arquivos agendados (até $Maximo por vez). Devolve quantos foram verificados.
    param([hashtable]$Estado, [int]$Maximo = 40, [hashtable]$Contadores)
    $agora = Get-Date
    $feitos = 0
    $restantes = New-Object System.Collections.Generic.List[object]
    foreach ($p in $Estado.Pendentes) {
        if ($feitos -ge $Maximo -or $p.Apos -gt $agora) { $restantes.Add($p); continue }
        $feitos++
        $r = Test-MDFileEncrypted -Caminho $p.Caminho -Extensao $p.Extensao
        if ($null -eq $r -and $p.Tentativas -lt 1 -and (Test-Path -LiteralPath $p.Caminho)) {
            $p.Tentativas++
            $p.Apos = $agora.AddSeconds(3)
            $restantes.Add($p)
            continue
        }
        $Contadores.ArquivosVerificados++
        if ($r -eq $true) {
            $Contadores.ArquivosCifrados++
            Add-MDRansomwareIndicator -Lista $Estado.Cifrados -Chave $p.Caminho.ToLower() -Quando $agora
            $Estado.Caminhos.Add($p.Caminho)
        }
    }
    # Fila muito grande (ex.: cópia de milhares de arquivos): mantém só os mais recentes.
    if ($restantes.Count -gt 5000) { $restantes.RemoveRange(0, $restantes.Count - 5000) }
    $Estado.Pendentes = $restantes
    return $feitos
}

function Get-MDRansomwareDecision {
    <#
        Junta os indicadores da janela e decide. Devolve $null ou @{ Responder = $true/$false; Motivo }.
        Responder = $false: só alerta crítico (sinal forte mas sem confirmação de conteúdo cifrado).
    #>
    param([hashtable]$Estado, [object]$Policy)
    $rw = $Policy.Ransomware
    $agora = Get-Date
    $seg = [double]$rw.CifragemSegundos
    $lim = [int]$rw.CifragemLimite
    $cif = Get-MDIndicatorCount -Lista $Estado.Cifrados -Segundos $seg -Agora $agora
    $cifLongo = Get-MDIndicatorCount -Lista $Estado.Cifrados -Segundos 600 -Agora $agora
    $ext = Get-MDIndicatorCount -Lista $Estado.ExtNovas -Segundos $seg -Agora $agora
    $notas = Get-MDIndicatorCount -Lista $Estado.Notas -Segundos $seg -Agora $agora
    $ultimos = @($Estado.Caminhos | Select-Object -Last 3)
    $ex = $ultimos -join '; '
    $resumo = "$cif arquivo(s) com conteúdo cifrado, $ext renomeado(s) para extensão nova e bilhete de resgate em $notas pasta(s) nos últimos $seg s"
    if ($ex) { $resumo += " (ex.: $ex)" }
    if ($cif -ge $lim) { return [pscustomobject]@{ Responder = $true; Motivo = "Criptografia em massa: $resumo" } }
    if ($cifLongo -ge ($lim * 4)) { return [pscustomobject]@{ Responder = $true; Motivo = "Criptografia lenta: $cifLongo arquivos cifrados em 10 min (ex.: $ex)" } }
    if ($ext -ge 10 -and $cif -ge 2) { return [pscustomobject]@{ Responder = $true; Motivo = "Criptografia em massa: $resumo" } }
    if ($notas -ge 3 -and ($cif -ge 1 -or $ext -ge 3)) { return [pscustomobject]@{ Responder = $true; Motivo = "Ransomware: $resumo" } }
    if ($ext -ge 20 -or $notas -ge 3) { return [pscustomobject]@{ Responder = $false; Motivo = "Sinal de ransomware: $resumo" } }
    return $null
}

function Clear-MDRansomwareState {
    param([hashtable]$Estado)
    $agora = Get-Date
    foreach ($nome in 'Cifrados', 'ExtNovas', 'Notas') {
        $l = $Estado[$nome]
        $novo = New-Object System.Collections.Generic.List[object]
        foreach ($i in $l) { if (($agora - $i.Quando).TotalSeconds -le 600) { $novo.Add($i) } }
        $Estado[$nome] = $novo
    }
    foreach ($k in @($Estado.Vistos.Keys)) { if (($agora - $Estado.Vistos[$k]).TotalSeconds -gt 60) { $Estado.Vistos.Remove($k) } }
    if ($Estado.Caminhos.Count -gt 20) { $Estado.Caminhos.RemoveRange(0, $Estado.Caminhos.Count - 20) }
}

function Invoke-MDRansomwareNetworkResponse {
    <#
        Se os arquivos cifrados estão numa pasta compartilhada, o processo que cifra está em OUTRO computador
        (aqui aparece como System). Bloqueia o IP desse computador (mesmo da rede liberada) e derruba a sessão SMB.
        Reversível: o bloqueio aparece na lista de IPs bloqueados com "Desbloquear".
    #>
    param([string[]]$Caminhos, [string]$Motivo, [object]$Policy)
    if (-not [bool]$Policy.Ransomware.BloquearOrigemRede) { return }
    $abertos = @()
    try { $abertos = @(Get-SmbOpenFile -ErrorAction Stop) } catch { return }
    if ($abertos.Count -eq 0) { return }
    $pastas = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($Caminhos)) {
        if (-not $c) { continue }
        try { $d = [IO.Path]::GetDirectoryName($c).ToLower(); if (-not $pastas.Contains($d)) { $pastas.Add($d) } } catch { }
    }
    $ips = @{}
    foreach ($f in $abertos) {
        $p = ([string]$f.Path).ToLower()
        foreach ($d in $pastas) {
            if ($p.StartsWith($d)) { $ips[[string]$f.ClientComputerName] = $f.SessionId; break }
        }
    }
    $locais = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.IPAddress })
    foreach ($k in @($ips.Keys)) {
        $ip = ConvertTo-MDCleanIp $k
        if (-not $ip -or $locais -contains $ip) { continue }
        try {
            $a = Block-MDRemoteIP -Ip $ip -Motivo "[auto] Ransomware pela rede: computador cifrando arquivos da pasta compartilhada. $Motivo" -DuracaoHoras 0 -Policy $Policy -IgnorarAllowlist -Confirm:$false
            try { Get-SmbSession -ErrorAction Stop | Where-Object { $_.ClientComputerName -eq $k } | Close-SmbSession -Force -ErrorAction SilentlyContinue } catch { }
            $ref = $null
            if ($a) { $ref = $a.Id }
            Write-MDAlert -Tipo 'Ransomware' -Gravidade 'Critico' -Mensagem "O computador $ip estava cifrando arquivos da pasta compartilhada: bloqueado e desconectado. Confira esse computador antes de desbloquear." -Referencia $ref | Out-Null
        } catch { Write-MDLog "Sentinela: falha ao bloquear origem de rede ${ip}: $($_.Exception.Message)" }
    }
}

function New-MDSentinelInfo {
    # Monta o sinal de vida com OrderedDictionary.Add (PS 5.1: nada de comando dentro de literal @{} em laço).
    param([string]$Versao, [string]$Estado, [datetime]$Inicio, [string]$Erro, [object[]]$Fontes = @(), [string[]]$Pastas = @(),
        [bool]$RansomwareAtivo = $false, [object]$Contadores, [string]$UltimaDeteccao, [object]$UltimaDeteccaoEm)
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Versao', $Versao)
    $o.Add('Pid', $PID)
    $o.Add('Estado', $Estado)
    $o.Add('Inicio', $Inicio.ToString('o'))
    $o.Add('Pulso', (Get-Date).ToString('o'))
    $o.Add('Erro', $Erro)
    $o.Add('Fontes', $Fontes)
    $o.Add('Pastas', $Pastas)
    $o.Add('RansomwareAtivo', $RansomwareAtivo)
    $o.Add('Contadores', $Contadores)
    $o.Add('UltimaDeteccao', $UltimaDeteccao)
    $o.Add('UltimaDeteccaoEm', $UltimaDeteccaoEm)
    return $o
}

function Write-MDSentinelHeartbeat {
    param([System.Collections.IDictionary]$Info)
    $arq = Join-Path (Get-MDDataPath) 'sentinela.json'
    $tmp = "$arq.tmp"
    try {
        ConvertTo-Json -InputObject $Info -Depth 5 | Set-Content -LiteralPath $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination $arq -Force
    } catch { }
}

function Get-MDSentinelSourceInfo {
    param([object]$Sentinela)
    $saida = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Sentinela) { return $saida.ToArray() }
    foreach ($f in @($Sentinela.Fontes)) {
        $o = New-Object System.Collections.Specialized.OrderedDictionary
        $o.Add('Nome', [string]$f.Nome)
        $o.Add('Alvo', [string]$f.Alvo)
        $o.Add('Ok', [bool]$f.Ok)
        $o.Add('Erro', [string]$f.Erro)
        $o.Add('Recebidos', [long]$f.Recebidos)
        $saida.Add($o)
    }
    return $saida.ToArray()
}

function Start-MDSentinel {
    <#
    .SYNOPSIS
        Monitor contínuo (tarefa "Protecao sentinela"): força bruta em tempo real e criptografia em massa.
        Roda até ser parado. -DuracaoSegundos é para teste.
    #>
    [CmdletBinding()]
    param([int]$DuracaoSegundos = 0)

    $versao = [string]$ExecutionContext.SessionState.Module.Version
    $inicio = Get-Date
    $cont = @{ FalhasLogin = 0; IpsBloqueados = 0; ArquivosVerificados = 0; ArquivosCifrados = 0; RespostasRansomware = 0; EventosArquivo = 0 }
    $ultimaDeteccao = ''
    $ultimaDeteccaoEm = $null
    $erroGeral = ''
    $fim = $false

    while (-not $fim) {
        $sent = $null
        try {
            $Policy = Import-MDPolicy
            $polArq = Get-MDPolicyPath
            $polData = [datetime]::MinValue
            if (Test-Path -LiteralPath $polArq) { $polData = (Get-Item -LiteralPath $polArq).LastWriteTime }
            Initialize-MDSentinelType
            $sent = New-Object -TypeName MaisDetect.Sentinela -ArgumentList $script:MDSentinelIgnore
            foreach ($f in $script:MDLoginSources) { [void]$sent.VigiarLog($f.Nome, $f.Log, $f.XPath) }
            $rwAtivo = [bool]$Policy.Ransomware.Ativo
            $pastas = @()
            if ($rwAtivo) {
                [void]$sent.VigiarLog('Processos (4688)', 'Security', '*[System[(EventID=4688)]]')
                $pastas = @(Get-MDSentinelFolder -Policy $Policy)
                foreach ($p in $pastas) { [void]$sent.VigiarPasta($p) }
            }
            $iscas = @(Get-MDCanaryList | ForEach-Object { ([string]$_.Caminho).ToLower() })
            $bfEstado = New-MDBruteForceState
            $rwEstado = New-MDRansomwareState
            $sombras = Get-MDShadowCopyCount
            $erroGeral = ''
            $fontesOk = @($sent.Fontes | Where-Object { $_.Ok }).Count
            Write-MDLog "Sentinela v$versao iniciada: $fontesOk fontes ativas; pastas vigiadas: $($pastas -join ', ')."
            $proxPulso = Get-Date
            $proxPolitica = (Get-Date).AddSeconds(30)
            $proxMinuto = (Get-Date).AddSeconds(60)
            $reiniciarEm = (Get-Date).AddHours(6)   # pega discos e pastas compartilhadas novos

            while ($true) {
                $agora = Get-Date
                if ($DuracaoSegundos -gt 0 -and ($agora - $inicio).TotalSeconds -ge $DuracaoSegundos) { $fim = $true; break }
                if ($agora -ge $reiniciarEm) { break }
                $trabalho = 0

                # 1) Logs do Windows
                for ($i = 0; $i -lt 2000; $i++) {
                    $ev = $sent.ProximoEvento()
                    if ($null -eq $ev) { break }
                    $trabalho++
                    try {
                        if ($ev[0] -eq 'Processos (4688)') {
                            $achado = Test-MDShadowDeleteEvent -Xml ([xml]$ev[1])
                            if ($achado) {
                                $pids = @(@($achado.CriadorPid, $achado.NovoPid) | Where-Object { $_ -gt 4 })
                                $ultimaDeteccao = $achado.Motivo; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                $cont.RespostasRansomware++
                                Invoke-MDRansomwareResponse -Motivo $achado.Motivo -ProcessId $pids -Policy $Policy -Confirm:$false
                            }
                            continue
                        }
                        $falha = ConvertFrom-MDLoginEvent -Fonte $ev[0] -XmlTexto $ev[1]
                        if (-not $falha) { continue }
                        $cont.FalhasLogin++
                        $dec = Test-MDLoginFailure -Estado $bfEstado -Falha $falha -Policy $Policy
                        if ($dec) {
                            $ultimaDeteccao = "Força bruta de $($dec.Ip): $($dec.Motivo)"; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                            Invoke-MDSentinelBlock -Decisao $dec -Policy $Policy -Estado $bfEstado -Contadores $cont
                        }
                    } catch { Write-MDLog "Sentinela: erro ao tratar evento de $($ev[0]): $($_.Exception.Message)" }
                }

                # 2) Arquivos
                if ($rwAtivo) {
                    for ($i = 0; $i -lt 5000; $i++) {
                        $fe = $sent.ProximoArquivo()
                        if ($null -eq $fe) { break }
                        $trabalho++
                        $cont.EventosArquivo++
                        try {
                            $motivo = Read-MDFileEvent -Evento $fe -Estado $rwEstado -Policy $Policy -Iscas $iscas
                            if ($motivo -and (Get-Date) -gt $rwEstado.SilencioAte) {
                                $rwEstado.SilencioAte = (Get-Date).AddMinutes(2)
                                $ultimaDeteccao = $motivo; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                $cont.RespostasRansomware++
                                Invoke-MDRansomwareResponse -Motivo $motivo -Policy $Policy -Confirm:$false
                            }
                        } catch { Write-MDLog "Sentinela: erro ao tratar arquivo $($fe[1]): $($_.Exception.Message)" }
                    }
                    try {
                        $trabalho += Invoke-MDPendingFileCheck -Estado $rwEstado -Contadores $cont
                        $dec = Get-MDRansomwareDecision -Estado $rwEstado -Policy $Policy
                        if ($dec) {
                            $agora = Get-Date
                            if ($dec.Responder -and [bool]$Policy.Ransomware.RespostaEmCifragem -and $agora -gt $rwEstado.SilencioAte) {
                                $rwEstado.SilencioAte = $agora.AddMinutes(2)
                                $rwEstado.AlertaAte = $agora.AddMinutes(5)
                                $ultimaDeteccao = $dec.Motivo; $ultimaDeteccaoEm = $agora.ToString('o')
                                $cont.RespostasRansomware++
                                $caminhos = $rwEstado.Caminhos.ToArray()
                                Invoke-MDRansomwareResponse -Motivo $dec.Motivo -Policy $Policy -Confirm:$false
                                Invoke-MDRansomwareNetworkResponse -Caminhos $caminhos -Motivo $dec.Motivo -Policy $Policy
                            } elseif ($agora -gt $rwEstado.AlertaAte -and $agora -gt $rwEstado.SilencioAte) {
                                $rwEstado.AlertaAte = $agora.AddMinutes(5)
                                $ultimaDeteccao = $dec.Motivo; $ultimaDeteccaoEm = $agora.ToString('o')
                                Write-MDAlert -Tipo 'Ransomware' -Gravidade 'Critico' -Mensagem "$($dec.Motivo). Só alerta: confira a máquina." | Out-Null
                            }
                        }
                        # Renomeação em massa genérica (pode ser o usuário): só alerta, como antes.
                        $janela = [double]$Policy.Ransomware.RenomeacoesSegundos
                        $limR = [int]$Policy.Ransomware.RenomeacoesLimite
                        while ($rwEstado.Renomes.Count -gt 0 -and ((Get-Date) - $rwEstado.Renomes.Peek()).TotalSeconds -gt $janela) { [void]$rwEstado.Renomes.Dequeue() }
                        if ($rwEstado.Renomes.Count -ge $limR -and (Get-Date) -gt $rwEstado.AlertaRenomeAte) {
                            $rwEstado.AlertaRenomeAte = (Get-Date).AddMinutes(5)
                            $msg = "Renomeação em massa: $($rwEstado.Renomes.Count) arquivos em $janela s"
                            if ([bool]$Policy.Ransomware.RespostaEmRenomeacao -and (Get-Date) -gt $rwEstado.SilencioAte) {
                                $rwEstado.SilencioAte = (Get-Date).AddMinutes(2)
                                $cont.RespostasRansomware++
                                Invoke-MDRansomwareResponse -Motivo $msg -Policy $Policy -Confirm:$false
                            } else {
                                Write-MDAlert -Tipo 'Ransomware' -Gravidade 'Alerta' -Mensagem "$msg (só alerta; confira se é o usuário renomeando arquivos)" | Out-Null
                            }
                        }
                    } catch { Write-MDLog "Sentinela: erro na análise de arquivos: $($_.Exception.Message)" }
                }

                # 3) A cada minuto: iscas, cópias de sombra, limpeza da memória
                if ((Get-Date) -ge $proxMinuto) {
                    $proxMinuto = (Get-Date).AddSeconds(60)
                    try {
                        Clear-MDBruteForceState -Estado $bfEstado -Policy $Policy
                        Clear-MDRansomwareState -Estado $rwEstado
                        if ($rwAtivo) {
                            $ruins = @(Test-MDCanaryIntegrity)
                            if ($ruins.Count -gt 0 -and (Get-Date) -gt $rwEstado.SilencioAte) {
                                $rwEstado.SilencioAte = (Get-Date).AddMinutes(2)
                                $m = "Arquivos-isca alterados: $($ruins -join '; ')"
                                $ultimaDeteccao = $m; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                $cont.RespostasRansomware++
                                Invoke-MDRansomwareResponse -Motivo $m -Policy $Policy -Confirm:$false
                            }
                            $agoraSombras = Get-MDShadowCopyCount
                            if ($sombras -ge 2 -and $agoraSombras -ge 0 -and ($agoraSombras -eq 0 -or ($sombras - $agoraSombras) -ge 2)) {
                                $m = "Cópias de sombra sumiram: eram $sombras, agora $agoraSombras."
                                $ultimaDeteccao = $m; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                $cont.RespostasRansomware++
                                Invoke-MDRansomwareResponse -Motivo $m -Policy $Policy -Confirm:$false
                            }
                            if ($agoraSombras -ge 0) { $sombras = $agoraSombras }
                        }
                    } catch { Write-MDLog "Sentinela: erro na checagem periódica: $($_.Exception.Message)" }
                }

                # 4) Política mudou (painel): relê; ligar/desligar ransomware reinicia a vigia
                if ((Get-Date) -ge $proxPolitica) {
                    $proxPolitica = (Get-Date).AddSeconds(30)
                    $d = [datetime]::MinValue
                    if (Test-Path -LiteralPath $polArq) { $d = (Get-Item -LiteralPath $polArq).LastWriteTime }
                    if ($d -ne $polData) {
                        $polData = $d
                        try {
                            $nova = Import-MDPolicy
                            $mudouRw = ([bool]$nova.Ransomware.Ativo -ne $rwAtivo)
                            $Policy = $nova
                            Write-MDLog 'Sentinela: política relida.'
                            if ($mudouRw) { break }
                        } catch { Write-MDLog "Sentinela: política inválida, mantendo a anterior: $($_.Exception.Message)" }
                    }
                    $iscas = @(Get-MDCanaryList | ForEach-Object { ([string]$_.Caminho).ToLower() })
                }

                # 5) Sinal de vida para o painel e o vigia
                if ((Get-Date) -ge $proxPulso) {
                    $proxPulso = (Get-Date).AddSeconds(15)
                    $fontesInfo = Get-MDSentinelSourceInfo $sent
                    $c = New-Object System.Collections.Specialized.OrderedDictionary
                    foreach ($k in $cont.Keys) { $c.Add($k, $cont[$k]) }
                    $c.Add('Descartados', [long]$sent.Descartados)
                    $c.Add('Estouros', [long]$sent.Estouros)
                    $c.Add('FilaArquivos', [int]$rwEstado.Pendentes.Count)
                    Write-MDSentinelHeartbeat (New-MDSentinelInfo -Versao $versao -Estado 'Rodando' -Inicio $inicio -Erro $erroGeral -Fontes $fontesInfo `
                        -Pastas $pastas -RansomwareAtivo $rwAtivo -Contadores $c -UltimaDeteccao $ultimaDeteccao -UltimaDeteccaoEm $ultimaDeteccaoEm)
                }

                if ($trabalho -eq 0) { Start-Sleep -Milliseconds 400 }
            }
        } catch {
            $erroGeral = $_.Exception.Message
            Write-MDLog "Sentinela: erro grave, reiniciando em 30 s: $erroGeral"
            Write-MDSentinelHeartbeat (New-MDSentinelInfo -Versao $versao -Estado 'Erro' -Inicio $inicio -Erro $erroGeral -Contadores $cont `
                -UltimaDeteccao $ultimaDeteccao -UltimaDeteccaoEm $ultimaDeteccaoEm)
            if ($DuracaoSegundos -gt 0) { $fim = $true } else { Start-Sleep -Seconds 30 }
        } finally {
            if ($sent) { $sent.Dispose() }
        }
    }
    Write-MDSentinelHeartbeat (New-MDSentinelInfo -Versao $versao -Estado 'Parado' -Inicio $inicio -Erro $erroGeral -Contadores $cont `
        -UltimaDeteccao $ultimaDeteccao -UltimaDeteccaoEm $ultimaDeteccaoEm)
    Write-MDLog 'Sentinela parada.'
}

function Install-MDSentinel {
    <#
    .SYNOPSIS
        Cria a tarefa "Protecao sentinela" (SYSTEM, ao ligar o Windows, sempre rodando, reinicia sozinha) e a inicia.
        Reversível com Undo-MDAction (ou Uninstall-MDProtection).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $taskName = $script:MDSentinelTask
    $taskPath = $script:MDTaskPath
    $moduleDir = Join-Path (Get-MDDataPath) 'modulo\MaisDetect.Protect'
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Criar tarefa '$taskPath$taskName' (SYSTEM, sempre rodando): força bruta em tempo real e criptografia em massa")) { return }
    if (-not (Test-Path -LiteralPath $moduleDir)) { New-Item -ItemType Directory -Path $moduleDir -Force | Out-Null }
    $origem = $ExecutionContext.SessionState.Module.ModuleBase
    if ($origem -and ($origem.TrimEnd('\') -ne $moduleDir.TrimEnd('\'))) {
        Copy-Item -Path (Join-Path $origem 'MaisDetect.Protect.ps?1') -Destination $moduleDir -Force
    }
    $cmd = "Import-Module '$moduleDir\MaisDetect.Protect.psd1'; Start-MDSentinel"
    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command `"$cmd`""
    $trigger   = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable `
        -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 4
    Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings -Description "Mais Detect - cliente $($Policy.ClientId) - sentinela (força bruta e ransomware em tempo real)" -Force -ErrorAction Stop | Out-Null
    $entrada = Add-MDJournalEntry -Tipo 'TarefaAgendada' -Alvo "$taskPath$taskName" -ClientId $Policy.ClientId -Motivo 'Sentinela: monitor contínuo de força bruta e criptografia em massa' `
        -Desfazer @{ TaskName = $taskName; TaskPath = $taskPath; PastaModulo = $moduleDir }
    Start-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction SilentlyContinue
    return $entrada
}

function Get-MDInstalledModuleVersion {
    # Versão da cópia do módulo que as tarefas usam (ProgramData\MaisDetect\modulo).
    $psd = Join-Path (Get-MDDataPath) 'modulo\MaisDetect.Protect\MaisDetect.Protect.psd1'
    if (-not (Test-Path -LiteralPath $psd)) { return '' }
    $txt = Get-Content -LiteralPath $psd -Raw -Encoding UTF8
    if ($txt -match "ModuleVersion\s*=\s*'([^']+)'") { return $Matches[1] }
    return ''
}

function Get-MDSentinelStatus {
    <#
    .SYNOPSIS
        Situação da Sentinela para o painel: tarefa, último sinal de vida, fontes e contadores.
    #>
    [CmdletBinding()]
    param()
    $tarefa = Get-ScheduledTask -TaskPath $script:MDTaskPath -TaskName $script:MDSentinelTask -ErrorAction SilentlyContinue
    $estadoTarefa = 'Não instalada'
    if ($tarefa) { $estadoTarefa = [string]$tarefa.State }
    $info = $null
    $arq = Join-Path (Get-MDDataPath) 'sentinela.json'
    if (Test-Path -LiteralPath $arq) { try { $info = Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $info = $null } }
    $pulso = $null
    $segundos = -1
    $estado = 'Sem sinal'
    $versaoRodando = ''
    $fontes = @()
    $pastas = @()
    $contadores = $null
    $erro = ''
    $ultima = ''
    $ultimaEm = $null
    if ($info) {
        $pulso = [string]$info.Pulso
        try {
            $p = [datetime]::Parse($pulso, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
            $segundos = [int]((Get-Date) - $p.ToLocalTime()).TotalSeconds
        } catch { $segundos = -1 }
        $estado = [string]$info.Estado
        $versaoRodando = [string]$info.Versao
        $fontes = @($info.Fontes)
        $pastas = @($info.Pastas)
        $contadores = $info.Contadores
        $erro = [string]$info.Erro
        $ultima = [string]$info.UltimaDeteccao
        $ultimaEm = $info.UltimaDeteccaoEm
    }
    $rodando = ($estadoTarefa -eq 'Running') -and ($estado -eq 'Rodando') -and ($segundos -ge 0) -and ($segundos -le 120)
    $versaoModulo = [string]$ExecutionContext.SessionState.Module.Version
    $desatualizada = [bool]($tarefa -and $versaoRodando -and ($versaoRodando -ne $versaoModulo))
    return [pscustomobject]@{
        Instalada = [bool]$tarefa; Tarefa = $estadoTarefa; Rodando = $rodando; Estado = $estado; Pulso = $pulso; SegundosDesdePulso = $segundos
        Versao = $versaoRodando; Desatualizada = $desatualizada; Erro = $erro; Fontes = $fontes; Pastas = $pastas; Contadores = $contadores
        UltimaDeteccao = $ultima; UltimaDeteccaoEm = $ultimaEm
    }
}

function Invoke-MDSentinelWatchdog {
    <#
    .SYNOPSIS
        Religa a Sentinela se a tarefa existe mas parou ou travou (sem sinal há mais de 3 min).
        Chamado pela tarefa periódica e pelo painel do Mais Detect.
    #>
    [CmdletBinding()]
    param()
    $s = Get-MDSentinelStatus
    if (-not $s.Instalada -or $s.Tarefa -eq 'Disabled') { return $s }
    $travada = ($s.Tarefa -eq 'Running') -and ($s.SegundosDesdePulso -gt 180)
    if ($s.Tarefa -ne 'Running' -or $travada) {
        if ($travada) { Stop-ScheduledTask -TaskName $script:MDSentinelTask -TaskPath $script:MDTaskPath -ErrorAction SilentlyContinue }
        Start-ScheduledTask -TaskName $script:MDSentinelTask -TaskPath $script:MDTaskPath -ErrorAction SilentlyContinue
        Write-MDLog "Vigia: Sentinela estava '$($s.Tarefa)' (último sinal há $($s.SegundosDesdePulso) s); religada."
    }
    return $s
}

# ---------------------------------------------------------------------------
# 8) Descobrir IPs que conversam com esta máquina (para montar a rede liberada)
# Só leitura. O painel mostra a lista para marcar: IP de atacante também "conversa" com a máquina.
# ---------------------------------------------------------------------------

function Add-MDIpCandidate {
    param([hashtable]$Mapa, [string[]]$Locais, [string]$IpTexto, [string]$Origem, [string]$Detalhe, [object]$Quando,
        [int]$Logons = 0, [int]$Conexoes = 0, [int]$Falhas = 0, [switch]$Infra)
    $ip = ConvertTo-MDCleanIp $IpTexto
    if (-not $ip) { return }
    if ($Locais -contains $ip) { return }
    $e = $Mapa[$ip]
    if ($null -eq $e) {
        $origens = New-Object System.Collections.Generic.List[string]
        $detalhes = New-Object System.Collections.Generic.List[string]
        $e = @{ Ip = $ip; Origens = $origens; Detalhes = $detalhes; Ultimo = $null; Logons = 0; Conexoes = 0; Falhas = 0; Infra = $false }
        $Mapa[$ip] = $e
    }
    if ($Origem -and -not $e.Origens.Contains($Origem)) { $e.Origens.Add($Origem) }
    if ($Detalhe -and $e.Detalhes.Count -lt 6 -and -not $e.Detalhes.Contains($Detalhe)) { $e.Detalhes.Add($Detalhe) }
    $e.Logons += $Logons
    $e.Conexoes += $Conexoes
    $e.Falhas += $Falhas
    if ($Infra) { $e.Infra = $true }
    if ($Quando) {
        $q = [datetime]$Quando
        if ($null -eq $e.Ultimo -or $q -gt $e.Ultimo) { $e.Ultimo = $q }
    }
}

function Test-MDPrivateIp {
    param([string]$Ip)
    foreach ($r in @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10')) {
        if (Test-MDIpInRange -IpAddress $Ip -Range $r) { return $true }
    }
    return $false
}

function Get-MDConnectedIp {
    <#
    .SYNOPSIS
        IPs que conversam com esta máquina: conexões abertas agora, logons com senha certa (rede e área de trabalho
        remota) e RDP aceito nos últimos dias, gateway e DNS. Marca quem errou senha nas últimas 24 h ou já está
        bloqueado. Devolve uma lista para o painel com Situacao = Recomendado, Neutro ou Suspeito. Só leitura.
    #>
    [CmdletBinding()]
    param([ValidateRange(1, 30)][int]$Dias = 7, [int]$MaxEventos = 5000)

    $mapa = @{}
    $avisos = New-Object System.Collections.Generic.List[string]
    $locais = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.IPAddress })
    $inicio = (Get-Date).AddDays(-$Dias)

    # 1) Gateway e DNS: infraestrutura da rede
    foreach ($cfgRede in @(Get-NetIPConfiguration -ErrorAction SilentlyContinue)) {
        foreach ($g in @($cfgRede.IPv4DefaultGateway)) {
            if ($g -and $g.NextHop) { Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto ([string]$g.NextHop) -Origem 'Gateway' -Detalhe "gateway da placa $($cfgRede.InterfaceAlias)" -Infra }
        }
        foreach ($d in @($cfgRede.DNSServer)) {
            if (-not $d) { continue }
            foreach ($s in @($d.ServerAddresses)) { Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto ([string]$s) -Origem 'DNS' -Detalhe 'servidor DNS' -Infra }
        }
    }

    # 2) Conexões abertas agora
    $escuta = @{}
    foreach ($l in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)) { $escuta[[int]$l.LocalPort] = $true }
    $procs = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $procs[[int]$p.Id] = $p.ProcessName }
    foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
        $rip = ConvertTo-MDCleanIp ([string]$c.RemoteAddress)
        if (-not $rip) { continue }
        $nomeProc = [string]$procs[[int]$c.OwningProcess]
        $agora = Get-Date
        if ($escuta.ContainsKey([int]$c.LocalPort)) {
            $servico = "porta $($c.LocalPort)"
            $risco = $script:MDRiskyPorts[[int]$c.LocalPort]
            if ($risco) { $servico = "$($risco.Servico) (porta $($c.LocalPort))" }
            Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto $rip -Origem 'Conexão de entrada' -Detalhe "conectado em $servico ($nomeProc)" -Quando $agora -Conexoes 1
        } elseif (Test-MDPrivateIp $rip) {
            # Saída para a internet (sites, atualizações) não interessa; para a rede local sim (servidor de arquivos, AD...).
            Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto $rip -Origem 'Conexão de saída (rede local)' -Detalhe "esta máquina usa a porta $($c.RemotePort) dele ($nomeProc)" -Quando $agora -Conexoes 1
        }
    }

    # 3) Logons com senha certa (rede = 3, área de trabalho remota = 10)
    try {
        # Filtra o tipo de logon na consulta: em servidor há milhares de logons de serviço por hora.
        $ms = [long]$Dias * 86400000
        $xp = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']]"
        $evs = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents $MaxEventos -ErrorAction Stop)
        foreach ($ev in $evs) {
            $tipo = [string]$ev.Properties[8].Value
            if ($tipo -ne '3' -and $tipo -ne '10') { continue }
            $usuario = [string]$ev.Properties[5].Value
            if ($usuario -like '*$' -or $usuario -eq 'ANONYMOUS LOGON') { $usuario = "$usuario (conta de máquina/anônima)" }
            $como = 'logon pela rede'
            if ($tipo -eq '10') { $como = 'área de trabalho remota' }
            Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto ([string]$ev.Properties[18].Value) -Origem 'Logon com sucesso' -Detalhe "$como como $usuario" -Quando $ev.TimeCreated -Logons 1
        }
        if ($evs.Count -ge $MaxEventos) { $avisos.Add("Logons: lidos só os $MaxEventos mais recentes.") }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $avisos.Add("Logons (4624): $($_.Exception.Message)") }
    }

    # 4) RDP aceito (1149: usuário e IP autenticados no RDP)
    try {
        $filtro = @{ LogName = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id = 1149; StartTime = $inicio }
        foreach ($ev in @(Get-WinEvent -FilterHashtable $filtro -MaxEvents $MaxEventos -ErrorAction Stop)) {
            $usuario = [string]$ev.Properties[0].Value
            Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto ([string]$ev.Properties[2].Value) -Origem 'RDP aceito' -Detalhe "área de trabalho remota como $usuario" -Quando $ev.TimeCreated -Logons 1
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $avisos.Add("RDP (1149): $($_.Exception.Message)") }
    }

    # 5) Senhas erradas nas últimas 24 h (só para marcar quem já está na lista)
    $falhas = @{}
    try {
        $filtro = @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) }
        foreach ($ev in @(Get-WinEvent -FilterHashtable $filtro -MaxEvents $MaxEventos -ErrorAction Stop)) {
            $fip = ConvertTo-MDCleanIp ([string]$ev.Properties[19].Value)
            if (-not $fip) { continue }
            if ($falhas.ContainsKey($fip)) { $falhas[$fip]++ } else { $falhas[$fip] = 1 }
        }
    } catch { }
    foreach ($k in @($falhas.Keys)) {
        if ($mapa.ContainsKey($k)) { $mapa[$k].Falhas += $falhas[$k] }
    }

    # 6) Classifica
    $pol = Import-MDPolicy
    $bloqueados = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' } | ForEach-Object { [string]$_.Alvo })
    $lista = New-Object System.Collections.Generic.List[object]
    foreach ($e in $mapa.Values) {
        $ip = $e.Ip
        $privado = Test-MDPrivateIp $ip
        $bloq = $bloqueados -contains $ip
        $liberado = Test-MDAllowlisted -IpAddress $ip -Allowlist $pol.Allowlist
        $motivo = ''
        $situacao = 'Neutro'
        if ($bloq) { $situacao = 'Suspeito'; $motivo = 'já está bloqueado pela proteção' }
        elseif ($e.Falhas -ge 3 -and $e.Logons -eq 0) { $situacao = 'Suspeito'; $motivo = "errou a senha $($e.Falhas) vezes em 24 h e nunca entrou" }
        elseif ($e.Logons -gt 0) { $situacao = 'Recomendado'; $motivo = 'entrou com senha certa' }
        elseif ($e.Infra) { $situacao = 'Recomendado'; $motivo = 'gateway ou DNS da rede' }
        elseif ($privado -and $e.Conexoes -gt 0) { $situacao = 'Recomendado'; $motivo = 'rede local conectada agora' }
        else { $motivo = 'só conexão aberta, sem logon: confira se é conhecido' }
        if ($e.Falhas -gt 0 -and $situacao -eq 'Recomendado') { $motivo += "; errou a senha $($e.Falhas) vez(es) em 24 h" }
        $ultimo = $null
        if ($e.Ultimo) { $ultimo = ([datetime]$e.Ultimo).ToString('o') }
        $origensTxt = $e.Origens.ToArray() -join ', '
        $detalhesTxt = $e.Detalhes.ToArray() -join '; '
        $o = New-Object System.Collections.Specialized.OrderedDictionary
        $o.Add('Ip', $ip)
        $o.Add('Situacao', $situacao)
        $o.Add('Motivo', $motivo)
        $o.Add('Origens', $origensTxt)
        $o.Add('Detalhes', $detalhesTxt)
        $o.Add('Ultimo', $ultimo)
        $o.Add('Logons', [int]$e.Logons)
        $o.Add('Conexoes', [int]$e.Conexoes)
        $o.Add('Falhas24h', [int]$e.Falhas)
        $o.Add('Privado', $privado)
        $o.Add('JaLiberado', $liberado)
        $o.Add('Bloqueado', $bloq)
        $lista.Add((New-Object PSObject -Property $o))
    }
    $ordem = @{ 'Recomendado' = 0; 'Neutro' = 1; 'Suspeito' = 2 }
    $ordenada = @($lista.ToArray() | Sort-Object @{ Expression = { $ordem[$_.Situacao] } }, @{ Expression = { $_.Logons }; Descending = $true }, Ip)
    $avisosArr = $avisos.ToArray()
    return [pscustomobject]@{ Dias = $Dias; Lista = $ordenada; Avisos = $avisosArr }
}

# ---------------------------------------------------------------------------
# 6) Assinatura digital
# ---------------------------------------------------------------------------

function Get-MDSignatureStatus {
    <#
    .SYNOPSIS
        Situação da assinatura digital dos scripts (.ps1/.psm1/.psd1) de uma ou mais pastas.
        Sem -Pasta, verifica a pasta do módulo e a pasta irmã "mais-detect", se existir.
    #>
    [CmdletBinding()]
    param([string[]]$Pasta)
    if (-not $Pasta) {
        $base = $ExecutionContext.SessionState.Module.ModuleBase
        $Pasta = @($base)
        $irma = Join-Path (Split-Path -Parent $base) 'mais-detect'
        if (Test-Path -LiteralPath $irma) { $Pasta += $irma }
    }
    $saida = New-Object System.Collections.Generic.List[object]
    foreach ($p in $Pasta) {
        $arquivos = @(Get-ChildItem -LiteralPath $p -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' })
        foreach ($f in $arquivos) {
            $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
            $assinante = $null; $validoAte = $null; $carimbo = $false
            if ($sig.SignerCertificate) {
                $assinante = $sig.SignerCertificate.Subject
                $validoAte = $sig.SignerCertificate.NotAfter.ToString('o')
            }
            if ($sig.TimeStamperCertificate) { $carimbo = $true }
            $status = [string]$sig.Status
            $saida.Add([pscustomobject]@{ Arquivo = $f.FullName; Status = $status; Assinante = $assinante; ValidoAte = $validoAte; ComCarimboDeTempo = $carimbo })
        }
    }
    return $saida.ToArray()
}

# ---------------------------------------------------------------------------
# API para o painel do Mais Detect (aba Proteção)
# Tudo aceita -Confirm:$false, devolve objetos simples e datas em texto ISO.
# Regra PS 5.1: nada de if/pipeline/comando dentro de literal @{} / [pscustomobject]@{}.
# ---------------------------------------------------------------------------

$script:MDTaskPath = '\MaisDetect\'

function ConvertTo-MDIsoText {
    param($Valor)
    if ($null -eq $Valor -or $Valor -eq '') { return $null }
    $d = $null
    if ($Valor -is [datetime]) { $d = $Valor }
    else {
        $tmp = [datetime]::MinValue
        if ([datetime]::TryParse([string]$Valor, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$tmp)) { $d = $tmp }
    }
    if ($null -eq $d) { return [string]$Valor }
    if ($d.Year -lt 2000) { return $null }   # tarefas nunca executadas trazem 1999/1899
    return $d.ToString('o')
}

function Get-MDSuggestedAllowlist {
    <#
    .SYNOPSIS
        Redes IPv4 das placas desta máquina em CIDR (ex.: 192.168.1.0/24), para sugerir a lista liberada.
    #>
    [CmdletBinding()]
    param()
    $redes = New-Object System.Collections.Generic.List[string]
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    foreach ($ip in $ips) {
        if ($ip.IPAddress -like '127.*' -or $ip.IPAddress -like '169.254.*') { continue }
        $bytes = ([System.Net.IPAddress]::Parse($ip.IPAddress)).GetAddressBytes()
        $bits = [int]$ip.PrefixLength
        for ($i = 0; $i -lt 4; $i++) {
            $resto = $bits - ($i * 8)
            $mask = 0
            if ($resto -ge 8) { $mask = 255 } elseif ($resto -gt 0) { $mask = (255 -shl (8 - $resto)) -band 255 }
            $bytes[$i] = [byte]($bytes[$i] -band $mask)
        }
        $cidr = '{0}/{1}' -f ([System.Net.IPAddress]$bytes).ToString(), $bits
        if (-not $redes.Contains($cidr)) { $redes.Add($cidr) }
    }
    return [string[]]$redes.ToArray()
}

function Get-MDProtectionStatus {
    <#
    .SYNOPSIS
        Estado da proteção para o painel (só leitura, rápido).
    #>
    [CmdletBinding()]
    param([int]$LinhasLog = 30)

    $policyFile = Get-MDPolicyPath
    $policy = Import-MDPolicy

    # Tarefas agendadas do Protect
    $tarefas = New-Object System.Collections.Generic.List[object]
    $registradas = @(Get-ScheduledTask -TaskPath $script:MDTaskPath -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'Protecao*' })
    foreach ($t in $registradas) {
        $info = $null
        try { $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch { $info = $null }
        $ult = $null; $prox = $null; $res = $null
        if ($info) {
            $ult  = ConvertTo-MDIsoText $info.LastRunTime
            $prox = ConvertTo-MDIsoText $info.NextRunTime
            $res  = $info.LastTaskResult
        }
        $estado = [string]$t.State
        $tarefas.Add([pscustomobject]@{ Nome = $t.TaskName; Estado = $estado; UltimaExecucao = $ult; ProximaExecucao = $prox; UltimoResultado = $res })
    }

    # Bloqueios de IP ativos
    $bloqueios = New-Object System.Collections.Generic.List[object]
    $ativos = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' } | Sort-Object CriadoEm -Descending)
    foreach ($a in $ativos) {
        $motivo = [string]$a.Motivo
        $auto = $motivo.StartsWith('[auto]')
        $criado = ConvertTo-MDIsoText $a.CriadoEm
        $expira = ConvertTo-MDIsoText $a.ExpiraEm
        $bloqueios.Add([pscustomobject]@{ Id = $a.Id; Ip = $a.Alvo; Motivo = $motivo; CriadoEm = $criado; ExpiraEm = $expira; Automatico = $auto; ClientId = $a.ClientId })
    }

    # Alertas de portas (último arquivo gravado pela tarefa)
    $alertas = @()
    $alertasEm = $null
    $alertFile = Join-Path (Get-MDDataPath) 'alertas-portas.json'
    if (Test-Path -LiteralPath $alertFile) {
        try {
            $lido = Get-Content -LiteralPath $alertFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $alertasEm = ConvertTo-MDIsoText $lido.GeradoEm
            foreach ($p in @($lido.Portas)) {
                if ($null -eq $p) { continue }
                $alertas += [pscustomobject]@{ Protocolo = $p.Protocolo; Porta = $p.Porta; Servico = $p.Servico; Risco = $p.Risco; Processo = $p.Processo; Motivo = $p.Motivo }
            }
        } catch { $alertas = @() }
    }

    # Log
    $log = @()
    $logFile = Join-Path (Get-MDDataPath) 'auto.log'
    if (Test-Path -LiteralPath $logFile) { $log = @(Get-Content -LiteralPath $logFile -Tail $LinhasLog -Encoding UTF8) }

    $instalada = (Test-Path -LiteralPath $policyFile) -and ($tarefas.Count -ge 2)
    $allow = [string[]]@($policy.Allowlist)
    $intervalo = [int]$policy.IntervaloMinutos
    $bf = $policy.BruteForce
    $regras = [pscustomobject]@{
        RajadaFalhas = $bf.RajadaFalhas; RajadaSegundos = $bf.RajadaSegundos
        LimiteFalhas = $bf.LimiteFalhas; JanelaMinutos = $bf.JanelaMinutos
        DuracaoBloqueioHoras = $bf.DuracaoBloqueioHoras; Automatico = $bf.Automatico
    }
    $versao = [string]$ExecutionContext.SessionState.Module.Version
    $tarefasArr = $tarefas.ToArray()
    $bloqArr = $bloqueios.ToArray()
    $listas = Get-MDThreatListStatus -Policy $policy
    $ransomware = Get-MDRansomwareStatus -Policy $policy
    $alertasProtect = @(Get-MDProtectAlert -Horas 24 | Select-Object -First 50)
    $pausadoStatus = [bool]$policy.BloqueioPausado
    $pausadoEmStatus = ConvertTo-MDIsoText $policy.PausadoEm
    $sentinela = Get-MDSentinelStatus
    $versaoInstalada = Get-MDInstalledModuleVersion
    # Instalação antiga (sem Sentinela) ou cópia do módulo das tarefas mais velha: o Mais Detect reinstala sozinho.
    $precisaAtualizar = $instalada -and ((-not $sentinela.Instalada) -or ($versaoInstalada -and $versaoInstalada -ne $versao))

    return [pscustomobject]@{
        Instalada        = $instalada
        Versao           = $versao
        ClientId         = $policy.ClientId
        ClientName       = $policy.ClientName
        Allowlist        = $allow
        IntervaloMinutos = $intervalo
        Regras           = $regras
        Tarefas          = $tarefasArr
        Bloqueios        = $bloqArr
        AlertasPortas    = $alertas
        AlertasGeradoEm  = $alertasEm
        UltimasLinhasLog = $log
        ListasAmeacas    = $listas
        Ransomware       = $ransomware
        Alertas          = $alertasProtect
        BloqueioPausado  = $pausadoStatus
        PausadoEm        = $pausadoEmStatus
        Sentinela        = $sentinela
        VersaoInstalada  = $versaoInstalada
        PrecisaAtualizar = $precisaAtualizar
    }
}

function Install-MDProtection {
    <#
    .SYNOPSIS
        Instala (ou reinstala) a proteção: política do cliente + auditoria de falha de logon + 2 tarefas.
        Lança exceção com texto claro em caso de erro.
    .EXAMPLE
        Install-MDProtection -ClientId acme -ClientName 'Acme Ltda' -Allowlist '192.168.0.0/24' -Confirm:$false
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][string]$ClientName,
        [Parameter(Mandatory)][string[]]$Allowlist,
        [ValidateRange(1, 1440)][int]$IntervaloMinutos = 5,
        [int[]]$PortasPermitidas = @(),
        [switch]$SemRansomware,
        [switch]$SemListas
    )
    if ($ClientId -notmatch '^[A-Za-z0-9_.-]{1,40}$') {
        throw "Identificador do cliente inválido: '$ClientId'. Use só letras, números, '.', '_' e '-' (até 40)."
    }
    $lista = @($Allowlist | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ($lista.Count -eq 0) { throw 'Informe pelo menos uma rede na lista liberada (ex.: 192.168.0.0/24).' }
    $invalidos = @($lista | Where-Object { -not (Test-MDIpSpec $_) })
    if ($invalidos.Count -gt 0) { throw "Lista liberada com item inválido: $($invalidos -join ', '). Use IP ou rede CIDR (ex.: 192.168.0.0/24)." }
    foreach ($n in $PortasPermitidas) { if ($n -lt 1 -or $n -gt 65535) { throw "Porta inválida: $n" } }

    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Instalar proteção do cliente '$ClientId'")) { return }

    $portas = @()
    foreach ($n in $PortasPermitidas) { $portas += [pscustomobject]@{ Porta = $n; Protocolo = 'TCP' } }
    $padrao = Get-MDDefaultPolicy
    $bf = $padrao.BruteForce
    $listasCfg = $padrao.ListasAmeacas
    $pausado = $false
    $pausadoEm = $null
    $rwAtual = $null
    # Reinstalação ("Alterar" no painel): mantém limites de força bruta e as listas configuradas.
    if (Test-Path -LiteralPath (Get-MDPolicyPath)) {
        $atual = Import-MDPolicy
        $bf = $atual.BruteForce
        $listasCfg.Fontes = @($atual.ListasAmeacas.Fontes)
        $listasCfg.FontesPersonalizadas = @($atual.ListasAmeacas.FontesPersonalizadas)
        $listasCfg.IntervaloPersonalizadasHoras = $atual.ListasAmeacas.IntervaloPersonalizadasHoras
        $pausado = [bool]$atual.BloqueioPausado
        $pausadoEm = $atual.PausadoEm
        $rwAtual = $atual.Ransomware
    }
    $listasCfg.Ativo = -not $SemListas
    $rwCfg = $padrao.Ransomware
    if ($rwAtual) { $rwCfg = $rwAtual }
    $rwCfg.Ativo = -not $SemRansomware
    $reforcos = @('AuditoriaFalhaLogon')
    if (-not $SemRansomware) { $reforcos += @('AuditoriaCriacaoProcesso', 'LinhaComandoNoEvento') }
    $politica = [pscustomobject]@{
        ClientId           = $ClientId
        ClientName         = $ClientName
        Allowlist          = $lista
        BruteForce         = $bf
        PortasParaBloquear = @()
        PortasPermitidas   = $portas
        IntervaloMinutos   = $IntervaloMinutos
        Reforcos           = $reforcos
        ListasAmeacas      = $listasCfg
        Ransomware         = $rwCfg
        BloqueioPausado    = $pausado
        PausadoEm          = $pausadoEm
    }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("maisdetect-politica-{0}.json" -f (New-MDId))
    try {
        $politica | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $validada = Import-MDPolicy -Path $tmp
        # Reinstalação: remove as tarefas antigas (bloqueios e correções continuam).
        $antigas = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'TarefaAgendada' })
        foreach ($t in $antigas) { Undo-MDAction -Id $t.Id -Confirm:$false }
        Install-MDPolicy -Path $tmp -Confirm:$false
        Install-MDAutoProtection -IntervaloMinutos $IntervaloMinutos -Policy $validada -Confirm:$false -ErrorAction Stop
        if (-not $SemRansomware) { Install-MDRansomwareProtection -Policy $validada -SemVigia -Confirm:$false -ErrorAction Stop }
        else {
            # Desligado nesta reinstalação: tira as iscas de uma instalação anterior.
            foreach ($c in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'Canario' })) { Undo-MDAction -Id $c.Id -Confirm:$false }
        }
        if ($SemListas) {
            foreach ($l in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ListaAmeaca' })) { Undo-MDAction -Id $l.Id -Confirm:$false }
        } else {
            # A primeira baixa das listas roda já, na tarefa periódica (sem travar o painel).
            Start-ScheduledTask -TaskName 'Protecao forca bruta' -TaskPath $script:MDTaskPath -ErrorAction SilentlyContinue
        }
        # Monitor contínuo: força bruta em tempo real e criptografia em massa (sempre, mesmo sem ransomware ligado).
        Install-MDSentinel -Policy $validada -Confirm:$false -ErrorAction Stop | Out-Null
    } finally {
        Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
    }
    Write-MDLog "Proteção instalada para o cliente '$ClientId' (lista liberada: $($lista -join ', '))."
    return Get-MDProtectionStatus
}

function Save-MDPolicyObject {
    # Valida e grava a política (via arquivo temporário + Install-MDPolicy).
    param([Parameter(Mandatory)][object]$Policy)
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("maisdetect-politica-{0}.json" -f (New-MDId))
    try {
        $Policy | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $validada = Import-MDPolicy -Path $tmp
        Install-MDPolicy -Path $tmp -Confirm:$false
        return $validada
    } finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
}

function Set-MDBlockingConfig {
    <#
    .SYNOPSIS
        Muda a configuração de bloqueio (listas de atacantes e força bruta) sem reinstalar.
        Só altera os parâmetros passados. Lista personalizada removida = regras dela removidas.
        Fontes novas são baixadas logo em seguida pela tarefa periódica.
    .EXAMPLE
        Set-MDBlockingConfig -FontesPersonalizadas @(@{ Nome = 'minha'; Url = 'https://exemplo.com/ips.txt' }) -Confirm:$false
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Nullable[bool]]$ListasAtivas,
        [Nullable[bool]]$SpamhausAtivo,
        [object[]]$FontesPersonalizadas,
        [Nullable[int]]$IntervaloPersonalizadasHoras,
        [Nullable[int]]$LimiteFalhas,
        [Nullable[int]]$JanelaMinutos,
        [Nullable[int]]$DuracaoBloqueioHoras
    )
    $pol = Import-MDPolicy
    $lc = $pol.ListasAmeacas
    $bf = $pol.BruteForce

    if ($null -ne $IntervaloPersonalizadasHoras -and ($IntervaloPersonalizadasHoras -lt 1 -or $IntervaloPersonalizadasHoras -gt 168)) {
        throw 'Intervalo das listas personalizadas deve ser de 1 a 168 horas.'
    }
    if ($null -ne $LimiteFalhas -and ($LimiteFalhas -lt 2 -or $LimiteFalhas -gt 10000)) { throw 'Limite de falhas deve ser de 2 a 10000.' }
    if ($null -ne $JanelaMinutos -and ($JanelaMinutos -lt 1 -or $JanelaMinutos -gt 10080)) { throw 'Janela deve ser de 1 a 10080 minutos (7 dias).' }
    if ($null -ne $DuracaoBloqueioHoras -and ($DuracaoBloqueioHoras -lt 0 -or $DuracaoBloqueioHoras -gt 8760)) { throw 'Duração do bloqueio deve ser de 0 (permanente) a 8760 horas.' }

    $novasPers = $null
    if ($PSBoundParameters.ContainsKey('FontesPersonalizadas')) {
        $lista = New-Object System.Collections.Generic.List[object]
        $nomes = New-Object System.Collections.Generic.List[string]
        foreach ($f in @($FontesPersonalizadas)) {
            if ($null -eq $f) { continue }
            $nome = ''; $url = ''
            if ($f -is [hashtable]) { $nome = [string]$f['Nome']; $url = [string]$f['Url'] }
            else {
                $props = @($f.PSObject.Properties.Name)
                if ($props -contains 'Nome') { $nome = [string]$f.Nome }
                if ($props -contains 'Url') { $url = [string]$f.Url }
            }
            $nome = $nome.Trim(); $url = $url.Trim()
            if ($nome -notmatch '^[A-Za-z0-9_.-]{1,40}$') { throw "Nome de lista inválido: '$nome'. Use só letras, números, '.', '_' e '-' (até 40)." }
            if ($nome -like 'spamhaus-*') { throw "O nome '$nome' é reservado." }
            $uri = $null
            if (-not [Uri]::TryCreate($url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') { throw "A lista '$nome' precisa de um endereço https válido (recebido: '$url')." }
            if ($nomes.Contains($nome.ToLower())) { throw "Nome de lista repetido: '$nome'." }
            $nomes.Add($nome.ToLower())
            $lista.Add([pscustomobject]@{ Nome = $nome; Url = $url })
        }
        $novasPers = $lista.ToArray()
    }

    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Alterar configuração de bloqueio')) { return }

    if ($null -ne $ListasAtivas) { $lc.Ativo = [bool]$ListasAtivas }
    if ($null -ne $SpamhausAtivo) {
        if ([bool]$SpamhausAtivo) { $lc.Fontes = @('spamhaus-drop-v4', 'spamhaus-drop-v6') } else { $lc.Fontes = @() }
    }
    if ($null -ne $novasPers) { $lc.FontesPersonalizadas = $novasPers }
    if ($null -ne $IntervaloPersonalizadasHoras) { $lc.IntervaloPersonalizadasHoras = [int]$IntervaloPersonalizadasHoras }
    if ($null -ne $LimiteFalhas) { $bf.LimiteFalhas = [int]$LimiteFalhas }
    if ($null -ne $JanelaMinutos) { $bf.JanelaMinutos = [int]$JanelaMinutos }
    if ($null -ne $DuracaoBloqueioHoras) { $bf.DuracaoBloqueioHoras = [int]$DuracaoBloqueioHoras }

    $validada = Save-MDPolicyObject -Policy $pol

    # Remove regras de fontes que saíram (ou todas, se as listas foram desligadas).
    $vigentes = @()
    if ([bool]$validada.ListasAmeacas.Ativo) { $vigentes = @(Get-MDThreatSourceList -Policy $validada | ForEach-Object { $_.Nome }) }
    $remover = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ListaAmeaca' -and $vigentes -notcontains $_.Alvo })
    foreach ($r in $remover) { Undo-MDAction -Id $r.Id -Confirm:$false }

    # Fontes sem download ainda: a tarefa periódica baixa agora (sem travar o painel).
    $estado = Get-MDThreatListState
    $pendentes = @($vigentes | Where-Object { -not $estado.ContainsKey($_) -or -not $estado[$_].SucessoEm })
    if ($pendentes.Count -gt 0) {
        Start-ScheduledTask -TaskName 'Protecao forca bruta' -TaskPath $script:MDTaskPath -ErrorAction SilentlyContinue
    }
    $txt = "Configuração de bloqueio alterada (listas ativas: $([bool]$validada.ListasAmeacas.Ativo); fontes: $($vigentes -join ', '))."
    Write-MDLog $txt
    return Get-MDProtectionStatus
}

function Test-MDPaused {
    param([object]$Policy)
    if ($null -eq $Policy -or -not ($Policy.PSObject.Properties.Name -contains 'BloqueioPausado')) { return $false }
    return [bool]$Policy.BloqueioPausado
}

function Get-MDBlockingRuleName {
    # Regras de bloqueio de IP e de listas (nunca as portas fechadas nem o isolamento de ransomware).
    $nomes = New-Object System.Collections.Generic.List[string]
    foreach ($a in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -in 'BloqueioIP', 'ListaAmeaca' })) {
        foreach ($r in @($a.Desfazer.RegrasFirewall)) { if ($r) { $nomes.Add([string]$r) } }
    }
    return $nomes.ToArray()
}

function Stop-MDBlocking {
    <#
    .SYNOPSIS
        Pausa os bloqueios de IP (força bruta e listas) sem desinstalar: desabilita as regras e faz as
        rodadas automáticas só registrarem. Não mexe em portas fechadas, correções nem ransomware.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param()
    $pol = Import-MDPolicy
    $regras = @(Get-MDBlockingRuleName)
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Pausar bloqueios ($($regras.Count) regras de IP/listas)")) { return }
    foreach ($r in $regras) { Disable-NetFirewallRule -Name $r -ErrorAction SilentlyContinue }
    $pol.BloqueioPausado = $true
    $pol.PausadoEm = (Get-Date).ToString('o')
    Save-MDPolicyObject -Policy $pol | Out-Null
    Write-MDAlert -Tipo 'Bloqueio' -Gravidade 'Info' -Mensagem "Bloqueios pausados ($($regras.Count) regras desabilitadas). Força bruta e listas só registram até Start-MDBlocking." | Out-Null
    return Get-MDProtectionStatus
}

function Start-MDBlocking {
    <#
    .SYNOPSIS
        Retoma os bloqueios pausados por Stop-MDBlocking: reabilita as regras e volta a bloquear.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param()
    $pol = Import-MDPolicy
    $regras = @(Get-MDBlockingRuleName)
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Retomar bloqueios ($($regras.Count) regras de IP/listas)")) { return }
    foreach ($r in $regras) { Enable-NetFirewallRule -Name $r -ErrorAction SilentlyContinue }
    $pol.BloqueioPausado = $false
    $pol.PausadoEm = $null
    Save-MDPolicyObject -Policy $pol | Out-Null
    Write-MDAlert -Tipo 'Bloqueio' -Gravidade 'Info' -Mensagem "Bloqueios retomados ($($regras.Count) regras reabilitadas)." | Out-Null
    # Atualiza as listas que ficaram paradas durante a pausa.
    Start-ScheduledTask -TaskName 'Protecao forca bruta' -TaskPath $script:MDTaskPath -ErrorAction SilentlyContinue
    return Get-MDProtectionStatus
}

function Uninstall-MDProtection {
    <#
    .SYNOPSIS
        Remove as tarefas automáticas do Protect. Com -RemoverBloqueios, desbloqueia também os IPs.
        Não mexe em correções (Reforco) nem em portas fechadas (BloqueioPorta).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([switch]$RemoverBloqueios)

    $tipos = @('TarefaAgendada', 'ListaAmeaca', 'Canario')
    if ($RemoverBloqueios) { $tipos += @('BloqueioIP', 'IsolamentoRansomware', 'ProcessoSuspenso') }
    $alvo = 'tarefas automáticas, listas de atacantes e arquivos-isca'
    if ($RemoverBloqueios) { $alvo = 'tarefas automáticas, listas, iscas, bloqueios de IP e respostas a ransomware' }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Desinstalar proteção ($alvo)")) { return }

    $acoes = @(Get-MDAction -Status Ativa | Where-Object { $tipos -contains $_.Tipo })
    $feitas = 0
    $erros = @()
    foreach ($a in $acoes) {
        try { Undo-MDAction -Id $a.Id -Confirm:$false -ErrorAction Stop; $feitas++ }
        catch { $erros += "$($a.Tipo) $($a.Alvo): $($_.Exception.Message)" }
    }
    # Tarefas que existam sem registro no diário (ex.: diário apagado).
    $sobras = @(Get-ScheduledTask -TaskPath $script:MDTaskPath -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'Protecao*' })
    foreach ($t in $sobras) {
        Stop-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
        try { Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction Stop; $feitas++ }
        catch { $erros += "Tarefa $($t.TaskName): $($_.Exception.Message)" }
    }
    $pastaModulo = Join-Path (Get-MDDataPath) 'modulo'
    Remove-Item -LiteralPath $pastaModulo -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Get-MDPolicyPath) -Force -ErrorAction SilentlyContinue
    Write-MDLog "Proteção desinstalada ($alvo): $feitas ações desfeitas, $($erros.Count) erros."
    return [pscustomobject]@{ AcoesDesfeitas = $feitas; Erros = [string[]]$erros }
}

function Unblock-MDIP {
    <#
    .SYNOPSIS
        Desbloqueia um IP pelo Id da ação (botão "Desbloquear" do painel).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$Id)
    process {
        $a = @(Get-MDAction -Id $Id -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' })
        if ($a.Count -eq 0) { throw "Bloqueio de IP ativo '$Id' não encontrado." }
        if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Desbloquear IP $($a[0].Alvo)")) {
            Undo-MDAction -Id $Id -Confirm:$false
            Write-MDLog "Desbloqueado manualmente $($a[0].Alvo) (ação $Id)."
        }
    }
}

Export-ModuleMember -Function @(
    'Import-MDPolicy', 'Install-MDPolicy',
    'Get-MDExposedPort', 'Block-MDPort', 'Invoke-MDPortPolicy', 'Invoke-MDPortWatch',
    'Get-MDFailedLogon', 'Block-MDRemoteIP', 'Invoke-MDBruteForceProtection', 'Remove-MDExpiredBlock',
    'Install-MDAutoProtection',
    'Get-MDHardeningStatus', 'Set-MDHardening',
    'Get-MDAction', 'Undo-MDAction',
    'Export-MDReport', 'Test-MDIpInRange',
    'Get-MDProtectionStatus', 'Get-MDSuggestedAllowlist', 'Install-MDProtection', 'Uninstall-MDProtection', 'Unblock-MDIP',
    'Get-MDProtectAlert', 'Update-MDThreatList', 'Get-MDThreatListStatus',
    'Install-MDCanary', 'Install-MDRansomwareProtection', 'Start-MDRansomwareWatch', 'Invoke-MDRansomwareResponse',
    'Suspend-MDProcess', 'Get-MDRansomwareStatus', 'Get-MDSignatureStatus', 'Set-MDBlockingConfig',
    'Stop-MDBlocking', 'Start-MDBlocking',
    'Start-MDSentinel', 'Install-MDSentinel', 'Get-MDSentinelStatus', 'Invoke-MDSentinelWatchdog', 'Get-MDConnectedIp'
)
