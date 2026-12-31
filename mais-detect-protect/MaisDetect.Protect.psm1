#Requires -Version 3.0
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
$script:MDLogonAuditGuid = '{0CCE9215-69AE-11D9-BED3-505054503030}'   # Logon (subcategoria de auditoria)
$script:MDProcessAuditGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}' # Criação de processo (evento 4688)
$script:MDTaskAuditGuid = '{0CCE9227-69AE-11D9-BED3-505054503030}'    # Outros eventos de acesso a objeto (4698, tarefa criada)
$script:MDKerberosAuditGuid = '{0CCE9240-69AE-11D9-BED3-505054503030}' # Operações de tíquete de serviço Kerberos (4769, só em controlador de domínio)
$script:MDDirectoryAuditGuid = '{0CCE923B-69AE-11D9-BED3-505054503030}' # Acesso ao serviço de diretório (4662, só em controlador de domínio)
$script:MDFileAuditGuid = '{0CCE921D-69AE-11D9-BED3-505054503030}'    # Sistema de arquivos (4663, só nas pastas de chaves)
$script:MDIpRulePrefix = 'MaisDetect-BloqueioIPs-'   # regras agrupadas de bloqueio de IP
$script:MDIpRuleChunk = 500
# Chaves de consulta de reputação já preenchidas para a Mais Dados. No GitHub (público) vão VAZIAS.
$script:MDChavePadraoAbuseIPDB = ''
$script:MDChavePadraoVirusTotal = ''
$script:MDSyncAdiar = 0
$script:MDSyncPendente = $false
$script:MDSyncUltimo = [datetime]::MinValue

function New-MDRepeatTrigger([int]$Minutos) {
    # Gatilho que repete para sempre. No Server 2012/2012 R2 a repetição sem duração não é aceita (usa 10 anos);
    # do Windows 10 em diante, sem duração já quer dizer sem fim.
    $h = @{ Once = $true; At = (Get-Date).AddMinutes(1); RepetitionInterval = (New-TimeSpan -Minutes $Minutos) }
    if ([Environment]::OSVersion.Version.Major -lt 10) { $h['RepetitionDuration'] = New-TimeSpan -Days 3650 }
    return (New-ScheduledTaskTrigger @h)
}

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
# JSON próprio. O ConvertTo-Json do PowerShell 3.0/4.0 falha com conteúdo válido ("A cadeia de caracteres JSON
# convertida possui formato inválido"): nesses, o módulo grava por aqui.
# ---------------------------------------------------------------------------

function Add-MDJsonText([Text.StringBuilder]$B, [string]$T) {
    [void]$B.Append('"')
    if ($T -match '[\x00-\x1f"\\]') {
        foreach ($c in $T.ToCharArray()) {
            $n = [int]$c
            if ($n -eq 34) { [void]$B.Append('\"') }
            elseif ($n -eq 92) { [void]$B.Append('\\') }
            elseif ($n -lt 32) { [void]$B.Append(('\u{0:x4}' -f $n)) }
            else { [void]$B.Append($c) }
        }
    } else { [void]$B.Append($T) }
    [void]$B.Append('"')
}

function Add-MDJsonValue([Text.StringBuilder]$B, $V, [int]$Nivel) {
    if ($null -eq $V -or $V -is [DBNull]) { [void]$B.Append('null'); return }
    if ($V -is [string] -or $V -is [char] -or $V -is [guid] -or $V -is [version] -or $V -is [uri]) { Add-MDJsonText $B ([string]$V); return }
    if ($V -is [bool]) { if ($V) { [void]$B.Append('true') } else { [void]$B.Append('false') }; return }
    if ($V -is [switch]) { if ($V.IsPresent) { [void]$B.Append('true') } else { [void]$B.Append('false') }; return }
    if ($V -is [enum]) { [void]$B.Append(([long]$V).ToString([Globalization.CultureInfo]::InvariantCulture)); return }
    if ($V -is [datetime]) { Add-MDJsonText $B ($V.ToString('o', [Globalization.CultureInfo]::InvariantCulture)); return }
    if ($V -is [double] -or $V -is [single]) {
        if ([double]::IsNaN([double]$V) -or [double]::IsInfinity([double]$V)) { [void]$B.Append('null') }
        else { [void]$B.Append(([double]$V).ToString('R', [Globalization.CultureInfo]::InvariantCulture)) }
        return
    }
    if ($V -is [ValueType] -and $V -is [IFormattable] -and [string]$V.GetType().FullName -match '^System\.(U?Int(16|32|64)|S?Byte|Decimal)$') {
        [void]$B.Append($V.ToString($null, [Globalization.CultureInfo]::InvariantCulture)); return
    }
    if ($Nivel -lt 0) { Add-MDJsonText $B ([string]$V); return }
    $prim = $true
    if ($V -is [Collections.IDictionary]) {
        [void]$B.Append('{')
        foreach ($k in @($V.Keys)) {
            if (-not $prim) { [void]$B.Append(',') }
            $prim = $false
            Add-MDJsonText $B ([string]$k); [void]$B.Append(':'); Add-MDJsonValue $B $V[$k] ($Nivel - 1)
        }
        [void]$B.Append('}'); return
    }
    if ($V -is [Collections.IEnumerable]) {
        [void]$B.Append('[')
        foreach ($i in $V) {
            if (-not $prim) { [void]$B.Append(',') }
            $prim = $false
            Add-MDJsonValue $B $i ($Nivel - 1)
        }
        [void]$B.Append(']'); return
    }
    [void]$B.Append('{')
    foreach ($p in $V.PSObject.Properties) {
        if (-not $p.IsGettable) { continue }
        $valor = $null
        try { $valor = $p.Value } catch { $valor = $null }
        if (-not $prim) { [void]$B.Append(',') }
        $prim = $false
        Add-MDJsonText $B $p.Name; [void]$B.Append(':'); Add-MDJsonValue $B $valor ($Nivel - 1)
    }
    [void]$B.Append('}')
}

function ConvertTo-MDJson {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)][AllowNull()][AllowEmptyCollection()][AllowEmptyString()]$InputObject, [int]$Depth = 2, [switch]$Compress)
    begin { $itens = New-Object Collections.ArrayList }
    process { [void]$itens.Add($InputObject) }
    end {
        if ($itens.Count -eq 0) { return }
        $b = New-Object Text.StringBuilder
        if ($itens.Count -eq 1) { Add-MDJsonValue $b $itens[0] $Depth } else { Add-MDJsonValue $b $itens $Depth }
        return $b.ToString()
    }
}
if ($PSVersionTable.PSVersion.Major -lt 5) { Set-Alias -Name ConvertTo-Json -Value ConvertTo-MDJson -Scope Script }

# ---------------------------------------------------------------------------
# Tarefas do Mais Detect. Três caminhos, do normal para o de reserva:
#   1) comandos do PowerShell (ScheduledTasks, que dependem do WMI);
#   2) o próprio Agendador pela interface COM (não depende do WMI), na pasta \MaisDetect ou, se ela não puder
#      ser criada, na raiz;
#   3) serviço do Windows "Mais Detect Reserva", para máquinas com o Agendador quebrado.
# Os outros pontos do módulo só usam *-MDTask, sem saber qual caminho valeu.
# ---------------------------------------------------------------------------

$script:MDServicoNome = 'MaisDetectReserva'
$script:MDAvisos = @()

# --- Nome dos processos no Gerenciador de Tarefas ----------------------------
# Três programas pequenos (pasta programa) rodam o console do PowerShell com o nome do Mais Detect. São opcionais: se o
# antivírus apagar ou barrar, tudo volta para o powershell.exe, com a mesma linha de comando e a mesma proteção.
$script:MDProgramas = @('MaisDetect', 'MaisDetect-Protecao', 'MaisDetect-Janela')
$script:MDProcFiltro = "Name='powershell.exe' OR Name='pwsh.exe' OR Name='MaisDetect.exe' OR Name='MaisDetect-Protecao.exe'"

function Get-MDProgramFolder { Join-Path ([string]$env:ProgramFiles) 'MaisDetect\programa' }

function Test-MDOwnProgram([string]$Caminho) {
    # Um dos três programas, na pasta instalada (só administrador grava lá). O nome sozinho não vale: vírus pode copiar.
    if (-not $Caminho -or -not $env:ProgramFiles) { return $false }
    foreach ($n in $script:MDProgramas) { if ($Caminho -eq (Join-Path (Get-MDProgramFolder) "$n.exe")) { return $true } }
    return $false
}

function Get-MDProgram([string]$Nome) {
    # Caminho do programa, ou 'powershell.exe' quando ele não existe ou não roda nesta máquina.
    try {
        $f = Join-Path (Get-MDProgramFolder) "$Nome.exe"
        if ([IO.File]::Exists($f) -and -not [IO.File]::Exists((Join-Path (Get-MDGuardFolder) 'sem-programa.txt'))) { return $f }
    } catch { }
    return 'powershell.exe'
}

function Get-MDTaskProgram([string]$Nome) {
    if ($Nome -eq 'Mais Detect') { return (Get-MDProgram 'MaisDetect') }
    if ($Nome -eq $script:MDSentinelTask) { return (Get-MDProgram 'MaisDetect-Protecao') }
    return 'powershell.exe'
}

function Set-MDProgramOff([string]$Motivo) {
    try {
        $dir = Get-MDGuardFolder
        if (-not [IO.Directory]::Exists($dir)) { [void][IO.Directory]::CreateDirectory($dir); Protect-MDFolder $dir -SoAdmin }
        [IO.File]::WriteAllText((Join-Path $dir 'sem-programa.txt'), "$((Get-Date).ToString('s')) $Motivo")
        Write-MDLog "Nome no Gerenciador de Tarefas: $Motivo O Mais Detect volta a rodar pelo powershell.exe. A proteção é a mesma."
    } catch { Write-MDLog "Nome no Gerenciador de Tarefas: $($_.Exception.Message)" }
}

function Test-MDProgram([switch]$Novo) {
    <#
    .SYNOPSIS
        Confere se os três programas rodam nesta máquina. Se um falhar, marca para usar o powershell.exe. Com -Novo (instalador), esquece a marca antiga.
    #>
    $marca = Join-Path (Get-MDGuardFolder) 'sem-programa.txt'
    if ($Novo) { foreach ($a in $marca, (Join-Path (Get-MDGuardFolder) 'falhas-programa.txt')) { try { [IO.File]::Delete($a) } catch { } } }
    if ([IO.File]::Exists($marca)) { return $false }
    foreach ($n in $script:MDProgramas) {
        $f = Join-Path (Get-MDProgramFolder) "$n.exe"
        $erro = ''
        if (-not [IO.File]::Exists($f)) { $erro = 'não está na pasta.' }
        else {
            $p = $null
            try {
                $i = New-Object Diagnostics.ProcessStartInfo($f, '-Teste')
                $i.UseShellExecute = $false; $i.CreateNoWindow = $true
                $p = [Diagnostics.Process]::Start($i)
                if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch { }; $erro = 'não respondeu em 1 minuto.' }
                elseif ($p.ExitCode -ne 37) { $erro = "não rodou (código $($p.ExitCode))." }
            } catch { $erro = "foi barrado: $($_.Exception.Message)" }
            finally { if ($p) { $p.Dispose() } }
        }
        if ($erro) { Set-MDProgramOff "o $n.exe $erro"; return $false }
    }
    return $true
}

function Add-MDProgramFail([string]$Nome) {
    # O vigia vai religar algo que caiu. Se quem caiu usa o nosso programa, confere se ele ainda roda aqui; na terceira
    # queda em 1 hora, desiste dele: pode ser o antivírus encerrando.
    if ((Get-MDTaskProgram $Nome) -eq 'powershell.exe') { return }
    try {
        if (-not (Test-MDProgram)) { return }
        $arq = Join-Path (Get-MDGuardFolder) 'falhas-programa.txt'
        $agora = Get-Date
        $v = @()
        if ([IO.File]::Exists($arq)) { $v = @([IO.File]::ReadAllLines($arq) | Where-Object { $_ -match '^\d+$' -and ($agora - (New-Object DateTime ([long]$_))).TotalMinutes -lt 60 }) }
        $v += [string]$agora.Ticks
        [IO.File]::WriteAllLines($arq, [string[]]$v)
        if ($v.Count -ge 3) { Set-MDProgramOff 'o processo caiu 3 vezes em 1 hora.' }
    } catch { }
}

function Get-MDTaskExecute($Tarefa) {
    # Programa registrado de fato na tarefa, ou '' se não deu para ler (ou se é do serviço de reserva).
    try {
        if ($Tarefa.Meio -eq 'Agendador') { return ([string]@((Get-ScheduledTask -TaskName $Tarefa.NomeReal -TaskPath $Tarefa.TaskPath -ErrorAction Stop | Select-Object -First 1).Actions)[0].Execute).Trim('"') }
        if ($Tarefa.Meio -eq 'AgendadorCom') { return ([string](Get-MDTaskCom $Tarefa.TaskPath $Tarefa.NomeReal).Definition.Actions.Item(1).Path).Trim('"') }
    } catch { }
    return ''
}

function Sync-MDTaskProgram([string]$Nome) {
    # A tarefa usa o programa que vale agora (o nosso ou o powershell.exe)? Se não, registra de novo. Devolve $true se trocou.
    try {
        $t = @(Get-MDTask -Nome $Nome)[0]
        $atual = Get-MDTaskExecute $t
        if (-not $atual -or $atual -eq (Get-MDTaskProgram $Nome)) { return $false }
        $g = Read-MDGuardState
        if (-not $g) { return $false }
        $i = @($g.Tarefas | Where-Object { $_.Nome -eq $Nome })[0]
        if (-not $i -or $i.SoServico) { return $false }
        Register-MDTask -Nome $Nome -Argumentos $i.Argumentos -AoLigar:([bool]$i.AoLigar) -Minutos ([int]$i.Minutos) -LimiteMinutos ([int]$i.LimiteMinutos) -Prioridade ([int]$i.Prioridade) -Descricao ([string]$i.Descricao) | Out-Null
        return $true
    } catch { Write-MDLog "Tarefa '$Nome': programa não trocado: $($_.Exception.Message)"; return $false }
}

function Repair-MDTempFolder {
    # Em servidor de Terminal Server a pasta temporária da sessão (Temp\2) some no logoff. Sem ela falham o compilador e as cópias.
    foreach ($n in 'TEMP', 'TMP') {
        $p = [Environment]::GetEnvironmentVariable($n)
        try {
            if ($p -and -not [IO.Directory]::Exists($p)) { [void][IO.Directory]::CreateDirectory($p) }
            elseif (-not $p -and $env:SystemRoot) { [Environment]::SetEnvironmentVariable($n, (Join-Path $env:SystemRoot 'Temp')) }
        } catch {
            if ($env:SystemRoot) { [Environment]::SetEnvironmentVariable($n, (Join-Path $env:SystemRoot 'Temp')) }
        }
    }
}

function Start-MDScheduler {
    # Liga o serviço Agendador de Tarefas (Schedule) se estiver parado ou desativado. Devolve $true se está rodando.
    try {
        $s = Get-Service -Name Schedule -ErrorAction Stop
        if ([string]$s.Status -eq 'Running') { return $true }
        $chave = 'HKLM:\SYSTEM\CurrentControlSet\Services\Schedule'
        $ini = Get-ItemProperty -LiteralPath $chave -Name Start -ErrorAction SilentlyContinue
        if ($ini -and [int]$ini.Start -eq 4) {
            Set-ItemProperty -LiteralPath $chave -Name Start -Value 2 -ErrorAction Stop
            Write-MDLog 'Agendador de Tarefas estava desativado: voltou para automático.'
        }
        Start-Service -Name Schedule -ErrorAction Stop
        $s = Get-Service -Name Schedule -ErrorAction Stop
        $s.WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
        Write-MDLog 'Agendador de Tarefas estava parado: foi ligado.'
        return $true
    } catch {
        Write-MDLog "Agendador de Tarefas não está rodando e não ligou: $($_.Exception.Message)"
        return $false
    }
}

function Get-MDTaskPlace([string]$Nome) {
    # Onde a tarefa pode estar no Agendador. As do painel ("Mais Detect...") ficam sempre na raiz.
    if ($Nome -like 'Mais Detect*') { return @([pscustomobject]@{ Pasta = '\'; Nome = $Nome }) }
    return @(
        [pscustomobject]@{ Pasta = $script:MDTaskPath; Nome = $Nome },
        [pscustomobject]@{ Pasta = '\'; Nome = "Mais Detect - $Nome" }
    )
}

function New-MDTaskXml {
    param([string]$Argumentos, [switch]$AoLigar, [int]$Minutos, [int]$LimiteMinutos, [int]$Prioridade = 7, [string]$Descricao, [string]$Programa = 'powershell.exe')
    $gat = ''
    if ($AoLigar) { $gat += '<BootTrigger><Enabled>true</Enabled></BootTrigger>' }
    if ($Minutos -gt 0) {
        $ini = (Get-Date).AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        $gat += "<TimeTrigger><Repetition><Interval>PT${Minutos}M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>$ini</StartBoundary><Enabled>true</Enabled></TimeTrigger>"
    }
    $limite = 'PT0S'
    if ($LimiteMinutos -gt 0) { $limite = "PT${LimiteMinutos}M" }
    $reinicio = ''
    if ($LimiteMinutos -le 0) { $reinicio = '<RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>' }
    $desc = [Security.SecurityElement]::Escape($Descricao)
    $arg = [Security.SecurityElement]::Escape($Argumentos)
    $prog = [Security.SecurityElement]::Escape($Programa)
    return ('<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">' +
        "<RegistrationInfo><Description>$desc</Description></RegistrationInfo><Triggers>$gat</Triggers>" +
        '<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>' +
        '<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>' +
        "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable>$reinicio" +
        "<Enabled>true</Enabled><ExecutionTimeLimit>$limite</ExecutionTimeLimit><Priority>$Prioridade</Priority></Settings>" +
        "<Actions Context=`"Author`"><Exec><Command>$prog</Command><Arguments>$arg</Arguments></Exec></Actions></Task>")
}

function Connect-MDTaskService {
    $s = New-Object -ComObject 'Schedule.Service' -ErrorAction Stop
    $s.Connect()
    return $s
}

function Get-MDTaskCom([string]$Pasta, [string]$Nome) {
    # Tarefa pela interface COM, ou $null se não existe ou o Agendador não responde.
    try {
        $p = $Pasta.TrimEnd('\')
        if (-not $p) { $p = '\' }
        return (Connect-MDTaskService).GetFolder($p).GetTask($Nome)
    } catch { return $null }
}

function Register-MDTaskCom([string]$Pasta, [string]$Nome, [string]$Xml) {
    $s = Connect-MDTaskService
    $dir = $s.GetFolder('\')
    $sub = $Pasta.Trim('\')
    if ($sub) {
        try { $dir = $s.GetFolder("\$sub") } catch { $dir = $dir.CreateFolder($sub) }
    }
    [void]$dir.RegisterTask($Nome, $Xml, 6, 'SYSTEM', $null, 5)   # 6 = cria ou atualiza; 5 = conta de serviço
    if (-not (Get-MDTaskCom $Pasta $Nome)) { throw 'o Agendador aceitou a tarefa, mas ela não apareceu na lista' }
}

function Register-MDTask {
    <#
    .SYNOPSIS
        Cria (ou atualiza) uma tarefa do Mais Detect como SYSTEM e confere que ela ficou registrada.
        Devolve o meio usado: Agendador ou Servico. Lança erro só se todos os caminhos falharem.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Nome,
        [Parameter(Mandatory)][string]$Argumentos,   # do powershell.exe
        [switch]$AoLigar,
        [int]$Minutos = 0,                           # repete a cada N minutos
        [int]$LimiteMinutos = 0,                     # 0 = sempre rodando
        [int]$Prioridade = 7,
        [string]$Descricao = 'Mais Detect',
        [switch]$SoServico
    )
    $erros = @()
    $programa = Get-MDTaskProgram $Nome   # o serviço de reserva usa sempre o powershell.exe
    # O que a autoproteção usa para refazer a tarefa se ela sumir.
    $ficha = [pscustomobject]@{ Nome = $Nome; Argumentos = $Argumentos; AoLigar = [bool]$AoLigar; Minutos = $Minutos; LimiteMinutos = $LimiteMinutos
        Prioridade = $Prioridade; Descricao = $Descricao; SoServico = $false }
    if (-not $SoServico) {
        [void](Start-MDScheduler)
        $lugares = @(Get-MDTaskPlace $Nome)
        try {
            $l = $lugares[0]
            $gatilhos = @()
            if ($AoLigar) { $gatilhos += New-ScheduledTaskTrigger -AtStartup -ErrorAction Stop }
            if ($Minutos -gt 0) { $gatilhos += New-MDRepeatTrigger $Minutos }
            $h = @{ ExecutionTimeLimit = (New-TimeSpan -Minutes $LimiteMinutos); MultipleInstances = 'IgnoreNew'; StartWhenAvailable = $true
                AllowStartIfOnBatteries = $true; DontStopIfGoingOnBatteries = $true; Priority = $Prioridade; ErrorAction = 'Stop' }
            if ($LimiteMinutos -le 0) { $h['RestartCount'] = 999; $h['RestartInterval'] = New-TimeSpan -Minutes 1 }
            $acao = New-ScheduledTaskAction -Execute $programa -Argument $Argumentos -ErrorAction Stop
            $conta = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest -ErrorAction Stop
            $conf = New-ScheduledTaskSettingsSet @h
            Register-ScheduledTask -TaskName $l.Nome -TaskPath $l.Pasta -Action $acao -Trigger $gatilhos -Principal $conta -Settings $conf -Description $Descricao -Force -ErrorAction Stop | Out-Null
            if (-not (Get-ScheduledTask -TaskName $l.Nome -TaskPath $l.Pasta -ErrorAction SilentlyContinue)) { throw 'a tarefa não apareceu na lista depois de criada' }
            Unregister-MDServiceTask $Nome
            Add-MDGuardTask $ficha
            return 'Agendador'
        } catch { $erros += "Agendador (PowerShell): $($_.Exception.Message)" }
        $xml = New-MDTaskXml -Argumentos $Argumentos -AoLigar:$AoLigar -Minutos $Minutos -LimiteMinutos $LimiteMinutos -Prioridade $Prioridade -Descricao $Descricao -Programa $programa
        foreach ($l in $lugares) {
            try {
                Register-MDTaskCom $l.Pasta $l.Nome $xml
                Write-MDLog "Tarefa '$Nome' criada pelo caminho alternativo do Agendador ($($l.Pasta)$($l.Nome)). Motivo: $($erros -join ' | ')"
                Unregister-MDServiceTask $Nome
                Add-MDGuardTask $ficha
                return 'Agendador'
            } catch { $erros += "Agendador ($($l.Pasta)): $($_.Exception.Message)" }
        }
    }
    try {
        if ($LimiteMinutos -le 0) { $Minutos = 0 }   # sempre rodando: o serviço religa assim que cair
        Register-MDServiceTask -Nome $Nome -Argumentos $Argumentos -Minutos $Minutos -LimiteMinutos $LimiteMinutos
        Write-MDLog "Tarefa '$Nome' vai rodar pelo serviço de reserva do Mais Detect. $($erros -join ' | ')"
        # Tira a cópia do Agendador (se houver), para não rodar em dobro se ele voltar a funcionar.
        foreach ($l in @(Get-MDTaskPlace $Nome)) {
            try { Stop-ScheduledTask -TaskName $l.Nome -TaskPath $l.Pasta -ErrorAction Stop } catch { }
            try { Remove-MDSchedulerTask $l } catch { }
        }
        $ficha.SoServico = $true
        Add-MDGuardTask $ficha
        return 'Servico'
    } catch { $erros += "Serviço de reserva: $($_.Exception.Message)" }
    $msg = "Tarefa '$Nome' não pôde ser criada. $($erros -join ' | ')"
    Write-MDLog $msg
    throw $msg
}

function Get-MDTask {
    <#
    .SYNOPSIS
        Situação das tarefas do Mais Detect, venham do Agendador ou do serviço de reserva.
    #>
    [CmdletBinding()]
    param([string[]]$Nome = @('Protecao forca bruta', 'Protecao sentinela'))
    $estados = @{ 0 = 'Unknown'; 1 = 'Disabled'; 2 = 'Queued'; 3 = 'Ready'; 4 = 'Running' }
    $reserva = @(Get-MDServiceTask)
    foreach ($n in $Nome) {
        $r = @($reserva | Where-Object { $_.TaskName -eq $n })
        if ($r.Count -gt 0) { $r[0]; continue }
        foreach ($l in @(Get-MDTaskPlace $n)) {
            $t = $null
            try { $t = Get-ScheduledTask -TaskName $l.Nome -TaskPath $l.Pasta -ErrorAction SilentlyContinue | Select-Object -First 1 } catch { $t = $null }
            if ($t) {
                [pscustomobject]@{ TaskName = $n; TaskPath = $l.Pasta; NomeReal = $l.Nome; State = [string]$t.State; Meio = 'Agendador'; UltimaExecucao = $null; ProximaExecucao = $null; UltimoResultado = $null }
                break
            }
            $c = Get-MDTaskCom $l.Pasta $l.Nome
            if ($c) {
                $est = [string]$estados[[int]$c.State]
                [pscustomobject]@{ TaskName = $n; TaskPath = $l.Pasta; NomeReal = $l.Nome; State = $est; Meio = 'AgendadorCom'; UltimaExecucao = $c.LastRunTime; ProximaExecucao = $c.NextRunTime; UltimoResultado = $c.LastTaskResult }
                break
            }
        }
    }
}

function Start-MDTask([string]$Nome) {
    if (@(Get-MDServiceTask | Where-Object { $_.TaskName -eq $Nome }).Count -gt 0) { Send-MDServiceOrder 'iniciar' $Nome; return }
    foreach ($l in @(Get-MDTaskPlace $Nome)) {
        try { Start-ScheduledTask -TaskName $l.Nome -TaskPath $l.Pasta -ErrorAction Stop; return } catch { }
        $c = Get-MDTaskCom $l.Pasta $l.Nome
        if ($c) { try { [void]$c.Run($null); return } catch { Write-MDLog "Tarefa '$Nome' não iniciou: $($_.Exception.Message)" } }
    }
}

function Stop-MDTask([string]$Nome) {
    if (@(Get-MDServiceTask | Where-Object { $_.TaskName -eq $Nome }).Count -gt 0) { Send-MDServiceOrder 'parar' $Nome }
    foreach ($l in @(Get-MDTaskPlace $Nome)) {
        try { Stop-ScheduledTask -TaskName $l.Nome -TaskPath $l.Pasta -ErrorAction Stop }
        catch { $c = Get-MDTaskCom $l.Pasta $l.Nome; if ($c) { try { [void]$c.Stop(0) } catch { } } }
    }
}

function Remove-MDSchedulerTask($Lugar) {
    # Tira do Agendador a cópia que não roda, para não haver duas Sentinelas se ele voltar a funcionar.
    try { Unregister-ScheduledTask -TaskName $Lugar.Nome -TaskPath $Lugar.Pasta -Confirm:$false -ErrorAction Stop }
    catch {
        if (-not (Get-MDTaskCom $Lugar.Pasta $Lugar.Nome)) { return }
        $p = $Lugar.Pasta.TrimEnd('\')
        if (-not $p) { $p = '\' }
        (Connect-MDTaskService).GetFolder($p).DeleteTask($Lugar.Nome, 0)
    }
}

function Unregister-MDTask([string]$Nome) {
    # Remove de todos os caminhos. Lança erro se a tarefa continuar lá.
    Remove-MDGuardTask $Nome   # antes de tudo: senão a autoproteção a refaz
    Unregister-MDServiceTask $Nome
    foreach ($l in @(Get-MDTaskPlace $Nome)) {
        try { Remove-MDSchedulerTask $l } catch { throw "Tarefa '$Nome' não foi removida: $($_.Exception.Message)" }
    }
}

# --- Serviço de reserva -----------------------------------------------------

function Get-MDServiceFolder { Join-Path (Get-MDDataPath) 'reserva' }

function Get-MDServiceSource {
    return @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
namespace MaisDetect {
// Faz o papel do Agendador: le tarefas.txt (nome, minutos, limite, argumentos) e mantem os PowerShell rodando.
public class ReservaMotor {
    class Item {
        public string Nome; public int Minutos; public int Limite; public string Args;
        public Process P; public DateTime Inicio; public DateTime Ultima = DateTime.MinValue; public DateTime Proxima; public int Resultado;
    }
    readonly string pasta; readonly string exe;
    readonly Dictionary<string, Item> itens = new Dictionary<string, Item>(StringComparer.OrdinalIgnoreCase);
    readonly ManualResetEvent fim = new ManualResetEvent(false);
    DateTime lidoEm = DateTime.MinValue; string ultimoEstado = "";
    public int EsperaReinicio = 60;
    public ReservaMotor(string pastaDados, string programa) { pasta = pastaDados; exe = programa; }
    public void Parar() { fim.Set(); }
    public void Rodar() {
        while (!fim.WaitOne(1000)) { try { Passo(); } catch (Exception e) { Log(e.Message); } }
        foreach (Item i in itens.Values) Encerrar(i);
        try { Gravar(); } catch { }
    }
    void Passo() {
        string arq = Path.Combine(pasta, "tarefas.txt");
        DateTime m = File.Exists(arq) ? File.GetLastWriteTimeUtc(arq) : DateTime.MinValue;
        if (m != lidoEm) { Ler(arq); lidoEm = m; }
        DateTime agora = DateTime.Now;
        foreach (Item i in itens.Values) {
            if (i.P != null) {
                if (i.P.HasExited) {
                    i.Resultado = i.P.ExitCode; i.P.Dispose(); i.P = null;
                    if (i.Minutos <= 0) i.Proxima = agora.AddSeconds(EsperaReinicio);
                }
                else if (i.Limite > 0 && (agora - i.Inicio).TotalMinutes > i.Limite) { Log(i.Nome + ": passou do limite e foi encerrada"); Encerrar(i); }
            }
            if (Ordem("parar", i.Nome)) { Encerrar(i); i.Proxima = agora.AddSeconds(EsperaReinicio); }
            if (Ordem("iniciar", i.Nome)) i.Proxima = agora;
            if (i.P == null && agora >= i.Proxima) Iniciar(i, agora);
        }
        Gravar();
    }
    void Ler(string arq) {
        Dictionary<string, Item> novos = new Dictionary<string, Item>(StringComparer.OrdinalIgnoreCase);
        if (File.Exists(arq)) foreach (string l in File.ReadAllLines(arq, Encoding.UTF8)) {
            string[] c = l.Split(new char[] { '\t' }, 4);
            if (c.Length < 4) continue;
            Item n = new Item(); n.Nome = c[0]; n.Minutos = int.Parse(c[1]); n.Limite = int.Parse(c[2]); n.Args = c[3]; n.Proxima = DateTime.Now;
            novos[n.Nome] = n;
        }
        List<string> nomes = new List<string>(itens.Keys);
        foreach (string k in nomes) {
            Item v = itens[k], n;
            if (novos.TryGetValue(k, out n) && n.Args == v.Args && n.Minutos == v.Minutos && n.Limite == v.Limite) novos[k] = v;
            else Encerrar(v);
        }
        itens.Clear();
        foreach (KeyValuePair<string, Item> p in novos) itens[p.Key] = p.Value;
    }
    bool Ordem(string que, string nome) {
        string f = Path.Combine(pasta, que + "-" + nome + ".ordem");
        if (!File.Exists(f)) return false;
        try { File.Delete(f); } catch { }
        return true;
    }
    void Iniciar(Item i, DateTime agora) {
        i.Ultima = agora; i.Inicio = agora;
        i.Proxima = agora.AddSeconds(i.Minutos > 0 ? i.Minutos * 60 : EsperaReinicio);
        try {
            ProcessStartInfo s = new ProcessStartInfo(exe, i.Args);
            s.UseShellExecute = false; s.CreateNoWindow = true;
            i.P = Process.Start(s);
        } catch (Exception e) { i.P = null; i.Resultado = -1; Log(i.Nome + ": " + e.Message); }
    }
    void Encerrar(Item i) {
        if (i.P == null) return;
        try { if (!i.P.HasExited) { i.P.Kill(); i.P.WaitForExit(5000); } } catch { }
        try { i.P.Dispose(); } catch { }
        i.P = null;
    }
    void Gravar() {
        StringBuilder b = new StringBuilder();
        foreach (Item i in itens.Values)
            b.Append(i.Nome).Append('\t').Append(i.P != null ? "Running" : "Ready").Append('\t')
             .Append(i.Ultima == DateTime.MinValue ? "" : i.Ultima.ToString("s", CultureInfo.InvariantCulture)).Append('\t')
             .Append(i.Minutos > 0 ? i.Proxima.ToString("s", CultureInfo.InvariantCulture) : "").Append('\t').Append(i.Resultado).Append("\r\n");
        string t = b.ToString();
        if (t == ultimoEstado) return;
        File.WriteAllText(Path.Combine(pasta, "estado.txt"), t, new UTF8Encoding(false));
        ultimoEstado = t;
    }
    void Log(string t) { try { File.AppendAllText(Path.Combine(pasta, "reserva.log"), DateTime.Now.ToString("s") + " " + t + "\r\n"); } catch { } }
}
//SERVICO
public class ReservaServico : System.ServiceProcess.ServiceBase {
    ReservaMotor motor; Thread fio;
    public ReservaServico() { ServiceName = "MaisDetectReserva"; CanStop = true; CanShutdown = true; }
    protected override void OnStart(string[] a) {
        motor = new ReservaMotor(AppDomain.CurrentDomain.BaseDirectory, Path.Combine(Environment.SystemDirectory, "WindowsPowerShell\\v1.0\\powershell.exe"));
        fio = new Thread(motor.Rodar); fio.IsBackground = true; fio.Start();
    }
    protected override void OnStop() { if (motor != null) { motor.Parar(); fio.Join(15000); } }
    protected override void OnShutdown() { OnStop(); }
    public static void Main() { System.ServiceProcess.ServiceBase.Run(new ReservaServico()); }
}
//FIM
}
'@
}

function Read-MDServiceList {
    $arq = Join-Path (Get-MDServiceFolder) 'tarefas.txt'
    if (-not (Test-Path -LiteralPath $arq)) { return @() }
    return @(Get-Content -LiteralPath $arq -Encoding UTF8 | Where-Object { $_ -and $_.Split("`t").Count -ge 4 })
}

function Write-MDServiceList([string[]]$Linhas) {
    [IO.File]::WriteAllLines((Join-Path (Get-MDServiceFolder) 'tarefas.txt'), [string[]]@($Linhas | Where-Object { $_ }), (New-Object Text.UTF8Encoding($false)))
}

function Get-MDServiceTask {
    # Tarefas que rodam pelo serviço de reserva (vazio na maioria das máquinas).
    $linhas = @(Read-MDServiceList)
    if ($linhas.Count -eq 0) { return }
    $svc = Get-Service -Name $script:MDServicoNome -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    $ativo = ([string]$svc.Status -eq 'Running')
    $est = @{}
    $arq = Join-Path (Get-MDServiceFolder) 'estado.txt'
    if (Test-Path -LiteralPath $arq) {
        foreach ($l in @(Get-Content -LiteralPath $arq -Encoding UTF8 -ErrorAction SilentlyContinue)) { $c = ([string]$l).Split("`t"); if ($c.Count -ge 5) { $est[$c[0]] = $c } }
    }
    foreach ($l in $linhas) {
        $nome = $l.Split("`t")[0]
        $estado = 'Ready'; $ult = $null; $prox = $null; $res = $null
        if ($est.ContainsKey($nome)) {
            $c = $est[$nome]
            $estado = $c[1]; $res = $c[4]
            if ($c[2]) { $ult = [datetime]::ParseExact($c[2], 's', [Globalization.CultureInfo]::InvariantCulture) }
            if ($c[3]) { $prox = [datetime]::ParseExact($c[3], 's', [Globalization.CultureInfo]::InvariantCulture) }
        }
        if (-not $ativo) { $estado = 'Ready' }
        [pscustomobject]@{ TaskName = $nome; TaskPath = 'Serviço'; NomeReal = $nome; State = $estado; Meio = 'Servico'; UltimaExecucao = $ult; ProximaExecucao = $prox; UltimoResultado = $res }
    }
}

function Send-MDServiceOrder([string]$Que, [string]$Nome) {
    try {
        Set-Content -LiteralPath (Join-Path (Get-MDServiceFolder) "$Que-$Nome.ordem") -Value '' -ErrorAction Stop
        $s = Get-Service -Name $script:MDServicoNome -ErrorAction Stop
        if ($Que -eq 'iniciar' -and [string]$s.Status -ne 'Running') { Start-Service -Name $script:MDServicoNome -ErrorAction Stop }
        for ($i = 0; $i -lt 30; $i++) {
            if (-not (Test-Path -LiteralPath (Join-Path (Get-MDServiceFolder) "$Que-$Nome.ordem"))) { break }
            Start-Sleep -Milliseconds 200
        }
    } catch { Write-MDLog "Serviço de reserva: $Que '$Nome' falhou: $($_.Exception.Message)" }
}

function Build-MDServiceExe([string]$Destino) {
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript('param($s, $o) Add-Type -TypeDefinition $s -ReferencedAssemblies System.ServiceProcess -OutputAssembly $o -OutputType ConsoleApplication -ErrorAction Stop')
        [void]$ps.AddArgument((Get-MDServiceSource)); [void]$ps.AddArgument($Destino)
        $h = $ps.BeginInvoke()
        if (-not $h.AsyncWaitHandle.WaitOne(120000)) { throw 'o compilador do Windows (csc.exe) não respondeu; o antivírus pode estar segurando' }
        [void]$ps.EndInvoke($h)
        if (-not (Test-Path -LiteralPath $Destino)) { throw "o programa do serviço não foi criado: $(($ps.Streams.Error | ForEach-Object { $_.ToString() }) -join ' | ')" }
    } finally { if ($h -and $h.IsCompleted) { $ps.Dispose() } }
}

function Register-MDServiceTask {
    param([string]$Nome, [string]$Argumentos, [int]$Minutos, [int]$LimiteMinutos)
    $pasta = Get-MDServiceFolder
    if (-not (Test-Path -LiteralPath $pasta)) { New-Item -ItemType Directory -Path $pasta -Force -ErrorAction Stop | Out-Null }
    # O que está aqui roda como SYSTEM: só administrador grava.
    Protect-MDFolder (Get-MDDataPath)
    Protect-MDFolder $pasta -SoAdmin
    $exe = Join-Path $pasta 'MaisDetectReserva.exe'
    $marca = Join-Path $pasta 'versao.txt'
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes((Get-MDServiceSource)))).Replace('-', '')
    $sha.Dispose()
    $atual = ''
    if (Test-Path -LiteralPath $marca) { $atual = ([string](Get-Content -LiteralPath $marca -Raw)).Trim() }
    $svc = Get-Service -Name $script:MDServicoNome -ErrorAction SilentlyContinue
    $dentro = $false
    if ($svc -and $atual -ne $hash) {
        # Instalação rodando dentro do próprio serviço: trocar o programa agora encerraria a instalação no meio.
        try {
            $eu = Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -OperationTimeoutSec 10 -ErrorAction Stop
            $pai = Get-CimInstance Win32_Process -Filter "ProcessId=$($eu.ParentProcessId)" -OperationTimeoutSec 10 -ErrorAction Stop
            $dentro = ([string]$pai.Name -eq 'MaisDetectReserva.exe')
        } catch { }
    }
    if (-not (Test-Path -LiteralPath $exe) -or ($atual -ne $hash -and -not $dentro)) {
        $novo = Join-Path $pasta 'novo.exe'
        Remove-Item -LiteralPath $novo -Force -ErrorAction SilentlyContinue
        Build-MDServiceExe $novo
        if ($svc) { Stop-Service -Name $script:MDServicoNome -Force -ErrorAction Stop }
        Move-Item -LiteralPath $novo -Destination $exe -Force -ErrorAction Stop
        Set-Content -LiteralPath $marca -Value $hash -Encoding ASCII
    }
    $linhas = @(Read-MDServiceList | Where-Object { $_.Split("`t")[0] -ne $Nome })
    $linhas += "$Nome`t$Minutos`t$LimiteMinutos`t$Argumentos"
    Write-MDServiceList $linhas
    try {
        if (-not $svc) {
            New-Service -Name $script:MDServicoNome -BinaryPathName "`"$exe`"" -DisplayName 'Mais Detect Reserva' -Description 'Mantém a proteção do Mais Detect rodando e a religa se alguém tentar desativar.' -StartupType Automatic -ErrorAction Stop | Out-Null
            & sc.exe failure $script:MDServicoNome reset= 86400 actions= restart/60000/restart/60000/restart/60000 2>&1 | Out-Null
        }
        if ([string](Get-Service -Name $script:MDServicoNome -ErrorAction Stop).Status -ne 'Running') { Start-Service -Name $script:MDServicoNome -ErrorAction Stop }
    } catch {
        Write-MDServiceList @($linhas | Where-Object { $_.Split("`t")[0] -ne $Nome })
        throw
    }
}

function Unregister-MDServiceTask([string]$Nome) {
    $linhas = @(Read-MDServiceList)
    if ($linhas.Count -eq 0) { return }
    $resto = @($linhas | Where-Object { $_.Split("`t")[0] -ne $Nome })
    if ($resto.Count -eq $linhas.Count) { return }
    Write-MDServiceList $resto
    if ($resto.Count -gt 0) { return }
    # Última tarefa: o serviço sai junto.
    if (Get-Service -Name $script:MDServicoNome -ErrorAction SilentlyContinue) {
        Stop-Service -Name $script:MDServicoNome -Force -ErrorAction SilentlyContinue
        & sc.exe delete $script:MDServicoNome 2>&1 | Out-Null
    }
    Remove-Item -LiteralPath (Get-MDServiceFolder) -Recurse -Force -ErrorAction SilentlyContinue
}

function Get-MDVersionText {
    return "Mais Detect Protect $($ExecutionContext.SessionState.Module.Version), PowerShell $($PSVersionTable.PSVersion), Windows $([Environment]::OSVersion.Version)"
}

function Write-MDDiagnostic {
    # Tudo que é preciso para entender uma falha, num arquivo só, na Área de Trabalho.
    param([string]$Passo, $Erro)
    try {
        $l = New-Object Collections.ArrayList
        [void]$l.Add("==== $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) - passo: $Passo")
        [void]$l.Add((Get-MDVersionText))
        [void]$l.Add("Módulo: $($ExecutionContext.SessionState.Module.Path)")
        [void]$l.Add("Erro: $($Erro.Exception.Message)")
        $x = $Erro.Exception
        while ($x) { [void]$l.Add("  $($x.GetType().FullName): $($x.Message)"); $x = $x.InnerException }
        [void]$l.Add("Código: $($Erro.FullyQualifiedErrorId)")
        [void]$l.Add("Onde: $(([string]$Erro.InvocationInfo.PositionMessage) -replace '\s+', ' ')")
        [void]$l.Add("Pilha: $($Erro.ScriptStackTrace)")
        foreach ($n in 'policy.json', 'journal.json', 'config.json') {
            $a = Join-Path (Get-MDDataPath) $n
            if ([IO.File]::Exists($a)) {
                $t = [IO.File]::ReadAllText($a)
                $valido = 'sim'
                try { [void]($t | ConvertFrom-Json) } catch { $valido = "NÃO ($($_.Exception.Message))" }
                [void]$l.Add("${n}: $($t.Length) caracteres, JSON válido: $valido")
            } else { [void]$l.Add("${n}: não existe") }
        }
        $log = Join-Path (Get-MDDataPath) 'auto.log'
        if ([IO.File]::Exists($log)) { [void]$l.Add('Fim do auto.log:'); foreach ($x in @(Get-Content -LiteralPath $log -Tail 25 -Encoding UTF8)) { [void]$l.Add("  $x") } }
        $txt = ($l -join "`r`n") + "`r`n`r`n"
        $dest = @((Join-Path (Get-MDDataPath) 'erro-instalacao.txt'))
        if ($env:PUBLIC) { $dest += (Join-Path $env:PUBLIC 'Desktop\MaisDetect-erro.txt') }
        foreach ($d in $dest) { try { [IO.File]::WriteAllText($d, $txt, (New-Object Text.UTF8Encoding($true))) } catch { } }
    } catch { }
}

function Invoke-MDInstallStep {
    # Um passo da instalação. O erro sempre diz em que passo foi; passo opcional não derruba o resto.
    param([string]$MDPasso, [scriptblock]$MDAcao, [switch]$MDOpcional)
    try { & $MDAcao }
    catch {
        $e = $_
        $hr = ''
        try { $hr = ' (0x{0:X8})' -f $e.Exception.HResult } catch { }
        try { Write-MDLog "Instalação, passo '$MDPasso': $($e.Exception.Message)$hr [$($e.FullyQualifiedErrorId)] $(([string]$e.ScriptStackTrace) -replace '\s+', ' ')" } catch { }
        Write-MDDiagnostic $MDPasso $e
        $linha = ''
        if ($e.InvocationInfo) { $linha = ", linha $($e.InvocationInfo.ScriptLineNumber)" }
        $msg = "Passo '$MDPasso': $($e.Exception.Message) [módulo $($ExecutionContext.SessionState.Module.Version)$linha]"
        if (-not $MDOpcional) { throw $msg }
        $script:MDAvisos += $msg
        try { Write-MDAlert -Tipo 'Instalacao' -Gravidade 'Alerta' -Mensagem "A proteção foi instalada com pendência. $msg" | Out-Null } catch { }
    }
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
            Fontes         = @('spamhaus-drop-v4', 'spamhaus-drop-v6', 'atacantes-mais-dados', 'abuseipdb', 'ipsum')
            CatalogoVersao = 2            # listas prontas conhecidas quando a política foi gravada
            IntervaloHoras = 24           # Spamhaus pede no máximo 1 download por dia
            IntervaloPersonalizadasHoras = 6   # listas próprias (FontesPersonalizadas)
            FontesPersonalizadas = @()    # ex.: @(@{Nome='minha-lista'; Url='https://.../lista.txt'}) - uma IP/CIDR por linha
        }
        Reputacao          = [pscustomobject]@{   # consulta de IP que errou a senha e não está em nenhuma lista
            AbuseIPDBAtivo  = $true
            AbuseIPDBChave  = ''          # vazio = chave padrão do módulo
            AbuseIPDBMinimo = 80          # nota de abuso (0 a 100) que bloqueia
            VirusTotalAtivo = $true
            VirusTotalChave = ''
            VirusTotalMinimo = 5          # quantos antivírus precisam acusar o IP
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
        Mineracao          = [pscustomobject]@{
            Ativo               = $true
            SuspenderProcesso   = $true   # sinal forte (minerador conhecido, linha de comando de pool): suspende o processo
            BloquearPool        = $true   # ...e bloqueia a saída do programa e do pool no firewall (reversível)
            CpuLimite           = 30      # % do total da CPU...
            CpuMinutos          = 10      # ...por este tempo, rodando de pasta de usuário/temporária = alerta
            ProcessosPermitidos = @()     # programas que podem usar CPU/portas de pool (ex.: 'render.exe')
        }
        Remocao            = [pscustomobject]@{
            Ativo            = $true      # ransomware e minerador confirmados: fecha e exclui sem perguntar
            GuardarCopiaDias = 30         # cópia trancada (não executa) para restaurar alarme falso; 0 = apaga de vez
            Excecoes         = @()        # programas que nunca são removidos (nome ou caminho completo)
        }
        Regras             = [pscustomobject]@{
            Estagios   = [pscustomobject]@{}   # só o que mudou do padrão, ex.: "9": "Ativado" (ver $MDRegras)
            Essenciais = @()              # máquinas que nunca são bloqueadas sozinhas (as principais são achadas sem precisar listar)
            Excecoes   = @()              # usos liberados em Recomendações: só o alvo exato, nunca em regra crítica
            Limites    = @()              # limite de envio próprio de um programa, num horário (regra 39)
            Winthor    = [pscustomobject]@{ Pastas = @(); De = -1; Ate = -1 }   # regra 59: vazio = acha a pasta sozinha; De e Ate = horário das atualizações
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
    # Política gravada antes das listas prontas novas: elas entram ligadas (as que o usuário já desligou continuam desligadas).
    if (($raw.PSObject.Properties.Name -contains 'ListasAmeacas') -and $null -ne $raw.ListasAmeacas -and
        ($raw.ListasAmeacas.PSObject.Properties.Name -contains 'Fontes') -and -not ($raw.ListasAmeacas.PSObject.Properties.Name -contains 'CatalogoVersao')) {
        $raw.ListasAmeacas.Fontes = @(@($raw.ListasAmeacas.Fontes) + @('atacantes-mais-dados', 'abuseipdb', 'ipsum') | Where-Object { $_ } | Select-Object -Unique)
    }
    foreach ($grupo in 'BruteForce', 'ListasAmeacas', 'Reputacao', 'Ransomware', 'Mineracao', 'Remocao', 'Regras') {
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
    if ($null -eq $raw.Regras.Estagios) { $raw.Regras.Estagios = [pscustomobject]@{} }
    foreach ($e in @($raw.Regras.Essenciais)) { if ($e -and -not (Test-MDIpSpec $e)) { throw "Regras.Essenciais: '$e' não é um IP ou CIDR válido." } }
    # 70% era o padrão até a 0.10.0 (nunca houve campo no painel para mudar): passa para o novo.
    if ([int]$raw.Mineracao.CpuLimite -eq 70) { $raw.Mineracao.CpuLimite = $default.Mineracao.CpuLimite }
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

function ConvertTo-MDJsonObject($V) {
    # Dicionários e listas do JavaScriptSerializer viram os mesmos objetos que o ConvertFrom-Json devolve.
    if ($V -is [Collections.IDictionary]) {
        $o = New-Object PSObject
        foreach ($k in $V.Keys) { $x = ConvertTo-MDJsonObject $V[$k]; $o | Add-Member -MemberType NoteProperty -Name $k -Value $x }
        return $o
    }
    if ($V -is [Collections.IEnumerable] -and $V -isnot [string]) { $l = @(foreach ($i in $V) { ConvertTo-MDJsonObject $i }); return , $l }
    return $V
}

function ConvertFrom-MDBigJson([string]$Texto) {
    Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
    $js = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $js.MaxJsonLength = [int]::MaxValue
    foreach ($i in $js.DeserializeObject($Texto)) { ConvertTo-MDJsonObject $i }
}

function Move-MDFileInto([string]$Novo, [string]$Destino) {
    # Troca o arquivo de uma vez: queda de energia ou disco cheio nunca deixa o destino pela metade.
    for ($i = 0; ; $i++) {
        try {
            if ([IO.File]::Exists($Destino)) { [IO.File]::Replace($Novo, $Destino, [NullString]::Value) } else { [IO.File]::Move($Novo, $Destino) }
            return
        } catch { if ($i -ge 10) { throw }; Start-Sleep -Milliseconds 150 }
    }
}

function Get-MDLockPath([string]$Nome) {
    # Em pasta que só administrador abre: usuário comum segurando o arquivo travaria a proteção.
    $p = Get-MDGuardFolder
    if (-not [IO.Directory]::Exists($p)) { [void][IO.Directory]::CreateDirectory($p); Protect-MDFolder $p -SoAdmin }
    return (Join-Path $p $Nome)
}

function Read-MDJournal {
    $path = Get-MDJournalPath
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    # Arquivo ocupado não é diário vazio: tenta de novo e, se não der, falha (senão a próxima gravação apagaria tudo).
    $text = $null
    for ($i = 0; $null -eq $text; $i++) {
        try { $text = [IO.File]::ReadAllText($path) } catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 150 }
    }
    if (-not $text.Trim()) { return @() }
    # O ConvertFrom-Json do Windows PowerShell recusa textos com mais de 2 MB (uns 4 mil bloqueios).
    if ($text.Length -gt 1900000 -and $PSVersionTable.PSVersion.Major -le 5) { return @(ConvertFrom-MDBigJson $text) }
    # ForEach-Object desembrulha o array (no PS 5.1 o ConvertFrom-Json emite o array como um só objeto)
    try { return @($text | ConvertFrom-Json -ErrorAction Stop | ForEach-Object { $_ }) }
    catch {
        # Diário estragado não pode parar a proteção: guarda uma cópia e começa outro.
        $copia = Join-Path (Get-MDDataPath) ('journal-ilegivel-{0:yyyyMMddHHmmss}.json' -f (Get-Date))
        try { Copy-Item -LiteralPath $path -Destination $copia -Force -ErrorAction Stop }
        catch { throw "Diário ilegível ($path) e sem cópia possível: $($_.Exception.Message)" }
        Write-MDLog "Diário ilegível: cópia em $copia e um novo foi começado."
        [IO.File]::WriteAllText($path, '[]', (New-Object Text.UTF8Encoding($false)))
        return @()
    }
}

function Write-MDJournal {
    param([object[]]$Entries)
    $path = Get-MDJournalPath
    $tmp  = "$path.tmp"
    # Bloqueios de IP desfeitos há mais de 30 dias saem do diário (num ataque longo o diário crescia sem fim).
    $corte = (Get-Date).AddDays(-30)
    $Entries = @($Entries | Where-Object {
        if ($_.Tipo -ne 'BloqueioIP' -or $_.Status -ne 'Desfeita' -or -not $_.DesfeitoEm) { return $true }
        $quando = [datetime]::MinValue
        if (-not [datetime]::TryParse([string]$_.DesfeitoEm, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$quando)) { return $true }
        return ($quando -ge $corte)
    })
    # Sempre -Compress em todo o projeto: sem ele, o PowerShell 3.0 falha com texto que termina em barra invertida (ex.: \MaisDetect\).
    $json = ConvertTo-Json -Compress -InputObject @($Entries) -Depth 8
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($true)))
    Move-MDFileInto $tmp $path
}

$script:MDLockDepth = 0
$script:MDLockStream = $null

function Invoke-MDJournalLocked {
    # Trava por arquivo (journal.lock) para a tarefa periódica, a tarefa por evento e o administrador
    # não gravarem o diário ao mesmo tempo. Reentrante dentro do mesmo processo.
    param([Parameter(Mandatory)][scriptblock]$Script)
    if ($script:MDLockDepth -eq 0) {
        $lockPath = Get-MDLockPath 'journal.lock'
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
    # O que é automático já entra nos Logs pelo alerta da regra; aqui entram as ações feitas à mão e na instalação.
    if (-not ([string]$Motivo).StartsWith('[auto]') -and $Tipo -notin 'ProcessoSuspenso', 'ItemInicializacao' -and -not ([string]$Motivo).StartsWith('Máquina bloqueada pelo painel')) { Write-MDRegistro -Tipo 'Ação' -Acao 'Fez' -Mensagem "$(Get-MDActionTitle $Tipo): $Alvo. $Motivo" -Usuario $entry.Usuario -Referencia $newId }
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
    # No log só quando a lista muda: repetir a cada rodada escondia o que importa.
    $chavePortas = { param($l) (@($l | Where-Object { $_ } | ForEach-Object { "$($_.Protocolo)/$($_.Porta)" } | Sort-Object -Unique) -join ',') }
    $antes = $null
    try { $antes = & $chavePortas (([IO.File]::ReadAllText((Join-Path (Get-MDDataPath) 'alertas-portas.json')) | ConvertFrom-Json).Portas) } catch { $antes = $null }
    $jaVistas = @{}
    foreach ($a in $alerts) {
        if ($antes -ceq (& $chavePortas $alerts)) { break }
        if ($jaVistas.ContainsKey("$($a.Protocolo)/$($a.Porta)")) { continue }
        $jaVistas["$($a.Protocolo)/$($a.Porta)"] = $true
        Write-MDLog "AVISO porta exposta: $($a.Protocolo)/$($a.Porta) ($($a.Servico), risco $($a.Risco)) processo $($a.Processo) - $($a.Motivo)"
    }
    $out = [pscustomobject]@{ GeradoEm = (Get-Date).ToString('o'); ClientId = $Policy.ClientId; Maquina = $env:COMPUTERNAME; Portas = $alerts }
    $out | ConvertTo-Json -Compress -Depth 5 | Set-Content -LiteralPath (Join-Path (Get-MDDataPath) 'alertas-portas.json') -Encoding UTF8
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
        # Limite: num ataque grande são dezenas de milhares de eventos (ler tudo pesava o serviço de log).
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $start } -MaxEvents 20000 -ErrorAction Stop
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
        [switch]$IgnorarAllowlist,  # só para ransomware vindo da rede: o computador infectado costuma estar na rede liberada
        [switch]$Adiar              # Sentinela: só registra; as regras são atualizadas juntas a cada 10 s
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
            # Uma regra por IP derrubava o firewall num ataque grande: o IP entra numa das regras agrupadas.
            $e = Add-MDJournalEntry -Tipo 'BloqueioIP' -Alvo $Ip -ClientId $Policy.ClientId -Motivo $Motivo -ExpiraEm $expires `
                -Desfazer @{ RegraFirewall = ''; Ip = $Ip; Agrupada = $true }
            if ($Adiar) { $script:MDSyncPendente = $true } else { Sync-MDIpBlockRules | Out-Null }
            $e
        }
    }
}

# ---------------------------------------------------------------------------
# Bloqueios de IP agrupados: poucas regras de firewall (até 500 IPs cada) em vez de uma regra por IP.
# Regra por IP, num ataque com centenas de IPs, deixava o firewall do Windows e o log de eventos em 100% de CPU
# (cada regra nova faz o Windows recompilar todos os filtros). As regras só são reescritas quando a lista muda.
# ---------------------------------------------------------------------------

function Get-MDIpRuleStatePath { Join-Path (Get-MDDataPath) 'regras-ip.json' }

function Sync-MDIpBlockRules {
    <#
        Deixa as regras "MaisDetect-BloqueioIPs-N" iguais aos bloqueios de IP ativos do diário.
        Converte bloqueios antigos (uma regra por IP) para o modelo agrupado. Não faz nada se nada mudou,
        a menos que -Conferir (confere se as regras ainda existem). Devolve quantas regras mexeu.
    #>
    [CmdletBinding()]
    param([switch]$Conferir)
    if ($script:MDSyncAdiar -gt 0) { $script:MDSyncPendente = $true; return 0 }
    $script:MDSyncPendente = $false
    $script:MDSyncUltimo = Get-Date
    $script:MDSyncMexidas = 0
    # Trava do diário: a Sentinela e a tarefa periódica não reescrevem as regras ao mesmo tempo.
    Invoke-MDJournalLocked {

    # 1) Bloqueios antigos (regra própria): passam para o grupo; a regra antiga sai depois do grupo pronto.
    $antigas = New-Object System.Collections.Generic.List[string]
    Invoke-MDJournalLocked {
        $all = @(Read-MDJournal)
        $mudou = $false
        foreach ($e in $all) {
            if ($e.Tipo -ne 'BloqueioIP' -or $e.Status -ne 'Ativa' -or -not $e.Desfazer) { continue }
            $agr = ($e.Desfazer.PSObject.Properties.Name -contains 'Agrupada') -and [bool]$e.Desfazer.Agrupada
            if ($agr) { continue }
            if ($e.Desfazer.RegraFirewall) { $antigas.Add([string]$e.Desfazer.RegraFirewall) }
            $ipAnt = [string]$e.Desfazer.Ip
            $novoDesfazer = New-Object PSObject
            $novoDesfazer | Add-Member -NotePropertyName RegraFirewall -NotePropertyValue ''
            $novoDesfazer | Add-Member -NotePropertyName Ip -NotePropertyValue $ipAnt
            $novoDesfazer | Add-Member -NotePropertyName Agrupada -NotePropertyValue $true
            $e.Desfazer = $novoDesfazer
            $mudou = $true
        }
        if ($mudou) { Write-MDJournal $all }
    }

    # 2) IPs ativos, em blocos fixos (ordenados: o mesmo IP fica no mesmo bloco enquanto a lista não muda muito).
    $ips = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' } | ForEach-Object { [string]$_.Desfazer.Ip } |
        Where-Object { $_ } | Sort-Object -Unique)
    $pausado = $false
    try { $pausado = Test-MDPaused (Import-MDPolicy) } catch { }
    $habilitada = 'True'
    if ($pausado) { $habilitada = 'False' }

    $estado = @{}
    $arq = Get-MDIpRuleStatePath
    if (Test-Path -LiteralPath $arq) {
        try { $j = Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($p in $j.PSObject.Properties) { $estado[$p.Name] = [string]$p.Value } } catch { $estado = @{} }
    }
    $novo = @{}
    $tam = $script:MDIpRuleChunk
    $n = 0
    for ($i = 0; $i -lt $ips.Count; $i += $tam) {
        $n++
        $fim = [math]::Min($i + $tam, $ips.Count) - 1
        $bloco = [string[]]$ips[$i..$fim]
        $nome = "$($script:MDIpRulePrefix)$n"
        $assinatura = ($bloco -join ',') + "|$habilitada"
        $existe = $true
        if ($Conferir -or -not $estado.ContainsKey($nome)) { $existe = [bool](Get-NetFirewallRule -Name $nome -ErrorAction SilentlyContinue) }
        try {
            if (-not $existe) {
                New-NetFirewallRule -Name $nome -DisplayName "Mais Detect: bloqueio de IPs (força bruta) $n" -Group $script:MDRuleGroup `
                    -Description 'Bloqueios de IP do Mais Detect. Cada IP tem prazo e pode ser desbloqueado no painel.' `
                    -Direction Inbound -Action Block -RemoteAddress $bloco -Profile Any -Enabled $habilitada -ErrorAction Stop | Out-Null
                $script:MDSyncMexidas++
            } elseif ($estado[$nome] -ne $assinatura) {
                Set-NetFirewallRule -Name $nome -RemoteAddress $bloco -Enabled $habilitada -ErrorAction Stop
                $script:MDSyncMexidas++
            }
            $novo[$nome] = $assinatura
        } catch {
            Write-MDLog "Bloqueio de IPs: falha na regra ${nome}: $($_.Exception.Message)"
            # Mantém a regra que já existia (não apaga por causa de uma falha) e tenta de novo na próxima vez.
            if ($estado.ContainsKey($nome)) { $novo[$nome] = 'erro' }
        }
    }
    # Blocos que sobraram (a lista diminuiu) e regras órfãs com numeração seguinte.
    foreach ($k in @($estado.Keys)) {
        if (-not $novo.ContainsKey($k)) { Remove-NetFirewallRule -Name $k -ErrorAction SilentlyContinue; $script:MDSyncMexidas++ }
    }
    if ($Conferir) {
        for ($k = $n + 1; $k -le $n + 50; $k++) {
            $nomeK = "$($script:MDIpRulePrefix)$k"
            if ($estado.ContainsKey($nomeK)) { continue }
            if (-not (Get-NetFirewallRule -Name $nomeK -ErrorAction SilentlyContinue)) { break }
            Remove-NetFirewallRule -Name $nomeK -ErrorAction SilentlyContinue; $script:MDSyncMexidas++
        }
    }
    $o = New-Object PSObject
    foreach ($k in @($novo.Keys | Sort-Object)) { $o | Add-Member -NotePropertyName $k -NotePropertyValue $novo[$k] }
    try { $o | ConvertTo-Json -Depth 3 -Compress | Set-Content -LiteralPath $arq -Encoding UTF8 } catch { }

    # 3) Regras antigas (uma por IP) já cobertas pelo grupo.
    foreach ($r in $antigas) { Remove-NetFirewallRule -Name $r -ErrorAction SilentlyContinue }
    if ($antigas.Count -gt 0) { Write-MDLog "Bloqueio de IPs: $($antigas.Count) regras antigas (uma por IP) juntadas em $n regra(s)." }
    }
    return $script:MDSyncMexidas
}

function Invoke-MDIpBlockBatch {
    # Roda um bloco de código adiando a atualização das regras de IP para o fim (uma vez só).
    param([Parameter(Mandatory)][scriptblock]$Script)
    $script:MDSyncAdiar++
    try { & $Script }
    finally {
        $script:MDSyncAdiar--
        if ($script:MDSyncAdiar -le 0) {
            $script:MDSyncAdiar = 0
            if ($script:MDSyncPendente) { Sync-MDIpBlockRules | Out-Null }
        }
    }
}

function Remove-MDIpBlockEntry {
    # Desfaz vários bloqueios de IP com uma gravação só do diário e uma atualização só do firewall.
    param([string[]]$Ids)
    if (-not $Ids -or $Ids.Count -eq 0) { return 0 }
    $alvo = @{}
    foreach ($i in $Ids) { $alvo[$i] = $true }
    $soltas = New-Object System.Collections.Generic.List[string]
    $cont = @{ N = 0 }   # o bloco abaixo roda em outro escopo: contador por referência
    Invoke-MDJournalLocked {
        $all = @(Read-MDJournal)
        $agora = (Get-Date).ToString('o')
        foreach ($e in $all) {
            if (-not $alvo.ContainsKey([string]$e.Id) -or $e.Status -ne 'Ativa' -or $e.Tipo -ne 'BloqueioIP') { continue }
            $agr = $e.Desfazer -and ($e.Desfazer.PSObject.Properties.Name -contains 'Agrupada') -and [bool]$e.Desfazer.Agrupada
            if (-not $agr -and $e.Desfazer.RegraFirewall) { $soltas.Add([string]$e.Desfazer.RegraFirewall) }
            $e.Status = 'Desfeita'; $e.DesfeitoEm = $agora
            $cont.N++
        }
        if ($cont.N -gt 0) { Write-MDJournal $all }
    }
    foreach ($r in $soltas) { Remove-NetFirewallRule -Name $r -ErrorAction SilentlyContinue }
    if ($cont.N -gt 0) { Sync-MDIpBlockRules | Out-Null }
    return $cont.N
}

function Limit-MDFile([string]$Arquivo) {
    # Passou de 5 MB: guarda como .1 (no lugar do .1 anterior) e começa outro.
    try {
        $fi = New-Object IO.FileInfo($Arquivo)
        if ($fi.Exists -and $fi.Length -gt 5MB) { Move-Item -LiteralPath $Arquivo -Destination "$Arquivo.1" -Force -ErrorAction Stop }
    } catch { }
}

function Write-MDLog {
    param([string]$Mensagem)
    $line = "{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $Mensagem
    # Nunca lança erro: log ocupado ou disco cheio não pode parar a instalação nem a proteção.
    for ($i = 0; $i -lt 5; $i++) {
        try {
            $arqLog = Join-Path (Get-MDDataPath) 'auto.log'
            Limit-MDFile $arqLog
            Add-Content -LiteralPath $arqLog -Value $line -Encoding UTF8 -ErrorAction Stop
            break
        } catch { Start-Sleep -Milliseconds 100 }
    }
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
    # A Sentinela já lê as falhas em tempo real: reler o log inteiro a cada rodada só pesa (num ataque são milhares de eventos).
    if ($Automatico) {
        $sen = $null
        try { $sen = Get-MDSentinelStatus } catch { }
        if ($sen -and $sen.Rodando) { Write-Verbose 'Sentinela rodando: rodada periódica de força bruta dispensada.'; return }
    }
    # Sem ninguém para confirmar, valem os estágios da aba Regras (21 força bruta, 22 listas).
    $r21 = $true; $r22 = $true
    if ($Automatico) { $r21 = (Get-MDRuleStage -Id 21 -Policy $Policy) -eq 'Ativado'; $r22 = (Get-MDRuleStage -Id 22 -Policy $Policy) -eq 'Ativado' }
    if (-not $r21 -and -not $r22) { return }
    $rajadaN = [int]$bf.RajadaFalhas
    $rajadaS = [double]$bf.RajadaSegundos
    $minimo  = [int]$bf.LimiteFalhas
    # Sem a Sentinela, a rodada também confere as listas: IP listado é bloqueado com uma falha só.
    $indice = $null
    try { $indice = Import-MDThreatIndex -Policy $Policy } catch { }
    if ($indice -and @($indice.Listas).Count -gt 0) { $minimo = 1 }
    $naLista = @{}
    if ($rajadaN -gt 0 -and $rajadaN -lt $minimo) { $minimo = $rajadaN }
    # Suspeito = passou do limite na janela OU teve rajada (ex.: 2 falhas em 3 s).
    $suspects = @(Get-MDFailedLogon -JanelaMinutos $bf.JanelaMinutos -Minimo $minimo -RajadaSegundos $rajadaS | Where-Object {
        $li = Find-MDThreatList -Indice $indice -Ip $_.Ip
        if ($li -and -not $r22) { $li = $null }
        if ($li) { $naLista[$_.Ip] = $li }
        $li -or ($r21 -and ($_.Falhas -ge [int]$bf.LimiteFalhas -or ($rajadaN -gt 0 -and $_.MaxEmRajada -ge $rajadaN)))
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

    Invoke-MDIpBlockBatch {
    foreach ($s in $suspects) {
        if (Test-MDAllowlisted -IpAddress $s.Ip -Allowlist $Policy.Allowlist) {
            Write-Warning "IP $($s.Ip) teve $($s.Falhas) falhas mas está na allowlist. Ignorado."
            continue
        }
        if ($Automatico -and $max -gt 0 -and $count -ge $max) {
            Write-MDLog "Limite de $max bloqueios por rodada atingido; restantes ficam para a próxima execução."
            break
        }
        if ($naLista.ContainsKey($s.Ip)) {
            $motivo = "IP na lista '$($naLista[$s.Ip])', com $($s.Falhas) falha(s) de login (usuários: $($s.Usuarios))"
        } elseif ($rajadaN -gt 0 -and $s.MaxEmRajada -ge $rajadaN) {
            $motivo = "$($s.MaxEmRajada) falhas de login em $rajadaS s ($($s.Falhas) em $($bf.JanelaMinutos) min; usuários: $($s.Usuarios))"
        } else {
            $motivo = "$($s.Falhas) falhas de login em $($bf.JanelaMinutos) min (usuários: $($s.Usuarios))"
        }
        if ($Automatico) {
            $a = Block-MDRemoteIP -Ip $s.Ip -Motivo "[auto] $motivo" -Policy $Policy -Confirm:$false
            if ($a) {
                $count++
                $reg = 21
                if ($naLista.ContainsKey($s.Ip)) { $reg = 22 }
                Write-MDAlert -Tipo 'ForcaBruta' -Regra $reg -Origem $s.Ip -Acao 'Bloqueou' -Gravidade 'Alerta' -Mensagem "IP $($s.Ip) bloqueado: $motivo" -Referencia $a.Id | Out-Null
                $a
            }
        } else {
            Block-MDRemoteIP -Ip $s.Ip -Motivo $motivo -Policy $Policy
        }
    }
    }
    if (-not $suspects) { Write-Verbose 'Nenhum IP acima do limite.' }
}

function Copy-MDModule([string]$Destino) {
    # Copia o módulo para ProgramData, de onde as tarefas rodam.
    $origem = [string]$ExecutionContext.SessionState.Module.ModuleBase   # e não $PSScriptRoot (pode vir vazio no PS 5.1)
    if (-not $origem) { $origem = Split-Path -Parent ([string]$ExecutionContext.SessionState.Module.Path) }
    $pares = @()
    foreach ($a in 'MaisDetect.Protect.psd1', 'MaisDetect.Protect.psm1') { $pares += , @((Join-Path $origem $a), (Join-Path $Destino $a)) }
    Save-MDGuardFile -Grupo 'modulo' -Arquivos $pares
    if ($origem.TrimEnd('\') -eq $Destino.TrimEnd('\')) { return }
    foreach ($a in 'MaisDetect.Protect.psd1', 'MaisDetect.Protect.psm1') {
        Copy-Item -LiteralPath (Join-Path $origem $a) -Destination (Join-Path $Destino $a) -Force -ErrorAction Stop
    }
}

function Invoke-MDPeriodicTask {
    <#
    .SYNOPSIS
        Rodada da tarefa periódica. Os vigias vêm primeiro e cada passo é independente: a falha de um não impede os outros.
    #>
    [CmdletBinding()]
    param()
    $passos = @(
        @('vigia da Sentinela', { Invoke-MDSentinelWatchdog }), @('autoproteção', { Invoke-MDSelfGuard }), @('vigia do painel', { Invoke-MDPanelWatchdog -Insistir }),
        @('força bruta', { Invoke-MDBruteForceProtection -Automatico }), @('bloqueios vencidos', { Remove-MDExpiredBlock -Confirm:$false }),
        @('regras de IP', { Sync-MDIpBlockRules -Conferir }), @('portas expostas', { Invoke-MDPortWatch }),
        @('listas de atacantes', { Update-MDThreatList -Confirm:$false }), @('arquivos cifrados', { Invoke-MDEncryptedFileScan })
    )
    foreach ($p in $passos) {
        try { & $p[1] | Out-Null } catch { Write-MDLog "Tarefa periódica, $($p[0]): $($_.Exception.Message)" }
    }
}

function Get-MDPeriodicArgs {
    # Linha de comando da tarefa periódica.
    $moduleDir = Join-Path (Get-MDDataPath) 'modulo\MaisDetect.Protect'
    $cmd = "Import-Module '$moduleDir\MaisDetect.Protect.psd1'; Invoke-MDPeriodicTask"
    return "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$cmd`""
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
    # Se a auditoria não puder ser ligada (ex.: bloqueada por GPO), segue a instalação e avisa:
    # a Sentinela ainda pega RDP (140), SMB, SSH e SQL Server.
    try { Set-MDHardening -Reforco AuditoriaFalhaLogon -Policy $Policy -ErrorAction Stop }
    catch {
        Write-Warning "Auditoria de falhas de logon não foi ligada: $($_.Exception.Message)"
        try { Write-MDAlert -Tipo 'Auditoria' -Gravidade 'Alerta' -Mensagem "Não foi possível ligar a auditoria de falhas de logon (4625): $($_.Exception.Message)" } catch { }
    }

    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Criar tarefa agendada '$taskPath$taskName' (SYSTEM, a cada $IntervaloMinutos min) que bloqueia força bruta sem perguntar")) {
        if (-not (Test-Path -LiteralPath $moduleDir)) { New-Item -ItemType Directory -Path $moduleDir -Force | Out-Null }
        Copy-MDModule $moduleDir

        # Agendador do Windows; se ele não aceitar, os caminhos de reserva (ver Register-MDTask).
        Register-MDTask -Nome $taskName -Argumentos (Get-MDPeriodicArgs) -Minutos $IntervaloMinutos -LimiteMinutos 10 `
            -Descricao "Mais Detect - cliente $($Policy.ClientId)" | Out-Null

        # O registro serve só para desfazer (a remoção também acha a tarefa pelo nome): se falhar, a tarefa continua valendo.
        try {
            Add-MDJournalEntry -Tipo 'TarefaAgendada' -Alvo "$taskPath$taskName" -ClientId $Policy.ClientId `
                -Motivo "Modo automático de força bruta a cada $IntervaloMinutos min" `
                -Desfazer @{ TaskName = $taskName; TaskPath = $taskPath; PastaModulo = $moduleDir }
        } catch { Write-MDLog "Diário: a tarefa '$taskName' não foi registrada: $($_.Exception.Message)" }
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
    Remove-MDExpiredQuarantine
    # Isolamento pedido pelo SOC: segunda garantia de que a máquina volta à rede no prazo.
    $iso = Get-MDSocIsolation
    if ($iso -and (Get-Date) -ge $iso.Ate) { try { Restore-MDSocNetwork -Motivo 'o prazo acabou' } catch { Write-MDLog "SOC: volta à rede: $($_.Exception.Message)" } }
    $now = Get-Date
    $ids = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' -and $_.ExpiraEm -and ([datetime]$_.ExpiraEm) -le $now } | ForEach-Object { [string]$_.Id })
    if ($ids.Count -eq 0) { return }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Desfazer $($ids.Count) bloqueio(s) de IP vencido(s)")) {
        $n = Remove-MDIpBlockEntry -Ids $ids
        if ($n -gt 0) {
            Write-MDLog "$n bloqueio(s) de IP venceram e foram desfeitos."
            Write-MDRegistro -Tipo 'Ação' -Acao 'Desfez' -Mensagem "$n bloqueio(s) de IP chegaram ao fim do prazo e foram retirados."
        }
    }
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

# Comandos que nem todo Windows tem (Server 2012/2012 R2 não tem Get-LocalUser; sem o recurso SMB/BitLocker etc.).
function Test-MDCommand([string]$Nome) { return [bool](Get-Command -Name $Nome -ErrorAction SilentlyContinue) }

function Get-MDSmb1Enabled {
    if (Test-MDCommand 'Get-SmbServerConfiguration') {
        try { return [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { }
    }
    # Plano B (registro): sem o valor, o SMBv1 do servidor vem ligado nas versões antigas.
    $v = $null
    try { $v = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1' -ErrorAction Stop).SMB1 } catch { }
    if ($null -eq $v) { return $true }
    return ([int]$v -ne 0)
}

function Set-MDSmb1Enabled([bool]$Ligado) {
    if (Test-MDCommand 'Set-SmbServerConfiguration') {
        Set-SmbServerConfiguration -EnableSMB1Protocol $Ligado -Force -Confirm:$false -ErrorAction Stop
        return
    }
    $valor = 0
    if ($Ligado) { $valor = 1 }
    Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1' -Value $valor -Type DWord -ErrorAction Stop
}

function Get-MDGuestAccount {
    # Conta Convidado (RID 501): Get-LocalUser quando existe; senão WMI (Server 2012/2012 R2).
    if (Test-MDCommand 'Get-LocalUser') {
        $g = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -like '*-501' }) | Select-Object -First 1
        if ($g) { return [pscustomobject]@{ Name = [string]$g.Name; Enabled = [bool]$g.Enabled; Sid = [string]$g.SID.Value } }
        return $null
    }
    $w = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -OperationTimeoutSec 30 -ErrorAction SilentlyContinue | Where-Object { $_.SID -like '*-501' }) | Select-Object -First 1
    if ($w) { return [pscustomobject]@{ Name = [string]$w.Name; Enabled = (-not [bool]$w.Disabled); Sid = [string]$w.SID } }
    return $null
}

function Set-MDGuestEnabled([string]$Sid, [bool]$Ligado) {
    if (Test-MDCommand 'Disable-LocalUser') {
        if ($Ligado) { Enable-LocalUser -SID $Sid -ErrorAction Stop } else { Disable-LocalUser -SID $Sid -ErrorAction Stop }
        return
    }
    $nome = (New-Object Security.Principal.SecurityIdentifier($Sid)).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $u = [ADSI]"WinNT://$env:COMPUTERNAME/$nome,user"
    $flags = [int]$u.UserFlags.Value
    if ($Ligado) { $flags = $flags -band (-bnot 2) } else { $flags = $flags -bor 2 }   # 2 = ADS_UF_ACCOUNTDISABLE
    $u.UserFlags.Value = $flags
    $u.SetInfo()
}

$script:MDHardening = [ordered]@{
    'SMBv1Desligado' = @{
        Titulo    = 'Desligar SMBv1 (servidor)'
        Descricao = 'SMBv1 é explorado por ransomware (WannaCry/EternalBlue).'
        Testar    = { -not (Get-MDSmb1Enabled) }
        Atual     = { "EnableSMB1Protocol=$(Get-MDSmb1Enabled)" }
        Aplicar   = {
            $prev = Get-MDSmb1Enabled
            Set-MDSmb1Enabled $false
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
        Aplicar   = { Enable-MDAuditSubcategory -Guid $script:MDLogonAuditGuid -Bits 2 }
    }
    'AuditoriaCriacaoProcesso' = @{
        Titulo    = 'Auditar criação de processos (evento 4688)'
        Descricao = 'Permite ver quem tentou apagar as cópias de sombra (vssadmin/wmic), sinal clássico de ransomware.'
        Testar    = { (Get-MDLogonAuditSetting -Guid $script:MDProcessAuditGuid) -band 1 }
        Atual     = { "SettingValue=$(Get-MDLogonAuditSetting -Guid $script:MDProcessAuditGuid) (0 nada, 1 sucesso, 2 falha, 3 ambos)" }
        Aplicar   = { Enable-MDAuditSubcategory -Guid $script:MDProcessAuditGuid -Bits 1 }
    }
    'AuditoriaTarefas' = @{
        Titulo    = 'Auditar criação de tarefas agendadas (evento 4698)'
        Descricao = 'Permite ver quando outra máquina cria uma tarefa aqui, um jeito comum de executar programas a distância.'
        Testar    = { (Get-MDLogonAuditSetting -Guid $script:MDTaskAuditGuid) -band 1 }
        Atual     = { "SettingValue=$(Get-MDLogonAuditSetting -Guid $script:MDTaskAuditGuid) (0 nada, 1 sucesso, 2 falha, 3 ambos)" }
        Aplicar   = { Enable-MDAuditSubcategory -Guid $script:MDTaskAuditGuid -Bits 1 }
    }
    'AuditoriaArquivos' = @{
        Titulo    = 'Auditar a leitura de chaves de cloud e SSH (evento 4663)'
        Descricao = 'Permite ver qual programa abriu as chaves guardadas nas pastas .oci, .aws, .azure e .ssh. Só essas pastas são vigiadas.'
        Testar    = { (Get-MDLogonAuditSetting -Guid $script:MDFileAuditGuid) -band 1 }
        Atual     = { "SettingValue=$(Get-MDLogonAuditSetting -Guid $script:MDFileAuditGuid) (0 nada, 1 sucesso, 2 falha, 3 ambos)" }
        Aplicar   = { Enable-MDAuditSubcategory -Guid $script:MDFileAuditGuid -Bits 1 }
    }
    'AuditoriaKerberos' = @{
        Titulo    = 'Auditar pedidos de senha de serviço no domínio (evento 4769)'
        Descricao = 'No controlador de domínio, permite ver quem pede muitos tíquetes de contas de serviço, sinal de roubo de senhas.'
        Testar    = { (-not (Test-MDDomainController)) -or ((Get-MDLogonAuditSetting -Guid $script:MDKerberosAuditGuid) -band 1) }
        Atual     = { if (Test-MDDomainController) { "SettingValue=$(Get-MDLogonAuditSetting -Guid $script:MDKerberosAuditGuid) (0 nada, 1 sucesso, 2 falha, 3 ambos)" } else { 'não se aplica: só vale em controlador de domínio' } }
        Aplicar   = { Enable-MDAuditSubcategory -Guid $script:MDKerberosAuditGuid -Bits 1 }
    }
    'AuditoriaDiretorio' = @{
        Titulo    = 'Auditar a cópia das senhas do domínio (evento 4662)'
        Descricao = 'No controlador de domínio, permite ver quem pede uma cópia do Active Directory, com as senhas.'
        Testar    = { (-not (Test-MDDomainController)) -or ((Get-MDLogonAuditSetting -Guid $script:MDDirectoryAuditGuid) -band 1) }
        Atual     = { if (Test-MDDomainController) { "SettingValue=$(Get-MDLogonAuditSetting -Guid $script:MDDirectoryAuditGuid) (0 nada, 1 sucesso, 2 falha, 3 ambos)" } else { 'não se aplica: só vale em controlador de domínio' } }
        Aplicar   = { Enable-MDAuditSubcategory -Guid $script:MDDirectoryAuditGuid -Bits 1 }
    }
    'ConvidadoDesligado' = @{
        Titulo    = 'Desabilitar a conta Convidado'
        Descricao = 'Conta Convidado ativa permite acesso sem senha.'
        Testar    = { $g = Get-MDGuestAccount; -not $g -or -not $g.Enabled }
        Atual     = { $g = Get-MDGuestAccount; if ($g) { "$($g.Name) Enabled=$($g.Enabled)" } else { 'sem conta' } }
        Aplicar   = {
            $g = Get-MDGuestAccount
            if (-not $g) { throw 'Conta Convidado não encontrada.' }
            $prev = [bool]$g.Enabled
            Set-MDGuestEnabled $g.Sid $false
            @{ Mecanismo = 'ContaLocal'; SID = $g.Sid; Habilitada = $prev }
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
# Só o Server 2012 (6.2) e mais antigos guardam a senha quando o valor não existe; do 2012 R2 em diante, ausente = desligado.
$script:MDWDigestAusenteOk = ([Environment]::OSVersion.Version -ge [version]'6.3')
$script:MDHardening['WDigestDesligado'] = New-MDRegistryHardening -Titulo 'Não guardar senhas em texto (WDigest)' `
    -Descricao 'Impede que ferramentas como Mimikatz leiam senhas da memória.' `
    -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name 'UseLogonCredential' -Desejado 0 -AusenteOk $script:MDWDigestAusenteOk

# Auditoria pela API do Windows (AuditQuerySystemPolicy/AuditSetSystemPolicy): usa só o GUID,
# funciona em qualquer idioma e não depende do auditpol.exe. O auditpol fica como plano B.
$script:MDAuditCs = @'
using System;
using System.Runtime.InteropServices;
namespace MaisDetect {
    public static class Auditoria {
        [StructLayout(LayoutKind.Sequential)]
        struct AUDIT_POLICY_INFORMATION { public Guid AuditSubCategoryGuid; public uint AuditingInformation; public Guid AuditCategoryGuid; }
        [StructLayout(LayoutKind.Sequential)]
        struct LUID { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)]
        struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attributes; }
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.U1)] static extern bool AuditQuerySystemPolicy(Guid[] guids, uint count, out IntPtr policy);
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.U1)] static extern bool AuditSetSystemPolicy([In] AUDIT_POLICY_INFORMATION[] policy, uint count);
        [DllImport("advapi32.dll")] static extern void AuditFree(IntPtr buffer);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValue(string system, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, uint len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        static void Privilegio() {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0028, out token)) return;   // ADJUST_PRIVILEGES | QUERY
            try {
                LUID luid;
                if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out luid)) return;
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.Count = 1; tp.Luid = luid; tp.Attributes = 2;   // SE_PRIVILEGE_ENABLED
                AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            } finally { CloseHandle(token); }
        }

        public static int Ler(Guid sub) {
            Privilegio();
            IntPtr buf;
            if (!AuditQuerySystemPolicy(new Guid[] { sub }, 1, out buf)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try {
                AUDIT_POLICY_INFORMATION info = (AUDIT_POLICY_INFORMATION)Marshal.PtrToStructure(buf, typeof(AUDIT_POLICY_INFORMATION));
                return (int)(info.AuditingInformation & 3);
            } finally { AuditFree(buf); }
        }

        // bits: 1 sucesso, 2 falha. Mantém o que já estava ligado.
        public static void Ligar(Guid sub, int bits) { Gravar(sub, (Ler(sub) | bits) & 3); }

        // Tira só os bits pedidos.
        public static void Desligar(Guid sub, int bits) { Gravar(sub, Ler(sub) & ~bits & 3); }

        static void Gravar(Guid sub, int valor) {
            AUDIT_POLICY_INFORMATION info = new AUDIT_POLICY_INFORMATION();
            info.AuditSubCategoryGuid = sub;
            info.AuditingInformation = valor == 0 ? 4u : (uint)valor;   // para o Windows, 0 é "não mexer" e 4 é "nada"
            info.AuditCategoryGuid = Guid.Empty;
            if (!AuditSetSystemPolicy(new AUDIT_POLICY_INFORMATION[] { info }, 1)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
    }
}
'@

function Initialize-MDAuditApi {
    if ('MaisDetect.Auditoria' -as [type]) { return }
    if (-not (Import-MDNative)) { throw 'Componente nativo indisponível.' }
}

function Set-MDAuditSubcategory {
    # Liga sucesso (1) e/ou falha (2) numa subcategoria de auditoria, sem desligar o que já estava ligado.
    param([Parameter(Mandatory)][string]$Guid, [ValidateRange(1, 3)][int]$Bits)
    $erros = New-Object System.Collections.Generic.List[string]
    try {
        Initialize-MDAuditApi
        [MaisDetect.Auditoria]::Ligar([guid]$Guid, $Bits)
        if (((Get-MDLogonAuditSetting -Guid $Guid) -band $Bits) -eq $Bits) { return }
        $erros.Add('API: a configuração não ficou gravada')
    } catch { $erros.Add("API: $($_.Exception.Message)") }
    # Plano B: auditpol pelo GUID, com aspas montadas pelo cmd (as chaves {} passam sem mudança).
    $argAud = '/set /subcategory:"{0}"' -f $Guid
    if ($Bits -band 1) { $argAud += ' /success:enable' }
    if ($Bits -band 2) { $argAud += ' /failure:enable' }
    $saida = (& cmd.exe /d /c "auditpol.exe $argAud 2>&1") -join ' '
    if ($LASTEXITCODE -eq 0) { return }
    $erros.Add("auditpol ($LASTEXITCODE): $saida")
    throw ("Não foi possível ligar a auditoria {0}. {1}" -f $Guid, ($erros -join ' | '))
}

function Enable-MDAuditSubcategory {
    # Liga a auditoria e devolve como desfazer: só esta subcategoria volta ao que era.
    param([Parameter(Mandatory)][string]$Guid, [Parameter(Mandatory)][int]$Bits)
    $antes = [int](Get-MDLogonAuditSetting -Guid $Guid)
    # Nome único: o auditpol do Server 2025 recusa gravar por cima, e duas auditorias no mesmo segundo dividiam a mesma cópia.
    $backup = Join-Path (Get-MDDataPath) ("auditpol-backup-{0:yyyyMMddHHmmss}-{1}.csv" -f (Get-Date), (New-MDId))
    & auditpol.exe /backup "/file:$backup" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol /backup falhou ($LASTEXITCODE)" }
    Set-MDAuditSubcategory -Guid $Guid -Bits $Bits
    return @{ Mecanismo = 'Auditoria'; Backup = $backup; Guid = $Guid; Antes = $antes; Bits = $Bits }
}

function Undo-MDAuditSubcategory([object]$Desfazer) {
    if (Get-MDField $Desfazer 'Guid') {
        $tirar = [int]$Desfazer.Bits -band (-bnot [int]$Desfazer.Antes)
        if ($tirar -eq 0) { return }
        try { Initialize-MDAuditApi; [MaisDetect.Auditoria]::Desligar([guid][string]$Desfazer.Guid, $tirar); return }
        catch { Write-MDLog "Auditoria: não desliguei pela API, voltando a cópia inteira: $($_.Exception.Message)" }
    }
    # Ações antigas só têm a cópia da política inteira.
    & auditpol.exe /restore "/file:$($Desfazer.Backup)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol /restore falhou ($LASTEXITCODE)" }
}

function Get-MDLogonAuditSetting {
    # Lê pelo GUID e pelo último campo numérico ("Setting Value") do backup do auditpol,
    # sem depender do cabeçalho, que muda com o idioma do Windows. Retorna 0..3 (0 nada, 1 sucesso, 2 falha, 3 ambos).
    param([string]$Guid = $script:MDLogonAuditGuid)
    try { Initialize-MDAuditApi; return [MaisDetect.Auditoria]::Ler([guid]$Guid) } catch { Write-Verbose "Auditoria pela API falhou: $($_.Exception.Message)" }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("md-audit-{0}.csv" -f (New-MDId))
    try {
        & auditpol.exe /backup "/file:$tmp" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol /backup falhou ($LASTEXITCODE)" }
        # Não usa os nomes das colunas: no Windows em outro idioma o cabeçalho vem traduzido.
        # Procura a linha que tem o GUID e pega o último campo numérico (Setting Value).
        $alvo = $Guid.Trim('{', '}')
        foreach ($linha in @(Get-Content -LiteralPath $tmp)) {
            if ($linha -notmatch [regex]::Escape($alvo)) { continue }
            $campos = @($linha -split ',' | ForEach-Object { $_.Trim().Trim('"') })
            for ($i = $campos.Count - 1; $i -ge 0; $i--) {
                if ($campos[$i] -match '^\d+$') { return [int]$campos[$i] }
            }
        }
        return 0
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
        'BloqueioPorta' {
            Remove-NetFirewallRule -Name $u.RegraFirewall -ErrorAction SilentlyContinue
        }
        'BloqueioIP' {
            # Agrupado: o IP sai da regra quando o diário já marca "Desfeita" (Sync no fim do Undo-MDAction).
            $agr = ($u.PSObject.Properties.Name -contains 'Agrupada') -and [bool]$u.Agrupada
            if ($agr) { $script:MDSyncPendente = $true }
            elseif ($u.RegraFirewall) { Remove-NetFirewallRule -Name $u.RegraFirewall -ErrorAction SilentlyContinue }
        }
        'Reforco' {
            switch ($u.Mecanismo) {
                'Registro' {
                    if ($u.Existia) { Set-MDRegistryValue $u.Caminho $u.Nome ([int]$u.ValorAnterior) }
                    else { Remove-ItemProperty -LiteralPath $u.Caminho -Name $u.Nome -ErrorAction SilentlyContinue }
                }
                'SMB1' { Set-MDSmb1Enabled ([bool]$u.ValorAnterior) }
                'FirewallPerfis' {
                    foreach ($p in @($u.Perfis)) { Set-NetFirewallProfile -Profile $p.Perfil -Enabled $p.Ligado }
                }
                'ContaLocal' { if ($u.Habilitada) { Set-MDGuestEnabled ([string]$u.SID) $true } }
                'Auditoria'  { Undo-MDAuditSubcategory $u }
                default { throw "Mecanismo de desfazer desconhecido: $($u.Mecanismo)" }
            }
        }
        'TarefaAgendada' {
            # Parar antes: tirar o registro não encerra uma instância em execução (ex.: o vigia de ransomware).
            Stop-MDTask ([string]$u.TaskName)
            Unregister-MDTask ([string]$u.TaskName)
        }
        'ListaAmeaca' {
            foreach ($r in @($u.RegrasFirewall)) { if ($r) { Remove-NetFirewallRule -Name $r -ErrorAction SilentlyContinue } }
        }
        'IsolamentoSoc' { Remove-MDSocIsolation }
        { $_ -in 'IsolamentoRansomware', 'BloqueioMineracao' } {
            foreach ($r in @($u.RegrasFirewall)) { if ($r) { Remove-NetFirewallRule -Name $r -ErrorAction SilentlyContinue } }
        }
        'Canario' {
            foreach ($f in @($u.Arquivos)) { if ($f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } }
            Remove-Item -LiteralPath (Join-Path (Get-MDDataPath) 'canarios.json') -Force -ErrorAction SilentlyContinue
        }
        'Quarentena' { Restore-MDQuarantine -Dados $u }
        'ItemInicializacao' { Restore-MDStartItem $u }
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
                     else { Get-MDAction -ClientId $ClientId -Status Ativa | Where-Object { $_.Tipo -ne 'Quarentena' } })   # programa malicioso só volta um a um, por -Id
        if (-not $targets) { Write-Warning 'Nenhuma ação ativa encontrada.'; return }

        # Desfaz do mais recente para o mais antigo. Regras de IP agrupadas: atualizadas uma vez, no fim.
        $pergunta = $PSCmdlet   # dentro do bloco, $PSCmdlet seria o de Invoke-MDIpBlockBatch e não pediria confirmação
        Invoke-MDIpBlockBatch {
        foreach ($t in @($targets | Sort-Object CriadoEm -Descending)) {
            if ($pergunta.ShouldProcess($env:COMPUTERNAME, "Desfazer $($t.Tipo) '$($t.Alvo)' (ação $($t.Id), cliente $($t.ClientId))")) {
                Invoke-MDUndoEntry -Entry $t
                Invoke-MDJournalLocked {
                    $all = @(Read-MDJournal)
                    foreach ($e in $all) {
                        if ($e.Id -eq $t.Id) { $e.Status = 'Desfeita'; $e.DesfeitoEm = (Get-Date).ToString('o') }
                    }
                    Write-MDJournal $all
                }
                Write-MDRegistro -Tipo 'Ação' -Acao 'Desfez' -Mensagem "$(Get-MDActionTitle $t.Tipo) desfeito: $($t.Alvo)." -Usuario "$env:USERDOMAIN\$env:USERNAME" -Referencia $t.Id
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
    $report | ConvertTo-Json -Compress -Depth 8 | Set-Content -LiteralPath $Path -Encoding UTF8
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
        [string]$Referencia,
        [int]$Regra = 0,          # número da regra (aba Regras)
        [string]$Acao = 'Avisou', # o que foi feito, para a tela Logs
        [string]$Origem = '', [string]$Usuario = '', [string]$Alvo = ''
    )
    $Mensagem = Hide-MDSecret $Mensagem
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
        Regra      = $Regra
        Acao       = $Acao
        Origem     = $Origem
    }
    Write-MDRegistro -Id $novoId -Quando $agora -Tipo (Get-MDRegistroTipo $Tipo) -Gravidade $Gravidade -Regra $Regra -Acao $Acao -Mensagem $Mensagem -Origem $Origem -Usuario $Usuario -Referencia $Referencia -Alvo $Alvo
    $linha = $alerta | ConvertTo-Json -Compress -Depth 4
    $arq = Join-Path (Get-MDDataPath) 'protect-alertas.jsonl'
    try { Invoke-MDJournalLocked { Limit-MDFile $arq; Add-Content -LiteralPath $arq -Value $linha -Encoding UTF8 -ErrorAction Stop } }
    catch { Write-MDLog "Alerta não gravado no arquivo: $($_.Exception.Message)" }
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
    foreach ($l in @(Get-Content -LiteralPath $arq -Tail 3000 -Encoding UTF8)) {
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
# Spamhaus DROP (IPv4 e IPv6): de uso livre, inclusive comercial, com crédito à Spamhaus e
# sem usar o nome Spamhaus em material de venda. Baixar no máximo 1 vez por dia.
# ---------------------------------------------------------------------------

# Credito: aviso de origem. SoEntrada: não bloqueia a saída (a lista tem faixas grandes de provedores, onde também há sites comuns).
$script:MDThreatSources = @{
    'spamhaus-drop-v4' = @{ Url = 'https://www.spamhaus.org/drop/drop_v4.json'; Formato = 'ndjson'; SoEntrada = $false; Horas = 24; Credito = 'The Spamhaus Project - DROP (https://www.spamhaus.org/drop/)' }
    'spamhaus-drop-v6' = @{ Url = 'https://www.spamhaus.org/drop/drop_v6.json'; Formato = 'ndjson'; SoEntrada = $false; Horas = 24; Credito = 'The Spamhaus Project - DROPv6 (https://www.spamhaus.org/drop/)' }
    'atacantes-mais-dados' = @{ Url = 'https://raw.githubusercontent.com/ricardogomes1/Atacantes---Simples/main/Atacantes'; Formato = 'texto'; SoEntrada = $true; Horas = 6; Credito = 'Mais Dados' }
    'abuseipdb' = @{ Url = 'https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-7d.ipv4'; Formato = 'texto'; SoEntrada = $true; Horas = 24; Credito = 'AbuseIPDB (https://www.abuseipdb.com), reunida por github.com/borestad/blocklist-abuseipdb' }
    'ipsum' = @{ Url = 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt'; Formato = 'texto'; SoEntrada = $true; Horas = 24; Credito = 'IPsum (https://github.com/stamparm/ipsum)' }
}
# O que aparece no painel: cada item liga ou desliga uma ou mais fontes.
$script:MDThreatCatalog = @(
    @{ Id = 'atacantes-mais-dados'; Titulo = 'Lista de atacantes da Mais Dados'; Descricao = 'Redes que já atacaram os clientes, mantidas por você no GitHub. Atualizada a cada 6 horas.'; Fontes = @('atacantes-mais-dados') }
    @{ Id = 'abuseipdb'; Titulo = 'AbuseIPDB'; Descricao = 'IPs denunciados nos últimos 7 dias, com nota de abuso perto de 100%. Atualizada 1 vez por dia.'; Fontes = @('abuseipdb') }
    @{ Id = 'ipsum'; Titulo = 'IPsum'; Descricao = 'IPs que aparecem em 3 ou mais listas públicas ao mesmo tempo (junta mais de 30 listas). Atualizada 1 vez por dia.'; Fontes = @('ipsum') }
    @{ Id = 'redes-sequestradas'; Titulo = 'Redes sequestradas por criminosos'; Descricao = 'Redes inteiras tomadas ou controladas por criminosos. Atualizada 1 vez por dia.'; Fontes = @('spamhaus-drop-v4', 'spamhaus-drop-v6') }
)
# Até este tamanho a lista vira regra de firewall (o IP nem chega na máquina). Acima, o firewall do Windows ficaria pesado:
# a lista fica na memória da Sentinela e o IP é bloqueado na primeira tentativa de acesso.
$script:MDThreatFirewallMax = 10000
$script:MDThreatListMax = 1000000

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
    if ($Formato -ne 'ndjson') {
        # Listas grandes (mais de 100 mil linhas): uma expressão só, em vez de dividir linha por linha.
        $m = [regex]::Match($Conteudo, '(?m)^[ \t]*[#;][^\r\n]*')
        if ($m.Success) { $meta = $m.Value.Trim() }
        foreach ($m in [regex]::Matches($Conteudo, '(?m)^[ \t]*([^\s;#,]+)')) { $lista.Add($m.Groups[1].Value) }
        return [pscustomobject]@{ Cidrs = $lista.ToArray(); Meta = $meta }
    }
    foreach ($linha in ($Conteudo -split "`r?`n")) {
        $l = $linha.Trim()
        if (-not $l) { continue }
        $obj = $null
        try { $obj = $l | ConvertFrom-Json } catch { continue }
        $nomes = @($obj.PSObject.Properties.Name)
        if ($nomes -contains 'cidr') { $lista.Add([string]$obj.cidr) }
        elseif ($nomes -contains 'copyright') { $meta = "$($obj.copyright) (timestamp $($obj.timestamp))" }
    }
    return [pscustomobject]@{ Cidrs = $lista.ToArray(); Meta = $meta }
}

function ConvertTo-MDIPv4Range([string]$Spec) {
    # @(início, fim) de um IPv4/CIDR como número, ou $null.
    $m = [regex]::Match($Spec, '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$')
    if (-not $m.Success) { return $null }
    [long]$n = 0
    for ($i = 1; $i -le 4; $i++) { $o = [int]$m.Groups[$i].Value; if ($o -gt 255) { return $null }; $n = $n * 256 + $o }
    $bits = 32
    if ($m.Groups[5].Success) { $bits = [int]$m.Groups[5].Value; if ($bits -gt 32) { return $null } }
    [long]$tam = [math]::Pow(2, 32 - $bits)
    $ini = $n - ($n % $tam)
    return @($ini, ($ini + $tam - 1))
}

function ConvertTo-MDNetworkText([string]$Ip, [int]$Bits) {
    # Endereço de rede no formato usado nas buscas: "1.2.3.0/24", "2001:db8::/32".
    $b = ([System.Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    for ($i = 0; $i -lt $b.Length; $i++) {
        $resta = $Bits - ($i * 8)
        if ($resta -ge 8) { continue }
        if ($resta -le 0) { $b[$i] = 0 } else { $b[$i] = [byte]($b[$i] -band ((0xFF -shl (8 - $resta)) -band 0xFF)) }
    }
    return ((New-Object System.Net.IPAddress(, $b)).ToString() + "/$Bits")
}

function Select-MDThreatCidr {
    <#
        Limpa a lista baixada: tira o que não é IP, as redes locais e a rede liberada, e as repetidas.
        IP único sai sem "/32"; rede sai com o endereço de rede certo (1.2.3.4/24 vira 1.2.3.0/24).
        Faixa liberada só é conferida até o limite do firewall: nas listas maiores o bloqueio é por IP e a conferência é na hora.
    #>
    param([string[]]$Cidrs, [string[]]$Excluir)
    $validos = New-Object System.Collections.Generic.List[string]
    $vistos = New-Object 'System.Collections.Generic.HashSet[string]'
    $ex4 = New-Object System.Collections.Generic.List[object]
    foreach ($x in $Excluir) { $f = ConvertTo-MDIPv4Range $x; if ($f) { $ex4.Add($f) } }
    $ignoradas = 0
    $grande = $Cidrs.Count -gt $script:MDThreatFirewallMax
    $reIp = New-Object regex('^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?!$)|$)){4}$', [Text.RegularExpressions.RegexOptions]::Compiled)
    foreach ($c in $Cidrs) {
        if ($grande -and $reIp.IsMatch($c)) { if ($vistos.Add($c)) { $validos.Add($c) }; continue }
        $faixa = ConvertTo-MDIPv4Range $c
        if ($faixa) {
            $bate = $false
            foreach ($f in $ex4) { if ($faixa[0] -le $f[1] -and $f[0] -le $faixa[1]) { $bate = $true; break } }
            if ($bate) { $ignoradas++; continue }
            $p = $c -split '/'
            $txt = $p[0]
            if ($p.Count -eq 2 -and [int]$p[1] -lt 32) { $txt = ConvertTo-MDNetworkText $p[0] ([int]$p[1]) }
        } else {
            if (-not $c.Contains(':') -or -not (Test-MDIpSpec $c)) { $ignoradas++; continue }
            $bate = $false
            foreach ($x in $Excluir) { if ($x.Contains(':') -and (Test-MDRangeOverlap -A $c -B $x)) { $bate = $true; break } }
            if ($bate) { $ignoradas++; continue }
            $p = $c -split '/'
            $bits = 128
            if ($p.Count -eq 2) { $bits = [int]$p[1] }
            $txt = ConvertTo-MDNetworkText $p[0] $bits
            if ($bits -eq 128) { $txt = $txt -replace '/128$', '' }
        }
        if ($vistos.Add($txt)) { $validos.Add($txt) }
    }
    return [pscustomobject]@{ Validos = $validos.ToArray(); Ignoradas = $ignoradas }
}

function Get-MDThreatIndexPath([string]$Nome) { Join-Path (Join-Path (Get-MDDataPath) 'listas') "$Nome.ips" }

function Save-MDThreatIndexFile([string]$Nome, [string[]]$Cidrs) {
    # Um IP ou rede por linha, já conferidos: é o que a Sentinela carrega na memória.
    $arq = Get-MDThreatIndexPath $Nome
    [IO.File]::WriteAllLines("$arq.novo", $Cidrs)
    Move-MDFileInto "$arq.novo" $arq
}

function Get-MDThreatIndexMark([object]$Policy) {
    # Muda quando uma lista é atualizada, ligada ou desligada.
    $partes = @()
    if ([bool]$Policy.ListasAmeacas.Ativo) {
        foreach ($f in @(Get-MDThreatSourceList -Policy $Policy)) {
            $fi = New-Object IO.FileInfo(Get-MDThreatIndexPath $f.Nome)
            if ($fi.Exists) { $partes += "$($f.Nome)|$($fi.Length)|$($fi.LastWriteTimeUtc.Ticks)" }
        }
    }
    return ($partes -join ';')
}

function Import-MDThreatIndex {
    # Carrega as listas ligadas na memória para saber, em menos de 1 ms, se um IP está em alguma.
    param([object]$Policy)
    $marca = Get-MDThreatIndexMark $Policy
    $listas = New-Object System.Collections.Generic.List[object]
    if ([bool]$Policy.ListasAmeacas.Ativo) {
        foreach ($f in @(Get-MDThreatSourceList -Policy $Policy)) {
            $arq = Get-MDThreatIndexPath $f.Nome
            if (-not (Test-Path -LiteralPath $arq)) { continue }
            $linhas = [IO.File]::ReadAllLines($arq)
            $conj = New-Object 'System.Collections.Generic.HashSet[string]' (, [string[]]$linhas)
            $tam4 = @{}; $tam6 = @{}
            foreach ($l in $linhas) {
                $b = $l.IndexOf('/')
                if ($b -lt 0) { continue }
                if ($l.IndexOf(':') -ge 0) { $tam6[[int]$l.Substring($b + 1)] = $true } else { $tam4[[int]$l.Substring($b + 1)] = $true }
            }
            $listas.Add([pscustomobject]@{ Nome = $f.Nome; Titulo = $f.Titulo; Conjunto = $conj; Tamanhos4 = @($tam4.Keys); Tamanhos6 = @($tam6.Keys) })
        }
    }
    return [pscustomobject]@{ Marca = $marca; Listas = $listas.ToArray() }
}

function Find-MDThreatList {
    # Nome da lista em que o IP está, ou $null. IP de rede local nunca conta.
    param([object]$Indice, [string]$Ip)
    if ($null -eq $Indice -or @($Indice.Listas).Count -eq 0) { return $null }
    $v6 = $Ip.Contains(':')
    $redes = @{}
    foreach ($l in $Indice.Listas) {
        $achou = $l.Conjunto.Contains($Ip)
        if (-not $achou) {
            $tams = $l.Tamanhos4
            if ($v6) { $tams = $l.Tamanhos6 }
            foreach ($b in $tams) {
                if (-not $redes.ContainsKey($b)) { $redes[$b] = ConvertTo-MDNetworkText $Ip $b }
                if ($l.Conjunto.Contains($redes[$b])) { $achou = $true; break }
            }
        }
        if ($achou) {
            foreach ($x in $script:MDNeverBlock) { if (Test-MDIpInRange -IpAddress $Ip -Range $x) { return $null } }
            return [string]$l.Titulo
        }
    }
    return $null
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
    ([pscustomobject]$Estado) | ConvertTo-Json -Compress -Depth 5 | Set-Content -LiteralPath $arq -Encoding UTF8
}

function Get-MDThreatSourceList {
    param([object]$Policy)
    $fontes = New-Object System.Collections.Generic.List[object]
    # Lista pronta que o usuário já tinha cadastrado à mão (mesmo endereço ou nome): vale a dele, sem repetir.
    $jaTem = @{}
    foreach ($f in @($Policy.ListasAmeacas.FontesPersonalizadas)) {
        if ($null -eq $f) { continue }
        foreach ($c in 'Nome', 'Url') { if ($f.PSObject.Properties.Name -contains $c) { $jaTem[([string]$f.$c).ToLower()] = $true } }
    }
    foreach ($nome in @($Policy.ListasAmeacas.Fontes)) {
        if (-not $nome) { continue }
        if ($jaTem.ContainsKey(([string]$nome).ToLower())) { continue }
        if (-not $script:MDThreatSources.ContainsKey([string]$nome)) { Write-Warning "Fonte desconhecida: $nome"; continue }
        $def = $script:MDThreatSources[[string]$nome]
        if ($jaTem.ContainsKey($def.Url.ToLower())) { continue }
        $titulo = [string]$nome
        foreach ($c in $script:MDThreatCatalog) { if ($c.Fontes -contains [string]$nome) { $titulo = $c.Titulo } }
        $fontes.Add([pscustomobject]@{ Nome = [string]$nome; Titulo = $titulo; Url = $def.Url; Formato = $def.Formato; Credito = $def.Credito; Personalizada = $false; SoEntrada = $def.SoEntrada; Horas = $def.Horas })
    }
    foreach ($f in @($Policy.ListasAmeacas.FontesPersonalizadas)) {
        if ($null -eq $f) { continue }
        $props = @($f.PSObject.Properties.Name)
        if ($props -notcontains 'Nome' -or $props -notcontains 'Url' -or -not $f.Nome -or -not $f.Url) { continue }
        if ([string]$f.Nome -notmatch '^[A-Za-z0-9_.-]{1,40}$') { Write-Warning "Nome de lista inválido: $($f.Nome)"; continue }
        if (-not ([string]$f.Url).StartsWith('https://')) { Write-Warning "Lista $($f.Nome): só https é aceito."; continue }
        $credito = 'Lista personalizada (' + [string]$f.Url + ')'
        $horas = [math]::Max(1, [int]$Policy.ListasAmeacas.IntervaloPersonalizadasHoras)
        $fontes.Add([pscustomobject]@{ Nome = [string]$f.Nome; Titulo = [string]$f.Nome; Url = [string]$f.Url; Formato = 'texto'; Credito = $credito; Personalizada = $true; SoEntrada = $false; Horas = $horas })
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
    $ProgressPreference = 'SilentlyContinue'   # a barra de progresso do PS 5.1 deixa download grande muito lento
    $estado = Get-MDThreatListState
    $pasta = Join-Path (Get-MDDataPath) 'listas'
    if (-not (Test-Path -LiteralPath $pasta)) { New-Item -ItemType Directory -Path $pasta -Force | Out-Null }
    $excluir = @($script:MDNeverBlock) + @($Policy.Allowlist)
    $liberada = @($Policy.Allowlist | Sort-Object) -join ','

    # PS 5.1 usa TLS 1.0 por padrão; os sites exigem TLS 1.2.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    foreach ($fonte in @(Get-MDThreatSourceList -Policy $Policy)) {
        $ant = $null
        if ($estado.ContainsKey($fonte.Nome)) { $ant = $estado[$fonte.Nome] }
        # A rede liberada mudou: refaz as regras com a cópia já baixada, para o IP liberado voltar a entrar sem esperar a próxima baixa.
        $copia = Join-Path $pasta "$($fonte.Nome).txt"
        $soRefazer = $false
        if (-not $Forcar -and $ant -and $ant.SucessoEm -and ($ant.PSObject.Properties.Name -contains 'Liberada') -and [string]$ant.Liberada -ne $liberada -and [string]$ant.Modo -ne 'Tentativa' -and (Test-Path -LiteralPath $copia)) { $soRefazer = $true }
        if (-not $soRefazer -and -not $Forcar -and $ant -and $ant.SucessoEm) {
            $ultimo = [datetime]::Parse([string]$ant.SucessoEm, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
            if (((Get-Date) - $ultimo).TotalHours -lt $fonte.Horas) { continue }
        }
        # Falhou há menos de 1 hora (servidor sem internet): espera, em vez de tentar e avisar a cada rodada.
        if (-not $soRefazer -and -not $Forcar -and $ant -and $ant.Erro -and $ant.TentativaEm) {
            $tent = [datetime]::Parse([string]$ant.TentativaEm, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
            if (((Get-Date) - $tent).TotalMinutes -lt 60) { continue }
        }
        if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Atualizar lista de atacantes '$($fonte.Nome)' e as regras de firewall")) { continue }

        $agora = (Get-Date).ToString('o')
        $novo = @{ Nome = $fonte.Nome; Credito = $fonte.Credito; Url = $fonte.Url; TentativaEm = $agora; SucessoEm = $null; Entradas = 0; Ignoradas = 0; Meta = ''; Erro = $null; Liberada = $liberada; Modo = '' }
        if ($ant) { $novo.SucessoEm = $ant.SucessoEm; $novo.Entradas = $ant.Entradas; $novo.Meta = $ant.Meta; foreach ($c in 'Ignoradas', 'Modo') { if ($ant.PSObject.Properties.Name -contains $c) { $novo[$c] = $ant.$c } } }
        try {
            if ($soRefazer) {
                $conteudo = [IO.File]::ReadAllText($copia)
            } else {
                $resp = Invoke-WebRequest -Uri $fonte.Url -UseBasicParsing -TimeoutSec 60 -UserAgent 'MaisDetect-Protect/1.0' -ErrorAction Stop
                $conteudo = $resp.Content
                if ($conteudo -is [byte[]]) { $conteudo = [Text.Encoding]::UTF8.GetString($conteudo) }
                $conteudo = [string]$conteudo
            }
            $parse = ConvertFrom-MDThreatFeed -Conteudo $conteudo -Formato $fonte.Formato
            if (@($parse.Cidrs).Count -gt $script:MDThreatListMax) { throw "A lista tem mais de $($script:MDThreatListMax) endereços, grande demais; regras anteriores mantidas." }
            $sel = Select-MDThreatCidr -Cidrs $parse.Cidrs -Excluir $excluir
            $validos = [string[]]$sel.Validos
            $ignoradas = $sel.Ignoradas
            if ($validos.Count -eq 0) { throw 'A lista veio vazia ou sem nenhum endereço válido; regras anteriores mantidas.' }
            # Guarda a cópia baixada (com o aviso de copyright da fonte, como a Spamhaus pede).
            if (-not $soRefazer) { [IO.File]::WriteAllText($copia, $conteudo, (New-Object Text.UTF8Encoding($true))) }

            # Regra 22 fora de "Ativado": nada no firewall; a Sentinela só confere e avisa.
            if ($validos.Count -le $script:MDThreatFirewallMax -and (Get-MDRuleStage -Id 22 -Policy $Policy) -eq 'Ativado') {
                Set-MDThreatListRules -Fonte $fonte -Cidrs $validos -Policy $Policy
                $novo.Modo = 'Firewall'
                $como = 'redes bloqueadas no firewall'
            } else {
                # Lista grande demais para o firewall: fica só na memória da Sentinela (bloqueio na 1ª tentativa).
                foreach ($x in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ListaAmeaca' -and $_.Alvo -eq $fonte.Nome })) { Undo-MDAction -Id $x.Id -Confirm:$false }
                $novo.Modo = 'Tentativa'
                $como = 'endereços bloqueados na primeira tentativa'
            }
            Save-MDThreatIndexFile $fonte.Nome $validos
            if (-not $soRefazer) { $novo.SucessoEm = $agora }
            $novo.Entradas = $validos.Count
            $novo.Ignoradas = $ignoradas
            $novo.Meta = $parse.Meta
            Write-MDLog "Lista $($fonte.Nome) atualizada: $($validos.Count) $como ($ignoradas ignoradas: inválidas, rede liberada ou local)."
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
    $direcoes = @('Inbound', 'Outbound')
    if ($Fonte.SoEntrada) { $direcoes = @('Inbound') }
    $novas = New-Object System.Collections.Generic.List[string]
    try {
        for ($i = 0; $i -lt $Cidrs.Count; $i += $tamanhoBloco) {
            $fim = [math]::Min($i + $tamanhoBloco, $Cidrs.Count) - 1
            $bloco = $Cidrs[$i..$fim]
            $n = [int]($i / $tamanhoBloco) + 1
            foreach ($dir in $direcoes) {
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
        $entradas = 0; $suc = $null; $tent = $null; $erro = $null; $meta = ''; $ignoradas = 0; $modo = ''
        if ($e) {
            $entradas = [int]$e.Entradas; $suc = ConvertTo-MDIsoText $e.SucessoEm; $tent = ConvertTo-MDIsoText $e.TentativaEm
            $erro = $e.Erro; $meta = [string]$e.Meta
            if ($e.PSObject.Properties.Name -contains 'Ignoradas') { $ignoradas = [int]$e.Ignoradas }
            if ($e.PSObject.Properties.Name -contains 'Modo') { $modo = [string]$e.Modo }
        }
        $ativa = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ListaAmeaca' -and $_.Alvo -eq $f.Nome }).Count -gt 0
        if ($modo -eq 'Tentativa') { $ativa = (Test-Path -LiteralPath (Get-MDThreatIndexPath $f.Nome)) }
        if ($ativa) { $total += $entradas }
        $fontes.Add([pscustomobject]@{ Nome = $f.Nome; Titulo = $f.Titulo; Modo = $modo; Credito = $f.Credito; Personalizada = $f.Personalizada; Entradas = $entradas; Ignoradas = $ignoradas; RegrasAtivas = $ativa; AtualizadoEm = $suc; UltimaTentativa = $tent; Erro = $erro; Meta = $meta })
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
    $ligadas = @($Policy.ListasAmeacas.Fontes)
    $cat = New-Object System.Collections.Generic.List[object]
    foreach ($c in $script:MDThreatCatalog) {
        $on = @($c.Fontes | Where-Object { $ligadas -contains $_ }).Count -gt 0
        $cat.Add([pscustomobject]@{ Id = $c.Id; Titulo = $c.Titulo; Descricao = $c.Descricao; Ativa = $on })
    }
    $catArr = $cat.ToArray()
    $rep = Get-MDReputationStatus -Policy $Policy
    return [pscustomobject]@{
        Ativo = $ativo; SpamhausAtivo = $spamhaus; IntervaloHoras = $intervalo; IntervaloPersonalizadasHoras = $intervaloPers
        FontesPersonalizadas = $persArr; RedesBloqueadas = $total; Fontes = $arr; Catalogo = $catArr; Reputacao = $rep
    }
}

# ---------------------------------------------------------------------------
# 4b) Consulta de reputação: IP de fora que errou a senha e não está em nenhuma lista é perguntado ao AbuseIPDB e,
# se ele não acusar, ao VirusTotal. Nota ruim = bloqueio na hora. As consultas correm em paralelo (a Sentinela não espera)
# e a resposta fica guardada, porque as contas gratuitas têm limite por dia, dividido entre todas as máquinas.
# ---------------------------------------------------------------------------

$script:MDReputationHours = 72

function Get-MDReputationKey {
    param([object]$Policy, [string]$Servico)
    $r = $Policy.Reputacao
    if (-not [bool]$r."${Servico}Ativo") { return '' }
    $k = [string]$r."${Servico}Chave"
    if ($k) { return $k }
    if ($Servico -eq 'AbuseIPDB') { return $script:MDChavePadraoAbuseIPDB }
    return $script:MDChavePadraoVirusTotal
}

function Get-MDReputationPath { Join-Path (Get-MDDataPath) 'reputacao.json' }

function New-MDReputationState {
    # Lê o que já foi consultado (sobrevive ao reinício da Sentinela).
    $e = @{ Cache = @{}; Mudou = $false; Http = $null; Canais = @{} }
    foreach ($s in 'AbuseIPDB', 'VirusTotal') {
        $e.Canais[$s] = @{ Nome = $s; Fila = (New-Object System.Collections.Generic.Queue[string]); Tarefa = $null; Pedido = $null; Ip = ''; PausaAte = [datetime]::MinValue; ProximaEm = [datetime]::MinValue
            Erro = ''; Dia = ''; Hoje = 0; UltimaEm = '' }
    }
    $arq = Get-MDReputationPath
    if (Test-Path -LiteralPath $arq) {
        try {
            $j = Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($i in @($j.Ips)) { if ($i) { $e.Cache[[string]$i.Ip] = @{ Em = [datetime]::Parse((ConvertTo-MDIsoText $i.Em), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind); Motivo = [string]$i.Motivo } } }
            foreach ($c in @($j.Canais)) {
                if (-not $c) { continue }
                $d = $e.Canais[[string]$c.Nome]
                if ($null -eq $d) { continue }
                $d.Dia = [string]$c.Dia; $d.Hoje = [int]$c.Hoje; $d.Erro = [string]$c.Erro; $d.UltimaEm = ConvertTo-MDIsoText $c.UltimaEm
            }
        } catch { Write-MDLog "Reputação: histórico de consultas ilegível, começando outro: $($_.Exception.Message)" }
    }
    return $e
}

function Save-MDReputationState([hashtable]$Estado) {
    if (-not $Estado.Mudou) { return }
    $lim = (Get-Date).AddHours(-$script:MDReputationHours)
    foreach ($k in @($Estado.Cache.Keys)) { if ($Estado.Cache[$k].Em -lt $lim) { $Estado.Cache.Remove($k) } }
    $ips = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($Estado.Cache.Keys)) { $ips.Add([pscustomobject]@{ Ip = $k; Em = $Estado.Cache[$k].Em.ToString('o'); Motivo = $Estado.Cache[$k].Motivo }) }
    $can = New-Object System.Collections.Generic.List[object]
    foreach ($s in 'AbuseIPDB', 'VirusTotal') { $c = $Estado.Canais[$s]; $can.Add([pscustomobject]@{ Nome = $s; Dia = $c.Dia; Hoje = $c.Hoje; Erro = $c.Erro; UltimaEm = $c.UltimaEm }) }
    $o = [pscustomobject]@{ Ips = $ips.ToArray(); Canais = $can.ToArray() }
    try { $o | ConvertTo-Json -Compress -Depth 4 | Set-Content -LiteralPath (Get-MDReputationPath) -Encoding UTF8 -ErrorAction Stop; $Estado.Mudou = $false }
    catch { Write-MDLog "Reputação: não gravou o histórico: $($_.Exception.Message)" }
}

function Add-MDReputationQuery {
    # Põe o IP na fila. Se já foi consultado há pouco e era ruim, devolve o motivo na hora.
    param([hashtable]$Estado, [string]$Ip, [object]$Policy)
    if ($Estado.Cache.ContainsKey($Ip) -and ((Get-Date) - $Estado.Cache[$Ip].Em).TotalHours -lt $script:MDReputationHours) {
        if ($Estado.Cache[$Ip].Motivo) { return $Estado.Cache[$Ip].Motivo }
        return $null
    }
    # Rede local e rede liberada nunca saem daqui para um site de fora.
    if (Test-MDAllowlisted -IpAddress $Ip -Allowlist (@($script:MDNeverBlock) + @($Policy.Allowlist))) { return $null }
    foreach ($s in 'AbuseIPDB', 'VirusTotal') { $c = $Estado.Canais[$s]; if ($c.Ip -eq $Ip -or $c.Fila.Contains($Ip)) { return $null } }
    foreach ($s in 'AbuseIPDB', 'VirusTotal') {
        $c = $Estado.Canais[$s]
        if (-not (Get-MDReputationKey $Policy $s) -or $c.PausaAte -gt (Get-Date)) { continue }
        if ($c.Fila.Count -lt 200) { $c.Fila.Enqueue($Ip) }
        break
    }
    return $null
}

function Start-MDReputationRequest {
    # Dispara o pedido sem esperar a resposta. Devolve a Task do .NET.
    param([hashtable]$Estado, [string]$Servico, [string]$Ip, [string]$Chave)
    if ($null -eq $Estado.Http) {
        Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $Estado.Http = New-Object System.Net.Http.HttpClient
        $Estado.Http.Timeout = [TimeSpan]::FromSeconds(20)
    }
    $ipUrl = [Uri]::EscapeDataString($Ip)
    if ($Servico -eq 'AbuseIPDB') { $url = "https://api.abuseipdb.com/api/v2/check?ipAddress=$ipUrl&maxAgeInDays=90"; $cab = 'Key' }
    else { $url = "https://www.virustotal.com/api/v3/ip_addresses/$ipUrl"; $cab = 'x-apikey' }
    $msg = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, $url)
    [void]$msg.Headers.TryAddWithoutValidation($cab, $Chave)
    [void]$msg.Headers.TryAddWithoutValidation('Accept', 'application/json')
    return $Estado.Http.SendAsync($msg)
}

function Read-MDReputationAnswer {
    # Devolve o motivo do bloqueio, ou '' se o IP não tem nota ruim.
    param([string]$Servico, [string]$Json, [object]$Policy)
    $d = ($Json | ConvertFrom-Json).data
    if ($Servico -eq 'AbuseIPDB') {
        $nota = [int]$d.abuseConfidenceScore
        $boa = ($d.PSObject.Properties.Name -contains 'isWhitelisted') -and [bool]$d.isWhitelisted
        if (-not $boa -and $nota -ge [int]$Policy.Reputacao.AbuseIPDBMinimo) { return "AbuseIPDB: nota de abuso $nota de 100, $([int]$d.totalReports) denúncias" }
        return ''
    }
    $n = [int]$d.attributes.last_analysis_stats.malicious
    if ($n -ge [int]$Policy.Reputacao.VirusTotalMinimo) { return "VirusTotal: $n antivírus acusam este IP" }
    return ''
}

function Step-MDReputation {
    <#
        Um passo das consultas, chamado a cada volta da Sentinela: recolhe a resposta pronta e dispara a próxima.
        Devolve @{ Ip; Motivo } dos IPs com nota ruim.
    #>
    param([hashtable]$Estado, [object]$Policy)
    $achados = @()
    foreach ($s in 'AbuseIPDB', 'VirusTotal') {
        $c = $Estado.Canais[$s]
        $agora = Get-Date
        if ($c.Tarefa) {
            if (-not $c.Tarefa.IsCompleted) { continue }
            $t = $c.Tarefa; $ip = $c.Ip
            $c.Tarefa = $null; $c.Ip = ''
            $c.UltimaEm = $agora.ToString('o'); $Estado.Mudou = $true
            $motivo = $null
            try {
                if ($t.IsFaulted -or $t.IsCanceled) { throw 'Sem resposta do site (internet, proxy ou firewall).' }
                $resp = $t.Result
                $cod = [int]$resp.StatusCode
                if ($cod -eq 200) {
                    $motivo = [string](Read-MDReputationAnswer -Servico $s -Json ($resp.Content.ReadAsStringAsync().Result) -Policy $Policy)
                    $c.Erro = ''
                } elseif ($cod -eq 429) {
                    $c.Erro = 'Limite de consultas da conta atingido. Volta sozinho em até 1 hora.'
                    $c.PausaAte = $agora.AddHours(1)
                } elseif ($cod -eq 401 -or $cod -eq 403) {
                    $c.Erro = "Chave recusada pelo site ($cod). Confira a chave."
                    $c.PausaAte = $agora.AddHours(6)
                } elseif ($cod -eq 404 -or $cod -eq 422 -or $cod -eq 400) {
                    $motivo = ''   # o site não conhece o IP
                } else { throw "O site respondeu com erro $cod." }
                $resp.Dispose()
            } catch {
                $c.Erro = $_.Exception.Message
                $c.PausaAte = $agora.AddMinutes(10)
            }
            if ($motivo) {
                $Estado.Cache[$ip] = @{ Em = $agora; Motivo = $motivo }
                $achados += [pscustomobject]@{ Ip = $ip; Motivo = $motivo }
            } elseif ($s -eq 'AbuseIPDB' -and (Get-MDReputationKey $Policy 'VirusTotal') -and $Estado.Canais.VirusTotal.PausaAte -lt $agora) {
                if ($Estado.Canais.VirusTotal.Fila.Count -lt 200) { $Estado.Canais.VirusTotal.Fila.Enqueue($ip) }
            } elseif ($null -ne $motivo) {
                $Estado.Cache[$ip] = @{ Em = $agora; Motivo = '' }
            }
        }
        if ($c.PausaAte -gt $agora) { $c.Fila.Clear(); continue }
        if ($c.Fila.Count -eq 0 -or $c.ProximaEm -gt $agora) { continue }
        $chave = Get-MDReputationKey $Policy $s
        if (-not $chave) { $c.Fila.Clear(); continue }
        $dia = $agora.ToUniversalTime().ToString('yyyy-MM-dd')
        if ($c.Dia -ne $dia) { $c.Dia = $dia; $c.Hoje = 0 }
        $c.Ip = $c.Fila.Dequeue()
        # Conta gratuita do VirusTotal: 4 consultas por minuto.
        $c.ProximaEm = $agora.AddSeconds(1)
        if ($s -eq 'VirusTotal') { $c.ProximaEm = $agora.AddSeconds(16) }
        $c.Hoje++
        try { $c.Tarefa = Start-MDReputationRequest -Estado $Estado -Servico $s -Ip $c.Ip -Chave $chave }
        catch { $c.Ip = ''; $c.Erro = $_.Exception.Message; $c.PausaAte = $agora.AddMinutes(10); $Estado.Mudou = $true }
    }
    return $achados
}

function Get-MDReputationStatus {
    # Para o painel. A chave nunca sai inteira: só os 4 últimos caracteres.
    param([object]$Policy)
    $salvo = $null
    $arq = Get-MDReputationPath
    if (Test-Path -LiteralPath $arq) { try { $salvo = Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $salvo = $null } }
    $hojeUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
    $saida = New-Object System.Collections.Generic.List[object]
    foreach ($s in 'AbuseIPDB', 'VirusTotal') {
        $ativo = [bool]$Policy.Reputacao."${s}Ativo"
        $propria = [string]$Policy.Reputacao."${s}Chave"
        $k = $propria
        if (-not $k) { if ($s -eq 'AbuseIPDB') { $k = $script:MDChavePadraoAbuseIPDB } else { $k = $script:MDChavePadraoVirusTotal } }
        $final = ''
        if ($k.Length -gt 8) { $final = $k.Substring($k.Length - 4) }
        $hoje = 0; $erro = ''; $em = $null
        if ($salvo) {
            foreach ($c in @($salvo.Canais)) {
                if (-not $c -or $c.Nome -ne $s) { continue }
                if ([string]$c.Dia -eq $hojeUtc) { $hoje = [int]$c.Hoje }
                $erro = [string]$c.Erro; $em = ConvertTo-MDIsoText $c.UltimaEm
            }
        }
        $temChave = [bool]$k
        $ehPropria = [bool]$propria
        $saida.Add([pscustomobject]@{ Nome = $s; Ativo = $ativo; TemChave = $temChave; ChavePropria = $ehPropria; ChaveFinal = $final; ConsultasHoje = $hoje; UltimaEm = $em; Erro = $erro })
    }
    return $saida.ToArray()
}

# ---------------------------------------------------------------------------
# 5) Ransomware: arquivos-isca, renomeação em massa, apagar cópias de sombra
# Resposta (reversível com Undo-MDAction): alerta crítico, bloqueio de SMB de saída
# (protege as pastas da rede) e suspensão (pausa) do processo suspeito.
# ---------------------------------------------------------------------------

$script:MDProtectedProcesses = @('Idle', 'System', 'Registry', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'lsaiso',
    'svchost', 'MsMpEng', 'NisSrv', 'MpDefenderCoreService', 'SecurityHealthService', 'explorer', 'dwm', 'fontdrvhost', 'Memory Compression',
    'spoolsv', 'taskhostw', 'sihost', 'ctfmon', 'RuntimeBroker', 'SearchIndexer', 'TrustedInstaller', 'TiWorker', 'conhost', 'WmiPrvSE', 'WmiApSrv', 'lsm', 'audiodg')

$script:MDShadowDeletePattern = 'delete\s+shadows|shadowcopy\s+delete|shadowcopy.+delete|resize\s+shadowstorage|delete\s+catalog|delete\s+systemstatebackup|recoveryenabled\s+(no|false)|bootstatuspolicy\s+ignoreallfailures|win32_shadowcopy.*(delete|remove)'
$script:MDShadowTools = @('vssadmin.exe', 'wmic.exe', 'wbadmin.exe', 'bcdedit.exe', 'powershell.exe', 'pwsh.exe', 'diskshadow.exe')

function Initialize-MDProcessApi {
    if ('MaisDetect.ProcCtl' -as [type]) { return }
    if (-not (Import-MDNative)) { throw 'Componente nativo indisponível: não dá para suspender processos nesta máquina.' }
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
    if ($script:MDProtectedProcesses -notcontains $Processo.ProcessName) { return $false }
    # Só o nome não basta: programa malicioso costuma se chamar svchost.exe ou explorer.exe fora da pasta do Windows.
    $c = ''
    try { $c = [string]$Processo.Path } catch { $c = '' }
    if (-not $c) { return $true }
    return (Test-MDSystemPath $c)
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
    # Os do Windows, o antivírus e o próprio Mais Detect ficam de fora antes de escolher os maiores.
    param([int]$Segundos = 2, [long]$MinimoBytes = 5MB, [int]$Maximo = 3)
    $antes = @{}
    foreach ($p in @(Get-CimInstance Win32_Process -Property ProcessId, Name, WriteTransferCount -OperationTimeoutSec 30 -ErrorAction SilentlyContinue)) { $antes[[int]$p.ProcessId] = [long]$p.WriteTransferCount }
    Start-Sleep -Seconds $Segundos
    $lista = New-Object System.Collections.Generic.List[object]
    foreach ($p in @(Get-CimInstance Win32_Process -Property ProcessId, Name, WriteTransferCount, ExecutablePath, CommandLine, CreationDate -OperationTimeoutSec 30 -ErrorAction SilentlyContinue)) {
        $id = [int]$p.ProcessId
        if ($id -le 4 -or $id -eq $PID -or -not $antes.ContainsKey($id)) { continue }
        $delta = [long]$p.WriteTransferCount - $antes[$id]
        if ($delta -lt $MinimoBytes) { continue }
        $base = [IO.Path]::GetFileNameWithoutExtension([string]$p.Name)
        $exe = [string]$p.ExecutablePath
        if ($script:MDProtectedProcesses -contains $base -and (-not $exe -or (Test-MDSystemPath $exe))) { continue }
        if ((Test-MDOwnProgram $exe) -or ($base -in 'powershell', 'pwsh' -and ([string]$p.CommandLine) -match 'MaisDetect(\.Protect)?\.(ps1|psd1)|\\limpeza\\LimpaMaquina\.ps1')) { continue }
        $lista.Add([pscustomobject]@{ ProcessId = $id; Nome = $p.Name; BytesGravados = $delta; Caminho = $exe; Inicio = $p.CreationDate })
    }
    return @($lista.ToArray() | Sort-Object BytesGravados -Descending | Select-Object -First $Maximo)
}

function Invoke-MDRansomwareResponse {
    <#
    .SYNOPSIS
        Resposta a suspeita de ransomware: alerta crítico + isolamento de SMB + suspensão do processo.
        Com -Evidencia Cifra (criptografia em massa) ou Sombra (apagou as cópias de sombra), o programa que passar
        em Get-MDRemovalDecision é fechado e excluído (Remocao na política). Tudo vai para o diário.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Motivo, [int[]]$ProcessId = @(), [object]$Policy,
        [ValidateSet('Fraca', 'Cifra', 'Sombra')][string]$Evidencia = 'Fraca', [string]$CaminhoSuspeito, [int]$Regra = 24)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $rw = $Policy.Ransomware
    $estagio = Get-MDRuleStage -Id $Regra -Policy $Policy
    if ($estagio -eq 'Desligado') { return }
    if ($estagio -eq 'Observar') { Write-MDAlert -Tipo 'Ransomware' -Regra $Regra -Gravidade 'Critico' -Acao 'Só observou' -Mensagem "$Motivo. Regra em Observar: nada foi isolado nem fechado, confira a máquina agora." | Out-Null; return }
    # Aviso e isolamento não podem impedir a parte principal (parar o programa), logo abaixo.
    try { Write-MDAlert -Tipo 'Ransomware' -Regra $Regra -Gravidade 'Critico' -Mensagem $Motivo | Out-Null } catch { Write-MDLog "Ransomware: $Motivo (alerta não gravado: $($_.Exception.Message))" }

    if ([bool]$rw.IsolarSMB) { try {
        $jaIsolado = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'IsolamentoRansomware' }).Count -gt 0
        if (-not $jaIsolado -and $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Bloquear SMB de saída (445/139) para proteger as pastas da rede')) {
            $nome = New-MDRuleName -ClientId $Policy.ClientId -Kind 'IsolamentoSMB'
            New-NetFirewallRule -Name $nome -DisplayName 'Mais Detect: isolamento ransomware (SMB saída)' -Group $script:MDRuleGroup `
                -Description "Cliente=$($Policy.ClientId); Motivo=$Motivo" -Direction Outbound -Action Block -Protocol TCP -RemotePort @(445, 139) -Profile Any -ErrorAction Stop | Out-Null
            Add-MDJournalEntry -Tipo 'IsolamentoRansomware' -Alvo 'SMB saída 445/139' -ClientId $Policy.ClientId -Motivo $Motivo -Desfazer @{ RegrasFirewall = @($nome) } | Out-Null
            Write-MDLog 'Isolamento: SMB de saída bloqueado.'
        }
    } catch { Write-MDLog "Ransomware: isolamento da rede falhou: $($_.Exception.Message)" } }

    $remover = ($Evidencia -ne 'Fraca') -and [bool]$Policy.Remocao.Ativo
    $alvos = New-Object System.Collections.Generic.List[object]      # suspender (e excluir, se houver prova)
    $extras = New-Object System.Collections.Generic.List[object]     # só entram se passarem na decisão de exclusão
    $ids = @($ProcessId | Where-Object { $_ -gt 4 })
    if ($ids.Count -gt 0) {
        foreach ($i in $ids) { $alvos.Add([pscustomobject]@{ Pid = $i; Nome = ''; Caminho = ''; Inicio = $null }) }
        if ($remover) { foreach ($c in @(Get-MDProcessChain -ProcessId $ids)) { $extras.Add($c) } }
    } else {
        $minimo = 5MB
        $maximo = 3
        if ($remover) { $minimo = 256KB; $maximo = 12 }
        $k = 0
        foreach ($w in @(Get-MDTopWriterProcess -MinimoBytes $minimo -Maximo $maximo)) {
            $x = [pscustomobject]@{ Pid = $w.ProcessId; Nome = $w.Nome; Caminho = $w.Caminho; Inicio = $w.Inicio }
            if ($w.BytesGravados -ge 5MB -and $k -lt 3) { $alvos.Add($x); $k++ }
            $extras.Add($x)
        }
    }
    $suspensos = @{}
    if ([bool]$rw.SuspenderProcesso) {
        foreach ($x in $alvos) {
            try {
                $a = Suspend-MDProcess -ProcessId $x.Pid -Motivo $Motivo -Policy $Policy
                if ($a) { $suspensos[[int]$x.Pid] = $a }
            } catch { Write-MDLog "Falha ao suspender processo $($x.Pid): $($_.Exception.Message)" }
        }
    }
    if ($remover) {
        if ($CaminhoSuspeito) { $extras.Add([pscustomobject]@{ Pid = 0; Nome = ''; Caminho = $CaminhoSuspeito; Inicio = $null }) }
        $feitos = @{}
        foreach ($x in $extras) {
            if (-not $x.Caminho -or $feitos.ContainsKey(([string]$x.Caminho).ToLower())) { continue }
            $feitos[([string]$x.Caminho).ToLower()] = $true
            try {
                $dec = Get-MDRemovalDecision -Caminho $x.Caminho -Prova $Evidencia -Policy $Policy -Inicio $x.Inicio
                if (-not $dec.Remover) { Write-MDLog "Ransomware: $($x.Caminho) não foi excluído ($($dec.Motivo))."; continue }
                $res = Invoke-MDThreatRemoval -ProcessId $x.Pid -Nome $x.Nome -Caminho $x.Caminho -Tipo 'Ransomware' -Motivo $Motivo -Policy $Policy -Confirm:$false
                if ($res -and $res.Fez) {
                    Write-MDAlert -Tipo 'Ransomware' -Regra $Regra -Acao 'Removeu o programa' -Gravidade 'Critico' -Mensagem "Programa suspeito removido automaticamente: $($x.Caminho) - $($res.Texto)." -Referencia $res.Id | Out-Null
                    # Só dá baixa na suspensão se o processo fechou mesmo.
                    foreach ($sp in @($suspensos.Keys)) {
                        if (-not (Get-Process -Id $sp -ErrorAction SilentlyContinue)) { Set-MDActionStatus -Ids @([string]$suspensos[$sp].Id) -Status 'Desfeita'; $suspensos.Remove($sp) }
                    }
                }
            } catch { Write-MDLog "Ransomware: falha ao remover $($x.Caminho): $($_.Exception.Message)" }
        }
    }
    foreach ($a in $suspensos.Values) {
        Write-MDAlert -Tipo 'Ransomware' -Regra $Regra -Acao 'Pausou o programa' -Gravidade 'Critico' -Mensagem "Processo suspenso: $($a.Alvo). Para retomar: Undo-MDAction -Id $($a.Id)" -Referencia $a.Id | Out-Null
    }
}

function Get-MDCanaryFolder {
    # Pastas Documentos dos usuários + Documentos Públicos.
    $pastas = New-Object System.Collections.Generic.List[string]
    $raiz = Join-Path $env:SystemDrive 'Users'
    foreach ($u in @(Get-ChildItem -LiteralPath $raiz -Directory -ErrorAction SilentlyContinue)) {
        if ($u.Name -in 'Default', 'Default User', 'All Users', 'defaultuser0') { continue }
        $doc = Join-Path $u.FullName 'Documents'
        if (Test-Path -LiteralPath $doc -ErrorAction SilentlyContinue) { $pastas.Add($doc) }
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
    if ($ativa.Count -gt 0) {
        if (@(Get-MDCanaryList).Count -gt 0) { Write-Verbose 'Iscas já instaladas.'; return }
        foreach ($c in $ativa) { Undo-MDAction -Id $c.Id -Confirm:$false }   # a lista sumiu ou estragou: faz de novo
    }
    $pastas = @(Get-MDCanaryFolder)
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Criar arquivos-isca em $($pastas.Count) pastas Documentos")) { return }

    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $arquivos = New-Object System.Collections.Generic.List[string]
    $registro = New-Object System.Collections.Generic.List[object]
    foreach ($pasta in $pastas) {
        # Documentos redirecionado para a rede, perfil quebrado ou sem permissão: pula só esta pasta.
        try {
        foreach ($ext in '.docx', '.xlsx') {
            $arq = Join-Path $pasta ('!MaisDetect-nao-apagar' + $ext)
            $bytes = New-Object byte[] (64KB)
            $rng.GetBytes($bytes)
            [IO.File]::WriteAllBytes($arq, $bytes)
            $hash = Get-MDSha256 $arq
            $arquivos.Add($arq)
            $registro.Add([pscustomobject]@{ Caminho = $arq; Hash = $hash })
        }
        } catch { Write-MDLog "Arquivo-isca não criado em ${pasta}: $($_.Exception.Message)" }
    }
    $rng.Dispose()
    if ($registro.Count -eq 0) { return }
    $registro.ToArray() | ConvertTo-Json -Compress -Depth 3 | Set-Content -LiteralPath (Join-Path (Get-MDDataPath) 'canarios.json') -Encoding UTF8
    Add-MDJournalEntry -Tipo 'Canario' -Alvo "$($arquivos.Count) arquivos-isca" -ClientId $Policy.ClientId -Motivo 'Detecção de ransomware por arquivos-isca' `
        -Desfazer @{ Arquivos = $arquivos.ToArray() }
}

function Get-MDCanaryList {
    $arq = Join-Path (Get-MDDataPath) 'canarios.json'
    if (-not (Test-Path -LiteralPath $arq)) { return @() }
    # Arquivo estragado (queda de energia) não pode parar a Sentinela: sem lista, as iscas são refeitas na reinstalação.
    try { return @(Get-Content -LiteralPath $arq -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_ -and $_.Caminho }) }
    catch { return @() }
}

function Test-MDCanaryIntegrity {
    # Devolve as iscas alteradas/apagadas.
    $ruins = New-Object System.Collections.Generic.List[string]
    foreach ($c in @(Get-MDCanaryList)) {
        if (-not (Test-Path -LiteralPath $c.Caminho)) { $ruins.Add("$($c.Caminho) (apagado ou renomeado)"); continue }
        $h = $null
        try { $h = Get-MDSha256 $c.Caminho } catch { continue }   # em uso: tenta depois
        if ($h -ne $c.Hash) { $ruins.Add("$($c.Caminho) (conteúdo alterado)") }
    }
    return $ruins.ToArray()
}

function Get-MDShadowCopyCount {
    try { return @(Get-CimInstance -ClassName Win32_ShadowCopy -OperationTimeoutSec 30 -ErrorAction Stop).Count } catch { return -1 }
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
    # Backup apaga uma cópia por vez (/oldest, /shadow=); ransomware apaga todas ou desliga a recuperação.
    $evid = 'Fraca'
    if ($cmd -match 'delete\s+shadows.*\s/all|shadowcopy\s+delete\s*("|$|/nointeractive)|delete\s+catalog|recoveryenabled\s+(no|false)|win32_shadowcopy.*(delete|remove)') { $evid = 'Sombra' }
    return [pscustomobject]@{
        Motivo     = "Tentativa de apagar cópias de sombra/backup: '$cmd' (usuário $usuario, processo pai $pai)"
        CriadorPid = $criador
        NovoPid    = $novoPid
        PaiCaminho = $pai
        Evidencia  = $evid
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
                                Invoke-MDRansomwareResponse -Regra 26 -Motivo $achado.Motivo -ProcessId $pids -Policy $Policy -Confirm:$false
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
    try { Set-MDHardening -Reforco AuditoriaCriacaoProcesso -Policy $Policy -ErrorAction Stop }
    catch {
        Write-Warning "Auditoria de criação de processo não foi ligada: $($_.Exception.Message)"
        try { Write-MDAlert -Tipo 'Auditoria' -Gravidade 'Alerta' -Mensagem "Não foi possível ligar a auditoria de criação de processo (4688): $($_.Exception.Message)" } catch { }
    }
    try { Set-MDHardening -Reforco LinhaComandoNoEvento -Policy $Policy -ErrorAction Stop }
    catch { Write-MDLog "Linha de comando no evento 4688 não foi ligada: $($_.Exception.Message)" }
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
    $tarefa = Get-MDTask -Nome 'Protecao ransomware (vigia)'
    $estado = 'Não instalada'
    if ($tarefa) { $estado = [string]$tarefa.State }
    $sent = Get-MDTask -Nome $script:MDSentinelTask
    if ($sent) { $estado = "Sentinela: $([string]$sent.State)" }
    $iscas = @(Get-MDCanaryList).Count
    $acoes = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'IsolamentoRansomware' -or ($_.Tipo -eq 'ProcessoSuspenso' -and -not ([string]$_.Motivo).StartsWith('Mineração')) })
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
        // Logons com sucesso vindos da rede: { ip, usuário, tipo, ticks }
        public ConcurrentQueue<string[]> Logons = new ConcurrentQueue<string[]>();
        private Dictionary<string, string[]> origem = new Dictionary<string, string[]>();
        private Queue<string> ordem = new Queue<string>();
        private Dictionary<string, long> visto = new Dictionary<string, long>();
        private List<string[]> recentes = new List<string[]>();
        public List<SentinelaFonte> Fontes = new List<SentinelaFonte>();
        public long Descartados;
        public long Estouros;
        public int MaxFila = 100000;
        private Regex ignorar;
        private List<FileSystemWatcher> pastas = new List<FileSystemWatcher>();
        private List<EventLogWatcher> logs = new List<EventLogWatcher>();
        public VigiaCompart Compart;   // conta o que é apagado nas pastas compartilhadas (regra 63)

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
            VigiaCompart vc = Compart;
            if (vc != null && tipo == "Deleted") vc.Apagou(caminho);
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

        public SentinelaFonte VigiarLog(string nome, string log, string xpath) { return VigiarTexto(nome, log, xpath, null); }

        // Com filtro, só passa o evento cujo texto casa: o Oracle grava muita coisa que não interessa.
        public SentinelaFonte VigiarTexto(string nome, string log, string xpath, string filtro)
        {
            Regex rx = String.IsNullOrEmpty(filtro) ? null : new Regex(filtro, RegexOptions.IgnoreCase | RegexOptions.Compiled);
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
                        string xml = e.EventRecord.ToXml();
                        if (rx != null && !rx.IsMatch(xml)) return;
                        Eventos.Enqueue(new string[] { nome, xml });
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

        // Evento 4624: guarda de qual máquina veio cada sessão. Só lê os campos usados (o volume é alto em controlador de domínio).
        public SentinelaFonte VigiarLogon(string nome, string xpath)
        {
            SentinelaFonte f = new SentinelaFonte();
            f.Nome = nome;
            f.Alvo = "Security";
            lock (Fontes) { Fontes.Add(f); }
            try
            {
                EventLogPropertySelector sel = new EventLogPropertySelector(new string[] {
                    "Event/EventData/Data[@Name='IpAddress']", "Event/EventData/Data[@Name='TargetUserName']",
                    "Event/EventData/Data[@Name='LogonType']", "Event/EventData/Data[@Name='TargetLogonId']", "Event/EventData/Data[@Name='TargetDomainName']",
                    "Event/EventData/Data[@Name='WorkstationName']", "Event/EventData/Data[@Name='LmPackageName']" });
                EventLogWatcher w = new EventLogWatcher(new EventLogQuery("Security", PathType.LogName, xpath));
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
                        IList<object> v = ((EventLogRecord)e.EventRecord).GetPropertyValues(sel);
                        GuardarLogon(Convert.ToString(v[0]), Convert.ToString(v[1]), Convert.ToString(v[2]), Hexa(v[3]), Convert.ToString(v[4]), Convert.ToString(v[5]), Convert.ToString(v[6]));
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

        // Evento 4663: leitura de arquivo vigiado. O filtro por nome é feito aqui, porque a auditoria de arquivos pode ter volume alto.
        public SentinelaFonte VigiarLeitura(string nome, string xpath, string filtro)
        {
            SentinelaFonte f = new SentinelaFonte();
            f.Nome = nome;
            f.Alvo = "Security";
            lock (Fontes) { Fontes.Add(f); }
            try
            {
                Regex rx = new Regex(filtro, RegexOptions.Compiled);
                EventLogPropertySelector sel = new EventLogPropertySelector(new string[] {
                    "Event/EventData/Data[@Name='ObjectName']", "Event/EventData/Data[@Name='ProcessName']",
                    "Event/EventData/Data[@Name='SubjectDomainName']", "Event/EventData/Data[@Name='SubjectUserName']" });
                Dictionary<string, long> ja = new Dictionary<string, long>();
                EventLogWatcher w = new EventLogWatcher(new EventLogQuery("Security", PathType.LogName, xpath));
                w.EventRecordWritten += delegate(object s, EventRecordWrittenEventArgs e)
                {
                    if (e.EventRecord == null)
                    {
                        if (e.EventException != null) { f.Erro = e.EventException.Message; }
                        return;
                    }
                    try
                    {
                        IList<object> v = ((EventLogRecord)e.EventRecord).GetPropertyValues(sel);
                        string arq = Convert.ToString(v[0]);
                        if (!rx.IsMatch(arq)) return;
                        Interlocked.Increment(ref f.Recebidos);
                        string prog = Convert.ToString(v[1]);
                        string usu = Convert.ToString(v[2]) + "\\" + Convert.ToString(v[3]);
                        long agora = DateTime.Now.Ticks;
                        lock (ja)
                        {
                            string k = arq + "|" + prog + "|" + usu;
                            long ultimo;
                            if (ja.TryGetValue(k, out ultimo) && agora - ultimo < 600 * TimeSpan.TicksPerSecond) return;
                            if (ja.Count > 5000) ja.Clear();
                            ja[k] = agora;
                        }
                        if (Eventos.Count < MaxFila) Eventos.Enqueue(new string[] { nome, arq, prog, usu });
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

        private static string Hexa(object v)
        {
            if (v == null) return "";
            string s = v as string;
            if (s != null) return s.ToLowerInvariant();
            try { return "0x" + Convert.ToUInt64(v).ToString("x"); } catch { return ""; }
        }

        public void GuardarLogon(string ip, string usuario, string tipo, string logonId, string dominio) { GuardarLogon(ip, usuario, tipo, logonId, dominio, "", ""); }

        // { ip, usuário, tipo, ticks, domínio, nome da máquina, "1" se a mesma entrada já veio há pouco, "1" se usou NTLMv1 }
        public void GuardarLogon(string ip, string usuario, string tipo, string logonId, string dominio, string maquina, string pacote)
        {
            if (String.IsNullOrEmpty(ip) || ip == "-" || ip == "127.0.0.1" || ip == "::1") return;
            long agora = DateTime.Now.Ticks;
            bool v1 = pacote != null && pacote.IndexOf("V1", StringComparison.OrdinalIgnoreCase) >= 0;
            string[] r = new string[] { ip, usuario, tipo, agora.ToString(), dominio ?? "", (maquina ?? "").Trim('\\', ' ', '-'), "", v1 ? "1" : "" };
            lock (origem)
            {
                if (logonId.Length > 0)
                {
                    if (!origem.ContainsKey(logonId)) { ordem.Enqueue(logonId); }
                    origem[logonId] = r;
                    while (ordem.Count > 20000) { origem.Remove(ordem.Dequeue()); }
                }
                long corte = agora - 60 * TimeSpan.TicksPerSecond;
                recentes.RemoveAll(delegate(string[] x) { return Int64.Parse(x[3]) < corte; });
                if (recentes.Count < 2000) recentes.Add(r);
                // Para o histórico basta uma vez a cada 10 minutos por máquina e conta.
                string k = ip + "|" + dominio + "|" + usuario;
                long ultimo;
                bool rep = visto.TryGetValue(k, out ultimo) && agora - ultimo < 600 * TimeSpan.TicksPerSecond;
                // A Área de Trabalho Remota e o NTLMv1 passam mesmo repetidos (uma vez cada): as regras 68 e 69 precisam vê-los.
                string k2 = k + (tipo == "10" ? "|10" : "") + (v1 ? "|v1" : "");
                if (rep && (k2 == k || (visto.TryGetValue(k2, out ultimo) && agora - ultimo < 600 * TimeSpan.TicksPerSecond))) return;
                if (visto.Count > 20000) visto.Clear();
                if (!rep) visto[k] = agora;
                visto[k2] = agora;
                if (rep) r[6] = "1";
            }
            if (Logons.Count < MaxFila) Logons.Enqueue(r);
        }

        // { ip, usuário, tipo, ticks, domínio } da sessão, ou null
        public string[] OrigemLogon(string logonId)
        {
            string[] r;
            lock (origem) { if (logonId != null && origem.TryGetValue(logonId.ToLowerInvariant(), out r)) return r; }
            return null;
        }

        // A única máquina que entrou nos últimos segundos. Com mais de uma, devolve vazio: não chuta.
        public string UltimaOrigem(int segundos)
        {
            long corte = DateTime.Now.Ticks - segundos * TimeSpan.TicksPerSecond;
            string achado = "";
            lock (origem)
            {
                foreach (string[] x in recentes)
                {
                    if (Int64.Parse(x[3]) < corte) continue;
                    if (achado.Length > 0 && achado != x[0]) return "";
                    achado = x[0];
                }
            }
            return achado;
        }

        public string[] ProximoLogon()
        {
            string[] r;
            if (Logons.TryDequeue(out r)) return r;
            return null;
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

    // Cão de guarda: se o laço do PowerShell parar de bater por mais de N segundos (travou numa chamada),
    // registra a etapa no auto.log e encerra o processo; a tarefa agendada liga uma Sentinela nova.
    public static class CaoDeGuarda
    {
        static long ultimo = DateTime.UtcNow.Ticks;
        static string etapa = "inicio";
        static int limite = 300;
        static string log;
        static Timer timer;
        public static void Iniciar(int segundos, string arquivoLog)
        {
            limite = segundos; log = arquivoLog;
            Bater("inicio");
            if (timer == null) timer = new Timer(Conferir, null, 15000, 15000);
        }
        public static void Bater(string e)
        {
            etapa = e;
            Interlocked.Exchange(ref ultimo, DateTime.UtcNow.Ticks);
        }
        public static string Etapa { get { return etapa; } }
        static void Conferir(object o)
        {
            double s = (DateTime.UtcNow.Ticks - Interlocked.Read(ref ultimo)) / (double)TimeSpan.TicksPerSecond;
            if (s < limite) return;
            try { if (log != null) File.AppendAllText(log, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " Sentinela travada em '" + etapa + "' há " + (int)s + " s; encerrando para a tarefa religar." + Environment.NewLine); } catch { }
            try { System.Diagnostics.Process.GetCurrentProcess().Kill(); } catch { Environment.Exit(3); }
        }
    }
}
'@

function Initialize-MDSentinelType {
    if ('MaisDetect.Sentinela' -as [type]) { return }
    if (-not (Import-MDNative)) { throw 'Componente nativo indisponível.' }
}

# ---------------------------------------------------------------------------
# Componente nativo (C#): compilado UMA vez, na instalação, para uma DLL em ProgramData\MaisDetect\nativo.
# Depois só é carregado, sem chamar o compilador (csc.exe), que antivírus como o Trellix costumam segurar.
# Se não houver DLL e o compilador não responder em 90 s, a Sentinela roda no modo reserva (só PowerShell).
# ---------------------------------------------------------------------------

$script:MDNativoOk = $null
$script:MDNativoFalhou = $false
$script:MDSentinelModo = ''
$script:MDSentinelEtapa = ''

$script:MDRedeCs = @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Diagnostics;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MaisDetect
{
    // Olha a tabela de conexões do Windows: quem fala com o serviço de metadados da cloud (4 vezes por segundo),
    // quem chega da internet nas portas de administração (1 vez por segundo), quanto cada programa envia para fora (a cada 5 s)
    // e quando cada programa abre conexão para fora (4 vezes por segundo; conexão mais curta que isso pode escapar).
    public class VigiaRede : IDisposable
    {
        [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr tabela, ref int tam, bool ordem, int familia, int classe, uint res);
        [DllImport("iphlpapi.dll")] static extern uint SetPerTcpConnectionEStats(ref LinhaTcp linha, int tipo, byte[] rw, uint verRw, uint tamRw, uint pos);
        [DllImport("iphlpapi.dll")] static extern uint GetPerTcpConnectionEStats(ref LinhaTcp linha, int tipo, IntPtr rw, uint verRw, uint tamRw, IntPtr ros, uint verRos, uint tamRos, byte[] rod, uint verRod, uint tamRod);

        [StructLayout(LayoutKind.Sequential)]
        public struct LinhaTcp { public uint Estado, IpLocal, PortaLocal, IpRemoto, PortaRemota; }

        class Cx { public LinhaTcp L; public int Pid; }
        class Medida { public long Total; public int Visto; }
        class Envio { public string Caminho; public int Pid; public Queue<object[]> Partes = new Queue<object[]>(); public DateTime AvisadoEm = DateTime.MinValue; }

        const uint Metadados = 0xFEA9FEA9;   // 169.254.169.254 na ordem da rede
        public ConcurrentQueue<string[]> Achados = new ConcurrentQueue<string[]>();
        public volatile string Erro = "";
        public volatile bool Mede = true;
        // Bytes enviados por programa desde a última leitura (aprendizado) e limites próprios de alguns programas (chave em minúsculas).
        readonly ConcurrentDictionary<string, long> uso = new ConcurrentDictionary<string, long>();
        public readonly ConcurrentDictionary<string, long> Limites = new ConcurrentDictionary<string, long>();
        readonly HashSet<int> portas;
        readonly long limite;
        readonly bool verMeta, verPortas, verEnvio, verSaida;
        public bool VeSaida { get { return verSaida; } }
        public volatile bool VerBanco = false;   // programa daqui abrindo muitas conexões num Oracle (regra 60)
        readonly Dictionary<string, DateTime> vistos = new Dictionary<string, DateTime>();
        readonly Dictionary<string, Medida> medidas = new Dictionary<string, Medida>();
        readonly Dictionary<string, Envio> envios = new Dictionary<string, Envio>();
        Thread fio;
        volatile bool parar;
        IntPtr mem = IntPtr.Zero;
        int memTam = 0;
        int volta = 0;

        public VigiaRede(int[] portasAdmin, long limiteBytes, bool metadados, bool porta, bool envio, bool saida)
        {
            portas = new HashSet<int>(portasAdmin);
            limite = limiteBytes; verMeta = metadados; verPortas = porta; verEnvio = envio; verSaida = saida;
        }

        public void Iniciar()
        {
            fio = new Thread(Laco);
            fio.IsBackground = true;
            fio.Name = "MaisDetect-Rede";
            fio.Start();
        }

        static int Porta(uint p) { return (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF)); }
        static string Texto(uint ip) { return (ip & 0xFF) + "." + ((ip >> 8) & 0xFF) + "." + ((ip >> 16) & 0xFF) + "." + (ip >> 24); }

        public static bool DeFora(uint ip)
        {
            uint a = ip & 0xFF, b = (ip >> 8) & 0xFF;
            if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
            if (a == 172 && b >= 16 && b <= 31) return false;
            if (a == 192 && b == 168) return false;
            if (a == 169 && b == 254) return false;
            if (a == 100 && b >= 64 && b <= 127) return false;
            return true;
        }

        List<Cx> Ler()
        {
            List<Cx> l = new List<Cx>();
            for (int t = 0; t < 4; t++)
            {
                int tam = memTam;
                uint r = GetExtendedTcpTable(mem, ref tam, false, 2, 5, 0);
                if (r == 0)
                {
                    int n = Marshal.ReadInt32(mem);
                    for (int i = 0; i < n; i++)
                    {
                        int p = 4 + i * 24;
                        Cx c = new Cx();
                        c.L.Estado = (uint)Marshal.ReadInt32(mem, p);
                        c.L.IpLocal = (uint)Marshal.ReadInt32(mem, p + 4);
                        c.L.PortaLocal = (uint)Marshal.ReadInt32(mem, p + 8);
                        c.L.IpRemoto = (uint)Marshal.ReadInt32(mem, p + 12);
                        c.L.PortaRemota = (uint)Marshal.ReadInt32(mem, p + 16);
                        c.Pid = Marshal.ReadInt32(mem, p + 20);
                        l.Add(c);
                    }
                    return l;
                }
                if (r != 122 && r != 87) { Erro = "GetExtendedTcpTable " + r; return l; }
                if (mem != IntPtr.Zero) Marshal.FreeHGlobal(mem);
                memTam = Math.Max(tam + 16384, 65536);
                mem = Marshal.AllocHGlobal(memTam);
            }
            return l;
        }

        static string Caminho(int pid)
        {
            try { using (Process p = Process.GetProcessById(pid)) { try { return p.MainModule.FileName; } catch { return p.ProcessName; } } }
            catch { return ""; }
        }

        bool Novo(string chave, int minutos)
        {
            DateTime d;
            DateTime agora = DateTime.UtcNow;
            if (vistos.TryGetValue(chave, out d) && d > agora) return false;
            if (vistos.Count > 20000) vistos.Clear();
            vistos[chave] = agora.AddMinutes(minutos);
            return true;
        }

        void Laco()
        {
            while (!parar)
            {
                try
                {
                    volta++;
                    bool umSeg = volta % 4 == 0;
                    if (verMeta || verSaida || VerBanco || (umSeg && (verPortas || (verEnvio && volta % 20 == 0))))
                    {
                        List<Cx> l = Ler();
                        if (verMeta) VerMetadados(l);
                        if (verSaida && (umSeg || l.Count < 4000)) VerSaidas(l);
                        if (VerBanco && (umSeg || l.Count < 4000)) VerOracle(l);
                        if (verPortas && umSeg) VerPortas(l);
                        if (verEnvio && volta % 20 == 0) VerEnvio(l);
                    }
                }
                catch (Exception ex) { Erro = ex.Message; }
                Thread.Sleep(250);
            }
            if (mem != IntPtr.Zero) { Marshal.FreeHGlobal(mem); mem = IntPtr.Zero; memTam = 0; }
        }

        void VerMetadados(List<Cx> l)
        {
            foreach (Cx c in l)
            {
                if (c.L.IpRemoto != Metadados || c.Pid <= 4 || Porta(c.L.PortaRemota) != 80) continue;
                if (!Novo("m" + c.Pid, 10)) continue;
                Achados.Enqueue(new string[] { "meta", c.Pid.ToString(), Caminho(c.Pid) });
            }
        }

        void VerPortas(List<Cx> l)
        {
            foreach (Cx c in l)
            {
                if (c.L.Estado != 5 || !DeFora(c.L.IpRemoto)) continue;
                int p = Porta(c.L.PortaLocal);
                if (!portas.Contains(p) || !Novo("p" + p + "|" + c.L.IpRemoto, 60)) continue;
                Achados.Enqueue(new string[] { "porta", p.ToString(), Texto(c.L.IpRemoto) });
            }
        }

        HashSet<string> bancoAbertas;
        readonly Dictionary<int, Queue<long>> banco = new Dictionary<int, Queue<long>>();
        void VerOracle(List<Cx> l)
        {
            HashSet<string> agora = new HashSet<string>();
            foreach (Cx c in l)
            {
                int p = Porta(c.L.PortaRemota);
                if ((p != 1521 && p != 1522 && p != 1526) || c.L.Estado < 3 || c.L.Estado == 4 || c.L.Estado == 11 || c.Pid <= 4 || (c.L.IpRemoto & 0xFF) == 127) continue;
                string k = c.L.PortaLocal + "|" + c.L.IpRemoto;
                agora.Add(k);
                if (bancoAbertas == null || bancoAbertas.Contains(k)) continue;
                int n = Banco(c.Pid, DateTime.UtcNow.Ticks);
                if (n >= 60 && Novo("o" + c.Pid, 1440)) Achados.Enqueue(new string[] { "oracle", c.Pid.ToString(), CaminhoDe(c.Pid), Texto(c.L.IpRemoto), n.ToString() });
            }
            bancoAbertas = agora;
        }

        // Quantas conexões novas este processo abriu em 5 minutos
        public int Banco(int pid, long ticks)
        {
            Queue<long> q;
            if (!banco.TryGetValue(pid, out q)) { if (banco.Count > 3000) banco.Clear(); q = new Queue<long>(); banco[pid] = q; }
            q.Enqueue(ticks);
            while (ticks - q.Peek() > 5 * TimeSpan.TicksPerMinute) q.Dequeue();
            return q.Count;
        }

        void VerEnvio(List<Cx> l)
        {
            HashSet<int> escuta = new HashSet<int>();
            foreach (Cx c in l) if (c.L.Estado == 2) escuta.Add(Porta(c.L.PortaLocal));
            byte[] rod = new byte[96];
            foreach (Cx c in l)
            {
                // Só conexão que saiu daqui: resposta a visitante de site ou cliente do SQL não é envio.
                if (c.L.Estado != 5 || c.Pid <= 4 || !DeFora(c.L.IpRemoto) || escuta.Contains(Porta(c.L.PortaLocal))) continue;
                string k = c.Pid + "|" + c.L.PortaLocal + "|" + c.L.IpRemoto + "|" + c.L.PortaRemota;
                Medida m;
                if (!medidas.TryGetValue(k, out m))
                {
                    uint r = SetPerTcpConnectionEStats(ref c.L, 1, new byte[] { 1 }, 0, 1, 0);
                    if (r != 0 && r != 1168) { Mede = false; Erro = "SetPerTcpConnectionEStats " + r; }
                    m = new Medida();
                    m.Visto = volta;
                    medidas[k] = m;
                    continue;
                }
                m.Visto = volta;
                if (GetPerTcpConnectionEStats(ref c.L, 1, IntPtr.Zero, 0, 0, IntPtr.Zero, 0, 0, rod, 0, 96) != 0) continue;
                Mede = true;
                long total = BitConverter.ToInt64(rod, 0);
                long mais = total - m.Total;
                m.Total = total;
                if (mais > 0) Somar(c.Pid, Texto(c.L.IpRemoto), mais);
            }
            List<string> velhas = new List<string>();
            foreach (KeyValuePair<string, Medida> x in medidas) if (x.Value.Visto != volta) velhas.Add(x.Key);
            foreach (string x in velhas) medidas.Remove(x);
        }

        // Caminho do programa, guardado por 1 minuto: o Windows reaproveita os números de processo.
        readonly Dictionary<int, KeyValuePair<string, DateTime>> caminhos = new Dictionary<int, KeyValuePair<string, DateTime>>();
        string CaminhoDe(int pid)
        {
            KeyValuePair<string, DateTime> v;
            DateTime agora = DateTime.UtcNow;
            if (caminhos.TryGetValue(pid, out v) && v.Value > agora) return v.Key;
            if (caminhos.Count > 2000) caminhos.Clear();
            string cam = Caminho(pid);
            caminhos[pid] = new KeyValuePair<string, DateTime>(cam, agora.AddSeconds(60));
            return cam;
        }

        // Início das conexões por programa e destino. Estático: a Sentinela refaz a escuta a cada 6 horas e a contagem continua.
        class Batida { public List<long> Quando = new List<long>(); public long Avisado; }
        static readonly Dictionary<string, Batida> batidas = new Dictionary<string, Batida>();
        HashSet<string> abertas;
        // Último programa visto em cada destino. Dois programas no mesmo destino em 2 horas = vazio, não dá para saber de quem é.
        readonly Dictionary<string, KeyValuePair<string, long>> donos = new Dictionary<string, KeyValuePair<string, long>>();
        readonly Dictionary<string, int> donoPid = new Dictionary<string, int>();   // último processo de cada programa

        void Dono(string destino, string cam, int pid)
        {
            KeyValuePair<string, long> d;
            long agora = DateTime.UtcNow.Ticks;
            if (cam.Length == 0) return;
            if (donoPid.Count > 5000) donoPid.Clear();
            donoPid[cam] = pid;
            if (donos.TryGetValue(destino, out d) && agora - d.Value < 2 * TimeSpan.TicksPerHour && !String.Equals(d.Key, cam, StringComparison.OrdinalIgnoreCase)) cam = "";
            else if (donos.Count > 5000) donos.Clear();
            donos[destino] = new KeyValuePair<string, long>(cam, agora);
        }

        void VerSaidas(List<Cx> l)
        {
            HashSet<int> escuta = new HashSet<int>();
            foreach (Cx c in l) if (c.L.Estado == 2) escuta.Add(Porta(c.L.PortaLocal));
            HashSet<string> agora = new HashSet<string>();
            foreach (Cx c in l)
            {
                uint e = c.L.Estado;
                if (e < 3 || e == 4 || e > 11 || !DeFora(c.L.IpRemoto) || escuta.Contains(Porta(c.L.PortaLocal))) continue;
                if (e != 11 && c.Pid <= 4) continue;
                string k = c.L.PortaLocal + "|" + c.L.IpRemoto + "|" + c.L.PortaRemota;
                agora.Add(k);
                if (abertas != null && abertas.Contains(k)) continue;
                if (e == 11)
                {
                    // Já fechou entre duas leituras. O Windows ainda mostra a conexão por um tempo, mas sem o programa:
                    // vale o único programa que falou com este destino há pouco.
                    KeyValuePair<string, long> d;
                    if (abertas == null || !donos.TryGetValue(c.L.IpRemoto + "|" + c.L.PortaRemota, out d) || d.Key.Length == 0 || DateTime.UtcNow.Ticks - d.Value > 2 * TimeSpan.TicksPerHour) continue;
                    Conexao(donoPid.ContainsKey(d.Key) ? donoPid[d.Key] : 0, d.Key, Texto(c.L.IpRemoto) + ":" + Porta(c.L.PortaRemota), DateTime.UtcNow.Ticks);
                    continue;
                }
                Dono(c.L.IpRemoto + "|" + c.L.PortaRemota, CaminhoDe(c.Pid), c.Pid);
                // Na primeira leitura não dá para saber quando cada conexão começou: só vale como uso da internet.
                Conexao(c.Pid, CaminhoDe(c.Pid), Texto(c.L.IpRemoto) + ":" + Porta(c.L.PortaRemota), abertas == null ? 0 : DateTime.UtcNow.Ticks);
            }
            abertas = agora;
        }

        public void Conexao(int pid, string cam, string destino, long ticks)
        {
            if (cam.Length == 0) return;
            string id = cam.ToLowerInvariant();
            if (Novo("n" + id, 1440)) Achados.Enqueue(new string[] { "novo", pid.ToString(), cam, destino });
            if (ticks == 0) return;
            string[] r = null;
            lock (batidas)
            {
                string k = id + "|" + destino;
                Batida b;
                if (!batidas.TryGetValue(k, out b))
                {
                    if (batidas.Count > 5000)
                    {
                        List<string> velhas = new List<string>();
                        foreach (KeyValuePair<string, Batida> x in batidas) if (ticks - x.Value.Quando[x.Value.Quando.Count - 1] > TimeSpan.TicksPerHour) velhas.Add(x.Key);
                        foreach (string x in velhas) batidas.Remove(x);
                        if (batidas.Count > 5000) batidas.Clear();
                    }
                    b = new Batida();
                    batidas[k] = b;
                }
                // Duas conexões juntas contam como uma chamada.
                if (b.Quando.Count > 0 && ticks - b.Quando[b.Quando.Count - 1] < 2 * TimeSpan.TicksPerSecond) return;
                b.Quando.Add(ticks);
                while (b.Quando.Count > 400 || ticks - b.Quando[0] > 7 * TimeSpan.TicksPerHour) b.Quando.RemoveAt(0);
                if (ticks - b.Avisado < TimeSpan.TicksPerDay) return;
                r = Ritmo(b.Quando);
                if (r != null) b.Avisado = ticks;
            }
            if (r != null) Achados.Enqueue(new string[] { "batida", pid.ToString(), cam, destino, r[0], r[1], r[2], r[3] });
        }

        // null = sem ritmo. Senão { quantas, intervalo em segundos, variação em %, minutos do começo ao fim }.
        // 12 ou mais chamadas em pelo menos 1 hora, de 10 s a 30 min entre elas, com até 15% de variação.
        // A leitura pode perder uma conexão curta: um intervalo de 2 ou 3 vezes o normal vale como chamada perdida, até 1 em cada 4.
        public static string[] Ritmo(List<long> q)
        {
            int n = q.Count - 1;
            if (n < 11 || q[n] - q[0] < TimeSpan.TicksPerHour) return null;
            double[] d = new double[n];
            for (int i = 0; i < n; i++) d[i] = (q[i + 1] - q[i]) / (double)TimeSpan.TicksPerSecond;
            double[] o = (double[])d.Clone();
            Array.Sort(o);
            double meio = o[n / 2];
            if (meio < 10 || meio > 1800) return null;
            int perdidas = 0;
            double soma = 0;
            for (int i = 0; i < n; i++)
            {
                int k = (int)Math.Round(d[i] / meio);
                if (k == 2 || k == 3) { d[i] /= k; perdidas++; }
                soma += d[i];
            }
            if (perdidas * 4 > n) return null;
            double media = soma / n, v = 0;
            foreach (double x in d) v += (x - media) * (x - media);
            double desvio = Math.Sqrt(v / n) / media;
            if (media < 10 || media > 1800 || desvio > 0.15) return null;
            return new string[] { q.Count.ToString(), ((int)Math.Round(media)).ToString(), ((int)Math.Round(desvio * 100)).ToString(), ((int)((q[n] - q[0]) / TimeSpan.TicksPerMinute)).ToString() };
        }

        public void Somar(int pid, string ip, long bytes)
        {
            string cam = CaminhoDe(pid);
            if (cam.Length == 0) return;
            if (uso.Count < 2000 || uso.ContainsKey(cam)) uso.AddOrUpdate(cam, bytes, delegate(string k, long v) { return v + bytes; });
            Envio e;
            if (!envios.TryGetValue(cam, out e)) { if (envios.Count > 2000) envios.Clear(); e = new Envio(); e.Caminho = cam; envios[cam] = e; }
            e.Pid = pid;
            DateTime agora = DateTime.UtcNow;
            e.Partes.Enqueue(new object[] { agora, ip, bytes });
            while (e.Partes.Count > 0 && (agora - (DateTime)e.Partes.Peek()[0]).TotalMinutes > 60) e.Partes.Dequeue();
            long soma = 0;
            Dictionary<string, long> por = new Dictionary<string, long>();
            foreach (object[] x in e.Partes) { long b = (long)x[2]; soma += b; long v; por.TryGetValue((string)x[1], out v); por[(string)x[1]] = v + b; }
            long lim;
            if (!Limites.TryGetValue(cam.ToLowerInvariant(), out lim)) lim = limite;
            if (soma < lim || (agora - e.AvisadoEm).TotalMinutes < 60) return;
            e.AvisadoEm = agora;
            string maior = ""; long mv = -1;
            foreach (KeyValuePair<string, long> x in por) if (x.Value > mv) { mv = x.Value; maior = x.Key; }
            Achados.Enqueue(new string[] { "envio", pid.ToString(), cam, maior, soma.ToString(), por.Count.ToString() });
        }

        public string[] ProximoUso()
        {
            foreach (KeyValuePair<string, long> x in uso)
            {
                long b;
                if (uso.TryRemove(x.Key, out b)) return new string[] { x.Key, b.ToString() };
            }
            return null;
        }

        public string[] Proximo()
        {
            string[] r;
            if (Achados.TryDequeue(out r)) return r;
            return null;
        }

        public void Dispose() { parar = true; }
    }

    // Sessões abertas e donos dos programas, pela interface do próprio Windows (o quser muda com o idioma e não existe em toda edição)
    public static class Sessoes
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct INFO { public int Id; public IntPtr Nome; public int Estado; }
        [StructLayout(LayoutKind.Sequential)] struct PROC { public int Sessao; public int Pid; public IntPtr Nome; public IntPtr Sid; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINFO
        {
            public int Estado, Sessao, BytesEntrada, BytesSaida, QuadrosEntrada, QuadrosSaida, CompEntrada, CompSaida;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Estacao;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string Dominio;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string Usuario;
            public long Conectou, Desconectou, UltimaEntrada, Logon, Agora;
        }
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool WTSEnumerateSessionsW(IntPtr h, int r, int v, out IntPtr p, out int n);
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool WTSQuerySessionInformationW(IntPtr h, int s, int c, out IntPtr p, out int n);
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool WTSEnumerateProcessesW(IntPtr h, int r, int v, out IntPtr p, out int n);
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSLogoffSession(IntPtr h, int s, bool espera);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);

        static string Texto(int s, int c)
        {
            IntPtr p; int n;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, s, c, out p, out n)) return "";
            try { return Marshal.PtrToStringUni(p) ?? ""; } finally { WTSFreeMemory(p); }
        }
        static string Ip(int s)
        {
            IntPtr p; int n;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, s, 14, out p, out n)) return "";
            try
            {
                if (n < 8 || Marshal.ReadInt32(p) != 2) return "";
                return Marshal.ReadByte(p, 6) + "." + Marshal.ReadByte(p, 7) + "." + Marshal.ReadByte(p, 8) + "." + Marshal.ReadByte(p, 9);
            }
            finally { WTSFreeMemory(p); }
        }
        static string Hora(long t)
        {
            if (t <= 0) return "";
            try { return DateTime.FromFileTimeUtc(t).ToString("yyyy-MM-ddTHH:mm:ss", System.Globalization.CultureInfo.InvariantCulture) + "Z"; } catch (ArgumentException) { return ""; }
        }

        // número, usuário, situação, máquina de onde veio, IP de onde veio, desde quando, sem uso desde
        public static string[][] Listar()
        {
            List<string[]> l = new List<string[]>();
            IntPtr p; int n;
            if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out p, out n)) return l.ToArray();
            try
            {
                int tam = Marshal.SizeOf(typeof(INFO));
                for (int i = 0; i < n; i++)
                {
                    INFO s = (INFO)Marshal.PtrToStructure(new IntPtr(p.ToInt64() + (long)i * tam), typeof(INFO));
                    string u = Texto(s.Id, 5);
                    if (u.Length == 0) continue;
                    string d = Texto(s.Id, 7), desde = "", parada = "";
                    IntPtr q; int m;
                    if (WTSQuerySessionInformationW(IntPtr.Zero, s.Id, 24, out q, out m))
                    {
                        try
                        {
                            WINFO w = (WINFO)Marshal.PtrToStructure(q, typeof(WINFO));
                            desde = Hora(w.Logon);
                            if (s.Estado != 0) parada = Hora(w.Desconectou);
                            else if (w.UltimaEntrada > 0 && w.Agora - w.UltimaEntrada > 3000000000L) parada = Hora(w.UltimaEntrada);
                        }
                        finally { WTSFreeMemory(q); }
                    }
                    l.Add(new string[] { s.Id.ToString(), d.Length > 0 ? d + "\\" + u : u, s.Estado == 0 ? "Ativa" : s.Estado == 4 ? "Desconectada" : "Outra", Texto(s.Id, 10), Ip(s.Id), desde, parada });
                }
            }
            finally { WTSFreeMemory(p); }
            return l.ToArray();
        }

        public static string[][] Donos()
        {
            List<string[]> l = new List<string[]>();
            IntPtr p; int n;
            if (!WTSEnumerateProcessesW(IntPtr.Zero, 0, 1, out p, out n)) return l.ToArray();
            try
            {
                int tam = Marshal.SizeOf(typeof(PROC));
                for (int i = 0; i < n; i++)
                {
                    PROC x = (PROC)Marshal.PtrToStructure(new IntPtr(p.ToInt64() + (long)i * tam), typeof(PROC));
                    if (x.Sid == IntPtr.Zero) continue;
                    try { l.Add(new string[] { x.Pid.ToString(), new System.Security.Principal.SecurityIdentifier(x.Sid).Value }); } catch (ArgumentException) { }
                }
            }
            finally { WTSFreeMemory(p); }
            return l.ToArray();
        }

        public static bool Derrubar(int sessao) { return WTSLogoffSession(IntPtr.Zero, sessao, false); }
    }

    // Conversa curta com a Central, sem prender a Sentinela. Com certificado próprio, só aceita a impressão digital combinada.
    public static class CentralHttp
    {
        public static Task<string[]> Enviar(string url, string token, string pin, string corpo)
        {
            return Task.Factory.StartNew<string[]>(delegate { return Pedir(url, token, pin, corpo, 20000); });
        }

        // Conexão que fica esperando uma ordem do SOC: linha própria, para não ocupar as do envio.
        public static Task<string[]> Esperar(string url, string token, string pin, string corpo, int ms)
        {
            return Task.Factory.StartNew<string[]>(delegate { return Pedir(url, token, pin, corpo, ms); }, TaskCreationOptions.LongRunning);
        }

        static string[] Pedir(string url, string token, string pin, string corpo, int ms)
        {
            try
            {
                ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072;
                HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url);
                r.Method = "POST";
                r.ContentType = "application/json; charset=utf-8";
                r.Timeout = ms;
                r.ReadWriteTimeout = ms;
                r.AllowAutoRedirect = false;
                if (r.ServicePoint.ConnectionLimit < 6) r.ServicePoint.ConnectionLimit = 6;
                r.UserAgent = "MaisDetect-Sentinela";
                r.Headers["Authorization"] = "Bearer " + token;
                string alvo = (pin ?? "").Replace(":", "").Replace(" ", "").ToUpperInvariant();
                if (alvo.Length > 0)
                {
                    r.ServerCertificateValidationCallback = delegate(object s, X509Certificate cert, X509Chain chain, SslPolicyErrors erros)
                    {
                        if (cert == null) return false;
                        using (SHA256 sha = SHA256.Create()) { return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "") == alvo; }
                    };
                }
                byte[] b = Encoding.UTF8.GetBytes(corpo);
                r.ContentLength = b.Length;
                using (Stream s = r.GetRequestStream()) { s.Write(b, 0, b.Length); }
                using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    return new string[] { ((int)resp.StatusCode).ToString(), sr.ReadToEnd() };
                }
            }
            catch (WebException ex)
            {
                HttpWebResponse resp = ex.Response as HttpWebResponse;
                if (resp != null) { int c = (int)resp.StatusCode; resp.Close(); return new string[] { c.ToString(), ex.Message }; }
                return new string[] { "0", ex.Message };
            }
            catch (Exception ex) { return new string[] { "0", ex.Message }; }
        }
    }
}
'@

$script:MDCompartCs = @'
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace MaisDetect
{
    // Pastas compartilhadas (regra 63): duas vezes por segundo lê quais arquivos estão abertos pela rede e por quem.
    // Não liga auditoria nem mexe em permissão. Arquivo aberto e fechado entre duas leituras escapa: os limites já contam com isso.
    public class VigiaCompart : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)] struct ARQ { public uint Id, Permissao, Travas; public IntPtr Caminho, Usuario; }
        [StructLayout(LayoutKind.Sequential)] struct SES { public IntPtr Maquina, Usuario; public uint Tempo, Parada; }
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetFileEnum(string s, string b, string u, int nivel, out IntPtr buf, int max, out int lidos, out int total, ref IntPtr volta);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetSessionEnum(string s, string c, string u, int nivel, out IntPtr buf, int max, out int lidos, out int total, ref IntPtr volta);
        [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr b);

        public class Uso { public Dictionary<string, long> Arq = new Dictionary<string, long>(); public Queue<long> Novos = new Queue<long>(); public long Avisado; }
        class Pasta { public string Nome, Raiz; public Queue<KeyValuePair<long, string>> Fora = new Queue<KeyValuePair<long, string>>(); public long Avisado; }

        public ConcurrentQueue<string[]> Achados = new ConcurrentQueue<string[]>();
        public int LimiteLer = 60, LimiteApagar = 100;
        public volatile string Erro = "";
        readonly List<Pasta> pastas = new List<Pasta>();
        readonly Dictionary<string, Uso> usos = new Dictionary<string, Uso>(StringComparer.OrdinalIgnoreCase);
        // Quem abriu cada caminho por último
        readonly Dictionary<string, KeyValuePair<string, long>> recentes = new Dictionary<string, KeyValuePair<string, long>>();
        readonly Dictionary<string, long> dumps = new Dictionary<string, long>();
        readonly object trava = new object();
        long urgente;
        Thread fio;
        volatile bool parar;
        // Programa e arquivo de trabalho do próprio sistema: uma rotina do Winthor abre vários.
        static readonly HashSet<string> fora = new HashSet<string>(new string[] { ".exe", ".dll", ".bpl", ".ocx", ".ini", ".cfg", ".tmp", ".temp", ".log", ".lnk", ".ico", ".lck", ".lock", ".ldb", ".laccdb", ".db", ".bak~", ".ds_store", ".manifest", ".mui", ".ttf", ".fon" }, StringComparer.OrdinalIgnoreCase);

        public VigiaCompart(string[] nomes, string[] caminhos) { Definir(nomes, caminhos); }

        // Troca a lista de pastas (compartilhamento criado ou removido)
        public void Definir(string[] nomes, string[] caminhos)
        {
            lock (trava)
            {
                pastas.Clear();
                for (int i = 0; i < caminhos.Length; i++) { Pasta p = new Pasta(); p.Nome = nomes[i]; p.Raiz = caminhos[i].TrimEnd('\\').ToLowerInvariant() + "\\"; pastas.Add(p); }
                pastas.Sort(delegate(Pasta a, Pasta b) { return b.Raiz.Length - a.Raiz.Length; });
            }
        }

        public void Iniciar() { fio = new Thread(Laco); fio.IsBackground = true; fio.Name = "MaisDetect-Compart"; fio.Start(); }

        void Laco()
        {
            while (!parar)
            {
                int espera = 500;
                try
                {
                    System.Diagnostics.Stopwatch t = System.Diagnostics.Stopwatch.StartNew();
                    Ler();
                    if (DateTime.Now.Ticks < Interlocked.Read(ref urgente)) espera = 15;
                    // Servidor com muitos arquivos abertos: gasta no máximo uns 5% de um núcleo.
                    espera = Math.Min(10000, Math.Max(espera, (int)t.ElapsedMilliseconds * 20));
                }
                catch (Exception ex) { Erro = ex.Message; espera = 5000; }
                Thread.Sleep(espera);
            }
        }

        void Ler()
        {
            IntPtr volta = IntPtr.Zero;
            int r;
            do
            {
                IntPtr buf; int n, total;
                r = NetFileEnum(null, null, null, 3, out buf, 1 << 20, out n, out total, ref volta);
                if (r != 0 && r != 234) { Erro = "NetFileEnum " + r; if (buf != IntPtr.Zero) NetApiBufferFree(buf); return; }
                try
                {
                    int tam = Marshal.SizeOf(typeof(ARQ));
                    for (int i = 0; i < n; i++)
                    {
                        ARQ a = (ARQ)Marshal.PtrToStructure(new IntPtr(buf.ToInt64() + (long)i * tam), typeof(ARQ));
                        Aberto(Marshal.PtrToStringUni(a.Usuario), Marshal.PtrToStringUni(a.Caminho), DateTime.Now.Ticks);
                    }
                }
                finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
            } while (r == 234 && volta != IntPtr.Zero && !parar);
        }

        Pasta De(string baixo) { foreach (Pasta p in pastas) if (baixo.StartsWith(p.Raiz, StringComparison.Ordinal)) return p; return null; }
        static string Ext(string c) { int i = c.LastIndexOf('.'), b = c.LastIndexOf('\\'); return i > b + 1 && c.Length - i <= 12 ? c.Substring(i) : ""; }

        // Um arquivo ou pasta visto aberto pela rede
        public void Aberto(string usuario, string caminho, long agora)
        {
            if (String.IsNullOrEmpty(usuario) || usuario.EndsWith("$") || String.IsNullOrEmpty(caminho) || caminho.Length < 4 || caminho[1] != ':') return;
            string c = caminho.TrimEnd('\\').ToLowerInvariant();
            lock (trava)
            {
                if (recentes.Count > 30000) recentes.Clear();
                recentes[c] = new KeyValuePair<string, long>(usuario, agora);
                Pasta p = De(c);
                if (p == null) return;
                string e = Ext(c);
                if (e.Length == 0 || fora.Contains(e) || c.IndexOf("\\~$", StringComparison.Ordinal) >= 0) return;
                if (e == ".dmp" || e == ".expdp" || c.EndsWith(".dmp.gz") || c.EndsWith(".dmp.zip") || c.EndsWith(".dmp.rar") || c.EndsWith(".dmp.7z"))
                {
                    long d; string k = usuario.ToLowerInvariant() + "|" + c;
                    if (!dumps.TryGetValue(k, out d) || agora - d > TimeSpan.TicksPerDay) { if (dumps.Count > 5000) dumps.Clear(); dumps[k] = agora; Achados.Enqueue(new string[] { "dump", usuario, caminho }); }
                }
                Uso u;
                if (!usos.TryGetValue(usuario, out u)) { if (usos.Count > 5000) usos.Clear(); u = new Uso(); usos[usuario] = u; }
                long antes;
                if (!u.Arq.TryGetValue(c, out antes) || agora - antes > 2 * TimeSpan.TicksPerMinute)
                {
                    // Três arquivos novos em 3 segundos: olha mais vezes, para não perder uma cópia rápida.
                    u.Novos.Enqueue(agora);
                    while (u.Novos.Count > 3) u.Novos.Dequeue();
                    if (u.Novos.Count == 3 && agora - u.Novos.Peek() < 3 * TimeSpan.TicksPerSecond) Interlocked.Exchange(ref urgente, DateTime.Now.Ticks + 10 * TimeSpan.TicksPerSecond);
                }
                u.Arq[c] = agora;
                if (u.Arq.Count < LimiteLer) return;
                long corte = agora - 2 * TimeSpan.TicksPerMinute;
                List<string> velhos = new List<string>();
                foreach (KeyValuePair<string, long> x in u.Arq) if (x.Value < corte) velhos.Add(x.Key);
                foreach (string x in velhos) u.Arq.Remove(x);
                if (u.Arq.Count < LimiteLer || agora - u.Avisado < TimeSpan.TicksPerHour) return;
                u.Avisado = agora;
                Achados.Enqueue(new string[] { "leu", usuario, u.Arq.Count.ToString(), p.Nome, caminho });
            }
        }

        // Arquivo apagado ou tirado da pasta (vem da vigia de pastas)
        public void Apagou(string caminho) { Apagou(caminho, DateTime.Now.Ticks); }
        public void Apagou(string caminho, long agora)
        {
            string c = caminho.ToLowerInvariant();
            string e = Ext(c);
            if (fora.Contains(e) || c.IndexOf("\\~", StringComparison.Ordinal) >= 0) return;
            lock (trava)
            {
                Pasta p = De(c);
                if (p == null) return;
                p.Fora.Enqueue(new KeyValuePair<long, string>(agora, c));
                while (agora - p.Fora.Peek().Key > 2 * TimeSpan.TicksPerMinute) p.Fora.Dequeue();
                if (p.Fora.Count >= 10) Interlocked.Exchange(ref urgente, DateTime.Now.Ticks + 10 * TimeSpan.TicksPerSecond);
                if (p.Fora.Count < LimiteApagar || agora - p.Avisado < 30 * TimeSpan.TicksPerMinute) return;
                p.Avisado = agora;
                // Quem estava com esses arquivos abertos na hora. Sem nenhum, quem tinha a pasta deles aberta.
                Dictionary<string, int> votos = new Dictionary<string, int>(), pasta = new Dictionary<string, int>();
                HashSet<string> dirs = new HashSet<string>();
                foreach (KeyValuePair<long, string> x in p.Fora)
                {
                    Votar(votos, x.Value, x.Key, 15);
                    int b = x.Value.LastIndexOf('\\');
                    if (b > 0 && dirs.Add(x.Value.Substring(0, b))) Votar(pasta, x.Value.Substring(0, b), x.Key, 120);
                }
                Dictionary<string, int> v = votos.Count > 0 ? votos : pasta;
                // Exclusão rápida não chega a ser vista: vale quem usou esse compartilhamento no último minuto, sem certeza.
                if (v.Count == 0) foreach (KeyValuePair<string, KeyValuePair<string, long>> x in recentes)
                    if (agora - x.Value.Value < TimeSpan.TicksPerMinute && (x.Key + "\\").StartsWith(p.Raiz, StringComparison.Ordinal)) { int n; v.TryGetValue(x.Value.Key, out n); v[x.Value.Key] = n + 1; }
                List<string> l = new List<string>(v.Keys);
                l.Sort(delegate(string a, string b) { return v[b] - v[a]; });
                if (l.Count > 5) l.RemoveRange(5, l.Count - 5);
                Achados.Enqueue(new string[] { "apagou", String.Join(";", l.ToArray()), p.Fora.Count.ToString(), p.Nome, caminho, votos.Count > 0 ? "1" : "" });
            }
        }

        void Votar(Dictionary<string, int> v, string c, long quando, int segundos)
        {
            KeyValuePair<string, long> d;
            if (!recentes.TryGetValue(c, out d) || Math.Abs(quando - d.Value) > segundos * TimeSpan.TicksPerSecond) return;
            int n; v.TryGetValue(d.Key, out n); v[d.Key] = n + 1;
        }

        // Último usuário da rede que abriu este arquivo há menos de 15 minutos, ou vazio
        public string Quem(string caminho)
        {
            KeyValuePair<string, long> d;
            lock (trava) { if (recentes.TryGetValue(caminho.ToLowerInvariant(), out d) && DateTime.Now.Ticks - d.Value < 15 * TimeSpan.TicksPerMinute) return d.Key; }
            return "";
        }

        // Máquinas de onde este usuário está com pastas abertas agora
        public static string[] Maquinas(string usuario)
        {
            List<string> l = new List<string>();
            IntPtr buf, volta = IntPtr.Zero; int n, total;
            int r = NetSessionEnum(null, null, null, 10, out buf, -1, out n, out total, ref volta);
            try
            {
                if (r != 0 && r != 234) return l.ToArray();
                int tam = Marshal.SizeOf(typeof(SES));
                for (int i = 0; i < n; i++)
                {
                    SES s = (SES)Marshal.PtrToStructure(new IntPtr(buf.ToInt64() + (long)i * tam), typeof(SES));
                    string m = (Marshal.PtrToStringUni(s.Maquina) ?? "").TrimStart('\\').Trim('[', ']');
                    if (m.Length > 0 && String.Equals(Marshal.PtrToStringUni(s.Usuario), usuario, StringComparison.OrdinalIgnoreCase) && !l.Contains(m)) l.Add(m);
                }
            }
            finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
            return l.ToArray();
        }

        public string[] Proximo() { string[] r; return Achados.TryDequeue(out r) ? r : null; }
        public void Dispose() { parar = true; }
    }

    // Placa de rede (MAC) de cada vizinho: identifica a máquina mesmo quando o IP muda.
    public static class Vizinhos
    {
        [DllImport("iphlpapi.dll")] static extern int GetIpNetTable(IntPtr t, ref int tam, bool ordem);
        public static string[][] Ler()
        {
            List<string[]> l = new List<string[]>();
            int tam = 0;
            GetIpNetTable(IntPtr.Zero, ref tam, false);
            if (tam <= 0) return l.ToArray();
            tam += 4096;
            IntPtr m = Marshal.AllocHGlobal(tam);
            try
            {
                if (GetIpNetTable(m, ref tam, false) != 0) return l.ToArray();
                int n = Marshal.ReadInt32(m);
                for (int i = 0; i < n; i++)
                {
                    int p = 4 + i * 24;
                    if (Marshal.ReadInt32(m, p + 4) != 6 || Marshal.ReadInt32(m, p + 20) == 2) continue;
                    string mac = "";
                    for (int j = 0; j < 6; j++) mac += Marshal.ReadByte(m, p + 8 + j).ToString("X2");
                    if (mac == "000000000000" || mac == "FFFFFFFFFFFF" || (Marshal.ReadByte(m, p + 8) & 1) == 1) continue;
                    l.Add(new string[] { Marshal.ReadByte(m, p + 16) + "." + Marshal.ReadByte(m, p + 17) + "." + Marshal.ReadByte(m, p + 18) + "." + Marshal.ReadByte(m, p + 19), mac });
                }
            }
            finally { Marshal.FreeHGlobal(m); }
            return l.ToArray();
        }
    }

    // Lista os programas de uma árvore de pastas, fora do laço da Sentinela: "caminho|tamanho|data". Só nome, tamanho e data.
    public static class ListaProgramas
    {
        public static Task<string[]> Ler(string[] raizes, string[] extensoes, int maximo)
        {
            return Task.Factory.StartNew<string[]>(delegate
            {
                HashSet<string> ext = new HashSet<string>(extensoes, StringComparer.OrdinalIgnoreCase);
                List<string> l = new List<string>();
                Stack<DirectoryInfo> fila = new Stack<DirectoryInfo>();
                foreach (string r in raizes) fila.Push(new DirectoryInfo(r));
                while (fila.Count > 0 && l.Count < maximo)
                {
                    try
                    {
                        foreach (FileSystemInfo f in fila.Pop().EnumerateFileSystemInfos())
                        {
                            DirectoryInfo d = f as DirectoryInfo;
                            if (d != null) { if ((d.Attributes & FileAttributes.ReparsePoint) == 0) fila.Push(d); continue; }
                            if (ext.Contains(f.Extension)) l.Add(f.FullName + "|" + ((FileInfo)f).Length + "|" + f.LastWriteTimeUtc.Ticks);
                        }
                    }
                    catch (IOException) { } catch (UnauthorizedAccessException) { }
                }
                return l.ToArray();
            }, TaskCreationOptions.LongRunning);
        }
    }
}
'@

$script:MDProcCtlCs = @'
namespace MaisDetect
{
    public static class ProcCtl
    {
        [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr handle);
        [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
    }
}
'@

function Get-MDNativeSource {
    # Um fonte só: usings no topo, depois os namespaces da Sentinela, da auditoria e do controle de processos.
    $usings = New-Object System.Collections.Generic.List[string]
    $corpo = New-Object System.Text.StringBuilder
    foreach ($fonte in @($script:MDSentinelCs, $script:MDAuditCs, $script:MDProcCtlCs, $script:MDRedeCs, $script:MDCompartCs)) {
        foreach ($linha in ($fonte -split "`r?`n")) {
            if ($linha -match '^\s*using\s+[\w.]+\s*;\s*$') { $u = $linha.Trim(); if (-not $usings.Contains($u)) { $usings.Add($u) } }
            else { [void]$corpo.AppendLine($linha) }
        }
    }
    foreach ($u in @('using System;', 'using System.Runtime.InteropServices;')) { if (-not $usings.Contains($u)) { $usings.Insert(0, $u) } }
    return (($usings -join "`r`n") + "`r`n" + $corpo.ToString())
}

function Get-MDNativePath {
    $src = Get-MDNativeSource
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $h = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($src))).Replace('-', '').Substring(0, 16) } finally { $sha.Dispose() }
    return (Join-Path (Get-MDDataPath) "nativo\MaisDetect.Nativo.$h.dll")
}

function Import-MDNative {
    <#
        Carrega o componente nativo. Usa a DLL já compilada; sem ela, compila (com tempo-limite) e guarda a DLL.
        Devolve $true se os tipos MaisDetect.* estão prontos.
    #>
    param([int]$TempoLimite = 90, [switch]$SemCompilar, [switch]$Forcar)
    if (('MaisDetect.Sentinela' -as [type]) -and ('MaisDetect.Auditoria' -as [type]) -and ('MaisDetect.ProcCtl' -as [type]) -and ('MaisDetect.VigiaRede' -as [type])) { return $true }
    $dll = Get-MDNativePath
    if (Test-Path -LiteralPath $dll) {
        try { Add-Type -Path $dll -ErrorAction Stop; return $true }
        catch { Write-MDLog "Componente nativo: não carregou $dll ($($_.Exception.Message)); compilando de novo." }
    }
    if ($SemCompilar) { return $false }
    # Já tentou e o compilador não respondeu neste processo: não trava de novo (ex.: no meio de um ataque).
    if ((Get-Variable -Name MDNativoFalhou -Scope Script -ErrorAction SilentlyContinue) -and $script:MDNativoFalhou) { return $false }
    $script:MDNativoFalhou = $true
    $pasta = Split-Path -Parent $dll
    if (-not (Test-Path -LiteralPath $pasta)) { New-Item -ItemType Directory -Path $pasta -Force | Out-Null }
    # Falhou há pouco (em qualquer processo): não chama o compilador de novo a cada reinício da Sentinela.
    # A instalação (-Forcar) sempre tenta. A marca fica se o processo morrer no meio da compilação.
    $marca = Join-Path $pasta 'falhou.txt'
    $nomeDll = Split-Path -Leaf $dll
    if (-not $Forcar -and (Test-Path -LiteralPath $marca)) {
        $mi = Get-Item -LiteralPath $marca
        $conteudoMarca = [string](Get-Content -LiteralPath $marca -Raw -ErrorAction SilentlyContinue)
        if ($conteudoMarca.Trim() -eq $nomeDll -and ((Get-Date) - $mi.LastWriteTime).TotalHours -lt 6) { return $false }
    }
    try { Set-Content -LiteralPath $marca -Value $nomeDll -Encoding ASCII } catch { }
    $tmp = Join-Path $pasta ("compilando-{0}.dll" -f (New-MDId))
    $refs = @([System.Diagnostics.Eventing.Reader.EventLogWatcher].Assembly.Location)
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript('param($s, $r, $o) Add-Type -TypeDefinition $s -ReferencedAssemblies $r -OutputAssembly $o -OutputType Library -ErrorAction Stop')
        [void]$ps.AddArgument((Get-MDNativeSource)); [void]$ps.AddArgument($refs); [void]$ps.AddArgument($tmp)
        $h = $ps.BeginInvoke()
        if (-not $h.AsyncWaitHandle.WaitOne($TempoLimite * 1000)) {
            # Compilador preso (antivírus?): encerra o csc.exe filho deste processo e desiste.
            try {
                foreach ($c in @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$PID" -OperationTimeoutSec 15 -ErrorAction Stop)) {
                    if ($c.Name -in 'csc.exe', 'cvtres.exe') { Stop-Process -Id $c.ProcessId -Force -ErrorAction SilentlyContinue }
                }
            } catch { }
            Write-MDLog "Componente nativo: o compilador (csc.exe) não respondeu em $TempoLimite s. Antivírus segurando? Seguindo sem ele."
            return $false
        }
        $ps.EndInvoke($h) | Out-Null
        if ($ps.HadErrors -or -not (Test-Path -LiteralPath $tmp)) {
            $msg = ($ps.Streams.Error | ForEach-Object { $_.ToString() }) -join ' | '
            Write-MDLog "Componente nativo: falha ao compilar: $msg"
            return $false
        }
    } catch {
        Write-MDLog "Componente nativo: falha ao compilar: $($_.Exception.Message)"
        return $false
    } finally { if ($h -and $h.IsCompleted) { try { $ps.Dispose() } catch { } } }   # preso no compilador: Dispose travaria junto
    try { Move-Item -LiteralPath $tmp -Destination $dll -Force -ErrorAction Stop } catch { $dll = $tmp }
    # DLLs de versões anteriores (as que ainda estão em uso ficam para a próxima).
    foreach ($velha in @(Get-ChildItem -LiteralPath $pasta -Filter '*.dll' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $dll })) {
        Remove-Item -LiteralPath $velha.FullName -Force -ErrorAction SilentlyContinue
    }
    try { Add-Type -Path $dll -ErrorAction Stop; $script:MDNativoFalhou = $false; Remove-Item -LiteralPath $marca -Force -ErrorAction SilentlyContinue; Write-MDLog "Componente nativo compilado: $dll"; return $true }
    catch { Write-MDLog "Componente nativo: compilou mas não carregou: $($_.Exception.Message)"; return $false }
}

function Test-MDNativeReady {
    return (Test-Path -LiteralPath (Get-MDNativePath))
}

# Leitura do começo do arquivo e entropia: usa o nativo se estiver carregado, senão PowerShell puro.
function Read-MDFileStart {
    param([string]$Caminho, [int]$Bytes = 4096)
    if ('MaisDetect.Conteudo' -as [type]) {
        $nb = [MaisDetect.Conteudo]::Inicio($Caminho, $Bytes)
        if ($null -eq $nb) { return $null }
        return ,$nb
    }
    try {
        $fs = [IO.File]::Open($Caminho, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
        try {
            $n = [int][Math]::Min([long]$Bytes, $fs.Length)
            $b = New-Object byte[] $n
            $lidos = 0
            while ($lidos -lt $n) { $r = $fs.Read($b, $lidos, $n - $lidos); if ($r -le 0) { break }; $lidos += $r }
            if ($lidos -lt $n) { [Array]::Resize([ref]$b, $lidos) }
            return ,$b
        } finally { $fs.Dispose() }
    } catch { return $null }
}

function Get-MDEntropy {
    param([byte[]]$Bytes)
    if ('MaisDetect.Conteudo' -as [type]) { return [MaisDetect.Conteudo]::Entropia($Bytes) }
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return 0.0 }
    $c = New-Object int[] 256
    foreach ($x in $Bytes) { $c[$x]++ }
    $h = 0.0
    $n = [double]$Bytes.Length
    foreach ($v in $c) { if ($v -gt 0) { $p = $v / $n; $h -= $p * [Math]::Log($p, 2) } }
    return $h
}

function New-MDSentinelPS {
    <#
        Modo reserva da Sentinela, sem compilador: mesmos métodos da classe C# (VigiarLog, VigiarPasta,
        ProximoEvento, ProximoArquivo, Dispose), usando Register-ObjectEvent e a fila de eventos do PowerShell.
    #>
    param([string]$Ignorar)
    $o = New-Object PSObject
    $o | Add-Member -NotePropertyName Fontes -NotePropertyValue (New-Object System.Collections.ArrayList)
    $o | Add-Member -NotePropertyName Descartados -NotePropertyValue ([long]0)
    $o | Add-Member -NotePropertyName Estouros -NotePropertyValue ([long]0)
    $o | Add-Member -NotePropertyName Ignorar -NotePropertyValue $Ignorar
    $o | Add-Member -NotePropertyName Ids -NotePropertyValue (New-Object System.Collections.ArrayList)
    $o | Add-Member -NotePropertyName Objetos -NotePropertyValue (New-Object System.Collections.ArrayList)
    $o | Add-Member -NotePropertyName FilaEventos -NotePropertyValue (New-Object System.Collections.Queue)
    $o | Add-Member -NotePropertyName FilaArquivos -NotePropertyValue (New-Object System.Collections.Queue)
    $o | Add-Member -NotePropertyName Prefixo -NotePropertyValue ('MDS-' + (New-MDId))
    $o | Add-Member -MemberType ScriptMethod -Name NovaFonte -Value {
        param($nome, $alvo)
        $f = New-Object PSObject
        foreach ($par in @(@('Nome', $nome), @('Alvo', $alvo), @('Ok', $false), @('Erro', ''), @('Recebidos', [long]0))) { $f | Add-Member -NotePropertyName $par[0] -NotePropertyValue $par[1] }
        [void]$this.Fontes.Add($f)
        return $f
    }
    $o | Add-Member -MemberType ScriptMethod -Name VigiarLog -Value {
        param($nome, $log, $xpath)
        $f = $this.NovaFonte($nome, $log)
        try {
            $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
            $w = New-Object System.Diagnostics.Eventing.Reader.EventLogWatcher($q)
            $id = "$($this.Prefixo)-L$($this.Ids.Count)"
            Register-ObjectEvent -InputObject $w -EventName EventRecordWritten -SourceIdentifier $id -MessageData @{ Tipo = 'L'; Fonte = $f } | Out-Null
            [void]$this.Ids.Add($id); [void]$this.Objetos.Add($w)
            $w.Enabled = $true
            $f.Ok = $true
        } catch { $f.Ok = $false; $f.Erro = $_.Exception.Message }
        return $f
    }
    $o | Add-Member -MemberType ScriptMethod -Name VigiarPasta -Value {
        param($caminho)
        $f = $this.NovaFonte('Pasta', $caminho)
        try {
            $w = New-Object System.IO.FileSystemWatcher($caminho)
            $w.IncludeSubdirectories = $true
            $w.InternalBufferSize = 65536
            $w.NotifyFilter = [IO.NotifyFilters]'FileName, LastWrite, Size'
            foreach ($ev in @('Changed', 'Created', 'Deleted', 'Renamed', 'Error')) {
                $id = "$($this.Prefixo)-F$($this.Ids.Count)"
                Register-ObjectEvent -InputObject $w -EventName $ev -SourceIdentifier $id -MessageData @{ Tipo = 'F'; Fonte = $f; Pasta = $caminho } | Out-Null
                [void]$this.Ids.Add($id)
            }
            [void]$this.Objetos.Add($w)
            $w.EnableRaisingEvents = $true
            $f.Ok = $true
        } catch { $f.Ok = $false; $f.Erro = $_.Exception.Message }
        return $f
    }
    $o | Add-Member -MemberType ScriptMethod -Name Puxar -Value {
        # Tira da fila do PowerShell tudo o que chegou e separa em eventos do Windows e de arquivos.
        $pref = "$($this.Prefixo)-*"
        foreach ($e in @(Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like $pref })) {
            Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue
            $md = $e.MessageData
            $f = $md.Fonte
            $f.Recebidos = [long]$f.Recebidos + 1
            if ($md.Tipo -eq 'L') {
                $a = $e.SourceEventArgs
                if ($null -eq $a.EventRecord) { if ($a.EventException) { $f.Erro = $a.EventException.Message }; continue }
                try { $this.FilaEventos.Enqueue([string[]]@($f.Nome, $a.EventRecord.ToXml())) } catch { $f.Erro = $_.Exception.Message } finally { $a.EventRecord.Dispose() }
                continue
            }
            $a = $e.SourceEventArgs
            $quando = $e.TimeGenerated.Ticks.ToString()
            if ($a -is [IO.ErrorEventArgs]) { $this.Estouros = [long]$this.Estouros + 1; $this.FilaArquivos.Enqueue([string[]]@('Estouro', $md.Pasta, '', $quando)); continue }
            $cam = [string]$a.FullPath
            if ($this.Ignorar -and $cam -match $this.Ignorar) { continue }
            if ($this.FilaArquivos.Count -ge 100000) { $this.Descartados = [long]$this.Descartados + 1; continue }
            $antigo = ''
            if ($a -is [IO.RenamedEventArgs]) { $antigo = [string]$a.OldFullPath }
            $this.FilaArquivos.Enqueue([string[]]@([string]$a.ChangeType, $cam, $antigo, $quando))
        }
    }
    $o | Add-Member -MemberType ScriptMethod -Name ProximoEvento -Value {
        if ($this.FilaEventos.Count -eq 0) { $this.Puxar() }
        if ($this.FilaEventos.Count -eq 0) { return $null }
        return ,$this.FilaEventos.Dequeue()
    }
    $o | Add-Member -MemberType ScriptMethod -Name ProximoArquivo -Value {
        if ($this.FilaArquivos.Count -eq 0) { $this.Puxar() }
        if ($this.FilaArquivos.Count -eq 0) { return $null }
        return ,$this.FilaArquivos.Dequeue()
    }
    $o | Add-Member -MemberType ScriptMethod -Name Dispose -Value {
        foreach ($id in @($this.Ids)) { Unregister-Event -SourceIdentifier $id -ErrorAction SilentlyContinue }
        foreach ($w in @($this.Objetos)) {
            try { if ($w -is [IO.FileSystemWatcher]) { $w.EnableRaisingEvents = $false } else { $w.Enabled = $false } } catch { }
            try { $w.Dispose() } catch { }
        }
        $pref = "$($this.Prefixo)-*"
        Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like $pref } | Remove-Event -ErrorAction SilentlyContinue
    }
    return $o
}

# Fontes de falha de login. Cada fonte conta separada: a mesma tentativa pode aparecer em dois logs
# (ex.: RDP gera 4625 e 140), e somar faria 1 senha errada parecer 2.
$script:MDLoginSources = @(
    @{ Nome = 'Logon do Windows (4625)'; Log = 'Security'; XPath = '*[System[(EventID=4625)]]' }
    @{ Nome = 'Kerberos (4771)'; Log = 'Security'; XPath = "*[System[(EventID=4771)] and EventData[Data[@Name='Status']='0x18']]" }
    @{ Nome = 'RDP (140)'; Log = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; XPath = '*[System[(EventID=140)]]' }
    @{ Nome = 'RDP conexão (131)'; Log = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; XPath = '*[System[(EventID=131)]]' }   # alguém abriu a tela de logon: só confere as listas
    @{ Nome = 'SMB (551)'; Log = 'Microsoft-Windows-SMBServer/Security'; XPath = '*[System[(EventID=551)]]' }
    @{ Nome = 'SSH (OpenSSH)'; Log = 'OpenSSH/Operational'; XPath = '*[System[(EventID=4)]]' }
    @{ Nome = 'SQL Server (18456)'; Log = 'Application'; XPath = '*[System[(EventID=18456)]]' }
)

# Caminhos que mudam o tempo todo e não guardam documentos (cache, sistema, temporários).
$script:MDSentinelIgnore = '\\_LimpaMaquina\\|\\AppData\\|\\\$Recycle\.Bin\\|\\System Volume Information\\|\\Windows\\|\\Program Files|\\ProgramData\\|\\Temp\\|\\node_modules\\|\\\.git\\|\\~\$|\\\$|\.tmp$|\.temp$|\.log$|\.etl$|\.crdownload$|\.partial$|\.part$|\.download$|\.ldb$|\.laccdb$|\\pagefile\.sys$|\\swapfile\.sys$|\\hiberfil\.sys$|\\desktop\.ini$|\\thumbs\.db$'

# Assinatura (primeiros bytes, em hexa) dos tipos de arquivo mais comuns. Arquivo cifrado perde a assinatura.
$script:MDFileMagic = @{
    '.docx' = @('504B'); '.xlsx' = @('504B'); '.pptx' = @('504B'); '.docm' = @('504B'); '.xlsm' = @('504B'); '.pptm' = @('504B')
    '.xlsb' = @('504B'); '.odt' = @('504B'); '.ods' = @('504B'); '.odp' = @('504B'); '.zip' = @('504B'); '.vsdx' = @('504B'); '.epub' = @('504B')
    '.doc' = @('D0CF11E0'); '.xls' = @('D0CF11E0'); '.ppt' = @('D0CF11E0'); '.msg' = @('D0CF11E0'); '.vsd' = @('D0CF11E0')
    '.jpg' = @('FFD8FF'); '.jpeg' = @('FFD8FF'); '.png' = @('89504E47'); '.gif' = @('47494638'); '.bmp' = @('424D')
    '.tif' = @('49492A00', '4D4D002A'); '.tiff' = @('49492A00', '4D4D002A'); '.psd' = @('38425053')
    '.rar' = @('52617221'); '.7z' = @('377ABCAF'); '.rtf' = @('7B5C727466'); '.mdb' = @('00010000'); '.accdb' = @('00010000')
}
$script:MDAnyMagic = @('504B0304', '504B0506', 'D0CF11E0', 'FFD8FF', '89504E47', '47494638', '49492A00', '4D4D002A', '38425053', '52617221', '377ABCAF',
    '7B5C727466', '52494646', '25504446', '1F8B08', '1A45DFA3', '4F676753', '494433', '53514C69', '000100005374616E')
# Texto puro: cifrado = entropia alta.
$script:MDTextExt = @('.txt', '.csv', '.xml', '.json', '.html', '.htm', '.sql', '.eml', '.ofx', '.md', '.ini', '.cfg')
# Extensões que um usuário renomeia sem ser ataque (não contam como "extensão nova").
$script:MDBenignExt = @('.tmp', '.bak', '.old', '.orig', '.backup', '.swp', '.lnk', '.url', '.part', '.crdownload')
# Nome de bilhete de resgate.
# Nomes de bilhete de famílias conhecidas (Akira, Qilin, LockBit, Medusa, Gentlemen, SafePay, Djvu, WannaCry...).
$script:MDRansomNoteKnown = '(?i)^([#!_\-\s]*)(akira_readme\.txt|powerranges\.txt|README-RECOVER-[a-z0-9_-]+\.txt|README-GENTLEMEN\.txt|RECOVER-[a-z0-9_-]+-FILES\.txt|[a-z0-9]{6,12}\.README\.txt|Restore-My-Files\.txt|!*READ_?ME_MEDUSA!*\.txt|CriticalBreachDetected\.(pdf|txt)|readme_safepay\.txt|cactus\.readme\.txt|RyukReadMe\.(txt|html)|(CRAB|KRAB|GDCB)[-_]DECRYPT\.txt|Cl[o0]pReadMe\.txt|DECRYPT[-_]FILES\.(txt|html)|HOW[_ ]TO[_ ](DECRYPT|RECOVER|RESTORE|BACK)[a-z_ ]*\.(txt|html?|hta)|_readme\.txt|@Please_Read_Me@\.txt|!_?WHATS?_HAPPENED_?!?\.txt|FILES?[ _-]?ENCRYPTED\.txt|(YOUR|ALL)[_ -]FILES[_ -]ARE[_ -](ENCRYPTED|LOCKED)[!. ]*\.?(txt|html?|hta)|HELP_(DECRYPT|YOUR_FILES|RESTORE)[a-z_]*\.(txt|html?|hta)|Como descriptografar[a-z ]*\.txt|COMO_(RECUPERAR|DESCRIPTOGRAFAR)[a-z_]*\.(txt|html?)|Recupere seus arquivos[a-z. !-]*\.txt|GetYouFiles\.txt|KARMA-ENCRYPTED\.txt|FILESAREGONE\.TXT|Risen_(Guide|Note)[0-9]?\.(hta|txt))$'
# Extensões usadas por famílias conhecidas de ransomware. Fontes (22/12/2026): MISP galaxy (ransomware), mthcht/awesome-lists (MIT),
# noransom.net. Ficaram de fora as que também são de uso normal (.zip, .bin, .code, .java...) e as genéricas de cifragem
# (lista seguinte): essas dependem da conferência do conteúdo. Só contam junto do tipo original: contrato.docx.akira.
$script:MDRansomExt = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($x in (@'
    0day 0mega 0x0 1btc 1cbu1 1nt3rlock 1txt 2ed2 564ba1 61gutq 73i87a 7h9r 7zipper 861c7c 8base 8c7f 8hmlsewu 8lock8 9ten0p ___xratteamlucked __airacropencrypted!
    __nist_k571__ _airacropencrypted _ryp a19 a4wz1b a5zfn a9v9ahu4-000 aaaaaa abcd abyss acrypt adair adam adolfhitler aes_ni aes_ni_0day aes_ni_gov aesir aga aki akira
    akiranew alcatraz aleta amba amnesia angelamerkel angleware angryduck animus antihacker2017 anubis ap19 aphrodite666 apollon666 aptlock architek arena ares666
    areyoulovemyrans areyoulovemyransfile asier atomsilo aurora avdn avos avos2 avoslinux b0c b6e1 babuk babuk2 babyk backmydata barracuda barrax barrex bart baseus basta
    baxia beast beef beer beijing better_call_saul bianlian bip birbb bitcryptor bitenc bitkangoroo bitstak bixi black007 blackblock blackbyte blackbytent blackruby
    blacksuit bleep bleepyourfiles bloc blocatto bloccato blt bmcrypt bomber bombo boost braincrypt breaking_bad breeding123 brinks_pwned bript brrr brutusptcrypt brz
    btc-help-you btcbtcbtc btcware buddyransome bugsecccc bully c300 c400 c4h c_i_0p c_l_o_p cactus cancer canihelpyou carone cassetto cazzo cccmn cccrrrppp cephalus
    cerber cerber2 cerber3 cezar chaos checkdiskenced chifrator@qq_com cicada3301 cifgksaffsfyghd ciip ciop cllp clop clop2 cmb cobain commonransom comrade conficker
    conti coronalock country82000 coverton cpyt cqscsfy crab crashed creampie crime crinf criptiko criptoko criptokod cripttt crjoker crptrgr crptxxx crrrt cry cry_
    cryakl crybrazil cryeye cryp1 crypt0l0cker crypt38 crypta crypta2 crypta3 cryptal cryptb cryptb2 cryptc cryptc2 cryptd crypted000007 crypted000078 crypted034 cryptes
    cryptf crypto24 cryptolocker cryptonar cryptoshiel cryptoshield cryptotorlocker2015! cryptowall cryptowin crypz crysis ctb1 ctb2 ctbl cuba cvenc cyberone cyron czvxce
    d00med d4nk d7k da_vinci_code dablio daddycrypt darkcry darkness datalock deadfilesgr decrypt2017 decrypt_it dedsec demonslay335_you_cannot_decrypt_me! deria desu
    devil devman devos dexter df_win dharma diablo6 direwolf disappeared diskdoctor disposed2017 divine djvu dll555 dlock do_not_change_the_filename domino donut doomed
    dorra doubleoffset doydo dragon4444 dragonforce_encrypted duhust dxxd dyatel@qq_com ecc ecrp edgel eking elbie elpaco-team eman50 emario embargo embrace emilysupp
    encedrsa encmywork encoderpass encrt encrypted_by_lltp encrypted_by_lltpp encryptedaes encryptedjb encryptedped encryptedrsa encryptedyourfiles encypted enigma everbe
    everest evillock exotic exploit exx ezz fairytail fantom faratak fargo3 faust fear fenixiloveyou!! file0locked filegofprencrp fileiscryptedhard firecrypt fj7qvar9vumi
    flamingo flocked flyper fog fonix foxxy frag frozrlock frtrss fs0ciety fuck fuck_you fucked fucku fuckyourdata gamma garrantydecrypt gdcb gefickt gembok genesis
    gerber5 globe glutton gman gnra god8damn goforhelp goldeneye goodlock gotya grinch gruzin@qq_com gryphon gsupport gunra gws h3ll ha3 hacked hakunamatata halo hannah
    happenencedfiles happyday happydayzz happydayzzz hardbit hardbit2 harma harmagedon hasp haters havoccrypt hb15 hcked heisenberg held helldown help_restoremydata
    helpdecrypt@ukr_net helpmeencedfiles hendrix herbst hermes hitler hitobito hive hnumkhotep hnyear hollycrypt homer horas-bah horriblemorning horsuke howcanihelpusir
    hunters hush hydracrypt iam_watching iaufkakfhsaraf id-_locked id-_locked_by_krec id-_locked_by_perfect id-_r9oj id-_x3m ifuckedyou ihsdj iloveworld impect improved
    inc infowait interlock invaded invader invoke ipygh iqph ironhead isis israbye iwanthelpuuu iwishiyou jackpot jaff jasmin jcrypt jjnm9j jlquf jnec justbtcwillhelpyou
    k0stya karma kawa4096 kb15 keepcalm kencf kernel_complete kernel_pid kernel_time keybtc@inbox_com keyh0les keyholes keypass keyz kgpvwnr killedxxx kimcilware kirked
    kkk knight_l kok kokolocker korrektor kostya kr3 krab kraken kratos kremlin krybit kyra l0ck l0ck3d l0cker l33ch l33taf l6st6r lambda_l0cked lazarus lcked lcryx
    lechiffre leen legion lesli letmetrydecfiles licked lizard lock93 lockbit lockbit2 lockbit3 lockdata7 locked-by-mafia locked-mafiaware lockfilesus locky lok loli
    lolita lolsec loprt los_pollos loveransisgood lovewindows lukitus lynx m9srob ma1x0 madebyadam mafiaware666 magaskosh magic_software_syndicate makop maktub malki
    mallab mallox malloxx malox malwaredeveloper malwarehunterteam mamai10 mammon mariacbc marlock01 marlock02 marlock08 marlock11 marlock13 marlock25 marlock6 matlock20
    mecpt medusa mention9823 mercury merry miami_california mkp mo0n mole mole66 moloch moments2900 monstro montana monti mrcr1 mtxlock muuq mychemicalromance4ever myjob
    myransext2017 nalog@qq_com ncovid ndpyhss nemucod nevada nmcrypt no_more_ransom nobad nochance nolvalid noob noproblemwedecfiles notfoundrans notstonks nova novalid
    nspire nuclear nuclear55 odcodc odin oled omero omerta omg omg! one-we_can-help_you oni onion only-we_can-help_you oops oor oplata@qq_com origami oshit osiris
    otherinformation ox4444 oxr p5tkjw pablukcrypt padcrypt pay2unlock payb paybtcs payday payload paym payme100usd paymrss payms paymst paymts payransom payrms payrmts
    paytounlock pedro pegs1 peng perfection petra phobos pizda@qq_com play plboy poar2w poison porno pornoransom potato powerfulldecryp powerfulldecrypt powerrangers
    powerranges powned pr0tect pre_alpha prosperous666 proton protonis pubg puma purge putin pyas pysa pyza pzdc qilin qinglong qnbqw qweuirtksd r16m r16m01d05 r3store
    r4a r5a radamant radman ragnarok ragnarok_cry ralord ransomhub rare1 rastakhiz rat4444 razor razy rdmk readinstruction readinstructions rec_rans recry1 redalert
    redeye rekt relock@qq_com reofgv revenge reyptson rgnr_esxi rhysida rmcm1 rnsmwr rokku rontok rox roxaew royal royal_u rrk rsnslocked rsplited rumba russia rwg ryk
    ryp ryshida ryuk saeid safepay salsa222 sanction santa sarcoma satan satana sauron scarab scorpio securecrypted seiv seoire serpent sexy shino shinra3 shit sifreli
    sigrun sinobi skjdthghh smukx snake4444 snatch snowsoul sorry spora starcat stubbin supercrypt supported2017 suppose665 suppose666 surprise t5019 tedcrypt termite
    tgpo thanatos thda thetrumplockerf thetrumplockerfp theworldisyours threeamtime ths tiger4444 titancrypt tiywepxb tomas toxcrypt trigona trinitylock trmt troll
    troyancoder@qq_com trumplockerf trun ttt txd0t tyco tyson tzu uiwix umbrecrypt umc16h unavailable underground unlockit uo8bpy usam uslockhh v8dp vanhelsing vape vapor
    vbransom vekanhelpu velikasrbija venis venusf venusp versiegelt vforvendetta vice_society viki vindows visioncrypt vn_os vo_ vscrypt vvv vxlock waifu wannasmile
    warlock wax wcry weapologize wearefriends weareyourfriends weax weencedufiles wflx whereisyourfiles whiterose windows10 windows8 wlu wman wncry wncrypt wncryt wnry
    wnx wowreadfordecryp wowwhereismyfiles write_us_on_email wuciwug wxr wxx x2anylock xcri xdata xiaba xiaoba xiaoba1 xiaoba10 xiaoba11 xiaoba12 xiaoba13 xiaoba14
    xiaoba15 xiaoba16 xiaoba17 xiaoba18 xiaoba19 xiaoba2 xiaoba20 xiaoba21 xiaoba22 xiaoba23 xiaoba24 xiaoba25 xiaoba26 xiaoba27 xiaoba28 xiaoba29 xiaoba3 xiaoba30
    xiaoba31 xiaoba32 xiaoba33 xiaoba34 xiaoba4 xiaoba5 xiaoba6 xiaoba7 xiaoba8 xiaoba9 xinof xollam xolzsec xort xrnt xrtn xtbl xy6lr xzzx y9sx7x yourransom ytbl
    z81928819 zahacked zc3791 zcrypt zendr1 zendr2 zendr3 zendr4 zendr5 zendr6 zendr7 zendr8 zendr9 zendrz zeppelin zepto zerocool zeus666 zino zn2016 zoomzoom zorro zxz
    zyklon zzzzz
'@ -split '\s+')) { if ($x) { [void]$script:MDRansomExt.Add('.' + $x) } }
# Genéricas: ransomware usa, mas AxCrypt, OpenSSL e outros programas de cifragem também. Só contam com conteúdo cifrado.
$script:MDRansomExtGeneric = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($x in (@'
    _crypt _locked aes aes128ctr aes256 axx crypt crypt1 crypte crypted crypted_file crypter crypto crypton cryptz dcrypt ecrypt enc enciphered encr encrypt encrypted
    encrypted_ encrypto fileslock fileslocked filock frozen itlock krypted l0cked lock lock3d locked locked1 locker lockfiles locklock mylock ncrypt newlock obleep purged
    secure vault wallet
'@ -split '\s+')) { if ($x) { [void]$script:MDRansomExtGeneric.Add('.' + $x) } }
# Nome com e-mail do criminoso ou identificação da vítima: relatorio.xlsx.id-1A2B3C4D.[fulano@mail.com].xyz
$script:MDRansomNamePattern = '(?i)\.(id[-_]?\[?[0-9a-f]{8}\b|\[[^\]\s\\]+@[^\]\s\\]+\])'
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
    $codigo = ''
    $inexistente = $false
    switch -Wildcard ($Fonte) {
        'Logon do Windows*' {
            $ip = ConvertTo-MDCleanIp ([string]$dados['IpAddress']); $usuario = [string]$dados['TargetUserName']
            $codigo = ([string]$dados['SubStatus']).ToLower()
            if (-not $codigo -or $codigo -eq '0x0') { $codigo = ([string]$dados['Status']).ToLower() }
            $inexistente = ($codigo -eq '0xc0000064')
        }
        'Kerberos*'         { $ip = ConvertTo-MDCleanIp ([string]$dados['IpAddress']); $usuario = [string]$dados['TargetUserName'] }
        'RDP conex*' {
            # ClientIP vem com a porta: 1.2.3.4:50123 ou [2001:db8::1]:50123
            $ip = ConvertTo-MDCleanIp (([string]$dados['ClientIP']) -replace ':\d+$', '')
        }
        'RDP (*' {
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
                $inexistente = ($tudo -match 'for invalid user ')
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
    return [pscustomobject]@{ Ip = $ip; Usuario = $usuario; Quando = $quando; Fonte = $Fonte; Codigo = $codigo; Inexistente = $inexistente }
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

function Test-MDThreatAttempt {
    # IP de uma lista de má reputação: a primeira tentativa já basta.
    param([object]$Falha, [object]$Indice, [hashtable]$Estado)
    $ip = [string]$Falha.Ip
    if ($Estado.Bloqueados.ContainsKey($ip) -or $Estado.Avisados.ContainsKey($ip)) { return $null }
    $lista = Find-MDThreatList -Indice $Indice -Ip $ip
    if (-not $lista) { return $null }
    return [pscustomobject]@{ Ip = $ip; Fonte = [string]$Falha.Fonte; Motivo = "IP na lista '$lista', bloqueado na 1ª tentativa (via $($Falha.Fonte))"; DeLista = $true; Regra = 22 }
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
    $regra = 21
    if ($Decisao.PSObject.Properties['Regra'] -and $Decisao.Regra) { $regra = [int]$Decisao.Regra }
    $estagio = Get-MDRuleStage -Id $regra -Policy $Policy
    if ($estagio -eq 'Desligado') { return }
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
    if ($estagio -eq 'Observar') {
        $k = "obs|$regra|$ip"
        if (-not $Estado.Avisados.ContainsKey($k)) {
            $Estado.Avisados[$k] = $agora
            Write-MDAlert -Tipo 'ForcaBruta' -Regra $regra -Gravidade 'Alerta' -Origem $ip -Acao 'Só observou' -Mensagem "O IP $ip não foi bloqueado, porque a regra está em Observar: $($Decisao.Motivo)" | Out-Null
        }
        return
    }
    if (Test-MDPaused $Policy) {
        $Estado.Bloqueados[$ip] = $agora
        Write-MDRegistro -Tipo 'Força bruta' -Gravidade 'Alerta' -Regra $regra -Acao 'Só registrou' -Origem $ip -Mensagem "O IP $ip não foi bloqueado, porque os bloqueios estão parados: $($Decisao.Motivo)"
        Write-MDLog "Sentinela PAUSADO (não bloqueado): $ip - $($Decisao.Motivo)"
        return
    }
    if (-not [bool]$Policy.BruteForce.Automatico) {
        $Estado.Bloqueados[$ip] = $agora
        Write-MDAlert -Tipo 'ForcaBruta' -Regra $regra -Origem $ip -Gravidade 'Alerta' -Mensagem "Força bruta de $ip (não bloqueado: modo automático desligado). $($Decisao.Motivo)" | Out-Null
        return
    }
    if (($agora - $Estado.Minuto).TotalSeconds -ge 60) { $Estado.Minuto = $agora; $Estado.BloqueiosNoMinuto = 0 }
    $max = [int]$Policy.BruteForce.MaxBloqueiosPorRodada
    # IP de lista ou com nota ruim é certeza: o freio por minuto (feito para erro de contagem) fica 10 vezes mais folgado.
    if (($Decisao.PSObject.Properties.Name -contains 'DeLista') -and $Decisao.DeLista) { $max = $max * 10 }
    if ($max -gt 0 -and $Estado.BloqueiosNoMinuto -ge $max) {
        Write-MDLog "Sentinela: limite de $max bloqueios por minuto atingido; $ip fica para o próximo minuto."
        return
    }
    $a = Block-MDRemoteIP -Ip $ip -Motivo "[auto] $($Decisao.Motivo)" -Policy $Policy -Adiar -Confirm:$false
    $Estado.Bloqueados[$ip] = $agora
    if ($a) {
        $Estado.BloqueiosNoMinuto++
        $Contadores.IpsBloqueados++
        # IP de lista já está nas outras máquinas; as outras máquinas do cliente ficam sabendo de quem atacou esta.
        if ($regra -in 20, 21, 23) { Add-MDCentralAttack -Ip $ip -Regra $regra -Motivo $Decisao.Motivo -AcaoId $a.Id -Policy $Policy }
        Write-MDAlert -Tipo 'ForcaBruta' -Regra $regra -Origem $ip -Acao 'Bloqueou' -Gravidade 'Alerta' -Mensagem "IP $ip bloqueado: $($Decisao.Motivo)" -Referencia $a.Id | Out-Null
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
    # Começo de qualquer formato conhecido: nome trocado (foto .png salva como .jpg, .xls que é .xlsx), não criptografia.
    $ini = [BitConverter]::ToString($Bytes, 0, 12).Replace('-', '')
    if ($ini.Substring(8, 8) -eq '66747970') { return $false }   # mp4, mov, heic
    foreach ($m in $script:MDAnyMagic) { if ($ini.StartsWith($m)) { return $false } }
    $entropia = Get-MDEntropy -Bytes $Bytes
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
    $b = Read-MDFileStart -Caminho $Caminho -Bytes 4096
    if ($null -eq $b) { return $null }
    if (-not $Extensao) { $Extensao = Get-MDFileExtension $Caminho }
    return (Test-MDEncryptedBytes -Bytes $b -Extensao $Extensao)
}

function Test-MDKnownDataExtension {
    param([string]$Extensao)
    $e = ([string]$Extensao).ToLower()
    return ($script:MDFileMagic.ContainsKey($e) -or $e -eq '.pdf' -or $script:MDTextExt -contains $e)
}

function Test-MDRansomFileName {
    <#
        Nome de arquivo cifrado por ransomware conhecido: o tipo original continua no nome e depois vem a extensão da
        família (contrato.docx.akira) ou o e-mail/identificação do criminoso. -Generica inclui .locked, .enc, .crypt...
    #>
    param([string]$Nome, [switch]$Generica)
    if (-not $Nome) { return $false }
    $partes = $Nome.Split('.')
    if ($partes.Length -lt 3) { return $false }
    $ext = '.' + $partes[$partes.Length - 1]
    $porExt = $script:MDRansomExt.Contains($ext) -or ($Generica -and $script:MDRansomExtGeneric.Contains($ext))
    if (-not $porExt -and -not ($Nome.Contains('@') -or $Nome -like '*.id*')) { return $false }
    if (-not $porExt -and $Nome -notmatch $script:MDRansomNamePattern) { return $false }
    for ($k = 1; $k -lt $partes.Length - 1; $k++) { if (Test-MDKnownDataExtension ('.' + $partes[$k])) { return $true } }
    return $false
}

function Get-MDSentinelFolder {
    # Pastas de dados vigiadas: C:\Users, outros discos fixos, pastas compartilhadas e as extras da política.
    param([object]$Policy)
    $rw = $Policy.Ransomware
    $lista = New-Object System.Collections.Generic.List[string]
    $lista.Add((Join-Path $env:SystemDrive 'Users'))
    if ([bool]$rw.VigiarTodosDiscos) {
        foreach ($d in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -OperationTimeoutSec 30 -ErrorAction SilentlyContinue)) {
            $raiz = "$($d.DeviceID)\"
            if ($raiz -ieq "$env:SystemDrive\") { continue }
            $lista.Add($raiz)
        }
        try {
            if (-not (Test-MDCommand 'Get-SmbShare')) { throw 'Get-SmbShare indisponível' }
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
    $conhecidas = New-Object System.Collections.Generic.List[object]
    $renomes = New-Object System.Collections.Generic.Queue[datetime]
    $pendentes = New-Object System.Collections.Generic.List[object]
    $caminhos = New-Object System.Collections.Generic.List[string]
    $vistos = @{}
    $min = [datetime]::MinValue
    return @{ Cifrados = $cifrados; ExtNovas = $extNovas; Conhecidas = $conhecidas; Notas = $notas; Renomes = $renomes; Pendentes = $pendentes; Vistos = $vistos
        SilencioAte = $min; SilencioForteAte = $min; AlertaAte = $min; AlertaRenomeAte = $min; Caminhos = $caminhos }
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
    # Cópia das iscas (backup dos perfis): o conteúdo delas é ruído de propósito.
    if ($cl.EndsWith('\!maisdetect-nao-apagar.docx') -or $cl.EndsWith('\!maisdetect-nao-apagar.xlsx')) { return $null }
    $ext = Get-MDFileExtension $caminho
    if ($tipo -eq 'Renamed') {
        $Estado.Renomes.Enqueue($quando)
        $extAntiga = Get-MDFileExtension $antigo
        $nomeNovo = [IO.Path]::GetFileName($caminho)
        if ((Test-MDKnownDataExtension $extAntiga) -and $ext -ne $extAntiga -and -not (Test-MDKnownDataExtension $ext) -and $script:MDBenignExt -notcontains $ext -and -not $nomeNovo.StartsWith('~')) {
            Add-MDRansomwareIndicator -Lista $Estado.ExtNovas -Chave $cl -Quando $quando
            if (Test-MDRansomFileName -Nome $nomeNovo) { Add-MDRansomwareIndicator -Lista $Estado.Conhecidas -Chave $cl -Quando $quando }
            $Estado.Caminhos.Add($caminho)
            # Confere o conteúdo pelo tipo original (ex.: relatorio.docx.lockbit deveria começar com PK).
            $Estado.Pendentes.Add((New-MDPendingCheck -Caminho $caminho -Extensao $extAntiga -Quando $quando))
        } elseif (Test-MDKnownDataExtension $ext) {
            $Estado.Pendentes.Add((New-MDPendingCheck -Caminho $caminho -Extensao $ext -Quando $quando))
        }
        return $null
    }
    # Alguns criam o arquivo cifrado ao lado e apagam o original (sem renomear): confere o conteúdo pelo tipo original.
    if ($tipo -eq 'Created' -and (Test-MDRansomFileName -Nome ([IO.Path]::GetFileName($caminho)) -Generica)) {
        $extDentro = Get-MDFileExtension ([IO.Path]::GetFileNameWithoutExtension($caminho))
        if (Test-MDKnownDataExtension $extDentro) {
            $Estado.Pendentes.Add((New-MDPendingCheck -Caminho $caminho -Extensao $extDentro -Quando $quando))
            return $null
        }
    }
    if ($tipo -eq 'Created' -and (([IO.Path]::GetFileName($caminho)) -match $script:MDRansomNotePattern -or ([IO.Path]::GetFileName($caminho)) -match $script:MDRansomNoteKnown)) {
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
    $conh = Get-MDIndicatorCount -Lista $Estado.Conhecidas -Segundos $seg -Agora $agora
    $notas = Get-MDIndicatorCount -Lista $Estado.Notas -Segundos $seg -Agora $agora
    $ultimos = @($Estado.Caminhos | Select-Object -Last 3)
    $ex = $ultimos -join '; '
    $resumo = "$cif arquivo(s) com conteúdo cifrado, $ext renomeado(s) para extensão nova e bilhete de resgate em $notas pasta(s) nos últimos $seg s"
    if ($ex) { $resumo += " (ex.: $ex)" }
    if ($cif -ge $lim) { return [pscustomobject]@{ Responder = $true; Motivo = "Criptografia em massa: $resumo" } }
    if ($conh -ge 3 -or ($conh -ge 1 -and ($notas -ge 2 -or $cif -ge 3))) { return [pscustomobject]@{ Responder = $true; Motivo = "Extensão de ransomware conhecido em $conh arquivo(s): $resumo" } }
    if ($cifLongo -ge ($lim * 4)) { return [pscustomobject]@{ Responder = $true; Motivo = "Criptografia lenta: $cifLongo arquivos cifrados em 10 min (ex.: $ex)" } }
    if ($ext -ge 10 -and $cif -ge 2) { return [pscustomobject]@{ Responder = $true; Motivo = "Criptografia em massa: $resumo" } }
    if ($notas -ge 3 -and ($cif -ge 1 -or $ext -ge 3)) { return [pscustomobject]@{ Responder = $true; Motivo = "Ransomware: $resumo" } }
    if ($ext -ge 20 -or $notas -ge 3) { return [pscustomobject]@{ Responder = $false; Motivo = "Sinal de ransomware: $resumo" } }
    return $null
}

function Clear-MDRansomwareState {
    param([hashtable]$Estado)
    $agora = Get-Date
    foreach ($nome in 'Cifrados', 'ExtNovas', 'Conhecidas', 'Notas') {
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
    # Devolve quantos computadores bloqueou.
    if (-not [bool]$Policy.Ransomware.BloquearOrigemRede -or (Get-MDRuleStage -Id 24 -Policy $Policy) -ne 'Ativado') { return 0 }
    $abertos = @()
    try { $abertos = @(Get-SmbOpenFile -ErrorAction Stop) } catch { return 0 }
    if ($abertos.Count -eq 0) { return 0 }
    $pastas = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($Caminhos)) {
        if (-not $c) { continue }
        try { $d = [IO.Path]::GetDirectoryName($c).ToLower(); if (-not $pastas.Contains($d)) { $pastas.Add($d) } } catch { }
    }
    # Primeiro quem está com o próprio arquivo cifrado aberto. Sem isso, só o computador com mais arquivos abertos
    # nessas pastas: os colegas que usam a mesma pasta não podem perder o acesso.
    $exatos = @{}; $soma = @{}
    $cifrados = @($Caminhos | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLower() })
    foreach ($f in $abertos) {
        $p = ([string]$f.Path).ToLower()
        if (-not $p) { continue }
        $quem = [string]$f.ClientComputerName
        if ($cifrados -contains $p) { $exatos[$quem] = $true; continue }
        foreach ($d in $pastas) { if ($p.StartsWith($d + '\')) { $soma[$quem] = 1 + [int]$soma[$quem]; break } }
    }
    $ips = $exatos
    if ($ips.Count -eq 0 -and $soma.Count -gt 0) {
        $maior = @($soma.GetEnumerator() | Sort-Object Value -Descending)[0]
        $ips = @{ ([string]$maior.Key) = $true }
    }
    $bloqueados = 0
    $locais = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.IPAddress })
    foreach ($k in @($ips.Keys)) {
        $ip = ConvertTo-MDCleanIp $k
        if (-not $ip -or $locais -contains $ip) { continue }
        try {
            $a = Block-MDRemoteIP -Ip $ip -Motivo "[auto] Ransomware pela rede: computador cifrando arquivos da pasta compartilhada. $Motivo" -DuracaoHoras 0 -Policy $Policy -IgnorarAllowlist -Confirm:$false
            $bloqueados++
            try { Get-SmbSession -ErrorAction Stop | Where-Object { $_.ClientComputerName -eq $k } | Close-SmbSession -Force -ErrorAction SilentlyContinue } catch { }
            $ref = $null
            if ($a) { $ref = $a.Id }
            Write-MDAlert -Tipo 'Ransomware' -Regra 24 -Origem $ip -Acao 'Bloqueou' -Gravidade 'Critico' -Mensagem "O computador $ip estava cifrando arquivos da pasta compartilhada: bloqueado e desconectado. Confira esse computador antes de desbloquear." -Referencia $ref | Out-Null
        } catch { Write-MDLog "Sentinela: falha ao bloquear origem de rede ${ip}: $($_.Exception.Message)" }
    }
    return $bloqueados
}

function Set-MDSentinelEtapa {
    # Marca em que parte a Sentinela está (vai no sinal de vida e no registro se ela travar) e alimenta o cão de guarda.
    param([string]$Etapa)
    $script:MDSentinelEtapa = $Etapa
    if ('MaisDetect.CaoDeGuarda' -as [type]) { [MaisDetect.CaoDeGuarda]::Bater($Etapa) }
}

function New-MDSentinelInfo {
    # Monta o sinal de vida com OrderedDictionary.Add (PS 5.1: nada de comando dentro de literal @{} em laço).
    param([string]$Versao, [string]$Estado, [datetime]$Inicio, [string]$Erro, [object[]]$Fontes = @(), [string[]]$Pastas = @(),
        [bool]$RansomwareAtivo = $false, [object]$Contadores, [string]$UltimaDeteccao, [object]$UltimaDeteccaoEm)
    $etapaAtual = ''
    if (Get-Variable -Name MDSentinelEtapa -Scope Script -ErrorAction SilentlyContinue) { $etapaAtual = [string]$script:MDSentinelEtapa }
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Versao', $Versao)
    $o.Add('Pid', $PID)
    $o.Add('Estado', $Estado)
    $o.Add('Etapa', $etapaAtual)
    $modoAtual = ''
    if (Get-Variable -Name MDSentinelModo -Scope Script -ErrorAction SilentlyContinue) { $modoAtual = [string]$script:MDSentinelModo }
    $o.Add('Modo', $modoAtual)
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
        ConvertTo-Json -Compress -InputObject $Info -Depth 5 | Set-Content -LiteralPath $tmp -Encoding UTF8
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
    $cont = @{ FalhasLogin = 0; IpsBloqueados = 0; ArquivosVerificados = 0; ArquivosCifrados = 0; RespostasRansomware = 0; EventosArquivo = 0; Mineradores = 0 }
    $ultimaDeteccao = ''
    $ultimaDeteccaoEm = $null
    $erroGeral = ''
    $fim = $false
    $logArq = Join-Path (Get-MDDataPath) 'auto.log'
    $minEstado = New-MDMiningState

    while (-not $fim) {
        $sent = $null
        $repEstado = $null
        $regEstado = $null
        $rede = $null
        $compart = $null
        try {
            # Sinal de vida já na partida: se travar aqui, o painel e o vigia veem em que etapa.
            Set-MDSentinelEtapa 'iniciando: política'
            Write-MDSentinelHeartbeat (New-MDSentinelInfo -Versao $versao -Estado 'Iniciando' -Inicio $inicio -Erro $erroGeral -Contadores $cont)
            $Policy = Import-MDPolicy
            $polArq = Get-MDPolicyPath
            $polData = [datetime]::MinValue
            if (Test-Path -LiteralPath $polArq) { $polData = (Get-Item -LiteralPath $polArq).LastWriteTime }
            Set-MDSentinelEtapa 'iniciando: componente nativo'
            Write-MDSentinelHeartbeat (New-MDSentinelInfo -Versao $versao -Estado 'Iniciando' -Inicio $inicio -Erro $erroGeral -Contadores $cont)
            # A DLL é feita na instalação; aqui só carrega. Sem ela, tenta compilar 1 vez (90 s) e, se não der,
            # segue no modo reserva (só PowerShell): mesma proteção, um pouco mais lenta em servidores muito movimentados.
            if ($null -eq $script:MDNativoOk) { $script:MDNativoOk = [bool](Import-MDNative -TempoLimite 90) }
            Set-MDSentinelEtapa 'iniciando: logs do Windows'
            if ($script:MDNativoOk) {
                $script:MDSentinelModo = 'nativo'
                if ($DuracaoSegundos -le 0) { [MaisDetect.CaoDeGuarda]::Iniciar(300, $logArq) }
                $sent = New-Object -TypeName MaisDetect.Sentinela -ArgumentList $script:MDSentinelIgnore
            } else {
                $script:MDSentinelModo = 'reserva (PowerShell)'
                $sent = New-MDSentinelPS -Ignorar $script:MDSentinelIgnore
            }
            foreach ($f in $script:MDLoginSources) { [void]$sent.VigiarLog($f.Nome, $f.Log, $f.XPath) }
            $regEstado = New-MDRuleState
            if (Test-MDRulesWanted $Policy $script:MDRegrasLogon) {
                # Quem entra com senha certa: diz a origem das sessões e quais contas cada máquina já usa.
                if ($script:MDSentinelModo -eq 'nativo') {
                    $semLocal = "Data[@Name='IpAddress']!='-' and Data[@Name='IpAddress']!='127.0.0.1' and Data[@Name='IpAddress']!='::1'"
                    [void]$sent.VigiarLogon('Logon com sucesso (4624)', "*[System[(EventID=4624)]] and *[EventData[(Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10') and $semLocal]]")
                }
            }
            if (Test-MDRulesWanted $Policy (6, 10)) { [void]$sent.VigiarLog('Serviço novo (7045)', 'System', '*[System[(EventID=7045)]]') }
            if (Test-MDRulesWanted $Policy (9, 44)) {
                try { Enable-MDTaskAudit $Policy } catch { Write-MDLog "Regra 9: auditoria de tarefas não foi ligada: $($_.Exception.Message)" }
                [void]$sent.VigiarLog('Tarefa nova (4698)', 'Security', '*[System[(EventID=4698)]]')
            }
            if ((Get-MDRuleStage -Id 17 -Policy $Policy) -eq 'Ativado') { [void]$sent.VigiarLog('Defender (5001)', 'Microsoft-Windows-Windows Defender/Operational', '*[System[(EventID=5001)]]') }
            if (Test-MDDomainController) {
                if (Test-MDRulesWanted $Policy (54, 55)) { try { Enable-MDDomainAudit $Policy } catch { Write-MDLog "Regras 54 e 55: auditoria do domínio não foi ligada: $($_.Exception.Message)" } }
                if (Test-MDRulesWanted $Policy (, 54)) { [void]$sent.VigiarLog('Tíquete de serviço (4769)', 'Security', "*[System[(EventID=4769)]] and *[EventData[Data[@Name='TicketEncryptionType']='0x17' or Data[@Name='TicketEncryptionType']='0x18']]") }
                if (Test-MDRulesWanted $Policy (, 55)) { [void]$sent.VigiarLog('Cópia do diretório (4662)', 'Security', "*[System[(EventID=4662)]] and *[EventData[Data[@Name='AccessMask']='0x100']]") }
            }
            if ($script:MDSentinelModo -eq 'nativo') {
                if (Test-MDRulesWanted $Policy (, 60)) {
                    # O Oracle em Windows grava aqui as entradas do SYS e, com a auditoria dele em OS, as senhas erradas.
                    foreach ($sid in @(Get-MDOracleSid)) { [void]$sent.VigiarTexto("Oracle $sid (34)", 'Application', "*[System[Provider[@Name='Oracle.$sid'] and (EventID=34)]]", $script:MDOracleFiltro) }
                }
                if (Test-MDRulesWanted $Policy (59, 61, 63)) {
                    try {
                        $cp = @(Get-MDShare | Where-Object { $_.Nome -notin 'SYSVOL', 'NETLOGON', 'print$' })
                        $compart = New-Object MaisDetect.VigiaCompart -ArgumentList ([string[]]@($cp | ForEach-Object { $_.Nome })), ([string[]]@($cp | ForEach-Object { $_.Caminho })); $compart.Iniciar(); $sent.Compart = $compart; $regEstado.Compart = $compart
                    } catch { Write-MDLog "Sentinela: vigia de pastas compartilhadas não iniciou: $($_.Exception.Message)" }
                }
                if (Test-MDRulesWanted $Policy (, 33)) { [void]$sent.VigiarLeitura('Arquivo de chave (4663)', "*[System[(EventID=4663)]] and *[EventData[Data[@Name='ObjectType']='File']]", $script:MDChaveLinha) }
                $q32 = Test-MDRulesWanted $Policy (, 32); $q35 = Test-MDRulesWanted $Policy (, 35); $q39 = Test-MDRulesWanted $Policy (, 39); $q57 = Test-MDRulesWanted $Policy (57, 58)
                $q60 = Test-MDRulesWanted $Policy (, 60)
                if ($q32 -or $q35 -or $q39 -or $q57 -or $q60) {
                    try { $rede = New-Object MaisDetect.VigiaRede -ArgumentList ([int[]]@(Get-MDWatchedAdminPort)), ([long]$script:MDEnvioLimite), $q32, $q35, $q39, $q57; $rede.VerBanco = $q60; $rede.Iniciar() }
                    catch { Write-MDLog "Sentinela: vigia de rede não iniciou: $($_.Exception.Message)" }
                }
            }
            $rwAtivo = [bool]$Policy.Ransomware.Ativo
            $minAtivo = [bool]$Policy.Mineracao.Ativo
            $pastas = @()
            $procAtivo = $rwAtivo -or $minAtivo -or (Test-MDRulesWanted $Policy $script:MDRegrasProcesso)
            $assinatura = Get-MDRuleSignature $Policy
            if ($procAtivo) { [void]$sent.VigiarLog('Processos (4688)', 'Security', '*[System[(EventID=4688)]]') }
            if ($rwAtivo) {
                Set-MDSentinelEtapa 'iniciando: pastas vigiadas'
                $pastas = @(Get-MDSentinelFolder -Policy $Policy)
                foreach ($p in $pastas) { [void]$sent.VigiarPasta($p) }
            }
            $iscas = @(Get-MDCanaryList | ForEach-Object { ([string]$_.Caminho).ToLower() })
            $bfEstado = New-MDBruteForceState
            $rwEstado = New-MDRansomwareState
            Set-MDSentinelEtapa 'iniciando: listas de IPs'
            $indice = $null
            try { $indice = Import-MDThreatIndex -Policy $Policy } catch { Write-MDLog "Sentinela: listas de IPs não carregadas: $($_.Exception.Message)" }
            $repEstado = New-MDReputationState
            Set-MDSentinelEtapa 'iniciando: cópias de sombra'
            $sombras = Get-MDShadowCopyCount
            $erroGeral = ''
            $fontesOk = @($sent.Fontes | Where-Object { $_.Ok }).Count
            Write-MDLog "Sentinela v$versao iniciada (modo $script:MDSentinelModo): $fontesOk fontes ativas; pastas vigiadas: $($pastas -join ', ')."
            $proxPulso = Get-Date
            $proxPolitica = (Get-Date).AddSeconds(30)
            $proxMinuto = (Get-Date).AddSeconds(15)   # a 1a verificação de mineração vem logo
            $proxGuarda = (Get-Date).AddSeconds(45)
            $proxPainel = (Get-Date).AddSeconds(90)
            $reiniciarEm = (Get-Date).AddHours(6)   # pega discos e pastas compartilhadas novos

            $script:MDRefazerFontes = $false
            while ($true) {
                $agora = Get-Date
                if ($script:MDRefazerFontes) { Write-MDLog 'Sentinela: registro de eventos voltou, refazendo a escuta.'; break }
                if ($DuracaoSegundos -gt 0 -and ($agora - $inicio).TotalSeconds -ge $DuracaoSegundos) { $fim = $true; break }
                if ($agora -ge $reiniciarEm) { break }
                $trabalho = 0

                # 1) Logs do Windows
                Set-MDSentinelEtapa 'eventos do Windows'
                for ($i = 0; $i -lt 2000; $i++) {
                    $ev = $sent.ProximoEvento()
                    if ($null -eq $ev) { break }
                    $trabalho++
                    try {
                        if ($ev[0] -eq 'Processos (4688)') {
                            $xmlEv = [xml]$ev[1]
                            $pe = ConvertFrom-MDProcessEvent -Xml $xmlEv
                            $sab = Invoke-MDTamperResponse -Xml $xmlEv -Processo $pe -Policy $Policy
                            if ($sab) {
                                $ultimaDeteccao = "Autoproteção: $sab"; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                $proxGuarda = (Get-Date).AddSeconds(3)   # o comando já deve ter terminado: refaz na hora
                            }
                            if ($minAtivo) {
                                $mot = Test-MDMinerCommand -Nome $pe.Nome -Linha $pe.Linha
                                if ($mot) {
                                    $motTxt = '{0} (usuário {1}, processo pai {2})' -f $mot, $pe.Usuario, $pe.Pai
                                    $det = New-Object PSObject
                                    foreach ($par in @(@('Pid', $pe.Pid), @('Nome', $pe.Nome), @('Caminho', $pe.Caminho), @('Motivo', $motTxt), @('Forte', $true), @('Ips', @()), @('Cpu', 0))) {
                                        $det | Add-Member -NotePropertyName $par[0] -NotePropertyValue $par[1]
                                    }
                                    if (Invoke-MDMiningResponse -Deteccao $det -Policy $Policy -Estado $minEstado -Confirm:$false) {
                                        $cont.Mineradores++; $ultimaDeteccao = "Mineração: $($pe.Nome)"; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                    }
                                }
                            }
                            $fz = ''
                            if (-not $sab) { $fz = Invoke-MDProcessRule -Processo $pe -Policy $Policy -Estado $regEstado -Sentinela $sent }
                            if ($fz) { $ultimaDeteccao = "Regra: $($pe.Nome) ($fz)"; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                            if (-not $rwAtivo) { continue }
                            $achado = Test-MDShadowDeleteEvent -Xml $xmlEv
                            if ($achado) {
                                $pids = @(@($achado.CriadorPid, $achado.NovoPid) | Where-Object { $_ -gt 4 })
                                $ultimaDeteccao = $achado.Motivo; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                $cont.RespostasRansomware++
                                Invoke-MDRansomwareResponse -Regra 26 -Motivo $achado.Motivo -ProcessId $pids -Policy $Policy -Evidencia $achado.Evidencia -CaminhoSuspeito $achado.PaiCaminho -Confirm:$false
                            }
                            continue
                        }
                        if ($ev[0] -like 'Serviço novo*' -or $ev[0] -like 'Tarefa nova*' -or $ev[0] -like 'Defender*') {
                            $fz = Invoke-MDEventRule -Fonte $ev[0] -XmlTexto $ev[1] -Policy $Policy -Estado $regEstado -Sentinela $sent
                            if ($fz) { $ultimaDeteccao = "$($ev[0]): $fz"; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                            continue
                        }
                        if ($ev[0] -like 'Tíquete de serviço*' -or $ev[0] -like 'Cópia do diretório*') {
                            $fz = Invoke-MDDomainEvent -Fonte $ev[0] -XmlTexto $ev[1] -Policy $Policy -Estado $regEstado -Sentinela $sent
                            if ($fz) { $ultimaDeteccao = "$($ev[0]): $fz"; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                            continue
                        }
                        if ($ev[0] -like 'Oracle *') {
                            $fz = Invoke-MDOracleEvent -XmlTexto $ev[1] -Policy $Policy -Estado $regEstado
                            if ($fz) { $ultimaDeteccao = "$($ev[0]): $fz"; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                            continue
                        }
                        if ($ev[0] -like 'Arquivo de chave*') {
                            $fz = Invoke-MDKeyFileRead -Evento $ev -Policy $Policy -Estado $regEstado
                            if ($fz) { $ultimaDeteccao = "Chave de acesso lida: $($ev[1]) ($fz)"; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                            continue
                        }
                        $falha = ConvertFrom-MDLoginEvent -Fonte $ev[0] -XmlTexto $ev[1]
                        if (-not $falha) {
                            if ($ev[0] -like 'Logon do Windows*') {
                                $sf = ConvertFrom-MDNoIpFailure $ev[1]
                                if ($sf) { $cont.FalhasLogin++; if ($regEstado.SemIp.Falhas.Count -lt 5000) { $regEstado.SemIp.Falhas.Add($sf) }; Add-MDLogonError -Estado $regEstado -Usuario $sf.Conta -Quando $sf.Quando -Fonte 'sem IP' }
                            }
                            continue
                        }
                        $txt = Invoke-MDLoginRule -Falha $falha -Policy $Policy -Regras $regEstado -ForcaBruta $bfEstado -Reputacao $repEstado -Indice $indice -Contadores $cont
                        if ($txt) { $ultimaDeteccao = $txt; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                    } catch { Write-MDLog "Sentinela: erro ao tratar evento de $($ev[0]): $($_.Exception.Message)" }
                }

                # 1a) Logons com sucesso, senhas recusadas no FTP, senha errada sem IP e varredura da rede
                Set-MDSentinelEtapa 'regras'
                try {
                    if ($script:MDSentinelModo -eq 'nativo') {
                        for ($i = 0; $i -lt 5000; $i++) {
                            $lg = $sent.ProximoLogon()
                            if ($null -eq $lg) { break }
                            $fz = Invoke-MDLogonRule -Logon $lg -Policy $Policy -Estado $regEstado
                            if ($fz) { $ultimaDeteccao = "Login de $($lg[1]) a partir de $($lg[0]) ($fz)"; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                        }
                    }
                    foreach ($falha in @(Step-MDFtpLog -SemIp $regEstado.SemIp)) {
                        if ($null -eq $falha) { continue }
                        $trabalho++
                        $regEstado.SemIp.FtpFalhas.Add([datetime]$falha.Quando)
                        $txt = Invoke-MDLoginRule -Falha $falha -Policy $Policy -Regras $regEstado -ForcaBruta $bfEstado -Reputacao $repEstado -Indice $indice -Contadores $cont
                        if ($txt) { $ultimaDeteccao = $txt; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                    }
                    Step-MDRemoteSample -SemIp $regEstado.SemIp
                    foreach ($dec in @(Step-MDNoIpDecision -SemIp $regEstado.SemIp -Estado $regEstado -Policy $Policy)) {
                        if ($null -eq $dec) { continue }
                        $ultimaDeteccao = "IP $($dec.Ip): $($dec.Motivo)"; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                        if (Test-MDInternalIp $dec.Ip $Policy) { [void](Invoke-MDInternalBlock -Decisao $dec -Policy $Policy -Estado $regEstado) }
                        else { Invoke-MDSentinelBlock -Decisao $dec -Policy $Policy -Estado $bfEstado -Contadores $cont }
                        $regEstado.SemIp.Conexoes.Remove($dec.Ip)
                    }
                    [void](Invoke-MDScanCheck -Policy $Policy -Estado $regEstado)
                    if ($rede) {
                        for ($i = 0; $i -lt 200; $i++) {
                            $ar = $rede.Proximo()
                            if ($null -eq $ar) { break }
                            $fz = Invoke-MDNetworkFinding -Achado $ar -Policy $Policy -Estado $regEstado
                            if ($fz) { $ultimaDeteccao = "Rede: $($ar[2]) ($fz)"; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                        }
                    }
                    if ($compart) {
                        for ($i = 0; $i -lt 200; $i++) {
                            $ar = $compart.Proximo()
                            if ($null -eq $ar) { break }
                            $fz = Invoke-MDShareFinding -Achado $ar -Policy $Policy -Estado $regEstado
                            if ($fz) { $ultimaDeteccao = "Pasta compartilhada: $($ar[1]) ($fz)"; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                        }
                    }
                    Step-MDCentral -Estado $regEstado -Policy $Policy
                    Step-MDSoc -Soc $regEstado.Soc
                    Step-MDSocOrder -Soc $regEstado.Soc
                } catch { Write-MDLog "Sentinela: erro nas regras: $($_.Exception.Message)" }

                # 1b) Respostas do AbuseIPDB e do VirusTotal
                try {
                    foreach ($rp in @(Step-MDReputation -Estado $repEstado -Policy $Policy)) {
                        if ($null -eq $rp) { continue }
                        $dec = [pscustomobject]@{ Ip = $rp.Ip; Fonte = 'Reputação'; Motivo = "$($rp.Motivo); bloqueado na 1ª senha errada"; DeLista = $true; Regra = 23 }
                        $ultimaDeteccao = "IP $($rp.Ip): $($rp.Motivo)"; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                        Invoke-MDSentinelBlock -Decisao $dec -Policy $Policy -Estado $bfEstado -Contadores $cont
                    }
                } catch { Write-MDLog "Sentinela: erro na consulta de reputação: $($_.Exception.Message)" }

                # 2) Arquivos
                if ($rwAtivo) {
                    Set-MDSentinelEtapa 'arquivos alterados'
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
                                Invoke-MDRansomwareResponse -Regra 25 -Motivo $motivo -Policy $Policy -Confirm:$false
                            }
                        } catch { Write-MDLog "Sentinela: erro ao tratar arquivo $($fe[1]): $($_.Exception.Message)" }
                    }
                    try {
                        $trabalho += Invoke-MDPendingFileCheck -Estado $rwEstado -Contadores $cont
                        $dec = Get-MDRansomwareDecision -Estado $rwEstado -Policy $Policy
                        if ($dec) {
                            $agora = Get-Date
                            if ($dec.Responder -and [bool]$Policy.Ransomware.RespostaEmCifragem -and $agora -gt $rwEstado.SilencioForteAte) {
                                # Silêncio próprio e curto: uma isca mexida antes não pode calar a criptografia confirmada,
                                # e se ela continua é porque o programa certo ainda não foi pego.
                                $rwEstado.SilencioForteAte = $agora.AddSeconds(30)
                                $rwEstado.SilencioAte = $agora.AddMinutes(2)
                                $rwEstado.AlertaAte = $agora.AddMinutes(5)
                                $ultimaDeteccao = $dec.Motivo; $ultimaDeteccaoEm = $agora.ToString('o')
                                $cont.RespostasRansomware++
                                $caminhos = $rwEstado.Caminhos.ToArray()
                                # Se quem cifra é outro computador (pasta compartilhada), os programas daqui são inocentes: não remove nenhum.
                                $deFora = 0
                                try { $deFora = [int](Invoke-MDRansomwareNetworkResponse -Caminhos $caminhos -Motivo $dec.Motivo -Policy $Policy) } catch { Write-MDLog "Ransomware: origem na rede não conferida: $($_.Exception.Message)" }
                                $evCifra = 'Cifra'
                                if ($deFora -gt 0) { $evCifra = 'Fraca' }
                                Invoke-MDRansomwareResponse -Motivo $dec.Motivo -Policy $Policy -Evidencia $evCifra -Confirm:$false
                                # Os mesmos arquivos não disparam de novo; só os que forem cifrados daqui para a frente.
                                foreach ($l in 'Cifrados', 'ExtNovas', 'Conhecidas', 'Notas') { $rwEstado[$l].Clear() }
                            } elseif ($agora -gt $rwEstado.AlertaAte -and $agora -gt $rwEstado.SilencioAte) {
                                $rwEstado.AlertaAte = $agora.AddMinutes(5)
                                $ultimaDeteccao = $dec.Motivo; $ultimaDeteccaoEm = $agora.ToString('o')
                                if ((Get-MDRuleStage -Id 24 -Policy $Policy) -ne 'Desligado') { Write-MDAlert -Tipo 'Ransomware' -Regra 24 -Gravidade 'Critico' -Mensagem "$($dec.Motivo). Só alerta: confira a máquina." | Out-Null }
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
                            } elseif ((Get-MDRuleStage -Id 24 -Policy $Policy) -ne 'Desligado') {
                                Write-MDAlert -Tipo 'Ransomware' -Regra 24 -Gravidade 'Alerta' -Mensagem "$msg (só alerta; confira se é o usuário renomeando arquivos)" | Out-Null
                            }
                        }
                    } catch { Write-MDLog "Sentinela: erro na análise de arquivos: $($_.Exception.Message)" }
                }

                # 3) A cada minuto: iscas, cópias de sombra, limpeza da memória
                if ((Get-Date) -ge $proxMinuto) {
                    $proxMinuto = (Get-Date).AddSeconds(60)
                    Set-MDSentinelEtapa 'regras (conferência por minuto)'
                    try { Invoke-MDRuleMinute -Policy $Policy -Estado $regEstado -Sentinela $sent } catch { Write-MDLog "Sentinela: erro na conferência das regras: $($_.Exception.Message)" }
                    try { Sync-MDNetworkLearning -Rede $rede -Policy $Policy -Estado $regEstado } catch { Write-MDLog "Aprendizado: rede: $($_.Exception.Message)" }
                    if ($minAtivo -and (Get-MDRuleStage -Id 27 -Policy $Policy) -ne 'Desligado') {
                        Set-MDSentinelEtapa 'mineração (processos e conexões)'
                        try {
                            foreach ($det in @(Get-MDMiningScan -Estado $minEstado -Policy $Policy)) {
                                if (Invoke-MDMiningResponse -Deteccao $det -Policy $Policy -Estado $minEstado -Confirm:$false) {
                                    if ($det.Forte) { $cont.Mineradores++ }
                                    $ultimaDeteccao = "Mineração: $($det.Nome) - $($det.Motivo)"; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                }
                            }
                        } catch { Write-MDLog "Sentinela: erro na checagem de mineração: $($_.Exception.Message)" }
                    }
                    Set-MDSentinelEtapa 'checagem por minuto (iscas, cópias de sombra)'
                    Save-MDReputationState $repEstado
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
                                Invoke-MDRansomwareResponse -Regra 25 -Motivo $m -Policy $Policy -Confirm:$false
                            }
                            $agoraSombras = Get-MDShadowCopyCount
                            if ($sombras -ge 2 -and $agoraSombras -ge 0 -and ($agoraSombras -eq 0 -or ($sombras - $agoraSombras) -ge 2)) {
                                $m = "Cópias de sombra sumiram: eram $sombras, agora $agoraSombras."
                                $ultimaDeteccao = $m; $ultimaDeteccaoEm = (Get-Date).ToString('o')
                                $cont.RespostasRansomware++
                                Invoke-MDRansomwareResponse -Regra 26 -Motivo $m -Policy $Policy -Confirm:$false
                            }
                            if ($agoraSombras -ge 0) { $sombras = $agoraSombras }
                        }
                    } catch { Write-MDLog "Sentinela: erro na checagem periódica: $($_.Exception.Message)" }
                }

                # 3b) Autoproteção: refaz tarefas, arquivos e serviço que tenham sido apagados ou desativados
                if ((Get-Date) -ge $proxGuarda) {
                    $proxGuarda = (Get-Date).AddSeconds(60)
                    Set-MDSentinelEtapa 'autoproteção'
                    if (@(Invoke-MDSelfGuard).Count -gt 0) { $ultimaDeteccao = 'Autoproteção: algo foi desativado e refeito'; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
                }

                # 3c) O motor do Mais Detect (painel, senha e verificações) caiu ou travou: religa
                if ((Get-Date) -ge $proxPainel) {
                    $proxPainel = (Get-Date).AddSeconds(20)
                    Set-MDSentinelEtapa 'vigia do painel'
                    if (Invoke-MDPanelWatchdog) { $ultimaDeteccao = 'Autoproteção: o Mais Detect tinha parado e foi religado'; $ultimaDeteccaoEm = (Get-Date).ToString('o') }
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
                            $mudouRw = ([bool]$nova.Ransomware.Ativo -ne $rwAtivo) -or ([bool]$nova.Mineracao.Ativo -ne $minAtivo) -or ((Get-MDRuleSignature $nova) -ne $assinatura)
                            $Policy = $nova
                            Write-MDLog 'Sentinela: política relida.'
                            if ($mudouRw) { break }
                        } catch { Write-MDLog "Sentinela: política inválida, mantendo a anterior: $($_.Exception.Message)" }
                    }
                    $iscas = @(Get-MDCanaryList | ForEach-Object { ([string]$_.Caminho).ToLower() })
                    # Lista baixada, ligada ou desligada desde a última volta: carrega de novo.
                    try { if ($null -eq $indice -or $indice.Marca -ne (Get-MDThreatIndexMark $Policy)) { $indice = Import-MDThreatIndex -Policy $Policy } }
                    catch { Write-MDLog "Sentinela: listas de IPs não recarregadas: $($_.Exception.Message)" }
                }

                # 4b) Bloqueios novos: o firewall é atualizado de uma vez, no máximo a cada 10 s.
                if ($script:MDSyncPendente -and ((Get-Date) - $script:MDSyncUltimo).TotalSeconds -ge 10) {
                    Set-MDSentinelEtapa 'regras de firewall'
                    try { Sync-MDIpBlockRules | Out-Null } catch { Write-MDLog "Sentinela: erro ao atualizar as regras de IP: $($_.Exception.Message)" }
                }

                # 5) Sinal de vida para o painel e o vigia
                Set-MDSentinelEtapa 'laço principal'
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
            if ($rede) { $rede.Dispose() }
            if ($compart) { $compart.Dispose() }
            try { Save-MDBehaviorProfile -Agora } catch { }
            try { if ($regEstado) { $regEstado.HistoricoMudou = $true; Save-MDKnownLogon $regEstado } } catch { }
            try { if ($repEstado) { Save-MDReputationState $repEstado; if ($repEstado.Http) { $repEstado.Http.Dispose() } } } catch { }
            if ($script:MDSyncPendente) { try { Sync-MDIpBlockRules | Out-Null } catch { } }
        }
    }
    Write-MDSentinelHeartbeat (New-MDSentinelInfo -Versao $versao -Estado 'Parado' -Inicio $inicio -Erro $erroGeral -Contadores $cont `
        -UltimaDeteccao $ultimaDeteccao -UltimaDeteccaoEm $ultimaDeteccaoEm)
    Write-MDLog 'Sentinela parada.'
}

function Wait-MDTaskRunning([string]$Nome, [int]$Segundos) {
    $fim = (Get-Date).AddSeconds($Segundos)
    while ((Get-Date) -lt $fim) {
        $t = Get-MDTask -Nome $Nome
        if ($t -and $t.State -eq 'Running') { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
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
    Copy-MDModule $moduleDir
    $cmd = "Import-Module '$moduleDir\MaisDetect.Protect.psd1'; Start-MDSentinel"
    # Ao ligar o Windows e, como reserva, a cada 5 min: se o processo caiu, o Agendador liga de novo
    # (com IgnoreNew, enquanto ela roda o gatilho não abre outra).
    $tarefa = @{ Nome = $taskName; Argumentos = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command `"$cmd`""
        AoLigar = $true; Minutos = 5; Prioridade = 4; Descricao = "Mais Detect - cliente $($Policy.ClientId) - sentinela (força bruta e ransomware em tempo real)" }
    # Compila o componente nativo aqui (processo do painel), para a tarefa só carregar a DLL.
    try {
        if (Import-MDNative -TempoLimite 120 -Forcar) { Write-MDLog 'Componente nativo pronto para a Sentinela.' }
        else { Write-MDLog 'Componente nativo indisponível: a Sentinela vai rodar no modo reserva (PowerShell).' }
    } catch { Write-MDLog "Componente nativo: $($_.Exception.Message)" }
    # Sentinelas antigas (de outra versão ou que ficaram órfãs) não podem continuar rodando junto da nova.
    Stop-MDTask $taskName
    Stop-MDSentinelProcess | Out-Null
    $meio = Register-MDTask @tarefa
    $entrada = $null
    try {
        $entrada = Add-MDJournalEntry -Tipo 'TarefaAgendada' -Alvo "$taskPath$taskName" -ClientId $Policy.ClientId -Motivo 'Sentinela: monitor contínuo de força bruta e criptografia em massa' `
            -Desfazer @{ TaskName = $taskName; TaskPath = $taskPath; PastaModulo = $moduleDir }
    } catch { Write-MDLog "Diário: a tarefa '$taskName' não foi registrada: $($_.Exception.Message)" }
    # Numa reinstalação a instância antiga pode levar alguns segundos para fechar; com MultipleInstances
    # IgnoreNew o Start seria ignorado e a Sentinela ficaria parada até o vigia religar. Espera fechar.
    if ($meio -eq 'Agendador') {
        for ($i = 0; $i -lt 20; $i++) {
            $t = Get-MDTask -Nome $taskName
            if (-not $t -or $t.State -ne 'Running') { break }
            Start-Sleep -Milliseconds 500
        }
    }
    Start-MDTask $taskName
    if ($meio -eq 'Agendador' -and -not (Wait-MDTaskRunning $taskName 30)) {
        # O Agendador aceita a tarefa mas não a executa: passa para o serviço de reserva.
        Write-MDLog 'O Agendador não iniciou a Sentinela em 30 s. Tentando o serviço de reserva.'
        try {
            Register-MDTask @tarefa -SoServico | Out-Null
            if (@(Get-MDTask -Nome 'Protecao forca bruta' | Where-Object { $_.Meio -ne 'Servico' }).Count -gt 0) {
                Register-MDTask -Nome 'Protecao forca bruta' -Argumentos (Get-MDPeriodicArgs) -Minutos ([Math]::Max(1, [int]$Policy.IntervaloMinutos)) -LimiteMinutos 10 -SoServico | Out-Null
            }
        } catch { Write-MDLog "A Sentinela continua no Agendador: $($_.Exception.Message)" }
    }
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
    $tarefa = Get-MDTask -Nome $script:MDSentinelTask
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
    $etapaInfo = ''
    $modoInfo = ''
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
        if ($info.PSObject.Properties.Name -contains 'Etapa') { $etapaInfo = [string]$info.Etapa }
        if ($info.PSObject.Properties.Name -contains 'Modo') { $modoInfo = [string]$info.Modo }
    }
    $rodando = ($estadoTarefa -eq 'Running') -and ($estado -eq 'Rodando') -and ($segundos -ge 0) -and ($segundos -le 120)
    $versaoModulo = [string]$ExecutionContext.SessionState.Module.Version
    $desatualizada = [bool]($tarefa -and $versaoRodando -and ($versaoRodando -ne $versaoModulo))
    return [pscustomobject]@{
        Instalada = [bool]$tarefa; Tarefa = $estadoTarefa; Rodando = $rodando; Estado = $estado; Pulso = $pulso; SegundosDesdePulso = $segundos
        Versao = $versaoRodando; Desatualizada = $desatualizada; Erro = $erro; Fontes = $fontes; Pastas = $pastas; Contadores = $contadores
        UltimaDeteccao = $ultima; UltimaDeteccaoEm = $ultimaEm; Etapa = $etapaInfo; Modo = $modoInfo
    }
}

function Stop-MDSentinelProcess {
    # Encerra todo PowerShell que esteja rodando Start-MDSentinel (menos este). Devolve quantos encerrou.
    $n = 0
    $achados = @()
    try {
        $achados = @(Get-CimInstance Win32_Process -Filter $script:MDProcFiltro -OperationTimeoutSec 20 -ErrorAction Stop |
            Where-Object { $_.ProcessId -ne $PID -and ([string]$_.CommandLine) -like '*Start-MDSentinel*' } | ForEach-Object { [int]$_.ProcessId })
    } catch {
        # WMI sem resposta: usa o PID gravado no sinal de vida.
        $arq = Join-Path (Get-MDDataPath) 'sentinela.json'
        try { $i = Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json; if ($i.Pid -and [int]$i.Pid -ne $PID) { $achados = @([int]$i.Pid) } } catch { }
    }
    foreach ($id in $achados) {
        $p = Get-Process -Id $id -ErrorAction SilentlyContinue
        if (-not $p -or $p.ProcessName -notin 'powershell', 'pwsh', 'MaisDetect-Protecao') { continue }
        try { Stop-Process -Id $id -Force -ErrorAction Stop; $n++ } catch { }
    }
    if ($n -gt 0) { Start-Sleep -Milliseconds 800 }
    return $n
}

# ---------------------------------------------------------------------------
# Autoproteção: vírus e minerador costumam apagar a tarefa, parar o serviço ou trocar os arquivos da proteção.
# A pasta "guarda" (só Administradores e SYSTEM) tem a lista do que precisa existir e uma cópia dos arquivos.
# Quatro vigias conferem e refazem o que faltar: a Sentinela (1 min), o painel (2 min), a tarefa periódica
# e o serviço do Windows. Para desativar de vez é preciso derrubar os quatro ao mesmo tempo, como administrador.
# ---------------------------------------------------------------------------

$script:MDGuardMem = ''          # último registro válido: se apagarem o arquivo, volta daqui
$script:MDGuardBytes = @{}       # SHA-256 -> conteúdo dos arquivos vigiados
$script:MDGuardVezes = @{}
$script:MDGuardArgsOk = @{}
$script:MDGuardServicoEm = [datetime]::MinValue
$script:MDGuardNivel = 0
$script:MDGuardTrava = $null
$script:MDGuardItem = 'Guarda'
$script:MDTamperTools = @('schtasks.exe', 'sc.exe', 'net.exe', 'net1.exe', 'taskkill.exe', 'wmic.exe', 'reg.exe', 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'bcdedit.exe')
$script:MDTamperVistos = @{}

function Get-MDGuardFolder { Join-Path (Get-MDDataPath) 'guarda' }

function Invoke-MDGuardLocked([scriptblock]$Script) {
    # Uma mudança por vez entre painel, Sentinela, serviço e instalador. Reentrante no mesmo processo.
    if ($script:MDGuardNivel -eq 0) {
        $arq = Get-MDLockPath 'guarda.lock'
        $fim = (Get-Date).AddSeconds(30)
        while (-not $script:MDGuardTrava) {
            try { $script:MDGuardTrava = [IO.File]::Open($arq, 'OpenOrCreate', 'ReadWrite', 'None') }
            catch [IO.IOException] {
                if ((Get-Date) -gt $fim) { throw 'autoproteção ocupada há mais de 30 s' }
                Start-Sleep -Milliseconds 200
            }
        }
    }
    $script:MDGuardNivel++
    try { & $Script }
    finally {
        $script:MDGuardNivel--
        if ($script:MDGuardNivel -eq 0 -and $script:MDGuardTrava) { $script:MDGuardTrava.Dispose(); $script:MDGuardTrava = $null }
    }
}

function ConvertFrom-MDGuardText([string]$Texto) {
    if (-not $Texto) { return $null }
    try { $j = $Texto | ConvertFrom-Json } catch { return $null }
    if ($null -eq $j -or -not ($j.PSObject.Properties.Name -contains 'Tarefas')) { return $null }
    return @{
        Ativa = [bool]$j.Ativa; Servico = [bool]$j.Servico; Recuperado = $false
        Tarefas = @(@($j.Tarefas) | Where-Object { $_ -and $_.Nome }); Arquivos = @(@($j.Arquivos) | Where-Object { $_ -and $_.Destino })
    }
}

function Read-MDGuardState {
    # Registro da autoproteção, ou $null se nunca foi criado. Arquivo apagado ou estragado volta da memória.
    $arq = Join-Path (Get-MDGuardFolder) 'estado.json'
    $txt = ''
    if ([IO.File]::Exists($arq)) { try { $txt = [IO.File]::ReadAllText($arq) } catch { $txt = '' } }
    $st = ConvertFrom-MDGuardText $txt
    if ($st) { $script:MDGuardMem = $txt; return $st }
    $st = ConvertFrom-MDGuardText $script:MDGuardMem
    if ($st) { Write-MDGuardState $st; $st.Recuperado = $true }
    return $st
}

function Write-MDGuardState($Estado) {
    $pasta = Get-MDGuardFolder
    if (-not [IO.Directory]::Exists($pasta)) {
        [void][IO.Directory]::CreateDirectory($pasta)
        Protect-MDFolder $pasta -SoAdmin
    }
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Ativa', [bool]$Estado.Ativa); $o.Add('Servico', [bool]$Estado.Servico)
    $o.Add('Tarefas', [object[]]@($Estado.Tarefas)); $o.Add('Arquivos', [object[]]@($Estado.Arquivos))
    $txt = ConvertTo-Json -Compress -InputObject $o -Depth 4
    $arq = Join-Path $pasta 'estado.json'
    $tmp = "$arq.tmp"
    [IO.File]::WriteAllText($tmp, $txt, (New-Object Text.UTF8Encoding($false)))
    Move-MDFileInto $tmp $arq
    $script:MDGuardMem = $txt
}

function Update-MDGuardState([scriptblock]$Mudanca) {
    # Lê, muda e grava com a trava. Nunca derruba quem chamou: sem ela a proteção continua, só não se refaz sozinha.
    try {
        Invoke-MDGuardLocked {
            $st = Read-MDGuardState
            if (-not $st) { $st = @{ Ativa = $false; Servico = $false; Recuperado = $false; Tarefas = @(); Arquivos = @() } }
            & $Mudanca $st
            Write-MDGuardState $st
        }
    } catch { Write-MDLog "Autoproteção: registro não atualizado: $($_.Exception.Message)" }
}

function Add-MDGuardTask($Tarefa) {
    Update-MDGuardState { param($s) $s.Ativa = $true; $s.Tarefas = @(@($s.Tarefas | Where-Object { $_.Nome -ne $Tarefa.Nome }) + $Tarefa) }
}

function Remove-MDGuardTask([string]$Nome) {
    if (-not [IO.File]::Exists((Join-Path (Get-MDGuardFolder) 'estado.json'))) { return }
    Update-MDGuardState { param($s) $s.Tarefas = @($s.Tarefas | Where-Object { $_.Nome -ne $Nome }) }
}

function Save-MDGuardFile {
    <#
    .SYNOPSIS
        Guarda a cópia dos arquivos que a autoproteção refaz. Chamar ANTES de copiar a versão nova para o destino:
        assim nenhum vigia da versão antiga desfaz a atualização.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Grupo, [Parameter(Mandatory)][object[]]$Arquivos)   # cada um: @(origem, destino)
    try {
        $novos = @()
        $conteudo = @{}
        foreach ($par in $Arquivos) {
            if (-not [IO.File]::Exists([string]$par[0])) { continue }
            $h = Get-MDSha256 ([string]$par[0])
            $conteudo[$h] = [IO.File]::ReadAllBytes([string]$par[0])
            $rel = ('copia-{0}-{1}' -f $Grupo, [IO.Path]::GetFileName([string]$par[1]))
            $novos += [pscustomobject]@{ Grupo = $Grupo; Destino = [string]$par[1]; Copia = $rel; Sha256 = $h }
        }
        if ($novos.Count -eq 0) { return }
        Invoke-MDGuardLocked {
            Update-MDGuardState { param($s) $s.Ativa = $true; $s.Arquivos = @(@($s.Arquivos | Where-Object { $_.Grupo -ne $Grupo }) + $novos) }
            foreach ($n in $novos) {
                [IO.File]::WriteAllBytes((Join-Path (Get-MDGuardFolder) $n.Copia), $conteudo[$n.Sha256])
                $script:MDGuardBytes[$n.Sha256] = $conteudo[$n.Sha256]
            }
        }
    } catch { Write-MDLog "Autoproteção: cópia de '$Grupo' não foi guardada: $($_.Exception.Message)" }
}

function Disable-MDSelfGuard {
    <#
    .SYNOPSIS
        Desliga a autoproteção para uma desinstalação de verdade. Sem -Tudo, sai só a parte do módulo Protect
        (o painel continua instalado e vigiado).
    #>
    [CmdletBinding()]
    param([switch]$Tudo)
    if ([IO.File]::Exists((Join-Path (Get-MDGuardFolder) 'estado.json'))) {
        Update-MDGuardState {
            param($s)
            $s.Servico = $false
            if ($Tudo) { $s.Ativa = $false; $s.Tarefas = @(); $s.Arquivos = @() }
            else {
                $s.Tarefas = @($s.Tarefas | Where-Object { $_.Nome -like 'Mais Detect*' })
                $s.Arquivos = @($s.Arquivos | Where-Object { $_.Grupo -ne 'modulo' })
            }
        }
    }
    try { Unregister-MDServiceTask $script:MDGuardItem } catch { Write-MDLog "Autoproteção: serviço não removido: $($_.Exception.Message)" }
}

function Get-MDGuardArgs {
    # O serviço usa o módulo instalado ou, se ele foi estragado, a cópia guardada (mesmo nome de arquivo do original).
    $mod = Join-Path (Get-MDDataPath) 'modulo\MaisDetect.Protect\MaisDetect.Protect.psd1'
    $cop = Join-Path (Get-MDGuardFolder) 'copia-modulo-MaisDetect.Protect.psm1'
    return "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command `"foreach (`$m in '$mod', '$cop') { try { Import-Module `$m -ErrorAction Stop; Invoke-MDSelfGuard; Invoke-MDPanelWatchdog -Insistir; break } catch { } }`""
}

function Install-MDGuardService {
    # Serviço do Windows à parte do Agendador: se apagarem todas as tarefas, ele as refaz.
    Register-MDServiceTask -Nome $script:MDGuardItem -Argumentos (Get-MDGuardArgs) -Minutos 5 -LimiteMinutos 10
    Update-MDGuardState { param($s) $s.Ativa = $true; $s.Servico = $true }
}

function Get-MDTaskArguments($Tarefa) {
    # Linha de comando que está registrada de fato, ou '' se não deu para ler.
    try {
        if ($Tarefa.Meio -eq 'Servico') {
            foreach ($l in @(Read-MDServiceList)) { $c = $l.Split([char[]]"`t", 4); if ($c[0] -eq $Tarefa.TaskName) { return $c[3] } }
            return ''
        }
        if ($Tarefa.Meio -eq 'Agendador') {
            $a = @((Get-ScheduledTask -TaskName $Tarefa.NomeReal -TaskPath $Tarefa.TaskPath -ErrorAction Stop | Select-Object -First 1).Actions)[0]
            return [string]$a.Arguments
        }
        return [string](Get-MDTaskCom $Tarefa.TaskPath $Tarefa.NomeReal).Definition.Actions.Item(1).Arguments
    } catch { return '' }
}

function Test-MDGuardLimit([string]$Chave) {
    # Até 5 vezes por hora para cada item: se o antivírus apaga de novo toda vez, não fica brigando com ele.
    $agora = Get-Date
    $v = @(@($script:MDGuardVezes[$Chave]) | Where-Object { $_ -and ($agora - $_).TotalMinutes -lt 60 })
    if ($v.Count -ge 5) { $script:MDGuardVezes[$Chave] = $v; return $false }
    $script:MDGuardVezes[$Chave] = @($v + $agora)
    if ($v.Count -eq 4) { Write-MDLog "Autoproteção: '$Chave' foi desfeito 5 vezes em 1 hora; nova tentativa só depois. Se o antivírus estiver apagando, crie a exclusão nele." }
    return $true
}

function Repair-MDGuardFile($Item) {
    # Devolve $true se precisou refazer o arquivo no destino.
    $cop = Join-Path (Get-MDGuardFolder) ([string]$Item.Copia)
    $sha = [string]$Item.Sha256
    $ok = $false; $copOk = $false
    try { $ok = [IO.File]::Exists($Item.Destino) -and ((Get-MDSha256 $Item.Destino) -eq $sha) } catch { return $false }   # preso por outro programa: confere depois
    try { $copOk = [IO.File]::Exists($cop) -and ((Get-MDSha256 $cop) -eq $sha) } catch { return $false }
    if (-not $script:MDGuardBytes.ContainsKey($sha)) {
        if ($copOk) { $script:MDGuardBytes[$sha] = [IO.File]::ReadAllBytes($cop) }
        elseif ($ok) { $script:MDGuardBytes[$sha] = [IO.File]::ReadAllBytes($Item.Destino) }
    }
    $bytes = $script:MDGuardBytes[$sha]
    if (-not $bytes) { return $false }
    if (-not $copOk) {
        if (-not [IO.Directory]::Exists((Get-MDGuardFolder))) { [void][IO.Directory]::CreateDirectory((Get-MDGuardFolder)); Protect-MDFolder (Get-MDGuardFolder) -SoAdmin }
        [IO.File]::WriteAllBytes($cop, $bytes)
    }
    if ($ok -or -not (Test-MDGuardLimit ([string]$Item.Destino))) { return $false }
    $dir = [IO.Path]::GetDirectoryName([string]$Item.Destino)
    if (-not [IO.Directory]::Exists($dir)) { [void][IO.Directory]::CreateDirectory($dir) }
    if ([IO.File]::Exists($Item.Destino)) { [IO.File]::SetAttributes($Item.Destino, 'Normal') }
    [IO.File]::WriteAllBytes($Item.Destino, $bytes)
    return $true
}

function Repair-MDGuardTask($Item) {
    # Devolve o que estava errado com a tarefa (e já foi refeito), ou ''.
    $nome = [string]$Item.Nome
    $t = @(Get-MDTask -Nome $nome)[0]
    if (-not $t) { Start-Sleep -Seconds 2; $t = @(Get-MDTask -Nome $nome)[0] }   # o Agendador às vezes demora a responder
    $que = ''
    if (-not $t) { $que = 'apagada' }
    elseif ($t.State -eq 'Disabled') { $que = 'desativada' }
    elseif (-not $script:MDGuardArgsOk.ContainsKey($nome)) {
        $a = Get-MDTaskArguments $t
        if ($a -and $a.Trim() -ne ([string]$Item.Argumentos).Trim()) { $que = 'alterada' }
        $exe = Get-MDTaskExecute $t
        if (-not $que -and $exe -and $exe -ne (Get-MDTaskProgram $nome)) {
            # Trocar entre o nosso programa e o powershell.exe é normal. Qualquer outro foi alguém de fora.
            if ($exe -eq 'powershell.exe' -or (Test-MDOwnProgram $exe)) { [void](Sync-MDTaskProgram $nome); return '' }
            $que = 'alterada'
        }
    }
    if (-not $que -or -not (Test-MDGuardLimit "tarefa $nome")) { return '' }
    Register-MDTask -Nome $nome -Argumentos $Item.Argumentos -AoLigar:([bool]$Item.AoLigar) -Minutos ([int]$Item.Minutos) -LimiteMinutos ([int]$Item.LimiteMinutos) `
        -Prioridade ([int]$Item.Prioridade) -Descricao ([string]$Item.Descricao) -SoServico:([bool]$Item.SoServico) | Out-Null
    if ($que -eq 'alterada') {
        # Este Windows devolve o texto diferente do que foi gravado: não dá para comparar, então não compara mais.
        $a = Get-MDTaskArguments (@(Get-MDTask -Nome $nome)[0])
        if ($a -and $a.Trim() -ne ([string]$Item.Argumentos).Trim()) { $script:MDGuardArgsOk[$nome] = $true; return '' }
        Stop-MDTask $nome   # o que estiver rodando pode ser o comando trocado
    }
    Start-MDTask $nome
    return $que
}

function Repair-MDGuardService {
    # Devolve $true se o serviço estava parado, desativado ou apagado e voltou.
    $svc = Get-Service -Name $script:MDServicoNome -ErrorAction SilentlyContinue
    $temItem = @(Read-MDServiceList | Where-Object { $_.Split("`t")[0] -eq $script:MDGuardItem }).Count -gt 0
    if ($svc -and $temItem) {
        if ([string]$svc.Status -ne 'Stopped') { return $false }
        if (-not (Test-MDGuardLimit 'serviço')) { return $false }
        Set-Service -Name $script:MDServicoNome -StartupType Automatic -ErrorAction Stop
        Start-Service -Name $script:MDServicoNome -ErrorAction Stop
        return $true
    }
    # Refazer pode exigir compilar de novo: no máximo uma vez a cada 6 horas.
    if ((Get-Date) -lt $script:MDGuardServicoEm) { return $false }
    $script:MDGuardServicoEm = (Get-Date).AddHours(6)
    Install-MDGuardService
    return $true
}

function Invoke-MDSelfGuard {
    <#
    .SYNOPSIS
        Confere arquivos, tarefas e serviço do Mais Detect e refaz o que foi apagado, desativado ou trocado.
        Devolve a lista do que refez (vazia quando está tudo certo).
    #>
    [CmdletBinding()]
    param()
    $feitos = New-Object System.Collections.Generic.List[string]
    try {
        # Fora da trava: a leitura rápida evita segurar a instalação quando não há nada ligado.
        if (-not $script:MDGuardMem -and -not [IO.File]::Exists((Join-Path (Get-MDGuardFolder) 'estado.json'))) { return @() }
        Invoke-MDGuardLocked {
            $st = Read-MDGuardState
            if (-not $st -or -not $st.Ativa) { return }
            if ($st.Recuperado) { $feitos.Add('registro da autoproteção (apagado)') }
            foreach ($a in $st.Arquivos) {
                try { if (Repair-MDGuardFile $a) { $feitos.Add("arquivo $([IO.Path]::GetFileName([string]$a.Destino)) (apagado ou alterado)") } }
                catch { Write-MDLog "Autoproteção: $($a.Destino) não foi refeito: $($_.Exception.Message)" }
            }
            if ($st.Tarefas.Count -gt 0) { [void](Start-MDScheduler) }
            foreach ($t in $st.Tarefas) {
                try { $q = Repair-MDGuardTask $t; if ($q) { $feitos.Add("tarefa '$($t.Nome)' ($q)") } }
                catch { Write-MDLog "Autoproteção: tarefa '$($t.Nome)' não foi refeita: $($_.Exception.Message)" }
            }
            if ($st.Servico) {
                try { if (Repair-MDGuardService) { $feitos.Add('serviço Mais Detect Reserva (parado ou apagado)') } }
                catch { Write-MDLog "Autoproteção: serviço não voltou: $($_.Exception.Message)" }
            }
        } | Out-Null
    } catch { Write-MDLog "Autoproteção: conferência não terminou: $($_.Exception.Message)" }
    if ($feitos.Count -gt 0) {
        try { Write-MDAlert -Tipo 'Autoprotecao' -Gravidade 'Critico' -Mensagem "Tentativa de desativar o Mais Detect: $($feitos -join '; '). Já foi refeito e religado. Confira o que rodou nesta máquina." | Out-Null }
        catch { Write-MDLog "Autoproteção: refeito $($feitos -join '; ')" }
    }
    return $feitos.ToArray()
}

# --- Vigia do motor: o processo que mostra o painel, confere a senha e faz as verificações ---------------
# O Agendador só repara em quem sumiu, a cada 5 minutos, e não percebe quem travou. Aqui a pergunta é se ele responde.
$script:MDPainelSemResposta = 0
$script:MDPainelReligado = @()
$script:MDPainelAvisado = [datetime]::MinValue
$script:MDPainelVivoEm = [datetime]::MinValue

function Get-MDPanelPort {
    try {
        $c = [IO.File]::ReadAllText((Join-Path (Get-MDDataPath) 'config.json')) | ConvertFrom-Json
        if ([int]$c.Porta -gt 0) { return [int]$c.Porta }
    } catch { }
    return 8787
}

function Get-MDPanelState([int]$Porta, [int]$EsperaMs = 4000) {
    # Vivo, Travado (não responde a tempo ou o laço parou), Parado (ninguém atende) ou Outro (outro programa na porta).
    $r = $null
    try {
        $q = [Net.HttpWebRequest][Net.WebRequest]::Create("http://127.0.0.1:$Porta/api/pulso")
        $q.Host = "localhost:$Porta"; $q.Proxy = $null; $q.Timeout = $EsperaMs; $q.ReadWriteTimeout = $EsperaMs; $q.KeepAlive = $false
        $r = $q.GetResponse()
        if (-not $r.Headers['X-MaisDetect-Versao']) { return 'Outro' }
        $l = New-Object IO.StreamReader($r.GetResponseStream())
        $t = $l.ReadToEnd()
        # Uma correção demorada pode segurar o laço por alguns minutos; meia hora é travamento
        if ($t -match '"Laco":(\d+)' -and [int]$Matches[1] -gt 1800) { return 'Travado' }
        return 'Vivo'
    } catch {
        $e = $_.Exception
        while ($e -and $e -isnot [Net.WebException]) { $e = $e.InnerException }
        if (-not $e) { return 'Parado' }
        if ($e.Response) {
            $h = $e.Response.Headers
            $nosso = [bool]$h['X-MaisDetect-Versao']; $srv = [string]$h['Server']
            $e.Response.Close()
            if ($nosso) { return 'Vivo' }                                  # versão que ainda não tem esta rota
            if ($srv -like 'Microsoft-HTTPAPI*') { return 'Parado' }       # o Windows atende, mas não há ninguém atrás
            return 'Outro'
        }
        if ([string]$e.Status -in 'Timeout', 'ReceiveFailure', 'KeepAliveFailure', 'ConnectionClosed') { return 'Travado' }
        return 'Parado'
    } finally { if ($r) { $r.Close() } }
}

function Get-MDPanelProcess {
    # Processos do motor instalado (não os abertos à mão, a instalação nem o cliente de análise).
    $f = { [string]$_.CommandLine -match 'MaisDetect\.ps1' -and [string]$_.CommandLine -match '\s-Servico\b' }
    try { return @(Get-CimInstance Win32_Process -Filter $script:MDProcFiltro -OperationTimeoutSec 15 -ErrorAction Stop | Where-Object $f) } catch { return @() }
}

function Set-MDPanelPause([switch]$Fim) {
    # O instalador para o motor de propósito: por até 15 minutos o vigia não o religa.
    $arq = Join-Path (Get-MDGuardFolder) 'pausa.txt'
    try {
        if ($Fim) { [IO.File]::Delete($arq) }
        else {
            if (-not [IO.Directory]::Exists((Get-MDGuardFolder))) { [void][IO.Directory]::CreateDirectory((Get-MDGuardFolder)); Protect-MDFolder (Get-MDGuardFolder) -SoAdmin }
            [IO.File]::WriteAllText($arq, (Get-Date).ToString('o'))
        }
    } catch { }
}

function Restart-MDPanel {
    # Encerra o motor que sobrou e religa. Usado pelo vigia e pelo botão "Religar agora" da janela.
    [CmdletBinding()]
    param()
    [void](Start-MDScheduler)
    $velhos = @(Get-MDPanelProcess)
    $t = @(Get-MDTask -Nome 'Mais Detect')[0]
    if ($velhos.Count -gt 0 -or ($t -and [string]$t.State -eq 'Running')) {
        Stop-MDTask 'Mais Detect'
        foreach ($v in $velhos) { try { Stop-Process -Id ([int]$v.ProcessId) -Force -ErrorAction Stop } catch { } }
        for ($i = 0; $i -lt 10; $i++) {
            $t = @(Get-MDTask -Nome 'Mais Detect')[0]
            if (-not $t -or [string]$t.State -ne 'Running') { break }
            Start-Sleep -Milliseconds 500
        }
    }
    Add-MDProgramFail 'Mais Detect'
    [void](Sync-MDTaskProgram 'Mais Detect')
    Start-MDTask 'Mais Detect'
}

function Invoke-MDPanelWatchdog {
    <#
    .SYNOPSIS
        Religa o motor do Mais Detect quando ele foi encerrado ou travou. Devolve o que fez, ou ''.
        A Sentinela chama a cada 20 s; a tarefa periódica e o serviço, com -Insistir (conferem de novo na mesma hora).
    #>
    [CmdletBinding()]
    param([switch]$Insistir)
    try {
        # Só o motor instalado, com a autoproteção ligada: durante a desinstalação e a instalação não mexe.
        $g = Read-MDGuardState
        if (-not $g -or -not $g.Ativa -or @($g.Tarefas | Where-Object { $_.Nome -eq 'Mais Detect' }).Count -eq 0) { return '' }
        $pausa = Join-Path (Get-MDGuardFolder) 'pausa.txt'
        if ([IO.File]::Exists($pausa) -and ((Get-Date) - [IO.File]::GetLastWriteTime($pausa)).TotalMinutes -lt 15) { return '' }
        $porta = Get-MDPanelPort
        $sit = Get-MDPanelState $porta
        if ($sit -eq 'Vivo') { $script:MDPainelSemResposta = 0; $script:MDPainelVivoEm = Get-Date; return '' }
        $script:MDPainelSemResposta++
        if ($Insistir) {
            for ($i = 0; $i -lt 2; $i++) { Start-Sleep -Seconds 10; $sit = Get-MDPanelState $porta 8000; if ($sit -eq 'Vivo') { return '' }; $script:MDPainelSemResposta++ }
        }
        $agora = Get-Date
        if ($sit -eq 'Outro') {
            if (($agora - $script:MDPainelAvisado).TotalHours -ge 24) {
                $script:MDPainelAvisado = $agora
                Write-MDAlert -Tipo 'Autoprotecao' -Gravidade 'Critico' -Mensagem "Outro programa está usando a porta $porta, e o painel do Mais Detect não consegue abrir. Veja qual é na tela Portas ou mude a porta do Mais Detect. A proteção continua funcionando." | Out-Null
            }
            return ''
        }
        $proc = @(Get-MDPanelProcess)
        if ($proc.Count -gt 0) {
            # Partindo agora: numa máquina lenta leva alguns minutos até atender. Quem já atendeu e parou não está partindo.
            $novo = @($proc | Where-Object { $_.CreationDate -and [datetime]$_.CreationDate -gt $script:MDPainelVivoEm -and ($agora - [datetime]$_.CreationDate).TotalMinutes -lt 5 }).Count -gt 0
            if ($novo -or $script:MDPainelSemResposta -lt 3) { return '' }
        }
        # Vários seguidos: algo está derrubando o motor. Continua religando, mas sem gastar a máquina.
        $rec = @($script:MDPainelReligado | Where-Object { ($agora - $_).TotalMinutes -lt 60 })
        $esperar = 45
        if ($rec.Count -ge 5) { $esperar = 300 }
        if ($rec.Count -gt 0 -and ($agora - $rec[-1]).TotalSeconds -lt $esperar) { return '' }
        $script:MDPainelReligado = @($rec + $agora)
        $script:MDPainelSemResposta = 0
        Restart-MDPanel
        $que = 'tinha sido encerrado'
        if ($proc.Count -gt 0) { $que = 'estava travado, sem responder' }
        $vezes = $rec.Count + 1
        if ($vezes -lt 3) { Write-MDAlert -Tipo 'Autoprotecao' -Gravidade 'Alerta' -Mensagem "O Mais Detect $que e foi religado. A proteção em segundo plano não parou." -Acao 'Religou' | Out-Null }
        elseif ($vezes -eq 3) { Write-MDAlert -Tipo 'Autoprotecao' -Gravidade 'Critico' -Mensagem "O Mais Detect parou 3 vezes em menos de 1 hora. Pode ser um vírus ou o antivírus encerrando o programa. Ele continua sendo religado. Rode a Limpeza nesta máquina e confira as exclusões do antivírus." -Acao 'Religou' | Out-Null }
        else { Write-MDLog "Vigia do painel: o Mais Detect $que e foi religado ($vezes vezes em 1 hora)." }
        return $que
    } catch { Write-MDLog "Vigia do painel: $($_.Exception.Message)"; return '' }
}

function Test-MDTamperCommand([string]$Nome, [string]$Linha) {
    # Comando para desligar o Mais Detect, ou para reiniciar em modo de segurança (onde ele não roda). '' = não é.
    if (-not $Linha -or $script:MDTamperTools -notcontains $Nome) { return '' }
    if ($Linha -match 'bcdedit.*safeboot\s+(minimal|network)') { return 'mandou o Windows reiniciar em modo de segurança, onde as proteções não rodam' }
    $Linha = $Linha -replace '-(erroraction|ea)\s+\w+', ''   # "-ErrorAction Stop" não manda parar nada
    if ($Linha -notmatch 'mais\s?detect|protecao\s(sentinela|forca)') { return '' }
    if ($Linha -match '[/-](delete|disable|end)\b|\b(stop|delete|pause|terminate)\b|start=\s*disabled|taskkill|(unregister|disable|stop)-scheduledtask|stop-(service|process)|set-service.*disabled|remove-item|\b(rd|rmdir|del|erase)\s') { return 'comando para desligar ou apagar o Mais Detect' }
    return ''
}

function Invoke-MDTamperResponse {
    # Evento 4688 com comando contra o Mais Detect: avisa e fecha/exclui o programa que mandou, se ele não tiver assinatura
    # válida e estiver fora das pastas do Windows (mesmas regras do ransomware, com cópia restaurável). Devolve o motivo ou ''.
    param([Parameter(Mandatory)][xml]$Xml, [object]$Processo, [object]$Policy)
    $mot = Test-MDTamperCommand -Nome $Processo.Nome -Linha $Processo.Linha
    if (-not $mot) { return '' }
    $pai = 0
    foreach ($x in $Xml.Event.EventData.Data) { if ($x.Name -eq 'ProcessId' -and $x.InnerText) { try { $pai = [Convert]::ToInt32($x.InnerText, 16) } catch { $pai = 0 } } }
    $cadeia = @()
    if ($pai -gt 4) {
        # O próprio Mais Detect usa sc.exe ao instalar e ao sair.
        try {
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$pai" -OperationTimeoutSec 10 -ErrorAction Stop
            if ($p -and (Test-MDOwnProgram ([string]$p.ExecutablePath))) { return '' }
            if ($p -and ([string]$p.Name) -match '^(powershell|pwsh)\.exe$' -and ([string]$p.CommandLine) -match 'MaisDetect(\.Protect)?\.(ps1|psd1)|Desinstalar-Protect-Emergencia\.ps1') { return '' }
        } catch { }
        try { $cadeia = @(Get-MDProcessChain -ProcessId @($pai)) } catch { $cadeia = @() }
    }
    if ($Processo.Pai) { $cadeia += [pscustomobject]@{ Pid = 0; Nome = ''; Caminho = [string]$Processo.Pai; Inicio = $null } }
    $agora = Get-Date
    $chave = "$($Processo.Nome)|$($Processo.Linha)"
    if (-not $script:MDTamperVistos.ContainsKey($chave) -or ($agora - $script:MDTamperVistos[$chave]).TotalMinutes -ge 5) {
        if ($script:MDTamperVistos.Count -gt 200) { $script:MDTamperVistos.Clear() }
        $script:MDTamperVistos[$chave] = $agora
        Write-MDAlert -Tipo 'Autoprotecao' -Gravidade 'Critico' -Mensagem "Tentativa de desativar o Mais Detect: $mot. Comando: '$($Processo.Linha)' (usuário $($Processo.Usuario), processo pai $($Processo.Pai))." | Out-Null
    }
    $feitos = @{}
    foreach ($x in $cadeia) {
        $k = ([string]$x.Caminho).ToLower()
        if (-not $k -or $feitos.ContainsKey($k)) { continue }
        $feitos[$k] = $true
        try {
            $dec = Get-MDRemovalDecision -Caminho $x.Caminho -Prova 'Sabotagem' -Policy $Policy -Inicio $x.Inicio
            if (-not $dec.Remover) { Write-MDLog "Autoproteção: $($x.Caminho) não foi excluído ($($dec.Motivo))."; continue }
            $res = Invoke-MDThreatRemoval -ProcessId ([int]$x.Pid) -Nome $x.Nome -Caminho $x.Caminho -Tipo 'Ransomware' -Motivo "Tentou desativar o Mais Detect ($mot)" -Policy $Policy -Confirm:$false
            if ($res -and $res.Fez) { Write-MDAlert -Tipo 'Autoprotecao' -Gravidade 'Critico' -Mensagem "Programa que tentou desativar o Mais Detect foi removido: $($x.Caminho) - $($res.Texto)." -Referencia $res.Id | Out-Null }
        } catch { Write-MDLog "Autoproteção: falha ao remover $($x.Caminho): $($_.Exception.Message)" }
    }
    return $mot
}

function Get-MDSelfGuardStatus {
    $st = $null
    try { $st = Read-MDGuardState } catch { $st = $null }
    $o = [pscustomobject]@{ Ativa = $false; Servico = 'Não instalado'; Tarefas = 0; Arquivos = 0 }
    if (-not $st) { return $o }
    $o.Ativa = [bool]$st.Ativa; $o.Tarefas = @($st.Tarefas).Count; $o.Arquivos = @($st.Arquivos).Count
    if ($st.Servico) {
        $svc = Get-Service -Name $script:MDServicoNome -ErrorAction SilentlyContinue
        $o.Servico = 'Parado'
        if ($svc -and [string]$svc.Status -eq 'Running') { $o.Servico = 'Rodando' }
    }
    return $o
}

function Invoke-MDSentinelWatchdog {
    <#
    .SYNOPSIS
        Religa a Sentinela se a tarefa existe mas parou, travou (sem sinal de vida há mais de 3 min, inclusive
        travada na partida) ou se sobrou processo órfão. Chamado pela tarefa periódica e pelo painel do Mais Detect.
    #>
    [CmdletBinding()]
    param()
    $s = Get-MDSentinelStatus
    if (-not $s.Instalada -or $s.Tarefa -eq 'Disabled') { return $s }
    if ($s.Rodando) { return $s }
    $travada = ($s.Tarefa -eq 'Running') -and (($s.SegundosDesdePulso -gt 180) -or ($s.SegundosDesdePulso -lt 0))
    if ($s.Tarefa -eq 'Running' -and -not $travada) { return $s }   # partindo agora: espera o próximo sinal
    $etapa = ''
    if ($s.PSObject.Properties.Name -contains 'Etapa') { $etapa = [string]$s.Etapa }
    Stop-MDTask $script:MDSentinelTask
    $mortos = Stop-MDSentinelProcess
    for ($i = 0; $i -lt 20; $i++) {
        $t = Get-MDTask -Nome $script:MDSentinelTask
        if (-not $t -or [string]$t.State -ne 'Running') { break }
        Start-Sleep -Milliseconds 500
    }
    Add-MDProgramFail $script:MDSentinelTask
    [void](Sync-MDTaskProgram $script:MDSentinelTask)
    Start-MDTask $script:MDSentinelTask
    $txtEtapa = ''
    if ($etapa) { $txtEtapa = " na etapa '$etapa'" }
    Write-MDLog "Vigia: Sentinela estava '$($s.Tarefa)'/'$($s.Estado)'$txtEtapa (último sinal há $($s.SegundosDesdePulso) s); $mortos processo(s) antigo(s) encerrado(s) e religada."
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

# Lê eventos do mais novo para o mais antigo, sem montar o texto de cada mensagem (é isso que deixa o Get-WinEvent lento),
# e para no prazo. Vai agrupando em $S.Grupos, então o que já leu vale mesmo se o prazo acabar.
$script:MDLeitorEventos = {
    param($S)
    # O segundo filtro só entra se este Windows recusar o primeiro (que já pula os logons sem IP dentro do serviço de eventos)
    foreach ($filtro in @(@($S.XPath, $S.XPathReserva) | Where-Object { $_ })) {
    $S.Erro = ''
    $leitor = $null
    try {
        $cons = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($S.Log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $filtro)
        $cons.ReverseDirection = $true
        $leitor = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($cons)
        $leitor.BatchSize = 32
        $seletor = $null
        if ($S.Campos) { $seletor = New-Object System.Diagnostics.Eventing.Reader.EventLogPropertySelector(, [string[]]$S.Campos) }
        while (-not $S.Parar) {
            $resta = $S.Prazo - (Get-Date)
            if ($resta.TotalMilliseconds -le 0) { $S.Tempo = $true; break }
            $ev = $null
            try { $ev = $leitor.ReadEvent($resta) } catch {
                if ((Get-Date) -ge $S.Prazo.AddMilliseconds(-200)) { $S.Tempo = $true; break }
                throw
            }
            if ($null -eq $ev) { if ((Get-Date) -ge $S.Prazo) { $S.Tempo = $true }; break }
            try {
                $usuario = ''; $tipo = ''; $ip = ''; $quando = $null
                $lido = $false
                if ($seletor) {
                    try {
                        $v = $ev.GetPropertyValues($seletor)
                        $quando = $v[0]; $ip = [string]$v[1]; $usuario = [string]$v[2]; $tipo = [string]$v[3]
                        $lido = $true
                    } catch { $seletor = $null }
                }
                if (-not $lido) {
                    $quando = $ev.TimeCreated
                    $props = $ev.Properties
                    $ip = [string]$props[$S.Pos[0]].Value
                    $usuario = [string]$props[$S.Pos[1]].Value
                    if ($S.Pos[2] -ge 0) { $tipo = [string]$props[$S.Pos[2]].Value }
                }
                if ($quando) {
                    $quando = [datetime]$quando
                    if ($quando.Kind -eq [DateTimeKind]::Utc) { $quando = $quando.ToLocalTime() }
                    if ($quando -lt $S.Desde) { break }
                    $S.Ate = $quando
                }
                if (-not $ip -or $ip -eq '-' -or $ip -eq '127.0.0.1' -or $ip -eq '::1') { continue }
                $chave = "$ip|$tipo|$usuario"
                $g = $S.Grupos[$chave]
                if ($null -eq $g) { $S.Grupos[$chave] = @{ Ip = $ip; Tipo = $tipo; Usuario = $usuario; Quando = $quando; Total = 1 } } else { $g.Total++ }
                $S.Lidos++
                if ($S.Lidos -ge $S.Max) { $S.Cheio = $true; break }
            } finally { $ev.Dispose() }
        }
    } catch { $S.Erro = [string]$_.Exception.GetBaseException().Message }
    finally { if ($leitor) { try { $leitor.Dispose() } catch { } } }
    if (-not $S.Erro -or $S.Lidos -gt 0 -or $S.Parar) { break }
    }
    $S.Fim = Get-Date
}

# Nome do programa de cada conexão. O Windows demora para montar esta lista em servidor cheio, então ela é só um complemento.
$script:MDLeitorConexoes = {
    param($S)
    try {
        $procs = @{}
        foreach ($p in [System.Diagnostics.Process]::GetProcesses()) { $procs[[int]$p.Id] = $p.ProcessName; $p.Dispose() }
        foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction Stop)) {
            $S.Grupos["$($c.LocalPort)|$($c.RemotePort)|$(([string]$c.RemoteAddress).Split('%')[0])"] = [string]$procs[[int]$c.OwningProcess]
        }
    } catch { $S.Erro = [string]$_.Exception.Message }
    $S.Fim = Get-Date
}

function Start-MDLeitura {
    param([scriptblock]$Codigo, [hashtable]$Dados)
    $s = [hashtable]::Synchronized(@{ Parar = $false; Tempo = $false; Cheio = $false; Erro = ''; Fim = $null; Ate = $null; Lidos = 0; Grupos = [hashtable]::Synchronized(@{}) })
    foreach ($k in $Dados.Keys) { $s[$k] = $Dados[$k] }
    $ps = [powershell]::Create()
    [void]$ps.AddScript($Codigo.ToString()).AddArgument($s)
    return @{ S = $s; PS = $ps; Handle = $ps.BeginInvoke(); Inicio = (Get-Date) }
}

function Wait-MDLeitura {
    # Espera até a hora marcada. Se passar, segue com o que já foi lido e larga a leitura para trás.
    param([hashtable]$Leitura, [datetime]$Ate)
    $ms = [int][Math]::Max(0, ($Ate - (Get-Date)).TotalMilliseconds)
    if ($Leitura.Handle.AsyncWaitHandle.WaitOne($ms)) {
        try { [void]$Leitura.PS.EndInvoke($Leitura.Handle) } catch { if (-not $Leitura.S.Erro) { $Leitura.S.Erro = [string]$_.Exception.Message } }
        $Leitura.PS.Dispose()
    } else {
        $Leitura.S.Parar = $true
        $Leitura.S.Tempo = $true
        try { [void]$Leitura.PS.BeginStop($null, $null) } catch { }
    }
    return $Leitura.S
}

function Get-MDConnectedIp {
    <#
    .SYNOPSIS
        IPs que conversam com esta máquina: conexões abertas agora, logons com senha certa (rede e área de trabalho
        remota) e RDP aceito nos últimos dias, gateway e DNS. Marca quem errou senha nas últimas 24 h ou já está
        bloqueado. Devolve uma lista para o painel com Situacao = Recomendado, Neutro ou Suspeito. Só leitura.
        As leituras correm ao mesmo tempo e param em -Segundos: registro muito grande dá lista parcial, com aviso.
    #>
    [CmdletBinding()]
    param([ValidateRange(1, 30)][int]$Dias = 7, [int]$MaxEventos = 50000, [ValidateRange(2, 120)][int]$Segundos = 8)

    $mapa = @{}
    $avisos = New-Object System.Collections.Generic.List[string]
    $comeco = Get-Date
    $prazo = $comeco.AddSeconds($Segundos)
    $inicio = $comeco.AddDays(-$Dias)

    # Começa já o que demora: logons com senha certa (rede = 3, área de trabalho remota = 10), RDP aceito (1149), senhas erradas e programas
    $quando = 'Event/System/TimeCreated/@SystemTime'
    $campoIp = "Event/EventData/Data[@Name='IpAddress']"
    $campoUsr = "Event/EventData/Data[@Name='TargetUserName']"
    $campoTipo = "Event/EventData/Data[@Name='LogonType']"
    $comIp = "Data[@Name='IpAddress']!='-' and Data[@Name='IpAddress']!='127.0.0.1' and Data[@Name='IpAddress']!='::1'"
    $lLogon = Start-MDLeitura $script:MDLeitorEventos @{ Log = 'Security'; Desde = $inicio; Prazo = $prazo; Max = $MaxEventos; Pos = @(18, 5, 8)
        XPath = "*[System[(EventID=4624)]] and *[EventData[(Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10') and $comIp]]"
        XPathReserva = "*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']]"; Campos = @($quando, $campoIp, $campoUsr, $campoTipo) }
    $lFalha = Start-MDLeitura $script:MDLeitorEventos @{ Log = 'Security'; Desde = $comeco.AddHours(-24); Prazo = $prazo; Max = $MaxEventos; Pos = @(19, 5, 10)
        XPath = "*[System[(EventID=4625)]] and *[EventData[$comIp]]"; XPathReserva = '*[System[(EventID=4625)]]'; Campos = @($quando, $campoIp, $campoUsr, $campoTipo) }
    $lRdp = Start-MDLeitura $script:MDLeitorEventos @{ Log = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Desde = $inicio; Prazo = $prazo; Max = $MaxEventos; Pos = @(2, 0, -1)
        XPath = '*[System[(EventID=1149)]]'; Campos = $null }
    $lProg = Start-MDLeitura $script:MDLeitorConexoes @{}

    # 1) Endereços desta máquina, gateway e DNS: infraestrutura da rede
    $locais = @()
    $infra = @()
    foreach ($placa in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        try {
            $ipp = $placa.GetIPProperties()
            foreach ($u in $ipp.UnicastAddresses) { $locais += ([string]$u.Address).Split('%')[0] }
            if ([string]$placa.OperationalStatus -ne 'Up') { continue }
            foreach ($g in $ipp.GatewayAddresses) { $infra += , @([string]$g.Address, 'Gateway', "gateway da placa $($placa.Name)") }
            foreach ($d in $ipp.DnsAddresses) { if (-not $d.IsIPv6SiteLocal) { $infra += , @([string]$d, 'DNS', 'servidor DNS') } }
        } catch { }
    }
    foreach ($i in $infra) { Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto $i[0] -Origem $i[1] -Detalhe $i[2] -Infra }

    # 2) Conexões abertas agora
    $rede = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $escuta = @{}
    foreach ($l in $rede.GetActiveTcpListeners()) { $escuta[[int]$l.Port] = $true }
    $conexoes = @($rede.GetActiveTcpConnections() | Where-Object { [string]$_.State -eq 'Established' })
    $programas = (Wait-MDLeitura $lProg $comeco.AddSeconds([Math]::Min(4, $Segundos))).Grupos.Clone()
    $agora = Get-Date
    foreach ($c in $conexoes) {
        $cru = ([string]$c.RemoteEndPoint.Address).Split('%')[0]
        $rip = ConvertTo-MDCleanIp $cru
        if (-not $rip) { continue }
        $porta = [int]$c.LocalEndPoint.Port
        $nomeProc = [string]$programas["$porta|$($c.RemoteEndPoint.Port)|$cru"]
        if ($nomeProc) { $nomeProc = " ($nomeProc)" }
        if ($escuta.ContainsKey($porta)) {
            $servico = "porta $porta"
            $risco = $script:MDRiskyPorts[$porta]
            if ($risco) { $servico = "$($risco.Servico) (porta $porta)" }
            Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto $rip -Origem 'Conexão de entrada' -Detalhe "conectado em $servico$nomeProc" -Quando $agora -Conexoes 1
        } elseif (Test-MDPrivateIp $rip) {
            # Saída para a internet (sites, atualizações) não interessa; para a rede local sim (servidor de arquivos, AD...).
            Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto $rip -Origem 'Conexão de saída (rede local)' -Detalhe "esta máquina usa a porta $($c.RemoteEndPoint.Port) dele$nomeProc" -Quando $agora -Conexoes 1
        }
    }

    # 3) e 4) Logons com senha certa e RDP aceito
    $folga = $prazo.AddMilliseconds(700)
    foreach ($par in @(@($lLogon, 'Logons (4624)'), @($lRdp, 'RDP (1149)'))) {
        $r = Wait-MDLeitura $par[0] $folga
        $grupos = @()
        try { $grupos = @($r.Grupos.Clone().Values | Sort-Object { $_.Quando } -Descending) } catch { }
        foreach ($g in $grupos) {
            $usuario = $g.Usuario
            if ($par[1] -like 'RDP*') { $origem = 'RDP aceito'; $detalhe = "área de trabalho remota como $usuario" }
            else {
                if ($usuario -like '*$' -or $usuario -eq 'ANONYMOUS LOGON') { $usuario = "$usuario (conta de máquina/anônima)" }
                $como = 'logon pela rede'
                if ($g.Tipo -eq '10') { $como = 'área de trabalho remota' }
                $origem = 'Logon com sucesso'
                $detalhe = "$como como $usuario"
            }
            Add-MDIpCandidate -Mapa $mapa -Locais $locais -IpTexto $g.Ip -Origem $origem -Detalhe $detalhe -Quando $g.Quando -Logons $g.Total
        }
        if ($r.Erro) { $avisos.Add("$($par[1]): $($r.Erro)") }
        elseif ($r.Tempo -or $r.Cheio) {
            $ateTxt = 'nenhum foi lido a tempo'
            if ($r.Ate) { $ateTxt = 'li dos mais recentes até ' + ([datetime]$r.Ate).ToString('dd/MM HH:mm') }
            $avisos.Add("$($par[1]): o registro é grande e a busca para em $Segundos s; $ateTxt. Quem não aparecer pode ser incluído à mão.")
        }
    }

    # 5) Senhas erradas nas últimas 24 h (só para marcar quem já está na lista)
    $falhas = @{}
    $r = Wait-MDLeitura $lFalha $folga
    $grupos = @()
    try { $grupos = @($r.Grupos.Clone().Values) } catch { }
    foreach ($g in $grupos) {
        $fip = ConvertTo-MDCleanIp $g.Ip
        if (-not $fip) { continue }
        $falhas[$fip] = [int]$falhas[$fip] + $g.Total
    }
    if ($r.Tempo -or $r.Cheio) { $avisos.Add('Senhas erradas (4625): a contagem de 24 h ficou parcial, porque o registro é grande.') }
    foreach ($k in @($falhas.Keys)) {
        if ($mapa.ContainsKey($k)) { $mapa[$k].Falhas += $falhas[$k] }
    }

    # 6) Classifica
    $pol = Import-MDPolicy
    $bloqueados = @{}
    foreach ($a in @(Get-MDAction -Status Ativa)) { if ($a.Tipo -eq 'BloqueioIP') { $bloqueados[[string]$a.Alvo] = $true } }
    $lista = New-Object System.Collections.Generic.List[object]
    foreach ($e in $mapa.Values) {
        $ip = $e.Ip
        $privado = Test-MDPrivateIp $ip
        $bloq = $bloqueados.ContainsKey($ip)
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
# 9) Mineração de criptomoeda (cryptojacking)
# A Sentinela confere cada processo novo (evento 4688) e, a cada minuto, os processos em execução:
# programa de mineração conhecido, linha de comando de pool (stratum), conexão a porta de pool e CPU alta.
# Sinal forte (programa/linha de comando, ou porta de pool + CPU alta): suspende o processo e bloqueia a
# saída dele e do pool no firewall (tudo reversível). Sinal fraco (só CPU alta, ou só porta de pool): só alerta.
# ---------------------------------------------------------------------------

$script:MDMinerNames = @(
    'xmrig', 'xmrig-cuda', 'xmrig-amd', 'xmrig-nvidia', 'xmrig-notls', 'xmrig-mo', 'xmrig-proxy', 'xmr-stak', 'xmr-stak-cpu', 'xmr-stak-rx', 'xmr-stak-amd',
    'xmr-stak-nvidia', 'nbminer', 't-rex', 'phoenixminer', 'lolminer', 'gminer', 'nanominer', 'teamredminer', 'cpuminer', 'cpuminer-opt', 'cpuminer-multi',
    'cpuminer-avx2', 'cpuminer-sse2', 'cpuminer-gw64', 'cpuminer-gw64-avx2', 'minerd', 'ccminer', 'ccminer-x64', 'ethminer', 'srbminer', 'srbminer-multi',
    'cgminer', 'bfgminer', 'sgminer', 'nheqminer', 'ethdcrminer64', 'zecminer64', 'nsgpucnminer', 'excavator', 'bminer', 'wildrig', 'wildrig-multi', 'xmrminer',
    'nicehashminer', 'nicehashquickminer', 'nicehashminerlegacy', 'kryptex', 'cudominer', 'minergate', 'minergate-cli', 'claymore', 'rigel', 'onezerominer',
    'bzminer', 'miniz', 'ewbf', 't-rex-miner', 'kawpowminer', 'progpowminer', 'ttminer', 'tt-miner', 'cryptodredge', 'z-enemy', 'dualminer', 'verthashminer',
    'xmrigcc', 'xmrigdaemon', 'xmrigminer', 'xmr-node-proxy', 'moneroocean', 'winxmr', 'monerominer', 'gpuminer', 'cpuminer-ryzen', 'cpuminer-zen', 'hellminer',
    'spmodminer', 'peakminer')
$script:MDMinerCmdPattern = '(?i)(stratum\d?\+(tcp|ssl|tls)://|--donate-level|--randomx|\bcryptonight\b|--algo[ =](rx/|cn/|randomx|kawpow|ethash|etchash|autolykos|cuckoo)|\s-a\s+(rx/|cn/|kawpow|ethash|etchash|autolykos)|--coin[ =](xmr|monero|rvn|etc|erg)|\b(nicehash|minexmr|supportxmr|nanopool|moneroocean|2miners|f2pool|ethermine|unmineable|c3pool|hashvault|minergate|herominers|hashcity|xmrpool|zpool|prohashing|kryptex|woolypooly|flexpool|hiveon|miningpoolhub|rplant|zergpool|monerohash|gntl|p2pool|skypool|dwarfpool|crypto-pool|poolin|viabtc|antpool|ravenminer|k1pool|cedriccrispin|ekapool)\.(com|net|org|io|pro|me|stream|network|eu|xyz|fr|uk|to|co|cz|online):\d{2,5})'
$script:MDPoolPorts = @(3333, 3334, 3335, 3336, 3357, 4444, 5555, 7777, 8029, 10128, 10343, 12222, 13333, 14433, 14444, 20128, 20580, 45560, 45700)

function Test-MDMinerCommand {
    # '' = nada; senão o motivo (sinal forte).
    param([string]$Nome, [string]$Linha)
    $base = ''
    if ($Nome) { $base = [IO.Path]::GetFileNameWithoutExtension(([string]$Nome).Trim('"')).ToLower() }
    if ($base -and ($script:MDMinerNames -contains $base -or $base -match '^(xmrig|xmr-stak|srbminer|cpuminer|phoenixminer|lolminer|teamredminer|nbminer|nanominer)[-_.\d]')) { return "programa de mineração conhecido ($base)" }
    $aberta = Expand-MDCommand $Linha
    if ($aberta -and $aberta -match $script:MDMinerCmdPattern) {
        $t = $Linha
        if ($t.Length -gt 200) { $t = $t.Substring(0, 200) + '...' }
        return "linha de comando de mineração ($($Matches[0])): $t"
    }
    return ''
}

function ConvertFrom-MDProcessEvent {
    # Evento 4688 -> processo novo (PID, nome, caminho, linha de comando, usuário).
    param([Parameter(Mandatory)][xml]$Xml)
    $d = @{}
    foreach ($x in $Xml.Event.EventData.Data) { $d[$x.Name] = $x.InnerText }
    $novoPid = 0
    $hex = [string]$d['NewProcessId']
    if ($hex) { try { $novoPid = [Convert]::ToInt32($hex, 16) } catch { $novoPid = 0 } }
    $caminho = [string]$d['NewProcessName']
    $nome = ''
    if ($caminho) { $nome = Split-Path -Leaf $caminho }
    $paiPid = 0
    if ($d['ProcessId']) { try { $paiPid = [Convert]::ToInt32([string]$d['ProcessId'], 16) } catch { $paiPid = 0 } }
    # Processo aberto em nome de outra sessão (WMI, WinRM): quem manda é a sessão de destino.
    $logon = [string]$d['SubjectLogonId']; $alvo = ''
    if ([string]$d['TargetLogonId'] -match '^0x0*[1-9a-fA-F]') { $logon = [string]$d['TargetLogonId']; $alvo = "$($d['TargetDomainName'])\$($d['TargetUserName'])" }
    return [pscustomobject]@{
        PaiPid = $paiPid; LogonId = $logon; UsuarioAlvo = $alvo
        Pid = $novoPid; Nome = $nome; Caminho = $caminho; Linha = [string]$d['CommandLine']
        Usuario = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"; Pai = [string]$d['ParentProcessName']
    }
}

function Test-MDUserWritablePath {
    # Minerador escondido costuma rodar de pastas onde qualquer usuário grava.
    param([string]$Caminho)
    if (-not $Caminho) { return $false }
    $c = $Caminho.ToLower()
    foreach ($p in @('\appdata\', '\temp\', '\tmp\', '\users\public\', '\programdata\', '\downloads\', '\windows\temp\', '\perflogs\', '\$recycle.bin\')) {
        if ($c.Contains($p)) { return $true }
    }
    return $false
}

function New-MDMiningState {
    return @{ Cpu = @{}; Tratados = @{}; Silencio = @{}; Conteudo = @{}; ProxPersistencia = [datetime]::MinValue; Ultima = $null; Escondida = 0; FalhasInicio = @(); InicioEm = $null; InicioItens = 0; FalhaLog = $null }
}

# YARA que vem na aba Limpeza do Mais Detect: usa muita CPU enquanto varre. Só vale para o arquivo exato (SHA-256).
$script:MDLimpezaYara = @{
    'yara64'  = '1c45eb279d820aba81fd41c22384428ebe44037cf5793be4b52a9d3b3df62b33'
    'yarac64' = '5b6705b9a8dabf496bccf163a65887574290c97f8b999c8cb73df5417b04bbd7'
}

function Test-MDLimpezaYara {
    param([string]$Base, [string]$Caminho)
    if (-not $Caminho -or -not $script:MDLimpezaYara.ContainsKey($Base)) { return $false }
    try { return (Get-MDSha256 $Caminho) -eq $script:MDLimpezaYara[$Base] } catch { return $false }
}

# Processos do Windows que mineradores usam de esconderijo (o programa verdadeiro é trocado na memória).
$script:MDHollowHosts = @('svchost', 'conhost', 'notepad', 'dllhost', 'attrib', 'nslookup', 'dialer', 'regasm', 'regsvcs', 'vbc', 'msbuild', 'addinprocess',
    'systeminfo', 'taskhost', 'taskhostw', 'runtimebroker', 'sihost', 'searchindexer', 'calc', 'mspaint', 'help', 'timeout')
# Destes, nenhum conversa com a internet sozinho nem usa muita CPU em uso normal.
$script:MDQuietHosts = @('conhost', 'notepad', 'attrib', 'nslookup', 'dialer', 'regasm', 'regsvcs', 'addinprocess', 'systeminfo', 'calc', 'mspaint', 'help', 'timeout')
$script:MDPoolDomain = '(?i)(^|\.)((nicehash|minexmr|supportxmr|nanopool|moneroocean|2miners|f2pool|ethermine|unmineable|c3pool|hashvault|minergate|herominers|hashcity|xmrpool|zpool|prohashing|woolypooly|flexpool|hiveon|miningpoolhub|rplant|zergpool|monerohash|gntl|skypool|dwarfpool|crypto-pool|poolin|viabtc|antpool|ravenminer|k1pool|ekapool)\.(com|net|org|io|pro|me|stream|network|eu|xyz|fr|uk|to|co|cz|online)|donate\.(v2\.|ssl\.)?xmrig\.com)$'
$script:MDDownloadPattern = '(?i)(downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|start-bitstransfer|certutil.{0,60}urlcache|bitsadmin.{0,60}transfer|mshta(\.exe)?["'']?\s+["'']?https?:)'
$script:MDMinerTestFolder = 'TesteMaisDetect'

function Expand-MDCommand {
    # Junta à linha de comando o texto escondido em "powershell -enc <base64>".
    param([string]$Linha)
    if (-not $Linha) { return '' }
    $r = $Linha
    foreach ($m in [regex]::Matches($Linha, '(?i)\s[-/]e[a-z]*\s+["'']?([A-Za-z0-9+/=]{24,})')) {
        try { $r += ' ' + [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($m.Groups[1].Value)) } catch { }
    }
    return $r
}

function Get-MDProcessTable {
    # Processos com caminho, linha de comando e tempo de CPU (100 ns). Se o WMI falhar, segue sem a linha de comando.
    param([object]$Falhas)
    $lista = @()
    try { $lista = @(Get-CimInstance Win32_Process -Property ProcessId, Name, CommandLine, ExecutablePath, KernelModeTime, UserModeTime -OperationTimeoutSec 30 -ErrorAction Stop | Where-Object { $_ }) }
    catch { [void]$Falhas.Add("lista de processos pelo WMI: $($_.Exception.Message)") }
    if ($lista.Count -ge 3) { return $lista }
    if ($Falhas.Count -eq 0) { [void]$Falhas.Add('o WMI não devolveu os processos') }
    return @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $cam = ''; $tmp = 0
        try { $cam = [string]$_.Path } catch { }
        try { $tmp = [long]$_.TotalProcessorTime.Ticks } catch { }
        [pscustomobject]@{ ProcessId = $_.Id; Name = "$($_.ProcessName).exe"; CommandLine = ''; ExecutablePath = $cam; KernelModeTime = $tmp; UserModeTime = 0 }
    })
}

function Get-MDOutboundConnection {
    # Conexões abertas com endereços públicos: Pid, Ip, Porta.
    param([object]$Falhas)
    $brutas = @()
    try {
        $brutas = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { [string]$_.State -eq 'Established' -or [string]$_.State -eq 'SynSent' } |
            ForEach-Object { [pscustomobject]@{ Pid = [int]$_.OwningProcess; Ip = [string]$_.RemoteAddress; Porta = [int]$_.RemotePort } })
    } catch {
        # Plano B: netstat. O nome do estado muda com o idioma, então vale a porta remota diferente de 0.
        try {
            $brutas = @(& netstat.exe -ano 2>$null | ForEach-Object {
                if ($_ -match '^\s*TCP\s+\S+\s+\[?([0-9A-Fa-f:.%]+?)\]?:(\d+)\s+\S.*\s(\d+)\s*$' -and [int]$Matches[2] -gt 0) { [pscustomobject]@{ Pid = [int]$Matches[3]; Ip = $Matches[1]; Porta = [int]$Matches[2] } }
            })
        } catch { [void]$Falhas.Add("conexões de rede: $($_.Exception.Message)") }
    }
    foreach ($b in $brutas) {
        $ip = ConvertTo-MDCleanIp $b.Ip
        if (-not $ip -or (Test-MDPrivateIp $ip)) { continue }
        [pscustomobject]@{ Pid = $b.Pid; Ip = $ip; Porta = $b.Porta }
    }
}

function Get-MDPoolAddress {
    # Endereços de pool de mineração que esta máquina consultou (memória do DNS): IP -> nome. Pega pool na porta 443.
    $r = @{}
    if (-not (Test-MDCommand 'Get-DnsClientCache')) { return $r }
    foreach ($d in @(Get-DnsClientCache -ErrorAction SilentlyContinue)) {
        if (-not $d) { continue }
        $n = [string]$d.Entry
        if ($n -notmatch $script:MDPoolDomain) { continue }
        $k = [string]$d.Data
        if (-not $k) { $k = $n }
        $r[$k] = $n
    }
    return $r
}

function Get-MDFileMark {
    # Examina o arquivo por dentro, uma vez por versão do arquivo. Devolve Marcas (texto), Quantas e Assinatura.
    param([string]$Caminho, [hashtable]$Estado)
    $chave = $Caminho
    try { $fi = Get-Item -LiteralPath $Caminho -Force -ErrorAction Stop; $chave = "$Caminho|$($fi.Length)|$($fi.LastWriteTimeUtc.Ticks)" } catch { return $null }
    if ($Estado.Conteudo.ContainsKey($chave)) { return $Estado.Conteudo[$chave] }
    $m = [string](Test-MDMinerFile $Caminho)
    $n = 0
    $sig = ''
    if ($m) { $n = @($m -split ', ').Count; $sig = Get-MDFileSignature $Caminho }
    # Programa assinado pode citar mineração (antivírus, por exemplo): não conta.
    if ($sig -eq 'Valida') { $m = ''; $n = 0 }
    $r = @{ Marcas = $m; Quantas = $n; Assinatura = $sig }
    $Estado.Conteudo[$chave] = $r
    return $r
}

function Test-MDMinerConfig {
    # config.json de minerador (XMRig e parecidos) ao lado do programa: pega o arquivo compactado, sem textos dentro.
    param([string]$Caminho)
    try {
        $arq = Join-Path (Split-Path -Parent $Caminho) 'config.json'
        if (-not [IO.File]::Exists($arq) -or (New-Object IO.FileInfo($arq)).Length -gt 200KB) { return $false }
        $t = [IO.File]::ReadAllText($arq)
        return ($t -match '"pools"\s*:' -and $t -match '"(donate-level|randomx|rig-id|algo|coin)"\s*:')
    } catch { return $false }
}

function Write-MDMiningReport {
    # O que foi verificado, para o painel mostrar (mineracao.json).
    param([object]$Info)
    $arq = Join-Path (Get-MDDataPath) 'mineracao.json'
    try {
        [IO.File]::WriteAllText("$arq.tmp", (ConvertTo-Json -Compress -InputObject $Info -Depth 5), (New-Object Text.UTF8Encoding($false)))
        Move-Item -LiteralPath "$arq.tmp" -Destination $arq -Force -ErrorAction Stop
    } catch { Write-MDLog "Mineração: não gravei o resumo da verificação: $($_.Exception.Message)" }
}

function Get-MDMiningScan {
    <#
        Varredura dos processos em execução (chamada a cada minuto pela Sentinela).
        Devolve as detecções: Pid, Nome, Caminho, Motivo, Forte, Ips (do pool), Prova.
        Não depende da CPU: minerador costuma se limitar a 50% ou menos para não ser notado.
    #>
    param([hashtable]$Estado, [object]$Policy)
    $cfg = $Policy.Mineracao
    $limite = [double]$cfg.CpuLimite
    $minutos = [int]$cfg.CpuMinutos
    $permitidos = @(@($cfg.ProcessosPermitidos) | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension(([string]$_)).ToLower() })
    $agora = Get-Date
    $relogio = [Diagnostics.Stopwatch]::StartNew()
    $nCpu = [Environment]::ProcessorCount
    if ($nCpu -lt 1) { $nCpu = 1 }
    $falhas = New-Object System.Collections.ArrayList
    $saida = New-Object System.Collections.Generic.List[object]
    $detectar = {
        param($id, $nome, $caminho, $motivo, $forte, $ips, $pct, $prova)
        $saida.Add([pscustomobject]@{ Pid = $id; Nome = $nome; Caminho = $caminho; Motivo = $motivo; Forte = $forte; Ips = @($ips); Cpu = [int]$pct; Prova = $prova })
    }

    # Conexões: porta de pool, ou endereço que o DNS ligou a um pool conhecido (qualquer porta)
    $dns = @{}
    try { $dns = Get-MDPoolAddress } catch { [void]$falhas.Add("consultas de DNS: $($_.Exception.Message)") }
    $porta = @{}; $nomePool = @{}; $externas = @{}; $nCon = 0
    foreach ($c in @(Get-MDOutboundConnection -Falhas $falhas)) {
        $nCon++
        $k = $c.Pid
        $externas[$k] = 1 + [int]$externas[$k]
        $item = "$($c.Ip):$($c.Porta)"
        if ($script:MDPoolPorts -contains $c.Porta) { $porta[$k] = @(@($porta[$k]) + $item | Where-Object { $_ } | Select-Object -Unique) }
        if ($dns.ContainsKey($c.Ip)) {
            $nomePool[$k] = @(@($nomePool[$k]) + "$item ($($dns[$c.Ip]))" | Where-Object { $_ } | Select-Object -Unique)
            if ($c.Porta -ne 443 -and $c.Porta -ne 80) { $porta["dns$k"] = $true }
        }
    }

    # 1a passada: uso de CPU de todos os processos desde a última varredura
    $procs = @(Get-MDProcessTable -Falhas $falhas)
    $vistos = @{}; $soma = 0.0; $ocioso = -1.0; $temVirtual = $false
    foreach ($p in $procs) {
        $id = [int]$p.ProcessId
        $nome = [string]$p.Name
        $vistos[$id] = $true
        if ($nome -ieq 'vmms.exe' -or $nome -ieq 'vmcompute.exe') { $temVirtual = $true }
        $tempo = [long]$p.KernelModeTime + [long]$p.UserModeTime
        $pct = 0.0; $altos = 0; $medios = 0
        $ant = $Estado.Cpu[$id]
        if ($ant -and $ant.Nome -eq $nome) {
            $decorrido = ($agora - $ant.Quando).Ticks
            if ($decorrido -gt 0) { $pct = 100.0 * ($tempo - $ant.Tempo) / ($decorrido * $nCpu) }
            if ($pct -ge $limite) { $altos = $ant.Altos + 1 }
            if ($pct -ge 25) { $medios = [int]$ant.Medios + 1 }
        } elseif ($Estado.Ultima -and $id -gt 4) {
            $dec = ($agora - $Estado.Ultima).Ticks
            if ($dec -gt 0) { $soma += [Math]::Min(100.0, 100.0 * $tempo / ($dec * $nCpu)) }
        }
        $Estado.Cpu[$id] = @{ Nome = $nome; Tempo = $tempo; Quando = $agora; Altos = $altos; Medios = $medios; Pct = $pct }
        if ($id -eq 0) { if ($ant) { $ocioso = $pct } } else { $soma += $pct }
    }

    # 2a passada: cada processo
    $exame = New-Object System.Collections.Generic.List[object]
    foreach ($p in $procs) {
        $id = [int]$p.ProcessId
        if ($id -le 4 -or $id -eq $PID) { continue }
        $nome = [string]$p.Name
        $base = [IO.Path]::GetFileNameWithoutExtension($nome).ToLower()
        if ($permitidos -contains $base) { continue }
        $caminho = [string]$p.ExecutablePath
        if (Test-MDLimpezaYara $base $caminho) { continue }
        $linha = [string]$p.CommandLine
        $pct = $Estado.Cpu[$id].Pct; $altosAgora = $Estado.Cpu[$id].Altos; $medios = $Estado.Cpu[$id].Medios
        $doWindows = ($caminho -and (Test-MDSystemPath $caminho))
        $ips = @($porta[$id] | Where-Object { $_ })
        $pools = @($nomePool[$id] | Where-Object { $_ })
        $motivo = Test-MDMinerCommand -Nome $nome -Linha $linha

        # Processo do Windows, na pasta do Windows: o arquivo é bom, mas a memória pode ter sido trocada por um minerador.
        if ($doWindows -and ($script:MDHollowHosts -contains $base)) {
            if ($motivo) { & $detectar $id $nome $caminho "processo do Windows usado como esconderijo: $motivo" $true $ips $pct 'Injetado'; continue }
            if ($base -eq 'svchost' -and $linha -and $linha -notmatch '(?i)\s-k\s') { & $detectar $id $nome $caminho 'svchost.exe aberto sem os parâmetros normais do Windows: sinal de programa escondido dentro dele. Rode a aba Limpeza' $false $ips $pct ''; continue }
            if (($script:MDQuietHosts -contains $base) -and [int]$externas[$id] -gt 0 -and $medios -ge 2) { & $detectar $id $nome $caminho "programa do Windows que não usa internet está conectado para fora com CPU em $([int]$pct)%: sinal de minerador escondido dentro dele. Rode a aba Limpeza" $false $ips $pct ''; continue }
        }
        # Processo essencial de verdade sai aqui; svchost.exe ou explorer.exe rodando de outra pasta é disfarce.
        $disfarce = $false
        if ($script:MDProtectedProcesses -contains $base) {
            if (-not $caminho -or $doWindows) {
                if ($ips.Count -gt 0 -or $pools.Count -gt 0) { & $detectar $id $nome $caminho "processo do Windows conectado a pool de mineração ($(@($pools + $ips) -join ', ')): rode a aba Limpeza" $false $ips $pct '' }
                continue
            }
            $disfarce = $true
        }

        $forte = [bool]$motivo
        $prova = ''
        if ($forte) {
            $prova = 'Linha'
            if ($motivo -like 'programa de mineração conhecido*') { $prova = 'Nome' }
        }
        $navegador = $script:MDBrowsers -contains $base
        $interpretador = $script:MDHostPrograms -contains $base
        if (-not $forte -and $disfarce -and $altosAgora -ge 2) {
            $forte = $true; $prova = 'Disfarce'
            $motivo = "programa com nome do Windows rodando fora da pasta do Windows, CPU em $([int]$pct)%"
        }
        # Conectado a um pool conhecido pelo nome: vale em qualquer porta. Na 443 pede CPU junto (o endereço pode ser compartilhado).
        if (-not $forte -and $pools.Count -gt 0 -and -not $navegador -and ($medios -ge 2 -or ($porta["dns$id"] -and -not $interpretador))) {
            $forte = $true; $prova = 'Rede'; $ips = @($ips + @($pools | ForEach-Object { ($_ -split ' ')[0] }) | Select-Object -Unique)
            $motivo = "conectado a pool de mineração: $($pools -join ', '), CPU em $([int]$pct)%"
        }
        if (-not $forte -and $ips.Count -gt 0 -and $altosAgora -ge 2) {
            $forte = $true; $prova = 'Rede'
            $motivo = "conexão a porta de pool de mineração ($($ips -join ', ')) com CPU em $([int]$pct)%"
        }
        if (-not $forte -and $caminho -and -not $doWindows -and -not $interpretador -and (Test-MDMinerConfig $caminho)) {
            if ($medios -ge 2) { $forte = $true; $prova = 'Linha'; $motivo = "arquivo de configuração de minerador (config.json com pools) ao lado do programa, CPU em $([int]$pct)%" }
            elseif (-not $motivo) { $motivo = 'arquivo de configuração de minerador (config.json com pools) ao lado do programa; confira' }
        }
        if (-not $motivo -and $disfarce) { $motivo = 'programa com nome do Windows rodando fora da pasta do Windows; confira' }
        if (-not $motivo -and $pools.Count -gt 0 -and -not $navegador) { $motivo = "conectado a endereço de pool de mineração ($($pools -join ', ')); confira o programa" }
        if (-not $motivo -and $ips.Count -gt 0) { $motivo = "conexão a porta usada por pools de mineração ($($ips -join ', ')); confira o programa" }
        if (-not $motivo -and $altosAgora -ge $minutos -and (Test-MDUserWritablePath $caminho)) {
            $motivo = "CPU acima de $([int]$limite)% há $altosAgora min, rodando de pasta de usuário/temporária; pode ser mineração escondida"
        }
        if (-not $motivo -and $medios -ge $minutos -and $caminho -and -not $doWindows -and -not $interpretador -and [int]$externas[$id] -gt 0 -and (Get-MDFileSignature $caminho) -eq 'Invalida') {
            $motivo = "programa sem assinatura usando $([int]$pct)% da CPU há $medios min e conectado à internet; confira se é um sistema seu"
        }
        # Ainda não é certeza: o exame do arquivo por dentro decide (abaixo).
        if (-not $forte -and $caminho -and -not $doWindows -and -not $interpretador) {
            $peso = $pct
            if ($disfarce -or $ips.Count -gt 0 -or $pools.Count -gt 0) { $peso += 500 }
            if (Test-MDUserWritablePath $caminho) { $peso += 200 }
            $exame.Add([pscustomobject]@{ Peso = $peso; Id = $id; Nome = $nome; Caminho = $caminho; Motivo = $motivo; Ips = $ips; Pct = $pct; Medios = $medios })
            continue
        }
        if ($motivo) { & $detectar $id $nome $caminho $motivo $forte $ips $pct $prova }
    }

    # Exame por dentro de TODO programa fora da pasta do Windows. Cada arquivo é lido uma vez; o que não couber em 10 s fica para o próximo minuto.
    $fila = 0
    foreach ($e in @($exame | Sort-Object Peso -Descending)) {
        $m = $null
        if ($relogio.Elapsed.TotalSeconds -lt 10) { $m = Get-MDFileMark -Caminho $e.Caminho -Estado $Estado } else { $fila++ }
        if ($m -and $m.Quantas -ge 3) {
            # Sem CPU alta pede mais certeza: 4 marcas e nenhuma assinatura.
            if (($m.Quantas -ge 4 -and $m.Assinatura -eq 'Invalida') -or $e.Medios -ge 2) {
                & $detectar $e.Id $e.Nome $e.Caminho "minerador com nome trocado (o arquivo contém: $($m.Marcas)), CPU em $([int]$e.Pct)%" $true $e.Ips $e.Pct 'Conteudo'
                continue
            }
            & $detectar $e.Id $e.Nome $e.Caminho "o arquivo tem marcas de minerador ($($m.Marcas)); confira" $false $e.Ips $e.Pct ''
            continue
        }
        if ($e.Motivo) { & $detectar $e.Id $e.Nome $e.Caminho $e.Motivo $false $e.Ips $e.Pct '' }
    }

    # CPU ocupada que nenhum processo visível explica: minerador escondido por rootkit. Em servidor Hyper-V a conta não vale.
    $total = -1
    if ($ocioso -ge 0) {
        $total = [int][Math]::Max(0.0, [Math]::Min(100.0, 100.0 - $ocioso))
        if (-not $temVirtual -and $nCpu -lt 64 -and ($total - $soma) -ge 40) { $Estado.Escondida = 1 + [int]$Estado.Escondida } else { $Estado.Escondida = 0 }
        if ($Estado.Escondida -ge 10) { & $detectar 0 'processo escondido' '' "a CPU está em $total%, mas os programas visíveis somam só $([int]$soma)%: pode haver um programa escondido do Windows. Rode a aba Limpeza" $false @() $total '' }
    }

    # Serviço, tarefa ou inicialização de mineração (mesmo parado): na partida e a cada 30 min.
    if ($agora -ge $Estado.ProxPersistencia) {
        $Estado.ProxPersistencia = $agora.AddMinutes(30)
        $Estado.FalhasInicio = New-Object System.Collections.ArrayList
        try { foreach ($i in @(Get-MDMinerPersistence -Policy $Policy -Estado $Estado)) { $saida.Add($i) } }
        catch {
            [void]$Estado.FalhasInicio.Add("serviços e tarefas: $($_.Exception.Message)")
            Write-MDLog "Mineração: falha ao conferir serviços e tarefas: $($_.Exception.Message)"
        }
        $Estado.InicioEm = $agora
    }
    foreach ($k in @($Estado.Cpu.Keys)) { if (-not $vistos.ContainsKey($k)) { $Estado.Cpu.Remove($k) } }
    foreach ($k in @($Estado.Silencio.Keys)) { if ($Estado.Silencio[$k] -lt $agora) { $Estado.Silencio.Remove($k) } }
    foreach ($k in @($Estado.Tratados.Keys)) { if ($Estado.Tratados[$k] -lt $agora.AddDays(-1)) { $Estado.Tratados.Remove($k) } }
    if ($Estado.Conteudo.Count -gt 5000) { $Estado.Conteudo.Clear() }
    $Estado.Ultima = $agora

    # Resumo para o painel
    $top = New-Object System.Collections.ArrayList
    foreach ($p in @($procs | Where-Object { [int]$_.ProcessId -gt 0 -and $Estado.Cpu.ContainsKey([int]$_.ProcessId) } | Sort-Object { $Estado.Cpu[[int]$_.ProcessId].Pct } -Descending | Select-Object -First 5)) {
        $id = [int]$p.ProcessId
        $t = New-Object System.Collections.Specialized.OrderedDictionary
        $t.Add('Nome', [string]$p.Name); $t.Add('Pid', $id); $t.Add('Caminho', [string]$p.ExecutablePath)
        $t.Add('Cpu', [Math]::Round([double]$Estado.Cpu[$id].Pct, 1)); $t.Add('Externas', [int]$externas[$id])
        [void]$top.Add($t)
    }
    $sus = New-Object System.Collections.ArrayList
    foreach ($s in @($saida | Select-Object -First 10)) { [void]$sus.Add("$($s.Nome) (PID $($s.Pid)): $($s.Motivo)") }
    foreach ($f in @($Estado.FalhasInicio)) { if ($f) { [void]$falhas.Add($f) } }
    $inicioEm = ''
    if ($Estado.InicioEm) { $inicioEm = $Estado.InicioEm.ToString('o') }
    $r = New-Object System.Collections.Specialized.OrderedDictionary
    $r.Add('Quando', $agora.ToString('o')); $r.Add('Processos', $procs.Count); $r.Add('Conexoes', $nCon)
    $r.Add('Examinados', $Estado.Conteudo.Count); $r.Add('NaFila', $fila); $r.Add('Inicializacao', [int]$Estado.InicioItens); $r.Add('InicializacaoEm', $inicioEm)
    $r.Add('Cpu', $total); $r.Add('Segundos', [Math]::Round($relogio.Elapsed.TotalSeconds, 1)); $r.Add('Top', $top); $r.Add('Suspeitos', $sus); $r.Add('Falhas', $falhas)
    Write-MDMiningReport $r
    # Falha não pode passar em silêncio: vai para o registro (1 vez por hora).
    if ($falhas.Count -gt 0 -and (-not $Estado.FalhaLog -or $agora -ge $Estado.FalhaLog)) { $Estado.FalhaLog = $agora.AddHours(1); Write-MDLog "Mineração: verificação incompleta: $($falhas -join '; ')" }
    return $saida.ToArray()
}

function Start-MDMinerTest {
    <#
    .SYNOPSIS
        Teste do vigia de mineração com dois programas inofensivos (cópias do cmd.exe paradas, sem usar CPU nem internet):
        um com nome de minerador e outro com nome comum e textos de minerador dentro do arquivo.
    #>
    [CmdletBinding()]
    param()
    $pol = Import-MDPolicy
    if (-not [bool]$pol.Mineracao.Ativo) { throw 'A vigia de mineração está desligada. Ligue em Alterar configuração.' }
    if (-not [bool]$pol.Remocao.Ativo) { throw 'A remoção automática está desligada na política.' }
    if (-not (Get-MDSentinelStatus).Rodando) { throw 'O monitor em segundo plano não está rodando. Sem ele nenhum minerador é pego.' }
    $pasta = Join-Path $env:ProgramData $script:MDMinerTestFolder
    [void][IO.Directory]::CreateDirectory($pasta)
    $cmd = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
    $b = [IO.File]::ReadAllBytes($cmd)
    $sufixo = (New-MDId).Substring(0, 6)
    # Os bytes no fim mudam o arquivo a cada teste: restaurar um teste antigo não libera o próximo.
    $marca = [Text.Encoding]::ASCII.GetBytes(" teste-$sufixo ")
    $textos = [Text.Encoding]::ASCII.GetBytes(" stratum+tcp:// donate-level xmrig randomx cryptonight mining.subscribe TESTE DO MAIS DETECT ")
    $itens = @()
    foreach ($x in @(@('Minerador conhecido (xmrig.exe)', 'xmrig.exe', $marca), @('Minerador com nome trocado e sem usar CPU', "atualizador-$sufixo.exe", ($textos + $marca)))) {
        $arq = Join-Path $pasta $x[1]
        $it = [pscustomobject]@{ Rotulo = $x[0]; Caminho = $arq; Processo = $null; Inicio = (Get-Date); Resultado = ''; Segundos = 0; Detalhe = '' }
        try {
            [IO.File]::WriteAllBytes($arq, [byte[]]($b + $x[2]))
            $si = New-Object Diagnostics.ProcessStartInfo
            $si.FileName = $arq; $si.Arguments = '/q /k'; $si.UseShellExecute = $false; $si.CreateNoWindow = $true; $si.WorkingDirectory = $pasta
            $si.RedirectStandardInput = $true   # fica parado esperando um texto que nunca vem
            $it.Inicio = Get-Date
            $it.Processo = [Diagnostics.Process]::Start($si)
        } catch { $it.Resultado = 'Barrado'; $it.Detalhe = "Não consegui abrir o programa de teste (outro antivírus pode ter barrado): $($_.Exception.Message)" }
        $itens += $it
    }
    Write-MDLog 'Teste do vigia de mineração iniciado pelo painel.'
    return [pscustomobject]@{ Pasta = $pasta; Inicio = (Get-Date); Itens = $itens; Fim = $false }
}

function Update-MDMinerTest {
    # Confere o andamento do teste. No fim (ou após 4 minutos) fecha o que sobrou e apaga a pasta.
    param([Parameter(Mandatory)][object]$Teste)
    if ($Teste.Fim) { return $Teste }
    $venceu = ((Get-Date) - $Teste.Inicio).TotalSeconds -gt 240
    $acoes = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'Quarentena' })
    foreach ($i in $Teste.Itens) {
        if ($i.Resultado) { continue }
        $vivo = ($i.Processo -and -not $i.Processo.HasExited)
        $existe = Test-Path -LiteralPath $i.Caminho
        $seg = [int]((Get-Date) - $i.Inicio).TotalSeconds
        $a = @($acoes | Where-Object { [string]$_.Alvo -ieq $i.Caminho } | Select-Object -Last 1)
        if (-not $vivo -and -not $existe -and $a.Count -gt 0) {
            $i.Resultado = 'Pego'
            try { $i.Segundos = [int][Math]::Max(1, (([datetime]$a[0].CriadoEm) - $i.Inicio).TotalSeconds) } catch { $i.Segundos = $seg }
            $i.Detalhe = [string]$a[0].Motivo
        } elseif (-not $vivo -and $seg -gt 25 -and $a.Count -eq 0) {
            $i.Resultado = 'Barrado'; $i.Segundos = $seg; $i.Detalhe = 'O programa de teste foi fechado, mas não pelo Mais Detect. Provavelmente outro antivírus agiu antes.'
        } elseif ($venceu) {
            $i.Resultado = 'Falhou'; $i.Segundos = $seg; $i.Detalhe = 'O Mais Detect não removeu o programa de teste em 4 minutos. Mande o registro da proteção para análise.'
        }
    }
    if (@($Teste.Itens | Where-Object { -not $_.Resultado }).Count -eq 0) {
        $Teste.Fim = $true
        foreach ($i in $Teste.Itens) {
            if ($i.Processo) { try { if (-not $i.Processo.HasExited) { $i.Processo.Kill(); [void]$i.Processo.WaitForExit(3000) } } catch { }; $i.Processo.Dispose(); $i.Processo = $null }
            Remove-Item -LiteralPath $i.Caminho -Force -ErrorAction SilentlyContinue
        }
        Remove-Item -LiteralPath $Teste.Pasta -Force -ErrorAction SilentlyContinue
        Write-MDLog "Teste do vigia de mineração: $(@($Teste.Itens | ForEach-Object { "$($_.Rotulo) = $($_.Resultado) em $($_.Segundos) s" }) -join '; ')."
    }
    return $Teste
}

function Invoke-MDMiningResponse {
    <#
        Reage a uma detecção de mineração. Sinal forte: alerta crítico e, com Remocao ligada, fecha e exclui o programa,
        o serviço e a tarefa. Sem prova para excluir o arquivo, suspende o processo (SuspenderProcesso)
        e bloqueia a saída do programa e dos IPs do pool (BloquearPool). Sinal fraco: só alerta (1 vez a cada 6 h).
        Devolve $true se fez algo.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][object]$Deteccao, [object]$Policy, [hashtable]$Estado)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    if (-not $Estado) { $Estado = New-MDMiningState }
    $cfg = $Policy.Mineracao
    $d = $Deteccao
    $estagio = Get-MDRuleStage -Id 27 -Policy $Policy
    if ($estagio -eq 'Desligado') { return $false }
    $quem = [string]$d.Nome
    if ([int]$d.Pid -gt 0) { $quem += " (PID $($d.Pid))" }
    if ($d.Caminho) { $quem += " em $($d.Caminho)" }
    $agora = Get-Date
    $base = ''
    if ($d.Nome) { $base = [IO.Path]::GetFileNameWithoutExtension([string]$d.Nome).ToLower() }
    if ($d.Forte -and (Test-MDMinerAllowed -Nome $d.Nome -Policy $Policy)) { return $false }
    $prova = ''
    if ($d.PSObject.Properties.Name -contains 'Prova') { $prova = [string]$d.Prova }
    if (-not $prova -and $d.Forte) {
        if ([string]$d.Motivo -like 'programa de mineração conhecido*') { $prova = 'Nome' } else { $prova = 'Linha' }
    }
    $item = ''
    if ($d.PSObject.Properties.Name -contains 'Item') { $item = [string]$d.Item }
    # Navegador só tem o endereço do pool na linha de comando quando alguém abriu uma página sobre isso.
    $soAlerta = ($prova -eq 'Linha' -and -not $item -and $script:MDBrowsers -contains $base)
    # Programa da pasta do Windows nunca é suspenso nem bloqueado: só alerta. Exceção: interpretador (powershell, cmd...)
    # com linha de comando de mineração é fechado, sem mexer no arquivo dele.
    if ($d.Forte -and $d.Caminho -and (Test-MDSystemPath $d.Caminho) -and -not ($prova -eq 'Linha' -and ($item -or $script:MDShellHosts -contains $base)) -and $prova -ne 'Injetado') { $soAlerta = $true }
    # Só a porta de rede não condena programa com assinatura válida (banco de dados, sistema da empresa).
    if ($d.Forte -and $prova -eq 'Rede' -and $d.Caminho -and (Get-MDFileSignature $d.Caminho) -eq 'Valida') { $soAlerta = $true }
    if ($soAlerta) {
        $motivoWin = [string]$d.Motivo + ' (programa do Windows, navegador ou assinado: só alerta)'
        $d = [pscustomobject]@{ Pid = $d.Pid; Nome = $d.Nome; Caminho = $d.Caminho; Motivo = $motivoWin; Forte = $false; Ips = $d.Ips; Cpu = $d.Cpu }
    }

    if ($d.Forte -and $estagio -eq 'Observar') {
        $chave = "obs|$($d.Nome)|$($d.Caminho)|$item"
        if ($Estado.Silencio.ContainsKey($chave)) { return $false }
        $Estado.Silencio[$chave] = $agora.AddHours(6)
        Write-MDAlert -Tipo 'Mineracao' -Regra 27 -Gravidade 'Critico' -Acao 'Só observou' -Mensagem "Mineração de criptomoeda: $quem - $($d.Motivo). Regra em Observar: o programa continua rodando." | Out-Null
        return $true
    }

    if (-not $d.Forte) {
        $chave = "fraco|$($d.Nome)|$($d.Caminho)|$item"
        if ($Estado.Silencio.ContainsKey($chave)) { return $false }
        $Estado.Silencio[$chave] = $agora.AddHours(6)
        if ($item) { $Estado.Silencio[$chave] = $agora.AddDays(7) }
        Write-MDAlert -Tipo 'Mineracao' -Regra 27 -Gravidade 'Alerta' -Mensagem "Possível mineração de criptomoeda: $quem - $($d.Motivo). Só alerta." | Out-Null
        return $true
    }

    $chave = "forte|$($d.Pid)|$($d.Nome)|$item"
    if ($Estado.Tratados.ContainsKey($chave)) { return $false }
    $Estado.Tratados[$chave] = $agora
    $acoes = New-Object System.Collections.Generic.List[string]
    $refs = New-Object System.Collections.Generic.List[string]

    # Fecha e exclui. Arquivo sem prova suficiente (assinado, interpretador) não é apagado; o processo é fechado
    # quando a mineração está na linha de comando e só suspenso quando a suspeita é pela porta.
    $resolvido = $false
    $arquivoFora = $false
    if ($prova -eq 'Injetado') {
        # O arquivo é do Windows e fica. Só este processo, que virou minerador, é fechado.
        if ([bool]$Policy.Remocao.Ativo) {
            try { Stop-Process -Id $d.Pid -Force -ErrorAction Stop; $acoes.Add('processo fechado (o arquivo é do Windows e foi mantido; rode a aba Limpeza para achar quem o abre)'); $resolvido = $true }
            catch { Write-MDLog "Mineração: falha ao fechar ${quem}: $($_.Exception.Message)" }
        }
    } elseif ([bool]$Policy.Remocao.Ativo) {
        try {
            $dec = Get-MDRemovalDecision -Caminho $d.Caminho -Prova $prova -Policy $Policy
            if ($dec.Remover -or $prova -eq 'Linha' -or $prova -eq 'Nome') {
                $par = @{ ProcessId = [int]$d.Pid; Nome = [string]$d.Nome; Caminho = [string]$d.Caminho; Tipo = 'Mineracao'; Motivo = [string]$d.Motivo; Policy = $Policy; Confirm = $false }
                if (-not $dec.Remover) { $par['SoFechar'] = $true }
                $res = Invoke-MDThreatRemoval @par
                if ($res -and $res.Fez) {
                    $acoes.Add($res.Texto)
                    if ($res.Id) { $refs.Add($res.Id) }
                    if (-not $dec.Remover) { $acoes.Add("arquivo mantido ($($dec.Motivo))") }
                }
                $resolvido = -not ($d.Pid -gt 4 -and (Get-Process -Id $d.Pid -ErrorAction SilentlyContinue))
                $arquivoFora = -not ($d.Caminho -and (Test-Path -LiteralPath $d.Caminho))
            } else { Write-MDLog "Mineração: ${quem} não foi excluído ($($dec.Motivo))." }
        } catch { Write-MDLog "Mineração: falha ao remover ${quem}: $($_.Exception.Message)" }
    }
    # Item de inicialização de programa que já não existe: nada mais a fazer.
    if ($item -and $acoes.Count -eq 0 -and $d.Pid -le 4) { return $false }

    if (-not $resolvido -and [bool]$cfg.SuspenderProcesso -and $d.Pid -gt 4) {
        try {
            $a = Suspend-MDProcess -ProcessId $d.Pid -Motivo "Mineração de criptomoeda: $($d.Motivo)" -Policy $Policy -Confirm:$false
            if ($a) { $acoes.Add('processo suspenso'); $refs.Add($a.Id) }
        } catch { Write-MDLog "Mineração: falha ao suspender ${quem}: $($_.Exception.Message)" }
    }
    if ([bool]$cfg.BloquearPool -and $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Bloquear saída de $quem")) {
        $regras = New-Object System.Collections.Generic.List[string]
        $ipsPool = @()
        try {
            # Interpretador não leva regra de firewall: cortaria a internet de tudo que usa ele.
            if (-not $arquivoFora -and $d.Caminho -and (Test-Path -LiteralPath $d.Caminho) -and ($script:MDHostPrograms -notcontains $base) -and -not (Test-MDSystemPath $d.Caminho)) {
                $n1 = New-MDRuleName -ClientId $Policy.ClientId -Kind 'MineracaoPrograma'
                New-NetFirewallRule -Name $n1 -DisplayName "Mais Detect: mineração - programa $($d.Nome)" -Group $script:MDRuleGroup `
                    -Description "Cliente=$($Policy.ClientId); Motivo=$($d.Motivo)" -Direction Outbound -Action Block -Program $d.Caminho -Profile Any -ErrorAction Stop | Out-Null
                $regras.Add($n1)
            }
            $ipsPool = @($d.Ips | ForEach-Object { [string]$_ -replace ':\d+$', '' } | Where-Object { $_ } | Select-Object -Unique)
            if ($ipsPool.Count -gt 0) {
                $n2 = New-MDRuleName -ClientId $Policy.ClientId -Kind 'MineracaoPool'
                New-NetFirewallRule -Name $n2 -DisplayName 'Mais Detect: mineração - pool' -Group $script:MDRuleGroup `
                    -Description "Cliente=$($Policy.ClientId); Motivo=$($d.Motivo)" -Direction Outbound -Action Block -RemoteAddress $ipsPool -Profile Any -ErrorAction Stop | Out-Null
                $regras.Add($n2)
            }
        } catch { Write-MDLog "Mineração: falha ao criar regra de firewall para ${quem}: $($_.Exception.Message)" }
        if ($regras.Count -gt 0) {
            $alvo = $d.Nome
            if ($ipsPool.Count -gt 0) { $alvo += " / pool $($ipsPool -join ', ')" }
            $e = Add-MDJournalEntry -Tipo 'BloqueioMineracao' -Alvo $alvo -ClientId $Policy.ClientId -Motivo "Mineração de criptomoeda: $($d.Motivo)" -Desfazer @{ RegrasFirewall = $regras.ToArray() }
            $acoes.Add('saída bloqueada no firewall')
            if ($e) { $refs.Add($e.Id) }
        }
    }
    $feito = 'só alerta (resposta automática desligada)'
    if ($acoes.Count -gt 0) { $feito = ($acoes -join ', ') + '. Para desfazer: aba Proteção' }
    # Minerador que fica voltando: age sempre, mas avisa 1 vez a cada 10 min.
    $chaveAviso = "aviso|$($d.Nome)|$($d.Caminho)|$item"
    if ($Estado.Silencio.ContainsKey($chaveAviso) -and $Estado.Silencio[$chaveAviso] -gt $agora) { return $true }
    $Estado.Silencio[$chaveAviso] = $agora.AddMinutes(10)
    $rotulo = 'Mineração de criptomoeda'
    if ([string]$d.Caminho -like "*\$($script:MDMinerTestFolder)\*") { $rotulo = 'TESTE do vigia de mineração' }
    Write-MDAlert -Tipo 'Mineracao' -Regra 27 -Gravidade 'Critico' -Mensagem "${rotulo}: $quem - $($d.Motivo). $feito." -Referencia ($refs -join ',') | Out-Null
    Write-MDLog "Mineração detectada: $quem - $($d.Motivo) ($feito)."
    return $true
}

function Get-MDMiningStatus {
    [CmdletBinding()]
    param([object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $cfg = $Policy.Mineracao
    $acoes = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioMineracao' -or ($_.Tipo -eq 'ProcessoSuspenso' -and ([string]$_.Motivo).StartsWith('Mineração')) })
    $respostas = New-Object System.Collections.Generic.List[object]
    foreach ($a in $acoes) {
        $criado = ConvertTo-MDIsoText $a.CriadoEm
        $respostas.Add([pscustomobject]@{ Id = $a.Id; Tipo = $a.Tipo; Alvo = $a.Alvo; Motivo = $a.Motivo; CriadoEm = $criado })
    }
    $ultimo = @(Get-MDProtectAlert -Horas (24 * 30) | Where-Object { $_.Tipo -eq 'Mineracao' } | Select-Object -First 1)
    $ultimoAlerta = $null
    if ($ultimo.Count -gt 0) { $ultimoAlerta = $ultimo[0] }
    $arr = $respostas.ToArray()
    $permitidos = @($cfg.ProcessosPermitidos)
    # O que o vigia conferiu na última rodada (a Sentinela grava a cada minuto)
    $verif = $null; $verifSeg = -1
    $arqV = Join-Path (Get-MDDataPath) 'mineracao.json'
    if (Test-Path -LiteralPath $arqV) {
        try {
            $verif = [IO.File]::ReadAllText($arqV) | ConvertFrom-Json
            $verifSeg = [int]((Get-Date) - (Get-Item -LiteralPath $arqV -Force).LastWriteTime).TotalSeconds
        } catch { $verif = $null }
    }
    return [pscustomobject]@{
        Ativo = [bool]$cfg.Ativo; SuspenderProcesso = [bool]$cfg.SuspenderProcesso; BloquearPool = [bool]$cfg.BloquearPool
        CpuLimite = $cfg.CpuLimite; CpuMinutos = $cfg.CpuMinutos; ProcessosPermitidos = $permitidos
        RespostasAtivas = $arr; UltimoAlerta = $ultimoAlerta; Verificacao = $verif; VerificacaoSegundos = $verifSeg
    }
}

# ---------------------------------------------------------------------------
# 10) Remoção automática de ransomware e mineradores (v0.9)
# Com a proteção instalada, a Sentinela fecha o programa, desliga e apaga o serviço, a tarefa agendada e a
# entrada de inicialização que o religam, e tira o arquivo do lugar, sem perguntar.
# Uma cópia embaralhada (não executa) fica trancada em ProgramData\MaisDetect\quarentena pelo prazo da política
# (Remocao.GuardarCopiaDias; 0 = apaga de vez) para o caso de alarme falso: Undo-MDAction restaura.
# Documentos cifrados NUNCA são apagados: sem eles não há como recuperar os dados.
# O arquivo só é removido com prova suficiente (Get-MDRemovalDecision). Sem ela, o processo é só suspenso.
# ---------------------------------------------------------------------------

# Programas usados por outros programas (interpretadores, servidores, navegadores): o processo pode ser fechado,
# mas o arquivo do programa nunca é apagado.
$script:MDHostPrograms = @('powershell', 'powershell_ise', 'pwsh', 'cmd', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'msbuild', 'msiexec',
    'python', 'pythonw', 'py', 'java', 'javaw', 'node', 'php', 'php-cgi', 'perl', 'ruby', 'dotnet', 'docker', 'dockerd', 'bash', 'sh', 'wsl', 'curl', 'nssm',
    'chrome', 'msedge', 'msedgewebview2', 'firefox', 'opera', 'brave', 'iexplore', 'w3wp', 'httpd', 'nginx', 'tomcat',
    'sqlservr', 'mysqld', 'mariadbd', 'postgres', 'oracle', 'fbserver', 'firebird', 'fb_inet_server', 'ibserver', 'mongod', 'redis-server')
# Interpretadores: com linha de comando de mineração são fechados mesmo estando na pasta do Windows.
$script:MDShellHosts = @('powershell', 'pwsh', 'cmd', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'python', 'pythonw', 'py', 'java', 'javaw', 'node')
$script:MDBrowsers = @('chrome', 'msedge', 'msedgewebview2', 'firefox', 'opera', 'brave', 'iexplore')

function Test-MDSystemPath {
    # Pasta do Windows (ou do Defender), onde nada é apagado. Subpastas usadas para esconder programa não contam.
    param([string]$Caminho)
    if (-not $Caminho) { return $false }
    if (Test-MDOwnProgram $Caminho) { return $true }   # antes era o powershell.exe, que fica na pasta do Windows
    $c = ([string]$Caminho).ToLower()
    $win = 'c:\windows'
    if ($env:windir) { $win = ([string]$env:windir).TrimEnd('\').ToLower() }
    if ($c.StartsWith($win + '\')) {
        foreach ($s in @('fonts', 'temp', 'tasks', 'debug', 'help', 'media', 'web', 'cursors', 'tracing', 'registration\crmlog', 'system32\tasks')) {
            if ($c.StartsWith("$win\$s\")) { return $false }
        }
        return $true
    }
    foreach ($d in @('\program files\windows defender\', '\program files\windows defender advanced threat protection\', '\programdata\microsoft\windows defender\')) {
        if ($c.Length -gt 2 -and $c.Substring(2).StartsWith($d)) { return $true }
    }
    return $false
}

function Get-MDFileSignature {
    # 'Valida' | 'Invalida' (sem assinatura ou arquivo alterado) | 'Duvidosa' (assinado, mas a cadeia não confere nesta máquina)
    param([string]$Caminho)
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Caminho -ErrorAction Stop
        if ([string]$s.Status -eq 'Valid') { return 'Valida' }
        if ([string]$s.Status -eq 'HashMismatch') { return 'Invalida' }
        if ($s.SignerCertificate) { return 'Duvidosa' }
        return 'Invalida'
    } catch { return 'Duvidosa' }
}

function Get-MDReleasedHash {
    # Arquivos que o administrador restaurou da quarentena: não são removidos de novo.
    $arq = Join-Path (Get-MDDataPath) 'liberados.json'
    if (-not (Test-Path -LiteralPath $arq)) { return @() }
    try { return @(Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { [string]$_ }) } catch { return @() }
}

function Get-MDSha256 {
    param([string]$Caminho)
    $fs = New-Object IO.FileStream($Caminho, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '') } finally { $sha.Dispose(); $fs.Dispose() }
}

function Get-MDRemovalDecision {
    <#
        Diz se o ARQUIVO do programa pode ser removido sozinho. Devolve Remover ($true/$false) e Motivo.
        Prova: 'Nome' (minerador conhecido), 'Conteudo' (texto de minerador dentro do arquivo), 'Linha' (linha de comando
        de mineração), 'Disfarce' (nome do Windows fora do Windows e CPU alta), 'Rede' (porta de pool e CPU alta),
        'Cifra' (gravando durante criptografia em massa), 'Sombra' (apagou as cópias de sombra),
        'Sabotagem' (mandou desligar o Mais Detect).
    #>
    param([string]$Caminho, [string]$Prova, [object]$Policy, [Nullable[datetime]]$Inicio)
    $nao = { param($m) [pscustomobject]@{ Remover = $false; Motivo = $m } }
    if (-not $Policy) { $Policy = Import-MDPolicy }
    if (-not [bool]$Policy.Remocao.Ativo) { return (& $nao 'remoção automática desligada na política') }
    if (-not $Caminho) { return (& $nao 'caminho do programa desconhecido') }
    if ($Caminho.StartsWith('\\')) { return (& $nao 'programa está em outra máquina (pasta de rede)') }
    if (-not (Test-Path -LiteralPath $Caminho -PathType Leaf)) { return (& $nao 'arquivo não existe mais') }
    if (Test-MDSystemPath $Caminho) { return (& $nao 'programa da pasta do Windows') }
    $base = ([IO.Path]::GetFileNameWithoutExtension($Caminho)).ToLower()
    $dados = (Get-MDDataPath).ToLower()
    if ($Caminho.ToLower().StartsWith($dados)) { return (& $nao 'arquivo do próprio Mais Detect') }
    foreach ($e in @(@($Policy.Remocao.Excecoes) + @($Policy.Mineracao.ProcessosPermitidos))) {
        if (-not $e) { continue }
        $t = [string]$e
        if ($t -ieq $Caminho -or ([IO.Path]::GetFileNameWithoutExtension($t)) -ieq $base) { return (& $nao 'programa liberado na política') }
    }
    if ($script:MDHostPrograms -contains $base) { return (& $nao 'programa usado por outros programas') }
    $lib = @(Get-MDReleasedHash)
    if ($lib.Count -gt 0) {
        $h = ''
        try { $h = Get-MDSha256 $Caminho } catch { $h = '' }
        if ($h -and $lib -contains $h) { return (& $nao 'arquivo restaurado pelo administrador') }
    }
    if ($Prova -eq 'Nome' -or $Prova -eq 'Conteudo') { return [pscustomobject]@{ Remover = $true; Motivo = 'minerador conhecido' } }
    $gravavel = (Test-MDUserWritablePath $Caminho) -or ($env:windir -and $Caminho.ToLower().StartsWith(([string]$env:windir).ToLower() + '\'))
    $recente = $false
    if ($Inicio) {
        try { $recente = (((Get-Date) - [datetime]$Inicio).TotalMinutes -lt 60) -and (((Get-Date) - (Get-Item -LiteralPath $Caminho -Force).CreationTime).TotalDays -lt 7) } catch { $recente = $false }
    }
    # Linha de comando qualquer usuário escreve: programa instalado só sai se o conteúdo também for de minerador.
    if ($Prova -eq 'Linha' -and -not $gravavel -and -not (Test-MDMinerFile $Caminho)) { return (& $nao 'programa instalado, sem conteúdo de minerador') }
    if ($Prova -eq 'Rede' -and -not $gravavel) { return (& $nao 'instalado em pasta de programas: pode ser um sistema legítimo usando essa porta') }
    if ((@('Cifra', 'Sombra', 'Sabotagem') -contains $Prova) -and -not $gravavel -and -not $recente) { return (& $nao 'programa instalado há mais tempo: pode ser um sistema legítimo gravando no disco') }
    if (@('Linha', 'Disfarce', 'Rede', 'Cifra', 'Sombra', 'Sabotagem') -notcontains $Prova) { return (& $nao 'sinal fraco') }
    # A assinatura fica por último: é a conferência mais lenta.
    $sig = Get-MDFileSignature $Caminho
    if ($sig -eq 'Valida') { return (& $nao 'programa com assinatura digital válida') }
    if ($sig -eq 'Duvidosa' -and -not $gravavel) { return (& $nao 'programa assinado; não foi possível confirmar a assinatura') }
    return [pscustomobject]@{ Remover = $true; Motivo = 'programa sem assinatura válida' }
}

function Get-MDExeFromCommand {
    # Caminho do programa numa linha de comando de serviço, tarefa ou inicialização.
    param([string]$Comando)
    if (-not $Comando) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($Comando.Trim())
    if ($c.StartsWith('\??\')) { $c = $c.Substring(4) }
    if ($c -match '^(?i)\\SystemRoot\\') { $c = (Join-Path ([string]$env:windir) $c.Substring(12)) }
    if ($c.StartsWith('"')) {
        $f = $c.IndexOf('"', 1)
        if ($f -gt 1) { return $c.Substring(1, $f - 1) }
        return $c.Trim('"')
    }
    if ($c -match '^(?i)(.+?\.(exe|com|bat|cmd|scr|pif|ps1|vbs|js|sys))(\s|,|$)') { return $Matches[1] }
    return ($c -split '\s+')[0]
}

$script:MDPersistNames = @{ 'Servico' = 'serviço'; 'Tarefa' = 'tarefa agendada'; 'Inicializacao' = 'inicialização'; 'Atalho' = 'atalho de inicialização'; 'WMI' = 'gatilho do WMI' }

function New-MDPersistItem {
    param([string]$Tipo, [string]$Nome, [string]$Comando, [string]$Local = '', [int]$ProcessId = 0, [string]$Extra = '')
    $exe = Get-MDExeFromCommand $Comando
    return [pscustomobject]@{ Tipo = $Tipo; Nome = $Nome; Comando = $Comando; Local = $Local; Pid = $ProcessId; Extra = $Extra; Exe = $exe }
}

function Get-MDAllTask {
    # Todas as tarefas do Windows. Se os comandos falharem ou vierem vazios, lê pela interface COM (inclui as ocultas).
    $l = @()
    try { $l = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_ }) } catch { }
    if ($l.Count -gt 0) { return $l }
    $r = New-Object System.Collections.Generic.List[object]
    try {
        $fila = New-Object System.Collections.Queue
        $fila.Enqueue((Connect-MDTaskService).GetFolder('\'))
        while ($fila.Count -gt 0) {
            $p = $fila.Dequeue()
            foreach ($s in @($p.GetFolders(0))) { if ($s) { $fila.Enqueue($s) } }
            foreach ($t in @($p.GetTasks(1))) {
                if (-not $t) { continue }
                $ac = @()
                foreach ($a in @($t.Definition.Actions)) { if ($a -and [int]$a.Type -eq 0) { $ac += [pscustomobject]@{ Execute = [string]$a.Path; Arguments = [string]$a.Arguments } } }
                $r.Add([pscustomobject]@{ TaskName = [string]$t.Name; TaskPath = ([string]$p.Path).TrimEnd('\') + '\'; Actions = $ac })
            }
        }
    } catch { Write-MDLog "Mineração: não consegui listar as tarefas do Windows: $($_.Exception.Message)" }
    return $r.ToArray()
}

function Get-MDPersistItem {
    <#
        Tudo que religa um programa sozinho: serviços (inclusive via NSSM), tarefas agendadas, chaves Run/RunOnce
        (máquina e usuários com sessão aberta) e atalhos da pasta Inicializar. Só leitura.
    #>
    $saida = New-Object System.Collections.Generic.List[object]
    foreach ($s in @(Get-CimInstance Win32_Service -Property Name, DisplayName, PathName, ProcessId, StartMode -OperationTimeoutSec 30 -ErrorAction SilentlyContinue)) {
        if (-not $s) { continue }
        $cmd = [string]$s.PathName
        $par = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters"
        $app = $null
        try { $app = Get-ItemProperty -LiteralPath $par -ErrorAction Stop } catch { $app = $null }
        # NSSM e parecidos guardam o programa verdadeiro em Parameters\Application.
        if ($app -and ($app.PSObject.Properties.Name -contains 'Application') -and $app.Application) {
            $arg = ''
            if ($app.PSObject.Properties.Name -contains 'AppParameters') { $arg = [string]$app.AppParameters }
            $cmd = "`"$($app.Application)`" $arg"
        }
        $saida.Add((New-MDPersistItem -Tipo 'Servico' -Nome ([string]$s.Name) -Comando $cmd -Local ([string]$s.PathName) -ProcessId ([int]$s.ProcessId) -Extra ([string]$s.DisplayName)))
    }
    foreach ($t in @(Get-MDAllTask)) {
        if (-not $t -or [string]$t.TaskPath -like '\MaisDetect\*') { continue }
        foreach ($a in @($t.Actions)) {
            if (-not $a -or -not ($a.PSObject.Properties.Name -contains 'Execute') -or -not $a.Execute) { continue }
            $ex = ([string]$a.Execute).Trim('"')
            $saida.Add((New-MDPersistItem -Tipo 'Tarefa' -Nome ([string]$t.TaskName) -Comando "`"$ex`" $($a.Arguments)" -Local ([string]$t.TaskPath)))
        }
    }
    # Gatilhos permanentes do WMI: jeito comum de minerador sem arquivo voltar depois de fechado.
    foreach ($classe in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        foreach ($w in @(Get-CimInstance -Namespace 'root/subscription' -ClassName $classe -OperationTimeoutSec 30 -ErrorAction SilentlyContinue)) {
            if (-not $w) { continue }
            $cw = ''
            foreach ($campo in 'ExecutablePath', 'CommandLineTemplate', 'ScriptFileName', 'ScriptText') { if (($w.PSObject.Properties.Name -contains $campo) -and $w.$campo) { $cw += " $($w.$campo)" } }
            if ($cw) { $saida.Add((New-MDPersistItem -Tipo 'WMI' -Nome ([string]$w.Name) -Comando $cw.Trim() -Local $classe)) }
        }
    }
    $raizes = New-Object System.Collections.Generic.List[string]
    foreach ($r in @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node')) { $raizes.Add($r) }
    foreach ($u in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        if ($u -and [string]$u.PSChildName -notlike '*_Classes') { $raizes.Add("Registry::HKEY_USERS\$($u.PSChildName)\SOFTWARE") }
    }
    foreach ($r in $raizes) {
        foreach ($k in @('Run', 'RunOnce')) {
            $chave = "$r\Microsoft\Windows\CurrentVersion\$k"
            $vals = $null
            try { $vals = Get-ItemProperty -LiteralPath $chave -ErrorAction Stop } catch { $vals = $null }
            if (-not $vals) { continue }
            foreach ($p in $vals.PSObject.Properties) {
                if ($p.Name -like 'PS*' -or -not ($p.Value -is [string])) { continue }
                $saida.Add((New-MDPersistItem -Tipo 'Inicializacao' -Nome $p.Name -Comando ([string]$p.Value) -Local $chave))
            }
        }
    }
    $pastas = New-Object System.Collections.Generic.List[string]
    if ($env:ProgramData) { $pastas.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')) }
    if ($env:SystemDrive) {
        foreach ($u in @(Get-ChildItem -LiteralPath (Join-Path "$env:SystemDrive\" 'Users') -Directory -ErrorAction SilentlyContinue)) {
            $pastas.Add((Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'))
        }
    }
    $sh = $null
    foreach ($pasta in $pastas) {
        foreach ($f in @(Get-ChildItem -LiteralPath $pasta -Filter '*.lnk' -File -ErrorAction SilentlyContinue)) {
            try {
                if (-not $sh) { $sh = New-Object -ComObject WScript.Shell }
                $l = $sh.CreateShortcut($f.FullName)
                $saida.Add((New-MDPersistItem -Tipo 'Atalho' -Nome $f.Name -Comando "`"$($l.TargetPath)`" $($l.Arguments)" -Local $f.FullName))
            } catch { }
        }
    }
    return $saida.ToArray()
}

function Remove-MDPersistItem {
    # Remove um item de inicialização. Devolve os dados para restaurar (ou $null se não removeu).
    param([Parameter(Mandatory)][object]$Item)
    $i = $Item
    $dados = New-Object System.Collections.Specialized.OrderedDictionary
    $dados.Add('Tipo', $i.Tipo); $dados.Add('Nome', $i.Nome); $dados.Add('Comando', $i.Comando); $dados.Add('Local', $i.Local); $dados.Add('Extra', $i.Extra)
    if ($i.Tipo -eq 'Servico') {
        # Desabilita antes de fechar: senão o Windows liga o serviço de novo entre uma coisa e outra.
        Set-Service -Name $i.Nome -StartupType Disabled -ErrorAction SilentlyContinue
        if ($i.Pid -gt 4) {
            $p = Get-Process -Id $i.Pid -ErrorAction SilentlyContinue
            if ($p -and -not (Test-MDProtectedProcess $p)) { Stop-Process -Id $i.Pid -Force -ErrorAction SilentlyContinue }
        }
        & sc.exe delete $i.Nome 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1072) { throw "sc delete $($i.Nome) falhou ($LASTEXITCODE)" }   # 1072 = já marcado para exclusão
    } elseif ($i.Tipo -eq 'Tarefa') {
        $xml = ''
        try { $xml = [string](Export-ScheduledTask -TaskName $i.Nome -TaskPath $i.Local -ErrorAction Stop) } catch { $xml = '' }
        $dados.Add('Xml', $xml)
        try {
            Stop-ScheduledTask -TaskName $i.Nome -TaskPath $i.Local -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $i.Nome -TaskPath $i.Local -Confirm:$false -ErrorAction Stop
        } catch {
            $pc = ([string]$i.Local).TrimEnd('\')
            if (-not $pc) { $pc = '\' }
            $dir = (Connect-MDTaskService).GetFolder($pc)
            if (-not $xml) { try { $dados['Xml'] = [string]$dir.GetTask($i.Nome).Xml } catch { } }
            try { $dir.GetTask($i.Nome).Stop(0) } catch { }
            $dir.DeleteTask($i.Nome, 0)
        }
    } elseif ($i.Tipo -eq 'WMI') {
        # Tira a ligação e o gatilho. Não é recriado ao restaurar; o comando fica guardado no histórico.
        Get-CimInstance -Namespace 'root/subscription' -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue |
            Where-Object { $_.Consumer -and [string]$_.Consumer.Name -eq $i.Nome } | Remove-CimInstance -ErrorAction SilentlyContinue
        Get-CimInstance -Namespace 'root/subscription' -ClassName $i.Local -ErrorAction Stop | Where-Object { [string]$_.Name -eq $i.Nome } | Remove-CimInstance -ErrorAction Stop
    } elseif ($i.Tipo -eq 'Inicializacao') {
        Remove-ItemProperty -LiteralPath $i.Local -Name $i.Nome -Force -ErrorAction Stop
    } elseif ($i.Tipo -eq 'Atalho') {
        try { $dados.Add('Conteudo', [Convert]::ToBase64String([IO.File]::ReadAllBytes($i.Local))) } catch { }
        Remove-Item -LiteralPath $i.Local -Force -ErrorAction Stop
    } else { return $null }
    return $dados
}

function Restore-MDPersistItem {
    param([object]$Dados)
    $d = $Dados
    if ($d.Tipo -eq 'Servico') {
        # Volta como Manual: o administrador liga quando quiser.
        New-Service -Name $d.Nome -BinaryPathName $d.Local -DisplayName $d.Extra -StartupType Manual -ErrorAction Stop | Out-Null
    } elseif ($d.Tipo -eq 'Tarefa') {
        if ($d.Xml) { Register-ScheduledTask -TaskName $d.Nome -TaskPath $d.Local -Xml $d.Xml -Force -ErrorAction Stop | Out-Null }
    } elseif ($d.Tipo -eq 'Inicializacao') {
        New-ItemProperty -LiteralPath $d.Local -Name $d.Nome -Value $d.Comando -PropertyType String -Force -ErrorAction Stop | Out-Null
    } elseif ($d.Tipo -eq 'Atalho' -and $d.Conteudo) {
        [IO.File]::WriteAllBytes([string]$d.Local, [Convert]::FromBase64String([string]$d.Conteudo))
    }
}

function Convert-MDQuarantineBytes {
    # Embaralha (ou desembaralha: é a mesma conta) o começo do arquivo, para a cópia não executar.
    param([string]$Caminho)
    $fs = New-Object IO.FileStream($Caminho, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $b = New-Object byte[] 4096
        $n = $fs.Read($b, 0, $b.Length)
        for ($k = 0; $k -lt $n; $k++) { $b[$k] = $b[$k] -bxor 0xA5 }
        $fs.Position = 0
        $fs.Write($b, 0, $n)
    } finally { $fs.Dispose() }
}

function Move-MDToQuarantine {
    # Tira o arquivo do lugar. Devolve Removido, Copia, Sha256 e NoReinicio (só sai quando a máquina reiniciar).
    param([Parameter(Mandatory)][string]$Caminho, [int]$Dias = 30)
    $sha = ''
    try { $sha = Get-MDSha256 $Caminho } catch { $sha = '' }
    $copia = ''
    if ($Dias -gt 0) {
        $pasta = Join-Path (Get-MDDataPath) 'quarentena'
        if (-not (Test-Path -LiteralPath $pasta)) { New-Item -ItemType Directory -Path $pasta -Force | Out-Null; Protect-MDFolder $pasta -SoAdmin }
        $copia = Join-Path $pasta ((New-MDId) + '.mdq')
        try {
            Copy-Item -LiteralPath $Caminho -Destination $copia -Force -ErrorAction Stop
            (Get-Item -LiteralPath $copia -Force).Attributes = [IO.FileAttributes]::Normal
            Convert-MDQuarantineBytes $copia
        } catch {
            # Sem cópia (disco cheio, antivírus segurando): a ameaça sai do mesmo jeito.
            Write-MDLog "Quarentena: não foi possível guardar cópia de ${Caminho}: $($_.Exception.Message)"
            Remove-Item -LiteralPath $copia -Force -ErrorAction SilentlyContinue
            $copia = ''
        }
    }
    $removido = $false
    for ($k = 0; $k -lt 6 -and -not $removido; $k++) {
        try {
            (Get-Item -LiteralPath $Caminho -Force -ErrorAction Stop).Attributes = [IO.FileAttributes]::Normal
            Remove-Item -LiteralPath $Caminho -Force -ErrorAction Stop
        } catch { }
        $removido = -not (Test-Path -LiteralPath $Caminho)
        if (-not $removido) { Start-Sleep -Milliseconds 500 }
    }
    $reinicio = $false
    if (-not $removido) {
        # Arquivo preso por outro programa: o Windows apaga na próxima vez que ligar.
        try {
            $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
            $atual = @()
            $v = Get-ItemProperty -LiteralPath $k -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
            if ($v) { $atual = @($v.PendingFileRenameOperations) }
            $novo = [string[]]($atual + @("\??\$Caminho", ''))
            New-ItemProperty -LiteralPath $k -Name PendingFileRenameOperations -Value $novo -PropertyType MultiString -Force -ErrorAction Stop | Out-Null
            $reinicio = $true
        } catch { Write-MDLog "Quarentena: falha ao agendar a exclusão de ${Caminho}: $($_.Exception.Message)" }
    }
    return [pscustomobject]@{ Removido = $removido; Copia = $copia; Sha256 = $sha; NoReinicio = $reinicio }
}

function Stop-MDThreatProcess {
    # Fecha o processo e todos os outros que rodam o mesmo arquivo. Devolve quantos fechou.
    param([int]$ProcessId, [string]$Nome, [string]$Caminho)
    $ids = New-Object System.Collections.Generic.List[int]
    if ($ProcessId -gt 4) {
        $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
        # Confere o nome: o número do processo pode já ser de outro programa.
        if ($p -and (-not $Nome -or $p.ProcessName -ieq [IO.Path]::GetFileNameWithoutExtension($Nome))) { $ids.Add($ProcessId) }
    }
    if ($Caminho -and -not (Test-MDSystemPath $Caminho) -and ($script:MDHostPrograms -notcontains [IO.Path]::GetFileNameWithoutExtension($Caminho))) {
        foreach ($c in @(Get-CimInstance Win32_Process -Property ProcessId, ExecutablePath -OperationTimeoutSec 30 -ErrorAction SilentlyContinue)) {
            if ($c -and [string]$c.ExecutablePath -ieq $Caminho -and -not $ids.Contains([int]$c.ProcessId)) { $ids.Add([int]$c.ProcessId) }
        }
    }
    $n = 0
    foreach ($id in $ids) {
        $p = Get-Process -Id $id -ErrorAction SilentlyContinue
        if (-not $p -or (Test-MDProtectedProcess $p)) { continue }
        try { Stop-Process -Id $id -Force -ErrorAction Stop; [void]$p.WaitForExit(5000); $n++ }
        catch { Write-MDLog "Remoção: falha ao fechar o processo ${id}: $($_.Exception.Message)" }
    }
    return $n
}

function Invoke-MDThreatRemoval {
    <#
    .SYNOPSIS
        Fecha e remove um programa malicioso, sem perguntar: processo, serviço, tarefa agendada, inicialização e arquivo.
        -SoFechar não mexe no arquivo (interpretador ou programa assinado). Devolve Fez, Texto e Id (ação para restaurar).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([int]$ProcessId, [string]$Nome, [string]$Caminho, [Parameter(Mandatory)][ValidateSet('Ransomware', 'Mineracao')][string]$Tipo,
        [string]$Motivo, [object]$Policy, [switch]$SoFechar)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Fechar e remover $Nome $Caminho")) { return }
    Set-MDSentinelEtapa 'removendo programa malicioso'   # alimenta o cão de guarda: pode levar alguns segundos
    $feito = New-Object System.Collections.Generic.List[string]
    $itens = New-Object System.Collections.Generic.List[object]
    # 1) Fecha já: cada segundo conta. Depois tira o que religa, e fecha de novo o que tiver voltado no meio.
    $n = Stop-MDThreatProcess -ProcessId $ProcessId -Nome $Nome -Caminho $Caminho
    $alvos = @()
    try {
        foreach ($i in @(Get-MDPersistItem)) {
            $usa = $false
            if (-not $SoFechar -and $Caminho -and $i.Comando.IndexOf($Caminho, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $usa = $true }
            if (-not $SoFechar -and $Caminho -and $i.Exe -ieq $Caminho) { $usa = $true }
            if (-not $usa -and $Tipo -eq 'Mineracao' -and (Test-MDMinerCommand -Nome $i.Exe -Linha $i.Comando)) {
                $usa = -not (Test-MDMinerAllowed -Nome $i.Exe -Policy $Policy)
            }
            if ($usa) { $alvos += $i }
        }
    } catch { Write-MDLog "Remoção: falha ao listar serviços e tarefas: $($_.Exception.Message)" }
    foreach ($i in $alvos) {
        try {
            $r = Remove-MDPersistItem -Item $i
            if ($r) {
                $itens.Add($r)
                $rot = $script:MDPersistNames[$i.Tipo]
                $feito.Add("$rot '$($i.Nome)' excluído(a)")
            }
        } catch { Write-MDLog "Remoção: falha ao excluir $($i.Tipo) '$($i.Nome)': $($_.Exception.Message)" }
    }
    if ($alvos.Count -gt 0) { $n += Stop-MDThreatProcess -ProcessId 0 -Caminho $Caminho }
    if ($n -gt 0) { $feito.Insert(0, 'programa fechado') }
    # 2) Arquivo
    $q = $null
    if (-not $SoFechar -and $Caminho -and (Test-Path -LiteralPath $Caminho -PathType Leaf)) {
        $dias = [int]$Policy.Remocao.GuardarCopiaDias
        $q = Move-MDToQuarantine -Caminho $Caminho -Dias $dias
        if ($q.Removido) { $feito.Add('arquivo excluído') }
        elseif ($q.NoReinicio) { $feito.Add('arquivo preso, será excluído quando a máquina reiniciar') }
        else { $feito.Add('NÃO foi possível excluir o arquivo') }
    }
    $id = ''
    $copia = ''
    $sha = ''
    if ($q) { $copia = $q.Copia; $sha = $q.Sha256 }
    if ($copia -or $itens.Count -gt 0) {
        $venc = $null
        if ([int]$Policy.Remocao.GuardarCopiaDias -gt 0) { $venc = (Get-Date).AddDays([int]$Policy.Remocao.GuardarCopiaDias) }
        $alvo = $Caminho
        if (-not $alvo) { $alvo = $Nome }
        $arquivoOriginal = ''
        if ($copia) { $arquivoOriginal = $Caminho }
        $rotTipo = 'Mineração de criptomoeda'
        if ($Tipo -eq 'Ransomware') { $rotTipo = 'Ransomware' }
        $e = Add-MDJournalEntry -Tipo 'Quarentena' -Alvo $alvo -ClientId $Policy.ClientId -Motivo "${rotTipo}: $Motivo" -ExpiraEm $venc `
            -Desfazer @{ Arquivo = $arquivoOriginal; Copia = $copia; Sha256 = $sha; Itens = $itens.ToArray(); Categoria = $Tipo }
        $id = $e.Id
    }
    $txt = $feito -join ', '
    if ($txt) { Write-MDLog "Remoção automática ($Tipo): $Nome $Caminho - $txt." }
    return [pscustomobject]@{ Fez = ($feito.Count -gt 0); Texto = $txt; Id = $id }
}

function Restore-MDQuarantine {
    # Alarme falso: devolve o arquivo e o que o iniciava, e não remove esse mesmo arquivo de novo.
    param([Parameter(Mandatory)][object]$Dados)
    $d = $Dados
    if ($d.Arquivo) {
        if (-not $d.Copia -or -not (Test-Path -LiteralPath $d.Copia)) { throw 'A cópia de segurança não existe mais (prazo vencido).' }
        if (Test-Path -LiteralPath $d.Arquivo) { throw "Já existe um arquivo em $($d.Arquivo)." }
        if ($d.Sha256) {
            $lista = @(@(Get-MDReleasedHash) + [string]$d.Sha256 | Select-Object -Unique)
            ConvertTo-Json -Compress -InputObject $lista | Set-Content -LiteralPath (Join-Path (Get-MDDataPath) 'liberados.json') -Encoding UTF8
        }
        $pasta = Split-Path -Parent $d.Arquivo
        if (-not (Test-Path -LiteralPath $pasta)) { New-Item -ItemType Directory -Path $pasta -Force | Out-Null }
        $tmp = "$($d.Copia).tmp"
        Copy-Item -LiteralPath $d.Copia -Destination $tmp -Force -ErrorAction Stop
        try {
            Convert-MDQuarantineBytes $tmp
            Copy-Item -LiteralPath $tmp -Destination $d.Arquivo -ErrorAction Stop
        } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $d.Copia -Force -ErrorAction SilentlyContinue
    }
    foreach ($i in @($d.Itens)) {
        if (-not $i) { continue }
        try { Restore-MDPersistItem $i } catch { Write-MDLog "Restaurar: falha em $($i.Tipo) '$($i.Nome)': $($_.Exception.Message)" }
    }
}

function Remove-MDExpiredQuarantine {
    # Cópias com prazo vencido são apagadas de vez.
    $agora = Get-Date
    $venc = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'Quarentena' -and $_.ExpiraEm -and ([datetime]$_.ExpiraEm) -le $agora })
    if ($venc.Count -eq 0) { return }
    foreach ($v in $venc) { if ($v.Desfazer.Copia) { Remove-Item -LiteralPath $v.Desfazer.Copia -Force -ErrorAction SilentlyContinue } }
    Set-MDActionStatus -Ids @($venc | ForEach-Object { [string]$_.Id }) -Status 'Vencida'
    Write-MDLog "$($venc.Count) cópia(s) da quarentena venceram e foram apagadas."
}

function Set-MDActionStatus {
    param([string[]]$Ids, [string]$Status)
    Invoke-MDJournalLocked {
        $all = @(Read-MDJournal)
        foreach ($e in $all) { if ($Ids -contains [string]$e.Id) { $e.Status = $Status; $e.DesfeitoEm = (Get-Date).ToString('o') } }
        Write-MDJournal $all
    }
}

function Get-MDRemovalStatus {
    # Para o painel: o que foi removido e ainda pode ser restaurado.
    [CmdletBinding()]
    param([object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $lista = New-Object System.Collections.Generic.List[object]
    foreach ($a in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'Quarentena' } | Sort-Object CriadoEm -Descending | Select-Object -First 100)) {
        $criado = ConvertTo-MDIsoText $a.CriadoEm
        $expira = ConvertTo-MDIsoText $a.ExpiraEm
        $nItens = @($a.Desfazer.Itens | Where-Object { $_ }).Count
        $temCopia = [bool]$a.Desfazer.Copia
        $lista.Add([pscustomobject]@{ Id = $a.Id; Alvo = $a.Alvo; Motivo = $a.Motivo; Categoria = $a.Desfazer.Categoria; CriadoEm = $criado; ExpiraEm = $expira; Itens = $nItens; TemCopia = $temCopia })
    }
    $arr = $lista.ToArray()
    $varredura = $null
    $arq = Join-Path (Get-MDDataPath) 'arquivos-cifrados.json'
    if (Test-Path -LiteralPath $arq) { try { $varredura = Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $varredura = $null } }
    return [pscustomobject]@{ Ativo = [bool]$Policy.Remocao.Ativo; GuardarCopiaDias = [int]$Policy.Remocao.GuardarCopiaDias; Itens = $arr; ArquivosCifrados = $varredura }
}

function Protect-MDFolder {
    # Só Administradores e SYSTEM gravam. Usuário comum não pode trocar a política nem plantar arquivo que roda como SYSTEM.
    param([Parameter(Mandatory)][string]$Pasta, [switch]$SoAdmin)
    if ($env:MAISDETECT_HOME) { return }   # pasta de teste
    $regras = @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    if (-not $SoAdmin) { $regras += '*S-1-5-32-545:(OI)(CI)RX' }
    try {
        & icacls.exe $Pasta /inheritance:r /grant:r $regras 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-MDLog "Permissões: icacls devolveu $LASTEXITCODE em $Pasta." }
    } catch { Write-MDLog "Permissões: falha em ${Pasta}: $($_.Exception.Message)" }
}

function Get-MDProcessChain {
    # O processo e quem o abriu, enquanto forem interpretadores (cmd, powershell...): o programa que mandou apagar
    # as cópias de sombra costuma estar um ou dois níveis acima.
    param([int[]]$ProcessId)
    $mapa = @{}
    foreach ($p in @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath, CreationDate -OperationTimeoutSec 30 -ErrorAction SilentlyContinue)) { if ($p) { $mapa[[int]$p.ProcessId] = $p } }
    $saida = New-Object System.Collections.Generic.List[object]
    $vistos = @{}
    foreach ($id in $ProcessId) {
        $x = $id
        for ($k = 0; $k -lt 5; $k++) {
            if ($x -le 4 -or $vistos.ContainsKey($x) -or -not $mapa.ContainsKey($x)) { break }
            $vistos[$x] = $true
            $p = $mapa[$x]
            $saida.Add([pscustomobject]@{ Pid = $x; Nome = [string]$p.Name; Caminho = [string]$p.ExecutablePath; Inicio = $p.CreationDate })
            $base = [IO.Path]::GetFileNameWithoutExtension([string]$p.Name)
            if (($script:MDShellHosts -notcontains $base) -and (@('vssadmin', 'wmic', 'wbadmin', 'bcdedit', 'diskshadow') -notcontains $base)) { break }
            $x = [int]$p.ParentProcessId
        }
    }
    return $saida.ToArray()
}

function Test-MDMinerFile {
    # Procura no arquivo do programa textos que só minerador tem (pega XMRig com o nome trocado).
    # Lê em pedaços de 4 MB, até 40 MB: minerador inflado com lixo não escapa pelo tamanho e a memória não sobe.
    param([string]$Caminho)
    $rapidas = @('stratum', 'randomx', 'mining.s')   # programa comum não tem nenhuma e sai na primeira leitura
    $todas = @('stratum+tcp://', 'stratum+ssl://', 'donate-level', 'xmrig', 'randomx', 'cryptonight', 'kawpow', 'ethash', 'nicehash', 'mining.subscribe', 'mining.authorize')
    $fs = $null
    try {
        $fs = New-Object IO.FileStream($Caminho, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        if ($fs.Length -lt 1KB) { return '' }
        $latin = [Text.Encoding]::GetEncoding(28591)
        $b = New-Object byte[] (4MB)
        $achou = New-Object System.Collections.Generic.List[string]
        foreach ($lista in @(, $rapidas), @(, $todas)) {
            $marcas = $lista[0]
            $achou.Clear()
            $fs.Position = 0
            $resto = ''; $total = 0
            while ($total -lt 40MB) {
                $n = $fs.Read($b, 0, $b.Length)
                if ($n -le 0) { break }
                $total += $n
                $t = $resto + $latin.GetString($b, 0, $n)
                foreach ($m in $marcas) { if (-not $achou.Contains($m) -and $t.IndexOf($m, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $achou.Add($m) } }
                if ($marcas.Count -eq 3 -and $achou.Count -gt 0) { break }
                # Guarda o fim do pedaço: o texto pode estar cortado entre dois.
                $resto = $t.Substring([Math]::Max(0, $t.Length - 32))
            }
            if ($achou.Count -eq 0) { return '' }
        }
        # 3 ou mais marcas diferentes: um antivírus ou uma lista de bloqueio pode citar uma ou duas.
        if ($achou.Count -ge 3) { return (@($todas | Where-Object { $achou.Contains($_) }) -join ', ') }
    } catch { } finally { if ($fs) { $fs.Dispose() } }
    return ''
}

function Test-MDMinerAllowed {
    param([string]$Nome, [object]$Policy)
    if (-not $Nome) { return $false }
    $base = [IO.Path]::GetFileNameWithoutExtension(([string]$Nome).Trim('"'))
    foreach ($p in @(@($Policy.Mineracao.ProcessosPermitidos) + @($Policy.Remocao.Excecoes))) {
        if ($p -and [IO.Path]::GetFileNameWithoutExtension([string]$p) -ieq $base) { return $true }
    }
    return $false
}

function Get-MDMinerPersistence {
    # Serviços, tarefas, inicializações e gatilhos do WMI de mineração, mesmo com o programa parado agora.
    param([object]$Policy, [hashtable]$Estado)
    if (-not $Estado) { $Estado = New-MDMiningState }
    $saida = New-Object System.Collections.Generic.List[object]
    $relogio = [Diagnostics.Stopwatch]::StartNew()
    $todos = @(Get-MDPersistItem | Where-Object { $_ })
    $Estado.InicioItens = $todos.Count
    foreach ($i in $todos) {
        $m = Test-MDMinerCommand -Nome $i.Exe -Linha $i.Comando
        $prova = 'Linha'
        if ($m -like 'programa de mineração conhecido*') { $prova = 'Nome' }
        $forte = [bool]$m
        $exe = [string]$i.Exe
        $base = ''
        try { $base = [IO.Path]::GetFileNameWithoutExtension($exe).ToLower() } catch { }
        # Nome trocado: olha dentro do programa que o item liga.
        if (-not $m -and $base -and $exe -match '(?i)\.(exe|com|scr)$' -and -not (Test-MDSystemPath $exe) -and ($script:MDHostPrograms -notcontains $base) -and [IO.File]::Exists($exe)) {
            if ($relogio.Elapsed.TotalSeconds -lt 40) {
                $f = Get-MDFileMark -Caminho $exe -Estado $Estado
                if ($f -and $f.Quantas -ge 3) {
                    $prova = 'Conteudo'
                    $forte = ($f.Quantas -ge 4 -and $f.Assinatura -eq 'Invalida')
                    $m = "o arquivo contém marcas de minerador ($($f.Marcas))"
                }
            } else { $Estado.ProxPersistencia = (Get-Date).AddMinutes(1) }   # muitos arquivos: continua na próxima rodada
        }
        if (-not $m) {
            $aberto = Expand-MDCommand $i.Comando
            if ($aberto -match $script:MDDownloadPattern) { $m = "baixa programa da internet sozinho ($($Matches[0])); confira se é seu" }
            elseif ($i.Tipo -eq 'WMI' -and (Test-MDUserWritablePath $aberto)) { $m = 'gatilho escondido do Windows (WMI) que abre programa de pasta temporária ou de usuário; confira' }
        }
        if (-not $m -or (Test-MDMinerAllowed -Nome $i.Exe -Policy $Policy)) { continue }
        $rot = $script:MDPersistNames[$i.Tipo]
        $nome = $exe
        try { $nome = [IO.Path]::GetFileName($exe) } catch { }
        $idProc = 0
        if ($i.Tipo -eq 'Servico' -and [string]$i.Local -and (Get-MDExeFromCommand $i.Local) -ieq $i.Exe) { $idProc = $i.Pid }
        $saida.Add([pscustomobject]@{ Pid = $idProc; Nome = $nome; Caminho = $exe; Motivo = "$rot '$($i.Nome)': $m"; Forte = $forte; Ips = @(); Cpu = 0; Prova = $prova; Item = "$($i.Tipo)|$($i.Local)|$($i.Nome)" })
    }
    return $saida.ToArray()
}

function Invoke-MDEncryptedFileScan {
    <#
    .SYNOPSIS
        Procura arquivos JÁ cifrados e bilhetes de resgate nas pastas de dados (1 vez por dia, até 4 min, na tarefa periódica).
        Só leitura: arquivo cifrado nunca é apagado. Avisa e grava arquivos-cifrados.json para o painel.
    #>
    [CmdletBinding()]
    param([object]$Policy, [int]$LimiteSegundos = 240, [switch]$Forcar, [string[]]$Pastas)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    if (-not [bool]$Policy.Ransomware.Ativo) { return }
    $arq = Join-Path (Get-MDDataPath) 'arquivos-cifrados.json'
    $antes = 0
    if (Test-Path -LiteralPath $arq) {
        if (-not $Forcar -and ((Get-Date) - (Get-Item -LiteralPath $arq).LastWriteTime).TotalHours -lt 24) { return }
        try { $antes = [int](Get-Content -LiteralPath $arq -Raw -Encoding UTF8 | ConvertFrom-Json).Total } catch { $antes = 0 }
    }
    if (-not $Pastas) { $Pastas = @(Get-MDSentinelFolder -Policy $Policy) }
    $fim = (Get-Date).AddSeconds($LimiteSegundos)
    $pilha = New-Object System.Collections.Generic.Stack[string]
    foreach ($p in $Pastas) { $pilha.Push($p) }
    $rx = New-Object Text.RegularExpressions.Regex($script:MDSentinelIgnore, ([Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled'))
    $exemplos = New-Object System.Collections.Generic.List[string]
    $notas = New-Object System.Collections.Generic.List[string]
    $porExt = @{}
    $total = 0
    $vistos = 0
    $completa = $true
    while ($pilha.Count -gt 0) {
        if ((Get-Date) -gt $fim) { $completa = $false; break }
        $d = $pilha.Pop()
        try {
            foreach ($s in [IO.Directory]::GetDirectories($d)) {
                if ($rx.IsMatch($s + '\')) { continue }
                # Junções apontam para outra pasta: seguir daria volta sem fim.
                if (([IO.File]::GetAttributes($s) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $pilha.Push($s)
            }
            foreach ($f in [IO.Directory]::GetFiles($d)) {
                $vistos++
                $nome = [IO.Path]::GetFileName($f)
                if (Test-MDRansomFileName -Nome $nome) {
                    $total++
                    $e = Get-MDFileExtension $f
                    if ($porExt.ContainsKey($e)) { $porExt[$e]++ } else { $porExt[$e] = 1 }
                    if ($exemplos.Count -lt 30) { $exemplos.Add($f) }
                } elseif ($notas.Count -lt 30 -and $nome -match $script:MDRansomNoteKnown) { $notas.Add($f) }
            }
        } catch { }
    }
    $exts = @($porExt.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Key) ($($_.Value))" })
    $agora = (Get-Date).ToString('o')
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('GeradoEm', $agora); $o.Add('Total', $total); $o.Add('Verificados', $vistos); $o.Add('Completa', $completa)
    $o.Add('Extensoes', $exts); $o.Add('Exemplos', $exemplos.ToArray()); $o.Add('Bilhetes', $notas.ToArray())
    ConvertTo-Json -Compress -InputObject $o -Depth 4 | Set-Content -LiteralPath $arq -Encoding UTF8
    if ($total -gt $antes) {
        Write-MDAlert -Tipo 'Ransomware' -Gravidade 'Critico' -Mensagem "Arquivos cifrados por ransomware encontrados no disco: $total ($($exts -join ', ')). Ex.: $(@($exemplos | Select-Object -First 3) -join '; '). Nada foi apagado: guarde-os para tentar recuperar." | Out-Null
    }
    return [pscustomobject]$o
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
    $registradas = @(Get-MDTask)
    foreach ($t in $registradas) {
        $info = $null
        if ($t.Meio -eq 'Agendador') { try { $info = Get-ScheduledTaskInfo -TaskName $t.NomeReal -TaskPath $t.TaskPath -ErrorAction Stop } catch { $info = $null } }
        $ult = ConvertTo-MDIsoText $t.UltimaExecucao; $prox = ConvertTo-MDIsoText $t.ProximaExecucao; $res = $t.UltimoResultado
        if ($info) {
            $ult  = ConvertTo-MDIsoText $info.LastRunTime
            $prox = ConvertTo-MDIsoText $info.NextRunTime
            $res  = $info.LastTaskResult
        }
        $estado = [string]$t.State
        if ($t.Meio -eq 'Servico') { $estado += ' (serviço de reserva)' }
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
    if (Test-Path -LiteralPath $logFile) { $log = @(Get-Content -LiteralPath $logFile -Tail $LinhasLog -Encoding UTF8 | ForEach-Object { $_.ToString() }) }

    # O monitor sozinho já protege; faltando a tarefa periódica, a instalação é refeita sozinha.
    $temMonitor = @($registradas | Where-Object { $_.TaskName -eq $script:MDSentinelTask }).Count -gt 0
    $instalada = (Test-Path -LiteralPath $policyFile) -and ($temMonitor -or $tarefas.Count -ge 2)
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
    $mineracao = Get-MDMiningStatus -Policy $policy
    $remocao = Get-MDRemovalStatus -Policy $policy
    $alertasProtect = @(Get-MDProtectAlert -Horas 24 | Select-Object -First 50)
    $pausadoStatus = [bool]$policy.BloqueioPausado
    $pausadoEmStatus = ConvertTo-MDIsoText $policy.PausadoEm
    $sentinela = Get-MDSentinelStatus
    $versaoInstalada = Get-MDInstalledModuleVersion
    # Instalação antiga (sem Sentinela) ou cópia do módulo das tarefas mais velha: o Mais Detect reinstala sozinho.
    $precisaAtualizar = $instalada -and ((-not $sentinela.Instalada) -or ($tarefas.Count -lt 2) -or ($versaoInstalada -and $versaoInstalada -ne $versao))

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
        Mineracao        = $mineracao
        Alertas          = $alertasProtect
        Remocao          = $remocao
        BloqueioPausado  = $pausadoStatus
        PausadoEm        = $pausadoEmStatus
        Sentinela        = $sentinela
        VersaoInstalada  = $versaoInstalada
        PrecisaAtualizar = $precisaAtualizar
        Autoprotecao     = (Get-MDSelfGuardStatus)
        AvisosInstalacao = [string[]]@($script:MDAvisos)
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
        [switch]$SemListas,
        [switch]$SemMineracao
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
    $minAtual = $null
    $remCfg = $padrao.Remocao
    $repCfg = $padrao.Reputacao
    $regCfg = $padrao.Regras
    # Reinstalação ("Alterar" no painel): mantém limites de força bruta e as listas configuradas.
    if (Test-Path -LiteralPath (Get-MDPolicyPath)) {
        $atual = $null
        try { $atual = Import-MDPolicy }
        catch {
            Write-MDLog "Configuração anterior ilegível, usando a padrão: $($_.Exception.Message)"
            $atual = $padrao
        }
        $bf = $atual.BruteForce
        $listasCfg.Fontes = @($atual.ListasAmeacas.Fontes)
        $listasCfg.FontesPersonalizadas = @($atual.ListasAmeacas.FontesPersonalizadas)
        $listasCfg.IntervaloPersonalizadasHoras = $atual.ListasAmeacas.IntervaloPersonalizadasHoras
        $pausado = [bool]$atual.BloqueioPausado
        $pausadoEm = $atual.PausadoEm
        $rwAtual = $atual.Ransomware
        $minAtual = $atual.Mineracao
        $remCfg = $atual.Remocao
        $repCfg = $atual.Reputacao
        $regCfg = $atual.Regras
    }
    $listasCfg.Ativo = -not $SemListas
    $rwCfg = $padrao.Ransomware
    if ($rwAtual) { $rwCfg = $rwAtual }
    $rwCfg.Ativo = -not $SemRansomware
    $minCfg = $padrao.Mineracao
    if ($minAtual) { $minCfg = $minAtual }
    $minCfg.Ativo = -not $SemMineracao
    # As regras 6 a 19 usam a auditoria de processos, com ou sem a vigia de ransomware.
    $reforcos = @('AuditoriaFalhaLogon', 'AuditoriaCriacaoProcesso', 'LinhaComandoNoEvento', 'AuditoriaTarefas')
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
        Mineracao          = $minCfg
        Remocao            = $remCfg
        Reputacao          = $repCfg
        Regras             = $regCfg
        BloqueioPausado    = $pausado
        PausadoEm          = $pausadoEm
    }
    Repair-MDTempFolder
    Protect-MDFolder (Get-MDDataPath)
    # Fica na pasta do Mais Detect: a pasta temporária da sessão pode sumir em servidor de Terminal Server.
    $tmp = Join-Path (Get-MDDataPath) ("politica-nova-{0}.json" -f (New-MDId))
    $soVe = [Environment]::OSVersion.Version
    $script:MDAvisos = @()
    Write-MDLog "Instalando a proteção: módulo $($ExecutionContext.SessionState.Module.Version), Windows $soVe, PowerShell $($PSVersionTable.PSVersion)."
    try {
        Invoke-MDInstallStep 'conferir a configuração' { $politica | ConvertTo-Json -Compress -Depth 6 | Set-Content -LiteralPath $tmp -Encoding UTF8 -ErrorAction Stop }
        $validada = Invoke-MDInstallStep 'ler a configuração' { Import-MDPolicy -Path $tmp }
        # Reinstalação: remove as tarefas antigas (bloqueios e correções continuam).
        Invoke-MDInstallStep 'remover tarefas antigas' -MDOpcional {
            foreach ($t in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'TarefaAgendada' })) { Undo-MDAction -Id $t.Id -Confirm:$false }
            # Tarefas de versões antigas que ficaram sem registro no diário. A "(evento)" abria um PowerShell
            # a cada senha errada: num ataque, dezenas de processos lendo o log ao mesmo tempo.
            foreach ($velha in @(Get-MDTask -Nome 'Protecao forca bruta (evento)', 'Protecao ransomware (vigia)')) {
                Stop-MDTask $velha.TaskName
                Unregister-MDTask $velha.TaskName
                Write-MDLog "Tarefa antiga removida: $($velha.TaskName)."
            }
        }
        # Bloqueios de IP de versões anteriores (uma regra por IP) passam para as regras agrupadas.
        try { Sync-MDIpBlockRules -Conferir | Out-Null } catch { Write-Warning "Regras de bloqueio de IP: $($_.Exception.Message)" }
        Invoke-MDInstallStep 'gravar a configuração' { Install-MDPolicy -Path $tmp -Confirm:$false -ErrorAction Stop }
        Invoke-MDInstallStep 'tarefa de força bruta' -MDOpcional { Install-MDAutoProtection -IntervaloMinutos $IntervaloMinutos -Policy $validada -Confirm:$false -ErrorAction Stop | Out-Null }
        if (-not $SemRansomware) {
            Invoke-MDInstallStep 'arquivos-isca e auditoria de ransomware' -MDOpcional { Install-MDRansomwareProtection -Policy $validada -SemVigia -Confirm:$false -ErrorAction Stop | Out-Null }
        } else {
            # Desligado nesta reinstalação: tira as iscas de uma instalação anterior.
            foreach ($c in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'Canario' })) { Undo-MDAction -Id $c.Id -Confirm:$false }
            # A mineração e as regras também usam o evento 4688 (processo novo com linha de comando).
            try { Set-MDHardening -Reforco AuditoriaCriacaoProcesso, LinhaComandoNoEvento -Policy $validada -Confirm:$false -ErrorAction Stop }
            catch { Write-Warning "Auditoria de criação de processo não foi ligada: $($_.Exception.Message)" }
        }
        if ($SemListas) {
            foreach ($l in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ListaAmeaca' })) { Undo-MDAction -Id $l.Id -Confirm:$false }
        } else {
            # A primeira baixa das listas roda já, na tarefa periódica (sem travar o painel).
            Start-MDTask 'Protecao forca bruta'
        }
        # Monitor contínuo: força bruta em tempo real e criptografia em massa (sempre, mesmo sem ransomware ligado).
        Invoke-MDInstallStep 'monitor em segundo plano' { Install-MDSentinel -Policy $validada -Confirm:$false -ErrorAction Stop | Out-Null }
        # Vigia extra fora do Agendador. Sem ele (ex.: antivírus bloqueou) os outros três continuam valendo.
        try { Install-MDGuardService; Write-MDLog 'Autoproteção: serviço de vigia ligado.' }
        catch { Write-MDLog "Autoproteção sem o serviço de vigia (os outros vigias continuam): $($_.Exception.Message)" }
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
        $Policy | ConvertTo-Json -Compress -Depth 8 | Set-Content -LiteralPath $tmp -Encoding UTF8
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
        [Nullable[bool]]$SpamhausAtivo,       # antigo: use -ListasProntas
        [string[]]$ListasProntas,             # Ids de Get-MDThreatListStatus.Catalogo que ficam ligados
        [object[]]$FontesPersonalizadas,
        [Nullable[bool]]$AbuseIPDBAtivo,
        [string]$AbuseIPDBChave,
        [Nullable[bool]]$VirusTotalAtivo,
        [string]$VirusTotalChave,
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

    foreach ($par in @(@('AbuseIPDB', $AbuseIPDBChave), @('VirusTotal', $VirusTotalChave))) {
        if ($par[1] -and $par[1].Trim() -notmatch '^[A-Za-z0-9]{32,128}$') { throw "Chave do $($par[0]) inválida: copie a chave inteira, só letras e números." }
    }
    if ($PSBoundParameters.ContainsKey('ListasProntas')) {
        foreach ($id in @($ListasProntas)) { if ($id -and @($script:MDThreatCatalog | Where-Object { $_.Id -eq $id }).Count -eq 0) { throw "Lista pronta desconhecida: '$id'." } }
    }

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
            # Nome de lista pronta só vale se já estava cadastrado antes de ela existir.
            $antiga = @(@($lc.FontesPersonalizadas) | Where-Object { $_ -and $_.Nome -eq $nome -and $_.Url -eq $url }).Count -gt 0
            if (-not $antiga -and ($nome -like 'spamhaus-*' -or $script:MDThreatSources.ContainsKey($nome))) { throw "O nome '$nome' é reservado. Escolha outro." }
            # Endereço da página do GitHub: troca pelo do arquivo puro.
            if ($url -match '^https://github\.com/([^/]+)/([^/]+)/(?:blob|raw)/(\S+)$') { $url = "https://raw.githubusercontent.com/$($Matches[1])/$($Matches[2])/$($Matches[3])" }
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
        $outras = @(@($lc.Fontes) | Where-Object { $_ -and $_ -notlike 'spamhaus-*' })
        if ([bool]$SpamhausAtivo) { $lc.Fontes = @('spamhaus-drop-v4', 'spamhaus-drop-v6') + $outras } else { $lc.Fontes = $outras }
    }
    if ($PSBoundParameters.ContainsKey('ListasProntas')) {
        $lc.Fontes = @($script:MDThreatCatalog | Where-Object { @($ListasProntas) -contains $_.Id } | ForEach-Object { $_.Fontes })
    }
    if ($null -ne $AbuseIPDBAtivo) { $pol.Reputacao.AbuseIPDBAtivo = [bool]$AbuseIPDBAtivo }
    if ($null -ne $VirusTotalAtivo) { $pol.Reputacao.VirusTotalAtivo = [bool]$VirusTotalAtivo }
    if ($AbuseIPDBChave) { $pol.Reputacao.AbuseIPDBChave = $AbuseIPDBChave.Trim() }
    if ($VirusTotalChave) { $pol.Reputacao.VirusTotalChave = $VirusTotalChave.Trim() }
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

    # Cópias das listas que saíram: sem isso, religar a lista meses depois usaria dados velhos.
    $estado = Get-MDThreatListState
    $saiu = @($estado.Keys | Where-Object { $vigentes -notcontains $_ })
    foreach ($n in $saiu) {
        $estado.Remove($n)
        foreach ($ext in 'ips', 'txt') { Remove-Item -LiteralPath (Join-Path (Join-Path (Get-MDDataPath) 'listas') "$n.$ext") -Force -ErrorAction SilentlyContinue }
    }
    # Lista própria com o endereço trocado: baixa de novo já.
    $trocou = $false
    if ([bool]$validada.ListasAmeacas.Ativo) {
        foreach ($f in @(Get-MDThreatSourceList -Policy $validada)) { if ($estado.ContainsKey($f.Nome) -and [string]$estado[$f.Nome].Url -ne $f.Url) { $estado.Remove($f.Nome); $trocou = $true } }
    }
    if ($saiu.Count -gt 0 -or $trocou) { Save-MDThreatListState -Estado $estado }

    # Fontes sem download ainda: a tarefa periódica baixa agora (sem travar o painel).
    $pendentes = @($vigentes | Where-Object { -not $estado.ContainsKey($_) -or -not $estado[$_].SucessoEm })
    if ($pendentes.Count -gt 0) {
        Start-MDTask 'Protecao forca bruta'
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
        if ($a.Desfazer.PSObject.Properties.Name -contains 'RegrasFirewall') { foreach ($r in @($a.Desfazer.RegrasFirewall)) { if ($r) { $nomes.Add([string]$r) } } }
        if ($a.Desfazer.PSObject.Properties.Name -contains 'RegraFirewall') { if ($a.Desfazer.RegraFirewall) { $nomes.Add([string]$a.Desfazer.RegraFirewall) } }
    }
    return @($nomes | Select-Object -Unique)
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
    try { Sync-MDIpBlockRules -Conferir | Out-Null } catch { }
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
    try { Sync-MDIpBlockRules -Conferir | Out-Null } catch { }
    Write-MDAlert -Tipo 'Bloqueio' -Gravidade 'Info' -Mensagem "Bloqueios retomados ($($regras.Count) regras reabilitadas)." | Out-Null
    # Atualiza as listas que ficaram paradas durante a pausa.
    Start-MDTask 'Protecao forca bruta'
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

    $tipos = @('TarefaAgendada', 'ListaAmeaca', 'Canario', 'IsolamentoSoc')
    if ($RemoverBloqueios) { $tipos += @('BloqueioIP', 'IsolamentoRansomware', 'ProcessoSuspenso', 'BloqueioMineracao') }
    $alvo = 'tarefas automáticas, listas de atacantes e arquivos-isca'
    if ($RemoverBloqueios) { $alvo = 'tarefas automáticas, listas, iscas, bloqueios de IP e respostas a ransomware' }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Desinstalar proteção ($alvo)")) { return }

    # Primeiro a autoproteção e a Sentinela: senão elas refazem o que está sendo removido.
    Disable-MDSelfGuard
    try { [void](Set-MDKeyFolderAudit -Remover) } catch { Write-MDLog "Remover: pastas de chaves: $($_.Exception.Message)" }
    Stop-MDTask $script:MDSentinelTask
    Stop-MDSentinelProcess | Out-Null
    foreach ($n in $script:MDSentinelTask, 'Protecao forca bruta') { try { Stop-MDTask $n; Unregister-MDTask $n } catch { Write-MDLog "Remover: $($_.Exception.Message)" } }
    $acoes = @(Get-MDAction -Status Ativa | Where-Object { $tipos -contains $_.Tipo })
    $feitas = 0
    $erros = @()
    # Bloqueios de IP: todos de uma vez (uma gravação do diário e uma mudança no firewall).
    $idsIp = @($acoes | Where-Object { $_.Tipo -eq 'BloqueioIP' } | ForEach-Object { [string]$_.Id })
    if ($idsIp.Count -gt 0) {
        try { $feitas += Remove-MDIpBlockEntry -Ids $idsIp } catch { $erros += "Bloqueios de IP: $($_.Exception.Message)" }
    }
    foreach ($a in @($acoes | Where-Object { $_.Tipo -ne 'BloqueioIP' })) {
        try { Undo-MDAction -Id $a.Id -Confirm:$false -ErrorAction Stop; $feitas++ }
        catch { $erros += "$($a.Tipo) $($a.Alvo): $($_.Exception.Message)" }
    }
    if ($RemoverBloqueios) {
        try { Sync-MDIpBlockRules -Conferir | Out-Null } catch { }
        Remove-Item -LiteralPath (Get-MDIpRuleStatePath) -Force -ErrorAction SilentlyContinue
    }
    # Tarefas que existam sem registro no diário (ex.: diário apagado).
    $sobras = @(Get-MDTask -Nome 'Protecao forca bruta', 'Protecao sentinela', 'Protecao forca bruta (evento)', 'Protecao ransomware (vigia)')
    foreach ($t in $sobras) {
        Stop-MDTask $t.TaskName
        try { Unregister-MDTask $t.TaskName; $feitas++ }
        catch { $erros += "Tarefa $($t.TaskName): $($_.Exception.Message)" }
    }
    # Sentinela que tenha ficado rodando sem tarefa (órfã) e o sinal de vida antigo.
    $mortos = Stop-MDSentinelProcess
    if ($mortos -gt 0) { $feitas++ }
    Remove-Item -LiteralPath (Join-Path (Get-MDDataPath) 'sentinela.json') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path (Get-MDDataPath) 'mineracao.json') -Force -ErrorAction SilentlyContinue
    $pastaModulo = Join-Path (Get-MDDataPath) 'modulo'
    Remove-Item -LiteralPath $pastaModulo -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path (Get-MDDataPath) 'nativo') -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Get-MDPolicyPath) -Force -ErrorAction SilentlyContinue
    foreach ($n in 'listas-estado.json', 'reputacao.json') { Remove-Item -LiteralPath (Join-Path (Get-MDDataPath) $n) -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath (Join-Path (Get-MDDataPath) 'listas') -Recurse -Force -ErrorAction SilentlyContinue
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

# ---------------------------------------------------------------------------
# 11) Regras (aba "Regras"): cada detecção tem um número e um estágio nesta máquina.
#   Ativado   = detecta, avisa e bloqueia onde a regra prevê bloqueio
#   Observar  = detecta e avisa, nunca bloqueia
#   Desligado = não faz nada
# Os números não mudam: são eles que ficam na política e nos registros.
# ---------------------------------------------------------------------------

$script:MDRegras = @(
    @{ Id = 1;  Grupo = 'Máquina interna atacando'; Titulo = 'Senha errada em várias contas'; Descricao = '5 contas diferentes em 10 minutos, vindas da mesma máquina'; Acao = 'Bloqueia a máquina'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 2;  Grupo = 'Máquina interna atacando'; Titulo = 'Tentativa em contas que não existem'; Descricao = '3 contas inexistentes em 10 minutos'; Acao = 'Bloqueia a máquina'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 3;  Grupo = 'Máquina interna atacando'; Titulo = 'Insistência em conta nunca usada neste servidor'; Descricao = '10 erros em 10 minutos numa conta com que essa máquina nunca entrou aqui'; Acao = 'Bloqueia a máquina'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 4;  Grupo = 'Máquina interna atacando'; Titulo = 'Provável senha antiga salva'; Descricao = 'A máquina já usava essa conta e passou a errar'; Acao = 'Avisa; bloqueia acima de 100 erros'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 5;  Grupo = 'Máquina interna atacando'; Titulo = 'Dois comportamentos estranhos juntos'; Descricao = 'Ex.: execução remota seguida de varredura da rede ou roubo de senha'; Acao = 'Bloqueia a máquina'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 6;  Grupo = 'Execução remota'; Titulo = 'PsExec'; Descricao = 'Programa executado a distância por serviço temporário'; Acao = 'Avisa; conta para a regra 5'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 7;  Grupo = 'Execução remota'; Titulo = 'WMI'; Descricao = 'Comando executado a distância pelo WMI'; Acao = 'Avisa; conta para a regra 5'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 8;  Grupo = 'Execução remota'; Titulo = 'WinRM'; Descricao = 'Comando executado a distância pelo PowerShell remoto'; Acao = 'Avisa; conta para a regra 5'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 9;  Grupo = 'Execução remota'; Titulo = 'Tarefa agendada criada de fora'; Descricao = 'Outra máquina criou uma tarefa aqui'; Acao = 'Avisa; conta para a regra 5'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 10; Grupo = 'Execução remota'; Titulo = 'Serviço novo suspeito'; Descricao = 'Serviço que abre prompt, PowerShell ou pasta temporária'; Acao = 'Avisa; conta para a regra 5'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 11; Grupo = 'Pivô'; Titulo = 'Redirecionamento de porta do Windows'; Descricao = 'Este servidor virou ponte para outra máquina'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 12; Grupo = 'Pivô'; Titulo = 'Túneis (chisel, plink, ngrok)'; Descricao = 'Caminho escondido para dentro da rede'; Acao = 'Pausa o programa'; Padrao = 'Observar'; Gravidade = 'Critico' }
    @{ Id = 13; Grupo = 'Pivô'; Titulo = 'Varredura da rede interna'; Descricao = 'Um programa daqui tenta muitas máquinas em pouco tempo'; Acao = 'Avisa; conta para a regra 5'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 14; Grupo = 'Roubo de senhas'; Titulo = 'Cópia da memória do LSASS'; Descricao = 'Onde o Windows guarda as senhas em uso'; Acao = 'Pausa o programa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 15; Grupo = 'Roubo de senhas'; Titulo = 'Cópia dos arquivos de senha do Windows'; Descricao = 'SAM, SECURITY e NTDS'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 16; Grupo = 'Roubo de senhas'; Titulo = 'Ferramentas conhecidas de roubo de senha'; Descricao = 'Mimikatz e parecidas'; Acao = 'Pausa o programa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 17; Grupo = 'Defesas desligadas'; Titulo = 'Antivírus desligado'; Descricao = 'Defender, Trellix e outros'; Acao = 'Avisa e religa o Defender'; Padrao = 'Observar'; Gravidade = 'Critico' }
    @{ Id = 18; Grupo = 'Defesas desligadas'; Titulo = 'Firewall desligado por comando'; Descricao = 'Alguém desligou o Firewall do Windows'; Acao = 'Avisa e religa'; Padrao = 'Observar'; Gravidade = 'Critico' }
    @{ Id = 19; Grupo = 'Defesas desligadas'; Titulo = 'Auditoria desligada por comando'; Descricao = 'Comando que para de registrar os eventos'; Acao = 'Avisa e religa'; Padrao = 'Observar'; Gravidade = 'Critico' }
    @{ Id = 20; Grupo = 'Máquina de fora atacando'; Titulo = 'Força bruta sem IP registrado'; Descricao = 'O Windows não disse de onde veio: procura a origem no RDP, no FTP e nas conexões'; Acao = 'Bloqueia o IP se tiver certeza; senão avisa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 21; Grupo = 'Regras que já existiam'; Titulo = 'Força bruta de fora'; Descricao = 'Muitas senhas erradas vindas de um IP'; Acao = 'Bloqueia o IP'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 22; Grupo = 'Regras que já existiam'; Titulo = 'IP de listas de atacantes'; Descricao = 'Spamhaus, AbuseIPDB e as suas listas'; Acao = 'Bloqueia o IP'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 23; Grupo = 'Regras que já existiam'; Titulo = 'IP com má reputação'; Descricao = 'Consulta ao AbuseIPDB e ao VirusTotal'; Acao = 'Bloqueia o IP'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 24; Grupo = 'Regras que já existiam'; Titulo = 'Criptografia em massa (ransomware)'; Descricao = 'Muitos arquivos cifrados em pouco tempo'; Acao = 'Isola e remove o programa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 25; Grupo = 'Regras que já existiam'; Titulo = 'Arquivos-isca alterados'; Descricao = 'Arquivos que ninguém deveria mexer'; Acao = 'Isola e suspende o programa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 26; Grupo = 'Regras que já existiam'; Titulo = 'Cópias de sombra apagadas'; Descricao = 'Tentativa de impedir a recuperação dos arquivos'; Acao = 'Isola e suspende o programa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 27; Grupo = 'Regras que já existiam'; Titulo = 'Mineração de criptomoeda'; Descricao = 'Programa usando a máquina para minerar'; Acao = 'Remove o programa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 28; Grupo = 'Regras que já existiam'; Titulo = 'Conta criada'; Descricao = 'Usuário novo no Windows'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 29; Grupo = 'Regras que já existiam'; Titulo = 'Novo administrador'; Descricao = 'Usuário entrou num grupo de administradores (da máquina ou do domínio)'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 30; Grupo = 'Regras que já existiam'; Titulo = 'Conta bloqueada por tentativas'; Descricao = 'O próprio Windows bloqueou a conta'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 31; Grupo = 'Regras que já existiam'; Titulo = 'Log de segurança apagado'; Descricao = 'Alguém limpou os registros do Windows'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 32; Grupo = 'Servidor na cloud'; Titulo = 'Programa estranho lendo as credenciais da máquina'; Descricao = 'Acesso ao serviço de metadados da cloud (169.254.169.254) por quem não é agente da cloud'; Acao = 'Avisa; pausa o programa se tiver certeza'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 33; Grupo = 'Servidor na cloud'; Titulo = 'Leitura de chaves de cloud e SSH'; Descricao = 'Programa fora do comum abrindo as pastas .oci, .aws, .azure, .ssh e parecidas'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 34; Grupo = 'Servidor na cloud'; Titulo = 'Agente de cloud ou de backup parado'; Descricao = 'O agente rodava nesta máquina e parou ou foi removido'; Acao = 'Avisa e religa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 35; Grupo = 'Servidor exposto'; Titulo = 'Porta de administração aberta para a internet'; Descricao = 'RDP, SMB, WinRM, SSH ou banco de dados recebendo conexão direto da internet'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 36; Grupo = 'Servidor exposto'; Titulo = 'Servidor web ou SQL abrindo o prompt'; Descricao = 'Sinal de invasão pelo site (web shell) ou pelo banco'; Acao = 'Avisa; pausa o programa se tiver certeza'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 37; Grupo = 'Servidor exposto'; Titulo = 'PowerShell escondido que baixa e executa'; Descricao = 'Programa trazido da internet sem mostrar janela'; Acao = 'Pausa o programa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 38; Grupo = 'Servidor exposto'; Titulo = 'Login certo depois de várias senhas erradas'; Descricao = 'Alguém pode ter descoberto a senha. Quem já entra daqui e errou algumas vezes não conta'; Acao = 'Bloqueia o IP e avisa que a conta pode estar comprometida'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 39; Grupo = 'Servidor exposto'; Titulo = 'Envio grande de dados para fora'; Descricao = 'Rclone, Mega e parecidos, ou um programa que envia mais de 2 GB em 1 hora'; Acao = 'Avisa; pausa o Rclone, o Mega e parecidos'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 40; Grupo = 'Entre as máquinas (precisa da Central)'; Titulo = 'Mesma conta entrando em várias máquinas'; Descricao = 'Conta que entra em 3 ou mais máquinas em 10 minutos, de um lugar de onde nunca tinha entrado'; Acao = 'Avisa e bloqueia a máquina de origem'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 41; Grupo = 'Entre as máquinas (precisa da Central)'; Titulo = 'IP que atacou uma máquina, bloqueado em todas'; Descricao = 'O IP bloqueado numa máquina é bloqueado nas outras do mesmo cliente'; Acao = 'Bloqueia o IP'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 42; Grupo = 'Entre as máquinas (precisa da Central)'; Titulo = 'Máquina que parou de responder à Central'; Descricao = 'Sem contato por mais de 10 minutos: desligada, sem rede ou com a proteção derrubada'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 43; Grupo = 'Invasor tentando ficar na máquina'; Titulo = 'Programa suspeito iniciando com o Windows'; Descricao = 'Entrou na inicialização sem assinatura, de pasta temporária ou com comando escondido'; Acao = 'Avisa e retira da inicialização'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 44; Grupo = 'Invasor tentando ficar na máquina'; Titulo = 'Tarefa agendada suspeita criada nesta máquina'; Descricao = 'Tarefa que roda arquivo de pasta temporária, baixa programa ou esconde o comando'; Acao = 'Avisa e retira a tarefa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 45; Grupo = 'Invasor tentando ficar na máquina'; Titulo = 'Gatilho escondido no WMI'; Descricao = 'Comando que o Windows roda sozinho e não aparece na inicialização nem nas tarefas'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 46; Grupo = 'Invasor tentando ficar na máquina'; Titulo = 'Tela de login adulterada'; Descricao = 'Teclas de Aderência e parecidos trocados pelo prompt: abre como SYSTEM sem senha'; Acao = 'Avisa e desfaz a troca'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 47; Grupo = 'Invasor tentando ficar na máquina'; Titulo = 'Programa de acesso remoto novo'; Descricao = 'AnyDesk, TeamViewer, RustDesk e parecidos usados pela primeira vez nesta máquina'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 48; Grupo = 'Invasor se escondendo'; Titulo = 'Exclusão nova no antivírus'; Descricao = 'Pasta, programa ou extensão que o Defender deixou de olhar. As do Trellix ficam no console ePO'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 49; Grupo = 'Invasor se escondendo'; Titulo = 'Programa do Windows usado para rodar vírus'; Descricao = 'certutil, rundll32, msiexec, wscript e outros abrindo arquivo estranho'; Acao = 'Pausa o programa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 50; Grupo = 'Invasor se escondendo'; Titulo = 'Word, Excel ou PDF abrindo o prompt'; Descricao = 'Sinal de documento infectado'; Acao = 'Pausa o prompt aberto, nunca o Word ou o Excel'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 51; Grupo = 'Invasor se escondendo'; Titulo = 'Registro de eventos do Windows parado'; Descricao = 'Serviço de logs parado ou registro desligado'; Acao = 'Avisa e religa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 52; Grupo = 'Contas e domínio'; Titulo = 'Login fora do horário ou do lugar de costume'; Descricao = 'Conta entrando pela rede numa hora ou de uma rede que ela nunca usou. Precisa de 14 dias de aprendizado'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 53; Grupo = 'Contas e domínio'; Titulo = 'Conta parada há meses que voltou a entrar'; Descricao = 'Conta sem uso há 90 dias ou mais, como a de um ex-funcionário'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 54; Grupo = 'Contas e domínio'; Titulo = 'Roubo de senhas de contas de serviço (Kerberoasting)'; Descricao = 'Uma conta pedindo tíquetes fracos de 5 ou mais serviços em 10 minutos, para quebrar as senhas depois'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Critico' }
    @{ Id = 55; Grupo = 'Contas e domínio'; Titulo = 'Cópia das senhas do domínio (DCSync)'; Descricao = 'Alguém que não é controlador de domínio pedindo uma cópia do Active Directory, com as senhas'; Acao = 'Avisa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 56; Grupo = 'Contas e domínio'; Titulo = 'Política de grupo (GPO) alterada'; Descricao = 'Política criada, alterada ou apagada. Invasores usam a GPO para espalhar vírus no domínio inteiro'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 57; Grupo = 'Comportamento da máquina'; Titulo = 'Programa novo falando com a internet'; Descricao = 'Programa sem assinatura, ou em pasta de usuário, que nunca tinha usado a internet aqui. Precisa de 14 dias de aprendizado'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 58; Grupo = 'Comportamento da máquina'; Titulo = 'Programa chamando o mesmo endereço em intervalos regulares'; Descricao = 'Jeito de um vírus pedir ordens ao dono: 12 ou mais chamadas em 1 hora, sempre com o mesmo intervalo'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 59; Grupo = 'Winthor e Oracle'; Titulo = 'Programa do Winthor trocado ou novo'; Descricao = 'Executável da pasta do Winthor que mudou ou apareceu fora do horário de atualização que você informar'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 60; Grupo = 'Winthor e Oracle'; Titulo = 'Ataque ao banco Oracle'; Descricao = 'Muitas senhas erradas ou conexões em sequência, e SYS ou SYSTEM usados de uma máquina ou por um usuário novo'; Acao = 'Bloqueia a máquina que nunca usou o banco; as conhecidas, só avisa'; Padrao = 'Ativado'; Gravidade = 'Critico' }
    @{ Id = 61; Grupo = 'Winthor e Oracle'; Titulo = 'Cópia do banco fora do costume'; Descricao = 'exp ou expdp rodando numa hora em que não costuma, ou arquivo .dmp aberto pela rede'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Critico' }
    @{ Id = 62; Grupo = 'Winthor e Oracle'; Titulo = 'Oracle abrindo o prompt'; Descricao = 'O banco executando cmd ou PowerShell: sinal de invasão por ele. Só no servidor Oracle em Windows'; Acao = 'Avisa; pausa o programa se tiver certeza'; Padrao = 'Observar'; Gravidade = 'Critico' }
    @{ Id = 63; Grupo = 'Compartilhamentos e impressoras'; Titulo = 'Usuário apagando, movendo ou copiando muitos arquivos'; Descricao = '100 arquivos apagados ou movidos, ou 60 abertos pela mesma pessoa, em 2 minutos, numa pasta compartilhada'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 64; Grupo = 'Compartilhamentos e impressoras'; Titulo = 'Compartilhamento novo ou aberto para Todos'; Descricao = 'Pasta compartilhada criada, ou que passou a aceitar gravação de qualquer pessoa'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 65; Grupo = 'Compartilhamentos e impressoras'; Titulo = 'Impressão usada para invadir'; Descricao = 'Driver de impressora novo, ou o serviço de impressão abrindo programa (PrintNightmare)'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 66; Grupo = 'Usuários, coletores e rede'; Titulo = 'Programa rodando de pendrive ou da pasta temporária'; Descricao = 'Programa sem assinatura aberto de pendrive, do disco do computador de quem acessa (Área de Trabalho Remota) ou da pasta Temp do usuário'; Acao = 'Pausa o programa; instalador e rotina do Winthor, só avisa'; Padrao = 'Ativado'; Gravidade = 'Alerta' }
    @{ Id = 67; Grupo = 'Usuários, coletores e rede'; Titulo = 'Máquina nova na rede entrando no servidor'; Descricao = 'Computador, coletor ou notebook que nunca tinha entrado aqui. Precisa de 14 dias de aprendizado'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 68; Grupo = 'Usuários, coletores e rede'; Titulo = 'Conta de coletor ou de serviço na Área de Trabalho Remota'; Descricao = 'Conta feita para serviço ou coletor abrindo uma sessão de um lugar novo'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
    @{ Id = 69; Grupo = 'Usuários, coletores e rede'; Titulo = 'Protocolo antigo em uso (NTLMv1 ou SMBv1)'; Descricao = 'Equipamento que entra de um jeito fácil de atacar. Mostra qual é, para você trocar ou atualizar'; Acao = 'Avisa'; Padrao = 'Observar'; Gravidade = 'Alerta' }
)
$script:MDRegraPorId = @{}
foreach ($r in $script:MDRegras) { $script:MDRegraPorId[[int]$r.Id] = $r }
$script:MDEstagioNivel = @{ 'Desligado' = 0; 'Observar' = 1; 'Ativado' = 2 }

function Get-MDRuleStage {
    # Estágio da regra nesta máquina. Política antiga (sem Regras) ou valor estranho = padrão do catálogo.
    param([Parameter(Mandatory)][int]$Id, [object]$Policy)
    $r = $script:MDRegraPorId[$Id]
    if ($null -eq $r) { return 'Desligado' }
    if ($Policy -and $Policy.PSObject.Properties['Regras'] -and $Policy.Regras -and $Policy.Regras.PSObject.Properties['Estagios'] -and $Policy.Regras.Estagios) {
        $p = $Policy.Regras.Estagios.PSObject.Properties["$Id"]
        if ($p -and $script:MDEstagioNivel.ContainsKey([string]$p.Value)) { return [string]$p.Value }
    }
    return [string]$r.Padrao
}

function Get-MDRule {
    <#
    .SYNOPSIS
        Lista as regras com o estágio nesta máquina, o que cada uma faz agora e quantas vezes disparou em 30 dias.
    #>
    [CmdletBinding()]
    param([object]$Policy, [switch]$SemContagem)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $cont = @{}
    if (-not $SemContagem) { try { $cont = Get-MDRuleCount } catch { Write-MDLog "Regras: contagem indisponível: $($_.Exception.Message)" } }
    $rw = $true; $mi = $true; $li = $true
    if ($Policy.PSObject.Properties['Ransomware']) { $rw = [bool]$Policy.Ransomware.Ativo }
    if ($Policy.PSObject.Properties['Mineracao']) { $mi = [bool]$Policy.Mineracao.Ativo }
    if ($Policy.PSObject.Properties['ListasAmeacas']) { $li = [bool]$Policy.ListasAmeacas.Ativo }
    $pausado = Test-MDPaused $Policy
    $semCentral = Get-MDCentralNote
    $semDefender = @(Get-Service -Name WinDefend -ErrorAction SilentlyContinue | Where-Object { [string]$_.Status -eq 'Running' }).Count -eq 0
    $semDominio = -not (Test-MDDomainController)
    $faltaDias = Get-MDLearningLeft
    $notaAmb = @{}
    try { $notaAmb = Get-MDEnvironmentNote -Policy $Policy } catch { Write-MDLog "Regras 59 a 69: notas indisponíveis: $($_.Exception.Message)" }
    foreach ($r in $script:MDRegras) {
        $id = [int]$r.Id
        $est = Get-MDRuleStage -Id $id -Policy $Policy
        $nota = ''
        if (($id -in 24, 25, 26) -and -not $rw) { $nota = 'Sem efeito: a vigia de ransomware está desligada na aba Proteção.' }
        elseif ($id -eq 27 -and -not $mi) { $nota = 'Sem efeito: a vigia de mineração está desligada na aba Proteção.' }
        elseif ($id -eq 22 -and -not $li) { $nota = 'Sem efeito: as listas estão desligadas na aba Bloqueio.' }
        elseif ($id -in 40, 41, 42 -and $semCentral) { $nota = $semCentral }
        elseif ($pausado -and ($id -in 1, 2, 3, 4, 5, 20, 21, 22, 23, 38, 40, 41)) { $nota = 'Bloqueios parados na aba Bloqueio: por enquanto só avisa.' }
        elseif ($id -in 54, 55, 56 -and $semDominio) { $nota = 'Só vale em controlador de domínio.' }
        elseif ($id -eq 52 -and $faltaDias[0] -gt 0) { $nota = "Ainda aprendendo o normal desta máquina: começa a valer em $($faltaDias[0]) dia(s)." }
        elseif ($id -eq 57 -and $faltaDias[1] -gt 0) { $nota = "Ainda aprendendo quais programas usam a internet aqui: começa a valer em $($faltaDias[1]) dia(s)." }
        elseif ($id -eq 48 -and $semDefender) { $nota = 'Sem efeito: o Defender não está rodando nesta máquina.' }
        elseif ($notaAmb.ContainsKey($id)) { $nota = [string]$notaAmb[$id] }
        $n = 0
        if ($cont.ContainsKey($id)) { $n = [int]$cont[$id] }
        [pscustomobject]@{ Id = $id; Grupo = $r.Grupo; Titulo = $r.Titulo; Descricao = $r.Descricao; Acao = $r.Acao; Padrao = $r.Padrao; Estagio = $est; Nota = $nota; Em30Dias = $n }
    }
}

function Test-MDRuleLowering {
    # Verdadeiro se o pedido diminui a proteção (e por isso precisa da senha): estágio mais baixo ou máquina essencial nova.
    param([hashtable]$Estagios = @{}, [string[]]$Essenciais, [object]$Policy)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    foreach ($k in $Estagios.Keys) {
        $atual = Get-MDRuleStage -Id ([int]$k) -Policy $Policy
        if ($script:MDEstagioNivel[[string]$Estagios[$k]] -lt $script:MDEstagioNivel[$atual]) { return $true }
    }
    if ($null -ne $Essenciais) {
        $ja = @(Get-MDEssentialManual $Policy)
        foreach ($e in $Essenciais) { if ($e -and $ja -notcontains $e) { return $true } }
    }
    return $false
}

function Get-MDEssentialManual([object]$Policy) {
    if ($Policy -and $Policy.PSObject.Properties['Regras'] -and $Policy.Regras -and $Policy.Regras.PSObject.Properties['Essenciais']) { return @($Policy.Regras.Essenciais | Where-Object { $_ }) }
    return @()
}

function Set-MDRule {
    <#
    .SYNOPSIS
        Muda o estágio de uma ou mais regras e a lista de máquinas essenciais. A Sentinela relê em até 30 segundos.
    .EXAMPLE
        Set-MDRule -Estagios @{ 12 = 'Ativado'; 7 = 'Observar' } -Confirm:$false
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([hashtable]$Estagios = @{}, [string[]]$Essenciais, [string]$Usuario)
    $mudaEss = $PSBoundParameters.ContainsKey('Essenciais')
    foreach ($k in $Estagios.Keys) {
        if (-not $script:MDRegraPorId.ContainsKey([int]$k)) { throw "Regra desconhecida: $k." }
        if (-not $script:MDEstagioNivel.ContainsKey([string]$Estagios[$k])) { throw "Estágio inválido na regra ${k}: '$($Estagios[$k])'. Use Ativado, Observar ou Desligado." }
    }
    $listaEss = @()
    if ($mudaEss) {
        $listaEss = @($Essenciais | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ } | Select-Object -Unique)
        foreach ($e in $listaEss) {
            if (-not (Test-MDIpSpec $e)) { throw "Máquina essencial inválida: '$e'. Use um IP ou uma rede (ex.: 192.168.0.10)." }
            if ($e -match '/(\d+)$' -and [int]$Matches[1] -lt 16) { throw "A rede '$e' é grande demais para a lista de máquinas essenciais: assim quase ninguém seria bloqueado." }
        }
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Alterar as regras de detecção')) { return }
    $pol = Import-MDPolicy
    $novo = @{}
    foreach ($p in $pol.Regras.Estagios.PSObject.Properties) { $novo[$p.Name] = [string]$p.Value }
    $mudancas = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($Estagios.Keys | Sort-Object { [int]$_ })) {
        $antes = Get-MDRuleStage -Id ([int]$k) -Policy $pol
        $depois = [string]$Estagios[$k]
        if ($antes -eq $depois) { continue }
        $novo["$k"] = $depois
        $mudancas.Add([pscustomobject]@{ Id = [int]$k; Antes = $antes; Depois = $depois })
    }
    $o = New-Object PSObject
    foreach ($k in @($novo.Keys | Sort-Object { [int]$_ })) { $o | Add-Member -NotePropertyName $k -NotePropertyValue $novo[$k] }
    $pol.Regras.Estagios = $o
    $antesEss = @(Get-MDEssentialManual $pol)
    if ($mudaEss) { $pol.Regras.Essenciais = $listaEss }
    $essMudou = $mudaEss -and ((@($antesEss | Sort-Object) -join ',') -ne (@($listaEss | Sort-Object) -join ','))
    if ($mudancas.Count -eq 0 -and -not $essMudou) { return $mudancas.ToArray() }
    Save-MDPolicyObject -Policy $pol | Out-Null
    foreach ($m in $mudancas) {
        $t = $script:MDRegraPorId[$m.Id].Titulo
        Write-MDRegistro -Tipo 'Configuração' -Gravidade 'Info' -Regra $m.Id -Acao 'Configuração' -Usuario $Usuario -Mensagem "Regra $($m.Id) ($t) mudou de $($m.Antes) para $($m.Depois)."
        Write-MDLog "Regra $($m.Id) ($t): $($m.Antes) -> $($m.Depois)."
    }
    if ($essMudou) {
        $txt = 'nenhuma'
        if ($listaEss.Count -gt 0) { $txt = $listaEss -join ', ' }
        Write-MDRegistro -Tipo 'Configuração' -Gravidade 'Info' -Acao 'Configuração' -Usuario $Usuario -Mensagem "Máquinas essenciais marcadas à mão: $txt."
    }
    # Regra 22: as listas pequenas são regras de firewall. Fora de "Ativado" elas saem; de volta a "Ativado", são refeitas.
    $m22 = @($mudancas | Where-Object { $_.Id -eq 22 })
    if ($m22.Count -gt 0 -and ($m22[0].Antes -eq 'Ativado' -or $m22[0].Depois -eq 'Ativado')) {
        $est = Get-MDThreatListState
        $modo = 'Tentativa'
        if ($m22[0].Depois -eq 'Ativado') { $modo = 'Firewall' }
        else { foreach ($a in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ListaAmeaca' })) { Undo-MDAction -Id $a.Id -Confirm:$false } }
        foreach ($k in @($est.Keys)) {
            $est[$k] | Add-Member -NotePropertyName Modo -NotePropertyValue $modo -Force
            $est[$k] | Add-Member -NotePropertyName Liberada -NotePropertyValue 'refazer' -Force
        }
        Save-MDThreatListState -Estado $est
        if ($modo -eq 'Firewall') { Start-MDTask 'Protecao forca bruta' }
    }
    return $mudancas.ToArray()
}

# ---------------------------------------------------------------------------
# 12) Registro de tudo (tela "Logs"): um arquivo por dia em ProgramData\MaisDetect\registros, uma linha JSON por ocorrência.
# Guarda 90 dias, com teto de espaço. Só administradores e o próprio Mais Detect abrem a pasta.
# ---------------------------------------------------------------------------

$script:MDRegistroDias = 90
$script:MDRegistroMaxDia = 20MB
$script:MDRegistroMaxTotal = 200MB
$script:MDRegistroPasta = ''
$script:MDRegistroLimpezaEm = [datetime]::MinValue
$script:MDContagemCache = @{}

$script:MDTiposRegistro = @{ ForcaBruta = 'Força bruta'; Mineracao = 'Mineração'; Autoprotecao = 'Autoproteção'; ListaAmeaca = 'Listas'; PortaExposta = 'Porta aberta' }
function Get-MDRegistroTipo([string]$Tipo) { if ($script:MDTiposRegistro.ContainsKey($Tipo)) { return $script:MDTiposRegistro[$Tipo] }; return $Tipo }
$script:MDTitulosAcao = @{ BloqueioIP = 'Bloqueio de IP'; BloqueioPorta = 'Bloqueio de porta'; Reforco = 'Correção'; TarefaAgendada = 'Tarefa agendada'; ListaAmeaca = 'Lista de atacantes'; Canario = 'Arquivos-isca'
    ProcessoSuspenso = 'Programa pausado'; Quarentena = 'Programa removido'; IsolamentoRansomware = 'Isolamento da rede'; IsolamentoSoc = 'Máquina isolada pelo SOC'; BloqueioMineracao = 'Bloqueio de mineração'; ItemInicializacao = 'Item de inicialização retirado' }
function Get-MDActionTitle([string]$Tipo) { if ($script:MDTitulosAcao.ContainsKey($Tipo)) { return $script:MDTitulosAcao[$Tipo] }; return $Tipo }

function Get-MDRegistroFolder {
    $p = Join-Path (Get-MDDataPath) 'registros'
    if ($script:MDRegistroPasta -ne $p) {
        if (-not [IO.Directory]::Exists($p)) { [void][IO.Directory]::CreateDirectory($p); Protect-MDFolder $p -SoAdmin }
        $script:MDRegistroPasta = $p
    }
    return $p
}

function Hide-MDSecret([string]$Texto) {
    # Tira senhas que aparecem em linhas de comando antes de guardar ou enviar.
    if (-not $Texto) { return '' }
    $t = $Texto
    $t = [regex]::Replace($t, '(?i)(\bnet1?(?:\.exe)?"?\s+user\s+(?:"[^"]+"|[^\s/]+)\s+)(?!/)("[^"]+"|[^\s/"'']+)', '$1***')
    $t = [regex]::Replace($t, '(?i)(\bnet1?(?:\.exe)?"?\s+use\s+(?:[a-z*]:?\s+)?\\\\\S+\s+)(?!/)("[^"]+"|[^\s/"'']+)', '$1***')
    $t = [regex]::Replace($t, '(?i)((?:[-/]{1,2}|\b)(?:password|passwd|pass|senha|pwd|pw|secret|token|apikey|api_key|chave)(?:\s*[=:]\s*|\s+)["'']?)(?!\*\*\*)([^\s"'';,]{3,})', { param($m)
            # "senha errada", "senhas do Windows": texto comum com espaço não é segredo; só vale com = ou : ou depois de um traço/barra.
            if ($m.Groups[1].Value -match '[=:]\s*["'']?$' -or $m.Groups[1].Value -match '^[-/]') { return $m.Groups[1].Value + '***' }
            return $m.Value })
    $t = [regex]::Replace($t, '(?-i)(\s-p\s+)(?!\d{1,5}(\s|$))("[^"]+"|[^\s"'']+)', '$1***')
    # Oracle: exp usuario/senha@banco, sqlplus system/senha
    if ($t -match '(?i)\b(sqlplusw?|sqlcl|sqlldr|expdp|impdp|exp|imp|rman)(\.exe)?\b') { $t = [regex]::Replace($t, '(?i)(^|[\s"''=])([a-z][\w$#]{0,29})/("[^"]+"|[^\s@"''/\\]+)(?=@|\s|"|''|$)', '$1$2/***') }
    $t = [regex]::Replace($t, '(?i)((?:-hashes|/ntlm:|/rc4:|/aes256:|/aes128:)\s*)\S+', '$1***')
    $t = [regex]::Replace($t, '(?i)(://[^/\s:@]+:)[^@\s/]+@', '$1***@')
    $t = [regex]::Replace($t, '(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]+"|''[^'']+''|[^\s-]\S*)', '$1***')
    return $t
}

function Write-MDRegistro {
    <#
    .SYNOPSIS
        Grava uma ocorrência na tela Logs. Nunca lança erro: registro com problema não pode parar a proteção.
        Acao: o que foi feito (ex.: 'Bloqueou', 'Avisou', 'Pausou o programa', 'Aguarda decisão').
    #>
    param([Parameter(Mandatory)][string]$Tipo, [string]$Gravidade = 'Info', [int]$Regra = 0, [string]$Acao = '', [Parameter(Mandatory)][string]$Mensagem,
        [string]$Origem = '', [string]$Usuario = '', [string]$Referencia = '', [string]$Quando = '', [string]$Id = '', [string]$Alvo = '')
    try {
        $agora = Get-Date
        $o = New-Object System.Collections.Specialized.OrderedDictionary
        if (-not $Id) { $Id = New-MDId }
        if (-not $Quando) { $Quando = $agora.ToString('o') }
        $o.Add('Id', $Id); $o.Add('Quando', $Quando); $o.Add('Regra', $Regra); $o.Add('Tipo', $Tipo); $o.Add('Gravidade', $Gravidade); $o.Add('Acao', $Acao)
        $txt = Hide-MDSecret $Mensagem
        if ($txt.Length -gt 1500) { $txt = $txt.Substring(0, 1500) + '...' }
        $o.Add('Mensagem', $txt); $o.Add('Origem', $Origem); $o.Add('Usuario', $Usuario); $o.Add('Referencia', $Referencia)
        if ($Alvo) { $o.Add('Alvo', $Alvo) }   # no fim: a contagem por regra espera Regra e Tipo juntos
        $linha = (ConvertTo-MDJson -InputObject $o -Depth 2 -Compress) + "`r`n"
        $arq = Join-Path (Get-MDRegistroFolder) ($agora.ToString('yyyy-MM-dd') + '.jsonl')
        $fi = New-Object IO.FileInfo($arq)
        # Dia fora do comum (ataque enorme): acima do teto só entra o que é crítico.
        if ($fi.Exists -and $fi.Length -gt $script:MDRegistroMaxDia -and $Gravidade -ne 'Critico') { return }
        $bytes = [Text.Encoding]::UTF8.GetBytes($linha)
        for ($i = 0; $i -lt 40; $i++) {
            $fs = $null
            try {
                $fs = New-Object IO.FileStream($arq, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
                $fs.Write($bytes, 0, $bytes.Length)
                break
            } catch [IO.IOException] { if ($i -ge 39) { throw }; Start-Sleep -Milliseconds 50 } finally { if ($fs) { $fs.Dispose() } }
        }
        if (($agora - $script:MDRegistroLimpezaEm).TotalHours -ge 6) { $script:MDRegistroLimpezaEm = $agora; Clear-MDRegistro }
    } catch { try { Write-MDLog "Logs: não gravei uma ocorrência: $($_.Exception.Message)" } catch { } }
}

function Clear-MDRegistro {
    # Apaga o que passou de 90 dias e, se ainda passar do teto de espaço, os dias mais antigos.
    $pasta = Get-MDRegistroFolder
    $corte = (Get-Date).Date.AddDays(-$script:MDRegistroDias).ToString('yyyy-MM-dd')
    $arqs = @(Get-ChildItem -LiteralPath $pasta -Filter '*.jsonl' -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -match '^\d{4}-\d\d-\d\d$' } | Sort-Object BaseName -Descending)
    $soma = [long]0
    foreach ($a in $arqs) {
        $soma += $a.Length
        if ($a.BaseName -lt $corte -or ($soma -gt $script:MDRegistroMaxTotal -and $a.BaseName -ne (Get-Date).ToString('yyyy-MM-dd'))) { Remove-Item -LiteralPath $a.FullName -Force -ErrorAction SilentlyContinue }
    }
}

function Read-MDRegistroLines([string]$Arquivo) {
    # Lê mesmo com outro processo gravando.
    $l = New-Object System.Collections.Generic.List[string]
    $fs = New-Object IO.FileStream($Arquivo, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
        while ($null -ne ($x = $sr.ReadLine())) { if ($x.Length -gt 2 -and $x[0] -eq '{' -and $x[$x.Length - 1] -eq '}') { $l.Add($x) } }
    } finally { $fs.Dispose() }
    return , $l
}

function Get-MDRuleCount {
    # Quantas vezes cada regra disparou nos últimos 30 dias (mudança de configuração e teste não contam). Dia fechado fica na memória.
    param([int]$Dias = 30)
    $tot = @{}
    $corte = (Get-Date).Date.AddDays(-$Dias + 1).ToString('yyyy-MM-dd')
    foreach ($a in @(Get-ChildItem -LiteralPath (Get-MDRegistroFolder) -Filter '*.jsonl' -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -ge $corte })) {
        $chave = "$($a.FullName)|$($a.Length)"
        if (-not $script:MDContagemCache.ContainsKey($chave)) {
            $c = @{}
            foreach ($l in (Read-MDRegistroLines $a.FullName)) {
                $m = [regex]::Match($l, '"Regra":([1-9]\d*),"Tipo":"([^"]*)"')
                if ($m.Success -and $m.Groups[2].Value -ne 'Configuração' -and $m.Groups[2].Value -ne 'Teste') { $k = [int]$m.Groups[1].Value; $c[$k] = 1 + [int]$c[$k] }
            }
            foreach ($v in @($script:MDContagemCache.Keys)) { if ($v.StartsWith("$($a.FullName)|")) { $script:MDContagemCache.Remove($v) } }
            $script:MDContagemCache[$chave] = $c
        }
        foreach ($k in $script:MDContagemCache[$chave].Keys) { $tot[$k] = [int]$tot[$k] + $script:MDContagemCache[$chave][$k] }
    }
    return $tot
}

function Get-MDRegistro {
    <#
    .SYNOPSIS
        Ocorrências da tela Logs, da mais nova para a mais antiga, com filtros. Devolve Itens, Total e Cortado (passou de -Maximo).
    #>
    [CmdletBinding()]
    param([string]$De, [string]$Ate, [string]$Tipo, [string]$Gravidade, [int]$Regra = 0, [string]$Texto, [int]$Pular = 0, [int]$Quantos = 200, [int]$Maximo = 20000)
    $ci = [Globalization.CultureInfo]::InvariantCulture
    $dDe = (Get-Date).Date.AddDays(-6); $dAte = (Get-Date).Date
    if ($De) { $dDe = [datetime]::ParseExact($De, 'yyyy-MM-dd', $ci) }
    if ($Ate) { $dAte = [datetime]::ParseExact($Ate, 'yyyy-MM-dd', $ci) }
    $itens = New-Object System.Collections.Generic.List[object]
    $total = 0
    $cortado = $false
    $arqs = @(Get-ChildItem -LiteralPath (Get-MDRegistroFolder) -Filter '*.jsonl' -ErrorAction SilentlyContinue |
        Where-Object { $_.BaseName -match '^\d{4}-\d\d-\d\d$' -and $_.BaseName -ge $dDe.ToString('yyyy-MM-dd') -and $_.BaseName -le $dAte.ToString('yyyy-MM-dd') } | Sort-Object BaseName -Descending)
    foreach ($a in $arqs) {
        if ($cortado) { break }
        $linhas = Read-MDRegistroLines $a.FullName
        for ($i = $linhas.Count - 1; $i -ge 0; $i--) {
            $l = $linhas[$i]
            # Filtros baratos no texto da linha; o JSON só é aberto no que vai para a tela.
            if ($Gravidade -and $l.IndexOf(('"Gravidade":"' + $Gravidade + '"'), [StringComparison]::Ordinal) -lt 0) { continue }
            if ($Tipo -and $l.IndexOf(('"Tipo":"' + $Tipo + '"'), [StringComparison]::Ordinal) -lt 0) { continue }
            if ($Regra -gt 0 -and $l.IndexOf(('"Regra":' + $Regra + ','), [StringComparison]::Ordinal) -lt 0) { continue }
            if ($Texto) {
                $busca = $Texto.Replace('\', '\\').Replace('"', '\"')
                if ($l.IndexOf($busca, [StringComparison]::CurrentCultureIgnoreCase) -lt 0) { continue }
            }
            $total++
            if ($total -gt $Pular -and $itens.Count -lt $Quantos) {
                $o = $null
                try { $o = $l | ConvertFrom-Json } catch { $total--; continue }
                # O PowerShell 7 transforma a data em objeto; a tela espera texto.
                if ($o.Quando -is [datetime]) { $o.Quando = $o.Quando.ToString('o') }
                $itens.Add($o)
            }
            if ($total -ge $Maximo) { $cortado = $true; break }
        }
    }
    $arr = $itens.ToArray()
    return [pscustomobject]@{ Itens = $arr; Total = $total; Cortado = $cortado; Dias = $script:MDRegistroDias }
}

# ---------------------------------------------------------------------------
# 13) Máquinas essenciais: nunca são bloqueadas sozinhas. Ataque vindo delas vira aviso crítico com o botão "Bloquear agora".
# ---------------------------------------------------------------------------

$script:MDEssCache = $null
$script:MDEssEm = [datetime]::MinValue

function Get-MDEssentialMachine {
    <#
    .SYNOPSIS
        Máquinas essenciais desta rede: controlador de domínio, DNS, roteador e Central (achados sozinhos) e as marcadas à mão.
    #>
    [CmdletBinding()]
    param([object]$Policy, [switch]$Atualizar)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    if ($Atualizar -or $null -eq $script:MDEssCache -or ((Get-Date) - $script:MDEssEm).TotalMinutes -ge 15) {
        $l = New-Object System.Collections.Generic.List[object]
        try {
            foreach ($placa in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                if ([string]$placa.OperationalStatus -ne 'Up') { continue }
                $ipp = $placa.GetIPProperties()
                foreach ($g in $ipp.GatewayAddresses) { $ip = ConvertTo-MDCleanIp ([string]$g.Address); if ($ip) { $l.Add([pscustomobject]@{ Ip = $ip; Motivo = 'roteador da rede'; Manual = $false }) } }
                foreach ($d in $ipp.DnsAddresses) { $ip = ConvertTo-MDCleanIp ([string]$d); if ($ip -and -not $d.IsIPv6SiteLocal) { $l.Add([pscustomobject]@{ Ip = $ip; Motivo = 'servidor DNS'; Manual = $false }) } }
            }
        } catch { }
        $dominio = ''
        try { $dominio = [string][System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName } catch { }
        $nomes = @()
        if ($dominio) { $nomes += , @($dominio, 'controlador de domínio') }
        $arqC = Join-Path (Get-MDDataPath) 'central-envio.json'
        if (Test-Path -LiteralPath $arqC) { try { $u = [Uri][string]([IO.File]::ReadAllText($arqC) | ConvertFrom-Json).Url; if ($u.Host) { $nomes += , @($u.Host, 'Mais Detect Central') } } catch { } }
        foreach ($n in $nomes) {
            try {
                $t = [System.Net.Dns]::BeginGetHostAddresses($n[0], $null, $null)   # nome que não responde não pode prender a Sentinela
                if ($t.AsyncWaitHandle.WaitOne(4000)) { foreach ($e in [System.Net.Dns]::EndGetHostAddresses($t)) { $ip = ConvertTo-MDCleanIp ([string]$e); if ($ip) { $l.Add([pscustomobject]@{ Ip = $ip; Motivo = $n[1]; Manual = $false }) } } }
            } catch { }
        }
        $vistos = @{}
        $script:MDEssCache = @($l | Where-Object { $k = $_.Ip; if ($vistos.ContainsKey($k)) { $false } else { $vistos[$k] = $true; $true } })
        $script:MDEssEm = Get-Date
    }
    $saida = @($script:MDEssCache)
    foreach ($e in @(Get-MDEssentialManual $Policy)) { $saida += [pscustomobject]@{ Ip = [string]$e; Motivo = 'marcada por você como essencial'; Manual = $true } }
    return $saida
}

function Test-MDEssential {
    # '' = máquina comum. Senão, por que ela não pode ser bloqueada sozinha.
    param([string]$Ip, [object]$Policy, [hashtable]$Estado)
    if ($Estado -and @($Estado.Locais) -contains $Ip) { return 'esta própria máquina' }
    foreach ($e in @(Get-MDEssentialMachine -Policy $Policy)) { if (Test-MDIpInRange -IpAddress $Ip -Range $e.Ip) { return [string]$e.Motivo } }
    # Muita gente entra a partir dela (Terminal Server, por exemplo): bloquear tiraria todos do ar.
    if ($Estado -and $Estado.PorMaquina.ContainsKey($Ip) -and $Estado.PorMaquina[$Ip].Count -ge 10) { return "usada por $($Estado.PorMaquina[$Ip].Count) usuários diferentes" }
    return ''
}

# ---------------------------------------------------------------------------
# 14) Máquina interna que começa a atacar (regras 1 a 5)
# ---------------------------------------------------------------------------

# Erros que não são senha errada: senha vencida, horário, sem permissão, relógio, controlador fora do ar.
$script:MDFalhaNeutra = @('0xc0000071', '0xc0000224', '0xc000006f', '0xc0000070', '0xc0000193', '0xc000005e', '0xc0000133', '0xc000015b', '0xc0000192', '0xc0000413')

function ConvertTo-MDAccountKey([string]$Usuario) {
    # DOMINIO\joao, joao@empresa.local e JOAO são a mesma conta.
    $u = ([string]$Usuario).Trim().ToLower()
    if (-not $u -or $u -eq '-') { return '' }
    $b = $u.LastIndexOf('\')
    if ($b -ge 0) { $u = $u.Substring($b + 1) }
    $a = $u.IndexOf('@')
    if ($a -gt 0) { $u = $u.Substring(0, $a) }
    return $u
}

function New-MDRuleState {
    # Memória das regras 1 a 19 na Sentinela.
    $s = @{
        Falhas = @{}; Avisos = @{}; Comportamentos = @{}; Logons = @{}; PorMaquina = @{}; HistoricoPronto = $false; HistoricoMudou = $false; Leitura = $null; LeituraEm = [datetime]::MinValue
        Execucoes = @(); Portas = @{}; ProxVarredura = [datetime]::MinValue; Antivirus = @{}; PortProxy = $null; Firewall = $null; LsassPid = 0; Locais = @(); SemIp = $null
        Erros = (New-Object System.Collections.Generic.List[object]); Expostas = @{}; Agentes = $null; ProxChaves = [datetime]::MinValue; Central = $null; AvisosMarca = ''
        FotoContas = $null; Tickets = @{}; ProxGpo = [datetime]::MinValue; GpoEspera = @{}; Soc = $null
        ProxWinthor = [datetime]::MinValue; Winthor = $null; Oracle = $null; Compart = $null; Maquinas = $null; ShareCmd = $null; ProxSmb1 = [datetime]::MinValue
        ProxWmi = [datetime]::MinValue; TelaLogin = @{}; ExclusaoCmd = $null; LogParado = 0
    }
    # Silêncios longos (1 aviso por dia) valem mesmo quando a Sentinela reinicia.
    $arqA = Join-Path (Get-MDRegistroFolder) 'avisos-dados.txt'
    if (Test-Path -LiteralPath $arqA) { try { foreach ($l in [IO.File]::ReadAllLines($arqA)) { $i = $l.IndexOf('|'); if ($i -gt 0) { $q = New-Object datetime ([long]$l.Substring(0, $i)); if ($q -gt (Get-Date)) { $s.Avisos[$l.Substring($i + 1)] = $q } } } } catch { } }
    $s.Central = New-MDCentralState
    $s.Soc = New-MDSocState
    try {
        foreach ($p in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) { foreach ($u in $p.GetIPProperties().UnicastAddresses) { $s.Locais += ([string]$u.Address).Split('%')[0] } }
    } catch { }
    try { $x = @(Get-Process -Name lsass -ErrorAction Stop)[0]; $s.LsassPid = [int]$x.Id } catch { }
    $arq = Join-Path (Get-MDRegistroFolder) 'contas-vistas.json'
    if (Test-Path -LiteralPath $arq) {
        try {
            $j = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
            foreach ($i in @($j.Contas)) { if ($i) { Add-MDKnownLogon -Estado $s -Ip ([string]$i.Ip) -Usuario ([string]$i.Usuario) -Quando ([datetime]::Parse((ConvertTo-MDIsoText $i.Em), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)) } }
        } catch { Write-MDLog "Regras: histórico de contas ilegível, começando outro: $($_.Exception.Message)" }
    }
    $s.HistoricoMudou = $false
    $s.SemIp = New-MDNoIpState
    return $s
}

function Add-MDKnownLogon {
    # Essa máquina já entrou aqui com essa conta (senha certa).
    param([hashtable]$Estado, [string]$Ip, [string]$Usuario, [datetime]$Quando = (Get-Date))
    $ipL = ConvertTo-MDCleanIp $Ip
    $u = ConvertTo-MDAccountKey $Usuario
    if (-not $ipL -or -not $u -or $u.EndsWith('$') -or $u -eq 'anonymous logon') { return }
    $k = "$ipL|$u"
    if (-not $Estado.Logons.ContainsKey($k) -or $Quando -gt $Estado.Logons[$k]) { $Estado.Logons[$k] = $Quando; $Estado.HistoricoMudou = $true }
    if (-not $Estado.PorMaquina.ContainsKey($ipL)) { $Estado.PorMaquina[$ipL] = @{} }
    $Estado.PorMaquina[$ipL][$u] = $true
}

function Save-MDKnownLogon([hashtable]$Estado) {
    if (-not $Estado.HistoricoMudou) { return }
    $corte = (Get-Date).AddDays(-60)
    $lista = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($Estado.Logons.Keys)) {
        $p = $k.Split('|')
        if ($Estado.Logons[$k] -lt $corte) {
            $Estado.Logons.Remove($k)
            if ($Estado.PorMaquina.ContainsKey($p[0])) { $Estado.PorMaquina[$p[0]].Remove($p[1]) }
            continue
        }
        $em = $Estado.Logons[$k].ToString('o')
        $lista.Add([pscustomobject]@{ Ip = $p[0]; Usuario = $p[1]; Em = $em })
    }
    $o = [pscustomobject]@{ Contas = $lista.ToArray() }
    try {
        $arq = Join-Path (Get-MDRegistroFolder) 'contas-vistas.json'
        [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject $o -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
        Move-MDFileInto "$arq.novo" $arq
        $Estado.HistoricoMudou = $false
    } catch { Write-MDLog "Regras: não gravei o histórico de contas: $($_.Exception.Message)" }
}

function Step-MDLogonHistory {
    # Quem já entrou aqui com senha certa. Lê os últimos 30 dias em paralelo na partida; depois a Sentinela acompanha ao vivo
    # (no modo reserva, relê o que chegou a cada 10 minutos).
    param([hashtable]$Estado, [bool]$AoVivo)
    if ($Estado.Leitura) {
        if (-not $Estado.Leitura.Handle.IsCompleted) { return }
        $r = Wait-MDLeitura $Estado.Leitura (Get-Date).AddSeconds(1)
        $Estado.Leitura = $null
        foreach ($g in @($r.Grupos.Clone().Values)) { Add-MDKnownLogon -Estado $Estado -Ip $g.Ip -Usuario $g.Usuario -Quando ([datetime]$g.Quando) }
        # Leitura com erro não prova que a conta nunca foi usada: a regra 3 espera.
        if (-not $r.Erro) { $Estado.HistoricoPronto = $true } else { Write-MDLog "Regras: histórico de logons incompleto: $($r.Erro)" }
        Save-MDKnownLogon $Estado
        return
    }
    if ($Estado.HistoricoPronto -and $AoVivo) { return }
    if (((Get-Date) - $Estado.LeituraEm).TotalMinutes -lt 10) { return }
    $desde = (Get-Date).AddDays(-30)
    if ($Estado.HistoricoPronto) { $desde = $Estado.LeituraEm.AddMinutes(-1) }
    $Estado.LeituraEm = Get-Date
    $comIp = "Data[@Name='IpAddress']!='-' and Data[@Name='IpAddress']!='127.0.0.1' and Data[@Name='IpAddress']!='::1'"
    $Estado.Leitura = Start-MDLeitura $script:MDLeitorEventos @{ Log = 'Security'; Desde = $desde; Prazo = (Get-Date).AddSeconds(45); Max = 100000; Pos = @(18, 5, 8)
        XPath = "*[System[(EventID=4624)]] and *[EventData[(Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10') and $comIp]]"
        XPathReserva = "*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']]"
        Campos = @('Event/System/TimeCreated/@SystemTime', "Event/EventData/Data[@Name='IpAddress']", "Event/EventData/Data[@Name='TargetUserName']", "Event/EventData/Data[@Name='LogonType']") }
}

function Test-MDInternalIp([string]$Ip, [object]$Policy) {
    return ((Test-MDAllowlisted -IpAddress $Ip -Allowlist $Policy.Allowlist) -or (Test-MDPrivateIp $Ip))
}

function Test-MDInternalFailure {
    <#
        Senha errada vinda da rede interna ou liberada. Devolve $null ou @{ Ip; Regra; Bloquear; Motivo; Contas }.
        Não bloqueia por uma pessoa que errou a senha: olha contas diferentes, contas inexistentes e insistência.
    #>
    param([hashtable]$Estado, [object]$Falha, [object]$Policy)
    $ip = [string]$Falha.Ip
    $cod = ''
    if ($Falha.PSObject.Properties['Codigo']) { $cod = ([string]$Falha.Codigo).ToLower() }
    if ($script:MDFalhaNeutra -contains $cod) { return $null }
    $u = ConvertTo-MDAccountKey $Falha.Usuario
    if ($u.EndsWith('$')) { return $null }   # conta de computador fora de sincronia com o domínio
    $inex = ($cod -eq '0xc0000064')
    if ($Falha.PSObject.Properties['Inexistente'] -and $Falha.Inexistente) { $inex = $true }
    if (-not $Estado.Falhas.ContainsKey($ip)) { $Estado.Falhas[$ip] = New-Object System.Collections.Generic.List[object] }
    $l = $Estado.Falhas[$ip]
    $quando = [datetime]$Falha.Quando
    $l.Add([pscustomobject]@{ Quando = $quando; Conta = $u; Inexistente = $inex; Fonte = [string]$Falha.Fonte })
    $ini = $quando.AddMinutes(-10)
    [void]$l.RemoveAll([Predicate[object]] { param($x) $x.Quando -lt $ini })
    if ($l.Count -gt 3000) { $l.RemoveRange(0, 1000) }

    # A mesma tentativa pode aparecer em dois registros do Windows: conta por fonte e vale a maior.
    $contas = @{}; $falsas = @{}; $porConta = @{}
    foreach ($x in $l) {
        if ($x.Conta) { $contas[$x.Conta] = $true; if ($x.Inexistente) { $falsas[$x.Conta] = $true } }
        $k = "$($x.Conta)|$($x.Fonte)"
        $porConta[$k] = 1 + [int]$porConta[$k]
    }
    $novas = @($contas.Keys | Where-Object { -not $Estado.Logons.ContainsKey("$ip|$_") })
    $exemplos = (@($contas.Keys | Sort-Object | Select-Object -First 8) -join ', ')
    $cands = New-Object System.Collections.Generic.List[object]
    if ($falsas.Count -ge 3) { $cands.Add([pscustomobject]@{ Ip = $ip; Regra = 2; Bloquear = $true; Chave = $ip; Motivo = "tentou $($falsas.Count) contas que não existem em 10 minutos ($(@($falsas.Keys | Sort-Object | Select-Object -First 8) -join ', '))" }) }
    # Computador dividido por várias pessoas conhecidas não conta: pelo menos 3 das contas precisam ser novas para essa máquina.
    if ($contas.Count -ge 5 -and ($novas.Count -ge 3 -or -not $Estado.HistoricoPronto)) { $cands.Add([pscustomobject]@{ Ip = $ip; Regra = 1; Bloquear = $true; Chave = $ip; Motivo = "errou a senha de $($contas.Count) contas diferentes em 10 minutos ($exemplos)" }) }
    $n = 0
    foreach ($k in $porConta.Keys) { if ($k.Substring(0, $k.LastIndexOf('|')) -eq $u -and $porConta[$k] -gt $n) { $n = $porConta[$k] } }
    $conhecida = $Estado.Logons.ContainsKey("$ip|$u")
    $nomeConta = "na conta '$u'"
    if (-not $u) { $conhecida = $Estado.PorMaquina.ContainsKey($ip); $nomeConta = '(o Windows não informou a conta)' }
    if ($n -ge 10) {
        if (-not $conhecida -and $Estado.HistoricoPronto) { $cands.Add([pscustomobject]@{ Ip = $ip; Regra = 3; Bloquear = $true; Chave = $ip; Motivo = "errou a senha $n vezes em 10 minutos $nomeConta, com que essa máquina nunca entrou aqui" }) }
        else { $cands.Add([pscustomobject]@{ Ip = $ip; Regra = 4; Bloquear = ($n -ge 100); Chave = "$ip|$u|$($n -ge 100)"; Motivo = "errou a senha $n vezes em 10 minutos $nomeConta. Essa máquina já entrou aqui com ela: provável senha antiga salva (serviço, celular ou unidade de rede)" }) }
    }
    # Sinal fraco, que sozinho não faz nada: conta para a regra 5.
    $fraco = 0
    if ($falsas.Count -ge 2) { $fraco = 2 } elseif ($novas.Count -ge 3 -and $Estado.HistoricoPronto) { $fraco = 1 } elseif ($n -ge 5 -and -not $conhecida -and $Estado.HistoricoPronto) { $fraco = 3 }
    if ($fraco -gt 0 -and (Get-MDRuleStage -Id $fraco -Policy $Policy) -eq 'Ativado') { Add-MDBehavior -Estado $Estado -Ip $ip -Grupo 'senhas' -Texto 'erros de senha em contas estranhas para ela' }
    foreach ($c in $cands) {
        if ((Get-MDRuleStage -Id $c.Regra -Policy $Policy) -eq 'Desligado') { continue }
        if (Test-MDSilence -Estado $Estado -Chave "$($c.Regra)|$($c.Chave)") { continue }
        return $c
    }
    return $null
}

function Test-MDSilence {
    # Verdadeiro se já avisou disso há pouco. Com -Minutos, marca o silêncio.
    param([hashtable]$Estado, [string]$Chave, [int]$Minutos = 0)
    $agora = Get-Date
    if ($Estado.Avisos.ContainsKey($Chave) -and $Estado.Avisos[$Chave] -gt $agora) { return $true }
    if ($Minutos -gt 0) { $Estado.Avisos[$Chave] = $agora.AddMinutes($Minutos) }
    return $false
}

function Save-MDSilence([hashtable]$Estado) {
    $lim = (Get-Date).AddMinutes(60)
    $l = @($Estado.Avisos.Keys | Where-Object { $Estado.Avisos[$_] -gt $lim } | Sort-Object | ForEach-Object { "$($Estado.Avisos[$_].Ticks)|$($_ -replace '[\r\n]+', ' ')" })
    $marca = "$($l.Count)|$($l -join '')".GetHashCode().ToString()
    if ($marca -eq $Estado.AvisosMarca) { return }
    try { [IO.File]::WriteAllLines((Join-Path (Get-MDRegistroFolder) 'avisos-dados.txt'), [string[]]$l); $Estado.AvisosMarca = $marca } catch { }
}

function Add-MDBehavior {
    param([hashtable]$Estado, [string]$Ip, [string]$Grupo, [string]$Texto)
    if (-not $Ip) { return }
    if (-not $Estado.Comportamentos.ContainsKey($Ip)) { $Estado.Comportamentos[$Ip] = @{} }
    $Estado.Comportamentos[$Ip][$Grupo] = @{ Quando = (Get-Date); Texto = $Texto }
}

function Test-MDTwoBehaviors {
    # Regra 5: dois comportamentos de tipos diferentes, da mesma máquina, em 30 minutos.
    # Só PsExec + WinRM, por exemplo, é um tipo (execução remota): é o que um administrador faz no dia a dia.
    param([hashtable]$Estado, [string]$Ip, [object]$Policy)
    if (-not $Ip -or -not $Estado.Comportamentos.ContainsKey($Ip)) { return $null }
    if ((Get-MDRuleStage -Id 5 -Policy $Policy) -eq 'Desligado') { return $null }
    $c = $Estado.Comportamentos[$Ip]
    $lim = (Get-Date).AddMinutes(-30)
    foreach ($g in @($c.Keys)) { if ($c[$g].Quando -lt $lim) { $c.Remove($g) } }
    if ($c.Count -lt 2) { return $null }
    if (Test-MDSilence -Estado $Estado -Chave "5|$Ip") { return $null }
    $txt = @($c.Keys | Sort-Object | ForEach-Object { $c[$_].Texto }) -join ' e '
    return [pscustomobject]@{ Ip = $Ip; Regra = 5; Bloquear = $true; Chave = $Ip; Motivo = "teve dois comportamentos estranhos em 30 minutos: $txt" }
}

function Invoke-MDInternalBlock {
    <#
        Decide e aplica o bloqueio de uma máquina interna. Só esse IP, 1 hora; se insistir em 7 dias, 24 horas.
        Essencial nunca é bloqueada sozinha (aviso crítico com botão). No máximo 3 por hora neste servidor: acima disso
        é sinal de engano ou de ataque grande, e a pessoa decide. Devolve o que foi feito.
    #>
    param([Parameter(Mandatory)][object]$Decisao, [Parameter(Mandatory)][object]$Policy, [hashtable]$Estado)
    $ip = [string]$Decisao.Ip
    $regra = [int]$Decisao.Regra
    $est = Get-MDRuleStage -Id $regra -Policy $Policy
    if ($est -eq 'Desligado') { return '' }
    $r = $script:MDRegraPorId[$regra]
    $grav = [string]$r.Gravidade
    $frase = "A máquina $ip $($Decisao.Motivo)."
    $sil = 60
    if ($regra -eq 4 -and -not $Decisao.Bloquear) { $sil = 720 }
    if ($Estado) { if (Test-MDSilence -Estado $Estado -Chave "$regra|$($Decisao.Chave)" -Minutos $sil) { return '' } }
    if (-not $Decisao.Bloquear) { Write-MDAlert -Tipo 'Regra' -Regra $regra -Gravidade $grav -Origem $ip -Acao 'Avisou' -Mensagem $frase | Out-Null; return 'Avisou' }
    if ($est -eq 'Observar') { Write-MDAlert -Tipo 'Regra' -Regra $regra -Gravidade $grav -Origem $ip -Acao 'Só observou' -Mensagem "$frase Regra em Observar: não foi bloqueada." | Out-Null; return 'Só observou' }
    if ((Test-MDPaused $Policy) -or -not [bool]$Policy.BruteForce.Automatico) { Write-MDAlert -Tipo 'Regra' -Regra $regra -Gravidade 'Critico' -Origem $ip -Acao 'Aguarda decisão' -Mensagem "$frase Os bloqueios automáticos estão parados: não foi bloqueada." | Out-Null; return 'Aguarda decisão' }
    $ess = Test-MDEssential -Ip $ip -Policy $Policy -Estado $Estado
    if ($ess) {
        $txt = "$frase Não foi bloqueada sozinha porque é essencial ($ess). Confira agora; para bloquear, use o botão Bloquear agora na tela Logs."
        $acao = 'Aguarda decisão'
        if ($ess -eq 'esta própria máquina') { $txt = "$frase É esta própria máquina: algum programa daqui está testando senhas. Confira agora."; $acao = 'Avisou' }
        Write-MDAlert -Tipo 'Regra' -Regra $regra -Gravidade 'Critico' -Origem $ip -Acao $acao -Mensagem $txt | Out-Null
        return $acao
    }
    $agora = Get-Date
    $antes = @(Get-MDAction -Status Todas | Where-Object { $_.Tipo -eq 'BloqueioIP' -and ([string]$_.Motivo).StartsWith('[auto] Máquina interna') })
    $naHora = @($antes | Where-Object { ($agora - [datetime]$_.CriadoEm).TotalMinutes -lt 60 })
    if ($naHora.Count -ge 3) {
        Write-MDAlert -Tipo 'Regra' -Regra $regra -Gravidade 'Critico' -Origem $ip -Acao 'Aguarda decisão' -Mensagem "$frase Já foram bloqueadas 3 máquinas internas na última hora, então esta espera a sua decisão: botão Bloquear agora na tela Logs." | Out-Null
        return 'Aguarda decisão'
    }
    $horas = 1
    if (@($antes | Where-Object { [string]$_.Alvo -eq $ip -and ($agora - [datetime]$_.CriadoEm).TotalDays -lt 7 }).Count -gt 0) { $horas = 24 }
    return (Block-MDInternalMachine -Ip $ip -Regra $regra -Motivo $Decisao.Motivo -Horas $horas -Policy $Policy -Estado $Estado)
}

function Block-MDInternalMachine {
    # Bloqueia agora uma máquina da rede interna, mesmo da rede liberada (automático ou pelo botão "Bloquear agora").
    param([Parameter(Mandatory)][string]$Ip, [int]$Regra = 0, [string]$Motivo, [int]$Horas = 1, [object]$Policy, [hashtable]$Estado, [switch]$Manual)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $ipL = ConvertTo-MDCleanIp $Ip
    if (-not $ipL) { throw "IP inválido: '$Ip'." }
    $pre = '[auto] Máquina interna'
    if ($Manual) { $pre = 'Máquina bloqueada pelo painel' }
    $a = Block-MDRemoteIP -Ip $ipL -Motivo "${pre}: $Motivo" -DuracaoHoras $Horas -Policy $Policy -IgnorarAllowlist -Confirm:$false
    if (-not $a) { return 'Já estava bloqueada' }
    # Sessão de arquivos já aberta continuaria valendo.
    try { @(Get-SmbSession -ErrorAction Stop) | Where-Object { (ConvertTo-MDCleanIp ([string]$_.ClientComputerName)) -eq $ipL } | Close-SmbSession -Force -ErrorAction SilentlyContinue } catch { }
    if ($Estado) { $Estado.Falhas.Remove($ipL); $Estado.Comportamentos.Remove($ipL) }
    if (-not $Manual -and $Regra -in 1, 2, 3, 5, 38) { Add-MDCentralAttack -Ip $ipL -Regra $Regra -Motivo $Motivo -AcaoId $a.Id -Policy $Policy -Horas $Horas }
    $dur = '1 hora'
    if ($Horas -ne 1) { $dur = "$Horas horas" }
    $msg = "A máquina $ipL foi bloqueada por ${dur}: $Motivo. Para liberar: aba Proteção, botão Desbloquear."
    $g = 'Critico'
    if ($Manual) { $g = 'Info' }
    Write-MDAlert -Tipo 'Regra' -Regra $Regra -Gravidade $g -Origem $ipL -Acao 'Bloqueou' -Mensagem $msg -Referencia $a.Id | Out-Null
    return 'Bloqueou'
}

# ---------------------------------------------------------------------------
# 14b) Força bruta em que o Windows não registra o IP (regra 20)
# Com RDP sobre TLS o evento 4625 costuma vir sem endereço. A origem é procurada em outros registros:
#  - FTP: o log do FileZilla Server e do FTP do IIS trazem o IP de cada senha recusada (certeza: segue as regras 1 a 5 e 21);
#  - RDP: evento 131 (conexão aberta, com IP) e as conexões TCP novas nas portas de acesso remoto.
# Só bloqueia quando as conexões do IP casam com os erros muito além do acaso. Na dúvida, avisa quem são os suspeitos.
# ---------------------------------------------------------------------------

$script:MDPortasRemotas = @(21, 22, 23, 3389, 5900)

function New-MDNoIpState {
    $ini = [datetime]::MinValue
    $s = @{ Falhas = (New-Object System.Collections.Generic.List[object]); Conexoes = @{}; Abertas = $null; ProxAmostra = $ini; ProxDecisao = $ini; Portas = $script:MDPortasRemotas; Tem131 = $false; Ftp = @{}; ProxFtp = $ini; ProxFtpBusca = $ini; FtpArquivos = @(); FtpFalhas = (New-Object System.Collections.Generic.List[datetime]) }
    $rdp = Get-MDRegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'PortNumber'
    if ($rdp.Existe -and [int]$rdp.Valor -gt 0) { $s.PortaRdp = [int]$rdp.Valor } else { $s.PortaRdp = 3389 }
    $s.Portas = @($script:MDPortasRemotas + @($s.PortaRdp) | Select-Object -Unique)
    return $s
}

function ConvertFrom-MDNoIpFailure {
    # Evento 4625 sem endereço de origem. $null se não for senha errada de verdade.
    param([string]$XmlTexto)
    $d = Read-MDEventData $XmlTexto
    if (ConvertTo-MDCleanIp ([string]$d['IpAddress'])) { return $null }
    $cod = ([string]$d['SubStatus']).ToLower()
    if (-not $cod -or $cod -eq '0x0') { $cod = ([string]$d['Status']).ToLower() }
    if ($script:MDFalhaNeutra -contains $cod) { return $null }
    $u = ConvertTo-MDAccountKey ([string]$d['TargetUserName'])
    if ($u.EndsWith('$')) { return $null }
    $quando = Get-Date
    if ($XmlTexto -match 'SystemTime=[''"]([^''"]+)[''"]') {
        try { $quando = [datetime]::Parse(($Matches[1] -replace '(\.\d{7})\d+', '$1'), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() } catch { }
    }
    $prog = [string]$d['ProcessName']
    if ($prog -eq '-') { $prog = '' }
    $grupo = 'fora'
    $tipo = [string]$d['LogonType']
    $base = ''
    if ($prog) { $base = [IO.Path]::GetFileNameWithoutExtension($prog.Split('\')[-1]).ToLower() }
    if ($tipo -eq '5') { $grupo = 'servico' } elseif ($tipo -eq '4') { $grupo = 'tarefa' }
    elseif ($base -and @('winlogon', 'lsass', 'svchost', 'services', 'logonui', 'consent') -notcontains $base) { $grupo = 'programa' }
    return [pscustomobject]@{ Quando = $quando; Conta = $u; Tipo = $tipo; Grupo = $grupo; Programa = $prog; Estacao = [string]$d['WorkstationName'] }
}

function Add-MDRemoteConnection {
    # Conexão nova numa porta de acesso remoto (evento 131 ou conexão TCP).
    param([hashtable]$SemIp, [string]$Ip, [datetime]$Quando)
    if (-not $Ip) { return }
    if (-not $SemIp.Conexoes.ContainsKey($Ip)) {
        if ($SemIp.Conexoes.Count -ge 5000) { return }
        $SemIp.Conexoes[$Ip] = New-Object System.Collections.Generic.List[datetime]
    }
    if ($SemIp.Conexoes[$Ip].Count -lt 3000) { $SemIp.Conexoes[$Ip].Add($Quando) }
}

function Get-MDNoIpSuspect {
    <#
        Cruza o horário das senhas erradas com o das conexões de cada IP. Certeza quando, com 5 conexões ou mais, 80% delas
        foram seguidas de um erro em até 3 s e isso não se explica por acaso (chance menor que 1 em 10 mil), ou quando o IP
        abriu 30 conexões ou mais e pelo menos metade do total de erros. Conexão antiga e parada (uma sessão de trabalho) não conta.
    #>
    param([datetime[]]$Falhas, [hashtable]$Conexoes, [int]$JanelaSegundos = 600, [int]$Atraso = 3)
    $f = @($Falhas | Sort-Object)
    if ($f.Count -eq 0) { return @() }
    $cob = 0.0
    for ($i = 0; $i -lt $f.Count; $i++) {
        $g = $Atraso
        if ($i -gt 0) { $g = [Math]::Min($Atraso, ($f[$i] - $f[$i - 1]).TotalSeconds) }
        $cob += $g
    }
    $p = [Math]::Min(0.999, [Math]::Max(0.0005, $cob / $JanelaSegundos))
    $saida = New-Object System.Collections.Generic.List[object]
    $ticks = [long[]]@($f | ForEach-Object { $_.Ticks })
    foreach ($ip in @($Conexoes.Keys)) {
        $n = $Conexoes[$ip].Count; $k = 0
        foreach ($c in $Conexoes[$ip]) {
            $pos = [Array]::BinarySearch($ticks, $c.Ticks)
            if ($pos -lt 0) { $pos = -$pos - 1 }
            if ($pos -lt $ticks.Length -and ($ticks[$pos] - $c.Ticks) -le [long]$Atraso * 10000000) { $k++ }
        }
        if ($n -eq 0) { continue }
        $t = $k / $n
        $acaso = 1.0
        if ($t -gt $p) {
            # Limite de Chernoff: chance de k acertos em n conexões se elas não tivessem relação com os erros.
            $kl = $t * [Math]::Log($t / $p)
            if ($t -lt 1) { $kl += (1 - $t) * [Math]::Log((1 - $t) / (1 - $p)) }
            $acaso = [Math]::Exp(-$n * $kl)
        }
        $certo = ($n -ge 5 -and $t -ge 0.8 -and $acaso -lt 0.0001) -or ($n -ge 30 -and $t -ge 0.8 -and $n -ge 0.5 * $f.Count)
        $saida.Add([pscustomobject]@{ Ip = $ip; Conexoes = $n; Casadas = $k; Certeza = $certo })
    }
    return @($saida.ToArray() | Sort-Object @{ Expression = 'Certeza'; Descending = $true }, @{ Expression = 'Casadas'; Descending = $true })
}

function Step-MDRemoteSample {
    # Conexões TCP novas nas portas de acesso remoto, só enquanto há senha errada sem IP. Complementa o evento 131.
    param([hashtable]$SemIp)
    $agora = Get-Date
    if ($SemIp.Falhas.Count -eq 0) { $SemIp.Abertas = $null; return }
    if ($agora -lt $SemIp.ProxAmostra) { return }
    $SemIp.ProxAmostra = $agora.AddSeconds(1)
    $tem = @{}
    foreach ($c in [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()) {
        $p = [int]$c.LocalEndPoint.Port
        if ($SemIp.Portas -notcontains $p) { continue }
        if ($SemIp.Tem131 -and $p -eq $SemIp.PortaRdp) { continue }   # o evento 131 já conta esta
        $ip = ConvertTo-MDCleanIp ([string]$c.RemoteEndPoint.Address)
        if ($ip) { $tem["$ip|$($c.RemoteEndPoint.Port)|$p"] = $ip }
    }
    # A primeira amostra só diz o que já estava aberto.
    if ($null -ne $SemIp.Abertas) { foreach ($k in $tem.Keys) { if (-not $SemIp.Abertas.ContainsKey($k)) { Add-MDRemoteConnection -SemIp $SemIp -Ip $tem[$k] -Quando $agora } } }
    $SemIp.Abertas = $tem
}

function Step-MDNoIpDecision {
    # Olha as senhas erradas sem IP dos últimos 10 minutos. Devolve os IPs com certeza (para bloquear) e dá os avisos que faltarem.
    param([hashtable]$SemIp, [hashtable]$Estado, [object]$Policy)
    $agora = Get-Date
    if ($agora -lt $SemIp.ProxDecisao) { return @() }
    $SemIp.ProxDecisao = $agora.AddSeconds(10)
    $ini = $agora.AddMinutes(-10)
    [void]$SemIp.Falhas.RemoveAll([Predicate[object]] { param($x) $x.Quando -lt $ini })
    foreach ($k in @($SemIp.Conexoes.Keys)) { [void]$SemIp.Conexoes[$k].RemoveAll([Predicate[datetime]] { param($x) $x -lt $ini }); if ($SemIp.Conexoes[$k].Count -eq 0) { $SemIp.Conexoes.Remove($k) } }
    if ($SemIp.Falhas.Count -lt 5) { return @() }
    if ((Get-MDRuleStage -Id 20 -Policy $Policy) -eq 'Desligado') { return @() }
    $certos = New-Object System.Collections.Generic.List[object]

    # Programa, serviço ou tarefa desta própria máquina: avisa quem é. Não há o que bloquear.
    foreach ($g in @($SemIp.Falhas | Where-Object { $_.Grupo -ne 'fora' } | Group-Object { "$($_.Grupo)|$($_.Programa)|$($_.Conta)" } | Where-Object { $_.Count -ge 10 })) {
        $x = $g.Group[0]
        if (Test-MDSilence -Estado $Estado -Chave "20|$($g.Name)" -Minutos 720) { continue }
        $o = 'um programa'
        $dica = 'Se ele atende acesso de fora (site, FTP, e-mail), o IP de quem tenta está no registro dele; senão, é provável senha antiga salva nele.'
        if ($x.Grupo -eq 'servico') { $o = 'um serviço do Windows'; $dica = 'Provável senha trocada: atualize a senha na conta do serviço (services.msc).' }
        elseif ($x.Grupo -eq 'tarefa') { $o = 'uma tarefa agendada'; $dica = 'Provável senha trocada: atualize a senha na tarefa agendada.' }
        $pr = ''
        if ($x.Programa) { $pr = " ($($x.Programa))" }
        Write-MDAlert -Tipo 'Regra' -Regra 20 -Gravidade 'Alerta' -Usuario $x.Conta -Acao 'Avisou' -Mensagem "$($g.Count) senhas erradas em 10 minutos na conta '$($x.Conta)', sem IP, vindas de $o desta própria máquina$pr. $dica" | Out-Null
    }

    $fora = @($SemIp.Falhas | Where-Object { $_.Grupo -eq 'fora' })
    if ($fora.Count -lt 5) { return @() }
    $contas = @($fora | ForEach-Object { $_.Conta } | Where-Object { $_ } | Select-Object -Unique)
    $sus = @(Get-MDNoIpSuspect -Falhas @($fora | ForEach-Object { $_.Quando }) -Conexoes $SemIp.Conexoes)
    foreach ($s in $sus) {
        if (-not $s.Certeza -or @($Estado.Locais) -contains $s.Ip) { continue }
        # Já entrou aqui com senha certa, ou ainda não dá para saber: não bloqueia sozinho.
        if (-not $Estado.HistoricoPronto -or $Estado.PorMaquina.ContainsKey($s.Ip)) { continue }
        $certos.Add([pscustomobject]@{ Ip = $s.Ip; Regra = 20; Bloquear = $true; Chave = $s.Ip; Fonte = 'Sem IP no registro'
                Motivo = "força bruta sem IP no registro do Windows: $($s.Casadas) das $($s.Conexoes) conexões deste IP em 10 minutos foram seguidas de senha errada (contas: $(@($contas | Select-Object -First 5) -join ', '))" })
    }
    if ($certos.Count -gt 0) { return $certos.ToArray() }
    # O log do FTP já mostrou e tratou a origem da maior parte: não avisa em dobro.
    [void]$SemIp.FtpFalhas.RemoveAll([Predicate[datetime]] { param($x) $x -lt $ini })
    if ($fora.Count -lt 10 -or $SemIp.FtpFalhas.Count -ge 0.5 * $fora.Count) { return @() }
    if (Test-MDSilence -Estado $Estado -Chave '20|fora' -Minutos 60) { return @() }
    $top = @($sus | Where-Object { @($Estado.Locais) -notcontains $_.Ip } | Select-Object -First 3)
    $txt = "$($fora.Count) senhas erradas em 10 minutos sem o IP de quem tentou (contas: $(@($contas | Select-Object -First 5) -join ', '))."
    $orig = ''
    if ($top.Count -gt 0) {
        $orig = $top[0].Ip
        $txt += " Suspeitos, sem certeza para bloquear sozinho: $(@($top | ForEach-Object { "$($_.Ip) ($($_.Conexoes) conexões, $($_.Casadas) seguidas de erro)" }) -join '; ')."
    } else { $txt += ' Nenhuma conexão nova de acesso remoto casou com o horário dos erros.' }
    $est = @($fora | ForEach-Object { $_.Estacao } | Where-Object { $_ -and $_ -ne '-' } | Select-Object -Unique -First 3)
    if ($est.Count -eq 1 -and $env:COMPUTERNAME -and $est[0] -eq $env:COMPUTERNAME) { $txt += ' O nome informado é o desta própria máquina: pode ser a tela de logon do RDP daqui ou um programa daqui com senha antiga.' }
    elseif ($est.Count -gt 0) { $txt += " Nome que o computador informou: $($est -join ', ')." }
    $nla = Get-MDRegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
    if ($nla.Existe -and [int]$nla.Valor -eq 0) { $txt += ' O NLA está desligado: ligar em Correções ajuda o Windows a registrar o IP.' }
    $acao = 'Avisou'
    if ($orig -and (Get-MDRuleStage -Id 20 -Policy $Policy) -eq 'Ativado') { $acao = 'Aguarda decisão' }
    Write-MDAlert -Tipo 'Regra' -Regra 20 -Gravidade 'Critico' -Origem $orig -Acao $acao -Mensagem $txt | Out-Null
    return @()
}

function Get-MDFtpLogFile {
    # Arquivos de log de FTP que estão em uso: FileZilla Server (novo e antigo) e FTP do IIS.
    $l = New-Object System.Collections.Generic.List[object]
    $bases = @(@($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ })
    $cands = @()
    foreach ($b in $bases) { foreach ($n in 'FileZilla Server', 'FileZilla Server\Logs') { $cands += Join-Path $b $n } }
    if ($env:ProgramData) { $cands += Join-Path $env:ProgramData 'filezilla-server'; $cands += Join-Path $env:ProgramData 'filezilla-server\Logs' }
    # O FileZilla novo deixa escolher a pasta: o caminho está no settings.xml.
    $extra = @()
    foreach ($c in @(@($env:ProgramData, "$env:SystemRoot\System32\config\systemprofile\AppData\Local", "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Local") | Where-Object { $_ })) {
        $x = Join-Path $c 'filezilla-server\settings.xml'
        if ([IO.File]::Exists($x)) { try { foreach ($m in [regex]::Matches([IO.File]::ReadAllText($x), '>([^<>]+\.log)<')) { $extra += $m.Groups[1].Value } } catch { } }
    }
    foreach ($e in $extra) { try { $d = [IO.Path]::GetDirectoryName($e); if ($d) { $cands += $d } } catch { } }
    foreach ($c in @($cands | Select-Object -Unique)) {
        if (-not [IO.Directory]::Exists($c)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $c -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Sort-Object LastWriteTime -Descending | Select-Object -First 3)) { $l.Add([pscustomobject]@{ Arquivo = $f.FullName; Tipo = 'FileZilla' }) }
    }
    $iis = "$env:SystemDrive\inetpub\logs\LogFiles"
    if ($env:SystemDrive -and [IO.Directory]::Exists($iis)) {
        foreach ($d in @(Get-ChildItem -LiteralPath $iis -Filter 'FTPSVC*' -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) {
            foreach ($f in @(Get-ChildItem -LiteralPath $d.FullName -Filter '*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1)) { $l.Add([pscustomobject]@{ Arquivo = $f.FullName; Tipo = 'IIS' }) }
        }
    }
    return $l.ToArray()
}

function ConvertFrom-MDFtpLine {
    # Uma linha de log de FTP com senha recusada -> @{ Ip; Usuario }. $null para o resto.
    param([string]$Tipo, [string]$Linha, [string[]]$Campos)
    if (-not $Linha) { return $null }
    if ($Tipo -eq 'IIS') {
        if (-not $Campos -or $Linha[0] -eq '#') { return $null }
        $v = $Linha.Split(' ')
        if ($v.Length -ne $Campos.Length) { return $null }
        $h = @{}
        for ($i = 0; $i -lt $v.Length; $i++) { $h[$Campos[$i]] = $v[$i] }
        if ($h['cs-method'] -ne 'PASS' -or $h['sc-status'] -ne '530') { return $null }
        $u = [string]$h['cs-username']
        if ($u -eq '-') { $u = '' }
        return [pscustomobject]@{ Ip = [string]$h['c-ip']; Usuario = $u }
    }
    if ($Linha.IndexOf('530') -lt 0) { return $null }
    # "530 Please log in" é só quem mandou um comando antes de entrar: não é senha errada.
    if ($Linha -notmatch '530[ -]+(Login (or password )?incorrect|Login authentication failed|User cannot log in)') { return $null }
    if ($Linha -match '^\S+ << \[FTPS? Session \d+ (?<ip>[0-9A-Fa-f.:]+)( (?<u>[^\]]+))?\]') { return [pscustomobject]@{ Ip = $Matches['ip']; Usuario = [string]$Matches['u'] } }
    if ($Linha -match '^\(\d+\)\s*.+? - \((?<u>.*?)\)\s*\((?<ip>[0-9A-Fa-f.:]+)\)\s*>') {
        $r = [pscustomobject]@{ Ip = $Matches['ip']; Usuario = $Matches['u'] }
        if ($r.Usuario -eq 'not logged in') { $r.Usuario = '' }
        return $r
    }
    return $null
}

function Step-MDFtpLog {
    # Lê o que entrou nos logs de FTP desde a última vez. Devolve as senhas recusadas, no formato das falhas de login.
    param([hashtable]$SemIp)
    $agora = Get-Date
    if ($agora -lt $SemIp.ProxFtp) { return @() }
    $SemIp.ProxFtp = $agora.AddSeconds(3)
    if ($agora -ge $SemIp.ProxFtpBusca) { $primeira = ($SemIp.ProxFtpBusca -eq [datetime]::MinValue); $SemIp.ProxFtpBusca = $agora.AddMinutes(2); $SemIp.FtpArquivos = @(Get-MDFtpLogFile) } else { $primeira = $false }
    $saida = New-Object System.Collections.Generic.List[object]
    foreach ($a in $SemIp.FtpArquivos) {
        try {
            $fi = New-Object IO.FileInfo($a.Arquivo)
            if (-not $fi.Exists) { continue }
            $e = $SemIp.Ftp[$a.Arquivo]
            if ($null -eq $e) {
                $e = @{ Pos = [long]0; Resto = ''; Campos = $null; Usuarios = @{} }
                # Na partida começa do fim: tentativa antiga não bloqueia ninguém hoje. Arquivo novo do dia é lido do começo.
                if ($primeira -or ($agora - $fi.CreationTime).TotalMinutes -gt 10) { $e.Pos = $fi.Length }
                if ($a.Tipo -eq 'IIS') { foreach ($l in (Get-Content -LiteralPath $a.Arquivo -TotalCount 10 -ErrorAction SilentlyContinue)) { if ($l -like '#Fields:*') { $e.Campos = $l.Substring(8).Trim().Split(' ') } } }
                $SemIp.Ftp[$a.Arquivo] = $e
            }
            if ($fi.Length -lt $e.Pos) { $e.Pos = [long]0; $e.Resto = '' }
            if ($fi.Length -eq $e.Pos) { continue }
            $fs = New-Object IO.FileStream($a.Arquivo, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try {
                [void]$fs.Seek($e.Pos, [IO.SeekOrigin]::Begin)
                $b = New-Object byte[] ([int][Math]::Min(2MB, $fs.Length - $e.Pos))
                $n = $fs.Read($b, 0, $b.Length)
                $e.Pos += $n
            } finally { $fs.Dispose() }
            $linhas = ($e.Resto + [Text.Encoding]::UTF8.GetString($b, 0, $n)).Split("`n")
            $e.Resto = $linhas[$linhas.Length - 1]
            for ($i = 0; $i -lt $linhas.Length - 1; $i++) {
                $l = $linhas[$i].TrimEnd("`r")
                if ($l -like '#Fields:*') { $e.Campos = $l.Substring(8).Trim().Split(' '); continue }
                # O FileZilla mostra a conta tentada na linha do comando USER, antes da recusa.
                if ($a.Tipo -eq 'FileZilla' -and $l -match '(?:Session (?<s>\d+)|^\((?<s>\d+)\)).*[\]>)]\s*USER (?<u>.+)$') { if ($e.Usuarios.Count -gt 2000) { $e.Usuarios.Clear() }; $e.Usuarios[$Matches['s']] = $Matches['u'].Trim(); continue }
                $r = ConvertFrom-MDFtpLine -Tipo $a.Tipo -Linha $l -Campos $e.Campos
                if (-not $r) { continue }
                $ip = ConvertTo-MDCleanIp $r.Ip
                if (-not $ip) { continue }
                $u = $r.Usuario
                if (-not $u -and $l -match '(?:Session (?<s>\d+)|^\((?<s>\d+)\))') { $u = [string]$e.Usuarios[$Matches['s']] }
                $fonte = 'FTP (FileZilla)'
                if ($a.Tipo -eq 'IIS') { $fonte = 'FTP (IIS)' }
                $saida.Add([pscustomobject]@{ Ip = $ip; Usuario = $u; Quando = $agora; Fonte = $fonte; Codigo = ''; Inexistente = $false })
            }
        } catch { if (-not $SemIp.Ftp.ContainsKey('erro')) { $SemIp.Ftp['erro'] = $true; Write-MDLog "Log de FTP não lido ($($a.Arquivo)): $($_.Exception.Message)" } }
    }
    return $saida.ToArray()
}

# ---------------------------------------------------------------------------
# 15) Execução remota, pivô, roubo de senhas e defesas desligadas (regras 6 a 19)
# Os nomes das ferramentas de ataque ficam em pedaços: antivírus acusa script que os traz inteiros.
# ---------------------------------------------------------------------------

$script:MDExecSvc = '^(psexesvc|paexec-?.*|remcomsvc|csexecsvc)$'
$script:MDShellRemoto = @('cmd', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin')
$script:MDTunelNome = '^(chisel.*|ngrok|frpc|frps|ligolo.*|gost|rpivot|iox|revsocks|lcx|htran|bore)$'
$script:MDTunelLinha = '(\b(client|server)\b.*\bR:(\S+:)?(\d{2,5}|socks)\b)|\bngrok(\.exe)?\s+(tcp|http|start)\b|\bcloudflared(\.exe)?\s.*\btunnel\b|\bchisel(\.exe)?\s+(client|server)\b'
$script:MDTunelSsh = '\s-[A-Za-z]{0,5}[RD]\s*(\S+:)?\d{2,5}\b'   # diferencia maiúsculas: -R e -D abrem túnel, -r e -d não
$mim = 'mimi' + 'katz'
$script:MDFerramentaNome = '^(' + (@($mim + '.*', ('mimi' + 'drv'), ('mimi' + 'lib'), ('laza' + 'gne'), ('nano' + 'dump') + '.*', ('pypy' + 'katz'), ('rub' + 'eus'), ('sharp' + 'hound'), ('ke' + 'keo'), ('safety' + 'katz'), ('sharp' + 'katz'),
        ('gsec' + 'dump'), ('pw' + 'dump') + '\d*', ('fg' + 'dump'), ('crackmap' + 'exec'), ('net' + 'exec'), ('secrets' + 'dump'), ('ker' + 'brute') + '.*', ('in' + 'veigh'), ('handle' + 'katz'), ('dump' + 'ert')) -join '|') + ')$'
$script:MDFerramentaLinha = '(?i)(' + (@(('sekur' + 'lsa::'), ('lsa' + 'dump::'), ('kerberos::' + '(golden|ptt|list)'), ('privilege::' + 'debug'), ('invoke-' + $mim), ('invoke-' + 'kerberoast'), ('invoke-' + 'ninjacopy'), ('dump' + 'creds'),
        ('\basktgt\s' + '+/user'), ('\bkerberoast\s' + '+/')) -join '|') + ')'
$script:MDLsassLinha = '(?i)(' + (@(('com' + 'svcs(\.dll)?[\s,]*.{0,24}(mini' + 'dump|#\+?0*24\b)'), ('lsa' + 'ss.*(dump|\.dmp)'), ('(dump|\s-ma?\b).*\blsa' + 'ss')) -join '|') + ')'
$script:MDDumpador = '^(procdump.*|rdrleakdiag|sqldumper|createdump|tttracer)$'
$script:MDSamLinha = '(?i)(\breg(\.exe)?\s+(save|export)\s+(hklm|hkey_local_machine)\\(sam|security)\b|\bntdsutil(\.exe)?\s.*(\bifm\b|create\s+full)|\besentutl(\.exe)?\s.*ntds|(copy|move|type|robocopy|esentutl)\b.*(\\ntds\.dit|\\config\\(sam|security)\b)|globalroot.*(ntds\.dit|\\config\\(sam|security|system)\b))'
$script:MDAvServicos = @('WinDefend', 'McShield', 'mfemms', 'mfetp', 'mfefire', 'masvc', 'macmnsvc', 'TmListen', 'ntrtscan', 'ekrn', 'klnagent', 'SepMasterService', 'SAVService', 'Sophos Endpoint Defense Service', 'Sophos MCS Agent',
    'SentinelAgent', 'CSFalconService', 'EPSecurityService', 'EPProtectedService', 'avast! Antivirus', 'AVG Antivirus', 'cyserver', 'PSANHost', 'WRSVC', 'xagt', 'MBAMService', 'CylanceSvc')
$avRx = '(windefend|wdnissvc|sense|mcshield|mfe\w+|masvc|macmnsvc|tmlisten|ntrtscan|ekrn|avp\S*|klnagent|sepmasterservice|savservice|sentinelagent|csfalconservice|epsecurityservice|epprotectedservice|cyserver|psanhost|wrsvc|mbamservice|cylancesvc)'
$script:MDAvLinha = '(?i)(set-mppreference\s.*-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|blockatfirstseen)\s*:?\s*(\$true|true|1)\b' +
    '|\b(net1?|sc)(\.exe)?\s+(\\\\\S+\s+)?(stop|delete)\s+' + $avRx + '\b|\bsc(\.exe)?\s+(\\\\\S+\s+)?config\s+' + $avRx + '\s+start=\s*disabled|(stop|remove)-service\s.*\b' + $avRx + '\b|set-service\s.*\b' + $avRx + '\b.*disabled' +
    '|taskkill(\.exe)?\s.*\b(msmpeng|mcshield|mfetp|ekrn|sentinelagent|csfalcon\w*)|reg(\.exe)?\s+add\s.*(disableantispyware|disablerealtimemonitoring)\b.*/d\s+(0x)?0*1\b|(uninstall-windowsfeature|remove-windowsfeature)\s.*defender|disable-feature.*defender|mpcmdrun(\.exe)?\s.*-removedefinitions\s+-all)'
$script:MDFwLinha = '(?i)(\bnetsh(\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off|\bnetsh(\.exe)?\s+firewall\s+set\s+opmode\s+(mode=)?disable|set-netfirewallprofile\s.*-enabled\s*:?\s*(\$?false|0)\b|\b(net1?|sc)(\.exe)?\s+(stop|delete)\s+(mpssvc|bfe)\b|\bsc(\.exe)?\s+config\s+(mpssvc|bfe)\s+start=\s*disabled|\breg(\.exe)?\s+add\s.*enablefirewall\b.*/d\s+(0x)?0+\b)'
$script:MDAudLinha = '(?i)(\bauditpol(\.exe)?\s.*(/clear\b|/remove\b|/set\b.*(success|failure):disable))'
$script:MDProxyLinha = '(?i)\bnetsh(\.exe)?\s.*\bportproxy\s+(add|set)\s'
# Peneira única: a maioria dos processos sai aqui, com uma só conferência.
$script:MDPeneira = New-Object System.Text.RegularExpressions.Regex(('portproxy|\bR:|ngrok|cloudflared|chisel|::|lsass|' + ('com' + 'svcs') + '|invoke-|' + ('dump' + 'creds') + '|asktgt|kerberoast|\\sam\b|\\security\b|ntds|globalroot|mppreference|mpcmdrun|taskkill|disableantispyware|disablerealtime|defender|\bstop\b|\bdelete\b|disabled|stop-service|remove-service|firewall|auditpol|wevtutil|eventlog|MaisDetect-teste-|\\\\127\.0\.0\.1\\'),
    ([System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Compiled))
$script:MDLeitores = @('notepad', 'notepad++', 'winword', 'excel', 'wordpad', 'outlook', 'code', 'findstr', 'find', 'acrord32')

function Test-MDProcessRule {
    <#
        Um processo novo (evento 4688) bate em alguma regra de 6 a 8, 11, 12 ou 14 a 19?
        Devolve $null ou @{ Regra; Texto; Impacket }. Só lê o que veio no evento: não consulta o Windows.
    #>
    param([Parameter(Mandatory)][object]$Processo, [int]$LsassPid = 0)
    $base = ''
    if ($Processo.Nome) { $base = [IO.Path]::GetFileNameWithoutExtension([string]$Processo.Nome).ToLower() }
    $pai = ''
    if ($Processo.Pai) { $pai = [IO.Path]::GetFileNameWithoutExtension(([string]$Processo.Pai).Split('\')[-1]).ToLower() }
    if ($base -match $script:MDExecSvc) { return @{ Regra = 6; Texto = "o PsExec (ou parecido) abriu o serviço $($Processo.Nome)" } }
    if ($base -match $script:MDFerramentaNome) { return @{ Regra = 16; Texto = "ferramenta de roubo de senha: $($Processo.Nome)" } }
    if ($base -match $script:MDTunelNome) { return @{ Regra = 12; Texto = "programa de túnel: $($Processo.Nome)" } }
    if ($script:MDBrowsers -contains $base -or $script:MDLeitores -contains $base) { return $null }
    $cru = [string]$Processo.Linha
    $linha = ''
    if ($cru) {
        $linha = $cru
        if ($base -eq 'powershell' -or $base -eq 'pwsh' -or $base -eq 'cmd') { $linha = Expand-MDCommand $cru }
    }
    $limpa = ''
    if ($linha -and ($script:MDPeneira.IsMatch($linha) -or $linha.IndexOf('^') -ge 0 -or $base -match $script:MDDumpador)) {
        # Aspas, acento circunflexo e crase no meio da palavra são truques para fugir da busca.
        $limpa = [regex]::Replace(($linha -replace '["''^`]', ''), '\s+', ' ')
        if ($limpa -match $script:MDFerramentaLinha) { return @{ Regra = 16; Texto = 'comando de ferramenta de roubo de senha' } }
        if ($limpa -match $script:MDLsassLinha -or ($LsassPid -gt 0 -and $base -match $script:MDDumpador -and $limpa -match "\b$LsassPid\b")) { return @{ Regra = 14; Texto = 'tentativa de copiar a memória do LSASS' } }
        if ($limpa -match $script:MDSamLinha) { return @{ Regra = 15; Texto = 'cópia dos arquivos de senha do Windows' } }
        if ($limpa -match $script:MDProxyLinha) { return @{ Regra = 11; Texto = 'redirecionamento de porta criado' } }
        if ($limpa -match $script:MDFwLinha) { return @{ Regra = 18; Texto = 'comando para desligar o Firewall do Windows' } }
        if ($limpa -match $script:MDLogLinha -and $limpa -notmatch '(?i)set-service\s.*eventlog\s*$') { return @{ Regra = 51; Texto = 'comando para parar o registro de eventos do Windows' } }
        if ($limpa -match $script:MDAudLinha) { return @{ Regra = 19; Texto = 'comando para parar de registrar os eventos' } }
        if ($limpa -match $script:MDAvLinha) { return @{ Regra = 17; Texto = 'comando para desligar o antivírus' } }
        if ($limpa -cmatch $script:MDTunelLinha) { return @{ Regra = 12; Texto = 'comando de túnel' } }
    }
    if ($cru -and (@('plink', 'ssh', 'putty', 'kitty') -contains $base) -and $cru -cmatch $script:MDTunelSsh) { return @{ Regra = 12; Texto = "túnel pelo $($Processo.Nome)" } }
    $n = Test-MDServiceChild -Processo $Processo -Base $base -Pai $pai -Linha $linha
    if ($n) { return $n }
    $n = Test-MDHideProcess -Processo $Processo -Base $base -Pai $pai -Linha $linha
    if ($n) { return $n }
    $n = Test-MDCloudProcess -Processo $Processo -Base $base -Pai $pai -Linha $linha
    if ($n) { return $n }
    $n = Test-MDLolProcess -Processo $Processo -Base $base -Linha $linha
    if ($n) { return $n }
    if ($pai -eq 'wmiprvse' -and $script:MDShellRemoto -contains $base) {
        return @{ Regra = 7; Texto = "o WMI abriu o $($Processo.Nome)"; Certeza = ($cru -match '\\\\127\.0\.0\.1\\\w+\$') }
    }
    if ($base -eq 'wsmprovhost' -or (($pai -eq 'wsmprovhost' -or $pai -eq 'winrshost') -and $base -ne 'conhost')) { return @{ Regra = 8; Texto = "o PowerShell remoto (WinRM) abriu o $($Processo.Nome)" } }
    return $null
}

function Find-MDLogonOrigin {
    # De qual máquina veio a sessão que fez isso? Primeiro o que a Sentinela guardou; depois procura o logon no registro (até 3 s).
    param([object]$Sentinela, [string]$LogonId, [hashtable]$Estado, [int]$Recente = 0)
    $ip = ''
    $id = ([string]$LogonId).ToLower()
    if ($id -and $id -notin '0x0', '0x3e7', '0x3e4', '0x3e5') {
        if ($Sentinela -and $script:MDSentinelModo -eq 'nativo') { $x = $Sentinela.OrigemLogon($id); if ($x) { $ip = [string]$x[0] } }
        if (-not $ip -and $id -match '^0x[0-9a-f]+$') {
            $l = Start-MDLeitura $script:MDLeitorEventos @{ Log = 'Security'; Desde = (Get-Date).AddDays(-7); Prazo = (Get-Date).AddSeconds(3); Max = 1; Pos = @(18, 5, 8)
                XPath = "*[System[(EventID=4624)]] and *[EventData[Data[@Name='TargetLogonId']='$id']]"; Campos = $null }
            $r = Wait-MDLeitura $l (Get-Date).AddMilliseconds(3500)
            foreach ($g in @($r.Grupos.Clone().Values)) { $ip = [string]$g.Ip }
        }
    }
    # Serviço temporário roda como SYSTEM: vale a única máquina que entrou nos últimos segundos. Com mais de uma, não chuta.
    if (-not $ip -and $Recente -gt 0 -and $Sentinela -and $script:MDSentinelModo -eq 'nativo') { $ip = [string]$Sentinela.UltimaOrigem($Recente) }
    $ip = ConvertTo-MDCleanIp $ip
    if (-not $ip -or ($Estado -and @($Estado.Locais) -contains $ip)) { return '' }
    return $ip
}

function Invoke-MDRuleHit {
    <#
        Uma regra de 6 a 19 disparou: aplica o estágio, faz a ação prevista, avisa sem repetir e soma para a regra 5.
        Devolve o texto do que foi feito ou '' (desligada ou já avisada).
    #>
    param([Parameter(Mandatory)][int]$Regra, [Parameter(Mandatory)][object]$Policy, [Parameter(Mandatory)][hashtable]$Estado, [Parameter(Mandatory)][string]$Texto,
        [string]$Detalhe = '', [string]$Origem = '', [string]$Usuario = '', [int]$ProcessId = 0, [string]$Chave = '', [int]$Silencio = 60, [scriptblock]$Religar, [switch]$SoRegistro,
        [string]$Alvo = '', [string]$Gravidade = '', [scriptblock]$Fazer, [string]$Rotulo = 'Retirou', [switch]$SemRepetir)
    $est = Get-MDRuleStage -Id $Regra -Policy $Policy
    if ($est -eq 'Desligado') { return '' }
    $r = $script:MDRegraPorId[$Regra]
    if ($Alvo) {
        # Liberado por alguém em Recomendações: um registro por dia, sem ação nem alerta.
        $lib = Test-MDRuleException -Regra $Regra -Alvo $Alvo -Policy $Policy
        if ($lib) {
            if (-not (Test-MDSilence -Estado $Estado -Chave "livre|$($lib.Id)" -Minutos 1440)) {
                try { Set-MDExceptionUse ([string]$lib.Id) } catch { }
                Write-MDRegistro -Tipo 'Configuração' -Regra $Regra -Gravidade 'Info' -Acao 'Liberado' -Origem $Origem -Usuario $Usuario -Mensagem "Liberado nesta máquina: $Texto."
            }
            return ''
        }
    }
    $feito = 'Avisou'
    $ref = ''
    if ($est -eq 'Observar') { $feito = 'Só observou' }
    elseif (($Regra -in 12, 14, 16, 32, 36, 37, 39, 49, 50, 62, 66) -and $ProcessId -gt 4 -and -not $SoRegistro) {
        try {
            $a = Suspend-MDProcess -ProcessId $ProcessId -Motivo "Regra ${Regra}: $Texto" -Policy $Policy -Confirm:$false -WarningAction SilentlyContinue
            if ($a) { $feito = 'Pausou o programa'; $ref = [string]$a.Id }
        } catch { Write-MDLog "Regra ${Regra}: não consegui pausar o processo ${ProcessId}: $($_.Exception.Message)" }
    } elseif ($Religar) {
        try { if (& $Religar) { $feito = 'Religou' } } catch { Write-MDLog "Regra ${Regra}: não consegui religar: $($_.Exception.Message)" }
    } elseif ($Fazer -and -not $SoRegistro) {
        # Ação própria da regra (43, 44, 46). Devolve a ação guardada para o Desfazer, ou $true. -SemRepetir: uma vez por silêncio.
        if (-not ($SemRepetir -and (Test-MDSilence -Estado $Estado -Chave "$Regra|$Chave"))) {
            try {
                $acaoFeita = @(& $Fazer | Where-Object { $_ })
                if ($acaoFeita.Count -gt 0) { $feito = $Rotulo; if ($acaoFeita[-1].PSObject.Properties['Id']) { $ref = [string]$acaoFeita[-1].Id } }
            } catch { Write-MDLog "Regra ${Regra}: não consegui agir: $($_.Exception.Message)" }
        }
    }
    # Comportamento da máquina de origem, para a regra 5 (só com a regra ativada).
    # Login fora do costume (52 e 53) é estranho, mas não é ataque da máquina: não conta para bloquear.
    if ($est -eq 'Ativado' -and $Origem -and -not $SoRegistro -and $Regra -notin 52, 53, 56 -and $Regra -lt 59) {
        $grupo = 'programa'
        if ($Regra -in 6, 7, 8, 9, 10) { $grupo = 'execucao' } elseif ($Regra -eq 13) { $grupo = 'varredura' }
        Add-MDBehavior -Estado $Estado -Ip $Origem -Grupo $grupo -Texto $r.Titulo
    }
    if (-not $Chave) { $Chave = "$Origem|$Usuario" }
    # Pausou ou religou algo: sempre avisa. O resto não se repete.
    $calado = Test-MDSilence -Estado $Estado -Chave "$Regra|$Chave" -Minutos $Silencio
    if ($calado -and $feito -notin 'Pausou o programa', 'Religou', 'Retirou', 'Desfez a troca', 'Mandou repor o original') { $ret = '' }
    else {
        $msg = $Texto.Substring(0, 1).ToUpper() + $Texto.Substring(1)
        if ($Origem) { $msg += ", a partir da máquina $Origem" }
        if ($Usuario) { $msg += " (usuário $Usuario)" }
        $msg += '.'
        if ($Detalhe) { $msg += " $Detalhe" }
        if ($feito -eq 'Pausou o programa') { $msg += ' O programa foi pausado; para liberar, use Desfazer na aba Correções.' }
        elseif ($feito -eq 'Religou') { $msg += ' Já foi religado.' }
        elseif ($feito -eq 'Retirou') { $msg += ' Foi retirado; para devolver, use Desfazer na aba Correções.' }
        elseif ($feito -eq 'Desfez a troca') { $msg += ' A troca foi desfeita; se foi a sua equipe, use Desfazer na aba Correções.' }
        elseif ($feito -eq 'Mandou repor o original') { $msg += ' O Windows está repondo o arquivo original.' }
        elseif ($feito -eq 'Só observou') { $msg += ' Regra em Observar: nada foi bloqueado.' }
        if ($SoRegistro) { Write-MDRegistro -Tipo 'Regra' -Regra $Regra -Gravidade 'Info' -Acao 'Só registrou' -Origem $Origem -Usuario $Usuario -Mensagem $msg -Alvo $Alvo }
        else {
            $grav = [string]$r.Gravidade
            if ($Gravidade) { $grav = $Gravidade }
            if ($Regra -in 32, 36 -and $ProcessId -le 4) { $grav = 'Alerta' }   # sem certeza: pode ser script da própria equipe
            Write-MDAlert -Tipo 'Regra' -Regra $Regra -Gravidade $grav -Origem $Origem -Usuario $Usuario -Acao $feito -Mensagem $msg -Referencia $ref -Alvo $Alvo | Out-Null
        }
        $ret = $feito
    }
    if ($Origem) {
        $d = Test-MDTwoBehaviors -Estado $Estado -Ip $Origem -Policy $Policy
        if ($d) { [void](Invoke-MDInternalBlock -Decisao $d -Policy $Policy -Estado $Estado) }
    }
    return $ret
}

function Get-MDShortLine([string]$Linha) {
    $t = Hide-MDSecret $Linha
    if ($t.Length -gt 300) { $t = $t.Substring(0, 300) + '...' }
    return $t
}

function Invoke-MDProcessRule {
    # Processo novo que bateu numa regra: descobre a origem, separa administração normal de ataque e responde.
    param([object]$Processo, [object]$Policy, [hashtable]$Estado, [object]$Sentinela)
    if ($Processo.Linha -and $Processo.Linha.IndexOf('MaisDetect-teste-') -ge 0) {
        $t = Test-MDRuleTestLine $Processo.Linha
        if ($t) { Write-MDRegistro -Tipo 'Teste' -Regra $t.Regra -Gravidade 'Info' -Acao 'Só registrou' -Referencia $t.Id -Mensagem "Teste da regra $($t.Regra) pelo painel: detectado. Nenhuma ação foi feita."; return '' }
    }
    try { Add-MDBehaviorSample -Tipo Programa -Caminho ([string]$Processo.Caminho) } catch { }
    # Windows antigo (2012) não diz o nome de quem abriu o processo: procura pelo número, só para os interpretadores.
    if (-not $Processo.Pai -and $Processo.PaiPid -gt 4) {
        $b = [IO.Path]::GetFileNameWithoutExtension([string]$Processo.Nome).ToLower()
        if ($script:MDShellRemoto -contains $b -or $script:MDFilhoServidor -contains $b -or $script:MDLolNomes -contains $b) { try { $Processo.Pai = (Get-Process -Id $Processo.PaiPid -ErrorAction Stop).ProcessName + '.exe' } catch { } }
    }
    if ($Processo.Linha -and $Processo.Linha -match $script:MDExclusaoLinha) { $Estado.ExclusaoCmd = @{ Quando = (Get-Date); Usuario = [string]$Processo.Usuario; Linha = [string]$Processo.Linha } }
    if ($Processo.Linha -and $Processo.Linha -match $script:MDShareLinha) { $Estado.ShareCmd = @{ Quando = (Get-Date); Usuario = [string]$Processo.Usuario; Linha = [string]$Processo.Linha } }
    $d = Test-MDProcessRule -Processo $Processo -LsassPid $Estado.LsassPid
    if (-not $d) {
        $f = ''
        if ((Get-MDRuleStage -Id 47 -Policy $Policy) -ne 'Desligado') { $f = Invoke-MDRemoteTool -Processo $Processo -Policy $Policy -Estado $Estado }
        if (-not $f) { $f = Invoke-MDEnvironmentProcess -Processo $Processo -Policy $Policy -Estado $Estado -Sentinela $Sentinela }
        return $f
    }
    $regra = [int]$d.Regra
    if ((Get-MDRuleStage -Id $regra -Policy $Policy) -eq 'Desligado') { return '' }
    $recente = 0
    if ($regra -eq 6 -or $regra -eq 7) { $recente = 10 }
    $orig = Find-MDLogonOrigin -Sentinela $Sentinela -LogonId $Processo.LogonId -Estado $Estado -Recente $recente
    $usu = [string]$Processo.Usuario
    if ($Processo.UsuarioAlvo) { $usu = [string]$Processo.UsuarioAlvo }
    $det = "Comando: $(Get-MDShortLine $Processo.Linha)"
    if (-not $Processo.Linha) { $det = "Programa: $($Processo.Caminho)" }
    if ($regra -in 6, 7, 8) {
        # Sem máquina de origem, WMI e WinRM costumam ser programa desta própria máquina: fica só no registro.
        $so = (-not $orig -and $regra -ne 6 -and -not $d.Certeza)
        if ($so -and $regra -eq 8) { return '' }
        if ($orig) {
            $Estado.Execucoes = @(@($Estado.Execucoes | Where-Object { ((Get-Date) - $_.Quando).TotalMinutes -lt 15 }) + @([pscustomobject]@{ Ip = $orig; Quando = (Get-Date) }))
            # Máquina de administração, Central etc. trabalham assim: registra, mas não enche de aviso.
            if (Test-MDEssential -Ip $orig -Policy $Policy) { $so = $true }
        }
        return (Invoke-MDRuleHit -Regra $regra -Policy $Policy -Estado $Estado -Texto $d.Texto -Detalhe $det -Origem $orig -Usuario $usu -Silencio 360 -SoRegistro:$so -Alvo (Get-MDHitTarget $Processo))
    }
    $par = @{ Regra = $regra; Policy = $Policy; Estado = $Estado; Texto = $d.Texto; Detalhe = $det; Origem = $orig; Usuario = $usu; Silencio = 10; ProcessId = [int]$Processo.Pid; Alvo = (Get-MDHitTarget $Processo) }
    if ($regra -eq 51) { $par['ProcessId'] = 0; $par['Religar'] = { Start-Sleep -Seconds 2; Restore-MDEventLogService }; return (Invoke-MDRuleHit @par) }
    if ($regra -ge 32) {
        # Regras 32 a 39: pausa só com certeza; o resto é aviso ou registro.
        if (-not $d.Pausar) { $par['ProcessId'] = 0 }
        if ($d.SoRegistro) { $par['SoRegistro'] = $true }
        if ($d.Silencio) { $par['Silencio'] = [int]$d.Silencio }
        if ($d.Chave) { $par['Chave'] = [string]$d.Chave }
        if ($d['Gravidade']) { $par['Gravidade'] = [string]$d['Gravidade'] }
        return (Invoke-MDRuleHit @par)
    }
    if ($regra -eq 17) { $par['Religar'] = { Start-Sleep -Seconds 2; Restore-MDDefender } }
    elseif ($regra -eq 18) { $par['Religar'] = { Start-Sleep -Seconds 2; Restore-MDFirewall -Estado $Estado } }
    elseif ($regra -eq 19) { $par['Religar'] = { Start-Sleep -Seconds 2; Restore-MDAuditing -Policy $Policy } }
    $feito = Invoke-MDRuleHit @par
    # O comando já foi avisado: a conferência do minuto não repete que o firewall está desligado.
    if ($regra -eq 18 -and $feito) { [void](Test-MDSilence -Estado $Estado -Chave '18|perfil' -Minutos 10) }
    return $feito
}

function Restore-MDDefender {
    # Religa o Defender. Com outro antivírus rodando, o Windows mantém o Defender parado de propósito: não mexe.
    foreach ($s in @(Get-Service -Name @($script:MDAvServicos | Where-Object { $_ -ne 'WinDefend' }) -ErrorAction SilentlyContinue)) { if ([string]$s.Status -eq 'Running') { return $false } }
    $ok = $false
    try { $s = Get-Service -Name WinDefend -ErrorAction Stop; if ([string]$s.Status -ne 'Running') { Start-Service -Name WinDefend -ErrorAction Stop; $ok = $true } } catch { }
    if (Test-MDCommand 'Set-MpPreference') {
        Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -ErrorAction Stop
        $ok = $true
    }
    return $ok
}

$script:MDFwPerfis = @{ Domain = 'DomainProfile'; Private = 'StandardProfile'; Public = 'PublicProfile' }
function Get-MDFirewallState {
    # Perfis ligados, direto do registro (barato para olhar a cada minuto).
    $h = @{}
    foreach ($p in $script:MDFwPerfis.Keys) {
        $v = Get-MDRegistryValue "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($script:MDFwPerfis[$p])" 'EnableFirewall'
        if ($v.Existe) { $h[$p] = ([int]$v.Valor -ne 0) }
    }
    return $h
}

function Restore-MDFirewall([hashtable]$Estado) {
    # Religa só os perfis que estavam ligados antes.
    $agora = Get-MDFirewallState
    $voltar = @()
    if ($Estado.Firewall) { foreach ($p in $Estado.Firewall.Keys) { if ($Estado.Firewall[$p] -and -not $agora[$p]) { $voltar += $p } } }
    if ($voltar.Count -eq 0) { return $false }
    Set-NetFirewallProfile -Profile $voltar -Enabled True -ErrorAction Stop
    return $true
}

function Restore-MDAuditing([object]$Policy) {
    $feito = @(Set-MDHardening -Reforco AuditoriaFalhaLogon, AuditoriaCriacaoProcesso, AuditoriaTarefas, LinhaComandoNoEvento -Policy $Policy -Confirm:$false -ErrorAction Stop)
    return ($feito.Count -gt 0)
}

function Read-MDEventData([string]$XmlTexto) {
    $x = [xml]$XmlTexto
    $d = @{}
    foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $d[[string]$n.Name] = [string]$n.InnerText } }
    return $d
}

function Test-MDSuspectService {
    # '' = serviço normal. Senão, por que o caminho dele é estranho.
    param([string]$Nome, [string]$Caminho)
    $c = ([string]$Caminho -replace '["^]', '').Trim()
    if ($c -match '(?i)\\ProgramData\\Microsoft\\Windows Defender\\|\\ProgramData\\MaisDetect\\') { return '' }
    if ($c -match '(?i)(^|\\|\s|%)(cmd(\.exe)?|comspec%?)\s*(/|$)') { return 'abre o prompt de comando' }
    if ($c -match '(?i)(^|\\|\s)(powershell|pwsh)(\.exe)?(\s|$)') { return 'abre o PowerShell' }
    if ($c -match '(?i)(^|\\|\s)(mshta|wscript|cscript|regsvr32)(\.exe)?\s') { return 'abre um interpretador de scripts' }
    if ($c -match '(?i)\\(temp|tmp)\\|\\appdata\\|\\users\\public\\|\\perflogs\\|\\downloads\\|\\\$recycle\.bin\\') { return 'roda de uma pasta temporária ou de usuário' }
    if ($c -match '^\\\\[^?.]') { return 'roda de outra máquina, pela rede' }
    if ($c -cmatch '(?i:^(%systemroot%|[a-z]:\\windows)\\)[A-Za-z]{8}\.exe$') { return 'programa solto na pasta do Windows, com nome sorteado' }
    return ''
}

function Invoke-MDEventRule {
    # Eventos 7045 (serviço novo), 4698 (tarefa nova) e 5001 (Defender desligado).
    param([string]$Fonte, [string]$XmlTexto, [object]$Policy, [hashtable]$Estado, [object]$Sentinela)
    $d = Read-MDEventData $XmlTexto
    if ($Fonte -like 'Serviço novo*') {
        $nome = [string]$d['ServiceName']; $cam = [string]$d['ImagePath']
        if ($nome -match $script:MDExecSvc -or ($cam -split '\\')[-1] -match '(?i)^psexesvc\.exe$') {
            # Quem conta a história é a regra 6. Se a auditoria de processos estiver desligada, este evento garante o aviso.
            return (Invoke-MDRuleHit -Regra 6 -Policy $Policy -Estado $Estado -Texto "o PsExec (ou parecido) instalou o serviço $nome" -Origem (Find-MDLogonOrigin -Sentinela $Sentinela -Estado $Estado -Recente 10) -Chave 'servico' -Silencio 360)
        }
        $m = Test-MDSuspectService -Nome $nome -Caminho $cam
        if (-not $m) { return '' }
        return (Invoke-MDRuleHit -Regra 10 -Policy $Policy -Estado $Estado -Texto "serviço novo suspeito '$nome', que $m" -Detalhe "Caminho: $(Get-MDShortLine $cam)" -Origem (Find-MDLogonOrigin -Sentinela $Sentinela -Estado $Estado -Recente 10) -Chave $cam -Silencio 60)
    }
    if ($Fonte -like 'Tarefa nova*') {
        $orig = Find-MDLogonOrigin -Sentinela $Sentinela -LogonId ([string]$d['SubjectLogonId']) -Estado $Estado
        $cmd = ''
        if ([string]$d['TaskContent'] -match '(?s)<Command>(.*?)</Command>') { $cmd = [Net.WebUtility]::HtmlDecode($Matches[1]).Trim() }
        if ($cmd -and $cmd.IndexOf(' ') -ge 0 -and -not $cmd.StartsWith('"')) { $cmd = "`"$cmd`"" }
        if ([string]$d['TaskContent'] -match '(?s)<Arguments>(.*?)</Arguments>') { $cmd += ' ' + [Net.WebUtility]::HtmlDecode($Matches[1]) }
        # Quem está na área de trabalho remota cria tarefa nesta máquina, não de outra.
        $daqui = (-not $orig)
        if ($orig -and $Sentinela -and $script:MDSentinelModo -eq 'nativo') { $x = $Sentinela.OrigemLogon(([string]$d['SubjectLogonId']).ToLower()); if ($x -and [string]$x[2] -ne '3') { $daqui = $true } }
        if ($daqui) { return (Invoke-MDLocalTask -Dados $d -Comando $cmd -Policy $Policy -Estado $Estado) }
        $so = [bool](Test-MDEssential -Ip $orig -Policy $Policy)
        return (Invoke-MDRuleHit -Regra 9 -Policy $Policy -Estado $Estado -Texto "tarefa agendada '$($d['TaskName'])' criada de fora" -Detalhe "Ela roda: $(Get-MDShortLine $cmd)" -Origem $orig -Usuario "$($d['SubjectDomainName'])\$($d['SubjectUserName'])" -Chave "$orig|$($d['TaskName'])" -Silencio 60 -SoRegistro:$so)
    }
    if ($Fonte -like 'Defender*') {
        # O aviso do evento 5001 já é dado na verificação do Mais Detect; aqui só religa, com a regra ativada.
        if ((Get-MDRuleStage -Id 17 -Policy $Policy) -ne 'Ativado') { return '' }
        Start-Sleep -Seconds 2
        $ok = $false
        try { $ok = Restore-MDDefender } catch { Write-MDLog "Regra 17: não consegui religar o Defender: $($_.Exception.Message)" }
        if (-not $ok) { return '' }
        if (-not (Test-MDSilence -Estado $Estado -Chave '17|religou' -Minutos 10)) { Write-MDAlert -Tipo 'Regra' -Regra 17 -Gravidade 'Critico' -Acao 'Religou' -Mensagem 'A proteção em tempo real do Defender foi desligada. O Mais Detect mandou religar.' | Out-Null }
        return 'Religou'
    }
    return ''
}

function Get-MDPortProxy {
    # Redirecionamentos de porta (netsh portproxy) gravados no registro: 'escuta -> destino'.
    $l = @()
    foreach ($t in 'v4tov4', 'v4tov6', 'v6tov4', 'v6tov6') {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\$t\tcp"
        if (-not (Test-Path -LiteralPath $k)) { continue }
        $i = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
        if ($i) { foreach ($n in @($i.GetValueNames())) { if ($n) { $l += "$($n.Replace('/', ':')) -> $(([string]$i.GetValue($n)).Replace('/', ':'))" } } }
    }
    return $l
}

function Test-MDInternalScan {
    <#
        Regra 13. A cada 15 s olha as conexões que ainda esperam resposta: 20 máquinas internas diferentes na mesma porta
        em 60 s é varredura. Devolve $null ou @{ Porta; Quantas; Exemplos }.
    #>
    param([hashtable]$Estado, [object[]]$Conexoes, [datetime]$Agora = (Get-Date))
    foreach ($c in @($Conexoes)) {
        if ($null -eq $c) { continue }
        $ip = [string]$c.Ip
        if (-not (Test-MDPrivateIp $ip)) { continue }
        $p = [int]$c.Porta
        if (-not $Estado.Portas.ContainsKey($p)) { $Estado.Portas[$p] = @{} }
        $Estado.Portas[$p][$ip] = $Agora
    }
    $achado = $null
    foreach ($p in @($Estado.Portas.Keys)) {
        $m = $Estado.Portas[$p]
        foreach ($ip in @($m.Keys)) { if (($Agora - $m[$ip]).TotalSeconds -gt 60) { $m.Remove($ip) } }
        if ($m.Count -eq 0) { $Estado.Portas.Remove($p); continue }
        if ($m.Count -ge 20 -and ($null -eq $achado -or $m.Count -gt $achado.Quantas)) { $achado = @{ Porta = $p; Quantas = $m.Count; Exemplos = (@($m.Keys | Sort-Object | Select-Object -First 5) -join ', ') } }
    }
    return $achado
}

function Invoke-MDScanCheck {
    param([object]$Policy, [hashtable]$Estado)
    if ((Get-MDRuleStage -Id 13 -Policy $Policy) -eq 'Desligado') { return '' }
    $agora = Get-Date
    if ($agora -lt $Estado.ProxVarredura) { return '' }
    $Estado.ProxVarredura = $agora.AddSeconds(15)
    $con = New-Object System.Collections.Generic.List[object]
    foreach ($c in [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()) {
        if ([string]$c.State -eq 'SynSent') { $con.Add([pscustomobject]@{ Ip = ([string]$c.RemoteEndPoint.Address).Split('%')[0]; Porta = [int]$c.RemoteEndPoint.Port }) }
    }
    $v = Test-MDInternalScan -Estado $Estado -Conexoes $con.ToArray() -Agora $agora
    if (-not $v -or (Test-MDSilence -Estado $Estado -Chave "13|$($v.Porta)")) { return '' }
    # Qual programa? O dono da maioria das conexões pendentes.
    $quem = 'programa não identificado'; $orig = ''
    try {
        $g = @(Get-NetTCPConnection -State SynSent -ErrorAction Stop | Where-Object { [int]$_.RemotePort -eq $v.Porta } | Group-Object OwningProcess | Sort-Object Count -Descending)[0]
        if ($g) {
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$g.Name)" -OperationTimeoutSec 10 -ErrorAction Stop
            if ($p) {
                # A análise da rede do próprio Mais Detect também conversa com a rede toda.
                if ([string]$p.CommandLine -match '(?i)MaisDetect') { [void](Test-MDSilence -Estado $Estado -Chave "13|$($v.Porta)" -Minutos 5); return '' }
                $quem = "$($p.Name) (PID $($p.ProcessId)) em $($p.ExecutablePath)"
                # Aberto logo depois de uma execução remota: a varredura é da máquina que mandou.
                $ex = @($Estado.Execucoes | Where-Object { $p.CreationDate -and ([datetime]$p.CreationDate) -ge $_.Quando.AddSeconds(-5) -and ($agora - $_.Quando).TotalMinutes -lt 15 } | ForEach-Object { $_.Ip } | Select-Object -Unique)
                if ($ex.Count -eq 1) { $orig = $ex[0] }
            }
        }
    } catch { }
    return (Invoke-MDRuleHit -Regra 13 -Policy $Policy -Estado $Estado -Texto "este servidor tentou conectar em $($v.Quantas) máquinas da rede interna na porta $($v.Porta) em 1 minuto" -Detalhe "Programa: $quem. Exemplos: $($v.Exemplos)." -Origem $orig -Chave "$($v.Porta)" -Silencio 180)
}

function Invoke-MDRuleMinute {
    # Conferência de cada minuto: redirecionamento de porta, firewall, antivírus e o histórico de contas.
    param([object]$Policy, [hashtable]$Estado, [object]$Sentinela)
    try { Step-MDLogonHistory -Estado $Estado -AoVivo ($script:MDSentinelModo -eq 'nativo'); Save-MDKnownLogon $Estado } catch { Write-MDLog "Regras: histórico de contas: $($_.Exception.Message)" }
    $agora = Get-Date
    foreach ($k in @($Estado.Avisos.Keys)) { if ($Estado.Avisos[$k] -lt $agora) { $Estado.Avisos.Remove($k) } }
    Save-MDSilence $Estado
    Invoke-MDCloudMinute -Policy $Policy -Estado $Estado
    Invoke-MDHideMinute -Policy $Policy -Estado $Estado
    Invoke-MDAccountMinute -Policy $Policy -Estado $Estado
    Invoke-MDEnvironmentMinute -Policy $Policy -Estado $Estado
    try { Invoke-MDLearningMinute -Policy $Policy } catch { Write-MDLog "Aprendizado: $($_.Exception.Message)" }
    foreach ($k in @($Estado.Falhas.Keys)) { $l = $Estado.Falhas[$k]; if ($l.Count -eq 0 -or ($agora - $l[$l.Count - 1].Quando).TotalMinutes -gt 15) { $Estado.Falhas.Remove($k) } }

    # Regra 11: o que já existia quando a Sentinela conferiu pela primeira vez não é novidade.
    try {
        $arq = Join-Path (Get-MDRegistroFolder) 'redirecionamentos.txt'
        $tem = @(Get-MDPortProxy)
        if ($null -eq $Estado.PortProxy) {
            if (Test-Path -LiteralPath $arq) { $Estado.PortProxy = @([IO.File]::ReadAllLines($arq)) }
            else {
                $Estado.PortProxy = $tem
                if ($tem.Count -gt 0) { Write-MDRegistro -Tipo 'Regra' -Regra 11 -Gravidade 'Info' -Acao 'Só registrou' -Mensagem "Redirecionamentos de porta que já existiam nesta máquina: $($tem -join '; ')." }
                [IO.File]::WriteAllLines($arq, [string[]]$tem)
            }
        }
        $novos = @($tem | Where-Object { $Estado.PortProxy -notcontains $_ })
        if ($novos.Count -gt 0) { [void](Invoke-MDRuleHit -Regra 11 -Policy $Policy -Estado $Estado -Texto "redirecionamento de porta novo nesta máquina: $($novos -join '; ')" -Detalhe 'Se ninguém da equipe criou, esta máquina pode estar servindo de ponte.' -Chave ($novos -join ';') -Silencio 60) }
        if (($tem -join ';') -ne (@($Estado.PortProxy) -join ';')) { $Estado.PortProxy = $tem; [IO.File]::WriteAllLines($arq, [string[]]$tem) }
    } catch { Write-MDLog "Regra 11: $($_.Exception.Message)" }

    # Regra 18: perfil que estava ligado e apareceu desligado, por comando ou não.
    try {
        $fw = Get-MDFirewallState
        # Durante o isolamento pelo SOC o firewall pode estar ligado só por causa dele: vale o que se via antes.
        if (Get-MDSocIsolation) { $fw = $Estado.Firewall }
        elseif ($Estado.Firewall) {
            $caiu = @($Estado.Firewall.Keys | Where-Object { $Estado.Firewall[$_] -and $fw.ContainsKey($_) -and -not $fw[$_] })
            if ($caiu.Count -gt 0) {
                $f = Invoke-MDRuleHit -Regra 18 -Policy $Policy -Estado $Estado -Texto "o Firewall do Windows foi desligado ($($caiu -join ', '))" -Detalhe 'Sem ele, os bloqueios de IP não têm efeito.' -Chave 'perfil' -Silencio 10 -Religar { Restore-MDFirewall -Estado $Estado }
                if ($f -eq 'Religou') { $fw = Get-MDFirewallState }
            }
        }
        $Estado.Firewall = $fw
    } catch { Write-MDLog "Regra 18: $($_.Exception.Message)" }

    # Regra 17: serviço de antivírus que rodava e está parado há 3 conferências (atualização reinicia em menos tempo).
    try {
        $sv = @(Get-Service -Name $script:MDAvServicos -ErrorAction SilentlyContinue)
        $outro = @($sv | Where-Object { $_.Name -ne 'WinDefend' -and [string]$_.Status -eq 'Running' }).Count -gt 0
        foreach ($s in $sv) {
            $n = [string]$s.Name
            if ([string]$s.Status -eq 'Running') { $Estado.Antivirus[$n] = 0; continue }
            if (-not $Estado.Antivirus.ContainsKey($n)) { continue }
            $Estado.Antivirus[$n]++
            if ($Estado.Antivirus[$n] -ne 3 -or ($n -eq 'WinDefend' -and $outro)) { continue }
            $rel = $null
            if ($n -eq 'WinDefend') { $rel = { Restore-MDDefender } }
            [void](Invoke-MDRuleHit -Regra 17 -Policy $Policy -Estado $Estado -Texto "o antivírus parou: serviço '$($s.DisplayName)'" -Detalhe 'Estava rodando e está parado há 3 minutos.' -Chave $n -Silencio 60 -Religar $rel)
        }
    } catch { Write-MDLog "Regra 17: $($_.Exception.Message)" }
}

# Regras que precisam saber quem entrou com senha certa (evento 4624).
$script:MDRegrasLogon = @(1..13) + @(38, 40, 52, 53, 67, 68, 69)
# Regras que olham cada programa aberto (evento 4688).
$script:MDRegrasProcesso = @(6, 7, 8, 11, 12, 32, 33, 34, 36, 37, 39, 47, 48, 49, 50, 51, 60, 61, 62, 64, 65, 66) + (14..19)

function Get-MDRuleSignature([object]$Policy) {
    # O que a Sentinela precisa escutar. Se mudar, ela refaz as assinaturas dos logs do Windows.
    return (@((Test-MDRulesWanted $Policy $script:MDRegrasLogon), (Test-MDRulesWanted $Policy (, 54)), (Test-MDRulesWanted $Policy (, 55)), (Test-MDRulesWanted $Policy (57, 58)), (Test-MDRulesWanted $Policy (6, 10)), (Test-MDRulesWanted $Policy (9, 44)), ((Get-MDRuleStage -Id 17 -Policy $Policy) -eq 'Ativado'), (Test-MDRulesWanted $Policy $script:MDRegrasProcesso), (Test-MDRulesWanted $Policy (, 60)), (Test-MDRulesWanted $Policy (59, 61, 63)), (Test-MDRulesWanted $Policy (, 32)), (Test-MDRulesWanted $Policy (, 33)), (Test-MDRulesWanted $Policy (, 35)), (Test-MDRulesWanted $Policy (, 39))) -join ',')
}

function Enable-MDTaskAudit([object]$Policy) {
    # Liga a auditoria de tarefas (evento 4698) uma vez. Se a pessoa desfizer em Correções, não insiste.
    if (@(Get-MDAction -Status Todas | Where-Object { $_.Tipo -eq 'Reforco' -and [string]$_.Alvo -like 'AuditoriaTarefas*' }).Count -gt 0) { return }
    Set-MDHardening -Reforco AuditoriaTarefas -Policy $Policy -Confirm:$false -ErrorAction Stop | Out-Null
}

function Invoke-MDLoginRule {
    # Uma falha de login com IP (evento do Windows ou log de FTP): listas, força bruta, reputação e regras de máquina interna.
    # Devolve o texto da última detecção ou ''.
    param([object]$Falha, [object]$Policy, [hashtable]$Regras, [hashtable]$ForcaBruta, [hashtable]$Reputacao, [object]$Indice, [hashtable]$Contadores)
    $soConexao = $Falha.Fonte -like 'RDP conex*'
    if ($soConexao) { $Regras.SemIp.Tem131 = $true; Add-MDRemoteConnection -SemIp $Regras.SemIp -Ip $Falha.Ip -Quando $Falha.Quando }
    else {
        $Contadores.FalhasLogin++
        $cod = ''
        if ($Falha.PSObject.Properties['Codigo']) { $cod = [string]$Falha.Codigo }
        Add-MDLogonError -Estado $Regras -Ip $Falha.Ip -Usuario $Falha.Usuario -Quando ([datetime]$Falha.Quando) -Fonte ([string]$Falha.Fonte) -Codigo $cod
    }
    $liberado = Test-MDAllowlisted -IpAddress $Falha.Ip -Allowlist $Policy.Allowlist
    $dec = $null
    if (-not $liberado) {
        if ((Get-MDRuleStage -Id 22 -Policy $Policy) -ne 'Desligado' -and -not $ForcaBruta.Avisados.ContainsKey("obs|22|$($Falha.Ip)")) { $dec = Test-MDThreatAttempt -Falha $Falha -Indice $Indice -Estado $ForcaBruta }
        if (-not $dec -and -not $soConexao) {
            if ((Get-MDRuleStage -Id 21 -Policy $Policy) -ne 'Desligado') { $dec = Test-MDLoginFailure -Estado $ForcaBruta -Falha $Falha -Policy $Policy }
            if (-not $dec -and -not $ForcaBruta.Bloqueados.ContainsKey($Falha.Ip) -and (Get-MDRuleStage -Id 23 -Policy $Policy) -ne 'Desligado') {
                $mot = Add-MDReputationQuery -Estado $Reputacao -Ip $Falha.Ip -Policy $Policy
                if ($mot) { $dec = [pscustomobject]@{ Ip = $Falha.Ip; Fonte = $Falha.Fonte; Motivo = "$mot; bloqueado na 1ª senha errada"; DeLista = $true; Regra = 23 } }
            }
        }
        if ($dec) { Invoke-MDSentinelBlock -Decisao $dec -Policy $Policy -Estado $ForcaBruta -Contadores $Contadores }
    }
    if ($soConexao -or ($dec -and $ForcaBruta.Bloqueados.ContainsKey($Falha.Ip))) {
        if ($dec) { return "IP $($dec.Ip): $($dec.Motivo)" }
        return ''
    }
    # Rede liberada ou interna: não vale o limite de fora, valem as regras 1 a 5.
    if ($liberado -or (Test-MDPrivateIp $Falha.Ip)) {
        foreach ($d in @((Test-MDInternalFailure -Estado $Regras -Falha $Falha -Policy $Policy), (Test-MDTwoBehaviors -Estado $Regras -Ip $Falha.Ip -Policy $Policy))) {
            if (-not $d) { continue }
            $f = Invoke-MDInternalBlock -Decisao $d -Policy $Policy -Estado $Regras
            if ($f) { return "Máquina $($d.Ip): $($d.Motivo) ($f)" }
        }
    }
    if ($dec) { return "IP $($dec.Ip): $($dec.Motivo)" }
    return ''
}

function Invoke-MDLogonRule {
    # Entrada com senha certa { ip, usuário, tipo, ticks, domínio }: regras 38, 52 e 53, entrada nova para a Central (regra 40) e histórico de contas.
    param([string[]]$Logon, [object]$Policy, [hashtable]$Estado)
    $feito = ''
    try { $feito = Invoke-MDEnvironmentLogon -Logon $Logon -Policy $Policy -Estado $Estado } catch { Write-MDLog "Regras 67 a 69: $($_.Exception.Message)" }
    if ($Logon.Length -gt 6 -and $Logon[6] -eq '1') { return $feito }   # a mesma entrada já passou pelas outras regras há pouco
    $d = $null
    if ((Get-MDRuleStage -Id 38 -Policy $Policy) -ne 'Desligado') { $d = Test-MDLogonAfterErrors -Estado $Estado -Ip $Logon[0] -Usuario $Logon[1] -Policy $Policy }
    $ip = ConvertTo-MDCleanIp $Logon[0]; $u = ConvertTo-MDAccountKey $Logon[1]
    if ($ip -and $u -and -not $u.EndsWith('$') -and $u -ne 'anonymous logon' -and $Estado.HistoricoPronto -and @($Estado.Locais) -notcontains $ip -and -not $Estado.Logons.ContainsKey("$ip|$u") `
            -and $Estado.Central.Logons.Count -lt 500 -and (Get-MDRuleStage -Id 40 -Policy $Policy) -ne 'Desligado') {
        $Estado.Central.Logons.Add([pscustomobject]@{ Conta = $u; Ip = $ip; Tipo = [string]$Logon[2] })
    }
    Add-MDKnownLogon -Estado $Estado -Ip $Logon[0] -Usuario $Logon[1]
    # Antes de aprender: o login de agora ainda não é costume.
    try { $f = Invoke-MDAccountHabit -Logon $Logon -Ip $ip -Policy $Policy -Estado $Estado; if ($f) { $feito = $f } } catch { Write-MDLog "Regras 52 e 53: $($_.Exception.Message)" }
    try { Add-MDBehaviorSample -Tipo Logon -Conta $Logon[1] -Ip $ip } catch { }
    if ($d) { $feito = Invoke-MDLogonAfterErrors -Decisao $d -Policy $Policy -Estado $Estado }
    return $feito
}

function Test-MDRulesWanted([object]$Policy, [int[]]$Ids) {
    foreach ($i in $Ids) { if ((Get-MDRuleStage -Id $i -Policy $Policy) -ne 'Desligado') { return $true } }
    return $false
}

# ---------------------------------------------------------------------------
# 17) Servidor na cloud e servidor exposto (regras 32 a 39)
# ---------------------------------------------------------------------------

$script:MDPortasAdmin = @{ 22 = 'SSH'; 139 = 'compartilhamento de arquivos (SMB)'; 445 = 'compartilhamento de arquivos (SMB)'; 1433 = 'SQL Server'; 1521 = 'Oracle'; 3306 = 'MySQL'; 3389 = 'Área de Trabalho Remota'; 5432 = 'PostgreSQL'; 5900 = 'VNC'; 5985 = 'WinRM'; 5986 = 'WinRM' }
$script:MDEnvioLimite = 2GB
# Programas que o provedor de cloud instala e que leem o serviço de metadados o tempo todo.
$script:MDAgenteCaminho = '(?i)^[a-z]:\\(program files( \(x86\))?\\(oracle( cloud agent)?|oraclecloudagent|amazon|aws|google|cloudbase solutions|windows azure|microsoft (monitoring agent|azure \w+)|azure\w*|zabbix[^\\]*|datadog|veeam)\\|windowsazure\\|packages\\plugins\\|programdata\\(amazon|guestconfig)\\)|\\google\\cloud sdk\\'
$script:MDPastaEstranha = '(?i)\\(temp|tmp)\\|\\appdata\\(?!local\\(programs|google\\cloud sdk)\\)|\\users\\public\\|\\perflogs\\|\\downloads\\|\\\$recycle\.bin\\|^[a-z]:\\programdata\\[^\\]+$|\\windows\\(debug|tasks|tracing|fonts|help|media)\\'
$script:MDInterpretador = @('cmd', 'powershell', 'pwsh', 'powershell_ise', 'cscript', 'wscript', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin', 'curl', 'wget', 'python', 'pythonw', 'py', 'perl', 'ruby', 'node', 'java', 'php')
$metaIp = '169\.254\.169\.254|metadata\.google\.internal|\[?fd00:(ec2|c1)::(254|a9fe:a9fe)\]?'
$script:MDMetaLinha = '(?i)(' + $metaIp + ')'
$script:MDMetaCredencial = '(?i)(' + $metaIp + ')\S*/(opc/v\d+/identity|\S*iam/security-credentials|\S*identity-credentials|latest/api/token|latest/user-data|metadata/identity|computemetadata/\S*(service-accounts|token)|opc/v\d+/instance/metadata)'
$script:MDChaveLinha = '(?i)(\.oci\\(config\b|sessions\\|[\w .-]+\.pem\b)|\.aws\\(credentials|config|sso\\cache)|\.azure\\(accesstokens|msal_token_cache|service_principal)|\.ssh\\(id_\w+(?!\.pub)\b|[\w .-]+\.(pem|ppk|key)\b)|\.kube\\config\b|gcloud\\(credentials\.db|access_tokens\.db|application_default_credentials|legacy_credentials))'
# Quem copia ou lê arquivo pela linha de comando. O ssh, o git e as ferramentas da própria cloud ficam de fora.
$script:MDCopiadores = @('cmd', 'powershell', 'pwsh', 'robocopy', 'xcopy', 'certutil', 'esentutl', 'makecab', 'findstr', 'more', 'tar', '7z', '7za', '7zg', 'rar', 'winrar', 'curl', 'wget', 'bitsadmin')
$script:MDLeitorChave = '(?i)^(aws|aws-vault|session-manager-plugin|oci|az|azcopy|gcloud|gsutil|bq|ssh|ssh-add|ssh-agent|sshd|ssh-keygen|ssh-shellhost|scp|sftp|sftp-server|git|git-\S+|plink|pscp|psftp|pageant|putty|winscp|filezilla|mobaxterm|mremoteng|termius|terraform\S*|tofu|packer|vagrant|ansible\S*|pulumi\S*|kubectl|helm|k9s|lens|docker\S*|code|devenv|idea64|dbeaver|msmpeng|mpcmdrun|mcshield|mfe\w+|masvc|macmnsvc|ekrn|avp|sentinelagent\S*|csfalcon\S*|searchprotocolhost|searchindexer|searchfilterhost|tiworker|vssvc|wbengine|dfsrs)$'
$script:MDBackupNome = '(?i)(veeam|acronis|acrsch|cvd$|clbackup|gxcvd|beremote|bengine|bpbkar|nbdisco|arcserve|bacula|bareos|cloudberry|msp360|online backup|iperius|cobian|duplicati|urbackup|nakivo|datto|carbonite|cbengine|obengine)'
$script:MDPaiServidor = '^(w3wp|httpd|apache|nginx|php-cgi|php-win|tomcat\d*w?|sqlservr|mysqld|postgres|coldfusion|jbosssvc|wildfly\S*|caddy|iisexpress)$'
$script:MDFilhoServidor = @('cmd', 'powershell', 'pwsh', 'cscript', 'wscript', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin', 'whoami', 'net', 'net1', 'nltest', 'systeminfo', 'tasklist', 'quser', 'ipconfig', 'arp', 'netstat', 'wmic', 'curl', 'at', 'schtasks', 'reg', 'sc')
$script:MDReconLinha = '(?i)(\bwhoami\b|\bnet1?(\.exe)?\s+(user|localgroup|group|view|share|accounts)\b|\bnltest\b|\bsysteminfo\b|\btasklist\b|\bquser\b|\bipconfig\b|\bnetstat\b|\bcertutil\b.*(urlcache|decode)|\bbitsadmin\b.*/transfer|&\s*echo\s+\[?\w{1,8}\]?\s*&\s*cd\b|\becho\s.*>\s*\S+\.(aspx?|ashx|asmx|jspx?|php)\b|\breg(\.exe)?\s+(save|add)\b|\bschtasks\b.*/create)'
$script:MDBaixaPs = '(?i)(download(string|data|file)|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|\bwget\b|\bcurl\b|start-bitstransfer|net\.webclient|net\.http\.httpclient|openread\(|msxml2\.\w*xmlhttp)'
$script:MDExecutaPs = '(?i)(\biex\b|' + ('invoke-' + 'expression') + '|\]::load\(|scriptblock\]::create|start-process|\bsaps\b|;\s*&\s*\S|\|\s*powershell|\bstart\s+\S+\.(exe|bat|ps1|vbs))'
$script:MDEscondePs = '(?i)\s[-/]w(i(n(d(o(w(s(t(y(l(e)?)?)?)?)?)?)?)?)?)?\s+(h(i(d(d(e(n)?)?)?)?)?|1)\b'
$script:MDSitesInstalador = '(?i)https?://((community\.)?chocolatey\.org|get\.scoop\.sh|aka\.ms|dot\.net|([\w-]+\.)*(microsoft|windowsupdate|visualstudio)\.com|awscli\.amazonaws\.com|dl\.google\.com)/'
$script:MDEnvioNome = '^(rclone.*|megasync.*|megacmd.*|mega-(put|sync|login)|megatools|megaput|megacopy|megaclient)$'
$script:MDEnvioLinha = '(?i)\s(copy|sync|move|copyto|moveto)\s.*\s\S{2,}:\S*.*\s--(transfers|config|bwlimit|no-check-certificate|multi-thread-streams|ignore-existing|max-age|progress|drive-\S+|s3-\S+|mega-\S+)\b'
$script:MDAgenteServico = '(?i)^(OCA|OCAU\w*|OracleCloudAgent\w*|AmazonSSMAgent|AmazonCloudWatchAgent|AWSLiteAgent|WindowsAzureGuestAgent|RdAgent|GCEAgent|google_osconfig_agent|google-cloud-ops-agent\S*|cbengine|obengine)$|veeam|acronis|commvault|backup exec|netbackup|arcserve|bacula|bareos|cloudberry|msp360|iperius|cobian|duplicati|urbackup|nakivo|datto|carbonite|azure recovery services|oracle cloud agent|amazon ssm agent|cloudwatch agent|windows azure guest agent|google (compute engine agent|osconfig|cloud ops)'
$script:MDAgenteLinha = '(?i)(\b(net1?|sc)(\.exe)?\s+(\\\\\S+\s+)?(stop|delete)\s+|\bsc(\.exe)?\s+config\s+|(stop|remove)-service\s.*?)(["'']?)(veeam|acronis|acrsch|gxcvd|commvault|backupexec|arcserve|bacula|cloudberry|iperius|cobian|duplicati|urbackup|nakivo|OCA\b|OCAU|oracle ?cloud ?agent|amazonssmagent|amazoncloudwatchagent|windowsazureguestagent|gceagent|google_osconfig_agent)'

function New-MDCloudHit([hashtable]$H) {
    # Todos os campos existem: o módulo roda em modo estrito.
    $o = @{ Regra = 0; Texto = ''; Pausar = $false; SoRegistro = $false; Chave = ''; Silencio = 0; Gravidade = '' }
    foreach ($k in $H.Keys) { $o[$k] = $H[$k] }
    return $o
}

function Test-MDCloudProcess {
    <#
        Processo novo bate nas regras 32, 33, 34, 36, 37 ou 39? Devolve $null ou @{ Regra; Texto; Pausar; SoRegistro; Chave; Silencio }.
        Pausar só vem verdadeiro com certeza; o resto é aviso. Só lê o que veio no evento.
    #>
    param([object]$Processo, [string]$Base, [string]$Pai, [string]$Linha)
    $cam = [string]$Processo.Caminho
    $paiCam = [string]$Processo.Pai
    $limpa = [regex]::Replace(($Linha -replace '["''^`]', ''), '\s+', ' ')
    $barra = $limpa.Replace('/', '\')
    $escondido = ($limpa -match $script:MDEscondePs) -or ($Linha -match '(?i)\s[-/]e[a-z]*\s+["'']?[A-Za-z0-9+/=]{40,}')
    $deServidor = ($Pai -match $script:MDPaiServidor)

    # 36: servidor web ou banco abrindo prompt. Muito site legítimo chama o cmd: pausa só com cara de invasão.
    if ($deServidor -and $script:MDFilhoServidor -contains $Base) {
        $certo = ($limpa -match $script:MDReconLinha) -or $escondido -or (($Base -in 'powershell', 'pwsh', 'cmd', 'mshta', 'certutil', 'bitsadmin', 'curl') -and $limpa -match $script:MDBaixaPs -and $limpa -match '(?i)https?:')
        $ch = "$Pai|$Base|" + [regex]::Replace($limpa, '\d+', '#')
        if ($ch.Length -gt 200) { $ch = $ch.Substring(0, 200) }
        return (New-MDCloudHit @{ Regra = 36; Texto = "o servidor $($Pai) abriu o $($Processo.Nome)"; Pausar = $certo; Chave = $ch; Silencio = 1440 })
    }
    # 32: credenciais da máquina no serviço de metadados
    if ($limpa -match $script:MDMetaLinha) {
        if ($cam -match $script:MDAgenteCaminho -or $paiCam -match $script:MDAgenteCaminho) { return $null }
        $cred = ($limpa -match $script:MDMetaCredencial)
        $t = 'leitura dos dados da máquina no serviço de metadados da cloud'
        if ($cred) { $t = 'leitura das credenciais da máquina no serviço de metadados da cloud' }
        return (New-MDCloudHit @{ Regra = 32; Texto = "$t pelo $($Processo.Nome)"; Pausar = ($cred -and ($escondido -or $deServidor -or $cam -match $script:MDPastaEstranha)); SoRegistro = (-not $cred); Chave = "$Base|$($Processo.Usuario)|$cred"; Silencio = 360 })
    }
    # 37: baixa e executa da internet, escondido
    if ($limpa -match '(?i)https?:|\\\\\S+@\d+') {
        if ($Base -in 'powershell', 'pwsh', 'cmd' -and $limpa -match $script:MDBaixaPs -and $limpa -match $script:MDExecutaPs) {
            $sabido = ($limpa -match $script:MDSitesInstalador) -or ($paiCam -match $script:MDAgenteCaminho)
            $ipCru = ($limpa -match '(?i)https?://\d{1,3}(\.\d{1,3}){3}\b')
            if ($Base -ne 'cmd' -or $limpa -match '(?i)\b(powershell|pwsh)\b') {
                if ($sabido) { return (New-MDCloudHit @{ Regra = 37; Texto = "o $($Processo.Nome) baixou e executou um instalador conhecido"; SoRegistro = $true; Chave = "inst|$($Processo.Usuario)"; Silencio = 360 }) }
                if ($escondido -or $ipCru) { return (New-MDCloudHit @{ Regra = 37; Texto = "o $($Processo.Nome) baixou e executou um programa da internet, escondido"; Pausar = $true; Silencio = 10 }) }
                return (New-MDCloudHit @{ Regra = 37; Texto = "o $($Processo.Nome) baixou e executou um programa da internet"; SoRegistro = $true; Chave = "vis|$($Processo.Usuario)"; Silencio = 60 })
            }
        }
        if ($Base -eq 'mshta' -and $limpa -match '(?i)mshta(\.exe)?\s+(javascript:.*)?https?:') { return (New-MDCloudHit @{ Regra = 37; Texto = 'o mshta executou uma página da internet'; Pausar = $true; Silencio = 10 }) }
        if ($Base -eq 'regsvr32' -and $limpa -match '(?i)/i:https?:') { return (New-MDCloudHit @{ Regra = 37; Texto = 'o regsvr32 executou um script da internet'; Pausar = $true; Silencio = 10 }) }
        if (($Base -eq 'certutil' -and $limpa -match '(?i)urlcache|verifyctl') -or ($Base -eq 'bitsadmin' -and $limpa -match '(?i)/(transfer|addfile)')) {
            return (New-MDCloudHit @{ Regra = 37; Texto = "o $($Processo.Nome) baixou um arquivo da internet, jeito comum de trazer programa de ataque"; Silencio = 60 })
        }
    }
    # 33: chaves de cloud e SSH
    if ($script:MDCopiadores -contains $Base -and $barra -match $script:MDChaveLinha) {
        if (-not ($Base -in 'cmd', 'powershell', 'pwsh') -or $barra -notmatch '(?i)(^|[\s&|;(])(ssh|scp|sftp|git|plink|pscp|icacls|ssh-keygen|ssh-add|kubectl|terraform|aws|oci|az)(\.exe)?\s') {
            return (New-MDCloudHit @{ Regra = 33; Texto = "o $($Processo.Nome) leu um arquivo de chaves de acesso (cloud ou SSH)"; Chave = "$Base|$($Processo.Usuario)"; Silencio = 60 })
        }
    }
    # 34: comando que para agente de cloud ou backup
    if ($barra -match $script:MDAgenteLinha -and $barra -notmatch '(?i)config\s+\S+\s+start=\s*(auto|delayed-auto|demand)') {
        return (New-MDCloudHit @{ Regra = 34; Texto = 'comando para parar um agente de cloud ou de backup'; Silencio = 60 })
    }
    # 39: ferramentas de envio em massa
    if ($Base -match $script:MDEnvioNome) { return (New-MDCloudHit @{ Regra = 39; Texto = "programa de envio de arquivos para fora: $($Processo.Nome)"; Pausar = $true; Chave = "$Base|$($Processo.Usuario)"; Silencio = 1440 }) }
    if ($limpa -match $script:MDEnvioLinha -and $Base -notin 'robocopy', 'docker', 'kubectl', 'git') { return (New-MDCloudHit @{ Regra = 39; Texto = "envio de arquivos para fora no estilo do Rclone, com outro nome: $($Processo.Nome)"; Pausar = $true; Silencio = 60 }) }
    return $null
}

function Get-MDWatchedAdminPort {
    # Portas de administração vigiadas na regra 35, com a porta do RDP desta máquina.
    $p = @($script:MDPortasAdmin.Keys)
    $rdp = Get-MDRegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'PortNumber'
    if ($rdp.Existe -and [int]$rdp.Valor -gt 0 -and $p -notcontains [int]$rdp.Valor) { $script:MDPortasAdmin[[int]$rdp.Valor] = 'Área de Trabalho Remota'; $p += [int]$rdp.Valor }
    return $p
}

function Get-MDProcessBrief([int]$ProcessId) {
    # Linha de comando, usuário e programa pai de um processo ainda aberto.
    $o = @{ Linha = ''; Pai = ''; PaiCaminho = '' }
    try {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -OperationTimeoutSec 8 -ErrorAction Stop
        if ($p) {
            $o.Linha = [string]$p.CommandLine
            $q = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$p.ParentProcessId)" -OperationTimeoutSec 8 -ErrorAction Stop
            if ($q) { $o.Pai = [string]$q.Name; $o.PaiCaminho = [string]$q.ExecutablePath }
        }
    } catch { }
    return $o
}

function Invoke-MDNetworkFinding {
    # Achado do vigia de rede: metadados (32), porta de administração (35) e envio grande (39). Devolve o que foi feito.
    param([string[]]$Achado, [object]$Policy, [hashtable]$Estado)
    if ($Achado[0] -eq 'porta') {
        $porta = [int]$Achado[1]; $ip = $Achado[2]
        if (Test-MDAllowlisted -IpAddress $ip -Allowlist $Policy.Allowlist) { return '' }
        if (-not $Estado.Expostas.ContainsKey($porta)) { $Estado.Expostas[$porta] = @{} }
        if ($Estado.Expostas[$porta].Count -lt 2000) { $Estado.Expostas[$porta][$ip] = $true }
        return ''   # o aviso sai na conferência do minuto, um por porta por dia
    }
    $id = [int]$Achado[1]; $cam = [string]$Achado[2]
    $nome = $cam.Split('\')[-1]
    $base = ($nome -replace '(?i)\.exe$', '').ToLower()
    if ($Achado[0] -eq 'novo') { return (Invoke-MDNewInternet -Caminho $cam -Destino $Achado[3] -Policy $Policy -Estado $Estado) }
    if ($Achado[0] -eq 'batida') { return (Invoke-MDRegularCall -Achado $Achado -Policy $Policy -Estado $Estado) }
    if ($Achado[0] -eq 'oracle') { return (Invoke-MDOracleBurst -Achado $Achado -Policy $Policy -Estado $Estado) }
    if ($Achado[0] -eq 'meta') {
        if ($cam -match $script:MDAgenteCaminho) { return '' }
        $interp = $script:MDInterpretador -contains $base
        $estranha = $cam -match $script:MDPastaEstranha
        if (-not $interp -and -not $estranha -and $cam -match '^[A-Za-z]:' -and (Test-MDSystemPath $cam)) { return '' }
        $b = @{ Linha = ''; Pai = ''; PaiCaminho = '' }
        if ($interp -or $estranha) { $b = Get-MDProcessBrief $id }
        if ($b.Linha -match '(?i)MaisDetect' -or $b.PaiCaminho -match $script:MDAgenteCaminho -or $b.Linha -match '(?i)\\(windowsazure|packages\\plugins|amazon\\ssm|google\\compute engine|cloudbase)') { return '' }
        $pai = ($b.Pai -replace '(?i)\.exe$', '').ToLower()
        $certo = $estranha -or ($pai -match $script:MDPaiServidor) -or (" $($b.Linha)" -match $script:MDEscondePs)
        $det = "Programa: $cam (PID $id)."
        if ($b.Linha) { $det = "Comando: $(Get-MDShortLine $b.Linha)" }
        # Programa instalado em Arquivos de Programas costuma ser monitoramento ou backup: fica só no registro.
        $so = (-not $interp -and -not $estranha)
        $pausa = 0
        if ($certo) { $pausa = $id }
        return (Invoke-MDRuleHit -Regra 32 -Policy $Policy -Estado $Estado -Texto "o programa $nome falou com o serviço de metadados da cloud, que entrega as credenciais desta máquina" -Detalhe $det -ProcessId $pausa -Chave "rede|$cam" -Silencio 1440 -SoRegistro:$so)
    }
    if ($Achado[0] -eq 'envio') {
        if ([long]$Achado[4] -lt (Get-MDUploadLimit -Caminho $cam -Policy $Policy)) { return '' }
        if ($cam -match $script:MDBackupNome -or $base -match '^(onedrive\S*|filecoauth|googledrivefs|dropbox)$') { return '' }
        $gb = ([double]$Achado[4] / 1GB).ToString('0.0', [Globalization.CultureInfo]::GetCultureInfo('pt-BR'))
        $para = "para $($Achado[3])"
        if ([int]$Achado[5] -gt 1) { $para = "para $($Achado[5]) endereços, o principal é $($Achado[3])" }
        return (Invoke-MDRuleHit -Regra 39 -Policy $Policy -Estado $Estado -Texto "o programa $nome enviou $gb GB para a internet em até 1 hora" -Detalhe "Enviou $para. Programa: $cam (PID $id). Se for backup ou cópia combinada, é normal." -Chave "volume|$cam" -Silencio 1440 -Alvo "envio|$cam")
    }
    return ''
}

function Invoke-MDKeyFileRead {
    # Evento 4663 numa pasta de chaves (regra 33): quem abriu o arquivo não é ferramenta conhecida.
    param([string[]]$Evento, [object]$Policy, [hashtable]$Estado)
    $arq = $Evento[1]; $prog = $Evento[2]; $usu = $Evento[3]
    if ($arq -notmatch $script:MDChaveLinha) { return '' }
    $nome = $prog.Split('\')[-1]
    $base = ($nome -replace '(?i)\.exe$', '')
    if ($prog -and ($base -match $script:MDLeitorChave -or $prog -match $script:MDBackupNome -or $prog -match $script:MDAgenteCaminho -or $prog -match '(?i)oci[-_]?cli|awscli|\\azure|google\\cloud sdk')) { return '' }
    # O próprio dono abrindo no bloco de notas ou copiando pelo Explorer é uso normal.
    $dono = ''
    if ($arq -match '(?i)\\users\\([^\\]+)\\') { $dono = $Matches[1] }
    if ($base -in 'explorer', 'notepad', 'notepad++', 'wordpad', 'dllhost' -and $dono -and (ConvertTo-MDAccountKey $usu) -eq $dono.ToLower()) { return '' }
    $quem = "o programa $nome abriu"
    $ori = ''
    if (-not $prog) { $quem = 'alguém abriu, pela rede,' }
    return (Invoke-MDRuleHit -Regra 33 -Policy $Policy -Estado $Estado -Texto "$quem um arquivo de chaves de acesso (cloud ou SSH)" -Detalhe "Arquivo: $arq. Programa: $prog" -Usuario $usu -Origem $ori -Chave "$base|$usu" -Silencio 1440)
}

function Get-MDKeyFolder {
    # Pastas com chaves de cloud e SSH dos usuários desta máquina.
    $l = @()
    $raiz = "$env:SystemDrive\Users"
    if ($env:MAISDETECT_USUARIOS) { $raiz = $env:MAISDETECT_USUARIOS }
    foreach ($u in @(Get-ChildItem -LiteralPath $raiz -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -and $_.Name -notin 'Public', 'Default', 'All Users', 'Default User' })) {
        foreach ($s in '.oci', '.aws', '.azure', '.ssh', '.kube', 'AppData\Roaming\gcloud') { $p = Join-Path $u.FullName $s; if ([IO.Directory]::Exists($p)) { $l += $p } }
    }
    $sis = "$([Environment]::SystemDirectory)\config\systemprofile"
    foreach ($s in '.oci', '.aws', '.azure', '.ssh') { $p = "$sis\$s"; if ([IO.Directory]::Exists($p)) { $l += $p } }
    return $l
}

function Set-MDKeyFolderAudit {
    <#
        Pede ao Windows para registrar a leitura dos arquivos dessas pastas (só a auditoria: as permissões não mudam).
        -Remover tira o pedido, na desinstalação. Devolve as pastas mexidas.
    #>
    param([switch]$Remover)
    $todos = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
    $regra = New-Object Security.AccessControl.FileSystemAuditRule($todos, [Security.AccessControl.FileSystemRights]::ReadData,
        [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [Security.AccessControl.PropagationFlags]::InheritOnly, [Security.AccessControl.AuditFlags]::Success)
    $feitas = @()
    foreach ($p in @(Get-MDKeyFolder)) {
        try {
            $di = New-Object IO.DirectoryInfo($p)
            $acl = $di.GetAccessControl([Security.AccessControl.AccessControlSections]::Audit)
            $tem = @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' -and $_.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::ReadData }).Count -gt 0
            if ($Remover) { if (-not $tem) { continue }; [void]$acl.RemoveAuditRule($regra) } else { if ($tem) { continue }; $acl.AddAuditRule($regra) }
            $di.SetAccessControl($acl)
            $feitas += $p
        } catch { Write-MDLog "Regra 33: pasta $p não foi vigiada: $($_.Exception.Message)" }
    }
    return $feitas
}

function Enable-MDFileAudit([object]$Policy) {
    # Liga a auditoria de arquivos (evento 4663) uma vez. Se a pessoa desfizer em Correções, não insiste.
    if (@(Get-MDAction -Status Todas | Where-Object { $_.Tipo -eq 'Reforco' -and [string]$_.Alvo -like 'AuditoriaArquivos*' }).Count -gt 0) { return }
    if (@(Get-MDKeyFolder).Count -eq 0) { return }
    Set-MDHardening -Reforco AuditoriaArquivos -Policy $Policy -Confirm:$false -ErrorAction Stop | Out-Null
}

function Test-MDLogonAfterErrors {
    <#
        Regra 38: alguém entrou logo depois de várias senhas erradas. Devolve $null ou a decisão.
        Quem errou a própria senha algumas vezes e depois acertou não conta: conhecido desta máquina, ou poucas e lentas tentativas.
    #>
    param([hashtable]$Estado, [string]$Ip, [string]$Usuario, [object]$Policy, [datetime]$Agora = (Get-Date))
    $ipL = ConvertTo-MDCleanIp $Ip
    $u = ConvertTo-MDAccountKey $Usuario
    if (-not $ipL -or -not $u -or $u.EndsWith('$') -or $u -eq 'anonymous logon' -or $Estado.Erros.Count -eq 0 -or @($Estado.Locais) -contains $ipL) { return $null }
    $lim = $Agora.AddMinutes(-30)
    $contas = @{}; $quando = @(); $semIp = 0; $porFonte = @{}
    foreach ($e in $Estado.Erros) {
        if ($e.Quando -lt $lim -or $e.Quando -gt $Agora.AddSeconds(5)) { continue }
        if ($e.Ip -eq $ipL) {
            if ($e.Conta) { $contas[$e.Conta] = $true }
            # A mesma tentativa pode vir em dois registros do Windows: vale a fonte com mais.
            if (-not $porFonte.ContainsKey($e.Fonte)) { $porFonte[$e.Fonte] = @() }
            $porFonte[$e.Fonte] += $e
        } elseif (-not $e.Ip -and $e.Conta -eq $u) { $semIp++ }
    }
    $lista = @()
    foreach ($k in $porFonte.Keys) { if ($porFonte[$k].Count -gt $lista.Count) { $lista = $porFonte[$k] } }
    $total = $lista.Count
    $daConta = @($lista | Where-Object { $_.Conta -eq $u -or -not $_.Conta })
    if ($Estado.Logons.ContainsKey("$ipL|$u")) { return $null }   # essa pessoa já entra daqui: errou e acertou
    $rapido = $false
    if ($daConta.Count -ge 5) {
        $ord = @($daConta | Sort-Object Quando)
        for ($i = 4; $i -lt $ord.Count; $i++) { if (($ord[$i].Quando - $ord[$i - 4].Quando).TotalSeconds -le 15) { $rapido = $true; break } }
    }
    $mot = ''
    $certo = $true
    if ($contas.Count -ge 3 -and $total -ge 5) { $mot = "entrou com a conta '$u' depois de errar a senha de $($contas.Count) contas ($total erros em 30 minutos)" }
    elseif ($rapido) { $mot = "entrou com a conta '$u' depois de $($daConta.Count) senhas erradas em sequência rápida, no ritmo de um programa" }
    elseif ($daConta.Count -ge 10) { $mot = "entrou com a conta '$u' depois de $($daConta.Count) senhas erradas em 30 minutos, e nunca tinha entrado aqui" }
    elseif ($semIp -ge 10) { $mot = "entrou com a conta '$u', que teve $semIp senhas erradas nos últimos 30 minutos sem o Windows dizer de onde"; $certo = $false }
    if (-not $mot) { return $null }
    if (-not $Estado.HistoricoPronto) { $certo = $false }
    return [pscustomobject]@{ Ip = $ipL; Regra = 38; Bloquear = $certo; Chave = "$ipL|$u"; Motivo = $mot; Conta = $u }
}

function Invoke-MDLogonAfterErrors {
    param([object]$Decisao, [object]$Policy, [hashtable]$Estado)
    $ip = $Decisao.Ip
    $est = Get-MDRuleStage -Id 38 -Policy $Policy
    if ($est -eq 'Desligado') { return '' }
    $conselho = "A conta '$($Decisao.Conta)' pode estar comprometida: troque a senha dela e confira o que foi feito"
    if (Test-MDInternalIp $ip $Policy) { $Decisao.Motivo = "$($Decisao.Motivo). $conselho"; 
        $f = Invoke-MDInternalBlock -Decisao $Decisao -Policy $Policy -Estado $Estado
        # A regra das senhas erradas pode ter bloqueado um instante antes: o aviso da conta sai do mesmo jeito.
        if ($f -eq 'Já estava bloqueada') { Write-MDAlert -Tipo 'Regra' -Regra 38 -Gravidade 'Critico' -Origem $ip -Usuario $Decisao.Conta -Acao 'Avisou' -Mensagem "A máquina $ip $($Decisao.Motivo). Ela já tinha sido bloqueada." | Out-Null; $f = 'Avisou' }
        return $f
    }
    if (Test-MDSilence -Estado $Estado -Chave "38|$($Decisao.Chave)" -Minutos 60) { return '' }
    $frase = "O IP $ip $($Decisao.Motivo). $conselho."
    $acao = 'Avisou'; $ref = ''
    if ($est -eq 'Observar') { $acao = 'Só observou'; $frase += ' Regra em Observar: o IP não foi bloqueado.' }
    elseif (-not $Decisao.Bloquear) { $frase += ' O IP não foi bloqueado porque não há certeza de que os erros vieram dele.' }
    elseif ((Test-MDPaused $Policy) -or -not [bool]$Policy.BruteForce.Automatico) { $acao = 'Aguarda decisão'; $frase += ' Os bloqueios automáticos estão parados: o IP não foi bloqueado.' }
    else {
        $a = Block-MDRemoteIP -Ip $ip -Motivo "[auto] $($Decisao.Motivo)" -Policy $Policy -Confirm:$false
        if ($a) { $acao = 'Bloqueou'; $ref = $a.Id; $frase += ' O IP foi bloqueado.'; Add-MDCentralAttack -Ip $ip -Regra 38 -Motivo $Decisao.Motivo -AcaoId $a.Id -Policy $Policy }
        else { $frase += ' O IP já estava bloqueado.' }
    }
    Write-MDAlert -Tipo 'Regra' -Regra 38 -Gravidade 'Critico' -Origem $ip -Usuario $Decisao.Conta -Acao $acao -Mensagem $frase -Referencia $ref | Out-Null
    return $acao
}

function Add-MDLogonError {
    # Guarda a senha errada (30 minutos) para a regra 38.
    param([hashtable]$Estado, [string]$Ip, [string]$Usuario, [datetime]$Quando, [string]$Fonte, [string]$Codigo)
    if ($script:MDFalhaNeutra -contains ([string]$Codigo).ToLower()) { return }
    $u = ConvertTo-MDAccountKey $Usuario
    if ($u.EndsWith('$')) { return }
    if ($Estado.Erros.Count -ge 6000) { $Estado.Erros.RemoveRange(0, 2000) }
    $Estado.Erros.Add([pscustomobject]@{ Quando = $Quando; Ip = [string](ConvertTo-MDCleanIp $Ip); Conta = $u; Fonte = $Fonte })
}

function Invoke-MDCloudMinute {
    # Conferência de cada minuto das regras 33, 34 e 35.
    param([object]$Policy, [hashtable]$Estado)
    $agora = Get-Date
    $corte = $agora.AddMinutes(-31)
    [void]$Estado.Erros.RemoveAll([Predicate[object]] { param($x) $x.Quando -lt $corte })

    # Regra 33: perfis novos ganham a vigia das pastas de chaves (1 vez por hora).
    try {
        if ($agora -ge $Estado.ProxChaves -and $script:MDSentinelModo -eq 'nativo' -and (Get-MDRuleStage -Id 33 -Policy $Policy) -ne 'Desligado') {
            $Estado.ProxChaves = $agora.AddHours(1)
            Enable-MDFileAudit $Policy
            $f = @(Set-MDKeyFolderAudit)
            if ($f.Count -gt 0) { Write-MDLog "Regra 33: leitura vigiada em $($f -join '; ')." }
        }
    } catch { Write-MDLog "Regra 33: $($_.Exception.Message)" }

    # Regra 34: agente que rodava (início automático) e está parado ou sumiu há 5 conferências. Atualização leva menos que isso.
    try {
        if ((Get-MDRuleStage -Id 34 -Policy $Policy) -ne 'Desligado') {
            $arq = Join-Path (Get-MDRegistroFolder) 'agentes.txt'
            if ($null -eq $Estado.Agentes) {
                $Estado.Agentes = @{}
                if (Test-Path -LiteralPath $arq) { foreach ($l in [IO.File]::ReadAllLines($arq)) { $p = $l.Split('|'); if ($p.Length -eq 2 -and $p[0]) { $Estado.Agentes[$p[0]] = @{ Titulo = $p[1]; Parado = 0 } } } }
            }
            $sv = @{}
            foreach ($s in @(Get-Service -ErrorAction SilentlyContinue)) { if ($s.Name -match $script:MDAgenteServico -or $s.DisplayName -match $script:MDAgenteServico) { $sv[[string]$s.Name] = $s } }
            $mudou = $false
            foreach ($n in $sv.Keys) {
                if ([string]$sv[$n].Status -ne 'Running') { continue }
                if ($Estado.Agentes.ContainsKey($n)) { $Estado.Agentes[$n].Parado = 0; continue }
                $ini = Get-MDRegistryValue "HKLM:\SYSTEM\CurrentControlSet\Services\$n" 'Start'
                if ($ini.Existe -and [int]$ini.Valor -ne 2) { continue }   # de início manual, liga e desliga sozinho
                $Estado.Agentes[$n] = @{ Titulo = ([string]$sv[$n].DisplayName).Replace('|', ' '); Parado = 0 }; $mudou = $true
            }
            foreach ($n in @($Estado.Agentes.Keys)) {
                $a = $Estado.Agentes[$n]
                $existe = $sv.ContainsKey($n)
                if ($existe -and [string]$sv[$n].Status -eq 'Running') { continue }
                $a.Parado++
                if ($a.Parado -ne 5) { continue }
                $t = "o agente de cloud ou backup parou: serviço '$($a.Titulo)'"; $det = 'Estava rodando e está parado há 5 minutos.'; $rel = $null
                if (-not $existe) { $t = "o agente de cloud ou backup foi removido: serviço '$($a.Titulo)'"; $det = 'Ele rodava nesta máquina e não existe mais.'; $Estado.Agentes.Remove($n); $mudou = $true }
                else { $rel = { Start-Service -Name $n -ErrorAction Stop; $true } }
                [void](Invoke-MDRuleHit -Regra 34 -Policy $Policy -Estado $Estado -Texto $t -Detalhe $det -Chave $n -Silencio 1440 -Religar $rel)
            }
            if ($mudou) { [IO.File]::WriteAllLines($arq, [string[]]@($Estado.Agentes.Keys | Sort-Object | ForEach-Object { "$_|$($Estado.Agentes[$_].Titulo)" })) }
        }
    } catch { Write-MDLog "Regra 34: $($_.Exception.Message)" }

    # Regra 35: no modo reserva não há vigia de rede; olha uma vez por minuto.
    try {
        if ((Get-MDRuleStage -Id 35 -Policy $Policy) -ne 'Desligado') {
            if ($script:MDSentinelModo -ne 'nativo') {
                $pv = @(Get-MDWatchedAdminPort)
                foreach ($c in [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()) {
                    if ([string]$c.State -ne 'Established' -or $pv -notcontains [int]$c.LocalEndPoint.Port) { continue }
                    $ip = ConvertTo-MDCleanIp ([string]$c.RemoteEndPoint.Address)
                    if ($ip -and -not (Test-MDAllowlisted -IpAddress $ip -Allowlist $script:MDNeverBlock)) { [void](Invoke-MDNetworkFinding -Achado @('porta', [string]$c.LocalEndPoint.Port, $ip) -Policy $Policy -Estado $Estado) }
                }
            }
            foreach ($p in @($Estado.Expostas.Keys)) {
                $ips = @($Estado.Expostas[$p].Keys)
                $Estado.Expostas.Remove($p)
                if ($ips.Count -eq 0) { continue }
                $q = "$($ips.Count) endereços"; if ($ips.Count -eq 1) { $q = '1 endereço' }
                [void](Invoke-MDRuleHit -Regra 35 -Policy $Policy -Estado $Estado -Texto "a porta $p ($($script:MDPortasAdmin[$p])) recebeu conexão direto da internet, de $q" `
                        -Detalhe "Exemplos: $(@($ips | Select-Object -First 5) -join ', '). Libere essa porta só para a VPN ou para os IPs da equipe, nas regras de rede da cloud (Security List ou grupo de segurança)." -Chave "$p" -Silencio 1440)
            }
        }
    } catch { Write-MDLog "Regra 35: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------------------
# 18) Conversa com a Central (regras 40 a 42). A cada 30 segundos, sem prender a Sentinela, a máquina conta os IPs que bloqueou
# e as entradas novas, e recebe os IPs que atacaram as outras máquinas do mesmo cliente. Sem a Central configurada, não faz nada.
# ---------------------------------------------------------------------------

$script:MDCentralFila = New-Object System.Collections.Generic.List[object]
$script:MDCentralPorHora = 100

function Get-MDField([object]$Objeto, [string]$Nome) {
    # Campo de um JSON que pode não vir (versões diferentes da Central).
    if ($null -eq $Objeto) { return $null }
    $p = $Objeto.PSObject.Properties[$Nome]
    if ($p) { return $p.Value }
    return $null
}

function Get-MDCentralStatePath { Join-Path (Get-MDRegistroFolder) 'central-troca.json' }

function New-MDCentralState {
    $s = @{ Cfg = $null; CfgMarca = ''; ProxCfg = [datetime]::MinValue; Tarefa = $null; Enviando = $null; Prox = [datetime]::MinValue; Falhas = 0; Cursor = [long]0; Serie = ''; Logons = (New-Object System.Collections.Generic.List[object])
        Enviados = @{}; Recebidos = @{}; Retirados = @(); UltimoOk = ''; Erro = ''; Mudou = $false; ProxRetirados = [datetime]::MinValue; Horas = @() }
    $arq = Get-MDCentralStatePath
    if (Test-Path -LiteralPath $arq) {
        try {
            $j = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
            $s.Cursor = [long](Get-MDField $j 'Cursor'); $s.Serie = [string](Get-MDField $j 'Serie'); $s.UltimoOk = ConvertTo-MDIsoText (Get-MDField $j 'UltimoOk'); $s.Erro = [string](Get-MDField $j 'Erro')
            foreach ($n in 'Enviados', 'Recebidos') { foreach ($x in @(Get-MDField $j $n)) { if ($x -and $x.Id) { $s[$n][[string]$x.Id] = [string]$x.V } } }
        } catch { Write-MDLog "Central: estado ilegível, começando outro: $($_.Exception.Message)" }
    }
    return $s
}

function Save-MDCentralState([hashtable]$Central) {
    $env1 = @($Central.Enviados.Keys | ForEach-Object { [pscustomobject]@{ Id = $_; V = $Central.Enviados[$_] } })
    $rec1 = @($Central.Recebidos.Keys | ForEach-Object { [pscustomobject]@{ Id = $_; V = $Central.Recebidos[$_] } })
    $o = [pscustomobject]@{ Cursor = $Central.Cursor; Serie = $Central.Serie; UltimoOk = $Central.UltimoOk; Erro = $Central.Erro; Enviados = $env1; Recebidos = $rec1 }
    try {
        $arq = Get-MDCentralStatePath
        [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject $o -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
        Move-MDFileInto "$arq.novo" $arq
        $Central.Mudou = $false
    } catch { Write-MDLog "Central: estado não gravado: $($_.Exception.Message)" }
}

function Get-MDCentralNote {
    # '' = conversando com a Central. Senão, por que as regras 40 a 42 estão sem efeito nesta máquina.
    if (-not (Test-Path -LiteralPath (Join-Path (Get-MDDataPath) 'central-envio.json'))) { return 'Sem efeito: esta máquina não está ligada à Central. Rode o Configurar-Envio.cmd da pasta mais-detect-central\agente.' }
    $arq = Get-MDCentralStatePath
    if (-not (Test-Path -LiteralPath $arq)) { return 'Aguardando o primeiro contato com a Central.' }
    try {
        $j = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
        $em = [datetime]::MinValue
        if ($j.UltimoOk) { $em = [datetime]::Parse((ConvertTo-MDIsoText $j.UltimoOk), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
        if (((Get-Date) - $em).TotalMinutes -le 10) { return '' }
        $t = 'Sem contato com a Central'
        if ($em -gt [datetime]::MinValue) { $t += " desde $($em.ToString('dd/MM HH:mm'))" }
        if ($j.Erro) { $t += ": $($j.Erro)" }
        return "$t."
    } catch { return '' }
}

function Add-MDCentralAttack {
    # IP que esta máquina bloqueou por atacar: vai na próxima conversa com a Central.
    param([string]$Ip, [int]$Regra, [string]$Motivo, [string]$AcaoId, [object]$Policy, [int]$Horas = 0)
    if ((Get-MDRuleStage -Id 41 -Policy $Policy) -eq 'Desligado' -or $script:MDCentralFila.Count -ge 500) { return }
    if ($Horas -le 0) { $Horas = [int]$Policy.BruteForce.DuracaoBloqueioHoras }
    $dentro = [bool](Test-MDPrivateIp $Ip)
    $script:MDCentralFila.Add([pscustomobject]@{ Acao = $AcaoId; Ip = $Ip; Interno = $dentro; Regra = $Regra; Motivo = $Motivo; Horas = $Horas })
}

function Test-MDSameNetwork {
    # Endereço interno só vale para máquinas da mesma rede (/16): o mesmo 10.0.0.5 pode ser outra máquina em outra rede do cliente.
    param([string[]]$Minhas, [string[]]$Delas)
    foreach ($a in $Minhas) {
        if ($a -notmatch '^\d+\.\d+\.\d+\.\d+$' -or -not (Test-MDPrivateIp $a)) { continue }
        $r = "$($a.Split('.')[0]).$($a.Split('.')[1]).0.0/16"
        foreach ($b in $Delas) { if ($b -match '^\d+\.\d+\.\d+\.\d+$' -and (Test-MDIpInRange -IpAddress $b -Range $r)) { return $true } }
    }
    return $false
}

function Invoke-MDCentralBlock {
    <#
        Regra 41: IP que atacou outra máquina do cliente. Só vai para a tela Logs (quem foi atacada já mandou o alerta).
        Nunca bloqueia a rede liberada, esta máquina nem uma essencial, e para em 100 por hora: acima disso é engano ou caso para a pessoa.
    #>
    param([Parameter(Mandatory)][object]$Item, [Parameter(Mandatory)][object]$Policy, [Parameter(Mandatory)][hashtable]$Estado)
    $ip = ConvertTo-MDCleanIp ([string]$Item.Ip)
    $est = Get-MDRuleStage -Id 41 -Policy $Policy
    if (-not $ip -or $est -eq 'Desligado' -or @($Estado.Locais) -contains $ip) { return '' }
    $de = [string]$Item.Maquina
    $mot = "atacou a máquina ${de}: $([string]$Item.Motivo)"
    if (Test-MDPrivateIp $ip) {
        if (-not (Test-MDSameNetwork -Minhas @($Estado.Locais) -Delas @(Get-MDField $Item 'IpsMaquina'))) { return '' }
        return (Invoke-MDInternalBlock -Decisao ([pscustomobject]@{ Ip = $ip; Regra = 41; Bloquear = $true; Chave = $ip; Motivo = $mot }) -Policy $Policy -Estado $Estado)
    }
    $msg = "O IP $ip $mot."
    $nao = ''
    if (Test-MDAllowlisted -IpAddress $ip -Allowlist $Policy.Allowlist) { $nao = 'está na rede liberada desta máquina' }
    else { $e = Test-MDEssential -Ip $ip -Policy $Policy -Estado $Estado; if ($e) { $nao = "é essencial ($e)" } }
    if (-not $nao -and ((Test-MDPaused $Policy) -or -not [bool]$Policy.BruteForce.Automatico)) { $nao = 'os bloqueios automáticos estão parados' }
    $par = @{ Tipo = 'Regra'; Regra = 41; Gravidade = 'Alerta'; Origem = $ip }
    if ($est -eq 'Observar') { Write-MDRegistro @par -Acao 'Só observou' -Mensagem "$msg Regra em Observar: não foi bloqueado aqui."; return 'Só observou' }
    if ($nao) { Write-MDRegistro @par -Acao 'Só registrou' -Mensagem "$msg Não foi bloqueado aqui: $nao."; return 'Só registrou' }
    $agora = Get-Date
    $Estado.Central.Horas = @($Estado.Central.Horas | Where-Object { ($agora - $_).TotalMinutes -lt 60 })
    if ($Estado.Central.Horas.Count -ge $script:MDCentralPorHora) {
        if (-not (Test-MDSilence -Estado $Estado -Chave '41|limite' -Minutos 60)) { Write-MDAlert -Tipo 'Regra' -Regra 41 -Gravidade 'Alerta' -Acao 'Avisou' -Mensagem "A Central mandou mais de $($script:MDCentralPorHora) IPs em 1 hora. Os próximos não são bloqueados aqui até baixar." | Out-Null }
        return ''
    }
    $h = [int]$Item.Horas
    if ($h -lt 1) { $h = 1 } elseif ($h -gt 720) { $h = 720 }
    $a = Block-MDRemoteIP -Ip $ip -Motivo "[auto] Pela Central: $mot" -DuracaoHoras $h -Policy $Policy -Adiar -Confirm:$false
    if (-not $a) { return '' }
    $Estado.Central.Horas += $agora
    $Estado.Central.Recebidos[[string]$Item.Id] = [string]$a.Id
    $Estado.Central.Mudou = $true
    Write-MDRegistro @par -Acao 'Bloqueou' -Referencia $a.Id -Mensagem "$msg Bloqueado aqui também."
    return 'Bloqueou'
}

function Invoke-MDCentralAnswer {
    # Aplica a resposta da Central: bloqueios das outras máquinas, IPs liberados e avisos cruzados (regras 40 e 42).
    param([Parameter(Mandatory)][object]$Resposta, [Parameter(Mandatory)][object]$Policy, [Parameter(Mandatory)][hashtable]$Estado)
    $c = $Estado.Central
    foreach ($i in @(Get-MDField $Resposta 'Bloquear')) {
        if (-not $i -or -not $i.Ip -or -not $i.Id) { continue }
        try { [void](Invoke-MDCentralBlock -Item $i -Policy $Policy -Estado $Estado) } catch { Write-MDLog "Central: IP $($i.Ip) não foi tratado: $($_.Exception.Message)" }
    }
    foreach ($i in @(Get-MDField $Resposta 'Liberar')) {
        if (-not $i -or -not $i.Id) { continue }
        $acao = ''
        if ($c.Recebidos.ContainsKey([string]$i.Id)) { $acao = $c.Recebidos[[string]$i.Id]; $c.Recebidos.Remove([string]$i.Id) }
        else { foreach ($k in @($c.Enviados.Keys)) { if ($c.Enviados[$k] -eq [string]$i.Ip) { $acao = $k; $c.Enviados.Remove($k) } } }
        $c.Mudou = $true
        if ($acao -and @(Get-MDAction -Status Ativa -Id $acao).Count -gt 0) {
            try { Undo-MDAction -Id $acao -Confirm:$false; Write-MDRegistro -Tipo 'Regra' -Regra 41 -Gravidade 'Info' -Acao 'Desfez' -Origem ([string]$i.Ip) -Mensagem "O IP $($i.Ip) foi liberado pela Central em todas as máquinas." } catch { Write-MDLog "Central: IP $($i.Ip) não foi liberado: $($_.Exception.Message)" }
        }
    }
    foreach ($v in @(Get-MDField $Resposta 'Avisos')) {
        if (-not $v -or -not $v.Texto) { continue }
        $regra = [int]$v.Regra
        if ($regra -ne 40 -and $regra -ne 42) { continue }
        $est = Get-MDRuleStage -Id $regra -Policy $Policy
        if ($est -eq 'Desligado') { continue }
        $ors = @(@(Get-MDField $v 'Origens') | Where-Object { $_ })
        if ($regra -eq 40 -and $est -eq 'Ativado' -and $ors.Count -eq 1 -and (Test-MDPrivateIp ([string]$ors[0]))) {
            [void](Invoke-MDInternalBlock -Decisao ([pscustomobject]@{ Ip = [string]$ors[0]; Regra = 40; Bloquear = $true; Chave = [string]$ors[0]; Motivo = "é a origem deste aviso da Central: $($v.Texto)" }) -Policy $Policy -Estado $Estado)
            continue
        }
        if (-not (Get-MDField $v 'Principal')) { continue }   # o mesmo aviso vai para todas; uma só manda o alerta
        $feito = 'Avisou'; $txt = [string]$v.Texto
        if ($est -eq 'Observar') { $feito = 'Só observou'; $txt += ' Regra em Observar: nada foi bloqueado.' }
        $o1 = ''
        if ($ors.Count -eq 1) { $o1 = [string]$ors[0] }
        Write-MDAlert -Tipo 'Regra' -Regra $regra -Gravidade $script:MDRegraPorId[$regra].Gravidade -Origem $o1 -Acao $feito -Mensagem $txt | Out-Null
    }
    $x = Get-MDField $Resposta 'Serie'; if ($x) { $c.Serie = [string]$x }
    $x = Get-MDField $Resposta 'Cursor'; if ($null -ne $x) { $c.Cursor = [long]$x }
}

function Get-MDCentralWithdrawn {
    # IP que esta máquina avisou e a pessoa desbloqueou aqui antes da hora: as outras máquinas também liberam.
    param([hashtable]$Central, [object]$Policy)
    if ($Central.Enviados.Count -eq 0 -or (Test-MDPaused $Policy)) { return }
    $dia = @{}
    foreach ($a in @(Get-MDAction -Status Todas | Where-Object { $_.Tipo -eq 'BloqueioIP' })) { $dia[[string]$a.Id] = $a }
    $fora = @()
    foreach ($k in @($Central.Enviados.Keys)) {
        $a = $dia[$k]
        $venceu = $false
        if ($a -and $a.ExpiraEm) { try { $venceu = ([datetime]$a.ExpiraEm -le (Get-Date).AddMinutes(1)) } catch { } }
        if (-not $a -or $venceu) { $Central.Enviados.Remove($k); $Central.Mudou = $true; continue }
        if ([string]$a.Status -eq 'Desfeita') { $fora += $k }
    }
    # Muitos de uma vez é limpeza geral desta máquina, não um engano sobre um IP.
    if ($fora.Count -gt 20) { foreach ($k in $fora) { $Central.Enviados.Remove($k) }; $Central.Mudou = $true; return }
    $Central.Retirados = $fora
}

function Step-MDCentral {
    # Um passo da conversa, chamado a cada volta da Sentinela: recolhe a resposta pronta e dispara a próxima.
    param([hashtable]$Estado, [object]$Policy)
    $c = $Estado.Central
    $agora = Get-Date
    if ($c.Tarefa) {
        if (-not $c.Tarefa.IsCompleted) { return }
        $r = @('0', 'sem resposta')
        try { $r = $c.Tarefa.Result } catch { $r = @('0', $_.Exception.Message) }
        $c.Tarefa = $null
        $antesErro = $c.Erro
        if ($r[0] -eq '200') {
            $c.Falhas = 0; $c.Erro = ''; $c.UltimoOk = $agora.ToString('o'); $c.Mudou = $true
            $c.Prox = $agora.AddSeconds(30)
            foreach ($a in $c.Enviando.Ataques) { if ($a.Acao) { $c.Enviados[[string]$a.Acao] = [string]$a.Ip } }
            foreach ($k in $c.Enviando.Retirados) { $c.Enviados.Remove($k) }
            $c.Retirados = @()
            $c.Enviando = $null
            try { Invoke-MDCentralAnswer -Resposta ($r[1] | ConvertFrom-Json) -Policy $Policy -Estado $Estado } catch { Write-MDLog "Central: resposta não entendida: $($_.Exception.Message)" }
        } else {
            # Não chegou: o que ia nesta conversa volta para a fila.
            if ($c.Enviando) {
                foreach ($a in $c.Enviando.Ataques) { if ($script:MDCentralFila.Count -lt 500) { $script:MDCentralFila.Add($a) } }
                foreach ($a in $c.Enviando.Logons) { if ($c.Logons.Count -lt 500) { $c.Logons.Add($a) } }
                $c.Enviando = $null
            }
            $c.Falhas++; $c.Mudou = $true
            $esp = [Math]::Min(300, 30 * $c.Falhas)
            if ($r[0] -eq '404') { $c.Erro = 'a Central instalada é antiga, atualize para a 0.4.0'; $esp = 1800 }
            elseif ($r[0] -in '401', '403') { $c.Erro = 'a Central recusou o acesso (token trocado ou cliente desativado)'; $esp = 1800 }
            elseif ($r[0] -eq '0') { $c.Erro = "não respondeu ($($r[1]))" }
            else { $c.Erro = "respondeu com erro $($r[0])" }
            $c.Prox = $agora.AddSeconds($esp)
        }
        if ($c.Erro -ne $antesErro -and $c.Erro) { Write-MDLog "Central: $($c.Erro)." }
        Save-MDCentralState $c
        return
    }
    if ($agora -lt $c.Prox) { return }
    if ($agora -ge $c.ProxCfg) {
        $c.ProxCfg = $agora.AddMinutes(1)
        $arq = Join-Path (Get-MDDataPath) 'central-envio.json'
        $marca = ''
        if (Test-Path -LiteralPath $arq) { $marca = (Get-Item -LiteralPath $arq).LastWriteTimeUtc.Ticks.ToString() }
        if ($marca -ne $c.CfgMarca) {
            $c.CfgMarca = $marca; $c.Cfg = $null; $c.Falhas = 0
            if ($marca) { try { $c.Cfg = [IO.File]::ReadAllText($arq) | ConvertFrom-Json } catch { Write-MDLog "Central: configuração ilegível: $($_.Exception.Message)" } }
        }
    }
    if (-not $c.Cfg -or -not (Get-MDField $c.Cfg 'Url') -or -not (Get-MDField $c.Cfg 'Token') -or -not (Test-MDRulesWanted $Policy (40, 41, 42)) -or -not ('MaisDetect.CentralHttp' -as [type])) {
        $c.Prox = $agora.AddSeconds(30); $script:MDCentralFila.Clear(); $c.Logons.Clear(); return
    }
    if ($agora -ge $c.ProxRetirados) { $c.ProxRetirados = $agora.AddMinutes(1); try { Get-MDCentralWithdrawn -Central $c -Policy $Policy } catch { Write-MDLog "Central: $($_.Exception.Message)" } }
    $at = @($script:MDCentralFila | Select-Object -First 200); $lo = @($c.Logons | Select-Object -First 200); $re = @($c.Retirados)
    $script:MDCentralFila.RemoveRange(0, $at.Count); $c.Logons.RemoveRange(0, $lo.Count)
    $c.Enviando = @{ Ataques = $at; Logons = $lo; Retirados = $re }
    $est = New-Object PSObject
    foreach ($i in 40, 41, 42) { $est | Add-Member -NotePropertyName "$i" -NotePropertyValue (Get-MDRuleStage -Id $i -Policy $Policy) }
    $ips = @($Estado.Locais | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notlike '127.*' })
    $ver = [string]$ExecutionContext.SessionState.Module.Version
    $corpo = [pscustomobject]@{ Maquina = $env:COMPUTERNAME; Versao = $ver; Ips = $ips; Estagios = $est; Ataques = $at; Logons = $lo; Retirados = $re; Cursor = $c.Cursor; Serie = $c.Serie }
    $c.Tarefa = [MaisDetect.CentralHttp]::Enviar("$(([string]$c.Cfg.Url).TrimEnd('/'))/api/troca", [string]$c.Cfg.Token, [string](Get-MDField $c.Cfg 'Pin'), (ConvertTo-MDJson -InputObject $corpo -Depth 5 -Compress))
}

# ---------------------------------------------------------------------------
# 16) Teste das regras pelo painel. São comandos "rem" (comentário do prompt), que não executam nada, com um código sorteado.
# A Sentinela só trata como teste a linha idêntica à que o painel gravou na pasta de administradores, por 5 minutos:
# um ataque não consegue se passar por teste.
# ---------------------------------------------------------------------------

function Get-MDRuleTestPath { Join-Path (Get-MDRegistroFolder) 'teste-regras.json' }

function Test-MDRuleTestLine([string]$Linha) {
    $arq = Get-MDRuleTestPath
    if (-not (Test-Path -LiteralPath $arq)) { return $null }
    if (((Get-Date) - (Get-Item -LiteralPath $arq).LastWriteTime).TotalMinutes -gt 5) { return $null }
    try { $j = [IO.File]::ReadAllText($arq) | ConvertFrom-Json } catch { return $null }
    foreach ($i in @($j.Itens)) {
        if ($i -and $Linha.TrimEnd().EndsWith([string]$i.Argumentos) -and $Linha -match '^"?[^"&|]*cmd(\.exe)?"?\s' -and $Linha.IndexOf('&') -lt 0 -and $Linha.IndexOf('|') -lt 0) {
            # Além de reconhecer a linha, a busca de verdade precisa apontar a mesma regra.
            $p = [pscustomobject]@{ Nome = 'cmd.exe'; Caminho = ''; Linha = ([string]$i.Argumentos -replace '^.*?MaisDetect-teste-\w+\s', 'cmd '); Pai = ''; Usuario = '' }
            $d = Test-MDProcessRule -Processo $p
            if ($d -and [int]$d.Regra -eq [int]$i.Regra) { return $i }
        }
    }
    return $null
}

function Start-MDRuleTest {
    <#
    .SYNOPSIS
        Teste inofensivo das regras: comandos que não fazem nada, para ver se a Sentinela enxerga, e uma simulação
        das regras de máquina interna (sem bloquear ninguém).
    #>
    [CmdletBinding()]
    param()
    $pol = Import-MDPolicy
    if (-not (Get-MDSentinelStatus).Rodando) { throw 'O monitor em segundo plano não está rodando. Sem ele nenhuma regra funciona.' }
    $itens = New-Object System.Collections.Generic.List[object]
    # Regras 1 a 3: simulação com um endereço reservado para exemplos.
    $sim = Test-MDInternalSimulation -Policy $pol
    foreach ($k in 1, 2, 3) {
        $res = 'Falhou'; $txt = 'A simulação não disparou a regra. Mande este resultado para análise.'
        if ($sim[$k]) { $res = 'Pego'; $txt = 'Simulação: a regra disparou na hora certa. Ninguém foi bloqueado.' }
        $itens.Add([pscustomobject]@{ Regra = $k; Rotulo = "$k. $($script:MDRegraPorId[$k].Titulo)"; Id = ''; Argumentos = ''; Inicio = (Get-Date); Resultado = $res; Segundos = 0; Detalhe = $txt })
    }
    foreach ($x in @(@(11, 'netsh interface portproxy add v4tov4 listenport=1'), @(12, 'chisel client 192.0.2.1 R:socks'), @(18, 'netsh advfirewall set allprofiles state off'), @(19, 'auditpol /clear'), @(32, 'curl http://169.254.169.254/opc/v2/identity/'), @(33, 'type C:\Users\teste\.oci\config'), @(39, 'rclone copy C:\teste nuvem:teste --progress'), @(51, 'wevtutil sl Security /e:false'))) {
        $id = New-MDId
        $itens.Add([pscustomobject]@{ Regra = [int]$x[0]; Rotulo = "$($x[0]). $($script:MDRegraPorId[[int]$x[0]].Titulo)"; Id = $id; Argumentos = "/d /c rem MaisDetect-teste-$id $($x[1])"; Inicio = (Get-Date); Resultado = ''; Segundos = 0; Detalhe = '' })
    }
    $o = [pscustomobject]@{ Itens = @($itens | Where-Object { $_.Id } | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Regra = $_.Regra; Argumentos = $_.Argumentos } }) }
    [IO.File]::WriteAllText((Get-MDRuleTestPath), (ConvertTo-MDJson -InputObject $o -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
    $cmd = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
    foreach ($i in $itens) {
        if (-not $i.Id) { continue }
        try {
            $si = New-Object Diagnostics.ProcessStartInfo
            $si.FileName = $cmd; $si.Arguments = $i.Argumentos; $si.UseShellExecute = $false; $si.CreateNoWindow = $true
            $i.Inicio = Get-Date
            $p = [Diagnostics.Process]::Start($si)
            [void]$p.WaitForExit(5000); $p.Dispose()
        } catch { $i.Resultado = 'Barrado'; $i.Detalhe = "Não consegui abrir o comando de teste (outro antivírus pode ter barrado): $($_.Exception.Message)" }
    }
    Write-MDLog 'Teste das regras iniciado pelo painel.'
    return [pscustomobject]@{ Inicio = (Get-Date); Itens = $itens.ToArray(); Fim = $false }
}

function Test-MDInternalSimulation([object]$Policy) {
    # Roda a decisão das regras 1 a 3 numa memória separada. Vale a conta, não o estágio: por isso tudo ativado aqui.
    $pol = [pscustomobject]@{ Allowlist = @('192.0.2.0/24'); Regras = $null }
    $r = @{ 1 = $false; 2 = $false; 3 = $false }
    foreach ($k in 1, 2, 3) {
        $e = @{ Falhas = @{}; Avisos = @{}; Comportamentos = @{}; Logons = @{}; PorMaquina = @{}; HistoricoPronto = $true; HistoricoMudou = $false; Locais = @() }
        $n = 5; if ($k -eq 2) { $n = 3 } elseif ($k -eq 3) { $n = 10 }
        $d = $null
        for ($i = 1; $i -le $n; $i++) {
            $conta = "teste$i"; $cod = '0xc000006a'
            if ($k -eq 2) { $cod = '0xc0000064' } elseif ($k -eq 3) { $conta = 'teste' }
            $d = Test-MDInternalFailure -Estado $e -Policy $pol -Falha ([pscustomobject]@{ Ip = '192.0.2.10'; Usuario = $conta; Quando = (Get-Date); Fonte = 'Teste'; Codigo = $cod })
            if ($d -and $i -lt $n) { $d = $null; break }   # disparou cedo demais
        }
        $r[$k] = [bool]($d -and $d.Regra -eq $k)
    }
    return $r
}

function Update-MDRuleTest {
    # Confere o andamento do teste (até 90 segundos).
    param([Parameter(Mandatory)][object]$Teste)
    if ($Teste.Fim) { return $Teste }
    $venceu = ((Get-Date) - $Teste.Inicio).TotalSeconds -gt 90
    $regs = @((Get-MDRegistro -Tipo 'Teste' -Quantos 100).Itens)
    foreach ($i in $Teste.Itens) {
        if ($i.Resultado) { continue }
        $a = @($regs | Where-Object { [string]$_.Referencia -eq $i.Id })
        if ($a.Count -gt 0) {
            $i.Resultado = 'Pego'; $i.Detalhe = 'A Sentinela viu o comando de teste.'
            try { $i.Segundos = [int][Math]::Max(1, ([datetime]::Parse([string]$a[0].Quando, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) - $i.Inicio).TotalSeconds) } catch { }
        } elseif ($venceu) { $i.Resultado = 'Falhou'; $i.Segundos = 90; $i.Detalhe = 'A Sentinela não viu o comando em 90 segundos. Confira na aba Correções se a auditoria de criação de processos está ligada.' }
    }
    if (@($Teste.Itens | Where-Object { -not $_.Resultado }).Count -eq 0) {
        $Teste.Fim = $true
        Remove-Item -LiteralPath (Get-MDRuleTestPath) -Force -ErrorAction SilentlyContinue
        Write-MDLog "Teste das regras: $(@($Teste.Itens | ForEach-Object { "$($_.Regra) = $($_.Resultado)" }) -join '; ')."
    }
    return $Teste
}

# ---------------------------------------------------------------------------
# 19) Persistência e disfarce (regras 43 a 51)
#   O que já existia na primeira conferência não vira alerta: fica nas bases em registros\base-*.json.
#   Exceções: tela de login adulterada e gatilho WMI suspeito são avisados sempre.
# ---------------------------------------------------------------------------

$script:MDRefazerFontes = $false
$script:MDSignerCache = @{}
$script:MDRemotoCache = @{}

# Regra 47. Nome do arquivo (sem .exe) ou nome original gravado dentro dele -> nome do programa.
$script:MDAcessoRemoto = @(
    @('AnyDesk', '^anydesk'), @('TeamViewer', '^(teamviewer|tv_(w32|x64)$)'), @('RustDesk', '^rustdesk'), @('ScreenConnect', '^(screenconnect|connectwisecontrol)'),
    @('Splashtop', '^(splashtop|srserver$|srmanager$|strwinclt$)'), @('Atera', '^ateraagent'), @('UltraVNC', '^(uvnc|ultravnc)'), @('TightVNC', '^(tvnserver|tvnviewer|tightvnc)'),
    @('RealVNC', '^(vncserver|vncviewer|winvnc)'), @('Ammyy Admin', '^(aa_v3|ammyy)'), @('Supremo', '^supremo'), @('Radmin', '^(radmin|rserver3|rviewer)'),
    @('LogMeIn', '^(logmein|lmiguardian|lmi_rescue|ramaint$)'), @('GoTo', '^(gotoassist|gotoresolve|gotomypc|g2(svc|comm|mainh|tray)$)'), @('DWAgent', '^dwag'), @('MeshAgent', '^mesh(agent|central)'),
    @('NetSupport', '^(netsupport|pcictlui$|client32$)'), @('Remote Utilities', '^(rutserv|rfusclient|rutview)'), @('AeroAdmin', '^aeroadmin'), @('HopToDesk', '^hoptodesk'),
    @('Chrome Remote Desktop', '^(remoting_host|remoting_desktop|remote_assistance_host)'), @('TSplus', '^tsplus'), @('Action1', '^action1_'), @('NinjaRMM', '^ninjarmm'), @('Tactical RMM', '^tacticalrmm'),
    @('Assistência Rápida do Windows', '^quickassist$')
)
# Regra 50: quem abre documento.
$script:MDDocumento = @('winword', 'excel', 'powerpnt', 'outlook', 'msaccess', 'mspub', 'onenote', 'visio', 'wordpad', 'acrord32', 'acrobat', 'foxitpdfreader', 'foxitreader', 'foxitpdfeditor', 'sumatrapdf', 'soffice', 'wps', 'et', 'wpp')
# Regra 46: programas que a tela de login abre antes de alguém entrar.
$script:MDTelaLogin = @('sethc', 'utilman', 'osk', 'narrator', 'magnify', 'displayswitch', 'atbroker')
# Regra 48: comando que cria exclusão no Defender (diz quem foi; quem dispara a regra é a lista do registro).
$script:MDExclusaoLinha = '(?i)((add|set)-mppreference\s.*-(exclusion\w*)|reg(\.exe)?\s+add\s.*windows defender.*exclusions)'
# Regra 51: comando para parar o registro de eventos do Windows.
$script:MDLogLinha = '(?i)(\bwevtutil(\.exe)?\s+(sl|set-log)\s.*(/e|/enabled):false|\b(net1?|sc)(\.exe)?\s+stop\s+eventlog\b|\bsc(\.exe)?\s+config\s+eventlog\s+start=\s*disabled|(stop|set)-service\s.*\beventlog\b.*)'

function Get-MDTextHash([string]$Texto) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Texto))).Replace('-', '').ToLower() } finally { $sha.Dispose() }
}

function Get-MDFileIdentity([string]$Caminho) {
    # Quem é este arquivo: o assinante, se a assinatura vale, ou o SHA-256. '' = arquivo não existe ou não abre.
    if (-not $Caminho -or -not [IO.File]::Exists($Caminho)) { return '' }
    try {
        $fi = New-Object IO.FileInfo($Caminho)
        $k = "$Caminho|$($fi.Length)|$($fi.LastWriteTimeUtc.Ticks)"
        if ($script:MDSignerCache.ContainsKey($k)) { return $script:MDSignerCache[$k] }
        $v = ''
        if ((Get-MDFileSignature $Caminho) -eq 'Valida') {
            $s = Get-AuthenticodeSignature -LiteralPath $Caminho -ErrorAction Stop
            if ($s.SignerCertificate) { $v = 'ass:' + [string]$s.SignerCertificate.Subject }
        }
        if (-not $v) { $v = 'sha:' + (Get-MDSha256 $Caminho).ToLower() }
        if ($script:MDSignerCache.Count -gt 500) { $script:MDSignerCache = @{} }
        $script:MDSignerCache[$k] = $v
        return $v
    } catch { return '' }
}

function Get-MDLineScript([string]$Linha) {
    # Arquivos com caminho completo citados numa linha de comando.
    $r = @()
    foreach ($m in [regex]::Matches([string]$Linha, '(?i)[a-z]:\\[^"''<>|*?;&]+?\.(exe|dll|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|scr|com|sct|inf|py|ocx|cpl|msi)(?![\w.])')) { $r += $m.Value }
    return , $r
}

function Get-MDLineTarget([string]$Prefixo, [string]$Linha) {
    # Identidade de uma linha de comando. Número que muda a cada vez (data, contador) não conta, mas em linha com endereço de
    # rede conta. O conteúdo dos scripts citados entra: se trocarem o arquivo, a identidade muda.
    $l = [Environment]::ExpandEnvironmentVariables([string]$Linha)
    $scripts = Get-MDLineScript $l
    $n = [regex]::Replace(($l -replace '["''^`]', ''), '\s+', ' ').Trim().ToLower()
    if ($n -notmatch '://|\\\\|\d+\.\d+\.\d+\.\d+') { $n = [regex]::Replace($n, '\d+', '#') }
    foreach ($s in $scripts) { $n += '|' + (Get-MDFileIdentity $s) }
    return "linha|$Prefixo|$(Get-MDTextHash $n)"
}

function Get-MDHitTarget([object]$Processo) {
    # Identidade estável do que disparou a regra, para contar repetições e liberar só aquilo. '' = não dá para identificar.
    $base = [IO.Path]::GetFileNameWithoutExtension([string]$Processo.Nome).ToLower()
    if ($script:MDInterpretador -contains $base -or $script:MDFilhoServidor -contains $base -or $script:MDLolNomes -contains $base) {
        if (-not $Processo.Linha) { return '' }
        return (Get-MDLineTarget -Prefixo (([string]$Processo.Pai).Split('\')[-1].ToLower() + '>' + $base) -Linha $Processo.Linha)
    }
    $id = Get-MDFileIdentity ([string]$Processo.Caminho)
    if (-not $id) { return '' }
    return "prog|$(([string]$Processo.Caminho).ToLower())|$id"
}

# --- Bases: o que já era conhecido nesta máquina -----------------------------

function Read-MDBase([string]$Nome) {
    # $null = primeira conferência.
    $arq = Join-Path (Get-MDRegistroFolder) "base-$Nome.json"
    if (-not (Test-Path -LiteralPath $arq)) { return $null }
    $h = @{}
    try { foreach ($i in @(([IO.File]::ReadAllText($arq) | ConvertFrom-Json).Itens)) { if ($i) { $h[[string]$i] = $true } } }
    catch { Write-MDLog "Regras: base '$Nome' ilegível, começando outra: $($_.Exception.Message)"; return $null }
    return $h
}

function Save-MDBase([string]$Nome, [hashtable]$Base) {
    $arq = Join-Path (Get-MDRegistroFolder) "base-$Nome.json"
    $o = [pscustomobject]@{ Itens = [string[]]@($Base.Keys | Sort-Object) }
    [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject $o -Depth 3 -Compress), (New-Object Text.UTF8Encoding($false)))
    Move-MDFileInto "$arq.novo" $arq
}

function Get-MDRegValue([string]$Chave) {
    # Valores de uma chave do registro { nome = valor }. Chave que não existe = vazio.
    $h = @{}
    $k = $null
    try { $k = Get-Item -LiteralPath $Chave -ErrorAction Stop } catch { return $h }
    try { foreach ($n in $k.GetValueNames()) { $h[[string]$n] = $k.GetValue($n) } } catch { } finally { try { $k.Close() } catch { } }
    return $h
}

# --- 43, 44 e 45: invasor tentando ficar na máquina ---------------------------

function Test-MDSuspectLaunch {
    <#
        '' = início normal. Senão, por que esta linha de comando é estranha para algo que roda sozinho.
        Programa assinado, script em pasta que só administrador altera e limpeza de arquivo temporário não contam.
    #>
    param([string]$Comando)
    $c = [Environment]::ExpandEnvironmentVariables(([string]$Comando).Trim())
    if (-not $c) { return '' }
    $exe = Get-MDExeFromCommand $c
    # 'cmd /c x.bat': sem o .exe escrito, o programa é a primeira palavra.
    if ($c -match '^(?i)([\w:\\.-]*?([\w-]+))\s' -and ($script:MDInterpretador + $script:MDLolNomes + @('conhost', 'explorer')) -contains $Matches[2]) { $exe = $Matches[1] }
    $base = ''
    try { $base = [IO.Path]::GetFileNameWithoutExtension(($exe -split '\\')[-1]).ToLower() } catch { return '' }
    $linha = $c
    if ($base -in 'powershell', 'pwsh', 'cmd') { $linha = Expand-MDCommand $c }
    $limpa = [regex]::Replace(($linha -replace '["''^`]', ''), '\s+', ' ')
    if ($exe -match '^\\\\(\d+\.\d+\.\d+\.\d+|[^\\]+@)') { return 'roda de outra máquina, pela rede' }
    $interp = ($script:MDInterpretador -contains $base) -or ($script:MDLolNomes -contains $base) -or ($base -in 'conhost', 'forfiles', 'explorer')
    if ($interp) {
        if ($base -in 'powershell', 'pwsh', 'cmd' -and ($limpa -match $script:MDBaixaPs -or $limpa -match '(?i)(\b(iwr|irm|invoke-webrequest|invoke-restmethod|wget|curl)(\.exe)?\b.*\s(-o|-outfile|--output)\b|downloadfile|start-bitstransfer)')) { return 'baixa um programa da internet' }
        if ($c -match '(?i)\s[-/]e[a-z]*\s+["'']?[A-Za-z0-9+/=]{40,}') { return 'roda um comando escondido em código' }
        if ($limpa -match '(?i)frombase64string|\biex\b') { return 'roda um comando escondido em código' }
        if ($base -notin 'explorer', 'curl', 'wget', 'java', 'node' -and $limpa -match '(?i)(javascript|vbscript):|https?://') { return 'abre um endereço da internet num interpretador de scripts' }
        # Limpeza de arquivo temporário (OneDrive, instaladores) cita a pasta, mas não executa nada dela.
        if ($base -eq 'cmd' -and $limpa -match '(?i)/c\s+(del|erase|rd|rmdir)\s' -and $limpa -notmatch '&') { return '' }
        foreach ($a in (Get-MDLineScript $c)) {
            if ($a -eq $exe) { continue }
            if (-not (Test-MDUserWritablePath $a) -or (Test-MDOwnFile $a)) { continue }
            if ((Get-MDFileSignature $a) -ne 'Valida') { return "roda '$(($a -split '\\')[-1])' de uma pasta temporária ou de usuário" }
        }
        return ''
    }
    if ((Test-MDUserWritablePath $exe) -and -not (Test-MDOwnFile $exe) -and [IO.File]::Exists($exe) -and (Get-MDFileSignature $exe) -ne 'Valida') { return 'roda de uma pasta temporária ou de usuário e não tem assinatura válida' }
    return ''
}

function Test-MDOwnFile([string]$Caminho) {
    # Arquivo do próprio Mais Detect: pasta que só SYSTEM e administradores alteram.
    if ($Caminho -match '\\\.\.\\') { return $false }
    foreach ($p in @((Get-MDDataPath), "$env:ProgramFiles\MaisDetect")) { if ($p.Length -gt 12 -and $Caminho.ToLower().StartsWith($p.TrimEnd('\').ToLower() + '\')) { return $true } }
    return $false
}

function Get-MDAutorunItem {
    # O que inicia sozinho quando alguém entra: chaves Run, Winlogon e pastas Inicializar. Leve: roda a cada minuto.
    $l = New-Object System.Collections.Generic.List[object]
    $raizes = New-Object System.Collections.Generic.List[string]
    foreach ($r in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') { $raizes.Add($r) }
    foreach ($u in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        if ($u -and [string]$u.PSChildName -notlike '*_Classes') { $raizes.Add("Registry::HKEY_USERS\$($u.PSChildName)\SOFTWARE") }
    }
    foreach ($r in $raizes) {
        foreach ($k in 'Run', 'RunOnce', 'Policies\Explorer\Run') {
            $ch = "$r\Microsoft\Windows\CurrentVersion\$k"
            $v = Get-MDRegValue $ch
            foreach ($n in $v.Keys) {
                if (-not ($v[$n] -is [string]) -or -not $v[$n]) { continue }
                $i = New-MDPersistItem -Tipo 'Inicializacao' -Nome $n -Comando $v[$n] -Local $ch
                $i | Add-Member -NotePropertyName Raiz -NotePropertyValue $r
                $l.Add($i)
            }
        }
        if ($r -like '*WOW6432Node') { continue }
        $ch = "$r\Microsoft\Windows NT\CurrentVersion\Winlogon"
        $v = Get-MDRegValue $ch
        foreach ($n in 'Shell', 'Userinit') {
            if (-not $v.ContainsKey($n) -or -not $v[$n]) { continue }
            $i = New-MDPersistItem -Tipo 'Winlogon' -Nome $n -Comando ([string]$v[$n]) -Local $ch
            $i | Add-Member -NotePropertyName Raiz -NotePropertyValue $r
            $l.Add($i)
        }
    }
    $pastas = New-Object System.Collections.Generic.List[string]
    if ($env:ProgramData) { $pastas.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')) }
    if ($env:SystemDrive) {
        foreach ($u in @(Get-ChildItem -LiteralPath (Join-Path "$env:SystemDrive\" 'Users') -Directory -ErrorAction SilentlyContinue)) {
            $pastas.Add((Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'))
        }
    }
    $sh = $null
    foreach ($p in $pastas) {
        foreach ($f in @(Get-ChildItem -LiteralPath $p -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.Name -ieq 'desktop.ini') { continue }
            $cmd = "`"$($f.FullName)`""
            if ($f.Extension -ieq '.lnk') {
                try { if (-not $sh) { $sh = New-Object -ComObject WScript.Shell }; $a = $sh.CreateShortcut($f.FullName); $cmd = "`"$($a.TargetPath)`" $($a.Arguments)" } catch { }
            }
            $i = New-MDPersistItem -Tipo 'Atalho' -Nome $f.Name -Comando $cmd -Local $f.FullName
            $i | Add-Member -NotePropertyName Raiz -NotePropertyValue $p
            $l.Add($i)
        }
    }
    return $l.ToArray()
}

function Get-MDWmiTrigger {
    # Gatilhos permanentes do WMI que executam alguma coisa e estão ligados a um filtro.
    $l = New-Object System.Collections.Generic.List[object]
    foreach ($ns in 'root/subscription', 'root/default') {
        $lig = @{}
        foreach ($b in @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -OperationTimeoutSec 20 -ErrorAction SilentlyContinue)) {
            if ($b -and $b.Consumer -and $b.Filter) { $lig[[string]$b.Consumer.Name] = [string]$b.Filter.Name }
        }
        if ($lig.Count -eq 0) { continue }
        foreach ($classe in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
            foreach ($w in @(Get-CimInstance -Namespace $ns -ClassName $classe -OperationTimeoutSec 20 -ErrorAction SilentlyContinue)) {
                if (-not $w -or -not $lig.ContainsKey([string]$w.Name)) { continue }
                $t = @()
                foreach ($c in 'ExecutablePath', 'CommandLineTemplate', 'ScriptFileName', 'ScriptText') { if (($w.PSObject.Properties.Name -contains $c) -and $w.$c) { $t += [string]$w.$c } }
                $l.Add([pscustomobject]@{ Nome = [string]$w.Name; Filtro = $lig[[string]$w.Name]; Tipo = $classe; Local = $ns; Comando = ($t -join ' ') })
            }
        }
    }
    return $l.ToArray()
}

function Remove-MDStartItem {
    # Regras 43 e 44 ativadas: tira da inicialização, guardando tudo para o Desfazer. Devolve a ação.
    param([Parameter(Mandatory)][object]$Item, [string]$Motivo, [object]$Policy)
    if ($Item.Tipo -eq 'Winlogon') {
        # Nunca apaga: sem Shell e Userinit ninguém entra no Windows. Volta ao valor anterior.
        if (-not $Item.Anterior) { return $null }
        Set-ItemProperty -LiteralPath $Item.Local -Name $Item.Nome -Value $Item.Anterior -ErrorAction Stop
        $dados = @{ Tipo = 'Inicializacao'; Nome = $Item.Nome; Comando = $Item.Comando; Local = $Item.Local; Extra = '' }
    } else {
        $d = Remove-MDPersistItem -Item $Item
        if (-not $d) { return $null }
        $dados = @{}
        foreach ($k in @($d.Keys)) { $dados[[string]$k] = $d[$k] }
    }
    $dados['Chave'] = "$($Item.Tipo)|$($Item.Local)|$($Item.Nome)|$($Item.Comando)"
    return (Add-MDJournalEntry -Tipo 'ItemInicializacao' -Alvo ([string]$Item.Nome) -ClientId $Policy.ClientId -Motivo $Motivo -Desfazer $dados)
}

function Restore-MDStartItem([object]$Dados) {
    # Entra na base antes de voltar: o administrador decidiu que é normal.
    $b = Read-MDBase 'inicio'
    if ($null -eq $b) { $b = @{} }
    $b["aceito|$($Dados.Chave)"] = $true
    Save-MDBase 'inicio' $b
    Restore-MDPersistItem -Dados $Dados
}

function Invoke-MDPersistMinute {
    # Regras 43 (cada minuto) e 45 (a cada 5 minutos).
    param([object]$Policy, [hashtable]$Estado)
    try {
        $base = Read-MDBase 'inicio'
        $primeira = ($null -eq $base)
        if ($primeira) { $base = @{} }
        $mudou = $primeira
        $liga = (Get-MDRuleStage -Id 43 -Policy $Policy) -ne 'Desligado'
        $itens = @(Get-MDAutorunItem)
        $raizNova = @{}
        foreach ($i in $itens) { if (-not $base.ContainsKey("raiz|$($i.Raiz)")) { $raizNova[[string]$i.Raiz] = $true } }
        foreach ($i in $itens) {
            $ch = "$($i.Tipo)|$($i.Local)|$($i.Nome)|$($i.Comando)"
            if ($base.ContainsKey($ch) -or $base.ContainsKey("aceito|$ch")) { continue }
            $por = ''
            # Usuário que entrou pela primeira vez traz o que ele já tinha: vira base, sem alerta.
            if (-not $primeira -and -not $raizNova.ContainsKey([string]$i.Raiz)) {
                if ($i.Tipo -eq 'Winlogon') {
                    $ant = ''
                    foreach ($k in @($base.Keys)) { if ($k.StartsWith("Winlogon|$($i.Local)|$($i.Nome)|")) { $ant = $k.Substring("Winlogon|$($i.Local)|$($i.Nome)|".Length) } }
                    $i | Add-Member -NotePropertyName Anterior -NotePropertyValue $ant
                    $por = "muda o que o Windows abre no login (antes: $ant)"
                } else { $por = Test-MDSuspectLaunch $i.Comando }
            }
            if (-not $por) { $base[$ch] = $true; $mudou = $true; continue }
            if (-not $liga) { continue }
            $itemMD = $i; $motMD = "Regra 43: $($i.Nome), $por"
            [void](Invoke-MDRuleHit -Regra 43 -Policy $Policy -Estado $Estado -Texto "programa suspeito passou a iniciar com o Windows: '$($i.Nome)', que $por" -Detalhe "Comando: $(Get-MDShortLine $i.Comando) Onde: $($i.Local)." `
                    -Chave $ch -Silencio 43200 -Alvo (Get-MDLineTarget -Prefixo "inicio|$($i.Nome)" -Linha $i.Comando) -Rotulo 'Retirou' -Fazer { Remove-MDStartItem -Item $itemMD -Motivo $motMD -Policy $Policy })
        }
        foreach ($r in $raizNova.Keys) { $base["raiz|$r"] = $true; $mudou = $true }
        if ($mudou) { Save-MDBase 'inicio' $base }
    } catch { Write-MDLog "Regra 43: $($_.Exception.Message)" }

    if ((Get-Date) -lt $Estado.ProxWmi) { return }
    $Estado.ProxWmi = (Get-Date).AddMinutes(5)
    try {
        $base = Read-MDBase 'wmi'
        $primeira = ($null -eq $base)
        if ($primeira) { $base = @{} }
        $mudou = $primeira
        $liga = (Get-MDRuleStage -Id 45 -Policy $Policy) -ne 'Desligado'
        foreach ($g in @(Get-MDWmiTrigger)) {
            $ch = "$($g.Local)|$($g.Tipo)|$($g.Nome)|$($g.Filtro)|$($g.Comando)"
            if ($base.ContainsKey($ch)) { continue }
            $base[$ch] = $true; $mudou = $true
            $por = Test-MDSuspectLaunch $g.Comando
            if (-not $liga) { continue }
            if ($primeira -and -not $por) { Write-MDRegistro -Tipo 'Regra' -Regra 45 -Gravidade 'Info' -Acao 'Só registrou' -Mensagem "Gatilho do WMI que já existia nesta máquina: $($g.Nome)."; continue }
            $tx = "gatilho novo e escondido no WMI: '$($g.Nome)'"
            if ($primeira) { $tx = "gatilho suspeito no WMI, que já estava nesta máquina: '$($g.Nome)'" }
            $dt = "Ele roda: $(Get-MDShortLine $g.Comando)"
            if ($por) { $dt += " Motivo: $por." }
            $dt += ' Alguns programas de gestão usam isso; se ninguém da equipe conhece, trate como invasão.'
            [void](Invoke-MDRuleHit -Regra 45 -Policy $Policy -Estado $Estado -Texto $tx -Detalhe $dt -Chave $ch -Silencio 43200 -Alvo (Get-MDLineTarget -Prefixo "wmi|$($g.Nome)" -Linha $g.Comando))
        }
        if ($mudou) { Save-MDBase 'wmi' $base }
    } catch { Write-MDLog "Regra 45: $($_.Exception.Message)" }
}

function Test-MDDeployTask([string]$Nome, [string]$Comando) {
    # Tarefa da Implantação em rede (política do domínio): só vale a linha inteira, com o script e as pastas gravados na instalação.
    if ($Nome.TrimStart('\') -ne 'Mais Detect - Implantação') { return $false }
    try {
        $f = Join-Path (Get-MDDataPath) 'implantacao-tarefa.json'
        if (-not [IO.File]::Exists($f)) { return $false }
        $j = [IO.File]::ReadAllText($f) | ConvertFrom-Json
        if (-not $j.Script -or -not $j.Origem -or -not $j.Status) { return $false }
        $m = '(?i)\A"?(%SystemRoot%|' + [regex]::Escape("$env:SystemRoot") + ')\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe"? -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + [regex]::Escape([string]$j.Script) + '" -Origem "' + [regex]::Escape([string]$j.Origem) +
        '\\maisdetect-[0-9.]+-[0-9A-F]{12}\.zip" -Hash [0-9A-F]{64} -Versao [0-9.]+ -Status "' + [regex]::Escape([string]$j.Status) + '"\z'
        return ($Comando -match $m)
    } catch { return $false }
}

function Invoke-MDLocalTask {
    # Regra 44: tarefa criada nesta máquina (sessão local ou área de trabalho remota) que roda algo suspeito.
    param([hashtable]$Dados, [string]$Comando, [object]$Policy, [hashtable]$Estado)
    $nome = [string]$Dados['TaskName']
    if (Test-MDDeployTask $nome $Comando) { return '' }
    $por = Test-MDSuspectLaunch $Comando
    if (-not $por) { return '' }
    $p = $nome.LastIndexOf('\')
    $pastaT = '\'; $soNome = $nome
    if ($p -ge 0) { $pastaT = $nome.Substring(0, $p + 1); $soNome = $nome.Substring($p + 1) }
    $itemMD = New-MDPersistItem -Tipo 'Tarefa' -Nome $soNome -Comando $Comando -Local $pastaT
    $b = Read-MDBase 'inicio'
    if ($b -and $b.ContainsKey("aceito|Tarefa|$pastaT|$soNome|$Comando")) { return '' }
    $motMD = "Regra 44: $nome, $por"
    return (Invoke-MDRuleHit -Regra 44 -Policy $Policy -Estado $Estado -Texto "tarefa agendada suspeita '$nome', que $por" -Detalhe "Ela roda: $(Get-MDShortLine $Comando)" -Usuario "$($Dados['SubjectDomainName'])\$($Dados['SubjectUserName'])" `
            -Chave "$nome|$Comando" -Silencio 60 -Alvo (Get-MDLineTarget -Prefixo "tarefa|$nome" -Linha $Comando) -Rotulo 'Retirou' -Fazer { Remove-MDStartItem -Item $itemMD -Motivo $motMD -Policy $Policy })
}

# --- 46: tela de login adulterada ----------------------------------------------

function Get-MDExeInfo([string]$Caminho) {
    # Nome original e empresa gravados dentro do programa.
    $o = @{ Original = ''; Empresa = '' }
    try { $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($Caminho); $o.Original = ([string]$v.OriginalFilename).Split('.')[0].ToLower(); $o.Empresa = [string]$v.CompanyName } catch { }
    return $o
}

function Test-MDLoginScreen([hashtable]$Estado) {
    $l = New-Object System.Collections.Generic.List[object]
    foreach ($n in $script:MDTelaLogin) {
        foreach ($r in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') {
            $ch = "$r\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$n.exe"
            $v = Get-MDRegValue $ch
            # systray.exe é um jeito conhecido de DESLIGAR as teclas de aderência; não abre nada.
            if ($v.ContainsKey('Debugger') -and $v['Debugger'] -and [string]$v['Debugger'] -notmatch '(?i)^"?(c:\\windows\\system32\\)?systray(\.exe)?"?\s*$') {
                $l.Add([pscustomobject]@{ Arquivo = "$n.exe"; Jeito = 'Debugger'; Valor = [string]$v['Debugger']; Local = $ch })
            }
        }
        $arq = "$env:windir\System32\$n.exe"
        if (-not [IO.File]::Exists($arq)) { continue }
        $fi = New-Object IO.FileInfo($arq)
        $marca = "$($fi.Length)|$($fi.LastWriteTimeUtc.Ticks)"
        if (-not $Estado.TelaLogin.ContainsKey($n) -or $Estado.TelaLogin[$n].Marca -ne $marca) {
            $x = Get-MDExeInfo $arq
            $troca = ''
            if ($x.Original -and $x.Original -in 'cmd', 'powershell', 'pwsh', 'taskmgr', 'explorer', 'conhost', 'mmc', 'regedit', 'wt', 'windowsterminal') { $troca = "é o $($x.Original).exe com outro nome" }
            elseif ($x.Empresa -notmatch 'Microsoft') { $troca = 'não é um programa da Microsoft' }
            $Estado.TelaLogin[$n] = @{ Marca = $marca; Troca = $troca }
        }
        if ($Estado.TelaLogin[$n].Troca) { $l.Add([pscustomobject]@{ Arquivo = "$n.exe"; Jeito = 'Troca'; Valor = $Estado.TelaLogin[$n].Troca; Local = $arq }) }
    }
    return $l.ToArray()
}

function Repair-MDLoginScreen {
    # Desfaz a troca. Debugger: apaga só esse valor, com volta. Arquivo trocado: o Windows repõe o original (sfc), sem prender a Sentinela.
    param([Parameter(Mandatory)][object]$Achado, [object]$Policy)
    if ($Achado.Jeito -eq 'Debugger') {
        $i = New-MDPersistItem -Tipo 'Inicializacao' -Nome 'Debugger' -Comando $Achado.Valor -Local $Achado.Local
        return (Remove-MDStartItem -Item $i -Motivo "Regra 46: $($Achado.Arquivo) da tela de login" -Policy $Policy)
    }
    $si = New-Object Diagnostics.ProcessStartInfo
    $si.FileName = Join-Path (Join-Path ([string]$env:windir) 'System32') 'sfc.exe'
    $si.Arguments = "/scanfile=`"$($Achado.Local)`""
    $si.UseShellExecute = $false; $si.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($si)
    if ($p) { $p.Dispose(); return $true }
    return $null
}

function Invoke-MDLoginScreenMinute {
    param([object]$Policy, [hashtable]$Estado)
    if ((Get-MDRuleStage -Id 46 -Policy $Policy) -eq 'Desligado') { return }
    $aceitos = Read-MDBase 'inicio'
    foreach ($x in @(Test-MDLoginScreen -Estado $Estado)) {
        if (-not $x) { continue }
        if ($aceitos -and $aceitos.ContainsKey("aceito|Inicializacao|$($x.Local)|Debugger|$($x.Valor)")) { continue }
        $achadoMD = $x
        if ($x.Jeito -eq 'Debugger') {
            [void](Invoke-MDRuleHit -Regra 46 -Policy $Policy -Estado $Estado -Texto "a tela de login foi adulterada: o $($x.Arquivo) abre '$($x.Valor)'" -Detalhe 'Assim alguém abre um programa como SYSTEM sem digitar senha.' -Chave "$($x.Local)|$($x.Valor)" -Silencio 1440 `
                    -Rotulo 'Desfez a troca' -Fazer { Repair-MDLoginScreen -Achado $achadoMD -Policy $Policy })
        } else {
            [void](Invoke-MDRuleHit -Regra 46 -Policy $Policy -Estado $Estado -Texto "a tela de login foi adulterada: o $($x.Arquivo) $($x.Valor)" -Detalhe 'Assim alguém abre um programa como SYSTEM sem digitar senha. Se este aviso voltar amanhã, o Windows não conseguiu repor o arquivo e precisa de reparo.' `
                    -Chave "$($x.Local)|$($x.Valor)" -Silencio 1440 -SemRepetir -Rotulo 'Mandou repor o original' -Fazer { Repair-MDLoginScreen -Achado $achadoMD -Policy $Policy })
        }
    }
}

# --- 47: programa de acesso remoto novo -----------------------------------------

function Get-MDRemoteToolName {
    # Nome do programa de acesso remoto ou ''. Olha o nome do arquivo e, fora da pasta do Windows, o nome original gravado nele.
    param([string]$Nome, [string]$Caminho = '')
    $b = ([string]$Nome -replace '(?i)\.exe$', '').ToLower()
    foreach ($x in $script:MDAcessoRemoto) { if ($b -match $x[1]) { return $x[0] } }
    if (-not $Caminho -or (Test-MDSystemPath $Caminho) -or -not [IO.File]::Exists($Caminho)) { return '' }
    $k = "$Caminho|$([IO.File]::GetLastWriteTimeUtc($Caminho).Ticks)"
    if ($script:MDRemotoCache.ContainsKey($k)) { return $script:MDRemotoCache[$k] }
    $r = ''
    $o = (Get-MDExeInfo $Caminho).Original
    if ($o) { foreach ($x in $script:MDAcessoRemoto) { if ($o -match $x[1]) { $r = $x[0]; break } } }
    if ($script:MDRemotoCache.Count -gt 2000) { $script:MDRemotoCache = @{} }
    $script:MDRemotoCache[$k] = $r
    return $r
}

function Get-MDRemoteToolInstalled {
    # Programas de acesso remoto que já estão nesta máquina: instalados, em serviço ou abertos.
    $h = @{}
    $nomes = New-Object System.Collections.Generic.List[string]
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { if ($p) { $nomes.Add([string]$p.ProcessName) } }
    foreach ($s in @(Get-CimInstance Win32_Service -Property Name, PathName -OperationTimeoutSec 30 -ErrorAction SilentlyContinue)) {
        if ($s -and $s.PathName) { $nomes.Add([string](((Get-MDExeFromCommand ([string]$s.PathName)) -split '\\')[-1])) }
    }
    foreach ($n in $nomes) { $x = Get-MDRemoteToolName $n; if ($x) { $h[$x] = $true } }
    foreach ($r in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
        foreach ($k in @(Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
            if (-not $k) { continue }
            $d = Get-MDRegValue "$r\$($k.PSChildName)"
            if (-not $d.ContainsKey('DisplayName')) { continue }
            $dn = [string]$d['DisplayName']
            foreach ($x in $script:MDAcessoRemoto) { if ($dn.ToLower().Contains($x[0].ToLower())) { $h[$x[0]] = $true } }
        }
    }
    return $h
}

function Invoke-MDRemoteTool {
    param([object]$Processo, [object]$Policy, [hashtable]$Estado)
    $x = Get-MDRemoteToolName -Nome $Processo.Nome -Caminho $Processo.Caminho
    if (-not $x) { return '' }
    $base = Read-MDBase 'remoto'
    if ($null -eq $base) { return '' }   # a base sai na conferência do minuto
    if ($base.ContainsKey($x)) { return '' }
    $base[$x] = $true
    Save-MDBase 'remoto' $base
    $det = "Programa: $($Processo.Caminho)."
    if (([string]$Processo.Nome -replace '(?i)\.exe$', '').ToLower() -notmatch (@($script:MDAcessoRemoto | Where-Object { $_[0] -eq $x })[0][1])) { $det += ' O arquivo está com outro nome, o que é muito suspeito.' }
    $det += ' Se foi a sua equipe, não precisa fazer nada: este aviso não se repete.'
    return (Invoke-MDRuleHit -Regra 47 -Policy $Policy -Estado $Estado -Texto "programa de acesso remoto usado pela primeira vez nesta máquina: $x" -Detalhe $det -Usuario ([string]$Processo.Usuario) -Chave $x -Silencio 1440 -Alvo (Get-MDHitTarget $Processo))
}

# --- 48: exclusão nova no Defender ------------------------------------------------

function Get-MDAvExclusion {
    $l = @()
    foreach ($r in 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions') {
        foreach ($t in @(@('Paths', 'pasta ou arquivo'), @('Extensions', 'extensão'), @('Processes', 'programa'))) {
            $v = Get-MDRegValue "$r\$($t[0])"
            foreach ($n in $v.Keys) { if ($n) { $l += "$($t[1])|$n" } }
        }
    }
    return , @($l | Select-Object -Unique)
}

function Invoke-MDExclusionMinute {
    param([object]$Policy, [hashtable]$Estado)
    $tem = @(Get-MDAvExclusion | Where-Object { $_ })
    $base = Read-MDBase 'exclusoes'
    $atual = @{}
    foreach ($e in $tem) { $atual[$e] = $true }
    if ($null -eq $base) {
        Save-MDBase 'exclusoes' $atual
        if ($tem.Count -gt 0) { Write-MDRegistro -Tipo 'Regra' -Regra 48 -Gravidade 'Info' -Acao 'Só registrou' -Mensagem "Exclusões do Defender que já existiam nesta máquina: $((@($tem | ForEach-Object { $_.Split('|')[1] }) | Select-Object -First 30) -join '; ')." }
        return
    }
    $novas = @($tem | Where-Object { -not $base.ContainsKey($_) })
    if ($novas.Count -gt 0 -or $base.Count -ne $atual.Count) { Save-MDBase 'exclusoes' $atual }
    if ($novas.Count -eq 0) { return }
    $grav = 'Alerta'
    $perigosa = @($novas | Where-Object { $_ -match '^pasta ou arquivo\|([a-z]:\\?(\*)?|[a-z]:\\(windows|users|programdata|temp)\\?)$' -or $_ -match '^extensão\|\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|\*)$' -or $_ -match '(?i)\\(temp|public|downloads|appdata)\\?' })
    if ($perigosa.Count -gt 0) { $grav = 'Critico' }
    $quem = ''; $det = 'O Defender deixa de olhar isso.'
    $ec = $Estado.ExclusaoCmd
    $Estado.ExclusaoCmd = $null
    if ($ec -and ((Get-Date) - $ec.Quando).TotalMinutes -le 5) { $quem = $ec.Usuario; $det += " Comando: $(Get-MDShortLine $ec.Linha)" }
    $lst = (@($novas | Select-Object -First 10) | ForEach-Object { $q = $_.Split('|'); "$($q[0]) '$($q[1])'" }) -join '; '
    if ($novas.Count -gt 10) { $lst += " e mais $($novas.Count - 10)" }
    [void](Invoke-MDRuleHit -Regra 48 -Policy $Policy -Estado $Estado -Texto "exclusão nova no antivírus Defender: $lst" -Detalhe $det -Usuario $quem -Chave ($novas -join ';') -Silencio 60 -Gravidade $grav -Alvo ('exclusao|' + (Get-MDTextHash (@($novas | Sort-Object) -join ';').ToLower())))
}

# --- 49 e 50: programas do Windows usados por vírus e documento que abre prompt -----

$script:MDLolNomes = @('certutil', 'rundll32', 'regsvr32', 'mshta', 'msiexec', 'installutil', 'regasm', 'regsvcs', 'msbuild', 'wmic', 'cmstp', 'wscript', 'cscript', 'bitsadmin', 'forfiles', 'schtasks')

function Test-MDHideProcess {
    # Processo novo bate na regra 49 ou 50? Mesma resposta de Test-MDCloudProcess.
    param([object]$Processo, [string]$Base, [string]$Pai, [string]$Linha)
    $limpa = [regex]::Replace(($Linha -replace '["''^`]', ''), '\s+', ' ')
    if ($script:MDDocumento -contains $Pai -and ($script:MDFilhoServidor -contains $Base -or $Base -in 'msbuild', 'installutil', 'msiexec', 'forfiles', 'python', 'pythonw')) {
        # Impressoras e complementos instalados usam o rundll32, o regsvr32 e o msiexec com arquivos de pasta protegida.
        $normal = $Base -in 'rundll32', 'regsvr32', 'msiexec' -and $limpa -notmatch '(?i)https?:|javascript:|\\\\' -and @(Get-MDLineScript $Linha | Where-Object { Test-MDUserWritablePath $_ }).Count -eq 0
        if (-not $normal) { return (New-MDCloudHit @{ Regra = 50; Texto = "o $Pai abriu o $($Processo.Nome), jeito comum de um documento infectado agir"; Pausar = $true; Silencio = 10 }) }
    }
    return $null
}

function Test-MDLolProcess {
    param([object]$Processo, [string]$Base, [string]$Linha)
    if ($script:MDLolNomes -notcontains $Base) { return $null }
    $limpa = [regex]::Replace(($Linha -replace '["''^`]', ''), '\s+', ' ')
    $solto = @(Get-MDLineScript $Linha | Where-Object { (Test-MDUserWritablePath $_) -and -not (Test-MDOwnFile $_) })
    $por = ''
    switch ($Base) {
        'certutil' { if ($limpa -match '(?i)\s[-/]decode(hex)?\b') { $por = 'transformou um texto em programa' } }
        'mshta' { if ($limpa -match '(?i)(javascript|vbscript):' -or $solto.Count -gt 0) { $por = 'abriu um script fora do navegador' } }
        'rundll32' { if ($limpa -match '(?i)javascript:' -or @($solto | Where-Object { $_ -match '(?i)\.(dll|ocx|cpl)$' }).Count -gt 0) { $por = 'abriu um arquivo de pasta temporária ou de usuário' } }
        'regsvr32' { if ($solto.Count -gt 0) { $por = 'carregou um arquivo de pasta temporária ou de usuário' } }
        'msiexec' { if ($limpa -match '(?i)\s[/-](i|package|q\w*)\s.*https?://|\s[/-]i\s?https?://') { $por = 'instalou um pacote direto da internet' } }
        'wmic' { if ($limpa -match '(?i)/format:\s*\S*(https?:|\\\\)') { $por = 'abriu um script da internet' } }
        'cmstp' { if ($solto.Count -gt 0 -or $limpa -match '(?i)https?:') { $por = 'abriu um perfil de pasta temporária ou de usuário' } }
        { $_ -in 'installutil', 'regasm', 'regsvcs', 'msbuild' } { if (@($solto | Where-Object { $_ -notmatch '(?i)\\installutil|\\msbuild' }).Count -gt 0) { $por = 'carregou um arquivo de pasta temporária ou de usuário' } }
        { $_ -in 'wscript', 'cscript' } { if (@($solto | Where-Object { $_ -match '(?i)\\(temp|tmp|downloads|public)\\' }).Count -gt 0) { $por = 'rodou um script de pasta temporária' } }
    }
    if (-not $por) { return $null }
    # Instalador assinado que passa pela pasta temporária é comum.
    if ($Base -ne 'certutil' -and $solto.Count -gt 0 -and @($solto | Where-Object { (Get-MDFileSignature $_) -ne 'Valida' }).Count -eq 0) { return $null }
    return (New-MDCloudHit @{ Regra = 49; Texto = "o $($Processo.Nome), um programa do Windows, $por"; Pausar = $true; Silencio = 30 })
}

# --- 51: registro de eventos do Windows parado -----------------------------------

function Test-MDEventLogService {
    # '' = funcionando ou máquina desligando. Senão, o que está parado.
    if ([Environment]::HasShutdownStarted) { return '' }
    $s = $null
    try { $s = Get-Service -Name 'EventLog' -ErrorAction Stop } catch { return '' }
    if ([string]$s.Status -ne 'Running') { return 'o serviço que registra os eventos do Windows está parado' }
    foreach ($n in 'Security', 'System') {
        $c = $null
        try { $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration($n); if (-not $c.IsEnabled) { return "o registro '$n' do Windows está desligado" } } catch { } finally { if ($c) { $c.Dispose() } }
    }
    return ''
}

function Restore-MDEventLogService {
    # Liga o serviço e os registros. $true se voltou.
    try { Set-Service -Name 'EventLog' -StartupType Automatic -ErrorAction Stop } catch { Write-MDLog "Regra 51: tipo de início: $($_.Exception.Message)" }
    try { if ([string](Get-Service -Name 'EventLog').Status -ne 'Running') { Start-Service -Name 'EventLog' -ErrorAction Stop } } catch { Write-MDLog "Regra 51: início do serviço: $($_.Exception.Message)" }
    foreach ($n in 'Security', 'System') {
        $c = $null
        try { $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration($n); if (-not $c.IsEnabled) { $c.IsEnabled = $true; $c.SaveChanges() } } catch { Write-MDLog "Regra 51: registro ${n}: $($_.Exception.Message)" } finally { if ($c) { $c.Dispose() } }
    }
    # Quem escutava os eventos morreu junto com o serviço: a Sentinela refaz.
    $script:MDRefazerFontes = $true
    return (-not (Test-MDEventLogService))
}

function Invoke-MDEventLogMinute {
    param([object]$Policy, [hashtable]$Estado)
    if ((Get-MDRuleStage -Id 51 -Policy $Policy) -eq 'Desligado') { return }
    $m = Test-MDEventLogService
    if (-not $m) {
        if ($Estado.LogParado -gt 0) { $script:MDRefazerFontes = $true }
        $Estado.LogParado = 0
        return
    }
    $Estado.LogParado++
    if ($Estado.LogParado -lt 2) { return }   # reinício do serviço ou do Windows
    [void](Invoke-MDRuleHit -Regra 51 -Policy $Policy -Estado $Estado -Texto $m -Detalhe 'Sem ele, ataques deixam de aparecer para o Windows e para o Mais Detect.' -Chave 'servico' -Silencio 60 -Religar { Restore-MDEventLogService })
}

function Invoke-MDHideMinute {
    # Conferência de cada minuto das regras 43, 45, 46, 47, 48 e 51. Uma falha não atrapalha as outras.
    param([object]$Policy, [hashtable]$Estado)
    Invoke-MDPersistMinute -Policy $Policy -Estado $Estado
    try { Invoke-MDLoginScreenMinute -Policy $Policy -Estado $Estado } catch { Write-MDLog "Regra 46: $($_.Exception.Message)" }
    try { if (-not (Test-Path -LiteralPath (Join-Path (Get-MDRegistroFolder) 'base-remoto.json'))) { Save-MDBase 'remoto' (Get-MDRemoteToolInstalled) } } catch { Write-MDLog "Regra 47: $($_.Exception.Message)" }
    try { Invoke-MDExclusionMinute -Policy $Policy -Estado $Estado } catch { Write-MDLog "Regra 48: $($_.Exception.Message)" }
    try { Invoke-MDEventLogMinute -Policy $Policy -Estado $Estado } catch { Write-MDLog "Regra 51: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------------------
# 20) Comportamento da máquina: aprende em silêncio o que é normal aqui. Guarda programa, conta, hora e volume; nunca linha de comando nem conteúdo.
# ---------------------------------------------------------------------------

# Regras que nunca recebem sugestão de afrouxar, nem liberação.
$script:MDRegrasCriticas = @(1, 2, 3, 5, 14, 15, 16, 24, 25, 26, 27, 31, 32, 36, 38, 45, 46, 48, 50, 51, 55, 62)
$script:MDAprendeDias = 14
$script:MDAprendeLigada = 10
$script:MDPerfil = $null
$script:MDPerfilSalvo = [datetime]::MinValue

function New-MDBehaviorState {
    return @{ Inicio = (Get-Date).ToString('yyyy-MM-dd'); Dias = @{}; Programas = @{}; Contas = @{}; Envio = @{}; RedeDesde = ''; RedeUltimo = ''; Mudou = $true }
}

function Read-MDBehaviorProfile {
    # Perfil gravado, em tabelas. Arquivo ilegível começa outro, sem parar nada.
    $s = New-MDBehaviorState
    $arq = Join-Path (Get-MDRegistroFolder) 'comportamento.json'
    if (-not (Test-Path -LiteralPath $arq)) { return $s }
    try {
        $txt = [IO.File]::ReadAllText($arq)
        $j = $null
        if ($txt.Length -lt 1500000) { $j = $txt | ConvertFrom-Json } else { $j = ConvertFrom-MDBigJson $txt }   # o ConvertFrom-Json antigo para em 2 MB
        if (-not ([string]$j.Inicio -match '^\d{4}-\d\d-\d\d$')) { throw 'sem data de início' }
        $s.Inicio = [string]$j.Inicio
        $s.RedeDesde = [string](Get-MDField $j 'RedeDesde'); $s.RedeUltimo = [string](Get-MDField $j 'RedeUltimo')
        foreach ($d in @($j.Dias)) { if ($d) { $s.Dias[[string]$d] = $true } }
        foreach ($p in @($j.Programas)) { if ($p) { $s.Programas[([string]$p.Caminho).ToLower()] = @{ Caminho = [string]$p.Caminho; Primeiro = [string]$p.Primeiro; Ultimo = [string]$p.Ultimo; Dias = [int]$p.Dias; Internet = [bool]$p.Internet } } }
        foreach ($c in @($j.Contas)) {
            if (-not $c) { continue }
            $o = @{}
            foreach ($x in @($c.Origens)) { if ($x) { $o[[string]$x.Ip] = [string]$x.Ultimo } }
            $s.Contas[[string]$c.Conta] = @{ Horas = [int[]]@($c.Horas); DiasSemana = [int[]]@($c.DiasSemana); Origens = $o; Ultimo = [string]$c.Ultimo }
        }
        foreach ($e in @($j.Envio)) {
            if (-not $e) { continue }
            $k = ([string]$e.Caminho).ToLower()
            if (-not $s.Envio.ContainsKey($k)) { $s.Envio[$k] = @{ Caminho = [string]$e.Caminho; Dias = @{} } }
            $s.Envio[$k].Dias[[string]$e.Dia] = [long[]]@($e.Horas)
        }
        $s.Mudou = $false
        return $s
    } catch {
        Write-MDLog "Aprendizado: perfil ilegível, começando outro: $($_.Exception.Message)"
        return (New-MDBehaviorState)
    }
}

function Get-MDBehaviorProfile {
    # Na Sentinela, o perfil fica na memória. Em outro processo (painel), use Read-MDBehaviorProfile.
    if ($null -eq $script:MDPerfil) { $script:MDPerfil = Read-MDBehaviorProfile }
    return $script:MDPerfil
}

function Add-MDBehaviorSample {
    # Uma observação: programa que abriu ou usou a internet, conta que entrou, bytes que saíram.
    param([Parameter(Mandatory)][ValidateSet('Programa', 'Internet', 'Logon', 'Envio')][string]$Tipo, [string]$Caminho = '', [string]$Conta = '', [string]$Ip = '', [long]$Bytes = 0, [datetime]$Quando = (Get-Date))
    $s = Get-MDBehaviorProfile
    $dia = $Quando.ToString('yyyy-MM-dd')
    if ($Tipo -eq 'Logon') {
        $c = ConvertTo-MDAccountKey $Conta
        if (-not $c -or $c.EndsWith('$') -or $c -eq 'anonymous logon') { return }
        if (-not $s.Contas.ContainsKey($c)) { $s.Contas[$c] = @{ Horas = (New-Object 'int[]' 24); DiasSemana = (New-Object 'int[]' 7); Origens = @{}; Ultimo = $dia } }
        $x = $s.Contas[$c]
        $x.Horas[$Quando.Hour]++; $x.DiasSemana[[int]$Quando.DayOfWeek]++; $x.Ultimo = $dia
        if ($Ip -and ($x.Origens.ContainsKey($Ip) -or $x.Origens.Count -lt 200)) { $x.Origens[$Ip] = $dia }
        $s.Mudou = $true
        return
    }
    if ($Caminho -notmatch '^[A-Za-z]:\\') { return }
    $k = $Caminho.ToLower()
    if ($Tipo -eq 'Envio') {
        if (-not $s.Envio.ContainsKey($k)) { $s.Envio[$k] = @{ Caminho = $Caminho; Dias = @{} } }
        if (-not $s.Envio[$k].Dias.ContainsKey($dia)) { $s.Envio[$k].Dias[$dia] = New-Object 'long[]' 24 }
        $s.Envio[$k].Dias[$dia][$Quando.Hour] += $Bytes
        $s.Mudou = $true
        return
    }
    $p = $s.Programas[$k]
    if (-not $p) { $p = @{ Caminho = $Caminho; Primeiro = $dia; Ultimo = ''; Dias = 0; Internet = $false }; $s.Programas[$k] = $p }
    if ($p.Ultimo -ne $dia) { $p.Ultimo = $dia; $p.Dias++; $s.Mudou = $true }
    if ($Tipo -eq 'Internet' -and -not $p.Internet) { $p.Internet = $true; $s.Mudou = $true }
}

function Limit-MDBehaviorTable([hashtable]$Tabela, [int]$Maximo) {
    # Passou do limite: sai o que foi visto há mais tempo.
    $sobra = $Tabela.Count - $Maximo
    if ($sobra -le 0) { return }
    foreach ($k in @($Tabela.Keys | Sort-Object { $Tabela[$_].Ultimo } | Select-Object -First $sobra)) { $Tabela.Remove($k) }
}

function Save-MDBehaviorProfile {
    # A cada 10 minutos e quando a Sentinela para.
    param([switch]$Agora)
    $s = $script:MDPerfil
    if ($null -eq $s) { return }
    if (-not $Agora -and ((Get-Date) - $script:MDPerfilSalvo).TotalMinutes -lt 10) { return }
    $script:MDPerfilSalvo = Get-Date
    if (-not $s.Mudou) { return }
    $hoje = (Get-Date).ToString('yyyy-MM-dd'); $corte = (Get-Date).AddDays(-30).ToString('yyyy-MM-dd')
    foreach ($d in @($s.Dias.Keys)) { if ($d -lt (Get-Date).AddDays(-60).ToString('yyyy-MM-dd')) { $s.Dias.Remove($d) } }
    Limit-MDBehaviorTable $s.Programas 3000
    Limit-MDBehaviorTable $s.Contas 1000
    $env1 = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($s.Envio.Keys)) {
        $e = $s.Envio[$k]
        foreach ($d in @($e.Dias.Keys)) {
            # Dia fechado com pouco envio não ajuda a sugerir limite nenhum.
            $soma = [long]0; foreach ($h in $e.Dias[$d]) { $soma += $h }
            if ($d -lt $corte -or ($d -ne $hoje -and $soma -lt 200MB)) { $e.Dias.Remove($d); continue }
            $env1.Add([pscustomobject]@{ Caminho = $e.Caminho; Dia = $d; Horas = $e.Dias[$d] })
        }
        if ($e.Dias.Count -eq 0) { $s.Envio.Remove($k) }
    }
    $pr = New-Object System.Collections.Generic.List[object]
    foreach ($p in $s.Programas.Values) { $pr.Add([pscustomobject]$p) }
    $ct = New-Object System.Collections.Generic.List[object]
    foreach ($k in $s.Contas.Keys) {
        $c = $s.Contas[$k]
        $or = @($c.Origens.Keys | ForEach-Object { [pscustomobject]@{ Ip = $_; Ultimo = $c.Origens[$_] } })
        $ct.Add([pscustomobject]@{ Conta = $k; Horas = $c.Horas; DiasSemana = $c.DiasSemana; Origens = $or; Ultimo = $c.Ultimo })
    }
    $dias = [string[]]@($s.Dias.Keys | Sort-Object)
    $o = [pscustomobject]@{ Versao = 1; Inicio = $s.Inicio; RedeDesde = $s.RedeDesde; RedeUltimo = $s.RedeUltimo; Dias = $dias; Programas = $pr.ToArray(); Contas = $ct.ToArray(); Envio = $env1.ToArray() }
    $arq = Join-Path (Get-MDRegistroFolder) 'comportamento.json'
    [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject $o -Depth 6 -Compress), (New-Object Text.UTF8Encoding($false)))
    Move-MDFileInto "$arq.novo" $arq
    $s.Mudou = $false
}

function Get-MDLearningStatus {
    <#
    .SYNOPSIS
        Em que ponto está o aprendizado. Pronto = 14 dias corridos e a máquina ligada em pelo menos 10 deles.
        Sujo = uma regra crítica disparou nos últimos 14 dias: o que se viu nesses dias pode ser ataque, não costume.
    #>
    [CmdletBinding()]
    param([hashtable]$Perfil)
    if (-not $Perfil) { $Perfil = Read-MDBehaviorProfile }
    $hoje = (Get-Date).Date
    $ini = [datetime]::ParseExact($Perfil.Inicio, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $dias = [Math]::Max(0, [int]($hoje - $ini).TotalDays)
    $falta = [Math]::Max(0, [Math]::Max($script:MDAprendeDias - $dias, $script:MDAprendeLigada - $Perfil.Dias.Count))
    $sujo = $false; $mot = ''; $limpo = ''
    foreach ($i in @(Get-MDRuleLog -Dias $script:MDAprendeDias)) {
        if ($script:MDRegrasCriticas -notcontains [int]$i.Regra) { continue }
        $sujo = $true
        $q = [datetime]::Parse($i.Quando, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        $limpo = $q.AddDays($script:MDAprendeDias).ToString('yyyy-MM-dd')
        $mot = "A regra $($i.Regra) ($($script:MDRegraPorId[[int]$i.Regra].Titulo)) disparou em $($q.ToString('dd/MM/yyyy')). Até $($q.AddDays($script:MDAprendeDias).ToString('dd/MM/yyyy')) nenhuma sugestão diminui a proteção."
        break   # do mais novo para o mais antigo
    }
    return [pscustomobject]@{ Dias = [Math]::Min($dias, $script:MDAprendeDias); De = $script:MDAprendeDias; Ligada = $Perfil.Dias.Count; Falta = $falta; Pronto = ($falta -eq 0); Sujo = $sujo; Motivo = $mot; LimpoEm = $limpo; Inicio = $Perfil.Inicio
        Programas = $Perfil.Programas.Count; NaRede = @($Perfil.Programas.Values | Where-Object { $_.Internet }).Count }
}

function Get-MDRuleLog {
    # Disparos de regra de verdade (sem os só registrados), do mais novo para o mais antigo.
    param([int]$Dias = 14)
    # Regras 20 a 23 (IPs da internet) ficam de fora: são milhares por dia num servidor exposto e não dizem nada do uso normal.
    $de = (Get-Date).AddDays(-$Dias).ToString('yyyy-MM-dd')
    $l = New-Object System.Collections.Generic.List[object]
    $arqs = @(Get-ChildItem -LiteralPath (Get-MDRegistroFolder) -Filter '*.jsonl' -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -match '^\d{4}-\d\d-\d\d$' -and $_.BaseName -ge $de } | Sort-Object BaseName -Descending)
    foreach ($a in $arqs) {
        $linhas = Read-MDRegistroLines $a.FullName
        for ($i = $linhas.Count - 1; $i -ge 0; $i--) {
            if ($linhas[$i] -notmatch '"Regra":([1-9]\d*),"Tipo":"([^"]+)"' -or $Matches[1] -in '20', '21', '22', '23' -or $Matches[2] -in 'Teste', 'Configuração') { continue }
            $o = $null
            try { $o = $linhas[$i] | ConvertFrom-Json } catch { continue }
            if ($o.Acao -in 'Só registrou', 'Liberado') { continue }
            if ($o.Quando -is [datetime]) { $o.Quando = $o.Quando.ToString('o') }
            $l.Add($o)
            if ($l.Count -ge 10000) { return $l.ToArray() }
        }
    }
    return $l.ToArray()
}

# ---------------------------------------------------------------------------
# 21) Liberações e limites por máquina. Só valem para o alvo exato; regra crítica nunca aceita.
# ---------------------------------------------------------------------------

function Assert-MDRuleRelaxable([int]$Regra) {
    if (-not $script:MDRegraPorId.ContainsKey($Regra)) { throw "Regra desconhecida: $Regra." }
    if ($script:MDRegrasCriticas -contains $Regra) { throw "A regra $Regra ($($script:MDRegraPorId[$Regra].Titulo)) protege contra ataque grave e não aceita liberação." }
}

function Test-MDRuleException {
    # A liberação que vale para este alvo, ou nada. Só igualdade exata.
    param([int]$Regra, [string]$Alvo, [object]$Policy)
    if (-not $Alvo -or $script:MDRegrasCriticas -contains $Regra) { return $null }
    foreach ($e in @(Get-MDField (Get-MDField $Policy 'Regras') 'Excecoes')) { if ($e -and [int]$e.Regra -eq $Regra -and [string]$e.Alvo -ceq $Alvo) { return $e } }
    return $null
}

function Read-MDExceptionUse {
    # Último dia em que cada liberação foi usada. Fica fora da política, para a Sentinela não reler tudo a cada uso.
    $h = @{}
    $arq = Join-Path (Get-MDRegistroFolder) 'liberacoes-uso.json'
    if (Test-Path -LiteralPath $arq) { try { foreach ($i in @(([IO.File]::ReadAllText($arq) | ConvertFrom-Json).Itens)) { if ($i) { $h[[string]$i.Id] = [string]$i.Dia } } } catch { } }
    return $h
}

function Set-MDExceptionUse([string]$Id) {
    $h = Read-MDExceptionUse
    $hoje = (Get-Date).ToString('yyyy-MM-dd')
    if ($h[$Id] -eq $hoje) { return }
    $h[$Id] = $hoje
    $l = @($h.Keys | ForEach-Object { [pscustomobject]@{ Id = $_; Dia = $h[$_] } })
    [IO.File]::WriteAllText((Join-Path (Get-MDRegistroFolder) 'liberacoes-uso.json'), (ConvertTo-MDJson -InputObject ([pscustomobject]@{ Itens = $l }) -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
}

function Add-MDRuleException {
    <#
    .SYNOPSIS
        Libera, só nesta máquina e só para este alvo exato, uma regra que não seja crítica.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$Regra, [Parameter(Mandatory)][string]$Alvo, [string]$Rotulo = '', [string]$Motivo = '', [string]$Usuario = '')
    Assert-MDRuleRelaxable $Regra
    $pol = Import-MDPolicy
    $ja = Test-MDRuleException -Regra $Regra -Alvo $Alvo -Policy $pol
    if ($ja) { return $ja }
    $e = [pscustomobject]@{ Id = (New-MDId); Regra = $Regra; Alvo = $Alvo; Rotulo = $Rotulo; Motivo = $Motivo; Em = (Get-Date).ToString('o'); Usuario = $Usuario }
    $pol.Regras.Excecoes = @(@($pol.Regras.Excecoes | Where-Object { $_ }) + $e)
    Save-MDPolicyObject -Policy $pol | Out-Null
    Write-MDRegistro -Tipo 'Configuração' -Regra $Regra -Acao 'Configuração' -Usuario $Usuario -Mensagem "Regra $Regra ($($script:MDRegraPorId[$Regra].Titulo)) liberada nesta máquina só para: $Rotulo. $Motivo"
    return $e
}

function Remove-MDRuleException {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Id, [string]$Usuario = '')
    $pol = Import-MDPolicy
    $e = @($pol.Regras.Excecoes | Where-Object { $_ -and $_.Id -eq $Id })
    if ($e.Count -eq 0) { throw 'Esta liberação não existe mais.' }
    $pol.Regras.Excecoes = @($pol.Regras.Excecoes | Where-Object { $_ -and $_.Id -ne $Id })
    Save-MDPolicyObject -Policy $pol | Out-Null
    Write-MDRegistro -Tipo 'Configuração' -Regra ([int]$e[0].Regra) -Acao 'Configuração' -Usuario $Usuario -Mensagem "Liberação retirada: a regra $($e[0].Regra) volta a valer para: $($e[0].Rotulo)."
    return $e[0]
}

function Set-MDUploadLimit {
    <#
    .SYNOPSIS
        Limite próprio de envio (regra 39) para um programa, só dentro de um horário. De e Ate em horas cheias; pode passar da meia-noite.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Caminho, [Parameter(Mandatory)][long]$Bytes, [Parameter(Mandatory)][ValidateRange(0, 23)][int]$De, [Parameter(Mandatory)][ValidateRange(0, 23)][int]$Ate, [string]$Motivo = '', [string]$Usuario = '')
    if ($Bytes -lt $script:MDEnvioLimite -or $Bytes -gt 50GB) { throw 'O limite tem que ficar entre 2 e 50 GB por hora.' }
    if ($De -eq $Ate) { throw 'O horário do limite precisa ter começo e fim diferentes.' }
    $pol = Import-MDPolicy
    $l = [pscustomobject]@{ Id = (New-MDId); Regra = 39; Caminho = $Caminho; Bytes = $Bytes; De = $De; Ate = $Ate; Motivo = $Motivo; Em = (Get-Date).ToString('o'); Usuario = $Usuario }
    $pol.Regras.Limites = @(@($pol.Regras.Limites | Where-Object { $_ -and [string]$_.Caminho -ne $Caminho }) + $l)
    Save-MDPolicyObject -Policy $pol | Out-Null
    Write-MDRegistro -Tipo 'Configuração' -Regra 39 -Acao 'Configuração' -Usuario $Usuario -Mensagem "Regra 39: $Caminho pode enviar até $([Math]::Round($Bytes / 1GB, 1)) GB por hora das ${De}h às ${Ate}h. $Motivo"
    return $l
}

function Remove-MDUploadLimit {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Id, [string]$Usuario = '')
    $pol = Import-MDPolicy
    $e = @($pol.Regras.Limites | Where-Object { $_ -and $_.Id -eq $Id })
    if ($e.Count -eq 0) { throw 'Este limite não existe mais.' }
    $pol.Regras.Limites = @($pol.Regras.Limites | Where-Object { $_ -and $_.Id -ne $Id })
    Save-MDPolicyObject -Policy $pol | Out-Null
    Write-MDRegistro -Tipo 'Configuração' -Regra 39 -Acao 'Configuração' -Usuario $Usuario -Mensagem "Regra 39: $($e[0].Caminho) voltou ao limite normal de 2 GB por hora."
    return $e[0]
}

function Test-MDHourInside([int]$Hora, [int]$De, [int]$Ate) {
    # Das 22 às 6 passa da meia-noite.
    if ($De -lt $Ate) { return ($Hora -ge $De -and $Hora -lt $Ate) }
    return ($Hora -ge $De -or $Hora -lt $Ate)
}

function Get-MDUploadLimit {
    # Limite próprio que vale agora para o programa. 0 = o normal.
    param([string]$Caminho, [object]$Policy, [datetime]$Quando = (Get-Date))
    foreach ($l in @(Get-MDField (Get-MDField $Policy 'Regras') 'Limites')) { if ($l -and [string]$l.Caminho -eq $Caminho -and (Test-MDHourInside $Quando.Hour ([int]$l.De) ([int]$l.Ate))) { return [long]$l.Bytes } }
    return [long]0
}

function Sync-MDNetworkLearning {
    # Uma vez por minuto: tira do vigia de rede quanto cada programa enviou e entrega os limites próprios que valem agora.
    param([object]$Rede, [object]$Policy, [hashtable]$Estado)
    if (-not $Rede) { return }
    if ($Rede.VeSaida) {
        # A regra 57 só vale depois de 14 dias vendo quem usa a internet. Muito tempo sem ver recomeça a contagem.
        $s = Get-MDBehaviorProfile; $hoje = (Get-Date).ToString('yyyy-MM-dd')
        if (-not $s.RedeDesde -or $s.RedeUltimo -lt (Get-Date).AddDays(-14).ToString('yyyy-MM-dd')) { $s.RedeDesde = $hoje; $s.Mudou = $true }
        if ($s.RedeUltimo -ne $hoje) { $s.RedeUltimo = $hoje; $s.Mudou = $true }
    }
    for ($i = 0; $i -lt 2000; $i++) {
        $u = $Rede.ProximoUso()
        if ($null -eq $u) { break }
        if ($Estado) { [void](Invoke-MDNewInternet -Caminho $u[0] -Policy $Policy -Estado $Estado) }
        Add-MDBehaviorSample -Tipo Internet -Caminho $u[0]
        if ([long]$u[1] -gt 0) { Add-MDBehaviorSample -Tipo Envio -Caminho $u[0] -Bytes ([long]$u[1]) }
    }
    $Rede.Limites.Clear()
    foreach ($l in @(Get-MDField (Get-MDField $Policy 'Regras') 'Limites')) {
        if (-not $l) { continue }
        $b = Get-MDUploadLimit -Caminho ([string]$l.Caminho) -Policy $Policy
        if ($b -gt 0) { $Rede.Limites[([string]$l.Caminho).ToLowerInvariant()] = $b }
    }
}

# ---------------------------------------------------------------------------
# 22) Recomendações: sugestões a partir do comportamento. Nada muda sem alguém aplicar.
# ---------------------------------------------------------------------------

# Regras em Observar que têm ação própria além de avisar.
$script:MDRegrasAtivar = @(9, 10, 12, 17, 18, 19, 34, 39, 43, 44, 49)
$script:MDRecomendaProx = [datetime]::MinValue

function Get-MDRecommendationPath { Join-Path (Get-MDRegistroFolder) 'recomendacoes.json' }

function Read-MDRecommendation {
    $arq = Get-MDRecommendationPath
    if (-not (Test-Path -LiteralPath $arq)) { return @() }
    try { return @(@(([IO.File]::ReadAllText($arq) | ConvertFrom-Json).Itens) | Where-Object { $_ }) } catch { Write-MDLog "Recomendações: arquivo ilegível, começando outro: $($_.Exception.Message)"; return @() }
}

function Save-MDRecommendation([object[]]$Itens) {
    $arq = Get-MDRecommendationPath
    $o = [pscustomobject]@{ Em = (Get-Date).ToString('o'); Itens = [object[]]@($Itens | Where-Object { $_ }) }
    [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject $o -Depth 8 -Compress), (New-Object Text.UTF8Encoding($false)))
    Move-MDFileInto "$arq.novo" $arq
}

function New-MDRecommendation([string]$Tipo, [int]$Regra, [string]$Alvo, [string]$Titulo, [string]$Motivo, [string]$Efeito, [bool]$Afrouxa, [int]$Vezes, [object]$Dados) {
    return [pscustomobject]@{ Id = (Get-MDTextHash "$Tipo|$Regra|$Alvo").Substring(0, 12); Tipo = $Tipo; Regra = $Regra; Alvo = $Alvo; Titulo = $Titulo; Motivo = $Motivo; Efeito = $Efeito; Afrouxa = $Afrouxa
        Vezes = $Vezes; Estado = 'Nova'; Criada = (Get-Date).ToString('o'); VoltaEm = ''; Mudada = ''; Usuario = ''; Antes = $null; Dados = $Dados }
}

function Get-MDHourWindow([int[]]$Horas) {
    # Menor janela do relógio que cobre todas as horas: @(começo, quantas horas).
    $h = @($Horas | Sort-Object -Unique)
    if ($h.Count -eq 0) { return $null }
    $de = $h[0]; $vao = -1
    for ($i = 0; $i -lt $h.Count; $i++) {
        $prox = $h[($i + 1) % $h.Count]
        $v = ($prox - $h[$i] + 24) % 24
        if ($h.Count -eq 1) { $v = 24 }
        if ($v -gt $vao) { $vao = $v; $de = $prox }
    }
    return @($de, (24 - $vao + 1))
}

function Find-MDRecommendation {
    # O que valeria a pena sugerir com a situação de agora.
    param([object]$Policy, [hashtable]$Perfil)
    if (-not $Policy) { $Policy = Import-MDPolicy }
    if (-not $Perfil) { $Perfil = Read-MDBehaviorProfile }
    $st = Get-MDLearningStatus -Perfil $Perfil
    if (-not $st.Pronto) { return @() }
    $l = New-Object System.Collections.Generic.List[object]
    $log = @(Get-MDRuleLog -Dias 14)
    $porAlvo = @{}; $porRegra = @{}
    foreach ($i in $log) {
        $r = [int]$i.Regra
        $porRegra[$r] = 1 + [int]$porRegra[$r]
        $a = [string](Get-MDField $i 'Alvo')
        if (-not $a) { continue }
        $k = "$r|$a"
        if (-not $porAlvo.ContainsKey($k)) { $porAlvo[$k] = @{ Regra = $r; Alvo = $a; Vezes = 0; Dias = @{}; Horas = @(); Ultimo = $i } }
        $q = [datetime]::Parse($i.Quando, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        $porAlvo[$k].Vezes++; $porAlvo[$k].Dias[$q.ToString('yyyy-MM-dd')] = $true; $porAlvo[$k].Horas += $q.Hour
    }
    if (-not $st.Sujo) {
        foreach ($g in $porAlvo.Values) {
            $r = $g.Regra
            if ($script:MDRegrasCriticas -contains $r -or (Get-MDRuleStage -Id $r -Policy $Policy) -eq 'Desligado') { continue }
            $tit = [string]$script:MDRegraPorId[$r].Titulo
            if ($g.Alvo.StartsWith('envio|')) {
                $x = Get-MDUploadSuggestion -Grupo $g -Policy $Policy -Perfil $Perfil
                if ($x) { $l.Add($x) }
                continue
            }
            if ($g.Vezes -lt 5 -or $g.Dias.Count -lt 3 -or (Test-MDRuleException -Regra $r -Alvo $g.Alvo -Policy $Policy)) { continue }
            $rot = [string]$g.Ultimo.Mensagem
            $l.Add((New-MDRecommendation -Tipo 'liberar' -Regra $r -Alvo $g.Alvo -Titulo "Liberar um uso repetido na regra $r ($tit)" `
                        -Motivo "A mesma coisa disparou esta regra $($g.Vezes) vezes em $($g.Dias.Count) dias diferentes, sem nenhum sinal de ataque nesta máquina." `
                        -Efeito 'A regra continua valendo para todo o resto. Só isto, exatamente como está, deixa de avisar e de ser pausado nesta máquina. Se o programa ou o script mudar, a regra volta a avisar.' `
                        -Afrouxa $true -Vezes $g.Vezes -Dados ([pscustomobject]@{ Rotulo = $rot; Usuario = [string]$g.Ultimo.Usuario })))
        }
    }
    foreach ($r in $script:MDRegrasAtivar) {
        if ((Get-MDRuleStage -Id $r -Policy $Policy) -ne 'Observar' -or $porRegra.ContainsKey($r)) { continue }
        $x = $script:MDRegraPorId[$r]
        $l.Add((New-MDRecommendation -Tipo 'ativar' -Regra $r -Alvo '' -Titulo "Ativar a regra $r ($($x.Titulo))" -Motivo "Em Observar há pelo menos 14 dias de uso normal, ela não disparou nenhuma vez. Ativar não deve atrapalhar ninguém aqui." `
                    -Efeito "De Observar para Ativado. $($x.Acao)." -Afrouxa $false -Vezes 0 -Dados $null))
    }
    $uso = Read-MDExceptionUse
    $corte = (Get-Date).AddDays(-60).ToString('yyyy-MM-dd')
    foreach ($e in @($Policy.Regras.Excecoes)) {
        if (-not $e) { continue }
        $ult = (ConvertTo-MDIsoText $e.Em)
        if ($uso.ContainsKey([string]$e.Id)) { $ult = $uso[[string]$e.Id] }
        if ($ult -and $ult.Substring(0, 10) -gt $corte) { continue }
        $l.Add((New-MDRecommendation -Tipo 'retirar' -Regra ([int]$e.Regra) -Alvo ([string]$e.Id) -Titulo "Retirar uma liberação sem uso da regra $($e.Regra) ($($script:MDRegraPorId[[int]$e.Regra].Titulo))" -Motivo 'Esta liberação não é usada há 60 dias ou mais.' `
                    -Efeito 'A regra volta a valer também para este caso.' -Afrouxa $false -Vezes 0 -Dados ([pscustomobject]@{ Rotulo = [string]$e.Rotulo })))
    }
    return @($l | Sort-Object -Property @{ Expression = 'Vezes'; Descending = $true }, @{ Expression = 'Regra' })
}

function Get-MDUploadSuggestion {
    # Mesmo programa passou de 2 GB por hora em 5 dias, sempre no mesmo pedaço do dia.
    param([hashtable]$Grupo, [object]$Policy, [hashtable]$Perfil)
    if ($Grupo.Dias.Count -lt 5) { return $null }
    $cam = $Grupo.Alvo.Substring(6)
    if (@(Get-MDField $Policy.Regras 'Limites' | Where-Object { $_ -and [string]$_.Caminho -eq $cam }).Count -gt 0) { return $null }
    $e = $Perfil.Envio[$cam.ToLower()]
    if (-not $e) { return $null }
    $horas = @($Grupo.Horas); $maior = [long]0
    $ini = (Get-Date).AddDays(-14).ToString('yyyy-MM-dd')
    foreach ($d in $e.Dias.Keys) {
        if ($d -lt $ini) { continue }
        $v = $e.Dias[$d]
        for ($h = 0; $h -lt 24; $h++) {
            if ($v[$h] -ge 500MB) { $horas += $h }
            # Uma hora corrida pode cair em duas horas do relógio.
            $s = [long]$v[$h]; if ($h -lt 23) { $s += $v[$h + 1] }
            if ($s -gt $maior) { $maior = $s }
        }
    }
    $j = Get-MDHourWindow $horas
    if (-not $j -or $j[1] -gt 6 -or $maior -lt $script:MDEnvioLimite) { return $null }
    $de = ($j[0] + 23) % 24; $ate = ($j[0] + $j[1] + 1) % 24
    $bytes = [long][Math]::Min(50GB, [Math]::Ceiling($maior * 1.5 / 1GB) * 1GB)
    $gb = [Math]::Round($bytes / 1GB); $nome = $cam.Split('\')[-1]
    return (New-MDRecommendation -Tipo 'limite' -Regra 39 -Alvo $cam -Titulo "Aumentar o limite de envio do $nome (regra 39)" -Motivo "Este programa passou de 2 GB por hora em $($Grupo.Dias.Count) dias, sempre no mesmo horário. Parece backup ou cópia combinada." `
            -Efeito "Só este programa, só das ${de}h às ${ate}h, pode enviar até $gb GB por hora sem aviso. Fora desse horário continua o limite de 2 GB." -Afrouxa $true -Vezes $Grupo.Vezes `
            -Dados ([pscustomobject]@{ Rotulo = $cam; Bytes = $bytes; De = $de; Ate = $ate }))
}

function Update-MDRecommendation {
    <#
    .SYNOPSIS
        Refaz a lista de sugestões. Não muda nenhuma regra: só alguém aplicando em Recomendações muda.
    #>
    [CmdletBinding()]
    param([hashtable]$Perfil, [object]$Policy)
    $agora = Get-Date
    $velhas = @{}
    foreach ($i in @(Read-MDRecommendation)) { $velhas[[string]$i.Id] = $i }
    $achou = @(Find-MDRecommendation -Policy $Policy -Perfil $Perfil)
    $fica = New-Object System.Collections.Generic.List[object]
    $vistos = @{}; $abertas = 0
    foreach ($n in $achou) {
        $vistos[$n.Id] = $true
        $v = $velhas[$n.Id]
        if ($v -and $v.Estado -in 'Ignorada', 'Desfeita') {
            $volta = [datetime]::MaxValue
            if ($v.VoltaEm) { $volta = [datetime]::Parse((ConvertTo-MDIsoText $v.VoltaEm), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
            if ($agora -lt $volta -and -not ($n.Vezes -gt 0 -and $n.Vezes -ge 2 * [Math]::Max(1, [int]$v.Vezes))) { $fica.Add($v); continue }
        } elseif ($v -and $v.Estado -eq 'Adiada') {
            if ($v.VoltaEm -and $agora -lt [datetime]::Parse((ConvertTo-MDIsoText $v.VoltaEm), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)) { $fica.Add($v); continue }
        } elseif ($v -and $v.Estado -eq 'Nova') { $n.Criada = ConvertTo-MDIsoText $v.Criada }
        if ($abertas -ge 10) { continue }
        $abertas++
        $fica.Add($n)
    }
    # Nova que não faz mais sentido some; decisão tomada fica 180 dias no histórico.
    foreach ($v in $velhas.Values) {
        if ($vistos.ContainsKey([string]$v.Id) -or $v.Estado -eq 'Nova') { continue }
        $q = ConvertTo-MDIsoText $v.Mudada
        if ($v.Estado -ne 'Aplicada' -and $q -and $q.Substring(0, 10) -lt $agora.AddDays(-180).ToString('yyyy-MM-dd')) { continue }
        $fica.Add($v)
    }
    Save-MDRecommendation $fica.ToArray()
    return $fica.ToArray()
}

function Get-MDRecommendation {
    [CmdletBinding()]
    param([string]$Id)
    $l = @(Read-MDRecommendation)
    if ($Id) { return @($l | Where-Object { $_.Id -eq $Id })[0] }
    return $l
}

function Test-MDRecommendationLowering {
    # Verdadeiro se a ação diminui a proteção (pede a senha).
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$Acao)
    $i = Get-MDRecommendation -Id $Id
    if (-not $i) { throw 'Esta sugestão não existe mais. Atualize a tela.' }
    if ($Acao -eq 'Aplicar') { return [bool]$i.Afrouxa }
    if ($Acao -eq 'Desfazer') { return (-not [bool]$i.Afrouxa) }
    return $false
}

function Set-MDRecommendation {
    <#
    .SYNOPSIS
        Decide uma sugestão: Aplicar, Ignorar (volta em 90 dias ou se dobrar), Adiar (7 dias) ou Desfazer. O efeito sai sempre do que está gravado aqui.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][ValidateSet('Aplicar', 'Ignorar', 'Adiar', 'Desfazer')][string]$Acao, [string]$Usuario = '')
    $i = Get-MDRecommendation -Id $Id
    if (-not $i) { throw 'Esta sugestão não existe mais. Atualize a tela.' }
    $agora = Get-Date
    if ($Acao -eq 'Desfazer') {
        if ($i.Estado -ne 'Aplicada') { throw 'Esta sugestão não está aplicada.' }
        switch ([string]$i.Tipo) {
            'liberar' { Remove-MDRuleException -Id ([string]$i.Antes.Novo) -Usuario $Usuario | Out-Null }
            'limite' { Remove-MDUploadLimit -Id ([string]$i.Antes.Novo) -Usuario $Usuario | Out-Null }
            'ativar' {
                if ((Get-MDRuleStage -Id ([int]$i.Regra) -Policy (Import-MDPolicy)) -ne 'Ativado') { throw "A regra $($i.Regra) já foi mudada depois, na tela Regras." }
                Set-MDRule -Estagios @{ [int]$i.Regra = [string]$i.Antes.Estagio } -Usuario $Usuario -Confirm:$false | Out-Null
            }
            'retirar' {
                $pol = Import-MDPolicy
                if (-not (Test-MDRuleException -Regra ([int]$i.Antes.Excecao.Regra) -Alvo ([string]$i.Antes.Excecao.Alvo) -Policy $pol)) {
                    $pol.Regras.Excecoes = @(@($pol.Regras.Excecoes | Where-Object { $_ }) + $i.Antes.Excecao)
                    Save-MDPolicyObject -Policy $pol | Out-Null
                }
            }
        }
        $i.Estado = 'Desfeita'; $i.VoltaEm = $agora.AddDays(90).ToString('o')
    } else {
        if ($i.Estado -eq 'Aplicada') { throw 'Esta sugestão já foi aplicada.' }
        switch ($Acao) {
            'Ignorar' { $i.Estado = 'Ignorada'; $i.VoltaEm = $agora.AddDays(90).ToString('o') }
            'Adiar' { $i.Estado = 'Adiada'; $i.VoltaEm = $agora.AddDays(7).ToString('o') }
            'Aplicar' {
                # A situação pode ter mudado desde que a sugestão apareceu (ataque, regra mudada à mão).
                $vale = @(Find-MDRecommendation | Where-Object { $_.Id -eq $Id })
                if ($vale.Count -eq 0) { throw 'A situação desta máquina mudou e esta sugestão não vale mais. Nada foi alterado.' }
                $i.Dados = $vale[0].Dados
                switch ([string]$i.Tipo) {
                    'liberar' { $e = Add-MDRuleException -Regra ([int]$i.Regra) -Alvo ([string]$i.Alvo) -Rotulo ([string]$i.Dados.Rotulo) -Motivo ([string]$i.Motivo) -Usuario $Usuario; $i.Antes = [pscustomobject]@{ Novo = $e.Id } }
                    'limite' { $e = Set-MDUploadLimit -Caminho ([string]$i.Alvo) -Bytes ([long]$i.Dados.Bytes) -De ([int]$i.Dados.De) -Ate ([int]$i.Dados.Ate) -Motivo ([string]$i.Motivo) -Usuario $Usuario; $i.Antes = [pscustomobject]@{ Novo = $e.Id } }
                    'ativar' { $i.Antes = [pscustomobject]@{ Estagio = 'Observar' }; Set-MDRule -Estagios @{ [int]$i.Regra = 'Ativado' } -Usuario $Usuario -Confirm:$false | Out-Null }
                    'retirar' { $e = Remove-MDRuleException -Id ([string]$i.Alvo) -Usuario $Usuario; $i.Antes = [pscustomobject]@{ Excecao = $e } }
                }
                $i.Estado = 'Aplicada'; $i.VoltaEm = ''
            }
        }
    }
    $i.Mudada = $agora.ToString('o'); $i.Usuario = $Usuario
    # Relê antes de gravar: a Sentinela pode ter refeito a lista.
    $l = @(@(Read-MDRecommendation | Where-Object { $_.Id -ne $Id }) + $i)
    Save-MDRecommendation $l
    $feito = @{ Aplicar = 'aplicada'; Ignorar = 'ignorada'; Adiar = 'adiada por 7 dias'; Desfazer = 'desfeita' }[$Acao]
    Write-MDRegistro -Tipo 'Configuração' -Regra ([int]$i.Regra) -Acao 'Configuração' -Usuario $Usuario -Mensagem "Recomendação ${feito}: $($i.Titulo)."
    return $i
}

function Invoke-MDLearningMinute {
    # Conferência de cada minuto: marca o dia, grava o perfil e, uma vez por dia, refaz as sugestões.
    param([object]$Policy)
    $s = Get-MDBehaviorProfile
    $hoje = (Get-Date).ToString('yyyy-MM-dd')
    if (-not $s.Dias.ContainsKey($hoje)) { $s.Dias[$hoje] = $true; $s.Mudou = $true }
    Save-MDBehaviorProfile
    if ((Get-Date) -lt $script:MDRecomendaProx) { return }
    $primeira = $script:MDRecomendaProx -eq [datetime]::MinValue
    $script:MDRecomendaProx = (Get-Date).AddHours(24)
    if ($primeira) { $script:MDRecomendaProx = (Get-Date).AddMinutes(20); return }   # Windows acabou de ligar: deixa assentar
    [void](Update-MDRecommendation -Perfil $s -Policy $Policy)
}

# ---------------------------------------------------------------------------
# 23) Contas e domínio (52 a 56) e comportamento da máquina (57 e 58)
# ---------------------------------------------------------------------------

$script:MDEhControlador = $null
$script:MDContasServico = $null
$script:MDContasServicoEm = [datetime]::MinValue
$script:MDControladores = $null
$script:MDControladoresEm = [datetime]::MinValue
$script:MDContaParadaDias = 90
$script:MDNavegadores = '(?i)^(chrome|msedge|msedgewebview2|firefox|opera|brave|vivaldi|iexplore|chromium)$'
$script:MDInterpretadorRede = @('cmd', 'powershell', 'pwsh', 'cscript', 'wscript', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin', 'msbuild', 'installutil')
$script:MDPortasEmail = @('25', '110', '143', '465', '587', '993', '995')

function Test-MDDomainController {
    if ($null -eq $script:MDEhControlador) {
        $script:MDEhControlador = $false
        try { $script:MDEhControlador = ([string](Get-MDRegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' 'ProductType').Valor -eq 'LanmanNT') } catch { }
    }
    return $script:MDEhControlador
}

function Enable-MDDomainAudit([object]$Policy) {
    # Auditorias das regras 54 e 55, só em controlador de domínio. Uma vez cada: se a pessoa desfizer em Correções, não insiste.
    if (-not (Test-MDDomainController)) { return }
    $ja = @(Get-MDAction -Status Todas | Where-Object { $_.Tipo -eq 'Reforco' } | ForEach-Object { ([string]$_.Alvo).Split(' ')[0] })
    foreach ($x in @(@(54, 'AuditoriaKerberos'), @(55, 'AuditoriaDiretorio'))) {
        if ($ja -contains $x[1] -or (Get-MDRuleStage -Id $x[0] -Policy $Policy) -eq 'Desligado') { continue }
        Set-MDHardening -Reforco $x[1] -Policy $Policy -Confirm:$false -ErrorAction Stop | Out-Null
    }
}

# --- 52 e 53: logins ----------------------------------------------------------

function Get-MDDaysLeft([string]$Inicio, [int]$Ligada) {
    # Dias que faltam para o aprendizado valer: 14 corridos e a máquina ligada em 10 deles.
    if ($Inicio -notmatch '^\d{4}-\d\d-\d\d$') { return $script:MDAprendeDias }
    $ini = [datetime]::ParseExact($Inicio, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    return [int][Math]::Max(0, [Math]::Max($script:MDAprendeDias - [int]((Get-Date).Date - $ini).TotalDays, $script:MDAprendeLigada - $Ligada))
}

function Test-MDProfileReady([hashtable]$Perfil, [switch]$Rede) {
    if ((Get-MDDaysLeft $Perfil.Inicio $Perfil.Dias.Count) -gt 0) { return $false }
    if ($Rede) { return ((Get-MDDaysLeft ([string]$Perfil.RedeDesde) $script:MDAprendeLigada) -eq 0) }
    return $true
}

function Get-MDLearningLeft {
    # Quantos dias faltam para as regras 52 e 57, para a tela Regras.
    try {
        $ini = ''; $rede = ''; $dias = 0
        if ($null -ne $script:MDPerfil) { $ini = $script:MDPerfil.Inicio; $rede = [string]$script:MDPerfil.RedeDesde; $dias = $script:MDPerfil.Dias.Count }
        else {
            # Só o começo do arquivo: o painel pergunta toda hora e o perfil inteiro pode ter mais de 1 MB.
            $arq = Join-Path (Get-MDRegistroFolder) 'comportamento.json'
            if ([IO.File]::Exists($arq)) {
                $buf = New-Object 'char[]' 4096
                $sr = New-Object IO.StreamReader($arq)
                try { $n = $sr.Read($buf, 0, 4096) } finally { $sr.Dispose() }
                $txt = New-Object string($buf, 0, $n)
                if ($txt -match '"Inicio"\s*:\s*"([\d-]+)"') { $ini = $Matches[1] }
                if ($txt -match '"RedeDesde"\s*:\s*"([\d-]+)"') { $rede = $Matches[1] }
                if ($txt -match '"Dias"\s*:\s*\[([^\]]*)\]') { $dias = [regex]::Matches($Matches[1], '\d{4}-').Count }
            }
        }
        $a = Get-MDDaysLeft $ini $dias
        return @($a, [Math]::Max($a, (Get-MDDaysLeft $rede $script:MDAprendeLigada)))
    } catch { return @(0, 0) }
}

function Get-MDNetworkOf([string]$Ip) {
    # Rede de onde veio: /24 na rede interna, /16 na internet.
    if ($Ip.IndexOf(':') -ge 0) { return ((@($Ip.ToLower().Split(':')) | Select-Object -First 3) -join ':') }
    $p = $Ip.Split('.')
    if ($p.Length -ne 4) { return $Ip }
    if (Test-MDPrivateIp $Ip) { return "$($p[0]).$($p[1]).$($p[2])" }
    return "$($p[0]).$($p[1])"
}

function Get-MDServiceAccount {
    # Contas que rodam serviços nesta máquina: entram a qualquer hora, então não têm costume.
    if ($null -ne $script:MDContasServico -and ((Get-Date) - $script:MDContasServicoEm).TotalHours -lt 6) { return $script:MDContasServico }
    $h = @{}
    try { foreach ($s in @(Get-CimInstance Win32_Service -Property StartName -OperationTimeoutSec 15 -ErrorAction Stop)) { $k = ConvertTo-MDAccountKey ([string]$s.StartName); if ($k) { $h[$k] = $true } } } catch { }
    $script:MDContasServico = $h; $script:MDContasServicoEm = Get-Date
    return $h
}

function Test-MDLogonHabit {
    <#
        Regra 52: compara o login com o que a conta costuma fazer. Devolve os motivos, @{ Tipo; Texto }.
        Só com o aprendizado pronto e 10 logins ou mais da conta.
    #>
    param([string]$Conta, [string]$Ip, [datetime]$Quando, [hashtable]$Perfil, [string[]]$Locais = @())
    if (-not $Perfil.Contas.ContainsKey($Conta) -or -not (Test-MDProfileReady $Perfil)) { return @() }
    $c = $Perfil.Contas[$Conta]
    $total = 0; foreach ($n in $c.Horas) { $total += $n }
    if ($total -lt 10 -or $c.Horas.Count -lt 24) { return @() }
    $r = @()
    $h = $Quando.Hour
    if ($c.Horas[$h] -eq 0 -and $c.Horas[($h + 1) % 24] -eq 0 -and $c.Horas[($h + 23) % 24] -eq 0) {
        $j = Get-MDHourWindow ([int[]]@(0..23 | Where-Object { $c.Horas[$_] -gt 0 }))
        $r += @{ Tipo = 'hora'; Texto = "a conta $Conta entrou às $($Quando.ToString('HH:mm')), hora em que nunca entra"; Detalhe = "Costuma entrar entre $($j[0])h e $(($j[0] + $j[1]) % 24)h." }
    }
    if ($Ip -and $Locais -notcontains $Ip -and $c.Origens.Count -gt 0) {
        $rede = Get-MDNetworkOf $Ip
        $sabe = $false
        foreach ($o in $c.Origens.Keys) { if ((Get-MDNetworkOf $o) -eq $rede) { $sabe = $true; break } }
        if (-not $sabe) { $r += @{ Tipo = 'lugar'; Texto = "a conta $Conta entrou de uma rede de onde nunca tinha entrado"; Detalhe = 'Se a pessoa mudou de lugar ou de internet, é normal.' } }
    }
    return $r
}

function Invoke-MDAccountHabit {
    # Regras 52 e 53, com a entrada { ip, usuário, tipo, ticks, domínio }. Chamar antes de o login entrar no aprendizado.
    param([string[]]$Logon, [string]$Ip, [object]$Policy, [hashtable]$Estado, [datetime]$Quando = [datetime]::MinValue)
    $u = ConvertTo-MDAccountKey $Logon[1]
    if (-not $u -or $u.EndsWith('$') -or $u -eq 'anonymous logon') { return '' }
    $dom = ''
    if ($Logon.Length -gt 4) { $dom = [string]$Logon[4] }
    if ($dom -in 'Window Manager', 'Font Driver Host') { return '' }
    if ($Quando -eq [datetime]::MinValue) { $Quando = Get-Date; if ($Logon.Length -gt 3 -and $Logon[3]) { $Quando = New-Object datetime ([long]$Logon[3]) } }
    $feito = ''
    $dono = $Logon[1]
    if ($dom -and $dono.IndexOf('\') -lt 0 -and $dono.IndexOf('@') -lt 0) { $dono = "$dom\$dono" }
    $perfil = Get-MDBehaviorProfile
    if ((Get-MDRuleStage -Id 53 -Policy $Policy) -ne 'Desligado') {
        # A foto diz de contas desta máquina (ou do domínio, no controlador). Conta de fora com o mesmo nome não serve.
        $ult = ''
        if ((Test-MDDomainController) -or $dom -eq $env:COMPUTERNAME) { $ult = [string](Get-MDLastLogonPhoto $Estado).Contas[$u] }
        if ($ult) {
            if ($perfil.Contas.ContainsKey($u) -and [string]$perfil.Contas[$u].Ultimo -gt $ult) { $ult = [string]$perfil.Contas[$u].Ultimo }
            $d = [datetime]::ParseExact($ult, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            $dias = [int]($Quando.Date - $d).TotalDays
            if ($dias -ge $script:MDContaParadaDias) {
                $feito = Invoke-MDRuleHit -Regra 53 -Policy $Policy -Estado $Estado -Texto "a conta $u, parada há $dias dias, voltou a entrar" -Detalhe "Último uso antes deste: $($d.ToString('dd/MM/yyyy')). Se for de quem saiu da empresa, desabilite a conta e troque a senha." -Origem $Ip -Usuario $dono -Chave $u -Silencio 1440
            }
        }
    }
    if ((Get-MDRuleStage -Id 52 -Policy $Policy) -ne 'Desligado') {
        $m = @(Test-MDLogonHabit -Conta $u -Ip $Ip -Quando $Quando -Perfil $perfil -Locais $Estado.Locais)
        if ($m.Count -gt 0 -and $u -notmatch '^(svc|srv|sql|service|servico)[-_.]' -and -not (Get-MDServiceAccount).ContainsKey($u)) {
            foreach ($x in $m) {
                $f = Invoke-MDRuleHit -Regra 52 -Policy $Policy -Estado $Estado -Texto $x.Texto -Detalhe $x.Detalhe -Origem $Ip -Usuario $dono -Chave "$u|$($x.Tipo)" -Silencio 1440
                if ($f) { $feito = $f }
            }
        }
    }
    return $feito
}

function Get-MDLastLogonPhoto([hashtable]$Estado) {
    # Último login de cada conta parada, como estava na última foto. O Windows apaga essa informação no próprio login, por isso a foto vem antes.
    if ($null -ne $Estado.FotoContas) { return $Estado.FotoContas }
    $f = @{ Dia = ''; Contas = @{} }
    $arq = Join-Path (Get-MDRegistroFolder) 'contas-ultimo.json'
    if (Test-Path -LiteralPath $arq) {
        try {
            $j = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
            $f.Dia = [string]$j.Dia
            foreach ($c in @($j.Contas)) { if ($c -and [string]$c.Ultimo -match '^\d{4}-\d\d-\d\d$') { $f.Contas[[string]$c.Conta] = [string]$c.Ultimo } }
        } catch { Write-MDLog "Regra 53: foto das contas ilegível, tirando outra: $($_.Exception.Message)" }
    }
    $Estado.FotoContas = $f
    return $f
}

function Read-MDLastLogon {
    # { conta = último login }. No controlador, o domínio inteiro (o Windows atualiza esse campo com até 14 dias de atraso).
    $h = @{}
    if (Test-MDDomainController) {
        $b = New-Object DirectoryServices.DirectorySearcher('(&(objectCategory=person)(objectClass=user)(lastLogonTimestamp=*))')
        $b.PageSize = 500; $b.ClientTimeout = [TimeSpan]::FromSeconds(60)
        foreach ($p in 'sAMAccountName', 'lastLogonTimestamp') { [void]$b.PropertiesToLoad.Add($p) }
        $res = $b.FindAll()
        try { foreach ($r in $res) { $h[([string]$r.Properties['samaccountname'][0]).ToLower()] = [datetime]::FromFileTime([long]$r.Properties['lastlogontimestamp'][0]) } } finally { $res.Dispose(); $b.Dispose() }
        return $h
    }
    $m = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
    [void]$m.Children.SchemaFilter.Add('user')
    foreach ($u in $m.Children) {
        # Conta que nunca entrou não tem data.
        try { $q = $u.Properties['LastLogin'].Value; if ($q) { $h[([string]$u.Name.Value).ToLower()] = [datetime]$q } } catch { }
    }
    return $h
}

function Update-MDLastLogonPhoto([hashtable]$Estado) {
    $f = Get-MDLastLogonPhoto $Estado
    $hoje = (Get-Date).ToString('yyyy-MM-dd')
    if ($f.Dia -eq $hoje) { return }
    $f.Dia = $hoje   # se falhar, tenta de novo amanhã com a foto velha
    $corte = (Get-Date).AddDays(-60)
    $nova = @{}
    foreach ($p in (Read-MDLastLogon).GetEnumerator()) { if ($p.Value -lt $corte -and $p.Value.Year -gt 1970) { $nova[$p.Key] = $p.Value.ToString('yyyy-MM-dd') } }
    $f.Contas = $nova
    $l = @($nova.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ Conta = $_; Ultimo = $nova[$_] } })
    $arq = Join-Path (Get-MDRegistroFolder) 'contas-ultimo.json'
    [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject ([pscustomobject]@{ Dia = $hoje; Contas = $l }) -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
    Move-MDFileInto "$arq.novo" $arq
}

# --- 54 e 55: eventos do controlador de domínio --------------------------------

function Get-MDDomainControllerName([switch]$DeNovo) {
    # Contas de máquina dos controladores (grupos 516 e 521). $null = não deu para ler agora.
    $idade = ((Get-Date) - $script:MDControladoresEm).TotalMinutes
    if ($null -ne $script:MDControladores -and $idade -lt 60 -and -not ($DeNovo -and $idade -ge 1)) { return $script:MDControladores }
    try {
        $h = @{ "$env:COMPUTERNAME$".ToLower() = $true }
        $b = New-Object DirectoryServices.DirectorySearcher('(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))')
        $b.PageSize = 500; $b.ClientTimeout = [TimeSpan]::FromSeconds(20)
        [void]$b.PropertiesToLoad.Add('sAMAccountName')
        $res = $b.FindAll()
        try { foreach ($r in $res) { $h[([string]$r.Properties['samaccountname'][0]).ToLower()] = $true } } finally { $res.Dispose(); $b.Dispose() }
        $script:MDControladores = $h; $script:MDControladoresEm = Get-Date
    } catch { Write-MDLog "Regra 55: lista de controladores não foi lida: $($_.Exception.Message)" }
    return $script:MDControladores
}

function Invoke-MDDomainEvent {
    # Eventos 4769 (tíquete de serviço, regra 54) e 4662 (cópia do diretório, regra 55).
    param([string]$Fonte, [string]$XmlTexto, [object]$Policy, [hashtable]$Estado, [object]$Sentinela)
    $d = Read-MDEventData $XmlTexto
    if ($Fonte -like 'Tíquete*') {
        $serv = ([string]$d['ServiceName']).ToLower()
        if ([string]$d['TicketEncryptionType'] -notin '0x17', '0x18' -or [string]$d['Status'] -notin '0x0', '0x00000000' -or -not $serv -or $serv.EndsWith('$') -or $serv -like 'krbtgt*') { return '' }
        $conta = ConvertTo-MDAccountKey ([string]$d['TargetUserName'])
        if (-not $conta) { return '' }
        $agora = Get-Date; $corte = $agora.AddMinutes(-10)
        $l = @(@($Estado.Tickets[$conta]) | Where-Object { $_ -and $_.Quando -gt $corte -and $_.Servico -ne $serv }) + @{ Servico = $serv; Quando = $agora }
        $Estado.Tickets[$conta] = $l
        if ($l.Count -lt 5) { return '' }
        $Estado.Tickets.Remove($conta)
        $ip = ConvertTo-MDCleanIp ([string]$d['IpAddress'])
        if (-not $ip -or @($Estado.Locais) -contains $ip) { $ip = '' }
        $quais = (@($l | ForEach-Object { $_.Servico }) | Select-Object -First 8) -join ', '
        return (Invoke-MDRuleHit -Regra 54 -Policy $Policy -Estado $Estado -Texto "a conta $conta pediu tíquetes fracos (RC4) de $($l.Count) contas de serviço em menos de 10 minutos" `
                -Detalhe "Serviços: $quais. É o jeito de levar as senhas dessas contas para quebrar fora daqui. Se não foi varredura da sua equipe, troque a senha delas por uma longa." -Origem $ip -Usuario ([string]$d['TargetUserName']) -Chave $conta -Silencio 360 -Alvo "conta|$conta")
    }
    $prop = ([string]$d['Properties']).ToLower()
    $senhas = $prop -match '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c'
    if (-not $senhas -and $prop -notmatch '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2') { return '' }
    $nome = [string]$d['SubjectUserName']; $sid = [string]$d['SubjectUserSid']
    if (-not $nome -or $sid -eq 'S-1-5-18') { return '' }
    if ($nome.EndsWith('$')) {
        $dc = Get-MDDomainControllerName
        if ($dc -and -not $dc.ContainsKey($nome.ToLower())) { $dc = Get-MDDomainControllerName -DeNovo }
        # Sem a lista não dá para saber se é um controlador: não acusa.
        if (-not $dc -or $dc.ContainsKey($nome.ToLower())) { return '' }
    }
    $orig = Find-MDLogonOrigin -Sentinela $Sentinela -LogonId ([string]$d['SubjectLogonId']) -Estado $Estado
    $quem = "$($d['SubjectDomainName'])\$nome"
    if ($nome -match '^(?i)(MSOL_|AAD_|ADSyncMSA)') {
        return (Invoke-MDRuleHit -Regra 55 -Policy $Policy -Estado $Estado -Texto "a conta $nome copia as senhas do domínio" -Detalhe 'O nome é o do Microsoft Entra Connect, que faz isso para sincronizar com a nuvem. Se vocês usam essa sincronização, é normal e este aviso não se repete. Se não usam, é ataque.' -Gravidade 'Alerta' -Origem $orig -Usuario $quem -Chave "entra|$($nome.ToLower())" -Silencio 525600)
    }
    if (-not $senhas) {
        # Só a permissão de ler mudanças, sem as senhas: SharePoint e ferramentas de inventário fazem isso.
        return (Invoke-MDRuleHit -Regra 55 -Policy $Policy -Estado $Estado -Texto "a conta $nome pediu as mudanças do domínio como se fosse um controlador" -Detalhe 'Este pedido não inclui senhas. SharePoint e inventário podem fazer isso; confira se a conta é de uma ferramenta de vocês.' -Gravidade 'Alerta' -Origem $orig -Usuario $quem -Chave "mudancas|$($nome.ToLower())" -Silencio 10080)
    }
    return (Invoke-MDRuleHit -Regra 55 -Policy $Policy -Estado $Estado -Texto "a conta $nome pediu a cópia das senhas do domínio (DCSync)" -Detalhe 'Só controladores fazem isso. Desabilite a conta, troque a senha dos administradores e troque duas vezes a senha da conta krbtgt.' -Origem $orig -Usuario $quem -Chave "$($nome.ToLower())|$orig" -Silencio 60)
}

# --- 56: políticas de grupo ------------------------------------------------------

function Get-MDSysvolPolicy {
    # Políticas do SYSVOL: { guid = @{ Versao; Data } }, com a data do arquivo mais novo. $null = pasta indisponível.
    param([string]$Raiz = '')
    if (-not $Raiz) { $Raiz = [string](Get-MDRegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SysVol').Valor }
    if (-not $Raiz -or -not [IO.Directory]::Exists($Raiz)) { return $null }
    $h = @{}
    foreach ($dom in [IO.Directory]::GetDirectories($Raiz)) {
        $pol = Join-Path $dom 'Policies'
        if (-not [IO.Directory]::Exists($pol)) { continue }
        foreach ($g in [IO.Directory]::GetDirectories($pol)) {
            $id = [IO.Path]::GetFileName($g).ToUpper()
            if ($id -notmatch '^\{[0-9A-F-]{36}\}$') { continue }
            $h[$id] = $null   # existe, mesmo que não dê para ler agora
            try {
                $ini = Join-Path $g 'gpt.ini'
                if (-not [IO.File]::Exists($ini)) { $ini = Join-Path $g 'GPT.INI' }
                if ([IO.File]::ReadAllText($ini) -notmatch '(?im)^\s*Version\s*=\s*(\d+)') { continue }
                $ver = [long]$Matches[1]
                $data = [long]0
                foreach ($f in [IO.Directory]::GetFiles($g, '*', [IO.SearchOption]::AllDirectories)) { $q = [IO.File]::GetLastWriteTimeUtc($f).Ticks; if ($q -gt $data) { $data = $q } }
                $h[$id] = @{ Versao = $ver; Data = $data }
            } catch { }
        }
    }
    if ($h.Count -eq 0) { return $null }
    return $h
}

function Get-MDGpoName([string]$Id) {
    try {
        $dn = [string]([ADSI]'LDAP://RootDSE').Properties['defaultNamingContext'].Value
        $n = [string]([ADSI]"LDAP://CN=$Id,CN=Policies,CN=System,$dn").Properties['displayName'].Value
        if ($n) { return $n }
    } catch { }
    return $Id
}

function Get-MDGpoAuthor([string]$Id) {
    # Quem mexeu, se a auditoria de mudanças do diretório (5136) estiver ligada.
    try {
        $x = "*[System[(EventID=5136) and TimeCreated[timediff(@SystemTime) <= 1800000]]] and *[EventData[Data[@Name='ObjectClass']='groupPolicyContainer']]"
        foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $x -MaxEvents 50 -ErrorAction Stop)) {
            $d = Read-MDEventData $e.ToXml()
            if (([string]$d['ObjectDN']).ToUpper().Contains($Id)) { return "$($d['SubjectDomainName'])\$($d['SubjectUserName'])" }
        }
    } catch { }
    return ''
}

function Get-MDOwnGpo {
    # Última política gravada pela Implantação em rede: só esta versão, desta política, não é novidade.
    $arq = Join-Path (Get-MDDataPath) 'gpo-propria.json'
    if (-not [IO.File]::Exists($arq)) { return $null }
    try { return ([IO.File]::ReadAllText($arq) | ConvertFrom-Json) } catch { return $null }
}

function Invoke-MDGpoMinute {
    param([object]$Policy, [hashtable]$Estado)
    if ((Get-Date) -lt $Estado.ProxGpo -or -not (Test-MDDomainController) -or (Get-MDRuleStage -Id 56 -Policy $Policy) -eq 'Desligado') { return }
    $Estado.ProxGpo = (Get-Date).AddMinutes(5)
    $minha = Get-MDOwnGpo
    if ($minha -and [bool]$minha.Gravando -and ([datetime]::UtcNow.Ticks - [long]$minha.Em) -lt 10 * [TimeSpan]::TicksPerMinute) { $Estado.ProxGpo = (Get-Date).AddMinutes(1); return }
    $tem = Get-MDSysvolPolicy
    if ($null -eq $tem) { return }
    $lida = Read-MDBase 'gpo'
    $base = @{}
    if ($lida) { foreach ($k in $lida.Keys) { $p = $k.Split('|'); if ($p.Length -eq 3) { $base[$p[0]] = @{ Versao = [long]$p[1]; Data = [long]$p[2] } } } }
    $mudou = ($null -eq $lida)
    foreach ($id in @($tem.Keys)) {
        $n = $tem[$id]
        if ($null -eq $n) { continue }
        $v = $base[$id]
        if ($v -and $v.Versao -eq $n.Versao -and $v.Data -eq $n.Data) { $Estado.GpoEspera.Remove($id); continue }
        # Arquivo novo com a mesma versão: o editor grava os arquivos antes da versão, então espera mais uma conferência.
        if ($v -and $v.Versao -eq $n.Versao -and -not $Estado.GpoEspera.ContainsKey($id)) { $Estado.GpoEspera[$id] = $true; continue }
        $Estado.GpoEspera.Remove($id)
        $base[$id] = $n; $mudou = $true
        if ($null -eq $lida) { continue }
        if ($minha -and ([string]$minha.Id).Trim('{}') -eq $id.Trim('{}') -and [long]$minha.Versao -eq $n.Versao -and $n.Data -le [long]$minha.Em + 2 * [TimeSpan]::TicksPerMinute) { Write-MDLog "Regra 56: política da Implantação em rede gravada (versão $($n.Versao))."; continue }
        $nome = Get-MDGpoName $id
        $oque = 'foi alterada'
        $det = ''
        if (-not $v) { $oque = 'foi criada' }
        elseif ($v.Versao -eq $n.Versao) { $det = 'Os arquivos mudaram sem a versão mudar, o que o editor de políticas não faz. ' }
        elseif (($v.Versao -band 0xFFFF) -ne ($n.Versao -band 0xFFFF)) { $det = 'Mudou a parte que vale para os computadores. ' }
        else { $det = 'Mudou a parte que vale para os usuários. ' }
        $quem = Get-MDGpoAuthor $id
        if (-not $quem) { $det += 'O Windows não registrou quem fez. ' }
        [void](Invoke-MDRuleHit -Regra 56 -Policy $Policy -Estado $Estado -Texto "a política de grupo '$nome' $oque" -Detalhe "${det}Se ninguém da equipe fez isso, confira a política agora: ela vale para as máquinas do domínio. Pasta: $id." -Usuario $quem -Chave $id -Silencio 30)
    }
    foreach ($id in @($base.Keys)) {
        if ($tem.ContainsKey($id)) { continue }
        $base.Remove($id); $mudou = $true
        if ($minha -and ([string]$minha.Id).Trim('{}') -eq $id.Trim('{}') -and [long]$minha.Versao -eq -1) { continue }
        [void](Invoke-MDRuleHit -Regra 56 -Policy $Policy -Estado $Estado -Texto "uma política de grupo foi apagada ($id)" -Detalhe 'Se ninguém da equipe apagou, confira o que ela protegia.' -Chave "$id|fim" -Silencio 30)
    }
    if ($mudou) { $s = @{}; foreach ($id in $base.Keys) { $s["$id|$($base[$id].Versao)|$($base[$id].Data)"] = $true }; Save-MDBase 'gpo' $s }
}

function Invoke-MDAccountMinute {
    # Conferência de cada minuto das regras 53, 54 e 56. Uma falha não atrapalha as outras.
    param([object]$Policy, [hashtable]$Estado)
    try { if ((Get-MDRuleStage -Id 53 -Policy $Policy) -ne 'Desligado') { Update-MDLastLogonPhoto $Estado } } catch { Write-MDLog "Regra 53: $($_.Exception.Message)" }
    try { Invoke-MDGpoMinute -Policy $Policy -Estado $Estado } catch { Write-MDLog "Regra 56: $($_.Exception.Message)" }
    $corte = (Get-Date).AddMinutes(-10)
    foreach ($k in @($Estado.Tickets.Keys)) { if (@($Estado.Tickets[$k] | Where-Object { $_.Quando -gt $corte }).Count -eq 0) { $Estado.Tickets.Remove($k) } }
}

# --- 57 e 58: programas e internet -------------------------------------------------

function Get-MDPathShape([string]$Caminho) {
    # Caminho sem os números: a pasta de muitos programas leva a versão no nome.
    return ([regex]::Replace($Caminho.ToLower(), '\d+([._-]\d+)*', '#'))
}

function Test-MDInstalledPath([string]$Caminho) {
    # Pasta onde só administrador grava: Arquivos de Programas ou Windows.
    if (Test-MDUserWritablePath $Caminho) { return $false }
    return ($Caminho -match '(?i)^[a-z]:\\program files( \(x86\))?\\' -or (Test-MDSystemPath $Caminho))
}

function Invoke-MDNewInternet {
    # Regra 57: primeira vez que este programa usa a internet nesta máquina. Também anota no aprendizado.
    param([string]$Caminho, [string]$Destino = '', [object]$Policy, [hashtable]$Estado)
    if ($Caminho -notmatch '^[A-Za-z]:\\') { return '' }
    $s = Get-MDBehaviorProfile
    $k = $Caminho.ToLower()
    if ($s.Programas.ContainsKey($k) -and $s.Programas[$k].Internet) { return '' }
    # Outra versão do mesmo programa, já conhecida.
    $forma = Get-MDPathShape $k
    $irmao = $false
    if ($forma -ne $k) { foreach ($p in $s.Programas.Keys) { if ($p -ne $k -and $s.Programas[$p].Internet -and (Get-MDPathShape $p) -eq $forma) { $irmao = $true; break } } }
    Add-MDBehaviorSample -Tipo Internet -Caminho $Caminho
    if ((Get-MDRuleStage -Id 57 -Policy $Policy) -eq 'Desligado' -or -not (Test-MDProfileReady $s -Rede) -or (Test-MDOwnProgram $Caminho) -or (Test-MDOwnFile $Caminho)) { return '' }
    if ($Destino -and (Test-MDAllowlisted -IpAddress $Destino.Split(':')[0] -Allowlist $Policy.Allowlist)) { return '' }
    $ass = Get-MDFileSignature $Caminho
    if ($irmao -and $ass -eq 'Valida') { return '' }
    $gravavel = (Test-MDUserWritablePath $Caminho) -or $Caminho -match $script:MDPastaEstranha
    $so = (-not $gravavel) -and ($ass -eq 'Valida' -or ($ass -eq 'Duvidosa' -and (Test-MDInstalledPath $Caminho)))
    $porque = 'O programa não tem assinatura válida.'
    if ($ass -eq 'Valida') { $porque = 'É assinado, mas fica em pasta onde qualquer usuário grava.' }
    if ($so) { $porque = 'Assinado e instalado em pasta protegida.' }
    $para = ''
    if ($Destino) { $para = " Falou com $Destino." }
    $nome = $Caminho.Split('\')[-1]
    return (Invoke-MDRuleHit -Regra 57 -Policy $Policy -Estado $Estado -Texto "o programa $nome usou a internet pela primeira vez nesta máquina" -Detalhe "$porque$para Programa: $Caminho." -Chave $k -Silencio 1440 -SoRegistro:$so)
}

function Invoke-MDRegularCall {
    # Regra 58: achado { batida, pid, programa, ip:porta, quantas, segundos, variação %, minutos }.
    param([string[]]$Achado, [object]$Policy, [hashtable]$Estado)
    if ((Get-MDRuleStage -Id 58 -Policy $Policy) -eq 'Desligado') { return '' }
    $id = [int]$Achado[1]; $cam = [string]$Achado[2]; $dest = [string]$Achado[3]
    $ip = $dest.Split(':')[0]; $porta = $dest.Split(':')[-1]
    $nome = $cam.Split('\')[-1]
    $base = ($nome -replace '(?i)\.exe$', '').ToLower()
    if ($script:MDPortasEmail -contains $porta -or (Test-MDAllowlisted -IpAddress $ip -Allowlist $Policy.Allowlist)) { return '' }
    if ((Test-MDOwnProgram $cam) -or (Test-MDOwnFile $cam) -or $cam -match $script:MDAgenteCaminho) { return '' }
    $det = "Programa: $cam."
    if ($id -gt 4) { $det = "Programa: $cam (PID $id)." }
    if ($script:MDInterpretadorRede -contains $base) {
        # O PowerShell e parecidos são assinados pela Microsoft, mas quem manda é o script.
        $b = Get-MDProcessBrief $id
        if ($b.Linha -match '(?i)MaisDetect' -or $b.PaiCaminho -match $script:MDAgenteCaminho) { return '' }
        if ($b.Linha) { $det = "Comando: $(Get-MDShortLine $b.Linha)" }
    } elseif ($cam -match '^[A-Za-z]:\\' -and (Get-MDFileSignature $cam) -eq 'Valida' -and ((Test-MDInstalledPath $cam) -or $base -match $script:MDNavegadores)) { return '' }
    $cada = "$($Achado[5]) segundos"
    if ([int]$Achado[5] -ge 120) { $cada = "$([int][Math]::Round([int]$Achado[5] / 60)) minutos" }
    return (Invoke-MDRuleHit -Regra 58 -Policy $Policy -Estado $Estado -Texto "o programa $nome chama o mesmo endereço ($dest) a cada $cada" -Detalhe "Foram $($Achado[4]) chamadas em $($Achado[7]) minutos, quase sem variar. Vírus que recebe ordens de fora faz assim, mas monitoramento e sincronização também. $det" `
            -Chave "$($cam.ToLower())|$dest" -Silencio 1440 -Alvo "batida|$($cam.ToLower())|$(Get-MDFileIdentity $cam)|$dest")
}

# ---------------------------------------------------------------------------
# 24) O ambiente do cliente: Winthor e Oracle (59 a 62), compartilhamentos e impressoras (63 a 65), usuários, coletores e rede (66 a 69)
# Nada aqui liga auditoria, muda permissão nem entra no banco: só lê o que o Windows e o Oracle já registram.
# ---------------------------------------------------------------------------

$script:MDShareLinha = '(?i)(\bnet1?(\.exe)?["'']?\s+share\s+\S+=|new-smbshare|grant-smbshareaccess|win32_share|netsh\s+.*\bshare\b)'
$script:MDOracleFerramenta = '^(sqlplusw?|sqlcl|sqlldr|exp|expdp|imp|impdp|rman)$'
$script:MDOracleFiltro = '1017|28000|SYSDBA|SYSOPER|\bSYS(TEM)?\b'
$script:MDWinthorNome = '(?i)winthor|^pcsis|totvs|pc sistemas'
$script:MDWinthorExt = @('.exe', '.dll', '.bpl', '.ocx', '.com', '.bat', '.cmd')
$script:MDOraclePai = @('oracle', 'extjob', 'extjobo', 'jssu', 'tnslsnr')
# Conta que, pelo nome, é de serviço ou de coletor.
$script:MDContaMaquina = '^(svc|srv|sql|service|servico|servicos|coletor|coletores|coleta|rf|wms|bkp|backup|integracao|robo|scanner)([-_.\d]|$)'

# Memória do que já foi visto, com a data em que começou. Itens ficam em registros\base-<nome>.json.
function Get-MDSeenDays([hashtable]$Base) {
    # Há quantos dias esta memória existe.
    foreach ($k in $Base.Keys) { if ($k -match '^#inicio\|(\d{4}-\d\d-\d\d)$') { return [int]((Get-Date).Date - [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)).TotalDays } }
    return 0
}

function New-MDSeen { return @{ "#inicio|$((Get-Date).ToString('yyyy-MM-dd'))" = $true } }

function Test-MDFirstSeen {
    # 'conhecido', 'aprendendo' (novo, mas a memória ainda tem menos de -Dias) ou 'novo'. Guarda o item.
    param([string]$Nome, [string]$Item, [int]$Dias = 3)
    $b = Read-MDBase $Nome
    if ($null -eq $b) { $b = New-MDSeen }
    if ($b.ContainsKey($Item)) { return 'conhecido' }
    $r = 'novo'
    if ((Get-MDSeenDays $b) -lt $Dias) { $r = 'aprendendo' }
    if ($b.Count -lt 20000) { $b[$Item] = $true; Save-MDBase $Nome $b }
    return $r
}

function Test-MDHourHabit {
    <#
        Isto costuma acontecer nesta hora? Aprende sozinho a hora do backup: 'normal' se já aconteceu em 2 outros dias, na mesma hora ou na vizinha.
        'aprendendo' nos 3 primeiros dias; depois, 'fora'. Guarda a ocorrência de agora.
    #>
    param([string]$Nome, [string]$Item, [datetime]$Quando = (Get-Date))
    $b = Read-MDBase $Nome
    if ($null -eq $b) { $b = New-MDSeen }
    $hoje = $Quando.ToString('yyyy-MM-dd'); $corte = $Quando.AddDays(-60).ToString('yyyy-MM-dd')
    $item = $Item.ToLower(); $dias = @{}
    foreach ($k in @($b.Keys)) {
        $p = $k.Split('|')
        if ($k.StartsWith('#') -or $p.Length -lt 3) { continue }
        $d = $p[$p.Length - 2]
        if ($d -lt $corte) { $b.Remove($k); continue }
        if ($d -eq $hoje -or $k.Substring(0, $k.Length - $d.Length - $p[-1].Length - 2) -ne $item) { continue }
        $dif = [Math]::Abs([int]$p[-1] - $Quando.Hour)
        if ($dif -le 1 -or $dif -eq 23) { $dias[$d] = $true }
    }
    $r = 'fora'
    if ($dias.Count -ge 2) { $r = 'normal' } elseif ((Get-MDSeenDays $b) -lt 3) { $r = 'aprendendo' }
    $novo = "$item|$hoje|$($Quando.Hour)"
    if (-not $b.ContainsKey($novo)) { $b[$novo] = $true; Save-MDBase $Nome $b }
    return $r
}

# ---- 59: programas do Winthor

function Get-MDWinthorConfig([object]$Policy) {
    # Pastas e horário de atualização informados na tela Regras. De e Ate em horas (-1 = não informado).
    $o = [pscustomobject]@{ Pastas = @(); De = -1; Ate = -1; Achadas = @() }
    if (-not $Policy) { $Policy = Import-MDPolicy }
    $w = $null
    if ($Policy.Regras.PSObject.Properties['Winthor']) { $w = $Policy.Regras.Winthor }
    if ($w) {
        if ($w.PSObject.Properties['Pastas']) { $o.Pastas = @($w.Pastas | Where-Object { $_ }) }
        if ($w.PSObject.Properties['De'] -and $null -ne $w.De) { $o.De = [int]$w.De }
        if ($w.PSObject.Properties['Ate'] -and $null -ne $w.Ate) { $o.Ate = [int]$w.Ate }
    }
    $o.Achadas = @(Find-MDWinthorFolder)
    return $o
}

function Set-MDWinthorConfig {
    <#
    .SYNOPSIS
        Pasta do Winthor (vazio = achar sozinho) e horário em que ele é atualizado, para a regra 59.
    #>
    [CmdletBinding()]
    param([string[]]$Pastas = @(), [int]$De = -1, [int]$Ate = -1, [string]$Usuario)
    $l = @($Pastas | ForEach-Object { ([string]$_).Trim().TrimEnd('\') } | Where-Object { $_ } | Select-Object -Unique)
    if ($l.Count -gt 5) { throw 'Informe no máximo 5 pastas.' }
    foreach ($p in $l) {
        if ($p -notmatch '^[A-Za-z]:\\[^\\]') { throw "Pasta inválida: '$p'. Use o caminho neste servidor, como D:\Winthor. Pasta de outra máquina é vigiada pelo Mais Detect de lá." }
        if ($p -match '(?i)^[a-z]:\\(windows|users|program files( \(x86\))?|programdata)$') { throw "A pasta '$p' é grande demais. Informe só a do Winthor." }
        if (-not [IO.Directory]::Exists($p)) { throw "A pasta '$p' não existe nesta máquina." }
    }
    if (($De -lt 0) -ne ($Ate -lt 0)) { throw 'Informe as duas horas da atualização, ou nenhuma.' }
    if ($De -gt 23 -or $Ate -gt 24 -or ($De -ge 0 -and $De -eq $Ate)) { throw 'Horário inválido. Use de 0 a 23, por exemplo das 20 às 23.' }
    if ($De -lt 0) { $De = -1; $Ate = -1 }
    $pol = Import-MDPolicy
    $w = [pscustomobject]@{ Pastas = $l; De = $De; Ate = $Ate }
    $pol.Regras | Add-Member -NotePropertyName Winthor -NotePropertyValue $w -Force
    Save-MDPolicyObject -Policy $pol | Out-Null
    $t = 'achada sozinha'
    if ($l.Count -gt 0) { $t = $l -join ', ' }
    $h = 'não informado'
    if ($De -ge 0) { $h = "das $De às $Ate h" }
    Write-MDRegistro -Tipo 'Configuração' -Regra 59 -Gravidade 'Info' -Acao 'Configuração' -Usuario $Usuario -Mensagem "Regra 59: pasta do Winthor: $t; horário de atualização: $h."
    $script:MDWinthorAchada = $null
}

function Test-MDUpdateWindow([int]$De, [int]$Ate, [datetime]$Quando) {
    # Está no horário de atualização informado? Aceita virar a noite (22 às 2).
    if ($De -lt 0 -or $Ate -lt 0) { return $false }
    if ($De -lt $Ate) { return ($Quando.Hour -ge $De -and $Quando.Hour -lt $Ate) }
    return ($Quando.Hour -ge $De -or $Quando.Hour -lt $Ate)
}

$script:MDWinthorAchada = $null
function Find-MDWinthorFolder {
    # Pastas com nome do Winthor na raiz e no segundo nível dos discos fixos, e os compartilhamentos com esse nome. Vale por 1 hora.
    if ($null -ne $script:MDWinthorAchada -and ((Get-Date) - $script:MDWinthorAchada.Em).TotalMinutes -lt 60) { return $script:MDWinthorAchada.Lista }
    $l = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($s in @(Get-MDShare)) { if ($s.Tipo -eq 0 -and ($s.Nome -match $script:MDWinthorNome -or ($s.Caminho.Split('\')[-1]) -match $script:MDWinthorNome)) { $l.Add($s.Caminho.TrimEnd('\')) } }
        foreach ($d in [IO.DriveInfo]::GetDrives()) {
            if ([string]$d.DriveType -ne 'Fixed' -or -not $d.IsReady) { continue }
            foreach ($a in [IO.Directory]::GetDirectories($d.RootDirectory.FullName)) {
                $n = [IO.Path]::GetFileName($a)
                if ($n -match '^(?i:windows|users|\$recycle\.bin|system volume information|recovery|perflogs)$') { continue }
                if ($n -match $script:MDWinthorNome) { $l.Add($a); continue }
                try { foreach ($b in [IO.Directory]::GetDirectories($a)) { if ([IO.Path]::GetFileName($b) -match $script:MDWinthorNome) { $l.Add($b) } } } catch { }
            }
        }
    } catch { }
    # Pasta dentro de outra já achada não entra de novo; pasta raiz de disco fica de fora.
    $r = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($l | Sort-Object Length -Unique | Sort-Object Length)) {
        if ($p.Length -lt 4 -or -not [IO.Directory]::Exists($p)) { continue }
        $dentro = $false
        foreach ($q in $r) { if (($p + '\').StartsWith($q + '\', [StringComparison]::OrdinalIgnoreCase)) { $dentro = $true; break } }
        if (-not $dentro) { $r.Add($p) }
    }
    $script:MDWinthorAchada = @{ Lista = [string[]]$r.ToArray(); Em = (Get-Date) }
    return $script:MDWinthorAchada.Lista
}

function Compare-MDProgramList {
    # Lista nova "caminho|tamanho|data" contra a guardada (caminho -> "tamanho|data"). Devolve o que é novo ou mudou.
    param([string[]]$Lista, [hashtable]$Antes)
    $m = New-Object System.Collections.Generic.List[object]
    $agora = @{}
    foreach ($x in $Lista) {
        $p = $x.Split('|')
        if ($p.Length -ne 3) { continue }
        $agora[$p[0]] = "$($p[1])|$($p[2])"
        if (-not $Antes.ContainsKey($p[0])) { $m.Add(@{ Caminho = $p[0]; Novo = $true }) }
        elseif ($Antes[$p[0]] -ne $agora[$p[0]]) { $m.Add(@{ Caminho = $p[0]; Novo = $false }) }
    }
    return @{ Mudou = $m.ToArray(); Agora = $agora }
}

function Invoke-MDWinthorCheck {
    # A cada 5 minutos, lista os programas da pasta fora deste laço e, na conferência seguinte, compara com o que havia.
    param([object]$Policy, [hashtable]$Estado)
    if (-not $script:MDNativoOk) { return }
    $w = $Estado.Winthor
    if ($null -eq $w) { $w = @{ Tarefa = $null; Raizes = ''; Pendente = @{}; Desde = $null; Base = $null; BaseDe = '' }; $Estado.Winthor = $w }
    if ($null -eq $w.Tarefa) {
        if ((Get-Date) -lt $Estado.ProxWinthor) { return }
        $Estado.ProxWinthor = (Get-Date).AddMinutes(5)
        $c = Get-MDWinthorConfig $Policy
        $raizes = @($c.Pastas); if ($raizes.Count -eq 0) { $raizes = @($c.Achadas) }
        $raizes = @($raizes | Where-Object { [IO.Directory]::Exists($_) })
        if ($raizes.Count -eq 0) { return }
        $w.Raizes = ($raizes | Sort-Object) -join ';'
        $w.Tarefa = [MaisDetect.ListaProgramas]::Ler([string[]]$raizes, [string[]]$script:MDWinthorExt, 20000)
        return
    }
    if (-not $w.Tarefa.IsCompleted) { return }
    $t = $w.Tarefa; $w.Tarefa = $null
    if ($t.IsFaulted) { Write-MDLog "Regra 59: não li a pasta do Winthor: $($t.Exception.InnerException.Message)"; return }
    Step-MDWinthorList -Lista ([string[]]$t.Result) -Policy $Policy -Estado $Estado
}

function Step-MDWinthorList {
    param([string[]]$Lista, [object]$Policy, [hashtable]$Estado)
    if (@($Lista).Count -eq 0) { return }   # disco fora do ar não é tudo apagado
    $w = $Estado.Winthor
    if ($null -eq $w.Base) {
        $b = Read-MDBase 'winthor'
        if ($null -ne $b) { $w.Base = @{}; foreach ($k in $b.Keys) { if ($k.StartsWith('#raiz|')) { $w.BaseDe = $k.Substring(6) } else { $i = $k.IndexOf('|'); if ($i -gt 0) { $w.Base[$k.Substring(0, $i)] = $k.Substring($i + 1) } } } }
    }
    $primeira = ($null -eq $w.Base -or $w.BaseDe -ne $w.Raizes)
    $antes = $w.Base; if ($null -eq $antes) { $antes = @{} }
    $c = Compare-MDProgramList -Lista $Lista -Antes $antes
    if ($primeira -or $c.Mudou.Count -gt 0 -or $c.Agora.Count -ne $antes.Count) {
        $g = @{ "#raiz|$($w.Raizes)" = $true }
        foreach ($k in $c.Agora.Keys) { $g["$k|$($c.Agora[$k])"] = $true }
        Save-MDBase 'winthor' $g
        $w.Base = $c.Agora; $w.BaseDe = $w.Raizes
    }
    if ($primeira) { Write-MDRegistro -Tipo 'Regra' -Regra 59 -Gravidade 'Info' -Acao 'Só registrou' -Mensagem "Pasta do Winthor vigiada: $($w.Raizes -replace ';', ', ') ($($c.Agora.Count) programas)."; return }
    foreach ($m in $c.Mudou) {
        $q = ''
        if ($Estado.Compart) { $q = [string]$Estado.Compart.Quem($m.Caminho) }
        $w.Pendente[$m.Caminho] = @{ Novo = $m.Novo; Quem = $q }
        if ($null -eq $w.Desde) { $w.Desde = Get-Date }
    }
    if ($w.Pendente.Count -eq 0) { return }
    # Cópia em andamento: espera assentar, para sair um aviso só.
    if ($w.Pendente.Count -gt 3 -and $c.Mudou.Count -gt 0 -and ((Get-Date) - $w.Desde).TotalMinutes -lt 20) { return }
    $quando = $w.Desde; $pend = $w.Pendente
    $w.Pendente = @{}; $w.Desde = $null
    [void](Send-MDWinthorChange -Pendente $pend -Quando $quando -Policy $Policy -Estado $Estado)
}

function Send-MDWinthorChange {
    param([hashtable]$Pendente, [datetime]$Quando, [object]$Policy, [hashtable]$Estado)
    $cfg = Get-MDWinthorConfig $Policy
    $nomes = @($Pendente.Keys | Sort-Object)
    $sem = @(); $quem = @()
    foreach ($n in @($nomes | Select-Object -First 20)) { if ($n -match '(?i)\.(exe|dll|bpl|ocx)$' -and (Get-MDFileSignature $n) -ne 'Valida') { $sem += [IO.Path]::GetFileName($n) } }
    foreach ($n in $nomes) { if ($Pendente[$n].Quem) { $quem += $Pendente[$n].Quem } }
    $quem = @($quem | Select-Object -Unique)
    $novos = @($nomes | Where-Object { $Pendente[$_].Novo }).Count
    $txt = "programa trocado na pasta do Winthor: $($nomes[0])"
    if ($nomes.Count -eq 1 -and $novos -eq 1) { $txt = "programa novo na pasta do Winthor: $($nomes[0])" }
    elseif ($nomes.Count -gt 1) { $txt = "$($nomes.Count) programas trocados ou novos na pasta do Winthor"; if ($novos -eq 1) { $txt += ' (1 novo)' } elseif ($novos -gt 1) { $txt += " ($novos novos)" } }
    $det = ''
    if ($nomes.Count -gt 1) { $det = 'Entre eles: ' + (@($nomes | Select-Object -First 5 | ForEach-Object { [IO.Path]::GetFileName($_) }) -join ', ') + '. ' }
    if ($sem.Count -gt 0) { $det += "Sem assinatura digital: $(@($sem | Select-Object -First 5) -join ', '). " }
    if ($quem.Count -gt 0) { $det += "Pela rede, quem mexeu neles por último: $(@($quem | Select-Object -First 3) -join ', '). " }
    $dentro = Test-MDUpdateWindow -De $cfg.De -Ate $cfg.Ate -Quando $Quando
    if ($dentro) { $det += 'Foi dentro do horário de atualização.' }
    elseif ($cfg.De -lt 0) { $det += 'Se foi uma atualização, informe o horário dela na tela Regras e este aviso só sai fora dele.' }
    else { $det += "Foi fora do horário de atualização (das $($cfg.De) às $($cfg.Ate) h). Confira com quem cuida do Winthor." }
    $u = ''
    if ($quem.Count -eq 1) { $u = $quem[0] }
    return (Invoke-MDRuleHit -Regra 59 -Policy $Policy -Estado $Estado -Texto $txt -Detalhe $det -Usuario $u -Chave "$($nomes[0])|$($Quando.Ticks)" -Silencio 5 -SoRegistro:$dentro)
}

# ---- 60 a 62: Oracle

$script:MDOracleLocal = $null
$script:MDListenerTeste = $null   # arquivo no lugar do log do listener, para teste sem Oracle
function Get-MDOracleSid {
    # Bancos Oracle desta máquina, pelo nome do serviço (OracleServiceORCL).
    if ($null -ne $script:MDOracleLocal -and ((Get-Date) - $script:MDOracleLocal.Em).TotalMinutes -lt 60) { return $script:MDOracleLocal.Lista }
    $l = @()
    try { $l = @(Get-Service -Name 'OracleService*' -ErrorAction Stop | ForEach-Object { ([string]$_.Name).Substring(13) } | Where-Object { $_ -match '^[\w$#]{1,30}$' }) } catch { }
    $script:MDOracleLocal = @{ Lista = [string[]]$l; Em = (Get-Date) }
    return $script:MDOracleLocal.Lista
}

function Get-MDListenerLog {
    # Arquivos em que o listener do Oracle anota cada conexão.
    $bases = @{}; $r = @{}
    foreach ($raiz in 'HKLM:\SOFTWARE\ORACLE', 'HKLM:\SOFTWARE\WOW6432Node\ORACLE') {
        if (-not (Test-Path -LiteralPath $raiz)) { continue }
        foreach ($k in @(Get-ChildItem -LiteralPath $raiz -ErrorAction SilentlyContinue)) {
            foreach ($n in 'ORACLE_BASE', 'ORACLE_HOME') { $v = [string]$k.GetValue($n); if ($v) { $bases[$v.TrimEnd('\')] = $true } }
        }
    }
    foreach ($b in $bases.Keys) {
        foreach ($m in "$b\diag\tnslsnr\*\*\trace\*.log", "$b\log\diag\tnslsnr\*\*\trace\*.log", "$b\network\log\*.log") {
            foreach ($f in @(Get-ChildItem -Path $m -ErrorAction SilentlyContinue)) { if ($f.Name -notmatch '(?i)sqlnet' -and ((Get-Date) - $f.LastWriteTime).TotalDays -lt 15) { $r[$f.FullName] = $true } }
        }
    }
    return @($r.Keys)
}

$script:MDListenerRx = New-Object regex('^.*?\(CONNECT_DATA=(?<c>.*)\*\s*\(ADDRESS=\(PROTOCOL=tcps?\)\(HOST=(?<ip>[^)]+)\)\(PORT=\d+\)\)\s*\*\s*establish\s*\*[^\r\n]*?\*\s*(?<r>\d+)\s*$', 'IgnoreCase, Multiline, Compiled')
function ConvertFrom-MDListenerText([string]$Texto) {
    # Cada conexão anotada: máquina, programa e usuário do Windows de lá.
    $l = New-Object System.Collections.Generic.List[object]
    foreach ($m in $script:MDListenerRx.Matches($Texto)) {
        $c = $m.Groups['c'].Value; $p = ''; $u = ''; $h = ''
        if ($c -match '(?i)\(PROGRAM=([^)]*)\)') { $p = ($Matches[1] -replace '/', '\').Split('\')[-1] }
        if ($c -match '(?i)\(USER=([^)]*)\)') { $u = $Matches[1] }
        if ($c -match '(?i)\(HOST=([^)]*)\)') { $h = $Matches[1].Split('\')[-1] }
        $l.Add([pscustomobject]@{ Ip = $m.Groups['ip'].Value; Programa = $p; Usuario = $u; Maquina = $h; Codigo = [int]$m.Groups['r'].Value })
    }
    return $l.ToArray()
}

function Read-MDFileTail {
    # Texto novo de um arquivo desde a última leitura (até -Maximo bytes). Arquivo que encolheu começa de novo.
    param([string]$Arquivo, [hashtable]$Posicoes, [int]$Maximo = 4MB)
    $fs = New-Object IO.FileStream($Arquivo, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $tam = $fs.Length
        $de = [long]0
        if ($Posicoes.ContainsKey($Arquivo) -and $Posicoes[$Arquivo] -le $tam) { $de = [long]$Posicoes[$Arquivo] }
        if ($tam - $de -gt $Maximo) { $de = $tam - $Maximo }
        $n = [int]($tam - $de)
        if ($n -le 0) { $Posicoes[$Arquivo] = $tam; return '' }
        [void]$fs.Seek($de, [IO.SeekOrigin]::Begin)
        $b = New-Object byte[] $n; $lido = 0
        while ($lido -lt $n) { $x = $fs.Read($b, $lido, $n - $lido); if ($x -le 0) { break }; $lido += $x }
        # Linha ainda sendo escrita fica para a próxima.
        $fimL = [Array]::LastIndexOf($b, [byte]10, [Math]::Max(0, $lido - 1))
        if ($fimL -lt 0) { return '' }
        $Posicoes[$Arquivo] = $de + $fimL + 1
        return [Text.Encoding]::Default.GetString($b, 0, $fimL + 1)
    } finally { $fs.Dispose() }
}

function New-MDOracleState { return @{ Falhas = @{}; Conexoes = @{}; Posicoes = @{}; Arquivos = @(); ProxArquivos = [datetime]::MinValue } }

function Get-MDOracleClient {
    <#
        Esta máquina já usava o banco? 'conhecida' se apareceu num dia anterior ou no histórico; 'nova' se a primeira vez foi hoje.
        'aprendendo' enquanto a memória tem menos de 3 dias: aí nada é bloqueado.
    #>
    param([string]$Ip)
    $b = Read-MDBase 'oracle-maquinas'
    if ($null -eq $b -or (Get-MDSeenDays $b) -lt 3) { return 'aprendendo' }
    $hoje = (Get-Date).ToString('yyyy-MM-dd')
    foreach ($k in $b.Keys) { if ($k.StartsWith("$Ip|")) { if ($k.Substring($Ip.Length + 1) -lt $hoje) { return 'conhecida' }; return 'nova' } }
    return 'nova'
}

function Add-MDOracleClient([string[]]$Ips, [switch]$Historico) {
    $b = Read-MDBase 'oracle-maquinas'
    if ($null -eq $b) { $b = New-MDSeen }
    $dia = (Get-Date).ToString('yyyy-MM-dd'); if ($Historico) { $dia = '2000-01-01' }
    $ja = @{}; foreach ($k in $b.Keys) { $ja[$k.Split('|')[0]] = $true }
    $mudou = $false
    foreach ($i in $Ips) { if ($i -and -not $ja.ContainsKey($i) -and $b.Count -lt 20000) { $b["$i|$dia"] = $true; $ja[$i] = $true; $mudou = $true } }
    if ($mudou) { Save-MDBase 'oracle-maquinas' $b }
}

function Invoke-MDOracleAttack {
    # Máquina martelando o banco. Só bloqueia a que nunca usou o banco antes de hoje; as conhecidas (e as essenciais), só avisa.
    param([string]$Ip, [string]$Motivo, [bool]$Certeza, [object]$Policy, [hashtable]$Estado, [string]$Tipo)
    $q = Get-MDOracleClient $Ip
    if ($q -eq 'nova' -and $Certeza) { return (Invoke-MDInternalBlock -Decisao @{ Ip = $Ip; Regra = 60; Bloquear = $true; Chave = "$Tipo|$Ip"; Motivo = "$Motivo, e ela nunca tinha usado este banco" } -Policy $Policy -Estado $Estado) }
    $det = 'Ela já usava o banco, então não é bloqueada: pode ser senha antiga gravada numa rotina. Confira nela.'
    if ($q -eq 'aprendendo') { $det = 'Ainda estou conhecendo as máquinas que usam este banco (3 dias), então nada é bloqueado.' }
    elseif ($q -eq 'nova') { $det = 'Ela nunca tinha usado este banco. Se é uma estação ou um servidor novo, não precisa fazer nada.' }
    return (Invoke-MDRuleHit -Regra 60 -Policy $Policy -Estado $Estado -Texto "a máquina $Ip $Motivo" -Detalhe $det -Gravidade 'Alerta' -Chave "$Tipo|$Ip" -Silencio 1440)
}

function Read-MDOracleField([string]$Texto, [string]$Campo) {
    # Os campos vêm como  STATUS:[4] '1017'  ou  RETURNCODE:[4] "1017"  ou  CLIENT USER: joao , conforme a versão.
    $m = [regex]::Match($Texto, '(?i)(?:^|[\s;,])' + $Campo + '\s*:?\s*(?:\[\d+\])?\s*(?:"([^"]*)"|''([^'']*)''|([^\s"'';,]+))')
    if (-not $m.Success) { return '' }
    return ($m.Groups[1].Value + $m.Groups[2].Value + $m.Groups[3].Value).Trim()
}

function ConvertFrom-MDOracleEvent([string]$XmlTexto) {
    $x = [xml]$XmlTexto
    $t = $x.Event.InnerText
    try { $d = @($x.Event.EventData.Data | ForEach-Object { if ($_ -is [string]) { $_ } else { $_.InnerText } }); if ($d.Count -gt 0) { $t = $d -join ' ' } } catch { }
    $cod = -1
    foreach ($c in 'RETURNCODE', 'STATUS') { $v = Read-MDOracleField $t $c; if ($v -match '^\d+$') { $cod = [int]$v; break } }
    $conta = Read-MDOracleField $t 'DATABASE USER'
    if (-not $conta -or $conta -eq '/') { $c2 = Read-MDOracleField $t 'USERID'; if ($c2) { $conta = $c2 } }
    $ip = ''
    if ($t -match '(?i)\(HOST=([0-9A-Fa-f.:]+)\)') { $ip = [string](ConvertTo-MDCleanIp $Matches[1]) }
    $maq = ''
    foreach ($c in 'USERHOST', 'CLIENT HOST', 'CLIENT TERMINAL', 'TERMINAL') { $v = Read-MDOracleField $t $c; if ($v) { $maq = $v.Split('\')[-1]; break } }
    return [pscustomobject]@{ Codigo = $cod; Conta = $conta.Trim('"', "'").ToUpper(); Privilegio = (Read-MDOracleField $t 'PRIVILEGE').ToUpper(); Ip = $ip; Maquina = $maq; Acao = (Read-MDOracleField $t 'ACTION').ToUpper() }
}

function Invoke-MDOracleEvent {
    # Evento 34 do Oracle em Windows: senha errada (1017), conta travada (28000) e entrada como SYS ou SYSTEM.
    param([string]$XmlTexto, [object]$Policy, [hashtable]$Estado, [datetime]$Quando = (Get-Date))
    $e = ConvertFrom-MDOracleEvent $XmlTexto
    if (-not $Estado.Oracle) { $Estado.Oracle = New-MDOracleState }
    $local = (-not $e.Ip -or @($Estado.Locais) -contains $e.Ip -or $e.Ip -match '^(127\.|::1$)')
    if ($local -and (-not $e.Maquina -or $e.Maquina -eq $env:COMPUTERNAME)) { return '' }
    $de = $e.Ip; if ($local) { $de = $e.Maquina }
    if ($e.Codigo -in 1017, 28000) {
        $f = $Estado.Oracle.Falhas
        if ($f.Count -gt 5000) { $f.Clear() }
        if (-not $f.ContainsKey($de)) { $f[$de] = New-Object System.Collections.Generic.List[object] }
        $l = $f[$de]
        $l.Add(@{ Quando = $Quando; Conta = $e.Conta })
        while ($l.Count -gt 0 -and ($Quando - $l[0].Quando).TotalMinutes -gt 10) { $l.RemoveAt(0) }
        if ($l.Count -lt 10) { return '' }
        $contas = @($l | ForEach-Object { $_.Conta } | Where-Object { $_ } | Select-Object -Unique)
        $m = "errou a senha do Oracle $($l.Count) vezes em 10 minutos"
        if ($contas.Count -gt 0) { $m += " (contas: $(@($contas | Select-Object -First 5) -join ', '))" }
        return (Invoke-MDOracleAttack -Ip $de -Motivo $m -Certeza (-not $local) -Policy $Policy -Estado $Estado -Tipo 'senha')
    }
    if ($e.Codigo -gt 0) { return '' }
    if ($e.Conta -notin 'SYS', 'SYSTEM' -and $e.Privilegio -notin 'SYSDBA', 'SYSOPER') { return '' }
    $conta = $e.Conta; if (-not $conta -or $conta -eq '/') { $conta = 'SYS' }
    $q = Test-MDFirstSeen -Nome 'oracle-adm' -Item "$de|$conta" -Dias 3
    if ($q -eq 'conhecido') { return '' }
    $n = $de; if ($e.Maquina -and $e.Maquina -ne $de) { $n = "$de ($($e.Maquina))" }
    return (Invoke-MDRuleHit -Regra 60 -Policy $Policy -Estado $Estado -Texto "a conta $conta do Oracle entrou pela primeira vez a partir da máquina $n" -Detalhe 'É a conta que manda em todo o banco. Se não foi a sua equipe nem a consultoria, troque a senha dela.' -Chave "adm|$de|$conta" -Silencio 1440 -SoRegistro:($q -eq 'aprendendo'))
}

function Step-MDListener {
    # Lê o que o listener anotou desde a última vez.
    param([object]$Policy, [hashtable]$Estado)
    if (@(Get-MDOracleSid).Count -eq 0 -and -not $script:MDListenerTeste) { return }
    if (-not $Estado.Oracle) { $Estado.Oracle = New-MDOracleState }
    $o = $Estado.Oracle
    if ((Get-Date) -ge $o.ProxArquivos) { $o.ProxArquivos = (Get-Date).AddMinutes(30); $o.Arquivos = @(Get-MDListenerLog); if ($script:MDListenerTeste) { $o.Arquivos = @($script:MDListenerTeste) } }
    foreach ($a in $o.Arquivos) {
        try {
            $historico = -not $o.Posicoes.ContainsKey($a)
            $txt = Read-MDFileTail -Arquivo $a -Posicoes $o.Posicoes -Maximo 8MB
            if (-not $txt) { continue }
            [void](Invoke-MDListenerLine -Conexoes @(ConvertFrom-MDListenerText $txt) -Policy $Policy -Estado $Estado -Historico:$historico)
        } catch { Write-MDLog "Regra 60: não li o log do listener ($a): $($_.Exception.Message)" }
    }
}

function Invoke-MDListenerLine {
    param([object[]]$Conexoes, [object]$Policy, [hashtable]$Estado, [switch]$Historico, [datetime]$Quando = (Get-Date))
    if (-not $Estado.Oracle) { $Estado.Oracle = New-MDOracleState }
    $por = @{}
    foreach ($c in $Conexoes) {
        $ip = [string](ConvertTo-MDCleanIp $c.Ip)
        if (-not $ip -or @($Estado.Locais) -contains $ip -or $ip -match '^(127\.|::1$)') { continue }
        if (-not $por.ContainsKey($ip)) { $por[$ip] = @{ N = 0; Estranhas = 0; Usuarios = @{}; Programas = @{} } }
        $x = $por[$ip]; $x.N++
        if ($c.Programa -notmatch '(?i)^pc[a-z]*\d|winthor|totvs|oracle@|jdbc|w3wp|tomcat') { $x.Estranhas++ }
        $x.Usuarios[[string]$c.Usuario] = $true; $x.Programas[[string]$c.Programa] = $true
        if (-not $Historico -and $c.Programa -match '^(?i)(exp|expdp)(\.exe)?$' -and (Get-MDRuleStage -Id 61 -Policy $Policy) -ne 'Desligado') { [void](Invoke-MDDumpFinding -Quem "$($c.Usuario)@$($c.Maquina)" -Programa ($c.Programa -replace '(?i)\.exe$', '').ToLower() -Origem $ip -Policy $Policy -Estado $Estado) }
    }
    if ($por.Count -eq 0) { return '' }
    $primeira = ($null -eq (Read-MDBase 'oracle-maquinas'))
    # O log antigo só vira "conhecida" na primeira vez; depois de reiniciar, o que já foi lido não conta de novo.
    Add-MDOracleClient -Ips @($por.Keys) -Historico:($Historico -and $primeira)
    if ($Historico -or (Get-MDRuleStage -Id 60 -Policy $Policy) -eq 'Desligado') { return '' }
    $feito = ''
    $h = $Estado.Oracle.Conexoes
    foreach ($ip in $por.Keys) {
        $antes = @(); if ($h.ContainsKey($ip)) { $antes = @($h[$ip] | Where-Object { ($Quando - $_.Quando).TotalMinutes -lt 5 }) }
        $h[$ip] = @($antes) + @(@{ Quando = $Quando; N = $por[$ip].N; Estranhas = $por[$ip].Estranhas; Usuarios = $por[$ip].Usuarios })
        $n = 0; $e = 0; $us = @{}
        foreach ($x in $h[$ip]) { $n += $x.N; $e += $x.Estranhas; foreach ($u in $x.Usuarios.Keys) { $us[$u] = $true } }
        if ($n -lt 30) { continue }
        $q = Get-MDOracleClient $ip
        # Servidor conhecido com muita gente abre centenas de conexões na hora de pico: só um volume absurdo interessa.
        if ($q -ne 'nova' -and $n -lt 1000) { continue }
        # Servidor de Terminal novo com o Winthor também abre muitas: certeza só com um usuário e programa que não é do sistema.
        $f = Invoke-MDOracleAttack -Ip $ip -Motivo "abriu $n conexões no Oracle em 5 minutos (programa: $(@($por[$ip].Programas.Keys | Select-Object -First 3) -join ', '))" -Certeza ($e -ge 100 -and $us.Count -le 1) -Policy $Policy -Estado $Estado -Tipo 'conexoes'
        if ($f) { $feito = $f }
    }
    foreach ($ip in @($h.Keys)) { if (@($h[$ip] | Where-Object { ($Quando - $_.Quando).TotalMinutes -lt 5 }).Count -eq 0) { $h.Remove($ip) } }
    return $feito
}

function Invoke-MDOracleBurst {
    # Programa desta máquina abrindo muitas conexões num Oracle da rede { oracle, pid, caminho, ip, quantas }. Vale também para o Oracle em Linux.
    param([string[]]$Achado, [object]$Policy, [hashtable]$Estado)
    if ((Get-MDRuleStage -Id 60 -Policy $Policy) -eq 'Desligado') { return '' }
    $cam = [string]$Achado[2]
    if ($cam -match $script:MDWinthorNome) { return '' }
    $q = Test-MDFirstSeen -Nome 'oracle-programas' -Item ("$cam|$($Achado[3])".ToLower()) -Dias 3
    if ($q -eq 'conhecido') { return '' }
    if (-not $cam) { $cam = "processo $($Achado[1])" }
    return (Invoke-MDRuleHit -Regra 60 -Policy $Policy -Estado $Estado -Texto "o programa $cam abriu $($Achado[4]) conexões no Oracle $($Achado[3]) em 5 minutos, pela primeira vez" -Detalhe 'Pode ser teste de senhas contra o banco. Um servidor de aplicação também trabalha assim: neste caso, não precisa fazer nada.' -Gravidade 'Alerta' -Chave "prog|$cam|$($Achado[3])" -Silencio 1440 -SoRegistro:($q -eq 'aprendendo'))
}

function Invoke-MDDumpFinding {
    # Regra 61: cópia do banco. Aprende a hora do backup e só avisa fora dela.
    param([string]$Quem, [string]$Programa, [string]$Origem = '', [string]$Detalhe = '', [object]$Policy, [hashtable]$Estado)
    $h = Test-MDHourHabit -Nome 'copia-banco' -Item "$Programa~$Quem"
    if ($h -eq 'normal') { return '' }
    $txt = "cópia do banco Oracle com o $Programa por $Quem, numa hora em que isso não costuma acontecer"
    if ($Programa -eq 'dmp') { $txt = "arquivo de cópia do banco aberto pela rede por $Quem, numa hora em que isso não costuma acontecer" }
    if ($h -eq 'aprendendo') { $txt = $txt -replace ', numa hora.*$', ''; $Detalhe += ' Ainda estou aprendendo a hora do backup (3 dias).' }
    else { $Detalhe += ' A cópia leva o banco inteiro: clientes, preços e financeiro. Se for o backup, depois de 2 dias no mesmo horário este aviso para.' }
    return (Invoke-MDRuleHit -Regra 61 -Policy $Policy -Estado $Estado -Texto $txt -Detalhe $Detalhe.Trim() -Origem $Origem -Chave "$Programa|$Quem" -Silencio 60 -SoRegistro:($h -eq 'aprendendo'))
}

function Test-MDServiceChild {
    # Regras 62 (Oracle abrindo prompt) e 65 (impressão abrindo programa). Mesma resposta de Test-MDCloudProcess.
    param([object]$Processo, [string]$Base, [string]$Pai, [string]$Linha)
    if ($Pai -ne 'spoolsv' -and $script:MDOraclePai -notcontains $Pai) { return $null }
    if ($Pai -eq 'spoolsv') {
        if ($script:MDFilhoServidor -contains $Base -and $Base -ne 'rundll32') { return (New-MDCloudHit @{ Regra = 65; Texto = "o serviço de impressão abriu o $($Processo.Nome), jeito comum da falha PrintNightmare"; Chave = "filho|$Base"; Silencio = 60; Gravidade = 'Critico' }) }
        if ([string]$Processo.Caminho -match $script:MDPastaEstranha) { return (New-MDCloudHit @{ Regra = 65; Texto = "o serviço de impressão abriu um programa de pasta estranha: $($Processo.Caminho)"; Chave = "filho|$Base"; Silencio = 1440; Gravidade = 'Critico' }) }
        return $null
    }
    if ($script:MDFilhoServidor -notcontains $Base) { return $null }
    $limpa = [regex]::Replace(($Linha -replace '["''^`]', ''), '\s+', ' ')
    $certo = ($limpa -match $script:MDReconLinha) -or ($limpa -match $script:MDEscondePs) -or ($limpa -match $script:MDBaixaPs -and $limpa -match '(?i)https?:')
    $ch = "$Pai|$Base|" + [regex]::Replace($limpa, '\d+', '#')
    if ($ch.Length -gt 200) { $ch = $ch.Substring(0, 200) }
    $g = 'Alerta'; if ($certo) { $g = 'Critico' }
    return (New-MDCloudHit @{ Regra = 62; Texto = "o Oracle ($Pai) abriu o $($Processo.Nome)"; Pausar = $certo; Chave = $ch; Silencio = 1440; Gravidade = $g })
}

# ---- 63 a 65: compartilhamentos e impressoras

function Get-MDShare {
    # Pastas compartilhadas, direto do registro (vale do Server 2012 em diante). Aberto = Todos ou anônimo podem gravar.
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares'
    if (-not (Test-Path -LiteralPath $k)) { return }
    $r = Get-Item -LiteralPath $k
    $seg = $null
    if (Test-Path -LiteralPath "$k\Security") { $seg = Get-Item -LiteralPath "$k\Security" }
    foreach ($n in $r.GetValueNames()) {
        $h = @{}
        foreach ($l in @($r.GetValue($n))) { $i = ([string]$l).IndexOf('='); if ($i -gt 0) { $h[([string]$l).Substring(0, $i)] = ([string]$l).Substring($i + 1) } }
        if ([string]$h['Type'] -ne '0' -or -not $h['Path']) { continue }   # impressora e IPC têm outro tipo
        $sd = $null
        if ($seg) { $sd = $seg.GetValue($n) }
        [pscustomobject]@{ Nome = $n; Caminho = [string]$h['Path']; Tipo = 0; Aberto = (Test-MDShareOpen $sd) }
    }
}

function Test-MDShareOpen([byte[]]$Descritor) {
    # Todos (S-1-1-0) ou anônimo (S-1-5-7) com gravação, na permissão do compartilhamento.
    if ($null -eq $Descritor -or $Descritor.Length -lt 20) { return $false }
    try {
        $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Descritor, 0)
        if ($null -eq $sd.DiscretionaryAcl) { return $true }
        foreach ($a in $sd.DiscretionaryAcl) {
            if ([string]$a.AceType -eq 'AccessAllowed' -and [string]$a.SecurityIdentifier -in 'S-1-1-0', 'S-1-5-7' -and ($a.AccessMask -band 0x50000002) -ne 0) { return $true }
        }
    } catch { }
    return $false
}

function Invoke-MDShareMinute {
    # Regra 64: pasta compartilhada nova, em outro lugar, ou que passou a aceitar gravação de todos.
    param([object]$Policy, [hashtable]$Estado, [object[]]$Lista = @(Get-MDShare))
    $l = @($Lista | Where-Object { $_ -and $_.Nome -notin 'SYSVOL', 'NETLOGON', 'print$', 'prnproc$' })
    $agora = @{}
    foreach ($s in $l) { $agora["$($s.Nome)|$($s.Caminho)|$([int][bool]$s.Aberto)".ToLower()] = $true }
    $b = Read-MDBase 'compartilhamentos'
    if ($null -eq $b) {
        Save-MDBase 'compartilhamentos' $agora
        $ab = @($l | Where-Object { $_.Aberto } | ForEach-Object { "$($_.Nome) ($($_.Caminho))" })
        if ($ab.Count -gt 0) { Write-MDRegistro -Tipo 'Regra' -Regra 64 -Gravidade 'Info' -Acao 'Só registrou' -Mensagem "Compartilhamentos que já aceitavam gravação de qualquer pessoa: $(@($ab | Select-Object -First 20) -join '; '). Vale conferir se precisam ser assim." }
        return
    }
    $quem = ''; $det = ''
    $c = $Estado.ShareCmd
    if ($c -and ((Get-Date) - $c.Quando).TotalMinutes -lt 10) { $quem = $c.Usuario; $det = "Comando: $(Get-MDShortLine $c.Linha)" }
    foreach ($s in $l) {
        $k = "$($s.Nome)|$($s.Caminho)".ToLower()
        if ($b.ContainsKey("$k|$([int][bool]$s.Aberto)")) { continue }
        $existia = $b.ContainsKey("$k|0") -or $b.ContainsKey("$k|1")
        if ($existia -and -not $s.Aberto) { continue }   # ficou mais fechado
        $t = "compartilhamento novo: $($s.Nome) ($($s.Caminho))"
        if ($existia) { $t = "o compartilhamento $($s.Nome) ($($s.Caminho)) passou a aceitar gravação de qualquer pessoa" }
        elseif ($s.Aberto) { $t += ', e qualquer pessoa pode gravar nele' }
        $d = $det
        if ($s.Aberto) { $d = "Programa que criptografa arquivos se espalha por pastas assim: deixe só os grupos que precisam. $d".Trim() }
        [void](Invoke-MDRuleHit -Regra 64 -Policy $Policy -Estado $Estado -Texto $t -Detalhe $d -Usuario $quem -Chave "$k|$($s.Aberto)" -Silencio 60)
    }
    if ((@($b.Keys | Sort-Object) -join ';') -ne (@($agora.Keys | Sort-Object) -join ';')) {
        Save-MDBase 'compartilhamentos' $agora
        if ($Estado.Compart) { $Estado.Compart.Definir([string[]]@($l | ForEach-Object { $_.Nome }), [string[]]@($l | ForEach-Object { $_.Caminho })) }
    }
}

function Get-MDPrinterDriver {
    $r = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments'
    if (-not (Test-Path -LiteralPath $r)) { return }
    foreach ($a in @(Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
        foreach ($v in @(Get-ChildItem -LiteralPath "$($a.PSPath)\Drivers" -ErrorAction SilentlyContinue)) {
            foreach ($d in @(Get-ChildItem -LiteralPath $v.PSPath -ErrorAction SilentlyContinue)) { [pscustomobject]@{ Nome = $d.PSChildName; Fabricante = [string]$d.GetValue('Provider') + ' ' + [string]$d.GetValue('Manufacturer'); Arquivo = [string]$d.GetValue('Driver') } }
        }
    }
}

function Invoke-MDPrinterMinute {
    # Regra 65: driver de impressora que não existia.
    param([object]$Policy, [hashtable]$Estado, [object[]]$Lista = @(Get-MDPrinterDriver))
    $l = @($Lista | Where-Object { $_ })
    $b = Read-MDBase 'drivers-impressora'
    if ($null -eq $b) { $b = @{}; foreach ($d in $l) { $b[$d.Nome.ToLower()] = $true }; Save-MDBase 'drivers-impressora' $b; return }
    $novos = @($l | Where-Object { -not $b.ContainsKey($_.Nome.ToLower()) })
    if ($novos.Count -eq 0) { return }
    foreach ($d in $novos) { $b[$d.Nome.ToLower()] = $true }
    Save-MDBase 'drivers-impressora' $b
    $ms = @($novos | Where-Object { $_.Fabricante -notmatch '(?i)microsoft' }).Count -eq 0
    $nomes = @($novos | ForEach-Object { $_.Nome } | Select-Object -Unique)
    $t = "driver de impressora novo: $(@($nomes | Select-Object -First 5) -join ', ')"
    if ($nomes.Count -gt 1) { $t = "drivers de impressora novos: $(@($nomes | Select-Object -First 5) -join ', ')" }
    [void](Invoke-MDRuleHit -Regra 65 -Policy $Policy -Estado $Estado -Texto $t -Detalhe 'Se ninguém instalou impressora agora, confira: driver falso é um jeito de tomar o servidor.' -Chave ($nomes -join ';') -Silencio 60 -SoRegistro:$ms)
}

function Invoke-MDShareFinding {
    # Achados da vigia de pastas compartilhadas (regras 61 e 63).
    param([string[]]$Achado, [object]$Policy, [hashtable]$Estado)
    $u = [string]$Achado[1]
    if ($Achado[0] -eq 'dump') {
        if ((Get-MDRuleStage -Id 61 -Policy $Policy) -eq 'Desligado') { return '' }
        return (Invoke-MDDumpFinding -Quem $u -Programa 'dmp' -Origem (Get-MDShareClient $u).Ip -Detalhe "Arquivo: $($Achado[2])." -Policy $Policy -Estado $Estado)
    }
    if ((Get-MDRuleStage -Id 63 -Policy $Policy) -eq 'Desligado') { return '' }
    $n = $Achado[2]; $pasta = $Achado[3]; $o = @{ Ip = ''; Texto = '' }
    if ($Achado[0] -eq 'leu') {
        $txt = "o usuário $u abriu $n arquivos da pasta compartilhada $pasta em 2 minutos"; $item = "leu~$u~$pasta"
        $det = 'Pode ser cópia em massa.'
        $o = Get-MDShareClient $u
    } else {
        $txt = "$n arquivos foram apagados ou movidos da pasta compartilhada $pasta em 2 minutos"; $item = "apagou~$pasta"
        $det = 'Não vi ninguém da rede nessa pasta na hora: pode ter sido um programa desta própria máquina.'
        $q = @($u.Split(';') | Where-Object { $_ })
        $certo = $Achado.Length -gt 5 -and $Achado[5] -eq '1'
        if ($q.Count -gt 0 -and -not $certo) { $det = "Quem estava usando essa pasta pela rede na hora, sem certeza de que foi: $($q -join ', ')."; $u = '' }
        elseif ($q.Count -eq 1) { $det = "Quem estava mexendo neles pela rede: $($q[0])."; $o = Get-MDShareClient $q[0] }
        elseif ($q.Count -gt 1) { $det = "Quem estava mexendo ali pela rede: $($q -join ', ')."; $u = '' }
    }
    $h = Test-MDHourHabit -Nome 'arquivos-massa' -Item $item
    if ($h -eq 'normal') { return '' }
    $det += " Exemplo: $($Achado[4]).$($o.Texto)"
    if ($h -eq 'aprendendo') { $det += ' Ainda estou aprendendo o que é costume aqui (3 dias).' } else { $det += ' Se for rotina, depois de 2 dias no mesmo horário este aviso para.' }
    return (Invoke-MDRuleHit -Regra 63 -Policy $Policy -Estado $Estado -Texto $txt -Detalhe $det -Origem $o.Ip -Usuario $u -Chave $item -Silencio 60 -SoRegistro:($h -eq 'aprendendo'))
}

function Get-MDShareClient([string]$Usuario) {
    # De qual máquina este usuário está com pastas abertas. Só diz o IP quando é uma só.
    $o = @{ Ip = ''; Texto = '' }
    if (-not $Usuario -or -not $script:MDNativoOk) { return $o }
    $l = @()
    try { $l = @([MaisDetect.VigiaCompart]::Maquinas($Usuario)) } catch { return $o }
    if ($l.Count -eq 1) { $o.Ip = [string](ConvertTo-MDCleanIp $l[0]) }
    if ($l.Count -gt 0 -and -not $o.Ip) { $o.Texto = " Máquinas em que ele está conectado: $(@($l | Select-Object -First 5) -join ', ')." }
    return $o
}

# ---- 66: programa de pendrive ou da pasta temporária

function Get-MDRunPlace([string]$Caminho) {
    # '' = lugar normal. A pasta Downloads fica de fora, por decisão do cliente.
    if ($Caminho -match '(?i)(^|\\)tsclient\\') { return 'tsclient' }
    if ($Caminho -match '(?i)\\appdata\\local\\temp\\') { return 'temp' }
    if ($Caminho -match '^([A-Za-z]):\\' -and $Matches[1] -ne ([string]$env:SystemDrive).TrimEnd(':')) {
        try { if ([string](New-Object IO.DriveInfo($Matches[1])).DriveType -eq 'Removable') { return 'pendrive' } } catch { }
    }
    return ''
}

$script:MDAssinVista = @{}
function Get-MDQuickSignature([string]$Caminho) {
    # Assinatura lembrada por arquivo. Arquivo grande vindo do computador do usuário não é lido: a conexão dele travaria a conferência.
    try {
        $f = New-Object IO.FileInfo($Caminho)
        if (-not $f.Exists -or $f.Length -gt 300MB -or ($Caminho -match '(?i)tsclient' -and $f.Length -gt 20MB)) { return 'Duvidosa' }
        $k = "$Caminho|$($f.Length)|$($f.LastWriteTimeUtc.Ticks)".ToLower()
    } catch { return 'Duvidosa' }
    if (-not $script:MDAssinVista.ContainsKey($k)) {
        if ($script:MDAssinVista.Count -gt 2000) { $script:MDAssinVista.Clear() }
        $script:MDAssinVista[$k] = Get-MDFileSignature $Caminho
    }
    return $script:MDAssinVista[$k]
}

$script:MDAbriuDireto = '^(explorer|chrome|msedge|firefox|opera|brave|iexplore|winrar|7zfm|7zg|winzip\d*|peazip|bandizip|outlook|olk|thunderbird|teams|ms-teams|whatsapp|telegram)$'
function Get-MDTransientHit {
    <#
        Regra 66. Só pausa com certeza: programa sem assinatura, de pendrive ou do disco de quem acessa, ou aberto pela própria pessoa na pasta
        temporária (clicado no navegador, no e-mail ou dentro de um zip). Instalador, rotina do Winthor e programa assinado nunca são pausados.
    #>
    param([object]$Processo)
    $cam = [string]$Processo.Caminho
    $lugar = Get-MDRunPlace $cam
    if (-not $lugar) { return $null }
    $pai = ''
    if ($Processo.Pai) { $pai = [IO.Path]::GetFileNameWithoutExtension(([string]$Processo.Pai).Split('\')[-1]).ToLower() }
    $de = @{ pendrive = 'de um pendrive'; tsclient = 'do disco do computador de quem está acessando'; temp = 'da pasta temporária do usuário' }[$lugar]
    $txt = "programa rodando ${de}: $cam"
    $nome = [regex]::Replace(([string]$Processo.Nome).ToLower(), '\d+', '#')
    $h = @{ Regra = 66; Texto = $txt; Chave = "$lugar|$nome|$pai|$($Processo.Usuario)"; Silencio = 1440 }
    $ass = Get-MDQuickSignature $cam
    if ($ass -eq 'Valida') { $h.SoRegistro = $true; $h.Texto = "programa assinado rodando ${de}: $cam"; return (New-MDCloudHit $h) }
    $casa = ($cam -match $script:MDWinthorNome) -or ($pai -match '^pc[a-z]*\d|winthor|totvs') -or ((Get-MDExeInfo $cam).Empresa -match $script:MDWinthorNome)
    # Pastas que os instaladores comuns criam para eles mesmos.
    $instalador = $lugar -eq 'temp' -and $pai -notmatch $script:MDAbriuDireto -and $cam -match '(?i)\\temp\\(\d+\\)?(is-\w+\.tmp|ns\w+\.tmp|\{[0-9a-f-]{36}\}|_is\w+|ixp\d+\.tmp|wix\w*|\.net\w*)\\'
    if ($instalador) { $h.SoRegistro = $true; $h.Texto = "instalador rodando ${de}: $cam"; return (New-MDCloudHit $h) }
    $h.Pausar = ($ass -eq 'Invalida' -and -not $casa -and ($lugar -ne 'temp' -or $pai -match $script:MDAbriuDireto))
    if ($h.Pausar) { $h.Silencio = 10 }
    return (New-MDCloudHit $h)
}

function Invoke-MDEnvironmentProcess {
    # Processo novo que não bateu em nenhuma outra regra: 66 (lugar), 60 (SYS pela linha de comando) e 61 (exp/expdp).
    param([object]$Processo, [object]$Policy, [hashtable]$Estado, [object]$Sentinela)
    $base = ([string]$Processo.Nome -replace '(?i)\.exe$', '').ToLower()
    if ($base -match $script:MDOracleFerramenta -and [string]$Processo.Linha) {
        $feito = ''
        if ($base -in 'exp', 'expdp' -and $Processo.Linha -match '(?i)/|@|\w=' -and $Processo.Linha -notmatch '(?i)help\s*=\s*y' -and (Get-MDRuleStage -Id 61 -Policy $Policy) -ne 'Desligado') {
            $feito = Invoke-MDDumpFinding -Quem ([string]$Processo.Usuario) -Programa $base -Origem (Find-MDLogonOrigin -Sentinela $Sentinela -LogonId $Processo.LogonId -Estado $Estado) -Detalhe "Comando: $(Get-MDShortLine $Processo.Linha)" -Policy $Policy -Estado $Estado
        }
        if ((Get-MDRuleStage -Id 60 -Policy $Policy) -ne 'Desligado' -and $Processo.Linha -match '(?i)((^|[\s"''=])(sys|system)(/|@|\s+as\s)|\bas\s+sys(dba|oper)\b)') {
            $q = Test-MDFirstSeen -Nome 'oracle-adm' -Item ("daqui|$($Processo.Usuario)".ToLower()) -Dias 3
            if ($q -ne 'conhecido') {
                $f = Invoke-MDRuleHit -Regra 60 -Policy $Policy -Estado $Estado -Texto "o usuário $($Processo.Usuario) entrou no Oracle como SYS ou SYSTEM pela primeira vez, com o $base" -Detalhe "Comando: $(Get-MDShortLine $Processo.Linha)" -Origem (Find-MDLogonOrigin -Sentinela $Sentinela -LogonId $Processo.LogonId -Estado $Estado) -Gravidade 'Alerta' -Chave "adm|$($Processo.Usuario)" -Silencio 1440 -SoRegistro:($q -eq 'aprendendo')
                if ($f) { $feito = $f }
            }
        }
        if ($feito) { return $feito }
    }
    if ((Get-MDRuleStage -Id 66 -Policy $Policy) -eq 'Desligado') { return '' }
    $h = Get-MDTransientHit $Processo
    if (-not $h) { return '' }
    $usu = [string]$Processo.Usuario
    if ($Processo.UsuarioAlvo) { $usu = [string]$Processo.UsuarioAlvo }
    $nPid = 0
    if ($h.Pausar) { $nPid = [int]$Processo.Pid }
    $det = ''
    if ($Processo.Pai) { $det = "Aberto por: $($Processo.Pai)." }
    return (Invoke-MDRuleHit -Regra 66 -Policy $Policy -Estado $Estado -Texto $h.Texto -Detalhe $det -Origem (Find-MDLogonOrigin -Sentinela $Sentinela -LogonId $Processo.LogonId -Estado $Estado) -Usuario $usu -ProcessId $nPid -Chave $h.Chave -Silencio $h.Silencio -SoRegistro:$h.SoRegistro -Alvo (Get-MDHitTarget $Processo))
}

# ---- 67 a 69: máquinas, coletores e protocolos antigos

$script:MDVizinhos = @{ Em = [datetime]::MinValue; Mapa = @{} }
function Get-MDNeighborMac([string]$Ip) {
    # Placa de rede do vizinho. Vazio para quem está atrás de roteador.
    if (-not $script:MDNativoOk) { return '' }
    if (((Get-Date) - $script:MDVizinhos.Em).TotalSeconds -gt 300 -or (-not $script:MDVizinhos.Mapa.ContainsKey($Ip) -and ((Get-Date) - $script:MDVizinhos.Em).TotalSeconds -gt 20)) {
        $m = @{}
        try { foreach ($v in [MaisDetect.Vizinhos]::Ler()) { $m[$v[0]] = $v[1] } } catch { }
        $script:MDVizinhos = @{ Em = (Get-Date); Mapa = $m }
    }
    return [string]$script:MDVizinhos.Mapa[$Ip]
}

function Get-MDMachineBase([hashtable]$Estado) {
    if ($null -eq $Estado.Maquinas) {
        $b = Read-MDBase 'maquinas'
        $mudou = $false
        if ($null -eq $b) { $b = New-MDSeen; $mudou = $true }
        $Estado.Maquinas = @{ Base = $b; Mudou = $mudou; Hora = @() }
    }
    return $Estado.Maquinas
}

function Invoke-MDEnvironmentLogon {
    # Entrada com senha certa { ip, usuário, tipo, ticks, domínio, máquina, repetida, NTLMv1 }: regras 67, 68 e 69.
    param([string[]]$Logon, [object]$Policy, [hashtable]$Estado, [string]$Mac = $null)
    if ($Logon.Length -lt 8) { return '' }
    $ip = [string](ConvertTo-MDCleanIp $Logon[0]); $u = ConvertTo-MDAccountKey $Logon[1]
    if (-not $ip -or -not $u -or $u -eq 'anonymous logon' -or @($Estado.Locais) -contains $ip) { return '' }
    $dono = $Logon[1]; if ($Logon[4] -and $dono -notmatch '[\\@]') { $dono = "$($Logon[4])\$dono" }
    $nome = [string]$Logon[5]
    if ($u.EndsWith('$')) { $nome = $u.TrimEnd('$') }   # a própria máquina se identificando no domínio
    if ($nome -match '^\d+(\.\d+){3}$') { $nome = '' }
    $quem = $ip; if ($nome) { $quem = "$ip ($($nome.ToUpper()))" }
    $feito = ''

    if ($Logon[7] -eq '1' -and (Get-MDRuleStage -Id 69 -Policy $Policy) -ne 'Desligado') {
        $ch = $nome; if (-not $ch) { $ch = $ip }
        $f = Invoke-MDRuleHit -Regra 69 -Policy $Policy -Estado $Estado -Texto "a máquina $quem entrou com o protocolo antigo NTLMv1" -Detalhe 'A senha que passa por ele é fácil de quebrar. Atualize esse equipamento ou ligue o NTLMv2 nele; depois, recuse o NTLMv1 neste servidor.' -Origem $ip -Usuario $dono -Chave "ntlm|$ch".ToLower() -Silencio 10080
        if ($f) { $feito = $f }
    }

    if ($Logon[2] -eq '10' -and -not $u.EndsWith('$') -and (Get-MDRuleStage -Id 68 -Policy $Policy) -ne 'Desligado') {
        $servico = (Get-MDServiceAccount).ContainsKey($u)
        if ($servico -or $u -match $script:MDContaMaquina) {
            $q = Test-MDFirstSeen -Nome 'rdp-servico' -Item "$u|$(Get-MDNetworkOf $ip)" -Dias 14
            if ($q -ne 'conhecido') {
                $t = "a conta $u, que pelo nome é de serviço ou de coletor, abriu a Área de Trabalho Remota de um lugar novo"
                if ($servico) { $t = "a conta $u, usada por um serviço desta máquina, abriu a Área de Trabalho Remota de um lugar novo" }
                $f = Invoke-MDRuleHit -Regra 68 -Policy $Policy -Estado $Estado -Texto $t -Detalhe 'Conta de serviço ou de coletor não deveria abrir sessão. Se não precisa, tire a permissão de Área de Trabalho Remota dela.' -Origem $ip -Usuario $dono -Chave "$u|$(Get-MDNetworkOf $ip)" -Silencio 1440 -SoRegistro:($q -eq 'aprendendo')
                if ($f) { $feito = $f }
            }
        }
    }

    if ($Logon[6] -eq '1' -or (Get-MDRuleStage -Id 67 -Policy $Policy) -eq 'Desligado' -or -not (Test-MDInternalIp $ip $Policy)) { return $feito }
    if (-not $PSBoundParameters.ContainsKey('Mac')) { $Mac = Get-MDNeighborMac $ip }
    $m = Get-MDMachineBase $Estado
    $ids = @()
    if ($Mac) { $ids += "mac:$Mac" }
    if ($nome) { $ids += "nome:$($nome.ToLower())" }
    # De outra rede e sem dizer o nome: só dá para saber a rede.
    if ($ids.Count -eq 0) { $ids = @("rede:$(Get-MDNetworkOf $ip)") }
    $sabida = @($ids | Where-Object { $m.Base.ContainsKey($_) }).Count -gt 0
    foreach ($i in $ids) { if (-not $m.Base.ContainsKey($i) -and $m.Base.Count -lt 20000) { $m.Base[$i] = $true; $m.Mudou = $true } }
    if ($sabida -or (Get-MDSeenDays $m.Base) -lt 14) { return $feito }
    $m.Hora = @($m.Hora | Where-Object { ((Get-Date) - $_).TotalMinutes -lt 60 }) + @(Get-Date)
    if ($m.Hora.Count -gt 10) { return $feito }   # troca de rede ou de muitos equipamentos: dez avisos já contam a história
    $t = "máquina nova na rede entrou neste servidor: $quem"
    if ($ids[0].StartsWith('rede:')) { $t = "entrada neste servidor a partir de uma rede nova: $ip" }
    $d = 'Se ninguém ligou um computador, coletor ou notebook novo, descubra de quem é.'
    if ($Mac) { $d = "Placa de rede: $(($Mac -replace '(..)(?=.)', '$1-')). $d" }
    $f = Invoke-MDRuleHit -Regra 67 -Policy $Policy -Estado $Estado -Texto $t -Detalhe $d -Origem $ip -Usuario $dono -Chave $ids[0] -Silencio 1440
    if ($f) { $feito = $f }
    return $feito
}

function Invoke-MDSmb1Check {
    # Regra 69: quem está com pasta aberta por SMBv1. A cada 10 minutos, e só se ele estiver ligado aqui.
    param([object]$Policy, [hashtable]$Estado)
    if ((Get-Date) -lt $Estado.ProxSmb1) { return }
    $Estado.ProxSmb1 = (Get-Date).AddMinutes(10)
    if (-not (Get-MDSmb1Enabled)) { return }
    foreach ($s in @(Get-CimInstance -Namespace 'root/Microsoft/Windows/SMB' -ClassName MSFT_SmbSession -OperationTimeoutSec 15 -ErrorAction SilentlyContinue)) {
        if ([string]$s.Dialect -notmatch '^1(\.|$)') { continue }
        $q = ([string]$s.ClientComputerName).TrimStart('\'); $ip = [string](ConvertTo-MDCleanIp $q)
        [void](Invoke-MDRuleHit -Regra 69 -Policy $Policy -Estado $Estado -Texto "a máquina $q abriu uma pasta pelo protocolo antigo SMBv1" -Detalhe 'É o protocolo usado pelo WannaCry. Costuma ser coletor, impressora com scanner ou Windows antigo: atualize ou troque, e depois desligue o SMBv1 na aba Correções.' -Origem $ip -Usuario ([string]$s.ClientUserName) -Chave "smb1|$q".ToLower() -Silencio 10080)
    }
}

function Invoke-MDEnvironmentMinute {
    # Conferência de cada minuto das regras 59 a 69. Uma falha não atrapalha as outras.
    param([object]$Policy, [hashtable]$Estado)
    $passos = @(
        @(59, { Invoke-MDWinthorCheck -Policy $Policy -Estado $Estado }), @(60, { Step-MDListener -Policy $Policy -Estado $Estado }), @(64, { Invoke-MDShareMinute -Policy $Policy -Estado $Estado }),
        @(65, { Invoke-MDPrinterMinute -Policy $Policy -Estado $Estado }), @(69, { Invoke-MDSmb1Check -Policy $Policy -Estado $Estado })
    )
    foreach ($p in $passos) {
        if ((Get-MDRuleStage -Id $p[0] -Policy $Policy) -eq 'Desligado' -and -not ($p[0] -eq 60 -and (Get-MDRuleStage -Id 61 -Policy $Policy) -ne 'Desligado')) { continue }
        try { & $p[1] } catch { Write-MDLog "Regra $($p[0]): $($_.Exception.Message)" }
    }
    try { if ($Estado.Maquinas -and $Estado.Maquinas.Mudou) { Save-MDBase 'maquinas' $Estado.Maquinas.Base; $Estado.Maquinas.Mudou = $false } } catch { Write-MDLog "Regra 67: $($_.Exception.Message)" }
}

function Get-MDEnvironmentNote([object]$Policy) {
    # Observações da tela Regras: o que falta para cada uma valer nesta máquina.
    $h = @{}
    $w = Get-MDWinthorConfig $Policy
    $p = @($w.Pastas); if ($p.Count -eq 0) { $p = @($w.Achadas) }
    if ($p.Count -eq 0) { $h[59] = 'Não achei a pasta do Winthor nesta máquina. Se ela existir aqui, informe o caminho abaixo.' }
    elseif ($w.De -lt 0) { $h[59] = "Pasta vigiada: $($p -join ', '). Falta informar o horário de atualização, abaixo." }
    else { $h[59] = "Pasta vigiada: $($p -join ', ')." }
    if (@(Get-MDOracleSid).Count -eq 0) {
        $h[60] = 'O banco não está nesta máquina: aqui a regra vê só quem usa o Oracle a partir dela.'
        $h[61] = 'O banco não está nesta máquina: aqui a regra vê o exp e o expdp rodando nela e os arquivos .dmp das pastas dela.'
        $h[62] = 'O banco não está nesta máquina. Esta regra só age no servidor Oracle em Windows.'
    }
    foreach ($x in @(@(67, 'maquinas'), @(68, 'rdp-servico'))) {
        $b = Read-MDBase $x[1]
        $f = 14; if ($null -ne $b) { $f = 14 - (Get-MDSeenDays $b) }
        if ($f -gt 0) { $h[$x[0]] = "Aprendendo o que é normal aqui. Começa a avisar em $f dias."; if ($f -eq 1) { $h[$x[0]] = 'Aprendendo o que é normal aqui. Começa a avisar em 1 dia.' } }
    }
    return $h
}

# ---------------------------------------------------------------------------
# 25) Envio ao Mais Detect SOC. A própria Sentinela manda: um sinal de vida por minuto, as ocorrências novas da tela Logs e o
# resumo da máquina quando ele muda. A fila é o próprio arquivo de registros: sem internet nada se perde, só atrasa.
# A gravação fica marcada em soc-estado-envio.json e só anda depois que o SOC confirma.
# ---------------------------------------------------------------------------

$script:MDSocLote = 262144      # bytes de registros por envio
$script:MDSocLinhas = 300

function Get-MDSocConfigPath { Join-Path (Get-MDDataPath) 'soc-envio.json' }
function Get-MDSocStatePath { Join-Path (Get-MDRegistroFolder) 'soc-estado-envio.json' }

function Connect-MDSoc {
    <#
    .SYNOPSIS
        Liga esta máquina ao SOC. Só com o endereço, ela entra no cliente com o nome dado na instalação e guarda o certificado
        que viu na primeira vez. Com o arquivo gerado no SOC, o código do cliente e o certificado já vêm prontos.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Endereco')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Endereco')][string]$Endereco,
        [Parameter(ParameterSetName = 'Endereco')][string]$Cliente = '',
        [Parameter(Mandatory, ParameterSetName = 'Arquivo')][string]$Url,
        [Parameter(Mandatory, ParameterSetName = 'Arquivo')][string]$Codigo,
        [Parameter(Mandatory, ParameterSetName = 'Arquivo')][string]$Pin)
    $soEndereco = ($PSCmdlet.ParameterSetName -eq 'Endereco')
    if ($soEndereco) { $Url = Resolve-MDSocAddress $Endereco }
    else {
        $Url = $Url.Trim().TrimEnd('/')
        if ($Url -notmatch '^https://[^/\s]+$') { throw 'O endereço do SOC precisa começar com https://.' }
        if ($Codigo -notmatch '^mds_[0-9a-f]{48}$') { throw 'O código do cliente está incompleto. Gere o arquivo de novo no SOC.' }
        if ($Pin -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Falta a impressão digital do SOC. Gere o arquivo de novo no SOC.' }
    }
    if (-not ('MaisDetect.CentralHttp' -as [type])) { [void](Import-MDNative) }
    if (-not ('MaisDetect.CentralHttp' -as [type])) { throw 'O componente de envio não abriu nesta máquina. Instale o Mais Detect de novo.' }
    $guid = [guid]::NewGuid().ToString()
    $arq = Get-MDSocConfigPath
    # Ligar de novo a mesma máquina, mesmo depois de desligar, não cria outra no SOC. Com outro nome pode ser uma cópia: aí é uma nova.
    $arqId = Join-Path (Get-MDRegistroFolder) 'soc-id.txt'
    if (Test-Path -LiteralPath $arqId) {
        try { $v = [IO.File]::ReadAllText($arqId).Trim().Split('|'); if ($v.Count -eq 2 -and $v[1] -eq $env:COMPUTERNAME -and $v[0] -match '^[0-9a-f-]{36}$') { $guid = $v[0] } } catch { }
    }
    $corpo = [pscustomobject]@{ Guid = $guid; Maquina = $env:COMPUTERNAME; Versao = [string]$ExecutionContext.SessionState.Module.Version; Cliente = $Cliente }
    $rota = 'entrar'; $chave = ''; $espera = $false
    if ($soEndereco) { $rota = 'pedir'; $Pin = Get-MDSocCertificate $Url; $chave = New-MDSocKey; $Codigo = $chave }
    $r = [MaisDetect.CentralHttp]::Enviar("$Url/api/v1/$rota", $Codigo, $Pin, (ConvertTo-MDJson -InputObject $corpo -Depth 2 -Compress)).Result
    if ($soEndereco -and $r[0] -eq '404') { throw 'Este SOC é de uma versão antiga. Atualize o SOC no servidor e tente de novo.' }
    if ($r[0] -eq '401') { throw 'O SOC recusou o código: ele vale 7 dias. Gere o arquivo de novo no SOC.' }
    if ($r[0] -eq '429') { throw 'O SOC recebeu tentativas demais deste endereço. Aguarde 10 minutos.' }
    if ($r[0] -ne '200') { throw "O SOC não respondeu em $Url ($($r[1])). Confira a internet desta máquina e se a porta está liberada no servidor do SOC." }
    $j = $r[1] | ConvertFrom-Json
    if ($soEndereco) {
        $espera = ((Get-MDField $j 'Estado') -eq 'aguardando')
        if (-not $espera -and (Get-MDField $j 'Estado') -ne 'aceita') { $chave = '' }
    } else { $chave = [string](Get-MDField $j 'Chave') }
    if (-not $chave) { throw 'O SOC respondeu de um jeito inesperado. Confira se ele está atualizado.' }
    $nomeCli = [string](Get-MDField $j 'Cliente')
    if ($espera) { $nomeCli = $Cliente }
    $cfg = [pscustomobject]@{ Url = $Url; Pin = $Pin.ToUpperInvariant(); Chave = $chave; Guid = $guid; Maquina = $env:COMPUTERNAME; Cliente = $nomeCli; LigadoEm = (Get-Date).ToString('o'); Aguardando = $espera; Codigo = '' }
    if ($espera) { $cfg.Codigo = Get-MDSocCheckCode $cfg.Pin $chave }
    Save-MDSocConfig $cfg
    [IO.File]::WriteAllText($arqId, "$guid|$env:COMPUTERNAME")
    # O erro da ligação anterior não vale mais; a fila continua de onde parou.
    $e = New-MDSocState
    if ($e.Erro -and $e.Dia) { $e.Erro = ''; Save-MDSocState $e }
    $msg = "Esta máquina passou a enviar as informações ao Mais Detect SOC ($Url)."
    if ($espera) { $msg = "Esta máquina pediu para entrar no Mais Detect SOC ($Url) e espera a equipe aceitar." }
    Write-MDRegistro -Tipo 'Configuração' -Acao 'Ligou' -Mensagem $msg
    return $cfg.Cliente
}

function Resolve-MDSocAddress([string]$Endereco) {
    # Aceita IP ou nome, com ou sem https:// e porta. Sem porta, usa a 9443.
    $t = $Endereco.Trim() -replace '^https?://', ''
    $t = $t.TrimEnd('/')
    if ($t -notmatch '^(?<h>[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?)(:(?<p>\d{1,5}))?$') { throw 'Informe o IP ou o nome do servidor do SOC. Exemplo: 200.10.20.30 ou soc.suaempresa.com.br.' }
    $h = $Matches['h']; $porta = 9443
    if ($Matches['p']) { $porta = [int]$Matches['p'] }
    if ($porta -eq 9444) { throw 'A porta 9444 é a do painel. Informe só o IP ou o nome do servidor, sem porta.' }
    if ($porta -lt 1 -or $porta -gt 65535) { throw 'A porta informada não existe.' }
    return "https://${h}:$porta"
}

function New-MDSocKey {
    $b = New-Object byte[] 32
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    return 'mdm_' + [BitConverter]::ToString($b).Replace('-', '').ToLowerInvariant()
}

function Get-MDSocCertificate([string]$Url) {
    # Impressão digital do certificado que o SOC apresenta agora. Daqui em diante a máquina só conversa com ele.
    $u = [uri]$Url
    $c = New-Object Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($u.Host, $u.Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(8000)) { throw 'sem resposta em 8 segundos' }
        $c.EndConnect($ar)
        $c.ReceiveTimeout = 10000; $c.SendTimeout = 10000
        $s = New-Object Net.Security.SslStream($c.GetStream(), $false, [Net.Security.RemoteCertificateValidationCallback] { $true })
        try {
            $s.AuthenticateAsClient($u.Host, $null, [Security.Authentication.SslProtocols]3072, $false)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { return [BitConverter]::ToString($sha.ComputeHash($s.RemoteCertificate.GetRawCertData())).Replace('-', '') } finally { $sha.Dispose() }
        } finally { $s.Dispose() }
    } catch {
        $m = $_.Exception
        while ($m.InnerException) { $m = $m.InnerException }
        throw "O SOC não respondeu em $($u.Host), porta $($u.Port) ($($m.Message)). Confira o endereço e se essa porta está liberada no servidor do SOC."
    } finally { $c.Close() }
}

function Get-MDSocCheckCode([string]$Pin, [string]$Chave) {
    # O mesmo código aparece no SOC: se forem diferentes, há alguém no meio do caminho.
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$($Pin.ToUpperInvariant())|$Chave")) } finally { $sha.Dispose() }
    $bits = ''
    foreach ($b in $h[0..4]) { $bits += [Convert]::ToString([int]$b, 2).PadLeft(8, '0') }
    $c = ''
    for ($i = 0; $i -lt 40; $i += 5) { $c += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[[Convert]::ToInt32($bits.Substring($i, 5), 2)] }
    return $c.Substring(0, 4) + '-' + $c.Substring(4)
}

function Save-MDSocConfig($Cfg) {
    $arq = Get-MDSocConfigPath
    # A permissão entra antes do conteúdo: a chave nunca fica legível para usuário comum.
    $novo = "$arq.novo"
    [IO.File]::WriteAllText($novo, '')
    if (-not $env:MAISDETECT_HOME) {
        & icacls.exe $novo /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $novo -Force -ErrorAction SilentlyContinue; throw "Não consegui proteger o arquivo da chave (icacls $LASTEXITCODE)." }
    }
    [IO.File]::WriteAllText($novo, (ConvertTo-MDJson -InputObject $Cfg -Depth 2 -Compress), (New-Object Text.UTF8Encoding($false)))
    Remove-Item -LiteralPath $arq -Force -ErrorAction SilentlyContinue
    [IO.File]::Move($novo, $arq)
}

function Disconnect-MDSoc {
    <#
    .SYNOPSIS
        Para de enviar ao SOC e apaga a chave desta máquina.
    #>
    [CmdletBinding()]
    param()
    $arq = Get-MDSocConfigPath
    if (-not (Test-Path -LiteralPath $arq)) { return $false }
    # Sem o SOC ninguém mais conseguiria tirar a máquina do isolamento.
    if (Get-MDSocIsolation) { Restore-MDSocNetwork -Motivo 'a máquina foi desligada do SOC' }
    Remove-Item -LiteralPath $arq -Force -ErrorAction Stop
    foreach ($a in (Get-MDSocStatePath), (Join-Path (Get-MDDataPath) 'soc-resumo.json'), (Join-Path (Get-MDDataPath) 'soc-agora.json')) { Remove-Item -LiteralPath $a -Force -ErrorAction SilentlyContinue }
    Write-MDRegistro -Tipo 'Configuração' -Gravidade 'Alerta' -Acao 'Desligou' -Mensagem 'Esta máquina deixou de enviar as informações ao Mais Detect SOC.'
    return $true
}

function Get-MDSocStatus {
    <#
    .SYNOPSIS
        Situação do envio ao SOC: Ligado, Cliente, Url, UltimoOk e Erro.
    #>
    [CmdletBinding()]
    param()
    $o = [pscustomobject]@{ Ligado = $false; Cliente = ''; Url = ''; UltimoOk = ''; Erro = ''; Aguardando = $false; Codigo = ''; RecusarAcoes = $false }
    $arq = Get-MDSocConfigPath
    if (-not (Test-Path -LiteralPath $arq)) { return $o }
    try { $c = [IO.File]::ReadAllText($arq) | ConvertFrom-Json; $o.Ligado = $true; $o.Cliente = [string](Get-MDField $c 'Cliente'); $o.Url = [string]$c.Url; $o.RecusarAcoes = [bool](Get-MDField $c 'RecusarAcoes'); if (Get-MDField $c 'Aguardando') { $o.Aguardando = $true; $o.Codigo = [string](Get-MDField $c 'Codigo') } } catch { $o.Erro = 'Configuração ilegível.'; return $o }
    $e = New-MDSocState
    $o.UltimoOk = $e.UltimoOk; $o.Erro = $e.Erro
    return $o
}

function New-MDSocState {
    $s = @{ Cfg = $null; CfgMarca = ''; ProxCfg = [datetime]::MinValue; Tarefa = $null; Indo = $null; Prox = [datetime]::MinValue; ProxUrgente = [datetime]::MinValue; Falhas = 0; Intervalo = 60
        Dia = ''; Pos = [long]0; Visto = [long]0; VistoDia = ''; Conferir = $false; Resumo = ''; ResumoMarca = ''; ResumoAtual = ''; ResumoTexto = ''; ProxResumo = [datetime]::MinValue; PedirResumo = $false; UltimoOk = ''; Erro = ''; Ordens = (New-MDSocOrderState) }
    $arq = Get-MDSocStatePath
    if (Test-Path -LiteralPath $arq) {
        try {
            $j = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
            $d = [string](Get-MDField $j 'Dia')
            if ($d -match '^\d{4}-\d\d-\d\d$') { $s.Dia = $d; $s.Pos = [long](Get-MDField $j 'Pos') }
            $s.Resumo = [string](Get-MDField $j 'Resumo'); $s.UltimoOk = ConvertTo-MDIsoText (Get-MDField $j 'UltimoOk'); $s.Erro = [string](Get-MDField $j 'Erro')
        } catch { Write-MDLog "SOC: estado ilegível, começando outro: $($_.Exception.Message)" }
    }
    return $s
}

function Save-MDSocState([hashtable]$Soc) {
    $o = [pscustomobject]@{ Dia = $Soc.Dia; Pos = $Soc.Pos; Resumo = $Soc.Resumo; UltimoOk = $Soc.UltimoOk; Erro = $Soc.Erro }
    try {
        $arq = Get-MDSocStatePath
        [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject $o -Depth 2 -Compress), (New-Object Text.UTF8Encoding($false)))
        Move-MDFileInto "$arq.novo" $arq
    } catch { Write-MDLog "SOC: estado não gravado: $($_.Exception.Message)" }
}

function Read-MDSocText([string]$Arquivo, [long]$De, [int]$Max) {
    # Bytes novos do arquivo, só até o fim da última linha completa.
    $fs = New-Object IO.FileStream($Arquivo, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        if ($fs.Length -le $De) { return $null }
        [void]$fs.Seek($De, [IO.SeekOrigin]::Begin)
        $b = New-Object byte[] ([int][Math]::Min([long]$Max, $fs.Length - $De))
        $n = 0
        while ($n -lt $b.Length) { $x = $fs.Read($b, $n, $b.Length - $n); if ($x -le 0) { break }; $n += $x }
        $fim = [Array]::LastIndexOf($b, [byte]10, [Math]::Max(0, $n - 1))
        if ($fim -lt 0) {
            # Linha maior que o lote inteiro é lixo: pula. Senão é uma linha ainda sendo gravada: espera.
            if ($n -ge $Max) { return @('', [long]$n) }
            return $null
        }
        return @([Text.Encoding]::UTF8.GetString($b, 0, $fim + 1), [long]($fim + 1))
    } finally { $fs.Dispose() }
}

function Get-MDSocBatch([hashtable]$Soc) {
    # Próximo lote da fila. Devolve Linhas e onde a marca fica se o SOC confirmar.
    $hoje = (Get-Date).ToString('yyyy-MM-dd')
    if (-not $Soc.Dia) { $Soc.Dia = $hoje; $Soc.Pos = [long]0 }
    $r = @{ Linhas = @(); Dia = $Soc.Dia; Pos = $Soc.Pos; Mais = $false }
    for ($i = 0; $i -lt 100; $i++) {
        $arq = Join-Path (Get-MDRegistroFolder) ($r.Dia + '.jsonl')
        $t = $null
        if ([IO.File]::Exists($arq)) { $t = Read-MDSocText -Arquivo $arq -De $r.Pos -Max $script:MDSocLote }
        if ($null -eq $t) {
            if ($r.Dia -ge $hoje) { return $r }
            # Acabou este dia: segue para o próximo que existir.
            $prox = @(Get-ChildItem -LiteralPath (Get-MDRegistroFolder) -Filter '*.jsonl' -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -match '^\d{4}-\d\d-\d\d$' -and $_.BaseName -gt $r.Dia } | Sort-Object BaseName | Select-Object -First 1)
            $r.Dia = $hoje; $r.Pos = [long]0
            if ($prox.Count -gt 0 -and $prox[0].BaseName -lt $hoje) { $r.Dia = $prox[0].BaseName }
            continue
        }
        $ls = New-Object System.Collections.Generic.List[string]
        $usado = [long]0
        foreach ($l in $t[0].Split("`n")) {
            if ($ls.Count -ge $script:MDSocLinhas) { break }
            $usado += [Text.Encoding]::UTF8.GetByteCount($l) + 1
            $x = $l.Trim([char]13, [char]32, [char]0xFEFF)
            if ($x.Length -lt 3 -or $x[0] -ne '{' -or $x[$x.Length - 1] -ne '}') { continue }
            if ($Soc.Conferir) { try { [void]($x | ConvertFrom-Json) } catch { continue } }
            $ls.Add($x)
        }
        $r.Pos += [Math]::Min($usado, $t[1])
        if ($ls.Count -eq 0) { continue }
        $r.Linhas = $ls.ToArray()
        $r.Mais = ($r.Dia -lt $hoje) -or ($usado -lt $t[1]) -or ($t[1] -gt ($script:MDSocLote / 2))
        return $r
    }
    return $r
}

function Test-MDSocUrgent([hashtable]$Soc) {
    # Entrou algo de alerta ou crítico depois da última olhada? Só lê o que ainda não olhou.
    if (-not $Soc.Dia) { return $true }
    $hoje = (Get-Date).ToString('yyyy-MM-dd')
    $fi = New-Object IO.FileInfo((Join-Path (Get-MDRegistroFolder) "$hoje.jsonl"))
    if (-not $fi.Exists) { return $false }
    if ($Soc.VistoDia -ne $hoje) { $Soc.VistoDia = $hoje; $Soc.Visto = [long]0 }
    if ($Soc.Dia -eq $hoje -and $Soc.Visto -lt $Soc.Pos) { $Soc.Visto = $Soc.Pos }
    if ($fi.Length -le $Soc.Visto) { return $false }
    $t = Read-MDSocText -Arquivo $fi.FullName -De $Soc.Visto -Max $script:MDSocLote
    if ($null -eq $t) { return $false }
    $Soc.Visto += $t[1]
    return ($t[0].IndexOf('"Gravidade":"Critico"', [StringComparison]::Ordinal) -ge 0 -or $t[0].IndexOf('"Gravidade":"Alerta"', [StringComparison]::Ordinal) -ge 0)
}

function Get-MDSocPulse {
    # CPU e memória saem do vigia de recursos do painel (soc-agora.json): nada é medido duas vezes.
    $p = New-Object System.Collections.Specialized.OrderedDictionary
    $p.Add('Sentinela', $true)
    $arq = Join-Path (Get-MDDataPath) 'soc-agora.json'
    try {
        if ([IO.File]::Exists($arq) -and ((Get-Date).ToUniversalTime() - [IO.File]::GetLastWriteTimeUtc($arq)).TotalMinutes -lt 3) {
            $j = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
            foreach ($n in 'Cpu', 'Ram') { $v = Get-MDField $j $n; if ($null -ne $v) { $p.Add($n, [double]$v) } }
        }
    } catch { }
    try { $d = New-Object IO.DriveInfo(([string]$env:SystemDrive).Substring(0, 1)); if ($d.TotalSize -gt 0) { $p.Add('Disco', [Math]::Round(100 * (1 - $d.TotalFreeSpace / $d.TotalSize), 1)) } } catch { }
    # Quanto saiu pela placa de rede mais usada desde o sinal anterior. A soma das placas contaria em dobro quando há equipe de placas ou máquina virtual.
    try {
        $agora = @{}; $maior = [long]0; $antes = $script:MDSocRede
        foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ([string]$n.OperationalStatus -ne 'Up' -or [string]$n.NetworkInterfaceType -in 'Loopback', 'Tunnel') { continue }
            $v = [long]$n.GetIPv4Statistics().BytesSent
            $agora[[string]$n.Id] = $v
            if ($antes -and $antes.ContainsKey([string]$n.Id) -and ($v - $antes[[string]$n.Id]) -gt $maior) { $maior = $v - $antes[[string]$n.Id] }
        }
        $script:MDSocRede = $agora
        if ($antes) { $p.Add('Enviado', $maior) }
    } catch { }
    try { if ('MaisDetect.Sessoes' -as [type]) { $p.Add('Usuarios', @(Get-MDSocSession).Count) } } catch { }
    try { $p.Add('Regras', (Get-MDSocRules)) } catch { }
    return $p
}

$script:MDSocRede = $null
$script:MDSocRegras = @('', '')
function Get-MDSocRules {
    # Uma letra por regra, na ordem do número: A = Ativado, O = Observar, D = Desligado. Só relê quando a configuração muda.
    $marca = [string][IO.File]::GetLastWriteTimeUtc((Get-MDPolicyPath)).Ticks
    if ($script:MDSocRegras[0] -ne $marca) {
        $pol = Import-MDPolicy
        $sb = New-Object Text.StringBuilder
        foreach ($i in 1..(@($script:MDRegraPorId.Keys) | Measure-Object -Maximum).Maximum) {
            if ($script:MDRegraPorId.ContainsKey([int]$i)) { [void]$sb.Append((Get-MDRuleStage -Id $i -Policy $pol).Substring(0, 1)) } else { [void]$sb.Append('-') }
        }
        $script:MDSocRegras = @($marca, $sb.ToString())
    }
    return $script:MDSocRegras[1]
}

function Update-MDSocSummary([hashtable]$Soc) {
    # Resumo da máquina, gravado pelo painel a cada verificação. A identidade dele só muda quando o conteúdo muda.
    $fi = New-Object IO.FileInfo((Join-Path (Get-MDDataPath) 'soc-resumo.json'))
    if (-not $fi.Exists) { return }
    $marca = "$($fi.LastWriteTimeUtc.Ticks)|$($fi.Length)"
    if ($marca -eq $Soc.ResumoMarca) { return }
    $t = [IO.File]::ReadAllText($fi.FullName).Trim([char]0xFEFF, ' ')
    if ($t.Length -lt 3 -or $t.Length -gt 1000000 -or $t[0] -ne '{' -or $t[$t.Length - 1] -ne '}') { return }
    $Soc.ResumoMarca = $marca; $Soc.ResumoTexto = $t; $Soc.ResumoAtual = Get-MDTextHash $t
}

function Step-MDSoc {
    # Um passo da conversa, chamado a cada volta da Sentinela. Nunca espera a rede.
    param([hashtable]$Soc)
    $agora = Get-Date
    if ($Soc.Tarefa) {
        if (-not $Soc.Tarefa.IsCompleted) { return }
        $r = @('0', 'sem resposta')
        try { $r = $Soc.Tarefa.Result } catch { $r = @('0', $_.Exception.Message) }
        $Soc.Tarefa = $null
        $antes = $Soc.Erro
        if ($Soc.Indo['Pedido'] -and $r[0] -in '200', '403') {
            $Soc.Indo = $null; $Soc.Falhas = 0; $Soc.Erro = ''; $Soc.Prox = $agora.AddSeconds(30)
            if ($r[0] -eq '403') { $Soc.Erro = 'a equipe do SOC recusou esta máquina'; $Soc.Prox = $agora.AddHours(1) }
            else {
                try {
                    $j = $r[1] | ConvertFrom-Json
                    # A pessoa pode ter desligado ou trocado o endereço enquanto a resposta vinha.
                    $c = [IO.File]::ReadAllText((Get-MDSocConfigPath)) | ConvertFrom-Json
                    if ((Get-MDField $j 'Estado') -eq 'aceita' -and [string]$c.Chave -eq [string]$Soc.Cfg.Chave) {
                        $c.Aguardando = $false; $c.Cliente = [string](Get-MDField $j 'Cliente')
                        Save-MDSocConfig $c
                        $Soc.ProxCfg = $agora
                        Write-MDRegistro -Tipo 'Configuração' -Acao 'Ligou' -Mensagem "O SOC aceitou esta máquina no cliente $($c.Cliente)."
                    }
                } catch { Write-MDLog "SOC: resposta do pedido não aproveitada: $($_.Exception.Message)" }
            }
            Save-MDSocState $Soc
            return
        }
        if ($r[0] -eq '200') {
            $Soc.Falhas = 0; $Soc.Erro = ''; $Soc.UltimoOk = $agora.ToString('o'); $Soc.Conferir = $false; $Soc.PedirResumo = $false
            $Soc.Dia = $Soc.Indo.Dia; $Soc.Pos = $Soc.Indo.Pos
            if ($Soc.Indo.Resumo) { $Soc.Resumo = $Soc.Indo.Resumo; $Soc.ProxResumo = $agora.AddMinutes(15) }
            try {
                $j = $r[1] | ConvertFrom-Json
                $n = [int](Get-MDField $j 'Proximo'); if ($n -ge 15 -and $n -le 600) { $Soc.Intervalo = $n }
                if (Get-MDField $j 'PedirEstado') { $Soc.PedirResumo = $true }
            } catch { }
            $Soc.Prox = $agora.AddSeconds($Soc.Intervalo)
            if ($Soc.Indo.Mais -or $Soc.PedirResumo) { $Soc.Prox = $agora.AddSeconds(3) }
        } else {
            $Soc.Falhas++
            # Espera cada vez maior, com sorteio: quando o SOC volta, as máquinas não chegam todas juntas.
            $esp = [Math]::Min(600, 30 * $Soc.Falhas) + (Get-Random -Minimum 0 -Maximum 30)
            if ($r[0] -in '401', '403') { $Soc.Erro = 'o SOC recusou a chave desta máquina. Ligue de novo na aba Sistema'; $esp = 1800 }
            elseif ($r[0] -in '400', '413') { $Soc.Erro = "o SOC não entendeu o envio ($($r[0]))"; $Soc.Conferir = $true }
            elseif ($r[0] -eq '0') { $Soc.Erro = "não respondeu ($($r[1]))" }
            else { $Soc.Erro = "respondeu com erro $($r[0])" }
            $Soc.Prox = $agora.AddSeconds($esp)
            if ($Soc.Erro -ne $antes) { Write-MDLog "SOC: $($Soc.Erro)." }
        }
        $Soc.Indo = $null
        $Soc.ProxUrgente = $agora.AddSeconds(5)
        Save-MDSocState $Soc
        return
    }
    if ($agora -ge $Soc.ProxCfg) {
        $Soc.ProxCfg = $agora.AddSeconds(20)
        $fi = New-Object IO.FileInfo((Get-MDSocConfigPath))
        $marca = ''
        if ($fi.Exists) { $marca = $fi.LastWriteTimeUtc.Ticks.ToString() }
        if ($marca -ne $Soc.CfgMarca) {
            $Soc.CfgMarca = $marca; $Soc.Cfg = $null; $Soc.Falhas = 0; $Soc.Resumo = ''; $Soc.ResumoMarca = ''; $Soc.ProxResumo = [datetime]::MinValue
            # Espalha o primeiro envio dentro de meio minuto.
            $Soc.Prox = $agora.AddSeconds((Get-Random -Minimum 0 -Maximum 30))
            if ($marca) { try { $Soc.Cfg = [IO.File]::ReadAllText($fi.FullName) | ConvertFrom-Json } catch { Write-MDLog "SOC: configuração ilegível: $($_.Exception.Message)" } }
        }
    }
    if (-not $Soc.Cfg -or -not (Get-MDField $Soc.Cfg 'Url') -or -not (Get-MDField $Soc.Cfg 'Chave') -or -not (Get-MDField $Soc.Cfg 'Pin') -or -not ('MaisDetect.CentralHttp' -as [type])) { return }
    if (Get-MDField $Soc.Cfg 'Aguardando') {
        if ($agora -lt $Soc.Prox) { return }
        $corpo = [pscustomobject]@{ Guid = [string](Get-MDField $Soc.Cfg 'Guid'); Maquina = $env:COMPUTERNAME; Versao = [string]$ExecutionContext.SessionState.Module.Version; Cliente = [string](Get-MDField $Soc.Cfg 'Cliente') }
        $Soc.Indo = @{ Pedido = $true }
        $Soc.Tarefa = [MaisDetect.CentralHttp]::Enviar("$(([string]$Soc.Cfg.Url).TrimEnd('/'))/api/v1/pedir", [string]$Soc.Cfg.Chave, [string]$Soc.Cfg.Pin, (ConvertTo-MDJson -InputObject $corpo -Depth 2 -Compress))
        return
    }
    if ($agora -lt $Soc.Prox) {
        # Alerta e crítico não esperam o próximo sinal de vida, a não ser que o SOC esteja fora do ar.
        if ($Soc.Falhas -gt 0 -or $agora -lt $Soc.ProxUrgente) { return }
        $Soc.ProxUrgente = $agora.AddSeconds(5)
        if (-not (Test-MDSocUrgent $Soc)) { return }
    }
    $lote = Get-MDSocBatch $Soc
    try { Update-MDSocSummary $Soc } catch { Write-MDLog "SOC: resumo não lido: $($_.Exception.Message)" }
    $ver = [string]$ExecutionContext.SessionState.Module.Version
    $sb = New-Object Text.StringBuilder
    $cab = New-Object System.Collections.Specialized.OrderedDictionary
    $cab.Add('Maquina', [string]$env:COMPUTERNAME); $cab.Add('Versao', $ver); $cab.Add('EstadoHash', [string]$Soc.ResumoAtual); $cab.Add('Acoes', (-not (Get-MDField $Soc.Cfg 'RecusarAcoes'))); $cab.Add('Pulso', (Get-MDSocPulse))
    $c = ConvertTo-MDJson -InputObject $cab -Depth 3 -Compress
    [void]$sb.Append($c.Substring(0, $c.Length - 1))
    # Os registros já são JSON: vão como estão, sem abrir e remontar.
    [void]$sb.Append(',"Eventos":[').Append([string]::Join(',', [string[]]$lote.Linhas)).Append(']')
    $vai = ''
    if ($Soc.ResumoTexto -and ($Soc.PedirResumo -or ($Soc.ResumoAtual -ne $Soc.Resumo -and $agora -ge $Soc.ProxResumo))) { $vai = $Soc.ResumoAtual; [void]$sb.Append(',"Estado":').Append($Soc.ResumoTexto) }
    [void]$sb.Append('}')
    $Soc.Indo = @{ Dia = $lote.Dia; Pos = $lote.Pos; Mais = $lote.Mais; Resumo = $vai }
    $Soc.Tarefa = [MaisDetect.CentralHttp]::Enviar("$(([string]$Soc.Cfg.Url).TrimEnd('/'))/api/v1/envio", [string]$Soc.Cfg.Chave, [string]$Soc.Cfg.Pin, $sb.ToString())
}

# ---------------------------------------------------------------------------
# 20) Ordens do SOC. A máquina deixa uma conexão esperando e recebe a ordem em segundos; nenhuma porta é aberta aqui.
# A lista de ações é fechada (Invoke-MDSocAction): não existe "rode este comando". Cada ordem roda num processo à parte, uma por vez,
# para a Sentinela nunca esperar. A equipe confirma com motivo e código do celular no SOC; aqui fica registrado quem pediu e por quê.
# ---------------------------------------------------------------------------

$script:MDSocTitulo = @{ isolar = 'Isolar da rede'; liberar = 'Voltar à rede'; encerrar = 'Encerrar programa'; desinstalar = 'Excluir aplicativo'; sessao = 'Derrubar sessão'; analise = 'Iniciar análise'
    pararanalise = 'Parar análise'; limpeza = 'Iniciar limpeza'; bloquearip = 'Bloquear IP'; desbloquearip = 'Desbloquear IP'; reiniciar = 'Reiniciar'; conta = 'Desativar ou ativar conta'; evidencias = 'Coletar evidências'; regra = 'Mudar regra' }
$script:MDSocConsulta = @('listar', 'logs')
$script:MDIsolaGrupo = 'MaisDetectIsolamento'
$script:MDIsolaTarefa = 'Voltar a rede'

function Get-MDSocOrderFolder {
    $p = Join-Path (Get-MDDataPath) 'soc-ordens'
    if (-not [IO.Directory]::Exists($p)) { [void][IO.Directory]::CreateDirectory($p); Protect-MDFolder $p -SoAdmin }
    return $p
}

function Set-MDSocAction {
    <#
    .SYNOPSIS
        Diz se esta máquina aceita ações pedidas pelo SOC. Desligado, ela continua enviando as informações.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][bool]$Aceitar)
    $arq = Get-MDSocConfigPath
    if (-not (Test-Path -LiteralPath $arq)) { throw 'Esta máquina não está ligada ao SOC.' }
    $c = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
    $c | Add-Member -NotePropertyName 'RecusarAcoes' -NotePropertyValue (-not $Aceitar) -Force
    Save-MDSocConfig $c
    $a = 'Desligou'; $m = 'Esta máquina não aceita mais ações pedidas pelo SOC. O envio das informações continua.'; $g = 'Alerta'
    if ($Aceitar) { $a = 'Ligou'; $m = 'Esta máquina passou a aceitar ações pedidas pela equipe do SOC.'; $g = 'Info' }
    Write-MDRegistro -Tipo 'Configuração' -Gravidade $g -Acao $a -Mensagem $m
}

function New-MDSocOrderState {
    $u = [long]0
    try { $t = [IO.File]::ReadAllText((Join-Path (Get-MDSocOrderFolder) 'ultima.txt')).Trim(); if ($t -match '^\d{1,18}$') { $u = [long]$t } } catch { }
    return @{ Tarefa = $null; Prox = [datetime]::MinValue; Falhas = 0; Ultima = $u; Fila = (New-Object System.Collections.Queue); Proc = $null; Id = [long]0; Consulta = $false; Desde = [datetime]::MinValue
        Manda = $null; Mandou = @(); ProxManda = [datetime]::MinValue; ProxPrazo = [datetime]::MinValue }
}

function Write-MDSocResult {
    <#
    .SYNOPSIS
        Deixa o andamento ou o resultado de uma ordem pronto para a Sentinela enviar. Estado: Andamento, Feita ou Falhou.
    #>
    param([Parameter(Mandatory)][long]$Id, [Parameter(Mandatory)][ValidateSet('Andamento', 'Feita', 'Falhou')][string]$Estado, [string]$Texto = '', [int]$Progresso = 0, [string]$Json = '', $Isolada = $null)
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Id', $Id); $o.Add('Estado', $Estado); $o.Add('Texto', (Hide-MDSecret $Texto)); $o.Add('Progresso', $Progresso)
    if ($null -ne $Isolada) { $o.Add('Isolada', [long]$Isolada) }
    $t = ConvertTo-MDJson -InputObject $o -Depth 2 -Compress
    if ($Json) { $t = $t.Substring(0, $t.Length - 1) + ',"Dados":' + $Json + '}' }
    $arq = Join-Path (Get-MDSocOrderFolder) "$Id.res.json"
    [IO.File]::WriteAllText("$arq.novo", $t, (New-Object Text.UTF8Encoding($false)))
    Move-MDFileInto "$arq.novo" $arq
}

function ConvertTo-MDEpoch([datetime]$Data) { return [long]($Data.ToUniversalTime() - (New-Object datetime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc))).TotalMilliseconds }

function Start-MDSocJob([long]$Id) {
    $mod = [string]$ExecutionContext.SessionState.Module.ModuleBase
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if ($env:MAISDETECT_HOME -and -not [IO.File]::Exists($exe)) { $exe = (Get-Process -Id $PID).Path }
    $i = New-Object Diagnostics.ProcessStartInfo($exe, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"Import-Module '$($mod.Replace("'", "''"))\MaisDetect.Protect.psd1'; Invoke-MDSocJob -Id $Id`"")
    $i.UseShellExecute = $false; $i.CreateNoWindow = $true
    $i.WorkingDirectory = $mod
    return [Diagnostics.Process]::Start($i)
}

function Step-MDSocOrder {
    # Um passo das ordens, a cada volta da Sentinela. Nunca espera a rede nem a ordem em execução.
    param([hashtable]$Soc)
    $o = $Soc.Ordens
    $agora = Get-Date
    # Isolamento vencido: volta mesmo sem SOC. A tarefa agendada e a tarefa periódica fazem o mesmo se a Sentinela parar.
    if ($agora -ge $o.ProxPrazo) {
        $o.ProxPrazo = $agora.AddSeconds(15)
        $iso = Get-MDSocIsolation
        if ($iso -and $agora -ge $iso.Ate) { try { Restore-MDSocNetwork -Motivo 'o prazo acabou' } catch { Write-MDLog "SOC: volta à rede: $($_.Exception.Message)" } }
    }
    $pasta = Get-MDSocOrderFolder
    if ($o.Proc) {
        $morreu = $o.Proc.HasExited
        if (-not $morreu -and ($agora - $o.Desde).TotalMinutes -ge 16) { try { $o.Proc.Kill() } catch { }; $morreu = $true }
        if ($morreu) {
            # Toda ordem deixa resultado; se o processo caiu antes, a equipe precisa saber.
            if (-not [IO.File]::Exists((Join-Path $pasta "$($o.Id).fim"))) { Write-MDSocResult -Id $o.Id -Estado 'Falhou' -Texto 'A ação parou no meio nesta máquina. Confira a tela Logs do Mais Detect dela.' }
            foreach ($x in "$($o.Id).fim", "$($o.Id).ordem.json") { try { [IO.File]::Delete((Join-Path $pasta $x)) } catch { } }
            try { $o.Proc.Dispose() } catch { }
            $o.Proc = $null
        }
    }
    if (-not $o.Proc -and $o.Fila.Count -gt 0) {
        $x = $o.Fila.Dequeue()
        try {
            [IO.File]::WriteAllText((Join-Path $pasta "$($x.Id).ordem.json"), (ConvertTo-MDJson -InputObject $x -Depth 5 -Compress), (New-Object Text.UTF8Encoding($false)))
            $o.Id = [long]$x.Id; $o.Desde = $agora; $o.Consulta = ($script:MDSocConsulta -contains [string]$x.Tipo)
            $o.Proc = Start-MDSocJob ([long]$x.Id)
        } catch {
            $o.Proc = $null
            Write-MDLog "SOC: ordem $($x.Id) não iniciou: $($_.Exception.Message)"
            Write-MDSocResult -Id ([long]$x.Id) -Estado 'Falhou' -Texto "A máquina não conseguiu iniciar a ação: $($_.Exception.Message)"
        }
    }
    if (-not $Soc.Cfg -or -not (Get-MDField $Soc.Cfg 'Url') -or -not (Get-MDField $Soc.Cfg 'Chave') -or -not (Get-MDField $Soc.Cfg 'Pin') -or (Get-MDField $Soc.Cfg 'Aguardando') -or -not ('MaisDetect.CentralHttp' -as [type])) { return }
    $url = ([string]$Soc.Cfg.Url).TrimEnd('/')

    # Resultados
    if ($o.Manda) {
        if ($o.Manda.IsCompleted) {
            $r = @('0', '')
            try { $r = $o.Manda.Result } catch { }
            $o.Manda = $null; $o.ProxManda = $agora
            if ($r[0] -in '200', '400', '413') {
                # O arquivo pode ter sido trocado por um andamento mais novo enquanto este ia: aí ele vai no próximo.
                foreach ($x in $o.Mandou) { try { if ([IO.File]::ReadAllText($x[0]) -eq $x[1]) { [IO.File]::Delete($x[0]) } } catch { } }
                if ($r[0] -ne '200') { Write-MDLog "SOC: resultado de ordem recusado ($($r[0]))." }
            } else { $o.ProxManda = $agora.AddSeconds(10) }
            $o.Mandou = @()
        }
    } elseif ($agora -ge $o.ProxManda) {
        $o.ProxManda = $agora.AddMilliseconds(700)
        $textos = New-Object System.Collections.Generic.List[string]; $lista = @(); $soma = 0
        foreach ($f in @([IO.Directory]::GetFiles($pasta, '*.res.json'))) {
            $t = ''
            try { $t = [IO.File]::ReadAllText($f) } catch { continue }
            if ($textos.Count -gt 0 -and ($soma + $t.Length) -gt 700000) { break }
            $soma += $t.Length; $textos.Add($t); $lista += , @($f, $t)
        }
        if ($textos.Count -gt 0) {
            $o.Mandou = $lista
            $o.Manda = [MaisDetect.CentralHttp]::Enviar("$url/api/v1/resultado", [string]$Soc.Cfg.Chave, [string]$Soc.Cfg.Pin, '{"Itens":[' + [string]::Join(',', $textos.ToArray()) + ']}')
        }
    }

    # Espera por ordens
    if ($o.Tarefa) {
        if (-not $o.Tarefa.IsCompleted) { return }
        $r = @('0', '')
        try { $r = $o.Tarefa.Result } catch { }
        $o.Tarefa = $null
        if ($r[0] -eq '200') {
            $o.Falhas = 0; $o.Prox = $agora
            try { Add-MDSocOrder -Soc $Soc -Texto $r[1] } catch { $o.Prox = $agora.AddSeconds(30); Write-MDLog "SOC: ordem ilegível: $($_.Exception.Message)" }
        } else {
            $o.Falhas++
            $esp = [Math]::Min(300, 10 * $o.Falhas) + (Get-Random -Minimum 0 -Maximum 15)
            if ($r[0] -in '401', '403') { $esp = 1800 }
            elseif ($r[0] -eq '404') { $esp = 3600 }   # SOC anterior à 0.2.0
            $o.Prox = $agora.AddSeconds($esp)
        }
        return
    }
    if ((Get-MDField $Soc.Cfg 'RecusarAcoes') -or $agora -lt $o.Prox) { return }
    $ate = [long]0
    $iso = Get-MDSocIsolation
    if ($iso) { $ate = ConvertTo-MDEpoch $iso.Ate }
    $o.Tarefa = [MaisDetect.CentralHttp]::Esperar("$url/api/v1/ordens", [string]$Soc.Cfg.Chave, [string]$Soc.Cfg.Pin, "{`"Ultima`":$($o.Ultima),`"Isolada`":$ate}", 75000)
}

function Add-MDSocOrder {
    # Guarda o número antes de fazer: se a máquina cair no meio, a ordem não se repete quando ela voltar.
    param([hashtable]$Soc, [string]$Texto)
    $o = $Soc.Ordens
    $j = $Texto | ConvertFrom-Json
    foreach ($x in @(Get-MDField $j 'Ordens')) {
        if (-not $x) { continue }
        $id = [long](Get-MDField $x 'Id'); $tipo = [string](Get-MDField $x 'Tipo')
        if ($id -le $o.Ultima) { continue }
        [IO.File]::WriteAllText((Join-Path (Get-MDSocOrderFolder) 'ultima.txt'), "$id")
        $o.Ultima = $id
        # A pessoa pode ter desligado as ações enquanto a conexão esperava.
        $c = [IO.File]::ReadAllText((Get-MDSocConfigPath)) | ConvertFrom-Json
        if (Get-MDField $c 'RecusarAcoes') { Write-MDSocResult -Id $id -Estado 'Falhou' -Texto 'Esta máquina não aceita mais ações do SOC.'; continue }
        if (-not $script:MDSocTitulo.ContainsKey($tipo) -and $script:MDSocConsulta -notcontains $tipo) { Write-MDSocResult -Id $id -Estado 'Falhou' -Texto 'O Mais Detect desta máquina não conhece esta ação. Atualize-o.'; continue }
        $ordem = [pscustomobject]@{ Id = $id; Tipo = $tipo; Par = (Get-MDField $x 'Par'); Motivo = [string](Get-MDField $x 'Motivo'); Usuario = [string](Get-MDField $x 'Usuario') }
        if ($ordem.Tipo -eq 'isolar' -and $o.Fila.Count -gt 0) {
            # Isolar passa na frente do que ainda não começou.
            $resto = $o.Fila.ToArray(); $o.Fila.Clear(); $o.Fila.Enqueue($ordem); foreach ($y in $resto) { $o.Fila.Enqueue($y) }
        } else { $o.Fila.Enqueue($ordem) }
        # Consulta em andamento não segura uma ação.
        if ($o.Proc -and $o.Consulta -and $script:MDSocConsulta -notcontains $tipo) {
            try { $o.Proc.Kill() } catch { }
        }
    }
}

function Invoke-MDSocJob {
    <#
    .SYNOPSIS
        Executa uma ordem do SOC já recebida (processo à parte, aberto pela Sentinela).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][long]$Id)
    $pasta = Get-MDSocOrderFolder
    $x = [IO.File]::ReadAllText((Join-Path $pasta "$Id.ordem.json")) | ConvertFrom-Json
    $tipo = [string]$x.Tipo
    $quem = "SOC: $($x.Usuario)"
    $h = @{ Id = $Id; Estado = 'Feita' }
    $acao = $script:MDSocTitulo[$tipo]
    try {
        [void](Import-MDNative -SemCompilar)
        $r = Invoke-MDSocAction -Tipo $tipo -Par $x.Par -Motivo ([string]$x.Motivo) -Quem $quem -Id $Id
        foreach ($k in @($r.Keys)) { $h[$k] = $r[$k] }
        if ($acao) { Write-MDRegistro -Tipo 'SOC' -Acao $acao -Mensagem "$($h['Texto']) Motivo: $($x.Motivo)." -Usuario $quem -Referencia "$Id" }
    } catch {
        $h['Estado'] = 'Falhou'; $h['Texto'] = "$($_.Exception.Message)"
        if ($acao) { Write-MDRegistro -Tipo 'SOC' -Gravidade 'Alerta' -Acao 'Não conseguiu' -Mensagem "${acao}: $($_.Exception.Message) Motivo do pedido: $($x.Motivo)." -Usuario $quem -Referencia "$Id" }
        else { Write-MDLog "SOC: consulta '$tipo': $($_.Exception.Message)" }
    }
    if (-not $h['JaDeixou']) { [void]$h.Remove('JaDeixou'); Write-MDSocResult @h }
    [IO.File]::WriteAllText((Join-Path $pasta "$Id.fim"), '')
}

function Invoke-MDSocAction {
    # Devolve Texto e, se houver, Json (dados), Isolada, Estado. Erro = não foi feito, com a explicação.
    param([string]$Tipo, $Par, [string]$Motivo, [string]$Quem, [long]$Id)
    $p = @{}
    if ($Par) { foreach ($q in $Par.PSObject.Properties) { $p[$q.Name] = $q.Value } }
    switch ($Tipo) {
        'listar' { return @{ Texto = ''; Json = (Get-MDSocList ([string]$p['Que'])) } }
        'logs' {
            $r = Get-MDRegistro -De (Get-Date).AddDays(1 - [int]$p['Dias']).ToString('yyyy-MM-dd') -Texto ([string]$p['Texto']) -Quantos 200
            return @{ Texto = ''; Json = (ConvertTo-MDJson -InputObject $r -Depth 4 -Compress) }
        }
        'isolar' {
            $ate = Set-MDSocIsolation -Horas ([int]$p['Horas']) -Motivo $Motivo -Quem $Quem
            return @{ Texto = "Máquina isolada da rede até $($ate.ToString('dd/MM HH:mm')). Ela só conversa com o SOC."; Isolada = (ConvertTo-MDEpoch $ate) }
        }
        'liberar' {
            if (-not (Get-MDSocIsolation)) { return @{ Texto = 'A máquina já estava na rede.'; Isolada = 0 } }
            Restore-MDSocNetwork -Motivo "pedido por $Quem"
            return @{ Texto = 'A máquina voltou à rede.'; Isolada = 0 }
        }
        'encerrar' { return @{ Texto = (Stop-MDSocProgram -Id ([int]$p['Pid']) -Inicio ([string]$p['Inicio']) -Nome ([string]$p['Nome'])) } }
        'desinstalar' { return @{ Texto = (Uninstall-MDSocProgram -Chave ([string]$p['Chave']) -Nome ([string]$p['Nome']) -Ordem $Id) } }
        'sessao' { return @{ Texto = (Close-MDSocSession -Sessao ([int]$p['Sessao']) -Usuario ([string]$p['Usuario'])) } }
        'bloquearip' {
            $ip = [string]$p['Ip']
            $meus = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { $_.GetIPProperties().UnicastAddresses } | ForEach-Object { [string]$_.Address })
            if ($meus -contains $ip) { throw "O IP $ip é desta própria máquina." }
            if (@(Get-MDSocServerIp) -contains $ip) { throw "O IP $ip é o do SOC. Bloquear cortaria a conversa com ele." }
            $q = "$Motivo (pedido por $Quem)"
            if (@(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' -and $_.Alvo -eq $ip }).Count -gt 0) { return @{ Texto = "O IP $ip já estava bloqueado." } }
            $a = Block-MDRemoteIP -Ip $ip -Motivo $q -DuracaoHoras ([int]$p['Horas']) -Confirm:$false -WarningAction SilentlyContinue -ErrorAction Stop
            if (-not $a) { throw "O IP $ip está na lista de liberados desta máquina. Tire-o de lá antes de bloquear." }
            $ate = 'sem prazo para sair'
            if ([int]$p['Horas'] -gt 0) { $ate = "até $((Get-Date).AddHours([int]$p['Horas']).ToString('dd/MM HH:mm'))" }
            return @{ Texto = "IP $ip bloqueado, $ate." }
        }
        'desbloquearip' {
            $l = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' -and $_.Alvo -eq [string]$p['Ip'] })
            if ($l.Count -eq 0) { return @{ Texto = "O IP $($p['Ip']) não estava bloqueado nesta máquina." } }
            foreach ($a in $l) { Unblock-MDIP -Id $a.Id -Confirm:$false -ErrorAction Stop }
            return @{ Texto = "IP $($p['Ip']) desbloqueado." }
        }
        'reiniciar' {
            $s = & (Join-Path $env:SystemRoot 'System32\shutdown.exe') /r /t 60 /d p:4:1 /c 'A equipe de suporte vai reiniciar esta máquina em 1 minuto. Salve o que estiver aberto.' 2>&1
            if ($LASTEXITCODE -ne 0) { throw "O Windows não aceitou reiniciar: $("$s".Trim())" }
            return @{ Texto = 'A máquina avisou os usuários e reinicia em 1 minuto.' }
        }
        'evidencias' { return @{ Texto = 'Evidências coletadas: programas, conexões, logins, inicialização, tarefas e os últimos registros.'; Json = (Get-MDSocEvidence) } }
        'regra' {
            $n = [int]$p['Regra']; $e = [string]$p['Estagio']
            [void](Set-MDRule -Estagios @{ $n = $e } -Usuario $Quem -Confirm:$false -ErrorAction Stop)
            return @{ Texto = "Regra $n em '$e'. Vale em até 30 segundos." }
        }
        { $_ -in 'analise', 'pararanalise', 'limpeza', 'conta' } { return (Send-MDSocPanelOrder -Tipo $Tipo -Par $Par -Quem $Quem -Id $Id) }
        default { throw 'O Mais Detect desta máquina não conhece esta ação. Atualize-o.' }
    }
}

function Send-MDSocPanelOrder {
    # Análise, limpeza e contas são do motor do painel (MaisDetect.ps1): o pedido vai por arquivo, numa pasta onde só administrador grava.
    param([string]$Tipo, $Par, [string]$Quem, [long]$Id)
    $arq = Join-Path (Get-MDSocOrderFolder) 'painel.pedido.json'
    $o = [pscustomobject]@{ Id = $Id; Tipo = $Tipo; Par = $Par; Quem = $Quem }
    [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject $o -Depth 5 -Compress), (New-Object Text.UTF8Encoding($false)))
    Move-MDFileInto "$arq.novo" $arq
    # O motor apaga o pedido quando pega. Ele pode estar no meio de uma verificação.
    for ($i = 0; $i -lt 480; $i++) {
        if (-not [IO.File]::Exists($arq)) { return @{ JaDeixou = $true; Texto = 'Pedido entregue ao Mais Detect.' } }
        Start-Sleep -Milliseconds 250
    }
    try { [IO.File]::Delete($arq) } catch { }
    throw 'O painel do Mais Detect não respondeu nesta máquina em 2 minutos. Ele pode estar parado.'
}

# ---- isolamento

function Get-MDSocIsolationPath { Join-Path (Get-MDDataPath) 'isolamento.json' }

function Get-MDSocIsolation {
    <#
    .SYNOPSIS
        Isolamento pedido pelo SOC em vigor nesta máquina (Ate, Id, Quem, Motivo), ou nada.
    #>
    [CmdletBinding()]
    param()
    $arq = Get-MDSocIsolationPath
    if (-not [IO.File]::Exists($arq)) { return $null }
    try {
        $j = [IO.File]::ReadAllText($arq) | ConvertFrom-Json
        $ate = [datetime]::ParseExact([string](Get-MDField $j 'AteTicks'), 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal').ToLocalTime()
        return [pscustomobject]@{ Ate = $ate; Id = [string](Get-MDField $j 'Id'); Quem = [string](Get-MDField $j 'Quem'); Motivo = [string](Get-MDField $j 'Motivo'); Desligados = @(Get-MDField $j 'Desligados' | Where-Object { $_ }) }
    } catch {
        # Arquivo estragado não pode prender a máquina fora da rede.
        return [pscustomobject]@{ Ate = [datetime]::MinValue; Id = ''; Quem = ''; Motivo = ''; Desligados = @() }
    }
}

function Save-MDSocIsolation([datetime]$Ate, [string]$Id, [string]$Quem, [string]$Motivo, [string[]]$Desligados) {
    $arq = Get-MDSocIsolationPath
    $t = $Ate.ToUniversalTime().ToString('yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture)
    $o = [pscustomobject]@{ AteTicks = $t; Id = $Id; Quem = $Quem; Motivo = $Motivo; Desligados = [string[]]@($Desligados | Where-Object { $_ }) }
    [IO.File]::WriteAllText("$arq.novo", (ConvertTo-MDJson -InputObject $o -Depth 3 -Compress), (New-Object Text.UTF8Encoding($false)))
    Move-MDFileInto "$arq.novo" $arq
}

function ConvertTo-MDIpNumber([string]$Ip) {
    $b = [Net.IPAddress]::Parse($Ip).GetAddressBytes()
    return ([long]$b[0] * 16777216 + [long]$b[1] * 65536 + [long]$b[2] * 256 + [long]$b[3])
}
function ConvertFrom-MDIpNumber([long]$N) { return "$([Math]::Floor($N / 16777216) % 256).$([Math]::Floor($N / 65536) % 256).$([Math]::Floor($N / 256) % 256).$($N % 256)" }

function Get-MDIpRest([string[]]$Fora) {
    # Todo o IPv4 menos os endereços informados e o 127.x, em faixas que o firewall entende.
    $l = @([pscustomobject]@{ A = (ConvertTo-MDIpNumber '127.0.0.0'); B = (ConvertTo-MDIpNumber '127.255.255.255') })
    foreach ($i in @($Fora | Where-Object { $_ } | Select-Object -Unique)) { $n = ConvertTo-MDIpNumber $i; $l += [pscustomobject]@{ A = $n; B = $n } }
    $r = @(); $de = [long]0
    foreach ($x in @($l | Sort-Object A)) {
        if ($x.A -gt $de) { $r += "$(ConvertFrom-MDIpNumber $de)-$(ConvertFrom-MDIpNumber ($x.A - 1))" }
        if ($x.B + 1 -gt $de) { $de = $x.B + 1 }
    }
    if ($de -le 4294967295) { $r += "$(ConvertFrom-MDIpNumber $de)-255.255.255.255" }
    return $r
}

function Get-MDSocServerIp {
    # IPv4 do SOC configurado nesta máquina.
    $arq = Get-MDSocConfigPath
    if (-not [IO.File]::Exists($arq)) { return @() }
    $u = [uri][string]([IO.File]::ReadAllText($arq) | ConvertFrom-Json).Url
    $ip = $null
    if ([Net.IPAddress]::TryParse($u.Host, [ref]$ip)) { return @([string]$ip) }
    try { return @([Net.Dns]::GetHostAddresses($u.Host) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { [string]$_ }) } catch { return @() }
}

function Set-MDSocIsolation {
    # Corta tudo no Firewall do Windows, menos a conversa com o SOC. Regra de bloqueio vence qualquer liberação que já exista.
    param([int]$Horas, [string]$Motivo, [string]$Quem)
    $ate = (Get-Date).AddHours($Horas)
    $ja = Get-MDSocIsolation
    if ($ja -and @(Get-NetFirewallRule -Group $script:MDIsolaGrupo -ErrorAction SilentlyContinue).Count -gt 0) {
        Save-MDSocIsolation -Ate $ate -Id $ja.Id -Quem $Quem -Motivo $Motivo -Desligados $ja.Desligados
        Register-MDSocReturnTask $ate
        return $ate
    }
    $cfg = [IO.File]::ReadAllText((Get-MDSocConfigPath)) | ConvertFrom-Json
    $u = [uri][string]$cfg.Url
    $lit = $null
    $nome = -not [Net.IPAddress]::TryParse($u.Host, [ref]$lit)
    $soc = @(Get-MDSocServerIp)
    if ($soc.Count -eq 0) { throw "Não achei o IP do SOC ($($u.Host)). A máquina não foi isolada, porque ficaria sem contato." }
    $meus = @(); $infra = @(); $dns = @()
    foreach ($placa in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ([string]$placa.OperationalStatus -ne 'Up') { continue }
        $pr = $placa.GetIPProperties()
        foreach ($a in $pr.UnicastAddresses) { $meus += [string]$a.Address }
        foreach ($a in $pr.DhcpServerAddresses) { if ($a.AddressFamily -eq 'InterNetwork' -and [string]$a -ne '255.255.255.255') { $infra += [string]$a } }
        if ($nome) { foreach ($a in $pr.DnsAddresses) { if ($a.AddressFamily -eq 'InterNetwork') { $dns += [string]$a } } }
    }
    foreach ($s in $soc) { if ($meus -contains $s -or $s -like '127.*') { throw 'Esta é a máquina onde o SOC está instalado. Isolar cortaria o SOC de todas as outras.' } }
    $infra = @(@($infra) + @($dns) + '255.255.255.255' | Where-Object { $_ -notlike '127.*' } | Select-Object -Unique)

    # Firewall parado ou desligado não bloqueia nada: liga, e guarda o que estava desligado para voltar como era.
    $sv = Get-Service -Name 'MpsSvc' -ErrorAction Stop
    if ([string]$sv.Status -ne 'Running') {
        try { Set-Service -Name 'MpsSvc' -StartupType Automatic -ErrorAction Stop; Start-Service -Name 'MpsSvc' -ErrorAction Stop }
        catch { throw "O serviço do Firewall do Windows está parado e não ligou ($($_.Exception.Message)). Sem ele não dá para isolar." }
    }
    $desl = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { [string]$_.Enabled -ne 'True' } | ForEach-Object { [string]$_.Name })
    $pol = Import-MDPolicy
    # O caminho de volta fica pronto antes de cortar qualquer coisa.
    Save-MDSocIsolation -Ate $ate -Id '' -Quem $Quem -Motivo $Motivo -Desligados $desl
    try {
        Register-MDSocReturnTask $ate
        $porta = $u.Port
        $c = @{ Action = 'Block'; Profile = 'Any'; Enabled = 'True'; Group = $script:MDIsolaGrupo; ErrorAction = 'Stop' }
        $n = 'Mais Detect: máquina isolada pelo SOC'
        # Saída: nada para fora do SOC e do que mantém o endereço da máquina (DHCP e, se o SOC tem nome, DNS)
        [void](New-NetFirewallRule @c -DisplayName "$n (saída)" -Direction Outbound -RemoteAddress (Get-MDIpRest (@($soc) + $infra)))
        [void](New-NetFirewallRule @c -DisplayName "$n (saída IPv6)" -Direction Outbound -RemoteAddress '::2-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '8000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
        $so = @($infra | Where-Object { $soc -notcontains $_ })
        $tcp = '1-65535'; $udp = '1-66', '68-65535'
        if ($nome) { $tcp = '1-52', '54-65535'; $udp = '1-52', '54-66', '68-65535' }
        [void](New-NetFirewallRule @c -DisplayName "$n (rede TCP)" -Direction Outbound -Protocol TCP -RemotePort $tcp -RemoteAddress $so)
        [void](New-NetFirewallRule @c -DisplayName "$n (rede UDP)" -Direction Outbound -Protocol UDP -RemotePort $udp -RemoteAddress $so)
        # Com o próprio servidor do SOC, só a porta dele
        $f = @(); $abre = @([int]$porta); if ($nome) { $abre += 53 }
        $de = 1; foreach ($x in @($abre | Sort-Object -Unique)) { if ($x -gt $de) { $f += "$de-$($x - 1)" }; $de = $x + 1 }; if ($de -le 65535) { $f += "$de-65535" }
        [void](New-NetFirewallRule @c -DisplayName "$n (SOC TCP)" -Direction Outbound -Protocol TCP -RemotePort $f -RemoteAddress $soc)
        [void](New-NetFirewallRule @c -DisplayName "$n (SOC UDP)" -Direction Outbound -Protocol UDP -RemotePort $udp -RemoteAddress $soc)
        # Entrada: ninguém, nem quem já estava liberado. A porta 68 é a resposta do DHCP.
        $todos = Get-MDIpRest @()
        [void](New-NetFirewallRule @c -DisplayName "$n (entrada TCP)" -Direction Inbound -Protocol TCP -RemoteAddress $todos)
        [void](New-NetFirewallRule @c -DisplayName "$n (entrada UDP)" -Direction Inbound -Protocol UDP -LocalPort '1-67', '69-65535' -RemoteAddress $todos)
        [void](New-NetFirewallRule @c -DisplayName "$n (entrada ICMP)" -Direction Inbound -Protocol ICMPv4 -RemoteAddress $todos)
        [void](New-NetFirewallRule @c -DisplayName "$n (entrada IPv6)" -Direction Inbound -RemoteAddress '::2-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '8000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
        if ($desl.Count -gt 0) { Set-NetFirewallProfile -Name $desl -Enabled True -ErrorAction Stop }
        # Política do domínio pode mandar ignorar regras locais ou manter o firewall desligado: aí o bloqueio não existe de verdade.
        foreach ($pf in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            if ([string]$pf.Enabled -ne 'True') { throw "a política do domínio mantém o Firewall do Windows desligado (perfil $($pf.Name))" }
            if ([string]$pf.AllowLocalFirewallRules -eq 'False') { throw "a política do domínio manda ignorar regras locais do Firewall (perfil $($pf.Name))" }
        }
        $ok = $false
        for ($i = 0; $i -lt 5 -and -not $ok; $i++) {
            if ($i -gt 0) { Start-Sleep -Seconds 2 }
            $r = [MaisDetect.CentralHttp]::Enviar("$(([string]$cfg.Url).TrimEnd('/'))/api/v1/resultado", [string]$cfg.Chave, [string]$cfg.Pin, '{"Itens":[]}').Result
            $ok = ($r[0] -eq '200')
        }
        if (-not $ok) { throw "com o isolamento ligado a máquina perdeu o contato com o SOC ($($r[1]))" }
        $e = Add-MDJournalEntry -Tipo 'IsolamentoSoc' -Alvo 'Rede' -ClientId $pol.ClientId -Motivo "$Motivo (pedido por $Quem)" -ExpiraEm $ate -Desfazer @{ Grupo = $script:MDIsolaGrupo }
        Save-MDSocIsolation -Ate $ate -Id $e.Id -Quem $Quem -Motivo $Motivo -Desligados $desl
        Send-MDUserNotice 'A equipe de suporte isolou esta máquina da rede por segurança. Fale com o suporte.'
        return $ate
    } catch {
        $m = $_.Exception.Message
        try { Remove-MDSocIsolation } catch { Write-MDLog "SOC: volta à rede depois de falha: $($_.Exception.Message)" }
        throw "A máquina não foi isolada e continua na rede: $m."
    }
}

function Send-MDUserNotice([string]$Texto) {
    # Aviso na tela de quem está com sessão aberta. Edição sem o msg.exe fica sem o aviso.
    $m = Join-Path $env:SystemRoot 'System32\msg.exe'
    if ([IO.File]::Exists($m)) { try { & $m '*' '/TIME:300' $Texto 2>&1 | Out-Null } catch { } }
}

function Register-MDSocReturnTask([datetime]$Ate) {
    # Volta à rede na hora marcada mesmo com a Sentinela e o SOC parados. Se o módulo não abrir, tira as regras direto.
    $mod = [string]$ExecutionContext.SessionState.Module.ModuleBase
    $g = $script:MDIsolaGrupo
    $cmd = "try { Import-Module '$($mod.Replace("'", "''"))\MaisDetect.Protect.psd1' -ErrorAction Stop; Restore-MDSocNetwork -SoVencido -Motivo 'o prazo acabou' } catch { Get-NetFirewallRule -Group '$g' -ErrorAction SilentlyContinue | Remove-NetFirewallRule }"
    $arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$cmd`""
    $quando = $Ate.AddSeconds(5).ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $xml = (New-MDTaskXml -Argumentos $arg -LimiteMinutos 10 -Descricao 'Mais Detect: volta esta máquina à rede quando acaba o isolamento pedido pelo SOC').Replace('<Triggers></Triggers>', "<Triggers><TimeTrigger><StartBoundary>$quando</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>")
    [void](Start-MDScheduler)
    $erro = ''
    foreach ($l in @(Get-MDTaskPlace $script:MDIsolaTarefa)) { try { Register-MDTaskCom $l.Pasta $l.Nome $xml; return } catch { $erro = "$($_.Exception.Message)" } }
    # A Sentinela e a tarefa periódica também conferem o prazo.
    Write-MDLog "SOC: a tarefa de volta à rede não foi criada ($erro). O prazo fica com a Sentinela e a tarefa periódica."
}

function Remove-MDSocIsolation {
    # Tira as regras e deixa o firewall como estava. O arquivo sai por último: enquanto existir, alguém ainda vai tentar de novo.
    $iso = Get-MDSocIsolation
    $l = @(Get-NetFirewallRule -Group $script:MDIsolaGrupo -ErrorAction SilentlyContinue)
    if ($l.Count -gt 0) { $l | Remove-NetFirewallRule -ErrorAction Stop }
    if (@(Get-NetFirewallRule -Group $script:MDIsolaGrupo -ErrorAction SilentlyContinue).Count -gt 0) { throw 'o Firewall do Windows não tirou as regras do isolamento' }
    if ($iso -and $iso.Desligados.Count -gt 0) { Set-NetFirewallProfile -Name $iso.Desligados -Enabled False -ErrorAction Stop }
    foreach ($t in @(Get-MDTaskPlace $script:MDIsolaTarefa)) { try { Remove-MDSchedulerTask $t } catch { } }
    [IO.File]::Delete((Get-MDSocIsolationPath))
}

function Restore-MDSocNetwork {
    <#
    .SYNOPSIS
        Volta à rede uma máquina isolada pelo SOC. Pode ser usado na própria máquina, por um administrador.
    #>
    [CmdletBinding()]
    param([string]$Motivo = 'pedido nesta máquina', [switch]$SoVencido)
    $iso = Get-MDSocIsolation
    if ($SoVencido -and $iso -and (Get-Date) -lt $iso.Ate) { return }   # renovado depois que a tarefa foi criada
    Remove-MDSocIsolation
    Invoke-MDJournalLocked {
        $todos = @(Read-MDJournal); $mudou = $false
        foreach ($e in $todos) { if ($e.Tipo -eq 'IsolamentoSoc' -and $e.Status -eq 'Ativa') { $e.Status = 'Desfeita'; $e.DesfeitoEm = (Get-Date).ToString('o'); $mudou = $true } }
        if ($mudou) { Write-MDJournal $todos }
    }
    Write-MDRegistro -Tipo 'SOC' -Acao 'Voltou à rede' -Mensagem "O isolamento desta máquina terminou: $Motivo."
}

# ---- programas, aplicativos e sessões

function Get-MDProcessTicks($Processo) { return $Processo.StartTime.ToUniversalTime().Ticks }

function Stop-MDSocProgram([int]$Id, [string]$Inicio, [string]$Nome) {
    $p = Get-Process -Id $Id -ErrorAction SilentlyContinue
    if (-not $p) { return "$Nome já não estava rodando." }
    $t = [long]0
    try { $t = Get-MDProcessTicks $p } catch { throw "O Windows não deixa mexer em $Nome." }
    # O número do processo pode ter passado para outro programa desde que a lista foi aberta.
    if ([Math]::Abs($t - [long]$Inicio) -gt 20000000) { return "$Nome já não estava rodando." }
    $cam = ''
    try { $cam = [string]$p.Path } catch { }
    if ((Test-MDProtectedProcess $p) -or $p.ProcessName -in 'svchost', 'dwm', 'fontdrvhost', 'Registry', 'Memory Compression') { throw "$Nome é parte do Windows. Encerrar derrubaria a máquina." }
    if ((Test-MDOwnProgram $cam) -or (Test-MDSocOwnProcess $Id)) { throw 'Este programa é o próprio Mais Detect.' }
    try { $p.Kill() } catch { throw "O Windows não deixou encerrar $Nome ($($_.Exception.Message))." }
    if (-not $p.WaitForExit(15000)) { throw "$Nome recebeu a ordem de encerrar e continua rodando." }
    $volta = ''
    Start-Sleep -Seconds 2
    if (@(Get-Process -Name $p.ProcessName -ErrorAction SilentlyContinue | Where-Object { try { (Get-MDProcessTicks $_) -gt $t } catch { $false } }).Count -gt 0) { $volta = ' Outra cópia abriu logo depois: algo está religando o programa.' }
    return "$Nome encerrado (processo $Id).$volta"
}

function Test-MDSocOwnProcess([int]$Id) {
    if ($Id -eq $PID) { return $true }
    try { $c = Get-CimInstance Win32_Process -Filter "ProcessId=$Id" -OperationTimeoutSec 15 -ErrorAction Stop; return ([string]$c.CommandLine -match '(?i)MaisDetect\.Protect\.psd1|\\MaisDetect\\MaisDetect(\.Janela)?\.ps1') } catch { return $false }
}

$script:MDUninstRaiz = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')

function Get-MDSocApp {
    # Aplicativos instalados para todos. Chave = onde está no registro, para a ordem apontar um só.
    $l = @()
    for ($i = 0; $i -lt $script:MDUninstRaiz.Count; $i++) {
        foreach ($k in @(Get-ChildItem -LiteralPath $script:MDUninstRaiz[$i] -ErrorAction SilentlyContinue)) {
            if (-not $k) { continue }
            $nome = [string]$k.GetValue('DisplayName')
            if (-not $nome -or $k.GetValue('SystemComponent') -eq 1 -or $k.GetValue('ParentKeyName')) { continue }
            $modo = Get-MDUninstallCommand $k
            $q = [string]$k.GetValue('InstallDate')
            if ($q -match '^(\d{4})(\d\d)(\d\d)$') { $q = "$($Matches[1])-$($Matches[2])-$($Matches[3])" } else { $q = '' }
            $mb = 0; if ($k.GetValue('EstimatedSize')) { $mb = [Math]::Round([double]$k.GetValue('EstimatedSize') / 1024) }
            $sozinho = [bool]$modo
            $l += [pscustomobject]@{ Chave = "$i|$($k.PSChildName)"; Nome = $nome; Versao = [string]$k.GetValue('DisplayVersion'); Fabricante = [string]$k.GetValue('Publisher'); Instalado = $q; MB = $mb; Sozinho = $sozinho }
        }
    }
    $visto = @{}
    return @($l | Sort-Object Nome, Versao | Where-Object { $c = "$($_.Nome)|$($_.Versao)"; if ($visto.ContainsKey($c)) { $false } else { $visto[$c] = $true; $true } })
}

function Split-MDCommand([string]$Linha) {
    # Separa programa e argumentos. '' quando não dá para ter certeza de onde o programa acaba.
    $t = [Environment]::ExpandEnvironmentVariables($Linha.Trim())
    if ($t -match '^"([^"]+)"\s*(.*)$') { return @($Matches[1], $Matches[2]) }
    if ($t -match '(?i)^(.+?\.exe)(\s+.*)?$') { $a = ''; if ($Matches[2]) { $a = $Matches[2].Trim() }; return @($Matches[1], $a) }
    return @('', '')
}

function Get-MDUninstallCommand($Chave) {
    # Programa e argumentos para remover sem perguntas, ou $null quando o aplicativo não oferece esse jeito.
    $un = [string]$Chave.GetValue('UninstallString'); $quieto = [string]$Chave.GetValue('QuietUninstallString')
    $cod = ''
    if ($Chave.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' -and ($Chave.GetValue('WindowsInstaller') -eq 1 -or $un -match '(?i)msiexec')) { $cod = $Chave.PSChildName }
    elseif ($un -match '(?i)msiexec(\.exe)?"?\s.*(\{[0-9A-Fa-f-]{36}\})') { $cod = $Matches[2] }
    if ($cod) { return @((Join-Path $env:SystemRoot 'System32\msiexec.exe'), "/x $cod /qn /norestart") }
    if ($quieto) { $c = Split-MDCommand $quieto; if ($c[0]) { return $c } }
    $c = Split-MDCommand $un
    if (-not $c[0] -or -not [IO.File]::Exists($c[0])) { return $null }
    if ([IO.Path]::GetFileName($c[0]) -match '(?i)^unins\d{3}\.exe$') { return @($c[0], '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART') }   # Inno Setup
    # NSIS diz quem é no próprio arquivo
    try {
        $fs = New-Object IO.FileStream($c[0], [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try { $b = New-Object byte[] ([int][Math]::Min(300000, $fs.Length)); [void]$fs.Read($b, 0, $b.Length) } finally { $fs.Dispose() }
        if ([Text.Encoding]::ASCII.GetString($b).IndexOf('Nullsoft', [StringComparison]::Ordinal) -ge 0) { return @($c[0], "$($c[1]) /S".Trim()) }
    } catch { }
    return $null
}

function Uninstall-MDSocProgram([string]$Chave, [string]$Nome, [long]$Ordem) {
    if ($Chave -notmatch '^([01])\|([^\\/]+)$') { throw 'Aplicativo inválido.' }
    $cam = Join-Path $script:MDUninstRaiz[[int]$Matches[1]] $Matches[2]
    $k = Get-Item -LiteralPath $cam -ErrorAction SilentlyContinue
    if (-not $k) { return "$Nome já não estava instalado." }
    if ([string]$k.GetValue('DisplayName') -ne $Nome) { throw 'A lista de aplicativos mudou. Atualize e escolha de novo.' }
    if ($Nome -match '(?i)mais\s*detect') { throw 'O Mais Detect não se desinstala pelo SOC. Use a aba Sistema na própria máquina.' }
    $c = Get-MDUninstallCommand $k
    if (-not $c) { throw "$Nome não aceita ser removido sem alguém na frente da tela. Desinstale na própria máquina." }
    Write-MDSocResult -Id $Ordem -Estado 'Andamento' -Texto "Desinstalando $Nome."
    $i = New-Object Diagnostics.ProcessStartInfo($c[0], $c[1])
    $i.UseShellExecute = $false; $i.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($i)
    $limite = (Get-Date).AddMinutes(12)
    if (-not $p.WaitForExit(720000)) { throw "O desinstalador de $Nome não terminou em 12 minutos. Ele pode estar esperando uma resposta na tela." }
    $cod = $p.ExitCode
    # Muitos desinstaladores se copiam para a pasta temporária e terminam antes da hora.
    while ((Test-Path -LiteralPath $cam) -and (Get-Date) -lt $limite) {
        if ($cod -notin 0, 1641, 3010 -and ((Get-Date) - $p.ExitTime).TotalSeconds -gt 20) { break }
        if (((Get-Date) - $p.ExitTime).TotalSeconds -gt 180) { break }
        Start-Sleep -Seconds 2
    }
    if (Test-Path -LiteralPath $cam) { throw "O desinstalador de $Nome terminou (código $cod), mas o aplicativo continua na lista do Windows." }
    $r = ''
    if ($cod -in 1641, 3010) { $r = ' O Windows pede para reiniciar e concluir.' }
    return "$Nome foi desinstalado.$r"
}

function Get-MDSocSession {
    if (-not ('MaisDetect.Sessoes' -as [type])) { throw 'O componente nativo não abriu nesta máquina. Instale o Mais Detect de novo.' }
    foreach ($s in @([MaisDetect.Sessoes]::Listar())) {
        if (-not $s -or -not $s[1]) { continue }
        [pscustomobject]@{ Id = [int]$s[0]; Usuario = [string]$s[1]; Estado = [string]$s[2]; Maquina = [string]$s[3]; Ip = [string]$s[4]; Desde = [string]$s[5]; Parada = [string]$s[6] }
    }
}

function Close-MDSocSession([int]$Sessao, [string]$Usuario) {
    $s = @(Get-MDSocSession | Where-Object { $_.Id -eq $Sessao })
    if ($s.Count -eq 0 -or $s[0].Usuario -ne $Usuario) { return "A sessão de $Usuario já não estava aberta." }
    if (-not [MaisDetect.Sessoes]::Derrubar($Sessao)) { throw "O Windows não aceitou encerrar a sessão de $Usuario." }
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 500
        if (@(Get-MDSocSession | Where-Object { $_.Id -eq $Sessao -and $_.Usuario -eq $Usuario }).Count -eq 0) { return "Sessão de $Usuario encerrada." }
    }
    return "A sessão de $Usuario recebeu a ordem e ainda está fechando os programas."
}

function Get-MDSocList([string]$Que) {
    switch ($Que) {
        'programas' { $l = @(Get-MDSocProcess) }
        'aplicativos' { $l = @(Get-MDSocApp) }
        'conexoes' { $l = @(Get-MDSocConnection) }
        'logins' { $l = @(Get-MDSocLogin) }
        'bloqueados' { $l = @(Get-MDSocBlocked) }
        default { throw 'Lista desconhecida.' }
    }
    return (ConvertTo-MDJson -InputObject ([object[]]$l) -Depth 3 -Compress)
}

function Get-MDSocBlocked {
    # IPs bloqueados nesta máquina, um por um. As listas de atacantes (milhares de redes) entram só com o nome.
    $l = @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -in 'BloqueioIP', 'ListaAmeaca' } | Sort-Object CriadoEm -Descending | Select-Object -First 2000)
    foreach ($a in $l) {
        $quando = ''; $ate = ''
        try { $quando = ([datetime]$a.CriadoEm).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { }
        if ($a.ExpiraEm) { try { $ate = ([datetime]$a.ExpiraEm).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { } }
        [pscustomobject]@{ Ip = [string]$a.Alvo; Lista = ($a.Tipo -eq 'ListaAmeaca'); Motivo = [string]$a.Motivo; Quando = $quando; Ate = $ate }
    }
}

function Get-MDSocProcess {
    $dono = @{}
    if ('MaisDetect.Sessoes' -as [type]) { foreach ($x in @([MaisDetect.Sessoes]::Donos())) { if ($x) { $dono[[int]$x[0]] = [string]$x[1] } } }
    $nomes = @{}
    $a = @{}; $rel = [Diagnostics.Stopwatch]::StartNew()
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { try { $a[$p.Id] = $p.TotalProcessorTime.TotalMilliseconds } catch { } }
    $perfil = Read-MDBehaviorProfile
    $hoje = (Get-Date).Date
    $idade = 0
    try { $idade = ($hoje - [datetime]::ParseExact($perfil.Inicio, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)).TotalDays } catch { }
    $falta = 1500 - $rel.ElapsedMilliseconds
    if ($falta -gt 0) { Start-Sleep -Milliseconds $falta }
    $arqs = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        if ($p.Id -le 4) { continue }
        $cpu = 0.0; $ini = ''; $cam = ''; $desc = ''; $fab = ''
        try { if ($a.ContainsKey($p.Id)) { $cpu = [Math]::Round([Math]::Max(0, ($p.TotalProcessorTime.TotalMilliseconds - $a[$p.Id]) / $rel.ElapsedMilliseconds / [Environment]::ProcessorCount * 100), 1) } } catch { }
        try { $ini = [string](Get-MDProcessTicks $p) } catch { }
        try { $cam = [string]$p.Path } catch { }
        $sit = ''
        if ($cam) {
            if (-not $arqs.ContainsKey($cam)) {
                $d = ''; $f = ''; $s = 'Conhecido'
                try { $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($cam); $d = [string]$v.FileDescription; $f = [string]$v.CompanyName } catch { }
                if (-not (Test-MDSystemPath $cam)) {
                    $k = $perfil.Programas[$cam.ToLower()]
                    $novo = [datetime]::MinValue
                    if ($k) { try { $novo = [datetime]::ParseExact($k.Primeiro, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } catch { } }
                    else { try { $novo = [IO.File]::GetCreationTime($cam) } catch { } }
                    # Sem alguns dias de aprendizado tudo pareceria novo.
                    if (($hoje - $novo).TotalDays -le 3 -and (-not $k -or $idade -gt 5)) { $s = 'Novo' }
                }
                $arqs[$cam] = @($d, $f, $s)
            }
            $desc = $arqs[$cam][0]; $fab = $arqs[$cam][1]; $sit = $arqs[$cam][2]
        }
        $u = ''
        if ($dono.ContainsKey($p.Id)) {
            $sid = $dono[$p.Id]
            if (-not $nomes.ContainsKey($sid)) { $n = $sid; try { $n = (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1] } catch { }; $nomes[$sid] = $n }
            $u = $nomes[$sid]
        }
        $mb = [Math]::Round($p.WorkingSet64 / 1MB)
        $fixo = [bool]($cam -and ((Test-MDProtectedProcess $p) -or $p.ProcessName -in 'svchost', 'dwm', 'fontdrvhost' -or (Test-MDOwnProgram $cam))) -or -not $ini
        [pscustomobject]@{ Pid = $p.Id; Nome = "$($p.ProcessName).exe"; Descricao = $desc; Fabricante = $fab; Caminho = $cam; Usuario = $u; Sessao = $p.SessionId; Cpu = $cpu; MB = $mb; Inicio = $ini; Situacao = $sit; Fixo = $fixo }
    }
}

function Get-MDSocConnection {
    $nome = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $nome[$p.Id] = "$($p.ProcessName).exe" }
    $visto = @{}
    foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { [string]$_.State -in 'Listen', 'Established' })) {
        $r = [string]$c.RemoteAddress; $e = [string]$c.State
        if ($r -in '127.0.0.1', '::1' -or [string]$c.LocalAddress -in '127.0.0.1', '::1') { continue }
        $prog = $nome[[int]$c.OwningProcess]
        if ($e -eq 'Listen') { $k = "L|$($c.LocalPort)|$prog"; $r = ''; $rp = 0 } else { $rp = [int]$c.RemotePort; $k = "$r|$rp|$($c.LocalPort)|$prog" }
        if ($visto.ContainsKey($k)) { continue }
        $visto[$k] = $true
        if ($visto.Count -gt 2000) { break }
        [pscustomobject]@{ Programa = $prog; Pid = [int]$c.OwningProcess; Escuta = ($e -eq 'Listen'); PortaLocal = [int]$c.LocalPort; Ip = $r; Porta = $rp }
    }
}

function Get-MDSocLogin {
    # Sessões abertas agora e, abaixo, as últimas entradas (tela, Área de Trabalho Remota).
    foreach ($s in @(Get-MDSocSession)) { [pscustomobject]@{ Tipo = 'Sessao'; Id = $s.Id; Usuario = $s.Usuario; Estado = $s.Estado; Origem = ((@($s.Maquina, $s.Ip) | Where-Object { $_ }) -join ', '); Quando = $s.Desde; Parada = $s.Parada } }
    $x = '*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= 604800000]] and EventData[Data[@Name="LogonType"]="2" or Data[@Name="LogonType"]="10" or Data[@Name="LogonType"]="11"]]'
    $visto = @{}
    foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $x -MaxEvents 200 -ErrorAction SilentlyContinue)) {
        $d = Read-MDEventData $e.ToXml()
        $u = "$($d['TargetDomainName'])\$($d['TargetUserName'])"
        if ($u -match '(?i)(Window Manager|Font Driver Host)\\' -or $u.EndsWith('$')) { continue }
        $q = $e.TimeCreated.ToString('yyyy-MM-ddTHH:mm')
        if ($visto.ContainsKey("$u$q")) { continue }
        $visto["$u$q"] = $true
        $ip = [string]$d['IpAddress']; if ($ip -in '-', '127.0.0.1', '::1') { $ip = '' }
        $como = 'na própria máquina'; if ($d['LogonType'] -eq '10') { $como = 'Área de Trabalho Remota' }
        [pscustomobject]@{ Tipo = 'Entrada'; Id = 0; Usuario = $u; Estado = $como; Origem = $ip; Quando = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Parada = '' }
        if ($visto.Count -ge 40) { break }
    }
}

function Get-MDSocEvidence {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Quando', (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')); $o.Add('Maquina', [string]$env:COMPUTERNAME)
    $partes = @{
        Programas = { Get-MDSocProcess }; Conexoes = { Get-MDSocConnection }; Logins = { Get-MDSocLogin }
        Inicializacao = { foreach ($r in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') { $k = Get-Item -LiteralPath $r -ErrorAction SilentlyContinue; if ($k) { foreach ($n in $k.GetValueNames()) { [pscustomobject]@{ Onde = $r.Replace('HKLM:\', 'HKLM\'); Nome = $n; Comando = (Hide-MDSecret ([string]$k.GetValue($n))) } } } } }
        Tarefas = { foreach ($t in @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and [string]$_.State -ne 'Disabled' })) { $c = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ').Trim(); [pscustomobject]@{ Nome = "$($t.TaskPath)$($t.TaskName)"; Comando = (Hide-MDSecret $c) } } }
        Registros = { @((Get-MDRegistro -Quantos 150).Itens) }
    }
    foreach ($n in 'Programas', 'Conexoes', 'Logins', 'Inicializacao', 'Tarefas', 'Registros') {
        $v = @()
        try { $v = @(& $partes[$n]) } catch { Write-MDLog "SOC: evidências, ${n}: $($_.Exception.Message)" }
        $o.Add($n, [object[]]$v)
        # Máquina enorme: corta a última parte em vez de perder tudo.
        if ((ConvertTo-MDJson -InputObject $o -Depth 5 -Compress).Length -gt 900000) { $o[$n] = [object[]]@($v | Select-Object -First 50) }
    }
    return (ConvertTo-MDJson -InputObject $o -Depth 5 -Compress)
}

Export-ModuleMember -Function @(
    'Connect-MDSoc', 'Disconnect-MDSoc', 'Get-MDSocStatus', 'Set-MDSocAction', 'Invoke-MDSocJob', 'Write-MDSocResult', 'Get-MDSocIsolation', 'Restore-MDSocNetwork',
    'Import-MDPolicy', 'Install-MDPolicy',
    'Get-MDExposedPort', 'Block-MDPort', 'Invoke-MDPortPolicy', 'Invoke-MDPortWatch',
    'Get-MDFailedLogon', 'Block-MDRemoteIP', 'Invoke-MDBruteForceProtection', 'Remove-MDExpiredBlock', 'Sync-MDIpBlockRules',
    'Install-MDAutoProtection',
    'Get-MDHardeningStatus', 'Set-MDHardening',
    'Get-MDAction', 'Undo-MDAction', 'Get-MDRemovalStatus', 'Invoke-MDThreatRemoval', 'Get-MDRemovalDecision', 'Invoke-MDEncryptedFileScan', 'Remove-MDExpiredQuarantine',
    'Export-MDReport', 'Test-MDIpInRange',
    'Get-MDProtectionStatus', 'Get-MDSuggestedAllowlist', 'Install-MDProtection', 'Uninstall-MDProtection', 'Unblock-MDIP',
    'Get-MDProtectAlert', 'Update-MDThreatList', 'Get-MDThreatListStatus',
    'Install-MDCanary', 'Install-MDRansomwareProtection', 'Start-MDRansomwareWatch', 'Invoke-MDRansomwareResponse',
    'Suspend-MDProcess', 'Get-MDRansomwareStatus', 'Get-MDMiningStatus', 'Get-MDMiningScan', 'Start-MDMinerTest', 'Update-MDMinerTest', 'Invoke-MDMiningResponse', 'Test-MDMinerCommand', 'Get-MDSignatureStatus', 'Set-MDBlockingConfig',
    'Stop-MDBlocking', 'Start-MDBlocking',
    'Start-MDSentinel', 'Install-MDSentinel', 'Get-MDSentinelStatus', 'Invoke-MDSentinelWatchdog', 'Get-MDConnectedIp',
    'Register-MDTask', 'Get-MDTask', 'Start-MDTask', 'Stop-MDTask', 'Unregister-MDTask', 'Repair-MDTempFolder',
    'Test-MDProgram', 'Get-MDProgram', 'Invoke-MDPeriodicTask', 'Invoke-MDSelfGuard', 'Invoke-MDPanelWatchdog', 'Restart-MDPanel', 'Set-MDPanelPause', 'Save-MDGuardFile', 'Disable-MDSelfGuard', 'Test-MDTamperCommand',
    'Get-MDRule', 'Set-MDRule', 'Get-MDRuleStage', 'Test-MDRuleLowering', 'Get-MDEssentialMachine', 'Write-MDRegistro', 'Get-MDRegistro', 'Block-MDInternalMachine', 'Start-MDRuleTest', 'Update-MDRuleTest', 'Hide-MDSecret',
    'Get-MDLearningStatus', 'Get-MDRecommendation', 'Update-MDRecommendation', 'Set-MDRecommendation', 'Test-MDRecommendationLowering', 'Add-MDRuleException', 'Remove-MDRuleException', 'Set-MDUploadLimit', 'Remove-MDUploadLimit', 'Set-MDWinthorConfig', 'Get-MDWinthorConfig'
)
