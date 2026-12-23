# utilidades
function Diz([string]$t, [string]$cor = 'Gray') { Write-Host ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $t) -ForegroundColor $cor; if ($script:Log) { [IO.File]::AppendAllText($script:Log, ('{0:s} {1}{2}' -f (Get-Date), $t, [Environment]::NewLine)) } }
function Avisa([string]$t) { [void]$script:Avisos.Add($t); Diz $t 'Yellow' }

function Add-Achado {
    param([ValidateSet('CONFIRMADO','SUSPEITO','INFO')][string]$Nivel, [string]$Categoria, [string]$Alvo, [string]$Motivo, [string]$Acao = '', $Dados)
    $a = [pscustomobject]@{ Nivel = $Nivel; Categoria = $Categoria; Alvo = $Alvo; Motivo = $Motivo; Acao = $Acao; Dados = $Dados; Resultado = 'nao tratado'; Detalhes = $null }
    if (($script:Mantidos.Count -or $script:Escolhidos.Count) -and $Acao -and $Nivel -ne 'INFO' -and (Test-Mantido $a)) { $a.Acao = ''; $a.Resultado = $script:TextoMantido }
    [void]$script:Achados.Add($a)
    if ($Nivel -ne 'INFO') { Diz ("{0,-10} {1}: {2} ({3})" -f $Nivel, $Categoria, $Alvo, $Motivo) $(if ($Nivel -eq 'CONFIRMADO') { 'Red' } else { 'Yellow' }) }
    if ($Nome) { try { [IO.File]::AppendAllText((Join-Path $script:Raiz 'ao-vivo.jsonl'), (([pscustomobject]@{ Nivel = $Nivel; Categoria = $Categoria; Alvo = $Alvo; Motivo = $Motivo; Acao = $a.Acao; Resultado = $a.Resultado } | ConvertTo-Json -Compress) + [Environment]::NewLine)) } catch { } }
}

# ---- o proprio Mais Detect: programa, dados, iscas e processos dele
function Ler-Proprios([string]$arq) {
    $j = ConvertFrom-Json ([IO.File]::ReadAllText($arq))
    $script:PastasProprias = @($j.Pastas | Where-Object { $_ } | ForEach-Object { ([string]$_).TrimEnd('\', '/') })
    $script:ArquivosProprios = @($j.Arquivos | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $script:PidsProprios = @($j.Pids | Where-Object { $_ } | ForEach-Object { [int]$_ })
}
function Test-Proprio([string]$arq) {
    if (-not $arq) { return $false }
    if ($script:ArquivosProprios -contains $arq) { return $true }
    foreach ($p in $script:PastasProprias) { if ($arq.StartsWith($p + [IO.Path]::DirectorySeparatorChar, 'OrdinalIgnoreCase')) { return $true } }
    return $false
}

# Outra copia do Mais Detect no disco (zip extraido, versao antiga): traz listas de textos de malware, como todo
# programa de seguranca. Aparece para conferir, mas nunca e removida sozinha. Programas (.exe, .dll) nao entram aqui.
function Test-CopiaMaisDetect([string]$arq) {
    return ($arq -match '(?i)[\\/](mais-detect-protect|MaisDetect\.Protect|protect)[\\/](README\.md|MaisDetect\.Protect\.psm1|tests[\\/]MaisDetect\.Protect\.Tests\.ps1)$|[\\/](LimpaMaquina|limpeza)[\\/]dados[\\/]extensoes-ransomware\.txt$')
}

# ---- escolhas feitas no painel
$script:TextoMantido = 'mantido por escolha'
$script:Mantidos = @{}; $script:ExtMantidas = @{}; $script:Escolhidos = @{}
# o numero do processo muda a cada execucao e a contagem de arquivos tambem: ficam fora da comparacao
function Get-ChaveItem([string]$cat, [string]$alvo) {
    if ($cat -eq 'Processo') { $alvo = $alvo -replace ' \(\d+\) ', ' ' }
    if ($cat -eq 'Arquivos criptografados') { $alvo = $alvo -replace '^\d+ arquivo\(s\) com ', '' }
    return "$cat|$alvo".ToLowerInvariant()
}
function Ler-Manter([string]$arq) {
    foreach ($x in @(ConvertFrom-Json ([IO.File]::ReadAllText($arq)))) {
        foreach ($i in @($x)) {
            if ($i.Escolhido) {
                $script:Escolhidos[(Get-ChaveItem $i.Categoria $i.Alvo)] = $true
                if ($i.Acao -in 'arquivo', 'isolar') { $script:Escolhidos["arquivo|$($i.Alvo)".ToLowerInvariant()] = $true }
                continue
            }
            $script:Mantidos[(Get-ChaveItem $i.Categoria $i.Alvo)] = $true
            if ($i.Acao -in 'arquivo', 'isolar') { $script:Mantidos["arquivo|$($i.Alvo)".ToLowerInvariant()] = $true }
            if ($i.Categoria -eq 'Arquivos criptografados') { $script:ExtMantidas[($i.Alvo -replace '^\d+ arquivo\(s\) com ', '')] = $true }
        }
    }
    Diz "$($script:Mantidos.Count) escolha(s) de manter lida(s) do painel" 'Yellow'
}
function Test-Mantido($a) {
    # suspeito que so apareceu agora e a pessoa nao viu no painel: fica no relatorio, sem mexer
    if ($script:Escolhidos.Count -and $a.Nivel -eq 'SUSPEITO' -and -not $script:Escolhidos.ContainsKey((Get-ChaveItem $a.Categoria $a.Alvo)) -and -not ($a.Acao -in 'arquivo', 'isolar' -and $script:Escolhidos.ContainsKey("arquivo|$($a.Alvo)".ToLowerInvariant()))) { return $true }
    if ($script:Mantidos.ContainsKey((Get-ChaveItem $a.Categoria $a.Alvo))) { return $true }
    # o mesmo arquivo pode ser achado de novo com outra categoria
    return ($a.Acao -in 'arquivo', 'isolar' -and $script:Mantidos.ContainsKey("arquivo|$($a.Alvo)".ToLowerInvariant()))
}
function Test-Parar {
    if (-not $Nome -or -not $script:Raiz) { return $false }
    if (-not [IO.File]::Exists((Join-Path $script:Raiz 'parar.txt'))) { return $false }
    if (-not $script:Parado) { $script:Parado = $true; $script:Incompleto = $true; Avisa 'A varredura foi interrompida no painel. O resultado esta incompleto.' }
    return $true
}
function Diz-Progresso([string]$fase, [long]$n, [string]$atual) {
    if ($Nome) { try { [IO.File]::WriteAllText((Join-Path $script:Raiz 'progresso.json'), ([pscustomobject]@{ fase = $fase; arquivos = $n; atual = $atual } | ConvertTo-Json -Compress)) } catch { } }
}
# dados que so existem antes da limpeza: hash, assinatura, datas
function Completar-Detalhes {
    $n = 0
    foreach ($a in $script:Achados) {
        if ($a.Detalhes -or (++$n -gt 1000)) { continue }
        $d = [ordered]@{}; $f = ''
        if ($a.Acao -in 'arquivo', 'isolar' -or ($a.Alvo -match '^([A-Za-z]:\\|/)' -and $a.Categoria -ne 'Exclusao no Defender')) { $f = $a.Alvo } elseif ($a.Dados.Exe) { $f = $a.Dados.Exe }
        try { if ($f -and [IO.File]::Exists($f)) {
            $i = New-Object IO.FileInfo $f; $d.Caminho = $f; $d.Tamanho = $i.Length; $d.Modificado = $i.LastWriteTime.ToString('s'); $d.Criado = $i.CreationTime.ToString('s')
            if ($a.Acao -ne 'isolar') { $d.Assinatura = Get-Assinatura $f }
            if ($i.Length -lt 200MB) { $d.Sha256 = [LimpaMaquina.Util]::Sha256($f) }
        } } catch { }
        foreach ($k in 'Comando', 'Uso', 'Rede') { if ($a.Dados -is [hashtable] -and $a.Dados[$k]) { $d[$k] = [string]$a.Dados[$k] } }
        if ($a.Categoria -eq 'Processo' -and $a.Dados.Inicio) { try { $d.Iniciado = ([datetime]$a.Dados.Inicio).ToString('s') } catch { } }
        if ($d.Count) { $a.Detalhes = $d }
    }
}

function Grava-Acao([hashtable]$h) {
    $h.hora = (Get-Date).ToString('s'); $o = [pscustomobject]$h
    [void]$script:Acoes.Add($o)
    [IO.File]::AppendAllText($script:Diario, (($o | ConvertTo-Json -Compress -Depth 5) + [Environment]::NewLine))
}

function Get-Assinatura([string]$arq) {
    if (-not $script:EhWindows) { return 'SemAssinatura' }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $arq -ErrorAction Stop
        if ($s.Status -eq 'Valid') { if ($s.IsOSBinary -or $s.SignerCertificate.Subject -match 'O=Microsoft (Corporation|Windows)') { return 'Microsoft' } else { return 'Valida' } }
        if ($s.Status -eq 'NotSigned') {
            # Server 2012/2012 R2: os programas do Windows sao assinados por catalogo, que o PowerShell antigo nao le. Vale o dono TrustedInstaller.
            if ([Environment]::OSVersion.Version.Major -lt 10 -and $arq.StartsWith("$env:SystemRoot\", 'OrdinalIgnoreCase') -and (Get-Acl -LiteralPath $arq -ErrorAction Stop).Owner -match 'TrustedInstaller') { return 'Microsoft' }
            return 'SemAssinatura'
        }
        return 'Invalida'
    } catch { return 'Erro' }
}

# Arquivos que nunca sao apagados, mesmo que um processo que os usa esteja comprometido.
function Test-Protegido([string]$arq) {
    if (-not $arq) { return $true }
    if (Test-Proprio $arq) { return $true }
    foreach ($p in (Join-Path $script:Base 'dados'), (Join-Path $script:Base 'modulos'), (Join-Path $script:Base 'bin'), (Join-Path $script:Base 'interface'), $script:Raiz) { if ($arq.StartsWith($p + [IO.Path]::DirectorySeparatorChar, 'OrdinalIgnoreCase')) { return $true } }
    if ($arq -in (Join-Path $script:Base 'LimpaMaquina.ps1'), (Join-Path $script:Base 'Painel.ps1')) { return $true }
    if ((Get-Assinatura $arq) -in 'Microsoft', 'Erro') { return $true }
    # Windows antigo nao reconhece assinatura por catalogo: vale o dono TrustedInstaller
    if ($script:EhWindows -and $arq.StartsWith("$env:SystemRoot\", 'OrdinalIgnoreCase')) { try { if ((Get-Acl -LiteralPath $arq -ErrorAction Stop).Owner -match 'TrustedInstaller') { return $true } } catch { } }
    return $false
}

function Test-PastaDeUsuario([string]$p) { $p -match '(?i)\\(Temp|Tmp|Public|PerfLogs|\$Recycle\.Bin|Downloads)\\|\\Windows\\(Temp|Tasks|Debug|Fonts|Media|Help)\\|\\AppData\\|\\ProgramData\\[^\\]+$' }
function Test-PastaRuim([string]$p) { $p -match '(?i)\\(Temp|Tmp|Public|PerfLogs|\$Recycle\.Bin)\\|\\Windows\\(Temp|Tasks|Debug|Fonts|Media|Help)\\' }

# Extrai o executavel e os scripts citados em uma linha de comando.
function Get-ArquivosDoComando([string]$cmd) {
    if (-not $cmd) { return @() }
    $c = [Environment]::ExpandEnvironmentVariables($cmd) -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot
    $r = @()
    foreach ($m in [regex]::Matches($c, '"([A-Za-z]:\\[^"]+)"')) { $r += $m.Groups[1].Value }
    foreach ($m in [regex]::Matches($c, '(?i)[A-Z]:\\[^"<>|*?]+?\.(exe|dll|sys|scr|com|ps1|bat|cmd|vbs|js|hta|wsf|cpl)(?=$|[\s",;])')) { $r += $m.Value }
    return @($r | Select-Object -Unique)
}

# Pontua uma linha de comando. Devolve nivel e motivos.
function Test-Comando([string]$cmd, [string]$nome = '', [int]$prof = 0) {
    $mot = @(); $pts = 0; $conf = $false
    foreach ($r in $script:Ind.minerador.regexComando) { if ($cmd -cmatch $r -or ($r -notmatch '\[48\]' -and $cmd -match $r)) { $conf = $true; $mot += 'parametros de minerador'; break } }
    # rotina de backup apaga so as copias velhas; ransomware apaga todas
    $rotina = $cmd -match '(?i)-keepversions|/oldest|-deleteoldest' -and $cmd -notmatch '(?i)/all\b|recoveryenabled|ignoreallfailures'
    foreach ($r in @($script:Ind.ransomware.regexComando | Where-Object { -not $rotina })) { if ($cmd -match $r) { $conf = $true; $mot += 'apaga copias de seguranca do Windows'; break } }
    foreach ($d in $script:Ind.minerador.dominiosPool) { if ($cmd -match ('(?i)(^|[^a-z0-9-])' + [regex]::Escape($d))) { $conf = $true; $mot += "endereco de mineracao ou malware ($d)"; break } }
    if ($nome) {
        if ($script:Ind.persistencia.nomesConfirmados -contains $nome) { $conf = $true; $mot += 'nome usado por malware conhecido' }
        foreach ($r in $script:Ind.persistencia.regexNomes) { if ($nome -match $r) { $conf = $true; $mot += 'nome de rootkit conhecido' } }
        if ($script:Ind.persistencia.nomesSuspeitos -contains $nome) { $pts += 2; $mot += 'nome tambem usado por ransomware' }
    }
    if ($cmd -match '(?i)powershell|pwsh') {
        if ($cmd -match '(?i)\s-(w|wi|win|windowstyle)\s+(h|hidden|1)\b') { $pts++; $mot += 'janela oculta' }
        if ($cmd -match '(?i)-e(x|xec|xecutionpolicy)?p?\s+(bypass|unrestricted)|-executionpolicy\s+bypass') { $pts++; $mot += 'ignora politica de execucao' }
        $e = [regex]::Match($cmd, '(?i)\s-(e|en|enc|enco|encod|encodedcommand|ec)\s+"?([A-Za-z0-9+/=]{16,})')
        if ($e.Success) {
            $pts++; $mot += 'comando codificado'
            if ($prof -lt 3) { try { $d = Test-Comando ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($e.Groups[2].Value)) + ' powershell') '' ($prof + 1); if ($d.Nivel -eq 'CONFIRMADO') { $conf = $true }; $pts += $d.Pontos; $mot += $d.Motivos } catch { } }
        }
        if ($cmd -match '(?i)\b(iex|invoke-expression)\b|\[scriptblock\]::create') { $pts++; $mot += 'executa texto como codigo' }
        if ($cmd -match '(?i)downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer') { $pts += 2; $mot += 'baixa da internet' }
        if ($cmd -match '(?i)reflection\.assembly\]?::load|frombase64string') { $pts += 2; $mot += 'carrega codigo da memoria' }
        if ($cmd -match '(?i)(get-itemproperty|gp)\b.*(HKLM|HKCU|registry)') { $pts++; $mot += 'le codigo do registro' }
        if ($cmd -match '(?i)add-mppreference.*exclusion|set-mppreference.*disable') { $pts += 3; $mot += 'desliga ou contorna o Defender' }
    }
    if ($cmd -match '(?i)\b(mshta|regsvr32|rundll32|certutil|bitsadmin|curl)\b.*(https?|ftp)://') { $pts += 3; $mot += 'baixa codigo com ferramenta do Windows' }
    if ($cmd -match '(?i)\bmshta\b.*(javascript|vbscript):') { $pts += 3; $mot += 'codigo embutido em mshta' }
    foreach ($a in (Get-ArquivosDoComando $cmd)) {
        if ($script:ArquivosRuins.ContainsKey($a.ToLowerInvariant())) { $conf = $true; $mot += "usa arquivo malicioso ($a)"; continue }
        if ($script:Ind.minerador.nomesArquivo -contains [IO.Path]::GetFileName($a.Replace('\', '/'))) { $conf = $true; $mot += 'minerador conhecido'; continue }
        if (Test-PastaRuim $a) {
            if ($a -match '(?i)\.(ps1|bat|cmd|vbs|js|hta|wsf)$') { $pts += 3; $mot += 'script em pasta temporaria ou publica' }
            elseif ((Test-Path -LiteralPath $a) -and (Get-Assinatura $a) -in 'SemAssinatura', 'Invalida') { $pts += 3; $mot += 'programa sem assinatura em pasta temporaria ou publica' }
        }
    }
    $n = if ($conf -or $pts -ge 5) { 'CONFIRMADO' } elseif ($pts -ge 3) { 'SUSPEITO' } elseif ($pts -ge 2) { 'INFO' } else { '' }
    return [pscustomobject]@{ Nivel = $n; Pontos = $pts; Motivos = @($mot | Select-Object -Unique) }
}


# ---- consultas ao sistema com plano B: malware costuma quebrar o WMI
function Get-Procs([int]$Id = -1) {
    if (-not $script:SemWMI) {
        try {
            if ($Id -ge 0) { return @(Get-CimInstance Win32_Process -Filter "ProcessId=$Id" -ErrorAction Stop) }
            $r = @(Get-CimInstance Win32_Process -ErrorAction Stop); if ($r.Count) { return $r }
            throw 'lista vazia'
        } catch { $script:SemWMI = $true; Avisa "O WMI nao respondeu ($($_.Exception.Message)). Usando a lista basica de processos, sem linha de comando em algumas versoes." }
    }
    $l = if ($Id -ge 0) { Get-Process -Id $Id -ErrorAction SilentlyContinue } else { Get-Process }
    return @($l | ForEach-Object {
        $i = $null; $e = $null; $g = @(0, 0); try { $g = [LimpaMaquina.Nativo]::Gravacoes($_.Id) } catch { }; try { $i = $_.StartTime } catch { }; try { $e = $_.Path } catch { }
        [pscustomobject]@{ ProcessId = $_.Id; ParentProcessId = $(try { [int]$_.Parent.Id } catch { 0 }); Name = $(if ($e) { [IO.Path]::GetFileName($e) } else { "$($_.ProcessName).exe" }); ExecutablePath = $e; CommandLine = [string]$_.CommandLine; CreationDate = $i; WriteTransferCount = $g[1]; WriteOperationCount = $g[0] }
    })
}
function Get-Perfis {
    return @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | Where-Object PSChildName -match '^S-1-(5-21|12-1)-' | ForEach-Object { [pscustomobject]@{ SID = $_.PSChildName; LocalPath = [Environment]::ExpandEnvironmentVariables([string]$_.GetValue('ProfileImagePath')) } })
}
# servicos e drivers direto do registro: funciona mesmo se o servico estiver escondido das ferramentas do Windows
function Get-ServicosRegistro {
    foreach ($k in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop)) {
        $t = $k.GetValue('Type'); if ($null -eq $t) { continue }
        [pscustomobject]@{ Name = $k.PSChildName; PathName = [string]$k.GetValue('ImagePath'); Driver = [bool]([int]$t -band 3) }
    }
}
function Get-Tarefas {
    try { return @(Get-ScheduledTask -ErrorAction Stop) } catch { Avisa 'O Agendador nao respondeu. Lendo as tarefas direto do disco.' }
    $b = "$env:SystemRoot\System32\Tasks"
    if (-not (Test-Path -LiteralPath $b)) { throw 'a pasta de tarefas nao foi encontrada' }
    foreach ($f in (Get-ChildItem -LiteralPath $b -Recurse -File -Force -ErrorAction SilentlyContinue)) {
        try { $x = New-Object xml; $x.Load($f.FullName) } catch { continue }
        $r = $f.DirectoryName.Substring($b.Length).Trim('\')
        [pscustomobject]@{ TaskName = $f.Name; TaskPath = $(if ($r) { "\$r\" } else { '\' }); Arquivo = $f.FullName; Actions = @($x.Task.Actions.Exec | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Execute = $_.Command; Arguments = $_.Arguments } }) }
    }
}
