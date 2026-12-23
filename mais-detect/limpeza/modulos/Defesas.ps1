# defesas do Windows
function Varrer-Defesas {
    Diz 'Analisando defesas do Windows'
    try {
        $m = Get-MpPreference -ErrorAction Stop
        foreach ($x in @($m.ExclusionPath)) {
            if (-not $x) { continue }
            $larga = $x -match '^(?i)[A-Z]:\\?\*?$|\\(Temp|Tmp|AppData|Public|PerfLogs)(\\|$)|^[A-Z]:\\(Users|ProgramData|Windows)(\\System32)?\\?\*?$|%(temp|tmp|appdata|localappdata|userprofile|public)%' -or $script:ArquivosRuins.ContainsKey($x.ToLowerInvariant())
            Add-Achado $(if ($larga) { 'CONFIRMADO' } else { 'INFO' }) 'Exclusao no Defender' $x $(if ($larga) { 'esconde do antivirus uma area usada por malware' } else { 'confira se foi a sua equipe' }) 'defexc' @{ Tipo = 'Path'; Valor = $x }
        }
        foreach ($x in @($m.ExclusionExtension)) { if ($x) { $c = $x.TrimStart('.') -in 'exe','dll','sys','ps1','bat','cmd','vbs','js','scr'; Add-Achado $(if ($c) { 'CONFIRMADO' } else { 'INFO' }) 'Exclusao no Defender' ".$($x.TrimStart('.'))" 'extensao ignorada pelo antivirus' 'defexc' @{ Tipo = 'Extension'; Valor = $x } } }
        foreach ($x in @($m.ExclusionProcess)) { if ($x) { $c = $x -match '(?i)(powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32|explorer|svchost|conhost)\.exe' -or $script:ArquivosRuins.ContainsKey($x.ToLowerInvariant()); Add-Achado $(if ($c) { 'CONFIRMADO' } else { 'INFO' }) 'Exclusao no Defender' $x 'processo ignorado pelo antivirus' 'defexc' @{ Tipo = 'Process'; Valor = $x } } }
        if ($m.DisableRealtimeMonitoring) { Add-Achado SUSPEITO 'Defesa desligada' 'Protecao em tempo real do Defender' 'desligada' 'reparo' @{ Reparo = 'defender' } }
    } catch { Avisa 'O Defender nao respondeu (normal quando ha outro antivirus instalado).' }
    $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    foreach ($x in @(@($k, 'DisableAntiSpyware'), @($k, 'DisableAntiVirus'), @("$k\Real-Time Protection", 'DisableRealtimeMonitoring'), @("$k\Real-Time Protection", 'DisableBehaviorMonitoring'), @("$k\Real-Time Protection", 'DisableOnAccessProtection'))) {
        if ((Get-ItemProperty -LiteralPath $x[0] -ErrorAction SilentlyContinue).($x[1]) -eq 1) { Add-Achado SUSPEITO 'Defesa desligada' "$($x[0]) [$($x[1])]" 'politica que desliga o Defender' 'regvalor' @{ Chave = $x[0]; Nome = $x[1]; Correto = $null } }
    }
    foreach ($s in 'WinDefend', 'wuauserv', 'BITS', 'UsoSvc', 'DoSvc', 'WaaSMedicSvc', 'VSS', 'swprv', 'mpssvc', 'EventLog', 'wscsvc', 'SDRSVC') {
        $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$s" -ErrorAction SilentlyContinue).Start
        if ($v -eq 4) { Add-Achado SUSPEITO 'Defesa desligada' "Servico $s" 'desativado' 'reparo' @{ Reparo = 'servico'; Nome = $s } }
    }
    try { foreach ($f in (Get-NetFirewallProfile -ErrorAction Stop)) { if ("$($f.Enabled)" -eq 'False') { Add-Achado SUSPEITO 'Defesa desligada' "Firewall ($($f.Name))" 'desligado' 'reparo' @{ Reparo = 'firewall'; Nome = $f.Name } } } } catch { }
    $bcd = ''; try { $bcd = (& bcdedit.exe /enum '{default}' 2>&1) -join "`n" } catch { Avisa 'O bcdedit nao rodou.' }
    if ($bcd -match '(?i)recoveryenabled\s+(No|N.o)\b') { Add-Achado SUSPEITO 'Defesa desligada' 'Recuperacao do Windows' 'desligada na inicializacao' 'reparo' @{ Reparo = 'recuperacao' } }
    $h = "$env:SystemRoot\System32\drivers\etc\hosts"
    $ln = @(Get-Content -LiteralPath $h -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*(127\.|0\.0\.0\.0|::1?\s)' -and $_ -match '(?i)(^|[\s.])(microsoft\.com|windowsupdate\.com|kaspersky(-labs)?\.\w+|avast\.\w+|avg\.com|bitdefender\.\w+|eset\.\w+|malwarebytes\.\w+|sophos(upd)?\.\w+|symantec(liveupdate)?\.com|norton\.com|mcafee\.com|trellix\.com|trendmicro\.\w+|virustotal\.com|nomoreransom\.org|emsisoft\.com|crowdstrike\.com|sentinelone\.(com|net))(\s|#|$)' })
    if ($ln.Count) { Add-Achado CONFIRMADO 'Arquivo hosts alterado' $h ("bloqueia seguranca ou atualizacoes: " + ($ln[0..4] -join ' / ')) 'hosts' @{ Linhas = $ln } }
    # itens para a equipe conferir
    try {
        foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102 } -MaxEvents 3 -ErrorAction Stop)) { Add-Achado INFO 'Log de seguranca apagado' "$($e.TimeCreated)" 'ransomware costuma apagar os logs' }
    } catch { }
    try {
        foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 20 -ErrorAction Stop)) { Add-Achado INFO 'Conta criada nos ultimos 30 dias' $e.Properties[0].Value "em $($e.TimeCreated)" }
    } catch { }
    $adm = @()
    try { $adm = @(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | ForEach-Object { [string]$_.Name }) }
    catch {
        # Server 2012/2012 R2 nao tem este comando, e ele falha com contas orfas: le pelo ADSI
        try {
            $g = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
            $adm = @(([ADSI]"WinNT://$env:COMPUTERNAME/$g,group").Invoke('Members') | ForEach-Object { ([string]$_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null)) -replace '^WinNT://', '' -replace '/', '\' })
        } catch { Avisa 'Os administradores locais nao puderam ser lidos.' }
    }
    foreach ($m in $adm) { Add-Achado INFO 'Administrador local' $m 'confira se deveria ter acesso' }
    try { foreach ($s in (Get-CimInstance Win32_Share -ErrorAction Stop | Where-Object { $_.Name -notmatch '^(ADMIN|IPC|print|[A-Z])\$$' })) { $r = $s.Name -eq 'share$'; Add-Achado INFO 'Compartilhamento' "$($s.Name) = $($s.Path)" $(if ($r) { 'nome usado pelo ransomware The Gentlemen' } else { 'confira' }) } } catch { Avisa 'Os compartilhamentos nao puderam ser lidos.' }
    $vss = $null; try { $vss = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop) } catch { Avisa 'As copias de sombra nao puderam ser lidas.' }
    if ($null -ne $vss -and $vss.Count -eq 0) { Add-Achado INFO 'Copias de sombra' 'nenhuma' 'nao ha versoes anteriores do Windows para recuperar arquivos' }
}

