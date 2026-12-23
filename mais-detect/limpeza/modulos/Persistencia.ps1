# persistencia
function Montar-Perfis {
    # carrega o registro dos usuarios que nao estao logados
    $script:Montados = @()
    foreach ($p in (Get-Perfis)) {
        if (Test-Path "Registry::HKEY_USERS\$($p.SID)") { continue }
        $h = Join-Path $p.LocalPath 'NTUSER.DAT'
        if (Test-Path -LiteralPath $h) { $n = "LM_$($p.SID)"; & reg.exe load "HKU\$n" $h 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { $script:Montados += $n } else { Avisa "Registro do perfil $($p.LocalPath) nao pode ser aberto." } }
    }
}
function Desmontar-Perfis { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); foreach ($n in $script:Montados) { & reg.exe unload "HKU\$n" 2>&1 | Out-Null }; $script:Montados = @() }

function Varrer-Registro {
    Diz 'Analisando registro'
    $ch = @()
    foreach ($r in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') { foreach ($k in 'Run', 'RunOnce', 'RunServices', 'Policies\Explorer\Run') { $ch += "$r\Microsoft\Windows\CurrentVersion\$k" } }
    foreach ($u in (Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object PSChildName -notmatch '_Classes$')) {
        $b = "Registry::$($u.Name)\SOFTWARE\Microsoft\Windows"
        foreach ($k in 'Run', 'RunOnce', 'Policies\Explorer\Run') { $ch += "$b\CurrentVersion\$k" }
        foreach ($v in 'Load', 'Run') { Ver-Valor "$b NT\CurrentVersion\Windows" $v }
        Ver-Valor "$b NT\CurrentVersion\Winlogon" 'Shell'
        Ver-Valor "Registry::$($u.Name)\Environment" 'UserInitMprLogonScript'
    }
    foreach ($k in $ch) {
        $i = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
        if ($i) { foreach ($n in $i.GetValueNames()) { Ver-Valor $k $n } }
    }
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $p = Get-ItemProperty $wl -ErrorAction SilentlyContinue
    # Server Core e quiosques usam outro shell de verdade: so troca se o comando em si for suspeito e o Explorer existir
    if ($p.Shell -and $p.Shell.Trim() -ne 'explorer.exe') {
        $c = Test-Comando $p.Shell
        if ($c.Nivel -and (Test-Path -LiteralPath "$env:SystemRoot\explorer.exe")) { Add-Achado $c.Nivel 'Winlogon Shell' $wl "valor: $($p.Shell)" 'regvalor' @{ Chave = $wl; Nome = 'Shell'; Correto = 'explorer.exe' } }
        else { Add-Achado INFO 'Winlogon Shell' $wl "valor: $($p.Shell). Normal em Server Core e quiosque; confira se nao for o caso" }
    }
    if ($p.Userinit -and $p.Userinit.Trim().TrimEnd(',') -notmatch '^(?i)([A-Z]:\\Windows\\system32\\)?userinit\.exe$') { Add-Achado SUSPEITO 'Winlogon Userinit' $wl "valor: $($p.Userinit)" 'regvalor' @{ Chave = $wl; Nome = 'Userinit'; Correto = "$env:SystemRoot\system32\userinit.exe," } }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
        $d = (Get-ItemProperty $k -ErrorAction SilentlyContinue).AppInit_DLLs
        if ($d) { $c = Test-Comando $d; if ($d -match '\$77') { $c.Nivel = 'CONFIRMADO' }; Add-Achado $(if ($c.Nivel) { $c.Nivel } else { 'INFO' }) 'AppInit_DLLs' $k "valor: $d" 'regvalor' @{ Chave = $k; Nome = 'AppInit_DLLs'; Correto = '' } }
    }
    foreach ($r in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') {
        foreach ($i in (Get-ChildItem "$r\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue)) {
            $d = $i.GetValue('Debugger'); if (-not $d) { continue }
            $c = Test-Comando $d; $niv = if ($c.Nivel) { $c.Nivel } else { 'INFO' }
            if ($i.PSChildName -match '(?i)^(sethc|utilman|osk|narrator|magnify|displayswitch|msmpeng|mpcmdrun|securityhealth\w*|taskmgr|procexp\w*|autoruns\w*)\.exe$') { $niv = if ($d -match '(?i)procexp') { 'INFO' } else { 'CONFIRMADO' } }
            Add-Achado $niv 'Programa sequestrado (IFEO)' $i.PSChildName "abre: $d" 'regvalor' @{ Chave = $i.PSPath; Nome = 'Debugger'; Correto = $null }
        }
    }
    foreach ($k in $script:Ind.persistencia.chavesConfirmadas) { if (Test-Path -LiteralPath $k) { Add-Achado CONFIRMADO 'Chave de malware conhecido' $k 'configuracao de minerador, ransomware ou rootkit' 'regchave' @{ Chave = $k } } }
}
function Ver-Valor([string]$k, [string]$n) {
    $v = [string](Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).$n
    if (-not $v) { return }
    $t = Test-Comando $v $n
    if ($t.Nivel) { Add-Achado $t.Nivel 'Inicializacao no registro' "$k [$n]" (($t.Motivos -join '; ') + " | $v") 'regvalor' @{ Chave = $k; Nome = $n; Correto = $null } }
}

function Varrer-Extras {
    Diz 'Analisando persistencias menos comuns (COM, LSA, impressao, BITS, registro sem arquivo)'
    # valores que o Windows traz de fabrica; o resto e mostrado ou tratado
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    foreach ($x in @(@($lsa, 'Authentication Packages', '^msv1_0$'), @($lsa, 'Notification Packages', '^(scecli|rassfm|PasswordFilter)$'), @($lsa, 'Security Packages', '^(""|kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudAP|)$'), @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager', 'BootExecute', '^autocheck autochk'))) {
        foreach ($v in @((Get-ItemProperty -LiteralPath $x[0] -ErrorAction SilentlyContinue).($x[1]))) { if ($v -and $v -notmatch $x[2]) { Add-Achado INFO 'Pacote carregado no logon ou na partida' "$($x[1]): $v" 'fora do padrao do Windows; confira' } }
    }
    foreach ($k in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue)) { $d = $k.GetValue('Driver'); if ($d -match '[\\/]' ) { Add-Achado $(if (Test-PastaRuim $d) { 'SUSPEITO' } else { 'INFO' }) 'Monitor de impressao' $k.PSChildName $d 'regchave' @{ Chave = $k.PSPath } } }
    foreach ($r in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') {
        foreach ($k in (Get-ChildItem "$r\Microsoft\Active Setup\Installed Components" -ErrorAction SilentlyContinue)) { $s = [string]$k.GetValue('StubPath'); if ($s) { $t = Test-Comando $s; if ($t.Nivel -in 'CONFIRMADO', 'SUSPEITO') { Add-Achado $t.Nivel 'Active Setup' $k.PSChildName (($t.Motivos -join '; ') + " | $s") 'regchave' @{ Chave = $k.PSPath } } } }
        foreach ($k in (Get-ChildItem "$r\Microsoft\Windows NT\CurrentVersion\SilentProcessExit" -ErrorAction SilentlyContinue)) { $s = [string]$k.GetValue('MonitorProcess'); if ($s) { $t = Test-Comando $s; Add-Achado $(if ($t.Nivel) { $t.Nivel } else { 'SUSPEITO' }) 'Programa sequestrado (SilentProcessExit)' $k.PSChildName "abre: $s" 'regchave' @{ Chave = $k.PSPath } } }
    }
    $nh = Get-Item 'HKLM:\SOFTWARE\Microsoft\NetSh' -ErrorAction SilentlyContinue
    if ($nh) { foreach ($n in $nh.GetValueNames()) { $d = [string]$nh.GetValue($n); if ($d -match '[\\/]') { Add-Achado $(if (Test-PastaDeUsuario $d) { 'SUSPEITO' } else { 'INFO' }) 'Extensao do netsh' $n $d 'regvalor' @{ Chave = 'HKLM:\SOFTWARE\Microsoft\NetSh'; Nome = $n; Correto = $null } } } }
    foreach ($u in (Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue)) {
        $raiz = if ($u.PSChildName -match '_Classes$') { "Registry::$($u.Name)\CLSID" } else { "Registry::$($u.Name)\SOFTWARE\Classes\CLSID" }
        foreach ($c in (Get-ChildItem $raiz -ErrorAction SilentlyContinue)) {
            foreach ($s in 'InprocServer32', 'LocalServer32') {
                $k = $c.OpenSubKey($s); if (-not $k) { continue }
                $d = [string]$k.GetValue(''); $k.Close(); if (-not $d) { continue }
                $t = Test-Comando $d
                if ($t.Nivel -in 'CONFIRMADO', 'SUSPEITO') { Add-Achado $t.Nivel 'COM sequestrado' "$($c.PSChildName) [$s]" (($t.Motivos -join '; ') + " | $d") 'regchave' @{ Chave = "$raiz\$($c.PSChildName)" } }
            }
            foreach ($s in 'shell\open\command') { $k = $c.OpenSubKey($s); if ($k) { $d = [string]$k.GetValue(''); $k.Close(); $t = Test-Comando $d; if ($t.Nivel -in 'CONFIRMADO', 'SUSPEITO') { Add-Achado $t.Nivel 'COM sequestrado' $c.PSChildName "$d" 'regchave' @{ Chave = "$raiz\$($c.PSChildName)" } } } }
        }
    }
    try { foreach ($b in (Get-BitsTransfer -AllUsers -ErrorAction Stop)) { $u = @($b.FileList | ForEach-Object { "$($_.RemoteName) para $($_.LocalName)" }) -join '; '; $t = Test-Comando $u; $e = @($b.FileList | Where-Object { $_.RemoteName -notmatch '(?i)^https?://[^/]*(microsoft|windowsupdate|google|gvt1|mozilla|adobe|office)[^/]*/' -and $_.LocalName -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js)$' }).Count; Add-Achado $(if ($t.Nivel -eq 'CONFIRMADO') { 'CONFIRMADO' } elseif ($e) { 'SUSPEITO' } else { 'INFO' }) 'Download em segundo plano (BITS)' $b.DisplayName $u 'bits' @{ Id = $b.JobId } } } catch { }
    # malware guardado dentro do registro, sem arquivo no disco
    $raizes = @('HKLM:\SOFTWARE') + @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object PSChildName -notmatch '_Classes$' | ForEach-Object { "Registry::$($_.Name)\SOFTWARE" })
    foreach ($r in $raizes) {
        foreach ($k in (Get-ChildItem $r -ErrorAction SilentlyContinue | Where-Object PSChildName -notin 'Classes', 'Microsoft', 'Policies', 'WOW6432Node')) {
            foreach ($q in @($k) + @(Get-SubChaves $k.PSPath 3)) {
                foreach ($n in $q.GetValueNames()) {
                    $v = $q.GetValue($n, $null, 'DoNotExpandEnvironmentNames'); $mot = ''
                    if ($v -is [byte[]]) { if ($v.Length -gt 4096 -and $v[0] -eq 0x4D -and $v[1] -eq 0x5A) { $mot = 'programa guardado no registro' } }
                    elseif ($v -is [string] -and $v.Length -gt 2000) { if ($v.StartsWith('TVqQ') -or $v.StartsWith('TVpQ') -or $v.StartsWith('4D5A90')) { $mot = 'programa codificado guardado no registro' } elseif ((Test-Comando "powershell $v").Nivel -eq 'CONFIRMADO') { $mot = 'script malicioso guardado no registro' } }
                    if ($mot) { Add-Achado CONFIRMADO 'Malware sem arquivo' "$($q.Name) [$n]" $mot 'regvalor' @{ Chave = $q.PSPath; Nome = $n; Correto = $null } }
                }
            }
        }
    }
}

# subchaves ate N niveis (o -Depth do Get-ChildItem so existe do PowerShell 5 em diante)
function Get-SubChaves([string]$chave, [int]$niveis) {
    foreach ($s in @(Get-ChildItem -LiteralPath $chave -ErrorAction SilentlyContinue)) {
        $s
        if ($niveis -gt 1) { Get-SubChaves $s.PSPath ($niveis - 1) }
    }
}

function Varrer-Tarefas {
    Diz 'Analisando tarefas agendadas'
    foreach ($t in (Get-Tarefas)) {
        $cmd = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' && ')
        $r = Test-Comando $cmd $t.TaskName
        $niv = $r.Nivel
        if ($niv -eq 'SUSPEITO' -and $t.TaskPath -like '\Microsoft\Windows\*') { $niv = 'INFO' }
        if ($niv) { Add-Achado $niv 'Tarefa agendada' "$($t.TaskPath)$($t.TaskName)" (($r.Motivos -join '; ') + " | $cmd") 'tarefa' @{ Nome = $t.TaskName; Pasta = $t.TaskPath; Cmd = $cmd; Arquivo = $t.Arquivo } }
    }
    # tarefa escondida: existe no registro, mas sem descritor de seguranca
    $arv = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.GetValue('Id') })
    # se quase nenhuma tarefa tem o descritor, este Windows nao o guarda aqui: nao e tecnica de esconder
    $semSD = @($arv | Where-Object { $null -eq $_.GetValue('SD') })
    if ($semSD.Count * 2 -gt $arv.Count) { $semSD = @() }
    foreach ($k in $semSD) {
        if ($true) { Add-Achado SUSPEITO 'Tarefa agendada escondida' $k.Name 'sem descritor de seguranca (tecnica para esconder tarefa)' 'regchave' @{ Chave = $k.PSPath; Junto = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$($k.GetValue('Id'))" } }
    }
}

function Varrer-Servicos {
    Diz 'Analisando servicos'
    foreach ($s in (Get-ServicosRegistro | Where-Object { -not $_.Driver })) {
        $cmd = [string]$s.PathName
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters"
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        $extra = @($p.ServiceDll, $p.Application, $p.AppParameters | Where-Object { $_ }) -join ' '
        $r = Test-Comando "$cmd $extra" $s.Name
        if ($r.Nivel) { Add-Achado $r.Nivel 'Servico' $s.Name (($r.Motivos -join '; ') + " | $cmd $extra") 'servico' @{ Nome = $s.Name } }
    }
    foreach ($s in (Get-ServicosRegistro | Where-Object { $_.Driver })) {
        $f = @(Get-ArquivosDoComando ([string]$s.PathName))[0]
        if ($s.Name -match '^\$77') { Add-Achado CONFIRMADO 'Driver de rootkit' $s.Name $s.PathName 'servico' @{ Nome = $s.Name }; continue }
        if ($f -and (Test-PastaDeUsuario $f)) { Add-Achado SUSPEITO 'Driver em pasta de usuario' $s.Name $f 'servico' @{ Nome = $s.Name } }
    }
}

function Varrer-WMI {
    Diz 'Analisando WMI'
    $b = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop)
    foreach ($c in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        foreach ($o in (Get-CimInstance -Namespace root/subscription -ClassName $c -ErrorAction SilentlyContinue)) {
            $txt = "$($o.CommandLineTemplate) $($o.ExecutablePath) $($o.ScriptText)"
            $r = Test-Comando $txt $o.Name
            $niv = if ($r.Nivel -eq 'CONFIRMADO') { 'CONFIRMADO' } elseif ($r.Nivel -or $c -eq 'ActiveScriptEventConsumer') { 'SUSPEITO' } else { 'INFO' }
            $f = @($b | Where-Object { $_.Consumer.Name -eq $o.Name } | ForEach-Object { $_.Filter.Name })
            Add-Achado $niv 'Assinatura WMI' $o.Name ((@($r.Motivos) + 'executa codigo por evento do WMI' -join '; ') + " | $txt") 'wmi' @{ Nome = $o.Name; Classe = $c; Filtros = $f; Texto = $txt }
        }
    }
}

function Varrer-Inicializar {
    Diz 'Analisando pastas de inicializacao e perfis do PowerShell'
    $ps = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
    $us = @(Get-Perfis | ForEach-Object LocalPath)
    foreach ($u in $us) { $ps += "$u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" }
    $sh = $null; try { $sh = New-Object -ComObject WScript.Shell } catch { }
    foreach ($d in $ps) {
        foreach ($f in (Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini')) {
            $cmd = "`"$($f.FullName)`""
            if ($f.Extension -eq '.lnk' -and $sh) { $l = $sh.CreateShortcut($f.FullName); $cmd = "`"$($l.TargetPath)`" $($l.Arguments)" }
            $r = Test-Comando $cmd; $niv = $r.Nivel; $mot = $r.Motivos
            if ($f.Extension -match '(?i)^\.(vbs|js|bat|cmd|ps1|hta|wsf|vbe|jse|scr)$' -and $niv -ne 'CONFIRMADO') { $niv = 'SUSPEITO'; $mot += 'script na pasta de inicializacao' }
            elseif ($f.Extension -eq '.exe' -and -not $niv -and (Get-Assinatura $f.FullName) -in 'SemAssinatura', 'Invalida') { $niv = 'SUSPEITO'; $mot += 'programa sem assinatura na pasta de inicializacao' }
            if ($niv) { Add-Achado $niv 'Pasta de inicializacao' $f.FullName (($mot -join '; ') + " | $cmd") 'arquivo' }
        }
    }
    $pf = @("$env:SystemRoot\System32\WindowsPowerShell\v1.0\profile.ps1", "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1")
    foreach ($u in $us) { $pf += "$u\Documents\WindowsPowerShell\profile.ps1", "$u\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1" }
    foreach ($f in $pf) { if (Test-Path -LiteralPath $f) { $r = Test-Comando ('powershell ' + [IO.File]::ReadAllText($f)); if ($r.Nivel) { Add-Achado $r.Nivel 'Perfil do PowerShell' $f ($r.Motivos -join '; ') 'arquivo' } } }
}

