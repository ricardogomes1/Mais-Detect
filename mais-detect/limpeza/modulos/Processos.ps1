# processos
function Varrer-Processos {
    Diz 'Analisando processos, rede e uso de CPU'
    $dns = @{}
    try { foreach ($d in (Get-DnsClientCache -ErrorAction Stop)) { foreach ($p in $script:Ind.minerador.dominiosPool) { if ($d.Entry -eq $p -or $d.Entry -like "*.$p") { if ($d.Data) { $dns[[string]$d.Data] = $d.Entry }; Add-Achado INFO 'Consulta DNS a endereco de mineracao ou malware' $d.Entry "resposta: $($d.Data)" } } } } catch { }
    $con = @{}
    try { foreach ($c in (Get-NetTCPConnection -State Established -ErrorAction Stop)) { if ($c.RemoteAddress -notmatch '^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)') { $con[[int]$c.OwningProcess] += @($c) } } } catch { }
    $io = @{}; foreach ($p in (Get-Procs)) { $io[[int]$p.ProcessId] = @([double]$p.WriteTransferCount, [double]$p.WriteOperationCount) }
    $a = @{}; Get-Process | ForEach-Object { try { $a[$_.Id] = $_.TotalProcessorTime.TotalSeconds } catch { } }
    Start-Sleep -Seconds 10
    $cpu = @{}; Get-Process | ForEach-Object { try { if ($a.ContainsKey($_.Id)) { $cpu[$_.Id] = [math]::Round(($_.TotalProcessorTime.TotalSeconds - $a[$_.Id]) / 10 / [Environment]::ProcessorCount * 100) } } catch { } }
    $gpu = @{}
    try { foreach ($g in (Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction Stop)) { if ($g.Name -match 'pid_(\d+)_' -and $g.Name -notmatch 'VideoDecode') { $gpu[[int]$Matches[1]] += [int]$g.UtilizationPercentage } } } catch { }
    $lista = @(Get-Procs); $pais = @{}; foreach ($p in $lista) { $pais[[int]$p.ProcessId] = $p }
    foreach ($x in (Get-Escondidos @($lista | ForEach-Object { [int]$_.ProcessId }))) {
        $n, $e = $x -split '\|', 2
        # confere de novo: pode ser so um processo que acabou de nascer
        if (Get-Procs $n) { continue }
        Start-Sleep -Milliseconds 500
        if ((Get-Escondidos @(Get-Procs | ForEach-Object { [int]$_.ProcessId })) -contains $x) { Add-Achado CONFIRMADO 'Processo escondido' "$e ($n)" 'existe, mas nao aparece na lista do Windows: sinal de rootkit. Rode com -Defender Offline' 'manual' }
    }
    $sis = 'svchost.exe','lsass.exe','csrss.exe','services.exe','winlogon.exe','smss.exe','wininit.exe','spoolsv.exe','taskhostw.exe','dwm.exe','conhost.exe','explorer.exe','dllhost.exe','runtimebroker.exe','sihost.exe','lsm.exe','taskhost.exe'
    $sozinhos = 'explorer.exe','notepad.exe','conhost.exe','svchost.exe','dialer.exe','nslookup.exe','cmd.exe','msbuild.exe','regasm.exe','regsvcs.exe','addinprocess.exe','vbc.exe','attrib.exe','systeminfo.exe'
    foreach ($p in $lista) {
        $proc = [int]$p.ProcessId
        if ($proc -le 4 -or $proc -eq $PID -or $script:PidsProprios -contains $proc) { continue }
        $exe = [string]$p.ExecutablePath; $mot = @(); $niv = ''
        $t = Test-Comando ([string]$p.CommandLine)
        if ($t.Nivel -in 'CONFIRMADO', 'SUSPEITO') { $niv = $t.Nivel; $mot += $t.Motivos }
        if ($exe -and $script:ArquivosRuins.ContainsKey($exe.ToLowerInvariant())) { $niv = 'CONFIRMADO'; $mot += 'arquivo malicioso em execucao' }
        if (($script:Ind.minerador.nomesArquivo -contains $p.Name -or $script:Ind.ransomware.nomesArquivo -contains $p.Name) -and (Get-Assinatura $exe) -notin 'Microsoft', 'Valida') { $niv = 'CONFIRMADO'; $mot += 'nome de malware conhecido' }
        elseif ($script:Ind.minerador.nomesArquivo -contains $p.Name -and -not $niv) { Add-Achado INFO 'Minerador assinado em execucao' "$($p.Name) ($proc) $exe" 'nome de minerador, mas com assinatura digital valida. Encerre se nao for da empresa' }
        if ($exe -and $sis -contains $p.Name -and -not $exe.StartsWith($env:SystemRoot, 'OrdinalIgnoreCase')) { $niv = 'CONFIRMADO'; $mot += 'finge ser processo do Windows' }
        $usoAlto = $cpu[$proc] -ge 40 -or $gpu[$proc] -ge 60
        $pai = $pais[[int]$p.ParentProcessId]; if ($pai -and $pai.CreationDate -gt $p.CreationDate) { $pai = $null }
        if ($p.Name -eq 'svchost.exe' -and $pai -and $pai.Name -notin 'services.exe', 'MsMpEng.exe', 'svchost.exe') { $niv = 'CONFIRMADO'; $mot += "svchost iniciado por $($pai.Name), sinal de injecao" }
        if ($pai -and $pai.Name -match '(?i)^(winword|excel|powerpnt|outlook|mshta|wscript|cscript|wmiprvse)\.exe$' -and $p.Name -match '(?i)^(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)\.exe$') {
            if ($t.Pontos -ge 1) { if (-not $niv) { $niv = 'SUSPEITO' }; $mot += "iniciado por $($pai.Name)" } else { Add-Achado INFO 'Processo com origem incomum' "$($p.Name) ($proc)" "iniciado por $($pai.Name) | $($p.CommandLine)" }
        }
        if ($exe -and -not (Test-Path -LiteralPath $exe) -and (Test-PastaDeUsuario $exe) -and $exe -notmatch '\\(WindowsApps|SystemApps)\\') { if (-not $niv) { $niv = 'SUSPEITO' }; $mot += 'o arquivo do programa sumiu do disco' }
        if ($io.ContainsKey($proc)) {
            $mb = ([double]$p.WriteTransferCount - $io[$proc][0]) / 1MB; $ops = [double]$p.WriteOperationCount - $io[$proc][1]
            if ($ops -ge 2000 -and $mb -ge 100 -and $exe -and (Test-PastaDeUsuario $exe) -and (Get-Assinatura $exe) -in 'SemAssinatura', 'Invalida') { if (-not $niv) { $niv = 'SUSPEITO' }; $mot += ('gravou {0:N0} MB em 10 segundos, comportamento de ransomware' -f $mb); $script:Escrevendo = $true }
        }
        foreach ($c in @($con[$proc])) {
            if (-not $c) { continue }
            $pool = $dns[[string]$c.RemoteAddress]
            $porta = $script:Ind.minerador.portasPool -contains [int]$c.RemotePort
            if ($pool -and $p.Name -notmatch '(?i)^(chrome|msedge|firefox|brave|opera)\.exe$') { $niv = 'CONFIRMADO'; $mot += "conectado a $pool" }
            elseif ($porta -and $usoAlto) { $niv = 'CONFIRMADO'; $mot += "porta de mineracao $($c.RemotePort) e CPU em $($cpu[$proc])%" }
            elseif ($porta -and -not $niv) { Add-Achado INFO 'Conexao em porta comum de mineracao' "$($p.Name) ($proc)" "$($c.RemoteAddress):$($c.RemotePort)" }
        }
        if (-not $niv -and $usoAlto -and $exe) {
            if ((Test-PastaDeUsuario $exe) -and (Get-Assinatura $exe) -in 'SemAssinatura', 'Invalida') { $niv = 'SUSPEITO'; $mot += "CPU em $([int]$cpu[$proc])%, GPU em $([int]$gpu[$proc])%, sem assinatura, em pasta de usuario" }
            elseif ($p.Name -in 'svchost.exe', 'explorer.exe', 'cmd.exe', 'conhost.exe', 'msbuild.exe') { Add-Achado INFO 'Processo do Windows com CPU alta' "$($p.Name) ($proc)" "CPU em $($cpu[$proc])%. Costuma ser trabalho normal (Windows Update, compilacao). Confira se continuar" }
            elseif ($sozinhos -contains $p.Name) { $niv = 'SUSPEITO'; $mot += "processo do Windows com CPU em $($cpu[$proc])%, possivel injecao" }
        }
        if ($niv) {
            # nao encerra o proprio terminal nem o que o iniciou
            if ($script:Ancestrais -contains $proc) { Add-Achado INFO 'Processo que iniciou esta ferramenta' "$($p.Name) ($proc)" ($mot -join '; '); continue }
            $ransom = ($mot -join ' ') -match 'copias de seguranca|comportamento de ransomware' -or ($exe -and @($script:Achados | Where-Object { $_.Categoria -eq 'Executavel de ransomware' -and $_.Alvo -eq $exe }).Count)
            $aberto = [bool]$exe -and (Test-Protegido $exe)
            Add-Achado $niv 'Processo' "$($p.Name) ($proc) $exe" (($mot | Select-Object -Unique) -join '; ') $(if (Test-Critico $p.Name $exe) { 'manual' } else { 'processo' }) @{ Pid = $proc; Exe = $exe; Ransom = [bool]$ransom; SoProcesso = $aberto; Inicio = $p.CreationDate; Comando = [string]$p.CommandLine; Uso = "CPU $([int]$cpu[$proc])%, GPU $([int]$gpu[$proc])%"; Rede = (@($con[$proc] | Where-Object { $_ } | Select-Object -First 5 | ForEach-Object { "$(if ($dns[[string]$_.RemoteAddress]) { $dns[[string]$_.RemoteAddress] } else { $_.RemoteAddress }):$($_.RemotePort)" }) -join ', ') }
            if ($exe -and -not $aberto -and -not $script:ArquivosRuins.ContainsKey($exe.ToLowerInvariant())) {
                # linha de comando ruim em programa assinado (java, python, node): encerra so o processo
                if ((Get-Assinatura $exe) -ne 'Valida') { if ($niv -eq 'CONFIRMADO') { Marca-Ruim $exe }; Add-Achado $niv 'Arquivo do processo' $exe (($mot | Select-Object -Unique) -join '; ') 'arquivo' }
            }
        }
    }
}

function Get-Escondidos([int[]]$v) { [LimpaMaquina.Nativo]::Escondidos($v) }

function Get-Ancestrais {
    $r = @($PID); $x = $PID
    for ($i = 0; $i -lt 15; $i++) { $p = Get-Procs $x; if (-not $p -or -not $p.ParentProcessId) { break }; $x = [int]$p.ParentProcessId; $r += $x }
    return $r
}

