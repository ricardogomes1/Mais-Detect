# assinaturas de familias (YARA), em arquivos e na memoria
$script:FamiliasYara = @{}

function Rodar-Programa([string]$exe, [string]$arg, [int]$seg) {
    $i = New-Object Diagnostics.ProcessStartInfo $exe, $arg
    $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true
    $i.StandardOutputEncoding = [Text.Encoding]::UTF8; $i.StandardErrorEncoding = [Text.Encoding]::UTF8
    $p = [Diagnostics.Process]::Start($i)
    return @{ P = $p; Saida = $p.StandardOutput.ReadToEndAsync(); Erro = $p.StandardError.ReadToEndAsync(); Fim = (Get-Date).AddSeconds($seg) }
}

function Iniciar-Yara {
    if ($script:Yara) { return $true }
    if ($SemYara) { return $false }
    $script:Yara = if ($script:EhWindows) { Join-Path $script:Base 'bin/yara64.exe' } else { 'yara' }
    $c = if ($script:EhWindows) { Join-Path $script:Base 'bin/yarac64.exe' } else { 'yarac' }
    $script:Regras = @{}
    foreach ($n in 'arquivos', 'memoria') {
        $o = Join-Path $script:Raiz "regras-$n.yarc"; $f = Join-Path $script:Base "dados/yara/$n.yar"
        try {
            $r = Rodar-Programa $c "-w `"$f`" `"$o`"" 300; $r.P.WaitForExit()
            if ($r.P.ExitCode -eq -1073741515) { throw 'Falta uma DLL do Visual C++ ao lado do YARA (pasta limpeza\bin). Copie a pasta limpeza inteira do zip.' }
            if ($r.P.ExitCode -or -not (Test-Path -LiteralPath $o)) { throw $r.Erro.Result }
            $script:Regras[$n] = $o
        } catch { $script:Yara = $null; $script:Incompleto = $true; Avisa "As assinaturas de familias (YARA) nao rodaram. O antivirus pode ter bloqueado a pasta da ferramenta. $($_.Exception.Message)"; return $false }
    }
    return $true
}

function Get-FamiliaDaRegra([string]$r) { ($r -replace '^(Win32|Win64|ByteCode_MSIL|Bytecode_MSIL|Windows|Multi)_(\w+?)_', '' -replace '_[0-9a-f]{8}$', '') }

# Peso da regra: familias de malware confirmam; ferramentas de ataque e regras genericas so levantam suspeita.
function Get-PesoRegra([string]$r) {
    if ($r -match '(?i)_(Ransomware|Cryptominer|Wiper|Rootkit)_') { return 'CONFIRMADO' }
    if ($r -match '(?i)_(Hacktool|Generic|Virus|Clickfraud|AttackSimulation)_|_Trojan_Generic|_Generic_Threat') { return 'SUSPEITO' }
    return 'CONFIRMADO'
}

function Varrer-Yara($lista) {
    if (-not $lista.Count -or -not (Iniciar-Yara)) { return }
    Diz "Comparando $($lista.Count) programas e scripts com as assinaturas de familias"
    $f = Join-Path $script:Raiz 'lista-yara.txt'
    # o yara do Windows le a lista em UTF-16 sem marca de inicio
    $enc = if ($script:EhWindows) { New-Object Text.UnicodeEncoding $false, $false } else { New-Object Text.UTF8Encoding $false }
    [IO.File]::WriteAllText($f, ((@($lista) -join "`n") + "`n"), $enc)
    $r = Rodar-Programa $script:Yara "-C -w -N -p $([math]::Max(1, [math]::Min(8, [Environment]::ProcessorCount))) -a 120 --skip-larger=134217728 --scan-list `"$($script:Regras.arquivos)`" `"$f`"" 86400
    $t = Get-Date
    while (-not $r.P.WaitForExit(2000)) { Write-Progress -Activity 'Assinaturas de familias' -Status "$([int]((Get-Date) - $t).TotalMinutes) min"; if ((Get-Date) -gt $r.Fim -or (-not $Limpar -and (Test-Parar))) { try { $r.P.Kill() } catch { } } }
    Write-Progress -Activity 'Assinaturas de familias' -Completed
    $saida = $r.Saida.Result; $er = @($r.Erro.Result -split "`r?`n" | Where-Object { $_ })
    if ($r.P.ExitCode -and -not $saida -and $er.Count -gt 0 -and $er.Count -lt $lista.Count) { Avisa "YARA: $($er[0])" }
    if ($er.Count) { [IO.File]::WriteAllLines((Join-Path $script:Raiz 'yara-erros.txt'), [string[]]$er); if ($er.Count -ge $lista.Count) { $script:Incompleto = $true; Avisa "O YARA nao conseguiu ler os arquivos: $($er[0])" } }
    Classificar-Yara $saida
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
}

function Classificar-Yara([string]$saida) {
    $por = @{}
    foreach ($l in ($saida -split "`r?`n")) { if ($l -match '^(\w+) (.+)$') { $por[$Matches[2]] += @($Matches[1]) } }
    foreach ($arq in $por.Keys) {
        if (Test-CopiaMaisDetect $arq) { continue }
        $rs = @($por[$arq] | Select-Object -Unique)
        $niv = if (@($rs | Where-Object { (Get-PesoRegra $_) -eq 'CONFIRMADO' }).Count) { 'CONFIRMADO' } else { 'SUSPEITO' }
        $s = Get-Assinatura $arq
        if ($s -eq 'Microsoft') { $niv = 'INFO' } elseif ($s -eq 'Valida') { $niv = if ($niv -eq 'CONFIRMADO' -and (Test-PastaRuim $arq)) { 'SUSPEITO' } else { 'INFO' } }
        $mot = "assinatura de familia: $($rs -join ', ')" + $(if ($s -in 'Microsoft', 'Valida') { ' (programa com assinatura digital valida)' } elseif (@($rs | Where-Object { $_ -match '_Virus_' }).Count) { ' (virus que infecta programas: reinstale o original)' } else { '' })
        if ($niv -ne 'INFO') { foreach ($x in $rs) { if ($x -match '(?i)_Ransomware_') { $script:FamiliasYara[(Get-FamiliaDaRegra $x)] = $true } } }
        $ja = @($script:Achados | Where-Object { $_.Acao -eq 'arquivo' -and $_.Alvo -eq $arq })
        if ($ja.Count) { $ja[0].Motivo += "; $mot"; if ($niv -eq 'CONFIRMADO') { $ja[0].Nivel = $niv; Marca-Ruim $arq }; if ($rs -match '_Ransomware_') { $ja[0].Categoria = 'Executavel de ransomware' }; continue }
        $cat = if ($rs -match '_Ransomware_') { 'Executavel de ransomware' } elseif ($rs -match '_Cryptominer_') { 'Minerador' } else { 'Malware' }
        if ($niv -eq 'CONFIRMADO') { Marca-Ruim $arq }
        Add-Achado $niv $cat $arq $mot $(if ($niv -eq 'INFO') { '' } else { 'arquivo' })
    }
}

# Antivirus guardam trechos de malware na propria memoria: procurar neles so gera alarme falso.
$script:RegexAntivirus = '(?i)^(MsMpEng|MpDefenderCoreService|NisSrv|SecurityHealth\w*|MsSense\w*|Sense\w+|CSFalcon\w*|Sentinel\w*|ekrn|egui|avp\w*|bd\w+|vsserv|Sophos\w*|Savservice|mbam\w*|McShield|mfe\w+|Avast\w*|AVG\w*|ccSvcHst|coreServiceShell|Ntrtscan|TmListen|xagt|elastic-\w+|RepMgr|cb|yara64)(\.exe)?$'
$script:RegexNavegador = '(?i)^(chrome|msedge|msedgewebview2|firefox|brave|opera|vivaldi)\.exe$'

function Varrer-Memoria {
    if ($SemMemoria -or -not (Iniciar-Yara)) { return }
    $l = @(Get-Procs | Where-Object { $_.ProcessId -gt 4 -and $script:Ancestrais -notcontains [int]$_.ProcessId -and $script:PidsProprios -notcontains [int]$_.ProcessId -and $_.Name -notmatch $script:RegexAntivirus -and $_.Name -notin 'Registry', 'Memory Compression', 'Secure System', 'vmmem', 'vmmemWSL' })
    Diz "Procurando familias de malware na memoria de $($l.Count) processos"
    $max = [math]::Max(2, [math]::Min(6, [Environment]::ProcessorCount)); $fila = New-Object Collections.Queue (, $l); $roda = @(); $lidos = 0
    while ($fila.Count -or $roda.Count) {
        while ($fila.Count -and $roda.Count -lt $max) { $p = $fila.Dequeue(); $x = Rodar-Programa $script:Yara "-C -w -a 90 `"$($script:Regras.memoria)`" $($p.ProcessId)" 120; $x.Alvo = $p; $roda += $x }
        Start-Sleep -Milliseconds 100
        if (-not $Limpar -and (Test-Parar)) { $fila.Clear(); foreach ($x in $roda) { try { $x.P.Kill() } catch { } }; break }
        foreach ($x in $roda) { if (-not $x.P.HasExited -and (Get-Date) -gt $x.Fim) { try { $x.P.Kill() } catch { } } }
        foreach ($x in @($roda | Where-Object { $_.P.HasExited })) {
            if (-not $x.P.ExitCode) { $lidos++ }
            Classificar-Memoria $x.Alvo $x.Saida.Result
        }
        $roda = @($roda | Where-Object { -not $_.P.HasExited })
        Write-Progress -Activity 'Memoria dos processos' -Status "$($fila.Count) na fila"
    }
    Write-Progress -Activity 'Memoria dos processos' -Completed
    Diz "$lidos de $($l.Count) processos lidos na memoria (os demais sao protegidos pelo Windows ou ja terminaram)"
    if ($l.Count -and -not $lidos) { $script:Incompleto = $true; Avisa 'Nenhum processo pode ser lido na memoria.' }
}

function Classificar-Memoria($p, [string]$saida) {
    $rs = @($saida -split "`r?`n" | ForEach-Object { if ($_ -match '^(\w+) \d+\s*$') { $Matches[1] } } | Select-Object -Unique); if (-not $rs.Count) { return }
    $exe = [string]$p.ExecutablePath; $s = Get-Assinatura $exe; $proc = [int]$p.ProcessId
    $conf = @($rs | Where-Object { (Get-PesoRegra $_) -eq 'CONFIRMADO' }).Count -gt 0
    $niv = if ($p.Name -match $script:RegexNavegador) { 'INFO' } elseif ($s -eq 'Valida') { if ($conf) { 'SUSPEITO' } else { 'INFO' } } elseif ($conf) { 'CONFIRMADO' } else { 'SUSPEITO' }
    $mot = "familia na memoria: $($rs -join ', ')"
    if ($s -eq 'Microsoft') { $mot += ' (codigo injetado em programa do Windows)' }
    foreach ($x in $rs) { if ($niv -ne 'INFO' -and $x -match '(?i)_Ransomware_') { $script:FamiliasYara[(Get-FamiliaDaRegra $x)] = $true } }
    $ja = @($script:Achados | Where-Object { $_.Categoria -eq 'Processo' -and $_.Dados.Pid -eq $proc -and $_.Resultado -eq 'nao tratado' })
    if ($ja.Count) { $ja[0].Motivo += "; $mot"; if ($niv -eq 'CONFIRMADO') { $ja[0].Nivel = $niv }; if ($rs -match '_Ransomware_') { $ja[0].Dados.Ransom = $true } }
    else { Add-Achado $niv 'Processo' "$($p.Name) ($proc) $exe" $mot $(if ($niv -eq 'INFO') { '' } elseif (Test-Critico $p.Name $exe) { 'manual' } else { 'processo' }) @{ Pid = $proc; Exe = $exe; Ransom = [bool]($rs -match '_Ransomware_'); Inicio = $p.CreationDate } }
    if ($niv -eq 'CONFIRMADO' -and $exe -and $s -in 'SemAssinatura', 'Invalida' -and -not (Test-Protegido $exe) -and -not $script:ArquivosRuins.ContainsKey($exe.ToLowerInvariant())) { Marca-Ruim $exe; Add-Achado CONFIRMADO 'Arquivo do processo' $exe $mot 'arquivo' }
}
