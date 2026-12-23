# limpeza
function Remover-Arquivo($a) {
    $f = $a.Alvo
    if (-not (Test-Path -LiteralPath $f)) { $a.Resultado = 'ja nao existe'; return }
    if (Test-Protegido $f) { $a.Resultado = 'mantido: arquivo do Windows assinado ou nao verificavel'; return }
    $sha = ''; try { $sha = [LimpaMaquina.Util]::Sha256($f) } catch { }
    $quar = ''
    try {
        try { [IO.File]::SetAttributes($f, 'Normal') } catch { }
        if ($a.Nivel -ne 'CONFIRMADO' -or $SoQuarentena) {
            $script:NQuar++; $quar = Join-Path $script:PQuar ('{0:0000}_{1}.quarentena' -f $script:NQuar, [IO.Path]::GetFileName($f))
            [LimpaMaquina.Util]::Transformar($f, $quar)
        }
        try { [IO.File]::Delete($f) }
        catch {
            if (-not $script:EhWindows) { throw }
            & takeown.exe /f $f /a 2>&1 | Out-Null; & icacls.exe $f /grant '*S-1-5-32-544:F' 2>&1 | Out-Null
            try { [IO.File]::Delete($f) } catch { if ([LimpaMaquina.Nativo]::ApagarNoReinicio($f)) { $a.Resultado = 'sera apagado ao reiniciar'; $script:Reiniciar = $true } else { throw } }
        }
        if (Test-Path -LiteralPath $f) { if ($a.Resultado -ne 'sera apagado ao reiniciar') { throw 'o arquivo continua no disco' } }
        else { $a.Resultado = if ($quar) { 'em quarentena' } else { 'apagado' } }
        Grava-Acao @{ tipo = 'arquivo'; original = $f; quarentena = $quar; sha256 = $sha; motivo = $a.Motivo; resultado = $a.Resultado }
    } catch { $a.Resultado = "FALHOU: $($_.Exception.Message)"; Diz "Falha ao remover $f : $($_.Exception.Message)" 'Red' }
}

# Encerrar estes processos derruba o Windows: so se o arquivo for falso.
function Test-Critico([string]$nome, [string]$exe) {
    if ($nome -notin 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'smss.exe', 'System', 'Registry', 'Memory Compression') { return $false }
    return (-not $exe -or $exe.StartsWith("$env:SystemRoot\", 'OrdinalIgnoreCase'))
}

function Parar-Processos {
    $l = @($script:Achados | Where-Object { $_.Acao -eq 'processo' -and $_.Resultado -eq 'nao tratado' })
    foreach ($a in $l) { try { [void][LimpaMaquina.Nativo]::Suspender($a.Dados.Pid) } catch { } }  # congela todos antes, para um nao reviver o outro
    foreach ($a in $l) {
        $d = $a.Dados
        $p = Get-Procs $d.Pid
        if (-not $p -or $p.CreationDate -ne $d.Inicio) { if ($p) { try { [void][LimpaMaquina.Nativo]::Retomar($d.Pid) } catch { } }; $a.Resultado = 'ja encerrado'; continue }
        if ($d.Ransom) { try { $m = Join-Path $script:PChaves "memoria_$($d.Pid).dmp"; [LimpaMaquina.Nativo]::Despejar($d.Pid, $m); Diz "Memoria do ransomware salva em $m (pode conter a chave)" } catch { Avisa "Memoria do processo $($d.Pid) nao foi salva: $($_.Exception.Message)" } }
        try { [LimpaMaquina.Nativo]::Encerrar($d.Pid); $a.Resultado = 'encerrado'; Grava-Acao @{ tipo = 'processo'; alvo = $a.Alvo; motivo = $a.Motivo } } catch { $a.Resultado = "FALHOU: $($_.Exception.Message)"; try { [void][LimpaMaquina.Nativo]::Retomar($d.Pid) } catch { } }
    }
}

function Salvar-Chave([string]$k) {
    $n = Join-Path $script:PReg ('{0:0000}.reg' -f (++$script:NReg))
    $k2 = $k -replace '^Microsoft\.PowerShell\.Core\\', '' -replace '^Registry::', '' -replace '^HKLM:\\', 'HKEY_LOCAL_MACHINE\'
    & reg.exe export $k2 $n /y 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'a copia de seguranca da chave falhou' }
    return $n
}

function Limpar-Sistema {
    $trat = 'CONFIRMADO', 'SUSPEITO'
    foreach ($a in @($script:Achados | Where-Object { $_.Nivel -in $trat -and $_.Resultado -eq 'nao tratado' -and $_.Acao -notin '', 'arquivo', 'processo', 'cripto', 'isolar' })) {
        $d = $a.Dados
        if ($a.Acao -eq 'reparo') { continue }
        if ($a.Categoria -eq 'Defesa desligada' -and -not $script:Infectado) { $a.Resultado = 'nao alterado: a maquina nao tem malware confirmado, pode ser politica da empresa'; continue }
        try {
            switch ($a.Acao) {
                'regvalor' {
                    if ($null -eq $d.Correto -and (Get-Item -LiteralPath $d.Chave -ErrorAction SilentlyContinue).GetValueNames() -notcontains $d.Nome) { $a.Resultado = 'ja removido'; continue }
                    $b = Salvar-Chave $d.Chave
                    if ($null -ne $d.Correto) { Set-ItemProperty -LiteralPath $d.Chave -Name $d.Nome -Value $d.Correto -ErrorAction Stop; $a.Resultado = 'corrigido' }
                    else { Remove-ItemProperty -LiteralPath $d.Chave -Name $d.Nome -Force -ErrorAction Stop; $a.Resultado = 'removido' }
                    Grava-Acao @{ tipo = 'registro'; alvo = $a.Alvo; copia = $b; motivo = $a.Motivo }
                }
                'regchave' {
                    foreach ($k in @($d.Junto, $d.Chave)) {
                        if (-not $k -or -not (Test-Path -LiteralPath $k)) { continue }
                        $b = Salvar-Chave $k; Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction Stop
                        Grava-Acao @{ tipo = 'registro'; alvo = $k; copia = $b; motivo = $a.Motivo }
                    }
                    $a.Resultado = 'removida'; if ($d.Junto) { $script:Reiniciar = $true }
                }
                'tarefa' {
                    $x = Join-Path $script:PReg ('tarefa_{0:0000}.xml' -f (++$script:NReg))
                    if ($d.Arquivo) {   # agendador parado: remove pelo arquivo
                        Copy-Item -LiteralPath $d.Arquivo -Destination $x -ErrorAction Stop; & schtasks.exe /delete /tn "$($d.Pasta)$($d.Nome)" /f 2>&1 | Out-Null
                        if (Test-Path -LiteralPath $d.Arquivo) { Remove-Item -LiteralPath $d.Arquivo -Force -ErrorAction Stop }
                        $a.Resultado = 'removida'; $script:Reiniciar = $true; Grava-Acao @{ tipo = 'tarefa'; nome = $d.Nome; pasta = $d.Pasta; copia = $x; motivo = $a.Motivo }; continue
                    }
                    [IO.File]::WriteAllText($x, (Export-ScheduledTask -TaskName $d.Nome -TaskPath $d.Pasta -ErrorAction Stop), [Text.Encoding]::Unicode)
                    Stop-ScheduledTask -TaskName $d.Nome -TaskPath $d.Pasta -ErrorAction SilentlyContinue
                    Unregister-ScheduledTask -TaskName $d.Nome -TaskPath $d.Pasta -Confirm:$false -ErrorAction Stop
                    $a.Resultado = 'removida'; Grava-Acao @{ tipo = 'tarefa'; nome = $d.Nome; pasta = $d.Pasta; copia = $x; motivo = $a.Motivo }
                }
                'servico' {
                    $b = Salvar-Chave "HKLM:\SYSTEM\CurrentControlSet\Services\$($d.Nome)"
                    & sc.exe config $d.Nome start= disabled 2>&1 | Out-Null; & sc.exe stop $d.Nome 2>&1 | Out-Null
                    & sc.exe delete $d.Nome 2>&1 | Out-Null
                    if ($LASTEXITCODE -notin 0, 1072) { throw "sc delete devolveu $LASTEXITCODE" }
                    $a.Resultado = 'removido'; Grava-Acao @{ tipo = 'servico'; nome = $d.Nome; copia = $b; motivo = $a.Motivo }
                }
                'wmi' {
                    Grava-Acao @{ tipo = 'wmi'; nome = $d.Nome; classe = $d.Classe; texto = $d.Texto; filtros = $d.Filtros }
                    Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object { $_.Consumer.Name -eq $d.Nome } | Remove-CimInstance -ErrorAction Stop
                    Get-CimInstance -Namespace root/subscription -ClassName $d.Classe | Where-Object Name -eq $d.Nome | Remove-CimInstance -ErrorAction Stop
                    $emUso = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | ForEach-Object { $_.Filter.Name })
                    Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Where-Object { $_.Name -in $d.Filtros -and $_.Name -notin $emUso } | Remove-CimInstance -ErrorAction Stop
                    $a.Resultado = 'removida'
                }
                'bits' { Get-BitsTransfer -AllUsers | Where-Object JobId -eq $d.Id | Remove-BitsTransfer -ErrorAction Stop; $a.Resultado = 'removido'; Grava-Acao @{ tipo = 'bits'; alvo = $a.Alvo; motivo = $a.Motivo } }
                'manual' { $a.Resultado = 'precisa de acao manual: veja o motivo' }
                'defexc' {
                    $h = @{ "Exclusion$($d.Tipo)" = $d.Valor }; Remove-MpPreference @h -ErrorAction Stop
                    $a.Resultado = 'removida'; Grava-Acao @{ tipo = 'defender'; alvo = "$($d.Tipo) $($d.Valor)" }
                }
                'hosts' {
                    Copy-Item -LiteralPath $a.Alvo -Destination (Join-Path $script:PReg 'hosts.original') -Force -ErrorAction Stop
                    [IO.File]::SetAttributes($a.Alvo, 'Normal')
                    [IO.File]::WriteAllLines($a.Alvo, [string[]]@(Get-Content -LiteralPath $a.Alvo | Where-Object { $_ -notin $d.Linhas }))
                    $a.Resultado = 'corrigido'; Grava-Acao @{ tipo = 'hosts'; linhas = $d.Linhas }
                }
            }
        } catch { $a.Resultado = "FALHOU: $($_.Exception.Message)"; Diz "Falha em $($a.Alvo): $($_.Exception.Message)" 'Red' }
    }
}

function Reparar-Defesas {
    foreach ($a in @($script:Achados | Where-Object Acao -eq 'reparo')) {
        if (-not $script:Infectado) { $a.Resultado = 'nao alterado: a maquina nao tem malware confirmado, pode ser politica da empresa'; continue }
        try {
            switch ($a.Dados.Reparo) {
                'defender' { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop }
                'servico' {
                    $n = $a.Dados.Nome; $v = if ($n -in 'WinDefend', 'mpssvc', 'EventLog', 'UsoSvc', 'DoSvc', 'wscsvc') { 2 } else { 3 }
                    $b = Salvar-Chave "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
                    Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name Start -Value $v -ErrorAction Stop
                    Grava-Acao @{ tipo = 'registro'; alvo = "servico $n"; copia = $b; motivo = 'servico reativado' }; $script:Reiniciar = $true
                }
                'firewall' { Set-NetFirewallProfile -Name $a.Dados.Nome -Enabled True -ErrorAction Stop }
                'recuperacao' { & bcdedit.exe /set '{default}' recoveryenabled Yes | Out-Null; if ($LASTEXITCODE) { throw 'bcdedit falhou' }; & reagentc.exe /enable 2>&1 | Out-Null }
            }
            $a.Resultado = 'reativado'
        } catch { $a.Resultado = "FALHOU: $($_.Exception.Message)" }
    }
}

