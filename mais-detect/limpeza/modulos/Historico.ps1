# reconstroi o ataque pelos registros do Windows (so informa, nao altera nada)
function Get-Eventos([hashtable]$f, [int]$max = 200) { try { return @(Get-WinEvent -FilterHashtable $f -MaxEvents $max -ErrorAction Stop) } catch { return @() } }

function Varrer-Historico {
    Diz 'Reconstruindo o historico do ataque'
    $de = (Get-Date).AddDays(-30); $h = @()
    if ($script:Cripto.Count) {
        $d = @($script:Cripto | Where-Object { $_.Data -gt [datetime]'2000-01-01' } | Sort-Object Data)
        if ($d.Count) { $h += [pscustomobject]@{ Data = $d[0].Data; O = 'Primeiro arquivo criptografado'; Q = $d[0].Caminho }; $h += [pscustomobject]@{ Data = $d[-1].Data; O = 'Ultimo arquivo criptografado'; Q = $d[-1].Caminho } }
        if ($d.Count -and ((Get-Date) - $d[-1].Data).TotalMinutes -lt 15 -and -not $script:JaAvisouAtivo) { $script:JaAvisouAtivo = $true; Avisa 'Ha arquivos criptografados nos ultimos 15 minutos: o ransomware pode estar ATIVO, aqui ou em outra maquina que acessa esta pela rede.' }
    }
    foreach ($e in (Get-Eventos @{ LogName = 'System'; Id = 7045; StartTime = $de })) {
        $n = [string]$e.Properties[0].Value; $c = [string]$e.Properties[1].Value; $t = Test-Comando $c $n
        if ($t.Nivel -in 'CONFIRMADO', 'SUSPEITO' -or $n -match '(?i)^(PSEXESVC|BTOBTO|[A-Za-z]{16})$') { $h += [pscustomobject]@{ Data = $e.TimeCreated; O = "Servico suspeito instalado: $n"; Q = $c } }
    }
    foreach ($e in (Get-Eventos @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $de } 3000)) {
        $x = [string]$e.Properties[2].Value; if ($x -match 'LimpaMaquina|Test-Comando' -or ([string]$e.Properties[4].Value).StartsWith($script:Base, 'OrdinalIgnoreCase') -or (Test-Proprio ([string]$e.Properties[4].Value))) { continue }
        $t = Test-Comando "powershell $x"; if ($t.Nivel -eq 'CONFIRMADO') { $h += [pscustomobject]@{ Data = $e.TimeCreated; O = "PowerShell malicioso: $($t.Motivos -join ', ')"; Q = $x.Substring(0, [math]::Min(300, $x.Length)) } }
    }
    foreach ($e in (Get-Eventos @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001; StartTime = (Get-Date).AddDays(-90) })) { $h += [pscustomobject]@{ Data = $e.TimeCreated; O = $(if ($e.Id -eq 5001) { 'Protecao do Defender desligada' } else { 'Defender detectou malware' }); Q = ($e.Message -replace '\s+', ' ').Substring(0, [math]::Min(400, ($e.Message -replace '\s+', ' ').Length)) } }
    foreach ($e in (Get-Eventos @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 25; StartTime = $de })) {
        $ip = [string]$e.Properties[2].Value; if ($ip -and $ip -notmatch '^(LOCAL|127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)') { $h += [pscustomobject]@{ Data = $e.TimeCreated; O = 'Acesso remoto (RDP) vindo da internet'; Q = "$($e.Properties[0].Value) de $ip" } }
    }
    foreach ($e in (Get-Eventos @{ LogName = 'Security', 'System'; Id = 1102, 104; StartTime = $de } 20)) { $h += [pscustomobject]@{ Data = $e.TimeCreated; O = 'Registro de eventos apagado'; Q = $e.LogName } }
    $f = @(Get-Eventos @{ LogName = 'Security'; Id = 4625; StartTime = $de } 5000 | ForEach-Object { [string]$_.Properties[19].Value } | Where-Object { $_ -and $_ -ne '-' } | Group-Object | Sort-Object Count -Descending | Select-Object -First 5)
    foreach ($g in $f) { if ($g.Count -ge 50) { Add-Achado INFO 'Tentativas de senha' $g.Name "$($g.Count) falhas de logon em 30 dias: possivel forca bruta" } }
    $script:Historico = @($h | Sort-Object Data)
    if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0) { Add-Achado INFO 'Acesso remoto (RDP)' 'ligado' 'porta de entrada comum de ransomware. Nunca exponha na internet' }
    $px = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($px.ProxyEnable -eq 1) { Add-Achado INFO 'Proxy configurado' $px.ProxyServer 'confira se e da empresa' }
}
