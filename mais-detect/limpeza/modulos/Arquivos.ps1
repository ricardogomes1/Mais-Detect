# arquivos
function Iniciar-Motor {
    if (-not ('LimpaMaquina.Varredor' -as [type])) {
        $src = Join-Path $script:Base 'dados/Motor.cs'
        if ($PSVersionTable.PSVersion.Major -ge 6) { Add-Type -Path $src -IgnoreWarnings -WarningAction SilentlyContinue }
        else { Add-Type -TypeDefinition ([IO.File]::ReadAllText($src)) -Language CSharp -IgnoreWarnings -ReferencedAssemblies 'System', 'System.Core', 'System.IO.Compression' }
    }
}

function Get-Raizes {
    if ($Caminho) { return @($Caminho | ForEach-Object { (Resolve-Path -LiteralPath $_).ProviderPath }) }
    return @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -in 'Fixed', 'Removable' } | ForEach-Object { $_.RootDirectory.FullName })
}

function Varrer-Arquivos {
    $v = New-Object LimpaMaquina.Varredor
    foreach ($l in [IO.File]::ReadAllLines((Join-Path $script:Base 'dados/extensoes-ransomware.txt'))) {
        if (-not $l -or $l[0] -eq '#') { continue }
        if ($l[0] -eq '~') { [void]$v.ExtFraca.Add($l.Substring(1)) } else { [void]$v.ExtForte.Add($l) }
    }
    foreach ($n in $script:Ind.minerador.nomesArquivo) { [void]$v.NomesMiner.Add($n) }
    foreach ($n in $script:Ind.minerador.nomesSuspeitos) { [void]$v.NomesSuspeitos.Add($n) }
    foreach ($n in $script:Ind.ransomware.nomesArquivo) { [void]$v.NomesRansom.Add($n) }
    $v.TextosMiner = [string[]]$script:Ind.minerador.textos; $v.TextosRansom = [string[]]$script:Ind.ransomware.textos
    $v.FrasesNota = [string[]]$script:Ind.nota.frases; $v.MinimoFrases = $script:Ind.nota.minimo; $v.RegexNomeNota = $script:Ind.nota.regexNome
    # ignora so os proprios arquivos: se a ferramenta estiver em C:\ ou em Downloads, o resto da pasta e varrido
    foreach ($n in 'dados', 'modulos', 'bin', 'interface') { $v.Ignorar.Add((Join-Path $script:Base $n)) }; $v.Ignorar.Add($script:Raiz)
    foreach ($n in 'LimpaMaquina.ps1', 'Executar-Remoto.ps1', 'Atualizar.ps1', 'Executar.bat', 'Painel.ps1', 'Painel.bat') { [void]$v.IgnorarArquivos.Add((Join-Path $script:Base $n)) }
    foreach ($r in (Get-Raizes)) { $v.Ignorar.Add((Join-Path $r '_LimpaMaquina')) }
    foreach ($i in $Ignorar) { $v.Ignorar.Add($i) }
    foreach ($i in $script:PastasProprias) { $v.Ignorar.Add($i) }
    foreach ($i in $script:ArquivosProprios) { [void]$v.IgnorarArquivos.Add($i) }
    if ($script:EhWindows) {
        foreach ($p in "$env:SystemRoot\WinSxS", "$env:SystemRoot\servicing", "$env:SystemRoot\SoftwareDistribution", "$env:SystemRoot\assembly", "$env:ProgramData\Microsoft\Windows Defender", "$env:SystemDrive\System Volume Information") { $v.Ignorar.Add($p) }
    }
    foreach ($h in [IO.File]::ReadAllLines((Join-Path $script:Base 'dados/drivers-maliciosos.txt'))) { [void]$v.DrvMaliciosos.Add($h) }
    foreach ($h in [IO.File]::ReadAllLines((Join-Path $script:Base 'dados/drivers-vulneraveis.txt'))) { [void]$v.DrvVulneraveis.Add($h) }
    $v.Threads = [math]::Max(2, [math]::Min(8, [Environment]::ProcessorCount))
    if ($script:EhWindows -and -not $Profunda) { $v.RaizWindows = "$env:SystemRoot\" }
    $v.Preparar()
    foreach ($r in (Get-Raizes)) {
        if (Test-Parar) { break }
        Diz "Varrendo $r"
        $ps = [PowerShell]::Create().AddScript('param($v,$r) $v.Varrer($r)').AddArgument($v).AddArgument($r)
        $h = $ps.BeginInvoke(); $t = Get-Date
        while (-not $h.AsyncWaitHandle.WaitOne(1000)) {
            Write-Progress -Activity "Varrendo $r" -Status ('{0:N0} arquivos, {1:N0} indicios' -f $v.Arquivos, $v.Achados.Count) -CurrentOperation $v.Atual
            Diz-Progresso 'arquivos' $v.Arquivos $v.Atual; if (-not $Limpar -and (Test-Parar)) { $v.Parar = $true }
            if (((Get-Date) - $t).TotalMinutes -ge 5) { $t = Get-Date; Diz ('{0:N0} arquivos lidos. Agora em {1}' -f $v.Arquivos, $v.Atual) }
        }
        try { $ps.EndInvoke($h) } catch { Avisa "A varredura de $r parou antes do fim: $($_.Exception.Message)"; $script:Incompleto = $true }
        $ps.Dispose(); Write-Progress -Activity "Varrendo $r" -Completed
    }
    $script:Motor = $v
    if ($v.Componentes) { Diz ('{0:N0} componentes originais do Windows pulados (use -Profunda para analisar todos)' -f $v.Componentes) }
    if ($v.Erros) { Avisa ("{0:N0} arquivos ou pastas nao puderam ser lidos (veja pastas-nao-lidas.txt)." -f $v.Erros) }
    [IO.File]::WriteAllLines((Join-Path $script:Raiz 'pastas-nao-lidas.txt'), $v.PastasNegadas)
    if ($v.NaNuvem) { Avisa ("{0:N0} arquivos existem so na nuvem (OneDrive) e nao foram baixados nem analisados." -f $v.NaNuvem) }
    Classificar-Arquivos $v.Achados
    Diz-Progresso 'fim' $v.Arquivos ''
    if (-not (Test-Parar)) { Varrer-Yara $v.ListaYara }
}

function Classificar-Arquivos($lista) {
    foreach ($c in @($lista | Where-Object { Test-CopiaMaisDetect $_.Caminho } | ForEach-Object { $_.Caminho } | Select-Object -Unique)) { Add-Achado INFO 'Copia do Mais Detect' $c 'arquivo de outra copia desta ferramenta: contem listas de textos de malware para comparar. Apague a pasta se nao usa mais' }
    $lista = @($lista | Where-Object { -not (Test-CopiaMaisDetect $_.Caminho) })
    $temNota = @($lista | Where-Object Tipo -eq 'NOTA').Count -gt 0
    # extensao desconhecida repetida em muitos documentos: padrao de LockBit, Qilin, RansomHub
    $grupos = @($lista | Where-Object Tipo -eq 'EXT_DESCONHECIDA' | Group-Object { $_.Ext.ToLowerInvariant() })
    $extNovas = @{}
    foreach ($g in $grupos) {
        $junto = @($g.Group | Where-Object Contagem -gt 0).Count
        if ($junto -ge 3 -or ($temNota -and $g.Count -ge 10)) { $extNovas[$g.Name] = 'CONFIRMADO' } elseif ($g.Count -ge 25) { $extNovas[$g.Name] = 'SUSPEITO' }
    }
    $script:Cripto = @()
    foreach ($a in $lista) {
        switch ($a.Tipo) {
            'NOTA' { Add-Achado CONFIRMADO 'Nota de resgate' $a.Caminho $a.Motivo 'isolar' }
            'CRIPTO' { $script:Cripto += $a }
            'EXT_DESCONHECIDA' { if ($extNovas[$a.Ext.ToLowerInvariant()] -eq 'CONFIRMADO') { $a.Motivo = 'extensao nova repetida em documentos cifrados, com nota de resgate'; $script:Cripto += $a } }
            'RENOMEADO' { $script:Cripto += $a }
            { $_ -in 'PE_MINER', 'PE_RANSOM' } {
                $s = Get-Assinatura $a.Caminho
                if ($s -in 'Microsoft', 'Valida') { Add-Achado INFO 'Programa assinado com textos de malware' $a.Caminho $a.Motivo }
                elseif ($a.Tipo -eq 'PE_RANSOM' -and $a.Contagem -lt 3 -and -not (Test-PastaDeUsuario $a.Caminho)) { Marca-Ruim $a.Caminho; Add-Achado SUSPEITO 'Executavel de ransomware' $a.Caminho $a.Motivo 'arquivo' }
                else { Marca-Ruim $a.Caminho; Add-Achado CONFIRMADO $(if ($a.Tipo -eq 'PE_MINER') { 'Minerador' } else { 'Executavel de ransomware' }) $a.Caminho $a.Motivo 'arquivo' }
            }
            { $_ -in 'NOME_MINER', 'NOME_RANSOM' } {
                if ($script:ArquivosRuins.ContainsKey($a.Caminho.ToLowerInvariant())) { break }
                $s = Get-Assinatura $a.Caminho
                if ($s -in 'Microsoft', 'Valida') { Add-Achado INFO 'Nome de malware em programa assinado' $a.Caminho $a.Motivo }
                # so o nome nao prova: fora das pastas de usuario fica para a pessoa decidir
                elseif (-not (Test-PastaDeUsuario $a.Caminho)) { Add-Achado SUSPEITO $(if ($a.Tipo -eq 'NOME_MINER') { 'Minerador' } else { 'Executavel de ransomware' }) $a.Caminho $a.Motivo 'arquivo' }
                else { Marca-Ruim $a.Caminho; Add-Achado CONFIRMADO $(if ($a.Tipo -eq 'NOME_MINER') { 'Minerador' } else { 'Executavel de ransomware' }) $a.Caminho $a.Motivo 'arquivo' }
            }
            'NOME_SUSPEITO' {
                if (Test-PastaRuim $a.Caminho) { Add-Achado SUSPEITO 'Driver ou ferramenta de minerador' $a.Caminho 'usado por mineradores e esta em pasta temporaria ou publica' 'arquivo' }
                else { Add-Achado INFO 'Driver ou ferramenta' $a.Caminho $a.Motivo }
            }
            { $_ -in 'SCRIPT_MINER', 'CONFIG_MINER' } { Marca-Ruim $a.Caminho; Add-Achado CONFIRMADO 'Minerador' $a.Caminho $a.Motivo 'arquivo' }
            'SCRIPT_RANSOM' {
                if ($a.Contagem -ge 3 -or ($a.Contagem -ge 2 -and (Test-PastaDeUsuario $a.Caminho))) { Marca-Ruim $a.Caminho; Add-Achado CONFIRMADO 'Script de ransomware' $a.Caminho $a.Motivo 'arquivo' }
                elseif ($a.Contagem -ge 2) { Add-Achado SUSPEITO 'Script de ransomware' $a.Caminho $a.Motivo 'arquivo' }
                else { Add-Achado INFO 'Script com comando sensivel' $a.Caminho $a.Motivo }
            }
            { $_ -in 'PE_DISFARCADO', 'NOME_ENGANOSO' } {
                if ((Get-Assinatura $a.Caminho) -in 'Microsoft', 'Valida') { Add-Achado INFO 'Programa disfarcado' $a.Caminho "$($a.Motivo), mas com assinatura valida" }
                else { Add-Achado $(if ($a.Contagem -ge 2) { 'CONFIRMADO' } else { 'SUSPEITO' }) 'Programa disfarcado' $a.Caminho $a.Motivo 'arquivo' }
            }
            'DRV_MALICIOSO' { Marca-Ruim $a.Caminho; Add-Achado CONFIRMADO 'Driver malicioso' $a.Caminho $a.Motivo 'arquivo' }
            'DRV_VULNERAVEL' { if (Test-PastaDeUsuario $a.Caminho) { Add-Achado SUSPEITO 'Driver vulneravel' $a.Caminho "$($a.Motivo), em pasta de usuario" 'arquivo' } else { Add-Achado INFO 'Driver vulneravel' $a.Caminho "$($a.Motivo). Atualize ou remova o programa dono dele" } }
            'DECRIPTADOR' { Add-Achado INFO 'Possivel decriptador' $a.Caminho 'nao foi executado; veja o guia' }
        }
    }
    foreach ($g in ($lista | Where-Object Tipo -eq 'CRIPTO_SUSPEITO' | Group-Object Ext)) { Add-Achado INFO 'Extensao de ransomware sem outro indicio' "$($g.Count) arquivo(s) $($g.Name)" ('exemplo: ' + $g.Group[0].Caminho) }
    foreach ($k in $extNovas.Keys) { if ($extNovas[$k] -eq 'SUSPEITO') { Add-Achado INFO 'Extensao desconhecida em muitos documentos' $k 'conteudo cifrado, sem nota de resgate encontrada; confira' } }
    foreach ($a in ($lista | Where-Object { $_.Tipo -eq 'CHAVE' })) { [void]$script:ChavesAchadas.Add($a.Caminho) }
    $script:Familia = Get-Familia $lista
    if ($script:Cripto.Count) {
        foreach ($g in ($script:Cripto | Group-Object { "$($_.Ext)" })) { Add-Achado CONFIRMADO 'Arquivos criptografados' "$($g.Count) arquivo(s) com $($g.Name)" ('exemplo: ' + $g.Group[0].Caminho) 'cripto' }
    }
}
function Marca-Ruim([string]$p) { $script:ArquivosRuins[$p.ToLowerInvariant()] = $true }

function Get-Familia($lista) {
    $r = @()
    foreach ($f in $script:Ind.familias) {
        $e = @($script:Cripto | Where-Object { $x = $_.Ext.ToLowerInvariant(); @($f.ext | Where-Object { $x.EndsWith($_) }).Count }).Count
        $n = if ($f.nota) { @($lista | Where-Object { $_.Tipo -eq 'NOTA' -and $_.Caminho.ToLowerInvariant().Contains($f.nota) }).Count } else { 0 }
        if ($e -or $n) { $r += [pscustomobject]@{ Nome = $f.nome; Arquivos = $e; Notas = $n; Dica = $f.dica } }
    }
    foreach ($n in @($script:FamiliasYara.Keys)) { if (-not @($r | Where-Object { $n -match [regex]::Escape(($_.Nome -split '[/ ]')[-1]) }).Count) { $r += [pscustomobject]@{ Nome = $n; Arquivos = 0; Notas = 0; Dica = 'Reconhecida pela assinatura do executavel. Procure o decriptador pelo nome.' } } }
    return $r
}

