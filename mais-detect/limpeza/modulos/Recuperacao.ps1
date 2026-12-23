# arquivos criptografados
function Isolar-Criptografados {
    $l = @($script:Cripto); $notas = @($script:Achados | Where-Object { $_.Acao -eq 'isolar' })
    if (-not $l.Count -and -not $notas.Count) { return }
    Diz "Isolando $($l.Count) arquivo(s) criptografado(s) e $($notas.Count) nota(s) de resgate"
    $id = Split-Path $script:Raiz -Leaf; $falhas = 0
    foreach ($x in (@($l | ForEach-Object { [pscustomobject]@{ De = $_.Caminho; Tipo = 'cripto'; Obj = $_ } }) + @($notas | ForEach-Object { [pscustomobject]@{ De = $_.Alvo; Tipo = 'nota'; Obj = $_ } }))) {
        try {
            # mesmo disco, para mover na hora e sem gastar espaco
            $vol = if ($script:EhWindows) { [IO.Path]::GetPathRoot($x.De) } else { (Get-Raizes | Where-Object { $x.De.StartsWith($_) } | Select-Object -First 1) }
            $rel = $x.De.Substring($vol.Length).TrimStart('\', '/')
            $para = Join-Path (Join-Path (Join-Path $vol '_LimpaMaquina') $id) (Join-Path $(if ($x.Tipo -eq 'nota') { 'notas' } else { 'criptografados' }) $rel)
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($para))
            [IO.File]::Move($x.De, $para)
            Grava-Acao @{ tipo = 'isolado'; original = $x.De; isolado = $para }
            if ($x.Tipo -eq 'nota') { $x.Obj.Resultado = 'isolada' } else { $x.Obj | Add-Member Isolado $para -Force }
        } catch { $falhas++; if ($x.Tipo -eq 'nota') { $x.Obj.Resultado = "FALHOU: $($_.Exception.Message)" }; if ($falhas -le 20) { Diz "Falha ao isolar $($x.De): $($_.Exception.Message)" 'Red' } }
    }
    if ($falhas) { Avisa "$falhas arquivo(s) criptografado(s) ou nota(s) nao puderam ser isolados." }
}

function Get-Candidatos {
    # chaves passadas pelo usuario, arquivos de chave e textos dentro dos executaveis maliciosos
    $c = New-Object System.Collections.ArrayList
    foreach ($k in $Chave) { if (Test-Path -LiteralPath $k -ErrorAction SilentlyContinue) { [void]$script:ChavesAchadas.Insert(0, (Resolve-Path -LiteralPath $k).ProviderPath) } else { [void]$c.Add(@{ Bruto = $null; Texto = $k; Origem = 'informada' }) } }
    foreach ($f in @($script:ChavesAchadas | Select-Object -Unique)) {
        try {
            $b = [LimpaMaquina.Util]::Ler($f, 65536)
            [void]$c.Add(@{ Bruto = $b; Texto = $null; Origem = $f })
            $t = [Text.Encoding]::UTF8.GetString($b)
            if ($t -notmatch '[\x00-\x08]') { foreach ($ln in @($t -split '\r?\n' | Select-Object -First 200)) { foreach ($p in @($ln.Trim(), ($ln -replace '^[^:=]{1,40}[:=]\s*', '').Trim().Trim('"')) | Select-Object -Unique) { if ($p.Length -ge 4 -and $p.Length -le 200) { [void]$c.Add(@{ Bruto = $null; Texto = $p; Origem = $f }) } } } }
            if (-not $f.StartsWith($script:PChaves)) { Copy-Item -LiteralPath $f -Destination (Join-Path $script:PChaves ('{0:000}_{1}' -f $c.Count, [IO.Path]::GetFileName($f))) -ErrorAction Stop }
        } catch { Avisa "Chave candidata nao lida: $f" }
    }
    foreach ($a in @($script:Achados | Where-Object { $_.Acao -eq 'arquivo' -and $_.Categoria -match 'ransomware' })) {
        try { foreach ($t in [LimpaMaquina.Varredor]::Textos($a.Alvo, 3000)) { [void]$c.Add(@{ Bruto = $null; Texto = $t; Origem = $a.Alvo }) } } catch { }
    }
    return $c
}

function Get-Origem($a) { if ($a.Isolado) { $a.Isolado } else { $a.Caminho } }
function Get-Destino($a) { Join-Path ([IO.Path]::GetDirectoryName($a.Caminho)) $a.Limpo }
function Marca-Recuperado($a, [string]$como) {
    $a | Add-Member Recuperado $true -Force
    [void]$script:Recuperados.Add([pscustomobject]@{ Arquivo = Get-Destino $a; Metodo = $como }); Grava-Acao @{ tipo = 'recuperado'; arquivo = (Get-Destino $a); metodo = $como }
}
function Get-Pendentes { @($script:Cripto | Where-Object { -not $_.Recuperado -and $_.Limpo -and (($_.Tipo -eq 'CRIPTO' -and $_.Ext -eq '(mesmo nome)' -and $_.Isolado) -or $_.Limpo -ne [IO.Path]::GetFileName($_.Caminho)) }) }

function Recuperar-Arquivos($cand) {
    if (-not $script:Cripto.Count) { return }
    # 1. so renomeados: o conteudo esta inteiro
    foreach ($a in @(Get-Pendentes)) {
        $o = Get-Origem $a; $d = Get-Destino $a
        if ($a.Tipo -eq 'RENOMEADO' -and [LimpaMaquina.Formato]::Validar($o, [IO.Path]::GetExtension($a.Limpo)) -eq 1 -and -not (Test-Path -LiteralPath $d)) { try { [IO.File]::Copy($o, $d); Marca-Recuperado $a 'conteudo intacto, nome corrigido' } catch { } }
    }
    # 2. chaves encontradas
    $pend = @(Get-Pendentes)
    if ($pend.Count) {
        Diz "Testando $($cand.Count) chave(s) candidata(s) em $($pend.Count) arquivo(s)"
        $esq = New-Object 'System.Collections.Generic.List[LimpaMaquina.Esquema]'
        foreach ($c in $cand) { foreach ($e in [LimpaMaquina.Recuperador]::Esquemas($c.Bruto, $c.Texto)) { $e.Nome = "$($e.Nome), de $($c.Origem)"; $esq.Add($e) } }
        foreach ($g in ($pend | Group-Object Ext)) {
            $bons = @()
            foreach ($a in @($g.Group | Where-Object { [LimpaMaquina.Formato]::TemMagica([IO.Path]::GetExtension($_.Limpo)) } | Select-Object -First 5)) {
                $o = Get-Origem $a; $x = [IO.Path]::GetExtension($a.Limpo)
                $e = [LimpaMaquina.Recuperador]::Testar($o, $x, $esq); if (-not $e) { $e = [LimpaMaquina.Recuperador]::TestarXor($o, $x) }
                if ($e -and $bons -notcontains $e) { $bons += $e }
            }
            foreach ($e in $bons) {
                Diz "Chave funcionou para $($g.Name): $($e.Nome)" 'Green'
                foreach ($a in @($g.Group | Where-Object { -not $_.Recuperado })) {
                    if ([LimpaMaquina.Recuperador]::Decriptar((Get-Origem $a), (Get-Destino $a), [IO.Path]::GetExtension($a.Limpo), $e)) { Marca-Recuperado $a $e.Nome }
                }
            }
        }
    }
    # 3. decriptador indicado pela equipe, sempre em copias
    if ($Decriptador) { Usar-Decriptador }
    # 4. copias de sombra do Windows
    if ($script:EhWindows -and -not $SemSistema) { Recuperar-Sombra }
    Procurar-Copias
    $r = $script:Recuperados.Count
    Diz "$r de $($script:Cripto.Count) arquivo(s) criptografado(s) recuperado(s)" $(if ($r) { 'Green' } else { 'Yellow' })
}

# Copias integras com o mesmo nome em outras pastas. Podem ser outra versao, entao so lista.
function Procurar-Copias {
    $pend = @(Get-Pendentes); if (-not $pend.Count -or $Recuperar) { return }
    Diz "Procurando copias integras de $($pend.Count) arquivo(s) nos discos"
    $n = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($a in $pend) { [void]$n.Add($a.Limpo) }
    $l = @(foreach ($r in (Get-Raizes)) { $script:Motor.MesmoNome($r, $n, 50000) }); if (-not $l.Count) { return }
    $g = @{}; foreach ($f in $l) { $g[[IO.Path]::GetFileName($f).ToLowerInvariant()] += @($f) }
    $pend | Where-Object { $g.ContainsKey($_.Limpo.ToLowerInvariant()) } | ForEach-Object { foreach ($f in $g[$_.Limpo.ToLowerInvariant()]) { [pscustomobject]@{ Perdido = (Get-Destino $_); CopiaPossivel = $f; Modificada = [IO.File]::GetLastWriteTime($f).ToString('s') } } } | Export-Csv (Join-Path $script:Raiz 'copias-possiveis.csv') -NoTypeInformation -Encoding UTF8
    Diz "$($l.Count) copia(s) com o mesmo nome: veja copias-possiveis.csv" 'Green'
}

function Usar-Decriptador {
    $pasta = Join-Path $script:Raiz 'para-decriptar'; [void][IO.Directory]::CreateDirectory($pasta); $i = 0; $m = @{}
    foreach ($a in @(Get-Pendentes)) { $s = Join-Path $pasta (++$i); [void][IO.Directory]::CreateDirectory($s); try { [IO.File]::Copy((Get-Origem $a), (Join-Path $s ([IO.Path]::GetFileName($a.Caminho)))); $m[$s] = $a } catch { Avisa "Sem copia para decriptar: $($a.Caminho)" } }
    if (-not $m.Count) { return }
    Diz "Executando $Decriptador em $($m.Count) copia(s)"
    try { Start-Process -FilePath $Decriptador -ArgumentList $ArgumentosDecriptador.Replace('{PASTA}', $pasta) -Wait -ErrorAction Stop } catch { Avisa "O decriptador nao executou: $($_.Exception.Message)"; return }
    foreach ($s in $m.Keys) {
        $a = $m[$s]; $f = Join-Path $s $a.Limpo; $d = Get-Destino $a
        if ((Test-Path -LiteralPath $f) -and -not (Test-Path -LiteralPath $d) -and [LimpaMaquina.Formato]::Validar($f, [IO.Path]::GetExtension($a.Limpo)) -ne 0) {
            $h = [LimpaMaquina.Util]::Ler($f, 65536)
            if (-not [LimpaMaquina.Formato]::PareceCripto($h, $h.Length)) { [IO.File]::Copy($f, $d); Marca-Recuperado $a "decriptador $([IO.Path]::GetFileName($Decriptador))" }
        }
    }
}

function Recuperar-Sombra {
    $pend = @(Get-Pendentes); if (-not $pend.Count) { return }
    try { $sombras = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop | Sort-Object InstallDate -Descending) } catch { Avisa 'As copias de sombra nao puderam ser lidas; a recuperacao por elas nao foi tentada.'; return }
    $vol = @{}; foreach ($v in (Get-CimInstance Win32_Volume -ErrorAction SilentlyContinue)) { if ($v.DriveLetter) { $vol[$v.DeviceID] = $v.DriveLetter } }
    $i = 0
    foreach ($s in $sombras) {
        $l = $vol[$s.VolumeName]; if (-not $l) { continue }
        $lk = Join-Path $script:Raiz "sombra$((++$i))"
        & cmd.exe /c mklink /d "$lk" "$($s.DeviceObject)\" 2>&1 | Out-Null
        try {
            foreach ($a in (Get-Pendentes | Where-Object { $_.Caminho.StartsWith($l, 'OrdinalIgnoreCase') })) {
                $d = Get-Destino $a; $f = $lk + $d.Substring($l.Length)
                if ((Test-Path -LiteralPath $f) -and -not (Test-Path -LiteralPath $d)) {
                    $h = [LimpaMaquina.Util]::Ler($f, 65536)
                    if ([LimpaMaquina.Formato]::Validar($f, [IO.Path]::GetExtension($d)) -ne 0 -and -not [LimpaMaquina.Formato]::PareceCripto($h, $h.Length)) { try { [IO.File]::Copy($f, $d); Marca-Recuperado $a "copia de sombra de $($s.InstallDate)" } catch { } }
                }
            }
        } finally { & cmd.exe /c rmdir "$lk" 2>&1 | Out-Null }
    }
}

