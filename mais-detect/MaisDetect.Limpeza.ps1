<#
    Mais Detect - Limpeza (aba do painel).
    Varre a máquina atrás de mineradores, ransomware e outros malwares, limpa o que você escolher, isola os arquivos
    criptografados e tenta recuperá-los. O motor é o LimpaMaquina, na pasta "limpeza" ao lado deste arquivo.
    Este arquivo é carregado pelo MaisDetect.ps1. O motor roda em outro processo: o painel só pede e mostra o resultado.
#>
$LimpezaDir = Join-Path $Pasta 'limpeza'
$LimpezaScript = Join-Path $LimpezaDir 'LimpaMaquina.ps1'
$LimpezaSaida = Join-Path $DirDados 'limpeza'
$ArqLimpezaAtual = Join-Path $LimpezaSaida 'atual.json'
$LimpezaUtf8 = New-Object Text.UTF8Encoding($false)
$script:LimpTarefa = $null      # o que está rodando agora
$script:LimpMotivo = ''         # última linha de uma tarefa que parou no meio, para o SOC mostrar
$script:LimpUltima = $null      # resultado da última tarefa, para o painel mostrar
$script:LimpLista = $null       # análises anteriores (lidas do disco só quando muda)
$script:LimpRegras = $null

function Get-LimpezaMotivo {
    # Vazio = pode usar. Senão, o motivo que aparece no painel.
    if ($Analise) { return 'Cliente de análise: nada é alterado nesta máquina.' }
    if ($PSVersionTable.PSVersion -lt [version]'3.0') { return "A limpeza precisa do PowerShell 3.0 ou mais novo, e esta máquina tem o $($PSVersionTable.PSVersion)." }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { return 'A limpeza precisa do PowerShell de 64 bits.' }
    $falta = New-Object System.Collections.Generic.List[string]
    $lista = @('LimpaMaquina.ps1', 'dados\Motor.cs', 'dados\indicadores.json', 'dados\extensoes-ransomware.txt', 'dados\drivers-maliciosos.txt', 'dados\drivers-vulneraveis.txt')
    foreach ($m in 'Comum', 'Arquivos', 'Yara', 'Processos', 'Persistencia', 'Defesas', 'Historico', 'Limpeza', 'Recuperacao', 'DefenderRede', 'Blindagem', 'Vigia', 'Desfazer', 'Relatorio') { $lista += "modulos\$m.ps1" }
    foreach ($f in $lista) { if (-not (Test-Path -LiteralPath (Join-Path $LimpezaDir ($f.Replace('\', [IO.Path]::DirectorySeparatorChar))))) { $falta.Add($f) } }
    if ($falta.Count -eq 0) { return '' }
    if ($falta.Count -eq $lista.Count) { return 'A pasta "limpeza" não está ao lado do MaisDetect.ps1. Copie a pasta mais-detect inteira do zip e instale de novo.' }
    return "Faltam arquivos na pasta de limpeza ($(@($falta | Select-Object -First 3) -join ', ')). O antivírus pode ter removido: libere a pasta $LimpezaDir e instale de novo."
}

function Format-LimpezaArg([string]$s) {
    if ($s.Contains('"')) { throw 'O texto não pode ter aspas.' }
    if ($s -match '^[\w.,:\\/-]+$' -and -not $s.EndsWith('\')) { return $s }
    return '"' + ($s -replace '(\\+)$', '$1$1') + '"'
}

$LimpezaConsole = [Text.Encoding]::UTF8     # como o Windows grava a saída redirecionada do motor (página de código do console)
try { $LimpezaConsole = [Console]::OutputEncoding } catch { }

function ConvertFrom-LimpezaJson([string]$texto) {
    # O ConvertFrom-Json do PowerShell 5.1 recusa textos acima de 2 MB, e um relatório com milhares de itens passa disso.
    try { return (ConvertFrom-Json $texto -ErrorAction Stop) }
    catch {
        if ($texto.Length -lt 1MB -or $PSVersionTable.PSVersion.Major -gt 5) { throw }
        Add-Type -AssemblyName System.Web.Extensions
        $js = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $js.MaxJsonLength = [int]::MaxValue
        return $js.DeserializeObject($texto)
    }
}

function Read-LimpezaSaida($t) {
    # Fim do que o motor escreveu na tela, sem cores nem avisos do PowerShell.
    $l = ((Read-LimpezaTexto $t.Texto 8192 $LimpezaConsole) + "`n" + (Read-LimpezaTexto $t.Erro 8192 $LimpezaConsole)) -replace '\x1b\[[\d;]*m', ''
    return ,@($l -split "`r?`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*(WARNING|AVISO):' } | Select-Object -Last 8)
}

function Read-LimpezaTexto([string]$arq, [int]$ultimosBytes = 0, [Text.Encoding]$cod = [Text.Encoding]::UTF8) {
    # Lê um arquivo que o motor pode estar gravando. Com $ultimosBytes, só o fim (sem a primeira linha cortada).
    if (-not [IO.File]::Exists($arq)) { return '' }
    $fs = $null
    try {
        $fs = New-Object IO.FileStream($arq, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $cortou = $false
        if ($ultimosBytes -gt 0 -and $fs.Length -gt $ultimosBytes) { [void]$fs.Seek(-$ultimosBytes, [IO.SeekOrigin]::End); $cortou = $true }
        $sr = New-Object IO.StreamReader($fs, $cod)
        $t = $sr.ReadToEnd()
        if ($cortou) { $p = $t.IndexOf("`n"); if ($p -ge 0) { $t = $t.Substring($p + 1) } }
        return $t.TrimStart([char]0xFEFF)
    } catch { return '' } finally { if ($fs) { $fs.Dispose() } }
}

function Get-LimpezaPasta([string]$nome) {
    # Só aceita o nome de uma análise que existe: nada de caminho vindo do navegador.
    if ($nome -notmatch '^\d{4}-\d{2}-\d{2}_\d{6}(_\d+)?$') { throw 'Análise inválida.' }
    $p = Join-Path $LimpezaSaida $nome
    if (-not (Test-Path -LiteralPath $p -PathType Container)) { throw 'Esta análise não existe mais no disco.' }
    return $p
}

function Get-LimpezaLista {
    if ($null -ne $script:LimpLista) { return $script:LimpLista }
    $l = New-Object System.Collections.ArrayList
    foreach ($d in @(Get-ChildItem -LiteralPath $LimpezaSaida -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d{4}-\d{2}-\d{2}_\d{6}(_\d+)?$' } | Sort-Object Name -Descending | Select-Object -First 50)) {
        $f = Join-Path $d.FullName 'relatorio.json'
        if (-not [IO.File]::Exists($f)) { continue }
        $buf = New-Object char[] 1500
        $sr = New-Object IO.StreamReader($f, [Text.Encoding]::UTF8)
        try { $n = $sr.ReadBlock($buf, 0, 1500) } finally { $sr.Dispose() }
        $ini = New-Object string($buf, 0, $n)
        $v = @{}
        foreach ($m in [regex]::Matches($ini, '"(data|modo|confirmados|suspeitos|criptografados|recuperados|restantes|incompleto)":\s*"?([^",\r\n}]+)')) { if (-not $v.ContainsKey($m.Groups[1].Value)) { $v[$m.Groups[1].Value] = $m.Groups[2].Value.Trim() } }
        $i = New-Object System.Collections.Specialized.OrderedDictionary
        $limp = ($v['modo'] -eq 'Limpeza')
        $inc = ($v['incompleto'] -eq 'true')
        $i.Add('Nome', $d.Name); $i.Add('Data', "$($v['data'])"); $i.Add('Limpeza', $limp); $i.Add('Incompleto', $inc)
        foreach ($k in 'confirmados', 'suspeitos', 'criptografados', 'restantes') { $i.Add($k, [int]$v[$k]) }
        [void]$l.Add($i)
    }
    $script:LimpLista = $l.ToArray()
    return $script:LimpLista
}

function Get-LimpezaRegras {
    if ($script:LimpRegras) { return $script:LimpRegras }
    $d = (Read-LimpezaTexto (Join-Path (Join-Path $LimpezaDir 'dados') 'atualizado-em.txt')).Trim()
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Data', $d)
    $yara = Test-Path -LiteralPath (Join-Path (Join-Path $LimpezaDir 'bin') 'yara64.exe')
    $o.Add('Yara', $yara)
    $script:LimpRegras = $o
    return $o
}

function Get-LimpezaJson {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $mot = Get-LimpezaMotivo
    $o.Add('Disponivel', (-not $mot)); $o.Add('Motivo', $mot)
    if ($mot) { return (ConvertTo-Json -Compress -InputObject $o) }
    $t = $script:LimpTarefa
    $o.Add('Rodando', [bool]$t)
    if ($t) {
        $seg = [int]((Get-Date) - $t.Inicio).TotalSeconds
        $o.Add('Tipo', $t.Tipo); $o.Add('Segundos', $seg); $o.Add('Parando', [bool]$t.Parando); $o.Add('PodeParar', ($t.Tipo -eq 'varrer'))
        $fase = ''; $arquivos = 0; $atual = ''; $vivo = New-Object System.Collections.ArrayList
        if ($t.Tipo -in 'varrer', 'limpar') {
            foreach ($l in ((Read-LimpezaTexto (Join-Path $t.Pasta 'registro.log') 16384) -split "`r?`n")) {
                if ($l -match '^\S+ (.+)$') { $m = $Matches[1]; if ($m -cnotmatch '^(CONFIRMADO|SUSPEITO) ' -and $m -notmatch '^LimpaMaquina ') { $fase = $m } }
            }
            $pr = Read-LimpezaTexto (Join-Path $t.Pasta 'progresso.json')
            if ($pr) { try { $j = ConvertFrom-Json $pr; $arquivos = [long]$j.arquivos; $atual = "$($j.atual)" } catch { } }
            foreach ($l in @((Read-LimpezaTexto (Join-Path $t.Pasta 'ao-vivo.jsonl') 131072) -split "`r?`n" | Where-Object { $_ } | Select-Object -Last 200)) { try { [void]$vivo.Add((ConvertFrom-Json $l)) } catch { } }
        } else {
            $ult = Read-LimpezaSaida $t
            if ($ult.Count) { $fase = ($ult[-1] -replace '^\[[\d:]+\] ', '').Trim() }
        }
        $o.Add('Fase', $fase); $o.Add('Arquivos', $arquivos); $o.Add('Atual', $atual); $o.Add('AoVivo', $vivo.ToArray())
    }
    $o.Add('Ultima', $script:LimpUltima)
    $o.Add('Analises', @(Get-LimpezaLista))
    $o.Add('Regras', (Get-LimpezaRegras))
    $isolada = $false
    if ($env:ProgramData) { $isolada = Test-Path -LiteralPath (Join-Path $env:ProgramData 'LimpaMaquina-rede.json') }
    $o.Add('RedeIsolada', $isolada)
    $o.Add('Servico', [bool]$Servico)
    $o.Add('PastaDados', $LimpezaSaida)
    return (ConvertTo-Json -Compress -Depth 6 -InputObject $o)
}

function Get-LimpezaAnaliseJson([string]$nome) {
    $p = Get-LimpezaPasta $nome
    $rel = (Read-LimpezaTexto (Join-Path $p 'relatorio.json')).Trim()
    if (-not $rel) { throw 'Esta análise não terminou: não há relatório.' }
    $feitos = @{}
    foreach ($n in ((Read-LimpezaTexto (Join-Path $p 'restaurados.txt')) -split "`r?`n")) { if ($n) { $feitos[$n.Trim()] = $true } }
    $guard = New-Object System.Collections.ArrayList
    $recup = New-Object System.Collections.ArrayList
    $nRec = 0; $nIso = 0; $n = -1
    $arq = Join-Path $p 'acoes.jsonl'
    if ([IO.File]::Exists($arq)) {
        $fs = New-Object IO.FileStream($arq, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
        try {
            while ($null -ne ($l = $sr.ReadLine())) {
                $n++
                if ($l -match '"tipo":"isolado"') { $nIso++; continue }
                $ehRec = $l -match '"tipo":"recuperado"'
                if ($ehRec) { $nRec++; if ($recup.Count -ge 300) { continue } }
                elseif ($guard.Count -ge 2000) { continue }
                try { $a = ConvertFrom-Json $l } catch { continue }
                $i = New-Object System.Collections.Specialized.OrderedDictionary
                if ($ehRec) { $i.Add('Arquivo', "$($a.arquivo)"); $i.Add('Metodo', "$($a.metodo)"); [void]$recup.Add($i); continue }
                if ($a.tipo -notin 'arquivo', 'registro', 'servico', 'tarefa') { continue }
                if ($a.tipo -eq 'arquivo' -and -not $a.quarentena) { continue }
                $onde = "$($a.original)$($a.alvo)$($a.pasta)$($a.nome)"
                $hora = "$($a.hora)"
                if ($a.hora -is [datetime]) { $hora = $a.hora.ToString('s') }
                $volta = $feitos.ContainsKey("$n")
                $i.Add('N', $n); $i.Add('Tipo', "$($a.tipo)"); $i.Add('Onde', $onde); $i.Add('Motivo', "$($a.motivo)"); $i.Add('Hora', $hora); $i.Add('Restaurado', $volta)
                [void]$guard.Add($i)
            }
        } finally { $sr.Dispose() }
    }
    $cripto = New-Object System.Collections.ArrayList
    $csv = Join-Path $p 'arquivos-criptografados.csv'
    if ([IO.File]::Exists($csv)) {
        # Só as primeiras linhas: pode haver centenas de milhares de arquivos.
        $lin = @(Get-Content -LiteralPath $csv -TotalCount 301 -Encoding UTF8)
        foreach ($c in @($lin | ConvertFrom-Csv)) {
            $i = New-Object System.Collections.Specialized.OrderedDictionary
            $rec = ("$($c.Recuperado)" -eq 'True')
            $i.Add('Caminho', "$($c.Caminho)"); $i.Add('Ext', "$($c.Ext)"); $i.Add('Isolado', "$($c.Isolado)"); $i.Add('Recuperado', $rec)
            [void]$cripto.Add($i)
        }
    }
    $copias = New-Object System.Collections.ArrayList
    $csv = Join-Path $p 'copias-possiveis.csv'
    if ([IO.File]::Exists($csv)) {
        foreach ($c in @(@(Get-Content -LiteralPath $csv -TotalCount 301 -Encoding UTF8) | ConvertFrom-Csv)) {
            $i = New-Object System.Collections.Specialized.OrderedDictionary
            $i.Add('Perdido', "$($c.Perdido)"); $i.Add('Copia', "$($c.CopiaPossivel)"); $i.Add('Modificada', "$($c.Modificada)")
            [void]$copias.Add($i)
        }
    }
    $e = New-Object System.Collections.Specialized.OrderedDictionary
    $e.Add('Ok', $true); $e.Add('Nome', $nome); $e.Add('Guardados', $guard.ToArray()); $e.Add('Recuperados', $recup.ToArray()); $e.Add('NRecuperados', $nRec); $e.Add('NIsolados', $nIso)
    $soPasta = $false
    try { $soPasta = [bool](ConvertFrom-Json (Read-LimpezaTexto (Join-Path $p 'pedido.json'))).SemSistema } catch { $soPasta = $false }
    $e.Add('SoPasta', $soPasta)
    $e.Add('Cripto', $cripto.ToArray()); $e.Add('Copias', $copias.ToArray())
    $s = ConvertTo-Json -Compress -Depth 4 -InputObject $e
    return $s.Substring(0, $s.Length - 1) + ',"Relatorio":' + $rel + '}'
}

function New-LimpezaProprios {
    # O que é do próprio Mais Detect fica fora da varredura: programa, dados, iscas e processos.
    # Sem isso, as iscas mexidas disparariam a resposta a ransomware, e as listas de malware seriam "achadas".
    $pastas = New-Object System.Collections.Generic.List[string]
    $arqs = New-Object System.Collections.Generic.List[string]
    $pids = New-Object System.Collections.Generic.List[int]
    $pastas.Add($Pasta); $pastas.Add($DirDados)
    if ($ProtectDir) { $pastas.Add($ProtectDir) }
    if ($env:ProgramFiles) { $pastas.Add((Join-Path $env:ProgramFiles 'MaisDetect')); $pastas.Add((Join-Path $env:ProgramFiles 'MaisDetectCentral')) }
    if ($env:ProgramData) { $pastas.Add((Join-Path $env:ProgramData 'MaisDetectCentral')) }
    $pids.Add($PID)
    try { foreach ($c in @(ConvertFrom-Json (Read-LimpezaTexto (Join-Path $DirDados 'canarios.json')))) { foreach ($x in @($c)) { if ($x.Caminho) { $arqs.Add([string]$x.Caminho) } } } } catch { }
    try { foreach ($x in @((ConvertFrom-Json (Read-LimpezaTexto (Join-Path $DirDados 'iscas-discos.json'))).Itens)) { if ($x.Caminho) { $arqs.Add([string]$x.Caminho) } } } catch { }
    try { $s = ConvertFrom-Json (Read-LimpezaTexto (Join-Path $DirDados 'sentinela.json')); if ($s -and [int]$s.Pid -gt 4) { $pids.Add([int]$s.Pid) } } catch { }
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $o.Add('Pastas', $pastas.ToArray()); $o.Add('Arquivos', $arqs.ToArray()); $o.Add('Pids', $pids.ToArray())
    $f = Join-Path $LimpezaSaida 'proprios.json'
    [IO.File]::WriteAllText($f, (ConvertTo-Json -Compress -InputObject $o), $LimpezaUtf8)
    return $f
}

function Initialize-LimpezaPasta {
    # Só administradores e SYSTEM entram: aqui ficam a quarentena, as chaves e os pedidos que o motor obedece.
    if (-not (Test-Path -LiteralPath $LimpezaSaida)) { [void](New-Item -ItemType Directory -Path $LimpezaSaida -Force) }
    if ($env:OS -ne 'Windows_NT') { return }
    try {
        & icacls.exe $LimpezaSaida /setowner '*S-1-5-32-544' 2>&1 | Out-Null
        & icacls.exe $LimpezaSaida /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 2>&1 | Out-Null
    } catch { }
}

function Start-LimpezaProcesso([string]$tipo, [string]$arquivo, [string[]]$parametros, [string]$pastaAn) {
    if ($script:LimpTarefa) { throw 'Já existe uma tarefa de limpeza em andamento. Espere terminar.' }
    $mot = Get-LimpezaMotivo
    if ($mot) { throw $mot }
    Initialize-LimpezaPasta
    $s = Join-Path $LimpezaSaida "saida-$tipo.txt"
    $e = Join-Path $LimpezaSaida "saida-$tipo-erro.txt"
    # O MaisDetect.exe só aceita rodar o próprio Mais Detect: a limpeza é outro script e vai no PowerShell do Windows.
    $exe = Join-Path $PSHOME 'powershell.exe'
    if (-not [IO.File]::Exists($exe)) { $exe = (Get-Process -Id $PID).Path }
    $a = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Format-LimpezaArg (Join-Path $LimpezaDir $arquivo)))
    foreach ($x in $parametros) { $a += (Format-LimpezaArg $x) }
    $h = @{ FilePath = $exe; ArgumentList = ($a -join ' '); WorkingDirectory = $LimpezaDir; RedirectStandardOutput = $s; RedirectStandardError = $e; PassThru = $true; ErrorAction = 'Stop' }
    if ($env:OS -eq 'Windows_NT') { $h.WindowStyle = 'Hidden' }
    try { $p = Start-Process @h; $null = $p.Handle }
    catch { throw "Não consegui iniciar: $($_.Exception.Message). O antivírus pode ter bloqueado a pasta $LimpezaDir." }
    $script:LimpTarefa = @{ Tipo = $tipo; P = $p; Pasta = $pastaAn; Inicio = (Get-Date); Texto = $s; Erro = $e; Parando = $false }
    $script:LimpUltima = $null
    # Se o Mais Detect reiniciar no meio, volta a acompanhar este processo em vez de abrir outro por cima.
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    $ini = $p.StartTime.Ticks
    $o.Add('Pid', $p.Id); $o.Add('Ticks', $ini); $o.Add('Tipo', $tipo); $o.Add('Pasta', $pastaAn); $o.Add('Texto', $s); $o.Add('Erro', $e)
    try { [IO.File]::WriteAllText($ArqLimpezaAtual, (ConvertTo-Json -Compress -InputObject $o), $LimpezaUtf8) } catch { }
}

function Resume-LimpezaTarefa {
    if (-not [IO.File]::Exists($ArqLimpezaAtual)) { return }
    try {
        $j = ConvertFrom-Json (Read-LimpezaTexto $ArqLimpezaAtual)
        $p = Get-Process -Id ([int]$j.Pid) -ErrorAction SilentlyContinue
        if ($p -and [Math]::Abs($p.StartTime.Ticks - [long]$j.Ticks) -lt 20000000) {   # 2 s de folga: a hora de início pode variar um pouco entre leituras
            $script:LimpTarefa = @{ Tipo = "$($j.Tipo)"; P = $p; Pasta = "$($j.Pasta)"; Inicio = $p.StartTime; Texto = "$($j.Texto)"; Erro = "$($j.Erro)"; Parando = $false }
            return
        }
        # Terminou (ou foi interrompida) enquanto o Mais Detect estava parado: o laço do servidor ainda avisa o resultado.
        $fim = New-Object psobject -Property @{ HasExited = $true; ExitCode = $null }
        if ($p) { $p.Dispose() }
        $script:LimpTarefa = @{ Tipo = "$($j.Tipo)"; P = $fim; Pasta = "$($j.Pasta)"; Inicio = (Get-Date); Texto = "$($j.Texto)"; Erro = "$($j.Erro)"; Parando = $false }
        return
    } catch { }
    try { [IO.File]::Delete($ArqLimpezaAtual) } catch { }
}

function New-LimpezaAnalise([string]$tipo, $pedido, [string[]]$extra, $manter) {
    if ($script:LimpTarefa) { throw 'Já existe uma tarefa de limpeza em andamento. Espere terminar.' }
    $mot = Get-LimpezaMotivo
    if ($mot) { throw $mot }
    Initialize-LimpezaPasta
    $base = Get-Date -Format 'yyyy-MM-dd_HHmmss'
    $nome = $base; $k = 1
    while (Test-Path -LiteralPath (Join-Path $LimpezaSaida $nome)) { $k++; $nome = "${base}_$k" }
    $p = Join-Path $LimpezaSaida $nome
    [void](New-Item -ItemType Directory -Path $p -Force)
    [IO.File]::WriteAllText((Join-Path $p 'pedido.json'), (ConvertTo-Json -Compress -InputObject $pedido), $LimpezaUtf8)
    $a = @('-Saida', $LimpezaSaida, '-Nome', $nome, '-Proprios', (New-LimpezaProprios))
    if ($pedido.Caminho) { $a += @('-Caminho', [string]$pedido.Caminho) }
    if ($pedido.SemSistema) { $a += '-SemSistema' }
    if ($pedido.Profunda) { $a += '-Profunda' }
    if ($tipo -eq 'limpar') { $a += '-Limpar' }
    if ($manter -and @($manter).Count -gt 0) {
        $m = Join-Path $p 'manter.json'
        [IO.File]::WriteAllText($m, (ConvertTo-Json -Compress -InputObject @($manter)), $LimpezaUtf8)
        $a += @('-Manter', $m)
    }
    foreach ($x in $extra) { $a += $x }
    Start-LimpezaProcesso $tipo 'LimpaMaquina.ps1' $a $p
}

function Get-LimpezaPlural([int]$n, [string]$um, [string]$varios) { if ($n -eq 1) { return "1 $um" } return "$n $varios" }

function Test-LimpezaConcluida {
    # Chamada pelo laço do servidor: quando o processo termina, registra o resultado (e o alerta na hora, se for o caso).
    $t = $script:LimpTarefa
    if (-not $t -or -not $t.P.HasExited) { return }
    $script:LimpTarefa = $null; $script:LimpLista = $null; $script:LimpRegras = $null
    try { [IO.File]::Delete($ArqLimpezaAtual) } catch { }
    $cod = $null
    try { $cod = $t.P.ExitCode } catch { $cod = $null }
    $nome = ''
    if ($t.Pasta) { $nome = Split-Path -Leaf $t.Pasta }
    $txt = (Read-LimpezaSaida $t) -join "`n"
    $ok = $true; $msg = ''; $st = 'OK'
    if ($t.Tipo -in 'varrer', 'limpar') {
        $o = 'Varredura'
        if ($t.Tipo -eq 'limpar') { $o = 'Limpeza' }
        $j = $null
        try { $j = ConvertFrom-LimpezaJson (Read-LimpezaTexto (Join-Path $t.Pasta 'relatorio.json')) } catch { $j = $null }
        if (-not $j) {
            $ok = $false; $st = 'Critico'
            $msg = "$o não terminou. Não considere a máquina limpa."
            $script:LimpMotivo = ("$(@(($txt -split "`n") | Where-Object { $_.Trim() })[-1])").Trim()
            Add-EventoExterno 'Erro' 'Limpeza de malware' "$o não terminou: $(@($txt -split "`n")[-1])"
        } else {
            $res = "$(Get-LimpezaPlural $j.confirmados 'item confirmado' 'itens confirmados'), $(Get-LimpezaPlural $j.suspeitos 'suspeito' 'suspeitos') e $(Get-LimpezaPlural $j.criptografados 'arquivo criptografado' 'arquivos criptografados')"
            $st = 'OK'
            if ($t.Tipo -eq 'varrer') {
                if ($j.incompleto) { $st = 'Alerta' }
                if ([int]$j.suspeitos -gt 0) { $st = 'Alerta' }
                if ([int]$j.confirmados -gt 0) { $st = 'Critico' }
                $msg = "Varredura terminada: $res."
                if ($st -eq 'Critico') { $msg += ' Abra a aba Limpeza para tratar.' }
            } else {
                $msg = "Limpeza terminada: $res."
                $mant = @($j.achados | Where-Object { $_ -and $_.Resultado -eq 'mantido por escolha' }).Count
                if ([int]$j.restantes -gt 0) { $st = 'Critico'; $ok = $false; $msg += " $(Get-LimpezaPlural $j.restantes 'item continua' 'itens continuam') na máquina: reinicie e limpe de novo." }
                elseif ($j.reiniciar) { $st = 'Alerta'; $msg += ' Reinicie a máquina para concluir.' }
                elseif (-not $j.incompleto -and $mant -eq 0) { $msg += ' Nada restou na verificação final.' }
            }
            if ($t.Tipo -eq 'limpar' -and $mant -gt 0) {
                if ($st -eq 'OK') { $st = 'Alerta' }
                $msg += " $(Get-LimpezaPlural $mant 'item que você desmarcou continua' 'itens que você desmarcou continuam') na máquina."
            }
            if ($j.incompleto) { if ($st -eq 'OK') { $st = 'Alerta' }; $msg += ' Parte da análise não terminou: não considere a máquina limpa.' }
            Add-EventoExterno $st 'Limpeza de malware' $msg
            if ($t.Tipo -eq 'limpar') { $sync.VerificarAgora = $true }
        }
    } else {
        $ok = ($cod -eq 0 -or ($t.Tipo -eq 'recuperar' -and $cod -eq 1))
        if ($null -eq $cod) { $ok = $true }
        $msg = @{ recuperar = 'Tentativa de recuperação terminada.'; restaurar = 'Itens restaurados.'; rede = 'Rede religada.'; regras = 'Regras de detecção atualizadas.' }[$t.Tipo]
        if (-not $ok) { $msg = @{ recuperar = 'A recuperação parou antes do fim.'; restaurar = 'Nem tudo foi restaurado.'; rede = 'A rede não foi religada.'; regras = 'As regras não foram atualizadas. As antigas continuam valendo.' }[$t.Tipo] }
        $st = 'Info'
        if (-not $ok) { $st = 'Alerta' }
        Add-EventoExterno $st 'Limpeza de malware' $msg
    }
    $u = New-Object System.Collections.Specialized.OrderedDictionary
    $quando = (Get-Date).ToString('s')
    if ($ok -and $t.Tipo -in 'varrer', 'limpar', 'rede') { $txt = '' }
    $u.Add('Tipo', $t.Tipo); $u.Add('Nome', $nome); $u.Add('Ok', $ok); $u.Add('Status', $st); $u.Add('Mensagem', $msg); $u.Add('Detalhe', $txt); $u.Add('Em', $quando)
    $script:LimpUltima = $u
    try { $t.P.Dispose() } catch { }
}

function Stop-LimpezaVarredura {
    # Só a varredura pode parar no meio. Interromper uma limpeza deixaria a máquina pela metade.
    $t = $script:LimpTarefa
    if (-not $t -or $t.Tipo -ne 'varrer') { return $false }
    [IO.File]::WriteAllText((Join-Path $t.Pasta 'parar.txt'), 'x')
    $t.Parando = $true
    return $true
}

function Start-LimpezaItens($c, [string]$De = 'pelo painel') {
    # Trata os itens escolhidos de uma varredura que já terminou.
    $p = Get-LimpezaPasta "$($c.Nome)"
    $j = ConvertFrom-LimpezaJson (Read-LimpezaTexto (Join-Path $p 'relatorio.json'))
    if ($j.modo -eq 'Limpeza') { throw 'Esta análise já é de uma limpeza. Faça uma varredura nova.' }
    $sel = @{}
    foreach ($n in @($c.Selecionados)) { if ($null -ne $n) { $sel[[int]$n] = $true } }
    if ($sel.Count -eq 0) { throw 'Selecione pelo menos um item.' }
    $manter = New-Object System.Collections.ArrayList
    $n = -1
    foreach ($a in @($j.achados)) {
        $n++
        if (-not $a -or $a.Nivel -eq 'INFO' -or -not $a.Acao -or $a.Acao -eq 'manual') { continue }
        $i = New-Object System.Collections.Specialized.OrderedDictionary
        if ($sel.ContainsKey($n)) { $i.Add('Escolhido', $true) }
        $i.Add('Categoria', "$($a.Categoria)"); $i.Add('Alvo', "$($a.Alvo)"); $i.Add('Acao', "$($a.Acao)")
        [void]$manter.Add($i)
    }
    $pj = $null
    try { $pj = ConvertFrom-Json (Read-LimpezaTexto (Join-Path $p 'pedido.json')) } catch { $pj = $null }
    if (-not $pj) { throw 'Não sei o que esta varredura analisou. Faça uma varredura nova.' }
    $ped = New-Object System.Collections.Specialized.OrderedDictionary
    $semSis = [bool]$pj.SemSistema
    $prof = [bool]$pj.Profunda
    $ped.Add('Caminho', "$($pj.Caminho)"); $ped.Add('SemSistema', $semSis); $ped.Add('Profunda', $prof)
    $extra = @()
    if ($c.ApagarDeVez -ne $true) { $extra += '-SoQuarentena' }
    if (-not $ped.SemSistema) {
        $def = "$($c.Defender)"
        if ($def -and $def -notin 'Nao', 'Rapido', 'Completo', 'Offline') { throw 'Opção do Defender inválida.' }
        if ($def -and $def -ne 'Nao') { $extra += @('-Defender', $def) }
        if ($c.Reparar -eq $true) { $extra += '-Reparar' }
        if ($c.Blindar -eq $true) { $extra += '-Blindar' }
        if ($c.IsolarRede -eq $true) { $extra += '-IsolarRede' }
    }
    New-LimpezaAnalise 'limpar' $ped $extra $manter.ToArray()
    Add-EventoExterno 'Info' 'Limpeza de malware' "Limpeza iniciada ${De}: $(Get-LimpezaPlural $sel.Count 'item selecionado' 'itens selecionados')."
}

function Invoke-LimpezaPainel($req, [string]$acao) {
    $o = New-Object System.Collections.Specialized.OrderedDictionary
    try {
        $c = Read-Corpo $req
        switch ($acao) {
            'iniciar' {
                $cam = "$($c.Pasta)".Trim()
                if ($cam) {
                    if (-not [IO.Path]::IsPathRooted($cam) -or $cam.Contains('"') -or -not (Test-Path -LiteralPath $cam -PathType Container)) { throw "Não achei a pasta '$cam'. Escreva o caminho completo, por exemplo D:\Dados." }
                }
                $ped = New-Object System.Collections.Specialized.OrderedDictionary
                $prof = ($c.Profunda -eq $true)
                $semSis = [bool]$cam
                $ped.Add('Caminho', $cam); $ped.Add('SemSistema', $semSis); $ped.Add('Profunda', $prof)
                New-LimpezaAnalise 'varrer' $ped @() $null
                Add-EventoExterno 'Info' 'Limpeza de malware' 'Varredura iniciada pelo painel (não altera nada).'
            }
            'limpar' { Start-LimpezaItens $c }
            'parar' { if (-not (Stop-LimpezaVarredura)) { throw 'Não há varredura em andamento.' } }
            'restaurar' {
                Assert-SenhaPainel $req
                $p = Get-LimpezaPasta "$($c.Nome)"
                $it = @($c.Itens | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
                if ($it.Count -eq 0) { throw 'Selecione pelo menos um item.' }
                Start-LimpezaProcesso 'restaurar' 'LimpaMaquina.ps1' @('-Restaurar', $p, '-Itens', ($it -join ',')) $p
            }
            'recuperar' {
                Assert-SenhaPainel $req
                $p = Get-LimpezaPasta "$($c.Nome)"
                $chave = "$($c.Chave)".Trim()
                $dec = "$($c.Decriptador)".Trim()
                if (-not $chave -and -not $dec) { throw 'Informe a chave ou o decriptador.' }
                $a = @('-Recuperar', $p)
                if ($dec) {
                    if ($Servico) { throw "O Mais Detect está instalado como serviço, e o decriptador abriria sem janela. Rode no PowerShell como administrador: & '$LimpezaScript' -Recuperar '$p' -Decriptador '$dec'" }
                    if ($dec.Contains('"') -or -not [IO.Path]::IsPathRooted($dec) -or $dec -notmatch '\.exe$' -or -not (Test-Path -LiteralPath $dec -PathType Leaf)) { throw 'Decriptador não encontrado. Escreva o caminho completo do .exe.' }
                    $a += @('-Decriptador', $dec)
                }
                if ($chave) {
                    # Vai por arquivo, na pasta protegida da análise, para a chave não aparecer na linha de comando.
                    $pc = Join-Path $p 'chaves'
                    if (-not (Test-Path -LiteralPath $pc)) { [void](New-Item -ItemType Directory -Path $pc -Force) }
                    if ([IO.Path]::IsPathRooted($chave) -and (Test-Path -LiteralPath $chave -PathType Leaf)) { Copy-Item -LiteralPath $chave -Destination (Join-Path $pc ('informada_' + [IO.Path]::GetFileName($chave))) -Force -ErrorAction Stop }
                    else { [IO.File]::WriteAllText((Join-Path $pc "informada_$(Get-Date -Format 'HHmmss').txt"), $chave, $LimpezaUtf8) }
                }
                Start-LimpezaProcesso 'recuperar' 'LimpaMaquina.ps1' $a $p
            }
            'rede' { Start-LimpezaProcesso 'rede' 'LimpaMaquina.ps1' @('-LiberarRede') '' }
            'regras' { Start-LimpezaProcesso 'regras' 'Atualizar.ps1' @() '' }
            default { throw 'Ação desconhecida.' }
        }
        $o.Add('Ok', $true)
    } catch { $o.Clear(); $o.Add('Ok', $false); $o.Add('Mensagem', "$($_.Exception.Message)") }
    return (ConvertTo-Json -Compress -InputObject $o)
}

if (-not $Analise) { Resume-LimpezaTarefa }
