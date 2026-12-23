# desfazer
function Desfazer([string]$pasta) {
    $ok = 0; $er = 0; $n = -1
    $so = if ($Itens) { @($Itens -split ',' | ForEach-Object { [int]$_ }) } else { $null }   # linhas escolhidas no painel, a partir de 0
    foreach ($l in [IO.File]::ReadAllLines((Join-Path $pasta 'acoes.jsonl'))) {
        $n++; if ($null -ne $so -and $so -notcontains $n) { continue }
        $o = $l | ConvertFrom-Json
        try {
            switch ($o.tipo) {
                'arquivo' { if ($o.quarentena) { [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($o.original)); [LimpaMaquina.Util]::Transformar($o.quarentena, $o.original); $ok++ } }
                'isolado' { if (-not (Test-Path -LiteralPath $o.original)) { [IO.File]::Move($o.isolado, $o.original); $ok++ } }
                { $_ -in 'registro', 'servico' } { & reg.exe import $o.copia 2>&1 | Out-Null; if ($LASTEXITCODE) { throw 'reg import falhou' }; $ok++ }
                'tarefa' { Register-ScheduledTask -TaskName $o.nome -TaskPath $o.pasta -Xml ([IO.File]::ReadAllText($o.copia)) -ErrorAction Stop | Out-Null; $ok++ }
            }
            [IO.File]::AppendAllText((Join-Path $pasta 'restaurados.txt'), "$n`r`n")
        } catch { $er++; Diz "Nao restaurado: $($o.original)$($o.alvo)$($o.nome): $($_.Exception.Message)" 'Red' }
    }
    Diz "$ok item(ns) restaurado(s), $er falha(s). Itens apagados de vez nao voltam." 'Green'
    $script:FalhasDesfazer = $er
}

