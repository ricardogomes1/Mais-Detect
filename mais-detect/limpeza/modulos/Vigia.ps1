# vigilancia por comportamento: iscas para ransomware e reanalise continua dos processos
function Criar-Iscas {
    $r = @{}
    $ps = @("$env:SystemDrive\Users\Public\Documents") + @(Get-Perfis | ForEach-Object { "$($_.LocalPath)\Documents"; "$($_.LocalPath)\Desktop" })
    foreach ($d in $ps) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        foreach ($n in '!_isca_limpamaquina.docx', 'zz_isca_limpamaquina.xlsx') {
            $f = Join-Path $d $n
            try { $b = New-Object byte[] 20480; (New-Object Random 7).NextBytes($b); $b[0] = 0x50; $b[1] = 0x4B; $b[2] = 3; $b[3] = 4; [IO.File]::WriteAllBytes($f, $b); [IO.File]::SetAttributes($f, 'Hidden'); $r[$f] = [LimpaMaquina.Util]::Sha256($f) } catch { }
        }
    }
    return $r
}
function Test-Iscas($iscas) {
    # exige duas iscas: uma so pode ter sido apagada por uma pessoa. Arquivo em uso nao conta.
    $m = @(foreach ($f in @($iscas.Keys)) { try { if (-not [IO.File]::Exists($f) -or [LimpaMaquina.Util]::Sha256($f) -ne $iscas[$f]) { $f } } catch { } })
    if ($m.Count -ge 2) { return ($m -join ', ') }
    return $null
}
function Get-Escrita { $r = @{}; foreach ($p in (Get-Procs)) { $r[[int]$p.ProcessId] = $p }; return $r }

function Vigiar-Maquina([int]$min) {
    $iscas = Criar-Iscas; $fim = (Get-Date).AddMinutes($min); $prox = (Get-Date).AddMinutes(1); $antes = Get-Escrita
    Diz "Vigiando por $min minuto(s) com $($iscas.Count) isca(s). Nao abra nem apague arquivos chamados isca_limpamaquina." 'Cyan'
    try {
        while ((Get-Date) -lt $fim) {
            Start-Sleep -Seconds 3; if ($Nome -and [IO.File]::Exists((Join-Path $script:Raiz 'parar.txt'))) { Diz 'Vigilancia interrompida no painel.' 'Yellow'; break }
            $agora = Get-Escrita; $f = Test-Iscas $iscas
            if ($f) {
                Diz "ISCA ALTERADA: $f. Ransomware em acao." 'Red'
                # quem mais gravou nos ultimos segundos, fora os programas do Windows
                $s = @($agora.Values | Where-Object { $_.ProcessId -gt 4 -and $script:Ancestrais -notcontains [int]$_.ProcessId -and $_.Name -notmatch $script:RegexAntivirus } | ForEach-Object { $b = if ($antes[[int]$_.ProcessId]) { [double]$antes[[int]$_.ProcessId].WriteOperationCount } else { 0 }; [pscustomobject]@{ P = $_; N = [double]$_.WriteOperationCount - $b } } | Where-Object { $_.N -ge 20 } | Sort-Object N -Descending | Select-Object -First 5)
                $achou = $false
                foreach ($x in $s) {
                    $p = $x.P; $exe = [string]$p.ExecutablePath; $sg = Get-Assinatura $exe; $int = $p.Name -match '(?i)^(powershell|pwsh|cmd|wscript|cscript|mshta|python\w*|java\w*|node|rundll32|regsvr32)\.exe$'
                    if ($sg -in 'Microsoft', 'Valida' -and -not $int) { Add-Achado INFO 'Gravacao intensa durante o ataque' "$($p.Name) ($($p.ProcessId)) $exe" "$($x.N) gravacoes"; continue }
                    $achou = $true; Add-Achado CONFIRMADO 'Processo' "$($p.Name) ($($p.ProcessId)) $exe" "gravou $($x.N) vezes enquanto as iscas eram criptografadas" $(if (Test-Critico $p.Name $exe) { 'manual' } else { 'processo' }) @{ Pid = [int]$p.ProcessId; Exe = $exe; Ransom = $true; Inicio = $p.CreationDate }
                    if ($exe -and $sg -in 'SemAssinatura', 'Invalida' -and -not (Test-Protegido $exe)) { Marca-Ruim $exe; Add-Achado CONFIRMADO 'Executavel de ransomware' $exe 'alterou arquivos-isca' 'arquivo' }
                }
                if (-not $achou -and -not $script:AvisouOrigem) { $script:AvisouOrigem = $true; Add-Achado CONFIRMADO 'Isca alterada' $f 'nenhum processo local responsavel: o ataque pode vir de outra maquina pela rede' 'manual'; Avisa 'As iscas foram alteradas e a origem nao esta nesta maquina. Desligue os compartilhamentos e procure a maquina de origem.' }
                if ($Limpar) { Parar-Processos; foreach ($a in @($script:Achados | Where-Object { $_.Acao -eq 'arquivo' -and $_.Nivel -ne 'INFO' -and $_.Resultado -eq 'nao tratado' })) { Remover-Arquivo $a } }
                foreach ($k in @($iscas.Keys)) { try { [IO.File]::Delete($k) } catch { } }; $iscas = Criar-Iscas
            }
            $antes = $agora
            if ((Get-Date) -ge $prox) {
                $prox = (Get-Date).AddMinutes(5); $script:Achados = [Collections.ArrayList]@($script:Achados | Where-Object Nivel -ne 'INFO')
                try { Varrer-Processos } catch { Avisa "Vigia: $($_.Exception.Message)" }
                if ($Limpar) { Parar-Processos; foreach ($a in @($script:Achados | Where-Object { $_.Acao -eq 'arquivo' -and $_.Nivel -ne 'INFO' -and $_.Resultado -eq 'nao tratado' })) { Remover-Arquivo $a } }
            }
        }
    } finally { foreach ($k in @($iscas.Keys)) { try { [IO.File]::SetAttributes($k, 'Normal'); [IO.File]::Delete($k) } catch { } } }
    Diz 'Vigilancia encerrada.'
}
