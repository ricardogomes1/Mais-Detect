<#
.SYNOPSIS
    Mais Detect - consolida os JSON de várias máquinas em um painel por cliente.

.DESCRIPTION
    Lê todos os .json gerados pelo MaisDetect.ps1 em uma pasta (inclusive subpastas),
    mantém só a coleta mais recente de cada máquina e gera um painel HTML com:
      - visão geral de todos os clientes
      - por cliente: máquinas, pontuação, críticos e alertas
      - achados mais comuns no parque

.EXAMPLE
    .\Consolidar.ps1 -Pasta "\\servidor\maisdetect" -Saida ".\painel-geral.html"
#>
[CmdletBinding()]
param(
    [string]$Pasta,    # padrão: pasta central da configuração, ou C:\ProgramData\MaisDetect\relatorios
    [string]$Saida,    # padrão: C:\ProgramData\MaisDetect\painel-geral.html
    [string]$Cliente   # opcional: filtra um cliente
)

# Não usar $PSScriptRoot nos valores padrão do param: no Windows PowerShell 5.1 ele pode vir vazio
$DirDados = Join-Path $env:ProgramData 'MaisDetect'
if (-not $Pasta) {
    $arqCfg = Join-Path $DirDados 'config.json'
    if (Test-Path $arqCfg) {
        try { $c = Get-Content $arqCfg -Raw -Encoding UTF8 | ConvertFrom-Json; if ($c.Central) { $Pasta = $c.Central } } catch {}
    }
    if (-not $Pasta) { $Pasta = Join-Path $DirDados 'relatorios' }
}
if (-not $Saida) {
    if (-not (Test-Path $DirDados)) { New-Item -ItemType Directory -Path $DirDados -Force | Out-Null }
    $Saida = Join-Path $DirDados 'painel-geral.html'
}

$enc = { param($s) [System.Net.WebUtility]::HtmlEncode("$s") }

if (-not (Test-Path $Pasta)) {
    Write-Host "A pasta '$Pasta' não existe." -ForegroundColor Red
    Write-Host 'Rode o MaisDetect.ps1 primeiro, ou informe a pasta: .\Consolidar.ps1 -Pasta "\\servidor\maisdetect"'
    return
}

$todos = @(foreach ($f in Get-ChildItem -Path $Pasta -Filter *.json -Recurse -File) {
    try {
        $r = Get-Content $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($r.Maquina -and $r.Achados) { $r }
    } catch { Write-Warning "Ignorando $($f.Name): $($_.Exception.Message)" }
})
if ($Cliente) { $todos = @($todos | Where-Object { $_.Cliente -eq $Cliente }) }
if ($todos.Count -eq 0) {
    Write-Host "Nenhum relatório do Mais Detect encontrado em '$Pasta'." -ForegroundColor Red
    return
}

# Só a coleta mais recente de cada máquina
$atuais = @($todos | Group-Object Cliente, Maquina | ForEach-Object { $_.Group | Sort-Object DataColeta -Descending | Select-Object -First 1 })

$clientes = $atuais | Group-Object Cliente | Sort-Object Name
$corScore = { param($s) if ($s -ge 80) { 'var(--ok)' } elseif ($s -ge 50) { 'var(--alerta)' } else { 'var(--critico)' } }

$totMaq  = $atuais.Count
$totCrit = ($atuais | ForEach-Object { [int]$_.Resumo.Critico } | Measure-Object -Sum).Sum
$totAl   = ($atuais | ForEach-Object { [int]$_.Resumo.Alerta } | Measure-Object -Sum).Sum
$media   = [math]::Round(($atuais | Measure-Object Pontuacao -Average).Average)

# Achados mais comuns (Crítico/Alerta), normalizando nomes que trazem o usuário/serviço
$comuns = $atuais | ForEach-Object { $m = $_.Maquina; $_.Achados | Where-Object { $_.Status -in 'Critico','Alerta' } | ForEach-Object { [pscustomobject]@{ Chave = ($_.Item -replace ':.*$', ''); Status = $_.Status; Maquina = $m } } } |
    Group-Object Chave | Sort-Object Count -Descending | Select-Object -First 10
$linhasComuns = ($comuns | ForEach-Object {
    "<tr><td><span class='tag $($_.Group[0].Status)'>$($_.Group[0].Status)</span></td><td>$(& $enc $_.Name)</td><td>$(@($_.Group.Maquina | Select-Object -Unique).Count)</td></tr>"
}) -join ''

$secoes = foreach ($c in $clientes) {
    $maqs = $c.Group | Sort-Object Pontuacao
    $med = [math]::Round(($maqs | Measure-Object Pontuacao -Average).Average)
    $linhasMaq = foreach ($m in $maqs) {
        $achados = ($m.Achados | Where-Object { $_.Status -in 'Critico','Alerta','Erro' } | Sort-Object { if ($_.Status -eq 'Critico') { 0 } else { 1 } } | ForEach-Object {
            "<li><span class='tag $($_.Status)'>$($_.Status)</span> <b>$(& $enc $_.Item)</b> <span class='det'>$(& $enc $_.Detalhe)</span></li>"
        }) -join ''
        $so = if ($m.Inventario.Sistema) { "$($m.Inventario.Sistema.SO) $($m.Inventario.Sistema.Versao)" }
        $idade = [int]((Get-Date) - [datetime]$m.DataColeta).TotalDays
        "<tr><td><details><summary><b>$(& $enc $m.Maquina)</b></summary><ul>$achados</ul></details></td><td>$(& $enc $so)</td><td style='color:$(& $corScore $m.Pontuacao);font-weight:700'>$($m.Pontuacao)</td><td>$($m.Resumo.Critico)</td><td>$($m.Resumo.Alerta)</td><td>$(& $enc ([datetime]$m.DataColeta).ToString('dd/MM/yyyy HH:mm'))$(if ($idade -gt 7) { " <span class='tag Alerta'>há $idade dias</span>" })</td></tr>"
    }
@"
<section><h2>$(& $enc $c.Name) <small>$($c.Count) máquina(s) &middot; média <span style="color:$(& $corScore $med)">$med</span></small></h2>
<div class="scroll"><table><thead><tr><th>Máquina</th><th>Sistema</th><th>Pontuação</th><th>Críticos</th><th>Alertas</th><th>Última coleta</th></tr></thead><tbody>
$($linhasMaq -join "`n")
</tbody></table></div></section>
"@
}

$html = @"
<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mais Detect - Painel geral</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--tx:#1d2330;--mut:#667085;--bd:#e3e6eb;--critico:#c62828;--alerta:#d97706;--info:#2563eb;--ok:#15803d;--erro:#7c3aed}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b1f27;--tx:#e6e8ec;--mut:#98a2b3;--bd:#2b313c}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 Segoe UI,system-ui,sans-serif;background:var(--bg);color:var(--tx)}
.wrap{max-width:1200px;margin:0 auto;padding:24px 16px}h1{margin:0;font-size:22px}h2{font-size:18px;margin:28px 0 10px}h2 small{color:var(--mut);font-weight:400;font-size:13px}
.sub{color:var(--mut);margin:4px 0 20px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:14px}.card .n{font-size:28px;font-weight:700}.card .l{color:var(--mut);font-size:12px;text-transform:uppercase}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--bd);border-radius:10px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--bd);vertical-align:top}th{font-size:12px;color:var(--mut);text-transform:uppercase}
.tag{display:inline-block;padding:1px 7px;border-radius:99px;color:#fff;font-size:11px;font-weight:600}
.Critico{background:var(--critico)}.Alerta{background:var(--alerta)}.Info{background:var(--info)}.OK{background:var(--ok)}.Erro{background:var(--erro)}
.det{color:var(--mut);font-size:12px}ul{margin:8px 0;padding-left:18px}li{margin:3px 0}summary{cursor:pointer}.scroll{overflow-x:auto}
</style></head><body><div class="wrap">
<h1>Mais Detect &middot; Painel geral</h1>
<div class="sub">Gerado em $((Get-Date).ToString('dd/MM/yyyy HH:mm')) a partir de $($todos.Count) relatório(s)</div>
<div class="cards">
 <div class="card"><div class="l">Clientes</div><div class="n">$(@($clientes).Count)</div></div>
 <div class="card"><div class="l">Máquinas</div><div class="n">$totMaq</div></div>
 <div class="card"><div class="l">Pontuação média</div><div class="n" style="color:$(& $corScore $media)">$media</div></div>
 <div class="card"><div class="l">Críticos</div><div class="n" style="color:var(--critico)">$totCrit</div></div>
 <div class="card"><div class="l">Alertas</div><div class="n" style="color:var(--alerta)">$totAl</div></div>
</div>
<h2>Problemas mais comuns no parque</h2>
<div class="scroll"><table><thead><tr><th>Status</th><th>Achado</th><th>Máquinas</th></tr></thead><tbody>$linhasComuns</tbody></table></div>
$($secoes -join "`n")
</div></body></html>
"@

$html | Out-File -FilePath $Saida -Encoding UTF8
Write-Host "Painel consolidado: $Saida ($totMaq máquinas, $(@($clientes).Count) clientes)"
if ([Environment]::UserInteractive) { Start-Process $Saida }
