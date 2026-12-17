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
:root{--bg:#f1f4fa;--card:#fff;--tx:#14203d;--mut:#5d6b87;--bd:#dfe5f0;--acc:#1e44d8;--acc2:#19b8e6;--th:#f6f8fc;--hv:#f4f7fe;
 --critico:#d92d20;--alerta:#dc6803;--info:#1e6fd9;--ok:#12a150;--erro:#7a5af8;
 --critico-s:#fdecea;--alerta-s:#fef3e2;--info-s:#e8f1fd;--ok-s:#e4f6ec;--erro-s:#f0ecfe;--marca1:#0a1659;--marca2:#1a2fb5;--sombra:0 1px 2px rgba(16,24,64,.06),0 2px 8px rgba(16,24,64,.05)}
@media (prefers-color-scheme:dark){:root{--bg:#070c1c;--card:#0f1730;--tx:#e7ecf7;--mut:#93a0bd;--bd:#1f2b4d;--acc:#3d68ff;--acc2:#22c3f0;--th:#0c1429;--hv:#142041;
 --critico:#f97066;--alerta:#fdb022;--info:#53a5f5;--ok:#32d583;--erro:#a48afb;
 --critico-s:rgba(249,112,102,.14);--alerta-s:rgba(253,176,34,.14);--info-s:rgba(83,165,245,.14);--ok-s:rgba(50,213,131,.13);--erro-s:rgba(164,138,251,.15);--marca1:#08113f;--sombra:0 1px 2px rgba(0,0,0,.3)}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 "Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--tx);-webkit-font-smoothing:antialiased}
.wrap{max-width:1400px;margin:0 auto;padding:clamp(12px,2vw,28px) clamp(10px,2.4vw,36px) 40px}
header{background:linear-gradient(115deg,var(--marca1) 0%,#0f1f86 55%,var(--marca2) 100%);color:#fff;border-radius:14px;padding:14px 18px;margin-bottom:16px;box-shadow:0 6px 20px rgba(10,22,89,.18)}
.marca{display:flex;align-items:center;gap:14px}.marca img{width:52px;height:52px;border-radius:12px;box-shadow:0 0 0 1px rgba(255,255,255,.18)}
.empresa{font-size:11px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--acc2)}
h1{margin:0;font-size:21px;font-weight:650;color:#fff}.sub{color:rgba(255,255,255,.75);font-size:13px}
h2{font-size:16px;font-weight:650;margin:26px 0 10px}h2 small{color:var(--mut);font-weight:400;font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:12px 14px 12px 16px;box-shadow:var(--sombra);position:relative;overflow:hidden}
.card::before{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:linear-gradient(var(--acc),var(--acc2))}
.card .n{font-size:26px;font-weight:700;font-variant-numeric:tabular-nums}.card .l{color:var(--mut);font-size:11px;font-weight:600;letter-spacing:.07em;text-transform:uppercase}
.scroll{overflow-x:auto;border:1px solid var(--bd);border-radius:12px;background:var(--card);box-shadow:var(--sombra)}
table{width:100%;border-collapse:collapse;background:var(--card)}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--bd);vertical-align:top}th{background:var(--th);font-size:11px;letter-spacing:.06em;color:var(--mut);text-transform:uppercase;font-weight:600}
tbody tr:last-child>td{border-bottom:0}tbody tr:hover>td{background:var(--hv)}
.tag{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11.5px;font-weight:600;white-space:nowrap}
.tag::before{content:"";display:inline-block;width:6px;height:6px;border-radius:50%;background:currentColor;margin-right:5px;vertical-align:1px}
.Critico{background:var(--critico-s);color:var(--critico)}.Alerta{background:var(--alerta-s);color:var(--alerta)}.Info{background:var(--info-s);color:var(--info)}.OK{background:var(--ok-s);color:var(--ok)}.Erro{background:var(--erro-s);color:var(--erro)}
.det{color:var(--mut);font-size:12px}ul{margin:8px 0;padding-left:18px}li{margin:3px 0}summary{cursor:pointer;color:var(--acc)}a{color:var(--acc)}
@media print{header,.card,th,.tag{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
</style></head><body><div class="wrap">
<header><div class="marca"><img src="data:image/jpeg;base64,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" alt="Mais Dados"><div><div class="empresa">Mais Dados</div><h1>Mais Detect &middot; Painel geral</h1>
<div class="sub">Gerado em $((Get-Date).ToString('dd/MM/yyyy HH:mm')) a partir de $($todos.Count) relatório(s)</div></div></div></header>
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
