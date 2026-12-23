#Requires -Version 3.0
<#
.SYNOPSIS
  LimpaMaquina: encontra e remove mineradores e ransomware, isola arquivos criptografados e tenta recupera-los.
.DESCRIPTION
  Sem parametros, so varre e gera relatorio (nada e alterado).
  Com -Limpar, remove tudo que for confirmado, poe os suspeitos em quarentena, isola os arquivos
  criptografados e devolve ao lugar os que conseguir recuperar.
.EXAMPLE
  .\LimpaMaquina.ps1
.EXAMPLE
  .\LimpaMaquina.ps1 -Limpar -Defender Completo -Reparar -Blindar
.EXAMPLE
  .\LimpaMaquina.ps1 -Limpar -Vigiar 60
.EXAMPLE
  .\LimpaMaquina.ps1 -Limpar -Chave 'senha-ou-chave-em-hex-ou-base64'
.EXAMPLE
  .\LimpaMaquina.ps1 -Restaurar C:\LimpaMaquina\2026-12-22_150000
.EXAMPLE
  .\LimpaMaquina.ps1 -Recuperar C:\LimpaMaquina\2026-12-22_150000 -Chave 'chave obtida depois'
#>
[CmdletBinding()]
param(
    [switch]$Limpar,
    [switch]$SoQuarentena,
    [string[]]$Caminho,
    [string[]]$Ignorar = @(),
    [string[]]$Chave = @(),
    [string]$Decriptador,
    [string]$ArgumentosDecriptador = '"{PASTA}"',
    [ValidateSet('Nao','Rapido','Completo','Offline')][string]$Defender = 'Nao',
    [switch]$IsolarRede,
    [switch]$LiberarRede,
    [string]$Restaurar,
    [string]$Recuperar,
    [string]$Saida,
    [switch]$SemSistema,
    [switch]$SemYara,
    [switch]$SemMemoria,
    [switch]$Profunda,
    [switch]$Reparar,
    [switch]$Blindar,
    [ValidateRange(0, 10080)][int]$Vigiar = 0,
    # usados pelo painel
    [string]$Nome,
    [string]$Manter,
    [string]$Itens,
    # usado pelo Mais Detect: pastas, arquivos e processos dele, que nunca sao analisados nem removidos
    [string]$Proprios
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$script:Versao = '2.1'
$script:EhWindows = ($env:OS -eq 'Windows_NT')
$script:Base = $PSScriptRoot
$script:Achados = New-Object System.Collections.ArrayList
$script:Acoes = New-Object System.Collections.ArrayList
$script:Cripto = @()
$script:Recuperados = New-Object System.Collections.ArrayList
$script:ArquivosRuins = @{}
$script:Avisos = New-Object System.Collections.ArrayList
$script:ProcSuspeitos = @{}
$script:ChavesAchadas = New-Object System.Collections.ArrayList
$script:NQuar = 0
$script:Historico = @()
$script:PastasProprias = @(); $script:ArquivosProprios = @(); $script:PidsProprios = @()

foreach ($m in 'Comum', 'Arquivos', 'Yara', 'Processos', 'Persistencia', 'Defesas', 'Historico', 'Limpeza', 'Recuperacao', 'DefenderRede', 'Blindagem', 'Vigia', 'Desfazer', 'Relatorio') { . (Join-Path $PSScriptRoot "modulos/$m.ps1") }

function Varrer-Sistema {
    if ($SemSistema -or -not $script:EhWindows) { return }
    Montar-Perfis
    try { foreach ($f in @('Varrer-Processos') + $(if (-not $script:MemoriaFeita) { 'Varrer-Memoria' }) + @('Varrer-Registro', 'Varrer-Tarefas', 'Varrer-Servicos', 'Varrer-WMI', 'Varrer-Inicializar', 'Varrer-Extras', 'Varrer-Defesas', 'Varrer-Historico')) { if (Test-Parar) { break }; try { & $f } catch { Avisa "$f nao terminou: $($_.Exception.Message)"; $script:Incompleto = $true } } } finally { if (-not $Limpar) { Desmontar-Perfis } }
}

function Principal {
    if ($script:EhWindows) {
        $adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $adm) { Write-Host 'Abra o PowerShell como administrador.' -ForegroundColor Red; return 3 }
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Write-Host 'Use o PowerShell de 64 bits.' -ForegroundColor Red; return 3 }
        try { [Diagnostics.Process]::EnterDebugMode() } catch { }
    }
    if ($LiberarRede) { Liberar-Rede; return 0 }
    if ($Proprios) { Ler-Proprios $Proprios }
    Iniciar-Motor
    if ($Restaurar) { $script:Raiz = $Restaurar; Desfazer $Restaurar; return $(if ($script:FalhasDesfazer) { 2 } else { 0 }) }

    if ($Recuperar) {
        $script:Raiz = (Resolve-Path -LiteralPath $Recuperar).ProviderPath; $script:PChaves = Join-Path $script:Raiz 'chaves'
        $script:Log = Join-Path $script:Raiz 'registro.log'; $script:Diario = Join-Path $script:Raiz 'acoes.jsonl'
        $script:Cripto = @(Import-Csv (Join-Path $script:Raiz 'arquivos-criptografados.csv') | ForEach-Object { [pscustomobject]@{ Tipo = $_.Tipo; Caminho = $_.Caminho; Limpo = $_.Limpo; Ext = $_.Ext; Tamanho = $_.Tamanho; Isolado = $_.Isolado; Recuperado = ($_.Recuperado -eq 'True') } })
        foreach ($f in (Get-ChildItem -LiteralPath $script:PChaves -File | Where-Object Extension -ne '.dmp')) { [void]$script:ChavesAchadas.Add($f.FullName) }
        Recuperar-Arquivos (Get-Candidatos)
        Salvar-ListaCripto
        return $(if (@($script:Cripto | Where-Object { -not $_.Recuperado }).Count) { 1 } else { 0 })
    }
    if (-not $Saida) { $Saida = if ($script:EhWindows) { "$env:SystemDrive\LimpaMaquina" } else { '/tmp/LimpaMaquina' } }
    if ($Nome -and $Nome -notmatch '^[\w-]+$') { Write-Host 'Nome invalido.' -ForegroundColor Red; return 3 }
    $script:Raiz = Join-Path $Saida $(if ($Nome) { $Nome } else { Get-Date -Format 'yyyy-MM-dd_HHmmss' })
    $script:PQuar = Join-Path $script:Raiz 'quarentena'; $script:PReg = Join-Path $script:Raiz 'copias'; $script:PChaves = Join-Path $script:Raiz 'chaves'
    foreach ($p in $script:Raiz, $script:PQuar, $script:PReg, $script:PChaves) { [void][IO.Directory]::CreateDirectory($p) }
    if ($script:EhWindows) { & icacls.exe $script:Raiz /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 2>&1 | Out-Null }
    $script:Log = Join-Path $script:Raiz 'registro.log'; $script:Diario = Join-Path $script:Raiz 'acoes.jsonl'
    if ($Caminho) {
        # com "powershell -File", uma lista chega como um texto so
        $Caminho = @($Caminho | ForEach-Object { if (Test-Path -LiteralPath $_) { $_ } else { $_ -split ',' } } | ForEach-Object { $_.Trim() })
        foreach ($p in $Caminho) { if (-not (Test-Path -LiteralPath $p)) { Write-Host "Caminho nao encontrado: $p. Nada foi feito." -ForegroundColor Red; return 3 } }
        $script:Caminho = $Caminho
    }
    if ($Manter) { Ler-Manter $Manter }
    $script:Ind = [IO.File]::ReadAllText((Join-Path $script:Base 'dados/indicadores.json')) | ConvertFrom-Json
    Diz "LimpaMaquina $($script:Versao) em $([Environment]::MachineName). Modo: $(if ($Limpar) { 'LIMPEZA' } else { 'varredura, nada sera alterado' })" 'Cyan'
    if ($IsolarRede -and $script:EhWindows) { Isolar-Rede }
    if ($script:EhWindows -and -not $SemSistema) { $script:Ancestrais = Get-Ancestrais }

    # processos primeiro: um ransomware ativo continua cifrando enquanto o disco e lido
    if ($Limpar -and $script:EhWindows -and -not $SemSistema) {
        foreach ($f in 'Varrer-Processos', 'Varrer-Memoria') { try { & $f; Parar-Processos } catch { Avisa "$f nao terminou: $($_.Exception.Message)"; $script:Incompleto = $true } }
        $script:MemoriaFeita = $true; $script:Achados = [Collections.ArrayList]@($script:Achados | Where-Object { $_.Nivel -ne 'INFO' })
    }
    Varrer-Arquivos
    Varrer-Sistema
    $script:Infectado = @($script:Achados | Where-Object { $_.Nivel -eq 'CONFIRMADO' -and $_.Acao -notin 'defexc' }).Count -gt 0

    Completar-Detalhes
    $rest = 0
    if ($Limpar) {
        $cand = Get-Candidatos      # antes de apagar os executaveis, que podem trazer a senha
        if ($script:EhWindows -and -not $SemSistema) { Parar-Processos; Limpar-Sistema; Desmontar-Perfis; Reparar-Defesas }
        foreach ($a in @($script:Achados | Where-Object { $_.Acao -eq 'arquivo' -and $_.Nivel -ne 'INFO' -and $_.Resultado -eq 'nao tratado' })) { Remover-Arquivo $a }
        if ($script:ExtMantidas.Count) { $script:Cripto = @($script:Cripto | Where-Object { -not $script:ExtMantidas.ContainsKey([string]$_.Ext) }) }
        Isolar-Criptografados
        Recuperar-Arquivos $cand
        foreach ($a in @($script:Achados | Where-Object Acao -eq 'cripto')) { $a.Resultado = 'isolados; veja arquivos-criptografados.csv' }
        if ($script:EhWindows -and -not $SemSistema) { Executar-Defender; if ($Reparar) { Reparar-Windows } }

        Diz 'Verificacao final'
        $antes = $script:Achados; $script:Achados = New-Object System.Collections.ArrayList
        if ($script:EhWindows -and -not $SemSistema) { Start-Sleep -Seconds 10; Montar-Perfis; try { foreach ($f in @('Varrer-Processos') + $(if ($script:Infectado) { 'Varrer-Memoria' }) + @('Varrer-Registro', 'Varrer-Tarefas', 'Varrer-Servicos', 'Varrer-WMI', 'Varrer-Inicializar', 'Varrer-Extras')) { try { & $f } catch { Avisa "Verificacao final, $f : $($_.Exception.Message)"; $script:Incompleto = $true } } } finally { Desmontar-Perfis } }
        $volta = @($script:Achados | Where-Object { $_.Nivel -ne 'INFO' -and $_.Resultado -ne $script:TextoMantido }); foreach ($a in $volta) { $a.Resultado = 'AINDA PRESENTE na verificacao final' }
        $fica = @($antes | Where-Object { $_.Acao -in 'arquivo', 'isolar' -and $_.Nivel -ne 'INFO' -and (Test-Path -LiteralPath $_.Alvo) }) + @($script:Cripto | Where-Object { Test-Path -LiteralPath $_.Caminho } | Where-Object { -not $_.Recuperado })
        $rest = $volta.Count + $fica.Count
        $script:Achados = [Collections.ArrayList]@(@($antes) + $volta)
    }
    if ($Limpar -and $Blindar -and $script:EhWindows -and -not $SemSistema) { Blindar-Maquina }
    Gerar-Relatorio $rest
    if ($Vigiar -and $script:EhWindows -and -not $SemSistema) { Vigiar-Maquina $Vigiar; Gerar-Relatorio $rest }
    foreach ($n in 'arquivos', 'memoria') { Remove-Item -LiteralPath (Join-Path $script:Raiz "regras-$n.yarc") -ErrorAction SilentlyContinue }
    $c = @($script:Achados | Where-Object Nivel -eq 'CONFIRMADO').Count; $s = @($script:Achados | Where-Object Nivel -eq 'SUSPEITO').Count
    Diz "Fim. $c confirmado(s), $s suspeito(s), $($script:Cripto.Count) criptografado(s), $($script:Recuperados.Count) recuperado(s)." 'Cyan'
    if ($Limpar -and $rest) { Diz "$rest item(ns) continuam na maquina. Reinicie e rode de novo; se voltarem, formate." 'Red' }
    if ($script:Reiniciar) { Diz 'Reinicie a maquina para concluir.' 'Yellow' }
    Diz "Relatorio: $(Join-Path $script:Raiz 'relatorio.html')" 'Cyan'
    if ($Limpar -and $Defender -eq 'Offline' -and $script:EhWindows) { Diz 'A maquina vai reiniciar para a varredura offline do Defender.' 'Yellow'; Start-MpWDOScan }
    if ($script:Incompleto -or -not $script:Motor.Arquivos) { Diz 'ATENCAO: parte da analise nao terminou. Nao considere a maquina limpa. Veja os avisos no relatorio.' 'Red'; if (-not $rest) { return 4 } }
    if ($rest) { return 2 } elseif (-not $Limpar -and ($c -or $s)) { return 1 } else { return 0 }
}

if ($MyInvocation.InvocationName -ne '.') { $cod = @(Principal)[-1]; exit $cod }
