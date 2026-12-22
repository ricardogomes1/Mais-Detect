<#
.SYNOPSIS
    Mais Detect - teste do monitor em segundo plano (Sentinela). Rode como Administrador
    (o Testar-Sentinela.cmd pede a permissão sozinho).

    1) Mostra se a Sentinela está rodando e quais registros do Windows ela está lendo.
    2) Força bruta de verdade, sem bloquear nada: erra a senha 3 vezes contra a própria máquina
       e confere se a Sentinela viu (ela nunca bloqueia o IP da própria máquina).
    3) Bloqueio de verdade com um IP de teste (203.0.113.250, reservado para documentação,
       nunca é de ninguém): cria a regra de firewall e o alerta, e oferece desbloquear.
    4) Criptografia em massa simulada (opcional, pergunta antes): cria 12 documentos numa pasta
       de teste e "cifra" todos. A Sentinela deve reagir sozinha: alerta crítico e isolamento
       da rede (SMB de saída). No fim o script oferece desfazer e apaga a pasta de teste.
#>
param([switch]$SemCriptografia)
$ErrorActionPreference = 'Stop'

$Script = $PSCommandPath
if (-not $Script) { $Script = $MyInvocation.MyCommand.Path }
$Pasta = Split-Path -Parent $Script

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$ehAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ehAdmin) {
    Write-Host 'Pedindo permissão de administrador...' -ForegroundColor Yellow
    try { Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$Script`"" -ErrorAction Stop }
    catch { Write-Host 'Sem permissão de administrador não dá para testar.' -ForegroundColor Red; Read-Host 'Tecle Enter para sair' | Out-Null }
    return
}

function Titulo([string]$t) { Write-Host ''; Write-Host "=== $t ===" -ForegroundColor Cyan }
function Ok([string]$t) { Write-Host "  [OK] $t" -ForegroundColor Green }
function Falha([string]$t) { Write-Host "  [FALHOU] $t" -ForegroundColor Red }
function Info([string]$t) { Write-Host "  $t" }
function Contador($st, [string]$nome) {
    if ($st -and $st.Contadores -and ($st.Contadores.PSObject.Properties.Name -contains $nome)) { return [long]$st.Contadores.$nome }
    return 0
}
function Esperar-Contador([string]$nome, [long]$antes, [int]$max = 45) {
    # Os contadores da Sentinela são gravados a cada 15 s.
    $s = $null
    for ($i = 0; $i -lt $max; $i += 3) {
        Start-Sleep -Seconds 3
        $s = Get-MDSentinelStatus
        if ((Contador $s $nome) -gt $antes) { return $s }
    }
    return $s
}

try {
    $Host.UI.RawUI.WindowTitle = 'Mais Detect - teste da Sentinela'
    # Mesmo módulo que as tarefas usam; se não houver, o desta pasta.
    $modulo = Join-Path $env:ProgramData 'MaisDetect\modulo\MaisDetect.Protect\MaisDetect.Protect.psd1'
    if (-not (Test-Path -LiteralPath $modulo)) { $modulo = Join-Path (Split-Path -Parent $Pasta) 'MaisDetect.Protect.psd1' }
    Import-Module $modulo -Force -DisableNameChecking
    $versao = (Get-Module MaisDetect.Protect).Version
    $logArq = Join-Path $env:ProgramData 'MaisDetect\auto.log'

    Titulo "1) Situação da Sentinela (módulo $versao)"
    $st = Get-MDSentinelStatus
    Info "Tarefa ............ $($st.Tarefa)"
    Info "Último sinal ...... $($st.Pulso) (há $($st.SegundosDesdePulso) s)"
    Info "Versão rodando .... $($st.Versao)"
    foreach ($f in @($st.Fontes)) {
        $cor = 'DarkGray'
        if ($f.Ok) { $cor = 'Gray' }
        $txt = 'ativo'
        if (-not $f.Ok) { $txt = "não disponível ($($f.Erro))" }
        Write-Host ("    {0,-26} {1}" -f $f.Nome, $txt) -ForegroundColor $cor
    }
    Info "Pastas vigiadas ... $(@($st.Pastas) -join ', ')"
    if (-not $st.Rodando) {
        Falha 'A Sentinela não está rodando. Abra o Mais Detect (aba Proteção) para ele instalar/atualizar a proteção, espere 1 minuto e rode este teste de novo.'
        if ($st.Erro) { Info "Último erro: $($st.Erro)" }
        Read-Host 'Tecle Enter para sair' | Out-Null
        return
    }
    Ok 'Sentinela rodando.'

    Titulo '2) Força bruta: 3 senhas erradas contra esta máquina (nada é bloqueado)'
    $meuIp = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1 -ExpandProperty IPAddress)
    if ($meuIp.Count -eq 0) { Info 'Sem IPv4 de rede; pulando.' }
    else {
        $ip = $meuIp[0]
        $antes = Contador $st 'FalhasLogin'
        for ($i = 1; $i -le 3; $i++) {
            & cmd.exe /c "net use \\$ip\IPC$ /user:maisdetect-teste SenhaErradaDeTeste$i >nul 2>&1"
            & cmd.exe /c "net use \\$ip\IPC$ /delete /y >nul 2>&1"
        }
        Info "Senhas erradas enviadas para \\$ip. Esperando a Sentinela registrar (até 40 s)..."
        $st2 = Esperar-Contador 'FalhasLogin' $antes 45
        $depois = Contador $st2 'FalhasLogin'
        if ($depois -gt $antes) { Ok "A Sentinela viu $($depois - $antes) falha(s) de login em tempo real." }
        else { Falha 'A Sentinela não contou as falhas. Confira se a auditoria de logon com falha está ligada (aba Correções) e mande o registro abaixo.' }
        if (Test-Path -LiteralPath $logArq) {
            @(Get-Content -LiteralPath $logArq -Tail 8 -Encoding UTF8) | Where-Object { $_ -like '*Sentinela*' } | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
        }
        $st = $st2
    }

    Titulo '3) Bloqueio de verdade com IP de teste 203.0.113.250'
    $pol = Import-MDPolicy
    $mod = Get-Module MaisDetect.Protect
    $ipTeste = '203.0.113.250'
    $acao = & $mod {
        param($pol, $ipTeste)
        $estado = New-MDBruteForceState
        $c = @{ IpsBloqueados = 0 }
        $t = Get-Date
        $f1 = [pscustomobject]@{ Ip = $ipTeste; Usuario = 'teste'; Quando = $t; Fonte = 'Teste' }
        $t2 = $t.AddSeconds(1)
        $f2 = [pscustomobject]@{ Ip = $ipTeste; Usuario = 'teste'; Quando = $t2; Fonte = 'Teste' }
        $null = Test-MDLoginFailure -Estado $estado -Falha $f1 -Policy $pol
        $dec = Test-MDLoginFailure -Estado $estado -Falha $f2 -Policy $pol
        if ($dec) { Invoke-MDSentinelBlock -Decisao $dec -Policy $pol -Estado $estado -Contadores $c; Sync-MDIpBlockRules | Out-Null }
        @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'BloqueioIP' -and $_.Alvo -eq $ipTeste })
    } $pol $ipTeste
    $acao = @($acao)
    if ($acao.Count -gt 0) {
        Ok "IP $ipTeste bloqueado no firewall (regras agrupadas 'Mais Detect: bloqueio de IPs'). Deve aparecer na aba Proteção e gerar alerta."
        $r = (Read-Host '  Desbloquear o IP de teste agora? [S/n]').Trim().ToLower()
        if ($r -ne 'n' -and $r -ne 'nao' -and $r -ne 'não') { Unblock-MDIP -Id $acao[0].Id -Confirm:$false; Ok 'Desbloqueado.' }
    } elseif ([bool]$pol.BloqueioPausado) { Info 'Os bloqueios estão parados (aba Bloqueio): a Sentinela só registra. Inicie os bloqueios e teste de novo.' }
    else { Falha 'Não bloqueou. Mande o registro (auto.log) para análise.' }

    if ([bool]$pol.Mineracao.Ativo) {
        Titulo '4) Mineração simulada (cópia do ping.exe com o nome xmrig.exe)'
        Info 'Nada minera de verdade: é o ping do Windows com nome de minerador. A Sentinela deve fechar e excluir essa cópia sozinha.'
        $dirM = Join-Path $env:TEMP ('MaisDetect-Teste-' + (Get-Date -Format 'HHmmss'))
        New-Item -ItemType Directory -Path $dirM -Force | Out-Null
        $falso = Join-Path $dirM 'xmrig.exe'
        Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\PING.EXE') -Destination $falso
        $antesM = Contador $st 'Mineradores'
        $inicioM = Get-Date
        $procM = Start-Process -FilePath $falso -ArgumentList '-n 150 127.0.0.1' -WindowStyle Hidden -PassThru
        Info "Programa de teste rodando (PID $($procM.Id)). Esperando a Sentinela (até 80 s)..."
        $stM = Esperar-Contador 'Mineradores' $antesM 80
        if ((Contador $stM 'Mineradores') -gt $antesM) { Ok "A Sentinela reagiu: $($stM.UltimaDeteccao)" }
        else { Falha 'A Sentinela não reagiu ao minerador de teste. Mande o registro abaixo.'; if (Test-Path -LiteralPath $logArq) { @(Get-Content -LiteralPath $logArq -Tail 10 -Encoding UTF8) | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray } } }
        $respM = @(Get-MDAction -Status Ativa | Where-Object { ($_.Tipo -eq 'BloqueioMineracao' -or $_.Tipo -eq 'ProcessoSuspenso' -or $_.Tipo -eq 'Quarentena') -and ([datetime]$_.CriadoEm -ge $inicioM.AddSeconds(-5)) })
        foreach ($a in $respM) { Info "Resposta: $($a.Tipo) - $($a.Alvo)" }
        if ([bool]$pol.Remocao.Ativo) {
            if (Test-Path -LiteralPath $falso) { Falha 'O programa de teste não foi excluído. Mande o auto.log.' }
            elseif (Get-Process -Id $procM.Id -ErrorAction SilentlyContinue) { Falha 'O arquivo saiu, mas o programa continua aberto. Mande o auto.log.' }
            else { Ok 'O programa foi fechado e excluído. Ele aparece na aba Proteção, em "Removidos automaticamente" (a cópia some sozinha no prazo).' }
        }
        # A cópia guardada não é restaurada: isso marcaria o ping.exe como liberado e o próximo teste não funcionaria.
        foreach ($a in @($respM | Where-Object { $_.Tipo -ne 'Quarentena' })) { Undo-MDAction -Id $a.Id -Confirm:$false }
        Stop-Process -Id $procM.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        Remove-Item -LiteralPath $dirM -Recurse -Force -ErrorAction SilentlyContinue
        Info 'Programa de teste encerrado e apagado.'
    }

    if ($SemCriptografia) { return }
    Titulo '5) Criptografia em massa simulada'
    Write-Host '  A Sentinela vai reagir DE VERDADE: alerta crítico e isolamento da rede (SMB de saída: a máquina' -ForegroundColor Yellow
    Write-Host '  perde acesso a pastas de rede até desfazer). Se algum programa estiver gravando muito no disco' -ForegroundColor Yellow
    Write-Host '  na hora, ele pode ser suspenso (ou excluído, se não tiver assinatura). No fim este teste oferece desfazer tudo.' -ForegroundColor Yellow
    $r = (Read-Host '  Rodar o teste de criptografia? [s/N]').Trim().ToLower()
    if ($r -ne 's' -and $r -ne 'sim') { Info 'Pulado.'; return }

    $dir = Join-Path $env:PUBLIC ('Documents\MaisDetect-Teste-' + (Get-Date -Format 'HHmmss'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $antesResp = Contador $st 'RespostasRansomware'
    $inicioTeste = Get-Date
    for ($i = 1; $i -le 12; $i++) {
        $b = New-Object byte[] 32768
        $rng.GetBytes($b)
        $b[0] = 0x50; $b[1] = 0x4B; $b[2] = 0x03; $b[3] = 0x04   # cabeçalho de .docx (zip)
        [IO.File]::WriteAllBytes((Join-Path $dir ("contrato{0:00}.docx" -f $i)), $b)
    }
    Info "12 documentos criados em $dir. Cifrando em 3 s..."
    Start-Sleep -Seconds 3
    for ($i = 1; $i -le 12; $i++) {
        $arq = Join-Path $dir ("contrato{0:00}.docx" -f $i)
        $b = New-Object byte[] 32768
        $rng.GetBytes($b)
        [IO.File]::WriteAllBytes($arq, $b)
        Rename-Item -LiteralPath $arq -NewName ("contrato{0:00}.docx.maisteste" -f $i)
    }
    Set-Content -LiteralPath (Join-Path $dir 'COMO_RECUPERAR_ARQUIVOS.txt') -Value 'Teste do Mais Detect. Nada foi cifrado de verdade.' -Encoding UTF8
    $rng.Dispose()
    Info 'Arquivos "cifrados". Esperando a reação da Sentinela (até 60 s)...'
    $st3 = Esperar-Contador 'RespostasRansomware' $antesResp 60
    $reagiu = (Contador $st3 'RespostasRansomware') -gt $antesResp
    if ($reagiu) {
        Ok "A Sentinela reagiu: $($st3.UltimaDeteccao)"
    } else {
        Falha "A Sentinela não reagiu. Arquivos conferidos: $(Contador $st3 'ArquivosVerificados'), cifrados: $(Contador $st3 'ArquivosCifrados'). Mande o registro abaixo."
        if (Test-Path -LiteralPath $logArq) { @(Get-Content -LiteralPath $logArq -Tail 12 -Encoding UTF8) | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray } }
    }
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    Info 'Pasta de teste apagada.'

    $respostas = @(Get-MDAction -Status Ativa | Where-Object { ($_.Tipo -eq 'IsolamentoRansomware' -or $_.Tipo -eq 'ProcessoSuspenso') -and ([datetime]$_.CriadoEm -ge $inicioTeste.AddSeconds(-5)) })
    if ($respostas.Count -gt 0) {
        foreach ($a in $respostas) { Info "Resposta ativa: $($a.Tipo) - $($a.Alvo)" }
        $r = (Read-Host '  Desfazer essas respostas agora (devolver a máquina à rede / retomar processo)? [S/n]').Trim().ToLower()
        if ($r -ne 'n' -and $r -ne 'nao' -and $r -ne 'não') {
            foreach ($a in $respostas) { Undo-MDAction -Id $a.Id -Confirm:$false }
            Ok 'Desfeito. A máquina voltou à rede.'
        } else { Info 'Ficou ativo. Desfaça depois na aba Proteção do painel.' }
    }
    Titulo 'Fim do teste'
    Info 'Se algo falhou, mande um print desta janela e o arquivo C:\ProgramData\MaisDetect\auto.log.'
} catch {
    Write-Host ''
    Write-Host "ERRO: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Em: $($_.InvocationInfo.PositionMessage)" -ForegroundColor DarkGray
}
