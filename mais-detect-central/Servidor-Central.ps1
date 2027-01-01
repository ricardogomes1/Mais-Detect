<#
.SYNOPSIS
    Mais Detect Central - recebe as coletas das máquinas de todos os clientes e mostra tudo num painel só.

.DESCRIPTION
    Servidor HTTP em PowerShell 5.1 puro (nada para instalar). Roda num Windows seu (PC do escritório,
    servidor ou VPS Windows) e escuta em http://localhost:8800. Para as máquinas dos clientes chegarem
    até ele pela internet com HTTPS, use o Cloudflare Tunnel (veja o LEIAME.md).

    - POST /api/coleta     : as máquinas enviam o estado (token do cliente no cabeçalho Authorization)
    - POST /api/troca      : a cada 30 s, as máquinas do mesmo cliente trocam os IPs que atacaram (regras 40 a 42)
    - /                    : painel com todos os clientes (sempre com senha, inclusive no próprio servidor)
    - /relatorio           : relatório mensal por cliente (HTML) e /relatorio.pdf (PDF via Microsoft Edge)

    Dados em C:\ProgramData\MaisDetectCentral.

.EXAMPLE
    .\Servidor-Central.ps1 -DefinirSenha              # cria ou troca a senha do painel
.EXAMPLE
    .\Servidor-Central.ps1                            # inicia o servidor nesta janela
.EXAMPLE
    .\Servidor-Central.ps1 -NovoCliente "Padaria Silva" # cria o cliente e mostra o token
.EXAMPLE
    .\Servidor-Central.ps1 -GerarRelatorios -Mes 2026-11  # gera os PDFs do mês de todos os clientes
#>
[CmdletBinding()]
param(
    [int]$Porta = 0,
    [string]$Dados,
    [switch]$DefinirSenha,
    [string]$NovoCliente,
    [switch]$GerarRelatorios,
    [string]$Mes
)

$ErrorActionPreference = 'Stop'
$VersaoCentral = '0.5.0'

# Não usar $PSScriptRoot no valor padrão do param: no Windows PowerShell 5.1 ele pode vir vazio
$Raiz = $PSScriptRoot
if (-not $Raiz) { $Raiz = Split-Path -Parent $MyInvocation.MyCommand.Path }
if ($DefinirSenha -and -not $Dados) {
    $eu = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $eu.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$($MyInvocation.MyCommand.Path)`" -DefinirSenha"
        exit 0
    }
}
if (-not $Dados) { $Dados = Join-Path $env:ProgramData 'MaisDetectCentral' }
foreach ($d in @($Dados, (Join-Path $Dados 'clientes'), (Join-Path $Dados 'relatorios'))) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

$Utf8 = New-Object System.Text.UTF8Encoding($false)
$ArqConfig   = Join-Path $Dados 'config.json'
$ArqClientes = Join-Path $Dados 'clientes.json'
$ArqLog      = Join-Path $Dados 'central.log'

# ---------------------------------------------------------------------------
# Utilitários
# ---------------------------------------------------------------------------

function Log([string]$msg) {
    $linha = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $msg
    try {
        if ((Test-Path -LiteralPath $ArqLog) -and ((Get-Item -LiteralPath $ArqLog).Length -gt 5MB)) {
            Move-Item -LiteralPath $ArqLog -Destination "$ArqLog.1" -Force
        }
        [IO.File]::AppendAllText($ArqLog, $linha + "`r`n", $Utf8)
    } catch {}
    if ([Environment]::UserInteractive) { Write-Host $linha }
}

function Ler-Json([string]$arq) {
    if (-not (Test-Path -LiteralPath $arq)) { return $null }
    try {
        $txt = [IO.File]::ReadAllText($arq, $Utf8)
        if (-not $txt.Trim()) { return $null }
        return ($txt | ConvertFrom-Json)
    } catch {
        Log "[Erro] Lendo ${arq}: $($_.Exception.Message)"
        return $null
    }
}

function Gravar-Json($obj, [string]$arq, [int]$prof = 10) {
    $json = ConvertTo-Json -Compress -InputObject $obj -Depth $prof
    $tmp = "$arq.tmp"
    [IO.File]::WriteAllText($tmp, $json, $Utf8)
    # Troca de uma vez: se faltar energia no meio, fica o arquivo antigo inteiro. O de clientes tem também uma cópia.
    for ($i = 1; ; $i++) {
        try {
            if (Test-Path -LiteralPath $arq) { [IO.File]::Replace($tmp, $arq, [NullString]::Value, $true) } else { [IO.File]::Move($tmp, $arq) }
            break
        } catch { if ($i -ge 5) { throw }; Start-Sleep -Milliseconds 100 }   # antivírus lendo o arquivo
    }
    if ($arq -eq $ArqClientes) { try { [IO.File]::Copy($arq, "$arq.bak", $true) } catch { Log "[Aviso] Cópia da lista de clientes: $($_.Exception.Message)" } }
}

function Nova-Chave([int]$bytes = 32) {
    $b = New-Object byte[] $bytes
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $rng.GetBytes($b)
    $rng.Dispose()
    return ([Convert]::ToBase64String($b)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Hash-Texto([string]$txt) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $h = $sha.ComputeHash($Utf8.GetBytes($txt))
    $sha.Dispose()
    return (($h | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Iguais-Seguro([string]$a, [string]$b) {
    # Comparação em tempo constante (evita descobrir o hash por tempo de resposta)
    if ($null -eq $a -or $null -eq $b -or $a.Length -ne $b.Length) { return $false }
    $dif = 0
    for ($i = 0; $i -lt $a.Length; $i++) { $dif = $dif -bor ([int][char]$a[$i] -bxor [int][char]$b[$i]) }
    return ($dif -eq 0)
}

function Hash-Senha([string]$senha, [string]$salB64, [int]$iter) {
    $sal = [Convert]::FromBase64String($salB64)
    $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($senha, $sal, $iter)
    $h = [Convert]::ToBase64String($kdf.GetBytes(32))
    $kdf.Dispose()
    return $h
}

function Criar-Slug([string]$nome) {
    $n = $nome.Normalize([Text.NormalizationForm]::FormD)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $n.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($ch) -ne [Globalization.UnicodeCategory]::NonSpacingMark) { [void]$sb.Append($ch) }
    }
    $s = ($sb.ToString().ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
    if ($s.Length -gt 40) { $s = $s.Substring(0, 40).Trim('-') }
    if (-not $s) { $s = 'cliente' }
    return $s
}

function Nome-Arquivo-Maquina([string]$m) { 
    # "X.RESUMO" viraria X.RESUMO.json, lido depois como resumo confiável
    return ((($m.ToUpperInvariant()) -replace '[^A-Z0-9._-]', '_') -replace '\.(?=RESUMO$)', '_')
}

function Para-Utc([string]$txt) {
    # Texto de data (ISO) para DateTime UTC; $null se inválido
    if (-not $txt) { return $null }
    try {
        $d = [datetime]::Parse($txt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        if ($d.Kind -eq [DateTimeKind]::Unspecified) { $d = [datetime]::SpecifyKind($d, [DateTimeKind]::Local) }
        return $d.ToUniversalTime()
    } catch { return $null }
}

function Iso([datetime]$d) { return $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

# ---------------------------------------------------------------------------
# Configuração, senha e clientes
# ---------------------------------------------------------------------------

function Ler-Config {
    $c = Ler-Json $ArqConfig
    $cfg = [ordered]@{ Porta = 8800; Endereco = 'localhost'; MinutosSemColeta = 60; MinutosSemResposta = 10; SenhaHash = ''; SenhaSal = ''; SenhaIteracoes = 150000; RelatorioAutomatico = $true; PortaHttps = 0; CertThumbprint = ''; CertPin = ''; PainelNaInternet = $false; SenhaNoServidor = $true; UrlPublica = '' }
    if ($c) {
        foreach ($k in @($cfg.Keys)) {
            if ($c.PSObject.Properties[$k] -and $null -ne $c.$k -and "$($c.$k)" -ne '') { $cfg[$k] = $c.$k }
        }
    }
    $cfg.SenhaNoServidor = $true   # o painel sempre pede a senha; o instalador usa isto para saber que já avisou
    return $cfg
}

$Cfg = Ler-Config
if ($Porta -gt 0) { $Cfg.Porta = $Porta }

function Definir-Senha {
    Write-Host 'Senha do painel central (mínimo 10 caracteres).' -ForegroundColor Cyan
    $s1 = Read-Host 'Nova senha' -AsSecureString
    $s2 = Read-Host 'Repita a senha' -AsSecureString
    $p1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s1))
    $p2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s2))
    if ($p1 -ne $p2) { Write-Host 'As senhas não conferem.' -ForegroundColor Red; return $false }
    if ($p1.Length -lt 10) { Write-Host 'A senha precisa ter pelo menos 10 caracteres.' -ForegroundColor Red; return $false }
    $salBytes = New-Object byte[] 16
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $rng.GetBytes($salBytes); $rng.Dispose()
    $Cfg.SenhaSal = [Convert]::ToBase64String($salBytes)
    $Cfg.SenhaIteracoes = 150000
    $Cfg.SenhaHash = Hash-Senha $p1 $Cfg.SenhaSal $Cfg.SenhaIteracoes
    Gravar-Json $Cfg $ArqConfig
    Write-Host "Senha definida. Configuração em $ArqConfig" -ForegroundColor Green
    return $true
}

if ($DefinirSenha) {
    $feito = $false
    for ($i = 0; $i -lt 3 -and -not $feito; $i++) { $feito = Definir-Senha }
    if (-not $feito) { Write-Host 'A senha não foi alterada.' -ForegroundColor Red; if (-not $env:MD_INSTALANDO) { Start-Sleep -Seconds 8 }; exit 1 }
    if (-not $env:MD_INSTALANDO) {
        # A Central em execução só lê a senha ao iniciar
        $tarefa = Get-ScheduledTask -TaskName 'Mais Detect Central' -ErrorAction SilentlyContinue
        if ($tarefa) {
            Stop-ScheduledTask -TaskName 'Mais Detect Central' -ErrorAction SilentlyContinue
            Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.ProcessId -ne $PID -and "$($_.CommandLine)" -like '*Servidor-Central.ps1*' -and "$($_.CommandLine)" -notlike '*-DefinirSenha*' } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            Start-Sleep -Seconds 2
            Start-ScheduledTask -TaskName 'Mais Detect Central'
            Write-Host 'A Central foi reiniciada. Entre com a senha nova em alguns segundos.' -ForegroundColor Green
        }
        Start-Sleep -Seconds 6
    }
    exit 0
}

$Clientes = New-Object System.Collections.ArrayList
# Sem o arquivo de clientes, ou com ele estragado, vale a cópia. Começar vazio apagaria todos os tokens na gravação seguinte.
$lidos = @(Ler-Json $ArqClientes | ForEach-Object { $_ } | Where-Object { $_ -and $_.Id })
$vazia = $false
try { $vazia = ([IO.File]::ReadAllText($ArqClientes, $Utf8).Trim() -eq '[]') } catch { }   # todos excluídos de propósito
if ($lidos.Count -eq 0 -and -not $vazia) {
    foreach ($a in @("$ArqClientes.tmp", "$ArqClientes.bak")) {
        if (-not (Test-Path -LiteralPath $a)) { continue }
        $lidos = @(Ler-Json $a | ForEach-Object { $_ } | Where-Object { $_ -and $_.Id })
        if ($lidos.Count -gt 0) {
            Log "[Aviso] Lista de clientes recuperada da cópia ($($lidos.Count) cliente(s))."
            if (Test-Path -LiteralPath $ArqClientes) { Copy-Item -LiteralPath $ArqClientes -Destination "$ArqClientes.ruim" -Force }
            break
        }
    }
}
foreach ($c in $lidos) { [void]$Clientes.Add($c) }
if ($Clientes.Count -gt 0) { Gravar-Json @($Clientes.ToArray()) $ArqClientes 4 }   # deixa o arquivo e a cópia iguais e inteiros

function Salvar-Clientes { Gravar-Json @($Clientes.ToArray()) $ArqClientes 4 }

function Achar-Cliente([string]$id) {
    foreach ($c in $Clientes) { if ($c.Id -eq $id) { return $c } }
    return $null
}

function Criar-Cliente([string]$nome) {
    $nome = $nome.Trim()
    if (-not $nome -or $nome.Length -gt 80) { throw 'Nome do cliente inválido (1 a 80 caracteres).' }
    foreach ($c in $Clientes) { if ($c.Nome -eq $nome) { throw "Já existe um cliente com o nome '$nome'." } }
    $base = Criar-Slug $nome
    $id = $base; $n = 2
    while (Achar-Cliente $id) { $id = "$base-$n"; $n++ }
    $token = 'md_' + (Nova-Chave 32)
    $hash = Hash-Texto $token
    $agora = Iso (Get-Date)
    $fim = $token.Substring($token.Length - 4)
    $cli = [pscustomobject]@{ Id = $id; Nome = $nome; TokenHash = $hash; TokenFinal = $fim; CriadoEm = $agora; Ativo = $true }
    [void]$Clientes.Add($cli)
    Salvar-Clientes
    $dir = Join-Path (Join-Path $Dados 'clientes') $id
    New-Item -ItemType Directory -Path (Join-Path $dir 'maquinas') -Force | Out-Null
    Log "Cliente criado: $nome ($id)"
    return [pscustomobject]@{ Id = $id; Nome = $nome; Token = $token }
}

function Trocar-Token([string]$id) {
    $cli = Achar-Cliente $id
    if (-not $cli) { throw 'Cliente não encontrado.' }
    $token = 'md_' + (Nova-Chave 32)
    $cli.TokenHash = Hash-Texto $token
    $cli.TokenFinal = $token.Substring($token.Length - 4)
    Salvar-Clientes
    Log "Token trocado: $($cli.Nome) ($id)"
    return [pscustomobject]@{ Id = $id; Nome = $cli.Nome; Token = $token }
}

# ---------------------------------------------------------------------------
# Instaladores por cliente (Windows .zip e Linux .sh), cada um com um token próprio e revogável
# ---------------------------------------------------------------------------

function Pasta-Pacote([string]$nome) {
    # Instalado: Program Files\MaisDetectCentral\pacote\<nome>. Do zip: pasta irmã de mais-detect-central.
    $cands = @((Join-Path (Join-Path $Raiz 'pacote') $nome), (Join-Path (Split-Path -Parent $Raiz) $nome), (Join-Path $Raiz $nome))
    foreach ($c in $cands) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }
    return $null
}

function Tokens-Extras($cli) {
    if (-not $cli.PSObject.Properties['TokensExtras'] -or $null -eq $cli.TokensExtras) { return @() }
    return @($cli.TokensExtras | Where-Object { $_ })
}

function Novo-TokenInstalador($cli, [string]$so, [string]$url) {
    $token = 'md_' + (Nova-Chave 32)
    $agora = Iso (Get-Date)
    $instId = (Nova-Chave 6) -replace '[^A-Za-z0-9]', 'x'
    $fim = $token.Substring($token.Length - 4)
    $hash = Hash-Texto $token
    $novo = [pscustomobject]@{ Id = $instId; So = $so; Url = $url; Hash = $hash; Final = $fim; CriadoEm = $agora }
    $lista = New-Object System.Collections.ArrayList
    foreach ($t in (Tokens-Extras $cli)) { [void]$lista.Add($t) }
    [void]$lista.Add($novo)
    $arr = $lista.ToArray()
    $cli | Add-Member NoteProperty TokensExtras $arr -Force
    Salvar-Clientes
    Log "Cliente de análise $so gerado para $($cli.Nome) ($($cli.Id)), token …$fim"
    return $token
}

function Revogar-Instalador($cli, [string]$instId) {
    $lista = New-Object System.Collections.ArrayList
    $achou = $false
    foreach ($t in (Tokens-Extras $cli)) {
        if ($t.Id -eq $instId) { $achou = $true } else { [void]$lista.Add($t) }
    }
    if (-not $achou) { throw 'Instalador não encontrado.' }
    $arr = $lista.ToArray()
    $cli | Add-Member NoteProperty TokensExtras $arr -Force
    Salvar-Clientes
    Log "Instalador $instId revogado: $($cli.Nome) ($($cli.Id))"
}

function Url-Central-Valida([string]$url) {
    if ($url -match '^https://[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?$') { return $true }
    if ($url -match '^http://(localhost|127\.0\.0\.1)(:\d{1,5})?/?$') { return $true }
    return $false
}

function Nome-Pacote([string]$nome) {
    $n = ($nome -replace '[^A-Za-z0-9 _-]', '') -replace '\s+', '-'
    if (-not $n) { $n = 'cliente' }
    if ($n.Length -gt 40) { $n = $n.Substring(0, 40) }
    return $n
}

function Zip-Adicionar($zip, [string]$nomeEntrada, [byte[]]$bytes) {
    $e = $zip.CreateEntry($nomeEntrada, [System.IO.Compression.CompressionLevel]::Optimal)
    $s = $e.Open()
    try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Close() }
}

function Zip-Pasta($zip, [string]$pasta, [string]$prefixo, [string[]]$pular) {
    $base = (Resolve-Path -LiteralPath $pasta).ProviderPath.TrimEnd('\')
    foreach ($f in Get-ChildItem -LiteralPath $base -Recurse -File) {
        $rel = $f.FullName.Substring($base.Length + 1)
        $ignorar = $false
        foreach ($p in $pular) { if ($rel -like $p) { $ignorar = $true } }
        if ($ignorar) { continue }
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        Zip-Adicionar $zip ($prefixo + '/' + ($rel -replace '\\', '/')) $bytes
    }
}

function Gerar-PacoteWindows($cli, [string]$url) {
    # Agente de análise para Windows: um .cmd só (dois cliques). Leva o Mais Detect num zip embutido em base64,
    # extrai numa pasta temporária, roda só leitura, envia para a Central e apaga tudo.
    $pDetect = Pasta-Pacote 'mais-detect'
    $pModelos = Pasta-Pacote 'modelos'
    if (-not $pDetect -or -not $pModelos) {
        throw 'Não achei as pastas mais-detect e modelos. Reinstale o Central a partir do MaisDetect.zip completo (Instalar-Central.cmd).'
    }
    foreach ($f in @('MaisDetect.ps1', 'MaisDetect.Rede.ps1')) {
        if (-not (Test-Path -LiteralPath (Join-Path $pDetect $f))) { throw "Falta $f na pasta mais-detect do Central. Reinstale o Central a partir do MaisDetect.zip completo." }
    }
    $token = Novo-TokenInstalador $cli 'Windows' $url
    Add-Type -AssemblyName System.IO.Compression
    $ms = New-Object System.IO.MemoryStream
    $zip = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        foreach ($f in @('MaisDetect.ps1', 'MaisDetect.Rede.ps1')) {
            Zip-Adicionar $zip ('mais-detect/' + $f) ([IO.File]::ReadAllBytes((Join-Path $pDetect $f)))
        }
        $info = [ordered]@{ Cliente = $cli.Nome; ClienteId = $cli.Id; Url = $url; Token = $token; Pin = [string]$Cfg.CertPin; GeradoEm = (Iso (Get-Date)); Central = $VersaoCentral }
        $infoJson = ConvertTo-Json -Compress -InputObject $info
        Zip-Adicionar $zip 'cliente.json' ($Utf8.GetBytes($infoJson))
    } finally { $zip.Dispose() }
    $zipBytes = $ms.ToArray()
    $ms.Dispose()
    $modelo = [IO.File]::ReadAllText((Join-Path $pModelos 'Analisar-MaisDetect.cmd'), $Utf8)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append($modelo.TrimEnd())
    [void]$sb.Append("`r`n#MDZIP#`r`n")
    [void]$sb.Append([Convert]::ToBase64String($zipBytes, [Base64FormattingOptions]::InsertLineBreaks))
    [void]$sb.Append("`r`n#MDZIP#`r`n")
    $bytes = $Utf8.GetBytes($sb.ToString())
    return ,$bytes   # vírgula: devolve o byte[] inteiro (sem desenrolar no pipeline)
}

function Aspas-Shell([string]$t) {
    # Texto entre aspas simples no sh: ' vira '\''
    return ($t -replace "'", "'\''")
}

function Gerar-PacoteLinux($cli, [string]$url) {
    $pLinux = Pasta-Pacote 'mais-detect-linux'
    if (-not $pLinux) { throw 'Não achei a pasta mais-detect-linux. Reinstale o Central a partir do MaisDetect.zip completo (Instalar-Central.cmd).' }
    $modelo = [IO.File]::ReadAllText((Join-Path $pLinux 'analisar.sh'), $Utf8)
    $py = [IO.File]::ReadAllBytes((Join-Path $pLinux 'maisdetect.py'))
    $token = Novo-TokenInstalador $cli 'Linux' $url
    $nomeCli = ($cli.Nome -replace '[\r\n]', ' ')
    $txt = $modelo.Replace("MD_CLIENTE='__MD_CLIENTE__'", "MD_CLIENTE='" + (Aspas-Shell $nomeCli) + "'")
    $txt = $txt.Replace("MD_URL='__MD_URL__'", "MD_URL='" + (Aspas-Shell $url) + "'")
    $txt = $txt.Replace("MD_TOKEN='__MD_TOKEN__'", "MD_TOKEN='" + (Aspas-Shell $token) + "'")
    $txt = $txt.Replace("MD_PIN='__MD_PIN__'", "MD_PIN='" + (Aspas-Shell ([string]$Cfg.CertPin)) + "'")
    $b64 = [Convert]::ToBase64String($py, [Base64FormattingOptions]::InsertLineBreaks)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(($txt -replace "`r`n", "`n"))
    if (-not $txt.EndsWith("`n")) { [void]$sb.Append("`n") }
    [void]$sb.Append("__MD_PAYLOAD_INICIO__`n")
    [void]$sb.Append(($b64 -replace "`r`n", "`n"))
    [void]$sb.Append("`n__MD_PAYLOAD_FIM__`n")
    $saida = $Utf8.GetBytes($sb.ToString())
    return ,$saida
}


if ($NovoCliente) {
    try {
        $r = Criar-Cliente $NovoCliente
        Write-Host "Cliente criado: $($r.Nome) (id $($r.Id))" -ForegroundColor Green
        Write-Host 'Token (guarde agora, ele não é mostrado de novo):' -ForegroundColor Yellow
        Write-Host $r.Token
        exit 0
    } catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
}

# ---------------------------------------------------------------------------
# Coletas: resumo por máquina (em memória), histórico mensal e bloqueios
# ---------------------------------------------------------------------------

$Resumos = @{}    # "idCliente|MAQUINA" -> resumo
$UltHist = @{}    # "idCliente|MAQUINA" -> último ponto gravado no histórico

function Dir-Cliente([string]$id) { return (Join-Path (Join-Path $Dados 'clientes') $id) }

function Montar-Resumo($r, [string]$idCli, [string]$recebido, [string]$ip) {
    $probs = New-Object System.Collections.ArrayList
    foreach ($a in @($r.Achados)) {
        if (-not $a) { continue }
        $st = [string]$a.Status
        if ($st -eq 'Critico' -or $st -eq 'Alerta' -or $st -eq 'Erro') {
            $o = [pscustomobject]@{ Status = $st; Categoria = [string]$a.Categoria; Item = [string]$a.Item; Detalhe = [string]$a.Detalhe; Recomendacao = [string]$a.Recomendacao }
            [void]$probs.Add($o)
        }
    }
    $bloqs = New-Object System.Collections.ArrayList
    $alertasProt = New-Object System.Collections.ArrayList
    $sentinela = $null
    $protInst = $false
    if ($r.PSObject.Properties['Protecao'] -and $r.Protecao) {
        $protInst = [bool]$r.Protecao.Instalada
        if ($r.Protecao.PSObject.Properties['Sentinela'] -and $r.Protecao.Sentinela) {
            $sr = $r.Protecao.Sentinela
            $sentinela = [pscustomobject]@{ Rodando = [bool]$sr.Rodando; Pulso = [string]$sr.Pulso; Versao = [string]$sr.Versao; UltimaDeteccao = [string]$sr.UltimaDeteccao }
        }
        if ($r.Protecao.PSObject.Properties['Alertas']) {
            foreach ($al in @($r.Protecao.Alertas)) {
                if (-not $al) { continue }
                $oa = [pscustomobject]@{ Id = [string]$al.Id; Quando = [string]$al.Quando; Tipo = [string]$al.Tipo; Gravidade = [string]$al.Gravidade; Mensagem = [string]$al.Mensagem }
                [void]$alertasProt.Add($oa)
            }
        }
        foreach ($b in @($r.Protecao.Bloqueios)) {
            if (-not $b) { continue }
            $o = [pscustomobject]@{ Id = [string]$b.Id; Ip = [string]$b.Ip; Motivo = [string]$b.Motivo; CriadoEm = [string]$b.CriadoEm; ExpiraEm = [string]$b.ExpiraEm; Automatico = [bool]$b.Automatico }
            [void]$bloqs.Add($o)
        }
    }
    $so = ''; $ver = ''
    if ($r.Inventario -and $r.Inventario.Sistema) { $so = [string]$r.Inventario.Sistema.SO; $ver = [string]$r.Inventario.Sistema.Versao }
    $crit = 0; $alerta = 0
    if ($r.Resumo) { $crit = [int]$r.Resumo.Critico; $alerta = [int]$r.Resumo.Alerta }
    $coleta = Para-Utc ([string]$r.DataColetaUtc)
    if (-not $coleta) { $coleta = Para-Utc ([string]$r.DataColeta) }
    $coletaTxt = ''
    if ($coleta) { $coletaTxt = Iso $coleta }
    # Cliente de análise (roda e sai): modo, plataforma e o resumo da análise da rede
    $modo = ''
    if ($r.PSObject.Properties['Modo']) { $modo = [string]$r.Modo }
    $plat = 'Windows'
    if ($r.PSObject.Properties['Plataforma'] -and $r.Plataforma) { $plat = [string]$r.Plataforma }
    $rede = $null
    if ($r.PSObject.Properties['Rede'] -and $r.Rede) {
        $rr = $r.Rede
        $achR = New-Object System.Collections.ArrayList
        foreach ($a in @($rr.Achados)) {
            if (-not $a) { continue }
            $hs = @(@($a.Hosts) | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $oa = [pscustomobject]@{ Status = [string]$a.Status; Titulo = [string]$a.Titulo; Detalhe = [string]$a.Detalhe; Recomendacao = [string]$a.Recomendacao; Hosts = $hs }
            [void]$achR.Add($oa)
            if ($achR.Count -ge 200) { break }
        }
        $disp = New-Object System.Collections.ArrayList
        foreach ($d in @($rr.Dispositivos)) {
            if (-not $d) { continue }
            $portas = (@(@($d.Portas) | Where-Object { $_ -ne $null } | ForEach-Object { [string]$_ })) -join ', '
            # o que cada aparelho respondeu: serviços por porta e as vulnerabilidades encontradas nele
            $servs = New-Object System.Collections.ArrayList
            foreach ($sv in @($d.Servicos)) {
                if (-not $sv) { continue }
                [void]$servs.Add([pscustomobject]@{ Porta = [int]$sv.Porta; Nome = [string]$sv.Nome; Detalhe = [string]$sv.Detalhe })
                if ($servs.Count -ge 80) { break }
            }
            $achD = New-Object System.Collections.ArrayList
            foreach ($a in @($d.Achados)) {
                if (-not $a) { continue }
                [void]$achD.Add([pscustomobject]@{ Status = [string]$a.Status; Titulo = [string]$a.Titulo; Detalhe = [string]$a.Detalhe; Recomendacao = [string]$a.Recomendacao; Porta = [int]$a.Porta })
                if ($achD.Count -ge 40) { break }
            }
            $od = [pscustomobject]@{ IP = [string]$d.IP; Nome = [string]$d.Nome; Dominio = [string]$d.Dominio; MAC = [string]$d.MAC; Tipo = [string]$d.Tipo; Fabricante = [string]$d.Fabricante; SO = [string]$d.SO; Portas = $portas; Pior = [string]$d.Pior; Pontuacao = [int]$d.Pontuacao; EstaMaquina = [bool]$d.EstaMaquina; Gateway = [bool]$d.Gateway; RespondePing = [bool]$d.RespondePing; Servicos = $servs.ToArray(); Achados = $achD.ToArray() }
            [void]$disp.Add($od)
            if ($disp.Count -ge 1024) { break }
        }
        $rc = 0; $ra = 0
        if ($rr.Resumo) { $rc = [int]$rr.Resumo.Critico; $ra = [int]$rr.Resumo.Alerta }
        $fx = @(@($rr.Faixas) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $fxd = @(@($rr.FaixasDescricao) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $avs = @(@($rr.Avisos) | Where-Object { $_ } | Select-Object -First 20 | ForEach-Object { [string]$_ })
        $rede = [pscustomobject]@{ Pontuacao = [int]$rr.Pontuacao; Faixas = $fx; FaixasDescricao = $fxd; Inicio = [string]$rr.Inicio; Fim = [string]$rr.Fim; Segundos = [double]$rr.Segundos; Cancelada = [bool]$rr.Cancelada; Critico = $rc; Alerta = $ra; Achados = $achR.ToArray(); Dispositivos = $disp.ToArray(); EnderecosVerificados = [int]$rr.EnderecosVerificados; Responderam = [int]$rr.Responderam; PorPing = [int]$rr.PorPing; PorPortas = [int]$rr.PorPortas; PorArp = [int]$rr.PorArp; Avisos = $avs; Erro = [string]$rr.Erro }
    }
    $probArr = $probs.ToArray()
    $bloqArr = $bloqs.ToArray()
    $alertasArr = $alertasProt.ToArray()
    $res = [ordered]@{
        Cliente           = $idCli
        Maquina           = [string]$r.Maquina
        ClienteInformado  = [string]$r.Cliente
        Agente            = [string]$r.Agente
        Modo              = $modo
        Plataforma        = $plat
        Enviador          = [string]$r.Enviador
        DataColeta        = $coletaTxt
        RecebidoEm        = $recebido
        IpOrigem          = $ip
        Pontuacao         = [int]$r.Pontuacao
        Critico           = $crit
        Alerta            = $alerta
        SO                = $so
        VersaoSO          = $ver
        UltimaCompleta    = [string]$r.UltimaCompleta
        ProtecaoInstalada = $protInst
        Bloqueios         = $bloqArr
        Sentinela         = $sentinela
        AlertasProtecao   = $alertasArr
        Problemas         = $probArr
        Rede              = $rede
    }
    return [pscustomobject]$res
}

function Carregar-Resumos {
    foreach ($cli in $Clientes) {
        $dirM = Join-Path (Dir-Cliente $cli.Id) 'maquinas'
        if (-not (Test-Path -LiteralPath $dirM)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $dirM -Filter '*.resumo.json' -File) {
            $r = Ler-Json $f.FullName
            if ($r -and $r.Maquina) { $Resumos["$($cli.Id)|$(Nome-Arquivo-Maquina $r.Maquina)"] = $r }
        }
    }
}

function Gravar-Historico($resumo, [string]$idCli) {
    $chave = "$idCli|$(Nome-Arquivo-Maquina $resumo.Maquina)"
    if (-not $resumo.DataColeta) { return }
    $probs = @($resumo.Problemas | Where-Object { $_.Status -ne 'Erro' } | ForEach-Object { "$($_.Status)|$($_.Item)" } | Sort-Object)
    $assin = "$($resumo.Pontuacao)|$($resumo.Critico)|$($resumo.Alerta)|$($probs -join ';')"
    $ult = $UltHist[$chave]
    if ($ult) {
        if ($ult.Data -eq $resumo.DataColeta) { return }   # mesma coleta reenviada
        $dt = (Para-Utc $resumo.DataColeta) - (Para-Utc $ult.Data)
        # Grava quando algo muda, ou a cada 6 h para manter a série
        if ($ult.Assinatura -eq $assin -and $dt.TotalHours -lt 6) { return }
    }
    $nBloq = @($resumo.Bloqueios).Count
    $ponto = [ordered]@{ Data = $resumo.DataColeta; Maquina = $resumo.Maquina; Pontuacao = $resumo.Pontuacao; Critico = $resumo.Critico; Alerta = $resumo.Alerta; Bloqueios = $nBloq; Problemas = $probs }
    $mesArq = (Para-Utc $resumo.DataColeta).ToLocalTime().ToString('yyyy-MM')
    $arq = Join-Path (Dir-Cliente $idCli) "historico-$mesArq.jsonl"
    $linha = ConvertTo-Json -InputObject $ponto -Compress -Depth 3
    [IO.File]::AppendAllText($arq, $linha + "`n", $Utf8)
    $UltHist[$chave] = @{ Data = $resumo.DataColeta; Assinatura = $assin }
}

function Registrar-Bloqueios($resumo, [string]$idCli) {
    $lista = @($resumo.Bloqueios)
    if ($lista.Count -eq 0) { return }
    $arq = Join-Path (Dir-Cliente $idCli) 'bloqueios.json'
    $reg = New-Object System.Collections.ArrayList
    foreach ($x in @(Ler-Json $arq)) { if ($x) { [void]$reg.Add($x) } }
    $idx = @{}
    for ($i = 0; $i -lt $reg.Count; $i++) { $idx["$($reg[$i].Maquina)|$($reg[$i].Id)"] = $i }
    $agora = Iso (Get-Date)
    foreach ($b in $lista) {
        $k = "$($resumo.Maquina)|$($b.Id)"
        if ($idx.ContainsKey($k)) {
            $reg[$idx[$k]].VistoEm = $agora
        } else {
            $o = [pscustomobject]@{ Maquina = $resumo.Maquina; Id = $b.Id; Ip = $b.Ip; Motivo = $b.Motivo; CriadoEm = $b.CriadoEm; ExpiraEm = $b.ExpiraEm; Automatico = $b.Automatico; VistoEm = $agora }
            [void]$reg.Add($o)
        }
    }
    while ($reg.Count -gt 5000) { $reg.RemoveAt(0) }
    # Grava sempre: VistoEm mostra até quando cada bloqueio continuou ativo
    Gravar-Json @($reg.ToArray()) $arq 3
}

# O token dos arquivos de análise circula por aí: ele não troca o resultado de máquina que envia pelo token do cliente,
# e o que chega por ele tem limite de máquinas e de espaço.
$MaxMaquinasAnalise = 1000
$MaxEspacoAnalise = 2GB
function Receber-Coleta($cli, [string]$corpo, [string]$ip, [bool]$principal = $true) {
    $r = $corpo | ConvertFrom-Json
    if (-not $r -or -not $r.Maquina) { throw 'Coleta sem o campo Maquina.' }
    $maq = [string]$r.Maquina
    if ($maq.Length -gt 64) { throw 'Nome de máquina longo demais.' }
    $dirM = Join-Path (Dir-Cliente $cli.Id) 'maquinas'
    if (-not $principal) {
        $dona = $Resumos["$($cli.Id)|$(Nome-Arquivo-Maquina $maq)"]
        if ($dona -and $dona.PSObject.Properties['Principal'] -and $dona.Principal) { $maq = "$maq (análise)"; $r.Maquina = $maq }
        if (-not $Resumos.ContainsKey("$($cli.Id)|$(Nome-Arquivo-Maquina $maq)")) {
            if (@($Resumos.Keys | Where-Object { $_.StartsWith("$($cli.Id)|") }).Count -ge $MaxMaquinasAnalise) { throw 'Este cliente já tem máquinas demais na Central. Exclua as que não usa mais.' }
        }
        $soma = 0L
        if (Test-Path -LiteralPath $dirM) { foreach ($f in (New-Object IO.DirectoryInfo $dirM).EnumerateFiles()) { $soma += $f.Length } }
        if ($soma + $corpo.Length -gt $MaxEspacoAnalise) { throw 'Os resultados deste cliente passaram do espaço reservado na Central.' }
    }
    $agora = Iso (Get-Date)
    $resumo = Montar-Resumo $r $cli.Id $agora $ip
    $resumo | Add-Member NoteProperty Principal $principal -Force
    # Quando a máquina apareceu pela primeira vez (para marcar "nova" no painel)
    $antes = $Resumos["$($cli.Id)|$(Nome-Arquivo-Maquina $maq)"]
    $primeira = $agora
    if ($antes -and $antes.PSObject.Properties['PrimeiraVez'] -and $antes.PrimeiraVez) { $primeira = [string]$antes.PrimeiraVez }
    elseif ($antes -and $antes.RecebidoEm) { $primeira = [string]$antes.RecebidoEm }
    $resumo | Add-Member NoteProperty PrimeiraVez $primeira -Force
    if (-not (Test-Path -LiteralPath $dirM)) { New-Item -ItemType Directory -Path $dirM -Force | Out-Null }
    $nomeArq = Nome-Arquivo-Maquina $maq
    # Coleta completa (para ver detalhes da máquina) e resumo (para o painel)
    [IO.File]::WriteAllText((Join-Path $dirM "$nomeArq.json"), $corpo, $Utf8)
    Gravar-Json $resumo (Join-Path $dirM "$nomeArq.resumo.json") 8
    $Resumos["$($cli.Id)|$nomeArq"] = $resumo
    Gravar-Historico $resumo $cli.Id
    Registrar-Bloqueios $resumo $cli.Id
}

# ---------------------------------------------------------------------------
# Leitura do histórico e séries
# ---------------------------------------------------------------------------

function Ler-Historico([string]$idCli, [string]$mesTxt) {
    $arq = Join-Path (Dir-Cliente $idCli) "historico-$mesTxt.jsonl"
    if (-not (Test-Path -LiteralPath $arq)) { return @() }
    $linhas = @([IO.File]::ReadAllLines($arq, $Utf8) | Where-Object { $_.Trim() })
    if ($linhas.Count -eq 0) { return @() }
    # Um só ConvertFrom-Json para tudo: bem mais rápido no PowerShell 5.1
    try {
        $todos = ('[' + ($linhas -join ',') + ']') | ConvertFrom-Json
        return @($todos | ForEach-Object { $_ })
    } catch {
        $ok = New-Object System.Collections.ArrayList
        foreach ($l in $linhas) { try { [void]$ok.Add(($l | ConvertFrom-Json)) } catch {} }
        return $ok.ToArray()
    }
}

function Serie-Diaria($pontos, [datetime]$ini, [datetime]$fim) {
    # Pontuação de cada máquina no fim de cada dia (repete o último valor por até 2 dias sem coleta).
    # O valor do cliente no dia é a média das máquinas.
    $porMaq = @{}
    foreach ($p in ($pontos | Sort-Object Data)) {
        $dia = (Para-Utc $p.Data).ToLocalTime().ToString('yyyy-MM-dd')
        if (-not $porMaq.ContainsKey($p.Maquina)) { $porMaq[$p.Maquina] = @{} }
        $porMaq[$p.Maquina][$dia] = $p
    }
    $serie = New-Object System.Collections.ArrayList
    $ultimo = @{}; $idade = @{}
    for ($d = $ini.Date; $d -le $fim.Date; $d = $d.AddDays(1)) {
        $chave = $d.ToString('yyyy-MM-dd')
        $soma = 0; $n = 0; $crit = 0; $alerta = 0
        foreach ($m in $porMaq.Keys) {
            if ($porMaq[$m].ContainsKey($chave)) { $ultimo[$m] = $porMaq[$m][$chave]; $idade[$m] = 0 }
            elseif ($ultimo.ContainsKey($m)) { $idade[$m] = $idade[$m] + 1 }
            if ($ultimo.ContainsKey($m) -and $idade[$m] -le 2) {
                $soma += [int]$ultimo[$m].Pontuacao; $crit += [int]$ultimo[$m].Critico; $alerta += [int]$ultimo[$m].Alerta; $n++
            }
        }
        $media = $null
        if ($n -gt 0) { $media = [math]::Round($soma / $n, 1) }
        [void]$serie.Add([pscustomobject]@{ Dia = $chave; Media = $media; Maquinas = $n; Critico = $crit; Alerta = $alerta })
    }
    return $serie.ToArray()
}

# ---------------------------------------------------------------------------
# Dados para o painel
# ---------------------------------------------------------------------------

function Resumos-Do-Cliente([string]$id) {
    $l = New-Object System.Collections.ArrayList
    foreach ($k in $Resumos.Keys) { if ($k.StartsWith("$id|")) { [void]$l.Add($Resumos[$k]) } }
    return $l.ToArray()
}

function Atrasada($resumo) {
    # Máquina de cliente de análise roda uma vez e sai: não conta como "sem coletar"
    if ($resumo.PSObject.Properties['Modo'] -and [string]$resumo.Modo -eq 'Analise') { return $false }
    $d = Para-Utc $resumo.DataColeta
    if (-not $d) { return $true }
    return (((Get-Date).ToUniversalTime() - $d).TotalMinutes -gt [int]$Cfg.MinutosSemColeta)
}

function Dados-Visao {
    $lista = New-Object System.Collections.ArrayList
    foreach ($cli in ($Clientes | Sort-Object Nome)) {
        $maqs = @(Resumos-Do-Cliente $cli.Id)
        $media = $null
        if ($maqs.Count -gt 0) { $media = [math]::Round((($maqs | Measure-Object Pontuacao -Average).Average)) }
        $crit = 0; $alerta = 0; $sem = 0; $bloq = 0; $ult = ''; $semProt = 0
        foreach ($m in $maqs) {
            $crit += [int]$m.Critico; $alerta += [int]$m.Alerta; $bloq += @($m.Bloqueios).Count
            if (Atrasada $m) { $sem++ }
            if (-not $m.ProtecaoInstalada -and -not ($m.PSObject.Properties['Modo'] -and [string]$m.Modo -eq 'Analise')) { $semProt++ }
            if ($m.DataColeta -gt $ult) { $ult = $m.DataColeta }
        }
        $par = @((Troca-Do-Cliente $cli.Id).Contatos.Values | Where-Object { $_.Parada }).Count
        $o = [ordered]@{ Id = $cli.Id; Nome = $cli.Nome; Ativo = [bool]$cli.Ativo; Maquinas = $maqs.Count; Media = $media; Critico = $crit; Alerta = $alerta; SemColeta = $sem; SemResposta = $par; SemProtecao = $semProt; BloqueiosAtivos = $bloq; UltimaColeta = $ult }
        [void]$lista.Add([pscustomobject]$o)
    }
    $arr = $lista.ToArray()
    return [pscustomobject]@{ Versao = $VersaoCentral; Agora = (Iso (Get-Date)); MinutosSemColeta = [int]$Cfg.MinutosSemColeta; UrlPublica = [string]$Cfg.UrlPublica; Clientes = $arr }
}

function Dados-Cliente([string]$id) {
    $cli = Achar-Cliente $id
    if (-not $cli) { return $null }
    $tr = Troca-Do-Cliente $id
    $troca = Dados-Troca $id
    $maqs = New-Object System.Collections.ArrayList
    foreach ($m in (Resumos-Do-Cliente $id | Sort-Object Pontuacao)) {
        $atr = Atrasada $m
        $c = $m.PSObject.Copy()
        $c | Add-Member NoteProperty SemColeta $atr -Force
        $ct = $tr.Contatos[(Nome-Arquivo-Maquina $m.Maquina)]
        $em = ''; $par = $false
        if ($ct) { $em = $ct.Em; $par = [bool]$ct.Parada }
        $c | Add-Member NoteProperty UltimoContato $em -Force
        $c | Add-Member NoteProperty Parada $par -Force
        [void]$maqs.Add($c)
    }
    $hoje = Get-Date
    $ini = $hoje.Date.AddDays(-29)
    $pontos = @(Ler-Historico $id $ini.ToString('yyyy-MM'))
    if ($ini.ToString('yyyy-MM') -ne $hoje.ToString('yyyy-MM')) { $pontos += @(Ler-Historico $id $hoje.ToString('yyyy-MM')) }
    $serie = Serie-Diaria $pontos $ini $hoje
    $maqArr = $maqs.ToArray()
    $insts = New-Object System.Collections.ArrayList
    foreach ($t in (Tokens-Extras $cli)) {
        $oi = [pscustomobject]@{ Id = [string]$t.Id; So = [string]$t.So; Url = [string]$t.Url; Final = [string]$t.Final; CriadoEm = [string]$t.CriadoEm }
        [void]$insts.Add($oi)
    }
    $instArr = $insts.ToArray()
    return [pscustomobject]@{ Id = $cli.Id; Nome = $cli.Nome; Ativo = [bool]$cli.Ativo; TokenFinal = $cli.TokenFinal; CriadoEm = $cli.CriadoEm; MinutosSemColeta = [int]$Cfg.MinutosSemColeta; Maquinas = $maqArr; Serie = $serie; Instaladores = $instArr; Troca = $troca }
}

function Meses-Disponiveis([string]$id) {
    $dir = Dir-Cliente $id
    $l = New-Object System.Collections.ArrayList
    if (Test-Path -LiteralPath $dir) {
        foreach ($f in (Get-ChildItem -LiteralPath $dir -Filter 'historico-*.jsonl' -File | Sort-Object Name -Descending)) {
            $m = $f.BaseName.Substring(10)
            $pdf = Test-Path -LiteralPath (Join-Path (Join-Path (Join-Path $Dados 'relatorios') $id) "$m.pdf")
            [void]$l.Add([pscustomobject]@{ Mes = $m; Pdf = $pdf })
        }
    }
    return $l.ToArray()
}

# ---------------------------------------------------------------------------
# Relatório mensal
# ---------------------------------------------------------------------------

function Dados-Relatorio([string]$id, [string]$mesTxt) {
    $cli = Achar-Cliente $id
    if (-not $cli) { throw 'Cliente não encontrado.' }
    $ini = [datetime]::ParseExact($mesTxt, 'yyyy-MM', [Globalization.CultureInfo]::InvariantCulture)
    $fim = $ini.AddMonths(1).AddDays(-1)
    $hoje = (Get-Date).Date
    $fimSerie = $fim
    if ($fimSerie -gt $hoje) { $fimSerie = $hoje }
    $pontos = @(Ler-Historico $id $mesTxt | Sort-Object Data)
    $serie = Serie-Diaria $pontos $ini $fimSerie

    $porMaq = @{}
    foreach ($p in $pontos) {
        if (-not $porMaq.ContainsKey($p.Maquina)) { $porMaq[$p.Maquina] = New-Object System.Collections.ArrayList }
        [void]$porMaq[$p.Maquina].Add($p)
    }
    $maquinas = New-Object System.Collections.ArrayList
    $resolvidos = New-Object System.Collections.ArrayList
    $novos = New-Object System.Collections.ArrayList
    $pendentes = @{}
    foreach ($m in ($porMaq.Keys | Sort-Object)) {
        $ps = $porMaq[$m]
        $prim = $ps[0]; $ult = $ps[$ps.Count - 1]
        $media = [math]::Round((($ps | Measure-Object Pontuacao -Average).Average))
        $min = ($ps | Measure-Object Pontuacao -Minimum).Minimum
        $antes = @($prim.Problemas); $depois = @($ult.Problemas)
        foreach ($x in $antes) { if ($depois -notcontains $x) { $pp = ($x -split '\|', 2); [void]$resolvidos.Add([pscustomobject]@{ Maquina = $m; Status = $pp[0]; Item = $pp[1] }) } }
        foreach ($x in $depois) {
            $pp = ($x -split '\|', 2)
            if ($antes -notcontains $x) { [void]$novos.Add([pscustomobject]@{ Maquina = $m; Status = $pp[0]; Item = $pp[1] }) }
            $chave = $pp[0] + '|' + ($pp[1] -replace ':.*$', '')
            if (-not $pendentes.ContainsKey($chave)) { $pendentes[$chave] = New-Object System.Collections.ArrayList }
            [void]$pendentes[$chave].Add($m)
        }
        $res = $Resumos["$id|$(Nome-Arquivo-Maquina $m)"]
        $so = ''
        if ($res) { $so = "$($res.SO) $($res.VersaoSO)".Trim() }
        $o = [ordered]@{ Maquina = $m; SO = $so; Inicio = [int]$prim.Pontuacao; Fim = [int]$ult.Pontuacao; Media = $media; Minima = [int]$min; CriticoFim = [int]$ult.Critico; AlertaFim = [int]$ult.Alerta; PrimeiraColeta = $prim.Data; UltimaColeta = $ult.Data }
        [void]$maquinas.Add([pscustomobject]$o)
    }
    # Máquinas conhecidas que não mandaram nada no mês
    $semDados = New-Object System.Collections.ArrayList
    foreach ($r in (Resumos-Do-Cliente $id)) { if (-not $porMaq.ContainsKey($r.Maquina)) { [void]$semDados.Add([pscustomobject]@{ Maquina = $r.Maquina; UltimaColeta = $r.DataColeta }) } }

    $listaPend = New-Object System.Collections.ArrayList
    foreach ($k in $pendentes.Keys) {
        $pp = ($k -split '\|', 2)
        $ms = @($pendentes[$k] | Select-Object -Unique)
        $ordem = 1
        if ($pp[0] -eq 'Critico') { $ordem = 0 }
        $nomes = $ms -join ', '
        [void]$listaPend.Add([pscustomobject]@{ Status = $pp[0]; Item = $pp[1]; Maquinas = $ms.Count; Nomes = $nomes; Ordem = $ordem })
    }
    $pendOrd = @($listaPend | Sort-Object Ordem, @{ Expression = 'Maquinas'; Descending = $true })

    # Bloqueios de IP criados no mês
    $bloqMes = New-Object System.Collections.ArrayList
    $iniUtc = $ini.ToUniversalTime(); $fimUtc = $ini.AddMonths(1).ToUniversalTime()
    foreach ($b in @(Ler-Json (Join-Path (Dir-Cliente $id) 'bloqueios.json'))) {
        if (-not $b) { continue }
        $c = Para-Utc ([string]$b.CriadoEm)
        if ($c -and $c -ge $iniUtc -and $c -lt $fimUtc) { [void]$bloqMes.Add($b) }
    }
    $ipsUnicos = @($bloqMes | ForEach-Object { $_.Ip } | Select-Object -Unique).Count

    $mediaIni = $null; $mediaFim = $null
    if ($maquinas.Count -gt 0) {
        $mediaIni = [math]::Round((($maquinas | Measure-Object Inicio -Average).Average))
        $mediaFim = [math]::Round((($maquinas | Measure-Object Fim -Average).Average))
    }
    $critFim = ($maquinas | Measure-Object CriticoFim -Sum).Sum
    $alertaFim = ($maquinas | Measure-Object AlertaFim -Sum).Sum
    $nomeMes = $ini.ToString('MMMM \de yyyy', [Globalization.CultureInfo]::GetCultureInfo('pt-BR'))

    # Rede do cliente: todos os aparelhos encontrados pelas análises (o mais recente de cada IP) com as vulnerabilidades de cada um
    $redeAp = @{}
    $redeFx = New-Object System.Collections.ArrayList
    foreach ($r in (Resumos-Do-Cliente $id)) {
        if (-not $r.Rede -or $r.Rede.Erro) { continue }
        $fxs = @($r.Rede.FaixasDescricao | Where-Object { $_ })
        if ($fxs.Count -eq 0) { $fxs = @($r.Rede.Faixas) }
        foreach ($f in $fxs) { if ($f -and -not $redeFx.Contains([string]$f)) { [void]$redeFx.Add([string]$f) } }
        foreach ($d in @($r.Rede.Dispositivos)) {
            if (-not $d -or -not $d.IP) { continue }
            $quando = [string]$r.Rede.Fim
            $ja = $redeAp[[string]$d.IP]
            if ($ja -and [string]$ja.Quando -ge $quando) { continue }
            $redeAp[[string]$d.IP] = [pscustomobject]@{ IP = [string]$d.IP; Nome = [string]$d.Nome; Fabricante = [string]$d.Fabricante; Tipo = [string]$d.Tipo; SO = [string]$d.SO; Portas = [string]$d.Portas; Pior = [string]$d.Pior; Achados = @($d.Achados); Servicos = @($d.Servicos); VistoPor = [string]$r.Maquina; Quando = $quando }
        }
    }
    $peso = @{ Critico = 0; Alerta = 1; Info = 2; OK = 3 }
    $redeArr = @($redeAp.Values | Sort-Object @{ Expression = { $x = $peso[[string]$_.Pior]; if ($null -eq $x) { 3 } else { $x } } }, @{ Expression = { try { [version]$_.IP } catch { [version]'0.0.0.0' } } })
    $maqArr = $maquinas.ToArray(); $resArr = $resolvidos.ToArray(); $novArr = $novos.ToArray(); $semArr = $semDados.ToArray()
    $bloqArr = @($bloqMes | Sort-Object CriadoEm -Descending)
    $o = [ordered]@{
        Cliente = $cli.Nome; ClienteId = $cli.Id; Mes = $mesTxt; NomeMes = $nomeMes
        Inicio = $ini.ToString('yyyy-MM-dd'); Fim = $fim.ToString('yyyy-MM-dd'); GeradoEm = (Iso (Get-Date)); Versao = $VersaoCentral
        MediaInicio = $mediaIni; MediaFim = $mediaFim; CriticoFim = [int]$critFim; AlertaFim = [int]$alertaFim
        TotalColetas = $pontos.Count; BloqueiosMes = $bloqMes.Count; IpsBloqueados = $ipsUnicos
        Serie = $serie; RedeFaixas = $redeFx.ToArray(); RedeAparelhos = $redeArr; Maquinas = $maqArr; SemDados = $semArr; Resolvidos = $resArr; Novos = $novArr; Pendentes = $pendOrd; Bloqueios = $bloqArr
    }
    return [pscustomobject]$o
}

function Html-Relatorio([string]$id, [string]$mesTxt) {
    $dados = Dados-Relatorio $id $mesTxt
    $json = ConvertTo-Json -InputObject $dados -Depth 8 -Compress
    $json = $json.Replace('</', '<\/')
    $modelo = [IO.File]::ReadAllText((Join-Path $Raiz 'relatorio-modelo.html'), $Utf8)
    return $modelo.Replace('/*DADOS*/null', $json)
}

function Achar-Navegadores {
    # Chrome primeiro: o Edge atual fecha na hora quando roda como SYSTEM (código 1002, visto no Server 2022 e 2025)
    $l = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe", "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe")
    return @($l | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
}

function Gerar-Pdf([string]$id, [string]$mesTxt) {
    $dirR = Join-Path (Join-Path $Dados 'relatorios') $id
    if (-not (Test-Path -LiteralPath $dirR)) { New-Item -ItemType Directory -Path $dirR -Force | Out-Null }
    return (Html-Para-Pdf (Html-Relatorio $id $mesTxt) $dirR $mesTxt)
}

function Html-RelatorioMaquina([string]$id, [string]$maq) {
    $cli = Achar-Cliente $id
    $res = $Resumos["$id|$(Nome-Arquivo-Maquina $maq)"]
    if (-not $cli -or -not $res) { return $null }
    $dados = [pscustomobject]@{ Cliente = $cli.Nome; GeradoEm = (Iso (Get-Date)); Versao = $VersaoCentral; Maquina = $res }
    $json = (ConvertTo-Json -InputObject $dados -Depth 8 -Compress).Replace('</', '<\/')
    $modelo = [IO.File]::ReadAllText((Join-Path $Raiz 'relatorio-maquina.html'), $Utf8)
    return $modelo.Replace('/*DADOS*/null', $json)
}

function Html-Para-Pdf([string]$conteudo, [string]$dirR, [string]$nomeBase) {
    $html = Join-Path $dirR "$nomeBase.html"
    $pdf = Join-Path $dirR "$nomeBase.pdf"
    [IO.File]::WriteAllText($html, $conteudo, $Utf8)
    $navs = @(Achar-Navegadores)
    if ($navs.Count -eq 0) { throw 'Google Chrome ou Microsoft Edge não encontrado: não dá para gerar o PDF. Use Ver relatório e depois Imprimir, salvando em PDF.' }
    if (Test-Path -LiteralPath $pdf) { Remove-Item -LiteralPath $pdf -Force }
    $url = ([Uri]$html).AbsoluteUri
    foreach ($nav in $navs) {
        $perfil = Join-Path $Dados "perfil-$([IO.Path]::GetFileNameWithoutExtension($nav))"
        $argumentos = "--headless --disable-gpu --no-first-run --disable-extensions --no-pdf-header-footer --print-to-pdf-no-header --virtual-time-budget=8000 --user-data-dir=`"$perfil`" --print-to-pdf=`"$pdf`" `"$url`""
        $proc = Start-Process -FilePath $nav -ArgumentList $argumentos -PassThru -WindowStyle Hidden
        $null = $proc.Handle   # sem isso o ExitCode volta vazio
        if (-not $proc.WaitForExit(60000)) { try { $proc.Kill() } catch {}; Log "[Aviso] PDF: $nav demorou demais"; continue }
        for ($i = 0; $i -lt 10 -and -not (Test-Path -LiteralPath $pdf); $i++) { Start-Sleep -Milliseconds 500 }
        if (Test-Path -LiteralPath $pdf) { break }
        Log "[Aviso] PDF: $nav saiu com código $($proc.ExitCode) sem gerar o arquivo"
    }
    if (-not (Test-Path -LiteralPath $pdf)) { throw 'O navegador deste servidor não gera o PDF em segundo plano. Use Ver relatório e depois Imprimir, salvando em PDF, ou instale o Google Chrome no servidor.' }
    Log "Relatório gerado: $pdf"
    return $pdf
}

$TentativasRelatorio = @{}
function Relatorios-Automaticos {
    # No começo de cada mês, gera o PDF do mês anterior para cada cliente ativo
    if (-not $Cfg.RelatorioAutomatico) { return }
    $agora = Get-Date
    if ($agora.Day -eq 1 -and $agora.Hour -lt 2) { return }   # espera as últimas coletas do mês chegarem
    $mesAnt = $agora.AddMonths(-1).ToString('yyyy-MM')
    foreach ($cli in $Clientes) {
        if (-not $cli.Ativo) { continue }
        $hist = Join-Path (Dir-Cliente $cli.Id) "historico-$mesAnt.jsonl"
        $pdf = Join-Path (Join-Path (Join-Path $Dados 'relatorios') $cli.Id) "$mesAnt.pdf"
        if (-not (Test-Path -LiteralPath $hist) -or (Test-Path -LiteralPath $pdf)) { continue }
        $k = "$($cli.Id)|$mesAnt"
        if ($TentativasRelatorio.ContainsKey($k) -and ($agora - $TentativasRelatorio[$k]).TotalHours -lt 6) { continue }
        $TentativasRelatorio[$k] = $agora
        try { [void](Gerar-Pdf $cli.Id $mesAnt) } catch { Log "[Erro] Relatório automático de $($cli.Nome) ${mesAnt}: $($_.Exception.Message)" }
    }
}

if ($GerarRelatorios) {
    if (-not $Mes) { $Mes = (Get-Date).AddMonths(-1).ToString('yyyy-MM') }
    Carregar-Resumos
    foreach ($cli in $Clientes) {
        if (-not (Test-Path -LiteralPath (Join-Path (Dir-Cliente $cli.Id) "historico-$Mes.jsonl"))) { Write-Host "$($cli.Nome): sem dados em $Mes"; continue }
        try { $p = Gerar-Pdf $cli.Id $Mes; Write-Host "$($cli.Nome): $p" -ForegroundColor Green }
        catch { Write-Host "$($cli.Nome): $($_.Exception.Message)" -ForegroundColor Red }
    }
    exit 0
}

# ---------------------------------------------------------------------------
# Troca entre as máquinas do mesmo cliente (regras 40 a 42 do Mais Detect 0.23.0)
# Cada máquina fala aqui a cada 30 segundos (POST /api/troca): conta os IPs que bloqueou e as entradas novas, e recebe os IPs
# que atacaram as outras. Nada passa de um cliente para outro. Quem bloqueia é cada máquina, conforme as regras dela.
# ---------------------------------------------------------------------------

$Trocas = @{}
$IniciouEm = (Get-Date).ToUniversalTime()

function Campo($o, [string]$nome) {
    if ($null -eq $o) { return $null }
    $p = $o.PSObject.Properties[$nome]
    if ($p) { return $p.Value }
    return $null
}

function Texto-Curto($v, [int]$max) {
    $t = ([string]$v) -replace '[\x00-\x1f]', ' '
    if ($t.Length -gt $max) { $t = $t.Substring(0, $max) + '...' }
    return $t
}

function Ip-Valido([string]$txt) {
    # Um endereço só, de verdade: nada de rede inteira, loopback, metadados da cloud ou multicast.
    if ($txt -notmatch '^[0-9A-Fa-f:.]{3,45}$') { return '' }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($txt, [ref]$ip)) { return '' }
    if ([Net.IPAddress]::IsLoopback($ip)) { return '' }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) {
        if ($txt -notmatch '^\d+\.\d+\.\d+\.\d+$' -or $b[0] -eq 0 -or $b[0] -ge 224 -or ($b[0] -eq 169 -and $b[1] -eq 254)) { return '' }
    } elseif ($ip.IsIPv6LinkLocal -or $ip.IsIPv6Multicast -or $ip.ToString() -eq '::') { return '' }
    return $ip.ToString()
}

function Ip-Interno([string]$ip) {
    if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)') { return $true }
    return ($ip -match '^f[cd][0-9a-f]{2}:')
}

function Troca-Do-Cliente([string]$id) {
    if ($Trocas.ContainsKey($id)) { return $Trocas[$id] }
    $t = @{ Serie = ([guid]::NewGuid().ToString('N')); Seq = [long]0; Ips = (New-Object System.Collections.ArrayList); Avisos = (New-Object System.Collections.ArrayList); Contatos = @{}
        Logons = (New-Object System.Collections.ArrayList); Calados = @{}; Mudou = $false; GravadoEm = [datetime]::MinValue }
    $j = Ler-Json (Join-Path (Dir-Cliente $id) 'troca.json')
    if ($j -and $j.Serie) {
        $t.Serie = [string]$j.Serie; $t.Seq = [long]$j.Seq
        foreach ($x in @($j.Ips)) { if ($x -and $x.Ip) { $x.Em = Data-Texto $x.Em; $x.ExpiraEm = Data-Texto $x.ExpiraEm; [void]$t.Ips.Add($x) } }
        foreach ($x in @($j.Avisos)) { if ($x -and $x.Texto) { $x.Em = Data-Texto $x.Em; [void]$t.Avisos.Add($x) } }
        foreach ($x in @($j.Contatos)) { if ($x -and $x.Maquina) { $x.Em = Data-Texto $x.Em; $t.Contatos[(Nome-Arquivo-Maquina $x.Maquina)] = $x } }
    }
    $Trocas[$id] = $t
    return $t
}

function Data-Texto($v) {
    # O PowerShell novo transforma a data do JSON em objeto
    if ($v -is [datetime]) { return (Iso $v) }
    return [string]$v
}

function Gravar-Troca([string]$id, [switch]$Agora) {
    $t = $Trocas[$id]
    if (-not $t) { return }
    if (-not $Agora -and -not $t.Mudou -and ((Get-Date) - $t.GravadoEm).TotalMinutes -lt 5) { return }
    $dir = Dir-Cliente $id
    if (-not (Test-Path -LiteralPath $dir)) { return }
    # Fora do que venceu há mais de 7 dias
    $lim = Iso (Get-Date).AddDays(-7)
    $ips = @($t.Ips | Where-Object { $_.ExpiraEm -gt $lim }); $avs = @($t.Avisos | Where-Object { $_.Em -gt $lim } | Select-Object -Last 200); $cts = @($t.Contatos.Values)
    $t.Ips.Clear(); foreach ($x in $ips) { [void]$t.Ips.Add($x) }
    $t.Avisos.Clear(); foreach ($x in $avs) { [void]$t.Avisos.Add($x) }
    $o = [pscustomobject]@{ Serie = $t.Serie; Seq = $t.Seq; Ips = $ips; Avisos = $avs; Contatos = $cts }
    Gravar-Json $o (Join-Path $dir 'troca.json') 6
    $t.Mudou = $false; $t.GravadoEm = Get-Date
}

function Novo-Aviso($t, [int]$regra, [string]$texto, [string[]]$origens, [string[]]$para, [string]$principal, [string[]]$sobre) {
    $t.Seq++
    $a = [pscustomobject]@{ Seq = $t.Seq; Id = ([guid]::NewGuid().ToString('N')).Substring(0, 12); Regra = $regra; Em = (Iso (Get-Date)); Texto = $texto; Origens = @($origens); Para = @($para); Principal = $principal; Sobre = @($sobre | Where-Object { $_ }) }
    [void]$t.Avisos.Add($a)
    $t.Mudou = $true
    return $a
}

function Ip-Das-Maquinas([string]$ip) {
    # Endereço de uma máquina que fala com esta Central (de qualquer cliente): nunca vai para a lista de bloqueio de fora.
    foreach ($id in @($Trocas.Keys)) { foreach ($c in $Trocas[$id].Contatos.Values) { if ($c.IpOrigem -eq $ip -or @($c.Ips) -contains $ip) { return $true } } }
    foreach ($r in $Resumos.Values) { if ([string]$r.IpOrigem -eq $ip) { return $true } }
    if ([string]$Cfg.UrlPublica) { try { if (([Uri][string]$Cfg.UrlPublica).Host -eq $ip) { return $true } } catch {} }
    return $false
}

function Juntar-Nomes($nomes) {
    $l = @($nomes)
    if ($l.Count -le 1) { return ($l -join '') }
    if ($l.Count -gt 8) { return (($l | Select-Object -First 8) -join ', ') + " e mais $($l.Count - 8)" }
    return (($l | Select-Object -First ($l.Count - 1)) -join ', ') + ' e ' + $l[-1]
}

function Receber-Ataques($t, $cli, [string]$maq, $lista, [string[]]$ipsMaq) {
    $agora = Get-Date
    foreach ($a in @($lista)) {
        if (-not $a) { continue }
        $ip = Ip-Valido ([string](Campo $a 'Ip'))
        if (-not $ip) { continue }
        $int = Ip-Interno $ip
        if (-not $int -and (Ip-Das-Maquinas $ip)) { Log "Troca ($($cli.Nome)): $ip é de uma máquina ligada à Central, não foi repassado."; continue }
        $txtAgora = Iso $agora
        $ja = @($t.Ips | Where-Object { $_.Ip -eq $ip -and -not $_.Retirado -and $_.ExpiraEm -gt $txtAgora })
        if ($ja.Count -gt 0) {
            if (@($ja[0].Maquinas) -notcontains $maq) { $ja[0].Maquinas = @($ja[0].Maquinas) + $maq; $ja[0].Acoes = @($ja[0].Acoes) + "$maq|$(Texto-Curto (Campo $a 'Acao') 40)"; $t.Mudou = $true }
            continue
        }
        # Limite por hora: acima disso é engano ou ataque enorme, e cada máquina já se defende sozinha.
        $umaHora = Iso $agora.AddHours(-1)
        $naHora = @($t.Ips | Where-Object { $_.Em -gt $umaHora })
        if ($naHora.Count -ge 100 -or @($naHora | Where-Object { @($_.Maquinas)[0] -eq $maq }).Count -ge 50) {
            if (-not $t.Calados['limite'] -or $t.Calados['limite'] -lt $agora) { $t.Calados['limite'] = $agora.AddHours(1); [void](Novo-Aviso $t 41 "Muitos IPs em 1 hora: os novos não são repassados para as outras máquinas até baixar. Último da máquina $maq." @() @() '') }
            continue
        }
        $h = 1; try { $h = [int](Campo $a 'Horas') } catch {}
        if ($h -lt 1) { $h = 24 }; if ($h -gt 720) { $h = 720 }
        if ($int -and $h -gt 24) { $h = 24 }
        $t.Seq++
        $o = [pscustomobject]@{ Seq = $t.Seq; Id = ([guid]::NewGuid().ToString('N')).Substring(0, 12); Ip = $ip; Interno = $int; Regra = [int](Campo $a 'Regra'); Motivo = (Texto-Curto (Campo $a 'Motivo') 300)
            Maquinas = @($maq); IpsMaquina = @($ipsMaq); Acoes = @("$maq|$(Texto-Curto (Campo $a 'Acao') 40)"); Em = $txtAgora; ExpiraEm = (Iso $agora.AddHours($h)); Horas = $h; Retirado = $false }
        [void]$t.Ips.Add($o)
        $t.Mudou = $true
    }
}

function Receber-Entradas($t, [string]$maq, $lista) {
    # Regra 40: conta entrando em 3 máquinas em 10 minutos, de um lugar de onde nunca tinha entrado nelas (a máquina só manda essas).
    $agora = Get-Date
    $lim = $agora.AddMinutes(-10)
    for ($i = $t.Logons.Count - 1; $i -ge 0; $i--) { if ($t.Logons[$i].Em -lt $lim) { $t.Logons.RemoveAt($i) } }
    $contas = @{}
    foreach ($l in @($lista)) {
        if (-not $l) { continue }
        $c = (Texto-Curto (Campo $l 'Conta') 80).Trim().ToLower(); $ip = Ip-Valido ([string](Campo $l 'Ip'))
        if (-not $c -or -not $ip -or $t.Logons.Count -ge 5000) { continue }
        [void]$t.Logons.Add([pscustomobject]@{ Conta = $c; Origem = $ip; Maquina = $maq; Em = $agora })
        $contas[$c] = $true
    }
    foreach ($c in $contas.Keys) {
        $s = @($t.Logons | Where-Object { $_.Conta -eq $c })
        $ms = @($s | ForEach-Object { $_.Maquina } | Sort-Object -Unique)
        if ($ms.Count -lt 3 -or ($t.Calados["40|$c"] -and $t.Calados["40|$c"] -gt $agora)) { continue }
        $t.Calados["40|$c"] = $agora.AddHours(1)
        $or = @($s | ForEach-Object { $_.Origem } | Sort-Object -Unique)
        $de = "da máquina $($or[0])"
        if ($or.Count -gt 1) { $de = "de $($or.Count) endereços ($(Juntar-Nomes $or))" }
        [void](Novo-Aviso $t 40 "A conta '$c' entrou em $($ms.Count) máquinas em menos de 10 minutos ($(Juntar-Nomes $ms)), a partir $de, de onde nunca tinha entrado nelas. Se não foi alguém da equipe, a senha pode ter sido roubada." $or $ms $maq)
    }
}

function Ler-Vacinas($lista) {
    # Hash, tamanho e nome dos arquivos que a máquina retirou. O que não tem essa forma é ignorado.
    foreach ($v in @(@($lista) | Where-Object { $_ } | Select-Object -First 200)) {
        $tam = [long]0
        if ([string](Campo $v 'Sha') -notmatch '^[0-9a-fA-F]{64}$' -or -not [long]::TryParse([string](Campo $v 'Tamanho'), [ref]$tam) -or $tam -lt 512) { continue }
        [pscustomobject]@{ Sha = ([string]$v.Sha).ToLower(); Tamanho = $tam; Nome = (Texto-Curto (Campo $v 'Nome') 100) }
    }
}

function Texto-Vacinas($lista) { return ((@(@($lista) | Where-Object { $_ } | ForEach-Object { [string]$_.Sha } | Sort-Object)) -join ',') }

function Tratar-Troca($cli, $r, [string]$ip) {
    $maq = [string](Campo $r 'Maquina')
    if (-not $maq -or $maq.Length -gt 64) { throw 'Troca sem o nome da máquina.' }
    $maq = Texto-Curto $maq 64
    $t = Troca-Do-Cliente $cli.Id
    $chave = Nome-Arquivo-Maquina $maq
    $ips = @(@(Campo $r 'Ips') | Where-Object { $_ } | Select-Object -First 20 | ForEach-Object { Ip-Valido ([string]$_) } | Where-Object { $_ })
    $est = Campo $r 'Estagios'
    $e42 = [string](Campo $est '42')
    if (-not $e42) { $e42 = 'Observar' }
    $agora = Iso (Get-Date)
    $velho = $t.Contatos[$chave]
    if ($velho -and $velho.Parada) { [void](Novo-Aviso $t 42 "A máquina $maq voltou a responder." @() @() 'ninguém') }
    if (-not $velho) { $t.Mudou = $true }
    $t.Contatos[$chave] = [pscustomobject]@{ Maquina = $maq; Em = $agora; Versao = (Texto-Curto (Campo $r 'Versao') 20); Ips = $ips; IpOrigem = $ip; Estagio42 = $e42; Estagio41 = [string](Campo $est '41'); Parada = $false; Vacinas = @(Ler-Vacinas (Campo $r 'Vacinas')) }
    if (-not $velho -or (Texto-Vacinas (Campo $velho 'Vacinas')) -ne (Texto-Vacinas $t.Contatos[$chave].Vacinas)) { $t.Mudou = $true }

    $desde = [long]0
    if ([string](Campo $r 'Serie') -eq $t.Serie) { try { $desde = [long](Campo $r 'Cursor') } catch {} }
    # Desbloqueado na máquina que avisou: sai de todas.
    foreach ($a in @(Campo $r 'Retirados')) {
        if (-not $a) { continue }
        foreach ($x in @($t.Ips | Where-Object { -not $_.Retirado -and @($_.Acoes) -contains "$maq|$a" })) { Liberar-Ip $t $x; Log "Troca ($($cli.Nome)): $($x.Ip) liberado em $maq, sai de todas." }
    }
    Receber-Ataques $t $cli $maq (Campo $r 'Ataques') $ips
    Receber-Entradas $t $maq (Campo $r 'Logons')

    $bl = @($t.Ips | Where-Object { $_.Seq -gt $desde -and -not $_.Retirado -and $_.ExpiraEm -gt $agora -and @($_.Maquinas) -notcontains $maq } | Select-Object -Last 300 | ForEach-Object {
            $falta = [int][Math]::Ceiling(((Para-Utc $_.ExpiraEm) - (Get-Date).ToUniversalTime()).TotalHours)
            [pscustomobject]@{ Id = $_.Id; Ip = $_.Ip; Interno = $_.Interno; Maquina = @($_.Maquinas)[0]; IpsMaquina = @($_.IpsMaquina); Motivo = $_.Motivo; Horas = $falta } })
    $li = @($t.Ips | Where-Object { $_.Seq -gt $desde -and $_.Retirado -and $_.ExpiraEm -gt $agora } | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Ip = $_.Ip } })
    $recente = Iso (Get-Date).AddHours(-1)
    $av = New-Object System.Collections.ArrayList
    foreach ($a in @($t.Avisos | Where-Object { $_.Seq -gt $desde -and $_.Em -gt $recente })) {
        # Regra 42 vai para a primeira máquina que aparecer: ela manda o alerta por e-mail ou Telegram.
        if ([int]$a.Regra -eq 42 -and -not $a.Principal -and $e42 -ne 'Desligado' -and @($a.Sobre) -notcontains $maq) { $a.Principal = $maq; $t.Mudou = $true }
        elseif (@($a.Para) -notcontains $maq -and $a.Principal -ne $maq) { continue }
        [void]$av.Add([pscustomobject]@{ Id = $a.Id; Regra = $a.Regra; Texto = $a.Texto; Origens = @($a.Origens); Principal = ($a.Principal -eq $maq) })
    }
    $avArr = $av.ToArray()
    $resp = [pscustomobject]@{ Ok = $true; Serie = $t.Serie; Cursor = $t.Seq; Bloquear = $bl; Liberar = $li; Avisos = $avArr }
    # Regra 115: arquivos que as outras máquinas do mesmo cliente retiraram. Só vai quando a lista mudou.
    if ($r.PSObject.Properties['VacinaMarca']) {
        $vac = @(); $ja = @{}
        foreach ($k in @($t.Contatos.Keys | Sort-Object)) {
            if ($k -eq $chave) { continue }
            foreach ($v in @(Campo $t.Contatos[$k] 'Vacinas')) { if ($v -and -not $ja.ContainsKey([string]$v.Sha) -and $vac.Count -lt 1000) { $ja[[string]$v.Sha] = $true; $vac += [pscustomobject]@{ Sha = $v.Sha; Tamanho = $v.Tamanho; Nome = $v.Nome; Maquina = $t.Contatos[$k].Maquina } } }
        }
        $marca = Hash-Texto ('v1|' + (Texto-Vacinas $vac))
        if ($marca -ne [string](Campo $r 'VacinaMarca')) { $resp | Add-Member -NotePropertyName Vacinas -NotePropertyValue $vac; $resp | Add-Member -NotePropertyName VacinaMarca -NotePropertyValue $marca }
    }
    Gravar-Troca $cli.Id
    return $resp
}

function Liberar-Ip($t, $x) {
    $t.Seq++
    $x.Seq = $t.Seq; $x.Retirado = $true
    $t.Mudou = $true
}

function Verificar-Paradas {
    # Regra 42, uma vez por minuto. Depois de ligar a Central, dá tempo de as máquinas aparecerem.
    $agora = (Get-Date).ToUniversalTime()
    $min = [int]$Cfg.MinutosSemResposta
    if ($min -lt 3) { $min = 10 }
    if (($agora - $IniciouEm).TotalMinutes -lt ($min + 2)) { return }
    foreach ($cli in $Clientes) {
        $t = Troca-Do-Cliente $cli.Id
        if ($t.Contatos.Count -eq 0 -or -not $cli.Ativo) { continue }
        $novas = @($t.Contatos.Values | Where-Object { -not $_.Parada -and $_.Estagio42 -ne 'Desligado' -and ($agora - (Para-Utc $_.Em)).TotalMinutes -gt $min })
        if ($novas.Count -eq 0) { continue }
        foreach ($c in $novas) { $c.Parada = $true }
        $n = @($novas | ForEach-Object { $_.Maquina } | Sort-Object)
        if ($n.Count -eq 1) { $x = "A máquina $($n[0]) parou de responder à Central há mais de $min minutos. Confira se foi desligada, se está sem rede ou se a proteção foi derrubada." }
        else { $x = "$($n.Count) máquinas pararam de responder à Central há mais de $min minutos: $(Juntar-Nomes $n). Confira se foram desligadas ou se estão sem rede." }
        if ($n.Count -gt 1 -and @($t.Contatos.Values | Where-Object { -not $_.Parada }).Count -eq 0) { $x += ' Todas pararam juntas: pode ser a rede do cliente ou a da Central.' }
        [void](Novo-Aviso $t 42 $x @() @() '' $n)
        Log "Regra 42 ($($cli.Nome)): $x"
    }
}

function Dados-Troca([string]$id) {
    $t = Troca-Do-Cliente $id
    $agora = Iso (Get-Date)
    $ips = @($t.Ips | Where-Object { -not $_.Retirado -and $_.ExpiraEm -gt $agora } | Sort-Object Em -Descending | Select-Object -First 300 | ForEach-Object { [pscustomobject]@{ Ip = $_.Ip; Interno = [bool]$_.Interno; Maquinas = @($_.Maquinas); Motivo = $_.Motivo; Em = $_.Em; ExpiraEm = $_.ExpiraEm } })
    $avs = @($t.Avisos | Sort-Object Em -Descending | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ Regra = $_.Regra; Em = $_.Em; Texto = $_.Texto } })
    return [pscustomobject]@{ Ligadas = $t.Contatos.Count; Ips = $ips; Avisos = $avs }
}

# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

$Sessoes = @{}        # hash do cookie -> expira em (UTC)
$FalhasLogin = @{}    # ip -> lista de horários de falha
$NomeCookie = 'md_central'

function Ip-Origem($req) {
    $direto = $req.RemoteEndPoint.Address.ToString()
    # Cabeçalhos de proxy só valem quando o pedido chega pelo próprio servidor (Cloudflare Tunnel em localhost).
    # Pela porta HTTPS pública qualquer um poderia forjá-los e driblar o limite de tentativas de login.
    if (-not $req.RemoteEndPoint.Address.Equals([Net.IPAddress]::Loopback) -and $direto -ne '::1') { return $direto }
    $cf = $req.Headers['CF-Connecting-IP']
    if ($cf) { return $cf }
    $xff = $req.Headers['X-Forwarded-For']
    if ($xff) { return ($xff.Split(',')[0]).Trim() }
    return $direto
}

function Eh-Https($req) {
    if ($req.IsSecureConnection) { return $true }
    if ($req.Headers['X-Forwarded-Proto'] -eq 'https') { return $true }
    $v = $req.Headers['CF-Visitor']
    if ($v -and $v -match 'https') { return $true }
    return $false
}

# O Internet Explorer não roda o painel: em vez de tela em branco, mostra o que instalar (página sem script).
function Test-NavegadorAntigo([string]$Agente) { return ($Agente -match 'MSIE |Trident/') }
$NavegadorAntigoHtml = @'
<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Mais Detect</title></head>
<body style="margin:0;background:#f1f4fa;color:#14203d;font:16px/1.5 'Segoe UI',sans-serif">
<div style="max-width:620px;margin:60px auto;background:#fff;border:1px solid #dfe5f0;border-top:6px solid #1e44d8;padding:28px 32px">
<h1 style="margin:0 0 10px;font-size:24px">Abra o painel em outro navegador</h1>
<p>O Internet Explorer n&atilde;o consegue mostrar este painel. O monitoramento continua funcionando normalmente.</p>
<p>Instale um destes e abra este mesmo endere&ccedil;o nele:</p>
<ul><li><b>Google Chrome 109</b> ou <b>Microsoft Edge 109</b>: &uacute;ltimas vers&otilde;es para o Windows Server 2012 e 2012 R2.</li>
<li><b>Firefox ESR 115</b>: &uacute;ltima vers&atilde;o do Firefox para eles.</li></ul>
</div></body></html>
'@

function Responder($ctx, [int]$status, [string]$tipo, $conteudo, [hashtable]$cab) {
    $res = $ctx.Response
    try {
        $res.StatusCode = $status
        $res.ContentType = $tipo
        $res.Headers['X-Content-Type-Options'] = 'nosniff'
        $res.Headers['X-Frame-Options'] = 'DENY'
        $res.Headers['Referrer-Policy'] = 'no-referrer'
        $res.Headers['Cache-Control'] = 'no-store'
        $res.Headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
        if ($cab) { foreach ($k in $cab.Keys) { $res.AppendHeader($k, [string]$cab[$k]) } }
        if ($conteudo -is [byte[]]) { $bytes = $conteudo } else { $bytes = $Utf8.GetBytes([string]$conteudo) }
        $res.ContentLength64 = $bytes.Length
        $res.OutputStream.Write($bytes, 0, $bytes.Length)
    } catch {
        Log "[Erro] Respondendo: $($_.Exception.Message)"
    } finally {
        try { $res.OutputStream.Close() } catch {}
    }
}

function Responder-Json($ctx, [int]$status, $obj, [hashtable]$cab) {
    $json = ConvertTo-Json -InputObject $obj -Depth 8 -Compress
    Responder $ctx $status 'application/json; charset=utf-8' $json $cab
}

function Erro-Json($ctx, [int]$status, [string]$msg) {
    Responder-Json $ctx $status ([pscustomobject]@{ Erro = $msg }) $null
}

function Ler-Corpo($req, [int]$limite) {
    if ($req.ContentLength64 -gt $limite) { throw 'Corpo grande demais.' }
    # Pedidos curtos do painel: 5 segundos bastam. A Central atende um por vez.
    $buf = New-Object byte[] 65536
    $ms = New-Object System.IO.MemoryStream
    $fim = (Get-Date).AddSeconds(5)
    while ($true) {
        $t = $req.InputStream.ReadAsync($buf, 0, $buf.Length)
        $falta = [int]($fim - (Get-Date)).TotalMilliseconds
        if ($falta -le 0 -or -not $t.Wait($falta)) { throw 'O envio demorou demais.' }
        if ($t.Result -eq 0) { break }
        $ms.Write($buf, 0, $t.Result)
        if ($ms.Length -gt $limite) { throw 'Corpo grande demais.' }
    }
    return $Utf8.GetString($ms.ToArray()).TrimStart([char]0xFEFF)
}

# O que as máquinas mandam chega em paralelo, enquanto a Central atende os outros. Só é tratado quando estiver inteiro.
$Lendo = New-Object System.Collections.ArrayList
function Comecar-Leitura($ctx, $cli, [string]$rota, [string]$ip, [int]$limite) {
    $n = $ctx.Request.ContentLength64
    if ($n -gt $limite) { Erro-Json $ctx 413 'Envio grande demais.'; return }
    if ($n -lt 0) { Erro-Json $ctx 411 'Falta o tamanho do envio.'; return }
    if ($Lendo.Count -ge 60 -or @($Lendo | Where-Object { $_.Cli.Id -eq $cli.Id -and $_.Principal -eq $script:TokenPrincipal }).Count -ge 20) { Erro-Json $ctx 429 'Muitos envios ao mesmo tempo. Tente de novo em instantes.'; return }
    $ms = New-Object System.IO.MemoryStream
    [void]$Lendo.Add([pscustomobject]@{ Ctx = $ctx; Cli = $cli; Rota = $rota; Ip = $ip; Principal = [bool]$script:TokenPrincipal; Ms = $ms; Tarefa = $ctx.Request.InputStream.CopyToAsync($ms); Fim = (Get-Date).AddSeconds(120) })
}

function Terminar-Leituras {
    foreach ($l in @($Lendo.ToArray())) {
        $ctx = $l.Ctx
        if (-not $l.Tarefa.IsCompleted) {
            if ((Get-Date) -lt $l.Fim) { continue }
            $Lendo.Remove($l)
            Log "Envio de $($l.Cli.Nome) ($($l.Ip)) demorou demais e foi cortado"
            try { $ctx.Response.Abort() } catch {}
            continue
        }
        $Lendo.Remove($l)
        if ($l.Tarefa.IsFaulted -or $l.Tarefa.IsCanceled) { $null = $l.Tarefa.Exception; try { $ctx.Response.Abort() } catch {}; continue }
        try { Tratar-Envio $l } catch {
            Log "[Erro] $($l.Rota): $($_.Exception.Message)"
            try { Erro-Json $ctx 500 'Erro interno. Veja o central.log.' } catch {}
        }
        $l.Ms.Dispose()
    }
}

function Tratar-Envio($l) {
    $ctx = $l.Ctx; $cli = $l.Cli; $ip = $l.Ip
    # O cliente pode ter sido excluído ou desativado enquanto o envio chegava.
    if (-not $Clientes.Contains($cli) -or -not $cli.Ativo) { Erro-Json $ctx 403 'Cliente desativado.'; return }
    $corpo = $Utf8.GetString($l.Ms.ToArray()).TrimStart([char]0xFEFF)
    if ($l.Rota -eq '/api/troca') {
        try { $resp = Tratar-Troca $cli ($corpo | ConvertFrom-Json) $ip }
        catch { Log "[Erro] Troca de $($cli.Nome) ($ip): $($_.Exception.Message)"; Erro-Json $ctx 400 'Pedido não entendido.'; return }
        Responder-Json $ctx 200 $resp $null
        return
    }
    try { Receber-Coleta $cli $corpo $ip $l.Principal }
    catch { Log "[Erro] Coleta de $($cli.Nome) ($ip): $($_.Exception.Message)"; Erro-Json $ctx 400 $_.Exception.Message; return }
    Responder-Json $ctx 200 ([pscustomobject]@{ Ok = $true; Cliente = $cli.Nome }) $null
}

function Sessao-Valida($req) {
    $c = $req.Cookies[$NomeCookie]
    if (-not $c -or -not $c.Value) { return $false }
    $h = Hash-Texto $c.Value
    if (-not $Sessoes.ContainsKey($h)) { return $false }
    $agora = (Get-Date).ToUniversalTime()
    if ($Sessoes[$h] -lt $agora) { $Sessoes.Remove($h); return $false }
    $Sessoes[$h] = $agora.AddHours(12)   # renova enquanto estiver usando
    return $true
}

# Diz a conta do Windows do programa que abriu a conexão. Num servidor de Área de Trabalho Remota todos chegam pelo mesmo
# localhost: contando os erros de senha por conta, um usuário não bloqueia a entrada dos outros.
$CodigoQuem = @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
namespace MaisDetect {
    public static class CentralQuem {
        [DllImport("iphlpapi.dll")] static extern int GetExtendedTcpTable(IntPtr t, ref int tam, bool ordem, int familia, int classe, int r);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int acesso, bool herda, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, int acesso, out IntPtr t);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr t, int classe, IntPtr b, int n, out int usado);
        static int Porta(int v) { return ((v & 255) << 8) | ((v >> 8) & 255); }
        public static int Dono(int cliente, int servidor, bool v6) {
            int tam = 0, familia = v6 ? 23 : 2;
            GetExtendedTcpTable(IntPtr.Zero, ref tam, false, familia, 4, 0);
            for (int i = 0; i < 5; i++) {
                tam += 8192;
                IntPtr b = Marshal.AllocHGlobal(tam);
                try {
                    int e = GetExtendedTcpTable(b, ref tam, false, familia, 4, 0);
                    if (e == 122) continue;
                    if (e != 0) return 0;
                    int n = Marshal.ReadInt32(b), linha = v6 ? 56 : 24, l = v6 ? 20 : 8, r = v6 ? 44 : 16, p = v6 ? 52 : 20;
                    for (int k = 0; k < n; k++) {
                        int o = 4 + k * linha;
                        if (Porta(Marshal.ReadInt32(b, o + l)) == cliente && Porta(Marshal.ReadInt32(b, o + r)) == servidor) return Marshal.ReadInt32(b, o + p);
                    }
                    return 0;
                } finally { Marshal.FreeHGlobal(b); }
            }
            return 0;
        }
        public static string Conta(int pid) {
            if (pid <= 0) return "";
            IntPtr p = OpenProcess(0x1000, false, pid), t = IntPtr.Zero, b = IntPtr.Zero;
            if (p == IntPtr.Zero) return "";
            try {
                int n;
                if (!OpenProcessToken(p, 8, out t)) return "";
                GetTokenInformation(t, 1, IntPtr.Zero, 0, out n);
                if (n <= 0) return "";
                b = Marshal.AllocHGlobal(n);
                return GetTokenInformation(t, 1, b, n, out n) ? new SecurityIdentifier(Marshal.ReadIntPtr(b)).Value : "";
            } finally { if (b != IntPtr.Zero) Marshal.FreeHGlobal(b); if (t != IntPtr.Zero) CloseHandle(t); CloseHandle(p); }
        }
    }
}
'@
$PodeVerQuem = $false
# De quem são os erros de senha: a conta do Windows, para quem está neste servidor, ou o IP de fora. O cabeçalho com o IP de fora
# só vale se veio do próprio sistema (túnel ou proxy como serviço): qualquer usuário daqui poderia inventar um a cada tentativa.
function Origem-Login($req) {
    if (-not $PodeVerQuem -or -not [Net.IPAddress]::IsLoopback($req.RemoteEndPoint.Address)) { return (Ip-Origem $req) }
    $sid = ''
    try {
        $r = $req.RemoteEndPoint
        $sid = [MaisDetect.CentralQuem]::Conta([MaisDetect.CentralQuem]::Dono($r.Port, [int]$req.LocalEndPoint.Port, ($r.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6)))
    } catch { }
    if ($sid -eq 'S-1-5-18') { return (Ip-Origem $req) }
    if (-not $sid) { return 'neste servidor' }
    return $sid
}

function Login-Bloqueado([string]$ip) {
    if (-not $FalhasLogin.ContainsKey($ip)) { return $false }
    $limite = (Get-Date).AddMinutes(-15)
    $recentes = @($FalhasLogin[$ip] | Where-Object { $_ -gt $limite })
    $FalhasLogin[$ip] = $recentes
    return ($recentes.Count -ge 5)
}

function Cliente-Do-Token($req, [switch]$SoPrincipal) {
    $script:TokenPrincipal = $false
    $auth = $req.Headers['Authorization']
    if (-not $auth -or -not $auth.StartsWith('Bearer ')) { return $null }
    $tok = $auth.Substring(7).Trim()
    if ($tok.Length -lt 20 -or $tok.Length -gt 200) { return $null }
    $h = Hash-Texto $tok
    foreach ($c in $Clientes) {
        if (Iguais-Seguro $c.TokenHash $h) { $script:TokenPrincipal = $true; return $c }
        if ($SoPrincipal) { continue }
        foreach ($t in (Tokens-Extras $c)) { if (Iguais-Seguro ([string]$t.Hash) $h) { return $c } }
    }
    return $null
}

function Excluir-Maquina($cli, [string]$maq, [bool]$historico) {
    # Apaga o resultado da máquina (coleta, resumo e PDFs); com $historico, tira ela também do histórico mensal
    $nome = Nome-Arquivo-Maquina $maq
    $dirM = Join-Path (Dir-Cliente $cli.Id) 'maquinas'
    foreach ($ext in @('.json', '.resumo.json')) {
        $a = Join-Path $dirM ($nome + $ext)
        if (Test-Path -LiteralPath $a) { Remove-Item -LiteralPath $a -Force }
    }
    foreach ($ext in @('.html', '.pdf')) {
        $a = Join-Path (Join-Path (Join-Path (Join-Path $Dados 'relatorios') $cli.Id) 'maquinas') ($nome + $ext)
        if (Test-Path -LiteralPath $a) { Remove-Item -LiteralPath $a -Force }
    }
    $Resumos.Remove("$($cli.Id)|$nome")
    $UltHist.Remove("$($cli.Id)|$nome")
    $tr = Troca-Do-Cliente $cli.Id
    if ($tr.Contatos.ContainsKey($nome)) { $tr.Contatos.Remove($nome); Gravar-Troca $cli.Id -Agora }
    if ($historico) {
        foreach ($f in @(Get-ChildItem -LiteralPath (Dir-Cliente $cli.Id) -Filter 'historico-*.jsonl' -File -ErrorAction SilentlyContinue)) {
            $manter = New-Object System.Collections.ArrayList
            foreach ($linha in [IO.File]::ReadAllLines($f.FullName, $Utf8)) {
                if (-not $linha.Trim()) { continue }
                $mesma = $false
                try { $mesma = ((Nome-Arquivo-Maquina ([string](($linha | ConvertFrom-Json).Maquina))) -eq $nome) } catch {}
                if (-not $mesma) { [void]$manter.Add($linha) }
            }
            $txt = ''
            if ($manter.Count -gt 0) { $txt = (($manter.ToArray()) -join "`n") + "`n" }
            [IO.File]::WriteAllText($f.FullName, $txt, $Utf8)
        }
    }
    Log "Resultado excluído: $($cli.Nome) / $nome (histórico também: $historico)"
}

function Excluir-Cliente($cli) {
    foreach ($k in @($Resumos.Keys)) { if ($k.StartsWith("$($cli.Id)|")) { $Resumos.Remove($k) } }
    foreach ($k in @($UltHist.Keys)) { if ($k.StartsWith("$($cli.Id)|")) { $UltHist.Remove($k) } }
    $Trocas.Remove($cli.Id)
    [void]$Clientes.Remove($cli)
    Salvar-Clientes
    foreach ($d in @((Dir-Cliente $cli.Id), (Join-Path (Join-Path $Dados 'relatorios') $cli.Id))) {
        if ($d -and (Test-Path -LiteralPath $d)) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Log "Cliente excluído com todos os resultados: $($cli.Nome) ($($cli.Id))"
}

function Mes-Valido([string]$m) { return ($m -match '^\d{4}-(0[1-9]|1[0-2])$') }

function Atender($ctx) {
    $req = $ctx.Request
    $caminho = $req.Url.AbsolutePath.TrimEnd('/')
    if ($caminho -eq '') { $caminho = '/' }
    $metodo = $req.HttpMethod
    $ip = Ip-Origem $req

    # --- Rotas públicas ---
    if ($caminho -eq '/saude') { Responder $ctx 200 'text/plain; charset=utf-8' "ok $VersaoCentral" $null; return }

    if ($caminho -eq '/api/coleta' -and $metodo -eq 'POST') {
        $cli = Cliente-Do-Token $req
        if (-not $cli) { Log "Coleta recusada (token inválido) de $ip"; Erro-Json $ctx 401 'Token inválido.'; return }
        if (-not $cli.Ativo) { Erro-Json $ctx 403 'Cliente desativado.'; return }
        Comecar-Leitura $ctx $cli $caminho $ip 8MB
        return
    }

    if ($caminho -eq '/api/troca' -and $metodo -eq 'POST') {
        # Só o token do cliente (envio configurado). O dos arquivos de análise, que circulam mais, não pode mandar bloquear IP.
        $cli = Cliente-Do-Token $req -SoPrincipal
        if (-not $cli) { Log "Troca recusada (token inválido) de $ip"; Erro-Json $ctx 401 'Token inválido.'; return }
        if (-not $cli.Ativo) { Erro-Json $ctx 403 'Cliente desativado.'; return }
        Comecar-Leitura $ctx $cli $caminho $ip 512KB
        return
    }

    # Pela porta pública (HTTPS) só entram os resultados das máquinas. O painel fica em http://localhost no próprio
    # servidor, a não ser que PainelNaInternet = true no config.json.
    if ($req.IsSecureConnection -and -not [bool]$Cfg.PainelNaInternet) { Erro-Json $ctx 404 'Não encontrado.'; return }

    if ($caminho -eq '/' -or $caminho -eq '/index.html') {
        if (Test-NavegadorAntigo ([string]$req.UserAgent)) { Responder $ctx 200 'text/html; charset=utf-8' $NavegadorAntigoHtml $null; return }
        Responder $ctx 200 'text/html; charset=utf-8' ([IO.File]::ReadAllText((Join-Path $Raiz 'painel.html'), $Utf8)) $null
        return
    }

    if ($caminho -eq '/api/login' -and $metodo -eq 'POST') {
        $ip = Origem-Login $req
        if (Login-Bloqueado $ip) { Erro-Json $ctx 429 'Muitas tentativas. Espere 15 minutos.'; return }
        $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
        if (-not $Cfg.SenhaHash) { Erro-Json $ctx 401 'Este painel ainda não tem senha. No servidor da Central, abra o menu Iniciar e clique em Trocar senha da Mais Detect Central.'; return }
        $hash = Hash-Senha ([string]$b.Senha) $Cfg.SenhaSal ([int]$Cfg.SenhaIteracoes)
        if (-not (Iguais-Seguro $hash $Cfg.SenhaHash)) {
            if (-not $FalhasLogin.ContainsKey($ip)) { $FalhasLogin[$ip] = @() }
            $FalhasLogin[$ip] = @($FalhasLogin[$ip]) + (Get-Date)
            Log "Login falhou de $ip"
            Erro-Json $ctx 401 'Senha incorreta.'
            return
        }
        $tok = Nova-Chave 32
        $Sessoes[(Hash-Texto $tok)] = (Get-Date).ToUniversalTime().AddHours(12)
        $seguro = ''
        if (Eh-Https $req) { $seguro = '; Secure' }
        Log "Login de $ip"
        Responder-Json $ctx 200 ([pscustomobject]@{ Ok = $true }) @{ 'Set-Cookie' = "$NomeCookie=$tok; Path=/; HttpOnly; SameSite=Strict$seguro" }
        return
    }

    # --- Daqui para baixo, só com sessão ---
    if (-not (Sessao-Valida $req)) { Erro-Json $ctx 401 'Faça login.'; return }

    if ($metodo -eq 'POST' -and $req.Headers['X-MaisDetect'] -ne '1') { Erro-Json $ctx 403 'Requisição recusada.'; return }

    if ($caminho -eq '/api/logout' -and $metodo -eq 'POST') {
        $c = $req.Cookies[$NomeCookie]
        if ($c) { $Sessoes.Remove((Hash-Texto $c.Value)) }
        Responder-Json $ctx 200 ([pscustomobject]@{ Ok = $true }) @{ 'Set-Cookie' = "$NomeCookie=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" }
        return
    }

    $q = $req.QueryString
    switch ($caminho) {
        '/api/visao' { Responder-Json $ctx 200 (Dados-Visao) $null; return }
        '/api/cliente' {
            $d = Dados-Cliente $q['id']
            if (-not $d) { Erro-Json $ctx 404 'Cliente não encontrado.'; return }
            $meses = Meses-Disponiveis $q['id']
            $d | Add-Member NoteProperty Meses $meses -Force
            $d | Add-Member NoteProperty UrlPublica ([string]$Cfg.UrlPublica) -Force
            Responder-Json $ctx 200 $d $null
            return
        }
        '/api/maquina' {
            $cli = Achar-Cliente $q['id']
            if (-not $cli) { Erro-Json $ctx 404 'Cliente não encontrado.'; return }
            $arq = Join-Path (Join-Path (Dir-Cliente $cli.Id) 'maquinas') ((Nome-Arquivo-Maquina $q['maq']) + '.json')
            if (-not (Test-Path -LiteralPath $arq)) { Erro-Json $ctx 404 'Máquina não encontrada.'; return }
            Responder $ctx 200 'application/json; charset=utf-8' ([IO.File]::ReadAllText($arq, $Utf8)) $null
            return
        }
        '/api/clientes' {
            if ($metodo -eq 'POST') {
                $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
                try { $r = Criar-Cliente ([string]$b.Nome) } catch { Erro-Json $ctx 400 $_.Exception.Message; return }
                Responder-Json $ctx 200 $r $null
                return
            }
            $l = @($Clientes | Sort-Object Nome | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Nome = $_.Nome; Ativo = [bool]$_.Ativo; TokenFinal = $_.TokenFinal; CriadoEm = $_.CriadoEm } })
            Responder-Json $ctx 200 ([pscustomobject]@{ Clientes = $l }) $null
            return
        }
        '/api/clientes/token' {
            if ($metodo -ne 'POST') { break }
            $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
            try { $r = Trocar-Token ([string]$b.Id) } catch { Erro-Json $ctx 400 $_.Exception.Message; return }
            Responder-Json $ctx 200 $r $null
            return
        }
        '/api/clientes/excluir' {
            if ($metodo -ne 'POST') { break }
            $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
            $cli = Achar-Cliente ([string]$b.Id)
            if (-not $cli) { Erro-Json $ctx 404 'Cliente não encontrado.'; return }
            if ([string]$b.Confirmar -ne [string]$cli.Nome) { Erro-Json $ctx 400 'Para excluir, digite o nome do cliente exatamente como está.'; return }
            Excluir-Cliente $cli
            Responder-Json $ctx 200 ([pscustomobject]@{ Ok = $true }) $null
            return
        }
        '/api/clientes/ativo' {
            if ($metodo -ne 'POST') { break }
            $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
            $cli = Achar-Cliente ([string]$b.Id)
            if (-not $cli) { Erro-Json $ctx 404 'Cliente não encontrado.'; return }
            $cli.Ativo = [bool]$b.Ativo
            Salvar-Clientes
            Log "Cliente $($cli.Nome): ativo = $($cli.Ativo)"
            Responder-Json $ctx 200 ([pscustomobject]@{ Ok = $true }) $null
            return
        }
        '/api/clientes/instalador' {
            if ($metodo -ne 'POST') { break }
            $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
            $cli = $null
            if ([string]$b.Id) { $cli = Achar-Cliente ([string]$b.Id) }
            elseif ([string]$b.Nome) {
                # Cliente novo direto pelo botão de baixar: cria (ou acha pelo nome) sem mostrar token
                $nomeN = ([string]$b.Nome).Trim()
                foreach ($c in $Clientes) { if ($c.Nome -eq $nomeN) { $cli = $c } }
                if (-not $cli) {
                    try { $nc = Criar-Cliente $nomeN } catch { Erro-Json $ctx 400 $_.Exception.Message; return }
                    $cli = Achar-Cliente $nc.Id
                }
            }
            if (-not $cli) { Erro-Json $ctx 404 'Cliente não encontrado.'; return }
            $urlC = ([string]$b.Url).Trim().TrimEnd('/')
            if (-not $urlC) { $urlC = ([string]$Cfg.UrlPublica).Trim().TrimEnd('/') }
            if (-not (Url-Central-Valida $urlC)) { Erro-Json $ctx 400 'Endereço público da Central não configurado. Rode o Instalar-Central.cmd de novo (ele grava o endereço) ou ponha UrlPublica no config.json.'; return }
            $so = [string]$b.So
            $base = 'MaisDetect-' + (Nome-Pacote $cli.Nome)
            try {
                if ($so -eq 'linux') {
                    $dados = Gerar-PacoteLinux $cli $urlC
                    Responder $ctx 200 'application/x-sh' $dados @{ 'Content-Disposition' = "attachment; filename=`"$base-analise-linux.sh`""; 'X-Cliente-Id' = $cli.Id }
                } else {
                    $dados = Gerar-PacoteWindows $cli $urlC
                    Responder $ctx 200 'application/octet-stream' $dados @{ 'Content-Disposition' = "attachment; filename=`"$base-analise-windows.cmd`""; 'X-Cliente-Id' = $cli.Id }
                }
            } catch { Log "[Erro] Gerando instalador: $($_.Exception.Message)"; Erro-Json $ctx 500 $_.Exception.Message }
            return
        }
        '/api/clientes/revogar-instalador' {
            if ($metodo -ne 'POST') { break }
            $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
            $cli = Achar-Cliente ([string]$b.Id)
            if (-not $cli) { Erro-Json $ctx 404 'Cliente não encontrado.'; return }
            try { Revogar-Instalador $cli ([string]$b.Instalador) } catch { Erro-Json $ctx 400 $_.Exception.Message; return }
            Responder-Json $ctx 200 ([pscustomobject]@{ Ok = $true }) $null
            return
        }
        '/api/clientes/liberar-ip' {
            if ($metodo -ne 'POST') { break }
            $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
            $cli = Achar-Cliente ([string]$b.Id)
            if (-not $cli) { Erro-Json $ctx 404 'Cliente não encontrado.'; return }
            $t = Troca-Do-Cliente $cli.Id
            $alvo = @($t.Ips | Where-Object { $_.Ip -eq [string]$b.Ip -and -not $_.Retirado })
            if ($alvo.Count -eq 0) { Erro-Json $ctx 404 'Esse IP não está na lista.'; return }
            foreach ($x in $alvo) { Liberar-Ip $t $x }
            Gravar-Troca $cli.Id -Agora
            Log "IP liberado em todas as máquinas de $($cli.Nome): $([string]$b.Ip)"
            Responder-Json $ctx 200 ([pscustomobject]@{ Ok = $true }) $null
            return
        }
        '/api/clientes/remover-maquina' {
            if ($metodo -ne 'POST') { break }
            $b = (Ler-Corpo $req 4KB) | ConvertFrom-Json
            $cli = Achar-Cliente ([string]$b.Id)
            if (-not $cli) { Erro-Json $ctx 404 'Cliente não encontrado.'; return }
            $lista = @()
            if ($b.PSObject.Properties['Maquinas'] -and $b.Maquinas) { $lista = @($b.Maquinas | ForEach-Object { [string]$_ }) }
            else { $lista = @([string]$b.Maquina) }
            foreach ($maqX in $lista) {
                if (-not $maqX) { continue }
                Excluir-Maquina $cli $maqX ([bool]$b.Historico)
            }
            Responder-Json $ctx 200 ([pscustomobject]@{ Ok = $true }) $null
            return
        }
        '/relatorio' {
            $m = $q['mes']
            if (-not (Achar-Cliente $q['id']) -or -not (Mes-Valido $m)) { Erro-Json $ctx 400 'Cliente ou mês inválido.'; return }
            Responder $ctx 200 'text/html; charset=utf-8' (Html-Relatorio $q['id'] $m) $null
            return
        }
        '/relatorio-maquina' {
            $htm = Html-RelatorioMaquina $q['id'] ([string]$q['maq'])
            if (-not $htm) { Erro-Json $ctx 404 'Máquina não encontrada.'; return }
            Responder $ctx 200 'text/html; charset=utf-8' $htm $null
            return
        }
        '/relatorio-maquina.pdf' {
            $cli = Achar-Cliente $q['id']
            $htm = Html-RelatorioMaquina $q['id'] ([string]$q['maq'])
            if (-not $cli -or -not $htm) { Erro-Json $ctx 404 'Máquina não encontrada.'; return }
            $nomeM = Nome-Arquivo-Maquina ([string]$q['maq'])
            $dirR = Join-Path (Join-Path (Join-Path $Dados 'relatorios') $cli.Id) 'maquinas'
            if (-not (Test-Path -LiteralPath $dirR)) { New-Item -ItemType Directory -Path $dirR -Force | Out-Null }
            try { $pdf = Html-Para-Pdf $htm $dirR $nomeM } catch { Erro-Json $ctx 500 $_.Exception.Message; return }
            $nomeDown = "MaisDetect-$($cli.Id)-$nomeM-$((Get-Date).ToString('yyyy-MM-dd')).pdf"
            Responder $ctx 200 'application/pdf' ([IO.File]::ReadAllBytes($pdf)) @{ 'Content-Disposition' = "attachment; filename=`"$nomeDown`"" }
            return
        }
        '/relatorio.pdf' {
            $cli = Achar-Cliente $q['id']
            $m = $q['mes']
            if (-not $cli -or -not (Mes-Valido $m)) { Erro-Json $ctx 400 'Cliente ou mês inválido.'; return }
            $pdf = Join-Path (Join-Path (Join-Path $Dados 'relatorios') $cli.Id) "$m.pdf"
            $mesAtual = (Get-Date).ToString('yyyy-MM')
            # PDF do mês corrente ou pedido com novo=1 é sempre refeito
            if ($q['novo'] -eq '1' -or $m -eq $mesAtual -or -not (Test-Path -LiteralPath $pdf)) {
                try { $pdf = Gerar-Pdf $cli.Id $m } catch { Erro-Json $ctx 500 $_.Exception.Message; return }
            }
            $nomeDown = "MaisDetect-$($cli.Id)-$m.pdf"
            Responder $ctx 200 'application/pdf' ([IO.File]::ReadAllBytes($pdf)) @{ 'Content-Disposition' = "attachment; filename=`"$nomeDown`"" }
            return
        }
    }
    Erro-Json $ctx 404 'Não encontrado.'
}

# ---------------------------------------------------------------------------
# Início
# ---------------------------------------------------------------------------

# Sem senha criada, o painel não abre para ninguém, mas as máquinas continuam enviando
if (-not $Cfg.SenhaHash) {
    $ok = $false
    if ([Environment]::UserInteractive) { try { $ok = Definir-Senha } catch { } }
    if (-not $ok) { Log '[Aviso] O painel ainda não tem senha e não abre. Crie em: menu Iniciar, Trocar senha da Mais Detect Central.' }
}
if (-not (Test-Path -LiteralPath $ArqConfig)) { Gravar-Json $Cfg $ArqConfig }

Carregar-Resumos
try {
    if (-not ('MaisDetect.CentralQuem' -as [type])) { Add-Type -TypeDefinition $CodigoQuem -ErrorAction Stop }
    $PodeVerQuem = $true
} catch { Log "[Aviso] Erros de senha neste servidor vão contar juntos para todos os usuários: $($_.Exception.Message)" }
$prefixo = "http://$($Cfg.Endereco):$($Cfg.Porta)/"
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($prefixo)
# HTTPS direto pelo IP público (certificado ligado à porta pelo Instalar-Central: netsh http sslcert)
if ([int]$Cfg.PortaHttps -gt 0) {
    $prefixoHttps = "https://+:$([int]$Cfg.PortaHttps)/"
    $listener.Prefixes.Add($prefixoHttps)
    $prefixo = "$prefixo e $prefixoHttps"
}
$abriu = $false
try { $listener.Start(); $abriu = $true }
catch {
    if ([int]$Cfg.PortaHttps -gt 0) {
        # Sem administrador (Iniciar-Central.cmd) a porta HTTPS pública não abre: segue só com o painel local
        Log "[Aviso] Não consegui abrir $prefixoHttps ($($_.Exception.Message)). Seguindo só em http://$($Cfg.Endereco):$($Cfg.Porta)/ (rode como administrador ou pela tarefa do Instalar-Central para receber pela internet)."
        try { $listener.Close() } catch {}
        $listener = New-Object System.Net.HttpListener
        $prefixo = "http://$($Cfg.Endereco):$($Cfg.Porta)/"
        $listener.Prefixes.Add($prefixo)
        try { $listener.Start(); $abriu = $true } catch {}
    }
}
if (-not $abriu) {
    Log "[Erro] Não consegui abrir $prefixo (a porta pode estar em uso)."
    Write-Host 'Se a porta já estiver em uso, outro servidor central pode estar rodando (tarefa agendada).' -ForegroundColor Yellow
    exit 1
}
Log "Mais Detect Central $VersaoCentral ouvindo em $prefixo ($($Clientes.Count) cliente(s), $($Resumos.Count) máquina(s)). Dados: $Dados"

$proxManut = Get-Date
$proxParadas = (Get-Date).AddMinutes(1)
$pedido = $listener.GetContextAsync()
try {
    while ($listener.IsListening) {
        [Threading.Tasks.Task[]]$espera = @($pedido) + @($Lendo | ForEach-Object { $_.Tarefa })
        [void][Threading.Tasks.Task]::WaitAny($espera, 1000)
        Terminar-Leituras
        if ($pedido.IsCompleted) {
            $ctx = $pedido.Result
            $pedido = $listener.GetContextAsync()
            try { Atender $ctx }
            catch {
                Log "[Erro] $($ctx.Request.HttpMethod) $($ctx.Request.Url.AbsolutePath): $($_.Exception.Message)"
                try { Erro-Json $ctx 500 'Erro interno. Veja o central.log.' } catch {}
            }
        }
        if ((Get-Date) -ge $proxParadas) {
            $proxParadas = (Get-Date).AddMinutes(1)
            try { Verificar-Paradas; foreach ($k in @($Trocas.Keys)) { Gravar-Troca $k } } catch { Log "[Erro] Máquinas sem resposta: $($_.Exception.Message)" }
        }
        if ((Get-Date) -ge $proxManut) {
            $proxManut = (Get-Date).AddMinutes(10)
            # Limpa sessões vencidas e gera relatórios do mês anterior
            $agoraUtc = (Get-Date).ToUniversalTime()
            foreach ($k in @($Sessoes.Keys)) { if ($Sessoes[$k] -lt $agoraUtc) { $Sessoes.Remove($k) } }
            try { Relatorios-Automaticos } catch { Log "[Erro] Relatórios automáticos: $($_.Exception.Message)" }
        }
    }
} finally {
    foreach ($k in @($Trocas.Keys)) { try { Gravar-Troca $k -Agora } catch {} }
    $listener.Stop()
    Log 'Servidor parado.'
}
