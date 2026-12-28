<#
.SYNOPSIS
    Mais Detect - instala ou atualiza nesta máquina o pacote preparado pela aba "Implantação em rede" do controlador de domínio.
.DESCRIPTION
    Roda como SYSTEM, por uma tarefa criada pela política do domínio ou pela instalação direta. Não mostra nada na tela.
    Copia o pacote para uma pasta que só administradores alteram, confere o SHA-256 DA CÓPIA e só então instala.
    Códigos: 0 instalado, 10 já atualizado, 20 arquivo bloqueado, 21 painel não respondeu, 22 pacote alterado, 23 sem espaço, 24 PowerShell antigo, 25 configuração incompleta.
#>
[CmdletBinding()]
param(
    [string]$Origem,        # pacote na rede: \\controlador\MaisDetectPacote$\pacote.zip
    [string]$Hash,          # SHA-256 do pacote, em hexadecimal
    [string]$Versao,        # versão que está no pacote
    [string]$Status,        # pasta de resultados: \\controlador\MaisDetectStatus$
    [switch]$Direto,        # instalação direta: pacote já copiado para esta máquina e sem o sorteio que evita todas ao mesmo tempo
    [switch]$SoFuncoes      # testes: só carrega as funções
)

function Get-HashArquivo([string]$Arq) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::Open($Arq, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try { return [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '') } finally { $fs.Dispose(); $sha.Dispose() }
}

function Get-VersaoInstalada([string]$Pasta) {
    $f = Join-Path $Pasta 'MaisDetect.ps1'
    if (-not [IO.File]::Exists($f)) { return '' }
    $m = [regex]::Match([IO.File]::ReadAllText($f), "(?m)^\`$VersaoAgente = '(\d+\.\d+\.\d+)'")
    if ($m.Success) { return $m.Groups[1].Value }
    return ''
}

function Test-VersaoBasta([string]$Instalada, [string]$Nova) {
    if (-not $Instalada) { return $false }
    try { return ([version]$Instalada -ge [version]$Nova) } catch { return $false }
}

function Expand-Pacote([string]$Zip, [string]$Destino) {
    # O PowerShell 3 não tem Expand-Archive. Nome que sai da pasta ("..\") recusa o pacote inteiro.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $raiz = [IO.Path]::GetFullPath($Destino).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $z = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        foreach ($e in $z.Entries) {
            $alvo = [IO.Path]::GetFullPath((Join-Path $raiz $e.FullName.Replace('\', '/')))
            if (-not $alvo.StartsWith($raiz, [StringComparison]::OrdinalIgnoreCase)) { throw "o pacote tem um caminho inválido: $($e.FullName)" }
        }
        foreach ($e in $z.Entries) {
            $alvo = [IO.Path]::GetFullPath((Join-Path $raiz $e.FullName.Replace('\', '/')))
            if ($e.FullName -match '[\\/]$') { [void][IO.Directory]::CreateDirectory($alvo); continue }
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($alvo))
            $de = $e.Open(); $para = [IO.File]::Create($alvo)
            try { $de.CopyTo($para) } finally { $para.Dispose(); $de.Dispose() }
        }
    } finally { $z.Dispose() }
}

function Save-ResultadoRemoto([int]$Codigo, [string]$Mensagem, [string]$VersaoFinal, [string]$PastaStatus, [string]$Local) {
    $so = ''
    try { $so = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).ProductName } catch { }
    $o = [pscustomobject]@{ Maquina = $env:COMPUTERNAME; Versao = $VersaoFinal; Ok = ($Codigo -in 0, 10); Codigo = $Codigo; Mensagem = $Mensagem; Windows = $so; Em = (Get-Date).ToString('o') }
    $j = ConvertTo-Json -InputObject $o -Compress
    $utf = New-Object Text.UTF8Encoding($false)
    if ($Local) { try { [IO.File]::WriteAllText((Join-Path $Local 'implantacao-resultado.json'), $j, $utf) } catch { } }
    if ($PastaStatus) {
        for ($i = 0; $i -lt 3; $i++) { try { [IO.File]::WriteAllText((Join-Path $PastaStatus "$env:COMPUTERNAME.json"), $j, $utf); break } catch { Start-Sleep -Seconds 3 } }
    }
}

function Set-PoliticaInicial([string]$ArqConfig, [string]$DirDados) {
    # Máquina nova: rede liberada e estágios escolhidos no controlador. Máquina que já tem configuração fica com a dela.
    $pol = Join-Path $DirDados 'policy.json'
    if ([IO.File]::Exists($pol) -or -not [IO.File]::Exists($ArqConfig)) { return $false }
    $c = [IO.File]::ReadAllText($ArqConfig) | ConvertFrom-Json
    $o = [pscustomobject]@{ ClientId = [string]$c.ClientId; ClientName = [string]$c.Cliente; Allowlist = [string[]]@($c.Allowlist); Regras = [pscustomobject]@{ Estagios = $c.Estagios; Essenciais = [string[]]@($c.Essenciais) } }
    [IO.File]::WriteAllText($pol, (ConvertTo-Json -InputObject $o -Depth 6 -Compress), (New-Object Text.UTF8Encoding($false)))
    return $true
}

function Save-TarefaAceita([string]$Script, [string]$Origem, [string]$Status, [string]$DirDados) {
    # A regra 44 desta máquina passa a reconhecer a tarefa da política: mesmo script, mesma pasta de pacotes e de resultados.
    $o = [pscustomobject]@{ Script = $Script; Origem = $Origem.Substring(0, $Origem.LastIndexOf('\')); Status = $Status }
    [IO.File]::WriteAllText((Join-Path $DirDados 'implantacao-tarefa.json'), (ConvertTo-Json -InputObject $o -Compress), (New-Object Text.UTF8Encoding($false)))
}

if ($SoFuncoes) { return }
$ErrorActionPreference = 'Stop'
$dados = Join-Path $env:ProgramData 'MaisDetect'
$instalado = Join-Path $env:ProgramFiles 'MaisDetect'
$tem = Get-VersaoInstalada $instalado
$mutex = New-Object Threading.Mutex($false, 'Global\MaisDetectImplantacao')
$meu = $false
try { $meu = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $meu = $true }
if (-not $meu) { exit 0 }   # já tem uma instalação em andamento
$trab = ''
$cod = 20; $msg = ''
try {
    if (Test-VersaoBasta $tem $Versao) { $cod = 10; $msg = 'Já estava na versão do pacote.' }
    elseif ($PSVersionTable.PSVersion.Major -lt 3) { $cod = 24; $msg = 'O PowerShell desta máquina é antigo. O Mais Detect precisa do PowerShell 3 ou mais novo.' }
    elseif ($Hash -notmatch '^[0-9A-Fa-f]{64}$' -or (-not $Direto -and $Origem -notmatch '^\\\\')) { $cod = 25; $msg = 'A política está incompleta. Refaça a implantação no controlador.' }
    elseif ((New-Object IO.DriveInfo($env:ProgramData.Substring(0, 1))).AvailableFreeSpace -lt 200MB) { $cod = 23; $msg = 'Sem espaço no disco: são necessários 200 MB livres.' }
    else {
        if (-not $Direto) { Start-Sleep -Seconds (Get-Random -Minimum 0 -Maximum 600) }
        $trab = Join-Path $env:ProgramData ('MaisDetect-pacote-' + [Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($trab)
        & icacls.exe $trab /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'não consegui proteger a pasta de trabalho' }
        $zip = Join-Path $trab 'pacote.zip'
        [IO.File]::Copy($Origem, $zip, $true)
        if ((Get-HashArquivo $zip) -ne $Hash.ToUpper()) { $cod = 22; $msg = 'O pacote na rede é diferente do que foi aprovado no controlador. Nada foi instalado.' }
        else {
            $px = Join-Path $trab 'p'
            Expand-Pacote $zip $px
            $cfgP = [IO.File]::ReadAllText((Join-Path $px 'implantacao.json')) | ConvertFrom-Json
            if (-not (Test-Path -LiteralPath $dados)) { [void][IO.Directory]::CreateDirectory($dados) }
            [void](Set-PoliticaInicial (Join-Path $px 'implantacao.json') $dados)
            $al = Join-Path $px 'alertas.json'; $alD = Join-Path $dados 'alertas.json'
            if ([IO.File]::Exists($al) -and -not [IO.File]::Exists($alD)) {
                # Só administradores leem; o Mais Detect cifra os segredos quando iniciar.
                [IO.File]::Copy($al, $alD)
                & icacls.exe $alD /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' 2>&1 | Out-Null
            }
            if (-not $Direto) { Save-TarefaAceita $PSCommandPath $Origem $Status $dados }
            $res = Join-Path $trab 'resultado.json'
            $cli = ([string]$cfgP.Cliente) -replace '["\r\n]', ''
            $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $px 'mais-detect\MaisDetect.ps1')`" -Instalar -SemNavegador -Cliente `"$cli`" -Resultado `"$res`""
            $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arg -PassThru -WindowStyle Hidden
            $null = $p.Handle
            if (-not $p.WaitForExit(480000)) { try { $p.Kill() } catch { }; $cod = 21; $msg = 'A instalação passou de 8 minutos e foi interrompida.' }
            elseif ([IO.File]::Exists($res)) {
                $r = [IO.File]::ReadAllText($res) | ConvertFrom-Json
                $cod = [int]$r.Codigo; $msg = [string]$r.Mensagem
                $agente = Join-Path $px 'Enviar-Central.ps1'
                if ($cod -eq 0 -and $cfgP.Central -and [IO.File]::Exists($agente) -and -not [IO.File]::Exists((Join-Path $dados 'central-envio.json'))) {
                    # No mesmo processo: o token não aparece em nenhuma linha de comando.
                    try { & $agente -Configurar -Url ([string]$cfgP.Central.Url) -Token ([string]$cfgP.Central.Token) -Pin ([string]$cfgP.Central.Pin) *> $null } catch { $msg += ' O envio para a Central não foi configurado.' }
                }
            } else { $cod = 20; $msg = 'A instalação parou sem responder. O antivírus pode ter bloqueado um arquivo: crie a exclusão e tente de novo.' }
        }
    }
} catch {
    $ex = $_.Exception
    while ($ex.InnerException) { $ex = $ex.InnerException }
    $cod = 20; $msg = "Não consegui copiar ou abrir o pacote: $($ex.Message)"
} finally {
    if ($trab) { Remove-Item -LiteralPath $trab -Recurse -Force -ErrorAction SilentlyContinue }
    $antes = $null
    $arqL = Join-Path $dados 'implantacao-resultado.json'
    try { if ([IO.File]::Exists($arqL)) { $antes = [IO.File]::ReadAllText($arqL) | ConvertFrom-Json } } catch { }
    # A política repete a cada 90 minutos: "já atualizado" só é mandado uma vez por dia.
    $calar = $cod -eq 10 -and -not $Direto -and $antes -and [int]$antes.Codigo -in 0, 10 -and ([string]$antes.Versao -eq $tem) -and (Get-Item -LiteralPath $arqL).LastWriteTime -gt (Get-Date).AddHours(-24)
    if (-not $calar) { Save-ResultadoRemoto $cod $msg (Get-VersaoInstalada $instalado) $Status $dados }
    try { $mutex.ReleaseMutex() } catch { }
    $mutex.Dispose()
}
exit $cod
