#Requires -Version 3.0
<#
.SYNOPSIS
  Atualiza as regras de deteccao a partir das fontes publicas. Rode em uma maquina limpa, com internet.
.DESCRIPTION
  Baixa so dados (regras YARA, hashes e extensoes), nunca programas. Os arquivos atuais so sao trocados
  se tudo for baixado e as regras compilarem.
#>
param([string]$Origem, [switch]$Conferir)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'   # no PowerShell 5.1 a barra de progresso deixa o download muito lento
$base = $PSScriptRoot; $dados = Join-Path $base 'dados'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('lm_' + [guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($tmp)
$fontes = @(
    @{ Nome = 'reversinglabs/reversinglabs-yara-rules'; Ramo = 'develop' }
    @{ Nome = 'elastic/protections-artifacts'; Ramo = 'main' }
    @{ Nome = 'magicsword-io/loldrivers'; Ramo = 'main' }
    @{ Nome = 'dannyroemhild/ransomware-fileext-list'; Ramo = 'master' }
)
function Get-Fonte($f) {
    if ($Origem) { return (Join-Path $Origem $f.Nome) }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $n = $f.Nome.Split('/')[1]; $z = Join-Path $tmp "$n.zip"; $d = Join-Path $tmp $n
    Write-Host "Baixando $($f.Nome)"
    foreach ($r in @($f.Ramo, 'main', 'master')) { try { Invoke-WebRequest "https://codeload.github.com/$($f.Nome)/zip/refs/heads/$r" -OutFile $z -UseBasicParsing; break } catch { if ($r -eq 'master') { throw } } }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # extrai so texto de regras: evita caminhos longos e qualquer programa
    [void][IO.Directory]::CreateDirectory($d); $a = [IO.Compression.ZipFile]::OpenRead($z); $raiz = [IO.Path]::GetFullPath($d)
    try {
        foreach ($e in $a.Entries) {
            if ($e.FullName -notmatch '\.(yara|yar|sha256)$|fileextlist\.txt$|LICENSE') { continue }
            $p = [IO.Path]::GetFullPath((Join-Path $d ($e.FullName -replace '^[^/]+/', '')))
            if (-not $p.StartsWith($raiz)) { continue }
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($p)); [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $p, $true)
        }
    } finally { $a.Dispose() }
    return $d
}
try {
    $rl, $el, $lol, $ext = foreach ($f in $fontes) { Get-Fonte $f }
    $novo = Join-Path $tmp 'novo'; [void][IO.Directory]::CreateDirectory((Join-Path $novo 'yara'))
    $utf = New-Object Text.UTF8Encoding $false

    # --- YARA
    $arq = New-Object Text.StringBuilder; $mem = New-Object Text.StringBuilder; $n = 0
    [void]$arq.AppendLine("import `"pe`"`nimport `"elf`"`nimport `"math`"`nimport `"hash`"`nimport `"dotnet`"")
    [void]$mem.AppendLine("import `"pe`"`nimport `"math`"")
    foreach ($p in 'ransomware', 'trojan', 'backdoor', 'infostealer', 'downloader', 'virus', 'rootkit') {
        foreach ($f in (Get-ChildItem (Join-Path $rl "yara/$p") -Filter *.yara | Where-Object Name -notmatch '^(Linux|MacOS)' | Sort-Object Name)) { [void]$arq.AppendLine(([IO.File]::ReadAllText($f.FullName) -replace '(?m)^\s*import\s+"\w+"\s*$', '')); $n++ }
    }
    foreach ($f in (Get-ChildItem (Join-Path $el 'yara/rules') -Filter *.yar | Where-Object Name -match '^(Windows|Multi)_(Ransomware|Cryptominer|Trojan|Backdoor|Infostealer|Rootkit|Wiper|Virus|Hacktool|Clickfraud|Generic)' | Sort-Object Name)) {
        $t = [IO.File]::ReadAllText($f.FullName) -replace '(?m)^\s*import\s+"\w+"\s*$', ''
        [void]$arq.AppendLine($t); $n++
        if ($f.Name -match '_(Ransomware|Cryptominer|Trojan|Backdoor|Rootkit|Infostealer)_') {
            foreach ($r in [regex]::Matches($t, '(?ms)^rule .*?^\}')) { if ($r.Value -match 'scan_context = "[^"]*memory') { [void]$mem.AppendLine($r.Value) } }
        }
    }
    [IO.File]::WriteAllText((Join-Path $novo 'yara/arquivos.yar'), $arq.ToString(), $utf)
    [IO.File]::WriteAllText((Join-Path $novo 'yara/memoria.yar'), $mem.ToString(), $utf)
    Copy-Item (Join-Path $rl 'LICENSE') (Join-Path $novo 'yara/LICENCA-reversinglabs.txt')
    Copy-Item (Join-Path $el 'LICENSE.txt') (Join-Path $novo 'yara/LICENCA-elastic.txt')

    # --- drivers
    foreach ($x in @(@('samples_malicious', 'drivers-maliciosos.txt'), @('samples_vulnerable', 'drivers-vulneraveis.txt'))) {
        $h = @(Get-Content (Join-Path $lol "detections/hashes/$($x[0]).sha256") | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -match '^[0-9a-f]{64}$' } | Sort-Object -Unique)
        if ($h.Count -lt 50) { throw "lista de drivers incompleta: $($x[1])" }
        [IO.File]::WriteAllLines((Join-Path $novo $x[1]), [string[]]$h)
    }

    # --- extensoes
    $legit = 'zip rar 7z exe dll txt bak tmp log gpg pgp key pem dat db bin html htm doc docx pdf jpg jpeg png mp3 mp4 xml json js cs vb py sys java net xz'.Split(' ')
    $fracas = '0000 007 0402 101 1337 1999 1c 2020 2023 2048 2122 259 2700 3301 360 4035 490 491 492 505 666 69 707 725 726 777 8637 8800 888 9062 911 am az backup bd bi bit bk cj ck data dc dd dev dg eg enc eu ev fc fun fx gg good hc hr info it jc k kk kl kr lm lock lr lx mr ms nx pb po pro qp qq qv r7 save sf test th tr v ws xd yg yl z9 zq zv zw aes axx crypto vault wallet inc play locked crypt encrypted micro ecc lib new old golden'.Split(' ')
    $fo = New-Object 'Collections.Generic.SortedSet[string]'; $fr = New-Object 'Collections.Generic.SortedSet[string]'
    $extras = '.umc16h .x2anylock .1nt3rlock .interlock .powerranges .akiranew .basta .rhysida .safepay .dragonforce_encrypted .lynx .medusa .qilin .nspire .wncry .wcry .hive .lockbit'.Split(' ')
    foreach ($l in @(Get-Content (Join-Path $ext 'fileextlist.txt') -Encoding UTF8) + @($extras | ForEach-Object { "*$_" })) {
        $l = $l.Trim().ToLowerInvariant(); if ($l -notmatch '^\*(\.[^*?\[\]]+)$') { continue }
        $e = $Matches[1]; $u = $e.Split('.')[-1]
        if ($legit -contains $u) { continue }
        if ($fracas -contains $e.Substring(1) -or $e.Length -le 3) { [void]$fr.Add($e) } else { [void]$fo.Add($e) }
    }
    if ($fo.Count -lt 1000) { throw 'lista de extensoes incompleta' }
    [IO.File]::WriteAllLines((Join-Path $novo 'extensoes-ransomware.txt'), [string[]](@('# Extensoes usadas por ransomware. Linhas com ~ sao fracas: so contam com nota de resgate na mesma pasta.', '# Derivado de github.com/dannyroemhild/ransomware-fileext-list (GPL-3.0).') + @($fo) + @($fr | ForEach-Object { "~$_" })), $utf)

    # --- confere antes de trocar
    $yc = if ($env:OS -eq 'Windows_NT') { Join-Path $base 'bin/yarac64.exe' } else { 'yarac' }
    foreach ($y in 'arquivos', 'memoria') { & $yc -w (Join-Path $novo "yara/$y.yar") (Join-Path $tmp "$y.yarc"); if ($LASTEXITCODE) { throw "as regras $y nao compilaram; nada foi trocado" } }
    if ($Conferir) {
        # regra nova que acusa programa do proprio Windows nao entra
        $yx = Join-Path $base 'bin/yara64.exe'; $ls = Join-Path $tmp 'conferir.txt'
        $l = @(Get-ChildItem "$env:windir\System32\*.exe", "$env:windir\System32\WindowsPowerShell\v1.0\*.exe" -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 20MB } | Select-Object -First 700 | ForEach-Object { $_.FullName })
        if ($l.Count -lt 50) { throw 'poucos programas do Windows para conferir; nada foi trocado' }
        [IO.File]::WriteAllText($ls, (($l -join "`n") + "`n"), (New-Object Text.UnicodeEncoding $false, $false))
        $ErrorActionPreference = 'Continue'   # no PowerShell 5.1, aviso do YARA com 'Stop' vira erro
        $acusou = @(& $yx -C -w -N -p 2 -a 30 --scan-list (Join-Path $tmp 'arquivos.yarc') $ls 2>$null | Where-Object { $_ -match '^\w+ .+\.exe$' -and $_ -notmatch '(?i)_(Hacktool|Generic|Virus|PUA)_|_Generic_Threat' })
        $cod = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
        if ($cod) { throw "a conferencia das regras novas falhou ($cod); nada foi trocado" }
        if ($acusou.Count) { throw "as regras novas acusam programas do Windows; nada foi trocado: $(@($acusou | Select-Object -First 3) -join ' ; ')" }
    }
    [void][IO.Directory]::CreateDirectory((Join-Path $dados 'yara'))
    Copy-Item (Join-Path $novo '*') $dados -Recurse -Force
    [IO.File]::WriteAllText((Join-Path $dados 'atualizado-em.txt'), (Get-Date -Format 'yyyy-MM-dd'))
    $qa = [regex]::Matches($arq.ToString(), '(?m)^(private |global )*rule ').Count; $qm = [regex]::Matches($mem.ToString(), '(?m)^rule ').Count
    Write-Host "Pronto: $qa regras de arquivo ($n familias), $qm de memoria, $($fo.Count + $fr.Count) extensoes." -ForegroundColor Green
} finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
