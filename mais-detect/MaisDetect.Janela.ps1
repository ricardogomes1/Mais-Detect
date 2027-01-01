<#
.SYNOPSIS
    Mais Detect - janela própria do painel. Não usa navegador.
.DESCRIPTION
    Abre uma janela do Windows com as mesmas telas e os mesmos botões do painel. Ela só conversa com o Mais Detect que já
    está rodando nesta máquina (http://localhost:8787) e não precisa de administrador. Se a janela não puder abrir, o
    motivo vai para %LOCALAPPDATA%\MaisDetect\janela.log e o painel é aberto no navegador.
.EXAMPLE
    .\MaisDetect.Janela.ps1
.EXAMPLE
    .\MaisDetect.Janela.ps1 -Aba portas
#>
[CmdletBinding()]
param(
    [string]$Url,          # endereço do painel (padrão: a porta gravada na configuração)
    [string]$Aba,          # tela inicial: achados, portas, protecao, limpeza...
    [switch]$Compilar      # uso do instalador: deixa a janela pronta, para abrir mais rápido
)
$ErrorActionPreference = 'Stop'
$Script = $PSCommandPath
if (-not $Script) { $Script = $MyInvocation.MyCommand.Path }
$PastaJanela = Join-Path (Split-Path -Parent $Script) 'janela'
$Fontes = @('Janela.cs', 'Janela.Telas.cs', 'Janela.Protecao.cs', 'Janela.Regras.cs', 'Janela.Pdf.cs', 'Janela.Implantacao.cs' | ForEach-Object { Join-Path $PastaJanela $_ })

if (-not $Url) {
    $porta = 8787
    try {
        $c = [IO.File]::ReadAllText((Join-Path $env:ProgramData 'MaisDetect\config.json')) | ConvertFrom-Json
        if ([int]$c.Porta -gt 0) { $porta = [int]$c.Porta }
    } catch { }
    # Pasta instalada: quem não é administrador não lê mais a de dados.
    try { $c = [IO.File]::ReadAllText((Join-Path $env:ProgramFiles 'MaisDetect\painel.json')) | ConvertFrom-Json; if ([int]$c.Porta -gt 0) { $porta = [int]$c.Porta } } catch { }
    $Url = "http://localhost:$porta/"
}

$ArqLog = Join-Path ([IO.Path]::GetTempPath()) 'MaisDetect-janela.log'
try {
    $dirLog = Join-Path $env:LOCALAPPDATA 'MaisDetect'
    if (-not [IO.Directory]::Exists($dirLog)) { [void][IO.Directory]::CreateDirectory($dirLog) }
    $ArqLog = Join-Path $dirLog 'janela.log'
    if ([IO.File]::Exists($ArqLog) -and (New-Object IO.FileInfo($ArqLog)).Length -gt 1MB) { [IO.File]::Delete($ArqLog) }
} catch { }
function Write-JanelaLog([string]$Texto) {
    try { [IO.File]::AppendAllText($ArqLog, ('{0} {1}{2}' -f (Get-Date -Format 'dd/MM/yyyy HH:mm:ss'), $Texto, "`r`n"), (New-Object Text.UTF8Encoding($false))) } catch { }
}

# O nome da janela compilada leva o resumo do código: se o código mudar, a compilada antiga não é usada
function Get-NomeCompilado {
    $sha = New-Object Security.Cryptography.SHA256CryptoServiceProvider
    try {
        $txt = ''
        foreach ($f in $Fontes) { $txt += [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($f))) }
        $h = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($txt))).Replace('-', '').Substring(0, 16).ToLower()
        return (Join-Path $PastaJanela "MaisDetect.Janela.$h.dll")
    } finally { $sha.Dispose() }
}
# Compila com o compilador que já vem no .NET do Windows. Sem destino, fica só na memória.
function New-JanelaCompilada([string]$Destino) {
    $refs = @()
    foreach ($n in 'System', 'System.Core', 'System.Xaml', 'WindowsBase', 'PresentationCore', 'PresentationFramework', 'System.Web.Extensions', 'System.Windows.Forms') {
        Add-Type -AssemblyName $n
        $a = [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq $n } | Select-Object -First 1
        $refs += $a.Location
    }
    $par = New-Object CodeDom.Compiler.CompilerParameters
    foreach ($r in $refs) { [void]$par.ReferencedAssemblies.Add($r) }
    $par.CompilerOptions = '/optimize+ /nowarn:1591,1998,4014'
    $par.TreatWarningsAsErrors = $false
    $par.GenerateExecutable = $false
    if ($Destino) { $par.OutputAssembly = $Destino } else { $par.GenerateInMemory = $true }
    $comp = New-Object Microsoft.CSharp.CSharpCodeProvider
    try { $res = $comp.CompileAssemblyFromFile($par, [string[]]$Fontes) } finally { $comp.Dispose() }
    $erros = @($res.Errors | Where-Object { -not $_.IsWarning })
    if ($erros.Count) { throw ('Compilação da janela: ' + (($erros | Select-Object -First 5 | ForEach-Object { $_.ToString() }) -join ' | ')) }
    if (-not $Destino) { return $res.CompiledAssembly }
}

if ($Compilar) {
    try {
        $dll = Get-NomeCompilado
        # Restos de versões anteriores. A que estiver aberta agora fica presa e sai na próxima atualização.
        foreach ($v in [IO.Directory]::GetFiles($PastaJanela, 'MaisDetect.Janela.*.dll')) { if ($v -ne $dll) { try { [IO.File]::Delete($v) } catch { } } }
        if (-not [IO.File]::Exists($dll)) { New-JanelaCompilada $dll }
        exit 0
    } catch { Write-JanelaLog "Compilar: $($_.Exception.Message)"; Write-Host $_.Exception.Message; exit 1 }
}

function Open-NoNavegador {
    foreach ($n in 'chrome.exe', 'msedge.exe', 'firefox.exe') {
        foreach ($raiz in 'HKLM:', 'HKCU:') {
            try {
                $exe = ([string](Get-Item -LiteralPath "$raiz\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$n").GetValue('')).Trim('"')
                if ($exe -and [IO.File]::Exists($exe)) { Start-Process -FilePath $exe -ArgumentList "`"$Url`""; return $true }
            } catch { }
        }
    }
    try { Start-Process -FilePath $Url; return $true } catch { return $false }
}

try {
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne [Threading.ApartmentState]::STA) {
        Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList "-NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Script`" -Url `"$Url`" -Aba `"$Aba`""
        return
    }
    foreach ($n in 'WindowsBase', 'PresentationCore', 'PresentationFramework', 'System.Xaml', 'System.Web.Extensions', 'System.Windows.Forms') { Add-Type -AssemblyName $n }
    $asm = $null
    $dll = Get-NomeCompilado
    if ([IO.File]::Exists($dll)) { try { $asm = [Reflection.Assembly]::LoadFrom($dll) } catch { Write-JanelaLog "Janela pronta não carregou, compilando de novo: $($_.Exception.Message)" } }
    if (-not $asm) { $asm = New-JanelaCompilada '' }
    $painel = $asm.GetType('MaisDetect.Painel', $true)
    try { $c = [IO.File]::ReadAllText((Join-Path $env:ProgramFiles 'MaisDetect\painel.json')) | ConvertFrom-Json; if ($Url -match ":$([int]$c.Porta)(/|$)") { $painel::ChaveProva = [string]$c.Chave } } catch { }
    $painel::Abrir($Url, [string]$PastaJanela, [string]$Script, $Aba, [string]$ArqLog, $false)
} catch {
    $e = $_.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    Write-JanelaLog "A janela não abriu: $e"
    if (-not (Open-NoNavegador)) {
        try {
            Add-Type -AssemblyName System.Windows.Forms
            [void][Windows.Forms.MessageBox]::Show("A janela do Mais Detect não abriu nesta máquina e nenhum navegador respondeu.`r`n`r`nMotivo: $($e.Message)`r`n`r`nDetalhes em $ArqLog", 'Mais Detect')
        } catch { }
    }
    exit 1
}
