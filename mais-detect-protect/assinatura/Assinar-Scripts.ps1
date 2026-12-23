<#
.SYNOPSIS
    Mais Detect - assina digitalmente todos os scripts (.ps1, .psm1, .psd1) das pastas mais-detect e mais-detect-protect.

.DESCRIPTION
    Precisa de um certificado de ASSINATURA DE CÓDIGO (Code Signing) com chave privada. Pode vir de:
      - um certificado já instalado no Windows (Cert:\CurrentUser\My ou Cert:\LocalMachine\My), escolhido por -Thumbprint
        ou automaticamente se só existir um;
      - um arquivo .pfx (-PfxPath), a senha é pedida na tela e não fica salva;
      - um token USB/HSM (certificados emitidos desde 2023 vêm assim): instale o driver do token, o certificado
        aparece em Cert:\CurrentUser\My e funciona igual ao primeiro caso.
    Para testar sem comprar nada: -CriarCertificadoTeste cria um certificado autoassinado (só confiável nas máquinas
    onde você importar o .cer, veja LEIAME-ASSINATURA.md).

    Assine SEMPRE por último: qualquer alteração depois disso invalida a assinatura do arquivo.

.EXAMPLE
    .\Assinar-Scripts.ps1                                  # usa o único certificado de assinatura instalado
.EXAMPLE
    .\Assinar-Scripts.ps1 -Thumbprint 0123ABCD...          # escolhe o certificado
.EXAMPLE
    .\Assinar-Scripts.ps1 -PfxPath C:\certs\empresa.pfx
.EXAMPLE
    .\Assinar-Scripts.ps1 -CriarCertificadoTeste           # cria certificado de teste e assina
.EXAMPLE
    .\Assinar-Scripts.ps1 -Verificar                       # só mostra a situação, não assina
#>
[CmdletBinding()]
param(
    [string]$Thumbprint,
    [string]$PfxPath,
    [switch]$CriarCertificadoTeste,
    [string]$NomeTeste = 'Mais Detect (teste)',
    [string]$Raiz,
    [string]$TimestampServer = 'http://timestamp.digicert.com',
    [switch]$Verificar
)
$ErrorActionPreference = 'Stop'

# $PSScriptRoot pode vir vazio no Windows PowerShell 5.1 dependendo de como o script é chamado
$Script = $PSCommandPath
if (-not $Script) { $Script = $MyInvocation.MyCommand.Path }
$Pasta = Split-Path -Parent $Script
if (-not $Raiz) { $Raiz = Split-Path -Parent (Split-Path -Parent $Pasta) }   # ...\assinatura -> mais-detect-protect -> raiz

$pastas = @()
foreach ($nome in 'mais-detect', 'mais-detect-protect') {
    $p = Join-Path $Raiz $nome
    if (Test-Path -LiteralPath $p) { $pastas += $p }
}
if ($pastas.Count -eq 0) { throw "Não achei as pastas mais-detect / mais-detect-protect em '$Raiz'. Use -Raiz." }

$arquivos = @()
foreach ($p in $pastas) {
    $arquivos += @(Get-ChildItem -LiteralPath $p -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' })
}

function Show-MDSituacao {
    foreach ($f in $arquivos) {
        $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
        $cor = 'Yellow'
        if ($sig.Status -eq 'Valid') { $cor = 'Green' } elseif ($sig.Status -in 'HashMismatch', 'NotTrusted', 'Incompatible') { $cor = 'Red' }
        $quem = ''
        if ($sig.SignerCertificate) { $quem = $sig.SignerCertificate.Subject }
        Write-Host ("{0,-14} {1}  {2}" -f $sig.Status, $f.FullName.Substring($Raiz.Length).TrimStart('\'), $quem) -ForegroundColor $cor
    }
}

if ($Verificar) { Show-MDSituacao; return }

# --- Escolher o certificado ----------------------------------------------------
$cert = $null
if ($CriarCertificadoTeste) {
    Write-Host "Criando certificado de TESTE '$NomeTeste' (válido por 3 anos)..." -ForegroundColor Yellow
    if (-not (Get-Command New-SelfSignedCertificate).Parameters.ContainsKey('KeyAlgorithm')) {
        throw 'O certificado de teste só pode ser criado no Windows 10, Server 2016 ou mais novo. Rode a assinatura lá: os scripts assinados valem em qualquer Windows.'
    }
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$NomeTeste" -CertStoreLocation Cert:\CurrentUser\My `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(3)
    $cer = Join-Path $Pasta 'MaisDetect-teste.cer'
    Export-Certificate -Cert $cert -FilePath $cer | Out-Null
    Write-Host "Parte pública exportada em: $cer" -ForegroundColor Yellow
    Write-Host 'Importe esse .cer em "Autoridades de Certificação Raiz Confiáveis" e "Editores Confiáveis" das máquinas de teste.' -ForegroundColor Yellow
} elseif ($PfxPath) {
    $senha = Read-Host "Senha do arquivo $PfxPath" -AsSecureString
    # Importa no repositório pessoal do usuário (Cert:\CurrentUser\My) para poder assinar com a chave privada.
    $cert = Import-PfxCertificate -FilePath $PfxPath -Password $senha -CertStoreLocation Cert:\CurrentUser\My |
        Where-Object { $_.HasPrivateKey } | Select-Object -First 1
    if (-not $cert) { throw 'O .pfx não tem certificado com chave privada.' }
} else {
    $candidatos = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert) + @(Get-ChildItem Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue)
    $candidatos = @($candidatos | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) })
    if ($Thumbprint) { $candidatos = @($candidatos | Where-Object { $_.Thumbprint -eq ($Thumbprint -replace '\s', '').ToUpper() }) }
    if ($candidatos.Count -eq 0) { throw 'Nenhum certificado de assinatura de código válido encontrado. Veja LEIAME-ASSINATURA.md, use -PfxPath ou -CriarCertificadoTeste.' }
    if ($candidatos.Count -gt 1) {
        Write-Host 'Há mais de um certificado; escolha com -Thumbprint:' -ForegroundColor Yellow
        foreach ($c in $candidatos) { Write-Host ("  {0}  {1}  (até {2:dd/MM/yyyy})" -f $c.Thumbprint, $c.Subject, $c.NotAfter) }
        return
    }
    $cert = $candidatos[0]
}
Write-Host "Assinando com: $($cert.Subject)  (até $($cert.NotAfter.ToString('dd/MM/yyyy')))" -ForegroundColor Cyan

# --- Assinar -------------------------------------------------------------------
$falhas = 0
foreach ($f in $arquivos) {
    $r = $null
    try {
        # O carimbo de tempo mantém a assinatura válida mesmo depois que o certificado vencer.
        $r = Set-AuthenticodeSignature -FilePath $f.FullName -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampServer -IncludeChain NotRoot
    } catch {
        Write-Host "  Sem carimbo de tempo em $($f.Name) ($($_.Exception.Message)); assinando sem carimbo." -ForegroundColor Yellow
        $r = Set-AuthenticodeSignature -FilePath $f.FullName -Certificate $cert -HashAlgorithm SHA256 -IncludeChain NotRoot
    }
    if ($r.Status -notin 'Valid', 'UnknownError') { $falhas++ }
}
Write-Host ''
Show-MDSituacao
Write-Host ''
if ($falhas -gt 0) { Write-Host "$falhas arquivo(s) com problema." -ForegroundColor Red }
else { Write-Host 'Pronto. "UnknownError" no certificado de teste é normal até você importar o .cer como confiável.' -ForegroundColor Green }
