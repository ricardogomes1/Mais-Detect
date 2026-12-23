# Defender e rede
function Reparar-Windows {
    Diz 'Reparando arquivos do Windows (DISM e SFC). Pode levar 30 minutos.'
    & dism.exe /Online /Cleanup-Image /RestoreHealth | Out-Null; if ($LASTEXITCODE) { Avisa "O DISM terminou com codigo $LASTEXITCODE." }
    & sfc.exe /scannow | Out-Null; if ($LASTEXITCODE) { Avisa 'O SFC encontrou arquivos que nao conseguiu reparar. Veja C:\Windows\Logs\CBS\CBS.log.' } else { Diz 'Arquivos do Windows conferidos.' 'Green' }
}

function Executar-Defender {
    if ($Defender -eq 'Nao') { return }
    $m = @(Get-ChildItem "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | ForEach-Object FullName) + "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
    $m = @($m | Where-Object { Test-Path -LiteralPath $_ })[0]
    if (-not $m) { Avisa 'Defender nao encontrado. Rode o antivirus da empresa.'; return }
    Diz 'Atualizando assinaturas do Defender'; & $m -SignatureUpdate | Out-Null
    if ($LASTEXITCODE) { Avisa 'As assinaturas do Defender nao foram atualizadas.' }
    if ($Defender -ne 'Offline') {
        Diz "Varredura do Defender ($Defender). A completa pode levar horas."
        & $m -Scan -ScanType $(if ($Defender -eq 'Rapido') { 1 } else { 2 }) | Out-Null
        if ($LASTEXITCODE -eq 0) { Diz 'Defender terminou: nada pendente.' 'Green' } else { Avisa 'O Defender achou algo que nao conseguiu tratar, ou teve erro. Abra a Seguranca do Windows.' }
    }
}
$script:ArqRede = "$env:ProgramData\LimpaMaquina-rede.json"
function Isolar-Rede {
    $n = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object Name); if (-not $n.Count) { return }
    [IO.File]::WriteAllText($script:ArqRede, (ConvertTo-Json -Compress @($n)))
    foreach ($x in $n) { Disable-NetAdapter -Name $x -Confirm:$false }
    Diz "Rede desligada: $($n -join ', '). Para religar: .\LimpaMaquina.ps1 -LiberarRede" 'Yellow'
}
function Liberar-Rede { if (Test-Path $script:ArqRede) { foreach ($x in @([IO.File]::ReadAllText($script:ArqRede) | ConvertFrom-Json)) { Enable-NetAdapter -Name $x -Confirm:$false }; Remove-Item $script:ArqRede; Diz 'Rede religada.' 'Green' } else { Diz 'Nenhum isolamento de rede registrado.' } }

