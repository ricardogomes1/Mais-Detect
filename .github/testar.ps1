param([string]$Caso = 'limpa')
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
$s = Join-Path $raiz 'saida'; New-Item -ItemType Directory $s -Force | Out-Null
function Nota($n, $b) { $t = ''; try { $t = & $b 2>&1 | Out-String -Width 300 } catch { $t = "ERRO: $_" }; [IO.File]::WriteAllText((Join-Path $s "$n.txt"), $t); Write-Host "== $n"; Write-Host $t }
try { Set-MpPreference -DisableRealtimeMonitoring $false -DisableScriptScanning $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false; foreach ($e in (Get-MpPreference).ExclusionPath) { Remove-MpPreference -ExclusionPath $e } } catch {}
Nota '00-ambiente' { $PSVersionTable; Get-MpComputerStatus | Format-List AntivirusEnabled,RealTimeProtectionEnabled,AMRunningMode,AntivirusSignatureVersion }
Nota '01-parse' { foreach ($f in Get-ChildItem $raiz -Recurse -Include *.ps1,*.psm1,*.psd1) { $t=$null;$er=$null; [void][Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$t,[ref]$er); if ($er) { "$($f.FullName): $($er[0].Message) linha $($er[0].Extent.StartLineNumber)" } } ; 'fim' }
$d = 'C:\ProgramData\MaisDetect'; New-Item -ItemType Directory $d -Force | Out-Null
'{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8
function Instalar($pasta, $saida) { $t0 = Get-Date
  $p = Start-Process cmd.exe -ArgumentList "/c call `"$pasta\mais-detect\Instalar-MaisDetect.cmd`" < NUL > `"$s\$saida`" 2>&1" -PassThru -WindowStyle Hidden
  $null = $p.Handle
  if (-not $p.WaitForExit(420000)) { 'NAO TERMINOU em 7 min' } else { "terminou codigo $($p.ExitCode)" }
  "tempo $([int]((Get-Date)-$t0).TotalSeconds) s" }
Nota '01b-varredura-defender' { & "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File $raiz -DisableRemediation }
if ($Caso -eq 'cima') { Nota '02a-instalar-velha' { Instalar "$raiz\velha" 'instalar-velha-saida.txt' }; Start-Sleep 75 }
Nota '02-instalar' { Instalar $raiz 'instalar-saida.txt' }
Nota '02b-aberturas' { (Invoke-WebRequest 'http://localhost:8787/api/status' -UseBasicParsing -TimeoutSec 20).Headers['X-MaisDetect-Aberturas'] }
Nota '03-responde' { 1..25 | ForEach-Object { $t0=Get-Date; $r = try { $w = Invoke-WebRequest 'http://localhost:8787/' -UseBasicParsing -TimeoutSec 20; "$($w.StatusCode) $($w.Headers['X-MaisDetect-Versao']) $($w.Content.Length)" } catch { "FALHOU $($_.Exception.Message)" }
  "$(Get-Date -Format HH:mm:ss) $([int]((Get-Date)-$t0).TotalMilliseconds) ms $r"; Start-Sleep 5 } }
Nota '04-processos' { Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'powershell|msedge|chrome|firefox|MaisDetect|iexplore' } | Select-Object ProcessId,ParentProcessId,SessionId,CreationDate,Name,CommandLine | Format-List }
Nota '05-tarefas' { Get-ScheduledTask | Where-Object { "$($_.TaskPath)$($_.TaskName)" -match 'Mais|Protecao' } | ForEach-Object { $_ | Format-List TaskPath,TaskName,State; $_ | Get-ScheduledTaskInfo | Format-List LastRunTime,LastTaskResult }; Get-Service MaisDetect* | Format-List Name,Status }
Nota '06-arquivos' { Get-ChildItem $d,'C:\Program Files\MaisDetect' -Recurse -Force | Where-Object { $_.FullName -notmatch '\\limpeza\\' } | Select-Object Length,LastWriteTime,FullName | Format-Table -AutoSize }
Nota '07-defender' { Get-MpThreat | Format-List ThreatName,Resources; Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,1118,1119,1121} -MaxEvents 30 | Format-List TimeCreated,Id,Message }
Nota '08-api' { foreach ($u in 'api/estado','api/status','api/protecao') { "== $u"; try { $c = (Invoke-WebRequest "http://localhost:8787/$u" -UseBasicParsing -TimeoutSec 40).Content; "tamanho $($c.Length)" } catch { "FALHOU $($_.Exception.Message)" } } }
Nota '09-minerador-falso' { $u = 'http://localhost:8787/api/protecao/testeminerador'
  (Invoke-WebRequest $u -Method Post -Body '{}' -ContentType 'application/json' -Headers @{ 'X-MaisDetect' = '1' } -UseBasicParsing -TimeoutSec 60).Content
  $r = ''; 1..45 | ForEach-Object { Start-Sleep 5; if ($r -notmatch '"Andamento":false') { $r = (Invoke-WebRequest $u -UseBasicParsing -TimeoutSec 60).Content } }; $r }
Copy-Item "$d\mineracao.json" $s -ErrorAction SilentlyContinue
Get-ChildItem ([Environment]::GetFolderPath('Desktop')) -Filter 'MaisDetect-erro.txt' | Copy-Item -Destination $s
foreach ($f in Get-ChildItem $d -Filter *.log) { Copy-Item $f.FullName (Join-Path $s ("log-" + $f.Name + '.txt')) }
exit 0
