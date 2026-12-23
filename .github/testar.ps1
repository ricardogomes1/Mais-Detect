param([string]$Caso = 'limpa')
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
try { Set-DisplayResolution -Width 1600 -Height 900 -Force } catch {}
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
Nota '03-responde' { 1..5 | ForEach-Object { $t0=Get-Date; $r = try { $w = Invoke-WebRequest 'http://localhost:8787/' -UseBasicParsing -TimeoutSec 20; "$($w.StatusCode) $($w.Headers['X-MaisDetect-Versao']) $($w.Content.Length)" } catch { "FALHOU $($_.Exception.Message)" }
  "$(Get-Date -Format HH:mm:ss) $([int]((Get-Date)-$t0).TotalMilliseconds) ms $r"; Start-Sleep 5 } }
Nota '04-processos' { Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'powershell|msedge|chrome|firefox|MaisDetect|iexplore' } | Select-Object ProcessId,ParentProcessId,SessionId,CreationDate,Name,CommandLine | Format-List }
Nota '05-tarefas' { Get-ScheduledTask | Where-Object { "$($_.TaskPath)$($_.TaskName)" -match 'Mais|Protecao' } | ForEach-Object { $_ | Format-List TaskPath,TaskName,State; $_ | Get-ScheduledTaskInfo | Format-List LastRunTime,LastTaskResult }; Get-Service MaisDetect* | Format-List Name,Status }
Nota '06-arquivos' { Get-ChildItem $d,'C:\Program Files\MaisDetect' -Recurse -Force | Where-Object { $_.FullName -notmatch '\\limpeza\\' } | Select-Object Length,LastWriteTime,FullName | Format-Table -AutoSize }
Nota '07-defender' { Get-MpThreat | Format-List ThreatName,Resources; Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,1118,1119,1121} -MaxEvents 30 | Format-List TimeCreated,Id,Message }
Nota '08-api' { foreach ($u in 'api/estado','api/status','api/protecao','api/correcoes','api/contas','api/alertas','api/limpeza','api/rede') { "== $u"; $t0 = Get-Date; try { $c = (Invoke-WebRequest "http://localhost:8787/$u" -UseBasicParsing -TimeoutSec 40).Content; "tamanho $($c.Length) em $([int]((Get-Date)-$t0).TotalMilliseconds) ms" } catch { "FALHOU $($_.Exception.Message)" } } }
# ---- Janela própria
$sv = Join-Path $s 'telas'; New-Item -ItemType Directory $sv -Force | Out-Null
Add-Type -AssemblyName System.Drawing, System.Windows.Forms, UIAutomationClient, UIAutomationTypes
$AE = [Windows.Automation.AutomationElement]; $TS = [Windows.Automation.TreeScope]
function Foto($n) { try { $b = [Windows.Forms.SystemInformation]::VirtualScreen; $i = New-Object Drawing.Bitmap $b.Width, $b.Height; $g = [Drawing.Graphics]::FromImage($i); $g.CopyFromScreen($b.X, $b.Y, 0, 0, $i.Size); $i.Save((Join-Path $sv "$n.png")); $g.Dispose(); $i.Dispose() } catch { "foto ${n}: $_" } }
function Achar($pai, $nome, $tipo) { $c = New-Object Windows.Automation.PropertyCondition($AE::NameProperty, $nome); $pai.FindFirst($TS::Descendants, $c) }
function Janela([int]$seg) { $fim = (Get-Date).AddSeconds($seg); $c = New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'Mais Detect')
  do { foreach ($w in $AE::RootElement.FindAll($TS::Children, $c)) { if ($w.Current.FrameworkId -eq 'WPF') { return $w } }; Start-Sleep -Milliseconds 300 } while ((Get-Date) -lt $fim) }
function Botao($pai, $inicio) { $c = New-Object Windows.Automation.PropertyCondition($AE::ControlTypeProperty, [Windows.Automation.ControlType]::Button)
  foreach ($b in $pai.FindAll($TS::Descendants, $c)) { if ($b.Current.Name -like "$inicio*") { return $b } } }
function Clicar($b) { if (-not $b) { return 'BOTAO NAO ACHADO' }; if (-not $b.Current.IsEnabled) { return "desligado: $($b.Current.Name)" }; $b.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); "clicou: $($b.Current.Name)" }
function Fechar-Janelas { Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*MaisDetect.Janela.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force } }
$lnk = 'C:\Users\Public\Desktop\Mais Detect.lnk'
Nota '10-janela-do-instalador' { $c0 = New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'Mais Detect'); foreach ($x in $AE::RootElement.FindAll($TS::Children, $c0)) { "$($x.Current.ClassName) | $($x.Current.FrameworkId) | $($x.Current.ControlType.ProgrammaticName)" }; "sessao $((Get-Process -Id $PID).SessionId) interativo $([Environment]::UserInteractive)"; $w = Janela 5; if ($w) { "ABERTA $($w.Current.BoundingRectangle)" } else { 'NAO ACHEI A JANELA' }; Foto '00-depois-de-instalar'
  Get-ChildItem 'C:\Users\Public\Desktop' | Select-Object Name, Length; $a = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk); $a.TargetPath; $a.Arguments; $a.IconLocation; Get-ChildItem 'C:\Program Files\MaisDetect\janela' | Select-Object Name, Length }
Nota '11a-abrir-10-vezes' { foreach ($i in 1..10) { Fechar-Janelas; Start-Sleep 2; $t0 = Get-Date; Start-Process explorer.exe "`"$lnk`""; $v = $null
  while (-not $v -and ((Get-Date) - $t0).TotalSeconds -lt 40) { Start-Sleep -Milliseconds 200; $v = Get-Process powershell -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -eq 'Mais Detect' } }
  $seg = ((Get-Date) - $t0).TotalSeconds; Start-Sleep 2; Foto "a$i"; "$i visivel: $([bool]$v) em $seg s" } }
Nota '11-atalho' { Fechar-Janelas; Start-Sleep 2; $t0 = Get-Date; Start-Process explorer.exe "`"$lnk`""; $w = Janela 60; "pelo atalho: $([bool]$w) em $(((Get-Date)-$t0).TotalSeconds) s"
  if (-not $w) { $t0 = Get-Date; Start-Process powershell.exe -ArgumentList '-NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\Program Files\MaisDetect\MaisDetect.Janela.ps1"'; $w = Janela 60; "direto: $([bool]$w) em $(((Get-Date)-$t0).TotalSeconds) s" } }
Nota '12-telas' { $w = Janela 5; Start-Sleep 5; $n = 0
  foreach ($a in 'Visão geral','Eventos','Análise da rede','Portas','Softwares','Atualizações','Inventário','Correções','Proteção','Bloqueio','Limpeza','Alertas','Sistema') { $n++; "$a -> $(Clicar (Achar $w $a))"; Start-Sleep 4; Foto ('{0:00}-tela' -f $n)
    if (Achar $w 'Não consegui mostrar esta tela') { "ERRO NA TELA $a" } } }
Nota '13-correcao' { $w = Janela 5; Clicar (Achar $w 'Correções'); Start-Sleep 5; $b = Botao $w 'Aplicar correções'; "$($b.Current.Name)"
  # o clique abre um diálogo e só volta quando ele fecha: outro processo clica
  $job = Start-Job { Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; Start-Sleep 6; $AE=[Windows.Automation.AutomationElement]; $c = New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'Sim, aplicar'); $x = $AE::RootElement.FindFirst('Descendants', $c); if ($x) { $x.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); 'confirmou' } else { 'sem dialogo' } }
  Clicar $b; Start-Sleep 4; Foto '20-dialogo'; $job | Wait-Job -Timeout 60 | Receive-Job; Start-Sleep 25; Foto '21-depois-de-aplicar' }
Nota '14-pdf' { $w = Janela 5; $pdf = Join-Path $s 'relatorio.pdf'; Clicar (Achar $w 'Visão geral'); Start-Sleep 2; Clicar (Botao $w 'Exportar PDF'); Start-Sleep 5; Foto '22-salvar-pdf'
  [Windows.Forms.SendKeys]::SendWait('^a'); [Windows.Forms.SendKeys]::SendWait(($pdf -replace '([+^%~(){}\[\]])', '{$1}')); [Windows.Forms.SendKeys]::SendWait('{ENTER}'); Start-Sleep 6; Foto '23-pdf-salvo'; if (Test-Path $pdf) { "PDF $((Get-Item $pdf).Length) bytes" } else { 'PDF NAO GRAVADO' } }
Nota '15-segunda-vez' { Start-Process explorer.exe "`"$lnk`""; Start-Sleep 12; "janelas abertas: $(@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*MaisDetect.Janela.ps1*' }).Count) (esperado 1)"; "navegadores: $(@(Get-Process msedge,chrome,firefox -ErrorAction SilentlyContinue).Count)" }
Nota '16-reserva-navegador' { Fechar-Janelas; $q = Join-Path $env:TEMP 'quebrada'; New-Item -ItemType Directory $q -Force | Out-Null; Copy-Item "$raiz\mais-detect\MaisDetect.Janela.ps1" $q; Copy-Item "$raiz\mais-detect\janela" $q -Recurse; Add-Content "$q\janela\Janela.cs" 'erro de proposito'
  Start-Process powershell.exe -ArgumentList "-NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$q\MaisDetect.Janela.ps1`""; Start-Sleep 20; "navegadores: $(@(Get-Process msedge,chrome,firefox -ErrorAction SilentlyContinue).Count) (esperado mais que 0)"; Foto '24-reserva' }
Nota '17-memoria' { Start-Process powershell.exe -ArgumentList "-NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$raiz\mais-detect\MaisDetect.Janela.ps1`""; $t0 = Get-Date; "compilando na memoria: $([bool](Janela 60)) em $(((Get-Date)-$t0).TotalSeconds) s" }
Nota '20-tarefa-demorada' {
  # Outra copia, em outra porta, com a consulta de contas presa por 75 s de proposito
  Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*MaisDetect.Janela.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
  $l = Join-Path $env:TEMP 'lenta'; New-Item -ItemType Directory $l -Force | Out-Null
  Copy-Item "$raiz\mais-detect" $l -Recurse; Copy-Item "$raiz\mais-detect-protect" $l -Recurse
  $a = "$l\mais-detect\MaisDetect.ps1"; $x = [IO.File]::ReadAllText($a)
  $y = $x -replace '(?m)^function Get-ContasJson[^\r\n]*\{', "`$0`r`n    Start-Sleep -Seconds 75"; "trocou: $($x -ne $y)"
  [IO.File]::WriteAllText($a, $y, (New-Object Text.UTF8Encoding($true)))
  $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$a`" -Servico -Porta 8791" -PassThru -WindowStyle Hidden
  $u = 'http://localhost:8791'; foreach ($i in 1..60) { try { $null = Invoke-WebRequest "$u/api/status" -UseBasicParsing -TimeoutSec 5; "subiu em $i"; break } catch { Start-Sleep 1 } }
  Start-Sleep 12
  $job = Start-Job { param($u) $t0 = Get-Date; $r = try { (Invoke-WebRequest "$u/api/contas" -UseBasicParsing -TimeoutSec 200).Content.Length } catch { "$_" }; "contas: $r em $([int]((Get-Date)-$t0).TotalSeconds) s" } -ArgumentList $u
  Start-Process powershell.exe -ArgumentList "-NoProfile -Sta -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$l\mais-detect\MaisDetect.Janela.ps1`" -Url $u/"
  $max = 0; $falhas = 0; $t1 = Get-Date
  while (((Get-Date) - $t1).TotalSeconds -lt 70) { foreach ($q in 'api/status', 'api/estado', '') { $t0 = Get-Date; try { $c = (Invoke-WebRequest "$u/$q" -UseBasicParsing -TimeoutSec 10).Content } catch { $falhas++; "FALHOU $q $_" }
      $ms = ((Get-Date) - $t0).TotalMilliseconds; if ($ms -gt $max) { $max = $ms }; if ($q -eq 'api/status') { $st = $c } }; Start-Sleep 4 }
  "pior resposta: $([int]$max) ms, falhas: $falhas"; ($st -replace '"Recursos".*', ''); Foto '25-ocupado'
  $job | Wait-Job -Timeout 60 | Receive-Job; Stop-Process -Id $p.Id -Force }
Nota '18-log-da-janela' { Get-Content "$env:LOCALAPPDATA\MaisDetect\janela.log" -Encoding UTF8 }
Nota '19-defender-no-fim' { Get-MpThreat | Format-List ThreatName,Resources }
Copy-Item "$d\mineracao.json" $s -ErrorAction SilentlyContinue
Get-ChildItem ([Environment]::GetFolderPath('Desktop')) -Filter 'MaisDetect-erro.txt' | Copy-Item -Destination $s
foreach ($f in Get-ChildItem $d -Filter *.log) { Copy-Item $f.FullName (Join-Path $s ("log-" + $f.Name + '.txt')) }
exit 0
