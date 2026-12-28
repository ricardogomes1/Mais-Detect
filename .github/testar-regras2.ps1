param([string]$Caso = 'regras2')
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
try { Set-DisplayResolution -Width 1600 -Height 900 -Force } catch {}
$s = Join-Path $raiz 'saida'; $sv = Join-Path $s 'telas'; New-Item -ItemType Directory $sv -Force | Out-Null
function Nota($n, $b) { $t = ''; try { $t = & $b 2>&1 | Out-String -Width 400 } catch { $t = "ERRO: $_" }; [IO.File]::WriteAllText((Join-Path $s "$n.txt"), $t); Write-Host "== $n"; Write-Host $t }
$U = 'http://localhost:8787'
$script:Ses = ''
function Entra { $script:Ses = ''; try { $c = Invoke-WebRequest "$U/api/entrar" -Method Post -Body '{}' -ContentType 'application/json' -UserAgent 'MaisDetect-Janela' -Headers @{ 'X-MaisDetect' = '1'; 'X-MaisDetect-Senha' = 'teste' } -UseBasicParsing -TimeoutSec 30; $script:Ses = "$($c.Headers['X-MaisDetect-Sessao'])" } catch { } }
function Pede($r, $par) { foreach ($v in 1, 2) { if (-not $script:Ses) { Entra }; $h = @{ 'X-MaisDetect' = '1' }; if ($script:Ses) { $h['X-MaisDetect-Sessao'] = $script:Ses }; if ($par.Senha) { $h['X-MaisDetect-Senha'] = $par.Senha }
  $a = @{ Uri = "$U/$r"; Headers = $h; UseBasicParsing = $true; TimeoutSec = 300 }; if ($par.Corpo) { $a.Method = 'Post'; $a.ContentType = 'application/json'; $a.Body = [Text.Encoding]::UTF8.GetBytes($par.Corpo) }
  try { $c = Invoke-WebRequest @a; return ([Text.Encoding]::UTF8.GetString($c.RawContentStream.ToArray()) | ConvertFrom-Json) } catch { if ($v -eq 2 -or "$_ $($_.Exception.Message)" -notmatch '401|Trancado') { throw }; $script:Ses = '' } } }
function Le($r) { Pede $r @{} }
function Manda($r, $o, $senha) { Pede $r @{ Corpo = ($o | ConvertTo-Json -Depth 6 -Compress); Senha = $senha } }
function Mostra-Logs($q) { $r = Le "api/logs?Quantos=300$q"; if ($r.Erro) { "ERRO: $($r.Erro)" }; "total $($r.Total)"; foreach ($x in $r.Itens) { "$($x.Quando) | R$($x.Regra) | $($x.Tipo) | $($x.Gravidade) | $($x.Acao) | $($x.Origem) | $($x.Mensagem)" } }
# ---- Janela
Add-Type -AssemblyName System.Drawing, System.Windows.Forms, UIAutomationClient, UIAutomationTypes
Add-Type 'using System; using System.Runtime.InteropServices; public static class Mo { [DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y); [DllImport("user32.dll")] public static extern void mouse_event(int f,int x,int y,int d,int e); }'
$AE = [Windows.Automation.AutomationElement]; $TS = [Windows.Automation.TreeScope]
function Foto($n) { $b = [Windows.Forms.SystemInformation]::VirtualScreen; $i = New-Object Drawing.Bitmap $b.Width, $b.Height; $g = [Drawing.Graphics]::FromImage($i); $g.CopyFromScreen($b.X, $b.Y, 0, 0, $i.Size); $i.Save((Join-Path $sv "$n.png")); $g.Dispose(); $i.Dispose() }
function Janela([int]$seg = 5) { $fim = (Get-Date).AddSeconds($seg); $c = New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'Mais Detect'); do { foreach ($w in $AE::RootElement.FindAll($TS::Children, $c)) { if ($w.Current.FrameworkId -eq 'WPF') { return $w } }; Start-Sleep -Milliseconds 300 } while ((Get-Date) -lt $fim) }
# Procura por comeco do nome, na janela e nos dialogos dela; clica com o mouse de verdade
function Achar($nome, $pos = 0) { $w = Janela; if (-not $w) { return }; $l = @($w.FindAll($TS::Descendants, [Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.Name -like "$nome*" -and -not $_.Current.IsOffscreen -and $_.Current.BoundingRectangle.Width -gt 0 }); if ($l.Count -gt $pos) { $l[$pos] } }
function Clicar($nome, $pos = 0) { $e = Achar $nome $pos; if (-not $e) { return "NAO ACHEI: $nome" }; $r = $e.Current.BoundingRectangle; [void][Mo]::SetCursorPos([int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2)); Start-Sleep -Milliseconds 150; [Mo]::mouse_event(2, 0, 0, 0, 0); [Mo]::mouse_event(4, 0, 0, 0, 0); "clicou: $($e.Current.Name)" }
function Rolar($n) { [void][Mo]::SetCursorPos(900, 600); foreach ($i in 1..[Math]::Abs($n)) { [Mo]::mouse_event(0x800, 0, 0, 120 * [Math]::Sign($n), 0); Start-Sleep -Milliseconds 60 }; Start-Sleep 1 }


$d = 'C:\ProgramData\MaisDetect'
$Senha = 'function Test-SenhaDesinstalar([string]$Senha) {'
function Instalar($pasta, $entrada, $n) { $t0 = Get-Date; [IO.File]::WriteAllText('C:\md\in.txt', $entrada)
  $p = Start-Process cmd.exe -ArgumentList "/c call `"$pasta\mais-detect\Instalar-MaisDetect.cmd`" < C:\md\in.txt > `"$s\$n.txt`" 2>&1" -PassThru -WindowStyle Hidden; $null = $p.Handle; if ($p.WaitForExit(300000)) { "codigo $($p.ExitCode)" } else { 'NAO TERMINOU' }; "$([int]((Get-Date)-$t0).TotalSeconds) s"; (Invoke-WebRequest "$U/api/status" -UseBasicParsing).Headers['X-MaisDetect-Versao'] }
function Espera-Sentinela { foreach ($i in 1..60) { try { $p = (Le 'api/protecao').Status; if ($p.Sentinela.Rodando -and -not $p.PrecisaAtualizar) { break } } catch {}; Start-Sleep 3 }; $p.Sentinela | Format-List; "precisa atualizar: $($p.PrecisaAtualizar) rw $($p.Ransomware.Ativo) min $($p.Mineracao.Ativo)" }
function Regras-Log { $l = (Le 'api/logs?Quantos=300').Itens | Where-Object { $_.Regra -ge 43 -or $_.Regra -in 9, 19, 36, 37 }; foreach ($x in $l) { "$($x.Quando) | R$($x.Regra) | $($x.Tipo) | $($x.Gravidade) | $($x.Acao) | $($x.Usuario) | $($x.Mensagem) | alvo $($x.Alvo)" } }
Nota '00-preparo' {
  "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion)"
  foreach ($q in $raiz, "$raiz\velha") { $f = "$q\mais-detect\MaisDetect.ps1"; $x = [IO.File]::ReadAllText($f); $y = $x.Replace($Senha, $Senha + ' return ($Senha -eq ''teste'')'); "senha: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true))) }
  New-Item -ItemType Directory 'C:\Users\Public\md', 'C:\md' -Force | Out-Null
  Add-Type -OutputType ConsoleApplication -OutputAssembly 'C:\md\peca.exe' -TypeDefinition 'using System; using System.Diagnostics; using System.Threading; public static class P { public static void Main(string[] a) { if (a[0]=="abre") { var i=new ProcessStartInfo(a[1],string.Join(" ",a,2,a.Length-2)); i.UseShellExecute=false; Process.Start(i).WaitForExit(20000); } if (a[0]=="dorme") Thread.Sleep(int.Parse(a[1])*1000); } }'
  Copy-Item C:\md\peca.exe C:\md\winword.exe; Copy-Item C:\md\peca.exe C:\md\anydesk.exe
  # Item antigo e suspeito: ja existia antes, nao pode virar alerta
  New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name AntigoTeste -Value 'mshta.exe javascript:close()' -Force | Out-Null
  "Defender: $((Get-Service WinDefend -ErrorAction SilentlyContinue).Status)"
}
New-Item -ItemType Directory $d -Force | Out-Null; '{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8
Nota '01-instalar-024' { Instalar "$raiz\velha" "`r`n`r`n" 'instalar-024'
  $t0 = Get-Date; $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $true }
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; $r | ConvertTo-Json -Compress; Espera-Sentinela
  (Manda 'api/regras' @{ Estagios = @{ '7' = 'Observar' } } 'teste').Mensagem }
Nota '02-por-cima' { "Listas e mineracao desligadas; resposta S"; Instalar $raiz "S`r`n`r`n`r`n" 'instalar-025'; Get-Content "$s\instalar-025.txt" -Encoding Oem | Select-String 'desligad|Ligar|ligados'; Start-Sleep 10; Espera-Sentinela
  $p = [IO.File]::ReadAllText("$d\policy.json") | ConvertFrom-Json; "listas $($p.ListasAmeacas.Ativo) rw $($p.Ransomware.Ativo) min $($p.Mineracao.Ativo) livre $($p.Allowlist -join ',') regra7 $($p.Regras.Estagios.'7')"; "marca de refazer: $(Test-Path "$d\refazer-protecao.txt")" }
Start-Sleep 75
Nota '03-base' { Get-ChildItem "$d\registros" | Format-Table Name, Length -AutoSize; foreach ($b in 'inicio', 'wmi', 'remoto', 'exclusoes') { "== $b"; try { ([IO.File]::ReadAllText("$d\registros\base-$b.json") | ConvertFrom-Json).Itens } catch { "$_" } }; (Le 'api/regras').Regras | Where-Object { $_.Id -ge 43 } | Format-Table Id, Estagio, Nota, Titulo -AutoSize }
Nota '04-teste-inofensivo' { $r = Manda 'api/regras/testar' @{}; $t0 = Get-Date; while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 130) { Start-Sleep 3; $r = Le 'api/regras/testar' }; $r.Mensagem; $r.Itens | Format-Table Rotulo, Resultado, Segundos -AutoSize }
Nota '05-normal' { "Programas comuns: nenhum aviso de 43 em diante"; choco install 7zip.install notepadplusplus.install vlc -y --no-progress 2>&1 | Select-Object -Last 6
  schtasks /create /tn "TarefaNormal" /sc daily /st 03:00 /tr "C:\Windows\System32\cleanmgr.exe /sagerun:1" /f; New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name Normal -Value '"C:\Program Files\7-Zip\7zFM.exe"' -Force | Out-Null
  certutil -hashfile C:\md\peca.exe SHA256 | Out-Null; Start-Sleep 70; Regras-Log }
Nota '06-ativar' { (Manda 'api/regras' @{ Estagios = @{ '43' = 'Ativado'; '44' = 'Ativado'; '49' = 'Ativado' } }).Mensagem; Start-Sleep 40 }
Nota '07-ataques' {
  $RunK = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
  "43"; New-ItemProperty $RunK -Name Mau -Value 'powershell -w hidden -c "iwr http://127.0.0.1:9/a.ps1 -OutFile C:\md\a.ps1"' -Force | Out-Null
  $st = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"; New-Item -ItemType Directory $st -Force | Out-Null; 'WScript.Quit' | Set-Content "$env:TEMP\x.vbs"; 'WScript.Quit' | Set-Content "$st\mau.vbs"
  "44"; schtasks /create /tn "Pasta\TarefaMa" /sc daily /st 03:00 /tr "powershell -w hidden -c iwr http://127.0.0.1:9/a.ps1 -OutFile C:\md\b.ps1" /f
  "45"; $f = New-CimInstance -Namespace root/subscription -ClassName __EventFilter -Property @{ Name = 'mdf'; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'; Query = "SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Hour = 25" }
  $c = New-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Property @{ Name = 'mdc'; CommandLineTemplate = 'cmd.exe /c echo teste' }; New-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -Property @{ Filter = [Ref]$f; Consumer = [Ref]$c } | Out-Null
  "46"; $script:if = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'; New-Item $script:if -Force | Out-Null; New-ItemProperty $script:if -Name Debugger -Value 'cmd.exe' -Force | Out-Null
  $ut = 'C:\Windows\System32\utilman.exe'; $script:utAntes = (Get-Item $ut).Length; takeown /f $ut | Out-Null; icacls $ut /grant '*S-1-5-32-544:F' | Out-Null; Copy-Item C:\Windows\System32\cmd.exe $ut -Force; "utilman era $utAntes, agora $((Get-Item $ut).Length)"
  "47"; Start-Process C:\md\anydesk.exe 'dorme 5' -WindowStyle Hidden
  "48"; powershell -NoProfile -Command "Add-MpPreference -ExclusionPath C:\Users\Public"; try { (Get-MpPreference).ExclusionPath } catch { "$_" }
  "49"; 'TVqQAAMAAAAEAAAA' | Set-Content C:\md\x.b64; certutil -decode C:\md\x.b64 C:\md\x.out | Out-Null; Copy-Item C:\Windows\System32\mapi32.dll C:\Users\Public\md\x.dll; [IO.File]::AppendAllText('C:\Users\Public\md\x.dll', 'x'); $r = Start-Process rundll32.exe 'C:\Users\Public\md\x.dll,Nada' -PassThru; Start-Sleep 3
  "50"; $w = Start-Process C:\md\winword.exe 'abre cmd.exe /c ping -n 40 127.0.0.1' -PassThru -WindowStyle Hidden; Start-Sleep 5
  Get-Process cmd, winword, rundll32 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.Id) suspensas $(@($_.Threads | Where-Object { "$($_.WaitReason)" -eq 'Suspended' }).Count)/$($_.Threads.Count)" }
  Start-Sleep 80; Regras-Log
  "Mau no Run: $([bool](Get-ItemProperty $RunK -Name Mau -ErrorAction SilentlyContinue)) Antigo: $([bool](Get-ItemProperty $RunK -Name AntigoTeste -ErrorAction SilentlyContinue)) Normal: $([bool](Get-ItemProperty $RunK -Name Normal -ErrorAction SilentlyContinue)) vbs: $(Test-Path "$st\mau.vbs") tarefa: $([bool](Get-ScheduledTask -TaskName TarefaMa -ErrorAction SilentlyContinue)) Debugger: $([bool](Get-ItemProperty $if -Name Debugger -ErrorAction SilentlyContinue)) utilman $((Get-Item $ut).Length)" }
Import-Module "$env:ProgramFiles\MaisDetect\protect\MaisDetect.Protect.psd1" -Force
Nota '08-desfazer' { foreach ($a in @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'ItemInicializacao' })) { "$($a.Alvo): $($a.Motivo)"; Undo-MDAction -Id $a.Id -Confirm:$false }
  Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' | Format-List Mau; "tarefa: $([bool](Get-ScheduledTask -TaskName TarefaMa -ErrorAction SilentlyContinue))"; Start-Sleep 130; "depois de 2 min: Mau $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').Mau)"; "avisos 43/44/46: $(@((Le 'api/logs?Quantos=300').Itens | Where-Object { $_.Regra -in 43, 44, 46 }).Count)"
  Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name Mau; Remove-Item $script:if -Recurse -Force -ErrorAction SilentlyContinue }
Nota '09-log-parado' { "51 pelo comando"; net stop eventlog /y; Start-Sleep 12; "servico: $((Get-Service EventLog).Status)"; "51 sem comando"; (New-Object ServiceProcess.ServiceController EventLog).Stop(); Start-Sleep 150; "servico: $((Get-Service EventLog).Status)"
  "a escuta voltou?"; Start-Process C:\md\winword.exe 'abre cmd.exe /c ping -n 10 127.0.0.1' -WindowStyle Hidden; Start-Sleep 25; Regras-Log | Select-Object -First 12 }
Nota '10-aprendizado' { $f = "$d\registros\comportamento.json"; Start-Sleep 1; if (Test-Path $f) { $j = [IO.File]::ReadAllText($f) | ConvertFrom-Json; "inicio $($j.Inicio) dias $($j.Dias) programas $($j.Programas.Count) internet $(@($j.Programas | Where-Object Internet).Count) contas $($j.Contas.Count) envio $($j.Envio.Count) tamanho $((Get-Item $f).Length)"; $j.Programas | Select-Object -First 5 | Format-Table -AutoSize } else { 'SEM ARQUIVO' }
  Get-MDLearningStatus | Format-List; Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | ForEach-Object { "$($_.ProcessId) cpu $([int](($_.KernelModeTime + $_.UserModeTime) / 1e7)) s mem $([int]($_.WorkingSetSize / 1MB)) MB vida $([int]((Get-Date) - $_.CreationDate).TotalSeconds) s $($_.CommandLine)" } }
Nota '11-recomendacoes' { "Perfil simulado de 20 dias em pasta separada"; $env:MAISDETECT_HOME = 'C:\md\casa'; New-Item -ItemType Directory C:\md\casa\registros -Force | Out-Null; Copy-Item "$d\policy.json" C:\md\casa
  $o = @{ Versao = 1; Inicio = (Get-Date).AddDays(-20).ToString('yyyy-MM-dd'); Dias = @(0..14 | ForEach-Object { (Get-Date).AddDays(-$_).ToString('yyyy-MM-dd') }); Programas = @(); Contas = @(); Envio = @() }; [IO.File]::WriteAllText('C:\md\casa\registros\comportamento.json', ($o | ConvertTo-Json -Depth 5))
  Get-MDLearningStatus | Format-List Dias, Pronto, Sujo; $r = @(Update-MDRecommendation); $r | Format-Table Id, Tipo, Regra, Afrouxa, Titulo -AutoSize; $i = $r[0]; (Set-MDRecommendation -Id $i.Id -Acao Aplicar -Usuario teste).Estado; Get-MDRuleStage -Id $i.Regra -Policy (Import-MDPolicy); (Set-MDRecommendation -Id $i.Id -Acao Desfazer).Estado; Get-MDRuleStage -Id $i.Regra -Policy (Import-MDPolicy); Remove-Item env:MAISDETECT_HOME }
Nota '12-janela' { Get-Process msedge, chrome -ErrorAction SilentlyContinue | Stop-Process -Force; if (-not (Janela 3)) { Start-Process explorer.exe '"C:\Users\Public\Desktop\Mais Detect.lnk"' }; "janela: $([bool](Janela 60))"; Start-Sleep 6; Clicar 'Regras'; Start-Sleep 4; Rolar -90; Foto '01-regras-fim'; Clicar 'Correções'; Start-Sleep 4; Foto '02-correcoes'; Clicar 'Logs'; Start-Sleep 5; Foto '03-logs' }
Nota '14-logs-fim' { Mostra-Logs '' }
foreach ($f in Get-ChildItem $d -Recurse -Include *.log) { Copy-Item $f.FullName (Join-Path $s ("log-" + $f.Name + '.txt')) -ErrorAction SilentlyContinue }
exit 0
