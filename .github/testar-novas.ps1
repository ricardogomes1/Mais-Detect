param([string]$Caso = 'novas')
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
try { Set-DisplayResolution -Width 1600 -Height 900 -Force } catch {}
$s = Join-Path $raiz 'saida'; $sv = Join-Path $s 'telas'; New-Item -ItemType Directory $sv -Force | Out-Null
# Grava linha a linha: se um passo travar, da para ver onde
$ProgressPreference = 'SilentlyContinue'
function Nota($n, $b) { $f = Join-Path $s "$n.txt"; Write-Host "== $n"; [IO.File]::WriteAllText($f, ''); try { & $b 2>&1 | Out-String -Width 400 -Stream | ForEach-Object { [IO.File]::AppendAllText($f, "$_`r`n"); Write-Host $_ } } catch { [IO.File]::AppendAllText($f, "ERRO: $_"); Write-Host "ERRO: $_" } }
function Abrir-Direto($exe, $arg = '') { $i = New-Object Diagnostics.ProcessStartInfo $exe, $arg; $i.UseShellExecute = $false; $i.CreateNoWindow = $true; return [Diagnostics.Process]::Start($i) }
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

$mod = "$env:ProgramFiles\MaisDetect\protect\MaisDetect.Protect.psd1"
$Meu = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254*' })[0].IPAddress
$Pw = 'Md!' + [guid]::NewGuid().ToString('N').Substring(0, 9)
function Novas { foreach ($x in (Le 'api/logs?Quantos=500').Itens) { if ($x.Regra -ge 52) { "$($x.Quando) | R$($x.Regra) | $($x.Gravidade) | $($x.Acao) | $($x.Usuario) | $($x.Mensagem)" } } }
function Gasto { Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'MaisDetect*' } | ForEach-Object { "$($_.Name) $($_.ProcessId) cpu $([Math]::Round(($_.KernelModeTime + $_.UserModeTime) / 1e7, 1)) s em $([int]((Get-Date) - $_.CreationDate).TotalSeconds) s, mem $([int]($_.WorkingSetSize / 1MB)) MB" } }
function Digitar($t) { $w = Janela; $c = New-Object Windows.Automation.PropertyCondition($AE::IsPasswordProperty, $true); $e = $w.FindFirst($TS::Descendants, $c); if (-not $e) { return 'NAO ACHEI campo de senha' }; $e.SetFocus(); Start-Sleep -Milliseconds 300; [Windows.Forms.SendKeys]::SendWait($t); 'digitou' }

$site = 'C:\inetpub\wwwroot\app'; $pool = 'C:\Users\DefaultAppPool\AppData\Local\Temp'
function Compila($saida, $txt) { Add-Type -OutputType ConsoleApplication -OutputAssembly $saida -TypeDefinition "public static class P$([guid]::NewGuid().ToString('N')) { public static void Main() { System.Console.WriteLine(`"$txt`"); System.Threading.Thread.Sleep(900000); } }" }
# Pagina com um passo fixo do teste, escrito aqui: nada do que ela faz vem do pedido.
function No-Site($nome, $cs) { [IO.File]::WriteAllText("$site\$nome.aspx", "<%@ Page Language=`"C#`" %><script runat=`"server`">void Page_Load(object s, EventArgs e) { try { $cs Response.Write(`"feito `" + Environment.UserName); } catch (Exception x) { Response.Write(`"RECUSADO: `" + x.Message); } }</script>")
  try { $c = (Invoke-WebRequest "http://localhost/app/$nome.aspx" -UseBasicParsing -TimeoutSec 120).Content.Trim(); "site $nome -> $($c.Substring(0, [Math]::Min(300, $c.Length)))" } catch { "site $nome -> ERRO $($_.Exception.Message)" } }
function Abre($exe, $arg) { 'var i = new System.Diagnostics.ProcessStartInfo(@"' + $exe + '", @"' + $arg + '"); i.UseShellExecute = false; i.CreateNoWindow = true; System.Diagnostics.Process.Start(i);' }
function Copia($de, $para) { 'System.IO.File.Copy(@"' + $de + '", @"' + $para + '", true);' }
function Pausado($filtro) { $l = @(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and ("$($_.ExecutablePath) $($_.CommandLine)" -like $filtro) }); if (-not $l) { return "nenhum processo $filtro" }
  foreach ($p in $l) { $t = @((Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue).Threads); $n = @($t | Where-Object { $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' }).Count; "$($p.Name) $($p.ProcessId): $(if ($t.Count -and $n -eq $t.Count) { 'PAUSADO' } else { "rodando ($n de $($t.Count) paradas)" })" } }
function Regra($ids, [datetime]$desde) { foreach ($x in (Le 'api/logs?Quantos=500').Itens) { if ($x.Regra -in $ids -and [datetime]$x.Quando -ge $desde.AddSeconds(-2)) { "$($x.Quando) | R$($x.Regra) | $($x.Tipo) | $($x.Gravidade) | $($x.Acao) | $($x.Mensagem)" } } }
function Espera($ids, [datetime]$desde, [int]$seg) { $l = @(); $t = Get-Date; do { Start-Sleep 5; try { $l = @(Regra $ids $desde) } catch { $l = @("ERRO $_") } } while ($l.Count -eq 0 -and ((Get-Date) - $t).TotalSeconds -lt $seg); if ($l.Count) { "em $([int]((Get-Date) - $desde).TotalSeconds) s:"; $l } else { "NADA em $seg s" } }
function Tem($c) { "$(if (Test-Path -LiteralPath $c) { 'existe ' } else { 'NAO existe' }) $c" }
function Acoes { @((Le 'api/correcoes').Acoes) }
function Versao { (Invoke-WebRequest "$U/api/status" -UseBasicParsing).Headers['X-MaisDetect-Versao'] }

$t0Geral = Get-Date
Nota '00-preparo' {
  "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion) ip $Meu"
  try { Get-MpComputerStatus | Format-List AMRunningMode, RealTimeProtectionEnabled } catch { "defender: $_" }
  # So nesta maquina: a mesma conferencia de senha, com o resumo de uma senha de teste
  $sal = New-Object byte[] 16; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($sal)
  $k = New-Object Security.Cryptography.Rfc2898DeriveBytes 'teste', $sal, 200000; $h = [Convert]::ToBase64String($k.GetBytes(32)); $sal = [Convert]::ToBase64String($sal)
  foreach ($b in $raiz, "$raiz\velha") { foreach ($f in "$b\mais-detect\MaisDetect.ps1", "$b\mais-detect-protect\Desinstalar-Protect-Emergencia.ps1") {
    $x = [IO.File]::ReadAllText($f); $y = [regex]::Replace($x, "(?m)^(\s*\`$\w*(?:Salt|sal)\s*=\s*)'[A-Za-z0-9+/=]{20,30}'", "`${1}'$sal'"); $y = [regex]::Replace($y, "(?m)^(\s*\`$\w*(?:Hash|hash)\s*=\s*)'[A-Za-z0-9+/=]{40,50}'", "`${1}'$h'"); "$f trocado: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true))) } }
  New-Item -ItemType Directory 'C:\md', $d -Force | Out-Null
  Compila 'C:\md\dorme.exe' 'um'; Compila 'C:\md\outro.exe' 'dois'; Compila 'C:\md\terceiro.exe' 'tres'
  $m = [IO.File]::ReadAllBytes('C:\md\outro.exe') + [Text.Encoding]::ASCII.GetBytes((@('stra' + 'tum+tcp://', 'donate' + '-level', 'xm' + 'rig', 'random' + 'x', 'crypto' + 'night') -join ' ')); [IO.File]::WriteAllBytes('C:\md\falso.exe', $m)
  net user comum $Pw /add
  $r = Install-WindowsFeature Web-Server, Web-Asp-Net45, Web-Mgmt-Console; "IIS: $($r.Success) $($r.ExitCode)"
  New-Item -ItemType Directory $site, "$site\uploads" -Force | Out-Null
  & "$env:windir\System32\inetsrv\appcmd.exe" add app /site.name:"Default Web Site" /path:/app /physicalPath:$site
  & "$env:windir\System32\inetsrv\appcmd.exe" add apppool /name:PoolSistema /processModel.identityType:LocalSystem
  & "$env:windir\System32\inetsrv\appcmd.exe" list apppool DefaultAppPool /text:processModel.loadUserProfile
  & "$env:windir\System32\inetsrv\appcmd.exe" set apppool DefaultAppPool /processModel.loadUserProfile:true /processModel.setProfileEnvironment:true; Restart-Service W3SVC; Start-Sleep 3
  No-Site 'ola' 'Response.Write(System.IO.Path.GetTempPath() + " ");'; Start-Sleep 3; Tem $pool; Get-ChildItem C:\Users | ForEach-Object { $_.Name }; Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | ForEach-Object { "$($_.PSChildName) $($_.GetValue('ProfileImagePath'))" }
  # Fraquezas que a 75 e a 76 devem achar
  [IO.File]::WriteAllText("$site\uploads\enviado.ashx", '<%-- arquivo de teste --%>')
  Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' LimitBlankPasswordUse 0; Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' EveryoneIncludesAnonymous 1 }
'{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8
Nota '01-instalar' { Instalar $raiz "`r`n`r`n`r`n" 'instalar-nova'; $script:Ses = ''
  $t0 = Get-Date; $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $false }
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; $r | ConvertTo-Json -Compress; Espera-Sentinela; "versao $(Versao)" }
Import-Module $mod -Force
$t0Novas = Get-Date
# Os demorados comecam ja: 90 (10 minutos de CPU) e 98 (conferencia a cada 10 minutos)
Nota '02-demorados' {
  $txt = '$c = New-Object Net.Sockets.TcpClient("github.com", 443); $n = 0; while ($true) { $n++ ; if ($n % 200000000 -eq 0) { $n = 0 } }'
  $e = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($txt)); $p = Start-Process powershell.exe "-NoProfile -WindowStyle Hidden -EncodedCommand $e" -PassThru; "90: $($p.Id)"
  [IO.File]::WriteAllText('C:\md\rotina-cpu.ps1', $txt); $p = Start-Process powershell.exe '-NoProfile -File C:\md\rotina-cpu.ps1' -PassThru -WindowStyle Minimized; "90 (rotina, so aviso): $($p.Id)"
  schtasks /create /tn TesteInvisivel /tr "cmd /c echo oi" /sc daily /ru SYSTEM /f; schtasks /create /tn TesteNormal /tr "cmd /c echo oi" /sc daily /ru SYSTEM /f
  schtasks /create /tn ApagaSD /tr "reg delete \`"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\TesteInvisivel\`" /v SD /f" /sc once /st 23:59 /ru SYSTEM /f; schtasks /run /tn ApagaSD; Start-Sleep 8
  "SD: $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\TesteInvisivel').PSObject.Properties.Name -contains 'SD')"; schtasks /query /tn TesteInvisivel 2>&1; Get-ScheduledTask TesteInvisivel -ErrorAction SilentlyContinue | Format-Table TaskName, State; schtasks /delete /tn ApagaSD /f }
Nota '03-disfarces' { $t = Get-Date
  Copy-Item C:\md\dorme.exe 'C:\md\boleto.pdf.exe'; Copy-Item C:\md\outro.exe C:\ProgramData\svchost.exe; Copy-Item "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" C:\md\wf77.exe; Copy-Item C:\md\terceiro.exe C:\md\gmer.exe; Copy-Item C:\md\dorme.exe C:\md\visor-da-equipe.exe; Copy-Item C:\md\dorme.exe C:\md\foto.jpg
  foreach ($x in 'C:\md\boleto.pdf.exe', 'C:\ProgramData\svchost.exe', 'C:\md\gmer.exe', 'C:\md\visor-da-equipe.exe') { try { $p = Start-Process $x -PassThru -WindowStyle Hidden; "$x $($p.Id)" } catch { "$x ERRO $_" } }
  Start-Process C:\md\wf77.exe '-NoProfile -Command Start-Sleep 900' -WindowStyle Hidden
  $i = New-Object Diagnostics.ProcessStartInfo 'C:\md\foto.jpg'; $i.UseShellExecute = $false; $i.CreateNoWindow = $true; "foto.jpg $([Diagnostics.Process]::Start($i).Id)"
  Start-Sleep 25; Regra (82, 95, 96, 97, 100) $t; foreach ($n in 'boleto.pdf.exe', 'svchost.exe*ProgramData', 'gmer.exe', 'wf77.exe', 'foto.jpg', 'visor-da-equipe.exe') { Pausado "*$n*" }; Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq 'C:\ProgramData\svchost.exe' } | ForEach-Object { Pausado "*C:\ProgramData\svchost.exe*" } }
Nota '04-reconhecimento' { $t = Get-Date; foreach ($c in 'whoami /all', 'systeminfo', 'nltest /dclist:x', 'quser', 'net view') { cmd /c "$c >nul 2>&1" }; Espera 100 $t 40
  "== uso normal"; $t = Get-Date; ipconfig | Out-Null; whoami | Out-Null; Start-Sleep 10; Regra 100 $t }
Nota '05-lixeira-e-pastas' { $t = Get-Date; $lx = 'C:\$Recycle.Bin\S-1-5-21-1-2-3-500'; New-Item -ItemType Directory -Force $lx | Out-Null; Copy-Item C:\md\dorme.exe "$lx\R1.exe"; [void](Abrir-Direto "$lx\R1.exe"); Espera 111 $t 40; Pausado '*R1.exe*'
  "== notas"; (Le 'api/regras').Regras | Where-Object { $_.Id -ge 108 } | ForEach-Object { "$($_.Id) $($_.Estagio) $($_.Nota)" }
  "== permissoes"; Get-Content "$d\registros\base-travadas-mais.json" -ErrorAction SilentlyContinue; icacls "$site\uploads"; icacls C:\PerfLogs
  foreach ($p in "$site\uploads", 'C:\Users\Public\Documents') { Copy-Item C:\md\dorme.exe "$p\x1.exe"; try { $q = Abrir-Direto "$p\x1.exe"; "$p RODOU $($q.Id)" } catch { "$p barrado: $($_.Exception.Message)" } }
  "leitura: $((Get-Item "$site\uploads\x1.exe").Length) $([IO.File]::ReadAllBytes("$site\uploads\x1.exe").Length)"
  "== atalho da area de trabalho publica continua abrindo"; $w = New-Object -ComObject WScript.Shell; $l = $w.CreateShortcut("$env:PUBLIC\Desktop\Teste.lnk"); $l.TargetPath = 'C:\md\visor-da-equipe.exe'; $l.Arguments = 'peloatalho'; $l.Save(); try { [void](Abrir-Direto "$env:windir\System32\cmd.exe" "/c start `"`" `"$env:PUBLIC\Desktop\Teste.lnk`""); Start-Sleep 8; Pausado '*peloatalho*' } catch { "ERRO $_" } }
Nota '06-iscas' { Get-ChildItem 'C:\', 'D:\' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*maisdetect-nao*' } | Format-Table FullName, Attributes, Length
  $t = Get-Date; Remove-Item 'C:\!maisdetect-nao-apagar.docx' -Force; Espera 109 $t 90; Tem 'C:\!maisdetect-nao-apagar.docx'
  "== mudar em Observar"; Manda 'api/regras' @{ Estagios = @{ '109' = 'Observar' } } 'teste'; Start-Sleep 40; $t = Get-Date
  if (Test-Path D:\) { Rename-Item 'D:\zzz-maisdetect-nao-apagar.xlsx' 'Xk2f9aBz.lock'; Espera 109 $t 90 }; Start-Sleep 5; $t = Get-Date; [IO.File]::WriteAllText('C:\zzz-maisdetect-nao-apagar.xlsx.tmp', 'x'); $f = Get-Item 'C:\zzz-maisdetect-nao-apagar.xlsx' -Force; $f.Attributes = 'Normal'; [IO.File]::WriteAllText($f.FullName, 'mudou'); Start-Sleep 130; Regra 109 $t; Manda 'api/regras' @{ Estagios = @{ '109' = 'Ativado' } } 'teste' }
Nota '07-enderecos' { $t = Get-Date; @(Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'Mais Detect*' }).Count; Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue | Select-Object -First 2 | Format-List Namespace, NameServers
  foreach ($n in 'pool.nanopool.org', 'github.com') { $r = Get-Date; try { $x = [Net.Dns]::GetHostAddresses($n); "$n -> $($x[0])" } catch { "$n -> $($_.Exception.InnerException.Message)" }; "  $([int]((Get-Date) - $r).TotalSeconds) s" }
  Espera 112 $t 200; Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-DNS-Client'; StartTime = $t } -MaxEvents 3 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id) $($_.Message) | $(@($_.Properties | ForEach-Object { $_.Value }) -join ' ; ')" } }
Nota '08-sombras' { vssadmin list shadows; vssadmin list shadowstorage; Get-Content "$d\registros\sombras.json" -ErrorAction SilentlyContinue; Regra (26, 113) $t0Novas }
Nota '09-driver' { $t = Get-Date; [IO.File]::WriteAllText('C:\md\mau.sys', 'arquivo de texto do teste, nao e um driver'); $h = (Get-FileHash C:\md\mau.sys).Hash.ToLower(); Add-Content "$env:ProgramFiles\MaisDetect\limpeza\dados\drivers-maliciosos.txt" "`r`n$h"
  sc.exe create mdteste type= kernel start= demand binPath= C:\md\mau.sys; Espera 81 $t 90; "start: $((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\mdteste).Start)"; "== alarme falso nos drivers desta maquina?"; Regra 81 $t0Novas }
Nota '10-familia' { $t = Get-Date; $y = [IO.File]::ReadAllText("$raiz\mais-detect\limpeza\dados\yara\arquivos.yar"); $f = [regex]::Match($y, 'rule Multi_Ransomware_Akira_21842eb3[\s\S]*?\$a1 = "([^"]+)"').Groups[1].Value
  New-Item -ItemType Directory C:\ProgramData\TesteFam -Force | Out-Null; [IO.File]::WriteAllText('C:\ProgramData\TesteFam\novo.exe', ('.' * 2000) + $f + ('.' * 2000)); [IO.File]::WriteAllText('C:\ProgramData\TesteFam\bom.exe', ('.' * 5000)); "criado" }
Nota '11-reforcado' { $t = Get-Date; Manda 'api/regras' @{ Reforco = $true } 'errada'; Manda 'api/regras' @{ Reforco = $true } 'teste'; $g = Le 'api/regras'; $g.Reforco | ConvertTo-Json -Compress; ($g.Regras | Where-Object { $_.Id -eq 99 }) | Format-List Estagio, Nota
  $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'; New-Item $k -Force | Out-Null; New-ItemProperty $k -Name Debugger -Value 'C:\Windows\System32\cmd.exe' -Force | Out-Null
  $k9 = $k -replace 'sethc', 'mdalvo'; New-Item $k9 -Force | Out-Null; New-ItemProperty $k9 -Name Debugger -Value 'C:\md\dorme.exe' -Force | Out-Null; Espera 99 $t 400; "99 ficou: $((Get-ItemProperty $k9 -ErrorAction SilentlyContinue).Debugger)"; Get-ItemProperty $k -ErrorAction SilentlyContinue | Format-List Debugger; Regra (43, 46, 99) $t }
Nota '12-janela' { $script:Ses = ''; if (-not (Janela 5)) { Start-Process "$env:PUBLIC\Desktop\Mais Detect.lnk" }; $w = Janela 60; "janela: $([bool]$w)"; Start-Sleep 5; Digitar 'teste'; Start-Sleep 1; Clicar 'Entrar'; Start-Sleep 8; Clicar 'Regras'; Start-Sleep 6; Foto 'j1-regras'; Rolar -60; Foto 'j2-regras-meio'; Rolar -200; Foto 'j3-regras-fim'; Clicar 'Logs'; Start-Sleep 5; Foto 'j4-logs' }
Nota '13-teste-inofensivo' { $r = Manda 'api/regras/testar' @{ x = 1 } 'teste'; $t = Get-Date; while ($r.Andamento -and ((Get-Date) - $t).TotalSeconds -lt 150) { Start-Sleep 4; $r = Le 'api/regras/testar' }; $r.Mensagem; $r.Itens | ForEach-Object { "$($_.Resultado) | $($_.Rotulo) | $($_.Segundos) | $($_.Detalhe)" } }
Nota '14-some' { $t = Get-Date
  Add-Type -OutputType ConsoleApplication -OutputAssembly C:\md\tarefeiro.exe -TypeDefinition 'using System; using System.Threading; using System.Diagnostics; public static class Some { static volatile bool para; public static void Main() { for (int i = 0; i < 2; i++) new Thread(delegate() { while (true) { if (para) Thread.Sleep(200); } }).Start(); while (true) { para = Process.GetProcessesByName("Taskmgr").Length > 0; Thread.Sleep(500); } } }'
  Start-Process C:\md\tarefeiro.exe -WindowStyle Hidden; Start-Sleep 420
  foreach ($v in 1, 2) { "abre o gerenciador $v"; $p = Start-Process Taskmgr.exe -PassThru; Start-Sleep 20; Get-Process Taskmgr -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 150; Regra 91 $t }
  Espera 91 $t 60; Pausado '*tarefeiro*' }
Nota '14b-painel-cpu-cheia' { "cpu: $((Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average)"; foreach ($i in 1..6) { foreach ($r in 'api/status', 'api/logs?Quantos=500', 'api/regras') { $r0 = Get-Date; try { $null = Le $r; $x = 'ok' } catch { $x = "ERRO $_" }; "$r $([Math]::Round(((Get-Date) - $r0).TotalSeconds, 1)) s $x" } } }
Nota '15-demorados' { Regra (90, 98) $t0Novas; Pausado '*EncodedCommand*'; Pausado '*rotina-cpu*'; schtasks /query /tn TesteInvisivel /fo list; Get-ScheduledTask Teste* | Format-Table TaskName, State; Regra 110 $t0Novas; Tem 'C:\ProgramData\TesteFam\novo.exe'; Tem 'C:\ProgramData\TesteFam\bom.exe' }
Nota '16-desfazer' { $a = Acoes; $a | Format-Table Id, Tipo, Alvo, Motivo -AutoSize
  foreach ($q in @($a | Where-Object { $_.Tipo -eq 'ItemInicializacao' }) + @($a | Where-Object { $_.Alvo -like '*TesteFam*' })) { "desfaz $($q.Tipo) $($q.Alvo): $(Manda 'api/desfazer' @{ Id = $q.Id } 'teste' | ConvertTo-Json -Compress)" }
  Get-ScheduledTask Teste* | Format-Table TaskName, State; "start: $((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\mdteste).Start)"; Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' -ErrorAction SilentlyContinue | Format-List Debugger; Tem 'C:\ProgramData\TesteFam\novo.exe' }
Nota '17-gasto' { Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'MaisDetect' -and $_.ProcessId -ne $PID } | ForEach-Object { "$($_.Name) $($_.ProcessId) cpu $([Math]::Round(($_.KernelModeTime + $_.UserModeTime) / 1e7, 1)) s em $([int]((Get-Date) - $_.CreationDate).TotalSeconds) s mem $([int]($_.WorkingSetSize / 1MB)) MB" }
  Get-Content "$d\registros\sinais.json" -ErrorAction SilentlyContinue; "== todos os avisos"; Mostra-Logs; "== logs"; Get-ChildItem $d -Recurse -Filter *.log | ForEach-Object { "--- $($_.FullName)"; Get-Content $_.FullName -Tail 120 -Encoding UTF8 } }
Nota '18-desinstalar' { $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"& '$env:ProgramFiles\MaisDetect\MaisDetect.ps1' -Desinstalar -SemNavegador -SenhaPronta (ConvertTo-SecureString 'teste' -AsPlainText -Force)`"" -RedirectStandardOutput "$s\desinstalar.txt" -PassThru; "terminou: $($p.WaitForExit(240000))"; Get-Content "$s\desinstalar.txt" | Select-Object -Last 10; Start-Sleep 30
  "nomes: $(@(Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'Mais Detect*' }).Count)"; Get-ChildItem 'C:\', 'D:\' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*maisdetect-nao*' } | Format-Table FullName; icacls "$site\uploads"; icacls C:\Users\Public\Documents; "sombras: $(@(Get-CimInstance Win32_ShadowCopy).Count)"; Get-ChildItem $d -ErrorAction SilentlyContinue | Format-Table Name }
exit 0
