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
New-Item -ItemType Directory C:\Dados -Force | Out-Null; $b9 = New-Object byte[] 2000000; (New-Object Random).NextBytes($b9); [IO.File]::WriteAllBytes('C:\Dados\base.mdf', $b9); [IO.File]::WriteAllBytes('C:\Dados\outra.mdf', $b9)
Nota '01-instalar' { Instalar $raiz "`r`n`r`n`r`n" 'instalar-nova'; $script:Ses = ''
  $t0 = Get-Date; $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $false }
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; $r | ConvertTo-Json -Compress; Espera-Sentinela; "versao $(Versao)" }
Import-Module $mod -Force
$t0Novas = Get-Date
Add-Type -OutputType ConsoleApplication -OutputAssembly C:\ProgramData\mexe.exe -TypeDefinition 'using System; using System.IO; using System.Threading; public static class Mexe { public static void Main() { FileStream f = new FileStream("C:\\Dados\\base.mdf", FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite); byte[] b = new byte[4096]; for (int i = 0; i < 120; i++) { f.Seek(i * 4096, SeekOrigin.Begin); f.Write(b, 0, b.Length); f.Flush(true); Thread.Sleep(1000); } } }'
Nota '02-demorados-90' { $script:T90 = Get-Date
  $txt = '$c = $null; $r = [Diagnostics.Stopwatch]::StartNew(); $u = -99; while ($true) { if ($r.Elapsed.TotalSeconds - $u -gt 15) { $u = $r.Elapsed.TotalSeconds; if ($c) { $c.Close() }; try { $c = New-Object Net.Sockets.TcpClient("github.com", 443) } catch { } }; foreach ($i in 1..50000) { } }'
  $e = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($txt)); $p = Start-Process powershell.exe "-NoProfile -WindowStyle Hidden -EncodedCommand $e" -PassThru; "escondido: $($p.Id)"
  New-Item -ItemType Directory 'C:\Program Files\Rotina' -Force | Out-Null; [IO.File]::WriteAllText('C:\Program Files\Rotina\rotina-cpu.ps1', $txt); $p = Start-Process powershell.exe '-NoProfile -File "C:\Program Files\Rotina\rotina-cpu.ps1"' -PassThru -WindowStyle Minimized; "rotina, so aviso: $($p.Id)" }
Nota '03-banco-83' { Manda 'api/regras' @{ Estagios = @{ '83' = 'Ativado' } } 'teste' | ConvertTo-Json -Compress; Start-Sleep 45; $t = Get-Date; Start-Process C:\ProgramData\mexe.exe -WindowStyle Hidden; Espera 83 $t 90; Pausado '*mexe.exe*'
  "== trocar o nome"; $t = Get-Date; Rename-Item C:\Dados\outra.mdf 'outra.mdf.a8k3'; Espera 83 $t 60; "== uso normal: copia do banco com o proprio Windows"; $t = Get-Date; cmd /c copy C:\Dados\base.mdf C:\Dados\copia.bak; Start-Sleep 20; Regra 83 $t }
Nota '04-espera-90' { Espera 90 $script:T90 1200; Start-Sleep 90; Regra 90 $script:T90; Pausado '*EncodedCommand*'; Pausado '*rotina-cpu*' }
Nota '05-avisos' { Mostra-Logs; Get-Content "$d\maisdetect.log" -Tail 80 -Encoding UTF8 }
exit 0
