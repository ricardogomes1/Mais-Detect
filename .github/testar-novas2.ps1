param([string]$Caso = 'novas2')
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
Nota '00-preparo2' {
  # O Defender do servidor de teste vem desligado; as pastas ficam na excecao, para ele nao mexer nas imitacoes
  try { Set-MpPreference -DisableRealtimeMonitoring $false; Start-Sleep 10; Get-MpComputerStatus | Format-List AMRunningMode, RealTimeProtectionEnabled; "excecoes: $((Get-MpPreference).ExclusionPath -join ', ')" } catch { "defender: $_" }
  foreach ($i in 1..20) { New-Item -ItemType Directory "C:\Dados\p$i", "C:\Dados\lento$i" -Force | Out-Null; [IO.File]::WriteAllText("C:\Dados\lento$i\a.txt", ("linha comum do documento $i com texto normal`r`n" * 1200)); foreach ($k in 1..3) { [IO.File]::WriteAllText("C:\Dados\p$i\t$k.txt", ("texto comum de teste, sempre igual $k`r`n" * 40000)) } }
  Add-Type -OutputType ConsoleApplication -OutputAssembly C:\md\regrava.exe -TypeDefinition 'using System; using System.IO; using System.Threading; public static class Regrava { public static void Main() { DateTime f = DateTime.Now.AddMinutes(8); while (DateTime.Now < f) { foreach (string a in Directory.GetFiles("C:\\Dados", "t*.txt", SearchOption.AllDirectories)) { try { byte[] b = File.ReadAllBytes(a); File.WriteAllBytes(a, b); } catch { } Thread.Sleep(250); } } } }'
  # O texto da familia so existe na memoria: no arquivo ele esta embaralhado
  $y = [IO.File]::ReadAllText("$raiz\mais-detect\limpeza\dados\yara\memoria.yar"); $fr = [regex]::Match($y, 'rule Multi_Ransomware_Akira_21842eb3[\s\S]*?\$a1 = "([^"]+)"').Groups[1].Value; $by = (@([Text.Encoding]::ASCII.GetBytes($fr) | ForEach-Object { $_ -bxor 90 })) -join ','
  Add-Type -OutputType ConsoleApplication -OutputAssembly C:\md\guarda.exe -TypeDefinition "public static class Guarda { static byte[] m; public static void Main() { byte[] e = new byte[] { $by }; m = new byte[e.Length]; for (int i = 0; i < e.Length; i++) m[i] = (byte)(e[i] ^ 90); System.Threading.Thread.Sleep(3000000); System.GC.KeepAlive(m); } }"
  Compila 'C:\md\vacina.exe' 'vacina'; sc.exe create MdColetor binPath= C:\md\dorme.exe start= demand; sc.exe create MdPCSIS binPath= C:\md\dorme.exe start= demand; Get-ChildItem C:\md | Format-Table Name, Length }
Nota '01-instalar' { Instalar $raiz "`r`n`r`n`r`n" 'instalar-nova'; $script:Ses = ''
  $t0 = Get-Date; $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $false }
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; $r | ConvertTo-Json -Compress; Espera-Sentinela; "versao $(Versao)" }
Import-Module $mod -Force
$t0Novas = Get-Date
# ---- Segunda leva: 84 a 89, 92 a 94, 101 a 107, 114 a 117
function Dentro($b) { & (Get-Module MaisDetect.Protect) $b }
function Reinicia-Sentinela([scriptblock]$NoMeio) {
  $l = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'Sentinel' -and $_.ProcessId -ne $PID -and $_.CommandLine -match 'MaisDetect' }); foreach ($p in $l) { "encerra $($p.Name) $($p.ProcessId)"; Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
  & $NoMeio; Get-ScheduledTask | Where-Object { $_.TaskName -match 'entinela' } | ForEach-Object { "liga $($_.TaskName)"; $_ | Start-ScheduledTask }; Espera-Sentinela }
Nota '02-estagios' { "defender: $((Get-MpComputerStatus).AMRunningMode) tempo real $((Get-MpComputerStatus).RealTimeProtectionEnabled)"
  $e = @{}; foreach ($i in @(84..89) + @(92..94) + @(101..107)) { $e["$i"] = 'Ativado' }; Manda 'api/regras' @{ Estagios = $e } 'teste' | ConvertTo-Json -Compress
  Start-Sleep 90; (Le 'api/regras').Regras | Where-Object { $_.Id -ge 84 } | ForEach-Object { "$($_.Id) $($_.Estagio) $($_.Titulo) | $($_.Nota)" }
  Get-ChildItem "$d\registros" | Format-Table Name, Length; "== alarme falso ao instalar"; Regra @(84..117) $t0Novas }
Nota '03-defender-117' { $p = Get-MpPreference; for ($i = 0; $i -lt @($p.AttackSurfaceReductionRules_Ids).Count; $i++) { "$($p.AttackSurfaceReductionRules_Ids[$i]) = $($p.AttackSurfaceReductionRules_Actions[$i])" }; Get-Content "$d\registros\defender-extra.json" -ErrorAction SilentlyContinue }
Nota '04-regrava-84' { $t = Get-Date; Start-Process C:\md\regrava.exe -WindowStyle Hidden; Espera 84 $t 240; Pausado '*regrava.exe*'; "== copia grande nao conta"; Regra (2, 84) $t }
Nota '05-antivirus-86' { $t = Get-Date; $av = @(Get-ChildItem 'C:\ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe', 'C:\Program Files\Windows Defender\MsMpEng.exe' -ErrorAction SilentlyContinue)[0].FullName; "av $av"
  New-NetFirewallRule -Name TesteCorta -DisplayName 'Teste corta' -Direction Outbound -Action Block -Program $av | Format-List Name, Enabled
  $w = "$env:TEMP\w.xml"; netsh wfp show filters file="$w" verbose=off; "wfp $((Get-Item $w).Length)"; $x = [IO.File]::ReadAllText($w); $script:Wx = $x; $f = @(Dentro { Read-MDWfpBlock $args[0] } ); "sem texto: $($f.Count)"
  $m = Get-Module MaisDetect.Protect; $f = @(& $m { param($q) Read-MDWfpBlock $q } $x); $f | Format-Table; if ($f.Count) { try { "apagou $(& $m { param($q) Remove-MDWfpFilter $q } ([string[]]@($f | ForEach-Object { $_.Id })))" } catch { "apagar: $_" } }
  Espera 86 $t 120; Get-NetFirewallRule -Name TesteCorta | Format-List Name, Enabled }
Nota '06-pasta-windows-87' { $t = Get-Date; Copy-Item C:\md\terceiro.exe C:\Windows\Temp\ab12.exe; Copy-Item C:\md\outro.exe C:\Windows\ab13.exe; Espera 87 $t 240 }
Nota '07-atualizacao-92' { $t = Get-Date; foreach ($s in 'wuauserv', 'UsoSvc', 'BITS', 'DoSvc') { "$s antes $((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\$s).Start)"; reg add "HKLM\SYSTEM\CurrentControlSet\Services\$s" /v Start /t REG_DWORD /d 4 /f 2>&1 }
  Espera 92 $t 180; Start-Sleep 5; foreach ($s in 'wuauserv', 'UsoSvc', 'BITS', 'DoSvc') { "$s depois $((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\$s).Start)" } }
Nota '08-dll-103' { $t = Get-Date; New-Item -ItemType Directory C:\TesteLado -Force | Out-Null; $s = @(Get-ChildItem 'C:\Program Files\dotnet\dotnet.exe', 'C:\Program Files\Git\cmd\git.exe', 'C:\Program Files\nodejs\node.exe' -ErrorAction SilentlyContinue)[0].FullName; Copy-Item $s C:\TesteLado\bom.exe; (Get-AuthenticodeSignature C:\TesteLado\bom.exe).Status
  Copy-Item C:\md\dorme.exe C:\TesteLado\profapi.dll; try { $p = Start-Process C:\TesteLado\bom.exe '--version' -PassThru -WindowStyle Hidden; "abriu $($p.Id)" } catch { "abrir: $_" }; Espera 103 $t 60 }
Nota '09-powershell-104' { $t = Get-Date; $b = [Convert]::ToBase64String([IO.File]::ReadAllBytes('C:\md\dorme.exe')); [IO.File]::WriteAllText('C:\md\carrega.ps1', ("`$a = '$b'`r`n`$x = [System.Reflection.X1]::Load([Convert]::X2(`$a))`r`nStart-Sleep 900").Replace('X1', 'Assembly').Replace('X2', 'FromBase64String'))
  Start-Process powershell.exe '-NoProfile -ExecutionPolicy Bypass -File C:\md\carrega.ps1' -WindowStyle Hidden; Espera 104 $t 90; Pausado '*carrega.ps1*'
  "eventos 4104: "; Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $t } -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LevelDisplayName) $($_.ProcessId) $($_.Message.Substring(0, [Math]::Min(160, $_.Message.Length)))" } }
Nota '10-remoto-105' { $t = Get-Date; $c = "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' Shadow 2 # termsrv; Start-Sleep 20"; $c = "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' Shadow 2; Start-Sleep 20"
  Start-Process powershell.exe "-NoProfile -WindowStyle Hidden -Command `"$c`""; Espera 105 $t 150; "Shadow: $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').Shadow)" }
Nota '11-conta-106' { $t = Get-Date; net user novoadm $Pw /add; net localgroup Administrators novoadm /add; Espera 106 $t 60
  "== pelo site"; & "$env:windir\System32\inetsrv\appcmd.exe" list apppool DefaultAppPool /text:processModel.identityType; net user novoadm /delete }
Nota '12-prepara-reinicio' { $t = Get-Date
  # 102: codigo no registro usado por item de inicio; 85: documentos embaralhados aos poucos; 88 e 107: memoria ja com 20 dias
  New-Item 'HKLM:\SOFTWARE\TesteMD' -Force | Out-Null; New-ItemProperty 'HKLM:\SOFTWARE\TesteMD' -Name v -Value ('TVqQAA' + ('A' * 6000)) -Force | Out-Null; New-Item 'HKLM:\SOFTWARE\TesteMD2' -Force | Out-Null; New-ItemProperty 'HKLM:\SOFTWARE\TesteMD2' -Name so -Value ('TVqQAA' + ('A' * 6000)) -Force | Out-Null
  Copy-Item C:\md\dorme.exe C:\md\leitor.exe; New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name TesteLeitor -Value 'C:\md\leitor.exe HKLM\SOFTWARE\TesteMD' -Force | Out-Null
  $r = New-Object Security.Cryptography.RNGCryptoServiceProvider; foreach ($i in 1..5) { $f = "C:\Dados\lento$i\a.txt"; $b = New-Object byte[] 40000; $r.GetBytes($b); [IO.File]::WriteAllBytes($f, $b); Start-Sleep 7 }
  Copy-Item C:\md\dorme.exe C:\md\7z.exe -Force; Start-Process C:\md\7z.exe 'a -pabc C:\md\primeiro.7z C:\Dados' -WindowStyle Hidden; Start-Sleep 75
  Reinicia-Sentinela { foreach ($n in 'compactado', 'programas-vistos') { $f = "$d\registros\base-$n.json"; if (Test-Path $f) { $x = [IO.File]::ReadAllText($f); $y = [regex]::Replace($x, '#inicio\|\d{4}-\d\d-\d\d', "#inicio|$((Get-Date).AddDays(-20).ToString('yyyy-MM-dd'))"); [IO.File]::WriteAllText($f, $y); "$n mudou: $($x -ne $y)" } else { "sem $n" } } }
  Start-Sleep 60; $t2 = Get-Date; Start-Process C:\md\7z.exe 'a -psegredo123 C:\md\saida.7z C:\Dados' -WindowStyle Hidden; Copy-Item C:\md\terceiro.exe C:\md\nuncavisto.exe; Start-Process C:\md\nuncavisto.exe -WindowStyle Hidden
  Espera (88, 107) $t2 60; Start-Sleep 120; Regra (85, 88, 102, 107) $t; Get-ItemProperty 'HKLM:\SOFTWARE\TesteMD' | Format-List v; "TesteMD2: $((Get-ItemProperty 'HKLM:\SOFTWARE\TesteMD2').so.Length)"; "senha vazou no aviso: $([bool]((Regra 88 $t) -match 'segredo123'))" }
Nota '13-memoria-114' { $t = Get-Date; while ((Get-Date).Minute -gt 50) { Start-Sleep 20 }; $h = (Get-Date).Hour; Manda 'api/regras' @{ HoraMemoria = $h } 'errada' | ConvertTo-Json -Compress; Manda 'api/regras' @{ HoraMemoria = 33 } 'teste' | ConvertTo-Json -Compress; Start-Process C:\md\guarda.exe -WindowStyle Hidden; Copy-Item C:\md\guarda.exe C:\md\guarda2.exe
  Manda 'api/regras' @{ HoraMemoria = $h } 'teste' | ConvertTo-Json -Compress; "hora: $((Le 'api/regras').HoraMemoria)"; Espera 114 $t 700; Start-Sleep 200; Pausado '*guarda.exe*'; "pausas da guarda: $(@(Acoes | Where-Object { $_.Alvo -like 'guarda*' }).Count)"; Le 'api/regras' | ForEach-Object { $_.Regras } | Where-Object { $_.Id -ge 114 } | ForEach-Object { "$($_.Id) $($_.Nota)" } }
Nota '14-vacina-115' { $t = Get-Date; Copy-Item C:\md\vacina.exe C:\Users\Public\Documents\vac.bin -Force; $i = Get-Item C:\md\vacina.exe
  $o = @{ Marca = 'teste'; Itens = @(@{ Sha = (Get-FileHash C:\md\vacina.exe).Hash.ToLower(); Tamanho = $i.Length; Nome = 'ruim.exe'; Maquina = 'SRV-OUTRO' }) } | ConvertTo-Json -Depth 4 -Compress; [IO.File]::WriteAllText("$d\registros\vacinas.json", $o)
  Start-Process C:\md\vacina.exe -WindowStyle Hidden; Espera 115 $t 60; Tem C:\md\vacina.exe; Copy-Item C:\md\dorme.exe C:\ProgramData\inocente.exe; "retirados: "; & (Get-Module MaisDetect.Protect) { Get-MDOwnVaccine } | Format-Table }
Nota '15-listas-116' { $t = Get-Date; $p = "$env:ProgramFiles\MaisDetect\limpeza"; "antes: $(Get-Content "$p\dados\atualizado-em.txt")"; Get-ChildItem "$p\dados" -Recurse -File | Format-Table Name, Length
  $r = Start-Process powershell.exe "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$p\Atualizar.ps1`" -Conferir" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$s\listas-saida.txt" -RedirectStandardError "$s\listas-erro.txt"; $null = $r.Handle; [void]$r.WaitForExit(900000); "codigo $($r.ExitCode) em $([int]((Get-Date) - $t).TotalSeconds) s"; Get-Content "$s\listas-saida.txt", "$s\listas-erro.txt"
  "depois: $(Get-Content "$p\dados\atualizado-em.txt")"; Get-ChildItem "$p\dados" -Recurse -File | Format-Table Name, Length; Start-Sleep 60; "== a propria atualizacao foi acusada?"; Regra @(1..117) $t }
Nota '16-servico-101' { $t = Get-Date; sc.exe config MdColetor binPath= C:\md\outro.exe; sc.exe config MdPCSIS binPath= C:\md\outro.exe; Espera 101 $t 420; foreach ($n in 'MdColetor', 'MdPCSIS') { "$n $((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\$n).ImagePath)" } }
Nota '17-janela' { $script:Ses = ''; if (-not (Janela 5)) { Start-Process "$env:PUBLIC\Desktop\Mais Detect.lnk" }; $w = Janela 60; "janela: $([bool]$w)"; Start-Sleep 5; Digitar 'teste'; Start-Sleep 1; Clicar 'Entrar'; Start-Sleep 8; Clicar 'Regras'; Start-Sleep 5; Foto 'regras-1'; Rolar -60; Foto 'regras-2'; Rolar -60; Foto 'regras-3'; Rolar 12; Foto 'regras-4' }
Nota '18-teste-inofensivo' { $r = Manda 'api/regras/testar' @{ x = 1 } 'teste'; $t = Get-Date; while ($r.Andamento -and ((Get-Date) - $t).TotalSeconds -lt 150) { Start-Sleep 4; $r = Le 'api/regras/testar' }; $r.Mensagem; $r.Itens | ForEach-Object { "$($_.Resultado) | $($_.Rotulo) | $($_.Detalhe)" } }
Nota '19-desfazer' { $a = Acoes; $a | Format-Table Id, Tipo, Alvo, Motivo -AutoSize
  foreach ($q in @($a | Where-Object { $_.Motivo -match 'Regra (86|101|102|105|115)|Vacina' })) { "desfaz $($q.Tipo) $($q.Alvo): $(Manda 'api/desfazer' @{ Id = $q.Id } 'teste' | ConvertTo-Json -Compress)" }
  Get-NetFirewallRule -Name TesteCorta | Format-List Enabled; "servico $((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\MdColetor).ImagePath)"; "registro $((Get-ItemProperty 'HKLM:\SOFTWARE\TesteMD').v.Length)"; "Shadow $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').Shadow)"; Tem C:\md\vacina.exe
  "== nao volta a tirar depois do Desfazer"; $t = Get-Date; Start-Process C:\md\vacina.exe -WindowStyle Hidden -ErrorAction SilentlyContinue; Start-Sleep 330; Tem C:\md\vacina.exe; "servico $((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\MdColetor).ImagePath)"; Regra (101, 102, 105, 115) $t }
Nota '20-gasto' { Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'MaisDetect' -and $_.ProcessId -ne $PID } | ForEach-Object { "$($_.Name) $($_.ProcessId) cpu $([Math]::Round(($_.KernelModeTime + $_.UserModeTime) / 1e7, 1)) s em $([int]((Get-Date) - $_.CreationDate).TotalSeconds) s, $([int]($_.WorkingSetSize / 1MB)) MB" }
  (Le 'api/regras').Regras | Where-Object { $_.Nota } | ForEach-Object { "$($_.Id) $($_.Nota)" }; "== todos os avisos"; Mostra-Logs; "== logs"; Get-ChildItem $d -Recurse -Filter *.log | ForEach-Object { "--- $($_.FullName)"; Get-Content $_.FullName -Tail 150 -Encoding UTF8 } }
Nota '21-desinstalar' {  $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"& '$env:ProgramFiles\MaisDetect\MaisDetect.ps1' -Desinstalar -SemNavegador -SenhaPronta (ConvertTo-SecureString 'teste' -AsPlainText -Force)`"" -RedirectStandardOutput "$s\desinstalar.txt" -PassThru; "terminou: $($p.WaitForExit(240000))"; Get-Content "$s\desinstalar.txt" | Select-Object -Last 10; Start-Sleep 30
  "nomes: $(@(Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'Mais Detect*' }).Count)"; Get-ChildItem 'C:\', 'D:\' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*maisdetect-nao*' } | Format-Table FullName; icacls "$site\uploads"; icacls C:\Users\Public\Documents; "sombras: $(@(Get-CimInstance Win32_ShadowCopy).Count)"; Get-ChildItem $d -ErrorAction SilentlyContinue | Format-Table Name }
Nota '22-restos' { "regras do Defender: $(@((Get-MpPreference).AttackSurfaceReductionRules_Ids | Where-Object { $_ }).Count)" }
exit 0
