param([string]$Caso = 'iis')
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
Nota '01-versao-antiga' { Instalar "$raiz\velha" "`r`n`r`n" 'instalar-velha'
  $t0 = Get-Date; $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $false }
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; $r | ConvertTo-Json -Compress; Espera-Sentinela; "== dados"; icacls $d }
$tNova = Get-Date
Nota '02-por-cima' { Instalar $raiz "S`r`n`r`n`r`n" 'instalar-nova'; Get-Content "$s\instalar-nova.txt" -Encoding Oem | Select-Object -Last 40; $script:Ses = ''; Espera-Sentinela; "versao $(Versao) em $([int]((Get-Date) - $tNova).TotalSeconds) s"; (Test-ModuleManifest $mod).Version.ToString(); Get-CimInstance Win32_Process | Where-Object { "$($_.CommandLine)" -like "*MaisDetect.Janela.ps1*" } | ForEach-Object { "janela: $($_.Name) desde $($_.CreationDate)" }; Get-ChildItem "$env:ProgramFiles\MaisDetect\programa"; Get-Content "$env:LOCALAPPDATA\MaisDetect\janela.log" -Tail 20 -ErrorAction SilentlyContinue }
Import-Module $mod -Force
Nota '03-pasta-de-dados' { icacls $d; Get-ChildItem $d | Format-Table Mode, Name, Length
  $c = New-Object Management.Automation.PSCredential('comum', (ConvertTo-SecureString $Pw -AsPlainText -Force)); New-Item -ItemType Directory C:\Users\Public\r -Force | Out-Null; icacls C:\Users\Public\r /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
  [IO.File]::WriteAllText('C:\Users\Public\r\ve.cmd', "whoami`r`ndir `"$d`"`r`ntype `"$d\config.json`"`r`ndir `"$d\registros`"`r`necho x > `"$d\novo.txt`"`r`necho x > `"$env:ProgramFiles\MaisDetect\novo.txt`"`r`ndir `"$env:ProgramFiles\MaisDetect\protect`"`r`n")
  $p = Start-Process cmd.exe '/c C:\Users\Public\r\ve.cmd > C:\Users\Public\r\ve.txt 2>&1' -Credential $c -WorkingDirectory C:\Users\Public\r -PassThru; $null = $p.WaitForExit(30000); "== conta comum"; Get-Content C:\Users\Public\r\ve.txt -Encoding Oem }
Nota '04-senha' {
  $reg = @{ Acao = 'teste' }
  function Tenta($senha, $rota = 'api/entrar', $corpo = '{}') { $h = @{ 'X-MaisDetect' = '1' }; if ($script:Ses) { $h['X-MaisDetect-Sessao'] = $script:Ses }; if ($null -ne $senha) { $h['X-MaisDetect-Senha'] = [Uri]::EscapeDataString($senha) }
    try { $c = Invoke-WebRequest "$U/$rota" -Method Post -Headers $h -ContentType 'application/json' -Body $corpo -UseBasicParsing -TimeoutSec 60; "$([int]$c.StatusCode) $([Text.Encoding]::UTF8.GetString($c.RawContentStream.ToArray()))" } catch { "ERRO $($_.Exception.Message)" } }
  Entra; "sessao: $($script:Ses.Length)"
  "sem senha: $(Tenta $null)"; "errada: $(Tenta 'errada')"; "certa: $(Tenta 'teste')"; "certa com espaco: $(Tenta 'teste ')"; "certa com caractere escondido: $(Tenta ([string][char]22 + 'teste'))"; "maiuscula: $(Tenta 'TESTE')"
  "== abrir sem senha (opcao desligada)"; Tenta 'teste' 'api/senhaabrir' '{"Ligada":false}'; $g = $script:Ses; $script:Ses = ''
  "ler sem senha: $(try { (Invoke-WebRequest "$U/api/regras" -UseBasicParsing).StatusCode } catch { $_.Exception.Message })"; "mudar regra sem senha: $(Tenta $null 'api/regras' '{"Regras":{"71":"Desligado"}}')"; "corrigir sem senha: $(Tenta $null 'api/corrigir' '{"Reforcos":["SMB1"]}')"
  "ligar de novo: $(Tenta 'teste' 'api/senhaabrir' '{"Ligada":true}')"; $script:Ses = ''; Entra
  "== cinco erradas"; 1..6 | ForEach-Object { "$_ $(Tenta "e$_")" }; "certa travada: $(Tenta 'teste')"; Start-Sleep 65; "certa depois: $(Tenta 'teste')"
  "== outra conta errando de proposito"; $c = New-Object Management.Automation.PSCredential('comum', (ConvertTo-SecureString $Pw -AsPlainText -Force))
  [IO.File]::WriteAllText('C:\Users\Public\r\erra.ps1', "1..7 | ForEach-Object { try { `"`$_ `" + (Invoke-WebRequest '$U/api/entrar' -Method Post -Headers @{ 'X-MaisDetect' = '1'; 'X-MaisDetect-Senha' = `"z`$_`" } -Body '{}' -UseBasicParsing).Content } catch { `"`$_`" } } | Set-Content C:\Users\Public\r\erra.txt")
  $p = Start-Process powershell.exe '-NoProfile -ExecutionPolicy Bypass -File C:\Users\Public\r\erra.ps1' -Credential $c -WorkingDirectory C:\Users\Public\r -PassThru; $null = $p.WaitForExit(60000); Get-Content C:\Users\Public\r\erra.txt; $t0 = Get-Date; "administrador continua entrando: $(Tenta 'teste' 'api/entrar') em $([int]((Get-Date) - $t0).TotalMilliseconds) ms"; Start-Sleep 5; Mostra-Logs '&Texto=senhas' }
Nota '04b-janela' { $script:Ses = ''; if (-not (Janela 5)) { Start-Process "$env:PUBLIC\Desktop\Mais Detect.lnk" }; $w = Janela 60; "janela: $([bool]$w)"; Start-Sleep 5; Foto 'j1-senha'; Digitar 'teste'; Start-Sleep 1; Clicar 'Mostrar a senha'; Start-Sleep 1; Foto 'j2-mostrar'; [Windows.Forms.SendKeys]::SendWait('{ENTER}'); Start-Sleep 12; Foto 'j3-aberta'; Get-Content "$env:LOCALAPPDATA\MaisDetect\janela.log" -Tail 20 -ErrorAction SilentlyContinue }
Nota '05-regra-74' { Get-Content "$d\registros\base-travadas.json" -ErrorAction SilentlyContinue; icacls $pool; Regra 74 $tNova; $t = Get-Date
  No-Site 'p74' ((Copia 'C:\md\dorme.exe' "$pool\normal.exe") + (Abre "$pool\normal.exe" '')); Pausado '*\normal.exe*'; "== instalador em C:\Windows\Temp como administrador continua rodando"; Copy-Item C:\md\terceiro.exe C:\Windows\Temp\instala-teste.exe; try { $p = Start-Process C:\Windows\Temp\instala-teste.exe -PassThru -WindowStyle Hidden; Start-Sleep 2; "rodou: $(-not $p.HasExited)"; $p.Kill() } catch { "NAO rodou: $_" }; Remove-Item C:\Windows\Temp\instala-teste.exe -Force -ErrorAction SilentlyContinue
  Espera 72 $t 100; Tem "$pool\normal.exe" }
Nota '06-regra-70' { $t = Get-Date; [IO.File]::WriteAllText('C:\md\laco.cmd', "@echo off`r`n:a`r`nping -n 5 127.0.0.1 >nul`r`ngoto a`r`n")
  No-Site 'p70a' ((Copia 'C:\md\laco.cmd' 'C:\Windows\Temp\rotina1.cmd') + (Abre 'cmd.exe' '/c C:\Windows\Temp\rotina1.cmd')); No-Site 'p70b' ((Copia 'C:\md\terceiro.exe' 'C:\Users\Public\r\visor.exe') + (Abre 'C:\Users\Public\r\visor.exe' ''))
  Espera 70 $t 60; Start-Sleep 10; Regra 70 $t; Pausado '*rotina1.cmd*'; Pausado '*visor.exe*'; "== uso normal do site: programa do Windows e compilacao"; No-Site 'p70c' (Abre 'cmd.exe' '/c ver'); Regra 70 $t }
Nota '07-regra-73' { $t = Get-Date; $p = Start-Process C:\md\dorme.exe ('-pass ' + ('0123456789abcdef' * 2)) -PassThru -WindowStyle Hidden; Espera 73 $t 60; Pausado '*-pass 0123*' }
Nota '08-regra-72' { $t = Get-Date
  [IO.File]::WriteAllText('C:\md\kit.cmd', "@echo off`r`n:a`r`n`"$pool\wa2b4e.exe`"`r`nping -n 20 127.0.0.1 >nul`r`ngoto a`r`n")
  Copy-Item C:\Windows\System32\where.exe C:\md\assinado.exe
  No-Site 'p72' ((Copia 'C:\md\kit.cmd' "$pool\wa2b4e.cmd") + (Copia 'C:\md\falso.exe' "$pool\wa2b4e.exe") + "System.IO.File.WriteAllText(@`"$pool\wa2b4e.hb`", `"1`"); System.IO.File.WriteAllText(@`"$pool\relatorio.txt`", `"relatorio do sistema`"); System.IO.File.WriteAllText(@`"$pool\venda.pdf`", `"%PDF`");" + (Copia 'C:\md\assinado.exe' "$pool\assinado.exe") + (Copia 'C:\md\terceiro.exe' 'C:\Users\Public\ajuda.exe'))
  [IO.File]::WriteAllText('C:\Users\Public\rotina-da-equipe.ps1', "'backup da equipe'")
  schtasks /create /tn AtualizaTeste /tr "cmd /c $pool\wa2b4e.cmd" /sc hourly /ru SYSTEM /f; New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name AtualizaTeste -Value "cmd /c $pool\wa2b4e.cmd" -Force | Out-Null
  schtasks /create /tn RotinaBoa /tr 'cmd /c echo oi' /sc daily /ru SYSTEM /f
  Espera 72 $t 130; Start-Sleep 5; Get-ChildItem $pool -Force | Format-Table Name, Length; "tarefa: $((Get-ScheduledTask AtualizaTeste).State) ; boa: $((Get-ScheduledTask RotinaBoa).State)"; "Run: $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').AtualizaTeste)" }
Nota '09-regra-79' { Espera 79 $t0Geral 130; Regra 79 $t0Geral; Tem 'C:\Users\Public\ajuda.exe'; Tem 'C:\Users\Public\rotina-da-equipe.ps1'; Get-ChildItem $site | Format-Table Name }
Nota '10-regra-78' { $t = Get-Date; [IO.File]::WriteAllText('C:\md\repoe.ps1', "while (`$true) { if (-not (Test-Path '$pool\wa2b4e.exe')) { Copy-Item C:\md\falso.exe '$pool\wa2b4e.exe' }; Start-Sleep 7 }")
  $p = Start-Process powershell.exe '-NoProfile -ExecutionPolicy Bypass -File C:\md\repoe.ps1' -PassThru -WindowStyle Hidden; Espera 78 $t 200; Start-Sleep 70; Regra (72, 78) $t; Pausado '*repoe.ps1*'; Tem "$pool\wa2b4e.exe" }
Nota '10b-regra-78-sorteado' { $t = Get-Date; [IO.File]::WriteAllText('C:\md\sorteia.cmd', "@echo off`r`n:a`r`ncopy /y C:\md\falso.exe $pool\x%random%.exe >nul`r`nping -n 20 127.0.0.1 >nul`r`ngoto a`r`n"); [IO.File]::WriteAllText('C:\md\confere.cmd', "@echo off`r`n:a`r`ndir $pool\wa2b4e.exe >nul 2>&1`r`nping -n 5 127.0.0.1 >nul`r`ngoto a`r`n")
  $p = Start-Process cmd.exe '/c C:\md\sorteia.cmd' -PassThru -WindowStyle Hidden; $q = Start-Process cmd.exe '/c C:\md\confere.cmd' -PassThru -WindowStyle Hidden; Start-Sleep 200; Regra (72, 78) $t; Pausado '*sorteia.cmd*'; 'so confere, tem que continuar:'; Pausado '*confere.cmd*'; Get-ChildItem $pool -Force | Format-Table Name, Length }
Nota '11-regra-71' { $t = Get-Date; $q = 'Request'; [IO.File]::WriteAllText("$site\menu.aspx", '<%@ Page Language="Jscript"%><%ev' + "al($q" + '.Item["x"],"unsafe");%>'); [IO.File]::WriteAllText("$site\lista.aspx", '<%@ Page Language="C#" %><asp:Repeater runat="server"><ItemTemplate><%# Eval("Nome") %></ItemTemplate></asp:Repeater>')
  [IO.File]::WriteAllText("$site\uploads\foto.php", '<?php @ev' + 'al($_PO' + "ST['a']); ?>")
  # 80: a frase vem do proprio arquivo de assinaturas (familia Akira), num arquivo de texto sem nenhum programa
  $y = [IO.File]::ReadAllText("$raiz\mais-detect\limpeza\dados\yara\arquivos.yar"); $f = [regex]::Match($y, 'rule Multi_Ransomware_Akira_21842eb3[\s\S]*?\$a1 = "([^"]+)"').Groups[1].Value; "frase: $($f.Length)"
  [IO.File]::WriteAllText("$site\dado.dat", ('.' * 2000) + $f + ('.' * 2000)); [IO.File]::WriteAllText("$site\comum.dat", 'x' * 4000)
  Espera 71 $t 400; Tem "$site\menu.aspx"; Tem "$site\lista.aspx"; Tem "$site\uploads\foto.php" }
Nota '12-regra-77' { $t = Get-Date; $l = 'MSSQLTESTE', 'OracleServiceTESTE', 'VeeamTESTE', 'BackupTESTE', 'SentinelTESTE', 'SQLBrowserTESTE'; [IO.File]::WriteAllText('C:\md\para.cmd', "@echo off`r`n" + (($l | ForEach-Object { "net stop $_" }) -join "`r`n") + "`r`n:a`r`nping -n 5 127.0.0.1 >nul`r`ngoto a`r`n")
  $p = Start-Process cmd.exe '/c C:\md\para.cmd' -PassThru -WindowStyle Hidden; Espera 77 $t 60; Pausado '*para.cmd*' }
Nota '13-regra-80' { Espera 80 $t0Geral 420; Tem "$site\dado.dat"; Tem "$site\comum.dat"; Get-ChildItem "$d\registros\familias*" | Format-Table Name, Length }
Nota '14-regras-75-76' { Regra (75, 76) $tNova; Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' | Format-List LimitBlankPasswordUse, EveryoneIncludesAnonymous, RestrictAnonymous* }
Nota '15-desfazer' { $a = Acoes; $a | Format-Table Id, Tipo, Alvo, Motivo -AutoSize
  foreach ($q in @($a | Where-Object { $_.Tipo -eq 'Quarentena' -and $_.Alvo -like '*menu.aspx' }) + @($a | Where-Object { $_.Tipo -eq 'ProcessoSuspenso' -and $_.Alvo -like 'visor*' }) + @($a | Where-Object { $_.Tipo -eq 'Reforco' -and $_.Alvo -eq 'SenhaVaziaSoLocal' })) { "$($q.Tipo) $($q.Alvo): $((Manda 'api/desfazer' @{ Id = $q.Id } 'teste') | ConvertTo-Json -Compress)" }
  Tem "$site\menu.aspx"; Pausado '*visor.exe*'; (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').LimitBlankPasswordUse; Start-Sleep 100; "depois de 100 s:"; Tem "$site\menu.aspx"; Pausado '*visor.exe*' }
Nota '16-gasto' { Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'MaisDetect' -and $_.ProcessId -ne $PID } | ForEach-Object { "$($_.Name) $($_.ProcessId) cpu $([Math]::Round(($_.KernelModeTime + $_.UserModeTime) / 1e7, 1)) s em $([int]((Get-Date) - $_.CreationDate).TotalSeconds) s, mem $([int]($_.WorkingSetSize / 1MB)) MB | $("$($_.CommandLine)".Substring(0, [Math]::Min(160, "$($_.CommandLine)".Length)))" }
  "== todos os avisos desde a atualizacao"; Mostra-Logs; "== logs"; Get-ChildItem $d -Recurse -Filter *.log | ForEach-Object { "--- $($_.FullName)"; Get-Content $_.FullName -Tail 80 -Encoding UTF8 } }
Nota '17-desinstalar' { $q = { param($sen, $n) $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"& '$env:ProgramFiles\MaisDetect\MaisDetect.ps1' -Desinstalar -SemNavegador -SenhaPronta (ConvertTo-SecureString '$sen' -AsPlainText -Force)`"" -RedirectStandardOutput "$s\$n.txt" -PassThru; "$n terminou: $($p.WaitForExit(240000)) codigo $($p.ExitCode)"; Get-Content "$s\$n.txt" | Select-Object -Last 15 }
  & $q 'errada' 'desinstalar-errada'; "continua: $(Versao)"; & $q 'teste ' 'desinstalar-certa'; Start-Sleep 60
  "motor: $(try { Versao } catch { 'nao responde (certo)' })"; Tem "$env:ProgramFiles\MaisDetect"; Get-ScheduledTask | Where-Object { $_.TaskName -match 'Mais ?Detect|Protecao' } | Format-Table TaskName, State; Get-Service MaisDetect* | Format-Table; "== permissao devolvida"; icacls $pool; Get-NetFirewallRule -Group 'Mais*' -ErrorAction SilentlyContinue | Format-Table DisplayName }
exit 0
