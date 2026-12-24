param([string]$Caso = 'regras')
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
try { Set-DisplayResolution -Width 1600 -Height 900 -Force } catch {}
$s = Join-Path $raiz 'saida'; $sv = Join-Path $s 'telas'; New-Item -ItemType Directory $sv -Force | Out-Null
function Nota($n, $b) { $t = ''; try { $t = & $b 2>&1 | Out-String -Width 400 } catch { $t = "ERRO: $_" }; [IO.File]::WriteAllText((Join-Path $s "$n.txt"), $t); Write-Host "== $n"; Write-Host $t }
$U = 'http://localhost:8787'
function Le($r) { $c = Invoke-WebRequest "$U/$r" -UseBasicParsing -TimeoutSec 90; [Text.Encoding]::UTF8.GetString($c.RawContentStream.ToArray()) | ConvertFrom-Json }
function Manda($r, $o, $senha) { $h = @{ 'X-MaisDetect' = '1' }; if ($senha) { $h['X-MaisDetect-Senha'] = $senha }
  $c = Invoke-WebRequest "$U/$r" -Method Post -Headers $h -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Depth 6 -Compress))) -UseBasicParsing -TimeoutSec 300; [Text.Encoding]::UTF8.GetString($c.RawContentStream.ToArray()) | ConvertFrom-Json }
function Mostra-Logs($q) { $r = Le "api/logs?Quantos=300$q"; if ($r.Erro) { "ERRO: $($r.Erro)" }; "total $($r.Total)"; foreach ($x in $r.Itens) { "$($x.Quando) | R$($x.Regra) | $($x.Tipo) | $($x.Gravidade) | $($x.Acao) | $($x.Origem) | $($x.Mensagem)" } }
Nota '00-preparo' {
  "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion)"
  foreach ($f in Get-ChildItem $raiz -Recurse -Include *.ps1,*.psm1,*.psd1) { $t = $null; $er = $null; [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$t, [ref]$er); if ($er) { "$($f.FullName): $($er[0].Message) linha $($er[0].Extent.StartLineNumber)" } }
  # So nesta maquina de teste: senha 'teste' e IP da propria maquina contando como de outra
  $f = "$raiz\mais-detect\MaisDetect.ps1"; $x = [IO.File]::ReadAllText($f); $y = $x.Replace('function Test-SenhaDesinstalar([string]$Senha) {', 'function Test-SenhaDesinstalar([string]$Senha) { return ($Senha -eq ''teste'')'); "senha: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true)))
  $f = "$raiz\mais-detect-protect\MaisDetect.Protect.psm1"; $x = [IO.File]::ReadAllText($f); $y = $x.Replace('$locais = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.IPAddress })', '$locais = @()').Replace('$s.Locais += ', '$null = ').Replace('{ $grupo = ''programa'' }', '{ $grupo = ''fora'' }'); "locais: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true)))
  net accounts /lockoutthreshold:0; net user testemd 'Xk9!teste-md' /add
  1..3 | ForEach-Object { netsh interface ipv4 add address name=1 addr=10.99.0.$_ mask=255.255.255.255 }
  New-Item -ItemType Directory "$env:ProgramData\filezilla-server\Logs" -Force | Out-Null; [IO.File]::WriteAllText("$env:ProgramData\filezilla-server\Logs\fz.log", "inicio`r`n")
}
$d = 'C:\ProgramData\MaisDetect'; New-Item -ItemType Directory $d -Force | Out-Null; '{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8
Nota '01-instalar' { $t0 = Get-Date; $p = Start-Process cmd.exe -ArgumentList "/c call `"$raiz\mais-detect\Instalar-MaisDetect.cmd`" < NUL > `"$s\instalar-saida.txt`" 2>&1" -PassThru -WindowStyle Hidden; $null = $p.Handle; if ($p.WaitForExit(300000)) { "codigo $($p.ExitCode)" } else { 'NAO TERMINOU' }; "$([int]((Get-Date)-$t0).TotalSeconds) s"; (Invoke-WebRequest "$U/api/status" -UseBasicParsing).Headers['X-MaisDetect-Versao'] }
Nota '02-protecao' { $t0 = Get-Date; $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $false }; $r | ConvertTo-Json -Compress
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; $r | ConvertTo-Json -Compress; "$([int]((Get-Date)-$t0).TotalSeconds) s"
  foreach ($i in 1..40) { $p = Le 'api/protecao'; if ($p.Sentinela.Rodando) { break }; Start-Sleep 3 }; $p.Sentinela | Format-List }
Nota '03-regras' { $r = Le 'api/regras'; "disponivel $($r.Disponivel) instalada $($r.Instalada)"; $r.Regras | Format-Table Id, Estagio, Padrao, Titulo -AutoSize; $r.Essenciais | Format-Table -AutoSize }
Start-Sleep 20
Nota '04-teste-inofensivo' { $r = Manda 'api/regras/testar' @{}; $t0 = Get-Date; while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 130) { Start-Sleep 3; $r = Le 'api/regras/testar' }; $r.Mensagem; $r.Itens | Format-List Rotulo, Resultado, Segundos, Detalhe }
Nota '05-ataques' {
  Add-Type @"
using System; using System.Runtime.InteropServices;
public static class Lg { [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LogonUser(string u,string d,string p,int t,int v,out IntPtr h);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h); public static bool Um(string u,string p){ IntPtr h; if(LogonUser(u,".",p,3,0,out h)){CloseHandle(h);return true;} return false; } }
"@
  "R20 programa local"; foreach ($i in 1..14) { [void][Lg]::Um('testemd', 'errada') }
  "R11"; netsh interface portproxy add v4tov4 listenaddress=127.0.0.1 listenport=45999 connectaddress=127.0.0.1 connectport=80; Start-Sleep 3; netsh interface portproxy delete v4tov4 listenaddress=127.0.0.1 listenport=45999
  "R10"; sc.exe create MdTesteSvc binPath= 'C:\Windows\System32\cmd.exe /c echo teste' start= demand; Start-Sleep 2; sc.exe delete MdTesteSvc
  "R28/29"; net user testeadm 'Xk9!teste-md' /add; $g = (Get-LocalGroup -SID S-1-5-32-544).Name; net localgroup $g testeadm /add
  "R18"; netsh advfirewall set publicprofile state off
  "R15"; & reg.exe save HKLM\SAM "$env:TEMP\sam.teste" /y; Remove-Item "$env:TEMP\sam.teste" -ErrorAction SilentlyContinue
  "R19"; auditpol /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:disable
  "FTP"; foreach ($i in 1..12) { [IO.File]::AppendAllText("$env:ProgramData\filezilla-server\Logs\fz.log", "2026-12-24T10:00:0$($i % 10).100Z << [FTP Session $i 203.0.113.9] 530 Login incorrect.`r`n"); Start-Sleep -Milliseconds 400 }
  "SMB contas que existem ou nao, de 10.99.0.2"; foreach ($i in 1..6) { net use '\\10.99.0.2\IPC$' errada "/user:$env:COMPUTERNAME\fulano$i" 2>&1 | Select-Object -First 1; net use '\\10.99.0.2\IPC$' /delete /y 2>&1 | Out-Null }
  "R20: conexao na porta do RDP seguida de senha errada sem IP, 12 vezes"; foreach ($i in 1..12) { $c = New-Object Net.Sockets.TcpClient; try { $c.Connect('10.99.0.3', 3389); $pk = [byte[]](3,0,0,19,14,224,0,0,0,0,0,1,0,8,0,3,0,0,0); $c.GetStream().Write($pk, 0, 19) } catch { "rdp: $_" }; Start-Sleep -Milliseconds 1500; [void][Lg]::Um("admin$($i % 3)", 'errada'); Start-Sleep -Milliseconds 1000; $c.Close(); Start-Sleep -Milliseconds 2500 }
  Start-Sleep 75
  auditpol /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable
  Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; Id = 131 } -MaxEvents 2 | ForEach-Object { $_.Message }
  Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625 } -MaxEvents 4 | ForEach-Object { "4625 conta $($_.Properties[5].Value) sub $('{0:x}' -f $_.Properties[9].Value) tipo $($_.Properties[10].Value) prog $($_.Properties[18].Value) ip $($_.Properties[19].Value)" }
}
Nota '06-logs' { Mostra-Logs ''; Get-NetTCPConnection -LocalPort 3389 -ErrorAction SilentlyContinue | Format-Table -AutoSize }
Nota '06b-bloqueios' { Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*MaisDetect*' -or $_.DisplayName -like '*MD*bloq*' -or $_.Group -like '*Mais*' } | ForEach-Object { "$($_.DisplayName) $($_.Enabled) $((($_ | Get-NetFirewallAddressFilter).RemoteAddress | Select-Object -First 5) -join ',')" } }
Nota '07-estagio' { $r = Manda 'api/regras' @{ Estagios = @{ '28' = 'Desligado' } }; "sem senha: $($r.Mensagem)"; $r = Manda 'api/regras' @{ Estagios = @{ '28' = 'Desligado' } } 'teste'; "com senha: $($r.Mensagem)"; Start-Sleep 35; net user testedesl 'Xk9!teste-md' /add; Start-Sleep 40; Mostra-Logs '&Regra=28' }
Nota '08-verificacao' { $null = Manda 'api/verificar?completo=1' @{}; Start-Sleep 10; foreach ($i in 1..40) { $x = Le 'api/status'; if ($x.Status -ne 'Verificando') { break }; Start-Sleep 4 }; $r = (Le 'api/estado').Relatorio; "nota $($r.Pontuacao)"; $r.Achados | Where-Object { $_.Status -match 'Critico|Alerta' } | Format-Table Status, Categoria, Item -AutoSize }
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
Nota '10-janela' {
  Get-Process msedge, chrome -ErrorAction SilentlyContinue | Stop-Process -Force
  if (-not (Janela 3)) { Start-Process explorer.exe '"C:\Users\Public\Desktop\Mais Detect.lnk"' }; "janela: $([bool](Janela 60))"; Start-Sleep 6
  Clicar 'Regras'; Start-Sleep 4; Foto '01-regras'; Rolar -12; Foto '02-regras'; Rolar -40; Foto '03-regras-fim'
  Clicar 'Testar as regras'; Start-Sleep 6; Foto '04-testando'; Start-Sleep 12; Rolar -40; Foto '05-testado'
  Rolar 80; Rolar -8; Clicar 'Regra 11: Observar'; Start-Sleep 3; Foto '06-senha'; [Windows.Forms.SendKeys]::SendWait('teste{ENTER}'); Start-Sleep 5; Foto '07-regra-mudou'
  Clicar 'Logs'; Start-Sleep 5; Foto '08-logs'; Rolar -10; Foto '09-logs'; Rolar 40
  Clicar 'Visão geral'; Start-Sleep 3; Rolar -12; Foto '10-achados'
  Clicar 'Perfil Public'; Start-Sleep 2; Foto '11-detalhe'; Clicar 'Não é um problema'; Start-Sleep 2; Foto '12-falso'; [Windows.Forms.SendKeys]::SendWait('firewall do sistema antigo'); Clicar 'Marcar como falso positivo'; Start-Sleep 3; Foto '13-senha'; [Windows.Forms.SendKeys]::SendWait('teste{ENTER}'); Start-Sleep 9; Foto '14-marcado'
  Clicar 'Ignorados'; Start-Sleep 2; Foto '15-ignorados'
  Clicar 'Alertas'; Start-Sleep 3; Foto '16-alertas'
  Clicar 'Logs'; Start-Sleep 3; Clicar 'Exportar PDF' 1; Start-Sleep 6; Foto '17-salvar'; [Windows.Forms.SendKeys]::SendWait('^a'); [Windows.Forms.SendKeys]::SendWait((Join-Path $s 'logs.pdf') + '{ENTER}'); Start-Sleep 6; Foto '18-salvo'; "pdf: $(Test-Path (Join-Path $s 'logs.pdf'))"
}
Nota '11-ignorado' { Get-Content "$d\ignorados.json" -Encoding UTF8; $r = (Le 'api/estado').Relatorio; "ignorados: $(@($r.Ignorados).Count) nota $($r.Pontuacao)"; @($r.Achados | Where-Object { $_.Categoria -eq 'Firewall' }) | Format-Table Status, Item }
Nota '12-janela-log' { Get-Content "$env:LOCALAPPDATA\MaisDetect\janela.log" -Encoding UTF8 }
Nota '13-desempenho' { Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | ForEach-Object { "$($_.ProcessId) cpu $([int](($_.KernelModeTime + $_.UserModeTime) / 1e7)) s mem $([int]($_.WorkingSetSize / 1MB)) MB vida $([int]((Get-Date) - $_.CreationDate).TotalSeconds) s $($_.CommandLine)" } }
Nota '14-logs-fim' { Mostra-Logs '' }
foreach ($f in Get-ChildItem $d -Recurse -Include *.log) { Copy-Item $f.FullName (Join-Path $s ("log-" + $f.Name + '.txt')) -ErrorAction SilentlyContinue }
exit 0
