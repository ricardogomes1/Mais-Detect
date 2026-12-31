param([string]$Caso = 'ambiente')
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
$ora = 'C:\ora\diag\tnslsnr\srv\listener\trace\listener.log'
function Linha-Ora($prog, $usu, $ip, $n = 1) { $l = @(); foreach ($i in 1..$n) { $l += "$((Get-Date).ToString('dd-MMM-yyyy HH:mm:ss')) * (CONNECT_DATA=(SERVICE_NAME=WINT)(CID=(PROGRAM=$prog)(HOST=EST)(USER=$usu))) * (ADDRESS=(PROTOCOL=tcp)(HOST=$ip)(PORT=$(50000 + $i))) * establish * WINT * 0" }; [IO.File]::AppendAllText($ora, ($l -join "`r`n") + "`r`n") }
function Evento34($ip, $conta, $cod, $n = 1) { foreach ($i in 1..$n) { Write-EventLog -LogName Application -Source 'Oracle.WINT' -EventId 34 -EntryType Information -Message "Audit trail: LENGTH : '200' ACTION :[7] 'CONNECT' DATABASE USER:[$($conta.Length)] '$conta' PRIVILEGE :[6] 'SYSDBA' CLIENT USER:[2] 'ze' CLIENT TERMINAL:[3] 'PC9' STATUS:[$("$cod".Length)] '$cod' COMMENT`$TEXT: Client address: (ADDRESS=(PROTOCOL=tcp)(HOST=$ip)(PORT=5000))" } }
function Compila($saida, $txt) { Add-Type -OutputType ConsoleApplication -OutputAssembly $saida -TypeDefinition "public static class P$([guid]::NewGuid().ToString('N')) { public static void Main() { System.Console.WriteLine(`"$txt`"); System.Threading.Thread.Sleep(60000); } }" }
function Para-Sentinela { Stop-MDTask -Nome 'Protecao sentinela' -ErrorAction SilentlyContinue; Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'sentinela' -and $_.ProcessId -ne $PID -and ($_.Name -like 'MaisDetect*' -or $_.Name -eq 'powershell.exe') } | ForEach-Object { "para $($_.Name) $($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force } }

Nota '00-preparo' {
  "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion) ip $Meu"
  $f = "$raiz\mais-detect\MaisDetect.ps1"; $x = [IO.File]::ReadAllText($f); $y = $x.Replace($Senha, $Senha + ' return ($Senha -eq ''teste'')'); "senha: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true)))
  New-Item -ItemType Directory 'C:\md', 'C:\Winthor\Prod', 'C:\Dados\sub', 'C:\Novo', 'C:\Destino', (Split-Path $ora), $d -Force | Out-Null
  Compila 'C:\Winthor\Prod\PCSIS132.EXE' 'um'; Copy-Item C:\Winthor\Prod\PCSIS132.EXE C:\Winthor\Prod\PCSIS560.EXE; Compila 'C:\md\solto.exe' 'solto'
  net share "Dados=C:\Dados" '/grant:Everyone,FULL'
  $b = New-Object byte[] 10240; foreach ($i in 1..300) { [IO.File]::WriteAllBytes("C:\Dados\sub\pequeno$i.xls", $b) }; $b = New-Object byte[] 4MB; foreach ($i in 1..120) { [IO.File]::WriteAllBytes("C:\Dados\grande$i.pdf", $b) }; [IO.File]::WriteAllBytes('C:\Dados\banco.dmp', $b)
  New-Item 'HKLM:\SOFTWARE\ORACLE\KEY_Teste' -Force | Out-Null; New-ItemProperty 'HKLM:\SOFTWARE\ORACLE\KEY_Teste' -Name ORACLE_BASE -Value 'C:\ora' | Out-Null
  sc.exe create OracleServiceWINT binPath= "C:\Windows\System32\cmd.exe" start= demand; New-EventLog -LogName Application -Source 'Oracle.WINT'
  Linha-Ora 'C:\Winthor\PCSIS132.EXE' 'maria' '10.9.0.9' 50 }
'{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8
Nota '01-instalar' { Instalar $raiz "`r`n`r`n" 'instalar'
  $t0 = Get-Date; $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $true }
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; $r | ConvertTo-Json -Compress; Espera-Sentinela }
Import-Module $mod -Force; $M = Get-Module MaisDetect.Protect
Nota '02-leituras' { [void](& $M { Import-MDNative -TempoLimite 90 }); foreach ($q in @(@('compartilhamentos', { Get-MDShare }), @('drivers', { Get-MDPrinterDriver }), @('winthor', { Find-MDWinthorFolder }), @('oracle', { Get-MDOracleSid }), @('listener', { Get-MDListenerLog }), @('vizinhos', { [MaisDetect.Vizinhos]::Ler() | ForEach-Object { $_ -join ' ' } }), @('notas', { Get-MDEnvironmentNote (Import-MDPolicy) }))) {
    $t = Measure-Command { $r = & $M $q[1] }; "== $($q[0]) $([int]$t.TotalMilliseconds) ms"; $r | Format-Table -AutoSize }
  net use "\\$Meu\IPC$" 2>&1 | Select-Object -First 1; "== sessoes SMB"; Get-CimInstance -Namespace root/Microsoft/Windows/SMB -ClassName MSFT_SmbSession | Format-Table ClientComputerName, ClientUserName, Dialect
  "== logon com nome e pacote"; net user coletor01 $Pw /add | Out-Null; $s2 = New-Object MaisDetect.Sentinela ''; $f = $s2.VigiarLogon('x', "*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='3']]"); "fonte $($f.Ok) $($f.Erro)"; net use "\\$Meu\Dados" /delete 2>&1 | Out-Null; net use "\\$Meu\IPC$" /delete 2>&1 | Out-Null; net use "\\$Meu\IPC$" /user:coletor01 $Pw 2>&1 | Select-Object -First 1; Start-Sleep 4; while ($null -ne ($x = $s2.ProximoLogon())) { $x -join ',' }; "erro '$($f.Erro)'"; $s2.Dispose(); net use "\\$Meu\IPC$" /delete 2>&1 | Out-Null }
Nota '03-memoria-antiga' { Para-Sentinela; $ini = "#inicio|$((Get-Date).AddDays(-20).ToString('yyyy-MM-dd'))"; Get-ChildItem "$d\registros\base-*" | Select-Object -ExpandProperty Name
  foreach ($n in 'maquinas', 'rdp-servico', 'arquivos-massa', 'copia-banco', 'oracle-adm', 'oracle-programas') { [IO.File]::WriteAllText("$d\registros\base-$n.json", (@{ Itens = @($ini) } | ConvertTo-Json -Compress)) }
  $j = Get-Content "$d\registros\base-oracle-maquinas.json" -Raw; $j; [IO.File]::WriteAllText("$d\registros\base-oracle-maquinas.json", (@{ Itens = @($ini, '10.9.0.9|2000-01-01') } | ConvertTo-Json -Compress))
  Start-MDTask -Nome 'Protecao sentinela' -ErrorAction SilentlyContinue; Start-Sleep 25; Espera-Sentinela; (Le 'api/protecao').Status.Sentinela.Fontes | Format-Table; Gasto; Start-Sleep 60 }
Nota '04-oracle' { Linha-Ora 'python.exe' 'root' '10.9.0.250' 120; Linha-Ora 'C:\Winthor\PCSIS132.EXE' 'maria' '10.9.0.9' 200; Evento34 '10.9.0.251' 'PCS' 1017 10; Evento34 '10.9.0.9' 'PCS' 1017 10; Evento34 '10.9.0.77' 'SYS' 0
  Copy-Item C:\Windows\System32\cmd.exe C:\ora\oracle.exe; Start-Process C:\ora\oracle.exe '/c C:\Windows\System32\cmd.exe /c whoami' -WindowStyle Hidden; Copy-Item C:\Windows\System32\whoami.exe C:\ora\exp.exe; Start-Process C:\ora\exp.exe 'pcs/Abc123@WINT full=y' -WindowStyle Hidden; Copy-Item C:\Windows\System32\whoami.exe C:\ora\sqlplus.exe; Start-Process C:\ora\sqlplus.exe 'system/Abc123@WINT' -WindowStyle Hidden
  Copy-Item C:\Windows\System32\cmd.exe C:\md\spoolsv.exe; Start-Process C:\md\spoolsv.exe '/c C:\Windows\System32\cmd.exe /c ver' -WindowStyle Hidden
  Start-Sleep 75; Novas; "senha no log: $(@(Get-ChildItem $d -Recurse -File | Select-String 'Abc123' -List -ErrorAction SilentlyContinue).Count)"; Get-NetFirewallRule -DisplayName 'MaisDetect*' -ErrorAction SilentlyContinue | Format-Table DisplayName, Enabled }
Nota '05-temp' { $dt = "$env:LOCALAPPDATA\Temp\md59"; New-Item -ItemType Directory $dt -Force | Out-Null; Copy-Item C:\Windows\System32\cmd.exe C:\md\winrar.exe; Copy-Item C:\md\solto.exe "$dt\boleto.exe"; Copy-Item C:\md\solto.exe "$dt\porprograma.exe"; Copy-Item C:\Windows\System32\curl.exe "$dt\assinado.exe"; New-Item -ItemType Directory "$env:USERPROFILE\Downloads" -Force | Out-Null; Copy-Item C:\md\solto.exe "$env:USERPROFILE\Downloads\baixado.exe"
  foreach ($n in "$dt\boleto.exe", "$dt\assinado.exe", "$env:USERPROFILE\Downloads\baixado.exe") { Start-Process C:\md\winrar.exe "/c `"$n`"" -WindowStyle Hidden }; Start-Process "$dt\porprograma.exe" -WindowStyle Hidden; Start-Sleep 12; Novas | Where-Object { $_ -match 'R66' }
  Get-Process boleto, porprograma, baixado -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.Id) parado: $(@($_.Threads | Where-Object { $_.WaitReason -eq 'Suspended' }).Count) de $($_.Threads.Count)" }
  $a = @(Get-MDAction -Status Ativa | Where-Object { $_.Motivo -like '*Regra 66*' }); if ($a) { Undo-MDAction -Id $a[0].Id -Confirm:$false; Start-Sleep 2; Get-Process boleto -ErrorAction SilentlyContinue | ForEach-Object { "depois do Desfazer: $(@($_.Threads | Where-Object { $_.WaitReason -eq 'Suspended' }).Count) parados" } } }
Nota '06-arquivos' { "== copiar 300 pequenos pela rede"; $t = Measure-Command { Copy-Item "\\$Meu\Dados\sub\*" C:\Destino }; "$([int]$t.TotalSeconds) s"; Start-Sleep 5; Novas | Where-Object { $_ -match 'R6[13]' }
  "== copiar 120 de 4 MB"; $t = Measure-Command { Copy-Item "\\$Meu\Dados\*.pdf" C:\Destino }; "$([int]$t.TotalSeconds) s"; Start-Sleep 5; Novas | Where-Object { $_ -match 'R6[13]' }
  "== abrir o .dmp"; $fs = [IO.File]::OpenRead("\\$Meu\Dados\banco.dmp"); Start-Sleep 3; $fs.Dispose()
  "== apagar 300 pela rede"; $t = Measure-Command { Remove-Item "\\$Meu\Dados\sub\*" }; "$([int]$t.TotalSeconds) s"; Start-Sleep 5; Novas | Where-Object { $_ -match 'R6[13]' } }
Nota '07-compart-impressora' { net share "Novo=C:\Novo" '/grant:Everyone,FULL'; New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Drivers\Version-3\Zebra Falso' -Force | Out-Null; Copy-Item C:\md\solto.exe C:\Winthor\Prod\PCSIS132.EXE -Force; Copy-Item C:\md\solto.exe C:\Winthor\Prod\ajuda.dll; Start-Sleep 75; Novas | Where-Object { $_ -match 'R6[45]' } }
Nota '08-config' { "sem senha: $((Manda 'api/regras' @{ Winthor = @{ Pastas = @('C:\Winthor'); De = 0; Ate = 1 } }) | ConvertTo-Json -Compress)"; "pasta errada: $((Manda 'api/regras' @{ Winthor = @{ Pastas = @('C:\NaoTem'); De = -1; Ate = -1 } } 'teste') | ConvertTo-Json -Compress)"; "com senha: $((Manda 'api/regras' @{ Winthor = @{ Pastas = @('C:\Winthor'); De = 20; Ate = 23 } } 'teste') | ConvertTo-Json -Compress)"; (Le 'api/regras').Winthor | ConvertTo-Json -Compress; (Le 'api/regras').Regras | Where-Object { $_.Id -ge 59 } | Format-Table Id, Estagio, Em30Dias, Titulo, Nota -AutoSize }
Nota '09-winthor' { foreach ($i in 1..50) { if (@(Novas | Where-Object { $_ -match 'R59 .*(trocad|novo)' }).Count) { break }; Start-Sleep 15 }; "esperou $($i * 15) s"; Novas | Where-Object { $_ -match 'R59' } }
Nota '10-janela' { Get-Process msedge, chrome -ErrorAction SilentlyContinue | Stop-Process -Force; if (-not (Janela 3)) { Start-Process explorer.exe '"C:\Users\Public\Desktop\Mais Detect.lnk"' }; "janela: $([bool](Janela 60))"; Start-Sleep 6; Digitar 'teste{ENTER}'; Start-Sleep 15; Clicar 'Regras'; Start-Sleep 5; Rolar -90; Start-Sleep 2; Foto '01-regras-fim'; Rolar 12; Start-Sleep 1; Foto '02-regras-novas'; Clicar 'Logs'; Start-Sleep 6; Foto '03-logs' }
Nota '11-fim' { Gasto; Novas; "== auto.log"; Get-Content "$d\auto.log" -Tail 60 }
Nota '12-navegador' { $ch = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"; "tela do navegador: ver navega.js"; Get-ChildItem "$d\registros\base-*" | Format-Table Name, Length }
exit 0
