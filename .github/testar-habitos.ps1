param([string]$Caso = 'habitos')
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
Nota '00-preparo' {
  "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion)"
  foreach ($q in $raiz, "$raiz\velha") { $f = "$q\mais-detect\MaisDetect.ps1"; $x = [IO.File]::ReadAllText($f); $y = $x.Replace($Senha, $Senha + ' return ($Senha -eq ''teste'')'); "senha: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true))) }
  New-Item -ItemType Directory 'C:\md' -Force | Out-Null
  # farol.exe <ip> <porta> <intervalo s> <aberta ms> <0 fixo, 1 aleatorio> <minutos> <arquivo>: abre, espera e fecha; anota cada chamada
  Add-Type -OutputType ConsoleApplication -OutputAssembly 'C:\md\farol.exe' -TypeDefinition 'using System; using System.IO; using System.Net.Sockets; using System.Threading; public static class P { public static void Main(string[] a) { Random r=new Random(); DateTime fim=DateTime.Now.AddMinutes(int.Parse(a[5])); int s=int.Parse(a[2]); while (DateTime.Now<fim) { DateTime t=DateTime.Now; string ok="ok"; try { using (TcpClient c=new TcpClient()) { c.Connect(a[0],int.Parse(a[1])); Thread.Sleep(int.Parse(a[3])); } } catch (Exception e) { ok=e.Message; } File.AppendAllText(a[6], t.ToString("HH:mm:ss.fff")+" "+(int)(DateTime.Now-t).TotalMilliseconds+" ms "+ok+"\r\n"); double w=s; if (a[4]=="1") w=s*(0.1+1.8*r.NextDouble()); int falta=(int)(w*1000-(DateTime.Now-t).TotalMilliseconds); if (falta>0) Thread.Sleep(falta); } } }'
  foreach ($n in 'fixo60', 'sorteio', 'curto', 'medio', 'novo') { Copy-Item C:\md\farol.exe "C:\md\$n.exe" }
  Copy-Item C:\Windows\System32\curl.exe C:\md\chama.exe
  foreach ($cta in 'costume', 'parada') { net user $cta $Pw /add | Out-Null }; "ip $Meu"
}
New-Item -ItemType Directory $d -Force | Out-Null; '{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8
Nota '01-instalar-0253' { Instalar "$raiz\velha" "`r`n`r`n" 'instalar-0253'
  $t0 = Get-Date; $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $true }
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; $r | ConvertTo-Json -Compress; Espera-Sentinela; Start-Sleep 90; Gasto }
Nota '02-por-cima' { Instalar $raiz "`r`n`r`n`r`n" 'instalar-0260'; Start-Sleep 10; Espera-Sentinela; (Le 'api/regras').Regras | Where-Object { $_.Id -ge 51 } | Format-Table Id, Estagio, Grupo, Titulo, Nota -AutoSize }
Import-Module $mod -Force
$M = Get-Module MaisDetect.Protect
Nota '03-leituras' {
  "== ultimo login das contas desta maquina"; (& $M { Read-MDLastLogon }).GetEnumerator() | Format-Table -AutoSize
  "controlador: $(& $M { Test-MDDomainController })"
  "== filtro de valor em hexadecimal"; net use "\\$Meu\IPC$" /user:costume senhaerrada 2>&1 | Select-Object -First 1; Start-Sleep 3
  $x = "*[System[(EventID=4625)]] and *[EventData[Data[@Name='Status']='0xc000006d' or Data[@Name='Status']='0xc000006e']]"; try { "achou $(@(Get-WinEvent -LogName Security -FilterXPath $x -MaxEvents 3 -ErrorAction Stop).Count)" } catch { "ERRO $_" }
  $w = New-Object Diagnostics.Eventing.Reader.EventLogReader((New-Object Diagnostics.Eventing.Reader.EventLogQuery('Security', 'LogName', "*[System[(EventID=4672 or EventID=4624)]] and *[EventData[Data[@Name='SubjectLogonId']='0x3e7']]"))); "inteiro longo: $([bool]$w.ReadEvent())"
  "== auditorias"; auditpol /get '/subcategory:{0CCE9240-69AE-11D9-BED3-505054503030},{0CCE923B-69AE-11D9-BED3-505054503030}'
}
Nota '04-dominio-simulado' { "Pasta separada, com a maquina se passando por controlador"; $env:MAISDETECT_HOME = 'C:\md\casa'; New-Item -ItemType Directory C:\md\casa -Force | Out-Null; Copy-Item "$d\policy.json" C:\md\casa
  & $M { $script:MDEhControlador = $true; $p = Import-MDPolicy
    auditpol /set '/subcategory:{0CCE9240-69AE-11D9-BED3-505054503030},{0CCE923B-69AE-11D9-BED3-505054503030}' /success:disable | Out-Null
    Enable-MDDomainAudit $p; "ligadas: $((Get-MDAction | ForEach-Object { $_.Alvo }) -join ', ')"
    auditpol /get '/subcategory:{0CCE9240-69AE-11D9-BED3-505054503030},{0CCE923B-69AE-11D9-BED3-505054503030}'
    $k1 = @(Get-MDAction -Status Ativa | Where-Object { $_.Alvo -like 'AuditoriaKerberos*' })[0]; Undo-MDAction -Id $k1.Id -Confirm:$false; 'so a Kerberos desfeita'; auditpol /get '/subcategory:{0CCE9240-69AE-11D9-BED3-505054503030},{0CCE923B-69AE-11D9-BED3-505054503030}'
    foreach ($a in @(Get-MDAction -Status Ativa)) { Undo-MDAction -Id $a.Id -Confirm:$false }; "desfeitas"; auditpol /get '/subcategory:{0CCE9240-69AE-11D9-BED3-505054503030},{0CCE923B-69AE-11D9-BED3-505054503030}'
    Enable-MDDomainAudit $p; "insiste? ativas: $(@(Get-MDAction -Status Ativa).Count)"
    $g = 'C:\md\sysvol\empresa.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}'; New-Item -ItemType Directory "$g\Machine" -Force | Out-Null; "[General]`r`nVersion=3" | Set-Content "$g\GPT.INI"
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }; New-ItemProperty $k -Name SysVol -Value 'C:\md\sysvol' -Force | Out-Null
    $e = New-MDRuleState; Invoke-MDGpoMinute -Policy $p -Estado $e; "[General]`r`nVersion=65539" | Set-Content "$g\GPT.INI"; $e.ProxGpo = [datetime]::MinValue; Invoke-MDGpoMinute -Policy $p -Estado $e; $e.ProxGpo = [datetime]::MinValue; Invoke-MDGpoMinute -Policy $p -Estado $e
    Remove-ItemProperty $k -Name SysVol
    foreach ($s in 1..5) { [void](Invoke-MDDomainEvent -Fonte 'Tíquete de serviço (4769)' -Policy $p -Estado $e -XmlTexto "<Event><EventData><Data Name='TargetUserName'>joao@E.LOCAL</Data><Data Name='ServiceName'>svc$s</Data><Data Name='TicketEncryptionType'>0x17</Data><Data Name='IpAddress'>::ffff:10.0.0.9</Data><Data Name='Status'>0x0</Data></EventData></Event>") }
    [void](Invoke-MDDomainEvent -Fonte 'Cópia do diretório (4662)' -Policy $p -Estado $e -XmlTexto "<Event><EventData><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1105</Data><Data Name='SubjectUserName'>joao</Data><Data Name='SubjectDomainName'>E</Data><Data Name='SubjectLogonId'>0x5</Data><Data Name='Properties'>{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}</Data></EventData></Event>")
    (Get-MDRegistro).Itens | ForEach-Object { "R$($_.Regra) $($_.Acao): $($_.Mensagem)" }
    $script:MDEhControlador = $null }
  Remove-Item env:MAISDETECT_HOME }
Nota '05-perfil-pronto' { "Para a Sentinela, grava um perfil de 20 dias e a foto de uma conta parada ha 120, e liga de novo"
  Stop-MDTask -Nome 'Protecao sentinela' -ErrorAction SilentlyContinue; Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'sentinela' -and $_.ProcessId -ne $PID -and ($_.Name -like 'MaisDetect*' -or $_.Name -eq 'powershell.exe') } | ForEach-Object { "parou $($_.Name) $($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force }
  $f = "$d\registros\comportamento.json"; $j = $null; if (Test-Path $f) { $j = [IO.File]::ReadAllText($f) | ConvertFrom-Json; "ja tinha: programas $($j.Programas.Count) internet $(@($j.Programas | Where-Object Internet).Count) RedeDesde $($j.RedeDesde)" }
  $hoje = (Get-Date).ToString('yyyy-MM-dd'); $ini = (Get-Date).AddDays(-20).ToString('yyyy-MM-dd'); $h = @(0..23 | ForEach-Object { 0 }); $h[((Get-Date).Hour + 12) % 24] = 20
  $prog = @(); if ($j) { $prog = @($j.Programas | ForEach-Object { @{ Caminho = $_.Caminho; Primeiro = $_.Primeiro; Ultimo = $_.Ultimo; Dias = $_.Dias; Internet = $_.Internet } }) }
  $o = @{ Versao = 1; Inicio = $ini; RedeDesde = $ini; RedeUltimo = $hoje; Dias = @(0..14 | ForEach-Object { (Get-Date).AddDays(-$_).ToString('yyyy-MM-dd') }); Programas = $prog; Envio = @(); Contas = @(@{ Conta = 'costume'; Horas = $h; DiasSemana = @(3, 3, 3, 3, 3, 3, 2); Origens = @(@{ Ip = '10.50.0.7'; Ultimo = $hoje }); Ultimo = $hoje }) }
  [IO.File]::WriteAllText($f, ($o | ConvertTo-Json -Depth 6)); [IO.File]::WriteAllText("$d\registros\contas-ultimo.json", (@{ Dia = $hoje; Contas = @(@{ Conta = 'parada'; Ultimo = (Get-Date).AddDays(-120).ToString('yyyy-MM-dd') }) } | ConvertTo-Json -Depth 4))
  Start-MDTask -Nome 'Protecao sentinela' -ErrorAction SilentlyContinue; Start-Sleep 20; Espera-Sentinela; Start-Sleep 30; (Le 'api/regras').Regras | Where-Object { $_.Id -in 52, 57 } | Format-List Id, Nota }
$t58 = Get-Date
if ($Caso -eq 'ritmo') {
Nota '06-farois' {
  Start-Process C:\md\fixo60.exe "1.1.1.1 443 60 1500 0 75 C:\md\fixo60.txt" -WindowStyle Hidden
  Start-Process C:\md\sorteio.exe "1.1.1.1 443 60 1500 1 75 C:\md\sorteio.txt" -WindowStyle Hidden
  Start-Process C:\md\curto.exe "9.9.9.9 443 20 60 0 75 C:\md\curto.txt" -WindowStyle Hidden
  Start-Process C:\md\medio.exe "1.0.0.1 443 20 400 0 75 C:\md\medio.txt" -WindowStyle Hidden
  '$f = (Get-Date).AddMinutes(75); while ((Get-Date) -lt $f) { $t = Get-Date; C:\md\chama.exe -s -o NUL -m 10 https://8.8.4.4/; "$($t.ToString(''HH:mm:ss.fff'')) $([int]((Get-Date) - $t).TotalMilliseconds) ms" | Add-Content C:\md\chama.txt; Start-Sleep -Milliseconds ([Math]::Max(0, 60000 - ((Get-Date) - $t).TotalMilliseconds)) }' | Set-Content C:\md\laco.ps1
  Start-Process powershell.exe '-NoProfile -ExecutionPolicy Bypass -File C:\md\laco.ps1' -WindowStyle Hidden
  Start-Sleep 5; Get-Process fixo60, sorteio, curto, medio | Format-Table Id, Name -AutoSize }
Start-Sleep 600
Nota '09-gasto' { Gasto; Start-Sleep 600; "10 minutos depois"; Gasto; "conexoes na tabela: $(@(Get-NetTCPConnection).Count)" }
while (((Get-Date) - $t58).TotalMinutes -lt 68) { Start-Sleep 30 }
Nota '10-ritmo' { Novas; foreach ($n in 'fixo60', 'sorteio', 'curto', 'medio', 'chama') { $l = @(Get-Content "C:\md\$n.txt"); "== $n chamadas de verdade: $($l.Count)"; $l | Select-Object -First 3 -Skip 2 } }
} else {
Nota '07-logins' { foreach ($cta in 'costume', 'parada', 'costume') { "$cta : $(net use "\\$Meu\IPC$" /user:$cta $Pw 2>&1 | Select-Object -First 1)"; Start-Sleep 2; net use "\\$Meu\IPC$" /delete 2>&1 | Out-Null }; Start-Sleep 75; Novas }
Nota '08-programa-novo' { Start-Process C:\md\novo.exe "8.8.8.8 443 30 700 0 1 C:\md\novo.txt" -WindowStyle Hidden; Start-Sleep 80; Novas }
Nota '11-janela' { Get-Process msedge, chrome -ErrorAction SilentlyContinue | Stop-Process -Force; if (-not (Janela 3)) { Start-Process explorer.exe '"C:\Users\Public\Desktop\Mais Detect.lnk"' }; "janela: $([bool](Janela 60))"; Start-Sleep 6; Digitar 'teste{ENTER}'; Start-Sleep 15; Foto '00-abertura'; Clicar 'Regras'; Start-Sleep 5; Rolar -90; Start-Sleep 2; Foto '01-regras-fim'; Clicar 'Logs'; Start-Sleep 6; Foto '02-logs' }
}
Nota '12-gasto-fim' { Gasto; $j = [IO.File]::ReadAllText("$d\registros\comportamento.json") | ConvertFrom-Json; "programas $($j.Programas.Count) internet $(@($j.Programas | Where-Object Internet).Count)"; ($j.Programas | Where-Object Internet | ForEach-Object { $_.Caminho }) -join "`n" }
foreach ($f in Get-ChildItem $d -Recurse -Include *.log) { Copy-Item $f.FullName (Join-Path $s ("log-" + $f.Name + '.txt')) -ErrorAction SilentlyContinue }
exit 0
