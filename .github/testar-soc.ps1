param([string]$Caso = 'soc')
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
$s = Join-Path $raiz 'saida'; New-Item -ItemType Directory $s -Force | Out-Null
function Nota($n, $b) { $t = ''; $t0 = Get-Date; try { $t = & $b 2>&1 | Out-String -Width 400 } catch { $t = "ERRO: $_" }; $t += "`r`n($([int]((Get-Date) - $t0).TotalSeconds) s)"; [IO.File]::WriteAllText((Join-Path $s "$n.txt"), $t); Write-Host "== $n"; Write-Host $t }
$U = 'http://localhost:8787'; $script:Ses = ''
function Entra { $script:Ses = ''; try { $c = Invoke-WebRequest "$U/api/entrar" -Method Post -Body '{}' -ContentType 'application/json' -UserAgent 'MaisDetect-Janela' -Headers @{ 'X-MaisDetect' = '1'; 'X-MaisDetect-Senha' = 'teste' } -UseBasicParsing -TimeoutSec 30; $script:Ses = "$($c.Headers['X-MaisDetect-Sessao'])" } catch { } }
function Pede($r, $par) { foreach ($v in 1, 2) { if (-not $script:Ses) { Entra }; $h = @{ 'X-MaisDetect' = '1' }; if ($script:Ses) { $h['X-MaisDetect-Sessao'] = $script:Ses }
  $a = @{ Uri = "$U/$r"; Headers = $h; UseBasicParsing = $true; TimeoutSec = 300 }; if ($par.Corpo) { $a.Method = 'Post'; $a.ContentType = 'application/json'; $a.Body = [Text.Encoding]::UTF8.GetBytes($par.Corpo) }
  try { $c = Invoke-WebRequest @a; return ([Text.Encoding]::UTF8.GetString($c.RawContentStream.ToArray()) | ConvertFrom-Json) } catch { if ($v -eq 2 -or "$_ $($_.Exception.Message)" -notmatch '401|Trancado') { throw }; $script:Ses = '' } } }
function Le($r) { Pede $r @{} }
function Manda($r, $o) { Pede $r @{ Corpo = ($o | ConvertTo-Json -Depth 6 -Compress) } }
function Espera-Sentinela { foreach ($i in 1..60) { try { $p = (Le 'api/protecao').Status; if ($p.Sentinela.Rodando -and -not $p.PrecisaAtualizar) { break } } catch {}; Start-Sleep 3 }; "sentinela rodando: $($p.Sentinela.Rodando)" }
# ---- SOC
$P = 'https://localhost:9444'; $script:Web = $null
function Soc($r, $corpo, $metodo) { $a = @{ Uri = "$P/api/$r"; Headers = @{ 'X-Soc' = '1' }; UseBasicParsing = $true; TimeoutSec = 60 }
  if ($script:Web) { $a.WebSession = $script:Web } else { $a.SessionVariable = 'novaSes' }
  if ($corpo) { $a.Method = 'Post'; $a.ContentType = 'application/json'; $a.Body = [Text.Encoding]::UTF8.GetBytes(($corpo | ConvertTo-Json -Compress)) }
  $c = Invoke-WebRequest @a; if (-not $script:Web) { $script:Web = $novaSes }; [Text.Encoding]::UTF8.GetString($c.RawContentStream.ToArray()) | ConvertFrom-Json }
function Codigo6($seg, $d = 0) { $bits = ''; foreach ($c in $seg.TrimEnd('=').ToCharArray()) { $bits += [Convert]::ToString('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.IndexOf($c), 2).PadLeft(5, '0') }
  $k = New-Object byte[] ([Math]::Floor($bits.Length / 8)); for ($i = 0; $i -lt $k.Length; $i++) { $k[$i] = [Convert]::ToByte($bits.Substring($i * 8, 8), 2) }
  $t = [BitConverter]::GetBytes([long]([Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() / 30) + $d)); [Array]::Reverse($t); $h = (New-Object Security.Cryptography.HMACSHA1(, $k)).ComputeHash($t); $o = $h[19] -band 15
  '{0:D6}' -f (((($h[$o] -band 127) * 16777216) + $h[$o + 1] * 65536 + $h[$o + 2] * 256 + $h[$o + 3]) % 1000000) }
function Svc { $q = Get-CimInstance Win32_Service -Filter "Name='MaisDetectSOC'"; if (-not $q) { return 'sem servico' }; $x = Get-Process -Id $q.ProcessId -ErrorAction SilentlyContinue; "$($q.State) $($q.StartMode) conta $($q.StartName) pid $($q.ProcessId) prioridade $($x.PriorityClass) mem $([int]($x.WorkingSet64 / 1MB)) MB pico $([int]($x.PeakWorkingSet64 / 1MB)) MB cpu $([Math]::Round($x.TotalProcessorTime.TotalSeconds, 2)) s" }
function Rede { Get-NetFirewallRule -DisplayName 'Mais Detect SOC*' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DisplayName) | porta $(($_ | Get-NetFirewallPortFilter).LocalPort) | de $(($_ | Get-NetFirewallAddressFilter).RemoteAddress)" }; "certificado no Windows: $(@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -eq 'CN=Mais Detect SOC').Count)" }
function Instala-Soc($par, $n) { $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$raiz\soc\Instalar-SOC.ps1`" -SemPausa $par" -RedirectStandardOutput "C:\md\$n.txt" -RedirectStandardError "C:\md\$n-erro.txt" -PassThru -WindowStyle Hidden; $null = $p.Handle; if (-not $p.WaitForExit(120000)) { 'NAO TERMINOU' }; "codigo $($p.ExitCode)"; (Get-Content "C:\md\$n.txt" -Encoding UTF8) -replace 'convite=\S+', 'convite=(oculto)'; Get-Content "C:\md\$n-erro.txt" -Encoding UTF8 }
function Reentra { foreach ($i in 1..4) { $script:Web = $null; try { [void](Soc 'entrar' @{ Usuario = 'ricardo'; Senha = $Pw + 'abcd'; Codigo = (Codigo6 $script:Seg) }); return 'entrou de novo' } catch { $m = "$_"; Start-Sleep 20 } }; "NAO ENTROU $m" }
function Maqs { foreach ($x in (Soc 'maquinas')) { $x } }
function Eventos { (Soc 'eventos').Itens }
$Meu = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254*' })[0].IPAddress
$Pw = 'Md!' + [guid]::NewGuid().ToString('N').Substring(0, 9)
$d = 'C:\ProgramData\MaisDetect'; $ds = 'C:\ProgramData\MaisDetectSOC'
New-Item -ItemType Directory 'C:\md', $d -Force | Out-Null; '{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8

Nota '00-preparo' { "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion)"
  $ini = 'function Test-SenhaDesinstalar([string]$Senha) {'; $f = "$raiz\mais-detect\MaisDetect.ps1"; $x = [IO.File]::ReadAllText($f); $y = $x.Replace($ini, $ini + ' return ($Senha -eq ''teste'')'); "senha: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true)))
  Get-FileHash "$raiz\soc\MaisDetectSOC.exe" | ForEach-Object Hash; net user ricteste $Pw /add | Out-Null }
Nota '01-instalar-soc' { Instala-Soc "-Endereco $Meu -Usuario ricardo" 'soc1'; Svc; Rede; icacls $ds; icacls "$ds\*"; Get-ChildItem $ds | Format-Table Name, Length }
if ((Get-Service MaisDetectSOC -ErrorAction SilentlyContinue).Status -ne 'Running') { Copy-Item "$ds\soc.log" "$s\soc-log.txt"; exit 0 }
Nota '02-primeiro-acesso' { $conv = ([regex]'convite=(\w+)').Match([IO.File]::ReadAllText('C:\md\soc1.txt')).Groups[1].Value
  $v = Soc 'convite/ver' @{ Convite = $conv }; "usuario $($v.Usuario)"; $script:Seg = $v.Segredo; $r = Soc 'convite/usar' @{ Convite = $conv; Senha = $Pw + 'abcd'; Codigo = (Codigo6 $v.Segredo) }; "entrou: $([bool]$r)"
  $c = Soc 'clientes' @{ Nome = 'Clínica Teste' }; $l = Soc "clientes/$($c.Id)/ligar" @{ }; [IO.File]::WriteAllText('C:\md\Ligar-ao-SOC.cmd', $l.Arquivo, [Text.Encoding]::ASCII); $l.Arquivo -replace 'mds_\w+', 'mds_(oculto)'
  $c2 = Soc 'clientes' @{ Nome = 'Simulado' }; $l2 = Soc "clientes/$($c2.Id)/ligar" @{ }; $script:CodSim = ([regex]'mds_\w+').Match($l2.Arquivo).Value
  $ch = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"; if (Test-Path $ch) { $p = Start-Process $ch -ArgumentList '--headless --disable-gpu --window-size=1300,800 --virtual-time-budget=4000', "--user-data-dir=C:\md\cr --screenshot=$s\entrada.png $P" -PassThru; [void]$p.WaitForExit(40000) } }
Nota '03-instalar-mais-detect' { [IO.File]::WriteAllText('C:\md\in.txt', "`r`n`r`n`r`n"); $p = Start-Process cmd.exe -ArgumentList "/c call `"$raiz\mais-detect\Instalar-MaisDetect.cmd`" < C:\md\in.txt > `"$s\instalar.txt`" 2>&1" -PassThru -WindowStyle Hidden; $null = $p.Handle; [void]$p.WaitForExit(300000); "codigo $($p.ExitCode)"
  $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $true }; $t0 = Get-Date
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; Espera-Sentinela; "arquivos do SOC antes de ligar: $(@(Get-ChildItem $d -Recurse -Filter 'soc-*').Count)" }
Nota '04-ligar' { cmd.exe /c 'C:\md\Ligar-ao-SOC.cmd < nul'; "codigo $LASTEXITCODE"; $t0 = Get-Date; foreach ($i in 1..60) { $m = @(Maqs)[0]; if ($m) { break }; Start-Sleep 2 }; "apareceu em $([int]((Get-Date) - $t0).TotalSeconds) s"
  foreach ($i in 1..80) { $m = @(Maqs)[0]; if ($m.TemEstado -and $null -ne $m.Cpu) { break }; Start-Sleep 3 }; "completa em $([int]((Get-Date) - $t0).TotalSeconds) s"; $m | ConvertTo-Json -Depth 5; icacls "$d\soc-envio.json" }
Nota '05-ataque' { $t0 = Get-Date; net localgroup Administrators ricteste /add | Out-Null; schtasks /create /tn TesteSoc /tr 'cmd.exe /c exit' /sc daily /st 03:00 /ru SYSTEM /f | Out-Null; foreach ($i in 1..8) { net use "\\$Meu\IPC$" /user:naoexiste$i errada 2>&1 | Out-Null }
  foreach ($i in 1..40) { Start-Sleep 3; $e = @(Eventos | Where-Object { $_.Gravidade -ge 2 }); if ($e.Count) { "primeiro alerta no SOC em $([int]((Get-Date) - $t0).TotalSeconds) s"; break } }; Start-Sleep 75; Eventos | Select-Object Quando, Regra, Gravidade, Tipo, Acao, Usuario, Mensagem | Format-Table -AutoSize -Wrap }
Nota '06-soc-fora' { Stop-Service MaisDetectSOC; Start-Sleep 5; schtasks /create /tn TesteSoc2 /tr 'cmd.exe /c exit' /sc daily /st 03:00 /ru SYSTEM /f | Out-Null; net user ricteste2 $Pw /add | Out-Null; net localgroup Administrators ricteste2 /add | Out-Null; Start-Sleep 75; Start-Service MaisDetectSOC; Start-Sleep 3; Svc; Reentra; $t0 = Get-Date
  foreach ($i in 1..60) { Start-Sleep 5; $e = @(Eventos | Where-Object { $_.Mensagem -match 'ricteste2|TesteSoc2' }); if ($e.Count) { "o que aconteceu com o SOC parado chegou em $([int]((Get-Date) - $t0).TotalSeconds) s"; break } }; $e | Select-Object Quando, Regra, Gravidade, Tipo, Acao, Mensagem | Format-Table -AutoSize -Wrap; Start-Sleep 65
  $loc = @(Get-ChildItem "$d\registros\*.jsonl" | ForEach-Object { [IO.File]::ReadAllLines($_.FullName) } | Where-Object { $_ }).Count; "eventos na maquina: $loc; no SOC:"; (Soc 'sistema') | ConvertTo-Json -Depth 4 }
Nota '07-cai-e-volta' { $id = (Get-CimInstance Win32_Service -Filter "Name='MaisDetectSOC'").ProcessId; Stop-Process -Id $id -Force; Start-Sleep 20; Svc; Reentra }
Nota '08-500-maquinas' { Svc; $a = (Get-Process MaisDetectSOC).TotalProcessorTime.TotalSeconds; $t0 = Get-Date; & "$raiz\soc\simula.exe" -url 'https://localhost:9443' -codigos $script:CodSim -n 500 -cada 60s -dura 120s -eventos 0.1; $g = ((Get-Process MaisDetectSOC).TotalProcessorTime.TotalSeconds - $a); $t = ((Get-Date) - $t0).TotalSeconds; Svc; "cpu $([Math]::Round($g, 1)) s em $([int]$t) s = $([Math]::Round(100 * $g / $t, 2))% de um nucleo; nucleos: $env:NUMBER_OF_PROCESSORS"
  (Soc 'geral') | ConvertTo-Json -Depth 3 -Compress | ForEach-Object { $_.Substring(0, [Math]::Min(900, $_.Length)) }; Get-ChildItem $ds -Recurse -File | Format-Table Name, Length
  Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'MaisDetect-*' } | ForEach-Object { "$($_.Name) cpu $([Math]::Round(($_.KernelModeTime + $_.UserModeTime) / 1e7, 1)) s em $([int]((Get-Date) - $_.CreationDate).TotalSeconds) s, mem $([int]($_.WorkingSetSize / 1MB)) MB" } }
Nota '09-atualizar-soc' { Instala-Soc "-Endereco $Meu" 'soc2'; Svc; Rede; Start-Sleep 5; Reentra; $m = @(Maqs); "maquinas: $($m.Count)" }
Nota '10-desligar-envio' { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\MaisDetect\Ligar-SOC.ps1" -Desligar -SemPausa; Start-Sleep 8; "envio: $(Test-Path "$d\soc-envio.json")"; cmd.exe /c 'C:\md\Ligar-ao-SOC.cmd < nul'; Start-Sleep 70; "maquinas do cliente: $(@(Maqs | Where-Object { $_.NomeCliente -like 'Cl*' }).Count)" }
Nota '11-desinstalar' { $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"& '$raiz\mais-detect\MaisDetect.ps1' -Desinstalar -SemNavegador -SenhaPronta (ConvertTo-SecureString 'teste' -AsPlainText -Force)`"" -RedirectStandardOutput "$s\desinstalar.txt" -PassThru; "terminou: $($p.WaitForExit(180000))"; Start-Sleep 20; "sobras do SOC na maquina: $(@(Get-ChildItem $d -Recurse -Filter 'soc-*' -ErrorAction SilentlyContinue).Name -join ', ')"
  Instala-Soc '-Desinstalar' 'soc3'; Svc; Rede; "programa: $(Test-Path "$env:ProgramFiles\MaisDetectSOC") dados: $(Test-Path "$ds\soc.db")" }
Copy-Item "$ds\soc.log" "$s\soc-log.txt" -ErrorAction SilentlyContinue
foreach ($f in Get-ChildItem $d -Recurse -Include *.log -ErrorAction SilentlyContinue) { Copy-Item $f.FullName (Join-Path $s ("log-" + $f.Name + '.txt')) -ErrorAction SilentlyContinue }
exit 0
