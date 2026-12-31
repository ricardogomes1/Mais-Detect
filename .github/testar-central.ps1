# Central 0.4.2 num Windows de verdade: quem abre sem senha, envios lentos, token de analise e lista de clientes estragada.
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
$s = Join-Path $raiz 'saida'; New-Item -ItemType Directory $s -Force | Out-Null
$C = 'http://localhost:8800'; $dc = 'C:\ProgramData\MaisDetectCentral'; $Pw = 'Md!' + [guid]::NewGuid().ToString('N').Substring(0, 9)
function Nota($n, $b) { $t0 = Get-Date; $t = & { try { & $b } catch { "ERRO: $_" } } 2>&1 | Out-String -Width 300; [IO.File]::WriteAllText("$s\$n.txt", "$t`r`n($([int]((Get-Date) - $t0).TotalSeconds) s)", [Text.Encoding]::UTF8) }
function Pega($r, $corpo, $tok) {
  $a = @{ Uri = "$C$r"; UseBasicParsing = $true; TimeoutSec = 30; Headers = @{ 'X-MaisDetect' = '1' } }
  if ($tok) { $a.Headers['Authorization'] = "Bearer $tok" }
  if ($corpo) { $a.Method = 'Post'; $a.Body = [Text.Encoding]::UTF8.GetBytes($corpo); $a.ContentType = 'application/json' }
  try { $x = Invoke-WebRequest @a; "$([int]$x.StatusCode) $(([string]$x.Content).Substring(0, [Math]::Min(300, ([string]$x.Content).Length)))" }
  catch { $k = $_.Exception.Response; if ($k) { "$([int]$k.StatusCode)" } else { "SEM RESPOSTA $_" } } }
function Reinicia { Stop-ScheduledTask 'Mais Detect Central'; Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*Servidor-Central.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Start-Sleep 2; Start-ScheduledTask 'Mais Detect Central'; foreach ($i in 1..30) { if ((Pega '/saude') -like '200*') { break }; Start-Sleep 1 } }
function Coleta($m, $p) { "{`"Maquina`":`"$m`",`"Cliente`":`"x`",`"Agente`":`"0.35`",`"Pontuacao`":$p,`"DataColeta`":`"$((Get-Date).ToUniversalTime().ToString('o'))`",`"Resultados`":[]}" }

Nota '00-preparo' { "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion)"; net user ricteste $Pw /add | Out-Null; New-Item -ItemType Directory C:\md -Force | Out-Null; icacls C:\md /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
  @'
param($porta)
function P($u) { try { $x = Invoke-WebRequest $u -UseBasicParsing -TimeoutSec 20; "$([int]$x.StatusCode)" } catch { if ($_.Exception.Response) { "$([int]$_.Exception.Response.StatusCode)" } else { "SEM RESPOSTA $_" } } }
"$env:USERNAME localhost $(P 'http://localhost:8800/api/visao') saude $(P 'http://localhost:8800/saude')" | Set-Content "C:\md\$env:USERNAME.txt"
'@ | Set-Content C:\md\abre.ps1 }
Nota '01-instalar' { $p = Start-Process cmd.exe -ArgumentList "/c powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$raiz\mais-detect-central\Instalar-Central.ps1`" -UrlPublica https://127.0.0.1:8443 < NUL > `"$s\instalar.txt`" 2>&1" -PassThru -WindowStyle Hidden; $null = $p.Handle; "terminou $($p.WaitForExit(120000)) codigo $($p.ExitCode)"; foreach ($i in 1..30) { if ((Pega '/saude') -like '200*') { break }; Start-Sleep 1 }; Pega '/saude' }
Nota '02-quem-abre' { "administrador: $(Pega '/api/visao')"
  $cr = New-Object pscredential("$env:COMPUTERNAME\ricteste", (ConvertTo-SecureString $Pw -AsPlainText -Force))
  $p = Start-Process powershell.exe -Credential $cr -WorkingDirectory C:\md -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File C:\md\abre.ps1' -PassThru; $null = $p.WaitForExit(60000); "usuario comum: $(Get-Content C:\md\ricteste.txt)"
  # Administrador comum, com UAC: o navegador dele roda sem o grupo ligado
  net localgroup Administrators ricteste /add | Out-Null; Remove-Item C:\md\ricteste.txt
  $p = Start-Process powershell.exe -Credential $cr -WorkingDirectory C:\md -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File C:\md\abre.ps1' -PassThru; $null = $p.WaitForExit(60000); "o mesmo, agora administrador: $(Get-Content C:\md\ricteste.txt)"
  schtasks /create /tn MdSys /ru SYSTEM /sc once /st 00:00 /tr 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\md\abre.ps1' /f | Out-Null; schtasks /run /tn MdSys | Out-Null; Start-Sleep 8; "sistema: $(Get-Content "C:\md\$env:COMPUTERNAME`$.txt" -ErrorAction SilentlyContinue)"
  schtasks /create /tn MdSvc /ru 'NT AUTHORITY\NETWORK SERVICE' /sc once /st 00:00 /tr 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { [int](Invoke-WebRequest http://localhost:8800/api/visao -UseBasicParsing).StatusCode } catch { [int]$_.Exception.Response.StatusCode } | Set-Content C:\md\svc.txt"' /f | Out-Null; icacls C:\md /grant '*S-1-5-20:(OI)(CI)M' | Out-Null; schtasks /run /tn MdSvc | Out-Null; Start-Sleep 8; "conta de servico de rede: $(Get-Content C:\md\svc.txt -ErrorAction SilentlyContinue)"
  $t0 = Get-Date; foreach ($i in 1..50) { [void](Pega '/api/visao') }; "50 pedidos: $([int]((Get-Date) - $t0).TotalMilliseconds) ms" }
Nota '03-envios' { $r = (Pega '/api/clientes' '{"Nome":"Padaria"}').Substring(4) | ConvertFrom-Json; $script:Tok = $r.Token; $script:Cli = $r.Id
  "coleta: $(Pega '/api/coleta' (Coleta 'PC1' 50) $Tok)"; "token errado: $(Pega '/api/coleta' (Coleta 'PC1' 50) ($Tok + 'x'))"; "troca: $(Pega '/api/troca' '{"Maquina":"PC1"}' $Tok)"
  $x = Invoke-WebRequest "$C/api/clientes/instalador" -Method Post -Body "{`"Id`":`"$Cli`",`"So`":`"linux`"}" -Headers @{ 'X-MaisDetect' = '1' } -UseBasicParsing; $sh = if ($x.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($x.Content) } else { $x.Content }
  $an = [regex]::Match($sh, "MD_TOKEN='(md_[^']+)'").Groups[1].Value; "token de analise: $($an.Length)"
  "analise sobre a PC1: $(Pega '/api/coleta' (Coleta 'PC1' 99) $an)"; "analise da PC2: $(Pega '/api/coleta' (Coleta 'PC2' 70) $an)"; "analise nao troca: $(Pega '/api/troca' '{"Maquina":"PC2"}' $an)"
  $d = Invoke-RestMethod "$C/api/cliente?id=$Cli" -Headers @{ 'X-MaisDetect' = '1' }; $d.Maquinas | Select-Object Maquina, Pontuacao | Format-Table -AutoSize; Get-ChildItem "$dc\clientes\$Cli\maquinas" | Select-Object Name }
Nota '04-lentos' { $l = foreach ($i in 1..25) { $k = New-Object Net.Sockets.TcpClient('localhost', 8800); $b = [Text.Encoding]::ASCII.GetBytes("POST /api/coleta HTTP/1.1`r`nHost: localhost:8800`r`nAuthorization: Bearer $Tok`r`nContent-Length: 5000`r`n`r`n{"); $k.GetStream().Write($b, 0, $b.Length); $k }
  Start-Sleep 2; $t0 = Get-Date; "com 25 envios parados: $(Pega '/saude') em $([int]((Get-Date) - $t0).TotalMilliseconds) ms"; "outra maquina: $(Pega '/api/coleta' (Coleta 'PC3' 60) $Tok)"
  $k = New-Object Net.Sockets.TcpClient('localhost', 8800); $b = [Text.Encoding]::ASCII.GetBytes("POST /api/login HTTP/1.1`r`nHost: localhost:8800`r`nContent-Length: 500`r`n`r`n{"); $k.GetStream().Write($b, 0, $b.Length); Start-Sleep 1
  $t0 = Get-Date; "com login parado: $(Pega '/saude') em $([int]((Get-Date) - $t0).TotalMilliseconds) ms"; Start-Sleep 125; "depois de 2 min: $(Pega '/api/coleta' (Coleta 'PC1' 51) $Tok)"; $l | ForEach-Object { $_.Close() }; $k.Close(); Start-Sleep 2; "depois de fechar: $(Pega '/saude')" }
Nota '05-lista-estragada' { [void](Pega '/api/clientes' '{"Nome":"Segundo"}'); Get-ChildItem $dc -Filter 'clientes.json*' | Format-Table Name, Length; [IO.File]::WriteAllText("$dc\clientes.json", '[{"Id":'); Reinicia
  "PC1 com o mesmo token: $(Pega '/api/coleta' (Coleta 'PC1' 52) $Tok)"; Pega '/api/clientes'; Get-ChildItem $dc -Filter 'clientes.json*' | Format-Table Name, Length }
Copy-Item "$dc\central.log" "$s\central-log.txt" -ErrorAction SilentlyContinue
exit 0
