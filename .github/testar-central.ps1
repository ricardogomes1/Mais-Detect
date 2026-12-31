# Central 0.4.3 num Windows de verdade: senha sempre, trocar a senha, envios lentos, token de analise e lista de clientes estragada.
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
$s = Join-Path $raiz 'saida'; New-Item -ItemType Directory $s -Force | Out-Null
$C = 'http://localhost:8800'; $W = New-Object Microsoft.PowerShell.Commands.WebRequestSession; $S1 = 'Primeira#2026'; $S2 = 'Segunda#2026x'; $dc = 'C:\ProgramData\MaisDetectCentral'; $Pw = 'Md!' + [guid]::NewGuid().ToString('N').Substring(0, 9)
function Nota($n, $b) { $t0 = Get-Date; $t = & { try { & $b } catch { "ERRO: $_" } } 2>&1 | Out-String -Width 300; [IO.File]::WriteAllText("$s\$n.txt", "$t`r`n($([int]((Get-Date) - $t0).TotalSeconds) s)", [Text.Encoding]::UTF8) }
function Pega($r, $corpo, $tok) {
  $a = @{ Uri = "$C$r"; UseBasicParsing = $true; TimeoutSec = 30; WebSession = $W; Headers = @{ 'X-MaisDetect' = '1' } }
  if ($tok) { $a.Headers['Authorization'] = "Bearer $tok" }
  if ($corpo) { $a.Method = 'Post'; $a.Body = [Text.Encoding]::UTF8.GetBytes($corpo); $a.ContentType = 'application/json' }
  try { $x = Invoke-WebRequest @a; "$([int]$x.StatusCode) $(([string]$x.Content).Substring(0, [Math]::Min(900, ([string]$x.Content).Length)))" }
  catch { $k = $_.Exception.Response; if ($k) { "$([int]$k.StatusCode)" } else { "SEM RESPOSTA $_" } } }
function Entra($s) { $corpo = '{"Senha":"' + $s + '"}'; "login: " + (Pega '/api/login' $corpo) }
# Digita numa janela de console de verdade: Read-Host -AsSecureString nao le entrada redirecionada
Add-Type -AssemblyName System.Windows.Forms
Add-Type 'using System;using System.Runtime.InteropServices;public static class Jan{[DllImport("user32.dll")]public static extern bool SetForegroundWindow(IntPtr h);[DllImport("user32.dll")]public static extern IntPtr GetForegroundWindow();}'
function Foto($n) { $b = [Windows.Forms.SystemInformation]::VirtualScreen; $i = New-Object Drawing.Bitmap $b.Width, $b.Height; $g = [Drawing.Graphics]::FromImage($i); $g.CopyFromScreen(0, 0, 0, 0, $i.Size); $i.Save("$s\$n.png") }
function Digita($p, $linhas, $foto) { Start-Sleep 6; $w = New-Object -ComObject WScript.Shell; foreach ($l in $linhas) { $ok = $w.AppActivate($p.Id); Start-Sleep -Milliseconds 500; [Windows.Forms.SendKeys]::SendWait(($l -replace '([#+^%~(){}\[\]])', '{$1}') + '{ENTER}'); Start-Sleep 2; "digitou ($ok)" }; Foto $foto }
function Instala($linhas, $foto) { $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$raiz\mais-detect-central\Instalar-Central.ps1`" -UrlPublica https://127.0.0.1:8443" -PassThru; $null = $p.Handle; Digita $p $linhas $foto; "terminou $($p.WaitForExit(120000)) codigo $($p.ExitCode)"; foreach ($i in 1..30) { if ((Pega '/saude') -like '200*') { break }; Start-Sleep 1 }; Pega '/saude' }
function Reinicia { Stop-ScheduledTask 'Mais Detect Central'; Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*Servidor-Central.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Start-Sleep 2; Start-ScheduledTask 'Mais Detect Central'; foreach ($i in 1..30) { if ((Pega '/saude') -like '200*') { break }; Start-Sleep 1 } }
function Coleta($m, $p) { "{`"Maquina`":`"$m`",`"Cliente`":`"x`",`"Agente`":`"0.35`",`"Pontuacao`":$p,`"DataColeta`":`"$((Get-Date).ToUniversalTime().ToString('o'))`",`"Resultados`":[]}" }

Nota '00-preparo' { "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion)"; net user ricteste $Pw /add | Out-Null; New-Item -ItemType Directory C:\md -Force | Out-Null; icacls C:\md /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
  @'
param($porta)
function P($u) { try { $x = Invoke-WebRequest $u -UseBasicParsing -TimeoutSec 20; "$([int]$x.StatusCode)" } catch { if ($_.Exception.Response) { "$([int]$_.Exception.Response.StatusCode)" } else { "SEM RESPOSTA $_" } } }
"$env:USERNAME localhost $(P 'http://localhost:8800/api/visao') saude $(P 'http://localhost:8800/saude')" | Set-Content "C:\md\$env:USERNAME.txt"
'@ | Set-Content C:\md\abre.ps1 }
Nota '01-instalar' {
  "-- senhas diferentes e curta: cancela sem instalar"; $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$raiz\mais-detect-central\Instalar-Central.ps1`"" -PassThru; $null = $p.Handle; Digita $p @('Primeira#2026', 'Outra#2026xx', 'curta', 'curta', 'curta', 'curta') '01a-cancelar'; "terminou $($p.WaitForExit(60000)) codigo $($p.ExitCode)"
  "pasta do programa: $(Test-Path 'C:\Program Files\MaisDetectCentral') tarefa: $([bool](Get-ScheduledTask 'Mais Detect Central' -ErrorAction SilentlyContinue))"
  "-- instalar criando a senha"; Instala @($S1, $S1) '01b-senha'
  "sem entrar: $(Pega '/api/visao')"; "errada: $(Entra 'errada-errada')"; Entra $S1; "depois de entrar: $(Pega '/api/visao')" }
Nota '02-atualizar-e-trocar' {
  "-- vinha da 0.4.2 (sem senha no servidor), mantem a senha com Enter"; $j = Get-Content "$dc\config.json" -Raw | ConvertFrom-Json; $h = $j.SenhaHash; $j.SenhaNoServidor = $false; [IO.File]::WriteAllText("$dc\config.json", ($j | ConvertTo-Json -Compress))
  Instala @('') '02a-manter'; $j = Get-Content "$dc\config.json" -Raw | ConvertFrom-Json; "pede: $($j.SenhaNoServidor) mesma senha: $($j.SenhaHash -eq $h) url: $($j.UrlPublica)"; "sem entrar: $(Pega '/api/visao')"; Entra $S1
  "-- de novo por cima: nao pergunta nada"; Instala @() '02b-de-novo'
  "-- trocar pelo menu Iniciar"; Entra $S1; $at = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Trocar senha da Mais Detect Central.lnk'; "atalho: $(Test-Path $at)"
  $l = (New-Object -ComObject WScript.Shell).CreateShortcut($at); $p = Start-Process $l.TargetPath -ArgumentList $l.Arguments -PassThru; $null = $p.Handle; Digita $p @($S2, $S2) '02c-trocar'; "terminou $($p.WaitForExit(60000)) codigo $($p.ExitCode)"; foreach ($i in 1..30) { if ((Pega '/saude') -like '200*') { break }; Start-Sleep 1 }
  "sessao antiga: $(Pega '/api/visao')"; "senha antiga: $(Entra $S1)"; "senha nova: $(Entra $S2)"; Pega '/api/visao' }
Nota '02d-bloqueio-por-usuario' {
  @'
function P($n) { try { $x = Invoke-WebRequest 'http://localhost:8800/api/login' -Method Post -Body '{"Senha":"errada-errada"}' -Headers @{ 'X-Forwarded-For' = "9.9.9.$n" } -UseBasicParsing -TimeoutSec 20; "$([int]$x.StatusCode)" } catch { if ($_.Exception.Response) { "$([int]$_.Exception.Response.StatusCode)" } else { "SEM RESPOSTA $_" } } }
"$env:USERNAME: $((1..7 | ForEach-Object { P $_ }) -join ' ')" | Set-Content C:\md\erra.txt
'@.Replace('$env:USERNAME:', '${env:USERNAME}:') | Set-Content C:\md\erra.ps1
  $cr = New-Object pscredential("$env:COMPUTERNAME\ricteste", (ConvertTo-SecureString $Pw -AsPlainText -Force))
  $p = Start-Process powershell.exe -Credential $cr -WorkingDirectory C:\md -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File C:\md\erra.ps1' -PassThru; $null = $p.WaitForExit(60000); Get-Content C:\md\erra.txt
  "eu, depois dos erros dele: $(Entra $S2)"; Get-Content "$dc\central.log" | Select-String 'Login' | Select-Object -Last 4 }
Nota '03-envios' { $r = (Pega '/api/clientes' '{"Nome":"Padaria"}').Substring(4) | ConvertFrom-Json; $script:Tok = $r.Token; $script:Ana = ""; $script:Cli = $r.Id
  "coleta: $(Pega '/api/coleta' (Coleta 'PC1' 50) $Tok)"; "token errado: $(Pega '/api/coleta' (Coleta 'PC1' 50) ($Tok + 'x'))"; "troca: $(Pega '/api/troca' '{"Maquina":"PC1"}' $Tok)"
  $x = Invoke-WebRequest "$C/api/clientes/instalador" -Method Post -Body "{`"Id`":`"$Cli`",`"So`":`"linux`"}" -Headers @{ 'X-MaisDetect' = '1' } -WebSession $W -UseBasicParsing; $sh = if ($x.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($x.Content) } else { $x.Content }
  $an = [regex]::Match($sh, "MD_TOKEN='(md_[^']+)'").Groups[1].Value; $script:Ana = $an; "token de analise: $($an.Length)"
  "analise sobre a PC1: $(Pega '/api/coleta' (Coleta 'PC1' 99) $an)"; "analise da PC2: $(Pega '/api/coleta' (Coleta 'PC2' 70) $an)"; "analise nao troca: $(Pega '/api/troca' '{"Maquina":"PC2"}' $an)"
  $d = Invoke-RestMethod "$C/api/cliente?id=$Cli" -WebSession $W -Headers @{ 'X-MaisDetect' = '1' }; $d.Maquinas | Select-Object Maquina, Pontuacao | Format-Table -AutoSize; Get-ChildItem "$dc\clientes\$Cli\maquinas" | Select-Object Name }
Nota '03b-vacina' { $sha = 'ab' * 32; $v = { param($m, $l, $k) Pega '/api/troca' (@{ Maquina = $m; Serie = ''; Cursor = 0; Vacinas = @($l); VacinaMarca = $k } | ConvertTo-Json -Depth 5 -Compress) $Tok }
  $i = @{ Sha = $sha; Tamanho = 90000; Nome = 'wa2b4e.exe' }; "origem: $(& $v 'V1' @($i, @{ Sha = '../x'; Tamanho = 5; Nome = 'lixo' }) '')"; $r = & $v 'V2' @() ''; "outra maquina: $r"; $m = ($r.Substring(4) | ConvertFrom-Json).VacinaMarca; "sem mudanca: $(& $v 'V2' @() $m)"
  $k = (Pega '/api/clientes' '{"Nome":"Vizinho"}').Substring(4) | ConvertFrom-Json; $z = '{"Maquina":"Z1","Vacinas":[],"VacinaMarca":""}'; "outro cliente: $(Pega '/api/troca' $z $k.Token)"; "origem liberou: $(& $v 'V1' @() '')"; "outra maquina depois: $(& $v 'V2' @() $m)" }
Nota '04-lentos' { $l = foreach ($i in 1..25) { $k = New-Object Net.Sockets.TcpClient('localhost', 8800); $b = [Text.Encoding]::ASCII.GetBytes("POST /api/coleta HTTP/1.1`r`nHost: localhost:8800`r`nAuthorization: Bearer $Ana`r`nContent-Length: 5000`r`n`r`n{"); $k.GetStream().Write($b, 0, $b.Length); $k }
  Start-Sleep 2; $t0 = Get-Date; "com 25 envios parados: $(Pega '/saude') em $([int]((Get-Date) - $t0).TotalMilliseconds) ms"; "outra maquina: $(Pega '/api/coleta' (Coleta 'PC3' 60) $Tok)"
  $k = New-Object Net.Sockets.TcpClient('localhost', 8800); $b = [Text.Encoding]::ASCII.GetBytes("POST /api/login HTTP/1.1`r`nHost: localhost:8800`r`nContent-Length: 500`r`n`r`n{"); $k.GetStream().Write($b, 0, $b.Length); Start-Sleep 1
  $t0 = Get-Date; "com login parado: $(Pega '/saude') em $([int]((Get-Date) - $t0).TotalMilliseconds) ms"; Start-Sleep 125; "depois de 2 min: $(Pega '/api/coleta' (Coleta 'PC1' 51) $Tok)"; $l | ForEach-Object { $_.Close() }; $k.Close(); Start-Sleep 2; "depois de fechar: $(Pega '/saude')" }
Nota '05-lista-estragada' { [void](Pega '/api/clientes' '{"Nome":"Segundo"}'); Get-ChildItem $dc -Filter 'clientes.json*' | Format-Table Name, Length; [IO.File]::WriteAllText("$dc\clientes.json", '[{"Id":'); Reinicia; Entra $S2
  "PC1 com o mesmo token: $(Pega '/api/coleta' (Coleta 'PC1' 52) $Tok)"; Pega '/api/clientes'; Get-ChildItem $dc -Filter 'clientes.json*' | Format-Table Name, Length }
Nota '06-desinstalar' { $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$raiz\mais-detect-central\Instalar-Central.ps1`" -Desinstalar" -PassThru; $null = $p.WaitForExit(60000); "atalho: $(Test-Path 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Trocar senha da Mais Detect Central.lnk') dados: $(Test-Path $dc)" }
Copy-Item "$dc\central.log" "$s\central-log.txt" -ErrorAction SilentlyContinue
exit 0
