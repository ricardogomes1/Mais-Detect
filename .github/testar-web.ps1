param([string]$Caso = 'final')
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

# Situação do motor pelo processo e pelo pulso
function Motor { @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -match 'MaisDetect\.ps1' -and $_.CommandLine -match '-Servico' }) }
function Vivo { try { (Invoke-WebRequest "$U/api/pulso" -UseBasicParsing -TimeoutSec 3).Content } catch { '' } }
function Ate-Voltar($max) { $t0 = Get-Date; while (((Get-Date) - $t0).TotalSeconds -lt $max) { if (Vivo) { return "voltou em $([int]((Get-Date) - $t0).TotalSeconds) s" }; Start-Sleep 1 }; "NAO VOLTOU em $max s" }
function Digitar($t) { $w = Janela; $c = New-Object Windows.Automation.PropertyCondition($AE::IsPasswordProperty, $true); $e = $w.FindFirst($TS::Descendants, $c); if (-not $e) { return 'NAO ACHEI campo de senha' }; $e.SetFocus(); Start-Sleep -Milliseconds 300; [Windows.Forms.SendKeys]::SendWait($t); 'digitou' }
function Abre-Janela { if (-not (Janela 2)) { Start-Process explorer.exe '"C:\Users\Public\Desktop\Mais Detect.lnk"' }; "janela: $([bool](Janela 60))"; Start-Sleep 4 }
Add-Type 'using System; using System.Runtime.InteropServices; public static class Nt { [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h); }'
Nota '00-preparo' { "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion)"
  foreach ($f in "$raiz\mais-detect\MaisDetect.ps1") { $x = [IO.File]::ReadAllText($f); $y = $x.Replace($Senha, $Senha + ' return ($Senha -eq ''teste'')'); "senha: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true))) }; New-Item -ItemType Directory 'C:\md' -Force | Out-Null
  New-Item -ItemType Directory $d -Force | Out-Null; '{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8 }
$pg = "$env:ProgramFiles\MaisDetect\programa"
function Procs { Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'MaisDetect*' -or ($_.Name -eq 'powershell.exe' -and $_.CommandLine -match 'MaisDetect') } | ForEach-Object { $ds = ''; try { $ds = [Diagnostics.FileVersionInfo]::GetVersionInfo($_.ExecutablePath).FileDescription } catch {}; "$($_.ProcessId) $($_.Name) [$ds] $($_.CommandLine)" } }
function Tarefas { foreach ($t in Get-ScheduledTask | Where-Object { "$($_.TaskPath)$($_.TaskName)" -match 'Mais ?Detect' }) { "$($t.TaskName) [$($t.State)] $($t.Actions[0].Execute)" } }
function Atalho { (New-Object -ComObject WScript.Shell).CreateShortcut('C:\Users\Public\Desktop\Mais Detect.lnk').TargetPath }
function Protege { $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $false }; $t0 = Get-Date; while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; Espera-Sentinela }
function Vivos { foreach ($i in 1..80) { if (Vivo) { return "voltou em $($i * 3) s" }; Start-Sleep 3 }; 'NAO VOLTOU' }
function Mata($n) { Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match $n -and $_.Name -match '^(powershell|MaisDetect)' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force } }
$C = 'http://localhost:8800'; $dc = 'C:\ProgramData\MaisDetectCentral'
function Pega($n, $uri, $par = @{}) { $a = @{ Uri = $uri; UseBasicParsing = $true; TimeoutSec = 30 } + $par; try { $r = Invoke-WebRequest @a; "$($r.StatusCode) $n" } catch { $c = 0; try { $c = [int]$_.Exception.Response.StatusCode } catch {}; if ($c) { "$c $n" } else { "ERRO $n $($_.Exception.Message)" } } }
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; [Net.ServicePointManager]::ServerCertificateValidationCallback = $null
Add-Type 'using System.Net; public static class Ct { public static void Solta() { ServicePointManager.ServerCertificateValidationCallback = delegate { return true; }; } }'; [Ct]::Solta()
function Central($pasta, $n, $extra = '') { $t0 = Get-Date; $p = Start-Process cmd.exe -ArgumentList "/c powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$pasta\mais-detect-central\Instalar-Central.ps1`" -UrlPublica https://127.0.0.1:8443 $extra < NUL > `"$s\$n.txt`" 2>&1" -PassThru -WindowStyle Hidden; $null = $p.Handle; if ($p.WaitForExit(120000)) { "codigo $($p.ExitCode) em $([int]((Get-Date)-$t0).TotalSeconds) s" } else { 'NAO TERMINOU' }; Get-Content "$s\$n.txt" -Tail 8; foreach ($i in 1..20) { try { (Invoke-WebRequest "$C/saude" -UseBasicParsing -TimeoutSec 5).Content; break } catch { Start-Sleep 1 } } }
function Cfg-Central($h) { $c = Get-Content "$dc\config.json" -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($k in $h.Keys) { $c | Add-Member NoteProperty $k $h[$k] -Force }; [IO.File]::WriteAllText("$dc\config.json", ($c | ConvertTo-Json -Compress)) ; Stop-ScheduledTask 'Mais Detect Central'; Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*Servidor-Central.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Start-Sleep 2; Start-ScheduledTask 'Mais Detect Central'; Start-Sleep 8 }
function Acessos($tok) {
  Pega 'painel local' "$C/"; Pega 'visao local sem senha' "$C/api/visao"
  Pega 'visao com CF-Ray' "$C/api/visao" @{ Headers = @{ 'CF-Ray' = '1' } }; Pega 'visao com X-Forwarded-For' "$C/api/visao" @{ Headers = @{ 'X-Forwarded-For' = '1.2.3.4' } }
  Pega 'POST local sem o cabecalho' "$C/api/clientes" @{ Method = 'Post'; Body = '{"Nome":"x"}' }
  Pega 'https /saude' 'https://127.0.0.1:8443/saude'; Pega 'https painel' 'https://127.0.0.1:8443/'; Pega 'https visao' 'https://127.0.0.1:8443/api/visao'
  Pega 'https coleta sem token' 'https://127.0.0.1:8443/api/coleta' @{ Method = 'Post'; Body = '{}' }
  if ($tok) { Pega 'https coleta com token' 'https://127.0.0.1:8443/api/coleta' @{ Method = 'Post'; Headers = @{ Authorization = "Bearer $tok" }; Body = [Text.Encoding]::UTF8.GetBytes('{"Maquina":"SRV-REAL","Pontuacao":74,"DataColetaUtc":"' + [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') + '","Resumo":{"Critico":1,"Alerta":1},"Achados":[{"Status":"Critico","Categoria":"Rede","Item":"RDP exposto","Detalhe":"Porta 3389 aberta","Recomendacao":"Restringir"}],"Inventario":{"Sistema":{"SO":"Windows Server","Versao":"10.0"}}}') } } }
Nota '10-central-velha' { New-Item -ItemType Directory $dc -Force | Out-Null
  $sal = [byte[]](1..16); $k = New-Object Security.Cryptography.Rfc2898DeriveBytes('senha-de-teste', $sal, 150000); $h = [Convert]::ToBase64String($k.GetBytes(32))
  [IO.File]::WriteAllText("$dc\config.json", (@{ Porta = 8800; Endereco = 'localhost'; SenhaHash = $h; SenhaSal = [Convert]::ToBase64String($sal); SenhaIteracoes = 150000; MinutosSemColeta = 60; PainelNaInternet = $false } | ConvertTo-Json -Compress))
  Central "$raiz\velha" 'central-velha'; Pega 'visao na 0.4.0' "$C/api/visao"
  $l = Invoke-WebRequest "$C/api/login" -Method Post -Body '{"Senha":"senha-de-teste"}' -SessionVariable ses -UseBasicParsing
  $r = Invoke-RestMethod "$C/api/clientes" -Method Post -Body '{"Nome":"Padaria Silva"}' -Headers @{ 'X-MaisDetect' = '1' } -WebSession $ses; $global:Tok = $r.Token; "cliente criado: $($r.Nome) token $([bool]$r.Token)"; Acessos $global:Tok }
function Pdf($n) { $t0 = Get-Date; try { $r = Invoke-WebRequest "$C/relatorio-maquina.pdf?id=padaria-silva&maq=SRV-REAL" -Headers @{ 'X-MaisDetect' = '1' } -WebSession $global:Ses -UseBasicParsing -TimeoutSec 150; "$n pdf $($r.RawContentLength) bytes" } catch { $x = "$($_.ErrorDetails.Message)"; if (-not $x) { try { $x = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream(), [Text.Encoding]::UTF8)).ReadToEnd() } catch {} }; "$n FALHOU $($_.Exception.Message) $x" }; "$([int]((Get-Date) - $t0).TotalSeconds) s"; Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Select-Object -First 3 | ForEach-Object { $_.CommandLine } }
Nota '10b-pdf-velha' { $global:Ses = New-Object Microsoft.PowerShell.Commands.WebRequestSession; $null = Invoke-WebRequest "$C/api/login" -Method Post -Body '{"Senha":"senha-de-teste"}' -WebSession $global:Ses -UseBasicParsing; Pdf 'velha 1'; Pdf 'velha 2' }
Nota '11-central-nova' { Central $raiz 'central-nova'; $k = Get-Content "$dc\config.json" -Raw | ConvertFrom-Json; "senha antiga guardada: $([bool]$k.SenhaHash); SenhaNoServidor $($k.SenhaNoServidor)"; Acessos $global:Tok
  $v = Invoke-RestMethod "$C/api/visao"; "clientes: $(@($v.Clientes).Count) maquinas $(@($v.Clientes)[0].Maquinas) semsenha $($v.SemSenha)" }
Nota '11b-pdf-nova' { $global:Ses = New-Object Microsoft.PowerShell.Commands.WebRequestSession; Pdf 'nova 1'; Pdf 'nova 2' }
Nota '15-edge-system' { New-Item -ItemType Directory C:\ed -Force | Out-Null; '<h1>oi</h1>' | Set-Content C:\ed\a.html
  $x = @(Get-ChildItem 'C:\Program Files*\Microsoft\Edge\Application\msedge.exe', 'C:\Program Files*\Google\Chrome\Application\chrome.exe' -ErrorAction SilentlyContinue); $x.FullName
  $q = 0; foreach ($e in $x) { foreach ($v in '--headless', '--headless=new', '--headless --no-sandbox', '--headless --virtual-time-budget=8000', '--headless --disable-gpu --no-first-run --disable-extensions --disable-background-networking --disable-sync --disable-features=msEdgeUpdate') { $q++
    $a = "$v --user-data-dir=C:\ed\p$q --print-to-pdf=C:\ed\$q.pdf file:///C:/ed/a.html"
    $o = @{ TaskName = "ed$q"; Action = (New-ScheduledTaskAction -Execute $e.FullName -Argument $a); Principal = (New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest) }
    Register-ScheduledTask @o -Force | Out-Null; $t0 = Get-Date; Start-ScheduledTask "ed$q"; while (((Get-Date) - $t0).TotalSeconds -lt 40 -and -not (Test-Path "C:\ed\$q.pdf")) { Start-Sleep -Milliseconds 500 }; $seg = [int]((Get-Date) - $t0).TotalSeconds; Start-Sleep 3; "$($e.Name) $v => $(Test-Path "C:\ed\$q.pdf") em $seg s; tarefa $((Get-ScheduledTask "ed$q").State) saida $((Get-ScheduledTaskInfo "ed$q").LastTaskResult)" } } }
foreach ($f in @(Get-ChildItem $d -Recurse -Include *.log) + @(Get-ChildItem $dc, "$dc.antes" -Filter *.log -ErrorAction SilentlyContinue)) { Copy-Item $f.FullName (Join-Path $s ("log-" + $f.Directory.Name + '-' + $f.Name + '.txt')) -ErrorAction SilentlyContinue }
exit 0
