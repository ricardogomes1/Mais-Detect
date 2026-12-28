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
  $f = "$raiz\mais-detect\MaisDetect.ps1"; $x = [IO.File]::ReadAllText($f); $y = $x.Replace($Senha, $Senha + ' return ($Senha -eq ''teste'')'); "senha: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true))); New-Item -ItemType Directory 'C:\md' -Force | Out-Null
  New-Item -ItemType Directory $d -Force | Out-Null; '{"Cliente":"Teste"}' | Set-Content "$d\config.json" -Encoding UTF8 }
Nota '01-instalar' { Instalar $raiz "`r`n`r`n`r`n" 'instalar'; $t0 = Get-Date
  $r = Manda 'api/protecao/instalar' @{ ClientName = 'Teste'; ClientId = 'teste'; Allowlist = @('10.99.0.0/24'); IntervaloMinutos = 5; SemListas = $true; SemRansomware = $false; SemMineracao = $true }; $r.Mensagem
  while ($r.Andamento -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep 3; $r = Le 'api/protecao/instalacao' }; Espera-Sentinela; "pausa: $(Test-Path "$d\guarda\pausa.txt")" }
Nota '02-trancado' { "status: $((Invoke-WebRequest "$U/api/status" -UseBasicParsing).Content)"; foreach ($r in 'api/estado', 'api/logs', 'api/recomendacoes', 'api/implantacao') { try { $c = Invoke-WebRequest "$U/$r" -UseBasicParsing; "$r ABERTO $($c.StatusCode)" } catch { "$r fechado: $_" } }
  "pulso: $(Vivo)"; "implantacao com senha: $((Le 'api/implantacao') | ConvertTo-Json -Compress -Depth 4)" }
Nota '03-janela-senha' { Get-Process msedge, chrome -ErrorAction SilentlyContinue | Stop-Process -Force; Abre-Janela; Foto '01-senha'; Digitar 'errada{ENTER}'; Start-Sleep 3; Foto '02-senha-errada'; Digitar 'teste{ENTER}'; Start-Sleep 7; Foto '03-aberta'
  Clicar 'Recomendações'; Start-Sleep 6; Foto '04-recomendacoes'; "menu implantacao fora do controlador: $([bool](Achar 'Implantação em rede'))" }
Nota '03b-opcao-da-senha' { "sem senha: $((Manda 'api/senhaabrir' @{ Ligada = $false }).Mensagem)"; "desligar: $((Manda 'api/senhaabrir' @{ Ligada = $false } 'teste').Mensagem)"; $script:Ses = ''; "estado sem entrar: $((Invoke-WebRequest "$U/api/estado" -UseBasicParsing).StatusCode)"
  foreach ($x in Motor) { Stop-Process -Id $x.ProcessId -Force }; Start-Sleep 5; Ate-Voltar 240; $w = Janela 2; if ($w) { $w.GetCurrentPattern([Windows.Automation.WindowPattern]::Pattern).Close() }; Start-Sleep 2; Abre-Janela; Start-Sleep 4; Foto '04b-abriu-sem-senha'; Clicar 'Sistema'; Start-Sleep 4; Foto '04c-sistema'
  "config: $([IO.File]::ReadAllText("$d\config.json"))"; "pausar sem senha: $((Manda 'api/bloqueio/automatica' @{ Ativa = $false }).Mensagem)"; "ligar: $((Manda 'api/senhaabrir' @{ Ligada = $true } 'teste').Mensagem)"; Start-Sleep 5; Foto '04d-trancou-de-novo' }
Nota '04-motor-encerrado' { Start-Sleep 60; $m = Motor; "processos: $(@($m).Count)"; foreach ($x in $m) { Stop-Process -Id $x.ProcessId -Force }; $t0 = Get-Date; Start-Sleep 5; Foto '05-parado'; Ate-Voltar 240; "total $([int]((Get-Date) - $t0).TotalSeconds) s" }
Nota '05-senha-com-motor-parado' { $w = Janela 2; if ($w) { $w.GetCurrentPattern([Windows.Automation.WindowPattern]::Pattern).Close() }; Start-Sleep 3; Abre-Janela; Start-Sleep 3
  foreach ($x in Motor) { Stop-Process -Id $x.ProcessId -Force }; Digitar 'teste{ENTER}'; Start-Sleep 6; Foto '06-senha-motor-parado'; Ate-Voltar 240; Start-Sleep 12; Foto '07-entrou-sozinha'; "entrou: $([bool](Achar 'Visão geral'))" }
Nota '06-motor-travado' { Start-Sleep 90; $m = @(Motor); "antes $($m.ProcessId -join ',')"; foreach ($x in $m) { $pr = Get-Process -Id $x.ProcessId; [Nt]::NtSuspendProcess($pr.Handle) }; Start-Sleep 5; "pulso travado: '$(Vivo)'"; Ate-Voltar 400; "depois $(@(Motor).ProcessId -join ',')" }
Nota '07-tudo-encerrado' { Start-Sleep 60; "todos os powershell do Mais Detect de uma vez"; foreach ($x in @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -match 'MaisDetect' -and $_.CommandLine -notmatch 'Janela' })) { Stop-Process -Id $x.ProcessId -Force -ErrorAction SilentlyContinue }; Ate-Voltar 420; Start-Sleep 30; Espera-Sentinela }
Nota '08-reinstalar' { Instalar $raiz "`r`n`r`n`r`n" 'instalar-2'; Start-Sleep 40; "motores: $(@(Motor).Count) pausa: $(Test-Path "$d\guarda\pausa.txt")" }
Nota '09-logs' { Mostra-Logs '' }
Nota '10-desinstalar' { $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"& '$env:ProgramFiles\MaisDetect\MaisDetect.ps1' -Desinstalar -SemNavegador -SenhaPronta (ConvertTo-SecureString 'teste' -AsPlainText -Force)`"" -RedirectStandardOutput "$s\desinstalar.txt" -PassThru; "terminou: $($p.WaitForExit(180000))"; Start-Sleep 90; "motores 1 min e meio depois: $(@(Motor).Count); pasta: $(Test-Path "$env:ProgramFiles\MaisDetect\MaisDetect.ps1"); pulso '$(Vivo)'"; Get-ScheduledTask | Where-Object { "$($_.TaskPath)$($_.TaskName)" -like '*Mais*Detect*' } | Format-Table TaskName, State; Get-Service *MaisDetect* | Format-Table Name, Status }
foreach ($f in Get-ChildItem $d -Recurse -Include *.log) { Copy-Item $f.FullName (Join-Path $s ("log-" + $f.Name + '.txt')) -ErrorAction SilentlyContinue }
Copy-Item "$env:LOCALAPPDATA\MaisDetect\janela.log" "$s\janela.txt" -ErrorAction SilentlyContinue
exit 0
