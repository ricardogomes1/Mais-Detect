param([string]$Caso = 'ips')
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
$s = Join-Path $raiz 'saida'; New-Item -ItemType Directory $s -Force | Out-Null
function Nota($n, $b) { $t = ''; try { $t = & $b 2>&1 | Out-String -Width 300 } catch { $t = "ERRO: $_" }; [IO.File]::WriteAllText((Join-Path $s "$n.txt"), $t); Write-Host "== $n"; Write-Host $t }
Nota '01-preparo' {
  "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion)"
  wevtutil sl Security /ms:1073741824
  auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable
  net accounts /lockoutthreshold:0
  net user testeips 'Xk9!teste-ips' /add
  Add-Type @"
using System; using System.Runtime.InteropServices;
public static class Lg { [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LogonUser(string u,string d,string p,int t,int v,out IntPtr h);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 public static int Varios(string u,string p,int n,int seg){ int k=0; var t=DateTime.Now; for(int i=0;i<n&&(DateTime.Now-t).TotalSeconds<seg;i++){ IntPtr h; if(LogonUser(u,".",p,3,0,out h)){k++;CloseHandle(h);} } return k; } }
"@
  1..5 | ForEach-Object { netsh interface ipv4 add address name=1 addr=10.99.0.$_ mask=255.255.255.255 }; Start-Sleep 5
  "rede: $(Test-NetConnection github.com -Port 443 -InformationLevel Quiet)"
}
Nota '02-gerar-eventos' {
  function Smb($n, $senha, $u) { $lim = (Get-Date).AddSeconds(60); foreach ($i in 1..$n) { if ((Get-Date) -gt $lim) { "parou em $i"; break } foreach ($k in 1..5) { net use "\\10.99.0.$k\IPC$" $senha "/user:$u" 2>&1 | Out-Null; net use "\\10.99.0.$k\IPC$" /delete /y 2>&1 | Out-Null } } }
  $t0 = Get-Date; Smb 40 'Xk9!teste-ips' "$env:COMPUTERNAME\testeips"; "SMB certo: $(((Get-Date)-$t0).TotalSeconds) s"
  $t0 = Get-Date; Smb 20 'errada' "$env:COMPUTERNAME\naoexiste"; "SMB errado: $(((Get-Date)-$t0).TotalSeconds) s"
  $t0 = Get-Date; "logons sem IP: $([Lg]::Varios('testeips','Xk9!teste-ips',40000,90)) em $(((Get-Date)-$t0).TotalSeconds) s"
  Start-Sleep 5; Get-WinEvent -ListLog Security | Format-List RecordCount, FileSize
}
function Copia($de, $nome) { $p = Join-Path $env:TEMP $nome; Copy-Item (Join-Path $de 'mais-detect-protect') $p -Recurse -Force; $f = "$p\MaisDetect.Protect.psm1"; $x = [IO.File]::ReadAllText($f)
  # Os IPs do teste sao desta maquina: tira so o filtro de IP local, igual nas duas versoes
  $y = $x.Replace('if ($Locais -contains $ip) { return }', ''); if ($x -eq $y) { 'NAO TROCOU' }; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true))); }
Nota '03-copias' { Copia "$raiz\velha" 'velha'; Copia $raiz 'nova' }
$m = Join-Path $env:TEMP 'medir.ps1'
@'
param($Nome, [hashtable]$Mais = @{}, [int]$Max = 0, [int]$Seg = 0, [switch]$Lista)
if ($Max) { $Mais.MaxEventos = $Max }; if ($Seg) { $Mais.Segundos = $Seg }
$sw = [Diagnostics.Stopwatch]::StartNew(); Import-Module "$env:TEMP\$Nome\MaisDetect.Protect.psd1"; $carga = $sw.ElapsedMilliseconds
$sw.Restart(); $r = Get-MDConnectedIp -Dias 7 @Mais; "$Nome carga $carga ms, busca $($sw.ElapsedMilliseconds) ms, $(@($r.Lista).Count) IPs"; $r.Avisos
if ($Lista) { $r.Lista | Format-Table Ip,Situacao,Logons,Conexoes,Falhas24h,Origens,Detalhes -AutoSize -Wrap | Out-String -Width 280 }
'@ | Set-Content $m -Encoding UTF8
function Medir { powershell.exe -NoProfile -ExecutionPolicy Bypass -File $m @args }
Nota '04-nova' { Medir nova -Lista; Medir nova; Medir nova }
Nota '05-velha' { Medir velha -Lista; Medir velha; Medir velha }
Nota '05b-velha-sem-limite' { Medir velha -Max 200000 -Lista }
Nota '06-prazo-curto' { $t0 = Get-Date; Medir nova -Seg 2 -Lista; "processo todo: $(((Get-Date)-$t0).TotalSeconds) s" }
Nota '07-painel-ocupado' {
  New-Item -ItemType Directory 'C:\ProgramData\MaisDetect' -Force | Out-Null; '{"Cliente":"Teste","ProtecaoAutomatica":false}' | Set-Content 'C:\ProgramData\MaisDetect\config.json' -Encoding UTF8
  $l = Join-Path $env:TEMP 'lenta'; New-Item -ItemType Directory $l -Force | Out-Null; Copy-Item "$raiz\mais-detect", "$raiz\mais-detect-protect" $l -Recurse
  $a = "$l\mais-detect\MaisDetect.ps1"; $x = [IO.File]::ReadAllText($a); $y = $x -replace '(?m)^function Get-ContasJson[^\r\n]*\{', "`$0`r`n    Start-Sleep -Seconds 45"; "trocou: $($x -ne $y)"; [IO.File]::WriteAllText($a, $y, (New-Object Text.UTF8Encoding($true)))
  $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$a`" -Servico -Porta 8791" -PassThru -WindowStyle Hidden
  $u = 'http://localhost:8791'; foreach ($i in 1..60) { try { $null = Invoke-WebRequest "$u/api/status" -UseBasicParsing -TimeoutSec 5; "subiu em $i"; break } catch { Start-Sleep 1 } }
  Start-Sleep 10
  $job = Start-Job { param($u) $t0 = Get-Date; $r = try { (Invoke-WebRequest "$u/api/contas" -UseBasicParsing -TimeoutSec 200).StatusCode } catch { "$_" }; "contas: $r em $([int]((Get-Date)-$t0).TotalSeconds) s" } -ArgumentList $u
  Start-Sleep 4
  foreach ($i in 1..3) { $t0 = Get-Date; $r = try { (Invoke-WebRequest "$u/api/protecao/descobrir" -Method Post -Body '{}' -Headers @{'X-MaisDetect'='1'} -UseBasicParsing -TimeoutSec 60).Content } catch { "FALHOU $_" }; "clique $i com painel preso: $([int]((Get-Date)-$t0).TotalMilliseconds) ms: $($r.Substring(0, [Math]::Min(500, $r.Length)))" }
  $job | Wait-Job -Timeout 80 | Receive-Job; Stop-Process -Id $p.Id -Force }
exit 0
