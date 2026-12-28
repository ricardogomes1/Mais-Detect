param([string]$Caso = 'implanta')
$ErrorActionPreference = 'Continue'
$raiz = (Get-Location).Path
$s = Join-Path $raiz 'saida'; New-Item -ItemType Directory $s -Force | Out-Null
function Nota($n, $b) { $t0 = Get-Date; $t = ''; try { $t = & $b 2>&1 | Out-String -Width 300 } catch { $t = "ERRO: $_ $($_.ScriptStackTrace)" }; $t += "`r`n($([int]((Get-Date)-$t0).TotalSeconds) s)"; [IO.File]::WriteAllText((Join-Path $s "$n.txt"), $t); Write-Host "== $n"; Write-Host $t }
$d = 'C:\ProgramData\MaisDetect'; $U = 'http://localhost:8787'
function Le($r) { $c = Invoke-WebRequest "$U/$r" -UseBasicParsing -TimeoutSec 90; [Text.Encoding]::UTF8.GetString($c.RawContentStream.ToArray()) | ConvertFrom-Json }
function Estado { "pasta: $(Test-Path 'C:\Program Files\MaisDetect\MaisDetect.ps1')"; Get-ScheduledTask | Where-Object TaskName -like '*Mais*Detect*' | Format-Table TaskName, State -AutoSize
  "sobras: $(@(Get-ChildItem C:\ProgramData -Directory -Filter 'MaisDetect-*').Name -join ', ')"; try { "versao no painel: $((Invoke-WebRequest "$U/api/status" -UseBasicParsing -TimeoutSec 20).Headers['X-MaisDetect-Versao'])" } catch { 'painel fechado' } }
function Politica { $p = [IO.File]::ReadAllText("$d\policy.json") | ConvertFrom-Json; "cliente $($p.ClientId)/$($p.ClientName) livre $($p.Allowlist -join ',') regra7 $($p.Regras.Estagios.'7') essenciais $($p.Regras.Essenciais -join ',')" }
function Espera-Sentinela { foreach ($i in 1..50) { try { $p = Le 'api/protecao'; if ($p.Sentinela.Rodando -and -not $p.PrecisaAtualizar) { break } } catch {}; Start-Sleep 3 }; "sentinela $($p.Sentinela.Rodando) instalada $($p.Instalada)" }
$pw = 'T3ste-' + [Guid]::NewGuid().ToString('N')
Nota '00-preparo' {
  "$((Get-CimInstance Win32_OperatingSystem).Caption) PS $($PSVersionTable.PSVersion) controlador: "
  $f = "$raiz\mais-detect\MaisDetect.ps1"; $h = 'function Test-SenhaDesinstalar([string]$Senha) {'; $x = [IO.File]::ReadAllText($f); [IO.File]::WriteAllText($f, $x.Replace($h, $h + ' return ($Senha -ceq ''teste'')'), (New-Object Text.UTF8Encoding($true)))
  $f = "$raiz\mais-detect\implantacao\Instalar-Remoto.ps1"; $x = [IO.File]::ReadAllText($f); $y = $x.Replace('-Maximum 600', '-Maximum 3'); "espera curta: $($x -ne $y)"; [IO.File]::WriteAllText($f, $y, (New-Object Text.UTF8Encoding($true)))
  Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null; Set-Item WSMan:\localhost\Client\TrustedHosts '*' -Force
  net user mdadm $pw /add /y; net localgroup Administrators mdadm /add; net user mdcomum $pw /add /y
}
. "$raiz\mais-detect\MaisDetect.Implantacao.ps1"
$cred = New-Object pscredential("$env:COMPUTERNAME\mdadm", (ConvertTo-SecureString $pw -AsPlainText -Force))
$comum = New-Object pscredential("$env:COMPUTERNAME\mdcomum", (ConvertTo-SecureString $pw -AsPlainText -Force))
function Assert-MDDomainAdmin { }      # aqui nao ha dominio
Nota '01-pacote' {
  "controlador de dominio: $(Test-MDControlador)"
  $c = [pscustomobject]@{ Cliente = 'Empresa Teste'; Redes = @('10.99.0.0/24'); MesmosEstagios = $true; Central = $false; Alertas = $false; Chaves = $false }
  $pol = [pscustomobject]@{ Regras = [pscustomobject]@{ Estagios = [pscustomobject]@{ '7' = 'Observar' }; Essenciais = @('10.99.0.5') } }
  New-MDPacoteConteudo -Destino C:\pac\p -Config $c -ProtectDir "$raiz\mais-detect-protect" -Politica $pol -DirDados $d -ClientId 'empresa-teste'
  Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::CreateFromDirectory('C:\pac\p', 'C:\pac\maisdetect-0.25.0-X.zip')
  $script:pac = [pscustomobject]@{ Versao = '0.25.0'; Hash = (Get-MDHashPacote 'C:\pac\maisdetect-0.25.0-X.zip'); Pacote = 'maisdetect-0.25.0-X.zip'; Arquivo = 'C:\pac\maisdetect-0.25.0-X.zip' }
  $script:pac | Format-List; "$([int]((Get-Item $script:pac.Arquivo).Length/1KB)) KB"
}
$al = @([pscustomobject]@{ Nome = $env:COMPUTERNAME; Dns = $env:COMPUTERNAME })
function Direto($cr, $alvos, [hashtable]$x = @{}) { $a = [hashtable]::Synchronized(@{}); $h = @{ Credencial = $cr; Dominio = 1; Alvos = $alvos; Pacote = $script:pac; Andamento = $a }; foreach ($k in $x.Keys) { $h[$k] = $x[$k] }; Invoke-MDDeployDirect @h; foreach ($k in $a.Keys) { "$k => $($a[$k].Situacao) | $($a[$k].Versao) | $($a[$k].Mensagem)" } }
Nota '02-erros' { 'conta comum:'; Direto $comum $al; 'maquina que nao existe e IP que nao responde:'; Direto $cred @([pscustomobject]@{ Nome = 'NAOEXISTE'; Dns = 'naoexiste.invalid' }, [pscustomobject]@{ Nome = 'MUDA'; Dns = '10.255.255.1' }); Estado }
Nota '03-instalar-direto' { Direto $cred $al; Estado; Politica }
Nota '04-depois' { Espera-Sentinela; Politica; [IO.File]::ReadAllText("$d\implantacao-resultado.json") }
Nota '05-de-novo' { Direto $cred $al }
Nota '06-desinstalar-senha-errada' { Direto $cred $al @{ Desinstalar = $true; Senha = (ConvertTo-SecureString 'errada' -AsPlainText -Force) }; Estado }
Nota '07-desinstalar' { Direto $cred $al @{ Desinstalar = $true; Senha = (ConvertTo-SecureString 'teste' -AsPlainText -Force) }; Estado }
# ---- Como a politica faz: tarefa SYSTEM, pacote e resultado por compartilhamento
Remove-Item "$d\policy.json" -Force -ErrorAction SilentlyContinue
function Pela-Tarefa($hash) {
  Copy-Item "$raiz\mais-detect\implantacao\Instalar-Remoto.ps1" C:\pac\Instalar-Remoto.ps1 -Force
  $srv = "\\$env:COMPUTERNAME"; $p2 = [pscustomobject]@{ Versao = '0.25.0'; Hash = $hash; Pacote = 'maisdetect-0.25.0-X.zip' }
  $arg = Get-MDDeployArgs $p2 $env:COMPUTERNAME "$srv\MaisDetectPacote$\Instalar-Remoto.ps1"
  # O XML da politica, com a tarefa de dentro dele
  $xml = [xml](Get-MDDeployTaskXml -Argumentos $arg); $e = $xml.ScheduledTasks.ImmediateTaskV2.Properties.Task.Actions.Exec
  $a = New-ScheduledTaskAction -Execute $e.Command -Argument $e.Arguments
  Register-ScheduledTask 'Mais Detect - Implantação' -Action $a -Principal (New-ScheduledTaskPrincipal -UserId S-1-5-18 -LogonType ServiceAccount -RunLevel Highest) -Force | Out-Null
  Remove-Item "C:\sta\*" -Force; Start-ScheduledTask 'Mais Detect - Implantação'
  foreach ($i in 1..100) { Start-Sleep 3; if (Test-Path "C:\sta\$env:COMPUTERNAME.json") { break } }
  Start-Sleep 2; Get-ChildItem C:\sta | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }; "codigo da tarefa: $((Get-ScheduledTaskInfo 'Mais Detect - Implantação').LastTaskResult)" }
Nota '08-politica-hash-trocado' { New-Item -ItemType Directory C:\sta -Force | Out-Null; icacls C:\sta /grant '*S-1-1-0:(OI)(CI)M' | Out-Null
  New-SmbShare MaisDetectPacote$ C:\pac -ReadAccess Everyone -EncryptData $true | Out-Null; New-SmbShare MaisDetectStatus$ C:\sta -FullAccess Everyone -EncryptData $true | Out-Null; Pela-Tarefa ('0' * 64); Estado }
Nota '09-politica' { Pela-Tarefa $script:pac.Hash; Espera-Sentinela; Estado; Politica; [IO.File]::ReadAllText("$d\implantacao-tarefa.json") }
Nota '10-politica-repetida' { Start-ScheduledTask 'Mais Detect - Implantação'; Start-Sleep 20; "codigo: $((Get-ScheduledTaskInfo 'Mais Detect - Implantação').LastTaskResult)"; Register-ScheduledTask 'Mais Detect - Implantação' -Xml (Export-ScheduledTask 'Mais Detect - Implantação') -Force | Out-Null; Start-Sleep 60
  (Le 'api/logs?Quantos=300').Itens | ForEach-Object { "$($_.Quando) | R$($_.Regra) | $($_.Acao) | $($_.Mensagem)" } }
Nota '11-atualizar-por-winrm-com-tudo-ligado' { $script:pac.Versao = '0.25.1'; Direto $cred $al; Start-Sleep 40; (Le 'api/logs?Quantos=300').Itens | Where-Object { $_.Regra } | ForEach-Object { "$($_.Quando) | R$($_.Regra) | $($_.Acao) | $($_.Origem) | $($_.Mensagem)" } }
Nota '12-senha-vazou' { $a = @(Get-ChildItem $d, C:\pac, C:\sta -Recurse -File | Where-Object { $_.Length -lt 20MB -and [IO.File]::Exists($_.FullName) } | Where-Object { try { $t = New-Object IO.StreamReader([IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite')); $x = $t.ReadToEnd().Contains($pw); $t.Close(); $x } catch { $false } }); "arquivos com a senha: $($a.Count) $($a.FullName -join ', ')" }
Copy-Item "$d\*.log" $s -ErrorAction SilentlyContinue
