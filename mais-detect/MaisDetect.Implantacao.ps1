# Mais Detect - Implantação em rede. Carregado pelo MaisDetect.ps1 só em controlador de domínio.
# Instala o Mais Detect nas outras máquinas pela política do domínio (GPO) ou direto pelo PowerShell remoto (WinRM).
# A senha do administrador do domínio só existe na memória, como SecureString: nunca vai para arquivo, log ou linha de comando.

$script:MDImplDir = Join-Path $env:ProgramData 'MaisDetect-Implantacao'
$script:MDImplGpo = 'Mais Detect - Implantação'
$script:MDImplGrupo = 'MaisDetect-Implantacao'
$script:MDImplShare = 'MaisDetectPacote$'
$script:MDImplStatus = 'MaisDetectStatus$'
$script:MDImplPasta = $PSScriptRoot
if (-not $script:MDImplPasta) { $script:MDImplPasta = Split-Path -Parent $MyInvocation.MyCommand.Path }
$script:MDImplErros = @{ 20 = 'A instalação não terminou.'; 21 = 'O Mais Detect não respondeu depois de instalado.'; 22 = 'O pacote na rede foi alterado.'; 23 = 'Sem espaço no disco.'; 24 = 'O PowerShell é antigo.'; 25 = 'Configuração incompleta.' }

function Test-MDControlador {
    try { return ([int](Get-WmiObject Win32_OperatingSystem -Property ProductType -ErrorAction Stop).ProductType -eq 2) } catch { return $false }
}

function Get-MDDomainInfo {
    $r = [ADSI]'LDAP://localhost/RootDSE'
    $dn = [string]$r.Properties['defaultNamingContext'].Value
    if (-not $dn) { throw 'Não consegui ler o domínio neste servidor.' }
    $d = [ADSI]"LDAP://localhost/$dn"
    $sid = (New-Object Security.Principal.SecurityIdentifier([byte[]]$d.Properties['objectSid'].Value, 0)).Value
    return [pscustomobject]@{ Dn = $dn; Sid = $sid; Dominio = (($dn -split ',' | ForEach-Object { $_ -replace '^DC=', '' }) -join '.'); Servidor = [string]$r.Properties['dnsHostName'].Value }
}

# ------------------------------------------------------------------ computadores
function Get-MDDomainComputerRaw {
    param([string]$Dn)
    $b = New-Object DirectoryServices.DirectorySearcher([ADSI]"LDAP://localhost/$Dn")
    $b.PageSize = 1000
    $b.Filter = '(&(objectCategory=computer)(operatingSystem=*Windows*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
    foreach ($c in 'name', 'dNSHostName', 'distinguishedName', 'operatingSystem', 'lastLogonTimestamp', 'whenCreated', 'userAccountControl') { [void]$b.PropertiesToLoad.Add($c) }
    $todos = $b.FindAll()
    try {
        foreach ($x in $todos) {
            $p = $x.Properties
            $h = @{}
            foreach ($c in 'name', 'dnshostname', 'distinguishedname', 'operatingsystem', 'lastlogontimestamp', 'whencreated', 'useraccountcontrol') { $h[$c] = $null; if ($p[$c].Count -gt 0) { $h[$c] = $p[$c][0] } }
            $h
        }
    } finally { $todos.Dispose(); $b.Dispose() }
}

function ConvertTo-MDPastaDominio([string]$Dn) {
    # CN=PC1,OU=Financeiro,OU=Computadores,DC=x -> Computadores / Financeiro
    $partes = @([regex]::Split($Dn, '(?<!\\),') | Select-Object -Skip 1 | Where-Object { $_ -notmatch '^DC=' } | ForEach-Object { ($_ -replace '^(OU|CN)=', '') -replace '\\(.)', '$1' })
    [array]::Reverse($partes)
    return ($partes -join ' / ')
}

function Get-MDDomainComputer {
    param([Parameter(Mandatory)][string]$Dn, [datetime]$Agora = (Get-Date))
    foreach ($h in @(Get-MDDomainComputerRaw -Dn $Dn)) {
        $ult = $null
        if ($h['lastlogontimestamp']) { try { $ult = [DateTime]::FromFileTime([long]$h['lastlogontimestamp']) } catch { } }
        $criada = $null
        if ($h['whencreated']) { try { $criada = ([datetime]$h['whencreated']).ToLocalTime() } catch { } }
        $tipo = 'Estação'
        if ([string]$h['operatingsystem'] -match 'Server') { $tipo = 'Servidor' }
        if (([int]$h['useraccountcontrol'] -band 8192) -ne 0) { $tipo = 'Controlador' }
        # O domínio só atualiza essa data a cada 9 a 14 dias: o limite de 60 dias já conta com isso.
        $sem = ($ult -and ($Agora - $ult).TotalDays -gt 60) -or (-not $ult -and $criada -and ($Agora - $criada).TotalDays -gt 60)
        [pscustomobject]@{
            Nome = [string]$h['name']; Dns = [string]$h['dnshostname']; Dn = [string]$h['distinguishedname']; OU = (ConvertTo-MDPastaDominio ([string]$h['distinguishedname']))
            Windows = ([string]$h['operatingsystem'] -replace '^Windows ', '' -replace ' (Standard|Datacenter|Pro|Enterprise|Education|Essentials)\b.*$', ''); UltimoContato = $ult; Criada = $criada; Tipo = $tipo; SemContato = [bool]$sem
        }
    }
}

# ------------------------------------------------------------------ credencial
function Get-MDAdTokenSid {
    # Entra no domínio com a credencial e devolve os SIDs dos grupos da conta (inclui grupo dentro de grupo). Senha errada lança erro.
    param([pscredential]$Credencial, [string]$Dn)
    $nc = $Credencial.GetNetworkCredential()
    $conta = $nc.UserName
    $campo = 'sAMAccountName'
    if ($conta.Contains('@')) { $campo = 'userPrincipalName' }
    $modo = [DirectoryServices.AuthenticationTypes]::Secure -bor [DirectoryServices.AuthenticationTypes]::Sealing -bor [DirectoryServices.AuthenticationTypes]::Signing
    $raiz = New-Object DirectoryServices.DirectoryEntry("LDAP://localhost/$Dn", $Credencial.UserName, $nc.Password, $modo)
    try {
        $b = New-Object DirectoryServices.DirectorySearcher($raiz)
        $esc = [regex]::Replace($conta, '[\\*()\x00/]', { param($m) '\{0:x2}' -f [int][char]$m.Value })
        $b.Filter = "(&(objectCategory=person)(objectClass=user)($campo=$esc))"
        $u = $b.FindOne()
        if (-not $u) { throw 'Conta não encontrada neste domínio.' }
        $e = $u.GetDirectoryEntry()
        $e.RefreshCache([string[]]@('tokenGroups'))
        foreach ($g in $e.Properties['tokenGroups']) { (New-Object Security.Principal.SecurityIdentifier([byte[]]$g, 0)).Value }
    } finally { $raiz.Dispose() }
}

function Test-MDDomainAdmin {
    param([Parameter(Mandatory)][pscredential]$Credencial, [Parameter(Mandatory)][object]$Dominio)
    try { $sids = @(Get-MDAdTokenSid -Credencial $Credencial -Dn $Dominio.Dn) }
    catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        return [pscustomobject]@{ Ok = $false; Mensagem = "O domínio recusou essa conta: $($ex.Message)" }
    }
    if ($sids -contains "$($Dominio.Sid)-512" -or $sids -contains "$($Dominio.Sid)-519") { return [pscustomobject]@{ Ok = $true; Mensagem = '' } }
    return [pscustomobject]@{ Ok = $false; Mensagem = 'Essa conta não é administradora do domínio (grupo Admins. do Domínio).' }
}

function Assert-MDDomainAdmin([pscredential]$Credencial, [object]$Dominio) {
    $t = Test-MDDomainAdmin -Credencial $Credencial -Dominio $Dominio
    if (-not $t.Ok) { throw $t.Mensagem }
}

# ------------------------------------------------------------------ estado e pastas
function Set-MDPastaProtegida([string]$Pasta, [string[]]$Extra = @()) {
    if (-not (Test-Path -LiteralPath $Pasta)) { [void][IO.Directory]::CreateDirectory($Pasta) }
    $a = @($Pasta, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F') + $Extra
    & icacls.exe $a 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Não consegui proteger a pasta $Pasta." }
}

function Read-MDDeployState {
    $f = Join-Path $script:MDImplDir 'estado.json'
    if ([IO.File]::Exists($f)) { try { return ([IO.File]::ReadAllText($f) | ConvertFrom-Json) } catch { } }
    return [pscustomobject]@{ Versao = ''; Hash = ''; Pacote = ''; GpoId = ''; Modo = ''; Piloto = @(); Config = $null; Em = '' }
}

function Save-MDDeployState([object]$Estado) {
    if (-not (Test-Path -LiteralPath $script:MDImplDir)) { Set-MDPastaProtegida $script:MDImplDir }
    [IO.File]::WriteAllText((Join-Path $script:MDImplDir 'estado.json'), (ConvertTo-Json -InputObject $Estado -Depth 8 -Compress), (New-Object Text.UTF8Encoding($false)))
}

function Set-MDDeployShare {
    # Pacote: os computadores do domínio só leem. Resultados: cada computador cria e altera só o próprio arquivo, sem ver os outros.
    param([Parameter(Mandatory)][object]$Dominio)
    $pac = Join-Path $script:MDImplDir 'pacote'
    $sta = Join-Path $script:MDImplDir 'status'
    Set-MDPastaProtegida $script:MDImplDir
    $pcs = "*$($Dominio.Sid)-515"; $dcs = "*$($Dominio.Sid)-516"
    Set-MDPastaProtegida $pac @("${pcs}:(OI)(CI)RX", "${dcs}:(OI)(CI)RX")
    Set-MDPastaProtegida $sta @("${pcs}:(WD,RA,S)", "${dcs}:(WD,RA,S)", '*S-1-3-0:(OI)(IO)M')
    $adm = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value
    $gpc = (New-Object Security.Principal.SecurityIdentifier("$($Dominio.Sid)-515")).Translate([Security.Principal.NTAccount]).Value
    $gdc = (New-Object Security.Principal.SecurityIdentifier("$($Dominio.Sid)-516")).Translate([Security.Principal.NTAccount]).Value
    foreach ($c in @(@{ N = $script:MDImplShare; P = $pac; Ler = $true }, @{ N = $script:MDImplStatus; P = $sta; Ler = $false })) {
        $ja = Get-SmbShare -Name $c.N -ErrorAction SilentlyContinue
        if ($ja -and $ja.Path -ne $c.P) { throw "Já existe um compartilhamento $($c.N) apontando para outra pasta ($($ja.Path)). Remova ou renomeie antes de continuar." }
        if ($ja) { continue }
        $h = @{ Name = $c.N; Path = $c.P; FullAccess = $adm; EncryptData = $true; CachingMode = 'None'; Description = 'Mais Detect - Implantação em rede'; ErrorAction = 'Stop' }
        if ($c.Ler) { $h['ReadAccess'] = @($gpc, $gdc) } else { $h['ChangeAccess'] = @($gpc, $gdc) }
        New-SmbShare @h | Out-Null
    }
}

# ------------------------------------------------------------------ pacote
function Copy-MDPacoteItem([string]$De, [string]$Para) {
    if (Test-Path -LiteralPath $De -PathType Container) {
        foreach ($i in @(Get-ChildItem -LiteralPath $De -Force)) { Copy-MDPacoteItem $i.FullName (Join-Path $Para $i.Name) }
        return
    }
    if (-not [IO.File]::Exists($De)) { return }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Para))
    [IO.File]::Copy($De, $Para, $true)
}

function New-MDPacoteConteudo {
    <#
        Monta a pasta do pacote. Só entram arquivos do programa, por lista: nada de alertas.json, logs ou o que estiver solto na pasta.
        Chaves de API, alertas e token da Central só entram se marcados.
    #>
    param([Parameter(Mandatory)][string]$Destino, [Parameter(Mandatory)][object]$Config, [Parameter(Mandatory)][string]$ProtectDir, [object]$Politica, [string]$DirDados, [string]$ClientId)
    if (-not ([string]$Config.Cliente).Trim()) { throw 'Informe o nome do cliente.' }
    $det = Join-Path $Destino 'mais-detect'
    foreach ($n in 'MaisDetect.ps1', 'Ligar-SOC.ps1', 'MaisDetect.Rede.ps1', 'MaisDetect.Limpeza.ps1', 'MaisDetect.Implantacao.ps1', 'MaisDetect.Janela.ps1', 'Abrir-MaisDetect.cmd', 'Desinstalar-MaisDetect.cmd', 'Instalar-MaisDetect.cmd', 'janela', 'limpeza', 'implantacao', 'programa') { Copy-MDPacoteItem (Join-Path $script:MDImplPasta $n) (Join-Path $det $n) }
    foreach ($n in 'MaisDetect.ps1', 'MaisDetect.Janela.ps1', 'implantacao\Instalar-Remoto.ps1') { if (-not [IO.File]::Exists((Join-Path $det $n))) { throw "Falta um arquivo do Mais Detect neste servidor: $n. Instale de novo a partir do zip." } }
    $prot = Join-Path $det 'protect'
    foreach ($n in 'MaisDetect.Protect.psd1', 'MaisDetect.Protect.psm1', 'politicas') { Copy-MDPacoteItem (Join-Path $ProtectDir $n) (Join-Path $prot $n) }
    $psm = Join-Path $prot 'MaisDetect.Protect.psm1'
    if (-not [IO.File]::Exists($psm)) { throw 'Falta o módulo de proteção neste servidor. Instale de novo a partir do zip.' }
    if (-not $Config.Chaves) {
        $t = [IO.File]::ReadAllText($psm)
        $novo = [regex]::Replace($t, "(?m)^(\`$script:MDChavePadrao\w+\s*=\s*)'[^'\r\n]*'", "`$1''")
        # O texto mudou: uma assinatura antiga deixaria de valer e o Windows recusaria o arquivo.
        $novo = [regex]::Replace($novo, '(?s)\r?\n# SIG # Begin signature block.*$', "`r`n")
        if ($novo -match "(?m)^\`$script:MDChavePadrao\w+\s*=\s*'[^']") { throw 'Não consegui retirar as chaves de API do pacote.' }
        [IO.File]::WriteAllText($psm, $novo, (New-Object Text.UTF8Encoding($true)))
    }
    $est = New-Object psobject
    $ess = @()
    if ($Config.MesmosEstagios -and $Politica -and $Politica.Regras) {
        if ($Politica.Regras.Estagios) { $est = $Politica.Regras.Estagios }
        $ess = @($Politica.Regras.Essenciais | Where-Object { $_ })
    }
    $central = $null
    if ($Config.Central) {
        $f = Join-Path $DirDados 'central-envio.json'
        if (-not [IO.File]::Exists($f)) { throw 'O envio para a Central não está configurado neste servidor. Configure aqui primeiro ou desmarque essa opção.' }
        $c = [IO.File]::ReadAllText($f) | ConvertFrom-Json
        $central = [pscustomobject]@{ Url = [string]$c.Url; Token = [string]$c.Token; Pin = [string]$c.Pin }
        $env1 = Join-Path $script:MDImplPasta 'Enviar-Central.ps1'
        if (-not [IO.File]::Exists($env1)) { throw 'O arquivo Enviar-Central.ps1 não está neste servidor. Rode Configurar-Envio.cmd de novo.' }
        Copy-MDPacoteItem $env1 (Join-Path $Destino 'Enviar-Central.ps1')
    }
    if ($Config.Alertas) {
        $f = Join-Path $DirDados 'alertas.json'
        if (-not [IO.File]::Exists($f)) { throw 'Os alertas não estão configurados neste servidor. Configure aqui primeiro ou desmarque essa opção.' }
        # Aqui os segredos estão cifrados para esta máquina; no pacote vão abertos e cada máquina cifra os seus ao iniciar.
        $a = Read-ConfigAlertas $f
        foreach ($campo in $script:CamposSecretos) { Set-CampoAlerta $a $campo (Unprotect-MDSegredo "$(Get-CampoAlerta $a $campo)") }
        [IO.File]::WriteAllText((Join-Path $Destino 'alertas.json'), (ConvertTo-Json -InputObject $a -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
    }
    $o = [pscustomobject]@{ Cliente = ([string]$Config.Cliente).Trim(); ClientId = $ClientId; Allowlist = [string[]]@($Config.Redes | Where-Object { $_ }); Estagios = $est; Essenciais = [string[]]$ess; Central = $central }
    [IO.File]::WriteAllText((Join-Path $Destino 'implantacao.json'), (ConvertTo-Json -InputObject $o -Depth 6), (New-Object Text.UTF8Encoding($false)))
}

function New-MDDeployPackage {
    param([Parameter(Mandatory)][object]$Config, [Parameter(Mandatory)][string]$ProtectDir, [Parameter(Mandatory)][string]$Versao, [Parameter(Mandatory)][string]$ClientId, [object]$Politica, [string]$DirDados, [Parameter(Mandatory)][object]$Dominio)
    Set-MDDeployShare -Dominio $Dominio
    $dir = Join-Path $script:MDImplDir 'pacote'
    $trab = Join-Path $script:MDImplDir ('montagem-' + [Guid]::NewGuid().ToString('N'))   # herda a proteção da pasta de cima
    try {
        [void][IO.Directory]::CreateDirectory($trab)
        $px = Join-Path $trab 'p'
        New-MDPacoteConteudo -Destino $px -Config $Config -ProtectDir $ProtectDir -Politica $Politica -DirDados $DirDados -ClientId $ClientId
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = Join-Path $trab 'pacote.zip'
        [IO.Compression.ZipFile]::CreateFromDirectory($px, $zip)
        $hash = Get-MDHashPacote $zip
        # O nome muda junto com o conteúdo: quem está copiando o pacote anterior termina sem se misturar com o novo.
        $nome = "maisdetect-$Versao-$($hash.Substring(0, 12)).zip"
        [IO.File]::Copy($zip, (Join-Path $dir $nome), $true)
        $e = Read-MDDeployState
        foreach ($v in @(Get-ChildItem -LiteralPath $dir -Filter 'maisdetect-*.zip')) { if ($v.Name -ne $nome -and $v.Name -ne $e.Pacote) { Remove-Item -LiteralPath $v.FullName -Force -ErrorAction SilentlyContinue } }
        return [pscustomobject]@{ Versao = $Versao; Hash = $hash; Pacote = $nome; Arquivo = (Join-Path $dir $nome) }
    } finally { Remove-Item -LiteralPath $trab -Recurse -Force -ErrorAction SilentlyContinue }
}

function Get-MDHashPacote([string]$Arq) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::OpenRead($Arq)
    try { return [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '') } finally { $fs.Dispose(); $sha.Dispose() }
}

# ------------------------------------------------------------------ resultados
function Get-MDDonoArquivo([string]$Arq) {
    return [IO.File]::GetAccessControl($Arq).GetOwner([Security.Principal.NTAccount]).Value
}

function Read-MDDeployResult {
    # O conteúdo vem de fora e NÃO é confiável: até 4 KB, dono igual ao nome do arquivo, campos conferidos um a um.
    param([string]$Pasta = (Join-Path $script:MDImplDir 'status'))
    $r = @{}
    if (-not (Test-Path -LiteralPath $Pasta)) { return $r }
    foreach ($f in @(Get-ChildItem -LiteralPath $Pasta -Filter '*.json' | Select-Object -First 20000)) {
        try {
            $nome = $f.BaseName
            if ($f.Length -gt 4096 -or $nome -notmatch '^[A-Za-z0-9_-]{1,63}$') { continue }
            if (((Get-MDDonoArquivo $f.FullName) -split '\\')[-1] -ne "$nome$") { continue }
            $j = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json
            if ([string]$j.Maquina -ne $nome) { continue }
            $cod = 0
            if (-not [int]::TryParse([string]$j.Codigo, [ref]$cod) -or $cod -notin 0, 10, 20, 21, 22, 23, 24, 25) { continue }
            $ver = [string]$j.Versao
            if ($ver -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}$') { $ver = '' }
            $msg = [regex]::Replace([string]$j.Mensagem, '[\x00-\x1f\x7f]', ' ').Trim()
            if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) + '...' }
            if (-not $msg -and $script:MDImplErros.ContainsKey($cod)) { $msg = $script:MDImplErros[$cod] }
            $r[$nome.ToUpper()] = [pscustomobject]@{ Codigo = $cod; Versao = $ver; Mensagem = $msg; Em = $f.LastWriteTime }
        } catch { }
    }
    return $r
}

function Get-MDDeployStatus {
    # Junta a lista do domínio, os resultados que chegaram e o andamento da instalação direta.
    param([object[]]$Computadores, [hashtable]$Resultados = @{}, [hashtable]$Andamento = @{}, [string]$Versao, [string]$EstaMaquina = $env:COMPUTERNAME, [datetime]$Agora = (Get-Date), [string[]]$Piloto = @(), [bool]$Todas)
    foreach ($c in @($Computadores)) {
        if (-not $c) { continue }
        $k = $c.Nome.ToUpper()
        $sit = 'Sem Mais Detect'; $ver = ''; $det = ''
        $x = $Resultados[$k]
        if ($c.SemContato) { $sit = 'Sem contato'; if ($c.UltimoContato) { $det = "Sem contato desde $($c.UltimoContato.ToString('dd/MM/yyyy'))." } else { $det = 'Nunca falou com o domínio.' } }
        elseif ($c.Criada -and ($Agora - $c.Criada).TotalDays -lt 15) { $det = "Entrou no domínio em $($c.Criada.ToString('dd/MM'))." }
        if ($x) {
            $ver = $x.Versao
            if ($x.Codigo -in 0, 10) {
                $sit = 'Instalada'; $det = "Conferida em $($x.Em.ToString('dd/MM HH:mm'))."
                if ($ver -and $Versao) { try { if ([version]$ver -lt [version]$Versao) { $sit = 'Desatualizada'; $det = 'Pode atualizar.' } } catch { } }
            } else { $sit = 'Com erro'; $det = $x.Mensagem }
        }
        if ($sit -eq 'Sem Mais Detect') {
            if ($Todas -and $c.Tipo -ne 'Controlador') { $det = 'Aguardando a política: instala em até 2 horas com a máquina ligada.' }
            elseif ($Piloto -contains $c.Dn) { $det = 'Aguardando a política: instala quando a máquina reiniciar.' }
        }
        if ($k -eq $EstaMaquina.ToUpper()) { $sit = 'Instalada'; $ver = $Versao; $det = 'Esta máquina.' }
        $a = $Andamento[$k]
        if ($a -and (-not $x -or $a.Em -ge $x.Em)) {
            $det = $a.Mensagem
            if ($a.Situacao) { $sit = $a.Situacao }
            if ($a.Situacao -eq 'Sem Mais Detect') { $ver = '' } elseif ($a.Versao) { $ver = $a.Versao }
        }
        [pscustomobject]@{ Nome = $c.Nome; Dns = $c.Dns; Dn = $c.Dn; OU = $c.OU; Windows = $c.Windows; Tipo = $c.Tipo; Situacao = $sit; Versao = $ver; Detalhe = $det; Esta = ($k -eq $EstaMaquina.ToUpper()) }
    }
}

function Test-MDPilotoOk([object[]]$Lista) {
    return (@($Lista | Where-Object { $_ -and -not $_.Esta -and $_.Situacao -eq 'Instalada' }).Count -gt 0)
}

# ------------------------------------------------------------------ política do domínio
function Get-MDDeployTaskXml {
    # Tarefa imediata das Preferências de Política de Grupo: roda como SYSTEM a cada vez que a máquina atualiza as políticas.
    param([Parameter(Mandatory)][string]$Argumentos, [string]$Uid = ('{' + [Guid]::NewGuid().ToString().ToUpper() + '}'), [datetime]$Agora = (Get-Date))
    $a = [Security.SecurityElement]::Escape($Argumentos)
    $n = [Security.SecurityElement]::Escape($script:MDImplGpo)
    return @"
<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}"><ImmediateTaskV2 clsid="{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}" name="$n" image="0" changed="$($Agora.ToString('yyyy-MM-dd HH:mm:ss'))" uid="$Uid"><Properties action="C" name="$n" runAs="S-1-5-18" logonType="S4U"><Task version="1.2"><RegistrationInfo><Author>Mais Detect</Author><Description>Instala ou atualiza o Mais Detect.</Description></RegistrationInfo><Principals><Principal id="Author"><UserId>S-1-5-18</UserId><LogonType>S4U</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><IdleSettings><Duration>PT5M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT1H</ExecutionTimeLimit><Priority>7</Priority><DeleteExpiredTaskAfter>PT0S</DeleteExpiredTaskAfter></Settings><Triggers><TimeTrigger><StartBoundary>%LocalTimeXmlEx%</StartBoundary><EndBoundary>%LocalTimeXmlEx%</EndBoundary><Enabled>true</Enabled></TimeTrigger></Triggers><Actions Context="Author"><Exec><Command>%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe</Command><Arguments>$a</Arguments></Exec></Actions></Task></Properties></ImmediateTaskV2></ScheduledTasks>
"@
}

function Get-MDDeployArgs([object]$Pacote, [string]$Servidor, [string]$Script) {
    return "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Script`" -Origem `"\\$Servidor\$($script:MDImplShare)\$($Pacote.Pacote)`" -Hash $($Pacote.Hash) -Versao $($Pacote.Versao) -Status `"\\$Servidor\$($script:MDImplStatus)`""
}

function Invoke-MDNoControlador {
    # Trabalho na política: feito neste servidor, mas em nome do administrador que digitou a credencial (fica na auditoria do domínio).
    param([Parameter(Mandatory)][scriptblock]$Codigo, [Parameter(Mandatory)][pscredential]$Credencial, [Parameter(Mandatory)][string]$Servidor, [object[]]$Argumentos = @())
    return (Invoke-Command -ComputerName $Servidor -Credential $Credencial -ScriptBlock $Codigo -ArgumentList $Argumentos -ErrorAction Stop)
}

$script:MDGpoGravar = {
    param([hashtable]$P)
    $ErrorActionPreference = 'Stop'
    if (-not (Get-Module -ListAvailable GroupPolicy)) { throw 'Falta o recurso Gerenciamento de Política de Grupo neste servidor. Ative em Gerenciador do Servidor, Adicionar recursos, e tente de novo.' }
    Import-Module GroupPolicy
    $srv = $P.Servidor; $dn = $P.Dn; $dom = $P.Dominio
    $raiz = [ADSI]"LDAP://$srv/$dn"
    $busca = New-Object DirectoryServices.DirectorySearcher($raiz)
    # Grupo do piloto
    $busca.Filter = "(&(objectCategory=group)(sAMAccountName=$($P.Grupo)))"
    $g = $busca.FindOne()
    if ($g) { $grupo = $g.GetDirectoryEntry() } else {
        $grupo = ([ADSI]"LDAP://$srv/CN=Users,$dn").Create('group', "CN=$($P.Grupo)")
        $grupo.Put('sAMAccountName', $P.Grupo); $grupo.Put('groupType', -2147483646)
        $grupo.Put('description', 'Computadores que recebem o Mais Detect pela política do domínio.')
        $grupo.SetInfo()
    }
    $atuais = @($grupo.Properties['member'] | ForEach-Object { [string]$_ })
    foreach ($a in @($P.Alvos)) { if ($a -and $atuais -notcontains $a) { [void]$grupo.Properties['member'].Add($a) } }
    $grupo.CommitChanges()
    $nova = $false
    $gpo = $null
    if ($P.GpoId) { try { $gpo = Get-GPO -Guid $P.GpoId -Domain $dom -Server $srv } catch { $gpo = $null } }
    if (-not $gpo) {
        $mesmo = $null
        try { $mesmo = Get-GPO -Name $P.Nome -Domain $dom -Server $srv } catch { }
        if ($mesmo) { throw "Já existe no domínio uma política chamada '$($P.Nome)' que este servidor não criou. Confira e remova antes de continuar." }
        $gpo = New-GPO -Name $P.Nome -Domain $dom -Server $srv -Comment 'Criada pelo Mais Detect. Instala e atualiza o Mais Detect nos computadores do grupo MaisDetect-Implantacao.'
        $nova = $true
    }
    try {
        $id = $gpo.Id.ToString('B').ToUpper()
        $local = Join-Path ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters').SysVol) "$dom\Policies\$id"
        $u8b = New-Object Text.UTF8Encoding($true)
        $dirS = Join-Path $local 'Machine\MaisDetect'
        $dirT = Join-Path $local 'Machine\Preferences\ScheduledTasks'
        [void][IO.Directory]::CreateDirectory($dirS); [void][IO.Directory]::CreateDirectory($dirT)
        [IO.File]::WriteAllText((Join-Path $dirS 'Instalar-Remoto.ps1'), $P.Script, $u8b)
        [IO.File]::WriteAllText((Join-Path $dirT 'ScheduledTasks.xml'), $P.Xml.Replace('#GPO#', $id), (New-Object Text.UTF8Encoding($false)))
        $o = [ADSI]"LDAP://$srv/CN=$id,CN=Policies,CN=System,$dn"
        $ext = '[{00000000-0000-0000-0000-000000000000}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}][{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]'
        $ver = [int]$o.Properties['versionNumber'].Value + 1
        $o.Put('gPCMachineExtensionNames', $ext); $o.Put('versionNumber', $ver); $o.Put('flags', 1)   # 1 = parte de usuário desligada
        $o.SetInfo()
        [IO.File]::WriteAllText((Join-Path $local 'GPT.INI'), "[General]`r`nVersion=$ver`r`n", [Text.Encoding]::ASCII)
        # Quem recebe: o grupo, ou todos os computadores do domínio (sem os controladores). Os outros só leem.
        $nomeDe = { param($s) (New-Object Security.Principal.SecurityIdentifier($s)).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1] }
        $h = @{ Guid = $gpo.Id; Domain = $dom; Server = $srv; TargetType = 'Group' }
        Set-GPPermission @h -TargetName (& $nomeDe 'S-1-5-11') -PermissionLevel GpoRead -Replace | Out-Null
        Set-GPPermission @h -TargetName $P.Grupo -PermissionLevel GpoApply | Out-Null
        $nivel = 'None'
        if ($P.Todas) { $nivel = 'GpoApply' }
        Set-GPPermission @h -TargetName (& $nomeDe "$($P.Sid)-515") -PermissionLevel $nivel -Replace | Out-Null
        # Por último o vínculo: antes disso ninguém recebe nada.
        if ([string]$raiz.Properties['gPLink'].Value -notmatch [regex]::Escape($id)) { New-GPLink -Guid $gpo.Id -Target $dn -Domain $dom -Server $srv -LinkEnabled Yes | Out-Null }
        return "$($gpo.Id.ToString())|$ver"
    } catch {
        if ($nova) { try { Remove-GPO -Guid $gpo.Id -Domain $dom -Server $srv } catch { } }
        throw
    }
}

$script:MDGpoRemover = {
    param([hashtable]$P)
    $ErrorActionPreference = 'Stop'
    Import-Module GroupPolicy
    $gpo = $null
    try { $gpo = Get-GPO -Guid $P.GpoId -Domain $P.Dominio -Server $P.Servidor } catch { }
    if ($gpo) {
        try { Remove-GPLink -Guid $gpo.Id -Target $P.Dn -Domain $P.Dominio -Server $P.Servidor | Out-Null } catch { }
        Remove-GPO -Guid $gpo.Id -Domain $P.Dominio -Server $P.Servidor | Out-Null
    }
    $busca = New-Object DirectoryServices.DirectorySearcher([ADSI]"LDAP://$($P.Servidor)/$($P.Dn)")
    $busca.Filter = "(&(objectCategory=group)(sAMAccountName=$($P.Grupo)))"
    $g = $busca.FindOne()
    if ($g) { $e = $g.GetDirectoryEntry(); $e.Properties['member'].Clear(); $e.CommitChanges() }
}

function Save-MDOwnGpo([string]$Id, [int]$Versao, [bool]$Gravando) {
    try { [IO.File]::WriteAllText((Join-Path $env:ProgramData 'MaisDetect\gpo-propria.json'), (ConvertTo-Json -InputObject ([pscustomobject]@{ Id = $Id; Versao = $Versao; Em = (Get-Date).ToUniversalTime().Ticks; Gravando = $Gravando }) -Compress), (New-Object Text.UTF8Encoding($false))) } catch { }
}

function Set-MDDeployGpo {
    # Cria ou atualiza a política. Sem -Todas, só recebem as máquinas do grupo piloto (as de agora mais as de antes).
    param([Parameter(Mandatory)][pscredential]$Credencial, [Parameter(Mandatory)][object]$Dominio, [Parameter(Mandatory)][object]$Pacote, [string[]]$Alvos = @(), [switch]$Todas, [bool]$PilotoOk)
    if ($Todas -and -not $PilotoOk) { throw 'Instale primeiro em pelo menos 1 máquina e confira se deu certo. Só depois dá para liberar para todas.' }
    $e = Read-MDDeployState
    if (-not $Todas -and $Alvos.Count -eq 0 -and -not $e.GpoId) { throw 'Marque pelo menos uma máquina para o grupo piloto.' }
    Assert-MDDomainAdmin $Credencial $Dominio
    $scr = "\\$($Dominio.Dominio)\SYSVOL\$($Dominio.Dominio)\Policies\#GPO#\Machine\MaisDetect\Instalar-Remoto.ps1"
    $h = @{
        Servidor = $Dominio.Servidor; Dn = $Dominio.Dn; Dominio = $Dominio.Dominio; Sid = $Dominio.Sid; Grupo = $script:MDImplGrupo; Nome = $script:MDImplGpo
        GpoId = [string]$e.GpoId; Alvos = $Alvos; Todas = [bool]$Todas
        Script = [IO.File]::ReadAllText((Join-Path $script:MDImplPasta 'implantacao\Instalar-Remoto.ps1'))
        Xml = (Get-MDDeployTaskXml -Argumentos (Get-MDDeployArgs $Pacote $Dominio.Servidor $scr))
    }
    # A regra 56 (política alterada) espera enquanto gravamos e depois ignora só esta versão desta política.
    Save-MDOwnGpo ([string]$e.GpoId) 0 $true
    $id = ''; $ver = 0
    try {
        $volta = ([string]@(Invoke-MDNoControlador -Codigo $script:MDGpoGravar -Credencial $Credencial -Servidor $Dominio.Servidor -Argumentos @(, $h))[-1]).Split('|')
        $id = $volta[0]; $ver = [int]$volta[1]
    } finally { Save-MDOwnGpo $id $ver $false }
    $e.GpoId = $id
    $e.Modo = 'piloto'
    if ($Todas) { $e.Modo = 'todas' }
    $e.Piloto = [string[]]@(@($e.Piloto) + $Alvos | Where-Object { $_ } | Select-Object -Unique)
    $e.Versao = $Pacote.Versao; $e.Hash = $Pacote.Hash; $e.Pacote = $Pacote.Pacote; $e.Em = (Get-Date).ToString('o')
    Save-MDDeployState $e
    return $e
}

function Remove-MDDeployGpo {
    param([Parameter(Mandatory)][pscredential]$Credencial, [Parameter(Mandatory)][object]$Dominio)
    $e = Read-MDDeployState
    if (-not $e.GpoId) { throw 'Não há política do Mais Detect ligada.' }
    Assert-MDDomainAdmin $Credencial $Dominio
    [void](Invoke-MDNoControlador -Codigo $script:MDGpoRemover -Credencial $Credencial -Servidor $Dominio.Servidor -Argumentos @(, @{ Servidor = $Dominio.Servidor; Dn = $Dominio.Dn; Dominio = $Dominio.Dominio; GpoId = [string]$e.GpoId; Grupo = $script:MDImplGrupo }))
    Save-MDOwnGpo ([string]$e.GpoId) -1 $false
    $e.GpoId = ''; $e.Modo = ''; $e.Piloto = @()
    Save-MDDeployState $e
}

# ------------------------------------------------------------------ instalação direta
# O pacote vai dentro da própria conexão: a senha não é repassada para a outra máquina e nada fica compartilhado por causa disso.
$script:MDDiretoInstalar = {
    param([byte[]]$Zip, [string]$Hash, [string]$Versao, [string]$Codigo)
    $ErrorActionPreference = 'Stop'
    $d = Join-Path $env:ProgramData ('MaisDetect-direto-' + [Guid]::NewGuid().ToString('N'))
    try {
        [void][IO.Directory]::CreateDirectory($d)
        & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'não consegui proteger a pasta de trabalho' }
        $z = Join-Path $d 'pacote.zip'; $s = Join-Path $d 'Instalar-Remoto.ps1'; $r = Join-Path $d 'resultado'
        [void][IO.Directory]::CreateDirectory($r)
        [IO.File]::WriteAllBytes($z, $Zip)
        [IO.File]::WriteAllText($s, $Codigo, (New-Object Text.UTF8Encoding($true)))
        & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $s -Origem $z -Hash $Hash -Versao $Versao -Status $r -Direto 2>&1 | Out-Null
        $f = Join-Path $r "$env:COMPUTERNAME.json"
        if ([IO.File]::Exists($f)) { return [IO.File]::ReadAllText($f) }
        return '{"Codigo":20,"Versao":"","Mensagem":"A instalação parou sem responder. O antivírus pode ter bloqueado um arquivo."}'
    } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
}

$script:MDDiretoRemover = {
    param([securestring]$Senha)
    $ErrorActionPreference = 'Stop'
    $i = Join-Path $env:ProgramFiles 'MaisDetect'
    if (-not (Test-Path -LiteralPath (Join-Path $i 'MaisDetect.ps1'))) { return '{"Codigo":10,"Versao":"","Mensagem":"O Mais Detect não estava instalado."}' }
    $d = Join-Path $env:ProgramData ('MaisDetect-direto-' + [Guid]::NewGuid().ToString('N'))
    try {
        [void][IO.Directory]::CreateDirectory($d)
        & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'não consegui proteger a pasta de trabalho' }
        # Roda de uma cópia, senão a pasta instalada não pode ser apagada.
        Copy-Item -LiteralPath $i -Destination (Join-Path $d 'md') -Recurse -Force
        $ErrorActionPreference = 'Continue'
        Set-ExecutionPolicy Bypass -Scope Process -Force -ErrorAction SilentlyContinue
        & (Join-Path $d 'md\MaisDetect.ps1') -Desinstalar -SemNavegador -SenhaPronta $Senha *> $null
        if (Test-Path -LiteralPath (Join-Path $i 'MaisDetect.ps1')) { return '{"Codigo":20,"Versao":"","Mensagem":"Não foi removido. Confira a senha de desinstalação."}' }
        return '{"Codigo":0,"Versao":"","Mensagem":"Desinstalado."}'
    } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
}

function ConvertTo-MDErroDireto([string]$Texto, [string]$Id = '') {
    if ("$Id $Texto" -match '(?i)AccessDenied|access is denied|acesso (foi )?negado|0x80070005|LogonFailure|user name or password') { return [pscustomobject]@{ Situacao = 'Com erro'; Mensagem = 'Essa conta não é administradora dessa máquina.' } }
    if ("$Id $Texto" -match '(?i)NetworkPathNotFound|ComputerNotFound|CannotFindComputer|0x80070035|cannot find the computer|não (consegue|foi possível) (localizar|encontrar) o computador|resolver o nome') { return [pscustomobject]@{ Situacao = 'Desligada'; Mensagem = 'Desligada ou fora da rede. A política instala quando ela ligar.' } }
    if ("$Id $Texto" -match '(?i)WinRM|WSMan|CannotConnect|PSSessionStateBroken|OpenError|WS-Management') { return [pscustomobject]@{ Situacao = 'Com erro'; Mensagem = 'Não aceitou a conexão: o PowerShell remoto (WinRM) está desligado, comum no Windows 10 e 11, ou a máquina está desligada. Use a instalação pela política.' } }
    $t = $Texto
    if ($t.Length -gt 250) { $t = $t.Substring(0, 250) + '...' }
    return [pscustomobject]@{ Situacao = 'Com erro'; Mensagem = $t }
}

function Invoke-MDDeployDirect {
    <#
        Instala ou desinstala em cada alvo, 5 por vez, até 10 minutos por máquina. $Andamento (tabela sincronizada) recebe o resultado
        assim que cada uma termina: uma máquina presa não segura as outras.
    #>
    param([Parameter(Mandatory)][pscredential]$Credencial, [Parameter(Mandatory)][object]$Dominio, [Parameter(Mandatory)][object[]]$Alvos, [object]$Pacote, [switch]$Desinstalar, [securestring]$Senha,
        [Parameter(Mandatory)][hashtable]$Andamento, [int]$Juntas = 5, [double]$LimiteMin = 10, [int]$EsperaMs = 1000)
    Assert-MDDomainAdmin $Credencial $Dominio
    $cod = $script:MDDiretoInstalar
    $arg = @()
    if ($Desinstalar) {
        if (-not $Senha) { throw 'Digite a senha de desinstalação.' }
        $cod = $script:MDDiretoRemover; $arg = @(, $Senha)
    } else {
        if ((Get-MDHashPacote $Pacote.Arquivo) -ne $Pacote.Hash) { throw 'O pacote neste servidor foi alterado depois de montado. Monte de novo.' }
        $arg = @([IO.File]::ReadAllBytes($Pacote.Arquivo), $Pacote.Hash, $Pacote.Versao, [IO.File]::ReadAllText((Join-Path $script:MDImplPasta 'implantacao\Instalar-Remoto.ps1')))
    }
    $fazendo = 'Instalando'
    if ($Desinstalar) { $fazendo = 'Desinstalando' }
    $fila = New-Object System.Collections.Queue
    foreach ($a in $Alvos) { $fila.Enqueue($a); $Andamento[$a.Nome.ToUpper()] = [pscustomobject]@{ Situacao = $fazendo; Mensagem = 'Na fila.'; Versao = ''; Em = (Get-Date) } }
    $vivos = @{}
    while ($fila.Count -gt 0 -or $vivos.Count -gt 0) {
        while ($fila.Count -gt 0 -and $vivos.Count -lt $Juntas) {
            $a = $fila.Dequeue(); $k = $a.Nome.ToUpper()
            if (-not $a.Dns) { $Andamento[$k] = [pscustomobject]@{ Situacao = 'Com erro'; Mensagem = 'Essa máquina não tem nome DNS no domínio.'; Versao = ''; Em = (Get-Date) }; continue }
            try {
                $j = Start-MDDiretoJob -Maquina $a.Dns -Credencial $Credencial -Codigo $cod -Argumentos $arg
                $vivos[$k] = @{ Job = $j; Desde = (Get-Date) }
                $Andamento[$k] = [pscustomobject]@{ Situacao = $fazendo; Mensagem = 'Em andamento.'; Versao = ''; Em = (Get-Date) }
            } catch { $x = ConvertTo-MDErroDireto $_.Exception.Message; $Andamento[$k] = [pscustomobject]@{ Situacao = $x.Situacao; Mensagem = $x.Mensagem; Versao = ''; Em = (Get-Date) } }
        }
        foreach ($k in @($vivos.Keys)) {
            $v = $vivos[$k]
            $fim = $null
            if ($v.Job.State -notin 'NotStarted', 'Running') {
                $erros = @()
                $sai = @(Receive-Job -Job $v.Job -ErrorAction SilentlyContinue -ErrorVariable erros)
                $txt = [string](@($sai | Where-Object { "$_" -like '{*' })[-1])
                $o = $null
                if ($txt) { try { $o = $txt | ConvertFrom-Json } catch { } }
                if ($o) {
                    $sit = 'Com erro'; $msg = [string]$o.Mensagem
                    if ([int]$o.Codigo -in 0, 10) { $sit = 'Instalada'; if ($Desinstalar) { $sit = 'Sem Mais Detect' } }
                    $fim = [pscustomobject]@{ Situacao = $sit; Mensagem = $msg; Versao = [string]$o.Versao; Em = (Get-Date) }
                } else {
                    $m = 'A conexão caiu antes do fim.'; $fid = ''
                    if ($erros.Count -gt 0) { $m = [string]$erros[0].Exception.Message; $fid = [string]$erros[0].FullyQualifiedErrorId }
                    else {
                        $mot = $v.Job.ChildJobs | Where-Object { $_.JobStateInfo.Reason } | Select-Object -First 1
                        if ($mot) { $m = [string]$mot.JobStateInfo.Reason.Message; $fid = [string]$mot.JobStateInfo.Reason.ErrorRecord.FullyQualifiedErrorId }
                    }
                    $x = ConvertTo-MDErroDireto $m $fid
                    $fim = [pscustomobject]@{ Situacao = $x.Situacao; Mensagem = $x.Mensagem; Versao = ''; Em = (Get-Date) }
                }
            } elseif (((Get-Date) - $v.Desde).TotalMinutes -ge $LimiteMin) {
                $fim = [pscustomobject]@{ Situacao = 'Com erro'; Mensagem = "Passou de $LimiteMin minutos sem terminar."; Versao = ''; Em = (Get-Date) }
            }
            if ($fim) { $Andamento[$k] = $fim; $vivos.Remove($k); Remove-MDDiretoJob $v.Job }
        }
        if ($vivos.Count -gt 0) { Start-Sleep -Milliseconds $EsperaMs }
    }
}

function Start-MDDiretoJob([string]$Maquina, [pscredential]$Credencial, [scriptblock]$Codigo, [object[]]$Argumentos) {
    $op = New-PSSessionOption -OpenTimeout 20000 -OperationTimeout 60000 -NoMachineProfile
    return (Invoke-Command -ComputerName $Maquina -Credential $Credencial -Authentication Negotiate -SessionOption $op -ScriptBlock $Codigo -ArgumentList $Argumentos -AsJob)
}

function Remove-MDDiretoJob($Job) {
    # Job preso: parar pode demorar, então não espera por ele aqui.
    try { if ($Job.State -eq 'Running') { $Job.StopJobAsync() } else { Remove-Job -Job $Job -Force -ErrorAction SilentlyContinue } } catch { }
}
