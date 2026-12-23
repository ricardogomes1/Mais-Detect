# endurece a maquina depois da limpeza (so com -Blindar)
function Blindar-Maquina {
    Diz 'Blindando a maquina'
    $p = @(
        @('Defender: programas indesejados e mineradores', { Set-MpPreference -PUAProtection Enabled -ErrorAction Stop }),
        @('Defender: protecao de nuvem', { Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -ErrorAction Stop }),
        @('Defender: bloqueio de sites perigosos', { Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction Stop }),
        @('Defender: regras contra ransomware', {
            $b = 'c1db55ab-c21a-4637-bb3f-a12568109d35', 'd3e037e1-3eb8-44c8-a917-57927947596d', 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', '5beb7efe-fd9a-4556-801d-275e5ffc04cc', '56a863a9-875e-4185-98a7-b882c64b5ce5', '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'
            Add-MpPreference -AttackSurfaceReductionRules_Ids $b -AttackSurfaceReductionRules_Actions @($b | ForEach-Object { 'Enabled' }) -ErrorAction Stop }),
        @('SMB 1 desligado', { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop }),
        @('RDP exige autenticacao antes da tela', { Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1 -ErrorAction Stop }),
        @('Restauracao do sistema e copias de sombra no disco C', { Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction Stop }),
        @('Registro de scripts do PowerShell', { $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; if (-not (Test-Path $k)) { [void](New-Item $k -Force -ErrorAction Stop) }; Set-ItemProperty $k -Name EnableScriptBlockLogging -Value 1 -Type DWord -ErrorAction Stop })
    )
    foreach ($x in $p) {
        $a = [pscustomobject]@{ Nivel = 'INFO'; Categoria = 'Blindagem'; Alvo = $x[0]; Motivo = ''; Acao = ''; Dados = $null; Resultado = '' }
        try { & $x[1]; $a.Resultado = 'aplicado'; Grava-Acao @{ tipo = 'blindagem'; alvo = $x[0] } } catch { $a.Resultado = "nao aplicado: $($_.Exception.Message)" }
        [void]$script:Achados.Add($a); Diz "$($x[0]): $($a.Resultado)"
    }
}
