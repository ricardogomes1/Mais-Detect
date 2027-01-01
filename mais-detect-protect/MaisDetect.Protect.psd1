@{
    RootModule        = 'MaisDetect.Protect.psm1'
    ModuleVersion     = '0.27.0'
    GUID              = '6b1f3e0a-6a7c-4d8e-9b0e-2f6a4c1d9e21'
    Author            = 'Mais Dados'
    CompanyName       = 'Mais Dados'
    Copyright         = '(c) Mais Dados'
    Description       = 'Mais Detect - bloqueio de ataques no Windows (portas, força bruta, reforço), reversível e por cliente.'
    PowerShellVersion = '3.0'
    FunctionsToExport = @(
        'Connect-MDSoc', 'Disconnect-MDSoc', 'Get-MDSocStatus', 'Set-MDSocAction', 'Invoke-MDSocJob', 'Write-MDSocResult', 'Get-MDSocIsolation', 'Restore-MDSocNetwork',
        'Import-MDPolicy', 'Install-MDPolicy',
        'Get-MDExposedPort', 'Block-MDPort', 'Invoke-MDPortPolicy', 'Invoke-MDPortWatch',
        'Get-MDFailedLogon', 'Block-MDRemoteIP', 'Invoke-MDBruteForceProtection', 'Remove-MDExpiredBlock', 'Sync-MDIpBlockRules', 'Install-MDAutoProtection',
        'Get-MDHardeningStatus', 'Set-MDHardening',
        'Get-MDAction', 'Undo-MDAction', 'Get-MDRemovalStatus', 'Invoke-MDThreatRemoval', 'Get-MDRemovalDecision', 'Invoke-MDEncryptedFileScan', 'Remove-MDExpiredQuarantine',
        'Export-MDReport', 'Test-MDIpInRange',
        'Get-MDProtectionStatus', 'Get-MDSuggestedAllowlist', 'Install-MDProtection', 'Uninstall-MDProtection', 'Unblock-MDIP',
        'Get-MDProtectAlert', 'Update-MDThreatList', 'Get-MDThreatListStatus',
        'Install-MDCanary', 'Install-MDRansomwareProtection', 'Start-MDRansomwareWatch', 'Invoke-MDRansomwareResponse',
        'Suspend-MDProcess', 'Get-MDRansomwareStatus', 'Get-MDMiningStatus', 'Get-MDMiningScan', 'Start-MDMinerTest', 'Update-MDMinerTest', 'Invoke-MDMiningResponse', 'Test-MDMinerCommand', 'Get-MDSignatureStatus', 'Set-MDBlockingConfig', 'Stop-MDBlocking', 'Start-MDBlocking',
        'Start-MDSentinel', 'Install-MDSentinel', 'Get-MDSentinelStatus', 'Invoke-MDSentinelWatchdog', 'Get-MDConnectedIp',
        'Register-MDTask', 'Get-MDTask', 'Start-MDTask', 'Stop-MDTask', 'Unregister-MDTask', 'Repair-MDTempFolder', 'Test-MDProgram', 'Get-MDProgram', 'Invoke-MDPeriodicTask', 'Invoke-MDSelfGuard', 'Invoke-MDPanelWatchdog', 'Restart-MDPanel', 'Set-MDPanelPause', 'Save-MDGuardFile', 'Disable-MDSelfGuard', 'Test-MDTamperCommand',
        'Get-MDRule', 'Set-MDRule', 'Get-MDRuleStage', 'Get-MDReinforced', 'Get-MDMemoryHour', 'Set-MDMemoryHour', 'Set-MDReinforced', 'Test-MDRuleLowering', 'Get-MDEssentialMachine', 'Write-MDRegistro', 'Get-MDRegistro', 'Block-MDInternalMachine', 'Start-MDRuleTest', 'Update-MDRuleTest', 'Hide-MDSecret',
        'Get-MDLearningStatus', 'Get-MDRecommendation', 'Update-MDRecommendation', 'Set-MDRecommendation', 'Test-MDRecommendationLowering', 'Add-MDRuleException', 'Remove-MDRuleException', 'Set-MDUploadLimit', 'Remove-MDUploadLimit', 'Set-MDWinthorConfig', 'Get-MDWinthorConfig'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
