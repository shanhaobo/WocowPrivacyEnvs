param([switch]$EnableAdapters)
$ErrorActionPreference = 'Stop'
$groups = 'WocowPrivacyEnvs_Shield','WocowPrivacyEnvs_ForceProxy'
try {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run emergency-recover.bat as administrator.'
    }
    try {
        Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Group -in $groups | Remove-NetFirewallRule
    } finally {
        Set-NetFirewallProfile -Name Domain,Private,Public -DefaultOutboundAction Allow
    }
    Write-Host 'Wocow rules removed. Local default outbound policy set to Allow.' -ForegroundColor Green
    $disabled = @(Get-NetAdapter -Physical | Where-Object {
        $_.Status -eq 'Disabled' -and !$_.Virtual -and [int]$_.InterfaceType -in 6,71 -and
        "$($_.Name) $($_.InterfaceDescription)" -notmatch 'bluetooth|virtual|vpn|tun|tap|wireguard|sing-?box|mihomo|clash|tailscale|hyper-v|wsl|vmware|loopback'
    })
    if ($disabled.Count) {
        Write-Host 'Disabled physical Ethernet / Wi-Fi adapters:' ($disabled.Name -join ', ')
        if ($EnableAdapters -or (Read-Host 'Enable these adapters? [y/N]') -eq 'y') {
            $disabled | Enable-NetAdapter -Confirm:$false
            Write-Host 'Adapters enabled.'
        }
    } else { Write-Host 'No disabled physical Ethernet or Wi-Fi adapters found.' }
} catch {
    Write-Host "Recovery error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    $null = Read-Host 'Press Enter to close'
}
