param([string]$PayloadPath)
. "$PSScriptRoot\common.ps1"

$unavailable = @()
try { $adapters = @(Get-WocowAdapters) }
catch {
    $unavailable += 'CIM'
    try { $adapters = @(Get-ReadOnlyAdapters) }
    catch { $adapters = @(); $unavailable += 'adapters' }
}
try { $firewall = (Get-FirewallState -ReadOnly).enabled }
catch { $firewall = $false; $unavailable += 'firewall' }
$services = Get-ServiceStates
$values = @{}
foreach ($entry in $Managed.PSObject.Properties) {
    try { $values[$entry.Name] = (Read-WocowRegistryValue $entry.Value[0] $entry.Value[1]).value }
    catch { $unavailable += $entry.Name }
}
$wifi = @{}
foreach ($nic in $adapters) {
    if ($nic.isWifi) { $wifi[$nic.name] = $nic.wifiAutoConfig }
}
Write-Result @{
    isAdmin=Test-WocowAdmin; wifiBssidCount=[WocowNative]::GetVisibleWifiBssidCount()
    codePage=[WocowNative]::GetACP(); currentTimezone=[TimeZoneInfo]::Local.Id
    autoTimezone=($services.tzautoupdate.startType -ne 'Disabled'); currentGeoId=[WocowNative]::GetUserGeoID()
    currentLocale=(Get-Culture).Name; currentLanguages=@((Get-WinUserLanguageList).LanguageTag)
    systemLocale=(Get-WinSystemLocale).Name; ntpServer=[string]$values.NtpServer
    services=$services; registry=$values; wifiAutoConfig=$wifi
    firewallShieldActive=$firewall; adapters=$adapters; unavailable=$unavailable
}
