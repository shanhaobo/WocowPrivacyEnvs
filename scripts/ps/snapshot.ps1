param(
    [Parameter(Mandatory)][ValidateSet('capture','restore')][string]$Action,
    [string]$PayloadPath
)
. "$PSScriptRoot\common.ps1"
Assert-WocowAdmin

if ($Action -eq 'capture') {
    $services = Get-ServiceStates
    $languages = Get-WinUserLanguageList
    $methods = @{}
    foreach ($language in $languages) { $methods[$language.LanguageTag] = @($language.InputMethodTips) }
    $outbound = @{}
    foreach ($p in (Get-NetFirewallProfile -PolicyStore PersistentStore)) {
        $outbound[[string]$p.Name] = [string]$p.DefaultOutboundAction
    }
    $registry = @(Get-ManagedValues)
    $peers = ($registry | Where-Object name -eq NtpServer).value
    $snapshot = @{
        capturedAt=[DateTime]::UtcNow.ToString('o')
        timezoneId=[TimeZoneInfo]::Local.Id; autoTimezone=$services.tzautoupdate.startType -ne 'Disabled'
        geoId=[WocowNative]::GetUserGeoID(); locale=(Get-Culture).Name
        preferredLanguages=@($languages.LanguageTag); inputMethods=$methods
        systemLocale=(Get-WinSystemLocale).Name; codePage=[WocowNative]::GetACP()
        ntpServer=[string]$peers; services=$services; registryValues=$registry
        adapters=@(Get-WocowAdapters); bluetoothDevices=@(Get-BluetoothRadios); firewallOutbound=$outbound
    }
    try { $snapshot.defaultLocation = Get-GeoPosition }
    catch { Write-Verbose 'Default location API unavailable. The registry backup is retained.' }
    Write-Result $snapshot
    return
}

$saved = Read-Payload $PayloadPath
# Resolve the exact managed paths again under the current Windows identity.
$original = @{}
foreach ($entry in $Managed.PSObject.Properties) {
    $pair = $entry.Value
    $matchesForKey = @($saved.registryValues | Where-Object { $_.path -eq $pair[0] -and $_.name -eq $pair[1] })
    if ($matchesForKey.Count -ne 1) { throw 'Snapshot is incomplete or belongs to another user' }
    $original[$entry.Name] = $matchesForKey[0]
}
foreach ($profileName in $Profiles) {
    if ($saved.firewallOutbound.$profileName -notin 'Allow','Block','NotConfigured') { throw 'Invalid firewall profile' }
}
Invoke-Step 'Firewall rules' { Remove-ShieldRules }
Invoke-Step 'Force proxy rules' { Remove-ForceProxyRules }
foreach ($profileName in $Profiles) {
    Invoke-Step $profileName { Set-NetFirewallProfile -Name $profileName -DefaultOutboundAction $saved.firewallOutbound.$profileName }
}
Invoke-Step 'Bluetooth radios' {
    $radios = @(Get-BluetoothRadios)
    foreach ($bt in $saved.bluetoothDevices) {
        $live = $radios | Where-Object instanceId -eq $bt.instanceId
        if ($bt.enabled -and $live -and !$live.enabled) {
            Invoke-Step $bt.instanceId { Enable-PnpDevice -InstanceId $live.instanceId -Confirm:$false }
        }
    }
}
foreach ($nicSaved in $saved.adapters) {
    if ($nicSaved.isVirtual -or !$nicSaved.enabled) { continue }
    $guid = $nicSaved.interfaceGuid
    Invoke-Step $nicSaved.name {
        $device = Find-PhysicalNic $guid
        if ($device.Status -eq 'Disabled') { $device | Enable-NetAdapter -Confirm:$false }
    }
}
Invoke-Step 'Adapter settings' {
    $liveAdapters = @(Get-WocowAdapters)
    foreach ($nicSaved in $saved.adapters) {
        if ($nicSaved.isVirtual -or !$nicSaved.enabled -or $nicSaved.isBluetooth) { continue }
        $guid = $nicSaved.interfaceGuid
        $now = $liveAdapters | Where-Object interfaceGuid -eq $guid
        if (!$now -or $now.isVirtual) { continue }
        if ($nicSaved.ipv6Enabled -ne $now.ipv6Enabled) {
            Invoke-Step "$guid IPv6" { Set-PhysicalBinding $guid $nicSaved.ipv6Enabled }
        }
        if ($nicSaved.dnsSource -ne $now.dnsSource -or ($nicSaved.dnsSource -eq 'static' -and ($nicSaved.dnsServers -join ',') -ne ($now.dnsServers -join ','))) {
            Invoke-Step "$guid DNS" {
                if ($nicSaved.dnsSource -eq 'automatic') { Set-PhysicalDns $guid @() }
                else { Set-PhysicalDns $guid $nicSaved.dnsServers }
            }
        }
        if ($null -ne $nicSaved.netbiosOptions -and $nicSaved.netbiosOptions -ne $now.netbiosOptions) {
            Invoke-Step "$guid NetBIOS" { Set-PhysicalNetbios $guid $nicSaved.netbiosOptions }
        }
        if ($nicSaved.PSObject.Properties['macOverride'] -and $nicSaved.macOverride -ne $now.macOverride) {
            Invoke-Step "$guid MAC" { Set-PhysicalMac $guid $nicSaved.macOverride }
        }
        if ($nicSaved.isWifi -and $null -ne $nicSaved.wifiAutoConfig -and $nicSaved.wifiAutoConfig -ne $now.wifiAutoConfig) {
            Invoke-Step "$guid WLAN" { Set-WifiAuto $guid $nicSaved.wifiAutoConfig }
        }
    }
}
Invoke-Step 'Time zone' { Set-TimeZone -Id $saved.timezoneId }
Invoke-Step 'GeoID' { Set-HomeGeo $saved.geoId }
Invoke-Step 'Culture' { Set-Culture -CultureInfo $saved.locale }
Invoke-Step 'Input methods' {
    $list = New-WinUserLanguageList -Language $saved.preferredLanguages[0]
    $list.Clear()
    foreach ($tag in $saved.preferredLanguages) {
        $language = (New-WinUserLanguageList -Language $tag)[0]
        $language.InputMethodTips.Clear()
        foreach ($tip in $saved.inputMethods.$tag) { $language.InputMethodTips.Add($tip) }
        $list.Add($language)
    }
    Set-WinUserLanguageList -LanguageList $list -Force
}
if ((Get-WinSystemLocale).Name -ne $saved.systemLocale -or [WocowNative]::GetACP() -ne $saved.codePage) {
    $Reboot = $true
    Invoke-Step 'System locale' { Set-WinSystemLocale -SystemLocale $saved.systemLocale }
}
if ($saved.PSObject.Properties['defaultLocation']) {
    Invoke-Step 'Default location' {
        $position = Get-GeoPosition
        if ($position.latitude -ne $saved.defaultLocation.latitude -or $position.longitude -ne $saved.defaultLocation.longitude -or
            $position.altitude -ne $saved.defaultLocation.altitude) { Set-GeoPosition $saved.defaultLocation }
    }
}
# Restore exact value kinds after locale changes, including W32Time Type and peer flags.
foreach ($key in $original.Keys) {
    $item = $original[$key]
    Invoke-Step $key {
        $current = Read-WocowRegistryValue $item.path $item.name
        if ($current.exists -ne $item.exists -or $current.type -ne $item.type -or
            (ConvertTo-Json -InputObject $current.value -Compress) -cne (ConvertTo-Json -InputObject $item.value -Compress)) {
            Restore-WocowRegistryValue $item
        }
    }
}
foreach ($service in $ServiceNames) {
    $state = $saved.services.$service
    if (!$state) { continue }
    Invoke-Step $service {
        $svc = Get-Service -Name $service
        if ($state.startType -notin 'Automatic','Manual','Disabled') { throw 'Unsupported service startup type' }
        if ($state.running -and $state.startType -eq 'Disabled') { Set-Service -Name $service -StartupType Manual }
        else { Set-Service -Name $service -StartupType $state.startType }
        if ($state.running -and $svc.Status -ne 'Running') { Start-Service -Name $service }
        if (!$state.running -and $svc.Status -eq 'Running') { Stop-Service -Name $service }
        if ($state.running -and $state.startType -eq 'Disabled') { Set-Service -Name $service -StartupType Disabled }
        if ($state.startType -eq 'Automatic') {
            $mode = if ($state.delayedAutoStart) { 'delayed-auto' } else { 'auto' }
            $null = & "$env:SystemRoot\System32\sc.exe" config $service start= $mode
            if ($LASTEXITCODE) { throw 'Service delay configuration failed' }
        }
    }
}
if ($saved.services.W32Time.running) {
    Invoke-Step 'NTP' {
        $null = & "$env:SystemRoot\System32\w32tm.exe" /config /update
        if ($LASTEXITCODE) { throw 'W32Time reload failed' }
    }
}
Write-Operation
