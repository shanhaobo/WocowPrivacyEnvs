param(
    [Parameter(Mandatory)][ValidateSet('applyPreset','fixItem')][string]$Action,
    [Parameter(Mandatory)][string]$PayloadPath
)
. "$PSScriptRoot\common.ps1"
Assert-WocowAdmin
$data = Read-Payload $PayloadPath
$preset = $data.preset
$config = $data.moduleConfig
$groups = @{
    locationWireless = 'location','wifiData','defaultLocation','wifi','bluetooth'
    timeRegion = 'timezone','geo','culture','ntp'
    languageCodePage = 'languages','codePage'
    networkAntiLeak = 'ipv6','dns','llmnr','netbios','mdns','mac'
    telemetryPrivacy = 'telemetry','tracking'
}
$tasks = @()
foreach ($group in $groups.Keys) {
    if ($Action -eq 'applyPreset' -and $config.$group) { $tasks += $groups[$group] }
    if ($Action -eq 'fixItem' -and $data.fixActionId -in $groups[$group]) { $tasks += $data.fixActionId }
}
if (!$tasks.Count) { throw 'No requested privacy operations' }
if ($tasks -contains 'codePage' -and !$config.systemCodePageUtf8) {
    if ($Action -eq 'fixItem') { throw 'UTF-8 requires explicit opt-in' }
    $tasks = @($tasks | Where-Object { $_ -ne 'codePage' })
}
$strict = $data.wirelessMode -eq 'strict'
function Disable-ManagedService($Name) {
    if ($Name -notin $ServiceNames) { throw 'Unsupported service' }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (!$svc) { return }
    if ($Name -notin $data.services) { throw 'Service missing from baseline' }
    Set-Service -Name $Name -StartupType Disabled
    if ($svc.Status -ne 'Stopped') { Stop-Service -Name $Name }
}
function Set-Languages {
    $existing = Get-WinUserLanguageList
    $newList = New-WinUserLanguageList -Language $preset.preferredLanguages[0]
    $newList.Clear()
    foreach ($tag in $preset.preferredLanguages) {
        if ($config.hideChineseIme -and $tag -match '^zh(-Hans)?-CN$') { continue }
        $lang = (New-WinUserLanguageList -Language $tag)[0]
        if ($lang.LanguageTag -in $newList.LanguageTag) { continue }
        foreach ($old in $existing) {
            if ($old.LanguageTag -eq $lang.LanguageTag) { $lang = $old }
        }
        $newList.Add($lang)
    }
    foreach ($old in $existing) {
        if ($old.LanguageTag -notin $newList.LanguageTag -and
            (!$config.hideChineseIme -or $old.LanguageTag -notmatch '^zh(-Hans)?-CN$')) {
            $newList.Add($old)
        }
    }
    foreach ($lang in $newList) {
        if ($config.hideChineseIme) {
            foreach ($tip in @($lang.InputMethodTips)) {
                if ($tip -match '^0804:') { $null = $lang.InputMethodTips.Remove($tip) }
            }
        }
    }
    if (!$newList.Count -or !@($newList | ForEach-Object { $_.InputMethodTips }).Count) { throw 'No usable keyboard remains' }
    Set-WinUserLanguageList -LanguageList $newList -Force
}

if (@($tasks | Where-Object { $_ -in 'wifi','ipv6','dns','netbios','mac' -or ($_ -eq 'bluetooth' -and $strict) }).Count) {
    $physical = @(Get-WocowAdapters | Where-Object { !$_.isVirtual -and $_.enabled })
    if ('mac' -in $tasks -and $config.macRandomization) {
        $selected = @($physical | Where-Object { !$_.isBluetooth -and $_.name -eq $config.macAdapterName })
        if (!$config.macAdapterName -or $selected.Count -ne 1) { throw 'Select one enabled physical MAC adapter' }
    }
}
if ('defaultLocation' -in $tasks -and !$data.skipCoordinates) {
    Invoke-Step 'Default location' {
        Set-ManagedValue Latitude ([string]$preset.defaultLatitude) String
        Set-ManagedValue Longitude ([string]$preset.defaultLongitude) String
        Set-GeoPosition @{latitude=$preset.defaultLatitude;longitude=$preset.defaultLongitude;altitude=0}
    }
}
if ('location' -in $tasks) {
    foreach ($name in 'lfsvc','SensrSvc','SensorService','MapsBroker') { Invoke-Step $name { Disable-ManagedService $name } }
    foreach ($key in 'location','machineLocation') { Invoke-Step $key { Set-ManagedValue $key Deny String } }
    foreach ($key in 'DisableLocation','DisableSensors','DisableWindowsLocationProvider') { Invoke-Step $key { Set-ManagedValue $key 1 } }
}
if ('wifiData' -in $tasks) {
    foreach ($key in 'wifiData','machineWifi') { Invoke-Step $key { Set-ManagedValue $key Deny String } }
}
if ('bluetooth' -in $tasks) {
    Invoke-Step 'bthserv' { Disable-ManagedService bthserv }
    if ($strict) {
        Invoke-Step 'Bluetooth' {
            foreach ($radio in (Get-BluetoothRadios)) {
                if ($radio.enabled -and $radio.instanceId -in $data.radios) {
                    Invoke-Step $radio.instanceId { Disable-PnpDevice -InstanceId $radio.instanceId -Confirm:$false }
                }
            }
        }
    }
}
if ('timezone' -in $tasks) {
    Invoke-Step 'tzautoupdate' { Disable-ManagedService tzautoupdate; Set-ManagedValue Start 4 }
    Invoke-Step 'Time zone' { Set-TimeZone -Id $preset.timezoneId }
}
if ('geo' -in $tasks) {
    Invoke-Step 'GeoID' {
        Set-HomeGeo $preset.geoId
        Set-ManagedValue Nation ([string]$preset.geoId) String
        Set-ManagedValue Name $preset.regionCode String
    }
}
if ('culture' -in $tasks) { Invoke-Step 'Culture' { Set-Culture -CultureInfo $preset.locale } }
if ('ntp' -in $tasks) {
    Invoke-Step 'NTP' {
        if ((Get-Service W32Time).Status -eq 'Running') {
            $null = & "$env:SystemRoot\System32\w32tm.exe" /config "/manualpeerlist:$($preset.ntpServer)" /syncfromflags:manual /update
            if ($LASTEXITCODE) { throw "w32tm failed: $LASTEXITCODE" }
        } else {
            Set-ManagedValue NtpServer $preset.ntpServer String
            Set-ManagedValue Type NTP String
        }
    }
}
if ('languages' -in $tasks) { Invoke-Step 'Languages' { Set-Languages } }
if ('codePage' -in $tasks) {
    $Reboot = $true
    Invoke-Step 'UTF-8' {
        Set-WinSystemLocale -SystemLocale en-US
        foreach ($key in 'ACP','OEMCP','MACCP') { Set-ManagedValue $key '65001' String }
    }
}
if ('llmnr' -in $tasks) { Invoke-Step 'LLMNR' { Set-ManagedValue EnableMulticast 0 } }
if ('mdns' -in $tasks) { Invoke-Step 'mDNS' { Set-ManagedValue EnableMDNS 0 } }

foreach ($nic in $physical) {
    $guid = $nic.interfaceGuid
    $baseline = $data.adapters | Where-Object interfaceGuid -eq $guid
    if (!$baseline) {
        $Failures.Add("Skipped interface outside snapshot: $($nic.name)")
        continue
    }
    if (!$nic.isBluetooth) {
        if ('ipv6' -in $tasks -and $nic.ipv6Enabled) { Invoke-Step "$guid IPv6" { Set-PhysicalBinding $guid $false } }
        if ('dns' -in $tasks) { Invoke-Step "$guid DNS" { Set-PhysicalDns $guid $preset.dnsServers } }
        if ('netbios' -in $tasks -and $nic.netbiosOptions -ne 2) {
            Invoke-Step "$guid NetBIOS" {
                if ($null -eq $baseline.netbiosOptions) { throw 'Original NetBIOS option unavailable' }
                Set-PhysicalNetbios $guid 2
            }
        }
        if ('mac' -in $tasks -and $config.macRandomization -and $nic.name -eq $config.macAdapterName) {
            Invoke-Step "$guid MAC" {
                if (!$baseline.PSObject.Properties['macOverride']) { throw 'Original MAC override unavailable' }
                $bytes = [guid]::NewGuid().ToByteArray()
                $bytes[0] = ($bytes[0] -band 252) -bor 2
                Set-PhysicalMac $guid ([BitConverter]::ToString($bytes,0,6).Replace('-',''))
            }
        }
    }
    if ($nic.isWifi -and 'wifi' -in $tasks) {
        Invoke-Step "$guid WLAN" {
            if ($null -eq $baseline.wifiAutoConfig) { throw 'Original WLAN autoconfig unavailable' }
            Set-WifiAuto $guid $false
        }
    }
    if ($strict -and (($nic.isWifi -and 'wifi' -in $tasks) -or ($nic.isBluetooth -and 'bluetooth' -in $tasks))) {
        Invoke-Step "$guid isolation" { Find-PhysicalNic $guid | Disable-NetAdapter -Confirm:$false }
    }
}
if ('telemetry' -in $tasks) {
    foreach ($name in 'DiagTrack','dmwappushservice') { Invoke-Step $name { Disable-ManagedService $name } }
}
if ('tracking' -in $tasks) {
    Invoke-Step 'Location history' { Set-ManagedValue DisableLocation 1 }
    foreach ($key in 'advertising','EnableActivityFeed','PublishUserActivities','UploadUserActivities','AllowClipboardHistory',
        'AllowCrossDeviceClipboard','EnableClipboardHistory','CloudClipboardAutomaticUpload','HasAccepted') {
        Invoke-Step $key { Set-ManagedValue $key 0 }
    }
}
Write-Operation
