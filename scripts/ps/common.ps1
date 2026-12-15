$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

function Test-WocowAdmin {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Assert-WocowAdmin {
    if (!(Test-WocowAdmin)) { throw 'Administrator privileges required.' }
}
function Read-Payload($Path) {
    [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
}
function Write-Result($Object) {
    [Console]::WriteLine((ConvertTo-Json -InputObject $Object -Depth 16 -Compress))
}
if (!('WocowNative' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WocowNative {
    [DllImport("kernel32.dll", EntryPoint="GetUserGeoID")]
    private static extern int GetGeo(int geoClass);
    public static int GetUserGeoID() { return GetGeo(16); }
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool SetUserGeoID(int geoId);
    [DllImport("kernel32.dll")] public static extern uint GetACP();
    [DllImport("wlanapi.dll")] static extern uint WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out IntPtr client);
    [DllImport("wlanapi.dll")] static extern uint WlanEnumInterfaces(IntPtr client, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")] static extern uint WlanGetNetworkBssList(IntPtr client, ref Guid id, IntPtr ssid, int type, bool secure, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")] static extern uint WlanQueryInterface(IntPtr client, ref Guid id, int opcode, IntPtr reserved, out uint size, out IntPtr data, IntPtr valueType);
    [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr memory);
    [DllImport("wlanapi.dll")] static extern uint WlanCloseHandle(IntPtr client, IntPtr reserved);

    public static int GetAutoConfig(Guid id) {
        IntPtr client = IntPtr.Zero, data = IntPtr.Zero;
        uint version, size;
        try {
            if (WlanOpenHandle(2, IntPtr.Zero, out version, out client) != 0) return -1;
            if (WlanQueryInterface(client, ref id, 1, IntPtr.Zero, out size, out data, IntPtr.Zero) != 0 || size < 4) return -1;
            return Marshal.ReadInt32(data) == 0 ? 0 : 1;
        } catch { return -1; }
        finally {
            if (data != IntPtr.Zero) WlanFreeMemory(data);
            if (client != IntPtr.Zero) WlanCloseHandle(client, IntPtr.Zero);
        }
    }
    public static int GetVisibleWifiBssidCount() {
        IntPtr client = IntPtr.Zero, interfaces = IntPtr.Zero;
        uint version;
        try {
            if (WlanOpenHandle(2, IntPtr.Zero, out version, out client) != 0 ||
                WlanEnumInterfaces(client, IntPtr.Zero, out interfaces) != 0) return -1;
            int count = Marshal.ReadInt32(interfaces), total = 0, successful = 0;
            for (int i = 0; i < count; ++i) {
                // WLAN_INTERFACE_INFO = GUID + WCHAR[256] + DWORD state.
                Guid id = (Guid)Marshal.PtrToStructure(IntPtr.Add(interfaces, 8 + 532 * i), typeof(Guid));
                IntPtr bss = IntPtr.Zero;
                try {
                    if (WlanGetNetworkBssList(client, ref id, IntPtr.Zero, 3, false, IntPtr.Zero, out bss) == 0) {
                        total += Marshal.ReadInt32(bss, 4);
                        successful++;
                    }
                } finally { if (bss != IntPtr.Zero) WlanFreeMemory(bss); }
            }
            return count > 0 && successful == 0 ? -1 : total;
        } catch { return -1; }
        finally {
            if (interfaces != IntPtr.Zero) WlanFreeMemory(interfaces);
            if (client != IntPtr.Zero) WlanCloseHandle(client, IntPtr.Zero);
        }
    }
}
'@
}

$SidString = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$Managed = Read-Payload (Join-Path $PSScriptRoot 'registry.json')
foreach ($entry in $Managed.PSObject.Properties) {
    $entry.Value[0] = $entry.Value[0].Replace('{SID}', $SidString)
}
$ServiceNames = 'lfsvc','SensrSvc','SensorService','MapsBroker','bthserv','DiagTrack','dmwappushservice','tzautoupdate','W32Time'
$ShieldGroup = 'WocowPrivacyEnvs_Shield'
$ForceProxyGroup = 'WocowPrivacyEnvs_ForceProxy'
$Profiles = 'Domain','Private','Public'

function Read-WocowRegistryValue($Path, $Name) {
    $result = @{ path=$Path; name=$Name; exists=$false }
    $root = if ($Path.StartsWith('HKLM:\')) { [Microsoft.Win32.Registry]::LocalMachine }
            elseif ($Path.StartsWith('HKCU:\')) { [Microsoft.Win32.Registry]::CurrentUser }
            else { throw 'Invalid registry hive' }
    $key = $root.OpenSubKey($Path.Substring(6))
    if (!$key) { $result.keyExisted = $false; return $result }
    try {
        if ($key.GetValueNames() -contains $Name) {
            $result.exists = $true
            $result.type = $key.GetValueKind($Name).ToString()
            $result.value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($result.type -eq 'QWord') { $result.value = [string]$result.value }
        } else { $result.keyExisted = $true }
        return $result
    } finally { $key.Dispose() }
}
function Restore-WocowRegistryValue($Item) {
    $root = if ($Item.path.StartsWith('HKLM:\')) { [Microsoft.Win32.Registry]::LocalMachine }
            elseif ($Item.path.StartsWith('HKCU:\')) { [Microsoft.Win32.Registry]::CurrentUser }
            else { throw 'Invalid registry hive' }
    $sub = $Item.path.Substring(6)
    if (!$Item.exists) {
        $key = $root.OpenSubKey($sub, $true)
        if ($key) {
            try {
                $key.DeleteValue($Item.name, $false)
                $empty = !$key.ValueCount -and !$key.SubKeyCount
            } finally { $key.Dispose() }
            # Never remove an existing key, a subtree, or unrelated values.
            if ($Item.keyExisted -eq $false -and $empty) { $root.DeleteSubKey($sub, $false) }
        }
        return
    }
    $value = $Item.value
    switch ($Item.type) {
        'DWord' { $value = [int]$value }
        'QWord' { $value = [long]$value }
        'MultiString' { $value = [string[]]$value }
        'Binary' { $value = [byte[]]$value }
        'None' { $value = [byte[]]$value }
        'ExpandString' { $value = [string]$value }
        'String' { $value = [string]$value }
        default { throw 'Unsupported registry kind' }
    }
    $key = $root.CreateSubKey($sub)
    try { $key.SetValue($Item.name, $value, [Microsoft.Win32.RegistryValueKind]$Item.type) }
    finally { $key.Dispose() }
}
function Get-ManagedValues {
    foreach ($entry in $Managed.PSObject.Properties) {
        Read-WocowRegistryValue $entry.Value[0] $entry.Value[1]
    }
}
function Set-ManagedValue($Id, $Value, $Type='DWord') {
    $pair = $Managed.$Id
    if (!$pair) { throw 'Unknown registry value' }
    Restore-WocowRegistryValue @{path=$pair[0]; name=$pair[1]; exists=$true; type=$Type; value=$Value}
}
function Get-ServiceStates {
    $states = @{}
    foreach ($name in $ServiceNames) {
        $path = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
        $start = (Read-WocowRegistryValue $path 'Start').value
        if ($null -eq $start) { continue }
        $svc = Get-Service -Name $name
        $states[$name] = @{
            startType = @('Boot','System','Automatic','Manual','Disabled')[$start]
            delayedAutoStart = (Read-WocowRegistryValue $path 'DelayedAutoStart').value -eq 1
            running = $svc.Status -eq 'Running'
        }
    }
    return $states
}
function Get-FirewallStateFallback {
    # NetSecurity's CIM provider may deny read access to a standard user.
    # INetFwPolicy2 exposes the effective policy without requiring elevation.
    $policy = New-Object -ComObject HNetCfg.FwPolicy2
    $outbound = @{}
    $blocked = 0
    $ids = @{ Domain=1; Private=2; Public=4 }
    foreach ($name in $ids.Keys) {
        $id = $ids[$name]
        $action = $policy.DefaultOutboundAction($id)
        if ($action -notin 0,1) { throw 'Unknown firewall action' }
        $outbound[$name] = @('Block','Allow')[[int]$action]
        if ($action -eq 0 -and $policy.FirewallEnabled($id)) { $blocked++ }
    }
    $rules = @($policy.Rules | Where-Object {
        $_.Grouping -eq $ShieldGroup -and $_.Enabled -and $_.Direction -eq 2 -and ($_.Action -eq 1 -or $_.Name -eq 'Wocow Shield Active')
    })
    $forceRules = @($policy.Rules | Where-Object {
        $_.Grouping -eq $ForceProxyGroup -and $_.Enabled -and $_.Direction -eq 2 -and $_.Action -eq 0
    })
    return @{
        enabled=($rules.Count -gt 0 -and $blocked -eq 3); firewallOutbound=$outbound; ruleCount=$rules.Count
        forceProxyEnabled=($forceRules.Count -gt 0); forceProxyRuleCount=$forceRules.Count
    }
}
function Get-FirewallState([switch]$ReadOnly) {
    $outbound = @{}
    try {
        $effective = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if ($effective.Count -ne 3) { throw 'Missing effective firewall profiles' }
        $allRules = @(Get-NetFirewallRule -PolicyStore ActiveStore)
        $rules = @($allRules | Where-Object {
            $_.Group -eq $ShieldGroup -and $_.Enabled -eq 'True' -and $_.Direction -eq 'Outbound' -and ($_.Action -eq 'Allow' -or $_.DisplayName -eq 'Wocow Shield Active')
        })
        $forceRules = @($allRules | Where-Object {
            $_.Group -eq $ForceProxyGroup -and $_.Enabled -eq 'True' -and $_.Direction -eq 'Outbound' -and $_.Action -eq 'Block'
        })
    } catch {
        if (!$ReadOnly) { throw }
        return Get-FirewallStateFallback
    }
    foreach ($profile in $effective) { $outbound[[string]$profile.Name] = [string]$profile.DefaultOutboundAction }
    $blocked = @($effective | Where-Object { $_.Enabled -eq 'True' -and $_.DefaultOutboundAction -eq 'Block' })
    return @{
        enabled=($rules.Count -gt 0 -and $blocked.Count -eq 3); firewallOutbound=$outbound; ruleCount=$rules.Count
        forceProxyEnabled=($forceRules.Count -gt 0); forceProxyRuleCount=$forceRules.Count
    }
}
function Remove-ShieldRules {
    # Enumerate local rules so a missing group is harmless but provider failures propagate.
    Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Group -eq $ShieldGroup } | Remove-NetFirewallRule
}
function Remove-ForceProxyRules {
    Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Group -eq $ForceProxyGroup } | Remove-NetFirewallRule
}

$VirtualPattern = '(?i)wintun|wireguard|sing[-_ ]?box|mihomo|clash|openvpn|tailscale|hyper[- ]?v|vethernet|wsl|vmware|virtualbox|loopback|virtual|vpn|tunnel|zerotier|hamachi|wi-fi direct|(?:^|[^a-z])(?:tun|tap)'
function Get-VirtualReason($Adapter) {
    if ("$($Adapter.Name) $($Adapter.InterfaceDescription) $($Adapter.DriverDescription)" -match $VirtualPattern) { return $Matches[0].Trim() }
    $type = if ($null -ne $Adapter.InterfaceType) { [int]$Adapter.InterfaceType } elseif ($null -ne $Adapter.ifType) { [int]$Adapter.ifType } else { 0 }
    if ($Adapter.Virtual -or !$Adapter.HardwareInterface -or $type -notin 6,71) { return 'Non-physical or unknown' }
    return ''
}
function Get-NicKeys {
    $keys = @{}
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    foreach ($sub in (Get-Item -LiteralPath $base).GetSubKeyNames()) {
        if ($sub -notmatch '^\d{4}$') { continue }
        $path = "$base\$sub"
        $id = (Read-WocowRegistryValue $path 'NetCfgInstanceId').value
        if ($id) { $keys[$id] = $path }
    }
    return $keys
}
function Get-WifiAutoConfig($Adapter, $Lines) {
    # Native query works regardless of display language. Fall back to netsh on older drivers.
    $value = [WocowNative]::GetAutoConfig([guid]$Adapter.InterfaceGuid)
    if ($value -ge 0) { return [bool]$value }
    foreach ($line in $Lines) {
        if ($line.Trim().TrimEnd('.') -notmatch ([regex]::Escape($Adapter.Name) + '$')) { continue }
        if ($line -match 'is disabled|已禁用') { return $false }
        if ($line -match 'is enabled|已启用') { return $true }
    }
}
function Get-WocowAdapters {
    $nics = @(Get-NetAdapter)
    $bindings = @(Get-NetAdapterBinding -ComponentID ms_tcpip6)
    $addresses = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue)
    $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4)
    $configs = @(Get-CimInstance Win32_NetworkAdapterConfiguration)
    $keys = Get-NicKeys
    $lines = & "$env:SystemRoot\System32\netsh.exe" wlan show autoconfig 2>$null
    foreach ($nic in $nics) {
        $id = ([guid]$nic.InterfaceGuid).ToString('B')
        $idx = $nic.ifIndex
        $wifi = [int]$nic.InterfaceType -eq 71 -or [int]$nic.NdisPhysicalMedium -in 1,9
        $reason = Get-VirtualReason $nic
        $binding = $bindings | Where-Object Name -eq $nic.Name
        $config = $configs | Where-Object SettingID -eq $id
        $servers = $dns | Where-Object InterfaceIndex -eq $idx
        $static = (Read-WocowRegistryValue "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$id" NameServer).value
        $item = @{
            name=[string]$nic.Name; interfaceDescription=[string]$nic.InterfaceDescription
            status=[string]$nic.Status; macAddress=[string]$nic.MacAddress; interfaceGuid=$id
            enabled=($nic.Status -ne 'Disabled'); isVirtual=[bool]$reason; virtualReason=$reason
            isWifi=$wifi; isBluetooth=([int]$nic.NdisPhysicalMedium -eq 10 -or "$($nic.Name) $($nic.InterfaceDescription)" -match 'Bluetooth|蓝牙')
            ipv6Enabled=[bool]$binding.Enabled
            ipv6GlobalAddresses=@($addresses | Where-Object { $_.InterfaceIndex -eq $idx -and $_.IPAddress -match '^[23][a-f0-9]{3}:' } | ForEach-Object { $_.IPAddress })
            dnsServers=@($servers.ServerAddresses | Where-Object { $_ })
            dnsSource=$(if ($static) { 'static' } else { 'automatic' })
            netbiosOptions=$config.TcpipNetbiosOptions
        }
        if ($keys[$id]) { $item.macOverride = (Read-WocowRegistryValue $keys[$id] NetworkAddress).value }
        if ($wifi) {
            $auto = Get-WifiAutoConfig $nic $lines
            if ($null -ne $auto) { $item.wifiAutoConfig = $auto }
        }
        $item
    }
}

# Audit-only fallback when WMI/CIM is inaccessible. Never pass these objects to a setter.
function Get-ReadOnlyAdapters {
    $keys = Get-NicKeys
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -eq 'NotPresent') { continue }
        $id = $nic.Id
        $physical = $false
        if ($keys[$id]) { $physical = [bool]((Read-WocowRegistryValue $keys[$id] Characteristics).value -band 4) }
        $reason = Get-VirtualReason @{Name=$nic.Name;InterfaceDescription=$nic.Description;HardwareInterface=$physical;InterfaceType=$nic.NetworkInterfaceType}
        $ip = $nic.GetIPProperties()
        $nb = Read-WocowRegistryValue "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_$id" NetbiosOptions
        $item = @{
            name=$nic.Name; interfaceDescription=$nic.Description; status=[string]$nic.OperationalStatus
            macAddress=$nic.GetPhysicalAddress().ToString(); isVirtual=[bool]$reason; virtualReason=$reason
            isWifi=$nic.NetworkInterfaceType -eq 'Wireless80211'; isBluetooth=$nic.Description -match 'Bluetooth|蓝牙'
            ipv6Enabled=$nic.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv6)
            ipv6GlobalAddresses=@($ip.UnicastAddresses | ForEach-Object { $_.Address.ToString() } | Where-Object { $_ -match '^[23][a-f0-9]{3}:' })
            dnsServers=@($ip.DnsAddresses | Where-Object AddressFamily -eq InterNetwork | ForEach-Object { $_.ToString() })
            netbiosOptions=$nb.value
        }
        if ($item.isWifi) {
            $auto = [WocowNative]::GetAutoConfig([guid]$id)
            if ($auto -ge 0) { $item.wifiAutoConfig = [bool]$auto }
        }
        $item
    }
}

function Get-BluetoothRadios {
    # Only radio devices, never paired peripherals, enumerators or virtual children.
    Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Bluetooth'" |
        Where-Object { $_.DeviceID -match '^(USB|PCI|ACPI|UART)\\' -and $_.Present } |
        ForEach-Object { @{instanceId=$_.DeviceID; enabled=$_.ConfigManagerErrorCode -ne 22} }
}
function Find-PhysicalNic($Id) {
    $nic = @(Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq [guid]$Id })
    if ($nic.Count -ne 1 -or (Get-VirtualReason $nic[0])) { throw "Missing or non-physical interface: $Id" }
    return $nic[0]
}
function Set-WifiAuto($Id, $Enabled) {
    $nic = Find-PhysicalNic $Id
    if ($nic.Name -match '["\r\n]') { throw 'Invalid Wi-Fi alias' }
    $state = if ($Enabled) { 'yes' } else { 'no' }
    $null = & "$env:SystemRoot\System32\netsh.exe" wlan set autoconfig "enabled=$state" "interface=$($nic.Name)"
    if ($LASTEXITCODE) { throw "Wi-Fi autoconfig failed: $LASTEXITCODE" }
}
function Set-PhysicalBinding($Id, $Enabled) {
    $nic = Find-PhysicalNic $Id
    $binding = @(Get-NetAdapterBinding -ComponentID ms_tcpip6 | Where-Object Name -eq $nic.Name)
    if ($binding.Count -ne 1) { throw 'IPv6 binding unavailable' }
    if ($Enabled) { Enable-NetAdapterBinding -InputObject $binding[0] -Confirm:$false }
    else { Disable-NetAdapterBinding -InputObject $binding[0] -Confirm:$false }
}
function Set-PhysicalDns($Id, $Servers) {
    $nic = Find-PhysicalNic $Id
    $dns = Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex $nic.ifIndex
    if ($Servers.Count) { Set-DnsClientServerAddress -InputObject $dns -ServerAddresses $Servers }
    else { Set-DnsClientServerAddress -InputObject $dns -ResetServerAddresses }
}
function Set-PhysicalNetbios($Id, $Options) {
    $null = Find-PhysicalNic $Id
    $cfg = Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object SettingID -eq $Id
    $result = Invoke-CimMethod -InputObject $cfg -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=[uint32]$Options}
    if ($result.ReturnValue -eq 1) { $script:Reboot = $true }
    elseif ($result.ReturnValue -ne 0) { throw "SetTcpipNetbios failed: $($result.ReturnValue)" }
}
function Set-PhysicalMac($Id, $Value) {
    $nic = Find-PhysicalNic $Id
    $key = (Get-NicKeys)[$Id]
    if (!$key) { throw 'Network driver key unavailable' }
    Restore-WocowRegistryValue @{path=$key; name='NetworkAddress'; exists=($null -ne $Value); type='String'; value=$Value}
    $nic | Restart-NetAdapter -Confirm:$false
}
function Get-GeoPosition {
    $point = [Windows.Devices.Geolocation.Geolocator,Windows.Devices.Geolocation,ContentType=WindowsRuntime]::DefaultGeoposition
    if ($null -ne $point) {
        return @{ latitude=$point.Latitude; longitude=$point.Longitude; altitude=$point.Altitude }
    }
}
function Set-GeoPosition($Position) {
    $value = $null
    if ($null -ne $Position) {
        $value = [Windows.Devices.Geolocation.BasicGeoposition,Windows.Devices.Geolocation,ContentType=WindowsRuntime]::new()
        $value.Latitude = $Position.latitude
        $value.Longitude = $Position.longitude
        $value.Altitude = $Position.altitude
    }
    [Windows.Devices.Geolocation.Geolocator,Windows.Devices.Geolocation,ContentType=WindowsRuntime]::DefaultGeoposition = $value
}
function Set-HomeGeo($GeoId) {
    if (![WocowNative]::SetUserGeoID($GeoId)) { throw 'SetUserGeoID failed' }
}

$Failures = [Collections.Generic.List[string]]::new()
$Reboot = $false
function Invoke-Step($Label, [scriptblock]$Work) {
    try { $null = & $Work }
    catch { $Failures.Add("$Label - $($_.Exception.Message)") }
}
function Write-Operation {
    $ok = $Failures.Count -eq 0
    $message = if ($ok) { '操作已完成' } else { '部分操作失败，请查看详情或还原快照' }
    Write-Result @{ success=$ok; message=$message; details=$Failures.ToArray(); requiresReboot=$Reboot }
}
