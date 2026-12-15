param(
    [Parameter(Mandatory)][ValidateSet('status','enable','disable','listProcesses','scanExecutables','enableForceProxy','disableForceProxy')][string]$Action,
    [string]$PayloadPath
)
. "$PSScriptRoot\common.ps1"
if ($Action -eq 'status') { Write-Result (Get-FirewallState -ReadOnly); return }
if ($Action -eq 'listProcesses') {
    $seen = @{}
    $items = [Collections.Generic.List[object]]::new()
    try {
        foreach ($process in (Get-CimInstance Win32_Process)) {
            $path = [string]$process.ExecutablePath
            if (!$path -or $path -notmatch '^[a-z]:\\.+\.exe$') { continue }
            $key = $path.ToLowerInvariant()
            if ($seen[$key]) { continue }
            $seen[$key] = $true
            $items.Add(@{pid=[int]$process.ProcessId; name=([IO.Path]::GetFileNameWithoutExtension($path)); path=$path; description=''})
        }
    } catch {
        $sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
        foreach ($process in (Get-Process)) {
            try {
                if ($process.SessionId -ne $sessionId) { continue }
                $path = $process.Path
                if (!$path -or $path -notmatch '^[a-z]:\\.+\.exe$') { continue }
                $key = $path.ToLowerInvariant()
                if ($seen[$key]) { continue }
                $seen[$key] = $true
                $items.Add(@{pid=$process.Id; name=$process.ProcessName; path=$path; description=[string]$process.Description})
            } catch { continue }
        }
    }
    Write-Result $items.ToArray()
    return
}
if ($Action -eq 'scanExecutables') {
    $req = Read-Payload $PayloadPath
    $names = @($req.names | Where-Object { $_ -is [string] -and $_ -match '^[A-Za-z0-9._-]{1,64}$' })
    $seen = @{}
    $found = [Collections.Generic.List[object]]::new()
    function Add-Scanned($Query, $CandidatePath, $Source) {
        if (!$CandidatePath) { return }
        $clean = $CandidatePath.Trim().Trim('"')
        if ($clean -notmatch '^[a-z]:\\.+\.exe$') { return }
        if (!(Test-Path -LiteralPath $clean -PathType Leaf)) { return }
        $full = [IO.Path]::GetFullPath($clean)
        $key = $full.ToLowerInvariant()
        if ($seen[$key]) { return }
        $seen[$key] = $true
        $found.Add(@{ query=$Query; name=([IO.Path]::GetFileName($full)); path=$full; source=$Source })
    }
    # 1. Running processes (captures portable proxy cores like xray.exe / v2rayN.exe anywhere on disk).
    $procs = @()
    try {
        $procs = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | ForEach-Object { @{ name=$_.Name; path=[string]$_.ExecutablePath } })
    } catch {
        foreach ($p in (Get-Process)) {
            try { if ($p.Path) { $procs += @{ name=([IO.Path]::GetFileName($p.Path)); path=$p.Path } } } catch {}
        }
    }
    $pathDirs = @($env:PATH -split ';' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } | Select-Object -Unique)
    $commonDirs = @(
        (Join-Path $env:USERPROFILE '.local\bin'),
        (Join-Path $env:LOCALAPPDATA 'agy\bin'),
        (Join-Path $env:LOCALAPPDATA 'Programs\OpenAI\Codex\bin'),
        (Join-Path $env:ProgramFiles 'Google\Chrome\Application'),
        (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) }

    foreach ($rawName in $names) {
        $exeName = if ($rawName -match '\.exe$') { $rawName } else { "$rawName.exe" }
        $stem = $exeName -replace '\.exe$',''
        foreach ($proc in $procs) {
            if ($proc.name -ieq $exeName) { Add-Scanned $stem $proc.path 'process' }
        }
        foreach ($dir in $pathDirs) {
            $candidate = Join-Path $dir $exeName
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { Add-Scanned $stem $candidate 'path' }
        }
        foreach ($hive in 'HKLM:\','HKCU:\') {
            $regVal = (Read-WocowRegistryValue "${hive}SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$exeName" '').value
            if ($regVal) { Add-Scanned $stem ([string]$regVal) 'registry' }
        }
        foreach ($dir in $commonDirs) {
            $candidate = Join-Path $dir $exeName
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { Add-Scanned $stem $candidate 'common' }
        }
    }
    Write-Result $found.ToArray()
    return
}

Assert-WocowAdmin
if ($Action -eq 'disableForceProxy') {
    Remove-ForceProxyRules
    Write-Result (Get-FirewallState)
    return
}
if ($Action -eq 'enableForceProxy') {
    $started = $false
    try {
        $req = Read-Payload $PayloadPath
        $exes = @($req.executables)
        if (!$exes.Count) { throw 'No target executables specified for force-proxy block' }
        foreach ($exe in $exes) {
            if ($exe -notmatch '^[a-z]:\\.+\.exe$' -or !(Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Invalid executable: $exe" }
        }
        $started = $true
        Remove-ForceProxyRules
        foreach ($exe in $exes) {
            $null = New-NetFirewallRule -Group $ForceProxyGroup -Direction Outbound -Action Block -Profile Any -Enabled True `
                -PolicyStore PersistentStore -DisplayName "Wocow ForceProxy $([IO.Path]::GetFileName($exe))" -Program $exe
        }
        $state = Get-FirewallState
        if (!$state.forceProxyEnabled -or $state.forceProxyRuleCount -ne $exes.Count) {
            throw 'Effective firewall policy did not accept force-proxy block rules'
        }
        Write-Result $state
    } catch {
        if ($started) { try { Remove-ForceProxyRules } catch {} }
        throw
    }
    return
}
function Disable-Shield {
    try { Remove-ShieldRules }
    finally { Set-NetFirewallProfile -Name $Profiles -DefaultOutboundAction Allow }
}
if ($Action -eq 'disable') {
    Disable-Shield
    Write-Result (Get-FirewallState)
    return
}

$started = $false
try {
    $allow = Read-Payload $PayloadPath
    if ($allow.allowedAdapters.Count) {
        $adapters = @(Get-NetAdapter)
        foreach ($alias in $allow.allowedAdapters) {
            $nic = @($adapters | Where-Object Name -eq $alias)
            if ($alias -match '[*?\[\]]' -or $nic.Count -ne 1 -or !(Get-VirtualReason $nic[0])) {
                throw 'Only exact virtual interface aliases are allowed'
            }
        }
    }
    foreach ($exe in $allow.allowedExecutables) {
        if ($exe -notmatch '^[a-z]:\\.+\.exe$' -or !(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Invalid proxy executable' }
    }
    $rule = @{ Group=$ShieldGroup; Direction='Outbound'; Action='Allow'; Profile='Any'; Enabled='True'; PolicyStore='PersistentStore' }
    $previous = @(Get-NetFirewallProfile -PolicyStore PersistentStore)
    if ($previous.Count -ne 3) { throw 'Missing firewall profiles' }
    $started = $true
    Remove-ShieldRules
    # Windows Filtering Platform natively exempts loopback (127.0.0.1 / ::1) and Windows Firewall
    # rejects loopback IPv6 addresses in -RemoteAddress. Add a non-permissive RFC 5737 sentinel rule.
    $null = New-NetFirewallRule -Group $ShieldGroup -Direction Outbound -Action Block -Profile Any -Enabled True -PolicyStore PersistentStore -DisplayName 'Wocow Shield Active' -RemoteAddress '192.0.2.1'
    if ($allow.allowLan) {
        $null = New-NetFirewallRule @rule -DisplayName 'Wocow LAN' -RemoteAddress 'LocalSubnet','192.168.0.0/16','10.0.0.0/8','172.16.0.0/12','169.254.0.0/16'
    }
    foreach ($alias in $allow.allowedAdapters) {
        $null = New-NetFirewallRule @rule -DisplayName "Wocow VPN $alias" -InterfaceAlias $alias
    }
    foreach ($exe in $allow.allowedExecutables) {
        $null = New-NetFirewallRule @rule -DisplayName "Wocow Proxy $([IO.Path]::GetFileName($exe))" -Program $exe
    }
    Set-NetFirewallProfile -Name $Profiles -DefaultOutboundAction Block
    $state = Get-FirewallState
    if (!$state.enabled -or $state.ruleCount -ne (1 + [int]$allow.allowLan + $allow.allowedAdapters.Count + $allow.allowedExecutables.Count)) {
        throw 'Effective firewall policy did not accept shield rules'
    }
    Write-Result $state
} catch {
    $reason = $_.Exception.Message
    if ($started) {
        try { Remove-ShieldRules }
        finally {
            foreach ($old in $previous) { Set-NetFirewallProfile -Name $old.Name -DefaultOutboundAction $old.DefaultOutboundAction }
        }
    }
    # A verified rollback must not be followed by an unconditional reset to Allow.
    Write-Result @{ reverted=$true; message=$reason }
}
