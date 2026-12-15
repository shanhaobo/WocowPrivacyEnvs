# WocowPrivacyEnvs Architecture & Specification

## 1. Overview
**WocowPrivacyEnvs** is a Windows 11 desktop privacy and anti-geolocation-leak console built with **Electron + React + TypeScript + Vite** and a **Node + PowerShell (with inline C# P/Invoke)** system bridge.

**Threat Model**: Prevent local native Windows executables from discovering the host machine's true geographic location (detecting VPN/proxy usage is acceptable; leaking host machine location, BSSID, local timezone/GeoID/codepage, ISP DNS, IPv6, or bypassing proxy via direct outbound sockets is unacceptable).

## 2. Tech Stack & Project Structure
- **Runtime**: Electron + React 19 (or 18) + TypeScript + Vite + Tailwind CSS + Lucide React
- **Build & Packaging**: `vite`, `tsc`, `electron-builder` (with Windows `requestedExecutionLevel: requireAdministrator` in build config)
- **System Bridge**: Node.js `child_process` invoking structured PowerShell scripts (`scripts/ps/*.ps1`) with JSON input/output (`-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ...` + UTF-8 encoding) and inline C# (`Add-Type`) P/Invoke where Win32 APIs are needed.
- **Data Storage**: App userData directory (`%APPDATA%/WocowPrivacyEnvs/` or local dev fallback):
  - `presets.json` (built-in + custom region presets)
  - `snapshot.json` (auto-captured original host Windows state before first mutation)
  - `settings.json` (theme, proxy test config, firewall shield allowlist, mode preferences)
  - `audit-log.json` (timestamped history of changes, applies, rollbacks)
- **Emergency Recovery Script**: Generated automatically to `resources/emergency-recover.ps1` & `emergency-recover.bat` (and copied to userData + optional Desktop button) to immediately remove all `WocowPrivacyEnvs_*` Windows Firewall rules and reset outbound policy to Allow if anything ever goes wrong.

## 3. Built-in Region Presets
Each preset contains:
- `id`, `name`, `regionCode` (ISO-2), `builtIn`
- `timezoneId` (Windows TimeZone ID, e.g. `Pacific Standard Time`)
- `ianaTimezone` (e.g. `America/Los_Angeles`)
- `geoId` (Windows `GEOID`, e.g. US=244, SG=215, JP=122, GB=242, DE=94, KR=134, HK=104, TW=237)
- `locale` (e.g. `en-US`, `en-SG`, `ja-JP`, `en-GB`, `de-DE`, `ko-KR`, `zh-HK`, `zh-TW`)
- `preferredLanguages` (e.g. `["en-US"]`, `["ja-JP","en-US"]`)
- `ntpServer` (e.g. `time.windows.com` or `time.cloudflare.com`)
- `dnsServers` (primary/secondary, e.g. `["1.1.1.1", "8.8.8.8"]`)
- `defaultLatitude`, `defaultLongitude` (for Windows Default Location override)

Built-in 9 presets:
1. 美西洛杉矶 (`us-la`, `Pacific Standard Time`, `America/Los_Angeles`, GeoID `244`, `en-US`, `34.0522, -118.2437`)
2. 美东纽约 (`us-ny`, `Eastern Standard Time`, `America/New_York`, GeoID `244`, `en-US`, `40.7128, -74.0060`)
3. 新加坡 (`sg`, `Singapore Standard Time`, `Asia/Singapore`, GeoID `215`, `en-SG`, `1.3521, 103.8198`)
4. 日本东京 (`jp-tyo`, `Tokyo Standard Time`, `Asia/Tokyo`, GeoID `122`, `ja-JP`, `35.6762, 139.6503`)
5. 英国伦敦 (`gb-lon`, `GMT Standard Time`, `Europe/London`, GeoID `242`, `en-GB`, `51.5074, -0.1278`)
6. 德国法兰克福 (`de-fra`, `W. Europe Standard Time`, `Europe/Berlin`, GeoID `94`, `de-DE`, `50.1109, 8.6821`)
7. 韩国首尔 (`kr-sel`, `Korea Standard Time`, `Asia/Seoul`, GeoID `134`, `ko-KR`, `37.5665, 126.9780`)
8. 中国香港 (`hk`, `China Standard Time`, `Asia/Hong_Kong`, GeoID `104`, `zh-HK`, `22.3193, 114.1694`)
9. 中国台湾 (`tw`, `Taipei Standard Time`, `Asia/Taipei`, GeoID `237`, `zh-TW`, `25.0330, 121.5654`)

Users can Add / Edit / Duplicate / Delete custom presets, and Import / Export presets as JSON.

## 4. Six Core Privacy & Anti-Leak Modules

### Module 1: Location & Wireless Scanning (`locationWireless`)
- **Tiered Mode**:
  - `compatible` (default "兼容安全档"):
    - Disable & stop `lfsvc` (Geolocation Service), `SensrSvc` (Sensor Service), `SensorService`, `MapsBroker`
    - Deny Windows 11 `CapabilityAccessManager\ConsentStore\location` and `wifiData` (blocks Win11 24H2+ Wi-Fi BSSID queries from non-system apps)
    - Disable Location sensors in Registry (`LocationAndSensors\DisableLocation`, `DisableSensors`, `DisableWindowsLocationProvider`)
    - Override Windows Default Location coordinates (`DefaultLocation` registry) to preset lat/lon
    - Disable Wi-Fi background scanning (`netsh wlan set autoconfig enabled=no interface="<wifi>"`) while keeping active Wi-Fi connection alive
    - Stop/disable Bluetooth Support Service (`bthserv`) or disable discovery
  - `strict` ("极严隔离档"):
    - All of `compatible`, PLUS hard-disable Wi-Fi and Bluetooth hardware adapters (`Disable-NetAdapter` / Bluetooth PnP device disable), leaving Ethernet / designated virtual adapters active.

### Module 2: Time & Regional Identity (`timeRegion`)
- Disable automatic timezone (`tzautoupdate` service + `HKLM\SYSTEM\CurrentControlSet\Services\tzautoupdate` Start=4)
- Set Windows system timezone (`Set-TimeZone -Id <timezoneId>`)
- Set Windows Home Location GeoID via Win32 `SetUserGeoID` (and `HKCU\Control Panel\International\Geo\Nation` + `Name`)
- Set Regional Format (`Set-Culture <locale>` / `HKCU\Control Panel\International` locale settings)
- Configure NTP time server (`w32tm /config /manualpeerlist:<ntpServer> /syncfromflags:manual /update`)

### Module 3: Language, IME & Code Page (`languageCodePage`)
- **Immediate Layer (default on)**:
  - Update Windows Preferred Application Language list (`Set-WinUserLanguageList` / `HKCU\Control Panel\International\User Profile\Languages`) while **preserving existing Chinese IME / input methods** and NOT touching Windows Display Language.
- **Advanced Toggles (off by default, with explicit risk warning in UI)**:
  - `hideChineseIme`: Temporarily exclude `zh-CN` keyboard layout from active language list (restorable from snapshot).
  - `systemCodePageUtf8`: Switch system non-Unicode locale / UTF-8 Beta (`Set-WinSystemLocale en-US` / ACP=65001, requires Windows reboot to take effect).

### Module 4: Network Anti-Leak (`networkAntiLeak`)
- Auto-classify network adapters into:
  - **Virtual / Proxy adapters** (TUN, TAP, WireGuard, Sing-box, Mihomo/Clash, OpenVPN, Tailscale, Wintun, Hyper-V/WSL): **ALWAYS PRESERVED, NEVER BROKEN**
  - **Physical adapters** (Ethernet / Wi-Fi): apply protections
- On physical adapters:
  - Disable IPv6 binding (`Disable-NetAdapterBinding -ComponentID ms_tcpip6`)
  - Replace ISP/domestic DNS with preset clean DNS (`Set-DnsClientServerAddress`)
  - Disable LLMNR (`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast = 0`)
  - Disable NetBIOS over TCP/IP (`TcpipNetbiosOptions = 2` via WMI/registry)
  - Disable mDNS (`HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\EnableMDNS = 0`)
  - Optional MAC address randomization / spoof toggle on selected physical adapter (off by default)

### Module 5: Windows Telemetry & Privacy (`telemetryPrivacy`)
- Disable `DiagTrack` (Connected User Experiences and Telemetry) and `dmwappushservice`
- Disable Advertising ID (`HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo\Enabled = 0`)
- Disable Location History (`HKLM\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors\DisableLocation = 1` + activity feed)
- Disable Clipboard Cloud Sync & History sync (`AllowClipboardHistory`, `AllowCrossDeviceClipboard`)
- Disable Online Speech Recognition (`HasAccepted = 0`)

### Module 6: Windows Firewall Outbound Shield / Kill Switch (`firewallShield`)
- Optional toggleable shield that enforces outbound isolation using Windows Firewall (`NetSecurity` / `netsh advfirewall`) with rule group `WocowPrivacyEnvs_Shield`:
  - Always allow loopback (`127.0.0.1`, `::1`)
  - Optionally allow private LAN subnets (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`)
  - Allow traffic on user-selected **Virtual/TUN/VPN Adapters** (via InterfaceAlias / InterfaceType rules)
  - Allow traffic for user-selected **Proxy Client EXE paths** (manual file picker + quick-pick from currently running processes!)
  - Set outbound default action to Block on active firewall profiles while shield is active (with all WocowPrivacyEnvs allow rules active)
- **Dead-Man's Switch (15-second Confirmation Auto-Rollback)**:
  - When enabling the shield, main process starts a 15-second timer. If the user does not click "确认网络正常" within 15 seconds, the main process automatically rolls back the firewall shield rules and restores default outbound Allow!
- **Standalone Emergency Recovery Script**:
  - One-click export/open `WocowPrivacyEnvs-Emergency-Recover.bat` & `.ps1` that removes all `WocowPrivacyEnvs_Shield` rules and sets outbound default to Allow even if the app crashes.

## 5. Dual-Mode Risk Audit Engine
1. **Offline Local-Exe Perspective Probe** (100% offline, real host checks):
   - Uses Win32 `WlanGetNetworkBssList` via inline C# P/Invoke to count how many nearby Wi-Fi BSSIDs a local exe can currently read!
   - Reads real `TimeZoneInfo.Local`, Win32 `GetUserGeoID`, `GetACP()` code page, `CultureInfo.CurrentCulture`, `User Profile\Languages`
   - Checks active physical NICs for global IPv6 addresses, domestic ISP DNS (`114.114.*`, `223.5.*`, `119.29.*`, `180.76.*`, local router gateway DNS, etc.), LLMNR/NetBIOS/mDNS status
   - Checks `lfsvc`, `SensrSvc`, `bthserv`, `DiagTrack`, Win11 `CapabilityAccessManager` location & `wifiData` values, Firewall Shield status
   - Computes a 0-100 Privacy Score with categorized findings (`high` / `medium` / `low` / `pass`) and per-item **one-click Fix** buttons.
2. **Manual Exit IP & DNS Consistency Check** (ONLY triggered manually by user button or post-apply explicit check — NEVER silent background polling):
   - Supports direct/system proxy or user-configured HTTP/SOCKS proxy URL (`http://127.0.0.1:7890` etc.)
   - Fetches exit IP geolocation (country, city, IANA timezone, ISP/ASN) from public JSON APIs with fallback (`ipwho.is`, `ipapi.co`, `ip-api.com`)
   - Compares Exit IP country & timezone against current host Windows timezone & GeoID
   - Provides **"按当前出口 IP 一键对齐"** (auto-selects matching preset or generates dynamic alignment parameters and applies them).

## 6. UI / UX Design
- **Aesthetic**: Modern high-contrast geek security console; Dark theme default + Light theme toggle; crisp typography, status badges, monospace technical readouts, clear risk badges.
- **Privileges Banner**: On startup checks `IsInRole(Administrator)`. If not elevated, displays a prominent top banner with a one-click **"以管理员身份重启"** button (and disables destructive mutations with clear tooltip).
- **Left Sidebar Navigation (5 views)**:
  1. `总览与一键切换` (Dashboard): Current active preset, privacy score ring, quick region preset cards + CRUD modal + JSON import/export, "按当前出口 IP 一键对齐", "一键还原原始快照", Safe vs Strict wireless mode switcher.
  2. `泄露自检审计` (Leak Audit): Offline Local-Exe Perspective Probe results (with per-item one-click fix), plus Manual Exit IP & DNS Consistency Checker with proxy configuration.
  3. `模块细项配置` (Modules): Granular toggles & live current-vs-target inspector for all 5 system modules (Location/Wireless, Time/Region, Language/CodePage with advanced warnings, Network Anti-Leak with adapter classification table, Telemetry/Privacy).
  4. `防火墙护盾` (Firewall Shield): Kill Switch toggle with 15-second confirmation modal/countdown, Virtual Adapter multi-select, Proxy EXE allowlist (file picker + running process picker), LAN toggle, Emergency Recovery Script generator.
  5. `快照与还原日志` (Snapshots & Logs): View captured original host snapshot details, re-capture snapshot (with warning), one-click Full Restore, and searchable operation audit log.
- **System Tray**: Tray icon with quick menu (Active Preset indicator, quick-switch top presets, Safe/Strict toggle, Restore Original Snapshot, Open Console, Quit).
