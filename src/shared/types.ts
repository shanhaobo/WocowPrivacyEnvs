/** Shared IPC and persistence contracts. All timestamps are ISO 8601 strings. */
export interface RegionPreset {
  id: string
  name: string
  regionCode: string
  builtIn: boolean
  timezoneId: string
  ianaTimezone: string
  geoId: number
  locale: string
  preferredLanguages: string[]
  ntpServer: string
  dnsServers: [primary: string, secondary: string]
  defaultLatitude: number
  defaultLongitude: number
}

export type WirelessMode = 'compatible' | 'strict'

export interface ModuleConfig {
  locationWireless: boolean
  timeRegion: boolean
  languageCodePage: boolean
  networkAntiLeak: boolean
  telemetryPrivacy: boolean

  // Advanced options require explicit opt-in, independent of module switches.
  hideChineseIme: boolean
  systemCodePageUtf8: boolean
  macRandomization: boolean
  /** Physical interface only. No selection must never mean all interfaces. */
  macAdapterName?: string
}

export const FIREWALL_CONFIRMATION_SECONDS = 15

export interface FirewallShieldConfig {
  enabled: boolean
  allowLan: boolean
  allowedAdapters: string[]
  allowedExecutables: string[]
  /** Independent per-app explicit Outbound Block rules (forces apps onto 127.0.0.1 proxy). */
  forceProxyEnabled: boolean
  blockedExecutables: string[]
  /** Main owns the deadline and rolls back even if the renderer disappears. */
  pendingConfirmation: boolean
  countdownSeconds: number
}

export type FirewallAllowlist = Pick<
  FirewallShieldConfig, 'allowLan' | 'allowedAdapters' | 'allowedExecutables'
>

export type FirewallRulesPatch = Partial<
  Pick<FirewallShieldConfig, 'allowLan' | 'allowedAdapters' | 'allowedExecutables' | 'blockedExecutables'>
>

export type ScanPurpose = 'proxyCore' | 'forceProxy'

export interface ScannedExecutableInfo {
  query: string
  name: string
  path: string
  source: 'process' | 'path' | 'registry' | 'common'
  category: 'proxyCore' | 'proxyUi' | 'app'
  recommended: boolean
  note: string
}

export const DEFAULT_PROXY_CORE_SCAN = [
  'xray', 'sing-box', 'mihomo', 'v2ray', 'clash', 'hysteria', 'wireguard', 'v2rayN',
] as const

export const DEFAULT_FORCE_PROXY_SCAN = [
  'chrome', 'agy', 'codex', 'claude',
] as const

export interface NetworkAdapterInfo {
  name: string
  interfaceDescription: string
  status: string
  macAddress: string
  isVirtual: boolean
  virtualReason: string
  ipv6Enabled: boolean
  ipv6GlobalAddresses: string[]
  dnsServers: string[]
  isWifi: boolean
  isBluetooth: boolean
}

export interface RunningProcessInfo {
  pid: number
  name: string
  path: string
  description: string
}

export interface ServiceSnapshot {
  startType: 'Automatic' | 'Manual' | 'Disabled' | 'Boot' | 'System'
  delayedAutoStart: boolean
  running: boolean
}

// Preserve missing values separately from zero, empty strings and empty lists.
// QWORDs use decimal strings to avoid precision loss in JSON.
export type RegistrySnapshot = {
  path: string
  name: string
} & (
  | { exists: false; keyExisted?: boolean }
  | { exists: true; type: 'String' | 'ExpandString' | 'QWord'; value: string }
  | { exists: true; type: 'DWord'; value: number }
  | { exists: true; type: 'MultiString'; value: string[] }
  | { exists: true; type: 'Binary' | 'None'; value: number[] }
)

export interface AdapterSnapshot extends NetworkAdapterInfo {
  interfaceGuid: string
  enabled: boolean
  dnsSource: 'automatic' | 'static'
  netbiosOptions: 0 | 1 | 2 | null
  wifiAutoConfig?: boolean
  macOverride?: string | null
}

export interface HostSnapshot {
  capturedAt: string
  /** Absent if Windows denied access, null if no default position was set. */
  defaultLocation?: { latitude: number; longitude: number; altitude: number } | null
  timezoneId: string
  autoTimezone: boolean
  geoId: number
  locale: string
  preferredLanguages: string[]
  inputMethods: Record<string, string[]>
  systemLocale: string
  codePage: number
  ntpServer: string
  services: Record<string, ServiceSnapshot>
  registryValues: RegistrySnapshot[]
  adapters: AdapterSnapshot[]
  bluetoothDevices: { instanceId: string; enabled: boolean }[]
  firewallOutbound: Record<'Domain' | 'Private' | 'Public', 'Allow' | 'Block' | 'NotConfigured'>
}

export type AuditCategory =
  | 'locationWireless'
  | 'timeRegion'
  | 'languageCodePage'
  | 'networkAntiLeak'
  | 'telemetryPrivacy'
  | 'firewallShield'

export interface OfflineAuditItem {
  id: string
  category: AuditCategory
  title: string
  severity: 'high' | 'medium' | 'low' | 'pass'
  currentValue: string
  detail: string
  fixActionId?: string
  requiresAdmin: boolean
  requiresReboot?: boolean
}

export interface OfflineAuditReport {
  timestamp: string
  score: number
  isAdmin: boolean
  /** null means the probe was unavailable, distinct from zero visible BSSIDs. */
  wifiBssidCount: number | null
  codePage: number
  currentTimezone: string
  currentGeoId: number
  currentLocale: string
  currentLanguages: string[]
  firewallShieldActive: boolean
  items: OfflineAuditItem[]
  adapters: NetworkAdapterInfo[]
}

export interface ExitIpCheckResult {
  timestamp: string
  ip: string
  countryCode: string
  country: string
  city: string
  ianaTimezone: string
  isp: string
  asn?: string
  dnsLeakWarning: boolean
  matchedPresetId?: string
  timezoneMismatch: boolean
  countryMismatch: boolean
  /** Redacted proxy description. Never include credentials. */
  proxyUsed: string
  error?: string
}

export interface AuditLogEntry {
  id: string
  timestamp: string
  action: string
  summary: string
  status: 'success' | 'warning' | 'error'
  details?: string
}

export interface AppSettings {
  theme: 'dark' | 'light'
  wirelessMode: WirelessMode
  moduleConfig: ModuleConfig
  firewallConfig: FirewallShieldConfig
  proxyCheckMode: 'system' | 'direct' | 'custom'
  customProxyUrl: string
  activePresetId?: string
}

export function createDefaultSettings(): AppSettings {
  return {
    theme: 'dark',
    wirelessMode: 'compatible',
    moduleConfig: {
      locationWireless: true,
      timeRegion: true,
      languageCodePage: true,
      networkAntiLeak: true,
      telemetryPrivacy: true,
      hideChineseIme: false,
      systemCodePageUtf8: false,
      macRandomization: false,
    },
    firewallConfig: {
      enabled: false,
      allowLan: false,
      allowedAdapters: [],
      allowedExecutables: [],
      forceProxyEnabled: false,
      blockedExecutables: [],
      pendingConfirmation: false,
      countdownSeconds: 0,
    },
    proxyCheckMode: 'system',
    customProxyUrl: '',
  }
}

// Applying a preset and changing the live firewall state have dedicated commands.
export type SettingsPatch = Partial<Omit<AppSettings, 'activePresetId' | 'firewallConfig'>> & {
  firewallConfig?: FirewallRulesPatch
}

export type CustomPresetInput = Omit<RegionPreset, 'id' | 'builtIn'>
export type ProxyCheckOptions = Pick<AppSettings, 'proxyCheckMode' | 'customProxyUrl'>

export interface OperationResult {
  success: boolean
  message: string
  details?: string[]
  requiresReboot?: boolean
}

export interface RecoveryScripts {
  batPath: string
  ps1Path: string
}

/** Only named operations cross the bridge. Main validates all arguments and privileges. */
export interface WocowCommands {
  isAdmin(): Promise<boolean>
  restartAsAdmin(): Promise<void>
  getSettings(): Promise<AppSettings>
  saveSettings(patch: SettingsPatch): Promise<AppSettings>

  getPresets(): Promise<RegionPreset[]>
  createPreset(input: CustomPresetInput): Promise<RegionPreset>
  updatePreset(id: string, input: CustomPresetInput): Promise<RegionPreset>
  duplicatePreset(id: string): Promise<RegionPreset>
  deletePreset(id: string): Promise<void>
  /** Native file dialogs return null on cancellation. */
  importPresets(): Promise<RegionPreset[] | null>
  exportPresets(ids?: string[]): Promise<string | null>
  applyPreset(id: string): Promise<OperationResult>

  getNetworkAdapters(): Promise<NetworkAdapterInfo[]>
  runOfflineAudit(): Promise<OfflineAuditReport>
  fixAuditItem(fixActionId: string): Promise<OperationResult>
  /** User-initiated only. Never invoked by startup, timers or offline audits. */
  checkExitIp(options?: ProxyCheckOptions): Promise<ExitIpCheckResult>
  /** Reference a successful check held by main for preset or dynamic alignment. */
  alignToExitIp(checkTimestamp: string): Promise<OperationResult>

  getRunningProcesses(): Promise<RunningProcessInfo[]>
  pickExecutable(): Promise<string | null>
  scanPresetExecutables(purpose: ScanPurpose, names?: string[]): Promise<ScannedExecutableInfo[]>
  getFirewallStatus(): Promise<FirewallShieldConfig>
  enableFirewallShield(allowlist: FirewallAllowlist): Promise<FirewallShieldConfig>
  confirmFirewallShield(): Promise<FirewallShieldConfig>
  disableFirewallShield(): Promise<FirewallShieldConfig>
  enableForceProxy(executables: string[]): Promise<FirewallShieldConfig>
  disableForceProxy(): Promise<FirewallShieldConfig>
  exportRecoveryScripts(destination: 'desktop' | 'dialog'): Promise<RecoveryScripts | null>
  openRecoveryFolder(): Promise<void>

  getSnapshot(): Promise<HostSnapshot | null>
  /** Only an explicitly confirmed re-capture should replace an existing snapshot. */
  captureSnapshot(overwrite?: boolean): Promise<HostSnapshot>
  restoreSnapshot(): Promise<OperationResult>
  getAuditLog(query?: string): Promise<AuditLogEntry[]>
}

export interface WocowEvents {
  settingsChanged: AppSettings
  firewallChanged: FirewallShieldConfig
  auditLogAdded: AuditLogEntry
  snapshotChanged: HostSnapshot
}

export type Unsubscribe = () => void

export interface WocowApi extends WocowCommands {
  onSettingsChanged(listener: (settings: AppSettings) => void): Unsubscribe
  onFirewallChanged(listener: (config: FirewallShieldConfig) => void): Unsubscribe
  onAuditLogAdded(listener: (entry: AuditLogEntry) => void): Unsubscribe
  onSnapshotChanged(listener: (snapshot: HostSnapshot) => void): Unsubscribe
}

declare global {
  interface Window {
    readonly wocow: WocowApi
  }
}
