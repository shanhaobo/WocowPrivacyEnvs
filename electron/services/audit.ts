import { isDomesticDns, isLocalDns } from '../../src/shared/geoData'
import type {
  AdapterSnapshot, AppSettings, HostSnapshot, OfflineAuditItem, OfflineAuditReport, RegionPreset,
} from '../../src/shared/types'
import { runPS } from './psRunner'
import { auditSchema, validate } from './validation'

export const fixes = [
  'location', 'wifiData', 'wifi', 'bluetooth', 'timezone', 'geo', 'culture', 'ntp',
  'languages', 'codePage', 'dns', 'ipv6', 'llmnr', 'netbios', 'mdns', 'telemetry', 'tracking', 'firewall',
] as const

type RawAudit = Omit<OfflineAuditReport, 'score' | 'timestamp' | 'items' | 'wifiBssidCount' | 'adapters'> & {
  wifiBssidCount: number
  adapters: Omit<AdapterSnapshot, 'enabled' | 'interfaceGuid' | 'dnsSource'>[]
  autoTimezone: boolean
  systemLocale: string
  ntpServer: string
  registry: Record<string,unknown>
  services: HostSnapshot['services']
  unavailable: string[]
}

export async function audit(target: RegionPreset, settings: AppSettings): Promise<OfflineAuditReport> {
  const raw = validate<RawAudit>(auditSchema, await runPS('audit', ''))
  const { isAdmin, currentLanguages, currentLocale, currentTimezone, currentGeoId, codePage, firewallShieldActive } = raw
  const wifiBssidCount = raw.wifiBssidCount < 0 ? null : raw.wifiBssidCount
  const items: OfflineAuditItem[] = []
  let penalty = 0
  let totalWeight = 0
  function finding(category: OfflineAuditItem['category'], id: typeof fixes[number] | 'probe', title: string,
    currentValue: string, risk: boolean, severity: OfflineAuditItem['severity'], detail: string, canFix = true) {
    const weight = { high: 11, medium: 6, low: 3, pass: 0 }[severity]
    totalWeight += weight
    if (risk) penalty += weight
    items.push({
      category, id, title, currentValue: currentValue || '未知', severity: risk ? severity : 'pass', detail,
      fixActionId: risk && canFix && id !== 'probe' ? id : undefined, requiresAdmin: true,
      requiresReboot: id === 'codePage' && risk,
    })
  }
  const reg = raw.registry
  const adapters = raw.adapters
  const physical = adapters.filter(a => !a.isVirtual && !a.isBluetooth && a.status === 'Up')
  const wireless = adapters.filter(a => a.isWifi && !a.isVirtual && a.status !== 'Disabled')
  const enabled = (...names: string[]) => names.filter(name => {
    const svc = raw.services[name]
    return svc && (svc.running || svc.startType !== 'Disabled')
  })
  if (raw.unavailable.length) {
    finding('networkAntiLeak','probe','部分检测受限',raw.unavailable.join('、'),true,'low',
      '部分系统接口不可用。网卡信息可能来自只读备用接口，请以管理员身份复查。',false)
  }
  const location = enabled('lfsvc','SensrSvc','SensorService','MapsBroker')
  const policies = ['DisableLocation','DisableSensors','DisableWindowsLocationProvider'].every(k => reg[k] === 1)
  finding('locationWireless','location','定位和传感器',location.join('、') || '服务已停用或未安装',
    !!location.length || !policies || reg.location !== 'Deny' || reg.machineLocation !== 'Deny','high',
    '关闭定位服务、传感器及定位授权。当前用户授权 ' + (reg.location ?? '未配置'))
  finding('locationWireless','wifiData','Wi-Fi 数据授权',[reg.wifiData ?? '未配置',reg.machineWifi ?? '未配置'].join(' / '),
    reg.wifiData !== 'Deny' || reg.machineWifi !== 'Deny','high','拒绝用户和设备级 wifiData 访问，限制应用读取附近无线网络。')
  const visible = wifiBssidCount !== null && wifiBssidCount > 0
  const scanning = wireless.some(a => a.wifiAutoConfig !== false)
  const strict = settings.wirelessMode === 'strict'
  finding('locationWireless','wifi','附近可见 BSSID',wifiBssidCount === null ? '无法访问 WLAN API' : String(wifiBssidCount),
    visible || scanning || wifiBssidCount === null || (strict && !!wireless.length),visible ? 'high' : 'low',
    strict ? '极严模式将禁用物理无线网卡，当前无线连接会断开。' : '关闭无线自动配置。已有扫描缓存可能暂时可见，自动重连可能受影响。', !!wireless.length)
  const bt = enabled('bthserv').length > 0
  finding('locationWireless','bluetooth','蓝牙发现',bt ? '服务可用' : '服务已停用或未安装',
    bt || strict && adapters.some(a => !a.isVirtual && a.isBluetooth && a.status !== 'Disabled'),'medium',
    strict ? '极严模式会禁用蓝牙设备，可能影响键鼠。' : '停用蓝牙支持服务以降低附近设备探测风险。')

  finding('timeRegion','timezone','时区和自动时区',currentTimezone + (raw.autoTimezone ? ' · 自动' : ' · 手动'),
    raw.autoTimezone || currentTimezone !== target.timezoneId,'high','关闭自动时区并设置为 ' + target.timezoneId)
  finding('timeRegion','geo','主位置 GeoID',String(currentGeoId),currentGeoId !== target.geoId,'high',
    '目标地区为 ' + target.name + ' (' + target.geoId + ')')
  finding('timeRegion','culture','区域格式',currentLocale,currentLocale !== target.locale,'medium','目标区域格式为 ' + target.locale)
  finding('timeRegion','ntp','时间服务器',raw.ntpServer,raw.ntpServer.split(',')[0] !== target.ntpServer,'low','目标时间服务器为 ' + target.ntpServer)
  finding('languageCodePage','languages','首选应用语言',currentLanguages.join('、'),
    !target.preferredLanguages.every((l,i) => currentLanguages[i] === l),'medium','目标首选语言为 ' + target.preferredLanguages.join('、'))
  finding('languageCodePage','codePage','系统代码页',codePage + ' · ' + raw.systemLocale,
    settings.moduleConfig.systemCodePageUtf8 ? codePage !== 65001 : [936,950].includes(codePage),'medium',
    '非 Unicode 应用可读取系统代码页。需明确开启 UTF-8 选项，重启后生效。', settings.moduleConfig.systemCodePageUtf8)

  const dns = physical.flatMap(a => a.dnsServers).filter(d => isDomesticDns(d) || isLocalDns(d))
  const ipv6 = physical.flatMap(a => a.ipv6GlobalAddresses)
  const netbios = physical.filter(a => a.netbiosOptions !== 2)
  finding('networkAntiLeak','dns','物理网卡 DNS',dns.join('、') || '未发现可疑地址',!!dns.length,'high',
    '国内解析器或局域网转发可能暴露网络来源。目标 DNS 为 ' + target.dnsServers.join('、'))
  finding('networkAntiLeak','ipv6','物理网卡公网 IPv6',ipv6.join('、') || '无公网地址',
    !!ipv6.length || physical.some(a => a.ipv6Enabled),ipv6.length ? 'high' : 'low','仅关闭物理网卡的 IPv6 绑定，保留隧道接口。')
  finding('networkAntiLeak','netbios','NetBIOS',netbios.map(a => a.name).join('、') || '未发现启用的接口',
    !!netbios.length,'medium','关闭物理网卡的 NetBIOS over TCP/IP。')
  for (const [id, key, name] of [['llmnr','EnableMulticast','LLMNR'],['mdns','EnableMDNS','mDNS']] as const) {
    finding('networkAntiLeak',id,name,String(reg[key] ?? '未配置'),reg[key] !== 0,'medium','禁用本地多播名称解析，可能影响局域网发现。')
  }
  const telemetry = enabled('DiagTrack','dmwappushservice')
  finding('telemetryPrivacy','telemetry','诊断遥测服务',telemetry.join('、') || '已停用或未安装',!!telemetry.length,'medium','停用诊断跟踪和推送服务。')
  const tracking = ['advertising','EnableActivityFeed','PublishUserActivities','UploadUserActivities','AllowClipboardHistory',
    'AllowCrossDeviceClipboard','CloudClipboardAutomaticUpload','EnableClipboardHistory','HasAccepted'].filter(k => reg[k] !== 0)
  finding('telemetryPrivacy','tracking','广告、活动历史和云同步',tracking.join('、') || '已限制',
    !!tracking.length || reg.DisableLocation !== 1,'low','限制广告 ID、位置历史、活动源、剪贴板同步和在线语音。')
  finding('firewallShield','firewall','防火墙出站护盾',raw.unavailable.includes('firewall') ? '无法验证' : firewallShieldActive ? '已启用' : '未启用',
    !firewallShieldActive,'high','默认阻止出站，已有显式放行规则仍然生效。开启后需在 15 秒内确认。')

  return { timestamp: new Date().toISOString(), score: Math.round(100 * (1 - penalty / totalWeight)), isAdmin, currentLanguages,
    currentLocale, currentTimezone, currentGeoId, codePage, firewallShieldActive, wifiBssidCount, items,
    adapters: adapters.map(({ name, interfaceDescription, status, macAddress, isVirtual, virtualReason,
      ipv6Enabled, ipv6GlobalAddresses, dnsServers, isWifi, isBluetooth }) => ({
      name, interfaceDescription, status, macAddress, isVirtual, virtualReason,
      ipv6Enabled, ipv6GlobalAddresses, dnsServers, isWifi, isBluetooth,
    })),
  }
}
