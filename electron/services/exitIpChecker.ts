import { execFile } from 'node:child_process'
import { isIP } from 'node:net'
import { join } from 'node:path'
import { session } from 'electron'
import { countryForGeoId, geoIdForCountry, ianaToWindows, isDomesticDns, isLocalDns } from '../../src/shared/geoData'
import { matchPresetByGeo } from '../../src/shared/presets'
import type { ExitIpCheckResult, OfflineAuditReport, ProxyCheckOptions, RegionPreset } from '../../src/shared/types'
import { presetSchema, proxySchema, proxyUrl, validate } from './validation'

const endpoints = [
  'https://ipwho.is/',
  'https://ipapi.co/json/',
  'http://ip-api.com/json/?fields=status,country,countryCode,city,timezone,isp,as,query',
]

async function route(endpoint: string, options: ProxyCheckOptions): Promise<URL | undefined> {
  if (options.proxyCheckMode === 'direct') return
  if (options.proxyCheckMode === 'custom') return proxyUrl(options.customProxyUrl)
  let timer: NodeJS.Timeout | undefined
  try {
    const resolved = await Promise.race([
      session.defaultSession.resolveProxy(endpoint),
      new Promise<never>((_,reject) => { timer = setTimeout(() => reject(new Error('系统代理解析超时')), 4000) }),
    ])
    // Honor the selected route. A broken proxy must never silently fall through to DIRECT.
    const choice = resolved.split(';')[0]!.trim()
    if (choice === 'DIRECT') return
    const match = /^(PROXY|HTTP|HTTPS|SOCKS|SOCKS5)\s+(\S+)$/i.exec(choice)
    if (!match) throw new Error('无法识别系统代理')
    const scheme = match[1]!.toUpperCase()
    return proxyUrl((scheme.startsWith('SOCKS') ? 'socks5h' : scheme === 'HTTPS' ? 'https' : 'http') + '://' + match[2])
  } finally { clearTimeout(timer) }
}

// Windows ships curl.exe. -q suppresses user config, --noproxy "" overrides NO_PROXY.
// The only URL on the command line is a fixed public endpoint. SOCKS resolves DNS remotely.
function request(endpoint: string, proxy?: URL) {
  const exe = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'curl.exe')
  const proxyArg = proxy?.href.replace(/^socks5?:/i, 'socks5h:') ?? ''
  const config = 'proxy = ' + JSON.stringify(proxyArg) + '\nnoproxy = ' + (proxy ? '""' : '"*"') + '\n'
  return new Promise<unknown>((resolve,reject) => {
    const child = execFile(exe, ['-q', '--silent', '--fail', '--connect-timeout', '4', '--max-time', '8',
      '--max-filesize', '65536', '--config', '-', '--url', endpoint],
    { windowsHide: true, timeout: 9500, encoding: 'utf8', maxBuffer: 65536 }, (error, output) => {
      if (error) return reject(new Error('请求失败'))
      try { resolve(JSON.parse(output)) } catch { reject(new Error('响应格式错误')) }
    })
    child.stdin?.on('error', reject)
    child.stdin?.end(config, 'utf8')
  })
}

function clean(raw: unknown) {
  return typeof raw === 'string' ? raw.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 150) : ''
}
function record(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' ? v as Record<string, unknown> : {}
}
export interface ExitCheck {
  result: ExitIpCheckResult
  latitude?: number
  longitude?: number
}
export async function checkExit(
  options: ProxyCheckOptions, host: OfflineAuditReport, presets: RegionPreset[],
): Promise<ExitCheck> {
  validate(proxySchema, options)
  for (const endpoint of endpoints) {
    try {
      const proxy = await route(endpoint, options)
      const raw = record(await request(endpoint, proxy))
      if (raw.success === false || raw.error || raw.status === 'fail') continue
      const ip = clean(raw.ip ?? raw.query)
      const countryCode = clean(raw.country_code ?? raw.countryCode).toUpperCase()
      const zone = clean(record(raw.timezone).id ?? raw.timezone)
      if (!isIP(ip) || !/^[A-Z]{2}$/.test(countryCode) || !/^[A-Za-z0-9_+./-]+$/.test(zone)) continue
      const network = record(raw.connection)
      const asn = network.asn ?? raw.asn ?? raw.as
      const result: ExitIpCheckResult = {
        timestamp: new Date().toISOString(), ip, countryCode, ianaTimezone: zone,
        country: clean(raw.country_name ?? raw.country), city: clean(raw.city),
        isp: clean(network.isp ?? raw.org ?? raw.isp),
        asn: typeof asn === 'number' ? 'AS' + asn : clean(asn) || undefined,
        proxyUsed: options.proxyCheckMode + ' / ' + (proxy ? proxy.protocol + '//' + proxy.host : 'DIRECT'),
        timezoneMismatch: ianaToWindows(zone) !== host.currentTimezone,
        countryMismatch: countryForGeoId(host.currentGeoId) !== countryCode,
        dnsLeakWarning: countryCode !== 'CN' && host.adapters.some(a => !a.isVirtual && a.status === 'Up'
          && a.dnsServers.some(d => isDomesticDns(d) || isLocalDns(d))),
        matchedPresetId: matchPresetByGeo(countryCode, zone, presets)?.id,
      }
      const { latitude, longitude } = raw
      if (typeof latitude === 'number' && Math.abs(latitude) <= 90 && typeof longitude === 'number' && Math.abs(longitude) <= 180) {
        return { result, latitude, longitude }
      }
      return { result }
    } catch { /* Never include proxy credentials, remote bodies or curl errors in diagnostics. */ }
  }
  throw new Error('出口 IP 查询失败，请检查网络和代理设置')
}

export function alignment(check: ExitCheck, presets: RegionPreset[]) {
  const { countryCode, ianaTimezone } = check.result
  const matched = matchPresetByGeo(countryCode, ianaTimezone, presets)
  if (matched) return matched
  const geoId = geoIdForCountry(countryCode)
  const timezoneId = ianaToWindows(ianaTimezone)
  if (!geoId || !timezoneId) throw new Error('没有可用的 Windows 地区或时区映射')
  const locale = new Intl.Locale('und-' + countryCode).maximize().language + '-' + countryCode
  return validate<RegionPreset>(presetSchema, {
    id: 'exit-' + countryCode, name: countryCode + ' ' + ianaTimezone, builtIn: false,
    regionCode: countryCode, timezoneId, ianaTimezone, geoId, locale, preferredLanguages: [locale],
    dnsServers: ['1.1.1.1', '8.8.8.8'], ntpServer: 'time.windows.com',
    // Coordinates are omitted from the applied tasks if the endpoint did not provide them.
    defaultLatitude: check.latitude ?? 0, defaultLongitude: check.longitude ?? 0,
  })
}
