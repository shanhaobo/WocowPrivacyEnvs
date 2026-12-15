import Joi from 'joi'
import { isIPv4, isIPv6 } from 'node:net'
import { win32 } from 'node:path'
import managed from '../../scripts/ps/registry.json'
import { geoIdForCountry, ianaToWindows } from '../../src/shared/geoData'
import type { HostSnapshot, RegionPreset } from '../../src/shared/types'

export function validate<T>(schema: Joi.Schema, value: unknown): T {
  const result = schema.validate(value, { convert: false, presence: 'required', allowUnknown: false })
  if (result.error) throw new Error('无效数据 ' + result.error.details[0]?.path.join('.'))
  return result.value as T
}

const bool = Joi.boolean()
const text = Joi.string().max(256).pattern(/^[^\x00-\x1f\x7f]+$/)
const empty = text.allow('')
const integer = Joi.number().integer()
const timestamp = Joi.string().isoDate()
const language = text.max(85).pattern(/^[a-zA-Z]{2,8}(?:-[a-zA-Z0-9]{1,8})*$/)
const languages = Joi.array().items(language).min(1).max(128).unique((a,b) => a.toLowerCase() === b.toLowerCase())
const ipv4 = Joi.string().custom((v,h) => isIPv4(v) ? v : h.error('any.invalid'))
const ipv6 = Joi.string().custom((v,h) => isIPv6(v) ? v : h.error('any.invalid'))
export const presetId = text.max(64).pattern(/^[a-zA-Z0-9][a-zA-Z0-9_-]*$/)
const coordinates = {
  defaultLatitude: Joi.number().min(-90).max(90),
  defaultLongitude: Joi.number().min(-180).max(180),
}
const presetFields = {
  name: text.max(80).trim(), regionCode: text.pattern(/^[A-Z]{2}$/),
  timezoneId: text, ianaTimezone: text.max(100).pattern(/^[A-Za-z0-9_+./-]+$/), geoId: integer.positive(),
  locale: language, preferredLanguages: languages,
  ntpServer: text.max(253).pattern(/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)*[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i),
  dnsServers: Joi.array().items(ipv4).length(2).unique(), ...coordinates,
}
function checkRegion(p: RegionPreset, helpers: Joi.CustomHelpers) {
  if (geoIdForCountry(p.regionCode) !== p.geoId || ianaToWindows(p.ianaTimezone) !== p.timezoneId) {
    return helpers.error('any.invalid')
  }
  Intl.getCanonicalLocales([p.locale, ...p.preferredLanguages])
  return p
}
export const customSchema = Joi.object(presetFields).custom(checkRegion)
export const presetSchema = Joi.object({ ...presetFields, id: presetId, builtIn: bool }).custom(checkRegion)
export const presetList = Joi.array().items(presetSchema).unique('id').max(500)
export const importList = Joi.array().items(Joi.alternatives().try(presetSchema, customSchema)).min(1).max(500)

export const alias = text.trim().pattern(/^[^*?"\[\]]+$/)
export const executable = Joi.string().max(1024).pattern(/^[a-z]:\\[^<>:"|?*%\x00-\x1f/]+\.exe$/i)
  .custom((v: string,h) => win32.normalize(v) === v && !/[. ]\\/.test(v) ? v : h.error('any.invalid'))
const uniquePaths = (schema: Joi.Schema) => Joi.array().items(schema).max(64).unique((a,b) => a.toLowerCase() === b.toLowerCase())
const allowFields = { allowLan: bool, allowedAdapters: uniquePaths(alias), allowedExecutables: uniquePaths(executable) }
export const allowSchema = Joi.object(allowFields)
export const forceProxySchema = uniquePaths(executable).min(1)
const firewallPatch = Joi.object({
  allowLan: bool.optional(),
  allowedAdapters: uniquePaths(alias).optional(),
  allowedExecutables: uniquePaths(executable).optional(),
  blockedExecutables: uniquePaths(executable).optional(),
}).min(1)
const firewall = Joi.object({
  ...allowFields,
  forceProxyEnabled: bool,
  blockedExecutables: uniquePaths(executable),
  enabled: bool,
  pendingConfirmation: bool,
  countdownSeconds: integer.min(0).max(15),
})
export const scanPurposeSchema = Joi.string().valid('proxyCore', 'forceProxy')
export const scanNamesSchema = Joi.array().items(Joi.string().pattern(/^[A-Za-z0-9._-]{1,64}$/)).max(32)
export const scannedRawSchema = Joi.array().items(Joi.object({
  query: text,
  name: text,
  path: executable,
  source: Joi.string().valid('process', 'path', 'registry', 'common'),
}))
const modules = Joi.object({
  locationWireless: bool, timeRegion: bool, languageCodePage: bool, networkAntiLeak: bool,
  telemetryPrivacy: bool, hideChineseIme: bool, systemCodePageUtf8: bool, macRandomization: bool,
  macAdapterName: alias.optional(),
}).custom((m,h) => m.macRandomization && !m.macAdapterName ? h.error('any.invalid') : m)

export function proxyUrl(value: string): URL {
  if (!/^(?:https?|socks(?:5h?)?):\/\/[^\\\s"?#]+$/i.test(value)) throw new Error('代理地址无效')
  const url = new URL(value)
  if (!url.hostname || url.pathname && url.pathname !== '/' || url.port === '0' ||
      /[\x00-\x1f\x7f]/.test(decodeURIComponent(url.username + url.password))) throw new Error('代理地址无效')
  return url
}
const proxy = {
  proxyCheckMode: Joi.string().valid('direct','system','custom'),
  customProxyUrl: Joi.string().max(2048).allow('').custom(v => { if (v) proxyUrl(v); return v }),
}
export const proxySchema = Joi.object(proxy).custom((o,h) => o.proxyCheckMode === 'custom' && !o.customProxyUrl ? h.error('any.invalid') : o)
const settings = {
  theme: Joi.string().valid('light','dark'), wirelessMode: Joi.string().valid('compatible','strict'),
  moduleConfig: modules, ...proxy, firewallConfig: firewallPatch,
}
export const patchSchema = Joi.object(settings).fork(Object.keys(settings), s => s.optional())
export const settingsSchema = Joi.object({ ...settings, firewallConfig: firewall, activePresetId: presetId.optional() })
  .custom((o,h) => o.proxyCheckMode === 'custom' && !o.customProxyUrl ? h.error('any.invalid') : o)

const serviceNames = ['lfsvc','SensrSvc','SensorService','MapsBroker','bthserv','DiagTrack','dmwappushservice','tzautoupdate','W32Time']
const service = Joi.object({
  startType: Joi.string().valid('Automatic','Manual','Disabled','Boot','System'), delayedAutoStart: bool, running: bool,
})
const services = Joi.object().pattern(Joi.string().valid(...serviceNames), service).min(1)
const regValue = Joi.object({
  name: text, path: Joi.string().max(512), exists: bool, keyExisted: bool.optional(),
  type: Joi.string().optional(), value: Joi.any().optional(),
}).custom((item,h) => {
  if (!item.exists) return item.type === undefined && item.value === undefined ? item : h.error('any.invalid')
  if (item.keyExisted !== undefined) return h.error('any.invalid')
  const kinds: Record<string, Joi.Schema> = {
    String: Joi.string().allow(''), ExpandString: Joi.string().allow(''),
    DWord: integer.min(-2147483648).max(2147483647),
    QWord: Joi.string().pattern(/^-?\d{1,19}$/).custom((v,ctx) => BigInt.asIntN(64, BigInt(v)) === BigInt(v) ? v : ctx.error('any.invalid')),
    Binary: Joi.array().items(integer.min(0).max(255)), None: Joi.array().items(integer.min(0).max(255)),
    MultiString: Joi.array().items(Joi.string().allow('')),
  }
  if (!Object.hasOwn(kinds, item.type)) return h.error('any.invalid')
  validate(kinds[item.type]!, item.value)
  return item
})
const adapter = {
  name: text, interfaceDescription: empty, status: empty, macAddress: empty, isVirtual: bool,
  virtualReason: empty, ipv6Enabled: bool, ipv6GlobalAddresses: Joi.array().items(ipv6),
  dnsServers: Joi.array().items(ipv4), isWifi: bool, isBluetooth: bool,
}
const extra = {
  interfaceGuid: Joi.string().guid(), enabled: bool, dnsSource: Joi.string().valid('automatic','static'),
  netbiosOptions: integer.valid(0,1,2,null), wifiAutoConfig: bool.optional(), macOverride: empty.allow(null).optional(),
}
const snapshotAdapter = Joi.object({...adapter, ...extra}).custom((a,h) =>
  !a.isVirtual && a.enabled && a.dnsSource === 'static' && !a.dnsServers.length ? h.error('any.invalid') : a)
const outboundAction = Joi.string().valid('Block','Allow','NotConfigured')
const outbound = Joi.object({ Domain: outboundAction, Private: outboundAction, Public: outboundAction })
export const firewallState = Joi.object({
  enabled: bool, firewallOutbound: outbound, ruleCount: integer.min(0),
  forceProxyEnabled: bool.optional(), forceProxyRuleCount: integer.min(0).optional(),
})
const snapshot = Joi.object({
  defaultLocation: Joi.object({
    latitude: coordinates.defaultLatitude, longitude: coordinates.defaultLongitude, altitude: Joi.number(),
  }).allow(null).optional(),
  capturedAt: timestamp, timezoneId: text, autoTimezone: bool, geoId: integer.positive(), locale: language,
  preferredLanguages: languages, inputMethods: Joi.object().pattern(language, Joi.array().items(text)),
  systemLocale: language, codePage: integer.positive(), ntpServer: Joi.string().allow('').max(4096),
  services, registryValues: Joi.array().items(regValue).length(Object.keys(managed).length),
  adapters: Joi.array().items(snapshotAdapter).unique('interfaceGuid'),
  bluetoothDevices: Joi.array().items(Joi.object({instanceId: text.pattern(/^(USB|PCI|ACPI|UART)\\[^*?\[\]]+$/i), enabled: bool})),
  firewallOutbound: outbound,
})
export function validatedSnapshot(value: unknown) {
  const s = validate<HostSnapshot>(snapshot, value)
  for (const [path,name] of Object.values(managed)) {
    if (!s.registryValues.some(v => v.name === name && v.path.replace(/\\S-1-[\d-]+$/, '\\{SID}') === path)) {
      throw new Error('快照注册表项目不完整')
    }
  }
  for (const tag of s.preferredLanguages) {
    if (!Object.hasOwn(s.inputMethods, tag)) throw new Error('快照输入法列表不完整')
  }
  return s
}

export const auditSchema = Joi.object({
  isAdmin: bool, wifiBssidCount: integer.min(-1), currentGeoId: integer, codePage: integer,
  currentTimezone: text, currentLocale: empty, currentLanguages: Joi.array().items(language),
  autoTimezone: bool, systemLocale: empty, ntpServer: Joi.string().allow(''), firewallShieldActive: bool,
  services, registry: Joi.object().pattern(Joi.string().valid(...Object.keys(managed)), Joi.any()),
  adapters: Joi.array().items(Joi.object({ ...adapter, ...extra }).fork(['interfaceGuid','enabled','dnsSource'], s => s.optional())),
  wifiAutoConfig: Joi.object().pattern(text, bool.allow(null)), unavailable: Joi.array().items(text),
})
export const operationSchema = Joi.object({
  success: bool, message: text, details: Joi.array().items(Joi.string()).optional(), requiresReboot: bool.optional(),
})
export const processesSchema = Joi.array().items(Joi.object({
  pid: integer.positive(), name: text, path: Joi.string().max(32768), description: Joi.string().allow(''),
}))
export const logSchema = Joi.array().items(Joi.object({
  timestamp, id: Joi.string().guid(), action: text, summary: text, details: Joi.string().optional(),
  status: Joi.string().valid('success','error','warning'),
}))
