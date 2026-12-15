import { ianaToWindows, WINDOWS_GEO_IDS } from './geoData'
import type { RegionPreset } from './types'

function builtIn(
  id: string,
  name: string,
  regionCode: keyof typeof WINDOWS_GEO_IDS,
  ianaTimezone: string,
  locale: string,
  defaultLatitude: number,
  defaultLongitude: number,
): RegionPreset {
  const timezoneId = ianaToWindows(ianaTimezone)
  if (!timezoneId) throw new Error(`Missing Windows time zone for ${id}: ${ianaTimezone}`)

  return {
    id,
    name,
    regionCode,
    builtIn: true,
    timezoneId,
    ianaTimezone,
    geoId: WINDOWS_GEO_IDS[regionCode],
    locale,
    preferredLanguages: locale.startsWith('en-') ? [locale] : [locale, 'en-US'],
    ntpServer: 'time.windows.com',
    dnsServers: ['1.1.1.1', '8.8.8.8'],
    defaultLatitude,
    defaultLongitude,
  }
}

export const BUILT_IN_PRESETS: readonly RegionPreset[] = [
  builtIn('us-la', '美西洛杉矶', 'US', 'America/Los_Angeles', 'en-US', 34.0522, -118.2437),
  builtIn('us-ny', '美东纽约', 'US', 'America/New_York', 'en-US', 40.7128, -74.0060),
  builtIn('sg', '新加坡', 'SG', 'Asia/Singapore', 'en-SG', 1.3521, 103.8198),
  builtIn('jp-tyo', '日本东京', 'JP', 'Asia/Tokyo', 'ja-JP', 35.6762, 139.6503),
  builtIn('gb-lon', '英国伦敦', 'GB', 'Europe/London', 'en-GB', 51.5074, -0.1278),
  builtIn('de-fra', '德国法兰克福', 'DE', 'Europe/Berlin', 'de-DE', 50.1109, 8.6821),
  builtIn('kr-sel', '韩国首尔', 'KR', 'Asia/Seoul', 'ko-KR', 37.5665, 126.9780),
  builtIn('hk', '中国香港', 'HK', 'Asia/Hong_Kong', 'zh-HK', 22.3193, 114.1694),
  builtIn('tw', '中国台湾', 'TW', 'Asia/Taipei', 'zh-TW', 25.0330, 121.5654),
]

/** Allow custom presets. A different time zone must fall through to dynamic alignment. */
export function matchPresetByGeo(
  countryCode: string,
  ianaTimezone: string,
  presets: readonly RegionPreset[] = BUILT_IN_PRESETS,
): RegionPreset | undefined {
  const country = countryCode.trim().toUpperCase()
  const zone = ianaTimezone.trim().toLowerCase()
  const candidates = presets.filter(preset => preset.regionCode.toUpperCase() === country)
  const exact = candidates.find(preset => preset.ianaTimezone.toLowerCase() === zone)
  if (exact) return exact
  if (!zone) return candidates.length === 1 ? candidates[0] : undefined

  const windowsId = ianaToWindows(zone)
  return windowsId ? candidates.find(preset => preset.timezoneId === windowsId) : undefined
}
