import { useState, type FormEvent } from 'react'
import { Save } from 'lucide-react'
import { useConsole } from '../console'
import { WINDOWS_GEO_IDS, WINDOWS_TIMEZONE_IDS, windowsToIana } from '../shared/geoData'
import { BUILT_IN_PRESETS } from '../shared/presets'
import type { CustomPresetInput, RegionPreset } from '../shared/types'
import { Button, Modal } from './UI'

const countries = new Intl.DisplayNames('zh-CN', { type: 'region' })
const regions = Object.entries(WINDOWS_GEO_IDS)

export function PresetModal({ preset, onClose }: {preset?: RegionPreset, onClose: () => void}) {
  const initial = preset ?? BUILT_IN_PRESETS[0]!
  const [code, setCode] = useState(initial.regionCode)
  const [zone, setZone] = useState(initial.timezoneId)
  const [iana, setIana] = useState(initial.ianaTimezone)
  const { run, loadPresets, busy, notify } = useConsole()
  function change(region: string, timezone: string) {
    setCode(region)
    setZone(timezone)
    setIana(windowsToIana(timezone, region) ?? '')
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const field = (name: string) => String(fields.get(name) ?? '').trim()
    const data: CustomPresetInput = {
      name: field('name'), regionCode: code, geoId: Number(field('geoId')), timezoneId: zone,
      ianaTimezone: iana.trim(), locale: field('locale'),
      preferredLanguages: field('languages').split(/[,，]/).map(x => x.trim()).filter(Boolean),
      ntpServer: field('ntp'), dnsServers: [field('primary'), field('secondary')],
      defaultLatitude: Number(field('lat')), defaultLongitude: Number(field('lon')),
    }
    void run('preset', async () => {
      if (preset) await window.wocow.updatePreset(preset.id, data)
      else await window.wocow.createPreset(data)
      await loadPresets(preset?.id)
      notify('预设已保存')
      onClose()
    })
  }
  return <Modal title={preset ? '编辑预设' : '新建预设'} onClose={busy ? undefined : onClose}>
    <form onSubmit={submit} className="grid grid-cols-2 gap-4">
      <label className="col-span-2">预设名称<input name="name" required maxLength={80} defaultValue={preset?.name} placeholder="例如 加拿大多伦多"/></label>
      <label>地区代码
        <select value={code} onChange={e => change(e.target.value, zone)}>
          {regions.map(([c]) => <option key={c} value={c}>{c} · {countries.of(c)}</option>)}
        </select>
      </label>
      <label>Windows GeoID
        <select name="geoId" value={WINDOWS_GEO_IDS[code as keyof typeof WINDOWS_GEO_IDS]}
          onChange={e => change(e.target.selectedOptions[0]!.dataset.code!, zone)}>
          {regions.map(([c, id]) => <option key={c} value={id} data-code={c}>{id} · {countries.of(c)}</option>)}
        </select>
      </label>
      <label>Windows 时区<select value={zone} onChange={e => change(code, e.target.value)}>
        {WINDOWS_TIMEZONE_IDS.map(id => <option key={id}>{id}</option>)}
      </select></label>
      <label>IANA 时区<input required value={iana} onChange={e => setIana(e.target.value)}/></label>
      <label>区域格式<input name="locale" required defaultValue={initial.locale} /></label>
      <label>首选语言（逗号分隔）<input name="languages" required defaultValue={initial.preferredLanguages.join(', ')}/></label>
      <label className="col-span-2">NTP 服务器<input name="ntp" required defaultValue={initial.ntpServer}/></label>
      <label>首选 DNS · IPv4<input name="primary" required defaultValue={initial.dnsServers[0]}/></label>
      <label>备用 DNS · IPv4<input name="secondary" required defaultValue={initial.dnsServers[1]}/></label>
      <label>默认纬度<input name="lat" required type="number" step="any" min="-90" max="90" defaultValue={initial.defaultLatitude}/></label>
      <label>默认经度<input name="lon" required type="number" step="any" min="-180" max="180" defaultValue={initial.defaultLongitude}/></label>
      <div className="actions col-span-2 justify-end border-t pt-4">
        <Button disabled={!!busy} onClick={onClose}>取消</Button>
        <Button variant="primary" icon={Save} task="preset" type="submit">保存预设</Button>
      </div>
    </form>
  </Modal>
}
