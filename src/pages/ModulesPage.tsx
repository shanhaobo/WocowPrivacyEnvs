import { Clock3, Fingerprint, Languages, MapPin, Network, RefreshCw, TriangleAlert } from 'lucide-react'
import { useConsole } from '../console'
import { Button, Toggle, WirelessSelector } from '../components/UI'
import type { ModuleConfig } from '../shared/types'
import { isDomesticDns, isLocalDns } from '../shared/geoData'

const modules = [
  { key: 'locationWireless', icon: MapPin, name: '定位与无线扫描',
    detail: '停用 lfsvc、SensrSvc、SensorService、MapsBroker 和 bthserv。拒绝 ConsentStore 下 location、wifiData 授权，禁用 LocationAndSensors 定位与传感器，写入 DefaultLocation 坐标并关闭 WLAN 自动配置。' },
  { key: 'timeRegion', icon: Clock3, name: '时间与地区身份',
    detail: '停用 tzautoupdate，通过 Set-TimeZone、SetUserGeoID 和 Set-Culture 修改时区、主位置和区域格式。更新 International/Geo 下的 Nation、Name 及 W32Time 的 NTP 服务器。' },
  { key: 'languageCodePage', icon: Languages, name: '语言、输入法与代码页',
    detail: '通过 Set-WinUserLanguageList 调整应用首选语言，默认保留原输入法，不更改显示语言。隐藏中文输入法和切换系统代码页需单独开启。' },
  { key: 'networkAntiLeak', icon: Network, name: '网络防泄露',
    detail: '仅对物理网络接口禁用 ms_tcpip6 绑定，设置 DNS 和 NetBIOS over TCP/IP。将 DNSClient/EnableMulticast 和 Dnscache/EnableMDNS 置零以关闭 LLMNR、mDNS。' },
  { key: 'telemetryPrivacy', icon: Fingerprint, name: '遥测与隐私',
    detail: '停用 DiagTrack、dmwappushservice，关闭 AdvertisingInfo、位置历史、活动源及上传、剪贴板历史与云同步、OnlineSpeechPrivacy 在线语音授权。' },
] as const

function AdapterTable() {
  const { adapters, refreshAdapters } = useConsole()
  return <section className="panel block-panel">
    <div className="row mb-4"><h2>本机网卡分类表</h2>
      <Button task="adapters" icon={RefreshCw} onClick={refreshAdapters}>刷新网卡</Button></div>
    <div className="overflow-auto">
      <table>
        <thead><tr><th>网卡 / 类型</th><th>状态</th><th>IPv6 绑定 / 公网地址</th><th>DNS 服务器</th><th>MAC 地址</th></tr></thead>
        <tbody>{adapters.map(a => <tr key={a.name}>
          <td className="max-w-[240px]"><strong>{a.name}</strong>
            <div className="muted my-1 text-xs">{a.interfaceDescription}</div>
            <div className={a.isVirtual ? 'good' : 'accent'} title={a.virtualReason}>
              {a.isVirtual ? '虚拟/代理网卡（自动保护）' : '物理网卡（应用防护）'}
            </div>
          </td>
          <td><span className={a.status === 'Up' ? 'good' : 'muted'}>{a.status || '—'}</span>
            {a.isWifi && <div>Wi-Fi</div>}{a.isBluetooth && <div>蓝牙 BT</div>}</td>
          <td className="max-w-44"><div>{a.ipv6Enabled ? '已绑定' : '已关闭'}</div>
            <div className="break-all font-mono">{a.ipv6GlobalAddresses.join(', ') || '—'}</div></td>
          <td>{a.dnsServers.map(d => <div className={'whitespace-nowrap font-mono ' + (isDomesticDns(d) ? 'bad' : isLocalDns(d) ? 'warn' : '')} key={d}>
            {d}{isDomesticDns(d) ? ' 国内' : isLocalDns(d) ? ' 局域网' : ''}
          </div>)}{!a.dnsServers.length && '—'}</td>
          <td className="whitespace-nowrap font-mono">{a.macAddress || '—'}</td>
        </tr>)}</tbody>
      </table>
      {!adapters.length && <p className="empty">暂无网卡数据，请刷新</p>}
    </div>
  </section>
}

export function ModulesPage() {
  const { settings: { moduleConfig: config }, patch, adapters, report, ready, busy } = useConsole()
  const physical = adapters.filter(a => !a.isVirtual && !a.isBluetooth && a.status !== 'Disabled')
  const selected = physical.some(a => a.name === config.macAdapterName) ? config.macAdapterName : ''
  const change = (key: keyof ModuleConfig, value: boolean | string) => {
    patch(key, { moduleConfig: { ...config, [key]: value } })
  }
  const advanced = [
    { key: 'hideChineseIme', label: '隐藏中文输入法', text: '移除 zh-CN 键盘与 0804 输入法，可能无法输入中文。' },
    { key: 'systemCodePageUtf8', label: '系统代码页 UTF-8（需重启生效）', text: 'Set-WinSystemLocale 设为 en-US，ACP、OEMCP、MACCP 设为 65001。旧软件可能乱码。' },
    { key: 'macRandomization', label: '随机化 MAC 地址', text: '仅更改所选物理网卡，可能导致断网或认证失效。请先选择网卡。' },
  ] as const
  return <div className="space-y-5">
    <p className="muted">配置自动保存，下次应用预设或对齐出口时生效。关闭模块不会撤销已做的修改。</p>
    <div className="grid grid-cols-2 gap-4">
      {modules.map(({ key, name, detail, icon: Icon }) => {
        const checks = report?.items.filter(i => i.category === key) ?? []
        return <section className="panel block-panel" key={key}>
          <div className="row">
            <h3 className="flex items-center gap-2"><Icon size={18} className="accent" />{name}</h3>
            <Toggle label={name} task={key} checked={config[key]} onChange={value => change(key, value)}/>
          </div>
          <p className="muted mt-3 text-[13px] leading-relaxed">{detail}</p>
          {checks.length > 0 && <details className="mt-3 text-xs">
            <summary className="accent">当前与目标 · {checks.filter(i => i.severity === 'pass').length}/{checks.length} 通过</summary>
            {checks.map(i => <div key={i.id} className="mt-3 space-y-1 break-words border-t pt-2">
              <strong>{i.title}</strong><div className={i.severity === 'pass' ? 'good' : 'warn'}>{i.currentValue}</div>
              <div className="muted">{i.detail}</div>
            </div>)}
          </details>}
        </section>
      })}
      <section className="panel block-panel space-y-3">
        <h3>无线防护模式</h3>
        <WirelessSelector/>
        <p className="muted text-xs leading-5">兼容档可能影响无线自动重连。极严档会禁用物理无线网卡和蓝牙设备，请准备有线网络与键鼠。</p>
      </section>
    </div>
    <section className="panel block-panel warning-panel">
      <h2 className="warn flex items-center gap-2"><TriangleAlert size={18}/>高级风险开关区</h2>
      {advanced.map(({ key, label, text }) => <div key={key} className="row mt-4 border-t pt-4">
        <div><h3>{label}</h3><p className="muted mt-1 text-[13px]">{text}</p>
          {key === 'macRandomization' && <select aria-label="物理网卡" className="mt-2 max-w-xs" value={selected}
            disabled={!ready || !!busy || !physical.length} onChange={e => change('macAdapterName', e.target.value)}>
            <option value="" disabled>{physical.length ? '请选择物理网卡' : '无可用的物理网卡'}</option>
            {physical.map(a => <option key={a.name}>{a.name}</option>)}
          </select>}
        </div>
        <Toggle label={label} task={key} checked={config[key]} onChange={value => change(key, value)}
          disabled={key === 'macRandomization' && !selected && !config.macRandomization}/>
      </div>)}
    </section>
    <AdapterTable/>
  </div>
}
