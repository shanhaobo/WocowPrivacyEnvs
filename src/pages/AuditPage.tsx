import { useRef, useState } from 'react'
import { ArrowDown, Crosshair, Globe2, LockKeyhole, Wrench } from 'lucide-react'
import { dateTime, useConsole } from '../console'
import { AuditButton, Button, Metric } from '../components/UI'
import type { OfflineAuditItem, ProxyCheckOptions } from '../shared/types'

const levels = { high: '高危', medium: '中危', low: '低危', pass: '通过' }
const tones = { high: 'bad', medium: 'warn', low: 'low', pass: 'good' }
const filters = ['all', 'high', 'medium', 'low', 'pass'] as const

function Finding({ item }: {item: OfflineAuditItem}) {
  const { run, operate } = useConsole()
  const fix = item.fixActionId
  const task = 'fix-' + fix
  return <article className="flex items-center gap-4 border-t py-4">
    <span className={'badge ' + tones[item.severity]}>{levels[item.severity]}</span>
    <div className="min-w-0 flex-1 space-y-1.5 break-words">
      <div className="actions"><h3>{item.title}</h3>
        {item.requiresReboot && <span className="badge warn">需重启</span>}</div>
      <div className="font-mono text-[13px]">{item.currentValue}</div>
      <p className="muted text-[13px]">{item.detail}</p>
    </div>
    {fix && <Button variant="accent" admin={item.requiresAdmin} icon={Wrench} task={task}
      onClick={() => run(task, async () => { await operate(window.wocow.fixAuditItem(fix)) })}>一键修复</Button>}
  </article>
}

function ExitCheck() {
  const { settings, presets, exit, run, checkExit, align, busy } = useConsole()
  const [mode, setMode] = useState(settings.proxyCheckMode)
  const [url, setUrl] = useState(settings.customProxyUrl)
  const matched = presets.find(p => p.id === exit?.matchedPresetId)
  return <section className="panel block-panel space-y-4">
    <h2>出口 IP & DNS 一致性检测（仅手动触发）</h2>
    <p className="good flex items-center gap-2 text-[13px]"><LockKeyhole size={15}/>绝不后台静默外联。点击检测会访问公共 IP 查询服务，DNS 风险根据本机解析器地址判断。</p>
    <form className="flex flex-wrap items-end gap-3" onSubmit={event => {
      event.preventDefault()
      void checkExit({ proxyCheckMode: mode, customProxyUrl: mode === 'custom' ? url.trim() : settings.customProxyUrl })
    }}>
      <label>检测方式
        <select disabled={!!busy} value={mode} onChange={e => setMode(e.target.value as ProxyCheckOptions['proxyCheckMode'])}>
          <option value="system">系统代理</option><option value="direct">直连</option><option value="custom">自定义代理</option>
        </select>
      </label>
      {mode === 'custom' && <label className="min-w-48 flex-1">代理 URL
        <input disabled={!!busy} value={url} type="url" required autoComplete="off" placeholder="http://127.0.0.1:7890" onChange={e => setUrl(e.target.value)} />
      </label>}
      <Button variant="primary" type="submit" task="exit" icon={Globe2}>开始检测出口 IP</Button>
    </form>
    {exit && <>
      <div className="grid grid-cols-3 gap-2">
        <Metric label="出口 IP" tone="accent">{exit.ip}</Metric>
        <Metric label="国家 / 城市">{[exit.country || exit.countryCode, exit.city].filter(Boolean).join(' · ')}</Metric>
        <Metric label="IANA 时区">{exit.ianaTimezone}</Metric>
        <Metric label="ISP / ASN">{[exit.isp, exit.asn].filter(Boolean).join(' / ') || '未知'}</Metric>
        <Metric label="实际代理">{exit.proxyUsed}</Metric>
        <Metric label="匹配预设">{matched?.name ?? '无匹配 · 尝试动态对齐'}</Metric>
      </div>
      <div className="actions">
        <span className={'badge ' + (exit.timezoneMismatch ? 'warn' : 'good')}>{exit.timezoneMismatch ? '时区不一致' : '时区一致'}</span>
        <span className={'badge ' + (exit.countryMismatch ? 'warn' : 'good')}>{exit.countryMismatch ? '地区不一致' : '地区一致'}</span>
        <span className={'badge ' + (exit.dnsLeakWarning ? 'bad' : 'good')}>{exit.dnsLeakWarning ? '存在 DNS 泄露风险' : '未发现可疑 DNS'}</span>
      </div>
      <div className="row">
        <time className="muted font-mono text-xs">{dateTime(exit.timestamp)}</time>
        <Button admin task="align" icon={Crosshair} variant="accent" onClick={() => run('align', () => align(exit))}>按此出口 IP 一键对齐</Button>
      </div>
    </>}
  </section>
}

export function AuditPage() {
  const { report, ready, scanning, auditTarget } = useConsole()
  const [filter, setFilter] = useState<typeof filters[number]>('all')
  const network = useRef<HTMLDivElement>(null)
  const count = report?.wifiBssidCount
  const items = report?.items ?? []
  const visible = items.filter(i => filter === 'all' || i.severity === filter)
  return <div className="space-y-5">
    <section className="panel block-panel">
      <div className="row mb-5 flex-wrap">
        <h2>本地程序视角自检（100% 离线）</h2>
        <div className="actions">
          <Button icon={ArrowDown} onClick={() => network.current?.scrollIntoView({ behavior: 'smooth' })}>出口 IP 检测</Button>
          <AuditButton/>
        </div>
      </div>
      <div className="grid grid-cols-3 gap-2">
        <Metric label="Wi-Fi 周边 BSSID 可见数" tone={count == null ? 'warn' : count > 0 ? 'bad' : 'good'}>
          {count === undefined ? '—' : count === null ? '不可用 / 已受限' : count > 0 ? count + ' · 高危' : '0 · 未发现'}
        </Metric>
        <Metric label="系统代码页 · GetACP()">{report?.codePage ?? '—'}</Metric>
        <Metric label="当前时区">{report?.currentTimezone ?? '—'}</Metric>
        <Metric label="主位置 GeoID">{report?.currentGeoId ?? '—'}</Metric>
        <Metric label="区域格式">{report?.currentLocale || '—'}</Metric>
        <Metric label="首选语言">{report?.currentLanguages.join(', ') || '—'}</Metric>
      </div>
      {auditTarget && <p className="muted mt-4 text-[13px]">地区相关项目按「{auditTarget}」检查和修复。单项修复可独立于模块开关执行。</p>}
      <div className="actions my-4">
        {filters.map(level => <Button key={level} variant={filter === level ? 'accent' : 'ghost'} aria-pressed={filter === level} onClick={() => setFilter(level)}>
          {level === 'all' ? '全部' : levels[level]}<span className="font-mono">{level === 'all' ? items.length : items.filter(i => i.severity === level).length}</span>
        </Button>)}
      </div>
      {visible.map(item => <Finding key={item.id} item={item}/>)}
      {!visible.length && <p className="empty">{scanning ? '正在自检…' : report ? '此分类暂无项目' : '请运行离线自检'}</p>}
    </section>
    <div ref={network}>{ready && <ExitCheck/>}</div>
  </div>
}
