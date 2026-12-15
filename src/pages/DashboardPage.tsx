import { useState } from 'react'
import { ArrowRight, Check, Copy, Crosshair, Download, Globe2, Pencil, Plus, RotateCcw, Server, Trash2, Upload } from 'lucide-react'
import { useConsole } from '../console'
import { AuditButton, Button, WirelessSelector } from '../components/UI'
import { PresetModal } from '../components/PresetModal'
import { Landmark } from '../components/Landmark'
import type { RegionPreset } from '../shared/types'

function ScoreRing({ score }: {score?: number}) {
  const tone = score == null ? 'muted' : score >= 80 ? 'good' : score >= 60 ? 'warn' : 'bad'
  return <div className={'score ' + tone} aria-label={'隐私评分 ' + (score ?? '未检测') + ' / 100'}>
    <svg viewBox="0 0 132 132" className="absolute inset-0 -rotate-90" fill="none" aria-hidden>
      <circle cx="66" cy="66" r="62" stroke="currentColor" opacity=".45" strokeWidth="4" pathLength="120" strokeDasharray=".35 1.65"/>
      <circle cx="66" cy="66" r="53" stroke="var(--line)" strokeWidth="7"/>
      <circle cx="66" cy="66" r="53" pathLength="100" stroke="currentColor" strokeWidth="7" strokeLinecap="round"
        strokeDasharray={(score ?? 0) + ' 100'} opacity={score ? 1 : 0} />
    </svg>
    <strong className="font-mono text-4xl leading-none">{score ?? '—'}</strong>
    <span className="muted mt-1 text-xs">隐私评分</span>
  </div>
}

function PresetCard({ preset: p, onEdit }: {preset: RegionPreset, onEdit: () => void}) {
  const { active, run, operate, loadPresets, notify } = useConsole()
  const current = active?.id === p.id
  const copy = () => run('copy-' + p.id, async () => {
    const copy = await window.wocow.duplicatePreset(p.id)
    await loadPresets()
    notify('已创建「' + copy.name + '」')
  })
  function remove() {
    if (!window.confirm('确定删除「' + p.name + '」？删除预设不会还原系统。')) return
    void run('delete-' + p.id, async () => {
      await window.wocow.deletePreset(p.id)
      await loadPresets()
      notify('预设已删除')
    })
  }
  return <article className={'panel preset ' + (current ? 'current' : '')}>
    <Landmark id={p.id} />
    <div className="relative flex items-center gap-2">
      <span className="region-code">{p.regionCode}</span>
      <h3 className="truncate" title={p.name}>{p.name}</h3>
      {current && <span className="badge good"><Check size={12}/>当前</span>}
    </div>
    <div className="relative mt-4 space-y-1.5 font-mono text-[13px] muted">
      <div className="flex items-center gap-2" title={p.timezoneId}><Globe2 size={14}/><span className="truncate">{p.ianaTimezone}</span></div>
      <div className="flex items-center gap-2"><Server size={14}/><span className="truncate">{p.dnsServers.join(' / ')}</span></div>
      <div className="flex gap-2 pt-1 text-xs"><span className="tag">GeoID {p.geoId}</span><span className="tag truncate">{p.locale}</span></div>
    </div>
    <footer className="row mt-3 border-t pt-2.5">
      <div className="flex">
        <Button variant="ghost" task={'copy-' + p.id} icon={Copy} title="复制预设" aria-label="复制预设" onClick={copy} />
        {!p.builtIn && <>
          <Button variant="ghost" icon={Pencil} title="编辑预设" aria-label="编辑预设" onClick={onEdit}/>
          <Button variant="ghost" task={'delete-' + p.id} icon={Trash2} title="删除预设" aria-label="删除预设" onClick={remove}/>
        </>}
      </div>
      <Button admin variant="accent" task={'apply-' + p.id}
        onClick={() => run('apply-' + p.id, async () => { await operate(window.wocow.applyPreset(p.id)) })}>
        {current ? '重新应用' : '应用预设'}<ArrowRight size={14} />
      </Button>
    </footer>
  </article>
}

export function DashboardPage() {
  const { report, activeName, active, checkExit, settings, snapshot, restore, presets, run, loadPresets, notify, ready } = useConsole()
  const [editing, setEditing] = useState<RegionPreset | 'new'>()
  const importFile = () => run('import', async () => {
    const imported = await window.wocow.importPresets()
    if (imported) { await loadPresets(); notify('已导入 ' + imported.length + ' 个预设') }
  })
  const exportFile = () => run('export', async () => {
    const file = await window.wocow.exportPresets()
    if (file) notify('已导出到 ' + file)
  })
  return <>
    <section className="panel hero">
      <div className="hero-info">
        <ScoreRing score={report?.score}/>
        <div className="min-w-0">
          <div className="muted text-xs">当前预设</div>
          <div className="mt-1 flex items-center gap-2"><h2 className="truncate text-[22px]" title={activeName}>{ready ? activeName : '—'}</h2>
            {active && <span className="badge good">已应用</span>}</div>
          <div className="mt-2.5 space-y-1 text-[13px]">
            <div className="flex gap-3"><span className="muted shrink-0">系统时区</span><span className="font-mono">{report?.currentTimezone ?? '—'}</span></div>
            <div className="flex flex-wrap gap-x-4 font-mono"><span><span className="muted">GeoID </span>{report?.currentGeoId ?? '—'}</span>
              <span><span className="muted">CodePage </span>{report?.codePage ?? '—'}</span></div>
          </div>
        </div>
        <div className="wireless">
          <div className="mb-3 font-semibold">无线防护模式</div>
          <WirelessSelector/>
        </div>
      </div>
      <div className="hero-actions">
        <AuditButton/>
        <Button icon={Crosshair} task="exit" admin onClick={() => checkExit(undefined, true)}
          title={'手动联网检测，确认后应用。代理模式 ' + settings.proxyCheckMode}>按当前出口 IP 一键对齐</Button>
        <Button icon={RotateCcw} task="restore" admin disabled={!snapshot} title={snapshot ? '恢复原始主机配置' : '尚未采集快照'} onClick={restore}>一键还原原始快照</Button>
      </div>
    </section>
    <div className="row mb-4 mt-7 flex-wrap">
      <h2 className="flex items-center gap-2">地区预设 <span className="tag font-mono text-xs muted">{presets.length}</span></h2>
      <div className="actions">
        <Button icon={Upload} task="import" onClick={importFile}>导入 JSON</Button>
        <Button icon={Download} task="export" onClick={exportFile}>导出 JSON</Button>
        <Button icon={Plus} variant="primary" onClick={() => setEditing('new')}>新建预设</Button>
      </div>
    </div>
    <div className="presets">{presets.map(p => <PresetCard key={p.id} preset={p} onEdit={() => setEditing(p)}/>)}</div>
    {editing && <PresetModal preset={editing === 'new' ? undefined : editing} onClose={() => setEditing(undefined)} />}
  </>
}
