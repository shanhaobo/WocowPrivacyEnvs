import { useState } from 'react'
import { Camera, History, RotateCcw } from 'lucide-react'
import { dateTime, useConsole } from '../console'
import { Button, Metric, Modal } from '../components/UI'
import type { AuditLogEntry } from '../shared/types'

const statusNames = { success: '成功', warning: '警告', error: '错误' }
const tones = { success: 'good', warning: 'warn', error: 'bad' }

function Logs() {
  const { logs } = useConsole()
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState('all')
  const matches = (row: AuditLogEntry) => (status === 'all' || row.status === status)
    && [row.action, row.summary, row.details, row.timestamp, dateTime(row.timestamp)].join(' ').toLowerCase().includes(query.trim().toLowerCase())
  const visible = logs.filter(matches)
  return <section className="panel block-panel">
    <div className="row mb-4 flex-wrap">
      <h2 className="actions"><History className="accent" size={18}/>操作审计日志 <span className="tag font-mono text-xs muted">{visible.length}</span></h2>
      <div className="flex gap-2">
        <input type="search" placeholder="搜索操作、时间或详情" aria-label="搜索操作审计日志" value={query} onChange={e => setQuery(e.target.value)}/>
        <select className="w-32" aria-label="日志状态" value={status} onChange={e => setStatus(e.target.value)}>
          <option value="all">全部状态</option>
          {Object.entries(statusNames).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
        </select>
      </div>
    </div>
    <table>
      <thead><tr><th>时间</th><th>状态</th><th>操作</th><th>摘要 / 详情</th></tr></thead>
      <tbody>{visible.map(row => <tr key={row.id}>
        <td className="muted font-mono">{dateTime(row.timestamp)}</td>
        <td><span className={'badge ' + tones[row.status]}>{statusNames[row.status]}</span></td>
        <td className="font-mono">{row.action}</td>
        <td className="w-1/2">{row.details ? <details><summary>{row.summary}</summary>
          <pre className="mt-2">{row.details}</pre></details> : row.summary}</td>
      </tr>)}</tbody>
    </table>
    {!visible.length && <p className="empty">{logs.length ? '没有匹配的日志' : '尚无操作日志'}</p>}
  </section>
}

export function SnapshotLogsPage() {
  const { snapshot, restore, run, notify, busy } = useConsole()
  const [confirm, setConfirm] = useState(false)
  const [understood, setUnderstood] = useState(false)
  const [preview, setPreview] = useState(false)
  const capture = (overwrite: boolean) => run('capture', async () => {
    await window.wocow.captureSnapshot(overwrite)
    notify('原始主机快照已保存')
    setConfirm(false)
  })
  return <div className="space-y-5">
    <section className="panel block-panel space-y-5">
      <div className="row">
        <h2>原始主机快照</h2>
        {snapshot && <time className="muted text-xs">采集于 {dateTime(snapshot.capturedAt)}</time>}
      </div>
      {snapshot ? <>
        <div className="grid grid-cols-4 gap-2">
          <Metric label="原始时区">{snapshot.timezoneId}</Metric>
          <Metric label="GeoID">{snapshot.geoId}</Metric>
          <Metric label="区域格式">{snapshot.locale}</Metric>
          <Metric label="代码页">{snapshot.codePage}</Metric>
          <Metric label="服务">{Object.keys(snapshot.services).length}</Metric>
          <Metric label="注册表项">{snapshot.registryValues.length}</Metric>
          <Metric label="网络适配器">{snapshot.adapters.length}</Metric>
          <Metric label="首选语言">{snapshot.preferredLanguages.join(', ')}</Metric>
        </div>
        <details onToggle={event => setPreview(event.currentTarget.open)}>
          <summary className="accent text-[13px]">查看原始快照 JSON（含本机标识）</summary>
          {preview && <pre className="mt-3 max-h-80 overflow-auto">{JSON.stringify(snapshot, null, 2)}</pre>}
        </details>
      </> : <p className="muted">尚未采集快照。首次修改系统前会自动采集，也可以现在手动采集。</p>}
      <div className="actions border-t pt-4">
        <Button admin task="restore" variant="danger" icon={RotateCcw} disabled={!snapshot} onClick={restore}>一键完全还原原始环境</Button>
        <Button admin task="capture" icon={Camera} onClick={() => {
          if (!snapshot) return capture(false)
          setUnderstood(false)
          setConfirm(true)
        }}>{snapshot ? '重新采集覆盖快照' : '采集原始快照'}</Button>
      </div>
    </section>
    <Logs/>
    {confirm && snapshot && <Modal title="确认覆盖原始快照" small onClose={busy ? undefined : () => setConfirm(false)}>
      <p className="warn leading-6">将用当前 Windows 状态替换 {dateTime(snapshot.capturedAt)} 的快照。如果已应用预设，新的快照会包含这些修改。</p>
      <label className="my-5 flex items-center gap-2">
        <input type="checkbox" checked={understood} onChange={e => setUnderstood(e.target.checked)}/>我已了解旧快照将永久丢失，无法再还原到该状态
      </label>
      <div className="actions justify-end">
        <Button disabled={!!busy} onClick={() => setConfirm(false)}>取消</Button>
        <Button admin variant="danger" task="capture" disabled={!understood} onClick={() => capture(true)}>确认采集并覆盖</Button>
      </div>
    </Modal>}
  </div>
}
