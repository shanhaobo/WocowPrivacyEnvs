import { useEffect, useState } from 'react'
import { Plus, RefreshCw } from 'lucide-react'
import { useConsole } from '../console'
import type { RunningProcessInfo } from '../shared/types'
import { Button, Modal, Spinner } from './UI'

const rank = (row: RunningProcessInfo) =>
  Number(/clash|mihomo|v2ray|sing-?box|wireguard|xray|nekoray|openvpn|tailscale/i.test(row.name))

export function ProcessPickerModal({
  title = '从运行中进程快选',
  existingPaths,
  onClose,
  onPick,
}: {
  title?: string
  existingPaths?: string[]
  onClose: () => void
  onPick: (path: string) => void
}) {
  const { firewallConfig, busy, fail } = useConsole()
  const currentPaths = existingPaths ?? firewallConfig.allowedExecutables
  const [rows, setRows] = useState<RunningProcessInfo[]>()
  const [query, setQuery] = useState('')
  const [refresh, setRefresh] = useState(0)
  useEffect(() => {
    let live = true
    setRows(undefined)
    queueMicrotask(() => {
      if (!live) return
      void window.wocow.getRunningProcesses().then(list => {
        if (live) setRows([...list].sort((a,b) => rank(b) - rank(a) || a.name.localeCompare(b.name)))
      }).catch(e => { if (live) { fail(e); setRows([]) } })
    })
    return () => { live = false }
  }, [fail, refresh])
  const visible = rows?.filter(p => [p.name, p.path, p.description, p.pid].join(' ').toLowerCase().includes(query.trim().toLowerCase()))
  return <Modal title={title} onClose={busy ? undefined : onClose}>
    <div className="mb-4 flex gap-2">
      <input type="search" aria-label="搜索进程" placeholder="搜索名称、描述、路径或 PID，如 Mihomo" value={query} onChange={e => setQuery(e.target.value)}/>
      <Button icon={RefreshCw} disabled={!rows || !!busy} onClick={() => setRefresh(i => i + 1)}>刷新</Button>
    </div>
    {!visible ? <div className="empty flex justify-center"><Spinner/></div> :
      !visible.length ? <p className="empty">未找到可选进程</p> : visible.map(p => {
        const added = currentPaths.some(path => path.toLowerCase() === p.path.toLowerCase())
        return <div key={p.pid} className="row border-t py-3">
          <div className="min-w-0 text-[13px]"><strong>{p.name}</strong> · PID {p.pid} {p.description}
            <div className="muted mt-1 break-all font-mono text-xs">{p.path}</div>
          </div>
          <Button variant="accent" task={'pick-' + p.path} icon={Plus} disabled={added} onClick={() => onPick(p.path)}>
            {added ? '已添加' : '添加'}
          </Button>
        </div>
      })}
  </Modal>
}
