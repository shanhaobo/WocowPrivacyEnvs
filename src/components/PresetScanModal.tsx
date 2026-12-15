import { useCallback, useEffect, useMemo, useState } from 'react'
import { Check, RefreshCw, ScanSearch } from 'lucide-react'
import { useConsole } from '../console'
import {
  DEFAULT_FORCE_PROXY_SCAN, DEFAULT_PROXY_CORE_SCAN,
  type ScannedExecutableInfo, type ScanPurpose,
} from '../shared/types'
import { Button, Modal, Spinner } from './UI'

const SOURCE_LABELS: Record<ScannedExecutableInfo['source'], string> = {
  process: '运行中进程',
  path: 'PATH',
  registry: '注册表',
  common: '常见目录',
}

const CATEGORY_META: Record<ScannedExecutableInfo['category'], { label: string, tone: string }> = {
  proxyCore: { label: '代理内核', tone: 'good' },
  proxyUi: { label: '代理 UI', tone: 'muted' },
  app: { label: '普通应用', tone: 'warn' },
}

function parseNames(input: string): string[] {
  return [...new Set(
    input
      .split(/[\s,，;；]+/)
      .map(part => part.trim())
      .filter(part => /^[A-Za-z0-9._-]{1,64}$/.test(part)),
  )].slice(0, 32)
}

export function PresetScanModal({
  purpose,
  existingPaths,
  oppositePaths,
  onClose,
  onImport,
}: {
  purpose: ScanPurpose
  existingPaths: string[]
  oppositePaths: string[]
  onClose: () => void
  onImport: (paths: string[]) => Promise<void>
}) {
  const { busy, fail } = useConsole()
  const defaultInput = (purpose === 'proxyCore' ? DEFAULT_PROXY_CORE_SCAN : DEFAULT_FORCE_PROXY_SCAN).join(', ')
  const [query, setQuery] = useState(defaultInput)
  const [items, setItems] = useState<ScannedExecutableInfo[]>()
  const [queried, setQueried] = useState<string[]>([])
  const [selected, setSelected] = useState<Record<string, boolean>>({})
  const [scanning, setScanning] = useState(false)

  const existingSet = useMemo(() => new Set(existingPaths.map(p => p.toLowerCase())), [existingPaths])
  const oppositeSet = useMemo(() => new Set(oppositePaths.map(p => p.toLowerCase())), [oppositePaths])

  const doScan = useCallback(async (raw: string) => {
    const names = parseNames(raw)
    setQueried(names)
    if (!names.length) {
      setItems([])
      setSelected({})
      return
    }
    setScanning(true)
    try {
      const found = await window.wocow.scanPresetExecutables(purpose, names)
      setItems(found)
      const initial: Record<string, boolean> = {}
      for (const row of found) {
        const key = row.path.toLowerCase()
        if (row.recommended && !existingSet.has(key) && !oppositeSet.has(key)) {
          initial[row.path] = true
        }
      }
      setSelected(initial)
    } catch (e) {
      fail(e)
      setItems([])
    } finally {
      setScanning(false)
    }
  }, [purpose, existingSet, oppositeSet, fail])

  useEffect(() => {
    void doScan(defaultInput)
  }, [defaultInput, doScan])

  const chosen = useMemo(
    () => (items ?? []).filter(i => selected[i.path]).map(i => i.path),
    [items, selected],
  )

  const missing = useMemo(() => {
    if (!items) return []
    const matched = new Set(items.map(i => i.query.toLowerCase()))
    return queried.filter(name => !matched.has(name.replace(/\.exe$/i, '').toLowerCase()))
  }, [items, queried])

  const title = purpose === 'proxyCore'
    ? '按程序名扫描代理内核（放行白名单）'
    : '按程序名扫描应用（强制禁直连名单）'

  return <Modal title={title} onClose={busy ? undefined : onClose}>
    <p className="muted mb-3 text-xs leading-5">
      {purpose === 'proxyCore'
        ? '仅建议放行真正发出代理流量的代理内核（如 xray、sing-box、mihomo）。不会自动改动你的默认白名单，请核对后导入。'
        : '加入禁直连名单的应用将被高优先级显式阻止物理网卡直连，仅允许通过 127.0.0.1 本地回环连接代理。不会自动改动名单，请核对后导入。'}
    </p>
    <div className="mb-4 flex gap-2">
      <input
        type="text"
        aria-label="要扫描的程序名"
        placeholder="用逗号或空格分隔程序名，例如 chrome, agy, codex, claude"
        value={query}
        onChange={e => setQuery(e.target.value)}
        onKeyDown={e => { if (e.key === 'Enter' && !scanning) void doScan(query) }}
      />
      <Button icon={scanning ? RefreshCw : ScanSearch} disabled={scanning || !!busy} onClick={() => void doScan(query)}>
        {scanning ? '扫描中...' : '重新扫描'}
      </Button>
    </div>

    {scanning || !items ? (
      <div className="empty flex justify-center"><Spinner /></div>
    ) : !items.length ? (
      <p className="empty">未在本机进程、PATH 或注册表中找到匹配程序，可先启动目标程序或使用「浏览选择 EXE」。</p>
    ) : (
      <div className="max-h-[46vh] space-y-2 overflow-auto pr-1">
        {items.map(item => {
          const key = item.path.toLowerCase()
          const inCurrent = existingSet.has(key)
          const inOpposite = oppositeSet.has(key)
          const disabled = inCurrent || inOpposite || !!busy
          const checked = !disabled && !!selected[item.path]
          const cat = CATEGORY_META[item.category]
          const noteTone = item.recommended ? 'good' : (purpose === 'proxyCore' && item.category === 'app') || (purpose === 'forceProxy' && item.category === 'proxyCore') ? 'warn' : 'muted'
          return <label key={item.path} className="metric flex cursor-pointer items-start gap-3">
            <input
              type="checkbox"
              className="mt-1"
              checked={checked}
              disabled={disabled}
              onChange={e => setSelected(prev => ({ ...prev, [item.path]: e.target.checked }))}
            />
            <div className="min-w-0 flex-1 text-[13px]">
              <div className="flex flex-wrap items-center gap-2">
                <strong>{item.name}</strong>
                <span className={'text-xs ' + cat.tone}>[{cat.label}]</span>
                <span className="muted text-xs">来源：{SOURCE_LABELS[item.source]}</span>
                {inCurrent && <span className="good text-xs">已在名单</span>}
                {inOpposite && <span className="warn text-xs">已在另一名单（互斥）</span>}
              </div>
              <div className="muted mt-1 break-all font-mono text-xs">{item.path}</div>
              <div className={'mt-1 text-xs ' + noteTone}>{item.note}</div>
            </div>
          </label>
        })}
      </div>
    )}

    {!!missing.length && !scanning && (
      <p className="muted mt-3 text-xs">
        未在本机自动找到：{missing.join('、')}（如果程序是绿色便携版且未运行，可先启动它再扫描或手动浏览选择）
      </p>
    )}

    <div className="mt-4 flex justify-end gap-2 border-t pt-4">
      <Button disabled={!!busy} onClick={onClose}>取消</Button>
      <Button
        variant="primary"
        icon={Check}
        task="import-scan"
        disabled={!chosen.length || scanning || !!busy}
        onClick={() => void onImport(chosen)}
      >
        导入选中项 ({chosen.length})
      </Button>
    </div>
  </Modal>
}
