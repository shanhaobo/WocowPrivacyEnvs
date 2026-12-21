import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import {
  createDefaultSettings, type AuditLogEntry, type ExitIpCheckResult, type FirewallShieldConfig,
  type HostSnapshot, type NetworkAdapterInfo, type OfflineAuditReport, type OperationResult,
  type ProxyCheckOptions, type RegionPreset, type SettingsPatch,
} from './shared/types'

export type Toast = { id: number, message: string, tone: 'good' | 'warn' | 'bad' }

export function useConsoleState() {
  const api = window.wocow
  const [settings, setSettings] = useState(createDefaultSettings)
  const [ready, setReady] = useState(false)
  const [isAdmin, setAdmin] = useState<boolean>()
  const [presets, setPresets] = useState<RegionPreset[]>([])
  const [report, setReport] = useState<OfflineAuditReport>()
  const [snapshot, setSnapshot] = useState<HostSnapshot | null>(null)
  const [logs, setLogs] = useState<AuditLogEntry[]>([])
  const [adapters, setAdapters] = useState<NetworkAdapterInfo[]>([])
  const [exit, setExit] = useState<ExitIpCheckResult>()
  const [dynamic, setDynamic] = useState('')
  const [busy, setBusy] = useState('')
  const [scanning, setScanning] = useState(false)
  const [refresh, setRefresh] = useState(0)
  const [toasts, setToasts] = useState<Toast[]>([])
  const toastId = useRef(0)
  const lock = useRef(false)
  const auditId = useRef(0)
  const dismiss = useCallback((id: number) => setToasts(rows => rows.filter(row => row.id !== id)), [])
  const notify = useCallback((message: string, tone: Toast['tone'] = 'good') => {
    const id = ++toastId.current
    setToasts(rows => [...rows.slice(-3), { id, message, tone }])
  }, [])
  const fail = useCallback((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error)
    notify(message.replace(/^Error invoking remote method '[^']+': (Error: )?/, ''), 'bad')
  }, [notify])

  const run = useCallback(async (key: string, work: () => Promise<void>) => {
    if (lock.current) return
    lock.current = true
    setBusy(key)
    try { await work() }
    catch (e) { fail(e) }
    finally { lock.current = false; setBusy('') }
  }, [fail])

  const audit = useCallback(async () => {
    const id = ++auditId.current
    setScanning(true)
    try {
      const result = await api.runOfflineAudit()
      if (id !== auditId.current) return
      setReport(result)
      setAdmin(result.isAdmin)
      setAdapters(result.adapters)
    } catch (e) {
      if (id === auditId.current) { setReport(undefined); fail(e) }
    } finally {
      if (id === auditId.current) setScanning(false)
    }
  }, [fail])

  const setFirewall = useCallback((firewallConfig: FirewallShieldConfig) => {
    setSettings(current => ({ ...current, firewallConfig }))
  }, [])
  const loadPresets = async (editedId?: string) => {
    setPresets(await api.getPresets())
    // Changing the list can change the preset that main would choose for this IP.
    setExit(undefined)
    if (editedId && editedId === settings.activePresetId) setRefresh(version => version + 1)
  }
  const refreshAdapters = () => run('adapters', async () => setAdapters(await api.getNetworkAdapters()))
  const save = async (patch: SettingsPatch) => setSettings(await api.saveSettings(patch))
  const patch = (key: string, data: SettingsPatch) => run(key, () => save(data))

  useEffect(() => {
    document.documentElement.classList.toggle('dark', settings.theme === 'dark')
  }, [settings.theme])

  useEffect(() => {
    if (!api) return
    let live = true
    let settingsReceived = false
    let snapshotReceived = false
    const subscriptions = [
      api.onSettingsChanged(next => {
        settingsReceived = true
        setSettings(next)
        setReady(true)
        if (next.activePresetId) setDynamic('')
      }),
      api.onFirewallChanged(setFirewall),
      api.onSnapshotChanged(value => { snapshotReceived = true; setSnapshot(value) }),
      api.onAuditLogAdded(row => {
        setLogs(rows => [row, ...rows.filter(x => x.id !== row.id)].slice(0, 500))
        if (row.action === 'disableFirewallShield' && row.status !== 'success') {
          notify(row.summary, row.status === 'warning' ? 'warn' : 'bad')
        }
        if (['restoreSnapshot', 'applyPreset', 'fixItem'].includes(row.action)) {
          setExit(undefined)
          if (row.status === 'success' && row.action !== 'fixItem') setDynamic('')
          // Tray actions also generate logs. Let main finish committing its target first.
          setRefresh(version => version + 1)
        }
      }),
    ]
    // Defer until after StrictMode's setup/cleanup cycle to avoid duplicate Windows probes.
    queueMicrotask(() => {
      if (!live) return
      const read = <T,>(request: Promise<T>, accept: (value: T) => void) => {
        void request.then(value => { if (live) accept(value) }).catch(e => { if (live) fail(e) })
      }
      read(api.getSettings(), data => { if (!settingsReceived) setSettings(data); setReady(true) })
      read(api.isAdmin(), setAdmin)
      read(api.getPresets(), setPresets)
      read(api.getSnapshot(), data => { if (!snapshotReceived) setSnapshot(data) })
      read(api.getAuditLog(), data => setLogs(rows => [
        ...rows, ...data.filter(old => !rows.some(row => row.id === old.id)),
      ].slice(0, 500)))
      read(api.getFirewallStatus(), setFirewall)
    })
    return () => { live = false; subscriptions.forEach(off => off()) }
  }, [fail, notify, setFirewall])

  const { firewallConfig, wirelessMode, moduleConfig } = settings
  const active = presets.find(p => p.id === settings.activePresetId)
  useEffect(() => {
    if (!ready || firewallConfig.pendingConfirmation) return
    const timer = window.setTimeout(audit, 120)
    return () => window.clearTimeout(timer)
  }, [ready, audit, refresh, wirelessMode, moduleConfig.systemCodePageUtf8, settings.activePresetId,
      firewallConfig.pendingConfirmation, firewallConfig.enabled])

  const operate = async (request: Promise<OperationResult>) => {
    const result = await request
    const detail = result.success ? '' : result.details?.[0] ?? ''
    notify([result.message, detail, result.requiresReboot && '需重启 Windows 生效'].filter(Boolean).join(' · '),
      !result.success ? 'bad' : result.requiresReboot ? 'warn' : 'good')
    return result.success
  }
  const restore = () => {
    if (snapshot && window.confirm('确认还原原始快照？当前系统配置将被覆盖，网络连接可能短暂中断。')) {
      void run('restore', async () => { await operate(api.restoreSnapshot()) })
    }
  }
  const align = async (result: ExitIpCheckResult) => {
    const target = presets.find(p => p.id === result.matchedPresetId)
    const name = target?.name ?? '动态对齐 · ' + result.countryCode
    const preview = [result.ip, result.country, result.city, result.ianaTimezone, result.proxyUsed].join('  ')
    if (!window.confirm(preview + '\n\n将按「' + name + '」应用已启用的模块，可能改变网络连接。确认对齐？')) return
    if (await operate(api.alignToExitIp(result.timestamp)) && !target) setDynamic(name)
  }
  const checkExit = (options?: ProxyCheckOptions, autoAlign = false) => run('exit', async () => {
    setExit(undefined)
    if (options) await save(options)
    const result = await api.checkExitIp(options)
    if (result.error) throw new Error(result.error)
    setExit(result)
    if (autoAlign) await align(result)
  })
  const activeName = active?.name ?? (dynamic || (settings.activePresetId ? '预设未找到' : '原始环境'))
  const auditTarget = active?.name ?? (dynamic || presets[0]?.name)
  return { settings, ready, isAdmin, presets, report, snapshot, logs, adapters, exit, active, activeName, auditTarget,
    busy, scanning, toasts, dismiss, notify, fail, run, audit, loadPresets, refreshAdapters, save, patch,
    firewallConfig, setFirewall, operate, restore, align, checkExit }
}

export const ConsoleContext = createContext<ReturnType<typeof useConsoleState> | null>(null)
export function useConsole() {
  const context = useContext(ConsoleContext)
  if (!context) throw new Error('Missing console context')
  return context
}

export function dateTime(value: string) {
  return new Date(value).toLocaleString('zh-CN', { hour12: false })
}
