import { readFileSync } from 'node:fs'
import { stat } from 'node:fs/promises'
import { join } from 'node:path'
import { app, dialog, shell } from 'electron'
import Joi from 'joi'
import {
  DEFAULT_FORCE_PROXY_SCAN, DEFAULT_PROXY_CORE_SCAN, FIREWALL_CONFIRMATION_SECONDS,
  type AppSettings, type CustomPresetInput, type FirewallAllowlist, type FirewallShieldConfig, type HostSnapshot,
  type OperationResult, type ProxyCheckOptions, type RegionPreset, type RunningProcessInfo,
  type ScannedExecutableInfo, type ScanPurpose, type SettingsPatch, type WocowCommands,
} from '../../src/shared/types'
import { audit, fixes } from './audit'
import { checkExit, alignment, type ExitCheck } from './exitIpChecker'
import { checkIsAdmin, relaunchElevated, resourcePath, runPS } from './psRunner'
import { atomicWrite, Store, type Notify } from './store'
import {
  allowSchema, executable, firewallState, forceProxySchema, operationSchema, presetSchema, processesSchema,
  proxySchema, scanNamesSchema, scannedRawSchema, scanPurposeSchema, validate,
} from './validation'

const PROXY_CORE_STEMS = new Set([
  'xray', 'sing-box', 'mihomo', 'v2ray', 'clash', 'clash-meta', 'clash-verge',
  'hysteria', 'hysteria2', 'tuic', 'naive', 'wireguard', 'openvpn', 'tailscaled', 'ss-local', 'trojan',
])
const PROXY_UI_STEMS = new Set([
  'v2rayn', 'clash-verge-rev', 'clashn', 'clash for windows', 'nekoray', 'nekobox', 'flclash',
])

function classifyScanned(
  raw: { query: string, name: string, path: string, source: ScannedExecutableInfo['source'] },
  purpose: ScanPurpose,
): ScannedExecutableInfo {
  const stem = raw.name.replace(/\.exe$/i, '').toLowerCase()
  const category: ScannedExecutableInfo['category'] = PROXY_CORE_STEMS.has(stem)
    ? 'proxyCore'
    : PROXY_UI_STEMS.has(stem)
      ? 'proxyUi'
      : 'app'
  if (purpose === 'proxyCore') {
    if (category === 'proxyCore') {
      return { ...raw, category, recommended: true, note: '代理内核（推荐放行，实际负责出站转发）' }
    }
    if (category === 'proxyUi') {
      return { ...raw, category, recommended: false, note: '代理客户端 UI（默认无需放行，仅直连拉订阅/测速时按需勾选）' }
    }
    return { ...raw, category, recommended: false, note: '普通应用（警告：加入放行白名单会允许它绕过代理直连外网）' }
  }
  if (category === 'app') {
    return { ...raw, category, recommended: true, note: '普通应用（推荐锁死直连：显式阻止物理网卡直连，不影响 127.0.0.1 本地代理）' }
  }
  if (category === 'proxyUi') {
    return { ...raw, category, recommended: false, note: '代理客户端 UI（锁死直连后仅能通过本地代理更新订阅）' }
  }
  return { ...raw, category, recommended: false, note: '代理内核（警告：禁止代理内核出站会导致无法联网，切勿勾选）' }
}

function allowlist(config: FirewallShieldConfig): FirewallAllowlist {
  const { allowLan, allowedAdapters, allowedExecutables } = config
  return { allowLan, allowedAdapters, allowedExecutables }
}

export class PrivacyEngine implements WocowCommands {
  private readonly store: Store
  private lastExit?: ExitCheck
  private dynamicTarget?: RegionPreset
  private mutation?: Promise<unknown>
  private closing = false
  private timer?: NodeJS.Timeout
  private rollback?: Promise<FirewallShieldConfig>
  private deadline = 0
  private pending?: FirewallShieldConfig
  private recoveryNeedsAdmin = false

  constructor(private readonly notify: Notify) {
    this.store = new Store(notify)
  }

  async init() {
    this.copyRecovery(this.store.directory)
    const config = this.store.settings().firewallConfig
    if (config.pendingConfirmation) {
      this.pending = config
      this.recoveryNeedsAdmin = !await checkIsAdmin()
      if (this.recoveryNeedsAdmin) this.log('firewall', '上次护盾未确认，请以管理员身份恢复网络', 'warning')
      else await this.revert('检测到未确认的护盾，已自动回滚')
    }
  }

  async shutdown() {
    this.closing = true
    if (this.mutation) await this.mutation.catch(() => undefined)
    // Leave crash recovery to the elevated instance during a UAC restart.
    if (this.pending && !this.recoveryNeedsAdmin) await this.revert('退出时已自动回滚未确认的护盾')
    else if (this.rollback) await this.rollback
  }

  private log(...args: Parameters<Store['log']>) {
    try { this.store.log(...args) }
    catch (error) { console.error('写入操作日志失败', error) }
  }

  private idle() {
    if (this.closing || this.mutation || this.rollback) throw new Error('正在执行系统操作，请稍后重试')
  }

  private async exclusive<T>(action: string, work: () => Promise<T>): Promise<T> {
    this.idle()
    if (this.pending) throw new Error('请先确认或关闭防火墙护盾')
    const operation = (async () => {
      if (!await checkIsAdmin()) throw new Error('此操作需要管理员权限')
      if (this.closing) throw new Error('应用正在退出')
      return work()
    })()
    this.mutation = operation
    try { return await operation }
    catch (error) {
      this.log(action, '操作失败', 'error', error instanceof Error ? error.message : undefined)
      throw error
    } finally { this.mutation = undefined }
  }

  async isAdmin() { return checkIsAdmin() }
  async restartAsAdmin() {
    this.idle()
    if (await checkIsAdmin()) return
    this.idle()
    this.closing = true
    try { await relaunchElevated() }
    catch (error) { this.closing = false; throw error }
  }
  async getSettings() {
    const settings = this.store.settings()
    if (this.pending) settings.firewallConfig = this.pending
    return settings
  }
  async saveSettings(patch: SettingsPatch) { this.idle(); return this.store.patch(patch) }
  async getPresets() { return this.store.presets() }
  async createPreset(input: CustomPresetInput) { return this.store.create(input) }
  async updatePreset(id: string, input: CustomPresetInput) { this.idle(); return this.store.update(id, input) }
  async duplicatePreset(id: string) { return this.store.duplicate(id) }
  async deletePreset(id: string) { this.idle(); this.store.delete(id) }
  async importPresets() { return this.store.import() }
  async exportPresets(ids?: string[]) { return this.store.export(ids) }
  async getAuditLog(query?: string) { return this.store.logs(query) }
  async getSnapshot() { return this.store.snapshot() }

  private async baseline(overwrite = false): Promise<HostSnapshot> {
    if (!overwrite) {
      const existing = this.store.snapshot()
      if (existing) return existing
    }
    const snapshot = this.store.saveSnapshot(await runPS('snapshot','capture'), overwrite)
    this.log('captureSnapshot', '原始系统快照已保存')
    return snapshot
  }

  async captureSnapshot(overwrite = false) {
    validate(Joi.boolean(), overwrite)
    return this.exclusive('captureSnapshot', () => this.baseline(overwrite))
  }

  async restoreSnapshot() {
    return this.exclusive('restoreSnapshot', async () => {
      const saved = this.store.snapshot()
      if (!saved) throw new Error('找不到原始系统快照')
      const result = validate<OperationResult>(operationSchema, await runPS('snapshot','restore',saved))
      this.log('restoreSnapshot', result.message, result.success ? 'success' : 'error', result.details?.join('\n'))
      if (result.success) {
        this.dynamicTarget = undefined
        const settings = this.store.settings()
        settings.activePresetId = undefined
        this.persistFirewall({
          ...settings.firewallConfig, enabled: false, forceProxyEnabled: false, pendingConfirmation: false, countdownSeconds: 0,
        }, settings)
      } else {
        await this.getFirewallStatus().catch(() => undefined)
      }
      return result
    })
  }

  private target() {
    const settings = this.store.settings()
    return settings.activePresetId ? this.store.preset(settings.activePresetId) : this.dynamicTarget ?? this.store.presets()[0]!
  }

  async runOfflineAudit() { return audit(this.target(), this.store.settings()) }
  async getNetworkAdapters() { return (await this.runOfflineAudit()).adapters }

  private async apply(preset: RegionPreset, fixActionId?: string, dynamic = false, skipCoordinates = false) {
    validate(presetSchema, preset)
    const { wirelessMode, moduleConfig } = this.store.settings()
    if (fixActionId === 'codePage' && !moduleConfig.systemCodePageUtf8) throw new Error('请先明确启用 UTF-8 选项')
    if (!fixActionId && moduleConfig.networkAntiLeak && moduleConfig.macRandomization) {
      const selected = (await this.getNetworkAdapters()).find(a => a.name === moduleConfig.macAdapterName)
      if (!selected || selected.isVirtual || selected.isBluetooth || selected.status === 'Disabled') throw new Error('请选择物理网卡')
    }
    const original = await this.baseline()
    const action = fixActionId ? 'fixItem' : 'applyPreset'
    const result = validate<OperationResult>(operationSchema, await runPS('privacy', action, {
      preset, fixActionId, wirelessMode, moduleConfig, skipCoordinates,
      adapters: original.adapters.filter(a => !a.isVirtual && a.enabled),
      services: Object.keys(original.services), radios: original.bluetoothDevices.filter(d => d.enabled).map(d => d.instanceId),
    }))
    this.log(action, (fixActionId ?? preset.name) + ' · ' + result.message, result.success ? 'success' : 'error', result.details?.join('\n'))
    if (!fixActionId && result.success) {
      this.dynamicTarget = dynamic ? preset : undefined
      this.store.persist({ ...this.store.settings(), activePresetId: dynamic ? undefined : preset.id })
    }
    return result
  }

  async applyPreset(id: string) {
    const preset = this.store.preset(id)
    return this.exclusive('applyPreset', () => this.apply(preset))
  }

  async fixAuditItem(fixActionId: string): Promise<OperationResult> {
    validate(Joi.string().valid(...fixes), fixActionId)
    if (fixActionId === 'firewall') {
      await this.enableFirewallShield(allowlist(this.store.settings().firewallConfig))
      return { success: true, message: '请在 15 秒内确认网络正常' }
    }
    return this.exclusive('fixAuditItem', () => this.apply(this.target(), fixActionId))
  }

  async checkExitIp(options?: ProxyCheckOptions) {
    const { proxyCheckMode, customProxyUrl } = this.store.settings()
    const selected = validate<ProxyCheckOptions>(proxySchema, options === undefined ? { proxyCheckMode, customProxyUrl } : options)
    this.lastExit = undefined
    const checked = await checkExit(selected, await this.runOfflineAudit(), this.store.presets())
    this.lastExit = checked
    return checked.result
  }

  async alignToExitIp(checkTimestamp: string) {
    validate(Joi.string().isoDate(), checkTimestamp)
    const checked = this.lastExit
    if (!checked || checked.result.timestamp !== checkTimestamp) throw new Error('请先手动检查当前出口 IP')
    const presets = this.store.presets()
    const preset = alignment(checked, presets)
    const dynamic = !presets.includes(preset)
    return this.exclusive('alignToExitIp', () => this.apply(preset, undefined, dynamic, dynamic && checked.latitude === undefined))
  }

  async getRunningProcesses() {
    return validate<RunningProcessInfo[]>(processesSchema, await runPS('firewall','listProcesses'))
  }
  async pickExecutable() {
    const result = await dialog.showOpenDialog({ properties: ['openFile'], filters: [{ name: '应用程序', extensions: ['exe'] }] })
    return result.canceled ? null : validate<string>(executable, result.filePaths[0])
  }

  async scanPresetExecutables(purpose: ScanPurpose, names?: string[]): Promise<ScannedExecutableInfo[]> {
    validate(scanPurposeSchema, purpose)
    const defaults = purpose === 'proxyCore' ? [...DEFAULT_PROXY_CORE_SCAN] : [...DEFAULT_FORCE_PROXY_SCAN]
    const targets = names !== undefined ? validate<string[]>(scanNamesSchema, names) : defaults
    if (!targets.length) return []
    const raw = validate<Array<{ query: string, name: string, path: string, source: ScannedExecutableInfo['source'] }>>(
      scannedRawSchema,
      await runPS('firewall', 'scanExecutables', { names: targets }),
    )
    const order = purpose === 'proxyCore'
      ? { proxyCore: 0, proxyUi: 1, app: 2 }
      : { app: 0, proxyUi: 1, proxyCore: 2 }
    return raw
      .map(item => classifyScanned(item, purpose))
      .sort((a, b) => order[a.category] - order[b.category] || a.name.localeCompare(b.name))
  }

  private persistFirewall(config: FirewallShieldConfig, settings: AppSettings = this.store.settings()) {
    this.store.persist({ ...settings, firewallConfig: config })
    this.notify('firewallChanged', config)
    return config
  }

  async getFirewallStatus() {
    if (this.pending) return this.pending
    const state = validate<{ enabled: boolean, forceProxyEnabled?: boolean }>(firewallState, await runPS('firewall','status'))
    const current = this.store.settings().firewallConfig
    const nextForce = state.forceProxyEnabled ?? current.forceProxyEnabled
    if (this.pending || this.mutation || this.rollback ||
        (current.enabled === state.enabled && current.forceProxyEnabled === nextForce)) {
      return this.pending ?? current
    }
    return this.persistFirewall({ ...current, enabled: state.enabled, forceProxyEnabled: nextForce })
  }

  async enableFirewallShield(input: FirewallAllowlist) {
    const allow = validate<FirewallAllowlist>(allowSchema, input)
    return this.exclusive('enableFirewallShield', async () => {
      const blockedSet = new Set(this.store.settings().firewallConfig.blockedExecutables.map(p => p.toLowerCase()))
      if (allow.allowedExecutables.some(p => blockedSet.has(p.toLowerCase()))) {
        throw new Error('同一程序不能同时存在于代理放行白名单与强制禁直连名单中')
      }
      for (const file of allow.allowedExecutables) {
        if (!(await stat(file)).isFile()) throw new Error('无效的程序路径')
      }
      if (allow.allowedAdapters.length) {
        const adapters = await this.getNetworkAdapters()
        for (const name of allow.allowedAdapters) {
          if (!adapters.some(a => a.name === name && a.isVirtual)) throw new Error('仅允许选择虚拟网卡')
        }
      }
      await this.baseline()
      if (this.closing) throw new Error('应用正在退出')
      const seconds = FIREWALL_CONFIRMATION_SECONDS
      const previous = this.store.settings()
      const config: FirewallShieldConfig = {
        ...previous.firewallConfig, ...allow, enabled: true, pendingConfirmation: true, countdownSeconds: seconds,
      }
      // A crash between the Windows change and the first tick must also be recoverable.
      this.store.persist({ ...previous, firewallConfig: { ...config, enabled: false } })
      let reverted = false
      try {
        const response = await runPS('firewall','enable', allow)
        if (response && typeof response === 'object' && 'reverted' in response) {
          const error = validate<{message: string}>(Joi.object({ reverted: Joi.valid(true), message: Joi.string() }), response)
          reverted = true
          this.persistFirewall(previous.firewallConfig, previous)
          throw new Error(error.message)
        }
        const state = validate<{enabled: boolean}>(firewallState, response)
        if (!state.enabled) throw new Error('防火墙策略未生效')
        this.pending = config
        this.deadline = Date.now() + seconds * 1000
        this.timer = setInterval(() => this.tick(), 1000)
        this.persistFirewall(config)
        this.log('enableFirewallShield', '护盾已开启，等待确认', 'warning')
        return config
      } catch (error) {
        if (reverted) throw error
        this.pending = config
        await this.revert('护盾启用失败，已回滚')
        throw error
      }
    })
  }

  private tick() {
    if (!this.pending || this.rollback) return
    const seconds = Math.ceil((this.deadline - Date.now()) / 1000)
    if (seconds <= 0) {
      void this.revert('15 秒内未确认，已自动关闭护盾').catch(error => console.error('护盾回滚失败', error))
      return
    }
    this.pending = { ...this.pending, countdownSeconds: seconds }
    this.notify('firewallChanged', this.pending)
  }

  async confirmFirewallShield() {
    this.idle()
    if (!this.pending || Date.now() >= this.deadline) throw new Error('护盾确认已过期')
    const confirmed = this.persistFirewall({ ...this.pending, pendingConfirmation: false, countdownSeconds: 0 })
    clearInterval(this.timer)
    this.pending = undefined
    this.log('confirmFirewallShield','已确认网络正常')
    return confirmed
  }

  private revert(reason?: string) {
    if (this.rollback) return this.rollback
    this.rollback = (async () => {
      const state = validate<{enabled: boolean}>(firewallState, await runPS('firewall','disable'))
      if (state.enabled) throw new Error('护盾仍处于活动状态')
      clearInterval(this.timer)
      this.pending = undefined
      const config = this.store.settings().firewallConfig
      const result = this.persistFirewall({ ...config, enabled: false, pendingConfirmation: false, countdownSeconds: 0 })
      this.log('disableFirewallShield', reason ?? '护盾已关闭', reason ? 'warning' : 'success')
      return result
    })().catch(error => {
      this.log('disableFirewallShield', '自动回滚失败，请使用紧急恢复脚本', 'error')
      throw error
    }).finally(() => { this.rollback = undefined })
    return this.rollback
  }

  async disableFirewallShield() {
    if (this.rollback) return this.rollback
    this.idle()
    if (this.recoveryNeedsAdmin || (!this.pending && !await checkIsAdmin())) throw new Error('此操作需要管理员权限')
    this.idle()
    return this.revert()
  }

  async enableForceProxy(executables: string[]) {
    const list = validate<string[]>(forceProxySchema, executables)
    return this.exclusive('enableForceProxy', async () => {
      const current = this.store.settings()
      const allowedSet = new Set(current.firewallConfig.allowedExecutables.map(p => p.toLowerCase()))
      if (list.some(p => allowedSet.has(p.toLowerCase()))) {
        throw new Error('同一程序不能同时存在于代理放行白名单与强制禁直连名单中')
      }
      for (const file of list) {
        if (!(await stat(file)).isFile()) throw new Error('无效的程序路径')
      }
      await this.baseline()
      if (this.closing) throw new Error('应用正在退出')
      const state = validate<{ enabled: boolean, forceProxyEnabled?: boolean }>(
        firewallState,
        await runPS('firewall', 'enableForceProxy', { executables: list }),
      )
      if (!state.forceProxyEnabled) throw new Error('强制禁直连规则未生效')
      const updated = this.persistFirewall({
        ...this.store.settings().firewallConfig,
        forceProxyEnabled: true,
        blockedExecutables: list,
      })
      this.log('enableForceProxy', `已禁止 ${list.length} 个应用直连外网（仅允许走本地代理）`)
      return updated
    })
  }

  async disableForceProxy() {
    return this.exclusive('disableForceProxy', async () => {
      const state = validate<{ enabled: boolean, forceProxyEnabled?: boolean }>(
        firewallState,
        await runPS('firewall', 'disableForceProxy'),
      )
      if (state.forceProxyEnabled) throw new Error('强制禁直连规则仍处于活动状态')
      const updated = this.persistFirewall({
        ...this.store.settings().firewallConfig,
        forceProxyEnabled: false,
      })
      this.log('disableForceProxy', '已关闭强制禁直连名单')
      return updated
    })
  }

  private copyRecovery(directory: string) {
    const copy = (name: string) => {
      const path = join(directory, name)
      atomicWrite(path, readFileSync(resourcePath('resources', name)))
      return path
    }
    return { ps1Path: copy('emergency-recover.ps1'), batPath: copy('emergency-recover.bat') }
  }

  async exportRecoveryScripts(destination: 'desktop' | 'dialog') {
    validate(Joi.string().valid('desktop','dialog'), destination)
    if (destination === 'desktop') return this.copyRecovery(app.getPath('desktop'))
    const result = await dialog.showOpenDialog({ properties: ['openDirectory','createDirectory'] })
    return result.canceled ? null : this.copyRecovery(result.filePaths[0]!)
  }

  async openRecoveryFolder() {
    const error = await shell.openPath(this.store.directory)
    if (error) throw new Error(error)
  }
}
