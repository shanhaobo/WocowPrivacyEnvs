import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { app, dialog, safeStorage } from 'electron'
import Joi from 'joi'
import { BUILT_IN_PRESETS } from '../../src/shared/presets'
import {
  createDefaultSettings, type AuditLogEntry, type AppSettings, type CustomPresetInput,
  type HostSnapshot, type RegionPreset, type SettingsPatch, type WocowEvents,
} from '../../src/shared/types'
import {
  customSchema, importList, logSchema, patchSchema, presetId, presetList, proxyUrl,
  settingsSchema, validate, validatedSnapshot,
} from './validation'

export type Notify = <K extends keyof WocowEvents>(name: K, value: WocowEvents[K]) => void

function read(path: string, fallback: unknown, limit = 8_388_608): unknown {
  if (!existsSync(path)) return fallback
  if (statSync(path).size > limit) throw new Error('JSON 文件过大')
  try { return JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, '')) }
  catch { throw new Error('无法解析 JSON 文件') }
}

export function atomicWrite(path: string, contents: string | Buffer) {
  const tmp = path + '.' + randomUUID() + '.tmp'
  try {
    writeFileSync(tmp, contents, { flag: 'wx', mode: 0o600, flush: true })
    renameSync(tmp, path)
  } finally { rmSync(tmp, { force: true }) }
}
const write = (path: string, data: unknown) => atomicWrite(path, JSON.stringify(data, null, 2))
const jsonFilter = [{ name: 'JSON', extensions: ['json'] }]

export class Store {
  readonly directory = app.getPath('userData')
  private readonly settingsFile = join(this.directory, 'settings.json')
  private readonly presetsFile = join(this.directory, 'presets.json')
  private readonly snapshotFile = join(this.directory, 'snapshot.json')
  private readonly logFile = join(this.directory, 'audit-log.json')

  constructor(private readonly notify: Notify) {
    mkdirSync(this.directory, { recursive: true })
    if (!existsSync(this.settingsFile)) write(this.settingsFile, createDefaultSettings())
    if (!existsSync(this.presetsFile)) write(this.presetsFile, BUILT_IN_PRESETS)
    if (!existsSync(this.logFile)) write(this.logFile, [])
  }

  settings(): AppSettings {
    const data = read(this.settingsFile, createDefaultSettings()) as AppSettings
    if (data?.firewallConfig && typeof data.firewallConfig === 'object') {
      if (data.firewallConfig.forceProxyEnabled === undefined) data.firewallConfig.forceProxyEnabled = false
      if (data.firewallConfig.blockedExecutables === undefined) data.firewallConfig.blockedExecutables = []
    }
    if (typeof data?.customProxyUrl === 'string' && data.customProxyUrl.startsWith('dpapi:')) {
      data.customProxyUrl = safeStorage.decryptString(Buffer.from(data.customProxyUrl.slice(6), 'base64'))
    }
    return validate(settingsSchema, data)
  }

  persist(data: AppSettings) {
    validate(settingsSchema, data)
    const saved = { ...data }
    if (saved.customProxyUrl) {
      const url = proxyUrl(saved.customProxyUrl)
      if (url.username || url.password) {
        saved.customProxyUrl = 'dpapi:' + safeStorage.encryptString(saved.customProxyUrl).toString('base64')
      }
    }
    write(this.settingsFile, saved)
    this.notify('settingsChanged', data)
    return data
  }

  patch(input: SettingsPatch) {
    const patch = validate<SettingsPatch>(patchSchema, input)
    const current = this.settings()
    const fw = patch.firewallConfig
    if (fw) {
      const touchesShield = fw.allowLan !== undefined || fw.allowedAdapters !== undefined || fw.allowedExecutables !== undefined
      if (touchesShield && (current.firewallConfig.enabled || current.firewallConfig.pendingConfirmation)) {
        throw new Error('请先关闭出站护盾再修改代理白名单')
      }
      if (fw.blockedExecutables !== undefined && current.firewallConfig.forceProxyEnabled) {
        throw new Error('请先关闭强制禁直连再修改应用名单')
      }
      const nextAllowed = fw.allowedExecutables ?? current.firewallConfig.allowedExecutables
      const nextBlocked = fw.blockedExecutables ?? current.firewallConfig.blockedExecutables
      const allowedSet = new Set(nextAllowed.map(p => p.toLowerCase()))
      if (nextBlocked.some(p => allowedSet.has(p.toLowerCase()))) {
        throw new Error('同一程序不能同时存在于代理放行白名单与强制禁直连名单中')
      }
    }
    return this.persist({ ...current, ...patch, firewallConfig: { ...current.firewallConfig, ...fw } })
  }

  presets(): RegionPreset[] {
    const stored = validate<RegionPreset[]>(presetList, read(this.presetsFile, BUILT_IN_PRESETS))
    const custom = stored.filter(p => !p.builtIn && !BUILT_IN_PRESETS.some(b => b.id === p.id))
    return [...BUILT_IN_PRESETS, ...custom]
  }

  preset(id: string, editable = false) {
    validate(presetId, id)
    const value = this.presets().find(p => p.id === id)
    if (!value || editable && value.builtIn) throw new Error('预设不存在或为只读')
    return value
  }

  private savePresets(items: RegionPreset[]) {
    validate(presetList, items)
    write(this.presetsFile, items)
  }

  create(input: CustomPresetInput) {
    const preset = { ...validate<CustomPresetInput>(customSchema, input), id: randomUUID(), builtIn: false }
    this.savePresets([...this.presets(), preset])
    return preset
  }

  update(id: string, input: CustomPresetInput) {
    this.preset(id, true)
    const preset = { ...validate<CustomPresetInput>(customSchema, input), id, builtIn: false }
    this.savePresets(this.presets().map(p => p.id === id ? preset : p))
    return preset
  }

  duplicate(id: string) {
    const { id: _, builtIn, ...fields } = this.preset(id)
    return this.create({ ...fields, name: fields.name.slice(0, 76) + ' 副本' })
  }

  delete(id: string) {
    this.preset(id, true)
    this.savePresets(this.presets().filter(p => p.id !== id))
    const settings = this.settings()
    if (settings.activePresetId === id) this.persist({ ...settings, activePresetId: undefined })
  }

  async import() {
    const result = await dialog.showOpenDialog({ properties: ['openFile'], filters: jsonFilter })
    if (result.canceled) return null
    const raw = read(result.filePaths[0]!, null, 2_097_152)
    const items = validate<CustomPresetInput[]>(importList, raw).map(item => ({ ...item, builtIn: false, id: randomUUID() }))
    this.savePresets([...this.presets(), ...items])
    return items
  }

  async export(ids?: string[]) {
    const presets = ids === undefined ? this.presets()
      : validate<string[]>(Joi.array().items(presetId).min(1).max(500).unique(), ids).map(id => this.preset(id))
    const result = await dialog.showSaveDialog({ defaultPath: 'wocow-presets.json', filters: jsonFilter })
    if (result.canceled || !result.filePath) return null
    const path = result.filePath
    if (!/\.json$/i.test(path) || [this.settingsFile, this.logFile, this.snapshotFile, this.presetsFile]
      .some(file => file.toLowerCase() === path.toLowerCase())) throw new Error('请选择其他 JSON 文件')
    write(path, presets)
    return path
  }

  snapshot(): HostSnapshot | null {
    if (!existsSync(this.snapshotFile)) return null
    return validatedSnapshot(read(this.snapshotFile, null))
  }

  saveSnapshot(value: unknown, overwrite: boolean) {
    if (!overwrite && existsSync(this.snapshotFile)) throw new Error('已存在原始快照')
    const snapshot = validatedSnapshot(value)
    write(this.snapshotFile, snapshot)
    this.notify('snapshotChanged', snapshot)
    return snapshot
  }

  logs(query = '') {
    validate(Joi.string().allow('').max(256), query)
    const logs = validate<AuditLogEntry[]>(logSchema, read(this.logFile, []))
    return query ? logs.filter(row => JSON.stringify(row).toLowerCase().includes(query.toLowerCase())) : logs
  }

  log(action: string, summary: string, status: AuditLogEntry['status'] = 'success', details?: string) {
    const row = { action, summary, status, details: details?.slice(0, 2000) || undefined,
      id: randomUUID(), timestamp: new Date().toISOString() }
    const next = [row, ...this.logs()].slice(0, 500)
    validate(logSchema, next)
    write(this.logFile, next)
    this.notify('auditLogAdded', row)
  }
}
