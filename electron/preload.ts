import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron'
import type { WocowApi, WocowCommands, WocowEvents } from '../src/shared/types'

function command<K extends keyof WocowCommands>(name: K) {
  return (...args: Parameters<WocowCommands[K]>): Promise<Awaited<ReturnType<WocowCommands[K]>>> =>
    ipcRenderer.invoke(`wocow:${name}`, ...args)
}

function subscribe<K extends keyof WocowEvents>(name: K) {
  return (listener: (payload: WocowEvents[K]) => void) => {
    const channel = `wocow:${name}`
    const handler = (_event: IpcRendererEvent, payload: WocowEvents[K]) => listener(payload)
    ipcRenderer.on(channel, handler)
    return () => {
      ipcRenderer.removeListener(channel, handler)
    }
  }
}

// Only expose these bound functions. Renderer input never selects an IPC channel.
const api: WocowApi = {
  isAdmin: command('isAdmin'),
  restartAsAdmin: command('restartAsAdmin'),
  getSettings: command('getSettings'),
  saveSettings: command('saveSettings'),
  getPresets: command('getPresets'),
  createPreset: command('createPreset'),
  updatePreset: command('updatePreset'),
  duplicatePreset: command('duplicatePreset'),
  deletePreset: command('deletePreset'),
  importPresets: command('importPresets'),
  exportPresets: command('exportPresets'),
  applyPreset: command('applyPreset'),
  getNetworkAdapters: command('getNetworkAdapters'),
  runOfflineAudit: command('runOfflineAudit'),
  fixAuditItem: command('fixAuditItem'),
  checkExitIp: command('checkExitIp'),
  alignToExitIp: command('alignToExitIp'),
  getRunningProcesses: command('getRunningProcesses'),
  pickExecutable: command('pickExecutable'),
  scanPresetExecutables: command('scanPresetExecutables'),
  getFirewallStatus: command('getFirewallStatus'),
  enableFirewallShield: command('enableFirewallShield'),
  confirmFirewallShield: command('confirmFirewallShield'),
  disableFirewallShield: command('disableFirewallShield'),
  enableForceProxy: command('enableForceProxy'),
  disableForceProxy: command('disableForceProxy'),
  exportRecoveryScripts: command('exportRecoveryScripts'),
  openRecoveryFolder: command('openRecoveryFolder'),
  getSnapshot: command('getSnapshot'),
  captureSnapshot: command('captureSnapshot'),
  restoreSnapshot: command('restoreSnapshot'),
  getAuditLog: command('getAuditLog'),
  onSettingsChanged: subscribe('settingsChanged'),
  onFirewallChanged: subscribe('firewallChanged'),
  onAuditLogAdded: subscribe('auditLogAdded'),
  onSnapshotChanged: subscribe('snapshotChanged'),
}

contextBridge.exposeInMainWorld('wocow', api)
