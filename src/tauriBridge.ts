import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import type { WocowApi, WocowEvents } from './shared/types'

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args)
  } catch (err) {
    if (err instanceof Error) throw err
    throw new Error(typeof err === 'string' ? err : String(err))
  }
}

function subscribeEvent<K extends keyof WocowEvents>(name: K) {
  return (listener: (payload: WocowEvents[K]) => void) => {
    let active = true
    let unlisten: UnlistenFn | null = null

    void listen<WocowEvents[K]>(`wocow:${name}`, evt => {
      if (active) listener(evt.payload)
    }).then(fn => {
      if (active) {
        unlisten = fn
      } else {
        fn()
      }
    })

    return () => {
      active = false
      if (unlisten) {
        unlisten()
        unlisten = null
      }
    }
  }
}

export function createTauriApi(): WocowApi {
  return {
    isAdmin: () => call('cmd_is_admin'),
    restartAsAdmin: () => call('cmd_restart_as_admin'),
    getSettings: () => call('cmd_get_settings'),
    saveSettings: patch => call('cmd_save_settings', { patch }),

    getPresets: () => call('cmd_get_presets'),
    createPreset: input => call('cmd_create_preset', { input }),
    updatePreset: (id, input) => call('cmd_update_preset', { id, input }),
    duplicatePreset: id => call('cmd_duplicate_preset', { id }),
    deletePreset: id => call('cmd_delete_preset', { id }),
    importPresets: () => call('cmd_import_presets'),
    exportPresets: ids => call('cmd_export_presets', { ids: ids ?? null }),
    applyPreset: id => call('cmd_apply_preset', { id }),

    getNetworkAdapters: () => call('cmd_get_network_adapters'),
    runOfflineAudit: () => call('cmd_run_offline_audit'),
    fixAuditItem: fixActionId => call('cmd_fix_audit_item', { fixActionId }),
    checkExitIp: options => call('cmd_check_exit_ip', { options: options ?? null }),
    alignToExitIp: checkTimestamp => call('cmd_align_to_exit_ip', { checkTimestamp }),

    getRunningProcesses: () => call('cmd_get_running_processes'),
    pickExecutable: () => call('cmd_pick_executable'),
    scanPresetExecutables: (purpose, names) =>
      call('cmd_scan_preset_executables', { purpose, names: names ?? null }),
    getFirewallStatus: () => call('cmd_get_firewall_status'),
    enableFirewallShield: allowlist => call('cmd_enable_firewall_shield', { allowlist }),
    confirmFirewallShield: () => call('cmd_confirm_firewall_shield'),
    disableFirewallShield: () => call('cmd_disable_firewall_shield'),
    enableForceProxy: executables => call('cmd_enable_force_proxy', { executables }),
    disableForceProxy: () => call('cmd_disable_force_proxy'),
    exportRecoveryScripts: destination => call('cmd_export_recovery_scripts', { destination }),
    openRecoveryFolder: () => call('cmd_open_recovery_folder'),

    getSnapshot: () => call('cmd_get_snapshot'),
    captureSnapshot: overwrite => call('cmd_capture_snapshot', { overwrite: overwrite ?? false }),
    restoreSnapshot: () => call('cmd_restore_snapshot'),
    getAuditLog: query => call('cmd_get_audit_log', { query: query ?? null }),

    onSettingsChanged: subscribeEvent('settingsChanged'),
    onFirewallChanged: subscribeEvent('firewallChanged'),
    onAuditLogAdded: subscribeEvent('auditLogAdded'),
    onSnapshotChanged: subscribeEvent('snapshotChanged'),
  }
}

export function installTauriBridge(): void {
  if (!('wocow' in window) || !window.wocow) {
    Object.defineProperty(window, 'wocow', {
      value: createTauriApi(),
      configurable: false,
      writable: false,
    })
  }
}

export function notifyWindowReady(): void {
  void invoke('cmd_show_ready')
}

// Install immediately when imported so window.wocow is ready before React mounts.
installTauriBridge()
