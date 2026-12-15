import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { app, BrowserWindow, ipcMain } from 'electron'
import { PrivacyEngine } from './services/privacyEngine'
import { AppTray } from './tray'
import { FIREWALL_CONFIRMATION_SECONDS, type WocowCommands } from '../src/shared/types'

const devURL = 'http://127.0.0.1:5173/'
const dev = !app.isPackaged && [devURL, devURL.slice(0, -1)].includes(process.env.VITE_DEV_SERVER_URL ?? '')
const indexFile = join(__dirname, '../dist/index.html')
const renderer = dev ? devURL : pathToFileURL(indexFile).href

// Chromium may serialize the drive letter or percent escapes differently from Node.
// Keep the rest of the path exact, including on case-sensitive Windows directories.
function normalizeDrive(path: string) {
  return path.replace(/^[a-z]:/i, drive => drive.toUpperCase())
}
function isRenderer(value: string) {
  try {
    const url = new URL(value)
    url.hash = ''
    if (dev) return url.href === devURL
    return url.protocol === 'file:' && !url.href.includes('?') &&
      normalizeDrive(fileURLToPath(url)) === normalizeDrive(indexFile)
  } catch {
    return false
  }
}
let mainWindow: BrowserWindow | undefined
let engine: PrivacyEngine | undefined
let tray: AppTray | undefined
let quitting = false

function showConsole() {
  if (!mainWindow || mainWindow.isDestroyed() || quitting) return
  if (mainWindow.isMinimized()) mainWindow.restore()
  mainWindow.show()
  mainWindow.focus()
}

const presetChanges = new Set<keyof WocowCommands>([
  'createPreset', 'updatePreset', 'duplicatePreset', 'deletePreset', 'importPresets',
])

// Only explicitly named, top-level IPC methods may be called from the trusted document.
const argumentCounts: Record<keyof WocowCommands, number> = {
  isAdmin: 0, restartAsAdmin: 0, getSettings: 0, saveSettings: 1,
  getPresets: 0, createPreset: 1, updatePreset: 2, duplicatePreset: 1, deletePreset: 1,
  importPresets: 0, exportPresets: 1, applyPreset: 1, getNetworkAdapters: 0,
  runOfflineAudit: 0, fixAuditItem: 1, checkExitIp: 1, alignToExitIp: 1, getRunningProcesses: 0,
  pickExecutable: 0, scanPresetExecutables: 2, getFirewallStatus: 0, enableFirewallShield: 1,
  confirmFirewallShield: 0, disableFirewallShield: 0, enableForceProxy: 1, disableForceProxy: 0,
  exportRecoveryScripts: 1, openRecoveryFolder: 0,
  getSnapshot: 0, captureSnapshot: 1, restoreSnapshot: 0, getAuditLog: 1,
}

function registerCommands(service: PrivacyEngine) {
  for (const command of Object.keys(argumentCounts) as (keyof WocowCommands)[]) {
    ipcMain.handle('wocow:' + command, async (event, ...args: unknown[]) => {
      if (!mainWindow || mainWindow.isDestroyed() || event.sender !== mainWindow.webContents ||
          !event.senderFrame || event.senderFrame !== event.sender.mainFrame || !isRenderer(event.senderFrame.url) ||
          args.length > argumentCounts[command]) throw new Error('无效的调用')
      const result = await Reflect.apply(service[command], service, args)
      if (presetChanges.has(command)) void tray?.updateMenu()
      return result
    })
  }
}

async function createWindow(): Promise<void> {
  const baseDir = (app.isPackaged && process.resourcesPath)
    ? process.resourcesPath
    : (typeof app.getAppPath === 'function' ? app.getAppPath() : join(__dirname, '..'))
  const iconFile = join(baseDir, 'resources', 'icon.ico')
  const window = new BrowserWindow({
    width: 1180,
    height: 800,
    minWidth: 860,
    minHeight: 600,
    backgroundColor: '#090e16',
    autoHideMenuBar: true,
    icon: existsSync(iconFile) ? iconFile : undefined,
    webPreferences: {
      preload: join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  })

  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  window.webContents.on('will-navigate', event => event.preventDefault())
  window.on('close', event => {
    if (!quitting && tray) {
      event.preventDefault()
      window.hide()
    }
  })

  mainWindow = window
  await window.loadURL(renderer)
}

if (!app.requestSingleInstanceLock()) app.quit()
else app.whenReady().then(async () => {
  app.on('second-instance', showConsole)
  engine = new PrivacyEngine((name, value) => {
    if (name === 'settingsChanged' || name === 'snapshotChanged') void tray?.updateMenu()
    if (name === 'firewallChanged' && 'pendingConfirmation' in value && value.pendingConfirmation &&
        value.enabled && value.countdownSeconds === FIREWALL_CONFIRMATION_SECONDS) showConsole()
    if (mainWindow && !mainWindow.isDestroyed() && isRenderer(mainWindow.webContents.getURL())) {
      mainWindow.webContents.send('wocow:' + name, value)
    }
  })
  await engine.init()
  registerCommands(engine)
  tray = new AppTray(engine, showConsole)
  await createWindow()
}).catch(error => {
  console.error('Unable to start WocowPrivacyEnvs', error)
  app.quit()
})

app.on('before-quit', event => {
  if (!engine) return
  event.preventDefault()
  if (quitting) return
  quitting = true
  void engine.shutdown().catch(error => console.error('Unable to roll back shield', error)).finally(() => {
    tray?.destroy()
    tray = undefined
    engine = undefined
    app.quit()
  })
})
app.on('window-all-closed', () => app.quit())
