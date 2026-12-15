// Run with Node after npm run build. This file doubles as the temporary Electron
// entry point, so the shipped application needs no test IPC or debug switches.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const { spawn, execFileSync, ChildProcess } = require('node:child_process')
const { setTimeout: delay } = require('node:timers/promises')
const devURL = 'http://127.0.0.1:5173/'
// The restricted Windows CI account cannot launch a second Chromium sandbox.
// Normal developer runs and the application itself retain the default sandbox.
const nestedSandbox = process.env.CODEX_CI === '1' && process.env.CODEX_SANDBOX_NETWORK_DISABLED === '1'

async function launch(exe, appDir, temp, mode) {
  const profile = path.join(temp, mode)
  fs.mkdirSync(profile)
  const env = { ...process.env, APPDATA: profile, LOCALAPPDATA: profile, TEMP: profile, TMP: profile,
    WOCOW_SMOKE_MODE: mode, VITE_DEV_SERVER_URL: mode === 'file' ? '' : devURL }
  delete env.ELECTRON_RUN_AS_NODE
  delete env.NODE_OPTIONS
  const args = ['--user-data-dir=' + profile, '--disable-background-networking']
  if (nestedSandbox) args.push('--no-sandbox', '--disable-gpu')
  if (mode !== 'packaged') args.push(appDir)
  // Deliberately launch outside the project to catch process.cwd() dependencies.
  const child = spawn(exe, args, { env, cwd: temp, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
  let output = ''
  for (const stream of [child.stdout, child.stderr]) {
    stream.setEncoding('utf8').on('data', chunk => { output += chunk })
  }
  const timeout = setTimeout(() => child.kill(), 150_000)
  try {
    const code = await new Promise((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    })
    assert.equal(code, 0, mode + ' Electron exit ' + code + '\n' + output)
    assert.match(output, /WOCOW_SMOKE_PASS/)
    assert.doesNotMatch(output, /WOCOW_SMOKE_ERROR|uncaught exception|UnhandledPromiseRejection|Error occurred in handler/i)
    for (const file of ['settings.json', 'presets.json', 'audit-log.json', 'emergency-recover.bat']) {
      assert.ok(fs.existsSync(path.join(profile, file)), file)
    }
    console.log(output.trim())
  } finally {
    clearTimeout(timeout)
  }
}

async function run() {
  const root = path.resolve(__dirname, '..')
  const runtime = path.join(root, 'node_modules/electron/dist')
  const exe = path.join(runtime, 'electron.exe')
  assert.ok(fs.existsSync(exe), 'Install Electron first')
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'wocow-smoke-'))
  const stage = path.join(temp, '应用 #100%')
  const packaged = path.join(temp, 'Windows 打包 #100%')
  const copy = (from, to, name) => fs.cpSync(path.join(from, name), path.join(to, name), { recursive: true })
  try {
    fs.mkdirSync(stage)
    const manifest = require('../package.json')
    assert.equal(manifest.main, 'dist-electron/main.cjs')
    fs.writeFileSync(path.join(stage, 'package.json'), JSON.stringify({ ...manifest, main: 'smoke.cjs' }))
    fs.copyFileSync(__filename, path.join(stage, 'smoke.cjs'))
    for (const name of ['dist', 'dist-electron']) copy(root, stage, name)
    for (const [name, pkg] of Object.entries(require('../package-lock.json').packages)) {
      if (name && !pkg.dev) copy(root, stage, name)
    }

    // Use the installed runtime and electron-builder's ASAR/extraResources layout.
    // A separate executable gives a real app.isPackaged=true without elevation.
    fs.cpSync(runtime, packaged, { recursive: true })
    if (nestedSandbox) {
      console.log('Restricted CI: using a temporary Electron copy with --no-sandbox --disable-gpu')
      // Electron checks ICU data readability even under --no-sandbox. This is
      // only the disposable copy of the public data file, never the installation.
      execFileSync(path.join(process.env.SystemRoot, 'System32/icacls.exe'),
        [path.join(packaged, 'icudtl.dat'), '/grant', '*S-1-1-0:R'], { windowsHide: true })
    }
    const localExe = nestedSandbox ? path.join(packaged, 'electron.exe') : exe
    for (const name of ['scripts/ps', 'resources']) copy(root, stage, name)
    await launch(localExe, stage, temp, 'file')
    const server = await (await import('vite')).createServer({ root, server: { strictPort: true } })
    try {
      await server.listen()
      await launch(localExe, stage, temp, 'dev')
    } finally { await server.close() }
    const packagedExe = path.join(packaged, 'WocowSmoke.exe')
    fs.renameSync(path.join(packaged, 'electron.exe'), packagedExe)
    const resources = path.join(packaged, 'resources')
    for (const name of ['scripts', 'resources']) fs.renameSync(path.join(stage, name), path.join(resources, name))
    await require('@electron/asar').createPackage(stage, path.join(resources, 'app.asar'))
    await launch(packagedExe, stage, temp, 'packaged')
  } finally {
    fs.rmSync(temp, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 })
  }
}

// Executed in the page's main world. Return counts only, never host identifiers.
async function probe() {
  if (typeof window.require !== 'undefined' || typeof window.process !== 'undefined') throw Error('Node exposed')
  location.hash = 'smoke'
  const api = window.wocow
  const methods = Object.keys(api).filter(key => typeof api[key] === 'function').sort()
  const admin = await api.isAdmin()
  const settings = await api.getSettings()
  const presets = await api.getPresets()
  const adapters = await api.getNetworkAdapters()
  const report = await api.runOfflineAudit()
  const firewall = await api.getFirewallStatus()
  const snapshot = await api.getSnapshot()
  const logs = await api.getAuditLog()
  return {
    methods, admin: typeof admin === 'boolean' && admin === report.isAdmin,
    theme: settings.theme, presets: presets.filter(p => p.builtIn).length,
    adapters: Array.isArray(adapters) && adapters.every(a => typeof a.name === 'string'),
    audit: report.items.length >= 18 && report.score >= 0 && report.score <= 100,
    firewall: typeof firewall.enabled === 'boolean' && !firewall.pendingConfirmation,
    fresh: snapshot === null && Array.isArray(logs) && !logs.length,
  }
}

function electronMain() {
  const { app } = require('electron')
  const mode = process.env.WOCOW_SMOKE_MODE
  const profile = app.commandLine.getSwitchValue('user-data-dir')
  const logError = console.error
  console.error = (...args) => logError('WOCOW_SMOKE_ERROR', ...args)
  const fail = error => {
    console.error(error)
    app.exit(1)
  }
  process.on('uncaughtException', fail)
  process.on('unhandledRejection', fail)
  assert.ok(profile && profile === process.env.APPDATA && path.basename(profile) === mode)
  for (const key of ['appData', 'userData', 'sessionData', 'crashDumps', 'logs']) app.setPath(key, profile)
  assert.equal(app.isPackaged, mode === 'packaged')
  assert.match(process.versions.electron, /^43\./)
  app.on('browser-window-created', (_, window) => window.hide())

  // Keep the actual execFile/PowerShell path. Refuse every non-read-only launch,
  // including elevation, curl, and any automatic rollback on startup/shutdown.
  const original = ChildProcess.prototype.spawn
  const calls = new Set()
  ChildProcess.prototype.spawn = function (options) {
    const args = options.args
    const script = args[args.indexOf('-File') + 1]
    const action = args.includes('-Action') ? args[args.indexOf('-Action') + 1] : ''
    const call = path.basename(script) + '/' + action
    if (path.basename(options.file).toLowerCase() !== 'powershell.exe' ||
        !['session.ps1/isAdmin', 'audit-offline.ps1/', 'firewall-shield.ps1/status'].includes(call)) {
      return fail('Unexpected child process')
    }
    calls.add(call)
    return original.call(this, options)
  }
  app.on('web-contents-created', (_, contents) => {
    contents.on('console-message', details => {
      if (details.level === 'error') fail(details.message)
    })
    contents.on('preload-error', (_event, _file, error) => fail(error))
    contents.on('did-fail-load', (_event, code, message) => fail(code + ' ' + message))
    contents.on('render-process-gone', (_event, details) => fail(details.reason))
    contents.debugger.attach()
    contents.debugger.on('message', (_event, method, params) => {
      if (method === 'Runtime.exceptionThrown') fail(params.exceptionDetails)
    })
    void contents.debugger.sendCommand('Runtime.enable').catch(fail)
    contents.once('did-finish-load', async () => {
      if (mode === 'dev') assert.equal(contents.getURL(), devURL)
      else assert.match(contents.getURL(), /^file:.*%23.*%25.*\/dist\/index\.html$/i)
      const result = await contents.executeJavaScript('(' + probe.toString() + ')()')
      const expected = [
        'isAdmin', 'restartAsAdmin', 'getSettings', 'saveSettings', 'getPresets', 'createPreset',
        'updatePreset', 'duplicatePreset', 'deletePreset', 'importPresets', 'exportPresets', 'applyPreset',
        'getNetworkAdapters', 'runOfflineAudit', 'fixAuditItem', 'checkExitIp', 'alignToExitIp',
        'getRunningProcesses', 'pickExecutable', 'scanPresetExecutables', 'getFirewallStatus', 'enableFirewallShield',
        'confirmFirewallShield', 'disableFirewallShield', 'enableForceProxy', 'disableForceProxy',
        'exportRecoveryScripts', 'openRecoveryFolder',
        'getSnapshot', 'captureSnapshot', 'restoreSnapshot', 'getAuditLog', 'onSettingsChanged',
        'onFirewallChanged', 'onAuditLogAdded', 'onSnapshotChanged',
      ]
      assert.deepEqual(result, { methods: expected.sort(), admin: true, theme: 'dark', presets: 9,
        adapters: true, audit: true, firewall: true, fresh: true })
      assert.equal(calls.size, 3)
      const ready = 'document.querySelectorAll(".preset").length === 9 && ' +
        'Number.isFinite(Number(document.querySelector(".score strong")?.textContent))'
      for (let i = 0; i < 100 && !await contents.executeJavaScript(ready); i++) {
        await delay(100)
      }
      assert.ok(await contents.executeJavaScript(ready), 'Dashboard did not complete startup audit')
      assert.equal(await contents.executeJavaScript('!!document.querySelector(".notices .bad")'), false)
      console.log('WOCOW_SMOKE_PASS', process.versions.electron, mode, 'packaged=' + app.isPackaged,
        expected.length + ' methods, 8 IPC calls, zero page/console errors')
      app.quit()
    })
  })
  require('./dist-electron/main.cjs')
}

if (process.versions.electron) electronMain()
else run().catch(error => { console.error(error); process.exitCode = 1 })
