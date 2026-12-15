// Run the actual window and tray handlers against in-memory Electron and engine doubles.
const test = require('node:test')
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const { compileFunction } = require('node:vm')
const { inflateSync, crc32 } = require('node:zlib')
const ts = require('typescript')

function load(file, stubs = {}) {
  const source = readFileSync(join(__dirname, '..', file), 'utf8')
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  })
  const exports = {}
  const run = compileFunction(outputText, ['require', 'exports', '__dirname'], { filename: file })
  run(name => stubs[name] ?? require(name), exports, __dirname)
  return exports
}

const settle = () => new Promise(resolve => setImmediate(resolve))

test('tray PNG, menu refresh, hide/restore and shutdown ordering', async () => {
  const app = new EventEmitter()
  const commands = new Map()
  const events = []
  const messages = []
  let tray, window, engine, png
  const shutdown = Promise.withResolvers()
  app.isPackaged = true
  app.whenReady = async () => {}
  app.requestSingleInstanceLock = () => true
  app.quit = () => {
    let prevented = false
    app.emit('before-quit', { preventDefault() { prevented = true } })
    if (!prevented) events.push('quit')
  }
  const electron = {
    app,
    ipcMain: { handle: (name, handler) => commands.set(name, handler) },
    Menu: { buildFromTemplate: items => items },
    nativeImage: {
      createFromDataURL(uri) {
        png = Buffer.from(uri.split(',')[1], 'base64')
        return { isEmpty: () => false, resize: () => ({
          isEmpty: () => false, addRepresentation() {}, getScaleFactors: () => [1, 2],
        }), toPNG: () => png }
      },
    },
    Tray: class extends EventEmitter {
      constructor() { super(); tray = this }
      setToolTip() {}
      isDestroyed() { return false }
      setContextMenu(items) { this.items = items }
      destroy() { events.push('destroy') }
    },
    BrowserWindow: class extends EventEmitter {
      constructor() {
        super()
        window = this
        this.webContents = Object.assign(new EventEmitter(), {
          setWindowOpenHandler() {}, send(channel) { messages.push(channel) }, getURL: () => this.url,
        })
      }
      async loadURL(url) { this.url = url; this.webContents.mainFrame = { url } }
      isDestroyed() { return false }
      isMinimized() { return true }
      restore() { events.push('restore') }
      hide() { events.push('hide') }
      show() { events.push('show') }
      focus() { events.push('focus') }
    },
  }
  const shared = load('src/shared/types.ts')
  const settings = shared.createDefaultSettings()
  const presets = [{ name: '东京', id: 'jp' }]
  class PrivacyEngine {
    constructor(notify) { engine = this; this.notify = notify }
    async init() {}
    async getSettings() { return settings }
    async isAdmin() { return true }
    async getSnapshot() { return {} }
    async getPresets() { return presets }
    async createPreset(data) { presets.push(data) }
    async saveSettings(patch) {
      Object.assign(settings, patch)
      this.notify('settingsChanged', settings)
    }
    async applyPreset(id) { await this.saveSettings({ activePresetId: id }); return { success: true } }
    async restoreSnapshot() { await this.saveSettings({ activePresetId: undefined }); return { success: true } }
    shutdown() { events.push('shutdown'); return shutdown.promise }
  }
  load('electron/main.ts', {
    electron, './services/privacyEngine': { PrivacyEngine }, '../src/shared/types': shared,
    './tray': load('electron/tray.ts', { electron }),
  })
  await settle()
  assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a')
  assert.equal(png.readUInt32BE(16), 32)
  assert.equal(png.readUInt32BE(20), 32)
  for (let offset = 8; offset < png.length;) {
    const end = offset + png.readUInt32BE(offset) + 8
    assert.equal(crc32(png.subarray(offset + 4, end)), png.readUInt32BE(end))
    if (png.toString('ascii', offset + 4, offset + 8) === 'IDAT') {
      assert.equal(inflateSync(png.subarray(offset + 8, end)).length, 32 * (32 * 4 + 1))
    }
    offset = end + 4
  }
  const item = name => tray.items.find(i => i.label === name)
  assert.equal(item('当前状态: 原始环境').enabled, false)
  const sender = window.webContents
  const frame = sender.mainFrame
  const admin = (senderFrame = frame) => commands.get('wocow:isAdmin')({ sender, senderFrame })
  const originalURL = window.url
  const encoded = originalURL.replace('index.html', '%69ndex.html')
    .replace(/^file:\/\/\/[A-Za-z]:/, prefix => prefix.replace(/[A-Za-z]:$/, d =>
      d === d.toUpperCase() ? d.toLowerCase() : d.toUpperCase()))
  frame.url = encoded + '#audit'
  assert.equal(await admin(), true)
  window.url = frame.url
  engine.notify('settingsChanged', settings)
  assert.deepEqual(messages, ['wocow:settingsChanged'])
  window.url = originalURL + '?invalid'
  engine.notify('settingsChanged', settings)
  assert.equal(messages.length, 1)
  window.url = originalURL
  await assert.rejects(admin({ url: window.url }), /无效的调用/)
  await assert.rejects(admin(null), /无效的调用/)
  for (const invalid of ['bad URL', 'http://127.0.0.1:5173/', window.url + '?test', window.url + '.bak',
    window.url.replace('index.html', '%FF'), window.url.replace('index.html', '%2Findex.html')]) {
    frame.url = invalid
    await assert.rejects(admin(), /无效的调用/)
  }
  frame.url = window.url
  await commands.get('wocow:createPreset')({ sender, senderFrame: sender.mainFrame }, { name: '自定义', id: 'custom' })
  await settle()
  item('快速切换地区').submenu[1].click()
  await settle()
  assert.equal(item('当前预设: 自定义').enabled, false)
  assert.equal(item('快速切换地区').submenu[1].checked, true)
  item('无线防护模式').submenu[1].click()
  await settle()
  assert.equal(settings.wirelessMode, 'strict')
  item('一键还原原始快照').click()
  await settle()
  assert.equal(settings.activePresetId, undefined)
  window.emit('close', { preventDefault() { events.push('cancel') } })
  assert.deepEqual(events.splice(0), ['cancel', 'hide'])
  for (const show of [
    () => app.emit('second-instance'), () => tray.emit('click'), () => tray.emit('double-click'),
    () => item('打开控制台').click(),
    () => engine.notify('firewallChanged', { enabled: true, pendingConfirmation: true, countdownSeconds: 15 }),
  ]) {
    show()
    assert.deepEqual(events.splice(0), ['restore', 'show', 'focus'])
  }
  item('退出 WocowPrivacyEnvs').click()
  app.quit()
  assert.deepEqual(events, ['shutdown'])
  shutdown.resolve()
  await settle()
  assert.deepEqual(events, ['shutdown', 'destroy', 'quit'])
})
