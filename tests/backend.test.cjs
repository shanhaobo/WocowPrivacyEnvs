// Compile the main services to an isolated CommonJS tree. Electron is stubbed and
// the only real Windows invocation permitted in this suite is the opt-in audit.
const { test, after, beforeEach } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const ts = require('typescript')
fs.mkdirSync('.tsup', {recursive:true})
const dir = fs.mkdtempSync(path.resolve('.tsup','wocow-test-'))
fs.writeFileSync(path.join(dir,'package.json'),'{"type":"commonjs"}')
const manifest = require('../scripts/ps/registry.json')
const compile = name => {
  const dest = path.join(dir, name.replace(/\.ts$/, '.js'))
  fs.mkdirSync(path.dirname(dest), { recursive: true })
  const body = fs.readFileSync(name, 'utf8')
  fs.writeFileSync(dest, name.endsWith('.ts') ? ts.transpileModule(body, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true },
  }).outputText : body)
}
for (const base of ['electron/services','src/shared']) {
  for (const file of fs.readdirSync(base)) if (file.endsWith('.ts')) compile(path.join(base,file))
}
compile('scripts/ps/registry.json')
let userData
const electron = {
  app: { getPath: () => userData, getAppPath: () => path.resolve(__dirname, '..'), isPackaged: false },
  dialog: {},
  session: { defaultSession: {} },
}
require.cache[require.resolve('electron')] = { exports: electron, loaded: true }
const service = file => require(path.join(dir,'electron/services',file))
const runner = service('psRunner')
const realPS = runner.runPS
const { PrivacyEngine } = service('privacyEngine')
const { proxyUrl, validatedSnapshot } = service('validation')
const { alignment } = service('exitIpChecker')
const { BUILT_IN_PRESETS } = require(path.join(dir,'src/shared/presets'))
const snapshot = {
  capturedAt: '2026-01-01T01:01:01.0000000Z', timezoneId: 'China Standard Time', autoTimezone: false,
  geoId: 45, locale: 'zh-CN', preferredLanguages: ['zh-Hans-CN'], inputMethods: {'zh-Hans-CN':['0804:123']},
  systemLocale:'zh-CN', codePage:936, ntpServer: 'time.windows.com,0x9',
  services: { lfsvc: {startType:'Manual',delayedAutoStart:false,running:false} },
  registryValues: Object.values(manifest).map(([p,name]) => ({path:p.replace('{SID}','S-1-5-21-123'), name, exists:false})),
  adapters: [{name:'Ethernet',interfaceDescription:'LAN',status:'Up',macAddress:'',isVirtual:false,
    virtualReason:'',ipv6Enabled:true,ipv6GlobalAddresses:[],dnsServers:['1.1.1.1'],isWifi:false,isBluetooth:false,
    interfaceGuid:'{78B39324-B153-41F0-A57F-07EC39D14711}',enabled:true,dnsSource:'automatic',netbiosOptions:0,macOverride:null}],
  bluetoothDevices: [], firewallOutbound: {Domain:'NotConfigured',Private:'Allow',Public:'Block'},
}
const raw = {
  isAdmin:true, currentTimezone:snapshot.timezoneId, currentLocale:'zh-CN', currentGeoId:45,
  currentLanguages:['zh-Hans-CN'], systemLocale:'zh-CN', autoTimezone:false, ntpServer:'', wifiBssidCount:-1,
  services:snapshot.services, codePage:936, adapters:snapshot.adapters, firewallShieldActive:false, registry:{},
  wifiAutoConfig:{}, unavailable:[],
}
const allow = { allowLan:false, allowedExecutables:[], allowedAdapters:[] }
let calls, events
function createEngine() {
  return new PrivacyEngine((event,data) => events.push([event,data]))
}
beforeEach(() => {
  userData = fs.mkdtempSync(path.join(dir,'data-'))
  calls = []
  events = []
  runner.checkIsAdmin = async () => true
  runner.runPS = async (script,action,payload) => {
    calls.push([script,action,payload])
    if (script === 'snapshot' && action === 'capture') return structuredClone(snapshot)
    if (script === 'audit') return raw
    if (script === 'firewall') {
      if (action === 'scanExecutables') {
        return [
          { query: 'xray', name: 'xray.exe', path: 'C:\\Tools\\xray.exe', source: 'process' },
          { query: 'v2rayN', name: 'v2rayN.exe', path: 'C:\\Tools\\v2rayN.exe', source: 'process' },
          { query: 'chrome', name: 'chrome.exe', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', source: 'registry' },
        ]
      }
      if (action === 'enableForceProxy') return { enabled: false, forceProxyEnabled: true, ruleCount: 0, forceProxyRuleCount: payload.executables.length, firewallOutbound: snapshot.firewallOutbound }
      if (action === 'disableForceProxy') return { enabled: false, forceProxyEnabled: false, ruleCount: 0, forceProxyRuleCount: 0, firewallOutbound: snapshot.firewallOutbound }
      return { enabled: action === 'enable', forceProxyEnabled: false, ruleCount: 1, forceProxyRuleCount: 0, firewallOutbound: snapshot.firewallOutbound }
    }
    if (script === 'privacy' || action === 'restore') return {success:true,message:'ok',details:[],requiresReboot:false}
    throw Error('unexpected script')
  }
})
after(() => {
  fs.rmSync(dir, {recursive:true,force:true})
  try { fs.rmdirSync(path.dirname(dir)) }
  catch (error) { if (!['ENOENT', 'ENOTEMPTY'].includes(error.code)) throw error }
})

test('offline audit parses real Windows PowerShell JSON', {skip:process.env.WOCOW_TEST_AUDIT !== '1'}, async () => {
  runner.runPS = async (script,action) => {
    assert.equal(script,'audit')
    assert.equal(action,'')
    return realPS('audit','')
  }
  const report = await createEngine().runOfflineAudit()
  assert.ok(report.currentLanguages.length)
  assert.ok(report.items.length >= 15)
  console.log({ score:report.score, adapters:report.adapters.length, items:report.items.length, bssids:report.wifiBssidCount })
})

test('strict validation, preset CRUD, import, export and protected IDs',async () => {
  const engine = createEngine()
  await engine.init()
  assert.ok(fs.existsSync(path.join(userData,'emergency-recover.bat')))
  assert.equal((await engine.getPresets()).length,9)
  await assert.rejects(engine.deletePreset('sg'))
  await assert.rejects(engine.saveSettings({activePresetId:'sg'}))
  await assert.rejects(engine.saveSettings({firewallConfig:{...allow,enabled:true}}))
  await assert.rejects(engine.saveSettings({theme:'light',moduleConfig:{locationWireless:true}}))
  await engine.saveSettings({theme:'light'})
  const { id, builtIn, ...fields } = BUILT_IN_PRESETS[0]
  for (const invalid of [{ntpServer:'x;calc'}, {builtIn:true}, {geoId:45}, {defaultLatitude:95},
    {dnsServers:['127.0.0.1','bad']}, {locale:'invalid locale'}]) {
    await assert.rejects(engine.createPreset({...fields,...invalid}))
  }
  const created = await engine.createPreset(fields)
  await engine.updatePreset(created.id,{...fields,name:'changed'})
  const copy = await engine.duplicatePreset(created.id)
  assert.match(copy.name,/changed/)
  const filePath = path.join(userData,'export.json')
  electron.dialog.showSaveDialog = async () => ({filePath})
  electron.dialog.showOpenDialog = async () => ({filePaths:[filePath]})
  await engine.exportPresets(['sg',copy.id])
  const imports = await engine.importPresets()
  assert.equal(imports.length,2)
  assert.ok(imports.every(i => !i.builtIn && i.id !== 'sg'))
  await engine.deletePreset(created.id)
  assert.equal(calls.length,0)
})

test('first mutation requires a verified durable snapshot, subsequent fixes preserve it', async () => {
  const engine = createEngine()
  await engine.applyPreset('sg')
  await engine.fixAuditItem('llmnr')
  assert.deepEqual(calls.map(c => c[1]),['capture','applyPreset','fixItem'])
  assert.equal(calls[2][2].fixActionId,'llmnr')
  assert.deepEqual(await engine.getSnapshot(),snapshot)
  await assert.rejects(engine.fixAuditItem('bad;action'))
  await assert.rejects(engine.fixAuditItem('codePage'))
  await assert.rejects(engine.alignToExitIp(snapshot.capturedAt))
  await engine.restoreSnapshot()
  assert.deepEqual(calls.at(-1)[2],snapshot)
  fs.writeFileSync(path.join(userData,'snapshot.json'),'null')
  await assert.rejects(engine.applyPreset('sg'))
  assert.equal(calls.length,4)
})

test('untrusted registry paths, bad allowlists and non-admin changes fail closed',async () => {
  const bad = structuredClone(snapshot)
  bad.registryValues[0].path = 'HKLM:\\malicious'
  assert.throws(() => validatedSnapshot(bad))
  const engine = createEngine()
  for (const invalid of [{allowedAdapters:['*']},{allowedExecutables:['C:\\..\\evil.exe']},{allowLan:1}]) {
    await assert.rejects(engine.enableFirewallShield({...allow,...invalid}))
  }
  assert.equal(calls.length,0)
  await assert.rejects(engine.enableFirewallShield({...allow,allowedAdapters:['Ethernet']}))
  runner.checkIsAdmin = async () => false
  await assert.rejects(engine.applyPreset('sg'))
  assert.deepEqual(calls.map(c => c[0]),['audit'])
})

test('main countdown emits 15..1 and times out without renderer interaction',async t => {
  t.mock.timers.enable({apis:['Date','setInterval'],now:Date.now()})
  const engine = createEngine()
  await engine.enableFirewallShield(allow)
  await assert.rejects(engine.applyPreset('sg'))
  for (let n=0;n<15;n++) t.mock.timers.tick(1000)
  await engine.shutdown()
  assert.deepEqual(calls.map(c => c[1]),['capture','enable','disable'])
  assert.deepEqual(events.filter(([e]) => e === 'firewallChanged').map(([,v]) => v.countdownSeconds),
    Array.from({length:16},(_,i) => 15-i))
  assert.equal((await engine.getAuditLog())[0].status,'warning')
})

test('verified PowerShell rollback preserves existing policy, unknown outcomes trigger recovery',async () => {
  const engine = createEngine()
  const mock = runner.runPS
  runner.runPS = async (script,action,data) => action === 'enable'
    ? {reverted:true,message:'Policy unavailable'} : mock(script,action,data)
  await assert.rejects(engine.enableFirewallShield(allow),/Policy unavailable/)
  assert.equal((await engine.getSettings()).firewallConfig.pendingConfirmation,false)
  assert.equal(calls.filter(c => c[1] === 'disable').length,0)
  runner.runPS = async (script,action,data) => {
    if (action === 'enable') throw new Error('timeout')
    return mock(script,action,data)
  }
  await assert.rejects(engine.enableFirewallShield(allow),/timeout/)
  assert.equal(calls.at(-1)[1],'disable')
})

test('failed capture prevents all writes, overlapping operations are refused', async () => {
  const engine = createEngine()
  runner.runPS = async (...args) => { calls.push(args); return {...snapshot,registryValues:[]} }
  const first = engine.applyPreset('sg')
  await assert.rejects(engine.enableFirewallShield(allow))
  await assert.rejects(first)
  assert.deepEqual(calls.map(c => c[1]),['capture'])
  assert.equal(await engine.getSnapshot(),null)
})

test('binary, multi-string, missing, zero and full-width QWord values survive validation', () => {
  const saved = structuredClone(snapshot)
  for (const [i,[type,value]] of [
    ['String',''],['ExpandString','%USERPROFILE%'],['DWord',0],['QWord','9223372036854775807'],
    ['Binary',[0,255]],['None',[]],['MultiString',[]],
  ].entries()) Object.assign(saved.registryValues[i],{exists:true,type,value})
  saved.registryValues[7].keyExisted = false
  assert.deepEqual(validatedSnapshot(saved),saved)
  saved.registryValues[3].value = 9007199254740992
  assert.throws(() => validatedSnapshot(saved))
})

test('targeted fixes are recognized and advanced MAC options require a physical selection', async () => {
  const engine = createEngine()
  const {moduleConfig} = await engine.getSettings()
  await assert.rejects(engine.saveSettings({moduleConfig:{...moduleConfig,macRandomization:true}}))
  await engine.saveSettings({moduleConfig:{ ...moduleConfig, systemCodePageUtf8:true, macRandomization:true, macAdapterName:'VPN' }})
  await assert.rejects(engine.applyPreset('sg'))
  const report = await engine.runOfflineAudit()
  assert.equal(report.wifiBssidCount,null)
  assert.ok(report.items.some(i => i.fixActionId === 'codePage'))
  const script = fs.readFileSync('scripts/ps/apply-privacy.ps1','utf8')
  for (const item of report.items) {
    if (!item.fixActionId || item.fixActionId === 'firewall') continue
    await engine.fixAuditItem(item.fixActionId)
    assert.ok(script.includes("'" + item.fixActionId + "' -in $tasks"))
    assert.equal(calls.at(-1)[2].fixActionId,item.fixActionId)
  }
})

test('confirmation survives quit, pending quit and restart roll back',async () => {
  let engine = createEngine()
  await engine.enableFirewallShield(allow)
  await engine.confirmFirewallShield()
  await engine.shutdown()
  assert.equal(calls.at(-1)[1],'enable')
  engine = createEngine()
  await engine.disableFirewallShield()
  await engine.enableFirewallShield(allow)
  await engine.shutdown()
  assert.equal(calls.at(-1)[1],'disable')
  const settings = await engine.getSettings()
  settings.firewallConfig.pendingConfirmation = true
  fs.writeFileSync(path.join(userData,'settings.json'),JSON.stringify(settings))
  await createEngine().init()
  assert.equal(calls.filter(c => c[1] === 'disable').length,3)
})

test('non-admin restart leaves pending recovery to the elevated instance', async () => {
  const engine = createEngine()
  await engine.init()
  const settings = await engine.getSettings()
  settings.firewallConfig.pendingConfirmation = true
  fs.writeFileSync(path.join(userData,'settings.json'),JSON.stringify(settings))
  runner.checkIsAdmin = async () => false
  const limited = createEngine()
  await limited.init()
  await assert.rejects(limited.disableFirewallShield(), /管理员权限/)
  await limited.shutdown()
  assert.equal(calls.length, 0)
  assert.equal((await limited.getFirewallStatus()).pendingConfirmation, true)
  runner.checkIsAdmin = async () => true
  await createEngine().init()
  assert.deepEqual(calls.map(c => c[1]), ['disable'])
})

test('manual exit check, remote DNS SOCKS, redaction and dynamic alignment',async t => {
  const engine = createEngine()
  const { EventEmitter } = require('node:events')
  let stdin = ''
  t.mock.method(require('node:child_process'),'execFile',(_exe,args,_opts,complete) => {
    assert.ok(!args.join(' ').includes('secret'))
    const stream = new EventEmitter()
    stream.end = data => {
      stdin = data
      complete(null,JSON.stringify({ip:'192.0.2.1',country_code:'AU',country:'Australia',
        timezone:{id:'Australia/Sydney'}, latitude:-33.8, longitude:151.2}))
    }
    return {stdin:stream}
  })
  const check = await engine.checkExitIp({proxyCheckMode:'custom',customProxyUrl:'socks5://user:secret@localhost:1080'})
  assert.match(stdin,/socks5h:/)
  assert.ok(!check.proxyUsed.includes('secret'))
  assert.ok(check.timezoneMismatch && check.countryMismatch)
  await engine.alignToExitIp(check.timestamp)
  assert.equal(calls.at(-1)[2].preset.geoId,12)
  assert.equal(calls.at(-2)[1],'capture')
  assert.equal(alignment({result:{countryCode:'SG',ianaTimezone:'Asia/Singapore'}}, BUILT_IN_PRESETS).id,'sg')
  for (const bad of ['file:///tmp','http://a\nproxy=evil','http://a/path','socks://a:99999']) assert.throws(() => proxyUrl(bad))
  assert.deepEqual(runner.parseOutput('warning\nWOCOW_JSON: {"ok":true}\nwarning'),{ok:true})
})

test('preset scanner classification, independent force-proxy toggle, mutual exclusion and legacy settings upgrade', async () => {
  const exePath = path.join(userData, 'chrome.exe')
  const xrayPath = path.join(userData, 'xray.exe')
  fs.writeFileSync(exePath, 'stub')
  fs.writeFileSync(xrayPath, 'stub')

  // Simulate legacy settings.json missing forceProxyEnabled and blockedExecutables
  const legacy = {
    theme: 'dark',
    wirelessMode: 'compatible',
    moduleConfig: {
      locationWireless: true, timeRegion: true, languageCodePage: true,
      networkAntiLeak: true, telemetryPrivacy: true,
      hideChineseIme: false, systemCodePageUtf8: false, macRandomization: false,
    },
    firewallConfig: {
      enabled: false, allowLan: false, allowedAdapters: [], allowedExecutables: [xrayPath],
      pendingConfirmation: false, countdownSeconds: 0,
    },
    proxyCheckMode: 'system',
    customProxyUrl: '',
  }
  fs.writeFileSync(path.join(userData, 'settings.json'), JSON.stringify(legacy))

  const engine = createEngine()
  const loaded = await engine.getSettings()
  assert.equal(loaded.firewallConfig.forceProxyEnabled, false)
  assert.deepEqual(loaded.firewallConfig.blockedExecutables, [])

  const proxyScan = await engine.scanPresetExecutables('proxyCore')
  assert.equal(proxyScan[0].name, 'xray.exe')
  assert.equal(proxyScan[0].recommended, true)
  assert.equal(proxyScan.find(i => i.name === 'v2rayN.exe').recommended, false)
  assert.equal(proxyScan.find(i => i.name === 'chrome.exe').recommended, false)

  const appScan = await engine.scanPresetExecutables('forceProxy')
  assert.equal(appScan[0].name, 'chrome.exe')
  assert.equal(appScan[0].recommended, true)
  assert.equal(appScan.find(i => i.name === 'xray.exe').recommended, false)

  // Mutual exclusion: xrayPath is already in allowedExecutables
  await assert.rejects(engine.saveSettings({ firewallConfig: { blockedExecutables: [xrayPath] } }), /不能同时存在/)
  await assert.rejects(engine.enableForceProxy([xrayPath]), /不能同时存在/)

  // Independent force-proxy toggle works while global shield stays off
  const enabled = await engine.enableForceProxy([exePath])
  assert.equal(enabled.forceProxyEnabled, true)
  assert.equal(enabled.enabled, false)
  assert.deepEqual(enabled.blockedExecutables, [exePath])
  await assert.rejects(engine.saveSettings({ firewallConfig: { blockedExecutables: [] } }), /请先关闭强制禁直连/)

  // Global allowlist can still be modified independently while only force-proxy is active
  await engine.saveSettings({ firewallConfig: { allowLan: true } })
  assert.equal((await engine.getSettings()).firewallConfig.allowLan, true)

  const disabled = await engine.disableForceProxy()
  assert.equal(disabled.forceProxyEnabled, false)
})
