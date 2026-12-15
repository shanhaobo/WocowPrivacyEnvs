import { useState } from 'react'
import {
  AlertTriangle, AppWindow, Ban, Download, FilePlus2, FolderOpen, LifeBuoy,
  RefreshCw, Save, ScanSearch, ShieldCheck, ShieldOff, Trash2,
} from 'lucide-react'
import { useConsole } from '../console'
import { Button, Spinner, Toggle } from '../components/UI'
import { ProcessPickerModal } from '../components/ProcessPickerModal'
import { PresetScanModal } from '../components/PresetScanModal'
import type { FirewallRulesPatch, ScanPurpose } from '../shared/types'

const PROXY_CORE_RE = /(?:^|\\)(?:xray|sing-box|mihomo|v2ray|clash(?:-[^\\]+)?|hysteria2?|tuic|naive|wireguard|openvpn|tailscaled|ss-local|trojan)\.exe$/i
const NORMAL_APP_RE = /(?:^|\\)(?:chrome|msedge|firefox|brave|agy|codex|claude|code|cursor|node|python|pwsh|powershell|curl|git|wechat|telegram|discord)\.exe$/i

function fileName(path: string) {
  return path.split('\\').pop() || path
}

function Recovery() {
  const { run, notify } = useConsole()
  const exportFiles = (destination: 'desktop' | 'dialog') => run(destination, async () => {
    const files = await window.wocow.exportRecoveryScripts(destination)
    if (files) notify('两个恢复脚本已导出，入口为 ' + files.batPath)
  })
  return <section className="panel block-panel warning-panel space-y-3">
    <h2 className="warn flex items-center gap-2"><LifeBuoy size={19}/>防断网紧急恢复脚本</h2>
    <p className="muted text-[13px] leading-6">建议启用前导出。保持 .bat 与 .ps1 在同一目录，断网时以管理员身份运行 emergency-recover.bat，将一键清除「全局出站护盾」与「强制禁直连」全部规则，并把默认出站策略恢复为允许。</p>
    <div className="actions">
      <Button task="desktop" icon={Download} onClick={() => exportFiles('desktop')}>导出到桌面</Button>
      <Button task="dialog" icon={Save} onClick={() => exportFiles('dialog')}>另存为...</Button>
      <Button task="folder" icon={FolderOpen} onClick={() => run('folder', window.wocow.openRecoveryFolder)}>打开内置恢复目录</Button>
    </div>
  </section>
}

export function FirewallPage() {
  const { firewallConfig, adapters, refreshAdapters, ready, run, save, busy, notify, setFirewall } = useConsole()
  const {
    allowLan, allowedAdapters, allowedExecutables, enabled,
    forceProxyEnabled, blockedExecutables,
  } = firewallConfig
  const [pickerTarget, setPickerTarget] = useState<ScanPurpose | null>(null)
  const [scanTarget, setScanTarget] = useState<ScanPurpose | null>(null)

  const allowlist = { allowLan, allowedAdapters, allowedExecutables }
  const virtual = adapters.filter(a => a.isVirtual)
  const choices = [...new Set([...virtual.map(a => a.name), ...allowedAdapters])]
  const shieldLocked = enabled || !ready || !!busy
  const forceLocked = forceProxyEnabled || !ready || !!busy

  const update = (change: FirewallRulesPatch) => save({ firewallConfig: change })

  const addAllowed = async (paths: string[]) => {
    const next = [...allowedExecutables]
    const blockedSet = new Set(blockedExecutables.map(p => p.toLowerCase()))
    let added = 0
    for (const path of paths) {
      const low = path.toLowerCase()
      if (next.some(file => file.toLowerCase() === low)) continue
      if (blockedSet.has(low)) {
        throw new Error(`「${fileName(path)}」已在强制禁直连名单中，不能同时加入放行白名单`)
      }
      if (!PROXY_CORE_RE.test(path)) {
        const ok = window.confirm(
          `⚠️ 安全警告：「${fileName(path)}」看起来不是代理内核！\n\n` +
          '加入「代理内核放行白名单」会允许该程序绕过代理直接通过物理网卡联网，可能泄露真实 IP。\n' +
          '如果你希望它只能走本地代理（禁止直连），请改加到下方的「强制走代理 / 禁止直连名单」。\n\n' +
          '确定仍要放行它直连外网吗？',
        )
        if (!ok) continue
      }
      next.push(path)
      added++
    }
    if (!added) return
    await update({ allowedExecutables: next })
    notify(`已添加 ${added} 个程序到代理内核放行白名单`)
  }

  const addBlocked = async (paths: string[]) => {
    const next = [...blockedExecutables]
    const allowedSet = new Set(allowedExecutables.map(p => p.toLowerCase()))
    let added = 0
    for (const path of paths) {
      const low = path.toLowerCase()
      if (next.some(file => file.toLowerCase() === low)) continue
      if (allowedSet.has(low)) {
        throw new Error(`「${fileName(path)}」已在代理放行白名单中，请先从上方白名单移除`)
      }
      if (PROXY_CORE_RE.test(path)) {
        const ok = window.confirm(
          `⚠️ 危险操作：「${fileName(path)}」是代理内核！\n\n` +
          '禁止代理内核直连会导致整个代理无法出站断网。确定仍要加入禁直连名单吗？',
        )
        if (!ok) continue
      }
      next.push(path)
      added++
    }
    if (!added) return
    await update({ blockedExecutables: next })
    notify(`已添加 ${added} 个应用到强制禁直连名单`)
  }

  const browse = (target: ScanPurpose) => run('browse-' + target, async () => {
    const path = await window.wocow.pickExecutable()
    if (!path) return
    if (target === 'proxyCore') await addAllowed([path])
    else await addBlocked([path])
  })

  const switchShield = () => run(enabled ? 'disable' : 'enable', async () => {
    setFirewall(await (enabled ? window.wocow.disableFirewallShield() : window.wocow.enableFirewallShield(allowlist)))
    if (enabled) notify('已关闭全局出站护盾')
  })

  const switchForceProxy = () => run(forceProxyEnabled ? 'disable-fp' : 'enable-fp', async () => {
    if (forceProxyEnabled) {
      setFirewall(await window.wocow.disableForceProxy())
      notify('已关闭强制禁直连名单')
    } else {
      if (!blockedExecutables.length) throw new Error('请先添加至少一个要禁止直连的应用')
      setFirewall(await window.wocow.enableForceProxy(blockedExecutables))
      notify(`已开启强制禁直连（锁死 ${blockedExecutables.length} 个应用直连，仅允许走本地代理）`)
    }
  })

  const ShieldIcon = enabled ? ShieldCheck : ShieldOff

  return <div className="space-y-5">
    {/* 开关 1：全局出站护盾 */}
    <section className="panel block-panel hero">
      <div className="row flex-wrap">
        <div className="actions">
          <ShieldIcon size={34} className={enabled ? 'good' : 'muted'}/>
          <div>
            <div className="muted text-xs">开关 1 · Windows 防火墙全局默认阻止（WocowPrivacyEnvs_Shield）</div>
            <h2 className={enabled ? 'good' : ''}>全局出站护盾{!ready ? '检测中' : enabled ? '已开启' : '未开启'}</h2>
          </div>
        </div>
        <Button variant={enabled ? 'danger' : 'primary'} task={enabled ? 'disable' : 'enable'} admin
          icon={enabled ? ShieldOff : ShieldCheck} onClick={switchShield}>
          {enabled ? '关闭全局出站护盾' : '开启全局出站护盾（15 秒确认）'}
        </Button>
      </div>
      <p className="muted mt-4 text-[13px] leading-6">
        开启后将默认出站策略设为阻止，仅放行本机回环（127.0.0.1）与下方<strong>代理内核 / 虚拟网卡白名单</strong>。15 秒内未确认将自动回滚。
      </p>
      {!allowedAdapters.length && !allowedExecutables.length && (
        <p className="warn mt-2 text-[13px]">尚未放行代理内核（如 xray.exe）或隧道网卡，开启后可能无法联网。</p>
      )}
    </section>

    <section className="panel block-panel space-y-5">
      <div className="row">
        <h2>代理内核与通道白名单（允许直连出站）</h2>
        <span className="muted text-xs">{enabled ? '关闭全局护盾后可修改' : '更改自动保存'}</span>
      </div>
      <div className="row">
        <div>
          <h3>允许局域网访问</h3>
          <p className="muted mt-1 font-mono text-xs">LocalSubnet · 10.0.0.0/8 · 172.16.0.0/12 · 192.168.0.0/16 · 169.254.0.0/16</p>
        </div>
        <Toggle task="lan" label="允许局域网访问" checked={allowLan} disabled={enabled}
          onChange={value => run('lan', () => update({ allowLan: value }))}/>
      </div>
      <div className="border-t pt-4">
        <div className="row">
          <h3>虚拟 / TUN 网卡</h3>
          <Button icon={RefreshCw} task="adapters" onClick={refreshAdapters}>刷新网卡</Button>
        </div>
        <div className="mt-3 grid grid-cols-2 gap-3">
          {choices.map(name => {
            const adapter = virtual.find(a => a.name === name)
            const checked = allowedAdapters.includes(name)
            const task = 'adapter-' + name
            return <label key={name} className="metric flex items-center gap-3">
              {busy === task ? <Spinner/> : <input type="checkbox" checked={checked} disabled={shieldLocked}
                onChange={() => run(task, () => update({ allowedAdapters: checked ? allowedAdapters.filter(a => a !== name) : [...allowedAdapters, name] }))}/>}
              <span className="min-w-0 break-words">{name}
                <span className={'mt-1 block text-xs ' + (adapter ? 'muted' : 'warn')}>
                  {adapter ? adapter.interfaceDescription + ' · ' + adapter.status : '网卡不可用，请取消选择'}
                </span>
              </span>
            </label>
          })}
        </div>
        {!choices.length && <p className="muted text-[13px]">未发现虚拟网卡（纯本地代理端口模式无需勾选此处，只需在下方放行 xray.exe 等代理内核）。</p>}
      </div>
      <div className="border-t pt-4">
        <div className="row mb-2 flex-wrap gap-2">
          <div>
            <h3>代理内核 EXE 白名单</h3>
            <p className="muted mt-1 text-xs">仅放行真正发起外网代理连接的内核（如 xray.exe / sing-box.exe / mihomo.exe）。切勿把 Chrome、Codex、Claude 等普通应用加入此处。</p>
          </div>
          <div className="actions">
            <Button variant="accent" icon={ScanSearch} disabled={shieldLocked} onClick={() => setScanTarget('proxyCore')}>一键扫描代理内核</Button>
            <Button icon={FilePlus2} task="browse-proxyCore" disabled={shieldLocked} onClick={() => browse('proxyCore')}>浏览选择 EXE</Button>
            <Button icon={AppWindow} disabled={shieldLocked} onClick={() => setPickerTarget('proxyCore')}>从运行中进程快选</Button>
          </div>
        </div>
        {!allowedExecutables.length && <p className="muted text-[13px]">尚未添加代理内核。点击「一键扫描代理内核」可自动定位 xray.exe 等程序。</p>}
        {allowedExecutables.map(path => {
          const suspicious = NORMAL_APP_RE.test(path) || !PROXY_CORE_RE.test(path)
          return <div key={path} className="row border-t py-2.5 gap-3">
            <div className="min-w-0">
              <code className="break-all text-[13px]">{path}</code>
              {suspicious && <div className="warn mt-1 flex items-center gap-1.5 text-xs">
                <AlertTriangle size={13}/>非代理内核：放行会允许它绕过代理直连外网；如需强制走代理，请移至下方「强制禁直连名单」。
              </div>}
            </div>
            <Button variant="ghost" task={'remove-allow-' + path} icon={Trash2} title="移除程序" aria-label="移除程序"
              disabled={shieldLocked} onClick={() => run('remove-allow-' + path, () => update({ allowedExecutables: allowedExecutables.filter(p => p !== path) }))}/>
          </div>
        })}
      </div>
    </section>

    {/* 开关 2：独立强制走代理 / 禁止直连名单 */}
    <section className="panel block-panel space-y-4">
      <div className="row flex-wrap gap-3">
        <div className="actions">
          <Ban size={32} className={forceProxyEnabled ? 'good' : 'muted'}/>
          <div>
            <div className="muted text-xs">开关 2 · 独立高优先级显式阻止规则（WocowPrivacyEnvs_ForceProxy）</div>
            <h2 className={forceProxyEnabled ? 'good' : ''}>
              强制走代理 / 禁止直连{!ready ? '检测中' : forceProxyEnabled ? `已开启（${blockedExecutables.length} 个应用）` : '未开启'}
            </h2>
          </div>
        </div>
        <Button variant={forceProxyEnabled ? 'danger' : 'primary'} task={forceProxyEnabled ? 'disable-fp' : 'enable-fp'} admin
          icon={forceProxyEnabled ? ShieldOff : Ban} onClick={switchForceProxy}>
          {forceProxyEnabled ? '关闭强制禁直连' : '开启强制禁直连'}
        </Button>
      </div>
      <p className="muted text-[13px] leading-6">
        为下方应用下发高优先级 <strong>显式出站阻止（Block）</strong> 规则，压过 Chrome 等程序已有的系统放行规则，彻底禁止它们通过物理网卡直连外网；Windows 原生豁免 <code className="font-mono">127.0.0.1</code> 回环，<strong>不影响它们连接本地代理端口</strong>。可独立开启，也可与上方「全局出站护盾」叠加。
      </p>
      <p className="muted rounded-lg border px-3 py-2 text-xs leading-5">
        提示：若 <code className="font-mono">codex</code> / <code className="font-mono">claude</code> / <code className="font-mono">agy</code> 开启禁直连后无法联网，说明它们当前未走 <code className="font-mono">127.0.0.1</code> 本地代理端口，请检查系统环境变量 <code className="font-mono">HTTP_PROXY</code>、<code className="font-mono">HTTPS_PROXY</code> 与 <code className="font-mono">NODE_USE_ENV_PROXY=1</code>（本软件不改动你的环境变量）。
      </p>

      <div className="border-t pt-4">
        <div className="row mb-3 flex-wrap gap-2">
          <div>
            <h3>强制禁直连应用名单</h3>
            <span className="muted text-xs">{forceProxyEnabled ? '关闭强制禁直连后可修改' : '更改自动保存'}</span>
          </div>
          <div className="actions">
            <Button variant="accent" icon={ScanSearch} disabled={forceLocked} onClick={() => setScanTarget('forceProxy')}>按程序名一键扫描导入</Button>
            <Button icon={FilePlus2} task="browse-forceProxy" disabled={forceLocked} onClick={() => browse('forceProxy')}>浏览选择 EXE</Button>
            <Button icon={AppWindow} disabled={forceLocked} onClick={() => setPickerTarget('forceProxy')}>从运行中进程快选</Button>
          </div>
        </div>
        {!blockedExecutables.length && <p className="muted text-[13px]">尚未添加受限应用。点击「按程序名一键扫描导入」可快速扫描 chrome、agy、codex、claude 等程序。</p>}
        {blockedExecutables.map(path => <div key={path} className="row border-t py-2.5 gap-3">
          <div className="min-w-0">
            <code className="break-all text-[13px]">{path}</code>
            {PROXY_CORE_RE.test(path) && <div className="warn mt-1 flex items-center gap-1.5 text-xs">
              <AlertTriangle size={13}/>警告：该程序看起来是代理内核，禁止它直连会导致代理断网！
            </div>}
          </div>
          <Button variant="ghost" task={'remove-block-' + path} icon={Trash2} title="移除程序" aria-label="移除程序"
            disabled={forceLocked} onClick={() => run('remove-block-' + path, () => update({ blockedExecutables: blockedExecutables.filter(p => p !== path) }))}/>
        </div>)}
      </div>
    </section>

    <Recovery/>

    {pickerTarget && (
      <ProcessPickerModal
        title={pickerTarget === 'proxyCore' ? '从运行中进程快选代理内核' : '从运行中进程快选禁直连应用'}
        existingPaths={pickerTarget === 'proxyCore' ? allowedExecutables : blockedExecutables}
        onClose={() => setPickerTarget(null)}
        onPick={path => run('pick-' + path, async () => {
          if (pickerTarget === 'proxyCore') await addAllowed([path])
          else await addBlocked([path])
          setPickerTarget(null)
        })}
      />
    )}

    {scanTarget && (
      <PresetScanModal
        purpose={scanTarget}
        existingPaths={scanTarget === 'proxyCore' ? allowedExecutables : blockedExecutables}
        oppositePaths={scanTarget === 'proxyCore' ? blockedExecutables : allowedExecutables}
        onClose={() => setScanTarget(null)}
        onImport={paths => run('import-scan', async () => {
          if (scanTarget === 'proxyCore') await addAllowed(paths)
          else await addBlocked(paths)
          setScanTarget(null)
        })}
      />
    )}
  </div>
}
