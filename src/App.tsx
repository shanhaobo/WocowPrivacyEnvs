import { useState } from 'react'
import { Activity, ChevronRight, Clock3, History, LayoutDashboard, Moon, ScanLine,
  Shield, ShieldAlert, ShieldCheck, SlidersHorizontal, Sun } from 'lucide-react'
import { ConsoleContext, dateTime, useConsoleState } from './console'
import { Button } from './components/UI'
import { FirewallConfirmModal } from './components/FirewallConfirmModal'
import { ToastContainer } from './components/ToastContainer'
import { DashboardPage } from './pages/DashboardPage'
import { AuditPage } from './pages/AuditPage'
import { ModulesPage } from './pages/ModulesPage'
import { FirewallPage } from './pages/FirewallPage'
import { SnapshotLogsPage } from './pages/SnapshotLogsPage'

const pages = [
  { name: '总览与一键切换', label: 'Overview', icon: LayoutDashboard, view: DashboardPage },
  { name: '泄露自检审计', label: 'Leak audit', icon: ScanLine, view: AuditPage },
  { name: '模块细项配置', label: 'Modules', icon: SlidersHorizontal, view: ModulesPage },
  { name: '防火墙护盾', label: 'Firewall', icon: Shield, view: FirewallPage },
  { name: '快照与还原日志', label: 'Recovery', icon: History, view: SnapshotLogsPage },
]

export default function App() {
  const state = useConsoleState()
  const [tab, setTab] = useState(0)
  const { isAdmin, settings, firewallConfig: shield, activeName, run, patch, report, scanning, ready } = state
  const { name, label, view: Page } = pages[tab]!
  const dark = settings.theme === 'dark'
  if (!window.wocow) return <main className="grid h-screen place-items-center">
    <div className="panel space-y-3 p-8"><ShieldAlert className="warn" /><h1>未连接到 Windows 服务</h1>
      <p className="muted">请通过 WocowPrivacyEnvs 桌面应用打开控制台。</p></div>
  </main>
  return <ConsoleContext.Provider value={state}>
    <div className="shell">
      <aside>
        <div className="brand">
          <svg width="36" height="40" viewBox="0 0 36 40" aria-hidden>
            <defs><linearGradient id="brand" x2="0.8" y2="1"><stop stopColor="#20dbff"/><stop offset="1" stopColor="#28e6a6"/></linearGradient></defs>
            <path fill="url(#brand)" d="M18 1 35 7v10q0 13-17 22Q1 30 1 17V7Z"/>
            <path fill="#082235" d="m6 12 5 2 2 7 5-9 5 9 2-7 5-2-5 16-3 2-4-8-4 8-3-2Z"/>
          </svg>
          <div><div className="text-[21px] font-bold leading-6 tracking-tight">Wocow</div>
            <div className="font-mono text-xs tracking-widest muted">PrivacyEnvs</div></div>
        </div>
        <div className="eyebrow mx-3 mb-3">控制台导航</div>
        <nav className="grid gap-1.5">
          {pages.map(({ name, icon: Icon }, i) => <button key={name} aria-current={tab === i ? 'page' : undefined} onClick={() => setTab(i)}>
            <Icon size={18} />{name}{tab === i && <ChevronRight className="ml-auto" size={14} />}
          </button>)}
        </nav>
        <div className="mt-auto pt-7">
          <div className="mx-3 space-y-3 text-xs">
            <div className="eyebrow mb-4 flex items-center gap-2"><Activity size={14} />运行状态</div>
            <div className="row"><span className="muted">当前权限</span>
              <span className={'dot ' + (isAdmin ? 'good' : 'warn')}>{isAdmin == null ? '检测中' : isAdmin ? '管理员' : '普通用户'}</span></div>
            <div className="row"><span className="muted">出站护盾</span>
              <span className={'dot ' + (shield.pendingConfirmation ? 'warn' : shield.enabled ? 'good' : 'muted')}>
                {!ready ? '检测中' : shield.pendingConfirmation ? '待确认' : shield.enabled ? '已开启' : '未开启'}
              </span></div>
            <div className="row"><span className="muted">强制禁直连</span>
              <span className={'dot ' + (shield.forceProxyEnabled ? 'good' : 'muted')}>
                {!ready ? '检测中' : shield.forceProxyEnabled ? `已锁 ${shield.blockedExecutables.length} 项` : '未开启'}
              </span></div>
            <div className="row"><span className="muted shrink-0">当前预设</span><span className="accent truncate" title={activeName}>{ready ? activeName : '—'}</span></div>
          </div>
          <div className="mt-6 border-t pt-4">
            <Button task="theme" className="w-full" icon={dark ? Sun : Moon}
              onClick={() => patch('theme', { theme: dark ? 'light' : 'dark' })}>
              {dark ? '切换浅色模式' : '切换深色模式'}
            </Button>
          </div>
        </div>
      </aside>
      <div className="flex min-w-0 flex-col">
        {isAdmin === false && <div className="banner">
          <ShieldAlert size={18} /><span className="flex-1">当前为普通用户，修改系统配置和防火墙需要管理员权限。</span>
          <Button task="restart" icon={ShieldCheck} onClick={() => run('restart', window.wocow.restartAsAdmin)}>以管理员身份重启</Button>
        </div>}
        <main className="min-h-0 flex-1 overflow-auto" key={tab}>
          <div className="workspace">
            <header className="row mb-5">
              <div className="flex items-baseline gap-3"><h1>{name}</h1><span className="eyebrow">{label}</span></div>
              <div className="muted flex items-center gap-2 text-xs"><Clock3 size={14}/>
                {scanning ? '正在读取本机状态…' : report ? <>上次自检 <span className="font-mono">{dateTime(report.timestamp)}</span></> : '暂无自检数据'}
              </div>
            </header>
            <Page />
          </div>
        </main>
      </div>
    </div>
    <ToastContainer />
    {shield.pendingConfirmation && <FirewallConfirmModal />}
  </ConsoleContext.Provider>
}
