import { useEffect, useState } from 'react'
import { ShieldCheck, Undo2 } from 'lucide-react'
import { FIREWALL_CONFIRMATION_SECONDS } from '../shared/types'
import { useConsole } from '../console'
import { Button, Modal, Spinner } from './UI'

export function FirewallConfirmModal() {
  const { firewallConfig, isAdmin, fail, setFirewall, notify, run, busy } = useConsole()
  const { countdownSeconds, enabled } = firewallConfig
  const [decision, setDecision] = useState('')
  const [expired, setExpired] = useState(false)
  // Main sends 15..1, then starts rollback. Never initiate a second timer-based mutation.
  useEffect(() => {
    if (!enabled || countdownSeconds > 1) return
    const timer = window.setTimeout(() => setExpired(true), 1000)
    return () => window.clearTimeout(timer)
  }, [enabled, countdownSeconds])

  async function decide(keep: boolean) {
    setDecision(keep ? 'keep' : 'undo')
    try {
      setFirewall(await (keep ? window.wocow.confirmFirewallShield() : window.wocow.disableFirewallShield()))
      notify(keep ? '网络已确认，出站护盾已保持开启' : '已撤销出站护盾')
    } catch (e) { fail(e) }
    finally { setDecision('') }
  }
  const preparing = !enabled && (busy === 'enable' || busy === 'fix-firewall')
  return <Modal title="出站护盾 · 网络确认" small>
    {preparing ? <div className="flex items-center gap-3"><Spinner />正在应用出站规则，请稍候…</div> :
      isAdmin === false ? <div className="space-y-4">
        <p className="warn">上次护盾未确认，需管理员权限才能恢复网络。</p>
        <Button task="restart" variant="primary" onClick={() => run('restart', window.wocow.restartAsAdmin)}>以管理员身份重启</Button>
      </div> : <div className="space-y-5">
        <div className="text-center font-mono text-5xl font-bold warn" role="timer">
          {expired ? 0 : countdownSeconds}<small className="ml-1 text-xl">秒</small>
        </div>
        <progress max={FIREWALL_CONFIRMATION_SECONDS} value={expired ? 0 : countdownSeconds} className="h-1.5 w-full accent-amber-400" />
        <p className="leading-6">{expired ? '确认已超时，正在等待主进程回滚。若网络未恢复，请运行紧急恢复脚本。' :
          '请立即检查代理和网络能否正常使用。15 秒内未确认，主进程会自动撤销护盾，将默认出站策略恢复为允许。'}</p>
        <div className="flex flex-wrap justify-center gap-3">
          <Button icon={Undo2} variant="danger" disabled={!!decision} loading={decision === 'undo'} onClick={() => decide(false)}>立即撤销</Button>
          <Button icon={ShieldCheck} variant="primary" disabled={!enabled || !!decision || expired} loading={decision === 'keep'} onClick={() => decide(true)}>确认网络正常（保持护盾）</Button>
        </div>
      </div>}
  </Modal>
}
