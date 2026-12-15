import { useEffect, useId, useRef, type ButtonHTMLAttributes, type ReactNode } from 'react'
import { LoaderCircle, Radio, ScanLine, ShieldCheck, X, type LucideIcon } from 'lucide-react'
import { useConsole } from '../console'
import { ToastContainer } from './ToastContainer'

export function Spinner() { return <LoaderCircle size={16} className="animate-spin" aria-label="处理中" /> }

const variants = {
  primary: 'btn-primary', danger: 'btn-danger', ghost: 'btn-ghost',
  default: 'btn-default', accent: 'btn-accent',
}
type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  task?: string, admin?: boolean, icon?: LucideIcon, loading?: boolean,
  variant?: keyof typeof variants
}

export function Button({ task, admin, icon: Icon, variant = 'default', className = '',
  children, disabled, title, loading, ...props }: ButtonProps) {
  const { busy, isAdmin, ready } = useConsole()
  const restricted = admin && !isAdmin
  const pending = loading || (!!task && task === busy)
  return <button type="button" {...props} title={restricted ? '请先以管理员身份重启' : title}
    disabled={disabled || restricted || pending || (!!task && (!!busy || !ready))}
    aria-busy={!!pending} className={'btn ' + variants[variant] + ' ' + className}>
    {pending ? <Spinner /> : Icon && <Icon size={16} />}{children}
  </button>
}

export function Toggle({ label, checked, disabled, onChange, task }: {
  label: string, checked: boolean, disabled?: boolean, onChange: (value: boolean) => void, task: string
}) {
  const { busy, ready } = useConsole()
  return <button type="button" role="switch" aria-checked={checked} aria-label={label}
    className="toggle" disabled={disabled || !!busy || !ready} onClick={() => onChange(!checked)}>
    {task === busy ? <Spinner /> : <span />}
  </button>
}

export function Modal({ title, children, onClose, small }: {
  title: string, children: ReactNode, onClose?: () => void, small?: boolean
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const dialog = ref.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])
  return <dialog ref={ref} aria-labelledby={id} className={small ? 'compact' : ''}
    onCancel={event => { event.preventDefault(); onClose?.() }}>
    <div className="flex max-h-[90vh] flex-col">
      <header className="row border-b px-6 py-4">
        <h2 id={id}>{title}</h2>
        {onClose && <Button variant="ghost" icon={X} onClick={onClose} aria-label="关闭" />}
      </header>
      <div className="overflow-auto p-6">{children}</div>
    </div>
    <ToastContainer />
  </dialog>
}

export function WirelessSelector() {
  const { settings, patch } = useConsole()
  const strict = settings.wirelessMode === 'strict'
  return <div>
    <div className="segmented" aria-label="无线防护模式" role="group">
      <Button task={strict ? 'wireless' : undefined} icon={Radio} aria-pressed={!strict} disabled={!strict}
        onClick={() => patch('wireless', { wirelessMode: 'compatible' })}>兼容安全档</Button>
      <Button task={!strict ? 'wireless' : undefined} icon={ShieldCheck} aria-pressed={strict} disabled={strict}
        onClick={() => patch('wireless', { wirelessMode: 'strict' })}>极严隔离档</Button>
    </div>
    <div className={'mt-2 text-xs ' + (strict ? 'warn' : 'muted')}>
      {strict ? '应用时禁用 Wi-Fi 和蓝牙设备，可能断网' : '应用时限制无线扫描，保留 Wi-Fi 网卡'}
    </div>
  </div>
}

export function AuditButton() {
  const { audit, scanning, ready, busy } = useConsole()
  return <Button variant="primary" icon={ScanLine} disabled={!ready || !!busy} loading={scanning} onClick={audit}>
    {scanning ? '正在自检…' : '运行离线自检'}
  </Button>
}

export function Metric({ label, children, tone = '' }: {label: string, children: ReactNode, tone?: string}) {
  return <div className="metric">
    <div className="muted text-xs">{label}</div>
    <div className={'mt-1.5 break-words font-mono font-semibold ' + tone}>{children}</div>
  </div>
}
