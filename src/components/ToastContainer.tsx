import { useEffect } from 'react'
import { CircleAlert, CircleCheck, TriangleAlert, X } from 'lucide-react'
import { useConsole, type Toast } from '../console'

function Notice({ toast }: {toast: Toast}) {
  const { dismiss } = useConsole()
  const Icon = { bad: CircleAlert, good: CircleCheck, warn: TriangleAlert }[toast.tone]
  useEffect(() => {
    const timer = window.setTimeout(() => dismiss(toast.id), toast.tone === 'good' ? 4000 : 9000)
    return () => clearTimeout(timer)
  }, [dismiss, toast])
  return <div className="panel pointer-events-auto flex items-start gap-3 p-4 shadow-xl" role="status">
    <Icon size={18} className={toast.tone} />
    <span className="min-w-0 flex-1 break-words">{toast.message}</span>
    <button aria-label="关闭通知" onClick={() => dismiss(toast.id)}><X size={16} /></button>
  </div>
}

export function ToastContainer() {
  const { toasts } = useConsole()
  return <div className="notices pointer-events-none fixed bottom-5 right-5 z-50 grid w-96 gap-2">
    {toasts.map(toast => <Notice key={toast.id} toast={toast} />)}
  </div>
}
