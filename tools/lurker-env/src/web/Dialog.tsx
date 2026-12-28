import { useEffect, useId, useRef, type ReactNode } from "react"
import { X } from "lucide-react"

type DialogProps = {
  title: string
  onClose: () => void
  children: ReactNode
  busy?: boolean
}

export function Dialog({ title, onClose, children, busy = false }: DialogProps) {
  const dialog = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const element = dialog.current!
    element.showModal()
    return () => element.close()
  }, [])
  return (
    <dialog
      ref={dialog}
      aria-labelledby={id}
      onCancel={(event) => {
        event.preventDefault()
        if (!busy) onClose()
      }}
    >
      <div className="dialog-header">
        <h2 id={id}>{title}</h2>
        <button type="button" className="icon" aria-label="Close" onClick={onClose} disabled={busy}>
          <X />
        </button>
      </div>
      {children}
    </dialog>
  )
}

export function Notice({ children }: { children: ReactNode }) {
  return (
    <p className="error" role="alert">
      {children}
    </p>
  )
}
