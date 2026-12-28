import { useEffect, useId, useRef } from "react"
import type { ReactNode } from "react"
import { X } from "lucide-react"

type Props = { title: string; children: ReactNode; onClose: () => void; pending?: boolean; drawer?: boolean }

export function Dialog({ title, children, onClose, pending = false, drawer = false }: Props) {
  const element = useRef<HTMLDialogElement>(null)
  const label = useId()
  useEffect(() => {
    const dialog = element.current!
    const old = document.body.style.overflow
    document.body.style.overflow = "hidden"
    dialog.showModal()
    return () => {
      dialog.close()
      document.body.style.overflow = old
    }
  }, [])
  return (
    <dialog
      ref={element}
      className={drawer ? "dialog drawer" : "dialog"}
      aria-labelledby={label}
      onCancel={(event) => {
        event.preventDefault()
        if (!pending) onClose()
      }}
      onClick={(event) => {
        if (!pending && event.target === event.currentTarget) onClose()
      }}
    >
      <div className="dialog-content">
        <div className="dialog-head">
          <h2 id={label}>{title}</h2>
          <button type="button" className="icon" disabled={pending} aria-label="Close" onClick={onClose}>
            <X size={18} />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  )
}
