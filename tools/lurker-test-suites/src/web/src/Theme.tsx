import { useEffect, useLayoutEffect, useRef, useState } from "react"
import { Check, Palette } from "lucide-react"
import { read, remember } from "./storage"
import themes from "../../../conf/themes.json"

type ThemeId = keyof typeof themes
const storage = "lurker.theme"
const choices = Object.keys(themes) as ThemeId[]

export function Theme() {
  const [current, setCurrent] = useState<ThemeId>(() => {
    const saved = read("localStorage", storage)
    return choices.find((id) => id === saved) ?? "material-dark"
  })
  const [open, setOpen] = useState(false)
  const container = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  useLayoutEffect(() => {
    const root = document.documentElement
    const theme = themes[current]
    root.dataset.theme = current
    root.style.colorScheme = theme.mode
    for (const [key, value] of Object.entries(theme)) {
      if (value.startsWith("#")) root.style.setProperty("--" + key, value)
    }
    remember("localStorage", storage, current)
  }, [current])
  useEffect(() => {
    if (!open) return
    const dismiss = (event: PointerEvent) => {
      if (!container.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener("pointerdown", dismiss)
    return () => document.removeEventListener("pointerdown", dismiss)
  }, [open])
  return (
    <div
      className="theme"
      ref={container}
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          setOpen(false)
          button.current?.focus()
        }
      }}
      onBlur={(event) => {
        if (!container.current?.contains(event.relatedTarget)) setOpen(false)
      }}
    >
      <button
        className="icon"
        aria-label="Choose theme"
        aria-expanded={open}
        title={themes[current].name}
        ref={button}
        onClick={() => setOpen(!open)}
      >
        <Palette size={19} />
      </button>
      {open && (
        <div className="popover" role="group" aria-label="Theme">
          <div className="caption">Appearance</div>
          {choices.map((id) => (
            <button
              key={id}
              aria-pressed={id === current}
              onClick={() => {
                setCurrent(id)
                setOpen(false)
                button.current?.focus()
              }}
            >
              <span
                className="sample"
                aria-hidden="true"
                style={{ backgroundColor: themes[id].background, color: themes[id].accent }}
              >
                Aa
              </span>
              {themes[id].name}
              {current === id && <Check size={16} />}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
