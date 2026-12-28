import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { AlertCircle, Check, ChevronDown, Moon, Sun, X } from "lucide-react";
import {
  siApple,
  siBsd,
  siArchlinux,
  siDebian,
  siFedora,
  siFreebsd,
  siGentoo,
  siNetbsd,
  siOpenbsd,
  siOpensuse,
  siUbuntu,
  type SimpleIcon,
} from "simple-icons";
import { Bug } from "lucide-react";
import palettes from "../lurker_build/center/themes.json";
import { message } from "./api";

const platforms: Record<string, SimpleIcon> = {
  archlinux: siArchlinux,
  debian: siDebian,
  dragonflybsd: siBsd,
  ubuntu: siUbuntu,
  fedora: siFedora,
  opensuse: siOpensuse,
  gentoo: siGentoo,
  freebsd: siFreebsd,
  netbsd: siNetbsd,
  openbsd: siOpenbsd,
  macos: siApple,
};

export function Platform({ id, size = 20 }: { id: string; size?: number }) {
  const logo = platforms[id];
  if (!logo) return <Bug aria-hidden size={size} />;
  return (
    <svg
      className={"platform " + id}
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="currentColor"
    >
      <path d={logo.path} />
    </svg>
  );
}

type Theme = keyof typeof palettes;
const themeKeys = Object.keys(palettes) as Theme[];

export function ThemePicker({
  saved,
  onSave,
}: {
  saved?: string;
  onSave: (theme: Theme) => Promise<void>;
}) {
  const [selection, setSelection] = useState<Theme>();
  const theme =
    selection ?? themeKeys.find((k) => k === saved) ?? "material-dark";
  const saves = useRef(Promise.resolve());
  const [open, setOpen] = useState(false);
  const wrapper = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    const root = document.documentElement;
    const palette = palettes[theme];
    root.dataset.theme = theme;
    root.style.colorScheme = palette.dark ? "dark" : "light";
    for (const [key, value] of Object.entries(palette)) {
      if (typeof value === "string" && value.startsWith("#"))
        root.style.setProperty("--" + key, value);
    }
  }, [theme]);
  useEffect(() => {
    if (!open) return;
    function close(event: PointerEvent) {
      if (!wrapper.current?.contains(event.target as Node)) setOpen(false);
    }
    document.addEventListener("pointerdown", close);
    return () => document.removeEventListener("pointerdown", close);
  }, [open]);
  const palette = palettes[theme];
  return (
    <div
      ref={wrapper}
      className="picker"
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false);
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          setOpen(false);
          button.current?.focus();
        }
      }}
    >
      <button
        ref={button}
        className="theme-toggle quiet"
        aria-label={"Theme, " + palette.name}
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {palette.dark ? <Moon size={16} /> : <Sun size={16} />}{" "}
        <span>{palette.name}</span>
        <ChevronDown size={14} />
      </button>
      {open && (
        <div className="picker-list" role="group" aria-label="Color theme">
          {themeKeys.map((id) => (
            <button
              className="quiet"
              key={id}
              aria-pressed={theme === id}
              onClick={() => {
                setSelection(id);
                // Preserve the last choice even if several changes are made in quick succession.
                saves.current = saves.current.then(() => onSave(id));
                setOpen(false);
                button.current?.focus();
              }}
            >
              <span
                className="swatch"
                style={{
                  background: palettes[id].bg,
                  color: palettes[id].accent,
                }}
              >
                {palettes[id].dark ? <Moon size={14} /> : <Sun size={14} />}
              </span>
              {palettes[id].name}
              {id === theme && <Check size={16} />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function ErrorNotice({ children }: { children: ReactNode }) {
  return (
    <div role="alert" className="error">
      <AlertCircle size={17} />
      <span>{children}</span>
    </div>
  );
}

export function Dialog({
  label,
  onClose,
  className = "",
  children,
}: {
  label: string;
  onClose: () => void;
  className?: string;
  children: ReactNode;
}) {
  const node = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const modal = node.current!;
    modal.showModal();
    return () => modal.close();
  }, []);
  return (
    <dialog
      ref={node}
      aria-label={label}
      className={className}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="dialog-body">{children}</div>
    </dialog>
  );
}

export function Close({ onClick }: { onClick: () => void }) {
  return (
    <button className="icon quiet" aria-label="Close" onClick={onClick}>
      <X size={19} />
    </button>
  );
}

export function Confirm({
  title,
  text,
  action,
  onClose,
  onConfirm,
}: {
  title: string;
  text: string;
  action: string;
  onClose: () => void;
  onConfirm: () => Promise<void>;
}) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  async function confirm() {
    setSaving(true);
    try {
      await onConfirm();
      onClose();
    } catch (err) {
      setError(message(err));
      setSaving(false);
    }
  }
  return (
    <Dialog
      label={title}
      className="confirm"
      onClose={() => {
        if (!saving) onClose();
      }}
    >
      <h2>{title}</h2>
      <p>{text}</p>
      {error && <ErrorNotice>{error}</ErrorNotice>}
      <div className="form-buttons">
        <button onClick={onClose} disabled={saving}>
          Cancel
        </button>
        <button className="destructive" disabled={saving} onClick={confirm}>
          {action}
        </button>
      </div>
    </Dialog>
  );
}
