import { useState, type FormEvent } from "react"
import { ChevronDown, Pencil, Plus, Server, Trash2 } from "lucide-react"

import type { Client } from "./api"
import { Dialog, Notice } from "./Dialog"
import { active, address, platforms, type Host, type Settings, type State } from "./model"

export type Edit = { host?: Host; revision: string }

type EditorProps = {
  edit: Edit
  client: Client
  profiles: string[]
  onClose: () => void
  onSave: (added?: string) => void
  welcome?: boolean
}

export function Editor({ edit, client, profiles, onClose, onSave, welcome = false }: EditorProps) {
  const { host, revision } = edit
  const [remove, setRemove] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const [profile, setProfile] = useState(host?.platform || "")
  const title = remove ? "Remove SSH host?" : host ? "Edit SSH host" : "Add SSH host"

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const data = new FormData(event.currentTarget)
    const text = (key: string) => String(data.get(key) || "").trim()
    const id = host?.id ?? text("id")
    setError("")
    setBusy(true)
    try {
      if (remove) {
        await client.host("remove", id, revision)
      } else {
        const fields: Settings = {
          ssh: text("ssh"),
          platform: text("platform"),
          user: text("user"),
          port: text("port") ? Number(text("port")) : null,
        }
        if (text("output_root")) fields.output_root = text("output_root")
        if (text("build_jobs")) fields.build_jobs = Number(text("build_jobs"))
        // Keep inherited defaults and custom settings intact on untouched fields.
        if (host) {
          for (const key of Object.keys(fields) as (keyof Settings)[]) {
            if (host[key] === fields[key]) delete fields[key]
          }
        }
        await client.host(host ? "edit" : "add", id, revision, fields)
      }
      onSave(host ? undefined : id)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const form = (
    <form onSubmit={save} className="editor">
      {remove ? (
        <p>
          Remove <strong>{host?.id}</strong> from this inventory? Past jobs and logs will stay
          available. The remote machine will be unchanged.
        </p>
      ) : (
        <fieldset disabled={busy} className="fields">
          <label>
            Host ID
            <input
              autoFocus={!host}
              name="id"
              pattern={"[a-z0-9][a-z0-9_\\-]{0,62}"}
              title="Lowercase letters, digits, hyphens or underscores"
              required
              placeholder="build-01"
              readOnly={!!host}
              defaultValue={host?.id}
            />
          </label>
          <label>
            Platform
            <select
              required
              name="platform"
              value={profile}
              onChange={(e) => setProfile(e.target.value)}
            >
              <option value="" disabled>
                Select platform
              </option>
              {profiles.map((p) => (
                <option key={p} value={p}>
                  {platforms[p] ?? p}
                </option>
              ))}
            </select>
          </label>
          <label className="full">
            SSH alias or address
            <input
              name="ssh"
              autoFocus={!!host}
              required
              placeholder="build-01.example.org"
              spellCheck={false}
              defaultValue={host?.ssh}
            />
          </label>
          <label>
            SSH user
            <input
              name="user"
              placeholder="SSH default"
              autoComplete="off"
              defaultValue={host?.user}
            />
          </label>
          <label>
            Port
            <input
              name="port"
              placeholder="SSH default"
              type="number"
              min={1}
              max={65535}
              defaultValue={host?.port ?? ""}
            />
          </label>
          <details className="full advanced">
            <summary>
              <ChevronDown size={15} />
              Setup options
            </summary>
            <label>
              Remote workspace
              <input
                name="output_root"
                placeholder="Site default"
                required={!!host}
                defaultValue={host?.output_root}
              />
            </label>
            <label>
              Parallel build jobs
              <input
                name="build_jobs"
                placeholder="Site default"
                type="number"
                min={1}
                required={!!host}
                defaultValue={host?.build_jobs}
              />
            </label>
          </details>
        </fieldset>
      )}
      {error && <Notice>{error}</Notice>}
      <div className="form-actions">
        {host && !remove && (
          <button
            className="quiet danger"
            disabled={busy}
            type="button"
            onClick={() => {
              setError("")
              setRemove(true)
            }}
          >
            <Trash2 />
            Remove
          </button>
        )}
        {!welcome && (
          <button type="button" disabled={busy} className="secondary push" onClick={onClose}>
            Cancel
          </button>
        )}
        <button type="submit" disabled={busy} className={remove ? "destructive" : "primary"}>
          {!host && <Plus />}
          {busy ? "Saving…" : remove ? "Remove host" : host ? "Save changes" : "Add host"}
        </button>
      </div>
    </form>
  )
  return welcome ? (
    form
  ) : (
    <Dialog title={title} onClose={onClose} busy={busy}>
      {form}
    </Dialog>
  )
}

type InventoryProps = {
  state: State
  onEdit: (edit: Edit) => void
  selected: string[]
  onSelect: (value: string[]) => void
}

export function Inventory({ state, onEdit, selected, onSelect }: InventoryProps) {
  const [open, setOpen] = useState(false)
  const { hosts, revision, jobs } = state
  const busy = new Set(jobs.filter((j) => active(j.status)).map((j) => j.host))
  const available = hosts.map((h) => h.id).filter((id) => !busy.has(id))
  const all = available.length > 0 && available.every((id) => selected.includes(id))
  return (
    <aside aria-label="Host inventory" className={open ? "open" : ""}>
      <div className="host-heading">
        <h2>
          SSH hosts <span className="count">{hosts.length}</span>
        </h2>
        <button
          className="icon add"
          aria-label="Add SSH host"
          title="Add SSH host"
          onClick={() => onEdit({ revision })}
        >
          <Plus />
        </button>
        <button className="quiet toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
          {selected.length} selected <ChevronDown />
        </button>
      </div>
      <div className="host-selector">
        <label className="all-hosts">
          <input
            type="checkbox"
            checked={all}
            ref={(el) => {
              if (el) el.indeterminate = !all && selected.length > 0
            }}
            disabled={!available.length}
            onChange={() => onSelect(all ? [] : available)}
          />
          {busy.size ? "All available hosts" : "All hosts"}
        </label>
        <div className="host-list">
          {hosts.map((host) => {
            const isBusy = busy.has(host.id)
            const checked = selected.includes(host.id)
            return (
              <div key={host.id} className={`host-row${checked ? " chosen" : ""}`}>
                <label title={isBusy ? "Job in progress" : address(host)}>
                  <input
                    type="checkbox"
                    aria-label={`Select ${host.id}`}
                    checked={checked}
                    disabled={isBusy}
                    onChange={() =>
                      onSelect(
                        checked ? selected.filter((id) => id !== host.id) : [...selected, host.id],
                      )
                    }
                  />
                  <span className="host-info">
                    <strong>{host.id}</strong>
                    <span>
                      {platforms[host.platform] ?? host.platform} · {address(host)}
                    </span>
                  </span>
                </label>
                <button
                  className="icon"
                  aria-label={`Edit ${host.id}`}
                  title={isBusy ? "Finish the active job before editing" : "Edit host"}
                  disabled={isBusy}
                  onClick={() => onEdit({ revision, host })}
                >
                  <Pencil />
                </button>
              </div>
            )
          })}
          {!hosts.length && <p className="empty-list">No hosts configured.</p>}
        </div>
        <div className="host-footer">
          <Server /> {selected.length} of {hosts.length} selected
        </div>
      </div>
    </aside>
  )
}
