import { useState, type FormEvent } from "react"
import { Layers, Play, SquareTerminal, Stethoscope } from "lucide-react"
import type { Client } from "./api"
import { Dialog, Notice } from "./Dialog"
import { active, address, kinds, type Kind, type State } from "./model"

export const kindIcons = { doctor: Stethoscope, ansible: SquareTerminal, setup: Layers }

type Props = {
  client: Client
  state: State
  selected: string[]
  onClose: () => void
  onStart: (id: string) => void
}

export function RunDialog({ client, state, selected, onClose, onStart }: Props) {
  const [kind, setKind] = useState<Kind>("doctor")
  const [upgrade, setUpgrade] = useState(false)
  const [targets, setTargets] = useState(selected)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState("")
  const busy = new Set(state.jobs.filter((job) => active(job.status)).map((job) => job.host))
  const available = state.hosts.filter((host) => !busy.has(host.id))
  const descriptions = {
    doctor: "Check prerequisites without changing the host.",
    ansible: "Install dependencies with the package playbook.",
    setup: `Run Ansible, then prepare the native tools for ${state.source}.`,
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (saving || !targets.length) return
    setSaving(true)
    setError("")
    try {
      const [job] = await client.run(kind, targets, state.revision, kind !== "doctor" && upgrade)
      onStart(job.id)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog title="Run job" onClose={onClose} busy={saving}>
      <form onSubmit={submit}>
        <fieldset className="job-types" disabled={saving}>
          <legend>Job type</legend>
          {(Object.keys(kinds) as Kind[]).map((key) => {
            const Icon = kindIcons[key]
            return (
              <label className={key === kind ? "chosen" : ""} key={key}>
                <Icon />
                <span>
                  <strong>{kinds[key]}</strong>
                  {descriptions[key]}
                </span>
                <input
                  type="radio"
                  name="kind"
                  checked={key === kind}
                  onChange={() => setKind(key)}
                />
              </label>
            )
          })}
        </fieldset>
        {kind !== "doctor" && (
          <label className="upgrade">
            <input type="checkbox" checked={upgrade} onChange={() => setUpgrade(!upgrade)} />
            Upgrade all system packages before installation
          </label>
        )}
        <fieldset className="targets" disabled={saving}>
          <legend>Target hosts</legend>
          <div className="targets-heading">
            <strong>
              Target hosts <span className="count">{targets.length}</span>
            </strong>
            <button
              type="button"
              className="link"
              onClick={() =>
                setTargets(
                  targets.length === available.length ? [] : available.map((host) => host.id),
                )
              }
            >
              {targets.length === available.length ? "Clear" : "Select all available"}
            </button>
          </div>
          <div className="target-list">
            {available.map((host) => (
              <label key={host.id}>
                <input
                  type="checkbox"
                  checked={targets.includes(host.id)}
                  onChange={() =>
                    setTargets(
                      targets.includes(host.id)
                        ? targets.filter((id) => id !== host.id)
                        : [...targets, host.id],
                    )
                  }
                />
                <strong>{host.id}</strong>
                <span>{address(host)}</span>
              </label>
            ))}
          </div>
        </fieldset>
        {kind !== "doctor" && (
          <p className="hint">
            Only the selected hosts will be changed. Setup checks the site for duplicate machine
            identities first.
          </p>
        )}
        {error && <Notice>{error}</Notice>}
        <div className="form-actions">
          <button type="button" className="secondary push" disabled={saving} onClick={onClose}>
            Cancel
          </button>
          <button className="primary" type="submit" disabled={!targets.length || saving}>
            <Play />{" "}
            {saving
              ? "Submitting…"
              : `Run on ${targets.length} ${targets.length === 1 ? "host" : "hosts"}`}
          </button>
        </div>
      </form>
    </Dialog>
  )
}
