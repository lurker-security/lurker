import { useState } from "react"
import { ArrowUpRight, Pencil, Plus, Server, ServerCog, Trash2 } from "lucide-react"
import { api } from "./api"
import { Dialog } from "./Dialog"
import { explain, plural } from "./model"
import type { Host, Overview } from "./model"

export type HostChange = { action: "add" | "edit" | "remove"; host?: Host; revision: string }
type Props = { data: Overview; edit: (change: HostChange) => void; offline: boolean }

export function AddHost({ data, edit, offline }: Props) {
  return (
    <button
      className="primary"
      disabled={offline}
      onClick={() => edit({ action: "add", revision: data.revision })}
    >
      <Plus size={17} />
      Add SSH host
    </button>
  )
}

export function NoHosts(props: Props) {
  return (
    <div className="empty first-host">
      <ServerCog size={34} />
      <h2>Connect your first host</h2>
      <p>
        Choose a platform and an existing SSH alias. The coordinator contacts a host only when you run tests.
      </p>
      <AddHost {...props} />
    </div>
  )
}

export function Hosts(props: Props & { inspect: (id: string) => void }) {
  const { data, edit, offline } = props
  return (
    <>
      <div className="title">
        <h1>SSH hosts</h1>
        {data.hosts.length > 0 && <AddHost {...props} />}
      </div>
      {!data.hosts.length ? (
        <NoHosts {...props} />
      ) : (
        <>
          <div className="table-frame">
            <table className="hosts">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>SSH alias</th>
                  <th>Remote workspace</th>
                  <th>Availability</th>
                  <th aria-label="Host actions" />
                </tr>
              </thead>
              <tbody>
                {data.hosts.map((host) => {
                  const reservation = host.reserved_by
                  const locked = !!reservation
                  return (
                    <tr key={host.id}>
                      <td>
                        <div className="identity">
                          <Server size={18} />
                          <div>
                            <strong>{host.id}</strong>
                            <small>{host.platform}</small>
                          </div>
                        </div>
                      </td>
                      <td className="mono alias">{host.ssh}</td>
                      <td className="workspace">
                        <span className="mono">{host.output_root}</span>
                        {host.test_in_home && <small>Test in login home</small>}
                      </td>
                      <td className="availability">
                        {reservation ? (
                          <button
                            className="warning"
                            aria-label={"View job on " + host.id}
                            onClick={() => props.inspect(reservation)}
                          >
                            Reserved <ArrowUpRight size={15} />
                          </button>
                        ) : (
                          <span className="muted">Idle</span>
                        )}
                      </td>
                      <td className="host-actions">
                        <div>
                          <button
                            className="icon"
                            disabled={offline || locked}
                            title={locked ? "Resolve this host’s job before editing" : "Edit host"}
                            aria-label={"Edit " + host.id}
                            onClick={() => edit({ action: "edit", host, revision: data.revision })}
                          >
                            <Pencil size={16} />
                          </button>
                          <button
                            className="icon remove"
                            disabled={offline || locked}
                            title={locked ? "Resolve this host’s job before removing" : "Remove host"}
                            aria-label={"Remove " + host.id}
                            onClick={() => edit({ action: "remove", host, revision: data.revision })}
                          >
                            <Trash2 size={16} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          <p className="footnote">
            {plural(data.hosts.length, "host")} · Up to {data.parallel_hosts} in parallel. Reserved hosts have
            an active or unresolved job.
          </p>
        </>
      )}
    </>
  )
}

export function HostEditor({
  change,
  data,
  close,
  saved,
}: {
  change: HostChange
  data: Overview
  close: () => void
  saved: (message: string) => void
}) {
  const { host, action, revision } = change
  const [name, setName] = useState(host?.id ?? "")
  const [target, setTarget] = useState(host?.target ?? "")
  const [ssh, setSsh] = useState(host?.ssh ?? "")
  const [output, setOutput] = useState(host?.output_root ?? "")
  const [home, setHome] = useState(host?.test_in_home ?? false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const remove = action === "remove"
  const title = remove ? "Remove " + name + "?" : host ? "Edit " + name : "Add SSH host"
  async function submit() {
    if (pending) return
    setPending(true)
    setError("")
    try {
      const id = name.trim()
      await api.host(
        action,
        id,
        remove ? {} : { target, ssh: ssh.trim(), output_root: output.trim(), test_in_home: home },
        revision,
      )
      saved(id + { add: " added", edit: " updated", remove: " removed" }[action])
    } catch (e) {
      setError(explain(e))
      setPending(false)
    }
  }
  return (
    <Dialog title={title} onClose={close} pending={pending}>
      <form
        onSubmit={(event) => {
          event.preventDefault()
          void submit()
        }}
      >
        {remove ? (
          <p>
            Remove <strong>{host?.ssh}</strong> from this inventory? Its job history and remote files will
            stay in place.
          </p>
        ) : (
          <>
            <div className="field-pair">
              <label>
                Host ID
                <input
                  required
                  autoFocus={!host}
                  disabled={!!host}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="lab-01"
                  autoCapitalize="none"
                  spellCheck={false}
                  pattern="[a-z](?:[a-z0-9_]|-){0,39}"
                  maxLength={40}
                  title="Start with a lowercase letter. Use lowercase letters, digits, underscores or hyphens."
                />
              </label>
              <label>
                Platform
                <select required disabled={!!host} value={target} onChange={(e) => setTarget(e.target.value)}>
                  <option disabled value="">
                    Choose platform
                  </option>
                  {Object.entries(data.targets).map(([id, name]) => (
                    <option key={id} value={id}>
                      {name}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <label>
              SSH alias
              <input
                required
                autoFocus={!!host}
                value={ssh}
                onChange={(e) => setSsh(e.target.value)}
                placeholder="qa-debian or user@host"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={512}
              />
              <small>Use your existing OpenSSH configuration.</small>
            </label>
            <label>
              Remote workspace
              <input
                required
                value={output}
                onChange={(e) => setOutput(e.target.value)}
                placeholder="/srv/build/lurker/workspace"
                spellCheck={false}
                maxLength={512}
              />
              <small>Dedicated output directory on this host. Start with / or ~/.</small>
            </label>
            <label className="check">
              <input type="checkbox" checked={home} onChange={(e) => setHome(e.target.checked)} />
              Run tests in the login home
            </label>
          </>
        )}
        {error && (
          <p className="negative" role="alert">
            {error}
          </p>
        )}
        <div className="dialog-actions">
          <button type="button" className="subtle" onClick={close} disabled={pending}>
            Cancel
          </button>
          <button className={remove ? "destructive" : "primary"} disabled={pending} type="submit">
            {pending ? "Saving…" : remove ? "Remove host" : host ? "Save changes" : "Add host"}
          </button>
        </div>
      </form>
    </Dialog>
  )
}
