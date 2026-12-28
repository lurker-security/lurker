import { useState } from "react"
import type { FormEvent } from "react"
import { ArrowRight, CircleAlert, FileLock2, Folder, FolderOpen } from "lucide-react"
import { api } from "./api"
import { explain } from "./model"

type Props = {
  config: string
  offline: boolean
  created: () => void
}

export function Setup({ config, offline, created }: Props) {
  const [root, setRoot] = useState("")
  const [parallel, setParallel] = useState(11)
  const [pending, setPending] = useState(false)
  const [issue, setIssue] = useState("")
  async function save(event: FormEvent) {
    event.preventDefault()
    if (pending || offline || !root.trim()) return
    setPending(true)
    setIssue("")
    try {
      await api.setup(root.trim(), parallel)
      created()
    } catch (error) {
      setIssue(explain(error))
      setPending(false)
    }
  }

  return (
    <section className="setup" aria-labelledby="setup-title">
      <form onSubmit={save}>
        <div>
          <h1 id="setup-title">Set up the coordinator</h1>
          <p>Choose the local workspace for your test runs. You can add SSH hosts next.</p>
        </div>
        <label>
          Coordinator workspace
          <input
            autoComplete="off"
            placeholder="/srv/build/lurker/workspace"
            value={root}
            maxLength={4096}
            onChange={(event) => setRoot(event.target.value)}
            required
            disabled={pending}
            aria-describedby="root-help"
          />
        </label>
        <small id="root-help">
          Use the private directory that contains your published packages. A missing directory will be
          created.
        </small>
        <label>
          Parallel hosts
          <select
            disabled={pending}
            value={parallel}
            onChange={(event) => setParallel(Number(event.target.value))}
          >
            {Array.from({ length: 11 }, (_, i) => (
              <option key={i + 1} value={i + 1}>
                {i + 1}
              </option>
            ))}
          </select>
        </label>
        {issue && (
          <div role="alert" className="alert">
            <CircleAlert size={17} />
            <span>{issue}</span>
          </div>
        )}
        <button className="primary" disabled={pending || offline || !root.trim()}>
          {pending ? "Creating inventory…" : "Create inventory"}
          <ArrowRight size={17} />
        </button>
      </form>
      <aside aria-label="Local files">
        <h2>
          <FolderOpen size={19} /> Workspace
        </h2>
        <code>{root.trim() || "Your local directory"}</code>
        <ul>
          <li>
            <Folder size={17} />
            <div>
              packages/<small>Published builds</small>
            </div>
          </li>
          <li>
            <Folder size={17} />
            <div>
              test/<small>Jobs, logs and reports</small>
            </div>
          </li>
        </ul>
        <h2>
          <FileLock2 size={18} /> Private inventory
        </h2>
        <code>{config}</code>
        <p>Already have a site file? Copy it to this path and refresh the page.</p>
      </aside>
    </section>
  )
}
