import { useEffect, useState } from "react"
import {
  Maximize2,
  Minimize2,
  Pause,
  Play,
  RotateCw,
  Unplug,
  Square,
  SquareTerminal,
  X,
} from "lucide-react"

import type { Client } from "./api"
import { Dialog, Notice } from "./Dialog"
import { Badge } from "./Jobs"
import { Log } from "./Log"
import {
  actions,
  active,
  address,
  kinds,
  platforms,
  retryable,
  type Control,
  type Issue,
  type Job,
} from "./model"

type Props = {
  client: Client
  job: Job
  onClose: () => void
  onChange: (id: string) => void
  expanded: boolean
  toggleExpanded: () => void
}

const icons = { pause: Pause, resume: Play, retry: RotateCw, abort: Square, reconnect: Unplug }
const labels = {
  pause: "Pause",
  resume: "Resume",
  retry: "Retry",
  abort: "Abort",
  reconnect: "Reconnect",
}

function Findings({ client, id }: { client: Client; id: string }) {
  const [issues, setIssues] = useState<Issue[]>()
  const [error, setError] = useState("")
  useEffect(() => {
    const request = new AbortController()
    const { signal } = request
    client
      .issues(id, signal)
      .then((rows) => {
        if (!signal.aborted) setIssues(rows)
      })
      .catch((err: Error) => {
        if (!signal.aborted) setError(err.message)
      })
    return () => request.abort()
  }, [client, id])
  if (error) return <Notice>Could not read the checklist. {error}</Notice>
  if (!issues) return <p role="status">Reading checklist…</p>
  return (
    <>
      <CheckList issues={issues.filter((issue) => issue.status !== "unchecked")} />
      <CheckList issues={issues.filter((issue) => issue.status === "unchecked")} unchecked />
    </>
  )
}

function CheckList({ issues, unchecked = false }: { issues: Issue[]; unchecked?: boolean }) {
  if (!issues.length) return null
  return (
    <details className="findings" open={!unchecked}>
      <summary>
        {unchecked ? "Unchecked" : "Checks needing attention"} ({issues.length})
      </summary>
      <ul>
        {issues.map((issue, index) => (
          <li key={index}>
            <div>
              <strong>
                {issue.section} · {issue.name}
              </strong>
              {!unchecked && <span className="red">{issue.status}</span>}
            </div>
            {issue.required && <p>Required {issue.required}</p>}
            {issue.found && issue.found !== issue.status && <p>Found {issue.found}</p>}
            {issue.action && <p className="remedy">{issue.action}</p>}
          </li>
        ))}
      </ul>
    </details>
  )
}

function Details({ client, job }: { client: Client; job: Job }) {
  const date = (stamp: string | null) => (stamp ? new Date(stamp).toLocaleString() : "—")
  const facts = [
    ["Job ID", job.id],
    ["Attempt", String(job.attempt)],
    ["Platform", platforms[job.platform]],
    ["SSH target", address(job)],
    ["Submitted", date(job.created_at)],
    ["Started", date(job.started_at)],
    ["Finished", date(job.finished_at)],
    ["Exit code", job.code?.toString() ?? "—"],
    ["Run ID", job.run_id],
    ...(job.kind !== "doctor" ? [["Package upgrade", job.upgrade ? "Yes" : "No"]] : []),
    ...(job.commit ? [["Source commit", job.commit]] : []),
    ...(job.retry_of ? [["Previous attempt", job.retry_of]] : []),
  ]
  return (
    <div className="metadata">
      <p>{job.detail}</p>
      {retryable(job.status) && <Findings key={job.id} client={client} id={job.id} />}
      <dl>
        {facts.map(([key, value]) => (
          <div key={key}>
            <dt>{key}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

export function Inspector({ client, job, onClose, onChange, expanded, toggleExpanded }: Props) {
  const [details, setDetails] = useState(false)
  const [confirm, setConfirm] = useState<Control>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const pending = ["pausing", "resuming", "aborting"].includes(job.status)
  async function send(action: Control) {
    if (busy) return
    setBusy(true)
    setError("")
    try {
      const updated = await client.control(job.id, action)
      setConfirm(undefined)
      onChange(updated.id)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }
  function request(action: Control) {
    setError("")
    if (action === "abort" || action === "retry") setConfirm(action)
    else void send(action)
  }
  return (
    <section className="inspector" aria-label="Selected job">
      <div className="inspector-heading">
        <h2>
          <SquareTerminal />
          {job.host} <span>/</span> {kinds[job.kind]}
        </h2>
        <Badge status={job.status} />
        <div className="controls">
          {actions(job.status, job.can_reconnect).map((action) => {
            const Icon = icons[action]
            return (
              <button
                key={action}
                disabled={busy}
                className={action === "abort" ? "secondary danger" : "secondary"}
                onClick={() => request(action)}
              >
                <Icon />
                {labels[action]}
              </button>
            )
          })}
          <button
            className="icon"
            aria-label={expanded ? "Restore job panel" : "Expand job panel"}
            onClick={toggleExpanded}
          >
            {expanded ? <Minimize2 /> : <Maximize2 />}
          </button>
          <button className="icon" aria-label="Close job panel" onClick={onClose}>
            <X />
          </button>
        </div>
      </div>
      {pending && (
        <p className="note">
          Waiting for the next safe checkpoint. The current step may take several minutes.
        </p>
      )}
      {job.can_reconnect ? (
        <p className="note">
          Contact lost. Reconnect to check the original worker and restore its controls.
        </p>
      ) : (
        job.lock_retained &&
        !active(job.status) && (
          <p className="note">A host lock may remain. Check operation {job.id} before retrying.</p>
        )
      )}
      {error && !confirm && <Notice>{error}</Notice>}
      <div className="inspector-tabs tabs">
        <button aria-pressed={!details} onClick={() => setDetails(false)}>
          Log
        </button>
        <button aria-pressed={details} onClick={() => setDetails(true)}>
          Details
        </button>
        <span title={job.detail}>{job.detail.split("\n")[0]}</span>
      </div>
      {details ? <Details job={job} client={client} /> : <Log client={client} job={job} />}
      {confirm && (
        <Dialog
          title={`${labels[confirm]} ${kinds[job.kind]}?`}
          busy={busy}
          onClose={() => {
            setConfirm(undefined)
            setError("")
          }}
        >
          <p>
            <strong>{job.host}</strong> · Attempt {job.attempt}
          </p>
          <p>
            {confirm === "abort"
              ? "The job will stop at the next safe checkpoint. Changes already made on the host will remain."
              : `A new attempt will use the original job settings${job.upgrade ? ", including a system package upgrade" : ""}. The previous log will remain available.`}
          </p>
          {job.lock_retained && (
            <p className="note">
              Verify that the previous operation is no longer running before retrying.
            </p>
          )}
          {error && <Notice>{error}</Notice>}
          <div className="form-actions">
            <button
              disabled={busy}
              className="secondary push"
              onClick={() => {
                setConfirm(undefined)
                setError("")
              }}
            >
              Cancel
            </button>
            <button
              disabled={busy}
              className={confirm === "abort" ? "destructive" : "primary"}
              onClick={() => send(confirm)}
            >
              {labels[confirm]} job
            </button>
          </div>
        </Dialog>
      )}
    </section>
  )
}
