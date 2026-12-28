import { useCallback, useEffect, useRef, useState } from "react"
import {
  ArrowLeft,
  ClipboardCopy,
  FileText,
  LoaderCircle,
  Pause,
  Play,
  RotateCw,
  Square,
  Terminal,
} from "lucide-react"
import { api } from "./api"
import { Dialog } from "./Dialog"
import { JobStatus, Progress, SearchField, Status } from "./Jobs"
import { variantName } from "./Matrix"
import { dateText, explain, finished, label, plural } from "./model"
import type { Action, CaseResult, Detail } from "./model"
import { useResource } from "./useResource"

const actions = {
  pause: { title: "Pause", Icon: Pause },
  resume: { title: "Resume", Icon: Play },
  abort: { title: "Abort", Icon: Square },
  collect: { title: "Resume collection", Icon: RotateCw },
  retry: { title: "Retry job", Icon: RotateCw },
}

function confirmation(action: Action, job: Detail) {
  if (action === "collect") {
    return (
      "Resume collection for the entire round on " +
      job.round_hosts.join(", ") +
      "? Unstarted jobs may begin."
    )
  }
  if (action === "retry") {
    return job.build_file
      ? "Run the same cases on this host using the saved copy of " + job.build_file + "?"
      : "Start a new job for this host with the original build and selected cases?"
  }
  if (job.status === "interrupted") {
    return "Stop only this host without launching its peers? Resume collection to verify cleanup."
  }
  return "Stop this host after its current case and keep partial results?"
}

function LiveLog({ text }: { text: string }) {
  const element = useRef<HTMLPreElement>(null)
  const follow = useRef(true)
  useEffect(() => {
    const node = element.current
    if (node && follow.current) node.scrollTop = node.scrollHeight
  }, [text])
  return (
    <pre
      className="log-output"
      tabIndex={0}
      ref={element}
      onScroll={(e) => {
        const node = e.currentTarget
        follow.current = node.scrollHeight - node.clientHeight - node.scrollTop < 14
      }}
    >
      {text}
    </pre>
  )
}

function CaseLog({ id, item, back }: { id: string; item: CaseResult; back: () => void }) {
  const load = useCallback((signal: AbortSignal) => api.log(id, item.key, signal), [id, item.key])
  const { data, error } = useResource(item.key, load, 0)
  return (
    <div className="case-log">
      <button onClick={back} className="subtle">
        <ArrowLeft size={15} />
        Back to results
      </button>
      <div>
        <h3>
          {item.id} · {item.title}
        </h3>
        <small className="mono">{item.key}</small>
      </div>
      {error ? (
        <p role="alert" className="negative">
          {error}
        </p>
      ) : data !== undefined ? (
        <pre className="log-output" tabIndex={0}>
          {data.startsWith(item.key + "\n") ? data.slice(item.key.length + 1) : data}
        </pre>
      ) : (
        <p>Loading log…</p>
      )}
    </div>
  )
}

function Cases({ job }: { job: Detail }) {
  const [query, setQuery] = useState("")
  const [selectedKey, setSelected] = useState<string | null>(null)
  const selected = job.cases.find((item) => item.key === selectedKey)
  const [issues, setIssues] = useState(false)
  const cases = job.cases.filter(
    (item) =>
      (!issues || ["FAIL", "ERROR", "BLOCKED", "NOT RUN"].includes(item.status)) &&
      [item.key, item.status, item.title, item.diagnosis ?? "", item.reason].some((text) =>
        text.toLowerCase().includes(query.trim().toLowerCase()),
      ),
  )
  if (selected?.log && job.report)
    return <CaseLog key={selected.log} id={job.id} item={selected} back={() => setSelected(null)} />
  return (
    <>
      <div className="toolbar">
        <SearchField value={query} setValue={setQuery} placeholder="Search results" />
        <label className="check">
          <input type="checkbox" checked={issues} onChange={(e) => setIssues(e.target.checked)} />
          Issues only
        </label>
      </div>
      {!cases.length && <p>No matching results.</p>}
      <ul className="cases">
        {cases.map((item) => {
          const description = item.diagnosis || item.detail || item.first_step || item.reason
          return (
            <li key={item.key}>
              <div className="case-head">
                <Status status={item.status} />
                <span>
                  {item.operation
                    ? "Package operation"
                    : item.duration_ms != null
                      ? (item.duration_ms / 1000).toFixed(2) + "s"
                      : ""}
                </span>
                {item.log && job.report && (
                  <button
                    className="subtle"
                    onClick={() => setSelected(item.key)}
                    aria-label={"View log for " + item.key}
                  >
                    <FileText size={14} />
                    Log
                  </button>
                )}
              </div>
              <div title={item.key}>
                <strong>
                  <code>{item.id}</code> {item.title}
                </strong>
                <small>{variantName(item.key.slice(item.key.indexOf("/") + 1))}</small>
              </div>
              {description && !["PASS", "NOT APPLICABLE"].includes(item.status) && <p>{description}</p>}
              {item.status === "NOT APPLICABLE" && <p>{item.detail || item.reason}</p>}
            </li>
          )
        })}
      </ul>
    </>
  )
}

function Info({ job }: { job: Detail }) {
  const [copy, setCopy] = useState("")
  const facts = [
    ["Job ID", job.id],
    [job.build_file ? "Build file" : "Build", job.build_file ?? job.build],
    ["Package size", job.package_bytes ? plural(job.package_bytes, "byte") : undefined],
    ["SSH alias", job.ssh],
    ["Submitted", job.created],
    ["Deadline", job.deadline],
    ["Started", job.started],
    ["Ended", job.ended],
    ["Cleanup", job.cleanup],
    ["Previous job", job.retry_of],
    ["Suite commit", job.suite_commit],
    ["Package SHA-256", job.package],
    ["Report on coordinator", job.report],
  ]
  return (
    <div className="facts">
      {facts.map(
        ([name, value]) =>
          value && (
            <div key={name}>
              <span>{name}</span>
              <code>{value}</code>
              <button
                className="icon"
                aria-label={"Copy " + name}
                onClick={() => {
                  void navigator.clipboard.writeText(value).then(
                    () => setCopy(name + " copied"),
                    () => setCopy("Copy unavailable"),
                  )
                }}
              >
                <ClipboardCopy size={15} />
              </button>
            </div>
          ),
      )}
      {copy && <small role="status">{copy}</small>}
    </div>
  )
}

type Props = {
  id: string
  close: () => void
  refresh: number
  offline: boolean
  changed: (message: string, nextId?: string) => void
}
export function Inspector({ id, close, refresh, offline, changed }: Props) {
  const load = useCallback((signal: AbortSignal) => api.job(id, signal), [id])
  const { data: job, error } = useResource(id, load, refresh, 2500)
  const [tab, setTab] = useState<string | null>(null)
  const [confirm, setConfirm] = useState<Action | null>(null)
  const [pending, setPending] = useState<Action | null>(null)
  const [issue, setIssue] = useState("")
  const active = tab ?? (job?.cases.length ? "Results" : "Live log")
  async function control(action: Action) {
    if (pending) return
    if (["abort", "retry", "collect"].includes(action) && confirm !== action) {
      setConfirm(action)
      return
    }
    setIssue("")
    setPending(action)
    try {
      const [updated] = await api.control(id, action)
      setConfirm(null)
      changed(
        action === "retry"
          ? "Retry submitted"
          : action === "collect"
            ? "Collection resumed"
            : label(action) + " requested",
        action === "retry" ? updated?.id : undefined,
      )
    } catch (e) {
      setIssue(explain(e))
    } finally {
      setPending(null)
    }
  }
  return (
    <Dialog
      title={job ? job.host + " · " + job.label : "Job details"}
      onClose={close}
      pending={!!pending}
      drawer
    >
      {error && (
        <p className="negative" role="alert">
          {error}
        </p>
      )}
      {!job && !error && (
        <div className="empty spin">
          <LoaderCircle />
          Loading job…
        </div>
      )}
      {job && (
        <>
          <div className="job-summary">
            <div className="toolbar">
              <JobStatus job={job} />
              <span>
                {job.platform} · {dateText(job.created)}
              </span>
            </div>
            <Progress job={job} />
            <small>{plural(job.selected, "selected case")} · Includes package setup and restoration</small>
            {job.current && <p className="mono">{job.current}</p>}
            {job.last_key && (
              <p>
                Last result · {job.last_status} · <code>{job.last_key}</code>
              </p>
            )}
            {job.updated && <small>Last observation {dateText(job.updated)}</small>}
            {job.message && <p className="job-message">{job.message}</p>}
            {job.recovery_required && (
              <p className="warning">
                Native cleanup is unresolved. Check the report and recover the host before retrying.
              </p>
            )}
            {job.status === "pausing" && (
              <p>Waiting for the next safe case boundary. Restoration continues when needed.</p>
            )}
            {job.status === "paused" && <p>The deadline stays at {dateText(job.deadline)}.</p>}
          </div>
          {job.actions.length > 0 && (
            <div className="controls">
              {confirm && job.actions.includes(confirm) ? (
                <>
                  <p>{confirmation(confirm, job)}</p>
                  <button className="subtle" disabled={!!pending} onClick={() => setConfirm(null)}>
                    Cancel
                  </button>
                  <button
                    className={confirm === "abort" ? "destructive" : "primary"}
                    disabled={!!pending || offline || !!error}
                    onClick={() => void control(confirm)}
                  >
                    {confirm === "collect" ? "Confirm collection" : "Confirm " + confirm}
                  </button>
                </>
              ) : (
                job.actions.map((action) => {
                  const { title, Icon } = actions[action]
                  return (
                    <button
                      key={action}
                      className={action === "abort" ? "subtle negative" : "primary"}
                      disabled={!!pending || offline || !!error}
                      onClick={() => void control(action)}
                    >
                      <Icon size={15} />
                      {pending === action ? "Sending…" : title}
                    </button>
                  )
                })
              )}
            </div>
          )}
          {issue && (
            <p className="negative" role="alert">
              {issue}
            </p>
          )}
          <div className="filters inspector-tabs">
            {["Live log", "Results", "Details"].map((name) => (
              <button key={name} aria-pressed={active === name} onClick={() => setTab(name)}>
                {name === "Live log" && <Terminal size={15} />}
                {name}
                {name === "Results" && <span>{job.cases.length}</span>}
              </button>
            ))}
          </div>
          {active === "Results" &&
            (job.cases.length ? (
              <Cases job={job} />
            ) : (
              <p>Results appear after the coordinator publishes the verified report.</p>
            ))}
          {active === "Live log" &&
            (job.log.length ? (
              <LiveLog text={job.log.join("\n")} />
            ) : (
              <p>
                {finished(job)
                  ? "No coordinator output retained for this host."
                  : "Waiting for coordinator output…"}
              </p>
            ))}
          {active === "Details" && <Info job={job} />}
        </>
      )}
    </Dialog>
  )
}
