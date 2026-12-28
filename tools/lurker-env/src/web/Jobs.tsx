import { useState } from "react"
import {
  Ban,
  CheckCircle2,
  CircleAlert,
  CirclePause,
  CircleX,
  Clock3,
  Inbox,
  LoaderCircle,
  Play,
  Search,
  X,
} from "lucide-react"

import { active, address, kinds, retryable, statuses, type Status, type Job } from "./model"
import { kindIcons } from "./Run"

const statusIcons = {
  succeeded: CheckCircle2,
  aborted: Ban,
  running: LoaderCircle,
  queued: Clock3,
  paused: CirclePause,
  failed: CircleX,
  blocked: CircleAlert,
  interrupted: CircleAlert,
  aborting: LoaderCircle,
  pausing: LoaderCircle,
  resuming: LoaderCircle,
}

export function Badge({ status }: { status: Status }) {
  const Icon = statusIcons[status]
  const color = retryable(status)
    ? "red"
    : status === "succeeded"
      ? "green"
      : status === "paused" || status === "pausing"
        ? "amber"
        : active(status) && status !== "queued"
          ? "blue"
          : "muted"
  return (
    <span className={`badge ${color}`}>
      <Icon className={Icon === LoaderCircle ? "spin" : ""} />
      {statuses[status]}
    </span>
  )
}

export function Progress({ job }: { job: Job }) {
  const { current, total, detail } = job
  if (total && current !== null) {
    return (
      <span title={detail} className="progress">
        <progress max={total} value={current} aria-label={detail} />
        {current} / {total}
      </span>
    )
  }
  return (
    <span className="detail" title={detail}>
      {detail.split("\n")[0]}
    </span>
  )
}

export function duration(job: Job) {
  if (!job.started_at) return "—"
  const ms =
    (job.finished_at ? Date.parse(job.finished_at) : Date.now()) - Date.parse(job.started_at)
  const seconds = Math.max(0, Math.round(ms / 1000))
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  return minutes < 60
    ? `${minutes}m ${seconds % 60}s`
    : `${Math.floor(minutes / 60)}h ${minutes % 60}m`
}

function submitted(iso: string) {
  const date = new Date(iso)
  if (date.toDateString() === new Date().toDateString())
    return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
  return date.toLocaleDateString([], {
    month: "short",
    day: "numeric",
    ...(date.getFullYear() !== new Date().getFullYear() ? { year: "numeric" } : {}),
  })
}

const filters = {
  "All jobs": (_job: Job) => true,
  Active: (job: Job) => active(job.status),
  "Needs attention": (job: Job) => retryable(job.status),
  Finished: (job: Job) => job.status === "succeeded" || job.status === "aborted",
}
type Filter = keyof typeof filters

type Props = {
  jobs: Job[]
  canRun: boolean
  run: () => void
  selected?: string
  onSelect?: (job: Job) => void
}

export function Jobs({ jobs, canRun, run, selected, onSelect }: Props) {
  const [tab, setTab] = useState<Filter>("All jobs")
  const [query, setQuery] = useState("")
  const [limit, setLimit] = useState(50)
  const term = query.trim().toLowerCase()
  const matches = term
    ? jobs.filter((job) =>
        [
          job.host,
          job.kind,
          kinds[job.kind],
          job.status,
          job.id,
          job.run_id,
          job.platform,
          address(job),
        ].some((field) => field.toLowerCase().includes(term)),
      )
    : jobs
  const visible = matches.filter(filters[tab])
  return (
    <section className="jobs" aria-label="Job history">
      <div className="filters">
        <div className="tabs">
          {(Object.keys(filters) as Filter[]).map((key) => (
            <button
              key={key}
              aria-pressed={tab === key}
              onClick={() => {
                setTab(key)
                setLimit(50)
              }}
            >
              {key} <span>{matches.filter(filters[key]).length}</span>
            </button>
          ))}
        </div>
        <div className="search">
          <Search />
          <input
            aria-label="Search jobs"
            placeholder="Find a job or host"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setLimit(50)
            }}
          />
          {query && (
            <button className="icon" aria-label="Clear search" onClick={() => setQuery("")}>
              <X />
            </button>
          )}
        </div>
      </div>
      <div className="grid-scroll">
        {!visible.length ? (
          <div className="blank">
            <Inbox />
            <h2>{jobs.length ? "No matching jobs" : "No jobs yet"}</h2>
            {jobs.length ? (
              <button
                className="link"
                onClick={() => {
                  setTab("All jobs")
                  setQuery("")
                }}
              >
                Show all jobs
              </button>
            ) : (
              canRun && (
                <>
                  <p>Run Doctor to check the prerequisites on your hosts.</p>
                  <button className="secondary" onClick={run}>
                    <Play />
                    Run Doctor
                  </button>
                </>
              )
            )}
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Job</th>
                <th>Host</th>
                <th>Status</th>
                <th>Progress</th>
                <th>Duration</th>
                <th>Submitted</th>
              </tr>
            </thead>
            <tbody>
              {visible.slice(0, limit).map((job) => {
                const Icon = kindIcons[job.kind]
                const chosen = selected === job.id
                return (
                  <tr
                    key={job.id}
                    className={chosen ? "chosen" : ""}
                    onClick={() => onSelect?.(job)}
                  >
                    <td>
                      <span className="job-kind">
                        <Icon />
                        {onSelect ? (
                          <button
                            aria-label={`Inspect ${kinds[job.kind]} on ${job.host}, attempt ${job.attempt}`}
                            aria-pressed={chosen}
                          >
                            {kinds[job.kind]}
                          </button>
                        ) : (
                          kinds[job.kind]
                        )}
                        {job.attempt > 1 && <small>#{job.attempt}</small>}
                      </span>
                    </td>
                    <td title={job.host}>{job.host}</td>
                    <td>
                      <Badge status={job.status} />
                    </td>
                    <td>
                      <Progress job={job} />
                    </td>
                    <td>{duration(job)}</td>
                    <td>
                      <time
                        dateTime={job.created_at}
                        title={new Date(job.created_at).toLocaleString()}
                      >
                        {submitted(job.created_at)}
                      </time>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
        {visible.length > limit && (
          <button className="more link" onClick={() => setLimit(limit + 50)}>
            Show more jobs
          </button>
        )}
      </div>
    </section>
  )
}
