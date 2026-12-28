import { useState } from "react"
import {
  Activity,
  Ban,
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CirclePause,
  CircleX,
  Clock3,
  ChevronRight,
  LoaderCircle,
  Search,
  Server,
  X,
} from "lucide-react"
import { buildName, dateText, group, label, plural } from "./model"
import type { Job } from "./model"

export function Status({ status }: { status: string }) {
  const normalized = status.toLowerCase()
  const [Icon, tone] = ["passed", "pass"].includes(normalized)
    ? [CircleCheck, "positive"]
    : ["failed", "fail", "error"].includes(normalized)
      ? [CircleX, "negative"]
      : ["paused", "pausing"].includes(normalized)
        ? [CirclePause, "warning"]
        : ["incomplete", "interrupted", "blocked", "aborting"].includes(normalized)
          ? [CircleAlert, "warning"]
          : ["aborted", "not run", "not applicable"].includes(normalized)
            ? [Ban, "muted"]
            : normalized === "queued"
              ? [Clock3, "muted"]
              : ["preparing", "resuming", "collecting"].includes(normalized)
                ? [LoaderCircle, "accent spin"]
                : normalized === "running"
                  ? [Activity, "accent"]
                  : [CircleDashed, "muted"]
  return (
    <span className={"status " + tone}>
      <Icon size={16} />
      {label(status)}
    </span>
  )
}

export function JobStatus({ job }: { job: Job }) {
  if (!job.host_status) return <Status status={job.status} />
  return (
    <div className="host-outcome">
      <Status status={job.host_status} />
      <small>Round {job.status}</small>
    </div>
  )
}

export function Progress({ job }: { job: Job }) {
  return (
    <div className={"progress " + (job.host_status ?? job.status)}>
      <progress value={job.completed} max={job.planned} aria-label={job.host + " progress"} />
      <span>
        {job.completed} / {job.planned}
      </span>
    </div>
  )
}

export function SearchField({
  value,
  setValue,
  placeholder,
}: {
  value: string
  setValue: (s: string) => void
  placeholder: string
}) {
  return (
    <div className="search">
      <Search size={16} />
      <input
        type="search"
        placeholder={placeholder}
        aria-label={placeholder}
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      {value && (
        <button className="icon" aria-label="Clear search" onClick={() => setValue("")}>
          <X size={14} />
        </button>
      )}
    </div>
  )
}

const batchSize = 50

const filters = [
  ["all", "All jobs"],
  ["active", "Active"],
  ["passed", "Passed"],
  ["attention", "Needs attention"],
] as const

export function Jobs({ jobs, inspect }: { jobs: Job[]; inspect: (id: string) => void }) {
  const [filter, setFilter] = useState<string>("all")
  const [query, setQuery] = useState("")
  const [limit, setLimit] = useState(batchSize)
  function searchJobs(value: string) {
    setQuery(value)
    setLimit(batchSize)
  }
  const search = query.trim().toLowerCase()
  const matches = jobs.filter((j) =>
    [
      j.id,
      j.build,
      j.build_file ?? "",
      j.platform,
      j.campaign,
      j.label,
      j.ssh,
      j.status,
      j.host_status ?? "",
    ].some((part) => part.toLowerCase().includes(search)),
  )
  const results = matches.filter((j) => filter === "all" || filter === group(j))
  const visible = results.slice(0, limit)
  const more = Math.min(batchSize, results.length - visible.length)

  if (!jobs.length)
    return (
      <section className="empty">
        <Activity size={30} />
        <h2>No jobs yet</h2>
        <p>Jobs appear here as soon as you start a run.</p>
      </section>
    )

  return (
    <section aria-label="Host jobs">
      <div className="toolbar">
        <div className="filters">
          {filters.map(([key, name]) => (
            <button
              key={key}
              aria-pressed={filter === key}
              onClick={() => {
                setFilter(key)
                setLimit(batchSize)
              }}
            >
              {name}
              <span>{matches.filter((j) => key === "all" || group(j) === key).length}</span>
            </button>
          ))}
        </div>
        <SearchField value={query} setValue={searchJobs} placeholder="Search jobs" />
      </div>
      <div className="table-frame">
        <table className="jobs">
          <thead>
            <tr>
              <th>Host</th>
              <th>Campaign &amp; build</th>
              <th>Status</th>
              <th>Progress</th>
              <th>Submitted</th>
              <th aria-label="Details" />
            </tr>
          </thead>
          <tbody>
            {visible.map((job) => (
              <tr key={job.id} onClick={() => inspect(job.id)}>
                <td>
                  <div className="identity">
                    <Server size={18} />
                    <div>
                      <strong>{job.host}</strong>
                      <small>{job.platform}</small>
                    </div>
                  </div>
                </td>
                <td className="campaign">
                  <strong>{job.label}</strong>
                  <small
                    title={job.build_file ?? job.build}
                    className={job.build_file ? "mono file-name" : "mono"}
                  >
                    {job.build_file ?? buildName(job.build)}
                  </small>
                </td>
                <td className="state">
                  <JobStatus job={job} />
                </td>
                <td className="metric">
                  <Progress job={job} />
                </td>
                <td className="submitted">
                  <time title={job.created} dateTime={job.created}>
                    {dateText(job.created)}
                  </time>
                </td>
                <td className="inspect">
                  <button className="icon" aria-label={"Inspect " + job.id} title="Inspect job">
                    <ChevronRight size={18} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!visible.length && (
          <div className="empty">
            <Search size={22} />
            <h2>No matching jobs</h2>
            <button
              className="subtle"
              onClick={() => {
                searchJobs("")
                setFilter("all")
              }}
            >
              Clear filters
            </button>
          </div>
        )}
      </div>
      <div className="footnote job-count">
        <span aria-live="polite">
          {more > 0 && `Showing ${visible.length} of `}
          {plural(results.length, "job")} · Times shown in {Intl.DateTimeFormat().resolvedOptions().timeZone}
        </span>
        {more > 0 && (
          <button className="subtle" onClick={() => setLimit(limit + batchSize)}>
            Show {more} more
          </button>
        )}
      </div>
    </section>
  )
}
