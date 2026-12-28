export type Host = {
  id: string
  target: string
  ssh: string
  platform: string
  output_root: string
  test_in_home: boolean
  reserved_by: string | null
}

export type HostFields = Omit<Host, "id" | "platform" | "reserved_by">
export type Build = { id: string; targets: string[] }
export type Campaign = { label: string; groups: string[] }
export type Cell = { group: string; excluded: string }
export type Row = { variant: string; code: string; label: string; cells: Record<string, Cell> }
export type Matrix = Record<string, string[]>
export type Action = "pause" | "resume" | "abort" | "retry" | "collect"

export type Job = {
  id: string
  round: string
  host: string
  platform: string
  target: string
  ssh: string
  campaign: string
  label: string
  status: string
  host_status?: string
  build: string
  build_file?: string
  package_bytes?: number
  package: string | null
  suite_commit: string
  created: string
  deadline: string
  retry_of: string | null
  planned: number
  selected: number
  completed: number
  message: string | null
  actions: Action[]
  recovery_required?: boolean
  current?: string | null
  updated?: string | null
  started?: string | null
  ended?: string | null
  last_key?: string | null
  last_status?: string | null
  cleanup?: string
  report?: string
  counts?: Record<string, number>
}
export type CaseResult = {
  key: string
  id: string
  title: string
  status: string
  reason: string
  first_step: string | null
  detail: string | null
  diagnosis: string | null
  duration_ms: number | null
  cleanup: string | null
  operation: boolean
  log: string | null
}
export type Detail = Job & { cases: CaseResult[]; log: string[]; round_hosts: string[] }
export type Overview = {
  revision: string
  hosts: Host[]
  targets: Record<string, string>
  campaigns: Record<string, Campaign>
  groups: Record<string, string>
  builds: Build[]
  package_suffixes: Record<string, string>
  package_root: string
  parallel_hosts: number
  jobs: Job[]
}
export type Selection = {
  campaign: string
  hosts: string[]
  build: string | null
  files?: ReadonlyMap<string, File>
  matrix: Matrix | null
  revision: string
}

export const finished = (job: Job) => ["passed", "failed", "incomplete", "aborted"].includes(job.status)
export function group(job: Job) {
  if (job.status === "passed") return "passed"
  if (finished(job) || job.status === "interrupted") return "attention"
  return "active"
}
export function buildName(id: string) {
  const match = /^build-(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})\d{2}Z-([0-9a-f]{7})/.exec(id)
  if (!match) return id
  return [match[1], match[2], match[3]].join("-") + " " + match[4] + ":" + match[5] + "Z · " + match[6]
}
export const dateText = (value: string) =>
  new Date(value).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  })
export const plural = (n: number, noun: string) => n + " " + noun + (n === 1 ? "" : "s")
export const label = (value: string) => value.charAt(0).toUpperCase() + value.slice(1).toLowerCase()
export const explain = (error: unknown) => (error instanceof Error ? error.message : String(error))
