export type Host = {
  id: string
  platform: string
  ssh: string
  user: string
  port: number | null
  output_root: string
  build_jobs: number
}

export type Settings = Partial<Omit<Host, "id">>
export const kinds = {
  doctor: "Doctor",
  ansible: "Ansible",
  setup: "Environment setup",
} as const
export const platforms: Record<string, string> = {
  archlinux: "Arch Linux",
  debian: "Debian",
  ubuntu: "Ubuntu",
  fedora: "Fedora",
  opensuse: "openSUSE",
  gentoo: "Gentoo",
  freebsd: "FreeBSD",
  netbsd: "NetBSD",
  openbsd: "OpenBSD",
  dragonflybsd: "DragonFly BSD",
  macos: "macOS",
}
export const statuses = {
  queued: "Queued",
  running: "Running",
  pausing: "Pausing",
  paused: "Paused",
  resuming: "Resuming",
  aborting: "Aborting",
  succeeded: "Succeeded",
  failed: "Failed",
  blocked: "Blocked",
  interrupted: "Interrupted",
  aborted: "Aborted",
} as const
export type Kind = keyof typeof kinds
export type Status = keyof typeof statuses
export type Control = "pause" | "resume" | "retry" | "abort" | "reconnect"

export type Job = {
  id: string
  run_id: string
  host: string
  platform: string
  ssh: string
  user?: string
  port?: number | null
  kind: Kind
  upgrade: boolean
  commit: string | null
  status: Status
  detail: string
  created_at: string
  started_at: string | null
  finished_at: string | null
  attempt: number
  retry_of: string | null
  current: number | null
  total: number | null
  lock_retained: boolean
  can_reconnect?: boolean
  code?: number
}

export type Issue = {
  section: string
  name: string
  status: string
  required: string
  found: string
  action: string
}

export type State = {
  hosts: Host[]
  jobs: Job[]
  profiles: string[]
  revision: string
  parallel_hosts: number
  source: string
}

export type LogPage = { text: string; start: number; end: number; more: boolean }
export const retryable = (status: Status) => ["failed", "blocked", "interrupted"].includes(status)
export const active = (status: Status) =>
  !retryable(status) && status !== "succeeded" && status !== "aborted"

export function actions(status: Status, canReconnect = false): Control[] {
  if (retryable(status)) return [canReconnect ? "reconnect" : "retry"]
  if (status === "paused" || status === "pausing") return ["resume", "abort"]
  if (status === "running" || status === "queued" || status === "resuming")
    return ["pause", "abort"]
  return []
}

export function address(host: Host | Job) {
  const ssh = host.port && host.ssh.includes(":") ? `[${host.ssh}]` : host.ssh
  return (host.user ? `${host.user}@` : "") + ssh + (host.port ? `:${host.port}` : "")
}
