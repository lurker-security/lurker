import { vi } from "vitest"
import type { Client } from "./api"
import type { Job, State, Host } from "./model"

// jsdom does not implement the native dialog top layer.
export function mockDialogs() {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true
  }
  HTMLDialogElement.prototype.close = function () {
    this.open = false
  }
}

export const host: Host = {
  id: "build-01",
  platform: "debian",
  ssh: "host.test",
  user: "dev",
  port: null,
  output_root: "/remote",
  build_jobs: 4,
}
export const job: Job = {
  id: "abc",
  run_id: "def",
  host: host.id,
  platform: host.platform,
  ssh: host.ssh,
  kind: "doctor",
  upgrade: false,
  commit: null,
  status: "running",
  detail: "Inspecting host",
  created_at: "2026-01-01T14:00:01Z",
  started_at: "2026-01-01T14:00:02Z",
  finished_at: null,
  attempt: 1,
  retry_of: null,
  current: 2,
  total: 7,
  lock_retained: false,
}
export const state: State = {
  profiles: ["debian", "macos"],
  hosts: [host, { ...host, id: "build-02", ssh: "second.test" }],
  jobs: [job],
  revision: "testrev",
  parallel_hosts: 2,
  source: "HEAD",
}
export function fakeClient(initial = state): Client {
  return {
    host: vi.fn().mockResolvedValue([]),
    run: vi.fn().mockResolvedValue([job]),
    state: vi.fn().mockResolvedValue(initial),
    control: vi.fn().mockResolvedValue(job),
    issues: vi.fn().mockResolvedValue([]),
    log: vi.fn().mockResolvedValue({ text: "ready", start: 0, end: 5, more: false }),
  }
}
