import type { Job, Overview } from "../src/model"

export const build = "build-20261201T120000Z-" + "b".repeat(32)
export const round = "pilot-20261201T120000Z-" + "a".repeat(32)
export const hosts = ["debian", "ubuntu"].map((id) => ({
  id,
  target: id,
  platform: id === "debian" ? "Debian" : "Ubuntu",
  ssh: "qa-" + id,
  output_root: "/lab",
  test_in_home: false,
  reserved_by: null,
}))
export const jobs: Job[] = hosts.map((host, index) => ({
  ...host,
  id: round + "." + host.id,
  host: host.id,
  round,
  build,
  campaign: "default",
  label: "Default",
  created: "2026-12-01T12:00:00Z",
  deadline: "2026-12-02T00:00:00Z",
  status: index ? "failed" : "running",
  completed: index ? 3 : 1,
  planned: 3,
  selected: 1,
  message: index ? "Assertion failed" : "",
  actions: index ? ["retry"] : ["pause", "abort"],
  retry_of: null,
  suite_commit: "1".repeat(40),
  package: "a".repeat(64),
}))
export const dashboard: Overview = {
  revision: "abc",
  hosts: hosts.map((h, i) => ({ ...h, reserved_by: i === 0 ? jobs[0]!.id : null })),
  jobs,
  targets: { debian: "Debian", ubuntu: "Ubuntu", macos: "macOS" },
  campaigns: {
    default: { label: "Default", groups: ["cli"] },
    files: { label: "File encryption", groups: ["cli-file"] },
  },
  builds: [{ id: build, targets: ["debian", "ubuntu"] }],
  package_suffixes: { debian: ".deb", ubuntu: ".deb", macos: ".dmg" },
  groups: { "cli-file": "File encryption" },
  package_root: "/fixture/packages",
  parallel_hosts: 2,
}
