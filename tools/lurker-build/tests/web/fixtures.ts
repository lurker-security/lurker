import { vi } from "vitest";
import { type Api, type Snapshot } from "../../src/web/api";

export function snapshot(): Snapshot {
  const targets = ["debian", "ubuntu", "fedora"].map((id) => ({
    id,
    label: id[0].toUpperCase() + id.slice(1),
    output_root: "/build",
  }));
  return {
    targets,
    hosts: targets
      .slice(0, 2)
      .map((t) => ({
        id: t.id,
        ssh: "build-" + t.id,
        port: null,
        output_root: t.output_root,
        build_jobs: 2,
        busy: false,
      })),
    jobs: [],
    warnings: [],
    config_version: "v1",
    parallel_hosts: 2,
    keep_builds: 5,
  };
}

export function client(data: Snapshot): Api {
  return {
    state: vi.fn(async () => data),
    edit: vi.fn(async () => ({ config_version: "v2" })),
    start: vi.fn(async () => ({ operation: "build-123" })),
    act: vi.fn(async () => ({ operation: "build-123" })),
    logs: vi.fn(async () => ({
      name: "host.log",
      files: ["host.log"],
      size: 0,
      start: 0,
      text: "",
    })),
  };
}
