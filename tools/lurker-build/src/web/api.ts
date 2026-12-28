export interface Target {
  id: string;
  label: string;
  output_root: string;
}

export interface HostFields {
  ssh: string;
  build_jobs: number;
  port: number | null;
  output_root: string;
}

export interface Host extends HostFields {
  id: string;
  busy: boolean;
}

export type Kind = "build" | "validate";
export type Action = "retry" | "pause" | "resume" | "abort" | "collect";

export interface Job {
  id: string;
  operation: string;
  host: string;
  ssh: string;
  status: string;
  detail: string;
  problem: string;
  commit: string;
  kind: Kind;
  version: string;
  created: string;
  updated: string | null;
  active: boolean;
  uncertain: boolean;
  current: number | null;
  total: number | null;
  actions: Action[];
  retry_of: string | null;
  package: string;
}

export interface Snapshot {
  hosts: Host[];
  targets: Target[];
  jobs: Job[];
  warnings: string[];
  config_version: string;
  web_theme: string;
  parallel_hosts: number;
  keep_builds: number;
}

export interface LogPage {
  files: string[];
  name: string;
  start: number;
  size: number;
  text: string;
}

export type Run = { operation: string };

function sessionKey() {
  const token = new URLSearchParams(window.location.hash.slice(1)).get("token");
  if (token) {
    window.history.replaceState(null, "", window.location.pathname);
    window.sessionStorage.setItem("lurker-build-session", token);
  }
  return window.sessionStorage.getItem("lurker-build-session") ?? "";
}

export function apiClient() {
  const token = sessionKey();

  async function request<T>(
    path: string,
    payload?: object,
    signal?: AbortSignal,
  ): Promise<T> {
    const response = await fetch("/api/" + path, {
      signal,
      method: payload ? "POST" : "GET",
      mode: "same-origin",
      credentials: "omit",
      redirect: "error",
      headers: {
        Authorization: "Bearer " + token,
        ...(payload && { "Content-Type": "application/json" }),
      },
      body: payload && JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok)
      throw new Error(data.error || "The command center rejected the request.");
    return data;
  }

  return {
    state: (signal?: AbortSignal) =>
      request<Snapshot>("state", undefined, signal),
    theme: (theme: string) =>
      request<{ web_theme: string }>("theme", { theme }),
    edit: (
      action: "add" | "edit" | "remove",
      host: string,
      fields: HostFields | null,
      version: string,
    ) =>
      request<{ config_version: string }>("hosts", {
        action,
        host,
        fields: fields ?? {},
        version,
      }),
    start: (hosts: string[], commit: string, kind: Kind, version: string) =>
      request<Run>("start", { hosts, commit, kind, version }),
    act: (job: string, action: Action) =>
      request<Run>("action", { job, action }),
    logs: (job: string, name: string, before?: number, signal?: AbortSignal) =>
      request<LogPage>("logs", { job, name, before }, signal),
  };
}

export type Api = ReturnType<typeof apiClient>;

export function message(error: unknown) {
  return error instanceof Error
    ? error.message
    : "Unable to reach the command center.";
}
