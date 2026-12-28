import type { Control, Host, Issue, Job, Kind, LogPage, Settings, State } from "./model"

export class AccessError extends Error {}

const storageKey = "lurker-env.access"

export function takeToken(): string {
  const token = new URLSearchParams(location.hash.slice(1)).get("token")
  if (token !== null) history.replaceState(null, "", location.pathname)
  try {
    if (token !== null) sessionStorage.setItem(storageKey, token)
    return sessionStorage.getItem(storageKey) ?? ""
  } catch {
    return token ?? ""
  }
}

export function createClient(token: string) {
  async function request<T>(path: string, data?: unknown, signal?: AbortSignal): Promise<T> {
    if (!token) throw new AccessError("Open the private link printed by Lurker Env.")
    const deadline = AbortSignal.timeout(15000)
    const response = await fetch(`/api/${path}`, {
      headers: {
        Authorization: `Bearer ${token}`,
        ...(data ? { "Content-Type": "application/json" } : {}),
      },
      signal: signal ? AbortSignal.any([signal, deadline]) : deadline,
      method: data ? "POST" : "GET",
      body: data ? JSON.stringify(data) : undefined,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
    })
    if (response.status === 401)
      throw new AccessError("Reopen the current link printed by Lurker Env.")
    const payload = await response.json()
    if (!response.ok) throw new Error(payload.error || "Request failed")
    return payload as T
  }
  return {
    state: (signal?: AbortSignal) => request<State>("state", undefined, signal),
    host: (action: "add" | "edit" | "remove", name: string, revision: string, fields?: Settings) =>
      request<Host[]>("hosts", { action, name, revision, fields }),
    run: (kind: Kind, hosts: string[] | "all", revision: string, upgrade: boolean) =>
      request<Job[]>("jobs", { kind, hosts, revision, upgrade }),
    control: (id: string, action: Control) =>
      request<Job>(`jobs/${encodeURIComponent(id)}/${action}`, {}),
    issues: (id: string, signal?: AbortSignal) =>
      request<Issue[]>(`jobs/${encodeURIComponent(id)}/issues`, undefined, signal),
    log: (id: string, page?: { before: number } | { after: number }, signal?: AbortSignal) => {
      const query = page
        ? "before" in page
          ? `?before=${page.before}`
          : `?after=${page.after}`
        : ""
      return request<LogPage>(`jobs/${encodeURIComponent(id)}/logs${query}`, undefined, signal)
    },
  }
}
export type Client = ReturnType<typeof createClient>
