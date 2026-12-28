import { read, remember } from "./storage"
import type { Action, Detail, Host, HostFields, Job, Overview, Row, Selection } from "./model"

const sessionKey = "lurker.session"
let token = ""

export function takeSession() {
  const fragment = window.location.hash.slice(1)
  if (fragment) {
    history.replaceState(null, "", location.pathname)
    remember("sessionStorage", sessionKey, fragment)
  }
  token = fragment || read("sessionStorage", sessionKey) || ""
}

async function request<T>(path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers = new Headers()
  headers.set("Authorization", "Bearer " + token)
  if (body && !(body instanceof FormData)) headers.set("Content-Type", "application/json")
  const response = await fetch("/api/" + path, {
    method: body ? "POST" : "GET",
    headers,
    body: body instanceof FormData ? body : body ? JSON.stringify(body) : undefined,
    signal,
    mode: "same-origin",
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
  })
  const data = await response.json()
  if (!response.ok) throw new Error(data.error || "The coordinator rejected this request.")
  return data as T
}

function runBody({ files, ...selection }: Selection) {
  if (!files?.size) return selection
  // Keep the exact name in JSON so multipart header escaping cannot change it.
  const build_files = Object.fromEntries(
    Array.from(files, ([host, file]) => [host, { name: file.name, bytes: file.size }]),
  )
  const body = new FormData()
  body.append("selection", JSON.stringify({ ...selection, build_files }))
  for (const [host, file] of files) body.append(host, file, "package")
  return body
}

export const api = {
  overview: (signal: AbortSignal) => request<Overview | { setup: string }>("overview", undefined, signal),
  setup: (output_root: string, parallel_hosts: number) =>
    request<{ config: string; output_root: string }>("setup", { output_root, parallel_hosts }),
  matrix: (campaign: string, revision: string, signal: AbortSignal) =>
    request<Row[]>("matrix?" + new URLSearchParams({ campaign, revision }), undefined, signal),
  job: (id: string, signal: AbortSignal) =>
    request<Detail>("job?" + new URLSearchParams({ id }), undefined, signal),
  log: (id: string, key: string, signal: AbortSignal) =>
    request<string>("log?" + new URLSearchParams({ id, key }), undefined, signal),
  host: (action: "add" | "edit" | "remove", name: string, fields: Partial<HostFields>, revision: string) =>
    request<Host[]>("host", { action, name, fields, revision }),
  run: (selection: Selection) => request<Job[]>("run", runBody(selection)),
  control: (id: string, action: Action) => request<Job[]>("control", { id, action }),
}
