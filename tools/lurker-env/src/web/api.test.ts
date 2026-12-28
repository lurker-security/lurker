import { afterEach, expect, test, vi } from "vitest"

import { AccessError, createClient, takeToken } from "./api"
import { actions, active, address, statuses, type Status } from "./model"

afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

test("a fresh link replaces the tab credential and disappears from the address bar", () => {
  location.hash = "token=old"
  expect(takeToken()).toBe("old")
  location.hash = "token=current"
  expect(takeToken()).toBe("current")
  expect(location.hash).toBe("")
  expect(takeToken()).toBe("current")
  expect(localStorage.length).toBe(0)
})

test("requests use the current token in a header and require explicit target settings", async () => {
  const fetch = vi.fn(async (_path: string, _options: RequestInit) => Response.json([]))
  vi.stubGlobal("fetch", fetch)
  await expect(createClient("").state()).rejects.toThrow(AccessError)
  expect(fetch).not.toHaveBeenCalled()
  const client = createClient("current")
  await client.run("setup", ["dev"], "rev", true)
  const [path, { headers, body, method }] = fetch.mock.calls[0]
  expect(path).toBe("/api/jobs")
  expect(headers).toHaveProperty("Authorization", "Bearer current")
  expect(method).toBe("POST")
  expect(JSON.parse(String(body))).toEqual({
    kind: "setup",
    hosts: ["dev"],
    revision: "rev",
    upgrade: true,
  })
  await client.log("one", { before: 1234 })
  expect(fetch.mock.calls[1][0]).toBe("/api/jobs/one/logs?before=1234")
  fetch.mockResolvedValueOnce(Response.json({ error: "stale" }, { status: 400 }))
  await expect(client.control("one", "retry")).rejects.toThrow("stale")
  fetch.mockResolvedValueOnce(Response.json({}, { status: 401 }))
  await expect(client.state()).rejects.toThrow(AccessError)
})

test("all control states are mapped, including pending transitions", () => {
  for (const status of Object.keys(statuses) as Status[]) {
    expect(active(status)).toBe(
      ["queued", "running", "pausing", "paused", "resuming", "aborting"].includes(status),
    )
    if (active(status) && status !== "aborting") {
      expect(actions(status)).toEqual([
        ["paused", "pausing"].includes(status) ? "resume" : "pause",
        "abort",
      ])
    } else if (["failed", "blocked", "interrupted"].includes(status)) {
      expect(actions(status)).toEqual(["retry"])
    } else {
      expect(actions(status)).toEqual([])
    }
  }
  expect(
    address({
      id: "dev",
      ssh: "::1",
      platform: "debian",
      user: "bob",
      port: 222,
      build_jobs: 2,
      output_root: "/tmp",
    }),
  ).toBe("bob@[::1]:222")
})
