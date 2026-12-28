import { afterEach, expect, test, vi } from "vitest"
import { cleanup, render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { App } from "../src/App"
import { api, takeSession } from "../src/api"
import { dashboard } from "./fixtures"
import themes from "../../../conf/themes.json"

afterEach(() => {
  cleanup()
  sessionStorage.clear()
  localStorage.clear()
  vi.unstubAllGlobals()
})

test("the fragment is removed before any authenticated request", async () => {
  window.location.hash = "local-token"
  takeSession()
  expect(location.hash).toBe("")
  const fetch = vi.fn().mockResolvedValue({ ok: true, json: async () => dashboard })
  vi.stubGlobal("fetch", fetch)
  await api.overview(new AbortController().signal)
  const [path, options] = fetch.mock.calls[0]!
  expect(path).toBe("/api/overview")
  expect(options.headers.get("Authorization")).toBe("Bearer local-token")
  expect(options.redirect).toBe("error")
})

test("jobs filter by status and host without losing progress", async () => {
  vi.spyOn(api, "overview").mockResolvedValue(dashboard)
  const user = userEvent.setup()
  render(<App />)
  expect(
    ((await screen.findByRole("progressbar", { name: "debian progress" })) as HTMLProgressElement).value,
  ).toBe(1)
  await user.click(screen.getByRole("button", { name: /Needs attention/ }))
  expect(screen.queryByText("debian")).toBeNull()
  await user.type(screen.getByRole("searchbox"), "unrelated")
  await user.click(screen.getByRole("button", { name: "Clear filters" }))
  expect(screen.getAllByRole("progressbar")).toHaveLength(2)
})

test("a failed refresh preserves evidence and can reconnect", async () => {
  vi.spyOn(api, "overview")
    .mockResolvedValueOnce(dashboard)
    .mockRejectedValueOnce(new Error("Offline"))
    .mockResolvedValue(dashboard)
  const user = userEvent.setup()
  render(<App />)
  await screen.findByText("Live")
  await user.click(screen.getByRole("button", { name: "Refresh jobs" }))
  await screen.findByText("Offline")
  expect(screen.getAllByRole("progressbar")).toHaveLength(2)
  await user.click(screen.getByRole("button", { name: "Reconnect" }))
  await screen.findByText("Live")
})

test("all six themes are selectable and survive a reload", async () => {
  vi.spyOn(api, "overview").mockResolvedValue(dashboard)
  const user = userEvent.setup()
  const view = render(<App />)
  for (const [key, theme] of Object.entries(themes)) {
    await user.click(screen.getByRole("button", { name: "Choose theme" }))
    await user.click(screen.getByRole("button", { name: theme.name }))
    expect(document.documentElement.dataset.theme).toBe(key)
    expect(document.documentElement.style.getPropertyValue("--accent")).toBe(theme.accent)
  }
  view.unmount()
  render(<App />)
  await screen.findByText("Live")
  expect(document.documentElement.dataset.theme).toBe("solarized-light")
})

test("first use creates a private site and continues directly to SSH hosts", async () => {
  const config = "/tmp/fixture/conf/site.toml"
  const overview = vi.spyOn(api, "overview").mockResolvedValue({ setup: config })
  const save = vi
    .spyOn(api, "setup")
    .mockRejectedValueOnce(new Error("Workspace is shared"))
    .mockResolvedValue({ config, output_root: "/lab" })
  const user = userEvent.setup()
  render(<App />)
  await screen.findByRole("heading", { name: "Set up the coordinator" })
  expect(screen.queryByRole("navigation")).toBeNull()
  expect(screen.getByText(config)).toBeTruthy()
  const root = screen.getByLabelText("Coordinator workspace")
  await user.type(root, "/lab")
  await user.selectOptions(screen.getByLabelText("Parallel hosts"), "3")
  const submit = screen.getByRole("button", { name: "Create inventory" })
  await user.click(submit)
  expect((await screen.findByRole("alert")).textContent).toContain("Workspace is shared")
  overview.mockResolvedValue({ ...dashboard, hosts: [], jobs: [], builds: [] })
  await user.click(submit)
  expect(save).toHaveBeenLastCalledWith("/lab", 3)
  await screen.findByRole("heading", { name: "SSH hosts" })
  expect(screen.queryByText("Set up the coordinator")).toBeNull()
})

test("long histories show more jobs on demand and search all results", async () => {
  const jobs = Array.from({ length: 55 }, (_, i) => ({
    ...dashboard.jobs[1]!,
    id: "job.host-" + i,
    host: "host-" + i,
  }))
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, jobs })
  const user = userEvent.setup()
  render(<App />)
  await screen.findByText(/Showing 50 of 55 jobs/)
  expect(screen.queryByText("host-54")).toBeNull()
  await user.type(screen.getByRole("searchbox"), "host-54")
  expect(screen.getByText("host-54")).toBeTruthy()
  await user.click(screen.getByRole("button", { name: "Clear search" }))
  await user.click(screen.getByRole("button", { name: "Show 5 more" }))
  expect(screen.getByText("host-54")).toBeTruthy()
  expect(screen.getAllByRole("progressbar")).toHaveLength(55)
})

test("storage restrictions keep the session and theme usable for the open tab", async () => {
  const denied = () => {
    throw new DOMException("Blocked", "SecurityError")
  }
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(denied)
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(denied)
  window.location.hash = "session-only"
  takeSession()
  expect(location.hash).toBe("")
  const fetch = vi.fn().mockResolvedValue({ ok: true, json: async () => dashboard })
  vi.stubGlobal("fetch", fetch)
  const user = userEvent.setup()
  render(<App />)
  await screen.findByRole("heading", { name: "Job overview" })
  expect(fetch.mock.calls[0]![1].headers.get("Authorization")).toBe("Bearer session-only")
  await user.click(screen.getByRole("button", { name: "Choose theme" }))
  await user.click(screen.getByRole("button", { name: "Monokai Light" }))
  expect(document.documentElement.dataset.theme).toBe("monokai-light")
})
