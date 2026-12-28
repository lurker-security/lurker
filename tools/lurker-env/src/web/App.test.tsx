import { afterEach, beforeAll, expect, test, vi } from "vitest"
import { cleanup, render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { App } from "./App"
import { AccessError } from "./api"
import { fakeClient, state, mockDialogs } from "./fixtures"
import themes from "../../conf/themes.json"

beforeAll(mockDialogs)
afterEach(() => {
  localStorage.clear()
  cleanup()
})

test("theme and reload persist without writing the server token", async () => {
  const user = userEvent.setup()
  const client = fakeClient()
  const { unmount } = render(<App client={client} />)
  await screen.findByText("Command center")
  for (const [key, theme] of Object.entries(themes)) {
    await user.selectOptions(screen.getByLabelText("Theme"), key)
    expect(document.documentElement.style.getPropertyValue("--accent")).toBe(theme.accent)
    expect(document.documentElement.style.colorScheme).toBe(theme.dark ? "dark" : "light")
  }
  unmount()
  render(<App client={client} />)
  expect((screen.getByLabelText("Theme") as HTMLSelectElement).value).toBe("solarized-dark")
  expect(localStorage.length).toBe(1)
  await screen.findByText("Command center")
})

test("first launch is an empty form and failed requests never start work", async () => {
  const client = fakeClient({ ...state, jobs: [], hosts: [] })
  render(<App client={client} />)
  await screen.findByText("Add your first SSH host")
  vi.mocked(client.state).mockRejectedValueOnce(new AccessError("No access"))
  await userEvent.click(screen.getByLabelText("Refresh"))
  expect((await screen.findByRole("alert")).textContent).toBe("No access")
  expect(screen.queryByText("Add your first SSH host")).toBeNull()
  expect(client.run).not.toHaveBeenCalled()
  expect(client.host).not.toHaveBeenCalled()
})

test("opening a job, refreshing inventory and launching use the current selection", async () => {
  const user = userEvent.setup()
  const client = fakeClient()
  render(<App client={client} />)
  await screen.findByLabelText("Log for build-01")
  await user.click(screen.getByLabelText("Expand job panel"))
  await user.keyboard("{Escape}")
  await user.click(screen.getByLabelText("Select build-02"))
  expect(screen.getByRole("button", { name: "Run job, 1 selected" })).toBeTruthy()
  vi.mocked(client.state).mockResolvedValue({ ...state, revision: "updated" })
  await user.click(screen.getByLabelText("Refresh"))
  expect(await screen.findByRole("button", { name: "Run job" })).toBeTruthy()
  await user.keyboard("r")
  expect(await screen.findByText("Run on 0 hosts")).toBeTruthy()
  expect(client.run).not.toHaveBeenCalled()
})
