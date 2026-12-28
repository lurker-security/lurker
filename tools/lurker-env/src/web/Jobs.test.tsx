import { afterEach, beforeAll, expect, test, vi } from "vitest"
import { cleanup, render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Jobs, duration } from "./Jobs"
import { RunDialog } from "./Run"
import { fakeClient, job, mockDialogs, state } from "./fixtures"

beforeAll(mockDialogs)
afterEach(cleanup)

test.each([
  ["Doctor", "doctor", false],
  ["Ansible", "ansible", true],
  ["Environment setup", "setup", true],
] as const)("launches %s for precisely the selected hosts", async (label, kind, upgrade) => {
  const user = userEvent.setup()
  const client = fakeClient()
  const onStart = vi.fn()
  render(
    <RunDialog
      client={client}
      state={{ ...state, jobs: [] }}
      selected={[]}
      onClose={vi.fn()}
      onStart={onStart}
    />,
  )
  await user.click(screen.getByText(label))
  await user.click(screen.getByRole("button", { name: "Run on 0 hosts" }))
  expect(client.run).not.toHaveBeenCalled()
  if (upgrade) await user.click(screen.getByText(/Upgrade all/))
  await user.click(screen.getByText("Select all available"))
  await user.click(screen.getByRole("button", { name: "Run on 2 hosts" }))
  expect(client.run).toHaveBeenCalledWith(kind, ["build-01", "build-02"], state.revision, upgrade)
  expect(onStart).toHaveBeenCalledWith(job.id)
})

test("changing to Doctor never carries an upgrade, even after a submit failure", async () => {
  const user = userEvent.setup()
  const client = fakeClient()
  vi.mocked(client.run).mockRejectedValueOnce(new Error("Host busy"))
  render(
    <RunDialog
      client={client}
      state={state}
      selected={["build-02"]}
      onClose={vi.fn()}
      onStart={vi.fn()}
    />,
  )
  expect(screen.queryByText("build-01")).toBeNull()
  await user.click(screen.getByText("Ansible"))
  await user.click(screen.getByText(/Upgrade all/))
  await user.click(screen.getByText("Run on 1 host"))
  expect((await screen.findByRole("alert")).textContent).toBe("Host busy")
  await user.click(screen.getByText("Doctor"))
  await user.click(screen.getByText("Run on 1 host"))
  expect(client.run).toHaveBeenLastCalledWith("doctor", ["build-02"], state.revision, false)
})

test("job history filters all attempts and opens the selected host", async () => {
  const user = userEvent.setup()
  const pick = vi.fn()
  const failed = {
    ...job,
    id: "abc2",
    run_id: "def2",
    user: "tester",
    port: 2204,
    status: "failed" as const,
    host: "build-02",
    current: 0,
    attempt: 2,
    finished_at: "2026-01-01T15:02:37Z",
  }
  render(<Jobs jobs={[job, failed]} run={vi.fn()} canRun onSelect={pick} />)
  expect(duration(failed)).toBe("1h 2m")
  expect(screen.getAllByRole("progressbar")).toHaveLength(2)
  await user.click(screen.getByRole("button", { name: /Needs attention/ }))
  expect(screen.queryByText("Running")).toBeNull()
  await user.click(screen.getByRole("button", { name: /Inspect Doctor on build-02/ }))
  expect(pick).toHaveBeenCalledWith(failed)
  await user.type(screen.getByLabelText("Search jobs"), "build-01")
  expect(screen.getByText("No matching jobs")).toBeTruthy()
  await user.click(screen.getByText("Show all jobs"))
  expect(screen.getAllByRole("row")).toHaveLength(3)
  const search = screen.getByLabelText("Search jobs")
  for (const term of ["tester@host.test:2204", "def2"]) {
    await user.clear(search)
    await user.type(search, term)
    expect(screen.getAllByRole("row")).toHaveLength(2)
    expect(screen.getByText("build-02")).toBeTruthy()
  }
})
