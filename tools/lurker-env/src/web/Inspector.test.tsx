import { afterEach, beforeAll, expect, test, vi } from "vitest"
import { cleanup, render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Inspector } from "./Inspector"
import { fakeClient, job, mockDialogs } from "./fixtures"
import type { Status } from "./model"

beforeAll(mockDialogs)
afterEach(cleanup)

function panel(status: Status, can_reconnect = false) {
  const client = fakeClient()
  const onChange = vi.fn()
  const current = { ...job, status, can_reconnect, user: "builder", port: 2222 }
  const open = () =>
    render(
      <Inspector
        client={client}
        job={current}
        onClose={vi.fn()}
        onChange={onChange}
        expanded={false}
        toggleExpanded={vi.fn()}
      />,
    )
  return { client, onChange, open }
}

test.each([
  ["running", "Pause"],
  ["paused", "Resume"],
  ["blocked", "Retry"],
  ["queued", "Abort"],
] as const)("controls a %s job by ID", async (status, label) => {
  const { client, onChange, open } = panel(status)
  const user = userEvent.setup()
  vi.mocked(client.control).mockResolvedValue({ ...job, id: "updated" })
  open()
  await user.click(screen.getByRole("button", { name: label }))
  if (label === "Retry" || label === "Abort") {
    expect(client.control).not.toHaveBeenCalled()
    await user.click(screen.getByRole("button", { name: label + " job" }))
  }
  expect(client.control).toHaveBeenCalledWith(job.id, label.toLowerCase())
  expect(onChange).toHaveBeenCalledWith("updated")
})

test("log pages use returned byte offsets and show untrusted output as literal text", async () => {
  const { client, open } = panel("failed")
  const user = userEvent.setup()
  const log = vi.mocked(client.log)
  log.mockResolvedValueOnce({ text: "<em>late</em>", start: 12, end: 25, more: false })
  log.mockResolvedValueOnce({ text: "earlier", start: 0, end: 12, more: true })
  open()
  expect(await screen.findByText("<em>late</em>")).toBeTruthy()
  await user.click(screen.getByLabelText("Earlier log page"))
  expect(await screen.findByText("earlier")).toBeTruthy()
  expect(log.mock.calls[1][1]).toEqual({ before: 12 })
  await user.click(screen.getByLabelText("Later log page"))
  expect(await screen.findByText("ready")).toBeTruthy()
  expect(log.mock.calls[2][1]).toEqual({ after: 12 })
  await user.click(screen.getByText("Details"))
  expect(screen.getByText("Job ID").nextElementSibling?.textContent).toBe(job.id)
  expect(screen.getByText("SSH target").nextElementSibling?.textContent).toBe(
    "builder@host.test:2222",
  )
})

test("shows pending checkpoint controls and API errors without optimistic state changes", async () => {
  const { client, open } = panel("pausing")
  const user = userEvent.setup()
  vi.mocked(client.control).mockRejectedValue(new Error("Already finished"))
  open()
  expect(screen.getByText(/safe checkpoint/)).toBeTruthy()
  await user.click(screen.getByText("Resume"))
  expect((await screen.findByRole("alert")).textContent).toBe("Already finished")
  expect(screen.getByText("Pausing")).toBeTruthy()
})

test("only loads the selected host's unmet checks when inspecting details", async () => {
  const { client, open } = panel("blocked")
  vi.mocked(client.issues).mockResolvedValue([
    {
      section: "Host",
      name: "git",
      status: "incompatible",
      required: ">= 2.4",
      found: "2.3",
      action: "Check the configured tool path.",
    },
    {
      section: "Packages",
      name: "cmake",
      status: "unchecked",
      required: "installed",
      found: "unchecked",
      action: "",
    },
  ])
  open()
  expect(client.issues).not.toHaveBeenCalled()
  await userEvent.click(screen.getByText("Details"))
  expect(await screen.findByText("Checks needing attention (1)")).toBeTruthy()
  expect(screen.getByText("Host · git")).toBeTruthy()
  const unchecked = screen.getByText("Unchecked (1)")
  expect(unchecked.closest("details")?.open).toBe(false)
  await userEvent.click(unchecked)
  expect(unchecked.closest("details")?.open).toBe(true)
  expect(screen.getByText("Packages · cmake")).toBeTruthy()
  expect(screen.getByText("Required >= 2.4")).toBeTruthy()
  expect(screen.getByText("Found 2.3")).toBeTruthy()
  expect(screen.getByText("Check the configured tool path.")).toBeTruthy()
  expect(client.issues).toHaveBeenCalledWith(job.id, expect.any(AbortSignal))
})

test("a lost worker reconnects to the same attempt before a retry is available", async () => {
  const { client, open } = panel("interrupted", true)
  open()
  expect(screen.queryByText("Retry")).toBeNull()
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }))
  expect(client.control).toHaveBeenCalledWith(job.id, "reconnect")
})
