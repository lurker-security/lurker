import { afterEach, expect, test, vi } from "vitest"
import { cleanup, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { api } from "../src/api"
import { App } from "../src/App"
import { dashboard, jobs } from "./fixtures"

afterEach(cleanup)

test("a new operator can create a host from the overview", async () => {
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, hosts: [], jobs: [] })
  const host = vi.spyOn(api, "host").mockResolvedValue([])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByText("Add SSH host"))
  const form = within(screen.getByRole("dialog"))
  await user.type(form.getByLabelText("Host ID"), "lab-01")
  await user.selectOptions(form.getByLabelText("Platform"), "ubuntu")
  await user.type(form.getByLabelText(/SSH alias/), "qa-host")
  await user.type(form.getByLabelText(/Remote workspace/), "~/test")
  await user.click(form.getByLabelText(/login home/))
  await user.click(form.getByText("Add host"))
  expect(host).toHaveBeenCalledWith(
    "add",
    "lab-01",
    { target: "ubuntu", ssh: "qa-host", output_root: "~/test", test_in_home: true },
    "abc",
  )
  await screen.findByText("lab-01 added")
})

test("an edit keeps its original revision and the server error stays visible", async () => {
  vi.spyOn(api, "overview").mockResolvedValue(dashboard)
  const host = vi.spyOn(api, "host").mockRejectedValue(new Error("Refresh first"))
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: "SSH hosts" }))
  expect(((await screen.findByRole("button", { name: "Edit debian" })) as HTMLButtonElement).disabled).toBe(
    true,
  )
  await user.click(screen.getByRole("button", { name: "Edit ubuntu" }))
  const field = screen.getByLabelText(/SSH alias/)
  await user.clear(field)
  await user.type(field, "new-name")
  await user.click(screen.getByText("Save changes"))
  expect(host).toHaveBeenCalledWith("edit", "ubuntu", expect.objectContaining({ ssh: "new-name" }), "abc")
  expect((await screen.findByRole("alert")).textContent).toBe("Refresh first")
  expect(screen.getByRole("dialog")).toBeTruthy()
})

test("removal requires explicit confirmation and sends only the name", async () => {
  vi.spyOn(api, "overview").mockResolvedValue(dashboard)
  const host = vi.spyOn(api, "host").mockResolvedValue([])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: "SSH hosts" }))
  await user.click(await screen.findByRole("button", { name: "Remove ubuntu" }))
  await user.click(screen.getByText("Cancel"))
  expect(host).not.toHaveBeenCalled()
  await user.click(screen.getByRole("button", { name: "Remove ubuntu" }))
  await user.click(screen.getByText("Remove host"))
  expect(host).toHaveBeenCalledWith("remove", "ubuntu", {}, "abc")
})

test("the reserved SSH alias links to its job even with a different inventory name", async () => {
  const running = {
    ...jobs[0]!,
    host: "blue",
    id: jobs[0]!.round + ".blue",
    cases: [],
    log: [],
    round_hosts: ["blue"],
  }
  vi.spyOn(api, "overview").mockResolvedValue({
    ...dashboard,
    jobs: [running],
    hosts: [{ ...dashboard.hosts[0]!, reserved_by: running.id }],
  })
  const job = vi.spyOn(api, "job").mockResolvedValue(running)
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: "SSH hosts" }))
  await user.click(await screen.findByRole("button", { name: "View job on debian" }))
  await screen.findByRole("dialog")
  expect(job).toHaveBeenCalledWith(running.id, expect.any(AbortSignal))
})
