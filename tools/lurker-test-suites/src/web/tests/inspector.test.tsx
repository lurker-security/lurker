import { afterEach, expect, test, vi } from "vitest"
import { cleanup, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { api } from "../src/api"
import { App } from "../src/App"
import { Inspector } from "../src/Inspector"
import { dashboard, jobs } from "./fixtures"
import type { Detail } from "../src/model"

afterEach(cleanup)

const failed: Detail = {
  ...jobs[1]!,
  log: ["ubuntu collection verified"],
  round_hosts: ["debian", "ubuntu"],
  report: "/tmp/fixture/index.html",
  cases: [
    {
      key: "ubuntu/E01/age/file",
      id: "E01",
      title: "Encrypt",
      status: "FAIL",
      reason: "assertion",
      diagnosis: "Output mismatch",
      first_step: "read",
      detail: null,
      log: "abc",
      operation: false,
      cleanup: "clean",
      duration_ms: 120,
    },
  ],
}

test("inspect a failed case and retry only that host after confirmation", async () => {
  vi.spyOn(api, "overview").mockResolvedValue(dashboard)
  const detail = vi.spyOn(api, "job").mockResolvedValue(failed)
  const log = vi.spyOn(api, "log").mockResolvedValue("Verified error trace")
  const control = vi.spyOn(api, "control").mockResolvedValue([{ ...failed, id: "new.ubuntu" }])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: "Inspect " + failed.id }))
  const panel = within(screen.getByRole("dialog"))
  await panel.findByText("Output mismatch")
  await user.click(panel.getByRole("button", { name: /View log for/ }))
  await panel.findByText("Verified error trace")
  expect(log).toHaveBeenCalledWith(failed.id, "ubuntu/E01/age/file", expect.any(AbortSignal))
  await user.click(panel.getByText("Back to results"))
  await user.click(panel.getByText("Retry job"))
  expect(control).not.toHaveBeenCalled()
  await user.click(panel.getByText("Confirm retry"))
  expect(control).toHaveBeenCalledWith(failed.id, "retry")
  expect(detail).toHaveBeenLastCalledWith("new.ubuntu", expect.any(AbortSignal))
})

test("find a manual job by file and verify its saved package before retry", async () => {
  const manual = { ...failed, build: "manual", build_file: "candidate-7.deb", package_bytes: 123 }
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, jobs: [jobs[0]!, manual] })
  vi.spyOn(api, "job").mockResolvedValue(manual)
  const user = userEvent.setup()
  render(<App />)
  await user.type(await screen.findByRole("searchbox"), "Candidate-7")
  expect(screen.getByText(manual.build_file)).toBeTruthy()
  expect(screen.queryByText("debian")).toBeNull()
  await user.click(screen.getByRole("button", { name: "Inspect " + failed.id }))
  const panel = within(screen.getByRole("dialog"))
  await user.click(await panel.findByText("Details"))
  expect(panel.getByText(manual.build_file)).toBeTruthy()
  expect(panel.getByText("123 bytes")).toBeTruthy()
  expect(panel.getByText(manual.package!)).toBeTruthy()
  await user.click(panel.getByText("Retry job"))
  expect(panel.getByText(/saved copy of candidate-7.deb/)).toBeTruthy()
})

test("the inspector follows the coordinator's controls and protects against accidental abort", async () => {
  const running: Detail = {
    ...jobs[0]!,
    log: ["debian checking"],
    cases: [],
    round_hosts: ["debian", "ubuntu"],
  }
  vi.spyOn(api, "overview").mockResolvedValue(dashboard)
  vi.spyOn(api, "job")
    .mockResolvedValueOnce(running)
    .mockResolvedValue({ ...running, status: "paused", actions: ["resume", "abort"] })
  const control = vi.spyOn(api, "control").mockResolvedValue([running])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: "Inspect " + running.id }))
  const panel = within(screen.getByRole("dialog"))
  await panel.findByText("debian checking")
  await user.click(panel.getByText("Pause"))
  expect(control).toHaveBeenCalledWith(running.id, "pause")
  await panel.findByText("Resume")
  await user.click(panel.getByText("Abort"))
  await user.click(panel.getByText("Cancel"))
  expect(control).toHaveBeenCalledTimes(1)
  await user.click(panel.getByText("Abort"))
  await user.click(panel.getByText("Confirm abort"))
  expect(control).toHaveBeenLastCalledWith(running.id, "abort")
})

test("a checked host report is readable while the rest of the round collects", async () => {
  const early: Detail = { ...failed, status: "collecting", host_status: "failed", actions: [] }
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, jobs: [early] })
  vi.spyOn(api, "job").mockResolvedValue(early)
  vi.spyOn(api, "log").mockResolvedValue("Verified trace before round publication")
  const user = userEvent.setup()
  render(<App />)
  await screen.findByText("Round collecting")
  await user.click(await screen.findByRole("button", { name: "Inspect " + failed.id }))
  const panel = within(screen.getByRole("dialog"))
  await panel.findByText("Round collecting")
  expect(panel.queryByText("Retry job")).toBeNull()
  await user.click(panel.getByRole("button", { name: /View log for/ }))
  await panel.findByText("Verified trace before round publication")
})

test("interrupted collection names the entire round before restarting", async () => {
  const interrupted: Detail = { ...failed, status: "interrupted", actions: ["collect", "abort"], cases: [] }
  vi.spyOn(api, "overview").mockResolvedValue(dashboard)
  vi.spyOn(api, "job").mockResolvedValue(interrupted)
  const control = vi.spyOn(api, "control").mockResolvedValue([])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: "Inspect " + interrupted.id }))
  const panel = within(screen.getByRole("dialog"))
  await user.click(await panel.findByText("Abort"))
  expect(panel.getByText(/without launching its peers/)).toBeTruthy()
  await user.click(panel.getByText("Cancel"))
  await user.click(panel.getByText("Resume collection"))
  expect(panel.getByText(/entire round on debian, ubuntu/)).toBeTruthy()
  expect(control).not.toHaveBeenCalled()
  await user.click(panel.getByText("Confirm collection"))
  expect(control).toHaveBeenCalledWith(interrupted.id, "collect")
})

test("the case log displays the key once and reloads changed evidence on publication", async () => {
  const item = failed.cases[0]!
  const job = vi.spyOn(api, "job").mockResolvedValue(failed)
  const log = vi
    .spyOn(api, "log")
    .mockResolvedValueOnce(item.key + "\nFirst trace")
    .mockResolvedValue(item.key + "\nPublished trace")
  const user = userEvent.setup()
  const inspector = (refresh: number) => (
    <Inspector id={failed.id} refresh={refresh} offline={false} close={vi.fn()} changed={vi.fn()} />
  )
  const view = render(inspector(1))
  await user.click(await screen.findByRole("button", { name: /View log for/ }))
  await screen.findByText("First trace")
  expect(screen.getAllByText(item.key)).toHaveLength(1)
  job.mockResolvedValue({ ...failed, cases: [{ ...item, log: "new-digest" }] })
  view.rerender(inspector(2))
  await screen.findByText("Published trace")
  expect(log).toHaveBeenCalledTimes(2)
  expect(screen.queryByText("First trace")).toBeNull()
})
