import { afterEach, expect, test, vi } from "vitest"
import { cleanup, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { App } from "../src/App"
import { api } from "../src/api"
import { build, dashboard, hosts, jobs } from "./fixtures"

afterEach(cleanup)

test("submit a reviewed campaign on all available hosts", async () => {
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, hosts, jobs: [] })
  const run = vi.spyOn(api, "run").mockResolvedValue(jobs)
  const user = userEvent.setup()
  render(<App />)
  await user.selectOptions(await screen.findByRole("combobox", { name: "Campaign" }), "files")
  await user.click(screen.getByText("Run campaign"))
  expect(run).not.toHaveBeenCalled()
  const review = within(screen.getByRole("dialog"))
  expect(review.getByText("Run File encryption?")).toBeTruthy()
  expect(review.getAllByText("Full campaign")).toHaveLength(2)
  await user.click(review.getByText("Start run"))
  expect(run).toHaveBeenCalledWith({
    campaign: "files",
    hosts: ["debian", "ubuntu"],
    build,
    matrix: null,
    revision: "abc",
  })
  await screen.findByText("Submitted 2 jobs")
})

test("empty selection cannot expand to all hosts", async () => {
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, hosts, jobs: [] })
  const run = vi.spyOn(api, "run").mockResolvedValue([])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: /Select hosts/ }))
  await user.click(screen.getByText("Clear"))
  const trigger = screen.getByText("Run campaign") as HTMLButtonElement
  expect(trigger.disabled).toBe(true)
  await user.click(screen.getByRole("checkbox", { name: "debian" }))
  await user.keyboard("{Escape}")
  await user.click(trigger)
  await user.click(screen.getByText("Start run"))
  expect(run).toHaveBeenCalledWith(expect.objectContaining({ hosts: ["debian"] }))
})

test("reserved and unavailable hosts cannot be submitted", async () => {
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, builds: [{ id: build, targets: ["debian"] }] })
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: /Select hosts/ }))
  expect(screen.getByText("Reserved")).toBeTruthy()
  expect(screen.getByText("No package")).toBeTruthy()
  expect((screen.getByText("Run campaign") as HTMLButtonElement).disabled).toBe(true)
})
