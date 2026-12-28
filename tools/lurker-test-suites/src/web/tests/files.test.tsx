import { afterEach, expect, test, vi } from "vitest"
import { cleanup, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { api } from "../src/api"
import { App } from "../src/App"
import type { Overview } from "../src/model"
import { build, dashboard, hosts, jobs } from "./fixtures"

afterEach(cleanup)

async function open(data: Partial<Overview> = {}) {
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, hosts, jobs: [], ...data })
  const run = vi.spyOn(api, "run").mockResolvedValue(jobs)
  const user = userEvent.setup({ applyAccept: false })
  render(<App />)
  await user.click(await screen.findByRole("button", { name: "Build files" }))
  return { run, user }
}

const picker = (id: string) => screen.getByLabelText("Choose build file for " + id) as HTMLInputElement

test("review and run only the chosen host without any publication", async () => {
  const { user, run } = await open({ builds: [] })
  const file = new File(["one"], "candidate.deb")
  expect(picker("debian").accept).toBe(".deb")
  await user.upload(picker("debian"), file)
  await user.click(screen.getByText("Apply 1 file"))
  await user.click(screen.getByText("Run campaign"))
  const review = within(screen.getByRole("dialog"))
  expect(review.getByText("candidate.deb · 3 bytes")).toBeTruthy()
  expect(review.queryByText("ubuntu")).toBeNull()
  expect(run).not.toHaveBeenCalled()
  await user.click(review.getByText("Start run"))
  expect(run).toHaveBeenCalledWith({
    campaign: "default",
    hosts: ["debian"],
    files: new Map([["debian", file]]),
    matrix: null,
    build: null,
    revision: "abc",
  })
})

test("opt into a published fallback and supply a file for its missing target", async () => {
  const { user, run } = await open({ builds: [{ id: build, targets: ["debian"] }] })
  const file = new File(["ubuntu"], "new.deb")
  await user.upload(picker("ubuntu"), file)
  const fallback = within(screen.getByRole("dialog")).getByLabelText("Other hosts") as HTMLSelectElement
  expect(fallback.value).toBe("")
  await user.selectOptions(fallback, build)
  await user.click(screen.getByText("Apply 1 file"))
  await user.click(screen.getByText("Run campaign"))
  const review = within(screen.getByRole("dialog"))
  expect(review.getByText(build)).toBeTruthy()
  expect(review.getByText("new.deb · 6 bytes")).toBeTruthy()
  await user.click(review.getByText("Start run"))
  expect(run).toHaveBeenCalledWith(
    expect.objectContaining({
      hosts: ["debian", "ubuntu"],
      build,
      files: new Map([["ubuntu", file]]),
    }),
  )
})

test("describe the current file, format and readable size including the exact byte count", async () => {
  const { user } = await open()
  const input = picker("ubuntu")
  await user.upload(input, new File([new Uint8Array(1024 * 1024)], "release.deb"))
  const description = document.getElementById(input.getAttribute("aria-describedby")!)!
  expect(description.textContent).toContain("Ubuntu · .deb")
  expect(within(description).getByTitle("1048576 bytes").textContent).toContain("release.deb · 1\u00a0MiB")
})

test("reject empty or mismatched packages, respect reservations and allow clearing", async () => {
  const { user, run } = await open({ hosts: dashboard.hosts, builds: [] })
  expect(picker("debian").disabled).toBe(true)
  await user.upload(picker("ubuntu"), new File(["rpm"], "wrong.rpm"))
  expect(screen.getByRole("alert").textContent).toContain(".deb")
  await user.upload(picker("ubuntu"), new File([], "tiny.deb"))
  expect(screen.getByRole("alert").textContent).toContain("nonempty")
  await user.upload(picker("ubuntu"), new File(["1"], "tiny.deb"))
  await user.click(screen.getByText("Apply 1 file"))
  await user.click(screen.getByText("Build files (1)"))
  await user.click(screen.getByLabelText("Remove file for ubuntu"))
  await user.click(screen.getByText("Clear files"))
  expect((screen.getByText("Run campaign") as HTMLButtonElement).disabled).toBe(true)
  expect(run).not.toHaveBeenCalled()
})

test("send only the marked matrix host, even for two files with the same target and name", async () => {
  const { user, run } = await open({ hosts: [hosts[0]!, { ...hosts[0]!, id: "constructor", ssh: "other" }] })
  const cell = { group: "cli", excluded: "" }
  vi.spyOn(api, "matrix").mockResolvedValue([
    { variant: "A01/cli", code: "A01", label: "Help", cells: { debian: cell, constructor: cell } },
  ])
  const file = new File(["other"], "new.deb")
  await user.upload(picker("debian"), new File(["1"], "new.deb"))
  await user.upload(picker("constructor"), file)
  await user.click(screen.getByText("Apply 2 files"))
  await user.click(screen.getByRole("button", { name: "Case matrix" }))
  await user.click(await screen.findByRole("checkbox", { name: "constructor/A01/cli" }))
  await user.click(screen.getByText("Run selected"))
  const review = within(screen.getByRole("dialog"))
  expect(review.getByText("new.deb · 5 bytes")).toBeTruthy()
  expect(review.queryByText(/1 byte/)).toBeNull()
  await user.click(review.getByText("Start run"))
  const selection = run.mock.calls[0]![0]
  expect(selection.build).toBeNull()
  expect(selection.hosts).toEqual(["constructor"])
  expect(selection.matrix).toEqual({ constructor: ["A01/cli"] })
  expect([...selection.files!.keys()]).toEqual(["constructor"])
  expect(selection.files!.get("constructor")).toBe(file)
})
