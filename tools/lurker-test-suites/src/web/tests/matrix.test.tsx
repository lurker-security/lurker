import { afterEach, expect, test, vi } from "vitest"
import { cleanup, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { api } from "../src/api"
import { App } from "../src/App"
import type { Row } from "../src/model"
import { dashboard, hosts, jobs } from "./fixtures"

afterEach(cleanup)

const eligible = { group: "cli-file", excluded: "" }
const age = "E01/age/none/none/file/login-user/cli/passphrase/none/default"
const gpg = "E02/gnupg/none/none/file/login-user/cli/passphrase/none/default"
const rows = [
  { variant: age, code: "E01", label: "Encrypt a file", cells: { debian: eligible, ubuntu: eligible } },
  {
    variant: gpg,
    code: "E02",
    label: "Decrypt a file",
    cells: { debian: { ...eligible, excluded: "Old GnuPG" }, ubuntu: eligible },
  },
]

async function openMatrix(inventory = hosts, assignments: Row[] = rows) {
  vi.spyOn(api, "overview").mockResolvedValue({ ...dashboard, hosts: inventory, jobs: [] })
  vi.spyOn(api, "matrix").mockResolvedValue(assignments)
  const run = vi.spyOn(api, "run").mockResolvedValue(jobs)
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole("button", { name: "Case matrix" }))
  await screen.findByRole("table")
  return { run, user }
}

test("review and submit an asymmetric combination of exact variants", async () => {
  const { run, user } = await openMatrix()
  expect(screen.queryByRole("checkbox", { name: "debian/" + gpg })).toBeNull()
  await user.click(screen.getByRole("checkbox", { name: "debian/" + age }))
  await user.click(screen.getByRole("checkbox", { name: "ubuntu/" + gpg }))
  await user.click(screen.getByText("Run selected"))
  const review = within(screen.getByRole("dialog"))
  expect(review.getByText("debian")).toBeTruthy()
  expect(review.getByText("ubuntu")).toBeTruthy()
  await user.click(review.getByText("Start run"))
  expect(run).toHaveBeenCalledWith(
    expect.objectContaining({ hosts: ["debian", "ubuntu"], matrix: { debian: [age], ubuntu: [gpg] } }),
  )
  await screen.findByText("Job overview")
})

test("column toggles apply only to filtered rows and keep hidden choices", async () => {
  const { run, user } = await openMatrix()
  await user.click(screen.getByRole("checkbox", { name: "Select row " + age }))
  await user.type(screen.getByRole("searchbox"), "gnupg")
  await user.click(screen.getByRole("checkbox", { name: "Select visible cases on ubuntu" }))
  await user.click(screen.getByText("Run selected"))
  await user.click(screen.getByText("Start run"))
  expect(run).toHaveBeenCalledWith(expect.objectContaining({ matrix: { debian: [age], ubuntu: [age, gpg] } }))
})

test("no unchecked or stale cells survive changing host set and campaign", async () => {
  const { user } = await openMatrix()
  const run = screen.getByText("Run selected") as HTMLButtonElement
  expect(run.disabled).toBe(true)
  await user.click(screen.getByRole("checkbox", { name: "Select all visible cells" }))
  expect(screen.getByText("3 cells selected")).toBeTruthy()
  await user.click(screen.getByRole("button", { name: /Select hosts/ }))
  await user.click(screen.getByRole("checkbox", { name: "ubuntu" }))
  await user.keyboard("{Escape}")
  expect(screen.getByText("1 cell selected")).toBeTruthy()
  await user.selectOptions(screen.getByRole("combobox", { name: "Campaign" }), "files")
  await screen.findByText("0 cells selected")
  expect(run.disabled).toBe(true)
  expect(api.matrix).toHaveBeenCalledWith("files", "abc", expect.any(AbortSignal))
})

test("a host named constructor gets only the cells explicitly assigned to it", async () => {
  const alias = { ...hosts[0]!, id: "constructor" }
  const { user } = await openMatrix(
    [alias, hosts[1]!],
    [
      { ...rows[0]!, cells: { constructor: eligible, ubuntu: eligible } },
      { ...rows[1]!, cells: { ubuntu: eligible } },
    ],
  )
  expect(screen.getByRole("checkbox", { name: "constructor/" + age })).toBeTruthy()
  expect(screen.queryByRole("checkbox", { name: "constructor/" + gpg })).toBeNull()
  await user.click(screen.getByRole("checkbox", { name: "Select all visible cells" }))
  expect(screen.getByText("3 cells selected")).toBeTruthy()
})
