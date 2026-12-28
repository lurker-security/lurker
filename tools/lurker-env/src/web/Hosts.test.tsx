import { afterEach, beforeAll, expect, test, vi } from "vitest"
import { cleanup, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Editor, Inventory } from "./Hosts"
import { fakeClient, host, mockDialogs, state } from "./fixtures"

beforeAll(mockDialogs)
afterEach(cleanup)

test("adding an SSH host sends only explicit settings with the original revision", async () => {
  const user = userEvent.setup()
  const client = fakeClient()
  const onSave = vi.fn()
  render(
    <Editor
      client={client}
      edit={{ revision: "original" }}
      profiles={state.profiles}
      onClose={vi.fn()}
      onSave={onSave}
      welcome
    />,
  )
  await user.type(screen.getByLabelText("Host ID"), "test-1")
  await user.selectOptions(screen.getByRole("combobox"), "macos")
  await user.type(screen.getByLabelText("SSH alias or address"), "builder")
  await user.type(screen.getByLabelText("Port"), "2200")
  await user.click(screen.getByRole("button", { name: "Add host" }))
  await waitFor(() => expect(onSave).toHaveBeenCalledWith("test-1"))
  expect(client.host).toHaveBeenCalledWith("add", "test-1", "original", {
    platform: "macos",
    ssh: "builder",
    user: "",
    port: 2200,
  })
})

test("editing preserves defaults and removing requires confirmation", async () => {
  const user = userEvent.setup()
  const client = fakeClient()
  vi.mocked(client.host).mockRejectedValueOnce(new Error("Inventory changed"))
  render(
    <Editor
      client={client}
      edit={{ revision: "original", host }}
      profiles={state.profiles}
      onClose={vi.fn()}
      onSave={vi.fn()}
    />,
  )
  await user.type(screen.getByLabelText("SSH user"), "ops")
  await user.click(screen.getByRole("button", { name: "Save changes" }))
  expect((await screen.findByRole("alert")).textContent).toContain("Inventory changed")
  expect(client.host).toHaveBeenCalledWith("edit", host.id, "original", { user: "devops" })
  await user.click(screen.getByRole("button", { name: "Remove" }))
  expect(client.host).toHaveBeenCalledTimes(1)
  await user.click(screen.getByRole("button", { name: "Remove host" }))
  expect(client.host).toHaveBeenCalledWith("remove", host.id, "original")
})

test("all available excludes a running target and busy hosts are read-only", async () => {
  const user = userEvent.setup()
  const onSelect = vi.fn()
  const onEdit = vi.fn()
  render(<Inventory state={state} selected={[]} onSelect={onSelect} onEdit={onEdit} />)
  await user.click(screen.getByLabelText("Select build-01"))
  await user.click(screen.getByLabelText("Edit build-01"))
  expect(onSelect).not.toHaveBeenCalled()
  expect(onEdit).not.toHaveBeenCalled()
  await user.click(screen.getByLabelText("All available hosts"))
  expect(onSelect).toHaveBeenCalledWith(["build-02"])
  await user.click(screen.getByLabelText("Edit build-02"))
  expect(onEdit).toHaveBeenCalledWith({ host: state.hosts[1], revision: state.revision })
})
