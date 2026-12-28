// @vitest-environment jsdom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HostForm, Hosts } from "../../src/web/Hosts";
import { ThemePicker } from "../../src/web/ui";
import palettes from "../../src/lurker_build/center/themes.json";
import { client, snapshot } from "./fixtures";

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
});
afterEach(cleanup);

test("adding a platform uses only the edited fields and original inventory version", async () => {
  const data = snapshot();
  data.hosts = [];
  const api = client(data);
  const user = userEvent.setup();
  const props = { api, data, refresh: vi.fn() };
  const { rerender } = render(<HostForm {...props} />);
  await user.click(screen.getByRole("radio", { name: "Fedora" }));
  await user.type(screen.getByLabelText("SSH alias or user@host"), "lab-fw");
  await user.type(screen.getByLabelText("Port"), "2222");
  rerender(<HostForm {...props} data={{ ...data, config_version: "v2" }} />);
  await user.click(screen.getByRole("button", { name: "Add host" }));
  expect(api.edit).toHaveBeenCalledWith(
    "add",
    "fedora",
    { ssh: "lab-fw", port: 2222, output_root: "/build", build_jobs: 2 },
    "v1",
  );
  expect(props.refresh).toHaveBeenCalledOnce();
});

test("editing validates and keeps the form open on a rejected update", async () => {
  const data = snapshot();
  const api = client(data);
  const user = userEvent.setup();
  vi.mocked(api.edit).mockRejectedValueOnce(new Error("Conflict"));
  render(<Hosts api={api} data={data} refresh={vi.fn()} />);
  await user.click(screen.getByRole("button", { name: "Edit Debian" }));
  await user.click(screen.getByRole("button", { name: "Save changes" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Conflict");
  expect(screen.getByRole("dialog")).toBeTruthy();
});

test("removal requires explicit confirmation", async () => {
  const data = snapshot();
  const api = client(data);
  const user = userEvent.setup();
  render(<Hosts api={api} data={data} refresh={vi.fn()} />);
  await user.click(screen.getByRole("button", { name: "Remove Ubuntu" }));
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(api.edit).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Remove Ubuntu" }));
  await user.click(screen.getByRole("button", { name: "Remove host" }));
  expect(api.edit).toHaveBeenCalledWith("remove", "ubuntu", null, "v1");
});

test("every palette updates document colors and the saved preference", async () => {
  const user = userEvent.setup();
  const save = vi.fn(async () => {});
  render(<ThemePicker saved="solarized-light" onSave={save} />);
  expect(document.documentElement.dataset.theme).toBe("solarized-light");
  for (const [id, palette] of Object.entries(palettes)) {
    await user.click(screen.getByRole("button", { name: /^Theme,/ }));
    await user.click(screen.getByRole("button", { name: palette.name }));
    expect(document.documentElement.style.getPropertyValue("--accent")).toBe(
      palette.accent,
    );
    expect(save).toHaveBeenLastCalledWith(id);
  }
});
