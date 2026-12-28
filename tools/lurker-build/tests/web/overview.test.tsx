// @vitest-environment jsdom
import { afterEach, expect, test, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Overview } from "../../src/web/Overview";
import { client, job, snapshot } from "./fixtures";

afterEach(cleanup);

function props() {
  const data = snapshot();
  return {
    data,
    api: client(data),
    refresh: vi.fn(),
    onOpen: vi.fn(),
    offline: false,
  };
}

test("launch the whole fleet, an explicit subset and a single row", async () => {
  const p = props();
  p.data.hosts.push({ ...p.data.hosts[0], id: "fedora", ssh: "third" });
  const user = userEvent.setup();
  render(<Overview {...p} />);
  await user.click(screen.getByRole("button", { name: "Build all (3)" }));
  expect(p.api.start).toHaveBeenCalledWith(
    ["debian", "ubuntu", "fedora"],
    "HEAD",
    "build",
    "v1",
  );
  await user.click(screen.getByLabelText("Select Debian"));
  await user.click(screen.getByLabelText("Select Fedora"));
  await user.clear(screen.getByLabelText("Git revision"));
  await user.type(screen.getByLabelText("Git revision"), "release");
  await user.selectOptions(screen.getByLabelText("Job type"), "validate");
  await user.click(
    screen.getByRole("button", { name: "Validate selected (2)" }),
  );
  expect(p.api.start).toHaveBeenLastCalledWith(
    ["debian", "fedora"],
    "release",
    "validate",
    "v1",
  );
  await user.click(screen.getByRole("button", { name: "Validate Ubuntu" }));
  expect(p.api.start).toHaveBeenLastCalledWith(
    ["ubuntu"],
    "release",
    "validate",
    "v1",
  );
});

test("do not expand a stale selection when a target is taken", async () => {
  const p = props();
  const user = userEvent.setup();
  const { rerender } = render(<Overview {...p} />);
  await user.click(screen.getByLabelText("Select Ubuntu"));
  p.data.hosts[1].busy = true;
  rerender(<Overview {...p} />);
  await user.click(screen.getByRole("button", { name: "Build selected (1)" }));
  expect(p.api.start).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Clear selection" }));
  await user.click(screen.getByRole("button", { name: "Build available (1)" }));
  expect(p.api.start).toHaveBeenCalledWith(["debian"], "HEAD", "build", "v1");
});

test("search retained jobs, filter active jobs, and open one failure", async () => {
  const p = props();
  const user = userEvent.setup();
  const failed = job("ubuntu", "FAIL");
  p.data.jobs = [failed, job("debian", "RUNNING"), job("fedora", "PASS")];
  render(<Overview {...p} />);
  expect(screen.getAllByRole("progressbar")).toHaveLength(3);
  await user.click(screen.getByRole("button", { name: /Active 1/ }));
  expect(screen.getAllByRole("progressbar")).toHaveLength(1);
  await user.click(screen.getByRole("button", { name: /All jobs 3/ }));
  await user.type(screen.getByLabelText("Search jobs"), "ubuntu");
  await user.click(screen.getByText("Compiler failed"));
  expect(p.onOpen).toHaveBeenCalledWith(failed);
});
