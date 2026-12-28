// @vitest-environment jsdom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Inspector } from "../../src/web/Inspector";
import { client, job, snapshot } from "./fixtures";

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
});
afterEach(cleanup);

function props(status: string) {
  const data = snapshot();
  return {
    api: client(data),
    data,
    job: job("debian", status),
    refresh: vi.fn(),
    offline: false,
    onOpen: vi.fn(),
  };
}

test("an active job follows its own log and older pages remain reachable", async () => {
  const p = props("RUNNING");
  const user = userEvent.setup();
  vi.mocked(p.api.logs).mockImplementation(async (_, name, before) => ({
    files: ["host.log", "b04-compiler.txt"],
    name,
    size: 100000,
    start: before ? 0 : 2000,
    text: before ? "first page" : name + " tail",
  }));
  render(<Inspector {...p} />);
  await screen.findByText("host.log tail");
  await user.selectOptions(
    screen.getByLabelText("Log file"),
    "b04-compiler.txt",
  );
  await screen.findByText("b04-compiler.txt tail");
  await user.click(screen.getByRole("button", { name: "Earlier" }));
  await screen.findByText("first page");
  expect(p.api.logs).toHaveBeenLastCalledWith(
    p.job.id,
    "b04-compiler.txt",
    2000,
    expect.anything(),
  );
  await user.click(screen.getByRole("button", { name: "Later" }));
  await screen.findByText("b04-compiler.txt tail");
});

test("pause, resume and confirmed abort send one command to the selected job", async () => {
  const p = props("RUNNING");
  const user = userEvent.setup();
  const { rerender } = render(<Inspector {...p} />);
  await user.click(screen.getByRole("button", { name: "Pause" }));
  expect(p.api.act).toHaveBeenLastCalledWith(p.job.id, "pause");
  rerender(<Inspector {...p} job={job("debian", "PAUSED")} />);
  await user.click(screen.getByRole("button", { name: "Resume" }));
  expect(p.api.act).toHaveBeenLastCalledWith(p.job.id, "resume");
  await user.click(screen.getByRole("button", { name: "Abort" }));
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(p.api.act).toHaveBeenCalledTimes(2);
  await user.click(screen.getByRole("button", { name: "Abort" }));
  await user.click(screen.getByRole("button", { name: "Abort job" }));
  expect(p.api.act).toHaveBeenLastCalledWith(p.job.id, "abort");
  expect(p.refresh).toHaveBeenCalledTimes(3);
});

test("failed job opens the new attempt, and never sends another host", async () => {
  const p = props("FAIL");
  const user = userEvent.setup();
  render(<Inspector {...p} />);
  expect(screen.getByRole("alert").textContent).toBe("Compiler failed");
  expect(screen.queryByRole("button", { name: "Pause" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Retry job" }));
  expect(p.api.act).toHaveBeenCalledWith(p.job.id, "retry");
  await waitFor(() =>
    expect(p.onOpen).toHaveBeenCalledWith("build-123:debian"),
  );
});

test("a retained result renders hostile output as plain text", async () => {
  const p = props("PASS");
  vi.mocked(p.api.logs).mockResolvedValue({
    files: ["host.log"],
    name: "host.log",
    start: 0,
    size: 9,
    text: "<script>throw 1</script>",
  });
  render(<Inspector {...p} />);
  await screen.findByText("<script>throw 1</script>");
  expect(document.querySelector("script")).toBeNull();
  expect(screen.queryByRole("button", { name: "Retry job" })).toBeNull();
});
