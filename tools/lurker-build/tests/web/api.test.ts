// @vitest-environment jsdom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { apiClient } from "../../src/web/api";

const fetcher = vi.fn();

beforeEach(() => {
  window.sessionStorage.clear();
  window.history.replaceState(null, "", "/#token=secret");
  vi.stubGlobal(
    "fetch",
    fetcher.mockResolvedValue({ ok: true, json: async () => ({}) }),
  );
});
afterEach(() => {
  vi.unstubAllGlobals();
  fetcher.mockReset();
});

test("the session token is removed from the URL and survives tab reloads", async () => {
  const api = apiClient();
  expect(window.location.hash).toBe("");
  await api.state();
  await apiClient().state();
  for (const [url, config] of fetcher.mock.calls) {
    expect(url).toBe("/api/state");
    expect(config.headers.Authorization).toBe("Bearer secret");
    expect(config.mode).toBe("same-origin");
    expect(config.redirect).toBe("error");
  }
});

test("send the precise target set, revision and inventory version", async () => {
  const api = apiClient();
  await api.start(["ubuntu", "debian"], "main", "build", "v1");
  expect(fetcher.mock.calls[0][0]).toBe("/api/start");
  expect(JSON.parse(fetcher.mock.calls[0][1].body)).toEqual({
    hosts: ["ubuntu", "debian"],
    commit: "main",
    kind: "build",
    version: "v1",
  });
  await api.act("op:debian", "pause");
  expect(JSON.parse(fetcher.mock.calls[1][1].body)).toEqual({
    job: "op:debian",
    action: "pause",
  });
});

test("surface server validation errors without retrying a mutation", async () => {
  fetcher.mockResolvedValueOnce({
    ok: false,
    json: async () => ({ error: "Stale inventory" }),
  });
  await expect(
    apiClient().edit("remove", "debian", null, "v1"),
  ).rejects.toThrow("Stale inventory");
  expect(fetcher).toHaveBeenCalledOnce();
});
