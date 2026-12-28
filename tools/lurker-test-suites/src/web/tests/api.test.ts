import { afterEach, expect, test, vi } from "vitest"
import { api } from "../src/api"
import { build } from "./fixtures"

const selection = { campaign: "default", hosts: ["debian", "ubuntu"], build, matrix: null, revision: "abc" }

afterEach(() => {
  vi.unstubAllGlobals()
})

function capture() {
  const fetch = vi.fn<typeof window.fetch>().mockResolvedValue(Response.json([]))
  vi.stubGlobal("fetch", fetch)
  return () => {
    const [url, request] = fetch.mock.calls[0]!
    expect(url).toBe("/api/run")
    expect(request?.method).toBe("POST")
    expect((request?.headers as Headers).has("Authorization")).toBe(true)
    return { headers: request!.headers as Headers, body: request!.body }
  }
}

test("published runs keep the existing JSON request", async () => {
  const sent = capture()
  await api.run(selection)
  const { headers, body } = sent()
  expect(headers.get("Content-Type")).toBe("application/json")
  expect(JSON.parse(body as string)).toEqual(selection)
})

test("send reviewed metadata first and one binary part per named host", async () => {
  const sent = capture()
  const name = 'Lurker "12" •.deb'
  const files = new Map([
    ["debian", new File(["1"], name)],
    ["ubuntu", new File(["xyz"], name)],
  ])
  await api.run({ ...selection, build: null, files })
  const { headers, body } = sent()
  expect(headers.has("Content-Type")).toBe(false)
  expect(body).toBeInstanceOf(FormData)
  const form = body as FormData
  expect([...form.keys()]).toEqual(["selection", "debian", "ubuntu"])
  expect(JSON.parse(form.get("selection") as string)).toEqual({
    ...selection,
    build: null,
    build_files: { debian: { name, bytes: 1 }, ubuntu: { name, bytes: 3 } },
  })
  for (const [host, file] of files) {
    const part = form.get(host) as File
    expect(part.name).toBe("package")
    expect(part.size).toBe(file.size)
  }
})
