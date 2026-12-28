import { memo, useCallback, useMemo, useState } from "react"
import { Ban, LoaderCircle } from "lucide-react"
import { api } from "./api"
import { SearchField } from "./Jobs"
import { plural } from "./model"
import type { Matrix, Row } from "./model"
import { useResource } from "./useResource"

export function selections(marks: Set<string>, hosts: string[]): Matrix {
  const result: Matrix = Object.create(null)
  for (const key of marks) {
    const pivot = key.indexOf("/")
    const name = key.slice(0, pivot)
    if (hosts.includes(name)) (result[name] ??= []).push(key.slice(pivot + 1))
  }
  return result
}

export function variantName(variant: string) {
  return variant
    .split("/")
    .slice(1)
    .filter((value) => !["default", "none", "cli"].includes(value))
    .join(" · ")
}

function hostCell(row: Row, name: string) {
  return Object.hasOwn(row.cells, name) ? row.cells[name] : undefined
}

type Change = (marks: Set<string>) => void
function Toggle({
  label,
  keys,
  marks,
  change,
}: {
  label: string
  keys: string[]
  marks: Set<string>
  change: Change
}) {
  const count = keys.reduce((n, key) => n + Number(marks.has(key)), 0)
  return (
    <input
      type="checkbox"
      title={label}
      aria-label={label}
      disabled={!keys.length}
      checked={count > 0 && count === keys.length}
      ref={(node) => {
        if (node) node.indeterminate = count > 0 && count < keys.length
      }}
      onChange={(event) => {
        const next = new Set(marks)
        for (const key of keys) {
          if (event.target.checked) next.add(key)
          else next.delete(key)
        }
        change(next)
      }}
    />
  )
}

type Props = { campaign: string; revision: string; hostIds: string; marks: Set<string>; change: Change }
export const CaseMatrix = memo(function CaseMatrix({ campaign, revision, hostIds, marks, change }: Props) {
  const [query, setQuery] = useState("")
  const [selected, setSelected] = useState(false)
  const [refresh, setRefresh] = useState(0)
  const load = useCallback(
    (signal: AbortSignal) => api.matrix(campaign, revision, signal),
    [campaign, revision],
  )
  const { data, error } = useResource(campaign + revision, load, refresh)
  const hosts = useMemo(() => (hostIds ? hostIds.split(",") : []), [hostIds])
  const rows = useMemo(() => {
    const term = query.toLowerCase().trim()
    return (data ?? []).filter(
      (row) =>
        hosts.some((name) => hostCell(row, name)) &&
        (row.variant + " " + row.label + " " + variantName(row.variant)).toLowerCase().includes(term) &&
        (!selected || hosts.some((name) => marks.has(name + "/" + row.variant))),
    )
  }, [data, hosts, query, selected, marks])
  function keys(row: Row) {
    return hosts
      .filter((name) => hostCell(row, name)?.excluded === "")
      .map((name) => name + "/" + row.variant)
  }
  const eligible = rows.flatMap(keys)
  if (error)
    return (
      <div className="alert" role="alert">
        <span>{error}</span>
        <button onClick={() => setRefresh((n) => n + 1)}>Try again</button>
      </div>
    )
  if (!data)
    return (
      <div className="empty spin">
        <LoaderCircle />
        Loading case matrix…
      </div>
    )
  if (!hosts.length)
    return (
      <div className="empty">
        <h2>No hosts selected</h2>
        <p>Choose available hosts above to compare cases.</p>
      </div>
    )

  return (
    <section aria-label="Case selection">
      <div className="toolbar matrix-tools">
        <SearchField value={query} setValue={setQuery} placeholder="Find a case, backend or filesystem" />
        <label className="check">
          <input type="checkbox" checked={selected} onChange={(e) => setSelected(e.target.checked)} />
          Selected only
        </label>
        <span aria-live="polite">{plural(marks.size, "cell")} selected</span>
        <button
          className="subtle"
          disabled={!marks.size}
          onClick={() => {
            change(new Set())
            setSelected(false)
          }}
        >
          Clear selection
        </button>
      </div>
      <div
        className="matrix-frame table-frame"
        tabIndex={0}
        role="region"
        aria-label="Scrollable case matrix"
      >
        <table className="matrix">
          <thead>
            <tr>
              <th scope="col">
                <div className="case-title">
                  <Toggle label="Select all visible cells" keys={eligible} marks={marks} change={change} />
                  <span>Test case · {rows.length} variants</span>
                </div>
              </th>
              {hosts.map((name) => (
                <th scope="col" key={name}>
                  <label title={name}>
                    <span>{name}</span>
                    <Toggle
                      label={"Select visible cases on " + name}
                      keys={eligible.filter((key) => key.startsWith(name + "/"))}
                      marks={marks}
                      change={change}
                    />
                  </label>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.variant}>
                <th scope="row">
                  <div className="case-title">
                    <Toggle
                      label={"Select row " + row.variant}
                      keys={keys(row)}
                      marks={marks}
                      change={change}
                    />
                    <div title={row.variant}>
                      <strong>
                        <code>{row.code}</code> {row.label}
                      </strong>
                      <small>{variantName(row.variant)}</small>
                    </div>
                  </div>
                </th>
                {hosts.map((name) => {
                  const cell = hostCell(row, name)
                  const id = name + "/" + row.variant
                  if (!cell)
                    return (
                      <td
                        key={name}
                        className="unavailable"
                        aria-label="Unavailable"
                        title="Unavailable on this target"
                      >
                        —
                      </td>
                    )
                  if (cell.excluded)
                    return (
                      <td key={name} title={cell.excluded}>
                        <span className="excluded" aria-label={"Excluded. " + cell.excluded} tabIndex={0}>
                          <Ban size={14} />
                          <span>{cell.excluded}</span>
                        </span>
                      </td>
                    )
                  return (
                    <td key={name} className={marks.has(id) ? "marked" : ""}>
                      <label>
                        <Toggle label={id} keys={[id]} marks={marks} change={change} />
                      </label>
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && (
          <div className="empty">
            <h2>No matching cases</h2>
            <button
              className="subtle"
              onClick={() => {
                setSelected(false)
                setQuery("")
              }}
            >
              Show all cases
            </button>
          </div>
        )}
      </div>
      <p className="footnote matrix-note">
        Row and column checkboxes affect visible cases. <Ban size={13} /> Excluded by site rules.{" "}
        <span>— Unavailable on this target.</span>
      </p>
    </section>
  )
})
