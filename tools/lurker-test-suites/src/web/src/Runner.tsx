import { useEffect, useRef, useState } from "react"
import { ChevronDown, FileUp, Info, Play, Server } from "lucide-react"
import { api } from "./api"
import { BuildFiles, BuildSelect } from "./BuildFiles"
import { CaseMatrix, selections, variantName } from "./Matrix"
import { Dialog } from "./Dialog"
import { explain, plural } from "./model"
import type { Build, Host, Overview, Selection } from "./model"

type Choice = Host & { reason: string; file?: File }

function choices(data: Overview, files: Map<string, File>, build?: Build): Choice[] {
  return data.hosts.map((host) => {
    const file = files.get(host.id)
    const missing = !file && (build ? !build.targets.includes(host.target) : files.size > 0)
    return { ...host, file, reason: host.reserved_by ? "Reserved" : missing ? "No package" : "" }
  })
}

function HostPicker({
  hosts,
  names,
  change,
}: {
  hosts: Choice[]
  names: string[]
  change: (names: string[]) => void
}) {
  const [open, setOpen] = useState(false)
  const menu = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const available = hosts.filter((host) => !host.reason).map((host) => host.id)
  const description = !names.length
    ? "Select hosts"
    : names.length === hosts.length
      ? "All hosts (" + names.length + ")"
      : names.length === 1
        ? names[0]
        : plural(names.length, "host")
  useEffect(() => {
    if (!open) return
    const dismiss = (event: PointerEvent) => {
      if (!menu.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener("pointerdown", dismiss)
    return () => document.removeEventListener("pointerdown", dismiss)
  }, [open])
  return (
    <div
      className="host-picker"
      ref={menu}
      onBlur={(e) => {
        if (!menu.current?.contains(e.relatedTarget)) setOpen(false)
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          setOpen(false)
          trigger.current?.focus()
        }
      }}
    >
      <span>Hosts</span>
      <button
        className="subtle"
        ref={trigger}
        aria-expanded={open}
        aria-label={"Select hosts, " + description}
        onClick={() => setOpen(!open)}
      >
        <Server size={16} />
        <span>{description}</span>
        <ChevronDown size={16} />
      </button>
      {open && (
        <div className="popover" role="group" aria-label="Host selection">
          <div className="bulk">
            <button onClick={() => change(available)}>All available</button>
            <button onClick={() => change([])}>Clear</button>
          </div>
          <div className="host-choices">
            {hosts.map((host) => (
              <label key={host.id} className="check">
                <input
                  type="checkbox"
                  aria-label={host.id}
                  checked={names.includes(host.id)}
                  disabled={!!host.reason}
                  onChange={(e) =>
                    change(e.target.checked ? [...names, host.id] : names.filter((name) => name !== host.id))
                  }
                />
                <span>
                  {host.id}
                  <small>{host.reason || host.file?.name || host.platform}</small>
                </span>
              </label>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

export function ConfirmRun({
  selection,
  label,
  close,
  complete,
}: {
  selection: Selection
  label: string
  close: () => void
  complete: (message: string) => void
}) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  async function submit() {
    if (pending) return
    setError("")
    setPending(true)
    try {
      const jobs = await api.run(selection)
      complete("Submitted " + plural(jobs.length, "job"))
    } catch (e) {
      setError(explain(e))
      setPending(false)
    }
  }
  return (
    <Dialog title={"Run " + label + "?"} onClose={close} pending={pending}>
      <div className="review">
        {selection.build && (
          <div>
            <span className="muted">Published build</span>
            <code>{selection.build}</code>
          </div>
        )}
        {selection.files && (
          <p>Only use trusted packages. This pilot saves a copy of each uploaded file for retries.</p>
        )}
        <div>
          <span className="muted">{plural(selection.hosts.length, "host")}</span>
          <ul>
            {selection.hosts.map((host) => {
              const file = selection.files?.get(host)
              return (
                <li key={host}>
                  <div className="review-host">
                    {selection.matrix ? (
                      <details>
                        <summary>
                          <strong>{host}</strong> · {plural(selection.matrix[host]!.length, "case")}
                        </summary>
                        {selection.matrix[host]!.map((variant) => (
                          <div className="review-variant" key={variant} title={variant}>
                            {variant.split("/")[0]} · {variantName(variant)}
                          </div>
                        ))}
                      </details>
                    ) : (
                      <strong>{host}</strong>
                    )}
                    {selection.files && (
                      <small className="file-name">
                        {file ? file.name + " · " + plural(file.size, "byte") : "Published build"}
                      </small>
                    )}
                  </div>
                  {!selection.matrix && <span>Full campaign</span>}
                </li>
              )
            })}
          </ul>
        </div>
        <p>
          The worker installs the selected package, runs the tests and restores the previous installation.
        </p>
        {error && (
          <p className="negative" role="alert">
            {error}
          </p>
        )}
        <div className="dialog-actions">
          <button className="subtle" onClick={close} disabled={pending}>
            Cancel
          </button>
          <button className="primary" onClick={() => void submit()} disabled={pending}>
            <Play size={15} />
            {pending ? (selection.files ? "Uploading & preparing…" : "Preparing…") : "Start run"}
          </button>
        </div>
      </div>
    </Dialog>
  )
}

export function Runner({
  data,
  offline,
  matrixPage,
  complete,
}: {
  data: Overview
  matrixPage: boolean
  offline: boolean
  complete: (message: string) => void
}) {
  const [campaign, setCampaign] = useState("default")
  const [chosenBuild, setBuild] = useState(data.builds[0]?.id ?? "")
  const [files, setFiles] = useState(new Map<string, File>())
  const [editing, setEditing] = useState(false)
  const [picked, setPicked] = useState<string[] | null>(null)
  const [marks, setMarks] = useState<Set<string>>(() => new Set())
  const [review, setReview] = useState<Selection | null>(null)
  const build = data.builds.find((item) => item.id === chosenBuild)
  const options = choices(data, files, build)
  const names = options
    .filter((host) => !host.reason && (!picked || picked.includes(host.id)))
    .map((host) => host.id)
  const available = options.filter((host) => !host.reason).length
  const label = data.campaigns[campaign]!.label
  const matrix = matrixPage ? selections(marks, names) : null
  const requested = matrix ? Object.keys(matrix) : names
  const included = new Map([...files].filter(([name]) => requested.includes(name)))
  const unavailable = matrix && marks.size !== Object.values(matrix).flat().length
  function filterHosts(hosts: string[]) {
    setPicked(hosts)
    setMarks(new Set([...marks].filter((key) => hosts.includes(key.split("/")[0]!))))
  }
  function applyFiles(next: Map<string, File>, fallback: string) {
    setEditing(false)
    setFiles(next)
    setBuild(fallback)
    const assigned = [...next.keys()].filter((id) => files.get(id) !== next.get(id))
    if (picked) setPicked([...new Set([...picked, ...assigned])])
    const options = choices(
      data,
      next,
      data.builds.find((item) => item.id === fallback),
    )
    const usable = new Set(options.filter((host) => !host.reason).map((host) => host.id))
    setMarks(new Set([...marks].filter((key) => usable.has(key.split("/")[0]!))))
  }

  return (
    <>
      <section aria-label="Run tests" className="launch">
        <div className="launcher">
          <label>
            Campaign
            <select
              value={campaign}
              onChange={(e) => {
                setCampaign(e.target.value)
                setMarks(new Set())
              }}
            >
              {Object.entries(data.campaigns).map(([id, definition]) => (
                <option key={id} value={id}>
                  {definition.label}
                </option>
              ))}
            </select>
          </label>
          <div className="build-picker">
            <BuildSelect
              builds={data.builds}
              value={chosenBuild}
              files={files.size > 0}
              change={(id) => applyFiles(files, id)}
            />
            <button className={"subtle" + (files.size ? " has-files" : "")} onClick={() => setEditing(true)}>
              <FileUp size={16} />
              Build files{files.size ? " (" + files.size + ")" : ""}
            </button>
          </div>
          <HostPicker hosts={options} names={names} change={filterHosts} />
          <button
            className="primary"
            disabled={
              !requested.length || (!build && included.size !== requested.length) || offline || !!unavailable
            }
            onClick={() =>
              setReview({
                hosts: requested,
                build: included.size === requested.length ? null : chosenBuild,
                ...(included.size ? { files: included } : {}),
                campaign,
                matrix,
                revision: data.revision,
              })
            }
          >
            <Play size={16} />
            {matrixPage ? "Run selected" : "Run campaign"}
          </button>
        </div>
        {(files.size > 0 || !data.builds.length || available < data.hosts.length) && (
          <div className="launch-note">
            <Info size={15} />
            {files.size ? (
              <span>
                {plural(included.size, "build file")} in this run.{" "}
                {build ? "Other selected hosts use the published build." : "Only hosts with a file can run."}
              </span>
            ) : !data.builds.length ? (
              <span>
                Choose build files or publish a build to <code>{data.package_root}</code> to run tests.
              </span>
            ) : (
              <span>
                {available} of {data.hosts.length} hosts available. Open Hosts to see reservations or missing
                packages.
              </span>
            )}
          </div>
        )}
        {unavailable && (
          <div className="launch-note warning">
            A selected host became unavailable. Clear the selection or adjust the host list.
          </div>
        )}
        {editing && (
          <BuildFiles
            data={data}
            files={files}
            build={build}
            close={() => setEditing(false)}
            apply={applyFiles}
          />
        )}
        {review && (
          <ConfirmRun
            selection={review}
            label={label}
            close={() => setReview(null)}
            complete={(message) => {
              setReview(null)
              setMarks(new Set())
              complete(message)
            }}
          />
        )}
      </section>
      {matrixPage && (
        <CaseMatrix
          key={campaign}
          campaign={campaign}
          revision={data.revision}
          hostIds={names.join(",")}
          marks={marks}
          change={setMarks}
        />
      )}
    </>
  )
}
