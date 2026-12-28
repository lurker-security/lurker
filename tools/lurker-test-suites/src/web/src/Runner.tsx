import { useEffect, useRef, useState } from "react"
import { ChevronDown, Info, Play, Server } from "lucide-react"
import { api } from "./api"
import { Dialog } from "./Dialog"
import { busy, buildName, explain, plural } from "./model"
import type { Build, Host, Overview, Selection } from "./model"

type Choice = Host & { reason: string }

function choices(data: Overview, build?: Build): Choice[] {
  const active = new Set(data.jobs.filter(busy).map((job) => job.host))
  return data.hosts.map((host) => ({
    ...host,
    reason: active.has(host.id)
      ? "Reserved"
      : build && !build.targets.includes(host.target)
        ? "No package"
        : "",
  }))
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
                  <small>{host.reason || host.platform}</small>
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
        <div>
          <span className="muted">Published build</span>
          <code>{selection.build}</code>
        </div>
        <div>
          <span className="muted">{plural(selection.hosts.length, "host")}</span>
          <ul>
            {selection.hosts.map((host) => (
              <li key={host}>
                <strong>{host}</strong>
                <span>
                  {selection.matrix ? plural(selection.matrix[host]!.length, "case") : "Full campaign"}
                </span>
              </li>
            ))}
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
            {pending ? "Preparing…" : "Start run"}
          </button>
        </div>
      </div>
    </Dialog>
  )
}

export function Runner({
  data,
  offline,
  complete,
}: {
  data: Overview
  offline: boolean
  complete: (message: string) => void
}) {
  const [campaign, setCampaign] = useState("default")
  const [chosenBuild, setBuild] = useState(data.builds[0]?.id ?? "")
  const [picked, setPicked] = useState<string[] | null>(null)
  const [review, setReview] = useState<Selection | null>(null)
  const build = data.builds.find((item) => item.id === chosenBuild)
  const options = choices(data, build)
  const names = options
    .filter((host) => !host.reason && (!picked || picked.includes(host.id)))
    .map((host) => host.id)
  const available = options.filter((host) => !host.reason).length
  const label = data.campaigns[campaign]!.label

  return (
    <section aria-label="Run tests" className="launch">
      <div className="launcher">
        <label>
          Campaign
          <select value={campaign} onChange={(e) => setCampaign(e.target.value)}>
            {Object.entries(data.campaigns).map(([id, definition]) => (
              <option key={id} value={id}>
                {definition.label}
              </option>
            ))}
          </select>
        </label>
        <label>
          Published build
          <select
            title={chosenBuild}
            disabled={!data.builds.length}
            value={chosenBuild}
            onChange={(e) => setBuild(e.target.value)}
          >
            {!build && (
              <option value={chosenBuild} disabled>
                {data.builds.length ? "Choose a build" : "No published builds"}
              </option>
            )}
            {data.builds.map((item) => (
              <option key={item.id} value={item.id}>
                {buildName(item.id)}
              </option>
            ))}
          </select>
        </label>
        <HostPicker hosts={options} names={names} change={setPicked} />
        <button
          className="primary"
          disabled={!names.length || !build || offline}
          onClick={() =>
            setReview({
              hosts: names,
              build: chosenBuild,
              campaign,
              matrix: null,
              revision: data.revision,
            })
          }
        >
          <Play size={16} />
          Run campaign
        </button>
      </div>
      {(!data.builds.length || available < data.hosts.length) && (
        <div className="launch-note">
          <Info size={15} />
          {!data.builds.length ? (
            <span>
              Publish a build to <code>{data.package_root}</code> to run tests.
            </span>
          ) : (
            <span>
              {available} of {data.hosts.length} hosts available. Open Hosts to see reservations or missing
              packages.
            </span>
          )}
        </div>
      )}
      {review && (
        <ConfirmRun
          selection={review}
          label={label}
          close={() => setReview(null)}
          complete={(message) => {
            setReview(null)
            complete(message)
          }}
        />
      )}
    </section>
  )
}
