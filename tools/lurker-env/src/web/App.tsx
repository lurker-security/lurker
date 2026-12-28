import { useEffect, useLayoutEffect, useState } from "react"
import { ChevronDown, Keyboard, LoaderCircle, Moon, Play, RefreshCw, Sun } from "lucide-react"

import { AccessError, type Client } from "./api"
import { Dialog, Notice } from "./Dialog"
import { Editor, Inventory, type Edit } from "./Hosts"
import { Inspector } from "./Inspector"
import { Jobs } from "./Jobs"
import { RunDialog } from "./Run"
import { active, type State } from "./model"
import themes from "../../conf/themes.json"
import fish from "./anglerfish.svg"

type Theme = keyof typeof themes
const themeKey = "lurker-env.theme"

function preference(): Theme {
  try {
    const key = localStorage.getItem(themeKey)
    if (key && Object.hasOwn(themes, key)) return key as Theme
  } catch {
    /* Storage is optional. */
  }
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches
    ? "material-dark"
    : "material-light"
}

function ThemeSelector() {
  const [id, setId] = useState<Theme>(preference)
  const theme = themes[id]
  useLayoutEffect(() => {
    const root = document.documentElement
    for (const [key, value] of Object.entries(theme)) {
      if (key !== "name" && typeof value === "string") root.style.setProperty(`--${key}`, value)
    }
    root.style.colorScheme = theme.dark ? "dark" : "light"
    root.dataset.theme = id
  }, [id, theme])
  return (
    <label className="theme" title="Change theme">
      {theme.dark ? <Moon /> : <Sun />}
      <span>{theme.name}</span>
      <ChevronDown />
      <select
        aria-label="Theme"
        value={id}
        onChange={(event) => {
          const value = event.target.value as Theme
          setId(value)
          try {
            localStorage.setItem(themeKey, value)
          } catch {
            /* Session only */
          }
        }}
      >
        {Object.entries(themes).map(([key, theme]) => (
          <option key={key} value={key}>
            {theme.name}
          </option>
        ))}
      </select>
    </label>
  )
}

function useCenter(client: Client) {
  const [state, setState] = useState<State>()
  const [error, setError] = useState<Error>()
  const [sync, setSync] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    async function load() {
      let delay = 3500
      try {
        const current = await client.state(controller.signal)
        if (controller.signal.aborted) return
        setState(current)
        setError(undefined)
        delay = current.jobs.some((j) => active(j.status)) ? 1200 : 3000
      } catch (err) {
        if (controller.signal.aborted) return
        setError(err as Error)
        if (err instanceof AccessError) {
          setState(undefined)
          return
        }
      }
      timer = setTimeout(load, document.hidden ? 6000 : delay)
    }
    void load()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [client, sync])
  return { state, error, refresh: () => setSync((count) => count + 1) }
}

export function App({ client }: { client: Client }) {
  const { state, error, refresh } = useCenter(client)
  const [edit, setEdit] = useState<Edit>()
  const [run, setRun] = useState<{ state: State; selected: string[] }>()
  const [selection, setSelection] = useState<{ ids: string[]; revision: string }>()
  const [inspect, setInspect] = useState<string | null>()
  const [expanded, setExpanded] = useState(false)
  const [keys, setKeys] = useState(false)
  const [batch, setBatch] = useState(0)
  const welcome = state && !state.hosts.length && !state.jobs.length
  const activeJobs = state?.jobs.filter((j) => active(j.status)) || []
  const available =
    state?.hosts.map((h) => h.id).filter((id) => !activeJobs.some((j) => j.host === id)) || []
  const ids =
    selection && selection.revision === state?.revision
      ? selection.ids.filter((id) => available.includes(id))
      : []
  const canRun = !!available.length && !error
  const chosen = state?.jobs.find((j) => j.id === inspect)
  const openRun = () => {
    if (state && canRun) setRun({ state, selected: ids })
  }
  const clear = () => {
    setExpanded(false)
    setInspect(null)
  }
  const onSave = () => {
    setEdit(undefined)
    setSelection(undefined)
    refresh()
  }

  useEffect(() => {
    if (inspect === undefined && state?.jobs.length && window.innerWidth > 740)
      setInspect(state.jobs[0].id)
  }, [state, inspect])

  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (
        !state ||
        document.querySelector("dialog[open]") ||
        keys ||
        run ||
        edit ||
        event.ctrlKey ||
        event.metaKey ||
        event.altKey ||
        event.repeat
      )
        return
      if (
        event.target instanceof HTMLElement &&
        event.target.matches("input,select,textarea,[contenteditable]")
      )
        return
      if (event.key === "?") setKeys(true)
      else if (event.key === "Escape") {
        if (expanded) setExpanded(false)
        else clear()
      } else if (event.key === "/" && !welcome)
        document.querySelector<HTMLInputElement>(".search input")?.focus()
      else if (event.key === "n" && !welcome) setEdit({ revision: state.revision })
      else if (event.key === "r") openRun()
      else return
      event.preventDefault()
    }
    window.addEventListener("keydown", shortcut)
    return () => window.removeEventListener("keydown", shortcut)
  })

  return (
    <>
      <header>
        <div className="brand">
          <img src={fish} alt="" />
          Lurker <span>Env</span>
        </div>
        <div className={`connection push${error ? " lost" : ""}`}>
          <i />
          {error ? "Disconnected" : state ? "Live" : "Connecting"}
        </div>
        <button className="icon" onClick={refresh} title="Refresh" aria-label="Refresh">
          <RefreshCw />
        </button>
        <button
          className="icon keys"
          onClick={() => setKeys(true)}
          title="Keyboard shortcuts"
          aria-label="Keyboard shortcuts"
        >
          <Keyboard />
        </button>
        <ThemeSelector />
      </header>
      {error && (
        <div className="banner">
          <Notice>
            {error.message}
            {!(error instanceof AccessError) && " · Reconnecting…"}
          </Notice>
        </div>
      )}
      {!state && !error && (
        <div className="loading" role="status">
          <LoaderCircle className="spin" />
          Connecting to the command center…
        </div>
      )}
      {state &&
        (welcome ? (
          <main className="welcome">
            <div>
              <img src={fish} alt="" />
              <h1>Add your first SSH host</h1>
              <p>
                Use an OpenSSH alias or address. Lurker Env uses your existing SSH keys and only
                connects when you run a job.
              </p>
            </div>
            <Editor
              welcome
              client={client}
              edit={{ revision: state.revision }}
              profiles={state.profiles}
              onClose={onSave}
              onSave={onSave}
            />
          </main>
        ) : (
          <div className="workspace">
            <Inventory
              state={state}
              onEdit={setEdit}
              selected={ids}
              onSelect={(ids) => setSelection({ ids, revision: state.revision })}
            />
            <main className={expanded && chosen ? "expanded" : chosen ? "with-inspector" : ""}>
              <div className="titlebar">
                <h1>Command center</h1>
                <button
                  className="primary push"
                  aria-label={ids.length ? `Run job, ${ids.length} selected` : "Run job"}
                  onClick={openRun}
                  disabled={!canRun}
                >
                  <Play /> Run job{ids.length > 0 && <span>{ids.length}</span>}
                </button>
              </div>
              <Jobs
                key={batch}
                jobs={state.jobs}
                canRun={canRun}
                run={openRun}
                selected={chosen?.id}
                onSelect={(job) => setInspect(job.id)}
              />
              {chosen && (
                <Inspector
                  key={chosen.id}
                  client={client}
                  job={chosen}
                  onClose={clear}
                  onChange={(id) => {
                    if (id !== chosen.id) setBatch((v) => v + 1)
                    setInspect(id)
                    refresh()
                  }}
                  expanded={expanded}
                  toggleExpanded={() => setExpanded(!expanded)}
                />
              )}
            </main>
          </div>
        ))}
      {state && edit && (
        <Editor
          client={client}
          edit={edit}
          profiles={state.profiles}
          onClose={() => setEdit(undefined)}
          onSave={onSave}
        />
      )}
      {run && (
        <RunDialog
          {...run}
          client={client}
          onClose={() => setRun(undefined)}
          onStart={(id) => {
            setBatch((v) => v + 1)
            setRun(undefined)
            setInspect(id)
            setSelection(undefined)
            setExpanded(false)
            refresh()
          }}
        />
      )}
      {keys && (
        <Dialog title="Keyboard shortcuts" onClose={() => setKeys(false)}>
          <dl className="shortcuts">
            {[
              ["n", "Add an SSH host"],
              ["r", "Run a job"],
              ["/", "Find a job or host"],
              ["Esc", "Close a dialog or job panel"],
              ["?", "Keyboard shortcuts"],
            ].map(([key, text]) => (
              <div key={key}>
                <dt>{text}</dt>
                <dd>
                  <kbd>{key}</kbd>
                </dd>
              </div>
            ))}
          </dl>
        </Dialog>
      )}
    </>
  )
}
