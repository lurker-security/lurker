import { useEffect, useState } from "react"
import {
  CheckCircle2,
  CircleAlert,
  Grid2X2,
  LayoutDashboard,
  LoaderCircle,
  RefreshCw,
  Server,
} from "lucide-react"
import { api } from "./api"
import { Theme } from "./Theme"
import { Setup } from "./Setup"
import { HostEditor, Hosts, NoHosts } from "./Hosts"
import type { HostChange } from "./Hosts"
import { Runner } from "./Runner"
import { Inspector } from "./Inspector"
import { Jobs } from "./Jobs"
import { useResource } from "./useResource"
import { plural } from "./model"
import logo from "./lurker.svg"

export function App() {
  const [page, setPage] = useState<"home" | "matrix" | "hosts">("home")
  const [editor, setEditor] = useState<HostChange | null>(null)
  const [inspected, inspect] = useState<string | null>(null)
  const [notice, setNotice] = useState("")
  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(""), 3500)
    return () => window.clearTimeout(timer)
  }, [notice])
  const [refresh, setRefresh] = useState(0)
  const { data: response, error } = useResource("overview", api.overview, refresh, 3000)
  const setup = response && "setup" in response ? response.setup : null
  const data = response && "hosts" in response ? response : null
  const reload = () => setRefresh((n) => n + 1)
  return (
    <>
      <header className="appbar">
        <div className="wrap head">
          <div className="brand">
            <img src={logo} alt="" width="42" height="42" />
            Lurker <span>Test Suites</span>
          </div>
          {data && (
            <nav aria-label="Workspace">
              <button aria-current={page === "home" ? "page" : undefined} onClick={() => setPage("home")}>
                <LayoutDashboard size={17} />
                Overview
              </button>
              <button aria-current={page === "matrix" ? "page" : undefined} onClick={() => setPage("matrix")}>
                <Grid2X2 size={17} />
                Case matrix
              </button>
              <button aria-current={page === "hosts" ? "page" : undefined} onClick={() => setPage("hosts")}>
                <Server size={17} />
                SSH hosts
              </button>
            </nav>
          )}
          <div className="utilities">
            <span
              className={"connection " + (error ? "warning" : response ? "positive" : "muted")}
              role="status"
            >
              <i />
              {error ? "Disconnected" : response ? "Live" : "Connecting"}
            </span>
            <button className="icon" aria-label="Refresh jobs" title="Refresh" onClick={reload}>
              <RefreshCw size={17} />
            </button>
            <Theme />
          </div>
        </div>
      </header>
      <main className="wrap">
        {error && (
          <div className="alert" role="alert">
            <CircleAlert size={18} />
            <span>{error}</span>
            <button onClick={reload}>Reconnect</button>
          </div>
        )}
        {setup && (
          <Setup
            config={setup}
            offline={!!error}
            created={() => {
              setPage("hosts")
              setNotice("Inventory created")
              reload()
            }}
          />
        )}
        {!response && !error && (
          <div className="empty spin">
            <LoaderCircle />
            Connecting to coordinator…
          </div>
        )}
        {data && (
          <>
            {page === "hosts" ? (
              <Hosts data={data} edit={setEditor} offline={!!error} inspect={inspect} />
            ) : (
              <>
                <div className="title">
                  <h1>{page === "matrix" ? "Case matrix" : "Job overview"}</h1>
                  <span className="meta">
                    <Server size={16} />
                    {plural(data.hosts.length, "host")}
                  </span>
                </div>
                {!data.hosts.length && <NoHosts data={data} edit={setEditor} offline={!!error} />}
                {data.hosts.length > 0 && (
                  <Runner
                    key={data.revision}
                    matrixPage={page === "matrix"}
                    data={data}
                    offline={!!error}
                    complete={(message) => {
                      setPage("home")
                      setNotice(message)
                      reload()
                    }}
                  />
                )}
                {page === "home" && (data.jobs.length > 0 || data.hosts.length > 0) && (
                  <Jobs jobs={data.jobs} inspect={inspect} />
                )}
              </>
            )}
            {inspected && (
              <Inspector
                key={inspected}
                id={inspected}
                refresh={refresh}
                offline={!!error}
                close={() => inspect(null)}
                changed={(message, nextId) => {
                  setNotice(message)
                  reload()
                  if (nextId) inspect(nextId)
                }}
              />
            )}
            {editor && (
              <HostEditor
                change={editor}
                data={data}
                close={() => setEditor(null)}
                saved={(message) => {
                  setEditor(null)
                  setNotice(message)
                  reload()
                }}
              />
            )}
          </>
        )}
        {notice && (
          <div className="notice" role="status">
            <CheckCircle2 size={17} />
            {notice}
          </div>
        )}
      </main>
    </>
  )
}
