import { useState } from "react"
import { CircleAlert, LayoutDashboard, LoaderCircle, RefreshCw, Server } from "lucide-react"
import { api } from "./api"
import { Theme } from "./Theme"
import { Jobs } from "./Jobs"
import { useResource } from "./useResource"
import { plural } from "./model"
import logo from "./lurker.svg"

export function App() {
  const [refresh, setRefresh] = useState(0)
  const { data, error } = useResource("overview", api.overview, refresh, 3000)
  const reload = () => setRefresh((n) => n + 1)
  return (
    <>
      <header className="appbar">
        <div className="wrap head">
          <div className="brand">
            <img src={logo} alt="" width="42" height="42" />
            Lurker <span>Test Suites</span>
          </div>
          <nav aria-label="Workspace">
            <button aria-current="page" onClick={reload}>
              <LayoutDashboard size={17} />
              Overview
            </button>
          </nav>
          <div className="utilities">
            <span className={"connection " + (error ? "warning" : data ? "positive" : "muted")} role="status">
              <i />
              {error ? "Disconnected" : data ? "Live" : "Connecting"}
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
        {!data && !error && (
          <div className="empty spin">
            <LoaderCircle />
            Connecting to coordinator…
          </div>
        )}
        {data && (
          <>
            <div className="title">
              <h1>Job overview</h1>
              <span className="meta">
                <Server size={16} />
                {plural(data.hosts.length, "host")}
              </span>
            </div>
            <Jobs jobs={data.jobs} />
          </>
        )}
      </main>
    </>
  )
}
