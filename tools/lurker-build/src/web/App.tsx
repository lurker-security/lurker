import { useState } from "react";
import { LayoutDashboard, Server, RefreshCw } from "lucide-react";
import { message, type Api } from "./api";
import { ThemePicker, ErrorNotice } from "./ui";
import { Hosts, HostForm } from "./Hosts";
import { Overview } from "./Overview";
import { Inspector } from "./Inspector";
import { useCenter } from "./useCenter";

export function App({ api }: { api: Api }) {
  const { data, error, refreshing, refresh } = useCenter(api);
  const [inventory, setInventory] = useState(false);
  const [themeError, setThemeError] = useState("");
  const [jobId, setJobId] = useState("");
  const job = data?.jobs.find((item) => item.id === jobId);
  const setup = data && !data.hosts.length && !data.jobs.length;
  return (
    <>
      <header className="top">
        <div className="wrap">
          <div className="brand">
            <img src="/lurker.png" width="34" height="34" alt="" />
            Lurker Build
          </div>
          {data && !setup && (
            <nav aria-label="Command center">
              <button
                aria-current={!inventory ? "page" : undefined}
                onClick={() => setInventory(false)}
              >
                <LayoutDashboard size={16} />
                Overview
              </button>
              <button
                aria-current={inventory ? "page" : undefined}
                onClick={() => setInventory(true)}
              >
                <Server size={16} />
                SSH hosts
              </button>
            </nav>
          )}
          <div className="utilities">
            <span className={"connection" + (error ? " offline" : "")}>
              <i />
              {error ? "Disconnected" : data ? "Live" : "Connecting"}
            </span>
            <button
              className="quiet icon"
              aria-label="Refresh"
              disabled={refreshing}
              onClick={() => refresh()}
            >
              <RefreshCw className={refreshing ? "spin" : ""} size={16} />
            </button>
            <ThemePicker
              saved={data?.web_theme}
              onSave={async (theme) => {
                setThemeError("");
                try {
                  await api.theme(theme);
                } catch (error) {
                  setThemeError(
                    "Could not save the web theme. " + message(error),
                  );
                }
              }}
            />
          </div>
        </div>
      </header>
      <main className="wrap">
        {error && <ErrorNotice>{error}</ErrorNotice>}
        {themeError && <ErrorNotice>{themeError}</ErrorNotice>}
        {data?.warnings.map((warning) => (
          <ErrorNotice key={warning}>{warning}</ErrorNotice>
        ))}
        {!data && !error && <p role="status">Loading hosts and jobs…</p>}
        {data &&
          (setup ? (
            <section className="setup">
              <HostForm
                key={data.config_version}
                api={api}
                data={data}
                refresh={refresh}
              />
            </section>
          ) : inventory ? (
            <Hosts api={api} data={data} refresh={refresh} />
          ) : (
            <Overview
              api={api}
              data={data}
              refresh={refresh}
              offline={!!error}
              onOpen={(j) => setJobId(j.id)}
            />
          ))}
        {job && data && (
          <Inspector
            key={job.id}
            data={data}
            api={api}
            job={job}
            refresh={refresh}
            offline={!!error}
            onOpen={setJobId}
          />
        )}
      </main>
    </>
  );
}
