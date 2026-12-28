import { RefreshCw } from "lucide-react";
import { type Api } from "./api";
import { ThemePicker, ErrorNotice } from "./ui";
import { Hosts, HostForm } from "./Hosts";
import { useCenter } from "./useCenter";

export function App({ api }: { api: Api }) {
  const { data, error, refreshing, refresh } = useCenter(api);
  return (
    <>
      <header className="top">
        <div className="wrap">
          <div className="brand">
            <img src="/lurker.png" width="34" height="34" alt="" />
            Lurker Build
          </div>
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
            <ThemePicker />
          </div>
        </div>
      </header>
      <main className="wrap">
        {error && <ErrorNotice>{error}</ErrorNotice>}
        {data?.warnings.map((warning) => (
          <ErrorNotice key={warning}>{warning}</ErrorNotice>
        ))}
        {!data && !error && <p role="status">Loading hosts and jobs…</p>}
        {data &&
          (data.hosts.length ? (
            <Hosts api={api} data={data} refresh={refresh} />
          ) : (
            <section className="setup">
              <HostForm api={api} data={data} refresh={refresh} />
            </section>
          ))}
      </main>
    </>
  );
}
