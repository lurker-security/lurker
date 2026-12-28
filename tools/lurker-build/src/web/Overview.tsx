import { useState } from "react";
import {
  Activity,
  Check,
  ChevronDown,
  ChevronRight,
  GitBranch,
  ListFilter,
  Play,
  Plus,
  Search,
  Server,
  X,
} from "lucide-react";
import { type Job, type Kind, type Snapshot, message } from "./api";
import { Platform, ErrorNotice } from "./ui";
import { HostDialog, type HostView } from "./Hosts";
import { needsAttention, Progress, Status, Time } from "./jobs";
import "./overview.css";

type Filter = "All jobs" | "Active" | "Issues";
const filters: Filter[] = ["All jobs", "Active", "Issues"];
const filterJobs = (job: Job, filter: Filter) =>
  filter === "All jobs" ||
  (filter === "Active" ? job.active : needsAttention(job));

function Jobs({ data, open }: { data: Snapshot; open: (job: Job) => void }) {
  const [filter, setFilter] = useState<Filter>("All jobs");
  const [search, setSearch] = useState("");
  const label = (id: string) =>
    data.targets.find((t) => t.id === id)?.label ?? id;
  const query = search.trim().toLowerCase();
  const matches = data.jobs.filter(
    (job) =>
      filterJobs(job, filter) &&
      (!query ||
        [
          job.ssh,
          job.host,
          label(job.host),
          job.operation,
          job.commit,
          job.status,
          job.kind,
          job.version,
        ]
          .join(" ")
          .toLowerCase()
          .includes(query)),
  );
  return (
    <section className="jobs" aria-label="Jobs">
      <div className="job-tools">
        <div role="group" aria-label="Filter jobs" className="job-filters">
          {filters.map((f) => (
            <button
              className="quiet"
              key={f}
              aria-pressed={filter === f}
              onClick={() => setFilter(f)}
            >
              {f}{" "}
              <span>{data.jobs.filter((j) => filterJobs(j, f)).length}</span>
            </button>
          ))}
        </div>
        <div className="search">
          <Search size={15} />
          <input
            type="search"
            placeholder="Search jobs"
            aria-label="Search jobs"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>
      {matches.length ? (
        <div className="job-rows">
          <div aria-hidden="true" className="labels job-columns">
            <span>Target</span>
            <span>Status</span>
            <span>Progress</span>
            <span>Revision</span>
            <span>Started</span>
          </div>
          {matches.map((job) => (
            <button
              className="job-row job-columns"
              key={job.id}
              onClick={() => open(job)}
            >
              <span className="platform-name">
                <Platform id={job.host} />
                <span>
                  {label(job.host)}
                  <small>{job.kind === "build" ? "Build" : "Validation"}</small>
                </span>
              </span>
              <Status job={job} />
              <Progress job={job} />
              <code className="revision" title={job.commit}>
                {job.commit.slice(0, 8)}
              </code>
              <Time date={job.created} />
              <ChevronRight
                className="inspect-icon"
                size={16}
                aria-label="View job"
              />
            </button>
          ))}
        </div>
      ) : (
        <div className="no-jobs">
          {data.jobs.length ? (
            <>
              <ListFilter size={29} />
              <h3>No matching jobs</h3>
              <button
                className="quiet"
                onClick={() => {
                  setFilter("All jobs");
                  setSearch("");
                }}
              >
                Clear filters
              </button>
            </>
          ) : (
            <>
              <Activity size={32} />
              <h3>No jobs yet</h3>
              <p>
                Run a build on one or more targets to see progress and logs
                here.
              </p>
            </>
          )}
        </div>
      )}
    </section>
  );
}

interface OverviewProps extends HostView {
  offline: boolean;
  onOpen: (job: Job) => void;
}

export function Overview({
  data,
  api,
  refresh,
  offline,
  onOpen,
}: OverviewProps) {
  const [adding, setAdding] = useState<Snapshot>();
  const [checked, setChecked] = useState<string[]>([]);
  const [revision, setRevision] = useState("HEAD");
  const [kind, setKind] = useState<Kind>("build");
  const [launching, setLaunching] = useState(false);
  const [error, setError] = useState("");
  const [showTargets, setShowTargets] = useState(!data.jobs.length);
  const [started, setStarted] = useState("");
  const available = data.hosts.filter((h) => !h.busy).map((h) => h.id);
  const selection = checked.length ? checked : available;
  const invalid = selection.some((id) => !available.includes(id));
  const allChecked =
    !!checked.length && !invalid && available.length === checked.length;
  const disabled = offline || launching || !revision.trim();
  const verb = kind === "build" ? "Build" : "Validate";
  const scope = checked.length
    ? "selected"
    : available.length === data.hosts.length
      ? "all"
      : "available";

  async function start(ids: string[]) {
    if (!ids.length || disabled) return;
    setError("");
    setStarted("");
    setLaunching(true);
    try {
      const run = await api.start(
        ids,
        revision.trim(),
        kind,
        data.config_version,
      );
      setChecked((current) => current.filter((id) => !ids.includes(id)));
      setStarted(run.operation);
      setShowTargets(false);
      await refresh();
    } catch (err) {
      setError(message(err));
    } finally {
      setLaunching(false);
    }
  }

  return (
    <>
      <div className="page-heading launch-heading">
        <h1>Build overview</h1>
        <form
          className="launch"
          onSubmit={(e) => {
            e.preventDefault();
            if (!invalid) void start(selection);
          }}
        >
          <div className="revision-input">
            <GitBranch size={15} />
            <input
              value={revision}
              maxLength={256}
              onChange={(e) => setRevision(e.target.value)}
              aria-label="Git revision"
              spellCheck="false"
              required
              placeholder="Git revision"
            />
          </div>
          <div className="kind">
            <select
              aria-label="Job type"
              value={kind}
              onChange={(e) => setKind(e.target.value as Kind)}
            >
              <option value="build">Packages</option>
              <option value="validate">Validation</option>
            </select>
            <ChevronDown size={15} />
          </div>
          <button
            className="primary"
            type="submit"
            disabled={disabled || invalid || !selection.length}
          >
            <Play size={15} fill="currentColor" />
            {launching
              ? "Preparing…"
              : verb + " " + scope + " (" + selection.length + ")"}
          </button>
        </form>
      </div>
      {error && <ErrorNotice>{error}</ErrorNotice>}
      {invalid && (
        <div className="selection-error">
          <ErrorNotice>A selected host became unavailable.</ErrorNotice>
          <button onClick={() => setChecked([])}>Clear selection</button>
        </div>
      )}
      {started && (
        <div role="status" className="notice">
          <Check size={16} />
          <span>
            Started <code>{started}</code>
          </span>
          <button
            className="icon quiet"
            aria-label="Dismiss"
            onClick={() => setStarted("")}
          >
            <X size={15} />
          </button>
        </div>
      )}
      <div className="workbench">
        <section
          className={"targets" + (showTargets ? " expanded" : "")}
          aria-label="Build targets"
        >
          <div className="target-head">
            <h2>
              <Server size={16} />
              Targets <span>{data.hosts.length}</span>
            </h2>
            <button
              className="quiet icon"
              disabled={data.hosts.length === data.targets.length || offline}
              aria-label="Add SSH host"
              title="Add SSH host"
              onClick={() => setAdding(data)}
            >
              <Plus size={18} />
            </button>
            <button
              className="quiet icon expand"
              aria-expanded={showTargets}
              aria-label="Show targets"
              onClick={() => setShowTargets(!showTargets)}
            >
              <ChevronDown size={17} />
            </button>
          </div>
          <div className="target-list">
            {!!data.hosts.length && (
              <label className="select-all">
                <input
                  type="checkbox"
                  checked={allChecked}
                  disabled={!available.length && !checked.length}
                  ref={(el) => {
                    if (el) el.indeterminate = !!checked.length && !allChecked;
                  }}
                  onChange={() =>
                    setChecked(allChecked || invalid ? [] : available)
                  }
                />
                {checked.length
                  ? checked.length + " selected"
                  : data.hosts.length === available.length
                    ? "Select all"
                    : "Select available"}
              </label>
            )}
            {data.hosts.map((host) => {
              const name = data.targets.find((t) => t.id === host.id)?.label;
              const isChecked = checked.includes(host.id);
              return (
                <div
                  className={"target-row" + (isChecked ? " selected" : "")}
                  key={host.id}
                >
                  <label>
                    <input
                      type="checkbox"
                      checked={isChecked}
                      disabled={host.busy && !isChecked}
                      aria-label={"Select " + name}
                      onChange={() =>
                        setChecked(
                          isChecked
                            ? checked.filter((id) => id !== host.id)
                            : [...checked, host.id],
                        )
                      }
                    />
                    <Platform id={host.id} size={19} />
                    <span className="host-label">
                      {name}
                      <code className="truncate" title={host.ssh}>
                        {host.ssh}
                      </code>
                    </span>
                  </label>
                  <button
                    className="quiet icon"
                    title={host.busy ? "Outstanding job" : verb + " " + name}
                    disabled={host.busy || disabled}
                    aria-label={verb + " " + name}
                    onClick={() => start([host.id])}
                  >
                    <Play size={15} />
                  </button>
                </div>
              );
            })}
            {!data.hosts.length && (
              <button
                className="quiet add-first"
                onClick={() => setAdding(data)}
              >
                <Plus size={15} />
                Add host
              </button>
            )}
          </div>
        </section>
        <Jobs data={data} open={onOpen} />
      </div>
      {adding && (
        <HostDialog
          editor={{ mode: "add", data: adding }}
          api={api}
          refresh={refresh}
          onClose={() => setAdding(undefined)}
        />
      )}
    </>
  );
}
