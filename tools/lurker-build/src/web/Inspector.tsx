import { useState } from "react";
import {
  Download,
  GitCommitHorizontal,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  RotateCcw,
  Square,
} from "lucide-react";
import { message, type Job, type Action } from "./api";
import { type HostView } from "./Hosts";
import { Progress, Status } from "./jobs";
import { CopyButton, LogViewer } from "./LogViewer";
import { Confirm, Close, Dialog, ErrorNotice, Platform } from "./ui";
import "./inspector.css";

const buttons = {
  pause: { label: "Pause", icon: Pause },
  resume: { label: "Resume", icon: Play },
  retry: { label: "Retry job", icon: RotateCcw },
  abort: { label: "Abort", icon: Square },
  collect: { label: "Collect results", icon: Download },
};

interface Props extends HostView {
  job: Job;
  onOpen: (id: string) => void;
  offline: boolean;
}

export function Inspector({ data, api, refresh, job, onOpen, offline }: Props) {
  const [confirm, setConfirm] = useState(false);
  const [pending, setPending] = useState<Action>();
  const [error, setError] = useState("");
  const [wide, setWide] = useState(false);
  const name = data.targets.find((t) => t.id === job.host)?.label ?? job.host;
  const close = () => onOpen("");
  async function send(action: Action) {
    setError("");
    setPending(action);
    try {
      const { operation } = await api.act(job.id, action);
      await refresh();
      if (action === "retry") onOpen(operation + ":" + job.host);
    } catch (err) {
      setError(message(err));
    } finally {
      setPending(undefined);
    }
  }
  return (
    <>
      <Dialog
        label={name + " job details"}
        className={"inspector" + (wide ? " wide" : "")}
        onClose={close}
      >
        <header className="drawer-title">
          <Platform id={job.host} size={23} />
          <h2>{name}</h2>
          <Status job={job} />
          <button
            className="quiet icon enlarge"
            aria-label={wide ? "Restore size" : "Expand job"}
            onClick={() => setWide(!wide)}
          >
            {wide ? <Minimize2 size={16} /> : <Maximize2 size={16} />}
          </button>
          <Close onClick={close} />
        </header>
        <section className="job-details">
          <div className="job-meta">
            <span>
              {job.kind === "build" ? "Package build" : "Source validation"}
            </span>
            <code>{job.ssh}</code>
            <code title={job.commit}>
              <GitCommitHorizontal size={15} />
              {job.commit.slice(0, 10)}
            </code>
            <span>v{job.version}</span>
          </div>
          <div className="job-id">
            <code>{job.id}</code>
            <CopyButton value={job.id} label="Copy job ID" />
          </div>
          <div className="times">
            <span>Started {new Date(job.created).toLocaleString()}</span>
            {job.updated && (
              <span>Updated {new Date(job.updated).toLocaleTimeString()}</span>
            )}
          </div>
          {job.retry_of && (
            <div className="origin">
              Retry of{" "}
              {data.jobs.some((j) => j.id === job.retry_of) ? (
                <button className="quiet" onClick={() => onOpen(job.retry_of!)}>
                  {job.retry_of}
                </button>
              ) : (
                <code>{job.retry_of}</code>
              )}
            </div>
          )}
          {job.package && (
            <p>
              Package <code>{job.package}</code>
            </p>
          )}
          {job.problem && <ErrorNotice>{job.problem}</ErrorNotice>}
          {job.status === "PAUSED" && (
            <p>The original dispatch deadline still applies.</p>
          )}
          {job.actions.includes("collect") && (
            <p>
              Collection checks every original worker in this operation without
              launching another build.
            </p>
          )}
          <div className="progress-actions">
            <Progress job={job} />
            {!!job.actions.length && (
              <div className="job-controls">
                {job.actions.map((action) => {
                  const { label, icon: Icon } = buttons[action];
                  return (
                    <button
                      key={action}
                      className={
                        action === "abort"
                          ? "abort"
                          : action === "retry"
                            ? "primary"
                            : ""
                      }
                      disabled={offline || !!pending}
                      onClick={() =>
                        action === "abort" ? setConfirm(true) : send(action)
                      }
                    >
                      <Icon size={15} />
                      {pending === action ? "Sending…" : label}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
          {offline && (
            <ErrorNotice>
              Disconnected. Waiting for the command center.
            </ErrorNotice>
          )}
          {error && <ErrorNotice>{error}</ErrorNotice>}
        </section>
        <LogViewer api={api} job={job} />
      </Dialog>
      {confirm && (
        <Confirm
          title={"Abort " + name + " job?"}
          action="Abort job"
          text={
            "This stops the job on " + job.ssh + ". Other hosts will continue."
          }
          onClose={() => setConfirm(false)}
          onConfirm={() => send("abort")}
        />
      )}
    </>
  );
}
