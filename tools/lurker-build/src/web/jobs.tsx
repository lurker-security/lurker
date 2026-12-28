import {
  Ban,
  CheckCircle2,
  CircleAlert,
  CircleDashed,
  CirclePause,
  CircleX,
  LoaderCircle,
  TriangleAlert,
} from "lucide-react";
import { type Job } from "./api";

export const jobName = (status: string) =>
  (
    ({
      PASS: "Passed",
      FAIL: "Failed",
      CHECKING: "Checking",
      ABORTED: "Aborted",
    }) as Record<string, string>
  )[status] ?? status[0] + status.slice(1).toLowerCase();
export const needsAttention = (job: Job) =>
  !job.active && job.status !== "PASS";

export function Status({ job }: { job: Job }) {
  const s = job.status;
  const [Icon, css] =
    s === "PASS"
      ? [CheckCircle2, "success"]
      : s === "PAUSED" || s === "PAUSING"
        ? [CirclePause, "warning"]
        : s === "QUEUED"
          ? [CircleDashed, "waiting"]
          : s === "ABORTED" || s === "ABORTING"
            ? [Ban, "waiting"]
            : s === "INTERRUPTED" || s === "BLOCKED"
              ? [TriangleAlert, "warning"]
              : s === "ERROR"
                ? [CircleAlert, "failure"]
                : s === "FAIL"
                  ? [CircleX, "failure"]
                  : [LoaderCircle, "active"];
  return (
    <span className={"status " + css}>
      <Icon className={css === "active" ? "spin" : ""} size={15} aria-hidden />
      {jobName(s)}
    </span>
  );
}

export function Progress({ job }: { job: Job }) {
  const detail = job.problem || job.detail;
  return (
    <div className="progress" title={detail}>
      <span className="truncate">{detail.split("\n")[0]}</span>
      {job.total !== null && job.current !== null && (
        <div className="steps">
          <div
            className={
              "track " +
              (needsAttention(job) ? "unfinished" : job.active ? "" : "done")
            }
            role="progressbar"
            aria-label="Steps completed"
            aria-valuenow={job.current}
            aria-valuemin={0}
            aria-valuemax={job.total}
          >
            <i style={{ width: (100 * job.current) / job.total + "%" }} />
          </div>
          <code>
            {job.current}/{job.total}
          </code>
        </div>
      )}
    </div>
  );
}

export function Time({ date }: { date: string }) {
  const parsed = new Date(date);
  return (
    <time dateTime={date} title={parsed.toLocaleString()}>
      {parsed.toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })}
      <small>
        {parsed.toLocaleDateString(undefined, {
          month: "short",
          day: "numeric",
        })}
      </small>
    </time>
  );
}
