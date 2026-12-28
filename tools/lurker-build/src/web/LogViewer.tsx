import { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  ArrowDownToLine,
  ArrowLeft,
  ArrowRight,
  Check,
  Copy,
  Terminal,
  WrapText,
} from "lucide-react";
import { message, type Api, type Job, type LogPage } from "./api";
import { ErrorNotice } from "./ui";

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!copied && !failed) return;
    const timer = setTimeout(() => {
      setCopied(false);
      setFailed(false);
    }, 2000);
    return () => clearTimeout(timer);
  }, [copied, failed]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      setFailed(true);
    }
  }
  return (
    <button
      className="icon quiet"
      title={label}
      aria-label={label}
      onClick={copy}
      disabled={!value}
    >
      {copied ? <Check size={15} /> : <Copy size={15} />}
      {(copied || failed) && (
        <span role="status" className="copy-feedback">
          {copied ? "Copied" : "Copy unavailable"}
        </span>
      )}
    </button>
  );
}

function displayLines(text: string) {
  // Color only coordinator timestamps and known result prefixes. Native output stays plain text.
  return text
    .split(
      /(^\[\d{4}-\d\d-\d\dT[^\n]{1,60}\] [\w-]+$|^(?:PASS|FAIL|ERROR|BLOCKED|RUNNING|QUEUED|ABORTED)\b)/gm,
    )
    .map((token, i) =>
      i % 2 ? (
        <span
          key={i}
          className={token.startsWith("[") ? "stamp" : "tag " + token}
        >
          {token}
        </span>
      ) : (
        token
      ),
    );
}

export function LogViewer({ job, api }: { job: Job; api: Api }) {
  const [file, setFile] = useState("host.log");
  const [files, setFiles] = useState(["host.log"]);
  const [page, setPage] = useState<LogPage>();
  const [previous, setPrevious] = useState<number[]>([]);
  const [error, setError] = useState("");
  const [wrap, setWrap] = useState(true);
  const [follow, setFollow] = useState(true);
  const [reload, setReload] = useState(0);
  const body = useRef<HTMLPreElement>(null);
  const before = previous.at(-1);
  useEffect(() => {
    if (!follow && before === undefined) return;
    let stopped = false;
    let timer: number;
    const controller = new AbortController();
    async function read() {
      try {
        const next = await api.logs(job.id, file, before, controller.signal);
        if (stopped) return;
        setFiles((old) =>
          old.join() === next.files.join() ? old : next.files,
        );
        setPage((old) =>
          old &&
          old.text === next.text &&
          old.name === next.name &&
          old.start === next.start &&
          old.size === next.size &&
          old.files.join() === next.files.join()
            ? old
            : next,
        );
        setError("");
      } catch (err) {
        if (!stopped) setError(message(err));
      }
      if (!stopped && job.active && follow && before === undefined)
        timer = window.setTimeout(read, 2000);
    }
    void read();
    return () => {
      stopped = true;
      controller.abort();
      clearTimeout(timer);
    };
  }, [api, job.id, file, before, job.active, follow, reload]);

  useLayoutEffect(() => {
    if (body.current && follow)
      body.current.scrollTop = body.current.scrollHeight;
  }, [page, follow, wrap]);

  function go(positions: number[]) {
    setPage(undefined);
    setPrevious(positions);
    setFollow(!positions.length);
    setReload((n) => n + 1);
  }

  return (
    <section className="log-view" aria-label="Job logs">
      <div className="log-heading">
        <Terminal size={17} />
        <select
          aria-label="Log file"
          value={file}
          onChange={(e) => {
            setFile(e.target.value);
            go([]);
          }}
        >
          {files.map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </select>
        <button
          className="icon quiet"
          title="Wrap lines"
          aria-label="Wrap lines"
          aria-pressed={wrap}
          onClick={() => setWrap(!wrap)}
        >
          <WrapText size={16} />
        </button>
        <CopyButton value={page?.text ?? ""} label="Copy visible log page" />
      </div>
      {error && <ErrorNotice>{error}</ErrorNotice>}
      <pre
        tabIndex={0}
        aria-label="Log output"
        className={wrap ? "wrapped" : ""}
        ref={body}
        onScroll={(e) => {
          const node = e.currentTarget;
          if (
            follow &&
            node.scrollTop + node.clientHeight < node.scrollHeight - 24
          )
            setFollow(false);
        }}
      >
        {page?.text ? (
          displayLines(page.text)
        ) : (
          <span className="stamp">
            {error
              ? "Log unavailable"
              : page
                ? "Waiting for log output…"
                : "Loading log…"}
          </span>
        )}
      </pre>
      <div className="log-footer">
        <button
          className="quiet"
          disabled={!page?.start}
          onClick={() => {
            if (page) go([...previous, page.start]);
          }}
        >
          <ArrowLeft size={14} />
          Earlier
        </button>
        <button
          className="quiet"
          disabled={!previous.length}
          onClick={() => go(previous.slice(0, -1))}
        >
          Later
          <ArrowRight size={14} />
        </button>
        <button
          className="quiet"
          aria-pressed={job.active && follow}
          onClick={() => go([])}
        >
          <ArrowDownToLine size={15} />
          {job.active && follow ? "Following" : "Latest"}
        </button>
      </div>
    </section>
  );
}
