import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react"
import { ArrowDownToLine, ArrowLeft, ArrowRight, Check, Copy, LoaderCircle } from "lucide-react"
import type { Client } from "./api"
import { active, type Job, type LogPage } from "./model"

type Offset = { before: number } | { after: number }
const stamp =
  /(\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\]]*\][^\n]*|^(?:WARNING|ERROR|BLOCKED|FAILED|RUNNING|READY|INFO)  )/gm
function LogText({ text }: { text: string }) {
  return text.split(stamp).map((fragment, i) => {
    if (i % 2 === 0) return <Fragment key={i}>{fragment}</Fragment>
    return (
      <span key={i} className={fragment.startsWith("[") ? "stamp" : "marker"}>
        {fragment}
      </span>
    )
  })
}

export function Log({ job, client }: { job: Job; client: Client }) {
  const area = useRef<HTMLPreElement>(null)
  const [page, setPage] = useState<LogPage>()
  const [offset, setOffset] = useState<Offset>()
  const [error, setError] = useState("")
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState(false)
  const [following, setFollowing] = useState(true)
  const isActive = active(job.status)
  const id = job.id
  useEffect(() => {
    if (!following && !offset) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    let buffer: LogPage | undefined
    async function read() {
      try {
        const part = await client.log(
          id,
          buffer ? { after: buffer.end } : offset,
          controller.signal,
        )
        if (controller.signal.aborted) return
        setError("")
        if (!buffer || buffer.end !== part.start) {
          buffer = part
          setPage(buffer)
        } else if (part.end !== buffer.end) {
          buffer = { ...part, start: buffer.start, text: buffer.text + part.text }
          setPage(buffer)
        }
        // Hold at most two pages while following. Older pages remain available on disk.
        if (buffer.end - buffer.start >= 128 * 1024) buffer = undefined
        if (following && isActive) timer = setTimeout(read, part.more ? 20 : 1200)
      } catch (err) {
        if (controller.signal.aborted) return
        setError((err as Error).message)
        if (following) timer = setTimeout(read, 3500)
      }
    }
    void read()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [id, isActive, client, offset, following])

  useLayoutEffect(() => {
    const log = area.current
    if (log && (following || offset)) log.scrollTop = following ? log.scrollHeight : 0
    setCopied(false)
    setCopyError(false)
  }, [page, following, offset])

  function browse(next?: Offset) {
    setOffset(next)
    setFollowing(!next)
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(page?.text || "")
      setCopied(true)
      setCopyError(false)
    } catch {
      setCopyError(true)
    }
  }

  return (
    <div className="log">
      <div className="log-tools">
        <button
          aria-label="Earlier log page"
          title="Earlier log page"
          disabled={!page?.start}
          onClick={() => browse({ before: page!.start })}
        >
          <ArrowLeft />
        </button>
        <button
          aria-label="Later log page"
          title="Later log page"
          disabled={!page?.more || following}
          onClick={() => browse({ after: page!.end })}
        >
          <ArrowRight />
        </button>
        <button
          className="follow"
          disabled={following && !isActive}
          aria-pressed={following}
          onClick={() => (following ? setFollowing(false) : browse())}
        >
          <ArrowDownToLine />
          {!following ? "Jump to latest" : isActive ? "Following" : "Latest"}
        </button>
        <span className="push" role="status">
          {copyError ? "Copy failed" : copied ? "Copied" : ""}
        </span>
        <button
          disabled={!page?.text}
          title="Copy displayed log"
          aria-label="Copy displayed log"
          onClick={copy}
        >
          {copied ? <Check /> : <Copy />}
        </button>
      </div>
      {error && <p role="alert">{error}</p>}
      <pre
        aria-label={`Log for ${job.host}`}
        tabIndex={0}
        ref={area}
        onScroll={(event) => {
          const el = event.currentTarget
          if (following && el.scrollHeight - el.clientHeight - el.scrollTop > 40)
            setFollowing(false)
        }}
      >
        {page ? (
          page.text ? (
            <LogText text={page.text} />
          ) : isActive ? (
            "Waiting for output…"
          ) : (
            "No output was recorded."
          )
        ) : (
          !error && <LoaderCircle className="spin" />
        )}
      </pre>
    </div>
  )
}
