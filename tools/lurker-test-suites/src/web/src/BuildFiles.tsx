import { useState } from "react"
import { FileUp, X } from "lucide-react"
import { Dialog } from "./Dialog"
import { buildName, plural } from "./model"
import type { Build, Overview } from "./model"

export function BuildSelect({
  builds,
  value,
  files,
  change,
}: {
  builds: Build[]
  value: string
  files: boolean
  change: (build: string) => void
}) {
  return (
    <label>
      {files ? "Other hosts" : "Published build"}
      <select title={value} disabled={!builds.length} value={value} onChange={(e) => change(e.target.value)}>
        {files && <option value="">Files only</option>}
        {(!files || value) && !builds.some((item) => item.id === value) && (
          <option value={value} disabled>
            {builds.length ? "Choose a build" : "No published builds"}
          </option>
        )}
        {builds.map((item) => (
          <option key={item.id} value={item.id}>
            {buildName(item.id)}
          </option>
        ))}
      </select>
    </label>
  )
}

function validate(file: File, suffix: string) {
  if (!file.name.endsWith(suffix) || file.name === suffix) return "Choose a package ending in " + suffix + "."
  if (!file.size || file.size > 8 * 1024 ** 3) return "Choose a nonempty package up to 8 GiB."
  return ""
}

export function FileLabel({ file }: { file: File }) {
  const bytes = plural(file.size, "byte")
  const units = ["KiB", "MiB", "GiB"]
  let size = file.size
  let label = bytes
  for (const unit of units) {
    if (size < 1024) break
    size /= 1024
    label = size.toLocaleString(undefined, { maximumFractionDigits: 1 }) + "\u00a0" + unit
  }
  return (
    <small className="file-name" title={bytes}>
      {file.name} · {label}
    </small>
  )
}

export function BuildFiles({
  data,
  files,
  build,
  apply,
  close,
}: {
  data: Overview
  files: ReadonlyMap<string, File>
  build?: Build
  apply: (next: Map<string, File>, fallback: string) => void
  close: () => void
}) {
  const [draft, setDraft] = useState(() => new Map(files))
  const [fallback, setFallback] = useState(files.size && build ? build.id : "")
  const [errors, setErrors] = useState(new Map<string, string>())

  function edit(host: string, suffix: string, file?: File) {
    const problem = file && validate(file, suffix)
    const next = new Map(draft)
    const invalid = new Map(errors)
    if (problem) invalid.set(host, problem)
    else {
      invalid.delete(host)
      if (file) next.set(host, file)
      else next.delete(host)
      setDraft(next)
    }
    setErrors(invalid)
  }
  return (
    <Dialog title="Build files" onClose={close}>
      <div className="review build-files">
        <p>Choose a local package for each host you want to test. Files upload when you start the run.</p>
        <ul>
          {data.hosts.map(({ id, platform, target, reserved_by }) => {
            const file = draft.get(id)
            const suffix = data.package_suffixes[target]!
            return (
              <li key={id}>
                <div id={"file-info-" + id}>
                  <strong>{id}</strong>
                  <small>
                    {platform} · {suffix}
                    {reserved_by && " · Reserved"}
                  </small>
                  <div aria-live="polite">{file && <FileLabel file={file} />}</div>
                  {errors.has(id) && (
                    <small className="negative" role="alert">
                      {errors.get(id)}
                    </small>
                  )}
                </div>
                <div className="file-actions">
                  <label className="file-upload">
                    <FileUp size={15} />
                    {file ? "Change" : "Choose"}
                    <input
                      aria-label={"Choose build file for " + id}
                      aria-describedby={"file-info-" + id}
                      aria-invalid={errors.has(id)}
                      type="file"
                      disabled={!!reserved_by}
                      accept={suffix}
                      onChange={(event) => {
                        const chosen = event.target.files?.[0]
                        if (chosen) edit(id, suffix, chosen)
                        event.target.value = ""
                      }}
                    />
                  </label>
                  {(file || errors.has(id)) && (
                    <button
                      className="icon"
                      aria-label={"Remove file for " + id}
                      onClick={() => edit(id, suffix)}
                    >
                      <X size={16} />
                    </button>
                  )}
                </div>
              </li>
            )
          })}
        </ul>
        {draft.size > 0 && data.builds.length > 0 && (
          <BuildSelect builds={data.builds} value={fallback} files change={setFallback} />
        )}
        <div className="dialog-actions">
          <button className="subtle" onClick={close}>
            Cancel
          </button>
          <button
            className="primary"
            disabled={(!draft.size && !files.size) || !!errors.size}
            onClick={() => apply(draft, draft.size ? fallback : (build?.id ?? data.builds[0]?.id ?? ""))}
          >
            {draft.size ? "Apply " + plural(draft.size, "file") : files.size ? "Clear files" : "Apply files"}
          </button>
        </div>
      </div>
    </Dialog>
  )
}
