import { useState, type FormEvent } from "react";
import { Check, LockKeyhole, Pencil, Plus, Trash2 } from "lucide-react";
import { type Api, type Host, type Snapshot, message } from "./api";
import { Close, Confirm, Dialog, ErrorNotice, Platform } from "./ui";
import "./hosts.css";

type Editor = { mode: "add" | "edit" | "remove"; host?: Host; data: Snapshot };
export type HostView = {
  data: Snapshot;
  api: Api;
  refresh: () => Promise<void>;
};
type FormProps = HostView & { host?: Host; onClose?: () => void };

export function HostForm({ data, api, host, onClose, refresh }: FormProps) {
  const targets = data.targets.filter((t) =>
    host ? t.id === host.id : !data.hosts.some((h) => h.id === t.id),
  );
  const [id, setId] = useState(
    host?.id ?? targets.find((t) => t.id === "debian")?.id ?? targets[0]?.id,
  );
  const target = targets.find((t) => t.id === id);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [version] = useState(data.config_version);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    setSaving(true);
    setError("");
    try {
      await api.edit(
        host ? "edit" : "add",
        id,
        {
          ssh: String(values.get("ssh")).trim(),
          port: values.get("port") ? Number(values.get("port")) : null,
          build_jobs: Number(values.get("build_jobs")),
          output_root: String(values.get("output_root")).trim(),
        },
        version,
      );
      await refresh();
      onClose?.();
    } catch (err) {
      setError(message(err));
    } finally {
      setSaving(false);
    }
  }
  const inline = !onClose;
  const title = host
    ? "Edit SSH host"
    : inline
      ? "Add your first host"
      : "Add SSH host";
  return (
    <>
      <div className="form-title">
        {inline ? <h1>{title}</h1> : <h2>{title}</h2>}
        {onClose && <Close onClick={onClose} />}
      </div>
      {inline && (
        <p>Choose a target platform and enter its SSH connection details.</p>
      )}
      {target ? (
        <form className={inline ? "setup-form" : "host-form"} onSubmit={submit}>
          {!host &&
            (inline ? (
              <fieldset className="platforms">
                <legend>Target platform</legend>
                <div className="target-options">
                  {targets.map((t) => (
                    <label key={t.id} className={id === t.id ? "chosen" : ""}>
                      <input
                        type="radio"
                        name="target"
                        value={t.id}
                        checked={t.id === id}
                        onChange={() => setId(t.id)}
                      />
                      <Platform id={t.id} size={30} />
                      <span>{t.label}</span>
                      {id === t.id && (
                        <Check className="target-check" size={16} />
                      )}
                    </label>
                  ))}
                </div>
              </fieldset>
            ) : (
              <label>
                Target platform
                <select value={id} onChange={(e) => setId(e.target.value)}>
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.label}
                    </option>
                  ))}
                </select>
              </label>
            ))}
          <div className="host-fields">
            {(inline || host) && (
              <h3>
                <Platform id={id} size={23} />
                {target.label}
              </h3>
            )}
            <div className="ssh-fields">
              <label>
                SSH alias or user@host
                <input
                  name="ssh"
                  autoCapitalize="off"
                  spellCheck="false"
                  required
                  placeholder={"builder@" + id}
                  defaultValue={host?.ssh}
                />
              </label>
              <label>
                Port
                <input
                  name="port"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder="Auto"
                  defaultValue={host?.port ?? ""}
                />
              </label>
            </div>
            <label>
              Remote workspace
              <input
                name="output_root"
                key={id}
                required
                spellCheck="false"
                defaultValue={host?.output_root ?? target.output_root}
              />
            </label>
            <label>
              Parallel compiler jobs
              <input
                name="build_jobs"
                required
                type="number"
                min={1}
                max={256}
                defaultValue={host?.build_jobs ?? 2}
              />
            </label>
            <p className="hint">
              <LockKeyhole size={15} />
              Uses your local OpenSSH configuration and known hosts.
            </p>
            {error && <ErrorNotice>{error}</ErrorNotice>}
            <div className="form-buttons">
              {onClose && (
                <button type="button" disabled={saving} onClick={onClose}>
                  Cancel
                </button>
              )}
              <button className="primary" type="submit" disabled={saving}>
                {!host && <Plus size={17} />}
                {saving ? "Saving…" : host ? "Save changes" : "Add host"}
              </button>
            </div>
          </div>
        </form>
      ) : (
        <p>No more platforms are available. Refresh the inventory.</p>
      )}
    </>
  );
}

export function HostDialog({
  editor,
  api,
  refresh,
  onClose,
}: {
  editor: Editor;
  api: Api;
  refresh: () => Promise<void>;
  onClose: () => void;
}) {
  const { host, data, mode } = editor;
  if (mode === "remove" && host)
    return (
      <Confirm
        title="Remove SSH host?"
        action="Remove host"
        onClose={onClose}
        text={
          "Remove " +
          host.ssh +
          " from this inventory? Its retained job history will stay available."
        }
        onConfirm={async () => {
          await api.edit("remove", host.id, null, data.config_version);
          await refresh();
        }}
      />
    );
  return (
    <Dialog label={host ? "Edit SSH host" : "Add SSH host"} onClose={onClose}>
      <HostForm
        data={data}
        api={api}
        refresh={refresh}
        host={host}
        onClose={onClose}
      />
    </Dialog>
  );
}

export function Hosts({ data, api, refresh }: HostView) {
  const [editor, setEditor] = useState<Editor>();
  return (
    <>
      <div className="page-heading">
        <h1>SSH hosts</h1>
        <button
          className="primary"
          disabled={data.hosts.length === data.targets.length}
          onClick={() => setEditor({ mode: "add", data })}
        >
          <Plus size={18} />
          Add host
        </button>
      </div>
      <div className="inventory">
        <div className="inventory-head labels">
          <span>Target</span>
          <span>SSH connection</span>
          <span>Remote workspace</span>
          <span>Compiler jobs</span>
          <span />
        </div>
        {data.hosts.map((host) => {
          const label = data.targets.find((t) => t.id === host.id)?.label;
          const active = data.jobs.some(
            (job) => job.host === host.id && job.active,
          );
          return (
            <div key={host.id} className="inventory-row">
              <span className="platform-name">
                <Platform id={host.id} />
                {label}
              </span>
              <code>
                {host.ssh}
                {host.port ? ":" + host.port : ""}
              </code>
              <code>{host.output_root}</code>
              <span className="parallel">{host.build_jobs}</span>
              <div
                className="icon-group"
                title={
                  active
                    ? "Wait for this job to finish before editing"
                    : undefined
                }
              >
                <button
                  className="quiet icon"
                  aria-label={"Edit " + label}
                  disabled={active}
                  onClick={() => setEditor({ mode: "edit", host, data })}
                >
                  <Pencil size={16} />
                </button>
                <button
                  className="quiet icon remove"
                  aria-label={"Remove " + label}
                  disabled={active}
                  onClick={() => setEditor({ mode: "remove", host, data })}
                >
                  <Trash2 size={16} />
                </button>
              </div>
            </div>
          );
        })}
      </div>
      <p className="hint">
        <LockKeyhole size={15} />
        SSH keys and host verification are managed by OpenSSH. Each platform has
        one native builder.
      </p>
      {editor && (
        <HostDialog
          editor={editor}
          api={api}
          refresh={refresh}
          onClose={() => setEditor(undefined)}
        />
      )}
    </>
  );
}
