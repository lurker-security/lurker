# Build command center

The [operator guide](../../tools/lurker-build/README.md) covers installation,
commands and shortcuts. The CLI, Textual dashboard and React web app use one
Python service and the [native Build procedure](BUILD.md). Each launch freezes
the selected product, host assignments and worker archive before dispatch.

## Inventory

The default inventory is `tools/lurker-build/conf/site.toml`. Each client
accepts `--config`. An absent inventory opens the dashboards with no hosts.
The first save creates the file. The default coordinator root is
`$XDG_STATE_HOME/lurker-build` or `~/.local/state/lurker-build`. The example
uses the [shared lab layout](../ENVIRONMENT_SETUP/INVENTORY.md#directory-layout)
for a coordinator that exchanges releases with QA.

Each target ID maps to at most one SSH assignment. A site can have zero to
eleven configured targets. The editor manages the SSH alias or `user@host`,
an optional port from 1 to 65535, the remote workspace and a compiler job
count from 1 to 256. OpenSSH supplies identity files and verifies host keys.
`LURKER_BUILD_SSH_CONFIG` overrides `LURKER_LAB_SSH_CONFIG`. The normal
OpenSSH configuration applies if both are absent.

The service validates the complete proposed inventory and rejects duplicate
assignments, invalid paths and edits to active hosts. It serializes changes
and launch preparation, checks the inventory version submitted by the UI,
preserves unrelated settings and comments, and replaces the private file
atomically. Removing a host keeps previous operations and artifacts. A saved
job uses the original SSH description in history. Collection checks the
original machine identity through the currently configured connection.

## Dispatch and history

The home view lists configured targets beside active and retained host jobs.
The operator selects a revision and either packages or source validation. A
row action runs one target. The main action runs the checked targets or all
available targets if the selection is empty. The clients show the scope and
count before launch. The CLI `start`, `all` and `validate` commands accept
repeatable `--host` arguments and default to all configured targets. An empty,
unknown, repeated or busy target selection fails before a new operation starts.

The web app, terminal dashboard and `start` hand the collector lock to a new
coordinator process in its own session. The client can exit after the handoff.
The foreground CLI uses the same engine and writes the same records. A job ID
combines an operation ID and a target ID, separated by `:`. Any client with the
same site and coordinator output directory can reopen these records.

The service checks the frozen plan digest, the collector lock, per-host state,
control acknowledgements and published results. It reads the large Git bundle
only for execution or recovery. A damaged archive produces a warning and leaves
other operations visible. The current step, count, timestamps, revision,
outcome, failure detail, retry origin and package path come from the operation.
Live counts can refer to steps within the current native command. Final counts
refer to the release or validation stages applicable to that target.

The web and terminal dashboards refresh every two seconds while visible.
The coordinator polls running SSH workers at five-second intervals in normal
operation, wakes for changed requests and backs off on transport loss.
It streams bounded, cleaned output to each host log. The inspector follows
the tail, reads older pages and selects individual stage logs. The CLI
`logs JOB --follow` streams the latest host log page and new output until the
job finishes or the coordinator stops. Interrupting the reader leaves the
coordinator running. A page contains at most 64 KiB of input. Each file
must be a regular host log or a named stage log inside the assignment. The
log reader strips terminal escapes and masks recognized credential fields.

## Job controls

| Request | Observable behavior |
| --- | --- |
| Pause | `PAUSING` remains visible until the queue or owning worker acknowledges the request. A paused queue entry consumes no dispatch slot. A worker waits at a checkpoint or stops its owned native command group. |
| Resume | `RESUMING` remains visible until the owner acknowledges the newer request. The same assignment continues. |
| Abort | `ABORTING` prevents further controls. The queue drops the assignment or the worker stops its owned processes and records cleanup. A confirmed cancellation reports `ABORTED`. Incomplete cleanup can produce `ERROR` with retained resources. |
| Retry job | A new operation selects the single unsuccessful host, original product commit and job type. The new plan and results record `retry_of`. The previous result remains intact. |
| Collect | A new coordinator observes the original operation and collects available results. All original targets remain in scope. The command cannot launch a replacement worker. |

Requests carry increasing sequence numbers. Repeated delivery is safe. The
remote endpoint checks the frozen request and worker archive against the
launch claim. It accepts no arbitrary process IDs or shell commands. Only the
owning parent signals a live, unreaped child session. Nested compiler wrappers
handle their own sessions. Native checks and transfers can defer a request to
their next checkpoint. A completed receipt takes precedence over a late action.

For an aborted macOS compiler with uncertain process exit, Collect can
resolve the original lock. It checks the machine, lock owner and recorded
processes, confirms that no image or formatter can remain, and verifies
temporary storage cleanup. The original receipt stays intact. A separate
cleanup record binds the updated `ABORTED` result to that receipt.

A dispatched release retains its 45-minute deadline while paused. Source
validation retains its four-hour operation limit and individual stage limits.
The operator can close a dashboard without issuing any controls. No interactive
answer is required for normal execution.

An operation without a collector or a published result appears as
`INTERRUPTED`. A lost SSH connection does not trigger a new worker. Outstanding
launch intent, a retained lock or incomplete collection blocks a replacement.
Collection uses the original request, deadline and package destination.
Workers launched before the directory move support observation and collection
through their original verified archives. Their live control buttons stay hidden.

## Clients and isolation

The web server binds only to IPv4 loopback and prints a private session link.
The browser removes the token fragment from the address bar and sends the
token in the authorization header. Requests use the exact server host and port.
The JSON endpoints require authentication and POST requires the same origin.
The server serves the compiled client and its local assets. The web API cannot
select an alternate repository, configuration path or output path.

Both dashboards use the same six palettes in
`tools/lurker-build/src/lurker_build/center/themes.json`. They store separate
preferences beside the site file. The coordinator sends only the Build engine
and its private worker library to native hosts. The archive excludes operator
settings, client dependencies and browser assets. Source tests use the scripts
from the selected product revision.

## Local checks

The [Build tests](../../tools/lurker-build/tests/) exercise subset dispatch,
inventory edits, stale requests, detached execution, control acknowledgement,
interrupted collection, single-host retry and report replay. A disposable
worker archive exercises the SSH payload in isolated interpreters with a local
test command. Browser client tests and headless terminal tests cover selection,
forms, themes, progress, logs, controls and confirmation. These fixtures give
no native release or package acceptance credit.
