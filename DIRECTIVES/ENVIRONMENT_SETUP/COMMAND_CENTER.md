# Lurker Env command center

The [project guide](../../tools/lurker-env/README.md) covers installation
and first use. The CLI, TUI and web app share the queue for one
[site file](INVENTORY.md#site-file) on a Unix coordinator. No separate
service is required to run jobs. Closing a client leaves its jobs running.

## Inventory and home view

With a missing site file the command center opens an empty inventory.
The first addition creates a private site with 11 parallel slots, two
build jobs per host and coordinator output in the login's state directory
under `lurker-env/SITE_KEY/`. The state directory defaults to
`~/.local/state` and follows `XDG_STATE_HOME`. Linux and BSD hosts default
to `/srv/build/lurker/workspace` and macOS to `/opt/srv/build/lurker/workspace`.

Operators add, edit and remove SSH targets by stable ID. The editors expose
the platform profile, SSH alias or address, login, port, remote workspace
and build concurrency. OpenSSH manages keys and host trust. Inventory
edits preserve other site settings and comments. Env validates all entries
before replacing the file and rejects stale dashboard edits. An outstanding
job prevents changes to its host. Removing a host leaves its history intact.

The home view lists the inventory and all managed attempts, newest runs
first. It shows each host's status, current step and counts where available.
Select a host, a subset or all available hosts, then choose a job. Each
submission creates a separate operation and log per host with a common run
ID. Each attempt retains its SSH address, explicit login and port after
inventory edits. The web search accepts an SSH target or a run ID to
locate related jobs. A failed host does not stop the other jobs.

| Job | Work |
| --- | --- |
| Doctor | Checks readiness on the selected machines without installing changes. |
| Ansible | Installs development packages and prepares directories under the machine lock. |
| Environment setup | Runs Ansible, configures host prerequisites and prepares the development checkout using Apply. |

Ansible and setup check the full inventory for duplicate machines before
changing the selected hosts. Unselected hosts can receive identity probes.
Each job uses one private Ansible target derived from the SSH settings.
Standalone [Lurker Ansible](../../tools/lurker-env/ansible/README.md)
retains its own inventory. The upgrade option applies to Ansible and setup.
It requests all native package upgrades on the stable release.

## Submissions and controls

`run doctor`, `run ansible` and `run setup` require either one or more
`--host ID` options or `--all`. The entire selection must be valid and free.
The CLI prints the admitted jobs, then returns. `status` lists attempts,
`status JOB_ID` selects one and `logs JOB_ID -f` follows that host.
Submission, status and control commands accept `--json`. Their exit code
indicates whether the request succeeded. The job's own status records its
outcome. For a failed or blocked attempt, `status JOB_ID` and the dashboards'
Details views show unmet requirements, observed values and suggested fixes
from the host report. Unchecked requirements follow the observed failures.
The [foreground commands](TOOL.md#run-setup) wait for reports and
keep their existing exit codes outside the queue.

`tui`, `web` and `run setup` take `--repo PATH` and `--commit REVISION`.
Defaults are the enclosing Lurker checkout and `HEAD`. Setup resolves the
commit at submission. Hosts in the same run reuse recent machine probes
and a checked copy of that commit's Git bundle. A changed target definition
blocks queued work before dispatch.

| State | Available action |
| --- | --- |
| Queued | Pause holds the job before dispatch. Abort ends it immediately. |
| Running | Pause or abort requests a stop at the next checkpoint. |
| Pausing or paused | Resume continues the same attempt. Abort remains available. |
| Resuming | Pause or abort supersedes the resume request. |
| Aborting | Wait for the executing process to finish the current step and stop. |
| Failed, blocked or interrupted | Inspect the log and diagnosis, then retry or reconnect as indicated. |
| Succeeded or aborted | Review the result. A new run starts a separate operation. |

`parallel_hosts` bounds the active coordinators. A paused running job keeps
its slot and any acquired host lock. A job paused before dispatch uses no
slot. Running controls take effect between operations, Ansible tasks or
native checks. The client displays a pending state until acknowledgement.
A long package operation can finish first. Abort preserves completed changes.
A job can finish before it sees a request.

`retry JOB_ID` keeps the original operation, creates a linked attempt for
one host and uses the saved upgrade choice and product commit. If the host
settings changed, a new submission is required. A coordinator that loses
its process lease leaves an interrupted attempt. Clients reconcile the
queue when they next connect. Env never automatically repeats an
interrupted job. A managed playbook checks its coordinator's lease between
tasks and while paused. If that coordinator disappears, the playbook stops
at the next checkpoint. Inspect the machine lock before retrying.

If a managed setup worker may still own the operation, `reconnect JOB_ID`
reestablishes observation and control for the original attempt. Env checks
the saved request, worker claim and host identity. Reconnect preserves
the last requested control and does not repeat the playbook or start a
replacement worker. When the lock is uncertain, keep the records and
follow the [recovery checks](TOOL.md#continue-an-interrupted-operation)
before starting another operation. Use `apply --resume` for foreground
Apply operations.

## Dashboards

Both dashboards use the six palettes in
`conf/themes.json` ([example](../../tools/lurker-env/conf/examples/themes.json)). The terminal saves
its choice beside the site file as `.site.toml.tui-theme` for the default
site. The web app remembers the theme in the browser for that origin.

| TUI keys | Action |
| --- | --- |
| `1`, `2`, `3` | Focus hosts, jobs or log. Arrow keys move the cursor. |
| Space, `A` | Toggle one host or select and clear all available hosts. |
| `N`, `E`, Delete | Add, edit or remove a host. |
| `R`, `F`, `I` | Run on the checked hosts, filter jobs or inspect details. |
| `P`, `B`, `Y` | Pause or resume, abort, retry or reconnect the highlighted job. |
| `[`, `]`, `U`, `L` | Page backward or forward, follow the latest output or expand the log. |
| `T`, `?`, Esc, `Q` | Pick a theme, show help, close a dialog or expanded log, quit. |

The web app binds to `127.0.0.1`. It prints a private link with a new
random token on each start. The browser removes the fragment from the
address bar and keeps the token in session storage. The server checks the
host, origin when supplied and bearer token for API requests. Keep the
printed link private. Stopping the server ends that session. Job controls
remain available through the CLI and TUI.

## State and logs

The coordinator stores the queue at
`OUTPUT_ROOT/SETUP_ROOT/center/SITE_KEY/jobs.json`. The site key derives
from the site file's absolute path. The directory also holds per-job leases,
control requests, progress, runner diagnostics and shared inputs by run.
Keep the site path and output directories stable throughout an operation.
Inventory and state writes use file locks and atomic replacements.

With the default layout, Doctor writes under `environment/doctor/JOB_ID/`.
Ansible and setup use `environment/JOB_ID/`. The dashboards read bounded
64 KiB pages of the job's `process.log`. The CLI starts at the final page.
The [operation logs](OUTPUT.md) retain the detailed checks. The playbook
also writes `hosts/HOST_ID/ansible.log`. Keep these records private.
