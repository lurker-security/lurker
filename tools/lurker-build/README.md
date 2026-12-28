# Lurker Build

Manage native builds over SSH from the CLI, a [terminal dashboard](#terminal-controls)
or a [web app](#web-app). All three clients read the same inventory, jobs and logs.
A build started from either dashboard or with `start` keeps running when you close
the client. Open another client on the coordinator to follow or control it.

## First use

Run these commands from the Lurker repository root on a Unix coordinator with
Git, OpenSSH, uv and Python 3.11 or later. Build has its own Python environment.

```sh
uv sync --locked --project tools/lurker-build
cp -Rn tools/lurker-build/conf/examples/profiles tools/lurker-build/conf/
. tools/lurker-build/.venv/bin/activate
./tools/lurker-build/lurker_build.py tui
```

Use `uv run --locked --project tools/lurker-build tools/lurker-build/lurker_build.py tui`
for a single invocation without activating the environment. Use `--help` or a
subcommand followed by `--help` for the full CLI.

### SSH hosts

Start with **Add** in the terminal or the first-host form on the web. Choose the
native target and enter its OpenSSH alias or `user@host`, optional port, remote
workspace and compiler job count. The [eleven supported targets](../../DIRECTIVES/ENVIRONMENT_SETUP/INVENTORY.md#target-profiles)
each have one slot. Configure any subset. A full release needs all eleven.

- Verify host keys and configure keys or an SSH agent for batch login. Use an
  ordinary account with noninteractive sudo on a [prepared host](../../DIRECTIVES/ENVIRONMENT_SETUP/COMMON.md#build-and-test-host-requirements).
  Use an OpenSSH alias for custom identity files, jump hosts or IPv6 addresses.
  `LURKER_BUILD_SSH_CONFIG` selects an OpenSSH file and takes precedence over
  `LURKER_LAB_SSH_CONFIG`. Build stores no SSH passwords or private keys.
- The first save creates the private `tools/lurker-build/conf/site.toml`.
  Its coordinator workspace defaults to `$XDG_STATE_HOME/lurker-build` or
  `~/.local/state/lurker-build`. Use a dedicated directory outside the checkout.
  Edit `parallel_hosts`, `keep_builds` and custom paths in the file as needed.
  The [example](conf/examples/site.toml) shows a full lab configuration.
- Env, Build and Test Suites each use their own inventory. Keep SSH assignments
  and package roots aligned across the tools.
  Pass `--config /absolute/path/to/site.toml` after the command to use another file.
  Host edits change the selected file. Removing a host leaves its saved jobs intact.

```sh
./tools/lurker-build/lurker_build.py hosts add debian --ssh build-debian --build-jobs 4
./tools/lurker-build/lurker_build.py hosts edit debian --port 2222
./tools/lurker-build/lurker_build.py hosts list
./tools/lurker-build/lurker_build.py hosts edit debian --default-port
./tools/lurker-build/lurker_build.py hosts remove debian
```

### Web app

Use Node.js LTS and npm to build the React and TypeScript client. Repeat the
build after web source changes. Python serves the compiled files locally.

```sh
npm --prefix tools/lurker-build ci
npm --prefix tools/lurker-build run build
./tools/lurker-build/lurker_build.py web
```

Open the private session link printed in the terminal. The server listens on
`127.0.0.1` and chooses a free port unless you pass `--port`. Anyone with that
link and local access can control builds. Keep it private. Ctrl+C stops the web
server. A new server prints a new link.

On **Overview**, choose a Git revision and packages or validation. Use the play
button for a single target, check several targets, or leave the boxes clear for
all available hosts. The run button shows the scope and count. Filter jobs by
status or search for a target, alias, revision or operation ID. Open any job
for its progress, error, controls and logs. Scroll back to suspend following
the live tail. Select **Latest** to return. Manage machines under **SSH hosts**.

Both dashboards include Material, Monokai and Solarized in light and dark.
They remember their preferences separately beside the selected inventory.

### Terminal controls

Use the mouse or Tab to move between controls. Use the arrows to navigate tables.
The dashboard fits an 80×24 terminal. Wider terminals show more job details.

| Key | Action |
| --- | --- |
| H, Space or Enter | Focus targets with H, then toggle the highlighted target |
| B, Shift+B | Run checked targets or all available with B, or just the highlighted target with Shift+B |
| A, E, Delete | Add, edit or remove a host. Ctrl+S saves the form |
| J, Enter | Focus jobs with J, then open the highlighted job |
| P, X | Pause or resume the open job, or confirm an abort |
| R, C | Retry one unsuccessful job, or collect the original operation |
| F, Esc | Return to the latest output, or close the job |
| T, Ctrl+R, Q | Choose a theme, refresh or quit |

## Script a build

`start` defaults to this Git checkout, `HEAD` and all configured hosts. Use
`--repo` for a different local product repository, `--commit` for a revision
and `--validate` for source checks. The product source comes from Git. Build records the selected local profiles in the plan.
Commit Build worker changes before dispatch. Each invocation below is a separate
example. Wait for outstanding work on a target before starting another job there.

```sh
./tools/lurker-build/lurker_build.py start --host debian
./tools/lurker-build/lurker_build.py start --host debian --host freebsd --commit HEAD
./tools/lurker-build/lurker_build.py start
./tools/lurker-build/lurker_build.py start --validate --host macos
./tools/lurker-build/lurker_build.py jobs
./tools/lurker-build/lurker_build.py jobs --host debian --json
```

`start` prints the operation ID once the coordinator takes ownership. Each
target has its own `OPERATION_ID:TARGET` job ID. Replace `JOB` with that full
ID from `jobs`. Use `logs JOB --file NAME` for a listed stage log. The CLI
prints an earlier-page byte offset when there is more output. Follow a live
host log with `--follow` or `-f`. Ctrl+C stops following and leaves the job running.

```sh
./tools/lurker-build/lurker_build.py logs JOB
./tools/lurker-build/lurker_build.py logs JOB --follow
./tools/lurker-build/lurker_build.py logs JOB --list
./tools/lurker-build/lurker_build.py pause JOB
./tools/lurker-build/lurker_build.py resume JOB
./tools/lurker-build/lurker_build.py abort JOB
./tools/lurker-build/lurker_build.py retry-job JOB
```

A pause waits for acknowledgement from the queue or worker. SSH loss, transfers
and native checks can delay control requests until a safe checkpoint. A dispatched
release keeps its 45-minute deadline while paused. An abort is final for that
job. `retry-job` starts one new assignment using the original product commit and
job type. An unresolved worker or lock requires collection before another launch.

## Foreground builds and recovery

The original CLI still waits for results. Both `all` and `validate` accept
repeatable `--host` options. `collect` recovers the original operation without
relaunching workers. Use it after a coordinator interruption. `retry` reuses
verified packages and retries unfinished targets for the same package version.

```sh
./tools/lurker-build/lurker_build.py all --repo . --commit HEAD
./tools/lurker-build/lurker_build.py validate --repo . --commit HEAD --host debian
./tools/lurker-build/lurker_build.py collect --operation OPERATION_ID
./tools/lurker-build/lurker_build.py retry --operation OPERATION_ID --repo . --commit HEAD
./tools/lurker-build/lurker_build.py report --results OUTPUT_ROOT/build/OPERATION_ID/results.json
./tools/lurker-build/lurker_build.py verify --operation-dir OUTPUT_ROOT/build/OPERATION_ID --packages OUTPUT_ROOT/packages/OPERATION_ID
```

The default `build/OPERATION_ID/` directory holds the plan, detailed logs,
`results.json` and `report.html`. Verified releases go to `packages/OPERATION_ID/`.
The default retention is five completed release sets. Keep the original operation
and packages together for collection and release retries. See the
[command center](../../DIRECTIVES/BUILD_AND_PACKAGING/COMMAND_CENTER.md) and
[release procedure](../../DIRECTIVES/BUILD_AND_PACKAGING/BUILD.md) for details.

## Development

Build is a self-contained directory in the existing Lurker Git repository.
Its worker revision and product revision can differ. The CLI uses the
surrounding checkout for the worker sources and defaults to it for the product.

- `src/lurker_build/center/` contains the service, detached runner, CLI extensions,
  history, HTTP server and shared theme definitions.
- `src/lurker_build/engine/` and `src/lurker_build/common/` contain the native
  coordinator, worker, transport, release inputs, checks and package readers.
- `src/lurker_build/tui/` contains the Textual client. `src/web/` contains the
  React client. Its generated `dist/` is local.
- `src/backends/`, `src/packaging/` and `src/standalone/` contain native builders.
  `conf/profiles/` holds private target profiles. Review the [profile examples](conf/examples/profiles/)
  for changes when updating. Older product commits with tracked profiles use their own versions.

From the repository root with the Build environment active, run the local
fixtures and client checks. The script fixtures use native tools and skip
platform-specific checks where unavailable.

```sh
PYTHONPATH=tools/lurker-build/src python -B -m unittest discover -s tools/lurker-build/tests
PYTHONPATH=tools/lurker-build/src python -B -m unittest discover -s tools/lurker-build/tests/scripts
npm --prefix tools/lurker-build test
npm --prefix tools/lurker-build run format:check
npm --prefix tools/lurker-build run build
```
