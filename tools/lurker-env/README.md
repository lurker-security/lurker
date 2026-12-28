# Lurker Env

Manage SSH hosts, run Doctor, install packages with Lurker Ansible and prepare
development checkouts. The CLI, terminal dashboard and browser share the same
private inventory, job history and logs. You can start a run in one client,
close it and check individual hosts from another.

Env and Lurker Ansible live together in `tools/lurker-env/` within the
Lurker Git repository. This directory groups their source, configuration,
dependencies and tests. Use the usual Lurker branch and worktree for changes.

## Start here

Run these commands from the Lurker repository root on a Unix coordinator with
Git, OpenSSH and uv. Env has its own Python 3.11+ environment. The Ansible
extra includes the playbook runner and `community.general`.

```sh
uv sync --project tools/lurker-env --locked --extra ansible
. tools/lurker-env/.venv/bin/activate
./tools/lurker-env/lurker_env.py tui
```

Press `N` to add your first host. Pick the platform that matches the actual
machine, give it a stable ID and enter the SSH alias or address. Use OpenSSH
to configure credentials and verify host keys. The remote login needs
noninteractive sudo. Select hosts with Space or use `A` for all available
hosts, press `R` and choose Doctor. Press `?` for shortcuts or `T` for themes.

For the web app, use a current Node.js LTS with npm. Build once after
checkout and again when the web source or shared palettes change.

```sh
npm --prefix tools/lurker-env/src/web ci
npm --prefix tools/lurker-env/src/web run build
./tools/lurker-env/lurker_env.py web
```

Open the private link printed in the terminal on the same machine. The web
server binds to loopback on port 8765. Pass `--port 0` to choose a free port.
Keep the link private. Anyone with access to the server and its token can
operate the hosts. Ctrl+C closes the server. Jobs continue in the background.

Both dashboards offer Material, Monokai and Solarized in light and dark
variants. Choose a job to follow its log, inspect its settings and diagnosis,
or control that host independently.

## Use the CLI

The examples assume the Python environment above is active. Substitute your
own host names and the job ID printed by `run` or `status`.

```sh
./tools/lurker-env/lurker_env.py hosts add builder --platform debian --ssh qa-debian
./tools/lurker-env/lurker_env.py hosts edit builder --user developer --port 2222
./tools/lurker-env/lurker_env.py hosts list
./tools/lurker-env/lurker_env.py run doctor --all
./tools/lurker-env/lurker_env.py status
./tools/lurker-env/lurker_env.py status JOB_ID --json
./tools/lurker-env/lurker_env.py logs JOB_ID --follow
```

After checking readiness, choose the operation you need. Ansible changes
packages and prepares directories. Setup includes Ansible and continues with
native configuration and checkout preparation. Pass `--upgrade` only to
request a full native package upgrade. Both operations probe the configured
machines for duplicate identities before changing the selected hosts.

```sh
./tools/lurker-env/lurker_env.py run ansible --host builder
./tools/lurker-env/lurker_env.py run setup --host builder --host macos --repo . --commit HEAD
```

Repeat `--host` to target a subset or supply `--all`. Each host accepts one
outstanding job. `run` returns after submission. Use `status` to check the
outcome. `tui`, `web` and `run setup` accept `--repo` and `--commit`. Setup pins
the product commit when you submit. The default is `HEAD` in the current
Lurker worktree. Set `--repo /path/to/lurker` to select a different product
checkout. Commit changes to the worker sources before dispatch so the
coordinator can verify the files it ships.

Use `pause JOB_ID`, `resume JOB_ID` or `abort JOB_ID` after the launcher name.
A running step can take time to reach a checkpoint. Abort preserves completed
changes. Review a failed job before `retry JOB_ID`. If Env offers
`reconnect JOB_ID`, use it to check the original setup worker first.
`hosts remove builder` removes the inventory entry and preserves past attempts.

The [command center guide](../../DIRECTIVES/ENVIRONMENT_SETUP/COMMAND_CENTER.md)
covers queueing, controls, log locations and recovery. The
[foreground commands](../../DIRECTIVES/ENVIRONMENT_SETUP/TOOL.md#run-setup)
remain available for scripts that wait for a report and exit code.

## Configuration and migration

Env stores settings under `tools/lurker-env/conf/`. The first host addition
creates `site.toml`. For a complete lab, start from the
[site example](conf/examples/site.toml) and edit its aliases and paths.
Use `--config PATH` after the command name to select another site, for
example `hosts --config /path/to/site.toml list`. Use the same site path
and output root across clients to share history.

If you already use `tools/conf/site.toml`, you can copy that file to
`tools/lurker-env/conf/site.toml` before adding hosts. Check relative paths
against the new configuration directory, review SSH aliases and compare
`test-modules.toml` and any local package lists. Build and Test Suites each use their own
`conf/site.toml`. Env never imports private settings automatically.

[Lurker Ansible](ansible/README.md) runs independently with its own
`ansible/ansible.cfg` and `ansible/inventory/hosts.yml`. Env generates a private one-host
inventory from `site.toml` for each job. Both entry points use the same
`ansible/playbooks/packages.yml` and [platform package lists](ansible/inventory/group_vars/).

## Development

`src/lurker_env/` contains the setup engine, worker and private Python
support modules. `src/lurker_center/` owns the queue, CLI integration, TUI
and HTTP server. The React and TypeScript app is in `src/web/`. Native
prerequisites and standalone utilities live in `src/builders/` and
`src/standalone/`. Tool sources and test fixtures live together here.
The default test suite uses disposable fixtures for the managed SSH flows.

```sh
python -m pytest -q tools/lurker-env/tests tools/lurker-env/ansible/tests
npm --prefix tools/lurker-env/src/web run check
npm --prefix tools/lurker-env/src/web test
```
