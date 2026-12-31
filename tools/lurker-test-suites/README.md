# Lurker Test Suites

Use the CLI, terminal UI or local web app to run installed-package tests over SSH. All three clients share a host inventory, job history, logs and controls on one Unix coordinator. A detached run continues when you close the client.

## Get started

From the repository root, enter this project and install its locked Python dependencies. Use Git, OpenSSH, uv and Python 3.11 or newer. Dispatch uses the committed worker sources from your checkout.

```sh
cd tools/lurker-test-suites
cp -n conf/examples/campaigns.toml conf/examples/test-exclusions.toml conf/examples/test-modules.toml conf/examples/themes.json conf/
uv sync --locked
```

After syncing, run `./lurker_test.py` here or `./tools/lurker-test-suites/lurker_test.py` from the repository root. Both select [this tool's virtual environment](../README.md#local-toolchains).

The project uses the parent Lurker repository and its Git revision. A new worktree has its own working files. Your private, ignored inventory stays in the checkout where you created it.

Choose **one** way to set up this checkout.

- **Existing lab** — Copy the configured Build inventory once. Review the SSH aliases, coordinator root and per-host paths. Copy any local Test Suites exclusions into this project's `conf/test-exclusions.toml`. Further edits in the command center affect only its copy.
- **New lab** — Open the terminal or [web app](#web-app). Choose the private coordinator workspace where Build publishes packages, set the number of parallel hosts and create the inventory. Both clients then open SSH hosts. The [example site](conf/examples/site.toml) shows all eleven native targets.
- **CLI setup** — Use `init` to create an empty inventory and add hosts from any client.

```sh
# Existing lab with a Build inventory in this checkout
(umask 077 && cp -n ../lurker-build/conf/site.toml conf/site.toml)

# Or start the terminal setup
uv run --locked python lurker_test.py tui

# Or create the site from the CLI
uv run --locked python lurker_test.py init --output-root /srv/build/lurker/workspace
```

If your inventory lives in another checkout, use its full path as the copy source. To load a file copied while setup is open, press F5 in the terminal or reload the browser page.

The default inventory is `conf/site.toml`. Pass `--config PATH` after a subcommand for another inventory. Keep it private and use the same file and output root across clients. Leave keys, passwords, ports and jump host settings in OpenSSH. Use distinct aliases for distinct prepared machines. Check each host key, noninteractive login and noninteractive sudo before running a job.

You can [choose package files per host](#choose-build-files-per-host) or use a published build. For published packages, check the available releases and targets with `builds`. The coordinator looks in `<output_root>/packages` by default. The host path is the prepared workspace **on that SSH host**.

```sh
uv run --locked python lurker_test.py hosts add blue --target debian --ssh qa-debian --output-root /srv/build/lurker/workspace
uv run --locked python lurker_test.py hosts
uv run --locked python lurker_test.py builds
uv run --locked python lurker_test.py tui
```

## Web app

Build the browser assets with Node.js LTS and npm. Repeat the build after updating the client. The Python server serves the bundled files on loopback.

```sh
(cd src/web && npm ci && npm run build)
uv run --locked python lurker_test.py web
```

Open the full **private URL** printed by the command in a browser on the coordinator. It grants control of the lab. Restarting the server generates a fresh token. The default port is 8765. Use `web --port 0` to choose a free port or Ctrl+C to stop serving the UI.

Choose a build, campaign and one, several or all hosts on **Overview**. Review the selection before starting. For different cases on different hosts, open **Case matrix**, mark individual cells or groups of cells and review the selected hosts and counts. Open any job to see its log, progress, cases, report details and available controls. Manage the inventory under **SSH hosts**. Select **Reserved** to open the job using that host.

Both interactive clients remember their own theme. Material, Monokai and Solarized each have light and dark versions.

## Choose build files per host

Use a **trusted native Lurker package** for each host. For example, two Debian hosts can test different `.deb` files with the same filename. Check the [package formats](../../DIRECTIVES/BUILD_AND_PACKAGING/packaging/package-interface.md#directory-layout) for all eleven targets. The worker verifies the package before installation.

- **Web app** — Open **Build files** on Overview or Case matrix. Choose, change or remove a file on each host row. The browser uploads the files when you confirm **Start run**, with an 8 GiB limit per file.
- **Terminal** — Press **F6** on the overview. Select a host and press Enter. Type a local path or use Tab and the arrow keys to browse. Press Enter to open a directory or select a package. Delete clears a host's selection. Choose **Apply** before reviewing a campaign or opening the matrix.
- **CLI** — Repeat `--build-file HOST=PATH` with local paths on the coordinator. Quote paths containing spaces. In these examples, `blue` and `green` are Debian hosts.

```sh
# Only the two named hosts, each with its own package
.venv/bin/python lurker_test.py run --campaign commands \
  --build-file blue=./stable/lurker.deb --build-file green=./next/lurker.deb

# One manual file on blue and the published package on green
.venv/bin/python lurker_test.py run --campaign commands --build BUILD_ID \
  --build-file blue=./next/lurker.deb --cell blue/A01 --cell green/S01
```

**Files only** is the interactive default when assigning files. Choose a published build under **Other hosts** to include selected hosts without files. Review the package beside each host before starting. A matrix run includes only hosts with marked cases.

Each round with manual files is a **pilot**. The coordinator saves private copies and sends each worker its own package. Job details show the filename, byte count and SHA-256. Retry uses the saved copy even if you move or replace the original. To test changed bytes, start a new run. Keep the pilot archive for retries.

## Terminal shortcuts

Press F4 to choose a theme. Textual honors the `NO_COLOR` environment variable. If all themes look gray, use a color terminal and unset `NO_COLOR` for this session.

| Screen | Keys |
| --- | --- |
| First launch | Enter creates the inventory, F5 checks for an existing file, Esc exits |
| Overview | Ctrl+R reviews a run, F2 opens the matrix, F3 opens hosts, F4 changes the theme, F5 refreshes, F6 picks build files, / searches jobs, Esc clears the search, Enter opens the focused job, Q quits |
| SSH hosts | A adds, E edits, D removes, Enter opens the job on a reserved host |
| Matrix | / filters, arrows move, Space toggles a cell, R a row, C a column, A all visible cells, Ctrl+R reviews |
| Job | L shows the log, C shows cases, Enter opens a case log, F5 reloads the open log, D shows details, P pauses or resumes, A aborts, R retries, G collects an interrupted round |
| Dialogs | Esc goes back |

## CLI

The examples below use the project environment after `uv sync`. Replace `BUILD_ID`, `JOB_ID` and host names with values from your lab. Each `run` example is a separate submission. A host can have only one active job.

```sh
.venv/bin/python lurker_test.py campaigns
.venv/bin/python lurker_test.py matrix --campaign commands
.venv/bin/python lurker_test.py run --build BUILD_ID
.venv/bin/python lurker_test.py run --build BUILD_ID --campaign files --host blue --host green
.venv/bin/python lurker_test.py run --build BUILD_ID --campaign commands --host blue --case A01
.venv/bin/python lurker_test.py run --build BUILD_ID --campaign commands --cell blue/A01 --cell green/S01
```

With `--build`, omitting `--host` selects every configured host by default. With only `--build-file` options, the default is the named file hosts. Use `--cell` to name exactly the selected hosts and cases. Every selected host needs a file or a published package. A procedure such as `A01` expands to its eligible variants. To run just one, use the full `variant` from `matrix`, for example `--cell blue/A01/none/none/none/none/login-user/cli/none/none/add-key`. A run returns job IDs immediately after submission. Query those IDs for outcomes.

```sh
.venv/bin/python lurker_test.py jobs
.venv/bin/python lurker_test.py job JOB_ID
.venv/bin/python lurker_test.py job JOB_ID --log
.venv/bin/python lurker_test.py job JOB_ID --case-log FULL_CASE_KEY
.venv/bin/python lurker_test.py pause JOB_ID
.venv/bin/python lurker_test.py resume JOB_ID
.venv/bin/python lurker_test.py abort --job JOB_ID
.venv/bin/python lurker_test.py retry JOB_ID
.venv/bin/python lurker_test.py collect --job JOB_ID
```

Pause and abort apply at safe case boundaries. Wait for acknowledgement. The original deadline still applies and package restoration runs when needed. Retry creates a new job for one host with the same eligible selection, recipes and package. Collect restarts coordination of the **original round** if its coordinator stopped. Check the related jobs before collecting. To stop just one interrupted job, abort it before collecting. That records the stop and attempts delivery to its original worker. If every host is stopped, collection restarts automatically.

The synchronous `all` and `pilot` commands also accept `--build-file` with native target IDs. They retain their eleven-target inventory contract and verdict exit codes. Their new runs also appear in the command center. See the [command center specification](../../DIRECTIVES/TEST_SUITES/COMMAND_CENTER.md) and [round procedure](../../DIRECTIVES/TEST_SUITES/ROUND.md) for report, recovery and qualification rules.

## Project layout and checks

- `src/lurker_test_suites` contains the shared service, CLI operations, terminal UI and HTTP server.
- `src/lurker_lab` contains the planner, coordinator, native worker, reports and private support modules. The worker archive retains its Python import names.
- `src/web` contains the React and TypeScript client, its dependency lock and browser component tests.
- `conf` holds site settings, `conf/campaigns.toml` ([example](conf/examples/campaigns.toml)), themes, module rules, exclusions and the [example CSV](conf/examples/test-selection.csv). Copy it manually to `conf/test-selection.csv` and adjust the selection for your site. `fixtures` and `templates` supply the worker and reports.

Run these local checks from this directory. The center tests use temporary inventories and fixture packages. Some historical compatibility tests in the full `tests` tree also use sibling Build and Environment sources from the Lurker repository.

```sh
uv run --locked python -m pytest -q tests/center tests/test_project_layout.py
uv run --locked python lurker_test.py inventory --check
(cd src/web && npm run check && npm test && npm run build)
```
