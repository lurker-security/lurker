# Test Suites command center

Use the [operator guide](../../tools/lurker-test-suites/README.md) to install dependencies and launch the CLI, terminal UI or web app. A single coordinator owns the inventory and execution records. The clients submit selections and read observations. The [planner](CASE_SELECTION.md), native Test Executor and [report verifier](REPORT.md) keep responsibility for execution and results.

## Site and hosts

The site defaults to `tools/lurker-test-suites/conf/site.toml`. When the file is missing, the terminal and browser clients offer setup. They accept a private coordinator workspace and a limit of one to eleven parallel hosts. Setup and the CLI's `init` command write an empty, owner-only inventory and refuse to replace an existing file. After setup, the clients open SSH hosts. The site can also start as a private copy of a complete [Build inventory](../ENVIRONMENT_SETUP/INVENTORY.md). A separate site uses `--config`. Its campaign and exclusion overrides go beside that file.

- One host entry names a unique SSH alias or login, a dedicated remote workspace and a supported native target. The host ID is a stable, lowercase label. A native ID such as `debian` implies its own target. Another label such as `blue` uses `target = "debian"`.
- The target fixes the package, case eligibility, native checks and report keys. Multiple hosts can use one target. Each report has a single column per target, so the coordinator places repeated targets in separate rounds.
- The clients can add, edit and remove entries. They leave the login's SSH configuration, private keys and known hosts alone. Host edits preserve unrelated TOML settings. Changing platform requires removing the idle entry and adding it again.
- Inventory changes and submissions take a coordinator lock. The clients check the site, campaign and exclusion revision at submission. A stale selection needs review. Active and unresolved jobs reserve both the host ID and the SSH alias across inventories using the same coordinator workspace. The clients identify the job holding the reservation.

## Launch scope

The home screen lists current and historical jobs across hosts. A new submission selects a campaign, at least one host and a package for each host. A published build can supply all packages or cover just the hosts without a manual file. The coordinator validates the package inputs before dispatch and freezes a plan, the selected recipes, host assignments and worker archive.

The file `conf/campaigns.toml` ([example](../../tools/lurker-test-suites/conf/examples/campaigns.toml)) maps IDs to labels and installed-product groups. The supplied `default` selects all enabled CLI groups. Other campaigns narrow coverage to filesystems, vaults and directories, file encryption, CLI options or platform and recovery cases. Each definition uses either `cli` alone or a nonempty list of distinct enabled group IDs. The file must define `default`. A campaign can select only cases the planner implements.

The case matrix has one row per variant and one column per selected host. A cell may be eligible, excluded with a reason or absent on that target. Only eligible cells can be marked. Whole rows, columns and filtered selections use the same rule. Filtering preserves existing marks outside the filter. Only marked cells enter a matrix submission.

The CLI accepts a repeated `--host` for a subset. A repeated `--case` applies the same requested procedures or exact variants to every chosen host. A repeated `--cell HOST/CASE` specifies the individual assignments. With no separate host list, only the named cells' hosts participate. An invalid, empty or mismatched selection fails before dispatch.

Full CLI coverage from a published build on all eleven native targets can form a qualification round. Partial host lists, narrower groups, manual files and explicit case selections produce pilots. The planner includes required prerequisites and the package operations B05 and B06. They remain subject to the [round procedure](ROUND.md). A dashboard submission acknowledges registration. The published report supplies the verdict.

## Per-host build files

The [file picker](../../tools/lurker-test-suites/README.md#choose-build-files-per-host) assigns a trusted local package by host ID. Two hosts with the same native target can select different files. The first manual selection defaults to **Files only**. **Other hosts** can specify a published build. The interactive clients show the assignments before submission. Only files for included hosts enter a run. The current picks stay local to the launcher and reset on an inventory revision change.

`run` accepts one `--build-file HOST=PATH` per named host. Without an explicit host list or cells, `--build` selects all configured hosts and a files-only invocation selects just the hosts named by `--build-file`. Duplicate assignments, files for unselected hosts and uncovered hosts are errors. A selected file takes precedence over the publication even if verification fails. The coordinator never substitutes a different package.

The CLI and terminal use coordinator paths. The browser sends a reviewed selection followed by the selected file contents in an authenticated multipart request, up to 8 GiB per file. The server checks the inventory revision, host IDs, basenames, format suffixes, byte counts and completeness. Temporary upload files live in a private directory during submission. Browser API requests cannot name paths to read on the coordinator.

For a manual job, `build` is `manual`, `build_file` is the basename, `package_bytes` is the size and `package` is the SHA-256. Retry verifies the frozen assignment and uses the [saved bytes](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs). Missing or changed copies prevent retry. A fresh submission can select a replacement file.

## Persistence and controls

The coordinator records each submitted round under `<test_root>/center/<round-id>`. Its archive stays in `<test_root>/rounds` or `<test_root>/pilots`. Job IDs combine the round ID and host label with a dot. Synchronous `all` and `pilot` register their jobs in the same history. Offline reports and archives predating registration remain accessible through the report commands.

The detached coordinator owns an exclusive process lease. Independent submissions share `parallel_hosts` capacity. Closing a client leaves detached jobs running. A stopped coordinator releases its lease. The clients then show an interrupted run and allow collection from the frozen archive. Collection applies to its entire round and can continue work that had not reached launch. The interactive clients list every host in that round before asking the operator to confirm collection. An uncertain previous launch cannot create a second worker.

| Control | Observable behavior |
| --- | --- |
| Pause | Holds dispatch or waits for the next safe case boundary. The UI reports a pending request until acknowledged. |
| Resume | Releases a hold on the same worker. Stale delivery cannot override a newer request. |
| Abort job | Stops further cases for that host, allows required cleanup and leaves other hosts running. The request is irreversible. |
| Abort round | The CLI's `abort --round` stops further cases across the round. |
| Retry | Starts a new pilot for one unsuccessful job. The original host, alias, package digest and selected recipe digests must still match. The prior job and its results remain visible. |
| Collect | Resumes coordination of an interrupted archive after validating its identity and hosts. |

If the coordinator stops, an individual abort still records the stop before dispatch or attempts to notify the original worker directly. The client distinguishes a recorded stop from confirmed delivery. It leaves peer jobs interrupted. Once every host has a stop request, collection can restart automatically without launching new workers. Otherwise, resume collection explicitly to confirm delivery, verify cleanup and publish the round.

Pause and abort do not kill a running case, skip restoration or extend the deadline. An unresolved native lock can prevent retry and host changes. Follow the [recovery procedure](ROUND.md) before reusing that host. For a registered round, `recover --round ROUND_ID --host HOST_ID` accepts the assigned host label or its native target. The coordinator checks the original host mapping before collection, abort or recovery.

The job view shows host progress, the current and last reported cases, and a bounded tail of coordinator messages for that host. Live progress comes from the worker. Published progress counts terminal outcomes with a verified receipt, including package operations. A preflight block before launch contributes no completed cases. When an individual host finishes, the coordinator compares its report byte for byte with the report regenerated from verified receipts. A matching host report makes cases, diagnostics, cleanup and logs available while the round is collecting. The unified report replaces this view on publication. The service checks individual case log content against its recorded digest and key and filters terminal control characters. Small summaries survive normal archive retention. Access to a case log requires the retained report.

## Clients

The terminal client uses Textual. The browser client uses React and TypeScript with locally bundled assets. The Python server binds only to IPv4 loopback and issues a new private session URL on each start. API access requires its bearer token. The browser removes the fragment on first load and retains the token in tab session storage when available. If the browser blocks storage, the session and theme remain available in the open page. Reloading then requires the original private URL. The server checks host and origin and rejects cross-origin requests.

Both clients offer Material, Monokai and Solarized in light and dark variants from `conf/themes.json` ([example](../../tools/lurker-test-suites/conf/examples/themes.json)). The terminal preference lives in the coordinator's center directory. Browser preferences live in local storage.
