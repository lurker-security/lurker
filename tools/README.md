# Lurker development tools

Run **three independent tools** from the coordinator. Start with the command that matches your task.

| Command | Use it to | Main output |
| --- | --- | --- |
| [`./tools/environment/lurker_env.py`](#environment-setup) | Check or prepare the build hosts | Readiness checklist and development checkouts |
| [`./tools/build/lurker_build.py`](#build) | Build a committed revision on each target | Native packages, manifest and build report |
| [`./tools/lurker-test-suites/lurker_test.py`](#package-tests) | Test existing packages on their target systems | Per-case results, logs and an all-host HTML report |

Each command runs on its own. If the hosts are ready, you can go straight to Build.
Run Setup initially and when prerequisites change. Build once and test the same release as often as needed.

## First use

Use a Unix coordinator with Git, OpenSSH and Python 3.11 or later.
For Test Suites alone, go to [Package tests](#package-tests).
Run Setup and Build from the repository root. If your active Python
environment already has their [dependencies](pyproject.toml), skip the dependency step.

```sh
uv pip install -r tools/pyproject.toml
cp -n tools/conf/site.toml.example tools/conf/site.toml
```

For a new environment, [prepare the coordinator](../DIRECTIVES/ENVIRONMENT_SETUP/TOOL.md#prepare-the-coordinator).
Only Apply and standalone package provisioning need [Ansible](ansible/README.md).

Edit `tools/conf/site.toml`. Git ignores this private copy of the [site template](conf/site.toml.example).

- Set all 11 SSH aliases for Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo, FreeBSD, NetBSD, OpenBSD, DragonFly BSD and the physical Mac.
- Verify each host key. Use a non-root SSH account that can log in without a prompt and run `sudo -n` as root.
- Choose an `output_root` outside the checkout on each machine. The coordinator login needs write access. On each target, `./tools/environment/lurker_env.py apply` uses sudo to create the directory (default example `/srv/build/lurker/workspace`) with mode `0700`. Protected lab inputs and components live in the root-owned sibling `/srv/build/lurker/protected`, with root-owned ancestry. macOS uses its canonical `/opt/srv/build/lurker/protected` equivalent. Existing host installations are not moved by a source update.
- The target directory belongs to the SSH login. To require the same login on all targets, set `setup_owner = "developer"` at the top of the site file. Setup leaves the group unchanged. Parent directories may be symbolic links.

Keep the coordinator and target clocks within 60 seconds of each other.
Setup and Build read `tools/conf/site.toml`. Test Suites read
`tools/lurker-test-suites/conf/site.toml` and use [their own dependencies](lurker-test-suites/pyproject.toml).
Copy the configured site file there for the same lab. Keep the host roots aligned with Build.
To use another file, pass `--config /path/to/checkout/tools/conf/site.toml` after the subcommand.
See [coordinator requirements](../DIRECTIVES/ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements) and
[site settings](../DIRECTIVES/ENVIRONMENT_SETUP/INVENTORY.md).

## Environment setup

Check readiness before changing a host. The first command checks all 11 hosts.
The second checks only Debian and prints JSON.

The terminal shows colour and inline progress. It prints errors, warnings
and useful notes. Successful check details stay in each host's detailed log.
Every run ends with a result for all selected hosts. See
[console output and logs](../DIRECTIVES/ENVIRONMENT_SETUP/OUTPUT.md).

```sh
./tools/environment/lurker_env.py doctor
./tools/environment/lurker_env.py doctor --host debian --json
```

Before the first Apply, [configure Ansible](ansible/README.md). Apply runs the package
playbook, applies host settings and prepares the development checkout. It preserves
existing development changes.

```sh
./tools/environment/lurker_env.py apply --repo . --commit HEAD
```

Add `--host debian` to select Debian or `--upgrade` to upgrade all native
repository packages before normal installation.
For packages alone, [run Ansible directly](ansible/README.md#run-directly).

[Setup guide](../DIRECTIVES/ENVIRONMENT_SETUP/TOOL.md) · [Host requirements](../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md)

## Build

Build and package the current Git commit once per target. Uncommitted edits are excluded.
For [Build acceptance](../DIRECTIVES/BUILD_AND_PACKAGING/BUILD.md#acceptance), run
from outside the checkout using absolute paths for the script, configuration
and repository. Close stdin and leave execution and recovery to the scripts.

Use a persistent console session such as tmux. Allow 45 minutes per batch of concurrent targets plus time for collection
and cleanup. The operation saves detailed logs and a plain-text final summary.
From the repository root, run

```sh
./tools/build/lurker_build.py all --repo . --commit HEAD
```

Build prints the operation ID, report path and package directory. With the example settings,
the report is at `/srv/build/lurker/workspace/build/OPERATION_ID/report.html` and the packages are under
`/srv/build/lurker/workspace/packages/OPERATION_ID/`. Use the printed operation ID for QA.

To resume collection after an interruption, replace `OPERATION_ID` with the printed ID.
After correcting a build failure, use `retry` to reuse verified packages and rebuild only unfinished targets.

```sh
./tools/build/lurker_build.py collect --operation OPERATION_ID
./tools/build/lurker_build.py retry --operation OPERATION_ID --repo . --commit HEAD
```

For source checks alone, run `./tools/build/lurker_build.py validate --repo . --commit HEAD`.

[Build guide](../DIRECTIVES/BUILD_AND_PACKAGING/BUILD.md) · [Package directory layout](../DIRECTIVES/BUILD_AND_PACKAGING/packaging/package-interface.md)

## Package tests

Follow the [Test Suites operator guide](lurker-test-suites/README.md) to install
its locked dependencies and configure the CLI, terminal UI or local web app.
The [command center](../DIRECTIVES/TEST_SUITES/COMMAND_CENTER.md) supports
one or more hosts, campaigns, individual cases, progress and job controls.
For a pilot, [choose a local build file for each host](lurker-test-suites/README.md#choose-build-files-per-host)
or combine files with a published release.

The direct commands below use the project's Python environment. After setup,
activate it in each shell that runs Test Suites from the repository root.

```bash
source tools/lurker-test-suites/.venv/bin/activate
./tools/lurker-test-suites/lurker_test.py --help
```

For a synchronous round, use the operation ID from Build.
It runs the enabled CLI cases on all 11 hosts and waits for their reports.
The [module settings](lurker-test-suites/conf/test-modules.toml) keep experimental filesystem tests disabled.

```bash
./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID
```

For a CLI round on all 11 hosts, use
`./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID --suite cli`. Check
[the host exclusions](../DIRECTIVES/TEST_SUITES/CASE_SELECTION.md#host-exclusions)
after package or kernel changes.

To [stop a round](../DIRECTIVES/TEST_SUITES/ROUND.md#stop-a-round), run
`./tools/lurker-test-suites/lurker_test.py abort --round ROUND_ID` from a second shell. Wait for the
current cases to finish and the coordinator to publish the partial report.

The last `qualification_report` line gives the path to `report/index.html`.
Open the file in a browser. Copy the complete `report/` directory to keep
the host reports, test logs, evidence, results and manifests together.
The coordinator also keeps the private run records outside this directory.

Use these commands for a selected run, to continue collection, or to check
a copy of a report. A pilot has its own report. It cannot complete an earlier run.

```bash
./tools/lurker-test-suites/lurker_test.py pilot --build BUILD_ID --host debian --suite cli-file
./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID --selection tools/lurker-test-suites/conf/test-selection.csv
./tools/lurker-test-suites/lurker_test.py collect --round ROUND_ID
./tools/lurker-test-suites/lurker_test.py verify-report /path/to/report
```

Use the [CSV selection instructions](../DIRECTIVES/TEST_SUITES/CASE_SELECTION.md#csv-selection)
to select cases by host or to repeat failed cases from a report.

A test command returns 0 for a pass, 1 for a failure and 2 for an incomplete
run. A command error returns 64. The verification command returns 0 if the
copy passes its integrity checks. Read the verdict separately.

The suite uses the published release on each host and restores the initial
installation. It does not run Setup or Build. The [host plan](../DIRECTIVES/TEST_SUITES/SCOPE.md#host-permissions)
uses private files and directories. The CLI suite includes the
[SQLite WAL persistence check](../DIRECTIVES/TEST_SUITES/REGRESSION.md#r01-sql-workload).

The site settings `keep_builds` and `keep_test_rounds` control automatic
cleanup. Each defaults to five. A repeated full run uses one test slot.
Pilots and incomplete collections have separate retention rules.
Copy reports that you want to keep before the next cleanup.

Before manual cleanup of a full lab tree, stop new jobs. Check every machine
with [the cleanup guard](../DIRECTIVES/ENVIRONMENT_SETUP/INVENTORY.md).
Use the trusted system Python path for that machine. For example, run
`sudo -n /usr/bin/python3 -ISB - < tools/check-cleanup.py` from a trusted
checkout on Linux. The check deletes nothing. A nonzero exit blocks cleanup.

Use `./tools/lurker-test-suites/lurker_test.py inventory` to update the case catalog.
Add `--csv` to update the example selection matrix. Add `--check` to
compare the selected file without writing it.

[Test inventory](../docs/qa/TEST_CASES.html) · [QA guide](../DIRECTIVES/TEST_SUITES/README.md) · [Report format](../DIRECTIVES/TEST_SUITES/REPORT.md)

## Tool layout

Each command has one launcher. Its implementation is in `src/` and its
unit tests are in `tests/`. [Common](common/) supplies shared code for Setup and Build.

- [Build](build/src/) includes backend builders and packaging scripts.
- [Environment](environment/src/) includes host prerequisite builders.
- [QA](lurker-test-suites/src/) includes the planner, Test Executor and native helpers.
  [Fixtures](lurker-test-suites/fixtures/) hold test inputs. [Templates](lurker-test-suites/templates/)
  define the reports and case catalog.

Independent checks are in [Build](build/standalone/) and
[Environment](environment/standalone/). Test Suites keep operator settings in [their own directory](lurker-test-suites/conf/).
