# Lurker development tools

Run **three independent tools** from the coordinator. Start with the command that matches your task.

| Command | Use it to | Main output |
| --- | --- | --- |
| [`lurker-env`](#1-lurker-env) | Check or prepare the build hosts | Readiness checklist and development checkouts |
| [`lurker-build`](#2-lurker-build) | Build a committed revision on each target | Native packages, manifest and build report |
| [`lurker-test`](#3-lurker-test) | Test existing packages on their target systems | Per-case results, logs and an all-host HTML report |

Each command runs on its own. If the hosts are ready, you can go straight to Build.
Run Setup initially and when prerequisites change. Build once and test the same release as often as needed.

## First use

Run the examples from the repository root on a Unix coordinator with Python 3.11 or later,
uv, Git and OpenSSH. Link the commands and create the private site file once.

```sh
sh tools/install.sh
. .venv/bin/activate
cp -n tools/conf/site.toml.example tools/conf/site.toml
```

The script installs dependencies and Ansible in `.venv`. The four commands
in `.venv/bin` link directly to the launchers in `tools/`. It removes old
`lurker-lab` installations from this environment and the coordinator workspace.
It uses sudo only to create a missing workspace.

Activate the environment in each shell unless direnv does this for you.
Source changes take effect on the next command. Repeat setup only if the
dependencies change or you replace the environment.

Edit `tools/conf/site.toml`. Git ignores this private copy of the [site template](conf/site.toml.example).

- Set all 11 SSH aliases for Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo, FreeBSD, NetBSD, OpenBSD, DragonFly BSD and the physical Mac.
- Verify each host key. Use a non-root SSH account that can log in without a prompt and run `sudo -n` as root.
- Choose an `output_root` outside the checkout on each machine. The coordinator login needs write access. On each target, `lurker-env apply` uses sudo to create the directory (default example `/srv/build/lurker/workspace`) with mode `0700`. Protected lab inputs and components live in the root-owned sibling `/srv/build/lurker/protected`, with root-owned ancestry. macOS uses its canonical `/opt/srv/build/lurker/protected` equivalent. Existing host installations are not moved by a source update.
- The target directory belongs to the SSH login. To require the same login on all targets, set `setup_owner = "developer"` at the top of the site file. Setup leaves the group unchanged. Parent directories may be symbolic links.

Keep the coordinator and target clocks within 60 seconds of each other.
The three commands read `tools/conf/site.toml` in their checkout from any directory.
To use another file, pass `--config /path/to/checkout/tools/conf/site.toml` after the subcommand.
See [coordinator requirements](../DIRECTIVES/ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements) and
[site settings](../DIRECTIVES/ENVIRONMENT_SETUP/INVENTORY.md).

## 1. lurker-env

Check readiness before changing a host. The first command checks all 11 hosts.
The second checks only Debian and prints JSON.

The terminal shows colour and inline progress. It prints errors, warnings
and useful notes. Successful check details stay in each host's detailed log.
Every run ends with a result for all selected hosts. See
[console output and logs](../DIRECTIVES/ENVIRONMENT_SETUP/OUTPUT.md).

```sh
lurker-env doctor
lurker-env doctor --host debian --json
```

Before the first Apply, [configure Ansible](ansible/README.md). Apply runs the package
playbook, applies host settings and prepares the development checkout. It preserves
existing development changes.

```sh
lurker-env apply --repo . --commit HEAD
```

Add `--host debian` to select Debian or `--upgrade` to upgrade all native
repository packages before normal installation.
For packages alone, [run Ansible directly](ansible/README.md#run-directly).

[Setup guide](../DIRECTIVES/ENVIRONMENT_SETUP/TOOL.md) · [Host requirements](../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md)

## 2. lurker-build

Build and package the current Git commit once per target. Uncommitted edits are excluded.
For development, you can also run `python tools/build/lurker_build.py` with the Python dependencies installed.
For [Build acceptance](../DIRECTIVES/BUILD_AND_PACKAGING/BUILD.md#acceptance), activate the
[coordinator environment](../DIRECTIVES/ENVIRONMENT_SETUP/TOOL.md#prepare-the-coordinator) and run outside the checkout
with absolute `--config` and `--repo` paths where required. Close stdin and leave execution and recovery to the scripts.

Use a persistent console session such as tmux. Allow 45 minutes per batch of concurrent targets plus time for collection
and cleanup. The operation saves detailed logs and a plain-text final summary.
From the repository root, run

```sh
lurker-build all --repo . --commit HEAD
```

Build prints the operation ID, report path and package directory. With the example settings,
the report is at `/srv/build/lurker/workspace/build/OPERATION_ID/report.html` and the packages are under
`/srv/build/lurker/workspace/packages/OPERATION_ID/`. Use the printed operation ID for QA.

To resume collection after an interruption, replace `OPERATION_ID` with the printed ID.
After correcting a build failure, use `retry` to reuse verified packages and rebuild only unfinished targets.

```sh
lurker-build collect --operation OPERATION_ID
lurker-build retry --operation OPERATION_ID --repo . --commit HEAD
```

For source checks alone, run `lurker-build validate --repo . --commit HEAD`.

[Build guide](../DIRECTIVES/BUILD_AND_PACKAGING/BUILD.md) · [Package directory layout](../DIRECTIVES/BUILD_AND_PACKAGING/packaging/package-interface.md)

## 3. lurker-test

Use the operation ID from Build. Start one command on the coordinator.
It runs the enabled CLI cases on all 11 hosts and waits for their reports.
The [module settings](conf/test-modules.toml) disable the desktop, physical
disk and experimental filesystem cases.

```bash
lurker-test all --build BUILD_ID
```

For a CLI round on all 11 hosts, use
`lurker-test all --build BUILD_ID --suite cli`. Check
[the host exclusions](../DIRECTIVES/TEST_SUITES/CASE_SELECTION.md#host-exclusions)
after package or kernel changes.

To [stop a round](../DIRECTIVES/TEST_SUITES/ROUND.md#stop-a-round), run
`lurker-test abort --round ROUND_ID` from a second shell. Wait for the
current cases to finish and the coordinator to publish the partial report.

The last `qualification_report` line gives the path to `report/index.html`.
Open the file in a browser. Copy the complete `report/` directory to keep
the host reports, screenshots, test logs, results and manifests together.
The coordinator also keeps the private run records outside this directory.

Use these commands for a selected run, to continue collection, or to check
a copy of a report. A pilot has its own report. It cannot complete an earlier run.

```bash
lurker-test pilot --build BUILD_ID --host debian --suite cli-file
lurker-test all --build BUILD_ID --selection tools/conf/test-selection.csv
lurker-test collect --round ROUND_ID
lurker-test verify-report /path/to/report
```

Use the [CSV selection instructions](../DIRECTIVES/TEST_SUITES/CASE_SELECTION.md#csv-selection)
to select cases by host or to repeat failed cases from a report.

A test command returns 0 for a pass, 1 for a failure and 2 for an incomplete
run. A command error returns 64. The verification command returns 0 if the
copy passes its integrity checks. Read the verdict separately.

The suite uses the published release on each host and restores the initial
installation. It does not run Setup or Build. Physical disk tests and experimental
filesystem tests are disabled. [Host permissions](../DIRECTIVES/TEST_SUITES/SCOPE.md#host-permissions)
control reboots and hardware stress. [Campaigns](../DIRECTIVES/TEST_SUITES/CAMPAIGNS.md) run separately.

The site settings `keep_builds` and `keep_test_rounds` control automatic
cleanup. Each defaults to five. A repeated full run uses one test slot.
A pilot, a campaign and an incomplete collection have separate retention rules.
Copy reports that you want to keep before the next cleanup.

Before manual cleanup of a full lab tree, stop new jobs. Check every machine
with [the cleanup guard](../DIRECTIVES/ENVIRONMENT_SETUP/INVENTORY.md).
Use the trusted system Python path for that machine. For example, run
`sudo -n /usr/bin/python3 -ISB - < tools/check-cleanup.py` from a trusted
checkout on Linux. The check deletes nothing. A nonzero exit blocks cleanup.

[Test inventory](../docs/qa/TEST_CASES.html) · [QA guide](../DIRECTIVES/TEST_SUITES/README.md) · [Report format](../DIRECTIVES/TEST_SUITES/REPORT.md)

## Other files in tools/

- [environment/](environment/lurker_env.py), [build/](build/lurker_build.py) and [qa/](qa/lurker_test.py) contain the checkout launchers. With the [Python dependencies](pyproject.toml) installed, run a launcher directly, for example `python tools/environment/lurker_env.py doctor`.
- [common/](common/) supplies shared SSH, configuration and file handling. [conf/](conf/) holds operator configuration.
- `lurker-test-worker` runs a [prepared QA plan](../DIRECTIVES/TEST_SUITES/ADAPTERS.md) locally on a target. Normal QA runs handle worker startup automatically.
- [standalone/dragonfly/](standalone/dragonfly/) contains optional DragonFly BSD development checks.
