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
uv, Git and OpenSSH. Install the tools from the checkout and create the private site file once.

```sh
uv tool install ./tools
cp -n tools/conf/site.toml.example tools/conf/site.toml
```

Edit `tools/conf/site.toml`. Git ignores this private copy of the [site template](conf/site.toml.example).

- Set all 11 SSH aliases for Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo, FreeBSD, NetBSD, OpenBSD, DragonFly BSD and the physical Mac.
- Verify each host key. Use a non-root SSH account that can log in without a prompt and run `sudo -n` as root.
- Choose an `output_root` outside the checkout on each machine. The coordinator login needs write access. On each target, `lurker-env apply` uses sudo to create the directory (default example `/srv/build/lurker`) with mode `0700`.
- The target directory belongs to the SSH login. To require the same login on all targets, set `setup_owner = "developer"` at the top of the site file. Setup leaves the group unchanged. Parent directories may be symbolic links.

Keep the coordinator and target clocks within 60 seconds of each other.
The three commands read `tools/conf/site.toml` by default. To run an installed command from another directory,
pass `--config /path/to/checkout/tools/conf/site.toml` after the subcommand.
See [coordinator requirements](../DIRECTIVES/ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements) and
[site settings](../DIRECTIVES/ENVIRONMENT_SETUP/INVENTORY.md).

## 1. lurker-env

Check readiness before changing a host. The first command checks all 11 hosts.
The second checks only Debian and prints JSON.

```sh
lurker-env doctor
lurker-env doctor --host debian --json
```

To prepare all hosts, run the following command. It installs missing prerequisites, applies host settings
and creates a development checkout where needed. It leaves existing development changes in place.

```sh
lurker-env apply --repo . --commit HEAD
```

Add `--host debian` to apply changes only to Debian. Run `doctor` again to check readiness.

[Setup guide](../DIRECTIVES/ENVIRONMENT_SETUP/TOOL.md) · [Host requirements](../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md)

### Repository packages with Ansible

The standalone [playbook](environment/ansible/packages.yml) uses the same
[11 platform profiles](environment/src/lurker_lab/environment/profiles/) as Setup.
It needs only an SSH inventory. To list packages offline, run from the checkout root.

```sh
uv run --no-project --with ansible ansible-playbook -i tools/conf/ansible.example.ini tools/environment/ansible/packages.yml --tags list
```

For installation, copy [the example](conf/ansible.example.ini) to `tools/conf/ansible.ini`
and set the SSH aliases and Python paths. Use verified host keys and working package
repositories. Linux and BSD use sudo. Gentoo also creates the [desktop USE file](../DIRECTIVES/ENVIRONMENT_SETUP/LINUX.md#distribution-packages-and-host-tools)
if absent. macOS uses Homebrew as the login user.

```sh
uv run --no-project --with ansible ansible-playbook -i tools/conf/ansible.ini tools/environment/ansible/packages.yml --limit archlinux --check
```

Remove `--check` to install and omit `--limit archlinux` to target the whole inventory.
The playbook installs required repository packages. It lists optional packages and
external tools separately. Use `lurker-env apply` for SDKs and other host preparation.

## 2. lurker-build

Build and package the current Git commit once per target. Uncommitted edits are excluded.

```sh
lurker-build all --repo . --commit HEAD
```

Build prints the operation ID, report path and package directory. With the example settings,
the report is at `/srv/build/lurker/build/OPERATION_ID/report.html` and the packages are under
`/srv/build/lurker/packages/OPERATION_ID/`. Use the printed operation ID for QA.

To resume collection after an interruption, replace `OPERATION_ID` with the printed ID.
After correcting a build failure, use `retry` to reuse verified packages and rebuild only unfinished targets.

```sh
lurker-build collect --operation OPERATION_ID
lurker-build retry --operation OPERATION_ID --repo . --commit HEAD
```

For source checks alone, run `lurker-build validate --repo . --commit HEAD`.

[Build guide](../DIRECTIVES/BUILD_AND_PACKAGING/BUILD.md) · [Package directory layout](../DIRECTIVES/BUILD_AND_PACKAGING/packaging/package-interface.md)

## 3. lurker-test

Replace `BUILD_ID` with the operation ID printed by Build. QA reads the manifest and verifies each
host’s existing package in place. It never checks out, rebuilds or transfers Lurker.

```sh
# File encryption on Debian
lurker-test pilot --build BUILD_ID --host debian --suite file

# All applicable package tests across the 11 hosts
lurker-test all --build BUILD_ID
```

The site settings `keep_builds = 5` and `keep_test_rounds = 5` control automatic cleanup
on the coordinator and all workers. Each command expires older completed operations after
collection. Repeating QA consumes another round slot. It does not consume a build slot.
Reports can be replayed after the package expires. Unfinished work keeps its inputs.
The limits exclude Setup, source validation, explicit Build exports, pilots, campaigns and shared caches.

Reboots, hardware stress and physical-device tests each require explicit permission in the
[host settings](../DIRECTIVES/TEST_SUITES/SCOPE.md#host-permissions). All three permissions default to false.
[Fault campaigns](../DIRECTIVES/TEST_SUITES/CAMPAIGNS.md) run separately.

Open `/srv/build/lurker/test/full-report/index.html` on the coordinator for results and logs.
If collection stops, use the original round ID to collect the results without starting a new round.

```sh
lurker-test collect --round ROUND_ID
```

[Test inventory](../docs/qa/TEST_CASES.html) · [QA guide](../DIRECTIVES/TEST_SUITES/ROUND.md) · [Report format](../DIRECTIVES/TEST_SUITES/REPORT.md)

## Other files in tools/

- [environment/](environment/lurker_env.py), [build/](build/lurker_build.py) and [qa/](qa/lurker_test.py) contain the checkout launchers. With the [Python dependencies](pyproject.toml) installed, run a launcher directly, for example `python tools/environment/lurker_env.py doctor`.
- [common/](common/) supplies shared SSH, configuration and file handling. [conf/](conf/) holds operator configuration.
- `lurker-test-worker` runs a [prepared QA plan](../DIRECTIVES/TEST_SUITES/ADAPTERS.md) locally on a target. Normal QA runs handle worker startup automatically.
- [standalone/dragonfly/](standalone/dragonfly/) contains optional DragonFly BSD development checks.
