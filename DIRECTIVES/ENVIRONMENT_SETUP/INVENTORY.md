# Host inventory and setup

Keep Env settings in [tools/lurker-env/conf/](../../tools/lurker-env/conf/).
Add hosts in the [command center](COMMAND_CENTER.md) or copy the
[site example](../../tools/lurker-env/conf/examples/site.toml) to `tools/lurker-env/conf/site.toml`.
For standalone Ansible, work in [tools/lurker-env/ansible/](../../tools/lurker-env/ansible/).
Copy the [inventory example](../../tools/lurker-env/ansible/inventory/hosts.example.yml)
to `inventory/hosts.yml`. Create `ansible.cfg` using the [setup instructions](../../tools/lurker-env/ansible/README.md).
Git ignores both private files and the `keys/` directory.

The standalone Ansible inventory groups hosts by platform. Env generates a
private inventory with one target from the selected site's connection settings.
Env accepts a subset of the platforms and multiple machines per platform.
Use a stable lowercase name beginning with a letter or digit. Hyphens and
underscores are allowed. The SSH alias can change without changing the ID.

## Site file

Each tool reads its own private site file from the Lurker worktree.
Start from the corresponding example for [Env](../../tools/lurker-env/conf/examples/site.toml),
[Build](../../tools/lurker-build/conf/examples/site.toml) or
[Test Suites](../../tools/lurker-test-suites/conf/examples/site.toml).
The default paths are `tools/lurker-env/conf/site.toml`,
`tools/lurker-build/conf/site.toml` and `tools/lurker-test-suites/conf/site.toml`.
Keep SSH aliases and package roots aligned. Use `--config PATH` to override
the default for one command. The interactive clients offer setup if the
file is missing. Dispatch requires a valid site with hosts.
The template sets the mother host and each of the eleven SSH
hosts to `/srv/build/lurker/workspace`. Each machine owns its local directory. The
mother collects verified packages, reports and evidence over SSH.
Keep the root outside the product checkout. The coordinator login must
be able to create or use its own private directory (mode `0700`).
On each build host, Apply passes the output root to Ansible. The playbook
uses noninteractive sudo to create the directory and missing parents.
It follows symbolic links in parent directories. The final directory must be
a real directory separate from the login home. Ansible sets its owner and mode
`0700` without checking or changing the group. It refuses to take over another
user's directory or a nonempty root-owned directory. On a host with a read-only system volume,
set `output_root` to a writable location.

On build hosts, `/srv/build/lurker/protected/` holds administrator-owned
component installations, verified package inputs and private application
copies. Its ancestors are root-owned and have no group or other write access.
The sibling `workspace/` is the login-owned output root. Keeping these as
siblings preserves the administrator path checks without putting protected
executables beneath a login-writable directory. Apply creates missing parents
as root before assigning the workspace leaf to the login account. Existing
unsafe protected ancestry is rejected rather than changing its ownership.
The shared host lock accepts the native group. On macOS, reject extended
ACLs on the shared lab path and lock. Check the same paths before Setup,
Build and QA use the lock.

macOS uses the canonical `/opt/srv/build/lurker/protected/` path for protected
files, matching the build host's `/srv` alias to `/opt/srv`. Native app
preparation, installation, recovery and receipt validation use that same path.
The protected location is fixed independently of a custom `output_root`.
The public helper paths remain in their existing system installation locations.
Changing these paths does not migrate existing installations or transaction
records. Previously prepared transactions retain their original locations.

The template lists all eleven SSH aliases. Change the aliases to match
your SSH configuration. Set one `output_root` per host or put the common
value in `[defaults]`. A host setting takes precedence. Keep the same
`[paths]` table for everyone.

### Directory layout

The table uses the supplied names. Each entry in `[paths]` is a distinct
directory name directly under the machine's root. Use short paths for
native sockets. Create each private directory only when its first consumer needs it.
The coordinator uses `environment/`, `build/`, `packages/` and `test/`. It can also use
`tmp/` for inspection and `fixtures/` for prepared reader inputs. Only workers use
`source/`, `cache/`, `work/` and `results/`. Workers receive fixtures inside the round inputs.

| Setting | Relative path | Contents |
| --- | --- | --- |
| `setup_root` | `environment/OPERATION_ID/` | Setup plan, inputs, worker log, receipts and recovery records. Reboots use `environment/reboot/`. |
| `build_root` | `build/build-…/` | Build plan, source bundle, tools, worker files, staging, checks, logs and report. |
| `package_root` | `packages/build-…/` | Finished installers under the host IDs and a manifest. Each worker publishes its own package. The mother collects the verified set. QA reads both in place. |
| `test_root` | `test/` | `rounds/`, `pilots/` and the coordinator’s `full-report/`. Each run keeps its frozen inputs and evidence. |
| `cache_root` | `cache/` | Downloads, DMG libraries and Cargo, Go, Maven, Homebrew, uv and XDG caches. |
| `fixture_cache` | `fixtures/` | Verified reusable test inputs. |
| `work_root` | `work/` | Transfers and staging for collection. |
| `result_root` | `results/` | Worker setup receipts, host facts and test bundles for collection. |
| `temp_root` | `tmp/` | Short private scratch directories. Uncertain cleanup retains the original evidence. |
| `source_root` | `source/` | Build hosts only. The mother reads the existing repository supplied with `--repo`. |

The lab uses `tools/bin/` for private commands, `tools/python/` for managed
Python and `tools/go/` for the private Go SDK. Lab processes set their own
cache variables. Keep shared Rust toolchains and credentials in place.

Setup Apply creates `source/development/` when absent and preserves an
existing clone. Prerequisites built from the selected checkout use
`source/setup-inputs/COMMIT/`. Each new Build freezes the requested commit
in its own `source/build-…/` checkout. After successful release collection
the worker removes that checkout following identity checks. Package QA uses
the supplied installers and creates no source tree.

The login account owns `workspace/`. Root controls its sibling `protected/`.
The first Env lock creates and checks the protected path before Ansible
starts. Host locks, package transactions, privileged fixtures and recovery
records use `/srv/build/lurker/protected/lab/`. On macOS the base is
`/opt/srv/build/lurker/`. The lock directory `active/` is private to root.
Keep the complete tree while a lock, mount or recovery is active.
Automatic retention can remove individual jobs. It cannot remove the lab,
the workspace root or the protected tree.

Before manual cleanup, stop new jobs and wait for running jobs to finish.
On the coordinator and each target, check the lab tree, custom output roots
and the login account's FUSE test paths for active mounts. Investigate any
remaining locks and package claims. Confirm that all test resources have
been released and that no package restoration or recovery is pending.
Keep jobs stopped until cleanup is complete.

Packages and their databases, device changes, system logs and product
files keep their native locations. Before the workspace exists, first
inspection can use a private system temporary directory.

### Configuration fields

| Field | Rule |
| --- | --- |
| `setup_owner` | Optional login name for the build hosts. It must match the SSH account. The default uses each SSH login. |
| `setup_openbsd_memory_maps` | Optional Boolean. Default false. Permit Apply to set `kern.allowkmem=1` at boot on the [OpenBSD QA guest](HOSTS.md). This does not permit a reboot. |
| `output_root`, `parallel_hosts` | Resolve the local output path from the site file. Env accepts 1 to 64 concurrent hosts. Build and QA accept 1 to 11. |
| `keep_builds` | Positive integer. Default 5. Apply to completed release sets on the coordinator and workers. |
| `keep_test_rounds` | Positive integer. Default 5. Apply separately to completed full rounds on the coordinator and workers. |
| `hosts.ID.output_root` | Use an absolute remote path or a path beginning with `~/` for the SSH account. |
| `hosts.ID.test_in_home` | Optional boolean. The default is false. Use `~/.lurker-test/` only for Linux FUSE mount points when host policy requires the login home. Keep the other paths under the output root. |
| `build_jobs` | Require a positive integer. Use this limit for each native build. Package QA ignores this field and permits its omission. |
| `hosts.ID.ssh` | Use an SSH alias, DNS name or IP address. Reject options, whitespace and duplicate endpoints. |
| `hosts.ID.platform` | Env selects one of the eleven profile IDs. Omit when the ID is a profile name. |
| `hosts.ID.user`, `hosts.ID.port` | Optional login and port (1–65535). Otherwise use OpenSSH defaults. |
| `tools` | Accept absolute paths for `git`, `python`, `uv`, `rustup`, `cargo`, `rustc`, `go`, `java`, `maven`, `cmake`, `gpg` and `openssl`. Verify each configured path. |
| `paths` | Use the names above or override individual names. Reject traversal, nested names and case-insensitive collisions. |
| `baseline_snapshot` | Optional path to `reports/REVISION/snapshot.json` in a previous verified round. Resolve from the site file. Keep that round available when planning. The new round saves the comparison inputs for offline replay. |
| `allow_reboot` | Optional Boolean. Default to false. Environment Setup can restart an assigned disposable Linux or BSD guest. |

For [Build](../BUILD_AND_PACKAGING/BUILD.md#outcome), configure any subset of
the eleven supported hosts. Full release qualification uses all eleven. Use `parallel_hosts` for concurrent hosts and `build_jobs` for
compiler jobs on each host. The 45-minute release limit starts when the
coordinator dispatches that target. Keep `output_root` and the original
package directory available for collection and retries. Build uses private
checkouts under `source_root`. Do not assign test devices for Build.

Use host values in preference to defaults. Merge tool paths by tool name.
To select a GnuPG installation for a host, set `hosts.ID.tools.gpg` to its executable.
To select an OpenSSL installation for a host, set `hosts.ID.tools.openssl` to its absolute executable path. Setup verifies the matching libcrypto.
Supply `gpg-agent`, `gpgconf`, and `gpg-connect-agent` in the same installation directory.
Setup verifies the configured GnuPG with isolated encryption and decryption probes.
Reject unknown keys, missing selected hosts, invalid types, and unresolved paths before dispatch.
Never accept commands, credentials, test expectations, or case exclusions from the site file.

## Assigned resources

Put `baseline_snapshot` at the top level and `fixture_cache` under `[paths]`.
Set `allow_reboot` in the host table for Environment Setup only.
The site reader accepts `devices`, `allow_physical_device_tests` and
`allow_hardware_stress_tests` in older site files. Omit these fields
from new sites. Build and [QA](../TEST_SUITES/SCOPE.md#host-permissions)
give workers no disk assignments or restart and stress permissions.

## Target profiles

| Host ID | Native identity | Setup tool | Candidate format |
| --- | --- | --- | --- |
| archlinux | Linux, arch, x86_64 | pacman | .pkg.tar.zst |
| debian | Linux, debian, x86_64 | apt | .deb |
| ubuntu | Linux, ubuntu, x86_64 | apt | .deb |
| fedora | Linux, fedora, x86_64 | dnf | .rpm |
| opensuse | Linux, opensuse-leap, x86_64 | zypper | .rpm |
| gentoo | Linux, gentoo, x86_64 | emerge | Portage repository and distfile |
| freebsd | FreeBSD, amd64 | pkg | .pkg |
| netbsd | NetBSD, amd64 | pkgin or pkg_add | .tgz |
| openbsd | OpenBSD, amd64 | pkg_add | .tgz |
| dragonflybsd | DragonFly, x86_64 | pkg | .pkg |
| macos | Darwin, arm64 | Homebrew as the login user | .app in .dmg |

Use the native kernel name and machine type. On Linux, also read `ID` from `os-release`.
Accept a machine name alias only if the target profile lists it.
Verify the native machine identity after login. Two aliases for one machine invalidate the inventory.

## Setup recipes

Each [platform YAML file](../../tools/lurker-env/ansible/playbooks/group_vars/) lists the packages for
that host by installer. `argo` lists packages also supplied by Argo and
`additional` lists the rest. The [playbook](../../tools/lurker-env/ansible/README.md)
uses both lists. Optional ZFS packages require `-e with_optional=true`.

[Target profiles](../../tools/lurker-env/src/lurker_env/environment/profiles/) specify OS releases,
minimum versions and tool paths. Build freezes its local profiles in the plan as described in [Build inputs](../BUILD_AND_PACKAGING/BUILD.md#select-release-inputs). Doctor and the Setup worker use the same native
package lists as Ansible. Check installed versions and probe capabilities as
the account that uses them. Explicit tool paths take precedence.
