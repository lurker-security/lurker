# Host inventory and setup

Keep operator settings in [tools/conf/](../../tools/conf/). Copy the tracked
[site](../../tools/conf/site.toml.example), [inventory](../../tools/conf/inventory.example.yml)
and [Ansible configuration](../../tools/conf/ansible.cfg.example) examples to
`site.toml`, `inventory.yml` and `ansible.cfg`. Git ignores these copies and
private keys in `keys/`.

Each Ansible platform group matches one site host ID. Use the same machine and
login in both files. The SSH alias can change without changing the host ID.

## Site file

Use one private copy of the [site template](../../tools/conf/site.toml.example)
for `lurker-env`, `lurker-build` and `lurker-test`. All host operations use
`tools/conf/site.toml` by default. Checkout launchers resolve this path from
their own repository root. Installed commands resolve it from the working
directory. Use `--config PATH` to override the default for one command.
A missing or invalid site file stops the operation before SSH dispatch.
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
| `test_root` | `test/` | `rounds/`, `pilots/`, `campaigns/`, and the mother's `full-report/`. Each run keeps its frozen inputs and evidence. |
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

Before manual cleanup, stop new jobs on all machines. Run the read-only
`tools/check-cleanup.py` on the coordinator and each target as root. Use
an administrator-controlled Python interpreter in isolated mode. The check
reads the local mount table, locks, package claims, transaction records
and recovery records. It also checks the login account's FUSE test mounts.
A nonzero exit blocks cleanup. Keep jobs stopped until cleanup is complete.
The check covers the standard paths only. Check custom output roots separately.

Packages and their databases, device changes, system logs and product
files keep their native locations. Before the workspace exists, first
inspection can use a private system temporary directory.

### Configuration fields

| Field | Rule |
| --- | --- |
| `setup_owner` | Optional login name for the build hosts. It must match the SSH account. The default uses each SSH login. |
| `setup_openbsd_memory_maps` | Optional Boolean. Default false. Permit Apply to set `kern.allowkmem=1` at boot on the [OpenBSD QA guest](HOSTS.md). This does not permit a reboot. |
| `output_root`, `parallel_hosts` | Resolve the local output path from the site file. Accept 1 to 11 concurrent hosts. |
| `keep_builds` | Positive integer. Default 5. Apply to completed release sets on the coordinator and workers. |
| `keep_test_rounds` | Positive integer. Default 5. Apply separately to completed full rounds on the coordinator and workers. |
| `hosts.ID.output_root` | Use an absolute remote path or a path beginning with `~/` for the SSH account. |
| `hosts.ID.test_in_home` | Optional boolean. The default is false. Use `~/.lurker-test/` only for Linux FUSE mount points when host policy requires the login home. Keep the other paths under the output root. |
| `build_jobs` | Require a positive integer. Use this limit for each native build. Package QA ignores this field and permits its omission. |
| `hosts.ID.ssh` | Require one SSH alias for each ID in the example. Reject options, whitespace, and duplicate aliases. |
| `tools` | Accept absolute paths for `git`, `python`, `uv`, `rustup`, `cargo`, `rustc`, `go`, `java`, `maven`, `cmake`, `gpg` and `openssl`. Verify each configured path. |
| `paths` | Use the names above or override individual names. Reject traversal, nested names and case-insensitive collisions. |
| `baseline_snapshot` | Optional path to `reports/REVISION/snapshot.json` in a previous verified round. Resolve from the site file. Keep that round available when planning. The new round saves the comparison inputs for offline replay. |
| `hosts.ID.devices` | Optional array of assigned disposable devices. Omit to use only new image-backed devices. Use the identity fields below. |
| `allow_hardware_stress_tests` | Optional Boolean for each host. Default to false. See [Test Suites scope](../TEST_SUITES/SCOPE.md). This setting grants no Setup or Build permission. |
| `allow_physical_device_tests` | Optional Boolean. Default to false. Require true and an explicit `physical-sample` assignment for physical media. |
| `allow_reboot` | Optional Boolean. Default to false. Permit true only for an assigned disposable Linux or BSD guest. |

For [Build](../BUILD_AND_PACKAGING/BUILD.md#outcome), keep all eleven host
entries. Use `parallel_hosts` for concurrent hosts and `build_jobs` for
compiler jobs on each host. The 45-minute release limit starts when the
coordinator dispatches that target. Keep `output_root` and the original
package directory available for collection and retries. Build uses private
checkouts under `source_root`. Do not assign test devices for Build.

Use host values in preference to defaults. Merge tool paths by tool name.
To select a GnuPG installation for a host, set `hosts.ID.tools.gpg` to its executable.
To select an OpenSSL installation for a host, set `hosts.ID.tools.openssl` to its absolute executable path. Setup verifies the matching libcrypto.
Supply `gpg-agent`, `gpgconf`, and `gpg-connect-agent` in the same installation directory.
Setup verifies the configured GnuPG with isolated encryption and decryption probes.
Reject unknown keys, missing hosts, invalid types, and unresolved paths before dispatch.
Never accept commands, credentials, test expectations, or case exclusions from the site file.

## Assigned resources

Put `baseline_snapshot` at the top level and `fixture_cache` under `[paths]`.
Put `allow_reboot` in the host table. Use the assignment below only for an expendable test device.

```toml
[[hosts.macos.devices]]
kind = "physical-sample"
serial = "QA-USB-EXAMPLE"
bytes = 128000000000
transport = "usb"
partition_uuid = "60e634a2-9acd-4c08-99fa-dd84c0e50836"
```

Use `kind = "guest-disk"` for an assigned disposable guest disk.
Require `serial`, positive `bytes` and `transport` for each assigned disk.
Require `partition_uuid` for an assigned physical partition.
Require an exact single match in the native device tree. Bind the resolved geometry to the case receipt.
For a whole-disk test, use only an explicitly assigned guest disk or a new verified virtual disk.
If the OS rejects a virtual provider, record the device case as blocked until an eligible device is assigned.
A device assignment never authorizes use of a boot disk, system partition or unknown mount.

For the OpenBSD whole-disk selection, put one or two disposable SCSI disks in the site file. Use `transport = "scsi"` and omit `partition_uuid`.
CRYPTO uses the first disk.
Use the serial from each disk's SCSI unit serial page and the exact capacity in bytes. Use 512-byte sectors for NTFS and exFAT.
Confirm that the guest can read the serial before you start the suite. The suite stops if the guest cannot verify the disk.

For OpenBSD VeraCrypt, supply a separate disposable SCSI disk with 512-byte sectors. Set `partition_uuid` to the UUID of a GPT Microsoft basic data partition.
Use a native MSDOS disklabel partition with the same start and length. Put the disklabel outside that data partition.
Use separate disk serials for the whole-disk and partition assignments when you run the whole-disk and partition cases together.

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

Each [platform YAML file](../../tools/conf/group_vars/) lists the packages for
that host by installer. `argo` lists packages also supplied by Argo and
`additional` lists the rest. The [playbook](../../tools/ansible/README.md)
uses both lists. Optional ZFS packages require `-e with_optional=true`.

[Target profiles](../../tools/environment/src/profiles/) specify OS releases,
minimum versions and tool paths. Doctor and the Setup worker use the same native
package lists as Ansible. Check installed versions and probe capabilities as
the account that uses them. Explicit tool paths take precedence.
