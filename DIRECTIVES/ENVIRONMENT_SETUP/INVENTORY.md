# Host inventory and setup

Git ignores the private `tools/conf/site.toml` file.
The SSH alias selects the account, port, and host key from the operator's SSH configuration.
The host ID selects the test cases. An alias can change without a change to the host ID.

## Standalone package installation

The [Ansible playbook](../../tools/README.md#repository-packages-with-ansible)
uses a separate, Git-ignored `tools/conf/ansible.ini` inventory. Each host name
or its `lurker_platform` override selects one [platform file](../../tools/environment/src/lurker_lab/environment/profiles/).
Ansible installs required packages from the configured repositories, using Homebrew
on macOS. The lists `optional_packages` and `external_packages` are for reference.
External entries marked `fallback` apply when the installed tool is missing or unsuitable.

## Site file

Use one private copy of the [site template](../../tools/conf/site.toml.example)
for `lurker-env`, `lurker-build` and `lurker-test`. These commands use
`tools/conf/site.toml` by default. Checkout launchers resolve this path from
their own repository root. Installed commands resolve it from the working
directory. Use `--config PATH` to override the default for one command.
A missing or invalid site file stops the operation before SSH dispatch.
The template sets the mother host and each of the eleven SSH
hosts to `/srv/build/lurker`. Each machine owns its local directory. The
mother collects verified packages, reports and evidence over SSH.
Keep the root outside the product checkout. The coordinator login must
be able to create or use its own private directory (mode `0700`).
On each build host, `lurker-env apply` uses noninteractive sudo to create
the configured directory and missing parents before installing prerequisites.
It follows symbolic links in parent directories. The final directory must be
a real directory separate from the login home. Apply sets its owner and mode
`0700` without checking or changing the group. It refuses to take over another
user's directory or a nonempty root-owned directory. On a host with a read-only system volume,
set `output_root` to a writable location.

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
| `cache_root` | `cache/` | Downloads, SDKs, managed Rust and Python installations, Cargo, Go, uv and XDG caches. |
| `fixture_cache` | `fixtures/` | Verified reusable test inputs. |
| `work_root` | `work/` | Transfers, bootstrap jobs and staging for collection. |
| `result_root` | `results/` | Worker setup receipts, host facts and test bundles for collection. |
| `temp_root` | `tmp/` | Short private scratch directories. Uncertain cleanup retains the original evidence. |
| `source_root` | `source/` | Build hosts only. The mother reads the existing repository supplied with `--repo`. |

Setup Apply creates `source/development/` when absent and preserves an
existing clone. Prerequisites built from the selected checkout use
`source/setup-inputs/COMMIT/`. Each new Build freezes the requested commit
in its own `source/build-…/` checkout. After successful release collection
the worker removes that checkout following identity checks. Package QA uses
the supplied installers and creates no source tree.

The root covers lab files. System packages and their databases, protected
locks and privileged receipts under `/var/db/lurker-lab`, native installation
prefixes, device changes, system logs, and OS or product socket locations
remain machine state. Some native mounts and privileged fixtures require
specific `/tmp` or `/var/tmp` paths. Before the configured scratch directory
exists, read-only inspection uses a temporary system directory. Deleting
the output root cannot undo installation or recover a retained lock.

### Configuration fields

| Field | Rule |
| --- | --- |
| `setup_owner` | Optional login name for the build hosts. It must match the SSH account. The default uses each SSH login. |
| `output_root`, `parallel_hosts` | Resolve the local output path from the site file. Accept 1 to 11 concurrent hosts. |
| `keep_builds` | Positive integer. Default 5. Apply to completed release sets on the coordinator and workers. |
| `keep_test_rounds` | Positive integer. Default 5. Apply separately to completed full rounds on the coordinator and workers. |
| `hosts.ID.output_root` | Use an absolute remote path or a path beginning with `~/` for the SSH account. |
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
CRYPTO uses the first disk. RAID1C requires two distinct disks and uses the site order for the two mirror members.
Use the serial from each disk's SCSI unit serial page and the exact capacity in bytes. Use 512-byte sectors for RAID1C and for NTFS and exFAT.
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

Each [target profile](../../tools/environment/src/lurker_lab/environment/profiles/)
selects the stable OS release or rolling distribution, architecture, packages
and tool paths. Include compilers, SDKs, packaging tools, test dependencies,
FUSE, formatters, display tools, drivers and their capability checks.
Use native comparisons for package minimums. Take direct download sources
and checksums from the [dependency manifest](../SPECS/DEVELOPMENT.md#dependency-versions).
Record the Setup revision, profile digest and resolved installation inputs.

1. Start with SSH, a POSIX shell, the native package manager, and passwordless sudo.
2. Test the SSH connection in batch mode with host key verification.
3. Verify that the remote login UID is nonzero.
4. Verify that `sudo -n id -u` returns zero.
5. Acquire the host lock before setup changes.
6. Install missing bootstrap tools with fixed package-manager arguments.
7. Resolve each configured tool path before a search of the profile's default paths.
8. Use the project's managed Python and Rust where available. Use the official BSD package exceptions.
9. Install missing dependencies from the selected profile. Verify their versions and capabilities.
10. Record each change and its owner. Repeat setup to verify that it makes no further changes.

Keep build tools in the login account. Use verified administrator-owned programs for elevated operations.
A missing dependency, unapproved Mac extension or pending Mac reboot blocks only the affected capabilities.
Report the failed probe. Continue independent cases.
