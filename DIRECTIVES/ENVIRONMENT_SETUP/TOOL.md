# Use the host setup tool

Use `lurker-env` from the independent Python project at `tools/`.
The tool does not import the Lurker Cargo workspace. The tool revision and the
product revision can be different.

## Prepare the coordinator

1. Have the site administrator prepare the operator account, tools, SSH access, and storage in the [coordinator requirements](COMMON.md#coordinator-requirements).
2. Commit all changes in the tool project before you build or dispatch the tool.
3. Build the wheel on a selected native build host.
4. Install the verified wheel on the coordinator with uv.

```sh
uv build --wheel --out-dir /absolute/wheels /absolute/lurker/tools
uv tool install /absolute/wheels/lurker_lab-0.1.0-py3-none-any.whl
```

The wheel contains the tool commit, tree ID, and source file digests.
Keep the wheel and its SHA-256 digest with the operation inputs.
The installed command can run outside the product checkout.

## Prepare the site file

Copy `tools/conf/site.toml.example` to `tools/conf/site.toml`. Git ignores the private copy.
Run the installed commands from the repository root to use the default.
From elsewhere, pass `--config /path/to/checkout/tools/conf/site.toml`.
Follow the [inventory contract](INVENTORY.md).
Include all eleven host IDs, even when you select one host for an operation.
Set the SSH aliases, remote roots, tool paths, and build concurrency for your site.

For each host, provide the assigned OS and architecture, a POSIX shell, verified SSH access,
and a login account with passwordless sudo. Use the ordinary SSH configuration
to supply keys and connection settings. Verify the server key before setup.
If you need a separate SSH configuration, set `LURKER_LAB_SSH_CONFIG` to its
absolute path.

Keep the four remote roots separate. Keep credentials and device assignments
outside Git. Never assign a shared system disk as scratch storage.

### Stable host prerequisites

Use the [stable target policy](../SPECS/DEVELOPMENT.md) before dispatch.
Supply an updated host and check which repositories supply its storage
packages. A package manager can select a third-party candidate even when
the package name also appears in an official repository. An explicit
tool path, a successful probe or a package version lock alone cannot
establish origin.

The [profiles](../../tools/environment/src/lurker_lab/environment/profiles/)
give reference releases. Setup checks prerequisites on the selected host.
It does not generally enforce a release channel or audit every package's
origin. The NetBSD FUSE recipe requires NetBSD 11. The [guest reboot command](#start-an-assigned-guest-on-its-installed-kernel)
also checks the release pattern in each profile. Refresh those patterns
when changing targets. Keep the identity and reboot checks in place.
On Linux, check the
[stable kernel capabilities](LINUX.md#kernel-and-filesystem-preparation)
using the running distribution kernel.

## Run setup

```sh
lurker-env doctor
lurker-env doctor --host debian --json
lurker-env apply --repo /absolute/lurker --commit HEAD
```

Use `--host debian`, or another host ID, to select one host. Without this
option the tool selects all eleven hosts. Doctor contacts only the selected
hosts. Apply checks the full inventory for duplicate machines before changes.

### Check the host

Doctor uses SSH and the login account's noninteractive sudo access. It can
run before the first Apply. It uses temporary files for the checks. It does
not start a setup operation, install software, change settings or clone source.

- `[x]` means that the check passed. The row shows the version or tool path when available.
- `[ ]` means that a requirement is missing, incompatible or blocked. Read the action on that row.
- `[?]` means that the tool could not check the requirement. For example, the native checks need Python 3.11 or later.

Doctor reports each host separately in site order. Use `--json` for the
checklist, package inventory, proposed package changes and capability details.
The `inspect` command prints this report as JSON. A failed host does not stop
the checks on the other selected hosts.

### Apply missing requirements

Apply checks the live host again. It needs no saved Doctor report. It selects
a working Python and Git before it starts the native worker. It requests only
missing bootstrap tools. Correct invalid explicit paths in the site file.

The worker checks the native package inventory. It accepts a working alternative
for supported standalone tools, including Go, a complete JDK, Maven and uv.
Library, header and driver checks remain separate. A package row with
`installed` requires presence. A numeric minimum applies only where specified.
The tool checks executable versions and functions separately. For example,
gocryptfs needs Go 1.26 or later. Cryptomator needs a JDK 25 or later with
`javac` and `jlink`. NetBSD builds need Bash 5 or later.

Apply requests missing packages and packages below a specified minimum.
It leaves routine system updates to the administrator. The dependency
lock records the selected versions for this operation. Never use it to
force an unsupported version for a wrapped tool or filesystem. At the
[next release review](../SPECS/DEVELOPMENT.md#release-updates), update the
host through its normal repositories, refresh affected recipes and run
a fresh Apply for changed prerequisites. Retain the old receipt for its
original operation. Do not downgrade the host to satisfy it.
The native manager can resolve dependencies. On Arch, setup uses the current
catalog and stops if the plan would change installed packages. Update the
host separately if necessary. After a transaction the worker checks the
installed versions and restarts in the selected interpreter.

Apply creates an editable development clone if necessary. It leaves an existing
developer revision and local changes in place. It checks the managed activation
file and respects a direnv denial. It checks SDKs, host settings, drivers and
runtime capabilities and prints the resulting checklist. Run Doctor again
at any time to check the current state.

Use `lurker-env verify` to compare the
host with a previous Apply receipt. This additional comparison checks the
recorded package versions and toolchains. It does not install prerequisites.

`apply` and `verify` print `setup_operation=OPERATION_ID` before dispatch.
The coordinator writes results to `output_root/environment/OPERATION_ID/` with the
[default layout](INVENTORY.md#directory-layout).
`recover` and `reboot` report their own results.

Build and QA do their own checks and can use separate output directories.
Neither requires an Apply receipt. Follow the [unattended execution rules](COMMON.md#deterministic-execution).
If the host needs an approval, the script reports the block and exits.
Supply the approval outside the operation before requesting a resume.

| Exit code | Meaning |
| --- | --- |
| 0 | All selected hosts are ready. |
| 1 | At least one setup operation failed. |
| 2 | At least one host or required capability is blocked, and no operation failed. |
| 64 | The input is invalid. |

Read each blocked capability's `action` field. Report missing [file
capabilities](FILE_TOOLS.md) separately. Missing post-quantum recipient
support alone must not block vault setup or change its exit code. A ready
setup receipt does not give installed-product or filesystem qualification credit.

## Continue an interrupted operation

Use the original inventory, action, selected hosts, and operation ID.

```sh
lurker-env apply --repo /absolute/lurker --commit HEAD --resume OPERATION_ID
```

On macOS, use the kernel boot session UUID for new setup records and locks. The UUID stays fixed during a clock adjustment. A retained lock with an older boot timestamp needs separate reconciliation before a new operation can use the host.

Resume observes the saved initial installer or detached worker.
It does not start a second installer when the saved owner is uncertain.
For a terminal failure that retains its lock, use explicit recovery.

```sh
lurker-env recover --host debian --operation OPERATION_ID
```

Recovery checks the saved owner, terminal records, live processes, and managed
resources before it releases the lock. Recovery can inspect a failed initial
installer when remote Git and Python are absent. Keep an uncertain lock and its
original evidence. Do not remove the lock by hand.
An installer can return zero without installing the required tools. For this
recorded failure, recovery repeats the original tool checks. It requires a
missing tool and no live installer before it releases the lock.

## Start an assigned guest on its installed kernel

Set `allow_reboot = true` only for a disposable guest in the private inventory.
Supply the exact installed stable kernel release as `EXPECTED_RELEASE`.
The command checks the expected boot, keeps the machine lock across the
restart and requires a separate host selection. It does not install a kernel.

```sh
lurker-env reboot --host archlinux --expected-release EXPECTED_RELEASE
lurker-env reboot --host archlinux --resume OPERATION_ID
```

The coordinator records `reboot_operation=OPERATION_ID`. It verifies the machine,
login account, new boot identity, and expected kernel before it releases the lock.
Use the same inventory to resume observation. A saved claim prevents a second
reboot request. An unexpected kernel or uncertain owner retains the lock.
Run `apply` again after the verified reboot to record the new kernel cohort.
The tool refuses a reboot on macOS.

## Host administration boundary

The administrator supplies eleven running hosts with verified SSH and passwordless sudo.
Setup can install prerequisites and configure the OS within its assigned scope.
Use the physical Mac for macOS product testing. A clean setup guest cannot replace it.

Leave infrastructure to the administrator. None of the three tools may require
hypervisor or cloud credentials, create or resize VMs or enlarge a root disk,
partition or filesystem. This includes commands inside a host. Report the path
and required and available space. Stop the affected operation.

During development, an authorized agent may create disposable VMs, add disk space, or otherwise prepare the project lab. Perform that work as a separate lab administration operation. Keep lab-specific commands and assumptions out of the shipped setup and test workflows.

## Setup safeguards

Use a persistent host lock before changing a machine. Record its owner,
operation, host, boot and worker identity. Preserve it across an authorized
reboot. A disconnect does not justify a second installation.
Check space on the source, work, cache, install and result filesystems before
bootstrap. The worker currently measures capacity after bootstrap and input
transfer. A low-space block can therefore follow changes to the host.

Verify the worker and Git bundle digests and the requested commit and tree.
Preserve local edits and branches on repeat runs. Record the actual and
requested revisions when they differ. Probe each capability as its user.

Use administrator-controlled executables for privileged operations. Run builds and user tool managers as the login user.
Use a separate verified source tree for any setup step that requires product build files.
If SSH fails after a change, read the operation record after reconnection. Check the actual state before a retry.
If ownership is uncertain, retain the lock. Never reset a disk, a developer checkout, or a machine to recover a setup job.

## Setup receipt and qualification interface

Write versioned UTF-8 JSON under the host result root. Publish the receipt by atomic rename.
Copy the verified receipt to the coordinator. Keep its digest with the setup operation.

| Record | Required data |
| --- | --- |
| Identity | Schema version, setup operation ID, host ID, machine and boot identities, login UID, OS release, and architecture |
| Inputs | Tools commit, product commit, tree ID, inventory digest, profile digest, and the applicable package selections |
| Checkout | Requested revision, actual developer checkout path and revision, and presence of local changes |
| Changes | Step ID, original value, requested value, observed value, owner, and result |
| Capabilities | Capability ID, probe identity, expected value, observed value, status, and action for a blocked capability |
| Packages and tools | Installed version, resolved path, source identity, and digest where specified by the profile |

For each required capability, report `ready` or `blocked`. Record an unreachable host separately on the coordinator.
Use the receipt within Setup for verification and recovery of the same
operation. Record capability changes. Never require a setup receipt, matching
output root, package list or setup dependency lock for Build or Test Suites.

The [independent tools](../TEST_SUITES/SCOPE.md#independent-tools) inspect
the assigned host directly. Build checks the requested build and packaging
inputs. QA verifies only the package and the prerequisites of the selected
operations. A missing device or display blocks only dependent work.

## Setup acceptance

Test the installed tool on all eleven profiles independently of Build and QA.
Use disposable stock systems to verify initial installation. Use an existing
machine to check its present capabilities. Only the physical Mac can supply
macOS product test results.

- Reject invalid inventories and duplicate machines. Check alternate accounts,
  aliases, paths and roots. Test with Git and Python present and, where
  possible, absent. Transfer a commit available only on the coordinator.
- Check Xcode tools, Homebrew and the required Mac runtimes. With standard
  input closed, require a specific block for an approval that is missing.
- Run Doctor before Apply. Check that the host has no new checkout or setup
  state. Compare missing and incompatible packages with the native transaction.
  Check an alternate tool provider and a newer compatible package version.
- Check a missing optional filesystem module and a package incompatible
  with the installed kernel. Keep the host kernel, repository channels
  and unrelated prerequisites intact. A matching module name alone gives
  no evidence of package origin or usable write support.
- With all vault prerequisites present, check that missing GnuPG
  post-quantum support or CMS ML-KEM leaves vault setup ready. Require
  the affected recipient checks to report the missing capability.
- Repeat Apply after editing the checkout. Require zero changes and preservation
  of the edit. On a disposable host, remove a managed prerequisite. Require
  Verify to detect it and Apply to restore it.
- Interrupt SSH during installation. Verify a single completed installation
  after recovery. Verify lock ownership across an authorized guest reboot.
  Check that low space stops affected work and identifies the filesystem.

A stock installation test places no condition on package QA.
