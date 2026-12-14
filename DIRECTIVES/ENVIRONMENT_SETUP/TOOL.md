# Use the host setup tool

Use `lurker-env` from the independent Python project at `tools/lurker-lab/`.
The tool does not import the Lurker Cargo workspace. The tool revision and the
product revision can be different.

## Prepare the coordinator

1. Have the site administrator prepare the operator account, tools, SSH access, and storage in the [coordinator requirements](COMMON.md#coordinator-requirements).
2. Commit all changes in the tool project before you build or dispatch the tool.
3. Build the wheel on a selected native build host.
4. Install the verified wheel on the coordinator with uv.

```sh
uv build --wheel --out-dir /absolute/wheels /absolute/lurker/tools/lurker-lab
uv tool install /absolute/wheels/lurker_lab-0.1.0-py3-none-any.whl
```

The wheel contains the tool commit, tree ID, and source file digests.
Keep the wheel and its SHA-256 digest with the operation inputs.
The installed command can run outside the product checkout.

## Prepare the site file

Copy `tools/lurker-lab/examples/site.toml` to a private directory outside Git.
Follow the [inventory contract](INVENTORY.md).
Include all eleven host IDs, even when you select one host for an operation.
Set the SSH aliases, remote roots, tool paths, and build concurrency for your site.

For each host, provide a supported OS release, a POSIX shell, verified SSH access,
and a login account with passwordless sudo. Use the ordinary SSH configuration
to supply keys and connection settings. Verify the server key before setup.
If you need a separate SSH configuration, set `LURKER_LAB_SSH_CONFIG` to its
absolute path.

Keep the four remote roots separate. Keep credentials and device assignments
outside Git. Never assign a shared system disk as scratch storage.
The current profiles apply to the releases in
`tools/lurker-lab/src/lurker_lab/environment/profiles/`.
Add and verify a profile before you use another release.

## Run setup

```sh
lurker-env inspect --config /absolute/private/site.toml
lurker-env apply --config /absolute/private/site.toml --repo /absolute/lurker --commit HEAD
lurker-env verify --config /absolute/private/site.toml
```

Use `--host debian`, or another host ID, to select one host.
The tool checks the full inventory and compares reachable machine identities
before it changes a selected host.

`inspect` reads native package state and reports proposed package changes.
It does not perform the complete functional setup verification.
`apply` installs prerequisites and creates an editable development clone.
It preserves an existing developer revision and local changes.
`verify` checks the current environment. It does not install missing prerequisites.
After package changes, the worker saves the completed transaction and starts
again in the selected Python interpreter. It checks the saved package versions
before it continues. It preserves the original changes and does not repeat installation.

`inspect` prints JSON. `recover` and `reboot` report their own results.
`apply` and `verify` print `setup_operation=OPERATION_ID` before dispatch.
Keep this ID. The coordinator saves the manifest, transferred inputs, receipts,
and results under `output_root/setup/OPERATION_ID/`.

Keep the receipt for setup verification and recovery. Build and QA do
their own checks and can use separate output directories. Neither requires
an Apply receipt. Follow the [unattended execution rules](COMMON.md#deterministic-execution).
If the host needs an approval, the script reports the block and exits.
Supply the approval outside the operation before requesting a resume.

| Exit code | Meaning |
| --- | --- |
| 0 | All selected hosts are ready. |
| 1 | At least one setup operation failed. |
| 2 | At least one host or capability is blocked, and no operation failed. |
| 64 | The input is invalid. |

Read each blocked capability's `action` field. A missing optional file backend
does not remove the records for other capabilities. A ready setup receipt does
not give installed-product or filesystem qualification credit.

## Continue an interrupted operation

Use the original inventory, action, selected hosts, and operation ID.

```sh
lurker-env apply --config /absolute/private/site.toml --repo /absolute/lurker --commit HEAD --resume OPERATION_ID
```

On macOS, use the kernel boot session UUID for new setup records and locks. The UUID stays fixed during a clock adjustment. A retained lock with an older boot timestamp needs separate reconciliation before a new operation can use the host.

Resume observes the saved initial installer or detached worker.
It does not start a second installer when the saved owner is uncertain.
For a terminal failure that retains its lock, use explicit recovery.

```sh
lurker-env recover --config /absolute/private/site.toml --host debian --operation OPERATION_ID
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
Supply the exact expected kernel release. The command requires a separate host
selection and keeps the machine lock across the restart.

```sh
lurker-env reboot --config /absolute/private/site.toml --host archlinux --expected-release 7.3.7-arch1-1
lurker-env reboot --config /absolute/private/site.toml --host archlinux --resume OPERATION_ID
```

The coordinator records `reboot_operation=OPERATION_ID`. It verifies the machine,
login account, new boot identity, and expected kernel before it releases the lock.
Use the same inventory to resume observation. A saved claim prevents a second
reboot request. An unexpected kernel or uncertain owner retains the lock.
Run `apply` again after the verified reboot to record the new kernel cohort.
The tool refuses a reboot on macOS.

## Prepare disposable cloud guests

The optional helper `tools/lurker-lab/tests/environment/stock_debian.py` can
prepare a Linux or FreeBSD cloud-image guest on a libvirt coordinator.
Use `--profile archlinux`, `debian`, `ubuntu`, `fedora`, `opensuse`, `gentoo`, or
`freebsd` with its `create` command. Use the specified cloud image for that profile.
Use a new fixture directory and an unused, reserved DHCP address and MAC.
The helper records the image digest and creates separate client and server keys.
It does not clone or change an existing development VM.
The Gentoo profile selects UEFI. Use `--boot-firmware bios` or
`--boot-firmware uefi` if another image requires a different setting.
Gentoo uses a read-only VirtIO seed disk and DHCP matched to its assigned MAC.
If the lab DHCP resolver cannot supply usable DNS answers, specify `--dns IP_ADDRESS`.
Repeat this option for more servers. This option applies only to Gentoo fixtures.
It replaces DHCP DNS servers and keeps DHCP addressing and the OS DNSSEC setting.
Record the selected servers in the fixture receipt. Do not disable package signature checks.
The network configuration follows the cloud-init version 2 format:
https://docs.cloud-init.io/en/latest/reference/network-config-format-v2.html

Run its `status` command until the guest is ready. Keep the first baseline.
FreeBSD uses native `nuageinit` account allocation and installs sudo as a fixture
prerequisite. The stock image can update packages and restart during its first
boot. Wait for that work to finish before you start setup.
The helper does not supply a clean Mac or cloud fixtures for NetBSD, OpenBSD,
and DragonFly BSD.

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
- Repeat Apply after editing the checkout. Require zero changes and preservation
  of the edit. On a disposable host, remove a managed prerequisite. Require
  Verify to detect it and Apply to restore it.
- Interrupt SSH during installation. Verify a single completed installation
  after recovery. Verify lock ownership across an authorized guest reboot.
  Check that low space stops affected work and identifies the filesystem.
- Retain the image identity, both setup runs, verification and receipts
  outside Git. A stock installation test places no condition on package QA.
