# Use the host setup tool

Use `./tools/lurker-env/lurker_env.py` from the independent Python project at `tools/lurker-env/`.
The tool does not import the Lurker Cargo workspace. The tool revision and the
product revision can be different.

The [command center](COMMAND_CENTER.md) shares a persistent job queue across
the CLI, TUI and browser. The foreground commands below run synchronously.

## Prepare the coordinator

Use the operator account, SSH access and private workspace in the
[coordinator requirements](COMMON.md#coordinator-requirements).
Run the launchers directly from the repository root. Each starts with
`python3` on `PATH` and selects the Python environment beside the launcher
when available. For a fresh checkout, run

```sh
uv sync --project tools/lurker-env --locked --extra ansible
```

The launcher also makes the environment's executables available to child
processes. See [local toolchains](../../tools/README.md#local-toolchains)
for optional shell activation with direnv. Omit the Ansible
extra if a suitable `ansible-playbook` already exists on `PATH` or you only
run Doctor. The [independent playbook](../../tools/lurker-env/ansible/README.md)
uses its own inventory when invoked directly.

Commit the tool sources before dispatch. The coordinator records the Git
revision, tree ID and file digests. Source updates need no installation.
Each dispatched worker uses the files frozen for its operation.

## Prepare the site file

Add a host in the command center or copy `tools/lurker-env/conf/examples/site.toml`
to `tools/lurker-env/conf/site.toml`. Git ignores the private copy.
The scripts use the site file in their checkout from any directory.
To select a different file, pass `--config /path/to/checkout/tools/lurker-env/conf/site.toml`.
Env uses the [platform package lists](../../tools/lurker-env/ansible/playbooks/group_vars/) unless a site supplies its own `group_vars/`.
For Ansible and Apply, Env creates a one-host inventory for each selected target.
Follow the [inventory contract](INVENTORY.md).
Include the hosts you manage. Give each named host a supported platform.
Set the SSH aliases, remote roots, tool paths, and build concurrency for your site.

For each host, provide the assigned OS and architecture, a POSIX shell, verified SSH access,
and a login account with passwordless sudo. Use the ordinary SSH configuration
to supply keys and connection settings. Verify the server key before setup.
If you need a separate SSH configuration, set `LURKER_LAB_SSH_CONFIG` to its
absolute path.

Keep the four remote roots separate. Keep credentials and device assignments
outside Git. Never assign a shared system disk as scratch storage.

## Manage SSH hosts

Run `./tools/lurker-env/lurker_env.py hosts list` to see connection settings.
The optional `--config` goes between `hosts` and its subcommand.

```sh
./tools/lurker-env/lurker_env.py hosts add builder --platform debian --ssh qa-debian
./tools/lurker-env/lurker_env.py hosts edit builder --user developer --port 2222
./tools/lurker-env/lurker_env.py hosts remove builder
```

Use `hosts edit builder --user "" --clear-port` to return to OpenSSH's
configured login and port. Either setting can be cleared independently.

The first addition creates a private site file when none exists. By default
it uses a directory in the login account's state directory for coordinator
output. Each edit validates the full inventory and replaces the TOML file
atomically. Removing an entry changes only the inventory. SSH keys, remote
files and past records are unaffected.

## Run setup

```sh
./tools/lurker-env/lurker_env.py doctor
./tools/lurker-env/lurker_env.py doctor --host debian --json
./tools/lurker-env/lurker_env.py apply --repo /absolute/lurker --commit HEAD
```

Use `--host debian` to select one host or repeat `--host` to select several.
Omit the option to select all configured hosts. Doctor contacts only the selected
hosts. Apply checks the full inventory for duplicate machines before changes.

### Check the host

Doctor uses SSH and the login account's noninteractive sudo access. It can
run before the first Apply. It uses temporary files for the checks. It does
not start a setup operation, install software, change settings or clone source.

Doctor shows progress by host and prints details for missing, incompatible,
blocked or unchecked requirements. Successful check details stay in the
host log. The final summary lists every host in site order and gives the
result for the full selection. A host with an owned or unreadable machine
lock is blocked, even when its tools and packages pass their checks.

Use `--json` for the full checklist, package inventory, proposed package
changes and capability details. The `inspect` command prints this report
as JSON. A failed host does not stop checks on other selected hosts.
See [console output and logs](OUTPUT.md) for log paths and terminal behaviour.

### Install packages only

`./tools/lurker-env/lurker_env.py ansible --host debian --host ubuntu` checks
the target identities and release, locks each eligible machine, runs the package
playbook and releases the lock. It creates no product checkout or native
worker. Pass `--upgrade` for the package upgrade mode. A successful result
covers the playbook only. Use Doctor to check all prerequisites.

### Apply missing requirements

Apply checks the live host, takes its lock and runs the [Ansible playbook](../../tools/lurker-env/ansible/playbooks/packages.yml)
for the selected platform. It needs no saved Doctor report. By default, install
missing dependencies and upgrade those below their minimums. With `--upgrade`,
upgrade all native repository packages first. Both [modes](../../tools/lurker-env/ansible/README.md#run-directly)
stay on the targeted stable OS release and leave a current installation unchanged.

The coordinator logs the playbook under `hosts/HOST_ID/ansible.log` in the
operation directory. A failed play blocks that host. After installation,
Apply resolves Python and Git and starts the native worker. The worker checks
installed versions against [release minimums](INVENTORY.md#setup-recipes),
then probes the tools, headers and drivers.

Apply creates an editable development clone if necessary. It leaves an existing
developer revision and local changes in place. It checks the managed activation
file and respects a direnv denial. It checks SDKs, host settings, drivers and
runtime capabilities and prints the final summary and blocked checks. Run Doctor again
at any time to check the current state.

Use `./tools/lurker-env/lurker_env.py verify` to compare the
host with a previous Apply receipt. Report package and toolchain changes.
Accept compatible updates. Verify installs nothing.

`apply` and `verify` show the operation ID in the header before dispatch.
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
./tools/lurker-env/lurker_env.py apply --repo /absolute/lurker --commit HEAD --resume OPERATION_ID
```

On macOS, use the kernel boot session UUID for new setup records and locks. The UUID stays fixed during a clock adjustment. A retained lock with an older boot timestamp needs separate reconciliation before a new operation can use the host.

Resume reuses the original upgrade choice. If Apply stopped before saving
the worker request, it reruns the playbook. Otherwise it resumes the saved
worker operation. If an SSH status check fails, Setup retries the read-only
check for up to three minutes after the first failure. It waits 5, then 10,
then 20 seconds between attempts, with each request limited to the remaining
time. It reports the retry count, elapsed time and last error. These retries
do not start a worker or repeat host changes. If contact cannot be restored,
Setup reports a blocked host and retains its lock. Resume the same operation
to collect its result.

For a terminal worker failure that retains its lock, run

```sh
./tools/lurker-env/lurker_env.py recover --host debian --operation OPERATION_ID
```

Recovery checks the saved owner, terminal records, live processes and managed
resources before releasing the lock. Keep uncertain locks and their evidence.

## Start an assigned guest on its installed kernel

Set `allow_reboot = true` only for a disposable guest in the private inventory.
Supply the exact installed stable kernel release as `EXPECTED_RELEASE`.
The command checks the expected boot, keeps the machine lock across the
restart and requires a separate host selection. It does not install a kernel.

```sh
./tools/lurker-env/lurker_env.py reboot --host archlinux --expected-release EXPECTED_RELEASE
./tools/lurker-env/lurker_env.py reboot --host archlinux --resume OPERATION_ID
```

The coordinator records `reboot_operation=OPERATION_ID`. It verifies the machine,
login account, new boot identity, and expected kernel before it releases the lock.
Use the same inventory to resume observation. A saved claim prevents a second
reboot request. An unexpected kernel or uncertain owner retains the lock.
The tool refuses a reboot on macOS.

## Host administration boundary

The administrator supplies eleven running hosts with verified SSH and passwordless sudo.
Setup can install prerequisites and configure the OS within its assigned scope.
Use the physical Mac for macOS product testing.

Leave infrastructure to the administrator. None of the three tools may require
hypervisor or cloud credentials, create or resize VMs or enlarge a root disk,
partition or filesystem. This includes commands inside a host. Report the path
and required and available space. Stop the affected operation.

During development, an authorized agent may create disposable VMs, add disk space, or otherwise prepare the project lab. Perform that work as a separate lab administration operation. Keep lab-specific commands and assumptions out of the shipped setup and test workflows.

## Setup safeguards

Use a persistent host lock before changing a machine. Record its owner,
operation, host, boot and worker identity. Preserve it across an authorized
reboot. The worker checks capacity after package installation and input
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

Test the setup script on the eleven assigned hosts independently of Build and QA.

- Reject invalid inventories and duplicate machines. Check alternate accounts,
  aliases, paths and roots. Test with Git and Python present and, where
  possible, absent. Transfer a commit available only on the coordinator.
- Check Xcode tools, Homebrew and the required Mac runtimes. With standard
  input closed, require a specific block for an approval that is missing.
- Run Doctor before Apply. Check that the host has no new checkout or setup
  state. Check the same package list through Ansible and Apply. Verify that
  `--upgrade` accepts a newer compatible package.
- With all vault prerequisites present, check that missing GnuPG
  post-quantum support or CMS ML-KEM leaves vault setup ready. Require
  the affected recipient checks to report the missing capability.
- Repeat Apply after editing the checkout. Require zero changes and preservation
  of the edit. On a disposable host, remove a managed prerequisite. Require
  Verify to detect it and Apply to restore it.
- Resume an interrupted Apply and check the resulting package state.
  Verify lock ownership across an authorized guest reboot.
  Check that low space stops affected work and identifies the filesystem.
