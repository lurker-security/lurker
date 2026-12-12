# Implementation plan for the host setup tool

## Purpose

Use the [shared scope and completion rules](../TEST_SUITES/COMPLETION_CHECKLIST.md#scope-and-completion-rules) for host assignments, setup evidence and the handoff to qualification.

Implement `lurker-env` to prepare the eleven hosts in the [site inventory](INVENTORY.md).
A stock host has a supported OS, a POSIX shell, verified SSH access, and a login account with passwordless sudo.
The operator supplies the SSH aliases. A host needs access to the specified package sources or a verified local mirror.
The site administrator supplies the [coordinator requirements](COMMON.md#coordinator-requirements). If a setup operation needs a new capability on the coordinator, add it to that list. Name the operation and state what the administrator must provide. If the capability is missing, stop the affected operation and tell the administrator what it needs.

Setup gives the developer an editable Lurker clone. It also records which build and test operations the host can perform.
A capability is one such operation. Examples include the creation of a DEB package and access to FUSE.
The setup tool prepares the host and writes a receipt. The qualification tool reads that receipt and uses a separate clean checkout. Setup can install compilers and prepare host tools. A fresh qualification build produces one Lurker release per selected target. When the operator supplies a verified package, the qualification tool uses its installation for the whole selection and uses the clean checkout for required test inputs. See the [test suite implementation plan](../TEST_SUITES/IMPLEMENTATION_PLAN.md#reuse-an-existing-candidate).

## Host administration boundary

The site administrator supplies eleven running hosts, one per target profile, with verified SSH access and passwordless sudo to root. A host can be physical or virtual. Setup and test commands may install packages, configure the OS, and use assigned test resources inside those hosts as their procedures require.

The administrator controls the infrastructure that provides the hosts. Neither tool may require hypervisor or cloud credentials, create or resize a build VM, or enlarge its root disk, partition, or filesystem. This rule also applies when a resize command is available inside the host. If space is insufficient, report the affected path, required space, and available space. Stop the affected operation and leave the remedy to the administrator.

During development, an authorized agent may create disposable VMs, add disk space, or otherwise prepare the project lab. Perform that work as a separate lab administration operation. Keep lab-specific commands and assumptions out of the shipped setup and test workflows.

## Code and command interfaces

Put the Python project in `tools/lurker-lab/`. Install it independently of the Cargo workspace.
Use these paths relative to that project.

| Path | Responsibility |
| --- | --- |
| `pyproject.toml` | Declare the package, its dependencies, and the two command entry points. |
| `examples/site.toml` | Give an example for eleven hosts. Use fictitious SSH aliases. |
| `src/lurker_lab/common/` | Read the inventory. Run OpenSSH. Transfer Git bundles. Verify identities. Manage the host lock. |
| `src/lurker_lab/environment/` | Implement the commands, the initial shell procedures, the setup steps, and the capability checks. |
| `src/lurker_lab/environment/profiles/` | Store one profile per host ID. Store the dependency locks and the supported OS releases here. |
| `tests/environment/` | Test the setup tool with fixed inputs and disposable native hosts. |

Keep implementation files in the tool project. Keep setup and packaging specifications in this directory.
Pass the product repository path to the tool. A package installation outside the product checkout must work.
Give each command below the specified behavior during implementation. The examples assume an external site file.

```sh
lurker-env inspect --config site.toml
lurker-env apply --config site.toml --repo ./lurker --commit HEAD
lurker-env verify --config site.toml
```

- `inspect` validates the site file and reads the state of reachable hosts. It reports proposed changes.
- `apply` prepares the selected revision and writes a setup receipt for each host.
- `verify` repeats the capability checks and compares the results with the receipt. It reports missing or changed items.
- Implement `--host ID` for work on one development host. Validate the complete site file first. The default selection includes all eleven hosts.

Return 0 when the requested operation succeeds for all selected hosts.
Return 1 for a failed setup operation. Return 2 for blocked or unreachable hosts when no operation failed.
Return 64 for invalid input. List each affected host in the command output.

## Setup procedure

1. Read the [inventory contract](INVENTORY.md). Reject unknown fields, duplicate aliases, and overlapping roots before SSH.
2. Read the native identity of each reachable host through its verified SSH connection. Use only the POSIX shell and base utilities.
3. Check the OS release, machine architecture, Linux distribution ID, login UID, and noninteractive sudo access.
4. Compare stable machine identities across aliases. If two identities match, stop work on both entries before installation.
5. Acquire one persistent lock for the machine before the first change. Use the same lock for setup and qualification.
6. Record the owner, operation ID, machine identity, boot identity, and worker identity. Protect the lock across accounts and reboots.
7. Measure free space on each filesystem that contains a source, work, cache, installation, or result directory.
8. Install missing bootstrap tools with the profile's fixed arguments. Start with Git and a supported Python interpreter.
9. Verify the interpreter through a new noninteractive SSH connection. Use the login account for its managed toolchains.
10. Verify the tool package digest before running its Python worker. Pass inventory values as data.
11. Resolve the selected product commit on the coordinator. Make a self-contained Git bundle with a named reference.
12. Verify the transferred bundle digest on the host. Clone it under `source_root/development/` as the login user.
13. Verify the initial commit and tree IDs. Preserve local edits and user branches on subsequent runs.
14. If the developer checkout differs from the requested revision, report both revisions. Keep qualification checkouts under `source_root/ROUND_ID/`.
15. Apply each dependency or configuration step after its precondition check. Record its result before starting the next step.
16. Run each capability check as the account that will use the capability. Write the receipt before releasing the lock.

Use administrator-controlled executables for privileged operations. Run builds and user tool managers as the login user.
Use a separate verified source tree for any setup step that requires product build files.
If SSH fails after a change, read the operation record after reconnection. Check the actual state before a retry.
If ownership is uncertain, retain the lock. Never reset a disk, a developer checkout, or a machine to recover a setup job.

## Profile implementation

For each supported release, record its repository snapshot, package versions, source digests, tool paths, and kernel requirements.
Give each managed setting an owner, a check, a change procedure, and an expected value.
Use fixed package arguments for each native package manager. Preserve unrelated host configuration.
Use the [common prerequisites](COMMON.md), [native profiles](HOSTS.md), and [file encryption tools](FILE_TOOLS.md) for package selection.
Use the packaging guides in the [environment index](README.md) for each candidate format.

| Host ID | Native packaging | First host-specific checks |
| --- | --- | --- |
| `debian` | APT and DEB | Verify the DEB tools, corrected UFS2 driver, and FUSE access. |
| `freebsd` | pkg and PKG | Check GEOM, GELI, PEFS, and the external filesystem guardian. |
| `macos` | Homebrew and DMG | Check arm64 tools, Xcode tools, macFUSE, FUSE-T, and the graphical login. |
| `archlinux` | pacman and makepkg | Run makepkg as the login user. Check the booted kernel against its headers. |
| `ubuntu` | APT and DEB | Check the booted UFS write module and user access to FUSE. |
| `fedora` | DNF and RPM | Check rpmbuild and the kernel development package for the running kernel. |
| `opensuse` | Zypper and RPM | Check the Leap release, RPM tools, and writable UFS driver. |
| `gentoo` | Portage repository and distfile | Check repository registration, keywords, USE flags, and kernel configuration. |
| `netbsd` | pkgin or pkg_add and TGZ | Check CGD, WAPBL, puffs permissions, and the required ReFUSE libraries. |
| `openbsd` | pkg_add and TGZ | Check system Rust, X sets, bioctl, and identities for assigned RAID1C members. |
| `dragonflybsd` | pkg and PKG | Check system Rust, HAMMER2, stock FUSE, private tcplay, and the patched Go engine. |

Measure the required OS release and inputs on each target before publishing its profile.
For macOS, implement the bootstrap path for missing Xcode tools and Homebrew.
If a step needs console approval, record the exact action and dependent capability. Resume from that step after approval.
Never reboot the shared Mac. Use guest reboots only with the site assignment.
For DragonFly, reproduce the pinned native inputs in an empty cache. Record their origin and verification procedure.

## Setup receipt and qualification interface

Write versioned UTF-8 JSON under the host result root. Publish the receipt by atomic rename.
Copy a verified receipt to the coordinator. Save its SHA-256 digest for the qualification round.

| Record | Required data |
| --- | --- |
| Identity | Schema version, setup operation ID, host ID, machine and boot identities, login UID, OS release, and architecture |
| Inputs | Tools commit, product commit, tree ID, inventory digest, profile digest, and dependency lock digest |
| Checkout | Requested revision, actual developer checkout path and revision, and presence of local changes |
| Changes | Step ID, original value, requested value, observed value, owner, and result |
| Capabilities | Capability ID, probe identity, expected value, observed value, status, and action for a blocked capability |
| Packages and tools | Installed version, resolved path, source identity, and digest where specified by the profile |

For each required capability, report `ready` or `blocked`. Record an unreachable host separately on the coordinator.
Use the setup receipt for the same host identity, boot identity, and profile digest.
Before a round, verify the current state again. If it changed, run the affected checks again.
Give the suite worker the verified receipt and dependency lock. The suite worker records the receipt digest in `host.json`.
A missing device or display blocks its dependent cases. Other capabilities can remain ready.

The environment tool prepares and verifies the host. Apply writes a receipt for the current host and boot. Apply can install or build host prerequisites under the selected profile. Only a separate native build and packaging run produces a Lurker release. Keep the Apply receipt and the archive that contains the verified Lurker package as separate inputs to the suite.

For [tests on a saved candidate](../TEST_SUITES/BUILD.md#candidate-reuse-across-runs), finish setup before the operator starts the test round. Require a current Apply receipt for the host and boot. Check the private report runtime, Git for the detached source checkout, and Python for the worker. Check the tools and capabilities the selected cases need. Also check native installation prerequisites if the host must install the saved package. Verify that the package is compatible with the current target.

For a fresh build, compare the recorded package versions and tool digests with the live host. On Arch Linux this includes the full recorded package list when the receipt supplies it. Keep those records with the producing run.

For a saved-package run, retain the producing record to identify the release. Use the current setup receipt and live checks for runtime decisions. Record the observed package versions and check the tools and capabilities required by each selected case. A missing required tool or driver blocks the cases that need it. A change to an unrelated package or unused build tool does not block a runtime case by itself.

The worker compares the current Apply receipt with the copy frozen in the plan. If the receipt or host identity changes, the worker blocks the planned cases on that host. Keep the blocked report. Use the site configuration with the current receipt. Run Apply first if the host or its boot identity requires new setup evidence. Check that the original package is compatible with the current target. Start a new product-only run with the original candidate manifest. The new run records the new setup evidence, keeps the package digest, and runs zero Lurker builds.

Measure the space for checkout, results, the selected fixtures and any necessary package installation. Use the release-build estimate only for a fresh build. If a check finds too little space, stop the affected work and give the administrator the required and available space. The administrator supplies any additional storage. If the operator repeats a product case after the administrator frees space, use the original candidate manifest. A planned full-storage test fills its disposable fixture. The host still needs sufficient space for the worker and its evidence.

## Implementation and native acceptance

1. Implement the inventory reader and the read-only commands first. Use a test SSH service for invalid inventory and duplicate identities.
2. Implement the shell bootstrap, persistent lock, Git transfer, and receipt on a disposable stock Debian guest.
3. Test with Git and Python absent where the stock image permits. Also test with both tools present.
4. Install the tool outside the product checkout. Transfer a local commit that the Git server does not have.
5. Clone the requested revision. Check its commit and tree IDs. Edit a tracked file in the developer clone.
6. Repeat setup with the same inputs. Require zero configuration changes and preservation of the edit.
7. Remove one managed prerequisite on the disposable guest. Require `verify` to identify it. Require `apply` to restore it.
8. Interrupt SSH after a package operation. Require one completed installation after reconnection.
9. Use the test tool to run one Debian release build from a separate clean checkout. Verify the installed package and retain the producing archive and candidate manifest. Use that package for a later product-only run. Verify the current setup receipt, selected runtime prerequisites, unchanged package digest, and zero product builds in that run. When setup needs a new Apply receipt, repeat the product-only selection with the same candidate and verify that the report identifies the new receipt and original package.
10. Review the [stock setup records](ACCEPTANCE.md). Complete stock setup for arm64 macOS on a clean eligible host. Verify Xcode tools, Homebrew, the applicable native prerequisites, and repeat Apply with zero changes. Record graphical approvals for the cases that need them. Keep the standing Mac's package-cycle result as separate evidence.
11. Repeat the inventory checks with different account names, SSH aliases, tool paths, and remote roots.
12. For release acceptance, verify all eleven host receipts. Attach the stock image identity and both setup runs to each result.

Use the project [lab inventory](hosts.json) to prepare the private site file.
Use fresh disposable guests for stock installation checks. A check on a configured host proves only its present capability.
If no clean Mac is available, record the stock Mac check as outstanding.
Keep the site file, host receipts, and test output outside Git.
Commit each profile or shared operation with its required tests after its acceptance checks pass.
