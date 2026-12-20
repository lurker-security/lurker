# Active vault and directory sessions

Status — TODO

## Agreed scope

Track only active vaults (virtual disks and physical devices) and encrypted
directories. Single-file encryption is out of scope. Creation leaves no
catalog entry, recent item or history. Never scan storage for closed vaults.
Prefer runtime storage outside `$HOME`.

Consolidate Lurker's session, process, PID, lock and temporary runtime files
under one `<base>/lurker-run/` tree per host. **Deleting the entire tree at
any time must leave active sessions usable and manageable.** This includes
deletion while a CLI or desktop operation is in progress.

Purge a session's records on successful close. Remove confirmed stale records
on close, when opening Sessions and when listing sessions. No background
garbage collector, persistent session database or closed-session history.

## Persistent storage decisions

Keep the following data outside `lurker-run/`. Session discovery and cleanup
must never use these files as a catalog or delete them.

Use a single administrator-controlled `/var/db/lurker/` parent for all
Lurker paths under `/var/db/`. Create subdirectories only as needed.

| Purpose | Current location | Agreed location |
| --- | --- | --- |
| NetBSD physical CGD parameters | `/var/db/lurker-cgd/` | `/var/db/lurker/cgd/` |
| OpenBSD physical RAID1C descriptors | `/var/db/lurker-raid1c/` | `/var/db/lurker/raid1c/` |
| OpenBSD CryFS integrity state | `/var/db/lurker-cryfs-state/<UID>/` | `/var/db/lurker/cryfs/<UID>/` |
| Inactive DragonFly BSD CryFS prototype | `/var/db/lurker-cryfs/<UID>/` | `/var/db/lurker/cryfs/<UID>/` |
| Development and QA hosts only | `/var/db/lurker-lab/` | `/var/db/lurker/lab/` |

Preserve existing metadata, filenames, ownership and permissions when moving
these directories. Never overwrite conflicting records or regenerate missing
CGD parameters. Keep file vault sidecars beside their images and directory
format files with the encrypted data.

**Desktop appearance.** Use `$HOME/.config/lurker/appearance` on Linux,
macOS and all four BSDs. Ignore `XDG_CONFIG_HOME` and drop
`$HOME/Library/Application Support/Lurker/` for desktop settings.
Save only an explicit appearance choice. Startup alone creates no file.

**CryFS.** The engine needs writable local state. Its `basedirs` file can
retain encrypted directory paths and filesystem IDs after close. Preserve
this state for identity and integrity checks across mounts. The location is
configurable through `CRYFS_LOCAL_STATE_DIR`. Use the private per-user path
above on OpenBSD. Keep the existing login-user defaults on Linux, macOS,
FreeBSD and NetBSD (`$XDG_DATA_HOME/cryfs/` or `$HOME/.local/share/cryfs/`).
Never point CryFS at the disposable runtime tree.

## Lifecycle

The table describes what Sessions observes. Refresh from live state after
OS mount and unmount operations, including those performed outside Lurker.

| Storage | Operation | Result in Sessions |
| --- | --- | --- |
| Vault or directory | Create and finish initialization | No row |
| Closed vault | Open | Opened, with no filesystem mountpoint |
| Closed vault | Mount | Mounted |
| Opened vault | Mount at an empty directory | Mounted, using the existing unlocked device |
| Mounted vault | Unmount filesystem only | Opened, with crypto still active |
| Opened or mounted vault | Close | Unmount if needed, lock and remove the row |
| Closed directory | Mount | Mounted |
| Mounted directory | Close or unmount | Shut down the backend and remove the row |

Directory engines expose plaintext through a mount. There is no independent
Opened step. A busy or failed close must report the failure and preserve the
ability to retry. Recheck live state after each operation. A missing mount
alone cannot establish that a vault has closed.

## Shared interface

Both frontends use `lurker-core` to discover active sessions. Show state,
kind, encryption method, source and mountpoint in the table. Show the
mapping, filesystem, backend and owning privilege mode in session details.

### CLI

Replace `sessionList` and `sessionStatus` with one `session` action for
listing and inspection only.

| Invocation | Behavior |
| --- | --- |
| `lurker session [list] [--json]` | List active vaults and directories. Default to list. |
| `lurker session status TARGET [--json]` | Show exactly one session. |

Resolve a unique source, mapping or mountpoint. Refuse missing or ambiguous
targets. Retain array JSON for list and object JSON for status.

Keep existing storage commands unchanged. Use `lurker close` for vaults
and `lurker unmount` for encrypted directories. A filesystem-only OS
unmount leaves a vault Opened if its crypto mapping remains active.

### Desktop

Use one Sessions screen shared by Vault and Directory. Exclude File and
Shredder. Offer Mount, Unmount and Close for vaults where supported and
Close for mounted directories. Use the existing storage operations through
`lurker-core` and `lurker-helper`. Refresh on entry, on request and after
each operation. No polling is required.

## Shutdown and reboot

Keep graceful cleanup where it protects data in physical vaults, virtual
disk vaults and encrypted directories. Flush writes and unmount the
filesystem or export its ZFS pool before releasing the encrypted storage.
Preserve native cleanup, Linux userspace worker shutdown and FreeBSD
XFS/Btrfs flush checks. Keep Cryptomator's JVM hook on Linux and macOS
and its managed close on FreeBSD.

**Two minutes is the limit for the whole shutdown or reboot.** All Lurker
hooks and sessions share the remaining time. Respect any earlier OS
deadline and leave time for the OS to finish. Lurker can bound its own
waits only. If the remaining time is unknown, let the OS proceed without
waiting for cleanup.

Follow the [platform shutdown rules](../SPECS/CATALOGS/PLATFORMS.md#shutdown-and-reboot).
Never block shutdown or reboot, request more time, prompt or require a
successful close. Use existing authority only. Stop waiting at the deadline.
Never force a detach or report an unfinished close as successful.
A hardware power cut can interrupt writes before any hook runs.

Keep the [FreeBSD service](../../lurker/native/freebsd/lurker_shutdown)
opt-in. A reboot stalled with a suspended ZFS pool on a physical VeraCrypt
vault. In a separate test, sending VeraCrypt `SIGTERM` left the pool active.
The service gives ZFS time to export while VeraCrypt still handles I/O.
A rehearsal took 111 seconds to close 43 mounts. The service processes
mounts one at a time without an overall deadline.

## Runtime layout proposal

| OS | Proposed shared root |
| --- | --- |
| Linux | `/run/lurker-run/` |
| macOS, FreeBSD, OpenBSD, NetBSD, DragonFly BSD | `/var/run/lurker-run/` |

Use private numeric UID directories, with `0/` for root-owned state. Create
`sessions/`, `pids/`, `locks/` and `tmp/` below each UID only as needed.
Use owner-only directories (`0700`) and files (`0600`). Keep privileged state
under administrator control. Never store credentials in the tree.

The common parent needs provisioning and a way to recover after deletion.
Confirm how a login user can start and continue without elevation, especially
with the drag-and-drop macOS app and portable installs. A per-user runtime
directory such as `$XDG_RUNTIME_DIR` and private directories under `/tmp` were
considered before consolidation. Avoid `/var/tmp` for its longer lifetime.
The exact base and provisioning mechanism remain open.

## Other runtime and temporary paths

Keep the `lurker-run/` rules above for disposable session and process files.
Group all remaining Lurker-created paths by purpose under these parents,
including paths created by helpers, native tools, build scripts and tests.

| Current paths | Consolidated paths | Examples |
| --- | --- | --- |
| `/var/run/lurker*` | `/var/run/lurker/*` | FreeBSD initialization mountpoints and shutdown snapshots |
| `/tmp/lurker*` | `/tmp/lurker/*` | Temporary mounts, CGD parameter snapshots and test fixtures |

Apply the same layout to macOS paths spelled with `/private`. Preserve
private per-user access and administrator control of privileged paths.
Each operation cleans up its own files. Never purge either parent during
session cleanup or recursively remove a live mountpoint.

## Findings and blockers

The main blocker is **independence from runtime files**. Moving existing
registries into a common directory would leave active sessions dependent on
files that can disappear. Use live OS state and existing backend processes
to recover the information needed for safe operations. Cache only what can
be discarded. Avoid adding a second registry elsewhere.

| Area | What the implementation must address |
| --- | --- |
| Linux native vaults | Correlate verified crypto mappings with live mounts, including ZFS pools and tagged mappings. Identify the physical backing device or loop-backed file. |
| Linux login-user vaults | Private FUSE image mounts, worker identities and flush acknowledgements currently depend on runtime paths. Keep live mounts outside any deletable tree and preserve safe drain and retry. |
| Physical devices | Device names can change or be reused. Recheck native device and partition identities and mirror membership. Never detach a physical provider as a temporary file-backed device. |
| BSD native vaults | Root-controlled journals bind providers, mappings and mounts. Preserve ownership checks and authorized discovery alongside login-user directory sessions. |
| macOS | Native discovery can include attachments opened outside Lurker. Verify ownership before acting. Some filesystem routes depend on separate leases, mount identities and close records. |
| Managed filesystems | FreeBSD writable XFS and Btrfs guardians require live completion through crypto detach. Check each route before offering independent unmount and remount. |
| Directories | FUSE supervisors use process birth, mount identities and exit results. Preserve busy handling, flush confirmation and any required mountpoint restoration. Include native PEFS and authorized OpenBSD CryFS where supported. |
| Locks and control files | Removing a named lock can allow a second process to acquire a replacement. Live sockets, required journals and worker acknowledgements cannot depend on disposable paths. Informational PID files and logs may be discarded. |

Keep the [existing authority](VAULT_PRIVILEGE_MODES/README.md) of a live
session. Rediscovery must never grant permission to detach a replacement
mount or kill a reused PID. Preserve [directory supervision](../SPECS/FOLDER_SUPERVISION.md)
and [native close guarantees](../SPECS/CATALOGS/PLATFORMS.md) through a purge.

## Decisions still open

- [ ] Select and verify the shared root and its recreation on each OS.
- [ ] Establish how each adapter can rediscover live ownership, maintain
  exclusion and confirm clean teardown with the entire runtime tree gone.
  Resolve this before consolidating existing files.
- [ ] Decide which routes require Close only. Determine how to display
  suspended LUKS or GELI sessions and offer Resume without losing mount state.
- [ ] Decide whether externally opened macOS attachments belong in Sessions
  and which operations are available when ownership cannot be verified.

## Acceptance

- [ ] Check generated paths and update helper checks, hooks and test fixtures
  together. Verify no uncovered `/var/run/lurker*` or `/tmp/lurker*` paths
  remain outside the agreed directories.
- [ ] Verify upgrades preserve physical CGD and RAID1C access and reuse
  existing CryFS state. Closing sessions and purging `lurker-run/` must
  leave all persistent data intact.
- [ ] Verify the desktop uses only `$HOME/.config/lurker/appearance` on
  all six platforms, including with a custom `XDG_CONFIG_HOME`.
- [ ] Verify CLI and desktop show the same state after changes made through
  Lurker or native OS tools. Use disposable file vaults, separately assigned
  physical devices and encrypted directories on plain filesystems.
- [ ] In an isolated test environment, purge the proposed runtime tree while
  opened, while mounted and during an operation. Verify uninterrupted I/O,
  duplicate-open prevention and rediscovery from a fresh CLI and desktop.
  Never run this against existing live runtime directories containing mounts.
- [ ] After a purge, mount, unmount, remount and close where supported.
  Reopen and compare written data. Verify busy refusal, safe retry and
  rejection of replaced resources. Confirm clean close leaves no history.
- [ ] Verify stale cleanup on list and screen entry, privilege separation
  and the absence of session records for file encryption.
- [ ] Before retiring `sessionClose`, document how existing Linux and BSD
  [shutdown scripts](../ENVIRONMENT_SETUP/SHUTDOWN.md) can close configured
  sources noninteractively. Preserve shorter caller timeouts within the
  shared deadline. Verify that a stalled worker cannot hold up shutdown.
- [ ] Fix the FreeBSD service's obsolete `--type auto` argument, enforce the
  shared deadline and remove the [251-second timeout example](../../lurker/native/freebsd/README.md).
  Verify ZFS export before VeraCrypt dismount on a disposable test host.
- [ ] Measure total shutdown and reboot time with multiple sessions, recent
  writes, a busy mount and a stalled close. Check the two-minute limit,
  reopen storage and verify filesystem health and saved data.
- [ ] Update the action catalog, help, usage, helper capabilities, shutdown
  hooks, QA expectations and owning specifications together. Retire this
  plan only after native verification.
