# Vault and directory sessions

Status — TODO

## Agreed scope

Track physical vaults, virtual disk vaults and encrypted directories that
Lurker opens or mounts. Exclude single-file encryption. Creation leaves no
entry, recent item or history. Never scan disks for vaults.

## Two separate directories

| Directory | Contents | Lifetime |
| --- | --- | --- |
| `lurker-run/` | Backend locks, PIDs, sockets, journals, private mounts and worker results | The backend removes each file as soon as it no longer needs it. |
| `lurker-session/` | One optional file per tracked vault or directory for display in CLI and Desktop | The user may delete one record or the entire list at any time. |

**Storage operations never depend on tracking.** Open, mount, unmount,
close, duplicate-open checks, recovery and shutdown use the OS and backend
runtime directly. Treat all record writes and removals as best effort.
Missing, unreadable, unwritable or corrupt records cannot block, undo or
change the result or exit status of any storage operation.

### Tracking

- Write one record after Lurker successfully opens a closed vault or mounts
  a closed vault or directory. Store only enough to identify that particular
  opening or mount. Neither directory may contain credentials.
- Read existing records to list or inspect sessions. Check live state for
  those entries only. Never rebuild the list from mounts, backend runtime
  files or devices opened outside Lurker.
- Deleting a record forgets that item. Deleting the entire list forgets all
  tracked items. Both take effect on the next read. Nothing is unmounted,
  locked or stopped. Direct operations by target still work.
- A forgotten vault stays forgotten through filesystem unmount and remount.
  Track new opens and mounts normally, including a forgotten item once
  closed and reopened. Keep no record of deletions.
- Remove the matching record once storage is confirmed closed. Prune
  confirmed stale records on close, on `session list` and when opening
  or refreshing Sessions.
  No background cleanup, database or history.

### Paths outside `$HOME`

| OS | Backend runtime | Optional session records |
| --- | --- | --- |
| Linux | `/run/lurker-run/<UID>/` | `/run/lurker-session/<UID>/` |
| FreeBSD, OpenBSD, NetBSD, DragonFly BSD | `/var/run/lurker-run/<UID>/` | `/var/run/lurker-session/<UID>/` |
| macOS login user | `<DARWIN_USER_CACHE_DIR>/lurker-run/` | `<DARWIN_USER_TEMP_DIR>/lurker-session/` |

On Linux and BSD, a login user cannot normally create directories directly
under `/run` or `/var/run`. Have the package create the two root-owned,
sticky shared parents at installation and boot. Users create their private
UID directories and can recreate their own tracking directory without
elevation. Verify ownership before use.

For portable Linux and BSD launches with a private `$XDG_RUNTIME_DIR`,
use `lurker-run/` and `lurker-session/` beneath it for login-user operations.
On macOS, resolve the per-user paths with `confstr` so the app needs no
installer. Never change the backend path if tracking storage disappears.

Keep records under the invoking user's UID, including when a helper performs
the storage operation. Keep privileged runtime under UID `0`. Use private
directories (`0700`) and files (`0600`). Never elevate to write a record.

## Persistent storage decisions

Keep the following data outside both directories. Session tracking and
cleanup must never use these files as a catalog or delete them.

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
Keep CryFS integrity state out of both directories.

## Lifecycle

For tracked entries, show the current state on refresh, including filesystem
mounts and unmounts performed with OS tools. Only a new open or mount from
closed storage creates a record.

| Storage | Operation | Result in Sessions |
| --- | --- | --- |
| Vault or directory | Create and finish initialization | No row |
| Closed vault | Open | Opened, with no filesystem mountpoint |
| Closed vault | Mount | Mounted |
| Opened vault | Mount the unlocked device where supported | Mounted |
| Mounted vault | Unmount filesystem only where supported | Opened, with crypto still active |
| Opened or mounted vault | Close | Unmount if needed, lock and remove the row |
| Closed directory | Mount | Mounted |
| Mounted directory | Close or unmount | Remove the row on successful close |

Directory engines expose plaintext through a mount. There is no independent
Opened step. The backend handles pending writes and reports close failures.
Preserve the ability to retry a busy close even if the user deleted the row.
A missing mount alone cannot establish that a vault has closed.

## Shared interface

Both frontends use `lurker-core` to read the same tracked entries. Show state,
kind, encryption method, source and mountpoint in the table. Show the
mapping, filesystem, backend and owning privilege mode in session details.

For tracked LUKS and GELI vaults, read suspension status from the backend
on refresh. The CLI and Desktop show **Opened (Suspended)** or
**Mounted (Suspended)** until the vault resumes.
Neither suspend nor resume creates or restores a tracking record.

### CLI

Replace `sessionList` and `sessionStatus` with one `session` action for
listing and inspection only.

| Invocation | Behavior |
| --- | --- |
| `lurker session [list] [--json]` | List tracked entries. A missing directory means an empty list. |
| `lurker session status TARGET [--json]` | Show one tracked entry. Report a forgotten target as untracked. |

Resolve a unique source, mapping or mountpoint. Refuse missing or ambiguous
targets. Retain array JSON for list and object JSON for status.

Keep existing storage commands unchanged. Use `lurker close` for vaults
and `lurker unmount` for encrypted directories. Use OS `mount` and
`umount` for filesystem-only operations where supported.

### Desktop

Use one Sessions menu and screen shared by Vault and Directory. Show the
table and selected entry's details there. Exclude File and Shredder.
Offer Mount, Unmount and Close for vaults where supported and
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

## Other runtime and temporary paths

Outside `lurker-run/` and `lurker-session/`, group remaining paths by purpose,
including paths created by helpers, native tools, build scripts and tests.

| Current paths | Consolidated paths | Examples |
| --- | --- | --- |
| `/var/run/lurker*` | `/var/run/lurker/*` | FreeBSD initialization mountpoints and shutdown snapshots |
| `/tmp/lurker*` | `/tmp/lurker/*` | Temporary mounts, CGD parameter snapshots and test fixtures |

Apply the same layout to macOS paths spelled with `/private`. Preserve
private per-user access and administrator control of privileged paths.
Each operation cleans up its own files. Never purge either parent during
session cleanup or recursively remove a live mountpoint.

## Backend responsibilities

Keep the runtime files for Linux userspace workers, BSD ownership journals,
macOS leases and [directory supervision](../SPECS/FOLDER_SUPERVISION.md)
in `lurker-run/`.
Use native discovery for direct operations and for checking tracked entries.
Only `lurker-session/` determines which entries appear in Sessions.

Keep only the runtime files needed for active storage, work in progress or
a close that still needs a retry. Once the vault or directory is closed,
remove its remaining runtime files. Report startup and close errors directly
to the caller. Never create `failed-session-*` archives or retain diagnostics
after cleanup, even when the operation failed.

Discard runtime files from previous boots. If they survive a reboot, remove
them on the next backend use without restoring or archiving them.

A record never authorizes an operation. Recheck the live source, mapping,
mount and owner under the [existing privilege rules](VAULT_PRIVILEGE_MODES/README.md).
Preserve physical device and mirror checks, file-backed device ownership,
worker flush confirmation and [native close guarantees](../SPECS/CATALOGS/PLATFORMS.md).

## Decisions still open

- [ ] Decide which routes require Close only.

## Acceptance

- [ ] Verify the paths and private permissions on all six OSes after install
  and reboot, including portable launches. Verify the login user can recreate
  their tracking directory without elevation. Check remaining
  `/var/run/lurker*` and `/tmp/lurker*` paths against the agreed layout.
- [ ] Verify upgrades preserve physical CGD and RAID1C access and reuse
  existing CryFS state. Closing storage and deleting `lurker-session/` must
  leave all persistent data intact.
- [ ] Verify the desktop uses only `$HOME/.config/lurker/appearance` on
  all six platforms, including with a custom `XDG_CONFIG_HOME`.
- [ ] Verify CLI and desktop show the same state after changes made through
  Lurker or native OS tools. Use disposable file vaults, separately assigned
  physical devices and encrypted directories on plain filesystems.
- [ ] Suspend and resume opened and mounted LUKS and GELI vaults where
  supported. Verify the indicator in CLI list, status and Desktop. Check
  that the mount state stays visible and forgotten vaults stay hidden.
- [ ] Delete one record, then all records, with opened and mounted storage.
  Check list, status and Desktop after refresh and restart. Forgotten entries
  stay absent, other entries remain and external attachments never appear.
- [ ] Repeat direct open, mount, unmount and close with tracking missing,
  unwritable or corrupt. Verify identical results and exit codes, uninterrupted
  I/O, duplicate-open prevention, busy refusal, safe retry and shutdown cleanup.
  Remounting a forgotten open vault leaves it hidden. Never delete live
  backend files.
- [ ] Verify a busy close preserves the files needed for retry. Once storage
  is inactive, verify cleanup after normal close, failed startup and failed
  close. Errors must reach the caller. Check that no diagnostic archives
  remain and the first backend use after reboot discards old runtime files.
- [ ] Verify a fresh open or mount from closed storage creates one record
  again when writable. Compare saved data. Verify successful close removes
  the record and stale cleanup runs on close, list and screen entry.
  Verify no tracking on creation or single-file encryption.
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
