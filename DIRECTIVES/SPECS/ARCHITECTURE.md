# Lurker architecture

## Product mission

Make encrypted storage easy to use across operating systems. Let users
open the same vault wherever its format and filesystem are supported.
Maintain the [extensions](#product-philosophy) that make this possible
for as long as users need them.

Protect the user's data and leave the smallest possible footprint on the
host. **Create no file or directory unless the operation requires it.**
This rule applies on every platform to the CLI, desktop, core, helpers and
the tools, encryption engines and filesystem drivers they invoke.

### Minimal filesystem footprint

Keep automatic application state in at most three locations per platform
and security context. Create each location only when needed. Use one
shared path policy in the core. No feature or backend gets its own
top-level directory.

| Location | Purpose | Lifetime |
| --- | --- | --- |
| `~/.lurker/run/` or the root runtime | Private working files, locks, sockets, internal mounts and recovery journals | Remove each item as soon as the operation can safely release it. |
| `~/.lurker/session/` | The user's optional list of open sessions | Remove closed entries. The user can clear the list without affecting storage. |
| `~/.config/lurker/` | Desktop preferences | The user can reset these settings at any time. |

Avoid temporary copies of plaintext and keys. Keep no activity history,
diagnostic logs or caches by default. Direct controllable writes from
external tools into the same locations. Keep privileged state under
administrator control.

User-selected outputs include the metadata required by their storage
format. Keep CGD image parameters with their
images. Keep physical device recovery records and OpenBSD CryFS integrity
history in `/var/db/lurker/`. Stage files beside a target only when required
for atomic publication or safe removal.

On success, cancellation, failure or recovery after interruption, remove
only verified, unused work. Preserve live mounts, user data and records
needed for recovery. Never delete shared system data to meet this rule.

This is the design target. [Sessions](#sessions) and [UI rules](#ui-rules)
describe the current paths.

The three-location limit applies to the installed product. For Build,
Packaging and Test Suites, consolidation under `/srv/build/lurker/` is
[recommended](DEVELOPMENT.md#development-files) and optional.

## Product philosophy

Lurker bundles portable engines so users can work across platforms
without installing each engine separately.

We experiment with upstream engines and drivers and maintain our own
patches for three reasons.

- Add a capability upstream lacks, such as unprivileged FUSE mounts for
  [LUKS](CATALOGS/VAULTS.md#linux-unprivileged-luks) and
  [VeraCrypt](CATALOGS/VAULTS.md#linux-unprivileged-veracrypt) file vaults on Linux.
- Port an engine or driver to a new OS or let users open the same vault
  across platforms without converting it.
- Make a straightforward, isolated fix, such as replacing an obsolete
  tool or library with a supported equivalent that preserves behavior.

**We own our integrations and every patch we ship.** We assume upstream
will never accept our changes. We are willing to maintain a justified
patch indefinitely.

Upstream maintainers know their engines and drivers best. They retain
responsibility for core functionality, correctness, security and stability.
When we leave their code unchanged, we document the limitation and restrict
any operation we cannot support safely.

## Product Model

Lurker protects vaults, directories and individual files. The CLI and desktop share the [25 actions](../../docs/actions.md), routing, credential rules and storage workflows.

- `lurker`: CLI for terminal/scripting use
- `lurker-desktop`: Slint desktop app with Vault, Directory, File and Utilities tabs

Both frontends share `lurker-core`. Desktop privilege escalation goes through `lurker-helper`.

## Storage lifecycle

Vaults and directories use `create`, `open` and `close`. The parser resolves `mount` to `open` and `unmount` to `close` before validation. Both spellings share arguments, authorization and teardown.

- `open SOURCE MOUNTPOINT` unlocks and mounts storage. For a verified unlocked vault, reuse its existing mapping where supported. `open --no-mount SOURCE` unlocks a vault without mounting. Directories always require a mountpoint.
- `close TARGET` accepts the source or current mountpoint. Unmount if needed and lock the vault or finish the directory backend. A former vault mountpoint cannot identify the mapping.
- If a new unlock succeeds but mounting fails, attempt cleanup. Preserve a pre-existing unlocked mapping on a failed mount. Busy unmounts stop normal close. If locking fails after unmount, report failure and allow retry by source.

## CLI Terminology

Use these terms consistently in specifications, documentation, help text and
reviews.

| Term | Meaning | Example |
| --- | --- | --- |
| Command | The complete invocation | `lurker mount --method veracrypt vault.hc /mnt/vault` |
| Subcommand | The operation name following `lurker` | `mount` |
| Action | The behavior performed by a subcommand or UI control | Mounting a vault |
| Option | A named CLI setting | `--method` |
| Flag | An option that takes no value | `--force` |
| Option value | The value supplied to an option | `veracrypt` after `--method` |
| Positional argument | An input identified by its position | `vault.hc`, `/mnt/vault` |

Call operation names **subcommands** when describing CLI syntax. Use **action**
when describing behavior. Prefer **option**, **option value** or **positional
argument** over the generic word **parameter** when the distinction is known.
These wording conventions also apply to CLI comparison reports. Internal API
identifiers such as `CommandAction` retain their existing names.

## Cross-platform Architecture

Use the [support catalog](CATALOGS/README.md) for platform, encryption and
filesystem scope. [Platform requirements](CATALOGS/PLATFORMS.md) cover
request routing, native adapters, packaging and qualification.

Share encryption code and backend policy in the core. Keep native mounts,
devices, authorization and discovery in OS adapters. All six Linux targets
share one implementation. Handle distribution differences through packaging
and detected capabilities. Never reimplement encryption primitives.

[Wrap platform tools and bundle portable engines](DEVELOPMENT.md#encryption-sources).
Elevated operations use administrator-controlled executables and libraries.
Development overrides apply only to unprivileged operations.

## Workspace Map

See the [repository layout](../../docs/usage.md#repository-layout) and
[directory backend supervision](FOLDER_SUPERVISION.md).
The [Linux userspace study](../../docs/research/linux-userspace.md) describes
earlier validation.

The application is in `lurker/`. It includes the Rust workspace and the
native adapters, patches and headers that implement OS support.
`tools/` contains the development tools.

The coordinator runs the [Python launchers](../../tools/README.md) directly
from the checkout. The QA coordinator dispatches a verified worker archive.
Setup and Build use the prerequisite and packaging scripts from the selected
source revision. The tool and product revisions can differ. Test Suites use
the checks frozen for the round and the supplied packages. They do not
check out or rebuild Lurker.

- `lurker/crates/lurker-core`
  - `src/file_crypto/`: login-user single-file age, GnuPG, and OpenSSL CMS workflows with private output staging
  - `src/shredder.rs`: [single-file overwrite and deletion](CATALOGS/FILES.md#shredder) as the current user
  - `src/folder.rs`: shared gocryptfs/CryFS/Cryptomator lifecycle, fixed profiles, private backend discovery and identity-checked sessions. Directory engines normally run as the login user. `folder/openbsd.rs` supplies OpenBSD's native CryFS confinement. Its authorized route uses `folder/publication.rs` for caller-owned publication from private initialization. The [DragonFly directory adapters](CATALOGS/FOLDERS.md#experimental-dragonfly-bsd-paths) remain inactive.
  - `src/bsd.rs`, `src/bsd/`: shared BSD file-container lifecycle with FreeBSD GELI and PEFS, NetBSD CGD, OpenBSD CRYPTO, and DragonFly LUKS1. FreeBSD and OpenBSD use the private VeraCrypt engine. On DragonFly BSD, Lurker wraps the system `tcplay` and uses the native device mapper.
  - `src/bsd/physical.rs`, `src/bsd/physical/`: physical-device identity and lifecycle using the same native session journal. FreeBSD GELI/VeraCrypt validate GEOM topology, GPT identity and disk serial; NetBSD CGD validates GPT wedge geometry/UUID and keeps mandatory recovery parameters under `/var/db/lurker/cgd/`. OpenBSD CRYPTO uses checked whole disks, while VeraCrypt uses checked data partitions. DragonFly LUKS1/VeraCrypt use native GPT partition geometry and storage UUIDs. Physical providers are never treated as owned vnode leases. Final native package/matrix qualification remains separate from adapter implementation.
  - `src/bsd/freebsd/guardian.rs`: independently journaled external native LKL guardian ownership and saved-context RPC. Close/recovery first verifies the exact original source, private lease, live peer and owned mount; live released-clean proof precedes crypto/file-provider detach and terminal retirement follows it. Writable GELI and private VeraCrypt XFS/Btrfs file containers and inspected data partitions use this persisted route, retaining source/provider/physical-proof and live-completion checks. Status discovery alone never authorizes detach.
  - `src/api.rs`: shared serde command/response types
  - `src/model.rs`: enums such as `VolumeType`, `CreateCipher`, `SourceKind`
  - `src/credentials.rs`: password/keyfile exclusivity and keyfile validation
  - `src/actions/` holds the shared catalog, parser, routing, maintenance and benchmark logic
  - `src/keyslots.rs`: Linux LUKS keyslot inspection, addition and authenticated removal
  - `src/workflow.rs`: source of truth for hardcoded crypto profiles and Linux workflow dispatch
  - `src/macos.rs`: hdiutil/VeraCrypt file-container workflows and native volume discovery
  - `src/macos/apfs.rs`: diskutil encrypted APFS data volumes on eligible disks and partitions
  - `src/linux_workflow.rs`: Linux create/mount/unmount implementation
  - `src/vault_modes.rs` resolves authority and prerequisites for regular-file vaults.
  - `src/userspace.rs` manages Linux login-user VeraCrypt and LUKS files and their private sessions.
  - `src/userspace/luks.rs` formats LUKS files and checks receipts from the [private worker](../../lurker/native/linux/luks/README.md).
  - `src/size.rs`: shared size validation
  - `src/linux.rs`: mapper naming, path resolution, mountinfo parsing, target detection
  - `src/system.rs`: tool discovery, subprocess execution, privilege-aware context
  - `src/output.rs`: structured human-facing output
- `lurker/crates/lurker-cli`
  - `src/cli.rs`: help, terminal authorization and core dispatch
  - `src/main.rs`: parse -> run core
- `lurker/crates/lurker-helper`
  - `src/main.rs`: desktop helper; reads `CommandAction` or restricted `Maintenance` JSON on stdin and writes `OperationResponse` JSON on stdout
  - Privileged Linux/BSD requests select one broker. A graphical session with trusted `pkexec` uses it. Other sessions use `sudo`, with `-n` when there is no terminal. Failure or cancellation ends the request. Login-user operations run directly.
  - BSD `list-native` uses the same authorization boundary to expose the native session namespace without making its root-owned registry readable. OpenBSD includes that caller's authorized CryFS records; other login-user directory rows are merged separately by the desktop.
- `lurker/crates/lurker-desktop`
  - `src/main.rs`: UI callbacks, zoom state, background threading, refresh flow
  - `src/logic.rs`: form validation and conversion into shared commands
  - `src/navigation.rs` and `src/choices.rs`: desktop pages, action variants and active credentials
  - `src/sessions.rs` and `src/sessions/`: shared inventory, row dialogs and bulk close
  - `src/veracrypt.rs`: login-user terminal for interactive VeraCrypt key operations
  - `src/helper.rs`: helper discovery and process launch
  - `ui/app-window.slint`: main window

### Development tools

- `tools/lurker-build/src/packaging/build-macos-backends.py` builds VeraCrypt and wxWidgets, audits private dependencies and uses the installed FUSE runtime.
- `tools/lurker-build/src/backends/build-folder-backends.py` and `tools/lurker-build/src/backends/build-cryptomator.py` build private directory engines and the Cryptomator Java runtime.
- `tools/lurker-test-suites/src/lurker_lab/suites/native/` contains the programs that the Test Executor stages on the host.
- `tools/lurker-build/src/packaging/build-macos-dmg.py` packages the release app bundle in a drag-to-Applications DMG. The helper stays beside the desktop executable inside `Contents/MacOS`.
- Linux builds the [VeraCrypt backend and filesystem helper](../BUILD_AND_PACKAGING/packaging/unix-packaging.md#filesystem-components)
  separately and delivers both for unprivileged access.
- `docs/research/linux-userspace.md`: stock VeraCrypt/FUSE distinction, Linux privileged/unprivileged comparison, security findings, implementation lessons, validation evidence and open hardening work

## Core Invariants

- Use native OS facilities or [private userspace helpers](CATALOGS/PLATFORMS.md#integration-and-release-requirements)
  for formatting, mounting and closing filesystems. Host kernel features,
  device access and mount authorization remain OS responsibilities.
- Keep vault operations on the target OS. Exclude guest VMs, microVMs, WSL
  and network filesystem transports, including loopback SMB, NFS and SSHFS.
  Local FUSE, FSKit and embedded LKL are eligible. A VM may be the test host.
  Apply the [driver eligibility rules](DEVELOPMENT.md#filesystem-sources)
  to each route, including any embedded filesystem code.

- Aim for creation and read/write access on each target. The Open
  action selects a writer when available, otherwise an eligible reader.
  Enforce read-only access at every layer without a mode switch or prompt.
  Close ends the entire session. See [access rules](CATALOGS/FILESYSTEMS.md#access-rules)
  and [folder backing limits](CATALOGS/FOLDERS.md#backing-filesystem-limits).
- Use the [filesystem benchmark](../TEST_SUITES/SUPPORT.md) to verify creation,
  writes and persistence across close and reopen. Record any limits.
- Use the [device adapter scope](CATALOGS/VAULTS.md#physical-device-setup-scope) for current device routes. Qualify each route separately. BSD physical providers use the identity-checked session journal without vnode detach ownership.
- Container defaults: Linux `luks` (LUKS2), macOS `apple`, FreeBSD `geli`, NetBSD `cgd`, OpenBSD `softraid`, DragonFly `luks1`. Explicit Linux `luks1` preserves its compatible PBKDF2 profile. Directory backends are explicit selections with no size or generic cipher option.
- Apple Encryption (`apple`) routes devices to encrypted APFS via `diskutil`. Files use `hdiutil` AES-256 disk image encryption, with APFS by default and native host-tool routes for explicit exFAT, FAT32, NTFS and ZFS. The image profiles in `workflow.rs` are distinct from FileVault and native APFS-volume encryption. The ext4 writer remains experimental.
- Supported create ciphers: `aes`, `serpent`, `twofish`.
- Create cipher matters only on create. Mount/unmount detect existing volumes.
- Linux create defaults to `btrfs`; macOS Apple images default to APFS and VeraCrypt to exFAT. CLI file-container creation can select an alternate inner filesystem with `--filesystem` where its native adapter and installed tools support it. For Apple devices the desktop displays only **APFS (Encrypted)** and omits the filesystem argument. Directory formats have no filesystem selector.
- Linux Btrfs mounts use `compress=zstd`.
- OpenBSD mounts writable FFS synchronously on CRYPTO and VeraCrypt. Filesystem repair remains a manual native operation.
- VeraCrypt tags are unsupported.
- Do not implement VeraCrypt authentication requiring a password and keyfile together: losing either required credential can lose access to the data. This decision does not prohibit keyfile-only authentication; see the authentication decision in `CATALOGS/VAULTS.md`.
- The desktop app never invokes the installed CLI binary. Check helper capability flags before sending keyfile or keyslot requests so older helpers cannot ignore credential fields.
- The helper is an implementation detail for desktop privilege escalation. Protocol 3 covers directory-backend capability negotiation. Directory engines normally run as the login user even when an older request supplies the default privileged mode. PEFS and OpenBSD CryFS use native authorization. OpenBSD CryFS confines vault/state I/O to the invoking account, regains root only for native FUSE setup, and permanently drops privilege before filesystem initialization. Its supervisor and per-caller session registry remain root controlled. Privileged operations require the protocol-3 trusted-tool capability, including plain password requests. Protocol 2 remains accepted only for compatible login-session credential operations. Additive capabilities require supervised directory lifecycle (`folder_supervision_protocol: 1`), owned Linux loop leases (`linux_loop_lease_protocol: 1`), authorized BSD native discovery (`native_volume_listing: 1`), macOS Cryptomator underlay fencing (`cryptomator_fence_protocol: 1`), and DragonFly caller-owned directory lifecycle hooks (`dragonfly_directory_protocol: 1`). The Cryptomator fence contract also gates every macOS Auto request so source/session detection cannot bypass an older helper's missing protection. FreeBSD uses the additive `cryptomator_managed_close_protocol: 1` capability for explicit Cryptomator and every Auto request, preventing an older helper from applying generic teardown to a managed JVM session before format/session detection. For native guardian sessions, require protocol 3 and version 1 of `freebsd_native_guardian_protocol` or `macos_native_guardian_protocol` on the corresponding OS. Selecting the DragonFly VeraCrypt filesystem requires `dragonfly_veracrypt_filesystem`. Check these capabilities before sending the request.
- File-backed create uses same-directory temp files, atomic no-clobber publication without force, and atomic rename with force.
- The CLI and desktop share [file vault mode selection](../../docs/usage.md#luks-and-veracrypt-file-modes). A mode selects crypto authority for one operation. Existing sessions keep their owner. Where both modes exist, an explicit mode on close must match that owner. Where only one exists, the CLI accepts either valid `--mode` value, reports the supported mode and uses it. A missing legacy session mode is unknown and cannot authorize teardown.
- The desktop checks helper protocol 3 and `vault_mode_protocol: 2` for file vaults. It compares the helper's `vault-plan` with the local plan before sending credentials. Login-user LUKS also requires `luks_session_protocol: 2`. Both forms of Open record the file device and inode for revalidation across helper dispatch.
- Privileged Linux mounts use cryptsetup-managed `lurker_*` mappings. The restricted private VeraCrypt creator and its ancestors must be administrator-controlled. If a package supplies a private library directory or manifest, verify the creator and its libraries against that inventory before elevation.
- On Linux, `lurker-luks` protocol 2 and `lurker-veracrypt` protocol 4 each serve a private FUSE image as the login user. A raw open needs only its own transport. Create and mount also use `lurker-fs` protocol 5 with embedded LKL. Standard user FUSE mounting uses `fusermount3`. No login-user vault operation retries with elevation.
- Verify source and mount identities, access flags and provider acknowledgements. A reported I/O failure or malformed shutdown record retains the image and session. Only an absent acknowledgement after a crash permits automatic journal recovery. Owned sessions use their running processes for teardown even if backend executables have been removed.
- `capabilities --userspace-readiness` checks the legacy VeraCrypt prerequisites only for a login-user query. Ordinary and administrator capability queries never run user-configured probes. The file vault preflight checks only the prerequisites of the selected operation.
- Userspace state belongs to the current uid in a private runtime directory. Record source device/inode, mount IDs, and process start time; never close a replaced mount or reused process. Drain the filesystem before closing its crypto image. Preserve recoverable sessions on busy/failed unmounts.
- New BSD/macOS external LKL routes require a live, correlated completion contract before admission. A persisted `drained` record and released file lock are supporting evidence, not sufficient success authority: final status sync/close can fail while valid-looking bytes remain visible. The external guardian must verify its owned worker's successful exit and all required source/status/mount identities before a positive reply; missing, failed or stale completion retains crypto and session state. Fence new leased sessions from legacy helpers before launching the worker.
- Probe LUKS metadata before open; authenticate VeraCrypt during open instead of probing encrypted headers without a password.
- Register mapper cleanup only after a successful open, so failed duplicate operations cannot close an existing mapping.
- Keep observed read-only state and native write-protection checks for capability reporting, safe teardown and detection of an unexpected writable-mount downgrade. These internal checks do not define a user-selectable read-only mode.
- Block-device create is destructive and requires force.

## Request Flow

- Both frontends parse `Request`, supply credentials separately and dispatch the resulting `Route`. File operations run as the current user. Storage operations retain typed `CommandAction` validation.
- Desktop authorization uses the private helper. The helper reparses maintenance requests, checks absolute paths and restricts execution to actions that require authorization. The unlock protocol distinguishes open-only requests from mount and explicit forced close from normal teardown.
- Backend discovery for direct operations comes from `lurker_core::list_active_volumes()`, which scans `/dev/mapper/lurker_*` and correlates mountinfo on Linux, merged with private directory sessions. BSD native volumes come from their identity-checked registry and native mount tables. The ordinary-user desktop obtains those private native records through authorized `lurker-helper list-native`, separately from its own folder sessions; root's unrelated folder registry is excluded. On macOS it reads hdiutil plists and VeraCrypt verbose listings, showing the user's attached encrypted disk images and VeraCrypt volumes

### Sessions

The CLI and desktop share `lurker_core::sessions`. Only the invoking user's
`~/.lurker/session/` records select rows. Each named directory identifies an open
vault or mounted directory. Listing reconciles those identities with live
mount, mapping, owner and suspension state. Creation and file encryption
leave no record. Deleting a record forgets the entry until close and reopen.
Backend operations and filesystem remounts remain independent of tracking.

The desktop starts on a shared Sessions page for Vault and Directory.
Live rows carry the observed session identity. Draft sources and mount
points stay in the window. Users can add rows or remove any empty draft.
The action button follows session state. The details sidebar shows the
selected row, method-specific metadata and key actions. Live inspection
runs the existing metadata action off the UI thread and discards stale
results when the selection changes. The session protocol mounts an unlocked vault or closes the selected session.

Both close-all actions target the displayed tracked sessions after five
seconds. Close All requests normal session closes. FORCE Close All checks
the current inventory again and asks the storage backend to force close.
Escape or Cancel stops either countdown. Clicking FORCE Close All again
starts the force request immediately. Both actions report failures and refresh the inventory.

The core creates `~/.lurker/run/` for user operations and
`~/.lurker/session/` for the optional list. Both paths use the account
home. A change to the process `HOME` cannot hide a live mount or split the
list between the CLI and Desktop. An elevated CLI drops privileges before
it lists or updates the caller's records. Desktop applies helper updates
in the login process. User records never grant authority.

Root operations use `/run/lurker-run/0/` on Linux,
`/private/var/run/lurker-run/0/` on macOS and `/var/run/lurker-run/0/` on BSD.
Private directories use mode `0700`. Unsafe paths fail without fallback.
The core checks the boot identity and checks for live mounts before removing
old runtime state. FreeBSD initialization mounts stay in `/var/run/lurker/init/`
so the login user can access them.

## What Lives Where

- Change shared behavior in `lurker-core` first.
- Change syntax in `lurker-core/src/actions` and help in `lurker-cli/src/cli.rs`.
- Change desktop validation/form semantics in `lurker/crates/lurker-desktop/src/logic.rs` and `ui/app-window.slint`.
- Change desktop helper lookup/spawn behavior in `lurker/crates/lurker-desktop/src/helper.rs`.
- Change desktop privilege escalation behavior in `lurker/crates/lurker-helper/src/main.rs`.
- Change cipher profiles only after reading `DIRECTIVES/SPECS/CATALOGS/VAULTS.md`.

## UI Rules

- Derive actions and methods from the shared catalog. Vault and Directory group key and metadata actions into one form each. File lists Encrypt, Decrypt, Recipients and Metadata in that order without group labels. Recipients offers Export and Set. Utilities collects Scramble, Shredder, Generate, Benchmark, Check and Digital Signature. Digital Signature offers Sign and Verify for GnuPG and OpenSSL CMS.
- Show supported methods as buttons in every desktop form, with Auto first wherever applicable, followed by VeraCrypt in Vault wherever available. On Linux, LUKS1 appears after clicking a half-width three-dot button. Auto remains the initial choice for actions that offer it, and Create keeps the native method as its initial selection. Vault and Directory use Open and Close throughout the desktop. Vault Open has Mount checked by default. Clearing it requests `--no-mount`. Session rows show Open or Close directly. An unlocked, unmounted vault uses a split Open button with Close in its dropdown. Single and split buttons have the same total width. Create stays in the sidebar. Files use Encrypt and Decrypt. File drop accepts one regular file.
- When a target or credential has multiple types, a split button replaces its label. The arrow selects the type. The main button opens the picker or focuses the input. Clearing the input keeps the selection. **Keyring** and **Combined** show a hint instead of an input and open the menu from the whole button.
- Vault targets default to **Vault File**. Storage credentials default to **Passphrase**. In key operations, **New Passphrase** and **New Keyfile** distinguish the new credential from the current one. File encryption defaults to **Recipient** and decryption to **Private Key** or GnuPG **Keyring**.
- File encryption and decryption label both credential files **Keyfile**. Hints explain that GnuPG reads a passphrase from the first line and OpenSSL CMS accepts a 32-byte AES key or 64 hexadecimal digits. In Combined encryption, GnuPG offers mutually exclusive **Keyfile** and **Passphrase** inputs alongside recipients. OpenSSL CMS accepts the keyfile, passphrase and recipients independently.
- Each credential editor keeps its inactive choices only in the current form. Submit the active choice and clear the credential drafts. Never pass secrets as command arguments. Interactive VeraCrypt key operations run the shared action in an unprivileged desktop worker with a private terminal. Only explicit user replies go to the console.
- Hide hardcoded expert defaults instead of exposing more knobs.
- Derive create choices from the core's implemented capabilities and use the native OS default. Directory targets hide size and generic cipher fields; fixed native profiles hide alternate ciphers. Show keyfiles and physical-device creation only where the backend supports them.
- Vault creation lists stable writable filesystems for the destination method and target type. Show the native default first. Check installed prerequisites off the UI thread without elevation or device enumeration. Keep unavailable choices disabled with a reason. Never substitute another filesystem for a missing default.
- Show the selector only when the OS supports both modes for the selected LUKS or VeraCrypt file action. The form offers both compatible modes regardless of process privileges. It explains incompatible options and preserves explicit choices. The backend checks the caller and required tools on submission. Use the session owner for close. Other methods, devices and maintenance have no mode selector.
- The sidebar stays charcoal in both themes. The appearance button toggles Light and Dark. Its menu also offers System, which follows desktop changes. Dark is the default and fallback. Save only the explicit appearance choice in `$HOME/.config/lurker/appearance` and preserve the current form when switching themes.
- Keep the custom Slint controls unless you re-verify text zoom behavior.
- `lurker/crates/lurker-desktop/build.rs` intentionally uses Slint `material`. Preserve runtime text zoom and layout.

## Sync Rules

When changing create cipher profiles or create-time crypto defaults, update all of:

- `lurker/crates/lurker-core/src/workflow.rs`
- `DIRECTIVES/SPECS/CATALOGS/VAULTS.md`
- `README.md` if user-visible behavior changed

If you add or remove a supported create cipher, also update:

- `lurker/crates/lurker-core/src/model.rs`
- `lurker/crates/lurker-cli/src/cli.rs`
- `lurker/crates/lurker-desktop/src/logic.rs`
- `lurker/crates/lurker-desktop/ui/app-window.slint`

See the [workspace and native verification specs](../TEST_SUITES/README.md).

## macOS Rules

- Use `/usr/bin/hdiutil` for Apple disk-image encryption, attach, detach, and structured discovery.
- VeraCrypt unmount must first use `/usr/sbin/diskutil unmount` to reject busy filesystems; some VeraCrypt builds force-detach internally.
- The existing Generate button must use system randomness, with no fixed example password fallback.
- Prefer the packaged native VeraCrypt backend under `Contents/Helpers` or the private CLI layout. The default VeraCrypt build uses native macFUSE/kext. Network-based FUSE-T code is retained for historical development, but product packages reject that variant. Use local FUSE-T FSKit for gocryptfs, CryFS and Cryptomator. gocryptfs uses the [versioned FUSE-T helper](../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes) selected for the release. Optional inner-filesystem adapters may additionally require separately installed macFUSE or native filesystem extensions; they do not replace the encryption transport. Diagnose each missing prerequisite explicitly.
- Passphrases travel over stdin only. hdiutil uses a NUL terminator; VeraCrypt uses a newline. Reject embedded NUL/newline characters and preserve spaces.
- The desktop still invokes lurker-helper, never the CLI; macOS helper requests run in the login user session without Linux escalation.
- Reject LUKS on macOS and Apple images on Linux with platform-specific errors. The macOS create routes accept files, directories, non-startup data disks and partitions for Apple Encryption and qualified VeraCrypt external GPT data partitions. Physical VeraCrypt requires an administrator-controlled private engine before its native authorization service can run; bind native/GPT/hardware identities and refuse internal/system/whole/mounted/reserved targets. Its initial physical inner filesystem is exFAT; file-only foreign-filesystem adapters remain separate. See `lurker/native/macos/veracrypt-partitions.md`. Native APFS data-volume setup uses `/usr/sbin/diskutil`. Separate startup-volume FileVault management is not planned.
- Mac file creation stages in a private same-directory folder, publishes atomically, and refuses to overwrite attached images. Apple NTFS/ZFS creation wraps an identified zero-only native virtual disk using the fixed `workflow.rs` AES-256 profile, then formats the authenticated device. Filesystem sessions journal Apple-versus-VeraCrypt crypto ownership and image/device/mount identities before writable operations. Close the filesystem or export its recorded sole-vdev ZFS pool before normal hdiutil detach. See the [Apple filesystem prerequisites](../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md).
- macOS backend discovery includes attached encrypted images belonging to the current user and VeraCrypt volumes, including those mounted outside Lurker. Unmount is always scoped to one identified encrypted container.
- See the [macOS native checks](../TEST_SUITES/WORKSPACE.md) for disposable container verification.
