# Lurker architecture

## Product Model

Lurker protects vaults, directories and individual files. The CLI and desktop share the [39 actions](../../docs/actions.md), routing, credential rules and storage workflows.

- `lurker`: CLI for terminal/scripting use
- `lurker-desktop`: Slint desktop app with Vault, Directory, File and Shredder tabs

Both frontends share `lurker-core`. Desktop privilege escalation goes through `lurker-helper`.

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

Use one shared core and reusable backend integrations with small OS-specific adapters. Share upstream encryption code and backend policy; isolate native mounts, devices, authorization and discovery. All six Linux distributions use the same Linux integration code, with differences handled through packaging and demonstrated tool capabilities. Do not copy entire workflows per OS or reimplement encryption primitives. The [host profiles](../ENVIRONMENT_SETUP/HOSTS.md) identify the native build and test targets.

Bundled third-party engines replace a separately installed VeraCrypt requirement as their native package is qualified. System facilities provide kernel crypto, host filesystem interfaces and native Apple/BSD formats. Elevated code must execute only administrator-controlled backend paths; development backend overrides are unprivileged. macOS FUSE is installed separately.

Use the [development policy](DEVELOPMENT.md), [environment setup](../ENVIRONMENT_SETUP/README.md), [build and packaging](../BUILD_AND_PACKAGING/README.md) and [test suite](../TEST_SUITES/README.md) for native work.

## Workspace Map

See the [repository layout](../../docs/usage.md#repository-layout) and
[directory backend supervision](FOLDER_SUPERVISION.md).
The [Linux userspace study](../../docs/research/linux-userspace.md) describes
earlier validation.

The application is in `lurker/`. It includes the Rust workspace and the
native adapters, patches and headers that implement OS support.
`tools/` contains the development tools.

The installed wheel provides `lurker-env`, `lurker-build` and `lurker-test`.
Setup and Build use the prerequisite and packaging scripts from the selected
source revision. The tool and product revisions can differ. Test Suites use
the checks bundled with the tool and the supplied packages. They do not
check out or rebuild Lurker.

- `lurker/crates/lurker-core`
  - `src/file_crypto/`: login-user single-file age, GnuPG, and OpenSSL CMS workflows with private output staging
  - `src/shredder.rs`: [single-file overwrite and deletion](CATALOGS/FILES.md#shredder) as the current user
  - `src/folder.rs`: shared gocryptfs/CryFS/Cryptomator lifecycle, fixed profiles, private backend discovery and identity-checked sessions. Directory engines normally run as the login user. DragonFly Go/Cryptomator retain that identity while the existing authorized helper owns native mount/unmount. DragonFly CryFS runs its trusted engine as root with upstream memory locking and stock inherited-FUSE descriptors; `folder/openbsd.rs` supplies OpenBSD's native CryFS confinement. Both authorized CryFS routes reuse `folder/publication.rs` for caller-owned publication from private initialization.
  - `src/bsd.rs`, `src/bsd/`: shared BSD file-container lifecycle with FreeBSD GELI and PEFS, NetBSD CGD, OpenBSD CRYPTO and RAID1C, and DragonFly LUKS1. FreeBSD and OpenBSD use the private VeraCrypt engine. DragonFly VeraCrypt uses the private `tcplay` wrapper and native device mapper.
  - `src/bsd/physical.rs`, `src/bsd/physical/`: physical-device identity and lifecycle using the same native session journal. FreeBSD GELI/VeraCrypt validate GEOM topology, GPT identity and disk serial; NetBSD CGD validates GPT wedge geometry/UUID and keeps mandatory recovery parameters under `/var/db/lurker-cgd/`. OpenBSD CRYPTO/RAID1C use checked whole disks, while VeraCrypt uses checked data partitions. DragonFly LUKS1/VeraCrypt use native GPT partition geometry and storage UUIDs. Physical providers are never treated as owned vnode leases. Final native package/matrix qualification remains separate from adapter implementation.
  - `src/bsd/freebsd/guardian.rs`: independently journaled external native LKL guardian ownership and saved-context RPC. Close/recovery first verifies the exact original source, private lease, live peer and owned mount; live released-clean proof precedes crypto/file-provider detach and terminal retirement follows it. Writable GELI and private VeraCrypt XFS/Btrfs file containers and inspected data partitions use this persisted route, retaining source/provider/physical-proof and live-completion checks. Status discovery alone never authorizes detach.
  - `src/api.rs`: shared serde command/response types
  - `src/model.rs`: enums such as `VolumeType`, `CreateCipher`, `SourceKind`
  - `src/credentials.rs`: password/keyfile exclusivity and keyfile validation
  - `src/actions/` holds the shared catalog, parser, routing, maintenance and migration logic
  - `src/keyslots.rs`: Linux LUKS keyslot inspection, addition and authenticated removal
  - `src/workflow.rs`: source of truth for hardcoded crypto profiles and Linux workflow dispatch
  - `src/macos.rs`: hdiutil/VeraCrypt file-container workflows and native volume discovery
  - `src/macos/apfs.rs`: diskutil APFS encrypted data-volume lifecycle for image files and external partitions
  - `src/linux_workflow.rs`: Linux create/mount/unmount implementation
  - `src/vault_modes.rs` defines regular-file eligibility, prerequisite checks and the non-secret helper preflight.
  - `src/userspace.rs` manages Linux login-user file workflows and private sessions. The LUKS integration in `src/userspace/luks.rs` remains gated pending qualification.
  - `src/size.rs`: shared size validation
  - `src/linux.rs`: mapper naming, path resolution, mountinfo parsing, target detection
  - `src/system.rs`: tool discovery, subprocess execution, privilege-aware context
  - `src/output.rs`: structured human-facing output
- `lurker/crates/lurker-cli`
  - `src/cli.rs`: help, terminal authorization and core dispatch
  - `src/main.rs`: parse -> run core
- `lurker/crates/lurker-helper`
  - `src/main.rs`: desktop helper; reads `CommandAction` or restricted `Maintenance` JSON on stdin and writes `OperationResponse` JSON on stdout
  - Privileged Linux/BSD requests use a trusted helper and one authorization broker. A graphical session prefers `pkexec`. On Linux, a display without a terminal, session bus address, runtime directory, session ID or session manager prefers trusted `sudo -n` when installed. These environment hints grant no authority. Without a TTY, `sudo -n` uses existing authorization without prompting. The helper never retries a request through another broker. Login-user directory engines and macOS operations run directly.
  - BSD `list-native` uses the same authorization boundary to expose the native session namespace without making its root-owned registry readable. OpenBSD includes that caller's authorized CryFS records; other login-user directory rows are merged separately by the desktop.
- `lurker/crates/lurker-desktop`
  - `src/main.rs`: UI callbacks, zoom state, background threading, refresh flow
  - `src/logic.rs`: form validation and conversion into shared commands
  - `src/helper.rs`: helper discovery and process launch
  - `ui/app-window.slint`: main window

### Development tools

- `tools/build/backends/build-dragonfly-tcplay.py`: verifies and builds the pinned DragonFly userspace `tcplay` sources, then stages the private wrapper and notices for `tools/build/packaging/stage-unix.py`.
- `tools/build/packaging/build-macos-backends.py`: pinned native VeraCrypt/wx build and audited private dependency staging; compatible FUSE remains external
- `tools/build/backends/build-folder-backends.py`, `tools/build/backends/build-cryptomator.py`: pinned private directory engines and a private Cryptomator Java runtime
- `tools/qa/cases/test-backends.py`: CLI conformance using private `/tmp` fixtures, PTY passwords and retained JSON evidence
- `tools/build/packaging/build-macos-dmg.py`: native release app bundle and drag-to-Applications DMG packaging; helper stays beside the desktop executable inside `Contents/MacOS`
- `tools/build/backends/build-linux-userspace.py`: builds only the private VeraCrypt userspace transport and creator from verified sources, without installation or elevation. `tools/environment/scripts/build-host-filesystem.py` separately builds the administrator-installed LKL filesystem prerequisite, applying the pinned Linux stable and integration patches. The current builders produce separate artifacts.
- `docs/research/linux-userspace.md`: stock VeraCrypt/FUSE distinction, Linux privileged/unprivileged comparison, security findings, implementation lessons, validation evidence and open hardening work

## Core Invariants

- Use native OS facilities or [private userspace helpers](CATALOGS/PLATFORMS.md#integration-and-release-requirements)
  for formatting, mounting and closing filesystems. Host kernel features,
  device access and mount authorization remain OS responsibilities.
- Keep vault operations on the target OS. Exclude guest VMs, microVMs, WSL
  and network filesystem transports, including loopback SMB, NFS and SSHFS.
  Local FUSE, FSKit and embedded LKL are eligible. A VM may be the test host.
  Paid-only and time-limited trial routes remain excluded.

- **The product goal is Create + Read/Write for every targeted OS/filesystem pair.** Cannot create, cannot mount, or can only read does not complete that goal. An available reader remains usable through ordinary mount.
- **There is one mount action and one unmount action.** Do not add a user-selectable read-only/read-write mode, CLI flag, API option or desktop toggle. Ordinary mount uses read/write when an eligible filesystem/driver route supports it; otherwise it automatically uses the available read-only route, without an additional warning, prompt or special notice. Preserve the access restriction at every applicable layer. Creation still requires a writable route. Document reader-only capability in support tables; do not disable an existing reader merely because it cannot satisfy Create + Read/Write.
- Use the [filesystem catalog](CATALOGS/FILESYSTEMS.md) for encrypted volumes. Apply [folder backing limits](CATALOGS/FOLDERS.md#backing-filesystem-limits) separately.
- Qualify filesystem support with the ordinary create, mount, write, normal close, reopen, verify, append and reopen flow. Research establishes the expected filesystem/driver capabilities; a successful representative Lurker flow with no discovered blocker can fulfill that expectation without an exhaustive filesystem-feature audit. Record every shortcoming against Create + Read/Write, including any historical promise limited to imports or reading.
- Use the [filesystem qualification benchmark](../TEST_SUITES/SUPPORT.md) when assessing support.
- Use the [device adapter scope](CATALOGS/VAULTS.md#physical-device-setup-scope) for current device routes. Qualify each route separately. BSD physical providers use the identity-checked session journal without vnode detach ownership.
- Container defaults: Linux `luks` (LUKS2), macOS `apple`, FreeBSD `geli`, NetBSD `cgd`, OpenBSD `softraid`, DragonFly `luks1`. Explicit Linux `luks1` preserves its compatible PBKDF2 profile. Directory backends are explicit selections with no size or generic cipher option.
- Apple image encryption is fixed AES-256 at the disk-image layer, with APFS by default and native host-tool routes for explicit exFAT/ext4/NTFS/ZFS. Its profiles remain in `workflow.rs`; it is distinct from FileVault and native APFS-volume encryption.
- Supported create ciphers: `aes`, `serpent`, `twofish`.
- Create cipher matters only on create. Mount/unmount detect existing volumes.
- Linux create defaults to `btrfs`; macOS Apple images default to APFS and VeraCrypt to exFAT. CLI file-container creation can select an alternate inner filesystem with `--filesystem` where its native adapter and installed tools support it. Native APFS encryption remains APFS-only; directory formats have no inner-filesystem selector.
- Linux Btrfs mounts use `compress=zstd`.
- OpenBSD mounts writable FFS synchronously on CRYPTO, RAID1C, and VeraCrypt. Filesystem repair remains a manual native operation.
- VeraCrypt tags are unsupported.
- Do not implement VeraCrypt authentication requiring a password and keyfile together: losing either required credential can lose access to the data. This decision does not prohibit keyfile-only authentication; see the authentication decision in `CATALOGS/VAULTS.md`.
- The desktop app never invokes the installed CLI binary. Check helper capability flags before sending keyfile or keyslot requests so older helpers cannot ignore credential fields.
- The helper is an implementation detail for desktop privilege escalation. Protocol 3 covers directory-backend capability negotiation. Directory engines normally run as the login user even when an older request supplies the default privileged mode. PEFS and OpenBSD CryFS use native authorization. OpenBSD CryFS confines vault/state I/O to the invoking account, regains root only for native FUSE setup, and permanently drops privilege before filesystem initialization. Its supervisor and per-caller session registry remain root controlled. Privileged operations require the protocol-3 trusted-tool capability, including plain password requests. Protocol 2 remains accepted only for compatible login-session credential operations. Additive capabilities require supervised directory lifecycle (`folder_supervision_protocol: 1`), owned Linux loop leases (`linux_loop_lease_protocol: 1`), OpenBSD mirror members (`raid1c_members`), authorized BSD native discovery (`native_volume_listing: 1`), macOS Cryptomator underlay fencing (`cryptomator_fence_protocol: 1`), and DragonFly caller-owned directory lifecycle hooks (`dragonfly_directory_protocol: 1`). The Cryptomator fence contract also gates every macOS Auto request so source/session detection cannot bypass an older helper's missing protection. FreeBSD uses the additive `cryptomator_managed_close_protocol: 1` capability for explicit Cryptomator and every Auto request, preventing an older helper from applying generic teardown to a managed JVM session before format/session detection. For native guardian sessions, require protocol 3 and version 1 of `freebsd_native_guardian_protocol` or `macos_native_guardian_protocol` on the corresponding OS. Selecting the DragonFly VeraCrypt filesystem requires `dragonfly_veracrypt_filesystem`. Check these capabilities before sending the request.
- File-backed create uses same-directory temp files, atomic no-clobber publication without force, and atomic rename with force.
- Privileged Linux mounts use cryptsetup-managed `lurker_*` mappings; creation uses the packaged restricted private VeraCrypt creator. Its path and every ancestor must be administrator-controlled before elevated execution.
- Linux userspace contract 5 pairs private crypto transport 4 (persistent source-inode locks and backing-file barriers) with filesystem helper protocol 5 (sticky I/O failure and explicit shutdown acknowledgements). New create/mount requests must negotiate contract 5. A known failure or malformed shutdown record retains the encrypted image and session; automatic journal recovery is only for an absent acknowledgement after a crash. Owned protocol-4 sessions can still close without installed backend executables. Drain legacy sessions before component upgrades.
- Unprivileged Linux supports VeraCrypt regular files, with the same cipher profiles and Btrfs/zstd default. It never invokes sudo, pkexec, mount, losetup, or device-mapper. No fallback to elevation is permitted.
- The unprivileged crypto helper exposes a FUSE image. The filesystem helper `lurker-fs` runs Linux filesystem code inside LKL. It may ship with Lurker or come from a separate package. Both run as the login user. Standard user FUSE mounting uses the system's existing fusermount3 helper.
- Linux login-user LUKS sessions require helper protocol 3, vault mode protocol 2 and `luks_session_protocol` version 2. This identifies the private session format for recovery. It grants no eligibility for new vaults. VeraCrypt readiness and protocol versions do not authorize a LUKS session.
- Linux helper protocol support and installed prerequisites are separate. `capabilities --userspace-readiness` reports `userspace_backend_ready` and its error only for a login-user query; ordinary or administrator capability queries do not execute configured probes. The desktop checks explicit readiness failures before sending create/mount secrets. Missing backend executables do not block closing an owned session through its existing processes and fusermount.
- Old commands without `privilege_mode` retain the original default. Imported active rows without authority information report `unknown`. A session observation alone grants no authority. The desktop requests `vault-plan` protocol 2 before sending credentials for file vault creation, open and mount. It checks a single bounded response for the displayed mode, build version, method, operation, create cipher, credential class and filesystem. A stale helper or changed plan fails before credential delivery. A failed authorization ends that attempt. macOS uses its native user-session route, including APFS encrypted files and external data partitions.
- Userspace state belongs to the current uid in a private runtime directory. Record source device/inode, mount IDs, and process start time; never close a replaced mount or reused process. Drain the filesystem before closing its crypto image. Preserve recoverable sessions on busy/failed unmounts.
- New BSD/macOS external LKL routes require a live, correlated completion contract before admission. A persisted `drained` record and released file lock are supporting evidence, not sufficient success authority: final status sync/close can fail while valid-looking bytes remain visible. The external guardian must verify its owned worker's successful exit and all required source/status/mount identities before a positive reply; missing, failed or stale completion retains crypto and session state. Fence new leased sessions from legacy helpers before launching the worker.
- Probe LUKS metadata before open; authenticate VeraCrypt during open instead of probing encrypted headers without a password.
- Register mapper cleanup only after a successful open, so failed duplicate operations cannot close an existing mapping.
- Keep observed read-only state and native write-protection checks for capability reporting, safe teardown and detection of an unexpected writable-mount downgrade. These internal checks do not define a user-selectable read-only mode.
- Block-device create is destructive and requires force.

## Request Flow

- Both frontends parse `Request`, supply credentials separately and dispatch the resulting `Route`. File operations run as the current user. Storage operations retain typed `CommandAction` validation.
- Desktop authorization uses the private helper. The helper reparses maintenance requests, checks absolute paths and restricts execution to actions that require authorization. The unlock protocol distinguishes open-only requests from mount and explicit forced close from normal teardown.
- Active volume listing comes from `lurker_core::list_active_volumes()`, which scans `/dev/mapper/lurker_*` and correlates mountinfo on Linux, merged with private directory sessions. BSD native volumes come from their identity-checked registry and native mount tables. The ordinary-user desktop obtains those private native records through authorized `lurker-helper list-native`, separately from its own folder sessions; root's unrelated folder registry is excluded. On macOS it reads hdiutil plists and VeraCrypt verbose listings, showing the user's attached encrypted disk images and VeraCrypt volumes

## What Lives Where

- Change shared behavior in `lurker-core` first.
- Change syntax in `lurker-core/src/actions` and help in `lurker-cli/src/cli.rs`.
- Change desktop validation/form semantics in `lurker/crates/lurker-desktop/src/logic.rs` and `ui/app-window.slint`.
- Change desktop helper lookup/spawn behavior in `lurker/crates/lurker-desktop/src/helper.rs`.
- Change desktop privilege escalation behavior in `lurker/crates/lurker-helper/src/main.rs`.
- Change cipher profiles only after reading `DIRECTIVES/SPECS/CATALOGS/VAULTS.md`.

## UI Rules

- Derive tab actions, order and grouping from the shared catalog. Expose only the methods appropriate for the selected tab and host. File drop accepts one regular file. Clear submitted secrets and never pass them as command arguments.
- Hide hardcoded expert defaults instead of exposing more knobs.
- Derive create choices from the core's implemented capabilities and use the native OS default. Directory targets hide size and generic cipher fields; fixed native profiles hide alternate ciphers. Show keyfiles and physical-device creation only where the backend supports them.
- Vault creation and migration list stable writable filesystems for the destination method and target type. Show the native default first. Check installed prerequisites off the UI thread without elevation or device enumeration. Keep unavailable choices disabled with a reason. Never substitute another filesystem for a missing default.
- Select the login-user route for eligible Linux VeraCrypt files when the helpers are ready. Never retry a failed credential or operation with elevated privileges. Close using the owning session. The UI has no privilege selector.
- The sidebar stays charcoal in both themes. The appearance button toggles Light and Dark. Its menu also offers System, which follows desktop changes. Dark is the default and fallback. Save only the explicit appearance choice and preserve the current form when switching themes.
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
- Prefer the packaged native VeraCrypt backend under `Contents/Helpers` or the private CLI layout. The default VeraCrypt build uses native macFUSE/kext. Network-based FUSE-T code is retained for historical development, but product packages reject that variant. Use local FUSE-T FSKit for gocryptfs, CryFS and Cryptomator. gocryptfs uses the qualified FUSE-T 1.2.9 helper. Optional inner-filesystem adapters may additionally require separately installed macFUSE or native filesystem extensions; they do not replace the encryption transport. Diagnose each missing prerequisite explicitly.
- Passphrases travel over stdin only. hdiutil uses a NUL terminator; VeraCrypt uses a newline. Reject embedded NUL/newline characters and preserve spaces.
- The desktop still invokes lurker-helper, never the CLI; macOS helper requests run in the login user session without Linux escalation.
- Reject LUKS on macOS and Apple images on Linux with platform-specific errors. The macOS create routes accept files, directories, native APFS external partitions and qualified VeraCrypt external GPT data partitions. Physical VeraCrypt requires an administrator-controlled private engine before its native authorization service can run; bind native/GPT/hardware identities and refuse internal/system/whole/mounted/reserved targets. Its initial physical inner filesystem is exFAT; file-only foreign-filesystem adapters remain separate. See `lurker/native/macos/veracrypt-partitions.md`. Native APFS data-volume setup uses `/usr/sbin/diskutil`. Separate startup-volume FileVault management is not planned.
- Mac create stages in a private same-directory folder, publishes atomically, and refuses to overwrite attached images. Apple ext4/NTFS/ZFS creation wraps an identified zero-only native virtual disk using the fixed `workflow.rs` AES-256 profile, then formats the authenticated device. Filesystem sessions journal Apple-versus-VeraCrypt crypto ownership and image/device/mount identities before writable operations. Close the filesystem or export its recorded sole-vdev ZFS pool before normal hdiutil detach. See the [Apple filesystem prerequisites](../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md).
- macOS active volume listing includes attached encrypted images belonging to the current user and VeraCrypt volumes, including those mounted outside Lurker. Unmount is always scoped to one identified encrypted container.
- See the [macOS native checks](../TEST_SUITES/WORKSPACE.md) for disposable container verification.
