# Cross-platform implementation plan

Status: implementation plan, recorded 2026-11-14. This document records the approved scope and acceptance gates. Current implementation and qualification results are tracked in `DIRECTIVES/PLAN/CROSS_PLATFORMS_STATUS.md`; the baseline below is historical. `DIRECTIVES/LLM/ENCRYPTION.md` remains authoritative for backend selection and crypto profiles.

The [DragonFly BSD VeraCrypt implementation plan](DRAGONFLY_VERACRYPT.md) covers the planned `tcplay` route and its native release gates.

## 1. Required outcome

Build Lurker so users do **not** need a separate VeraCrypt installation on Linux or macOS. Bundle the necessary VeraCrypt-derived backend, supporting libraries and notices with Lurker. Aim for the same arrangement on the selected BSD platforms, FreeBSD and OpenBSD, where native builds and filesystem integration prove feasible.

**macOS FUSE is an accepted external dependency.** Use **macFUSE/kext** for VeraCrypt and local **FUSE-T/FSKit** for gocryptfs, CryFS and Cryptomator. Use the qualified 1.2.9 helper for gocryptfs. Users install the required runtime separately; bundling encryption engines does not remove that requirement. Do not make a new FUSE implementation, automatic FUSE installation or an in-house FSKit bridge a prerequisite for delivering this plan.

The broader distribution policy is:

- Wrap facilities supplied by the OS when that is the practical native interface: Apple disk images, BSD disk-encryption facilities, host mounts and device discovery.
- Bundle selected third-party encryption backends aggressively when users would otherwise need to install another application. A private executable is a valid bundled backend; standalone distribution does not require linking all encryption code into Rust.
- Deliver the CLI and Slint desktop over the same core and backend implementations. The desktop continues to invoke the internal helper, never the CLI.
- Support transparent, writable encrypted storage during a user session. Applications should use the mounted filesystem directly, without extracting and repacking archives.
- Close storage cleanly during normal session/shutdown handling. Do not promise that sudden power loss flushes pending writes, that shutdown hooks always run, or that mounted encryption protects plaintext from the logged-in account.

This changes the future dependency policy, not the approved cipher profiles. Before code changes adopt bundled discovery, update the current system-binary rules in `AGENTS.md` and `DIRECTIVES/LLM/CODEBASE.md` to describe the new architecture accurately. Preserve current runtime behavior until each replacement passes its acceptance gates.

## 2. Approved backend and physical-device scope

This planning snapshot records the starting integration state: ✅ existing workflow; 🟦 selected for implementation; — outside approved scope. Current packaged CLI qualification is recorded in `DIRECTIVES/LLM/ENCRYPTION.md`, not this historical table.

| Backend / format | macOS | Linux | FreeBSD | DragonFly BSD | NetBSD | OpenBSD |
| --- | --- | --- | --- | --- | --- | --- |
| Apple encrypted disk images | ✅ | — | — | — | — | — |
| LUKS2 | — | ✅ | — | — | — | — |
| VeraCrypt | ✅ | ✅ | 🟦 | — | — | 🟦 |
| CryFS stable 1.x | 🟦 | 🟦 | — | — | — | — |
| gocryptfs | 🟦 | 🟦 | 🟦 | — | — | — |
| GELI | — | — | 🟦 | — | — | — |
| CGD | — | — | — | — | 🟦 | — |
| softraid CRYPTO / RAID1C | — | — | — | — | — | 🟦 |
| PEFS | — | — | 🟦 | — | — | — |
| Cryptomator | 🟦 | 🟦 | — | — | — | — |
| LUKS1 | — | 🟦 | — | 🟦 | — | — |

See the [current scope and planned integration batches](../LLM/ENCRYPTION.md#planned-integration-batches) for approved additions to this snapshot. The DragonFly VeraCrypt file-container route is covered by the dedicated plan above. The [single-file CLI plan](FILE_ENCRYPTION.md) covers age, GnuPG and OpenSSL CMS. EncFS, fscrypt, OpenZFS, plain dm-crypt, Loop-AES, TCG Opal, commercial-only backends, encrypted archives, backup tools and rclone crypt remain excluded. LUKS may use dm-crypt internally.

Physical-device encryption setup is in scope wherever feasible on Linux, macOS, FreeBSD, DragonFly BSD, NetBSD and OpenBSD. The current product implements device creation on Linux. Qualify native device setup separately for each applicable backend and OS before exposing it.

On macOS, the scope includes native APFS data-volume setup via `diskutil`. The earlier FileVault name referred to this integration; separate startup-volume FileVault management is not planned. The existing `hdiutil` encrypted-image workflow remains a separate backend. See the current scope in `DIRECTIVES/LLM/ENCRYPTION.md`.

## Backend implementation choices

| Backend | Delivery and integration approach | Host requirements / qualification |
| --- | --- | --- |
| Apple images | Wrap OS `hdiutil` and `diskutil`; no bundled replacement | macOS; existing file-only and busy-unmount rules |
| Linux LUKS2/LUKS1 | Keep cryptsetup orchestration; declare package dependencies, consider private portable tooling separately | Host kernel/device-mapper, filesystem tools and explicit privilege boundary; prefer LUKS2 for new Linux storage |
| VeraCrypt | Build a pinned console/backend executable into Lurker; retain separate Linux creator and unprivileged contracts | Linux kernel route or existing FUSE/LKL route; macOS external FUSE; BSD native qualification |
| gocryptfs | Bundle a pinned native executable; use its documented CLI interface | Linux FUSE; qualify macOS beta and FreeBSD basic support, permissions and application semantics independently |
| CryFS | Bundle stable 1.x executable and dependency closure; prefer supported static dependency builds where practical | Linux/macOS FUSE; do not adopt the Rust 2.0 alpha through this plan |
| Cryptomator | Bundle a small private Java helper using CryptoFS and a reduced private Java runtime | Linux/macOS mount provider; complete create/credential/lifecycle API required, not just CLI unlock |
| GELI | Wrap FreeBSD base tools and file-backed device attachment | Native kernel support, authorization and ordered teardown |
| CGD | Wrap NetBSD base tools and file-backed device attachment | Native kernel support, authorization and ordered teardown |
| softraid CRYPTO / RAID1C | Wrap OpenBSD `bioctl` and native file-backed device facilities | Native kernel support, exact layout/credential qualification and root-authorized mounts |
| PEFS | Wrap utility with a matching kernel-module package | Kernel/OS version compatibility; qualify directory and optional login integration |
| DragonFly LUKS1 | Wrap the OS's native cryptsetup implementation after qualification | Verify actual version, local patches, profiles, file attachment and filesystem behavior; no copied Linux binary |

The implementation must not assume every backend supports password changes, keyfiles, keyslots, tags, every cipher family or the same filesystems. Advertise only the operations demonstrated for that backend/OS combination. Never pass Linux LUKS2/Argon2id options to LUKS1 or map LUKS/VeraCrypt profiles onto folder formats.

Expose one mount/unmount action, without a user-selectable RO/RW mode. The goal
is creation and writable use. Ordinary mount uses read/write when an eligible
filesystem/driver route supports it, otherwise it automatically uses the
available reader without an additional warning, prompt or special notice.
Creation requires writable support. Document reader-only capability separately;
do not disable it merely because it cannot complete the creation-and-write goal.
The README filesystem benchmark uses VeraCrypt or native OS disk/container
encryption. Directory-engine backing restrictions are separate; routine host
prerequisites alone do not lower a filesystem cell.

Keep upstream formats interoperable. Do not invent Lurker-specific cryptography, modify format primitives, or make another implementation unable to open the storage merely to simplify integration. Retain normal-volume VeraCrypt AES/Serpent/Twofish, SHA-512, PIM 0 and password-or-keyfile policy.

## Shared architecture

### Reuse boundaries for platform implementers

The architecture is **one shared core, reusable backend integrations, and small OS-specific adapters**. Five KVM OS implementation targets do not mean five encryption implementations. These are implementation rules for future agents, not a description of a completed refactor.

| Layer | Shared responsibility | Platform-specific responsibility |
| --- | --- | --- |
| Product and core | CLI/desktop command model, validation, credential policy, capability contracts, lifecycle state machine, error categories and recovery rules | Presentation of capabilities actually available on that host |
| Encryption backend | Upstream format/crypto implementation, backend-specific argument/protocol construction, credential transport and profile validation where semantics match | Necessary upstream build options and narrowly scoped integration patches |
| OS adapter | Common attach/open/mount/close contract and resource-ownership rules | Device attachment, filesystem mounting, authorization, mount/device discovery, process identity and native session hooks |
| Build and packaging | Source pins, checksums, patch provenance, backend build recipes and dependency inventory | Target compilation, package dependencies/layout, ABI/library resolution, signing and kernel/FUSE prerequisites |

For example, VeraCrypt's upstream encryption engine is reusable across selected Linux, macOS, FreeBSD and OpenBSD integrations. Build it for each target and adapt attachment/mounting; do not reimplement AES or duplicate an entire Lurker workflow per OS. Linux's kernel cryptsetup route, Linux's unprivileged FUSE/LKL route and macOS's FUSE/disk-image route remain distinct execution adapters beneath that shared backend policy. Reusable source does not mean the same executable runs on every OS.

Native facilities remain OS-specific: GELI on FreeBSD, CGD on NetBSD and softraid crypto on OpenBSD need separate adapters. They should still use the common command, credential, capability, session and error contracts. Similar lifecycle steps do not make their formats, KDFs or credential operations interchangeable.

All six Linux distributions use the **same Linux integration code**. Handle dependency names, package layouts and library/tool versions in build/packaging metadata and capability probes. Do not fork crypto behavior into Arch/Ubuntu/openSUSE/Fedora/Debian/Gentoo implementations. A demonstrated tool incompatibility may need a narrow, tested version/capability adaptation; distribution name alone is not a reason for a separate workflow.

When adding another platform:

1. Read the existing shared and backend-specific implementations first. Extract genuinely common behavior with regression coverage rather than copying a platform workflow into a new file wholesale.
2. Keep domain types and backend policy in `lurker-core`; put native operations behind explicit adapter boundaries. Keep OS-specific imports and conditional compilation at those boundaries instead of scattering platform branches through frontend and credential code.
3. Share each backend's profile/command builders where its native interface has the same semantics. Keep OS-specific flags and filesystem decisions explicit; never hide meaningful differences behind an abstraction that silently ignores unsupported options.
4. Reuse the backend source pin and common patches across targets where compatible. Keep unavoidable target patches small and documented; avoid maintaining independent platform forks without a demonstrated need.
5. Run shared contract/conformance tests against each adapter, plus native lifecycle tests and packaging checks. A successful adapter on one OS is not proof that another OS's mounts, privileges or recovery behave identically.
6. Expose unsupported operations through capabilities. Do not manufacture feature parity by weakening safety rules, adding an unapproved backend/OS pair, or changing an existing format/profile.

Container interoperability also depends on the inner filesystem: sharing VeraCrypt support does not make a Linux-created Btrfs container mountable on macOS. Report filesystem support separately from encryption-format support. Directory backends likewise require their own cross-platform filename, permission and locking qualification.

### Backend discovery and capabilities

Introduce a backend registry in `lurker-core`, with per-platform adapters. Each entry describes supported source types, operations, credentials, filesystem choices, privilege route, runtime prerequisites and implementation version. Keep supported profile choices hardcoded; build manifests are provenance/dependency data, not user-editable crypto policy.

Resolve tools per requested operation. Refactor the current global `ToolPaths` assumptions so a missing cryptsetup does not prevent an unrelated directory backend or Apple image from working. Distinguish: unsupported on this OS; selected but not implemented; bundled component missing/incompatible; external FUSE/kernel prerequisite missing; operation needs authorization.

Extend helper capability negotiation before introducing new requests. Old helpers must reject unsupported fields/operations rather than ignore them or fall back to a more privileged route. Keep CLI and desktop capability results consistent. The UI should expose usable operations and concise remedies, without presenting internal build details as ordinary user choices.

### Private component layout

Use a platform-specific private directory, for example `libexec/lurker/backends/` on Unix packages and `Lurker.app/Contents/Helpers/` on macOS, with app-private libraries/frameworks and runtime assets alongside it. Preserve a compatibility resolver for the existing Linux userspace helper layout while migrating.

Invoke exact resolved paths, never construct a shell command. Prefer packaged backends over PATH and separately installed applications. Development overrides must be explicit and unprivileged. Elevated operations may execute only components from an administrator-controlled installation with safe path ownership; never elevate a user-writable helper, runtime, library search path or environment override.

Version and verify the native helper contract. Record source revision, source archive digest, patch digests, build options, target, linked dependencies and licenses for each shipped backend. Verify downloaded bytes as well as Git revisions and patch cache state. Keep caches in ignored build/cache directories, outside tracked source paths, and reject stale/inconsistent artifacts.

### Credentials and privilege boundaries

Keep passphrases on private stdin/pipes or an equally narrow supported native API. Do not expose them in argv, environment variables, logs, session JSON or temporary files. Preserve backend-specific newline/NUL validation and binary keyfile handling. Bound and redact subprocess diagnostics.

Preserve the Linux unprivileged backend's refusal to run as root. Do not remove that guard to reuse it for privileged creation. Build a separate narrow creator contract where elevated device access is actually necessary. Run regular-file work without elevation where possible, and grant privileged helpers only the operations they need.

Keep existing Linux pkexec/TTY-sudo behavior while developing platform-specific BSD authorization. macOS file-container operations remain in the login user's session; bundling VeraCrypt does not justify elevating the entire desktop. Do not add passwordless sudo rules or broad device permissions.

### Session lifecycle and recovery

Generalize the existing session model without weakening its checks: source identity, owner uid, mount identity, backing device identity, backend version, process identity/start time and current lifecycle stage. Persist only non-secret metadata atomically in a private per-user directory. Lock against duplicate opens and cross-mode attachment.

For layered storage, drain/unmount the application filesystem before closing the decrypted image or detaching the backing device. Use one mount/unmount action without a user-selectable access mode. Use read/write when an eligible filesystem/driver route supports it, otherwise select the available reader automatically and preserve its restriction at every applicable layer, without an additional warning, prompt or special notice. Creation still requires writable support. Preserve busy or partially failed sessions for a safe retry; no routine forced/lazy unmount and no blanket process killing. Track resources acquired by this operation so cleanup cannot close an unrelated pre-existing mount.

Retain existing same-directory staged file creation, private permissions and atomic publication. Directory backends need equivalent failure handling for their configuration/data directories; do not overwrite a partially initialized or existing vault blindly. Never publish a create as successful before its storage is durably initialized and closed.

## Security, licensing and maintenance gates

- Bundling transfers dependency-update responsibility to Lurker. Maintain pinned revisions, artifact hashes, patch review, a dependency inventory and an upstream security-update/rebuild process. Pins establish provenance, not proof of security.
- Preserve the distinction between an ordinary user process and a sandbox. Evaluate process confinement, dump/debugger access, memory locking and swap/hibernation exposure separately; do not claim the existing LKL route implements those protections.
- Review each component's actual license and notices, including VeraCrypt's combined licensing/branding terms, Java modules, CryFS dependencies and Cryptomator/CryptoFS. Publish required corresponding source/build changes. Keep attribution separate from the product's own GPL license text.
- External macOS FUSE is intentional. Do not redistribute or automatically download a FUSE runtime under assumptions that its user-install license also permits commercial embedding. Verify ABI and redistribution boundaries for linked components.
- CryFS crash/full-storage limitations, gocryptfs macOS/FreeBSD maturity, PEFS kernel coupling and DragonFly's native crypto implementation are explicit qualification work, not solved by successful compilation.
- Preserve normal-volume interoperability and credential policy. Never present encryption as a guarantee of authenticated data integrity, safe concurrent access, power-loss recovery or protection from malware using an unlocked account.



See [native setup and packaging](../ENVIRONMENT_SETUP/README.md) and [test qualification](../TEST_SUITES/README.md).
