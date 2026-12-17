# Cross-platform storage behavior

The CLI and Slint desktop use the same storage model in `lurker-core`.
The desktop sends requests to `lurker-helper`. The CLI calls the core directly.
Applications use the mounted filesystem for the duration of the session.
[Single-file encryption](FILE_ENCRYPTION.md) has a separate CLI interface.

## Request routing

[Core dispatch](../../lurker/crates/lurker-core/src/lib.rs) checks credentials and
platform support first. The shared directory workflow handles eligible folder
requests before the OS dispatch. Native directory operations such as FreeBSD
PEFS use the OS adapter. The remaining requests go to the macOS, Linux or BSD
implementation compiled for the target.

| Target | Native storage and private engines |
| --- | --- |
| Linux | The kernel route uses cryptsetup for LUKS and for opening VeraCrypt. VeraCrypt creation uses a private creator. The separate unprivileged file route uses FUSE, private crypto helpers and the LKL userspace helper `lurker-fs`. It refuses root. |
| macOS | Apple disk images use `hdiutil`. Encrypted APFS device operations use `diskutil`. VeraCrypt uses a private backend and native macFUSE with its kernel extension. |
| FreeBSD | GELI uses native device tools. PEFS needs its utility and a matching kernel module. VeraCrypt uses a private build. |
| NetBSD | CGD uses native device tools. |
| OpenBSD | The softraid CRYPTO and RAID1C workflows use `bioctl`. VeraCrypt uses a private build. |
| DragonFly BSD | LUKS1 uses native cryptsetup. VeraCrypt uses the private `lurker-tcplay` implementation. |

Arch Linux, Debian, Fedora, Gentoo, openSUSE and Ubuntu share one Linux
implementation. Dependency names, packaging and installed capabilities can
differ. The [Linux tool resolver](../../lurker/crates/lurker-core/src/system.rs)
requires cryptsetup on the kernel route. It selects the formatter, mount or
unmount tool and the VeraCrypt creator according to the operation.

The [backend matrix](ENCRYPTION.md#approved-backend-scope) distinguishes
selected targets from native CLI coverage. The [device rules](ENCRYPTION.md#physical-device-setup-scope)
define which operations apply to physical media. Support for a file container
alone gives no assurance about a device.

## Formats and access

The product uses upstream storage formats. The backend and OS determine the
available operations, keyslots, credential changes, keyfiles, cipher profiles
and filesystem options. Create profiles are fixed in code. Linux defaults to
LUKS2 for new LUKS volumes. LUKS1 excludes LUKS2 and Argon2id format options.
Use of dm-crypt inside LUKS does not expose plain dm-crypt to users.

The normal VeraCrypt volume profile uses AES, Serpent or Twofish, SHA-512,
PIM 0 and either a password or a keyfile. Directory engines have their own
credential and format rules. The packages for eligible targets supply
gocryptfs, stable CryFS 1.x or a Cryptomator helper with CryptoFS and a
private reduced Java runtime. On macOS, directory engines use local FUSE-T
with FSKit. The gocryptfs helper requires FUSE-T 1.2.9. The user installs
the required [macOS FUSE runtime](../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)
separately.

Creation needs writable storage. The single mount action selects a writable
route when available. Otherwise it selects an eligible reader automatically,
without a separate prompt or notice. Each applicable layer enforces the
restriction. There is no access-mode selector.

A system that can unlock a container also needs a driver for its inner
filesystem. The README comparison measures container or native disk access.
Routine prerequisites alone do not reduce a rating. Directory engines have
separate limits for backing filesystems, filenames, permissions and locking.

## Authorization and credentials

The desktop runs as the login user. The desktop and helper negotiate protocol
capabilities before a request. An unsupported operation cannot silently drop
a field or switch to a more privileged route. Linux and BSD use authorized
helpers for privileged operations. Interactive authorization supports
`pkexec` and terminal sudo. macOS file containers stay in the login session.
Device operations have separate authorization and target checks.

The credential interface uses private input streams or native APIs. Each
backend defines its newline, NUL and binary keyfile rules. Passphrases stay
out of arguments, environment variables, temporary files, logs and session
records. Diagnostic output is bounded and redacted.

## Creation, sessions and close

File creation uses private staging in the destination directory. Publication
follows initialization and close. Existing vaults and partially initialized
directories are protected against accidental replacement.

Session locks guard against duplicate opens and conflicting attachment modes.
Private session records contain non-secret recovery information. Depending on
the adapter this includes the source, owner, mount and backing identities,
backend version, process identity and start time, and lifecycle stage.
Session updates use atomic replacement.

Close drains and unmounts the application filesystem before closing the
decrypted layer and detaching its backing device. Cleanup applies only to
resources owned by the operation. A busy mount or uncertain identity can
leave a session open for retry. Routine close excludes forced or lazy
unmounts and indiscriminate process termination.

Normal shutdown hooks depend on the operating system. Encryption alone
cannot guarantee recovery of pending writes after power loss, authenticated
integrity, safe concurrent access or protection from malware running in an
unlocked account. Login-user execution provides no sandbox guarantee for
debugger access, memory dumps, swap or hibernation.

## Integration and release requirements

- The shared core owns domain types, validation, capability, credential,
  error and recovery rules. Common backend code builds requests where native
  semantics match. OS adapters own native imports, attachment, authorization,
  filesystem flags, discovery, identity checks and session hooks. A platform
  difference requires an explicit capability or a tested compatibility path.
- The CLI and desktop expose the same supported operations. Protocol extensions
  require negotiation before use. Unsupported combinations remain unavailable.
  An additional backend and OS pair requires an explicit scope decision.
- Packages use target-native builds. Unix layouts include `libexec/lurker/backends`.
  The [Linux userspace resolver](../../lurker/crates/lurker-core/src/userspace.rs)
  also recognizes the legacy `userspace` directory. The Mac bundle uses
  `Contents/Helpers`, `Contents/Frameworks` and `Contents/Resources`.
- Lurker may ship userspace filesystem helpers, formatters and drivers,
  including patched LKL, privately or as package dependencies. Prefer system
  FUSE libraries. A backend may include a private, patched userspace library
  when needed. Scope it to that backend and leave system libraries intact.
  Both layouts must meet the same ABI, access, shutdown and integrity checks.
  Kernel drivers, FUSE devices and privileged system mount tools stay on the host.
- Private tools use resolved paths and argument lists without shell evaluation.
  Development overrides apply only to unprivileged execution. Elevated code
  requires administrator-controlled executables, libraries and search paths.
  Installation grants no blanket device access or passwordless sudo rule.
- [Packaging](../BUILD_AND_PACKAGING/BUILD.md) requires verified source pins,
  archive and patch digests, target and build options, dependency inventory,
  ABI checks and licenses. Shared inputs apply where compatible. Target
  patches require a documented reason. Build caches stay outside tracked
  source and stale inputs are invalid. Bundled dependencies require upstream
  security review and rebuilds when affected.
- Distribution requires component notices and applicable corresponding
  source and build changes. VeraCrypt licensing and branding, CryFS
  dependencies, Java modules and Cryptomator/CryptoFS each have separate
  terms. Attribution remains separate from Lurker's GPL text. The package
  neither redistributes nor downloads macOS FUSE runtimes.
- [Native qualification](../TEST_SUITES/README.md) covers shared contracts,
  lifecycle, recovery and packaging per target and source type. Specific
  risks include CryFS crash and storage exhaustion, gocryptfs permissions
  on macOS and FreeBSD, PEFS kernel compatibility and DragonFly native
  crypto versions and patches. Compilation alone establishes none of these.
