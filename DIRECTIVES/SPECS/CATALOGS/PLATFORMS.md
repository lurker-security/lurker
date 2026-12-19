# Platforms and storage behavior

The CLI and Slint desktop use the same storage model in `lurker-core`.
The desktop sends requests to `lurker-helper`. The CLI calls the core directly.
Applications use the mounted filesystem for the duration of the session.
[Single-file encryption](FILES.md) has a separate CLI interface.

## Stable installation

The [support catalog](README.md#platforms) covers eleven build targets on
six OS families. Apply the [stable installation policy](../DEVELOPMENT.md#release-targets)
to every target. The [reference machines](../../TEST_SUITES/SCOPE.md#upstream-test-machines)
record test inputs. See [host prerequisites](../../ENVIRONMENT_SETUP/HOSTS.md)
for package names and OS configuration.

Choose [encryption sources](../DEVELOPMENT.md#encryption-sources) by who
maintains and delivers each component.

- Wrap system facilities such as Linux LUKS through cryptsetup, Apple
  disk images and APFS Encrypted, and native BSD disk encryption.
  FreeBSD PEFS stays with the platform because its utility and kernel
  module must match. GnuPG and OpenSSL CMS use optional installed tools.
- Embed age and ship the selected private VeraCrypt and portable directory
  engines with Lurker. Linux can open VeraCrypt through cryptsetup while
  creation uses the private engine. DragonFly BSD packages its own copy
  of the tcplay wrapper and relies on the native device mapper.
- Select [filesystem dependencies](../DEVELOPMENT.md#filesystem-sources)
  independently. A bundled engine can still require a host formatter,
  a matching module or a separately approved FUSE runtime.

The catalog classifies what capability an integration adds, independently
of who ships the binary. Consider privilege, source type and access mode.

- **Platform or upstream support** includes OS facilities, platform
  packages and eligible stable upstream releases users can install directly.
  Shipping an upstream engine privately preserves this classification.
- **Lurker-provided support** requires an adapter, helper or patch that
  adds an operation on the stable OS. It can ship with Lurker or as
  a dependency. A pending entry stays unavailable until the dependency
  works through a normal install.
- **Experimental support** describes the maturity of an operation on a
  stable OS. It may ship and be tested through the same [installation
  routes](../DEVELOPMENT.md#delivery-of-patches-and-extensions). A
  development kernel or a test-host-only fix makes a path unavailable
  even as an experiment for users.

Follow the [kernel policy](../DEVELOPMENT.md#kernel-integration-boundary)
for supported configuration, extensions and package-managed module builds.
Use local FUSE, FSKit or embedded LKL. Keep guest VMs, microVMs, WSL
and network transports such as loopback SMB, NFS and SSHFS out of the
storage path.

The tables distinguish normal support from experimental candidates. Check the
[encryption cases](../../TEST_SUITES/ENCRYPTION.md) and
[filesystem cases](../../TEST_SUITES/FILESYSTEMS.md) for the packaged
workflows on each host. CLI results do not establish desktop coverage,
fault recovery or every possible method and filesystem combination.

## Planned integrations

These targets still need implementation or qualification. Keep them
separate from working routes and retained experiments.

- **Vaults** — LUKS1 and LUKS2 on macOS, FreeBSD, OpenBSD and NetBSD,
  LUKS2 on DragonFly BSD, VeraCrypt on NetBSD, and existing BitLocker
  volume access on Linux, macOS and FreeBSD.
- **Folders** — securefs on Linux, macOS, FreeBSD, OpenBSD and NetBSD,
  plus gocryptfs and Cryptomator on OpenBSD and NetBSD.
- **Windows** — VeraCrypt, BitLocker including BitLocker To Go, EFS,
  gocryptfs via cppcryptfs, CryFS, Cryptomator and securefs. Windows
  filesystem support is also planned.

Follow the [integration plan](../../PLAN/BACKEND_INTEGRATIONS.md) for order
and outstanding work. Other method and OS pairs require an explicit scope
change. Exclusions include EncFS, fscrypt, native OpenZFS encryption,
plain dm-crypt, Loop-AES, TCG Opal, commercial-only backends, encrypted
archives, backups and rclone crypt. ZFS remains an eligible inner filesystem.

## Request routing

[Core dispatch](../../../lurker/crates/lurker-core/src/lib.rs) checks credentials and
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
differ. The [Linux tool resolver](../../../lurker/crates/lurker-core/src/system.rs)
requires cryptsetup on the kernel route. It selects the formatter, mount or
unmount tool and the VeraCrypt creator according to the operation.

The [device rules](VAULTS.md#physical-device-setup-scope) define which operations apply to physical media. Support for a file container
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
with FSKit. The gocryptfs build checks the versioned helper. The user installs
the required [macOS FUSE runtime](../../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)
separately.

Creation needs writable storage. The single mount action selects a writable
route when available. Otherwise it selects an eligible reader automatically,
without a separate prompt or notice. Each applicable layer enforces the
restriction. There is no access-mode selector.

A system that can unlock a container also needs a driver for its inner
filesystem. The [filesystem catalog](FILESYSTEMS.md) covers container and native disk access.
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

Encryption alone cannot guarantee recovery of pending writes after power
loss, authenticated integrity, safe concurrent access or protection from
malware running in an unlocked account. Login-user execution provides no
sandbox guarantee for debugger access, memory dumps, swap or hibernation.

## Shutdown and reboot

**Lurker never attempts to prevent, cancel or delay shutdown or reboot
under any circumstances.** This applies to every platform, backend and
privilege mode, including the desktop, CLI, helpers and optional hooks.
Lurker never takes a shutdown inhibitor, requests extra time or asks for
confirmation, credentials or administrator approval during shutdown or
reboot. An existing prompt cannot hold up either operation.

Cleanup is best effort within the time the OS provides. Shutdown and
reboot never depend on a successful flush, unmount or close, even with a
busy vault, expired authorization or an I/O error. Lurker never forces
a detach or reports a failed close as successful to meet a deadline.

Users may need to cut power immediately by unplugging a computer, removing
a battery or holding the power button. Lurker assumes cleanup may never run.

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
  The [Linux userspace resolver](../../../lurker/crates/lurker-core/src/userspace.rs)
  also recognizes the legacy `userspace` directory. The Mac bundle uses
  `Contents/Helpers`, `Contents/Frameworks` and `Contents/Resources`.
- Ship eligible userspace filesystem helpers, formatters and drivers
  privately, as package dependencies or as matching release components. Apply the [source and patch rules](../DEVELOPMENT.md#filesystem-sources)
  to LKL and private libraries as well. Prefer system
  FUSE libraries. A backend may include a private, patched userspace library
  when needed. Scope it to that backend and leave system libraries intact.
  Both layouts must meet the same ABI, access, shutdown and integrity checks.
  The host manages kernel modules, FUSE devices and privileged mount tools,
  including modules delivered as Lurker companion packages.
- Private tools use resolved paths and argument lists without shell evaluation.
  Development overrides apply only to unprivileged execution. Elevated code
  requires administrator-controlled executables, libraries and search paths.
  Installation grants no blanket device access or passwordless sudo rule.
- [Packaging](../../BUILD_AND_PACKAGING/BUILD.md) requires verified source pins,
  archive and patch digests, target and build options, dependency inventory,
  ABI checks and licenses. Shared inputs apply where compatible. Target
  patches require a documented reason and origin. Build caches stay outside tracked
  source and stale inputs are invalid. Bundled dependencies require upstream
  security review and rebuilds when affected.
- Distribution requires component notices and applicable corresponding
  source and build changes. VeraCrypt licensing and branding, CryFS
  dependencies, Java modules and Cryptomator/CryptoFS each have separate
  terms. Attribution remains separate from Lurker's GPL text. The package
  neither redistributes nor downloads macOS FUSE runtimes.
- [Native qualification](../../TEST_SUITES/README.md) covers shared contracts,
  lifecycle, recovery and packaging per target and source type. Specific
  risks include CryFS crash and storage exhaustion, gocryptfs permissions
  on macOS and FreeBSD, PEFS kernel compatibility and DragonFly native
  crypto versions and patches. Compilation alone establishes none of these.
