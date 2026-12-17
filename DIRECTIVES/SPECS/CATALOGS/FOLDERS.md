# Folder encryption

A folder vault encrypts a directory on an existing filesystem. It has no
inner filesystem or volume size. See [mount supervision](../FOLDER_SUPERVISION.md)
for close and recovery behavior and the [folder tables](README.md#folder-encryption)
for platform coverage.

## Directory create profiles

- gocryptfs 2.7: native AES-256-GCM contents, EME names and HKDF; explicit scrypt `N=2^16` for password wrapping.
- CryFS stable 1.0.3: AES-256-GCM, 16384-byte blocks and the stable upstream scrypt configuration. CryFS 2.x alpha is excluded.
- Cryptomator format 8: upstream `SIV_GCM` suite (AES-SIV names, AES-GCM contents), with upstream scrypt key wrapping.
- gocryptfs, CryFS and Cryptomator accept a password and their fixed format profile. They take no size, keyfile, alternate `--cipher` or destructive replacement option. PEFS has a separate native FreeBSD profile and module qualification.
- FreeBSD PEFS: AES-256-XTS with PBKDF2/600000, a verifier chain in `.pefs.db` and profile metadata in `.pefs.conf`; password or binary keyfile. Requires the matching kernel module and native utility. Preserve these metadata files with the encrypted directory.

## Platform differences

- **Linux** supports all three portable formats through the appropriate
  local FUSE runtime. The [folder builder](../../../tools/build/backends/build-folder-backends.py)
  selects the required patches per OS. A private copy of an existing engine
  alone adds no new method.
- **macOS** uses local FUSE-T FSKit for all three. Upstream gocryptfs
  describes its macOS support as beta. Lurker supplies the specific local
  integration with FUSE-T 1.2.9 and adapts CryFS to this transport.
  Cryptomator uses its upstream FSKit provider.
  https://raw.githubusercontent.com/rfjakob/gocryptfs/master/README.md
- **FreeBSD** supports basic gocryptfs upstream. Lurker corrects timestamp
  changes to use the open file descriptor. CryFS uses unmodified 1.0.3.
  PEFS requires a kernel module matching the installed kernel.
- FreeBSD Cryptomator uses the private native Java runtime and genuine FreeBSD/amd64
  FUSE3 provider as the login user. It requires managed close protocol 1: a
  correlated native FSID normal-unmount worker receipt and natural FUSE loop
  completion precede adapter/CryptoFS disposal. Busy or uncertain close retains
  the JVM and session. FUSE3 and the fusefs module remain external host
  prerequisites. See the [FreeBSD test profile](../../TEST_SUITES/platforms/FREEBSD.md).
- OpenBSD CryFS uses its native base FUSE through administrator authorization.
  The trusted private engine applies and locks `unveil` after exec using held
  source/mount/state directory descriptors. Ordinary ciphertext/state I/O uses
  the invoking account; root is regained only for native mount setup and dropped
  permanently before filesystem initialization. Creation initializes privately
  and publishes ciphertext as the caller through held directory descriptors.
  Per-caller root-controlled records bind source inode, process birth and kernel
  fsid for discovery and normal close. The fixed CryFS profile is unchanged;
  size, alternate ciphers, keyfiles and replacement remain unsupported.
  Backing-filesystem limitations and final packaged qualification are separate
  from this native integration.
- NetBSD CryFS is pending on stock systems. The lab uses host-provided
  base ReFUSE API 29/puffs as the login user.
  An administrator must enable native user mounts and grant scoped device
  access; Lurker checks these prerequisites before changing vault data and never
  configures them automatically. The host libraries also require the native
  permission corrections in the [NetBSD prerequisite](../../ENVIRONMENT_SETUP/native/netbsd/README.md)
  covering puffs access ABI version 1 and ReFUSE access policy version 2.
  See [CGD filesystem requirements](FILESYSTEMS.md#netbsd) for other consumers.
  Core checks administrator-controlled providers and capability-symbol ownership
  before the affected create/mount operation. The current resolver requires
  host libraries under `/usr/lib`. A private provider must preserve these
  checks for every consumer without replacing base libraries.
  Native fsid and process birth identities govern
  session ownership. Ordinary PDF persistence and credential/duplicate/busy
  controls pass, but base ReFUSE rejects shared writable mappings, so SQLite WAL
  remains unsupported. Do not weaken cache or durability behavior to hide that
  host limitation. Packaged and full backing-filesystem qualification remain
  separate gates.

## Experimental DragonFly BSD paths

The 6.4.2 release lacks [writable FUSE](FILESYSTEMS.md#experimental-paths).
Keep all three folder engines inactive on stable DragonFly BSD. The
6.5 development work preserves the following behavior.

- gocryptfs and Cryptomator run engine I/O as the login user with
  authorized mount and close. Cryptomator uses jFUSE 0.7.3, upstream
  jextract bindings and stock libfuse2.
- DragonFly CryFS uses administrator authorization for the trusted private engine,
  retaining upstream key allocation and memory locking. Stock libfuse's inherited
  descriptor interface shares the existing native held-target mount/close path.
  Creation initializes in protected root storage and reuses the shared invoking-user
  publication code; the published vault is private to that account. Upstream
  integrity state persists per caller under `/var/db/lurker-cryfs/`. Block-publication
  durability and the 180-second startup allowance remain enabled. No custom locked
  allocator/bootstrap is included. Verify the packaged lifecycle separately.

## Backing filesystem limits

- **CryFS 1.x** requires a single writer. An interrupted write or a full
  disk can corrupt the vault. Keep crash and space-exhaustion qualification
  separate from ordinary close and reopen.
  https://raw.githubusercontent.com/cryfs/cryfs/1.0.3/README.md
- **macOS CryFS** cannot publish new blocks exclusively on Apple's exFAT
  driver. The [macFUSE exFAT adapter](../../ENVIRONMENT_SETUP/native/macos/exfat-macfuse.md)
  provides the missing operation for folder backing. This restriction
  does not affect exFAT inside a disk image.
- **OpenBSD and NetBSD CryFS** exclude exFAT backing because the required
  hard links are unavailable.
- **FreeBSD PEFS** excludes NTFS after nested access fails with `EBADF`
  and exFAT after symlink and lookup failures. With HAMMER2 ciphertext,
  exclude a ZFS plaintext mountpoint. Use a compatible mountpoint such
  as UFS2 for that combination.
- Apply the [filesystem exclusions](FILESYSTEMS.md#experimental-paths)
  to the backing driver as well. An eligible encryption engine cannot
  make an unsafe writer eligible.
