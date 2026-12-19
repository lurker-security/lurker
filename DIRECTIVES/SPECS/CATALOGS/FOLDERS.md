# Folder encryption

A folder vault encrypts a directory on an existing filesystem. It has no
inner filesystem or volume size. See [mount supervision](../FOLDER_SUPERVISION.md)
for close and recovery behavior and the [folder tables](README.md#folder-encryption)
for platform coverage.

## Directory create profiles

The [folder builder](../../../tools/build/backends/build-folder-backends.py)
selects gocryptfs and CryFS versions and patches. [Check existing vaults](../DEVELOPMENT.md#release-updates)
when upgrading. Keep format settings separate from engine versions.

| Method | New directory profile |
| --- | --- |
| gocryptfs | AES-256-GCM contents, EME names, HKDF and scrypt `N=2^16` for password wrapping |
| Stable CryFS | AES-256-GCM, 16384-byte blocks and upstream scrypt settings |
| Cryptomator format 8 | `SIV_GCM` with AES-SIV names, AES-GCM contents and upstream scrypt key wrapping |
| FreeBSD PEFS | AES-256-XTS, PBKDF2 with 600000 iterations, verifier chain in `.pefs.db` and profile in `.pefs.conf` |

All four accept passwords. Only PEFS also accepts a binary keyfile.
Keep both PEFS metadata files with the directory. Directory creation
takes no size, alternate cipher or replacement flag.

## Platform differences

- **Linux** uses local FUSE for the three portable engines.
- **macOS** uses local FUSE-T FSKit for all three. Upstream gocryptfs
  describes its macOS support as beta. Lurker supplies the specific local
  integration with the [selected FUSE-T helper](../../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)
  and adapts CryFS to this transport.
  Cryptomator uses its upstream FSKit provider.
  https://raw.githubusercontent.com/rfjakob/gocryptfs/master/README.md
- **FreeBSD** supports basic gocryptfs upstream. Lurker corrects timestamp
  changes to use the open file descriptor. CryFS uses unmodified upstream
  code. Lurker wraps PEFS from the kernel's matching `pefs-kmod` package.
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
- NetBSD CryFS runs as the login user with packaged ReFUSE API 29 and puffs.
  Before creation or mount, Lurker checks puffs access ABI 1, ReFUSE access
  policy 2, native user mounts and scoped device access. See
  [NetBSD prerequisites](../../ENVIRONMENT_SETUP/native/netbsd/README.md)
  and [CGD filesystem requirements](FILESYSTEMS.md#netbsd).
  Native fsid and process birth identities govern
  session ownership. Ordinary PDF persistence and credential/duplicate/busy
  controls pass, but base ReFUSE rejects shared writable mappings, so SQLite WAL
  remains unsupported. Do not weaken cache or durability behavior to hide that
  host limitation. Packaged and full backing-filesystem qualification remain
  separate gates.

## Experimental DragonFly BSD paths

The package omits directory engines until the stable system supports
[writable FUSE](FILESYSTEMS.md#experimental-paths). See the inactive
[prototypes](../../ROADMAP/DRAGONFLY_DIRECTORY_ENCRYPTION/README.md)
and [jFUSE port](../../ROADMAP/DRAGONFLY_JFUSE_PORT/README.md).

## Backing filesystem limits

- **CryFS 1.x** requires a single writer. An interrupted write or a full
  disk can corrupt the vault. Keep crash and space-exhaustion qualification
  separate from ordinary close and reopen.
  https://raw.githubusercontent.com/cryfs/cryfs/1.0.3/README.md
- **macOS CryFS** cannot publish new blocks exclusively on Apple's exFAT
  driver. The [macFUSE exFAT adapter](../../ENVIRONMENT_SETUP/native/macos/exfat-macfuse.md)
  supplies that operation but still needs [release packaging](../../PLAN/OPTIONAL_STORAGE.md#release-delivery).
  This restriction does not affect exFAT inside a disk image.
- **OpenBSD and NetBSD CryFS** exclude exFAT backing because the required
  hard links are unavailable.
- **FreeBSD PEFS** excludes NTFS after nested access fails with `EBADF`
  and exFAT after symlink and lookup failures. With HAMMER2 ciphertext,
  exclude a ZFS plaintext mountpoint. Use a compatible mountpoint such
  as UFS2 for that combination.
- Apply the [filesystem limits](FILESYSTEMS.md#experimental-paths)
  to the backing driver as well. An eligible encryption engine cannot
  make an unsafe writer eligible.
