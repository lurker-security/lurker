# Folder encryption

A folder vault encrypts a directory on an existing filesystem. It has no
inner filesystem or volume size. See [mount supervision](../FOLDER_SUPERVISION.md)
for close and recovery behavior and the [folder tables](README.md#folder-encryption)
for platform coverage.

`open SOURCE MOUNTPOINT` mounts the directory. `close TARGET` unmounts it and finishes the backend session. The CLI also accepts `mount` and `unmount` as exact aliases. Directories have no unlock-only mode.

## Directory create profiles

Use [stable upstream releases](../DEVELOPMENT.md#encryption-sources)
for portable engines. Keep format settings separate from engine versions.
For each Lurker release, select the latest stable CryFS 1.x tag as the
base for the `lurker` branch of `lkngn-cryfs`. Exclude prereleases, upstream
`main` and CryFS 2.x from routine updates.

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
- **macOS** uses [local FUSE-T FSKit](../../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes).
  Lurker adapts gocryptfs and CryFS to this transport. Cryptomator uses
  its upstream provider. If startup fails before a mount appears, the
  guardian verifies the original empty directory and restores its mode.
  If it cannot verify release, Lurker keeps the session for recovery.
  FUSE-T mounts can permit access by other local users. Keep the
  [parent directory private](../../../docs/usage.md#macos-containers).
  Upstream gocryptfs labels macOS support beta.
  https://raw.githubusercontent.com/rfjakob/gocryptfs/master/README.md
- **FreeBSD** supports basic gocryptfs upstream. Lurker corrects timestamp
  changes to use the open file descriptor. CryFS uses unmodified upstream
  code. Lurker wraps the system `pefs` command. With no `--method`,
  `open` and `mount` recognize PEFS by the exact `aes256-xts:600000`
  link text of `.pefs.conf` and a nonempty regular `.pefs.db` file.
  Lurker follows neither marker, refuses incomplete or conflicting
  configurations and rechecks the profile before the authorized native mount.
- **FreeBSD and NetBSD CryFS** can report `ENOENT` after a successful move
  between directories while a file remains open. The handle retains its
  original parent and can delay its removal. Close the file before moving
  it. The [rename backport](../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#cryfs-rename-qualification)
  remains outside release builds.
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
  CryFS needs search access to `/var/db/lurker` and `/var/db/lurker/cryfs`.
  Lurker adds missing search bits only on these two trusted parents. The
  caller owns the private state directory below them. Its mode is 0700.
  Per-caller root-controlled records bind source inode, process birth and kernel
  fsid for discovery and normal close. The fixed CryFS profile is unchanged;
  size, alternate ciphers, keyfiles and replacement remain unsupported.
  Backing-filesystem limitations and final packaged qualification are separate
  from this native integration.
- NetBSD CryFS runs as the login user with packaged ReFUSE API 29 and puffs.
  Before creation or mount, Lurker checks puffs access ABI 1, ReFUSE access
  policy 2, CryFS sync version 1, native user mounts and scoped device access.
  Private ReFUSE forwards file and directory sync requests to CryFS with the
  open node's current path and handle. A shared handle stays live through
  the last close. Sync errors reach the caller. Whole-filesystem sync and
  CGD exFAT keep their existing behavior. Crash persistence requires separate
  [native qualification](../../TEST_SUITES/platforms/NETBSD.md#r03-cryfs-sync).
  The CLI and desktop report missing mount permissions together.
  The installer and applications leave device permissions, groups and the
  system mount policy unchanged. See
  [NetBSD CryFS access](../../../docs/usage.md#netbsd-cryfs-access)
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

- **CryFS** requires a single writer. An interrupted write or a full
  disk can corrupt the vault. Keep crash and space-exhaustion qualification
  separate from ordinary close and reopen.
  https://raw.githubusercontent.com/cryfs/cryfs/1.0.3/README.md
- **FreeBSD CryFS** retains upstream caching and sync behavior. On UFS2,
  a new directory can be missing after the worker dies even if file and
  directory sync calls succeeded. Ordinary close and reopen remain supported.
  [Recovery after worker loss](../../TEST_SUITES/REGRESSION.md#r03-folder-worker-recovery)
  remains unqualified. See [user guidance](../../../docs/usage.md#freebsd-cryfs).
- **macOS CryFS** cannot publish new blocks exclusively on Apple's exFAT
  driver. The [macFUSE exFAT adapter](../../ENVIRONMENT_SETUP/native/macos/exfat-macfuse.md)
  supplies that operation. Include the patched driver with Lurker for
  this use. Disk images use the system exFAT driver.
- **OpenBSD and NetBSD CryFS** exclude exFAT backing because the required
  hard links are unavailable.
- **OpenBSD CryFS** with NTFS backing has an
  [open file limitation after rename](../../../docs/usage.md#renaming-open-files-on-openbsd)
  on the plaintext mount.
- **FreeBSD PEFS** excludes NTFS after nested access fails with `EBADF`
  and exFAT after symlink and lookup failures. With HAMMER2 ciphertext,
  exclude a ZFS plaintext mountpoint. Use a compatible mountpoint such
  as UFS2 for that combination.
- Apply the [filesystem limits](FILESYSTEMS.md#experimental-paths)
  to the backing driver as well. An eligible encryption engine cannot
  make an unsafe writer eligible.
