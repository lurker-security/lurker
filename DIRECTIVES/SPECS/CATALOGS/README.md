# Lurker support catalog

## Platforms

- **Linux** · Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap and Gentoo on x86-64
- **macOS** · Apple silicon
- **BSD** · FreeBSD, OpenBSD, NetBSD and DragonFly BSD on x86-64

Use the [stable target and dependency rules](../DEVELOPMENT.md).
The six Linux distributions share a column. Check package availability
on each distribution separately. [Platform requirements](PLATFORMS.md#stable-installation)
explain which engines ship with Lurker and which use installed tools.
[Planned integrations](PLATFORMS.md#planned-integrations) include Windows,
BitLocker, EFS and securefs.

- **Platform or upstream support** comes with the OS, a platform repository
  or a stable upstream release.
- **Lurker-provided support** adds a capability through Lurker's own
  integration or eligible upstream patches. The same method can appear in both tables.
- **Experimental support** covers less mature operations on stable systems.
  [Delivery and testing](../DEVELOPMENT.md#experimental-filesystem-support)
  determine what a release can offer. Entries awaiting a suitable package
  or OS facility remain candidates.

**✓** marks a method in scope. **RW** includes creation, reading and writing.
**RO** covers existing volumes only. **—** means no entry in that category. Read each
table separately from [test coverage](../../TEST_SUITES/ENCRYPTION.md).

## Vault encryption

[Container and device profiles](VAULTS.md) · [Filesystem choices](#filesystems)

### Platform or upstream support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| VeraCrypt | Privileged | ✓ | ✓ | ✓ | — | — |
| LUKS2 | ✓ | — | — | — | — | — |
| LUKS1 | ✓ | — | — | — | — | ✓ |
| Apple Encrypted Disk Image | — | ✓ | — | — | — | — |
| APFS Encrypted | — | ✓ | — | — | — | — |
| GELI | — | — | ✓ | — | — | — |
| softraid CRYPTO | — | — | — | ✓ | — | — |
| softraid RAID1C | — | — | — | ✓ | — | — |
| CGD | — | — | — | — | ✓ | — |

### Lurker-provided support

| Encryption method | Linux | DragonFly BSD |
| --- | --- | --- |
| VeraCrypt | Unprivileged files | Private tcplay |

## Folder encryption

[Folder profiles and backing filesystem limits](FOLDERS.md)

### Platform or upstream support

| Encryption method | Linux | macOS | FreeBSD |
| --- | --- | --- | --- |
| gocryptfs | ✓ | — | ✓ |
| CryFS 1.x | ✓ | ✓ | ✓ |
| Cryptomator | ✓ | ✓ | — |
| PEFS | — | — | ✓ |

### Lurker-provided support

| Encryption method | macOS | FreeBSD | OpenBSD | NetBSD |
| --- | --- | --- | --- | --- |
| gocryptfs | FUSE-T FSKit | Timestamp fix | — | — |
| CryFS 1.x | FUSE-T FSKit | — | Native FUSE | Private ReFUSE and puffs |
| Cryptomator | — | FUSE3 | — | — |

On NetBSD, CryFS requires [user mounts and access to `/dev/puffs`](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cryfs).
It supports neither exFAT backing nor SQLite WAL.

### Blocked by missing writable FUSE

| Encryption method | DragonFly BSD |
| --- | --- |
| gocryptfs | Requires writable FUSE |
| CryFS 1.x | Requires writable FUSE |
| Cryptomator | Requires writable FUSE |

## Single-file encryption

The table covers [single-file methods](FILES.md). For new public-key
encryption, check [post-quantum requirements and package availability](POST_QUANTUM.md)
on each of the eleven platforms.

### Platform or upstream support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| age | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| GnuPG (OpenPGP) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OpenSSL CMS | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

## Filesystems

[Drivers, access limits and combinations](FILESYSTEMS.md) cover the
filesystem **inside** an encrypted volume. Experimental entries give the
affected operation. Check the [individual limits](FILESYSTEMS.md#experimental-paths)
before treating a candidate as available.

### Platform or upstream support

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| ext4 | RW | — | RW | RO | — | — |
| Btrfs | RW | — | — | — | — | — |
| XFS | RW | — | — | — | — | — |
| APFS | — | RW | — | — | — | — |
| UFS1 / FFSv1 | — | — | RW | RW | RW | RW |
| UFS2 / FFSv2 | — | — | RW | RW | RW | — |
| HAMMER2 | — | — | — | — | — | RW |
| NTFS | RW | RW | RW | RW | — | — |
| exFAT | RW | RW | RW | RW | — | — |
| FAT32 | RW | RW | — | — | RW | RW |
| ZFS / OpenZFS | [RW where available](FILESYSTEMS.md#linux) | RW | RW | — | RW | — |

### Lurker-provided support

| Filesystem | Linux | macOS | FreeBSD | NetBSD |
| --- | --- | --- | --- | --- |
| ext4 | Unprivileged RW | — | — | — |
| Btrfs | Unprivileged RW | RW | RW | — |
| XFS | Unprivileged RW | RW | RW | — |
| HAMMER2 | — | — | — | RW with [separate module](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-hammer2) |
| NTFS | Unprivileged RW | — | — | RW via [private perfuse](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-ntfs) |
| exFAT | Unprivileged RW | — | — | RW via [private ReFUSE](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-exfat) |
| FAT32 | Unprivileged RW | — | — | — |

The [NetBSD package](../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
leaves system libraries intact. [NTFS](FILESYSTEMS.md#netbsd) uses fixed
ownership and modes and disallows named ACL changes. The optional HAMMER2
package targets NetBSD 11.1 GENERIC amd64.

[Clean-install qualification](../../TEST_SUITES/platforms/NETBSD.md) remains
open for CryFS and for CGD with NTFS, exFAT and HAMMER2 on both file
containers and GPT data partitions.

### Experimental support

These are candidates and limits. The table alone does not indicate that a
release contains a driver or that writes are safe. DragonFly BSD entries
await writable FUSE on a supported system.

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| ext4 | — | Writes | — | — | Writes | Writable FUSE |
| XFS | — | — | — | RO | — | — |
| APFS | Writes | — | RO | RO | — | — |
| UFS1 / FFSv1 | Writes | — | — | — | — | — |
| UFS2 / FFSv2 | Writes | Writes | — | — | — | — |
| HAMMER2 | Writes | — | Writes | — | — | — |
| NTFS | — | — | — | — | — | Writable FUSE |
| exFAT | — | — | — | — | — | Writable FUSE |
