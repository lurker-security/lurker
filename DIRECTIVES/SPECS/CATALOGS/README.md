# Lurker support catalog

## Platforms

- **Linux** · Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap and Gentoo on x86-64
- **macOS** · Apple silicon
- **BSD** · FreeBSD, OpenBSD, NetBSD and DragonFly BSD on x86-64

Use the latest stable release of each platform. The six Linux distributions
share a column. See [platform requirements](PLATFORMS.md) for differences.
[Planned integrations](PLATFORMS.md#planned-integrations) include Windows,
BitLocker, EFS and securefs.

- **Platform or upstream support** comes with the OS, a platform repository
  or a stable upstream release.
- **Lurker-provided support** adds a capability through Lurker's own
  integration or patches. The same method can appear in both tables.
- **Experimental support** stays out of stable builds. These entries describe
  retained work, including drivers that require a development OS.

**✓** marks a method in scope. **RW** includes creation, reading and writing.
**RO** covers existing volumes only. **Pending** means a stable installation
path is still missing. **—** means no entry in that category. Read each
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

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| VeraCrypt | Unprivileged files | — | — | — | — | Private tcplay |

### Experimental support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| *None* | — | — | — | — | — | — |

## Folder encryption

[Folder profiles and backing filesystem limits](FOLDERS.md)

### Platform or upstream support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| gocryptfs | ✓ | — | ✓ | — | — | — |
| CryFS 1.x | ✓ | ✓ | ✓ | — | — | — |
| Cryptomator | ✓ | ✓ | — | — | — | — |
| PEFS | — | — | ✓ | — | — | — |

### Lurker-provided support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| gocryptfs | — | FUSE-T FSKit | Timestamp fix | — | — | — |
| CryFS 1.x | — | FUSE-T FSKit | — | Native FUSE | Pending | — |
| Cryptomator | — | — | FUSE3 | — | — | — |

### Experimental support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| gocryptfs | — | — | — | — | — | 6.5 development |
| CryFS 1.x | — | — | — | — | — | 6.5 development |
| Cryptomator | — | — | — | — | — | 6.5 development |

## Single-file encryption

[Credentials and provider requirements](FILES.md) apply separately to
shared secrets, public-key encryption and decryption.

### Platform or upstream support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| age | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| GnuPG (OpenPGP) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OpenSSL CMS | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

### Lurker-provided support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| *None* | — | — | — | — | — | — |

### Experimental support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| *None* | — | — | — | — | — | — |

## Filesystems

[Drivers, access limits and combinations](FILESYSTEMS.md) cover the
filesystem **inside** an encrypted volume. Experimental entries give the
affected operation only.

### Platform or upstream support

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| ext4 | RW | — | RW | RO | — | — |
| Btrfs | RW | — | — | — | — | — |
| XFS | RW | — | — | — | — | — |
| APFS | — | RW | — | — | — | — |
| UFS1 / FFSv1 | — | — | RW | RW | RW | RW |
| UFS2 / FFSv2 | — | — | RW | RW | RW | — |
| HAMMER2 | — | — | — | — | Pending | RW |
| NTFS | RW | RW | RW | RW | — | — |
| exFAT | RW | RW | RW | RW | — | — |
| FAT32 | RW | RW | — | — | RW | RW |
| ZFS / OpenZFS | RW | RW | RW | — | RW | — |

### Lurker-provided support

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| ext4 | Unprivileged RW | — | — | — | — | — |
| Btrfs | Unprivileged RW | RW | RW | — | — | — |
| XFS | Unprivileged RW | RW | RW | — | — | — |
| NTFS | Unprivileged RW | — | — | — | Pending | — |
| exFAT | Unprivileged RW | — | — | — | Pending | — |
| FAT32 | Unprivileged RW | — | — | — | — | — |

### Experimental support

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| ext4 | — | Writes | — | — | Writes | 6.5 development |
| XFS | — | — | — | RO | — | — |
| APFS | Writes | — | RO | RO | — | — |
| UFS1 / FFSv1 | Writes | — | — | — | — | — |
| UFS2 / FFSv2 | Writes | Writes | — | — | — | — |
| HAMMER2 | Writes | — | Writes | — | — | — |
| NTFS | — | — | — | — | — | 6.5 development |
| exFAT | — | — | — | — | — | 6.5 development |
