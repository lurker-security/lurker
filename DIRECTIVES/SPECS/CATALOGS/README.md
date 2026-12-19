# Lurker support catalog

## Platforms

- **Linux** · Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap and Gentoo on x86-64
- **macOS** · Apple silicon
- **BSD** · FreeBSD, OpenBSD, NetBSD and DragonFly BSD on x86-64

The six [Linux targets](../DEVELOPMENT.md#release-targets) share a column.
Package availability varies by distribution.

- **Platform or upstream support** covers operations provided by the OS
  or upstream, even when Lurker bundles the engine.
- **Lurker-provided support** adds an operation through an integration,
  helper or patch. A method can have both kinds of support.
- **Experimental support** identifies an operation under evaluation.

See [what ships with Lurker](PLATFORMS.md#stable-installation) and
[planned integrations](PLATFORMS.md#planned-integrations).

**✓** marks a method in scope. **RW** includes creation, reading and writing.
**RO** covers existing volumes only. **—** means no entry in that category. Read each
table separately from [test coverage](../../TEST_SUITES/ENCRYPTION.md).

## Vault encryption

[Container and device profiles](VAULTS.md) · [Filesystem choices](#filesystems)

### Platform or upstream support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| VeraCrypt | Privileged | ✓ | ✓ | ✓ | — | `tcplay` |
| LUKS2 | ✓ | — | — | — | — | — |
| LUKS1 | ✓ | — | — | — | — | ✓ |
| Apple Encrypted Disk Image | — | ✓ | — | — | — | — |
| APFS Encrypted | — | ✓ | — | — | — | — |
| GELI | — | — | ✓ | — | — | — |
| softraid CRYPTO | — | — | — | ✓ | — | — |
| softraid RAID1C | — | — | — | ✓ | — | — |
| CGD | — | — | — | — | ✓ | — |

### Lurker-provided support

| Encryption method | Linux |
| --- | --- |
| LUKS1 and LUKS2 | [Unprivileged files](VAULTS.md#linux-unprivileged-luks) with `lurker-luks` |
| VeraCrypt | [Unprivileged files](VAULTS.md#linux-unprivileged-veracrypt) with `lurker-veracrypt` |

## Folder encryption

[Folder profiles and backing filesystem limits](FOLDERS.md)

### Platform or upstream support

| Encryption method | Linux | macOS | FreeBSD |
| --- | --- | --- | --- |
| gocryptfs | ✓ | — | ✓ |
| CryFS | ✓ | ✓ | ✓ |
| Cryptomator | ✓ | ✓ | — |
| PEFS | — | — | ✓ |

### Lurker-provided support

| Encryption method | macOS | FreeBSD | OpenBSD | NetBSD |
| --- | --- | --- | --- | --- |
| gocryptfs | FUSE-T FSKit | Timestamp fix | — | — |
| CryFS | FUSE-T FSKit | — | Native FUSE | Private ReFUSE and puffs |
| Cryptomator | — | FUSE3 | — | — |

On NetBSD, CryFS requires [user mounts and access to `/dev/puffs`](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cryfs).
It supports neither exFAT backing nor SQLite WAL.

DragonFly BSD directory engines require [writable FUSE](FOLDERS.md#experimental-dragonfly-bsd-paths).

## Single-file encryption

[Single-file methods](FILES.md) · [Post-quantum support by platform](POST_QUANTUM.md)

### Platform or upstream support

| Encryption method | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| age | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| GnuPG (OpenPGP) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OpenSSL CMS | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

## Filesystems

[Drivers, access limits and combinations](FILESYSTEMS.md) cover the
filesystem **inside** an encrypted volume.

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

See [NetBSD access limits](FILESYSTEMS.md#netbsd) and
[remaining checks](../../PLAN/NOTES.md#remaining-netbsd-qualification).

### Experimental support

The table lists operations under evaluation. See [availability and write limits](FILESYSTEMS.md#experimental-paths).

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD |
| --- | --- | --- | --- | --- | --- | --- |
| ext4 | — | Writes | — | — | Writes | Needs writable FUSE |
| XFS | — | — | — | RO | — | — |
| APFS | Writes disabled | — | RO | RO | — | — |
| UFS1 / FFSv1 | Writes | — | — | — | — | — |
| UFS2 / FFSv2 | Writes | Writes | — | — | — | — |
| HAMMER2 | Writes | — | Writes | — | — | — |
| NTFS | — | — | — | — | — | Needs writable FUSE |
| exFAT | — | — | — | — | — | Needs writable FUSE |
