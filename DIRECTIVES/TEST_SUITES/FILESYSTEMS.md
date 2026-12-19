# Filesystem support cases

Use the [filesystem catalog](../SPECS/CATALOGS/FILESYSTEMS.md) to select
operations by target. Mark experiments in the report and use disposable data.

- **V01** creates a filesystem inside an encrypted file or assigned device.
- **V02** exercises a directory vault on a plain filesystem.
- **V03** opens an existing volume and verifies read-only access and contents.

| Hosts | Native filesystem cases | Additional selection |
| --- | --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Linux](platforms/LINUX.md) | Run the common Linux cases on each distro and its own D01–D06 row. |
| macOS | [macOS](platforms/MACOS.md) | Separate disk images, APFS data volumes, VeraCrypt files and assigned partitions. |
| FreeBSD | [FreeBSD](platforms/FREEBSD.md) | Assess packaged APFS readers and HAMMER2 writers as experiments. |
| NetBSD | [NetBSD](platforms/NETBSD.md) | Cover CGD files and GPT wedges. Keep experimental ext4 writes on disposable fixtures. |
| OpenBSD | [OpenBSD](platforms/OPENBSD.md) | Use V03 for compatible ext4. Test packaged XFS and APFS readers separately as experiments. |
| DragonFly BSD | [DragonFly BSD](platforms/DRAGONFLYBSD.md) | Use native HAMMER2, UFS1 and the FAT32 exchange case. Keep writable FUSE cases inactive. |

Use the [storage checks](STORAGE.md), [fixed fixtures](FIXTURES.md)
and [filesystem benchmark](SUPPORT.md).
