# Filesystem support cases

Use the [filesystem catalog](../SPECS/CATALOGS/FILESYSTEMS.md) to select
eligible paths. Test [experimental operations](../SPECS/DEVELOPMENT.md#experimental-filesystem-support)
on the same stable target using disposable fixtures. Identify the driver
and the operations exercised. Report experimental results separately.

Run the applicable profile independently on each named build host. The platform tables enumerate each filesystem, backend and source kind. A writable disk case (V01) creates a filesystem inside one encrypted file or assigned device. A directory case (V02) exercises one encrypted directory on a plain native filesystem. A reader case (V03) opens a seeded existing volume and checks native access flags and readback.

| Hosts | Native filesystem cases | Additional selection |
| --- | --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Linux](platforms/LINUX.md) | Run the common Linux cases on each distro and its own D01–D06 row. |
| macOS | [macOS](platforms/MACOS.md) | Separate disk images, APFS data volumes, VeraCrypt files and assigned partitions. |
| FreeBSD | [FreeBSD](platforms/FREEBSD.md) | Assess packaged APFS readers and HAMMER2 writers as experiments. |
| NetBSD | [NetBSD](platforms/NETBSD.md) | Cover CGD files and GPT wedges. Keep experimental ext4 writes on disposable fixtures. |
| OpenBSD | [OpenBSD](platforms/OPENBSD.md) | Use V03 for compatible ext4. Test packaged XFS and APFS readers separately as experiments. |
| DragonFly BSD | [DragonFly BSD](platforms/DRAGONFLYBSD.md) | Use native HAMMER2, UFS1 and the FAT32 exchange case. Keep writable FUSE cases inactive. |

Use the [storage checks](STORAGE.md), [fixed fixtures](FIXTURES.md)
and [filesystem benchmark](SUPPORT.md). Report the tested operation and
its outcome separately from the catalog's support category.
