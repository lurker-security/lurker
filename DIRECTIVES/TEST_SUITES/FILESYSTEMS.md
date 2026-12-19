# Filesystem support cases

Use the [filesystem catalog](../SPECS/CATALOGS/FILESYSTEMS.md) to select
eligible paths. Keep experimental cases inactive in stable workflows.

Run the applicable profile independently on each named build host. The platform tables enumerate each filesystem, backend and source kind. A writable disk case (V01) creates a filesystem inside one encrypted file or assigned device. A directory case (V02) exercises one encrypted directory on a plain native filesystem. A reader case (V03) opens a seeded existing volume and checks native access flags and readback.

| Hosts | Native filesystem cases | Additional selection |
| --- | --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Linux](platforms/LINUX.md) | Run the common Linux cases on each distro and its own D01–D06 row. |
| macOS | [macOS](platforms/MACOS.md) | Separate disk images, APFS data volumes, VeraCrypt files and assigned partitions. |
| FreeBSD | [FreeBSD](platforms/FREEBSD.md) | Keep APFS import and HAMMER2 writes inactive. |
| NetBSD | [NetBSD](platforms/NETBSD.md) | Cover CGD files and GPT wedges. Keep ext4 writes inactive. |
| OpenBSD | [OpenBSD](platforms/OPENBSD.md) | Use V03 for compatible ext4. Keep XFS and APFS imports inactive. |
| DragonFly BSD | [DragonFly BSD](platforms/DRAGONFLYBSD.md) | Use native HAMMER2, UFS1 and the FAT32 exchange case. Keep writable FUSE cases inactive. |

Apply [storage lifecycle assertions](STORAGE.md) with the [fixed fixtures](FIXTURES.md). Record boot and mount identity, caller access, hashes before and after close, append and reopen, and cleanup. Report disk support by OS, filesystem, backend and source. Record directory-engine restrictions separately. A missing prerequisite blocks only its dependent cases. A reader pass qualifies reading existing media. Grant writable support only for a successful native create, read/write, close and reopen on the installed artifact.


Use the [qualification benchmark](SUPPORT.md) for availability labels and the [assessed capability table](CAPABILITIES.md) for the fixed scores.
