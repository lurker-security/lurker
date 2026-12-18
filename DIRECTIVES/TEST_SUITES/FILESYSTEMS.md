# Filesystem support cases

Use the [filesystem catalog](../SPECS/CATALOGS/FILESYSTEMS.md) to select
eligible paths. Keep experimental cases inactive in stable workflows.
The installed-package planner retains all historical case definitions in
the inventory and excludes operations that would run experimental drivers.
It explains the restriction for a directly requested case. Linux L08 still
checks refusals without starting those drivers. The exclusions apply to
plain directory backing, encrypted images and devices alike.

Run the applicable profile independently on each named build host. The platform tables enumerate each filesystem, backend and source kind. A writable disk case (V01) creates a filesystem inside one encrypted file or assigned device. A directory case (V02) exercises one encrypted directory on a plain native filesystem. A reader case (V03) opens a seeded existing volume and checks native access flags and readback.

| Hosts | Native filesystem cases | Additional selection |
| --- | --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Linux](platforms/LINUX.md) | Run the common Linux cases on each distro and its own D01–D06 row. |
| macOS | [macOS](platforms/MACOS.md) | Separate disk images, APFS data volumes, VeraCrypt files and assigned partitions. |
| FreeBSD | [FreeBSD](platforms/FREEBSD.md) | APFS import uses V03. |
| NetBSD | [NetBSD](platforms/NETBSD.md) | Cover CGD files and GPT wedges. |
| OpenBSD | [OpenBSD](platforms/OPENBSD.md) | Compatible ext4, XFS and APFS imports use V03. |
| DragonFly BSD | [DragonFly BSD](platforms/DRAGONFLYBSD.md) | Use native HAMMER2 and the listed userspace drivers. |

Apply [storage lifecycle assertions](STORAGE.md) with the [fixed fixtures](FIXTURES.md). Record boot and mount identity, caller access, hashes before and after close, append and reopen, and cleanup. Report disk support by OS, filesystem, backend and source. Record directory-engine restrictions separately. A missing prerequisite blocks only its dependent cases. A reader pass qualifies reading existing media. Grant writable support only for a successful native create, read/write, close and reopen on the installed artifact.


Use the [qualification benchmark](SUPPORT.md) for availability labels and the [assessed capability table](CAPABILITIES.md) for the fixed scores.
