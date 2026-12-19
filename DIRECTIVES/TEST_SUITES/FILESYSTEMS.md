# Filesystem support cases

Use the [filesystem catalog](../SPECS/CATALOGS/FILESYSTEMS.md) to select
eligible paths. Test [experimental operations](../SPECS/DEVELOPMENT.md#experimental-filesystem-support)
on the same stable target using disposable fixtures. Record the package
or OS mechanism that provides each component. If Lurker supplies it,
verify the installed release artifact. Keep results and limitations
distinct from ordinary support. A test-host build alone gives no release
credit. The package must expose the operation under test.

Run the applicable profile independently on each named build host. The platform tables enumerate each filesystem, backend and source kind. A writable disk case (V01) creates a filesystem inside one encrypted file or assigned device. A directory case (V02) exercises one encrypted directory on a plain native filesystem. A reader case (V03) opens a seeded existing volume and checks native access flags and readback.

| Hosts | Native filesystem cases | Additional selection |
| --- | --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Linux](platforms/LINUX.md) | Run the common Linux cases on each distro and its own D01–D06 row. |
| macOS | [macOS](platforms/MACOS.md) | Separate disk images, APFS data volumes, VeraCrypt files and assigned partitions. |
| FreeBSD | [FreeBSD](platforms/FREEBSD.md) | Assess packaged APFS readers and HAMMER2 writers as experiments. |
| NetBSD | [NetBSD](platforms/NETBSD.md) | Cover CGD files and GPT wedges. Keep experimental ext4 writes on disposable fixtures. |
| OpenBSD | [OpenBSD](platforms/OPENBSD.md) | Use V03 for compatible ext4. Test packaged XFS and APFS readers separately as experiments. |
| DragonFly BSD | [DragonFly BSD](platforms/DRAGONFLYBSD.md) | Use native HAMMER2, UFS1 and the FAT32 exchange case. Keep writable FUSE cases inactive. |

Apply [storage lifecycle assertions](STORAGE.md) with the [fixed fixtures](FIXTURES.md). Record boot and mount identity, caller access, hashes before and after close, append and reopen, and cleanup. Report disk support by OS, filesystem, backend and source. Record directory-engine restrictions separately. A missing prerequisite blocks only its dependent cases. A reader pass qualifies reading existing media. Grant writable support only for a successful native create, read/write, close and reopen on the installed artifact.


Use the [qualification benchmark](SUPPORT.md) for availability labels and the [assessed capability table](CAPABILITIES.md) for the fixed scores.
