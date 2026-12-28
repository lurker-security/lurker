# Filesystem cases

Use the [product catalog](../SPECS/CATALOGS/FILESYSTEMS.md) and the
[stable method list](../../tools/lurker-test-suites/src/lurker_lab/suites/planning/experimental_filesystems.py).
The test plan selects a filesystem for a specific method and host.
A filesystem can be stable for one method and experimental for another.

## Vault files

V01 creates and opens a new vault file. It writes and reads the
[fixed payload](MOUNTED_PAYLOAD.md), closes the vault and checks the data
after a new open. Each method uses its reference filesystem first in the
coverage table. The `cli-filesystem` group covers the other formats.

| Host | Method | Reference | Other writable formats |
| --- | --- | --- | --- |
| Each of the six Linux hosts | LUKS2, VeraCrypt | Btrfs | ext4, XFS, NTFS, exFAT, FAT32, ZFS |
| FreeBSD | GELI, VeraCrypt | UFS2 | UFS1, ext4, Btrfs, XFS, NTFS, exFAT, ZFS |
| NetBSD | CGD | UFS2 | UFS1, FAT32, NTFS, exFAT, HAMMER2, ZFS |
| OpenBSD | softraid CRYPTO, VeraCrypt | UFS2 | UFS1, NTFS, exFAT |
| DragonFly BSD | LUKS1 | UFS1 | HAMMER2 |
| DragonFly BSD | VeraCrypt | HAMMER2 | UFS1, FAT32 |
| macOS | Apple Encryption | APFS | exFAT, FAT32, NTFS, ZFS |
| macOS | VeraCrypt | exFAT | APFS, FAT32, NTFS, ZFS, Btrfs, XFS |

Apple Encryption uses the same method for [APFS devices](platforms/MACOS.md).
The vault file table counts only disk images for that method.

The planner lists 174 writable combinations of host, method and format.
Each Linux host has 21 privileged combinations and 18 login-user
combinations. Test all three methods with all seven formats in privileged
mode. Omit ZFS in login-user mode. Check the FAT32 serial and geometry on
the same mapper as the Linux `vfat` mount.

On OpenBSD, V03 opens an existing VeraCrypt file with ext4. It verifies
read-only access and the expected contents. A reader does not prove write support.

## Directory encryption

V02 uses a plain filesystem. Each directory engine in a row uses each
listed format. A case must prove the identity of the backing mount before use.

| Host | Engine | Plain filesystem |
| --- | --- | --- |
| Each Linux host | CryFS, gocryptfs, Cryptomator | Btrfs, ext4, XFS, NTFS, exFAT, ZFS |
| FreeBSD | CryFS, gocryptfs, Cryptomator | UFS2, UFS1, ext4, NTFS, exFAT, ZFS |
| FreeBSD | PEFS | UFS2, UFS1, ext4, ZFS |
| NetBSD | CryFS | UFS2, UFS1, NTFS, HAMMER2, ZFS |
| OpenBSD | CryFS | UFS2, UFS1, NTFS |
| macOS | CryFS, gocryptfs, Cryptomator | APFS, exFAT, NTFS, ZFS |

DragonFly BSD has no supported directory engine. The suite checks its
empty Directory tab. See [storage cases](STORAGE.md) and [scope](SCOPE.md).
