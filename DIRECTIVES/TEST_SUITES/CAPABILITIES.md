# Native filesystem capability assessments

These scores include experimental configurations. They describe assessed
capability independently of the current test verdict. Use the [support catalog](../SPECS/CATALOGS/README.md) for stable eligibility and the
[filesystem cases](FILESYSTEMS.md) for test scope. Even a full score
cannot justify changing the host kernel or installing an excluded driver.

| Hosts | Filesystems | Capability |
| --- | --- | --- |
| Arch Linux, Gentoo | ext4, Btrfs, XFS, APFS, UFS1, UFS2, HAMMER2, exFAT, ZFS | 5/5 |
| Debian | ext4, Btrfs, XFS, APFS, UFS1, exFAT, ZFS | 5/5 |
| Ubuntu | ext4, Btrfs, XFS, APFS, UFS1, HAMMER2, exFAT, ZFS | 5/5 |
| OpenBSD | UFS1, UFS2, NTFS | 5/5 |
| OpenBSD | exFAT | 4/5 |
| OpenBSD | ext4, XFS, APFS | 1/5 |
| OpenBSD | Btrfs, HAMMER2, ZFS | 0/5 |
| macOS | UFS1, HAMMER2 | 0/5 |
| FreeBSD | APFS | 1/5 |
| NetBSD | Btrfs, XFS, APFS | 0/5 |
| DragonFly BSD | XFS, APFS | 1/5 |
| DragonFly BSD | Btrfs, UFS2, ZFS | 0/5 |
| Fedora | ext4, Btrfs, XFS, APFS, UFS1, HAMMER2, exFAT, ZFS | 5/5 |
| Arch Linux, Debian, Fedora, Gentoo, openSUSE, Ubuntu | NTFS | 4/5 |
| Debian, Fedora, Ubuntu | UFS2 | 3/5 |
| Debian | HAMMER2 | 5/5 |
| openSUSE | ext4, Btrfs, XFS, APFS, UFS1, HAMMER2, exFAT, ZFS | 4/5 |
| openSUSE | UFS2 | 4/5 |
| macOS | APFS, ext4, NTFS, exFAT, ZFS, UFS2 | 4/5 |
| macOS | Btrfs, XFS | 2/5 |
| FreeBSD | ext4, UFS1, UFS2, HAMMER2, NTFS, exFAT, ZFS | 4/5 |
| FreeBSD | Btrfs, XFS | 2/5 |
| NetBSD | UFS1, UFS2, ext4, HAMMER2, NTFS | 4/5 |
| NetBSD | exFAT | 4/5 |
| NetBSD | ZFS | 3/5 |
| DragonFly BSD | ext4, UFS1, HAMMER2, NTFS, exFAT | 5/5 |
