# Writable filesystem integration matrix

This earlier proposal compares ways to format and mount unlocked
devices and containers. The [current catalog](../../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md)
records the operations Lurker offers. Use the [source and delivery rules](../../DIRECTIVES/SPECS/DEVELOPMENT.md#filesystem-sources)
for new integrations, including experiments on stable hosts. Commercial
and trial drivers are outside scope. The [historical survey](filesystem-support-matrix.md)
retains the original comparisons.

**C** means creation or formatting, **RW** means writable mounting, and
**Package** indicates a separate installation. **—** means no candidate
in this proposal. Check actual availability by target and release.

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD | Windows |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **ext4** | Native C/RW | — | Candidate RW (subset) | — | — | — | Ext4Fsd RW (subset) |
| **Btrfs** | Native C/RW | — | — | — | — | — | WinBtrfs C/RW |
| **XFS** | Native C/RW | — | — | — | — | — | — |
| **APFS** | — | Native C/RW | — | — | — | — | — |
| **UFS1 / FFSv1** | — | — | Native C/RW | Native C/RW | Native C/RW | Native C/RW | — |
| **UFS2 / FFSv2** | — | — | Native C/RW | Native C/RW | Native C/RW | Target C/RW | — |
| **HAMMER2** | — | — | — | — | — | Native C/RW | — |
| **NTFS** | Native RW + formatter package | Candidate RW | Package RW | Package RW | Package RW | — | Native C/RW |
| **exFAT** | Native C/RW | Native C/RW | Package C/RW | Package C/RW | Package C/RW | Target C/RW | Native C/RW |
| **OpenZFS** | Package C/RW | Candidate C/RW | Native C/RW | — | Candidate C/RW | — | — |

## Original integration priorities

1. **Native data volumes.** Use ext4 and Btrfs on Linux, APFS on macOS,
   UFS2 on FreeBSD, FFSv2 on OpenBSD and NetBSD, HAMMER2 on DragonFly BSD,
   and NTFS on Windows. Keep XFS as an established Linux choice. Include
   both UFS generations in the scope for all four BSDs, with separate
   formatter and mount qualification for each OS and format.
2. **Portable volumes.** Start with exFAT across Linux, macOS and Windows
   and the packaged drivers on FreeBSD, OpenBSD and NetBSD. DragonFly BSD
   needs writable FUSE on the target stable release for this exFAT route. NTFS
   gives Windows and Linux a journaled alternative. WinBtrfs is the
   Windows route to qualify for existing Linux Btrfs containers.
3. **Additional writable imports.** Qualify compatible ext4 on FreeBSD
   against its journal and feature limitations. Test Ext4Fsd on Windows
   against current Linux formatter defaults, journal recovery, and writable
   mounts on partitions and unlocked containers. Use the [macOS profile](../../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#macos)
   to evaluate NTFS writes on unlocked containers. Keep
   third-party APFS, ext4, and NTFS drivers optional. See the OS filesystem
   survey for beta and experimental drivers.
4. **OpenZFS pools.** Add FreeBSD and Linux first as a distinct single-device
   pool workflow. Qualify pool creation or import, dataset mount, and clean
   export before offering it. Use common feature flags when testing exchange.
   macOS and NetBSD are follow-up candidates with port-specific constraints.

For each selected route, verify formatting where offered, writable mount,
file creation and modification, clean unmount, and persistence after reopen.
For cross-OS support, create and write on each supported host in turn, then
reopen and verify the data on the other host. Where one host supports writable
import only, create on the formatting host and test edits in both directions.
Qualify physical-device and container-backed routes separately.

## BSD UFS compatibility

Qualify cross-BSD writes separately from each OS's native create and mount
workflow. Test the disk format and journal together. NetBSD FFSv2ea has a
separate disk signature. DragonFly UFS1 uses spare inode fields for 48-bit
timestamps, so its compatibility depends on how the other OS uses those
fields. See https://wiki.netbsd.org/features/UFS2ea/ and
https://lists.dragonflybsd.org/pipermail/commits/2019-March/718475.html.

DragonFly's native UFS driver handles UFS1. The UFS2 target requires a
writable driver and formatter qualified on DragonFly. One candidate is
`fuse-ufs`, which documents experimental writes for FreeBSD UFSv2 and lists
Linux, FreeBSD, and OpenBSD as supported hosts. Evaluating a DragonFly port
requires working writable FUSE on the selected stable OS.
See https://github.com/realchonk/fuse-ufs

## Exclusions in the original proposal

- **F2FS** meets the technical requirements for a writable filesystem. Its
  emphasis on NAND flash, including SD cards, eMMC, and SSDs, makes it a
  lower priority for this general-purpose scope. Also exclude **bcachefs**,
  **ReFS**, and **FAT12/16** here. The current catalog includes FAT32
  for selected exchange workflows.
- **HFS+, ext2/ext3, HAMMER1, JFS, and ReiserFS** are lower-priority legacy
  choices. The selected filesystems cover their typical new-volume use cases.
- **BSD LFS, NILFS2, UDF, and the specialty flash and zoned filesystems** have
  narrower workloads. Dedicated cluster and SAN filesystems such as
  **GFS2, OCFS2, VxFS, StorNext, and IBM Storage Scale** carry separate
  deployment and management requirements.
- **ISO 9660, SquashFS, EROFS**, and other read-only formats or reader-only
  driver paths are outside the writable-volume scope.
