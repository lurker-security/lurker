# Filesystems inside encrypted volumes

The [filesystem tables](README.md#filesystems) cover VeraCrypt and native
disk or container encryption. [Folder backings](FOLDERS.md#backing-filesystem-limits)
have separate requirements. A supported method and a supported filesystem
need a working combination on the same OS and source type.

## Access rules

- **RW** requires creation, read/write access, normal close and intact data
  on reopen. Matching drivers, formatters and routine host configuration
  are prerequisites. FAT32 covers the listed exchange workflows.
- **RO** permits import of existing media only. The ordinary mount action
  selects an eligible writer first, then an eligible reader automatically.
  Enforce read-only access at every applicable layer without adding a
  selector, prompt or notice. Creation always requires writable support.
- Withholding writes sets a ceiling of read-only access. Only advertise a
  reader after qualifying the actual import path. A diagnostic reader or
  a disabled writer alone gives no access.
- Exclude a combination that corrupts or loses data until the fix passes
  the affected checks. Keep [native test cases](../../TEST_SUITES/FILESYSTEMS.md)
  separate from release decisions. Existing cases include experimental work.

## Stable installation paths

Apply the [filesystem source rules](../DEVELOPMENT.md#filesystem-sources)
to each formatter, driver, extension and patch. A packaged formatter
alone cannot supply missing kernel support. The [current create list](../../../lurker/crates/lurker-core/src/api.rs)
limits the filesystems an installed driver can enable. Check both the
application and driver. For separately built helpers, verify the
[release package](../../BUILD_AND_PACKAGING/BUILD.md#experimental-filesystems-and-companion-packages)
as well as the development recipe.

### Linux

All six distributions use the same filesystem policy. Use the kernel or
stable packaged drivers and formatters for ext4, Btrfs, XFS, NTFS, exFAT
and FAT32. Test these paths without replacement drivers. NTFS and exFAT both count as platform read/write support.

OpenZFS is optional. Require stable utilities and a compatible module
for the running distribution kernel. Prefer the distribution's packages,
including automatic module builds. Verify a normal installation on each
distribution before offering ZFS. If the supported versions do not work
together, leave ZFS unavailable there. Do not pin newer upstream ZFS to
accommodate a different kernel. See [Linux setup](../../ENVIRONMENT_SETUP/LINUX.md#kernel-and-filesystem-preparation)
and [open qualification work](../../PLAN/OPTIONAL_STORAGE.md#filesystem-support).

[Unprivileged VeraCrypt](VAULTS.md#linux-unprivileged-veracrypt) adds
regular-file access to ext4, Btrfs, XFS, NTFS, exFAT and FAT32 using
`lurker-fs` and embedded LKL. Btrfs is the default. This path neither needs
a custom host kernel nor covers LUKS, physical devices or ZFS.

### macOS

APFS, exFAT and FAT32 use system facilities. NTFS writes require the
TT NTFS Native FSKit extension. OpenZFS uses its native driver and tools.
See [Apple image prerequisites](../../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md).
Encrypted APFS data volumes always use APFS.

The [LKL guardian](../../ENVIRONMENT_SETUP/native/macos/lkl-macfuse.md)
adds Btrfs and XFS on **VeraCrypt regular files only**. Apple disk images
and physical partitions cannot use this path.

### FreeBSD

Use UFS1, UFS2, ZFS, NTFS, exFAT or the compatible ext4 profile supported
by `ext2fs`. Do not infer compatibility with arbitrary Linux ext4 features.
The [LKL guardian](../../ENVIRONMENT_SETUP/native/freebsd/lkl/README.md)
adds Btrfs and XFS for GELI and VeraCrypt files and guarded data partitions.
Those routes require 512-byte providers. See the [BSD profiles](VAULTS.md#native-bsd-create-profiles).

### OpenBSD

Use FFSv1, FFSv2, NTFS or exFAT for creation. The automatic ext4 reader
covers existing VeraCrypt files without the `64bit`, `metadata_csum_seed`
and `orphan_file` features. See the [import fixtures](../../TEST_SUITES/FIXTURES.md).

### NetBSD

CGD supports FFSv1 and FFSv2 with journaling, FAT32 and ZFS. Reboot
coverage for ZFS requires [graceful export](../../ENVIRONMENT_SETUP/native/netbsd/README.md#zfs-shutdown-hook-for-n06).
Keep the CGD recovery parameters with each image.

- **NTFS** uses pkgsrc NTFS-3G with Lurker's private perfuse relay and
  access-cache version 1. Lurker checks the socket limit before formatting
  and reads the mounted root attributes before handing it to the caller.
  Ownership and modes are fixed. Named ACL changes are unsupported.
- **exFAT** uses pkgsrc fuse-exfat with private ReFUSE access policy 2.
  The formatter sees a sparse file sized to the disklabel slice. Lurker
  copies the initialized metadata, checks it with read-only exfatfsck and
  refuses mounts whose volume or cluster heap exceeds the slice.
- **HAMMER2** uses the optional [module and tools package](../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
  for NetBSD 11.1 GENERIC amd64. Load the matching module before selecting
  HAMMER2. The data filesystem is `@DATA`.
  https://github.com/kusumi/netbsd_hammer2

### DragonFly BSD

Use native UFS1 and HAMMER2. FAT32 covers VeraCrypt file exchange.
Ordinary HAMMER2 read/write coverage does not establish recovery after
power loss or storage exhaustion. Native vault mappings work
independently of writable FUSE.

## Experimental paths

Use the [experimental support policy](../DEVELOPMENT.md#experimental-filesystem-support).
Check delivery, safety and test results for the specific operation. An
experimental label alone neither authorizes writes nor rules out packaging.

- **Linux APFS.** No creation or writes. The writer warns of corruption.
  Only a separately qualified read-only import could enter stable scope.
  https://raw.githubusercontent.com/linux-apfs/linux-apfs-rw/80f5db04ecd3b240fee4c67829a5b5465f11f63f/README.rst
- **Linux HAMMER2.** A reasonable extension where Linux lacks the
  filesystem. The [builder](../../../tools/environment/scripts/build-linux-hammer2.py)
  stages an upstream module and formatter. The current package omits
  them and the application disables creation. Prefer a matching upstream package
  or include the source, patches and built package in Lurker. Test writes
  only on disposable images as upstream directs.
  **FreeBSD HAMMER2** can use a matching platform package for experimental
  evaluation. Its writes also remain experimental. The native DragonFly
  implementation and the NetBSD port have separate support decisions.
  https://raw.githubusercontent.com/jdmanring/linux_hammer2/84b431b67b26e8f0f56f23455ac063be52e31757/README.md
  https://raw.githubusercontent.com/freebsd/freebsd-ports/main/filesystems/hammer2/Makefile
- **Linux UFS1.** The kernel marks `CONFIG_UFS_FS_WRITE` dangerous.
  Use only capabilities already present on the target. Never rebuild the
  system driver to enable writes. The historical `makefs-freebsd` and
  `44bsd` path uses 512-byte LUKS2 sectors for initial probing, even for
  Twofish. Preserve existing volume geometry on unlock.
  https://raw.githubusercontent.com/torvalds/linux/v7.3/fs/ufs/Kconfig
- **Linux and macOS UFS2.** The upstream `fuse-ufs` writer is experimental.
  The [macOS fixes](../../ENVIRONMENT_SETUP/native/macos/fuse-ufs.md)
  address allocation and short writes and refuse directory moves between
  parents. The [Linux recipe](../../ENVIRONMENT_SETUP/native/linux-ufs2/README.md)
  has different safeguards. Neither writer is a standard create option.
  Any experimental package must carry its fixes and respect upstream
  data-loss warnings.
  Native BSD UFS/FFS drivers are independent.
  https://github.com/realchonk/fuse-ufs
- **macOS and NetBSD ext4.** The `fuse-ext2` writer carries a data-loss
  warning. Limit experiments to disposable data. Keep ordinary writes
  disabled, including use as folder backing.
  https://github.com/alperakcan/fuse-ext2
- **FreeBSD and OpenBSD APFS, OpenBSD XFS.** The existing VeraCrypt
  import cases are read-only. Both reader projects classify their
  implementations as experimental. Where installable, test read-only
  enforcement and unchanged media before offering either reader.
  https://raw.githubusercontent.com/libyal/libfsapfs/main/README
  https://raw.githubusercontent.com/libyal/libfsxfs/main/README
- **DragonFly BSD ext4, NTFS and exFAT.** The retained writers require
  writable FUSE. Reconsider them when a supported stable kernel and
  userland provide the required operations. Qualify each driver and
  backend through a normal package installation before enabling writes.
