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

Creation needs a formatter and a writable driver. Follow the
[delivery rules](../DEVELOPMENT.md#delivery-of-patches-and-extensions)
for both, including any required helpers.

### Linux

Use the distribution drivers and formatters for ext4, Btrfs, XFS, NTFS,
exFAT and FAT32. ZFS requires the [OpenZFS module and tools](../../ENVIRONMENT_SETUP/LINUX.md#kernel-and-filesystem-preparation).

Login-user [LUKS](VAULTS.md#linux-unprivileged-luks) and
[VeraCrypt](VAULTS.md#linux-unprivileged-veracrypt) file vaults use
`lurker-fs` and embedded LKL for Btrfs (default), ext4, XFS, NTFS, exFAT
and FAT32. Open-only requests need just the crypto transport.
Physical devices and ZFS require the privileged route.

The login-user formatter uses the LUKS sector size so the same filesystem
can mount through dm-crypt. With 4096-byte sectors, ext4 uses 4096-byte
blocks and FAT32 needs a vault of at least 280 MiB.
For new login-user XFS vaults, `mkfs.xfs` uses `-m metadir=0`.
The embedded XFS driver cannot mount metadata directories.

### macOS

APFS, exFAT and FAT32 use system facilities. NTFS writes require the
TT NTFS Native FSKit extension. OpenZFS uses its native driver and tools. New pools
also require the signed [create utility](../../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md#creating-openzfs-pools).
See [Apple image prerequisites](../../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md).
Apple Encryption uses APFS for devices. The desktop shows only **APFS (Encrypted)** for this target and omits `--filesystem`.

On exFAT and FAT32 mounts with `noowners`, the displayed mode can be
`0700` while another local user can read or change the files. Keep the
[parent directory private](../../../docs/usage.md#macos-containers).

The [LKL guardian](../../ENVIRONMENT_SETUP/native/macos/lkl-macfuse.md)
adds Btrfs and XFS on **VeraCrypt regular files only**. Apple disk images
and physical partitions cannot use this path.
The guardian checks the installed macFUSE 3 library's signing identity
before starting. If FUSE-T replaced it, only these two filesystem choices
require restoring native macFUSE 3.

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

On exFAT and NTFS inside softraid CRYPTO and VeraCrypt file vaults,
[`fstat` on an open file can fail after rename](../../../docs/usage.md#renaming-open-files-on-openbsd)
even when the new name is readable. Prefer FFSv1 or FFSv2 for applications
that require this operation.

### NetBSD

CGD supports FFSv1 and FFSv2 with journaling, FAT32 and ZFS.
Keep the CGD recovery parameters with each image.

- **NTFS** uses pkgsrc NTFS-3G with Lurker's private perfuse relay and
  access-cache version 1. Lurker checks the socket limit before formatting
  and reads the mounted root attributes before handing it to the caller.
  Ownership and modes are fixed. Named ACL changes are unsupported.
- **exFAT** uses pkgsrc fuse-exfat with private ReFUSE access policy 2.
  The formatter sees a sparse file sized to the disklabel slice. Lurker
  copies the initialized metadata, checks it with read-only exfatfsck and
  refuses mounts whose volume or cluster heap exceeds the slice.
  ReFUSE returns `EBUSY` if you try to remove an open file or replace it
  with a rename. Close the file before you remove or replace it.
- **HAMMER2** uses the optional [module and tools package](../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
  for the running GENERIC kernel and architecture. Load the matching module
  before selecting HAMMER2. The data filesystem is `@DATA`.
  https://github.com/kusumi/netbsd_hammer2

### DragonFly BSD

Use native UFS1 and HAMMER2. FAT32 covers VeraCrypt file exchange.
Ordinary HAMMER2 read/write coverage does not establish recovery after
power loss or storage exhaustion. Native vault mappings work
independently of writable FUSE.

## Experimental paths

Apply the [same delivery rules](../DEVELOPMENT.md#delivery-of-patches-and-extensions)
to extensions for these operations. Use disposable data for experiments.

- **Linux APFS.** No creation or writes. The writer warns of corruption.
  Only a separately qualified read-only import could enter stable scope.
  https://raw.githubusercontent.com/linux-apfs/linux-apfs-rw/80f5db04ecd3b240fee4c67829a5b5465f11f63f/README.rst
- **Linux HAMMER2.** Stable builds disable creation and writes.
  The [optional bundle](../../BUILD_AND_PACKAGING/packaging/linux-native-packaging.md#optional-hammer2-bundle)
  supplies a matching module and formatter where distribution packages
  lack them. Limit experimental writes to disposable images.
  https://raw.githubusercontent.com/jdmanring/linux_hammer2/84b431b67b26e8f0f56f23455ac063be52e31757/README.md
- **FreeBSD HAMMER2.** Use the platform package for experimental writes
  on disposable images.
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
  The upstream data-loss warning still applies.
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
- **DragonFly BSD ext4, NTFS and exFAT.** Writes require writable FUSE
  on the stable OS.
