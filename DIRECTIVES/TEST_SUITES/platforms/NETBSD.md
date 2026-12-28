# NetBSD cases

Limit [experimental ext4 writes](../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths)
to disposable images, including directory backings.

Use the native amd64 package. Test CGD with passwords and CryFS with its fixed password profile.
Use FFSv2 for default fixtures. Record the puffs, ReFUSE and perfuse prerequisites and user-mount permissions.

Select `--host netbsd --suite storage` with the [development round procedure](../ROUND.md) to run S03 and N01.
These cases require the installed pkgsrc candidate. The CLI uses the assigned native sudo.
Verify the original CGD sidecar, the vnode disk's backing inode, the CGD device, the FFSv2 superblock, and active WAPBL.
Before and after each workload, compare the same source chain. After each ordinary close, verify release of the native devices and process references.
Use each installed-product receipt as the evidence for its case.

Use `--host netbsd --suite netbsd` for N03, N05 and the CGD V09 case.
Verify [the NTFS prerequisites](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-ntfs) before you create an NTFS fixture in N03.

The `bsd-file-storage` selection runs V01 with separate CGD files for NTFS, FAT32, HAMMER2, ext4, exFAT, and ZFS. For NTFS, the script checks the socket buffer limit before it creates the image. For HAMMER2, supply the native writable driver and tools. For ZFS, supply the native module and the base system tools. Before the storage inventory, V01 checks the module list and loads ZFS if necessary. The script uses a 1032 MiB image and checks the disklabel slice, the native signature, and the DATA filesystem and cluster UUIDs. For ext4 and exFAT, supply the native format and mount tools and the verified NetBSD FUSE prerequisites. The script checks the ext4 UUID or exFAT serial and the filesystem size. It also checks the ext4 feature flags. Each case checks the disklabel recovery sidecar, original vnode, and native mount. It verifies the namespace changes, final file hashes, owner modes, and access from a separate account before the final close.

For V01 exFAT, keep the descriptor open during file removal.
An `EBUSY` result fails the namespace check. The executor verifies the
original mount or its absence and the original CGD chain. It uses the
image for the ordinary cleanup close and checks both device releases.

V09 creates a fresh default CGD file with a password. It reads the sidecar of the original closed image. It checks AES-XTS, the 512-bit key length, the FFS verifier, and the fixed Argon2id parameters. It verifies that the image has no native references before it removes the image and sidecar.
For N03, verify the original CGD image, its disklabel recovery sidecar and the mounted NTFS partition.
Try to change the mode of a new file and add a named ACL. Record each result, the file owner and its mode.
For N05, verify an ordinary write, a read and an append on the disposable CryFS mount.
Record the result of a shared writable mapping request separately from ordinary I/O.
Require clean ordinary close and verify that the host process and mount inventories return to their initial state.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | CGD on a regular file | ufs1, ufs2, hammer2, ntfs, exfat, zfs, fat32 |
| V01 | CGD on a disposable image | ext4 (experimental writes) |
| V02 | CryFS on plain scratch filesystems | ext4, ufs1, ufs2, hammer2, ntfs, zfs |

Use the NetBSD ext4 feature profile. Verify active WAPBL for writable FFS and the write-enabled external HAMMER2 driver.
Exclude exFAT as a CryFS backing. Btrfs, XFS and APFS have no qualified product route.
Keep VeraCrypt, gocryptfs and Cryptomator outside the positive matrix.

| ID | Procedure | Required result |
| --- | --- | --- |
| N01 | Create a CGD image. Move its parameter file aside after close. Restore it after a failed open. | Open requires the original sidecar. After restoration, the FFS verifier and five hashes match. Preserve both original files. |
| N03 | Try permission and named ACL changes on a CGD NTFS fixture. | Mounted files retain the fixed caller UID/GID and mode policy. The driver cannot grant the requested named ACL. |
| N05 | Test the documented shared writable mapping limit on a disposable CryFS mount. | Verify ordinary file writes and reads. Record the unavailable shared writable mapping separately. Give no application WAL credit. |

## CGD and CryFS checks

The ext4, exFAT and NTFS filesystems can exceed the CGD data slice. Compare the full filesystem extent to the original
slice before writing. Stop on overflow. For ZFS, reject an oversized pool.
Verify the pool and dataset identities after import.

A successful CryFS cross-parent rename can leave the destination inaccessible.
Verify the destination contents and the original open descriptor on FFSv1,
FFSv2, NTFS and ZFS through packaged ReFUSE. Keep the
[destination syscall](../MOUNTED_NAMESPACE.md) separate from the final
`fstat` on the original descriptor. Run the
[engine comparison](../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#cryfs-rename-qualification)
separately from V02.

## R03 CryFS sync

Repeat [R03](../REGRESSION.md#r03-folder-worker-recovery) on plain FFSv2
with the installed package. Verify that the worker loads private ReFUSE
and that file, payload-directory and mount-root sync reach the corresponding
CryFS callbacks. Require every committed byte after worker loss and reopen.
For fault isolation, interrupt the identified worker in separate trials
after each sync and check only the data and names committed at that point.
Keep the full R03 verdict separate. Rerun R02, V02 with overlapping opens
and V01 on CGD exFAT to check access and handle lifetime.

## V02 plain ext4 backing

Use `--suite bsd-directory-storage` for CryFS on ext4. The suite formats a new 512 MiB image with the features supported by the native `fuse-ext2` driver. It checks the ext4 UUID, the original vnode, and the writable PUFFS mount. The login owns the private ciphertext directory.

## V02 module checks for HAMMER2 and ZFS

Under the host lock, the worker checks the filesystem module and loads it
if necessary. If the module cannot load, the worker marks the case
`BLOCKED` and stops before it creates the image.

Once the module is available, the worker records the initial storage
inventory, including the module and its dependencies. It checks the module
again before attaching the image. After cleanup, the full storage inventory
must match the initial inventory.

## V02 plain HAMMER2 backing

Use `--suite bsd-directory-storage` for the CryFS case on plain HAMMER2. Supply the writable NetBSD HAMMER2 driver and its native tools. The script checks for 1 GiB of free space before it creates an image. It formats only the vnode that holds that image. It checks the `DATA` filesystem and cluster UUIDs from the formatter against the mounted filesystem. The login owns the private ciphertext directory.

Allow the login account to open the mount parent for descriptor checks. Keep the administrator journal private.

## V02 plain ZFS backing

Use `--suite bsd-directory-storage` for the CryFS case on plain ZFS. Supply the native ZFS module and tools. The script checks for 512 MiB of free space. It creates one pool on the vnode that holds the original image. The pool has one dataset, no persistent cache file, and a mountpoint set to `legacy`. The script checks the pool GUID, dataset GUID, and writable mount. It unmounts the dataset and exports the original pool before it detaches the vnode.

## V02 plain NTFS backing

Use `--suite bsd-directory-storage` for the installed CryFS case on plain NTFS. Supply the [native NTFS prerequisites](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-ntfs). The script checks the socket buffer limit before it allocates a fixture. It formats a private 512 MiB image and attaches it to one vnode disk. It verifies the image inode, writable perfuse mount, login ownership, and NTFS serial. The script runs the fixed payload and namespace sequence inside the CryFS vault. It checks access for both accounts. It closes the CryFS mount, unmounts NTFS, and verifies that the original vnode releases the image.

Use `lurker/crates/lurker-core/src/bsd/netbsd/filesystems.rs` for the driver paths.
Use `DIRECTIVES/ENVIRONMENT_SETUP/native/netbsd/README.md` for the exact host prerequisites.
Never classify a missing sidecar, forced import or successful retry as a clean first open or close.
