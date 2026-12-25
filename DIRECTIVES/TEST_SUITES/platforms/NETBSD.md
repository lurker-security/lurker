# NetBSD cases

Limit [experimental ext4 writes](../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths)
to disposable images, including directory backings.

Use the native amd64 package. Test CGD with passwords and CryFS with its fixed password profile.
Use FFSv2 for default fixtures. Record the puffs, ReFUSE and perfuse prerequisites and user-mount permissions.

Select `--host netbsd --suite storage` with the [development round procedure](../ROUND.md) to run S03, S04 and N01.
These cases require the installed pkgsrc candidate. The CLI uses the assigned native sudo.
Verify the original CGD sidecar, the vnode disk's backing inode, the CGD device, the FFSv2 superblock, and active WAPBL.
Before and after each workload, compare the same source chain. After each ordinary close, verify release of the native devices and process references.
Use each installed-product receipt as the evidence for its case.

Select `--host netbsd --suite netbsd` to run N02, N03, N04, N05, CGD V01 on a GPT wedge, and the CGD V09 case with the installed pkgsrc candidate.
Verify [the NTFS prerequisites](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-ntfs) before you create an NTFS fixture in N03 or N04.

The `bsd-file-storage` selection runs V01 with separate CGD files for NTFS, FAT32, HAMMER2, ext4, exFAT, and ZFS. For NTFS, the script checks the socket buffer limit before it creates the image. For HAMMER2, supply the native writable driver and tools. For ZFS, supply the native module and the base system tools. Before the storage inventory, V01 and N06 check the module list and load ZFS if necessary. N06 repeats the check after reboot. The script uses a 1032 MiB image and checks the disklabel slice, the native signature, and the DATA filesystem and cluster UUIDs. For ext4 and exFAT, supply the native format and mount tools and the verified NetBSD FUSE prerequisites. The script checks the ext4 UUID or exFAT serial and the filesystem size. It also checks the ext4 feature flags. Each case checks the disklabel recovery sidecar, original vnode, and native mount. It verifies the namespace changes, final file hashes, owner modes, and access from a separate account before the final close.

For V01 exFAT, keep the descriptor open during file removal.
An `EBUSY` result fails the namespace check. The executor verifies the
original mount or its absence and the original CGD chain. It uses the
image for the ordinary cleanup close and checks both device releases.

V09 creates a fresh default CGD file with a password. It reads the sidecar of the original closed image. It checks AES-XTS, the 512-bit key length, the FFS verifier, and the fixed Argon2id parameters. It verifies that the image has no native references before it removes the image and sidecar.
For N03, verify the original CGD image, its disklabel recovery sidecar and the mounted NTFS partition.
Try to change the mode of a new file and add a named ACL. Record each result, the file owner and its mode.
For N04, put the CryFS vault in the mounted NTFS fixture. Run the namespace operations on the CryFS mount.
Close CryFS before you close CGD. Record the first CGD close and any later cleanup separately.
For N05, verify an ordinary write, a read and an append on the disposable CryFS mount.
Record the result of a shared writable mapping request separately from ordinary I/O.
Require clean ordinary close and verify that the host process and mount inventories return to their initial state.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | CGD on a regular file and a checked GPT wedge | ufs1, ufs2, hammer2, ntfs, exfat, zfs, fat32 |
| V01 | CGD on a disposable image | ext4 (experimental writes) |
| V02 | CryFS on plain scratch filesystems | ext4, ufs1, ufs2, hammer2, ntfs, zfs |

Use the NetBSD ext4 feature profile. Verify active WAPBL for writable FFS and the write-enabled external HAMMER2 driver.
Exclude exFAT as a CryFS backing. Btrfs, XFS and APFS have no qualified product route.
Keep VeraCrypt, gocryptfs and Cryptomator outside the positive matrix.

| ID | Procedure | Required result |
| --- | --- | --- |
| N01 | Create a CGD image. Move its parameter file aside after close. Restore it after a failed open. | Open requires the original sidecar. After restoration, the FFS verifier and five hashes match. Preserve both original files. |
| N02 | Create on the assigned wedge. Reopen with its recorded GPT UUID and geometry. | The root-owned recovery record under `/var/db/lurker/cgd/` binds that UUID. Revalidate the wedge before close. |
| N03 | Try permission and named ACL changes on a CGD NTFS fixture. | Mounted files retain the fixed caller UID/GID and mode policy. The driver cannot grant the requested named ACL. |
| N04 | Run the CryFS namespace workload on NTFS. Close CryFS first, then request normal backing close once. | Require a successful first close. Record an actual EBUSY as failure. A later ordinary close can release the fixture. Preserve both observations. |
| N05 | Test the documented shared writable mapping limit on a disposable CryFS mount. | Verify ordinary file writes and reads. Record the unavailable shared writable mapping separately. Give no application WAL credit. |
| N06 | Reboot an assigned guest with a CGD/ZFS fixture under the documented graceful pool-export configuration. | Match the pool GUID, recovery parameters, new boot identity and five reopened hashes. Forced import fails this case. |

For N06, require a successful shutdown order check that includes the
test hook. A missing hook or an error blocks the restart.

## Assigned wedge check for N02

N02 and the V01 device cases need a permitted disk assignment.
NetBSD can attach a GPT image to a vnode disk. In this configuration,
`dkctl getwedgeinfo` reports a `vnd` parent for the `dk` wedge.
The [CGD device check](../../../lurker/crates/lurker-core/src/bsd/netbsd/physical.rs)
accepts only `ld`, `sd` and `wd` parents. Keep these cases out of the
plan when the host has no permitted disk. Keep the CGD file cases in the plan.
If the assigned disk fails verification, block the device cases. Do not use
another disk or a file in its place.

Supply an idle ATA or SATA disk with an assigned FFS GPT data partition. Record the disk serial, full disk size in bytes, transport, and partition UUID in the site inventory. Run the installed suite Python as an administrator and give it the same values.

```sh
sudo -n "$suite_python" -m lurker_lab.suites.netbsd.netbsd_partition \
  --serial "$serial" --bytes "$disk_bytes" --transport "$transport" \
  --partition-uuid "$partition_uuid"
```

The command reads the native disk and wedge geometry twice. It checks the GPT identity, the root device, mounts, swap, CGD mappings, and open device references. It prints `ready` or `blocked` and makes no disk changes.

The worker records the lock owner, disk assignment, partition, filesystem
and empty mount directory in a root-owned file. It checks the idle wedge
before create and each open. It rejects overlapping GPT entries, active
siblings and nested mounts. After close, it saves the original CGD recovery
record in the private test directory. It verifies the same disk, record
and lock before it removes the active copy.

N02 checks the same FFSv2 filesystem through the native WAPBL mount.
It verifies write, append and reopen as the login user.
Use a disposable data partition because this procedure writes to the wedge.

V01 starts with a fresh CGD vault on the same assigned wedge for each filesystem. FFSv1 and FFSv2 use the whole CGD provider with WAPBL. FAT32, NTFS, HAMMER2, exFAT and ZFS use the first data slice on a wedge with 512-byte sectors. The script checks the disklabel recovery record and the filesystem identity. For HAMMER2, supply a wedge with at least 1025 MiB. The script verifies the bounded slice, the native `@DATA` mount, and both DATA UUIDs. For exFAT, it identifies the CGD slice by the PUFFS filesystem name and checks that the complete filesystem fits in the slice before test writes. For ZFS, it checks the original CGD slice, one healthy storage device, and the pool and dataset GUIDs. After close, it verifies that the pool and its import directory are gone. V01 runs the namespace actions after the first write. After the last reopen, it verifies the payload and checks access for the owner and a separate account. N02 and each V01 case verify the assigned wedge again before each close.

Use `--suite netbsd-wedge` for the paired HAMMER2 file and wedge checks.
On FAT32 compare the new path with the held file descriptor after a rename.
Verify the original bytes and absence of the old name.

### CGD and CryFS checks

The ext4, exFAT and NTFS filesystems can exceed the CGD data slice. Compare the full filesystem extent to the original
slice before writing. Stop on overflow. For ZFS, reject an oversized pool.
Verify the pool and dataset identities after import.

A successful CryFS cross-parent rename can leave the destination inaccessible.
Open the new path and verify its contents on FFSv1, FFSv2 and in N04.
N04 tests close order with CryFS on CGD-backed NTFS. Keep it separate from
the V02 plain NTFS case. Record the first failed close even if cleanup succeeds.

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
