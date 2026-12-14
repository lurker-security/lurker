# NetBSD cases

Use the native amd64 package. Test CGD with passwords and CryFS with its fixed password profile.
Use FFSv2 for default fixtures. Record the puffs, ReFUSE and perfuse prerequisites and user-mount permissions.

Select `--host netbsd --suite storage` with the [development round procedure](../ROUND.md) to run S03, S04 and N01.
These cases require the installed pkgsrc candidate. The CLI uses the assigned native sudo.
Verify the original CGD sidecar, the vnode disk's backing inode, the CGD device, the FFSv2 superblock, and active WAPBL.
Before and after each workload, compare the same source chain. After each ordinary close, verify release of the native devices and process references.
Use each installed-product receipt as the evidence for its case.

Select `--host netbsd --suite netbsd` to run N02, N03, N04, N05, CGD V01 on a GPT wedge, and the CGD V09 case with the installed pkgsrc candidate.
Verify [the NTFS prerequisites](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-ntfs) before you create an NTFS fixture in N03 or N04.

The `bsd-file-storage` selection runs V01 with separate CGD files for NTFS, FAT32, HAMMER2, ext4, exFAT, and ZFS. For NTFS, the script checks the socket buffer limit before it creates the image. For HAMMER2, supply the native writable driver and tools. For ZFS, supply the native module and the base system tools. The script uses a 1032 MiB image and checks the disklabel slice, the native signature, and the DATA filesystem and cluster UUIDs. For ext4 and exFAT, supply the native format and mount tools and the verified NetBSD FUSE prerequisites. The script checks the ext4 UUID or exFAT serial and the filesystem size. It also checks the ext4 feature flags. Each case checks the disklabel recovery sidecar, original vnode, and native mount. It verifies the namespace changes, final file hashes, owner modes, and access from a separate account before the final close.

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
| V01 | CGD on a regular file and a checked GPT wedge | ext4, ufs1, ufs2, hammer2, ntfs, exfat, zfs, fat32 |
| V02 | CryFS on plain scratch filesystems | ext4, ufs1, ufs2, hammer2, ntfs, zfs |

Use the NetBSD ext4 feature profile. Verify active WAPBL for writable FFS and the write-enabled external HAMMER2 driver.
Exclude exFAT as a CryFS backing. Btrfs, XFS and APFS have no qualified product route.
Keep VeraCrypt, gocryptfs and Cryptomator outside the positive matrix.

| ID | Procedure | Required result |
| --- | --- | --- |
| N01 | Create a CGD image. Move its parameter file aside after close. Restore it after a failed open. | Open requires the original sidecar. After restoration, the FFS verifier and five hashes match. Preserve both original files. |
| N02 | Create on the assigned wedge. Reopen with its recorded GPT UUID and geometry. | The root-owned recovery record under `/var/db/lurker-cgd/` binds that UUID. Revalidate the wedge before close. |
| N03 | Try permission and named ACL changes on a CGD NTFS fixture. | Mounted files retain the fixed caller UID/GID and mode policy. The driver cannot grant the requested named ACL. |
| N04 | Run the CryFS namespace workload on NTFS. Close CryFS first, then request normal backing close once. | Require a successful first close. Record an actual EBUSY as failure. A later ordinary close can release the fixture. Preserve both observations. |
| N05 | Test the documented shared writable mapping limit on a disposable CryFS mount. | Verify ordinary file writes and reads. Record the unavailable shared writable mapping separately. Give no application WAL credit. |
| N06 | Reboot an assigned guest with a CGD/ZFS fixture under the documented graceful pool-export configuration. | Match the pool GUID, recovery parameters, new boot identity and five reopened hashes. Forced import fails this case. |

## Assigned wedge check for N02

N02 and the eight V01 device cases need a permitted disk assignment.
NetBSD can attach a GPT image to a vnode disk. In this configuration,
`dkctl getwedgeinfo` reports a `vnd` parent for the `dk` wedge.
The [CGD device check](../../../crates/lurker-core/src/bsd/netbsd/physical.rs)
accepts only `ld`, `sd` and `wd` parents. Keep these nine cases out of the
plan when the host has no permitted disk. Keep the CGD file cases in the plan.
If the assigned disk fails verification, block the device cases. Do not use
another disk or a file in its place.

Supply an idle ATA or SATA disk with an assigned FFS GPT data partition. Record the disk serial, full disk size in bytes, transport, and partition UUID in the site inventory. Run the installed suite Python as an administrator and give it the same values.

```sh
sudo -n "$suite_python" -m lurker_lab.suites.netbsd_partition \
  --serial "$serial" --bytes "$disk_bytes" --transport "$transport" \
  --partition-uuid "$partition_uuid"
```

The command reads the native disk and wedge geometry twice. It checks the GPT identity, the root device, mounts, swap, CGD mappings, and open device references. It prints `ready` or `blocked` and makes no disk changes. Stock NetBSD 11.1 returned `blocked` before the lab supplied a separate ATA disk. After assignment, the check matched the original serial, GPT UUID, device nodes, and geometry and returned `ready`.

The worker records the lock owner, disk assignment, partition, filesystem
and empty mount directory in a root-owned file. It checks the idle wedge
before create and each open. It rejects overlapping GPT entries, active
siblings and nested mounts. After close, it saves the original CGD recovery
record in the private test directory. It verifies the same disk, record
and lock before it removes the active copy.

N02 checks the same FFSv2 filesystem through the native WAPBL mount.
It verifies write, append and reopen as the login user.
Use a disposable data partition because this procedure writes to the wedge.

V01 starts with a fresh CGD vault on the same assigned wedge for each filesystem. FFSv1 and FFSv2 use the whole CGD provider with WAPBL. FAT32, NTFS, HAMMER2, ext4, exFAT, and ZFS use the first data slice on a wedge with 512-byte sectors. The script checks the disklabel recovery record and the filesystem identity. For HAMMER2, supply a wedge with at least 1025 MiB. The script verifies the bounded slice, the native `@DATA` mount, and both DATA UUIDs. For ext4 and exFAT, it identifies the CGD slice by the PUFFS filesystem name and checks that the complete filesystem fits in the slice before test writes. For ZFS, it checks the original CGD slice, one healthy storage device, and the pool and dataset GUIDs. After close, it verifies that the pool and its import directory are gone. V01 runs the namespace actions after the first write. After the last reopen, it verifies the payload and checks access for the owner and a separate account. N02 and each V01 case verify the assigned wedge again before each close.

Suite `b63720ec` adds the HAMMER2 wedge case. Use `--suite netbsd-wedge` to run the HAMMER2 file and wedge in one package cycle with suite `e718c5cc` or later. The HAMMER2 wedge case needs a native installed-package result.

The staged CLI control `netbsd-n02-staged-control.wOjtTY` used product `29af1edf` from an archived pkgsrc package. It created CGD on the assigned data partition. During explicit open, `cgdconfig` identified the original wedge. Auto reopened the data and all five control hashes matched. The UUID-keyed recovery record kept the same digest. Normal close restored the native storage inventory and released the host lock.

Installed pilot `pilot-20261210T214509Z-ae70e0d4` used product `29af1edf` and suite `0ba221fc`. N02 stopped when the suite refused its pinned inputs. The case stopped before it created the fixture. The missing Bitcoin PDF blocked E01. The socket buffer limit blocked N03 and N04. Nine cases passed. B06 restored the package state, and the host released its lock. Offline replay reproduced all seven report files. Suite `d34f22fa` permits the original pinned inputs for N02 and the separate V01 wedge case.

The repeat `pilot-20261210T223538Z-c74c6c98` used the same product and suite `79f047eb`. N02 created and opened CGD on the assigned wedge. The suite could not open its own parent directory as the login user. The suite closed and retired the wedge fixture normally. Suite `dc7af868` makes the suite-owned parent readable. The mount directory and recovery record keep their private modes. Use `--suite netbsd-wedge` to run N02, all four V01 wedge profiles, and the two V01 FAT32 and NTFS file cases in one package cycle.

Standing NetBSD file pilot `pilot-20261210T232247Z-cfd64098` used product `29af1edf` and suite `9acdb0b8`. All ten cases passed. The two V01 CGD file cases verified the original FFSv1 or FFSv2 filesystem, the active WAPBL journal, and the five final file hashes. B06 restored the package state and the host released its lock. Offline replay reproduced all seven report files.

Stock NetBSD file pilot `pilot-20261211T023012Z-8e9ab1a4` used product `29af1edf` and suite `1e9cecf5`. Seven cases passed. V01 NTFS failed its first identity check, and B06 failed because the mount remained active. The two later FFS cases stayed blocked. The lab verified that the boot sector declared 1,048,575 sectors of 512 bytes in a disklabel slice of 1,046,528 sectors. The lab matched the active CGD and vnode to the original image. Normal close released both devices and the mount. The lab preserved the image and sidecar, restored the package and socket buffer limit, and released the host lock. Offline replay reproduced all seven original report files. Suite `c32917f2` records both extents, fails the case before the payload, and keeps the verified identity for ordinary cleanup. The cleanup change requires a native repeat.

Stock NetBSD wedge pilot `pilot-20261210T233304Z-074e3030` used product `29af1edf` and suite `793dfc4a`. All eleven cases passed. N02 checked FFSv2. Both V01 cases verified the assigned wedge and the original FFSv1 or FFSv2 filesystem through normal closes. Each verified the five final file hashes and retired its recovery record. B06 restored the package state and the host released its lock. Offline replay reproduced all seven report files.

Stock wedge pilot `pilot-20261211T031619Z-72eff690` used product `29af1edf` and suite `f1864dd1`. Eight cases passed, four failed, and three stayed blocked. Both FAT32 cases stopped at the first mount check. For the file case, the root had the assigned UID and GID and reported mode `0240700`. The check required `040700`. The NTFS wedge boot sector reported 1,073,707,008 bytes for a 1,072,658,944-byte slice. The test failed before payload writes and retained the mounted wedge. The lab verified and closed the original wedge, archived its recovery record, restored the package and socket buffer limit, and released the lock. Offline replay reproduced all seven original report files.

Standing control `netbsd-fat32-mode-native.MDMEQEZn` mounted a new FAT32 vnode image with the login UID and GID. The mount root and payload directory reported mode `0240700`. The payload file reported `0100700`. Suite `1ebf5abf` excludes only the NetBSD `S_ARCH1` flag from these mode comparisons and records the raw modes. The control accepted the observed permissions and refused a changed group permission. The login account wrote, synced, and read the fixed payload. The control unmounted the image, detached the vnode, and released the host lock.

Stock NTFS cleanup repeat `pilot-20261211T040039Z-88f2b1ea` used product `29af1edf` and suite `c32917f2`. Eleven cases passed and four failed. Both NTFS cases stopped at the first mount check. The suite closed the original file and wedge, and both receipts reported clean release. B06 restored the package state. The lab restored the socket buffer limit and verified that the host lock was clear before the next run. The two FAT32 cases still used the earlier permission check. Offline replay reproduced all seven report files.

Stock repeat `pilot-20261211T044117Z-63712a77` used product `29af1edf` and suite `cda35861`. Eleven cases passed and four failed. Both FAT32 cases passed the mount and write checks. The rename changed the inode number on the held file descriptor and at the new pathname. The new pathname had the same bytes. The script required the earlier inode number and failed the rename check. Both NTFS cases failed the original mount check. All four cases closed their fixtures. B06 restored the package state, and the lab restored the socket buffer limit and verified that the host lock was clear. Offline replay reproduced all seven report files.

Suite `a50996e0` checks the new FAT32 inode against the file descriptor that it held before the rename. It also checks the original bytes and the absence of the old name. Standing control `netbsd-fat32-namespace-control.BcTt6BRe` ran all 14 namespace steps on native FAT32. Both file moves changed the inode number. The protected files stayed unchanged. The control retired its image and released the host lock. The installed CGD file and wedge still need a repeat with this change.

Standing control `netbsd-cgd-hammer2-native-control.fZQYmf0U` used a private 1032 MiB image and native CGD. It put the first data slice at sector 2048, formatted 1024 MiB of that slice, and read the HAMMER2 signature from a complete 512-byte sector. Both opens mounted the first CGD slice with `@DATA` in the mount source. The filesystem and cluster UUIDs stayed the same, and the login read the original data after reopen. The control released CGD, the vnode, and the host lock. The installed file and wedge routes remain open.

Suite `0151015e` adds the installed HAMMER2 file case. Standing control `netbsd-cgd-hammer2-file-observer.h2wWBBEp` ran its mount observer before and after reopen. The observer matched the vnode inode, AES-XTS mapping, bounded slice, held mount, and both UUIDs. The installed file case still needs a package run.

Suite `a88eeb14` adds the ext4 file and wedge cases. Stock control `netbsd-cgd-ext4-file-observer.OvfyeEto` used the format command from product `29af1edf` on a 512 MiB CGD image. The ext4 superblock reported 536,870,912 bytes for a 535,822,336-byte data slice. The suite observer identified the correct writable PUFFS mount and recorded the extent failure. Normal cleanup released the mount and both devices. Control `netbsd-cgd-ext4-bounded-control.YI5g7tiF` supplied an explicit block count to the native formatter. The filesystem then fit the slice. The observer matched its UUID after reopen, the login read the original data, and cleanup released both devices and the host lock.

Suite `8d37e924` adds the exFAT file and wedge cases. The standing NetBSD prerequisite check accepted the pkgsrc formatter and the protected `mount.exfat` link. A local header control distinguished a volume that fits the slice from one that exceeds it.

Stock control `netbsd-cgd-exfat-queued-control.3r8blpKr` ran the formatter command from product `29af1edf`. NetBSD mounted the original CGD slice with PUFFS. The filesystem declared 536,870,912 bytes for a 535,822,336-byte slice. The script stopped before it wrote the payload. Normal close released the mount, CGD device, vnode, and host lock.

Suite `c67941ca` adds the ZFS file and wedge cases. The prerequisite check found the native tools and the active ZFS module on the standing NetBSD host. Both administrator programs ran there and rejected invalid requests. Local tests checked the original pool and dataset identities and rejected a pool that exceeds the assigned slice.

Standing pilot `pilot-20261211T055751Z-39842ecb` used product `29af1edf` and suite `e718c5cc`. Fifteen cases passed, including the FAT32 and HAMMER2 file and wedge tests. Both NTFS cases failed the extent check before the payload write. The file declared 536,870,400 bytes for a 535,822,336-byte slice. The wedge declared 3,221,190,656 bytes for a 3,220,142,592-byte slice. The suite closed both fixtures. B06 restored the package. Offline replay reproduced all seven report files.

Stock pilot `pilot-20261211T060729Z-04788f01` used the same product and suite `a50996e0`. Thirteen cases passed, including both FAT32 cases. Both NTFS cases failed before the payload write at the slice check. The suite closed the fixtures and restored the package. Offline replay reproduced all seven report files.

Standing control `netbsd-cgd-zfs-control.4RW1UzLE` used a private CGD file and the native format and import commands. The pool used `cgd0a` when created. After reopen, the native pool status identified the scoped import link. The pool and dataset GUIDs stayed the same. The writable mount used the original pool, which fit inside the CGD slice. The control released the pool, CGD mapping, vnode, image, and host lock.

Installed pilot `pilot-20261211T064449Z-5a8dee8d` used product `29af1edf` and suite `181cd3cb`. Seventeen of 23 cases passed. FAT32, HAMMER2, and ZFS passed on both files and the assigned wedge. FFSv1 and FFSv2 passed on the wedge. Both ext4, both exFAT, and both NTFS cases failed before the workload wrote to the mount. Their filesystem extent exceeded the original CGD slice.

| Filesystem | File extent in bytes | Wedge extent in bytes |
| --- | ---: | ---: |
| CGD slice | 535,822,336 | 3,220,142,592 |
| ext4 | 536,870,912 | 3,221,188,608 |
| exFAT | 536,870,912 | 3,221,191,168 |
| NTFS | 536,870,400 | 3,221,190,656 |

All six failed cases closed normally. B06 restored the package. The host released its lock, and offline replay reproduced all seven report files.

Standing NetBSD directory pilot `pilot-20261211T000902Z-e2e2c7e7` used product `29af1edf` and suite `b7272bfa`. Eight cases passed. Both CryFS V02 cases failed on the cross-parent file move. CryFS reported a successful rename, then returned `ENOENT` when the script opened the new name. This occurred on both FFSv1 and FFSv2. The suite closed both fixtures, restored the package state, and released the lock. Offline replay reproduced all seven report files.

N03 passed after the lab supplied the required NetBSD socket buffer limit. In N04, CryFS reported a successful cross-parent move, but the new path returned `ENOENT`. The suite closed the CryFS layer. The first close of the NTFS backing failed and the suite kept its original fixture and lock. The lab verified the original CGD source and mounted NTFS identity. A later ordinary close through the installed CLI passed. The lab retired the fixture, verified the original device inventory, restored the package state and socket limit, and released the lock. Offline replay reproduced all seven original report files.

## V02 plain ext4 backing

Use `--suite bsd-directory-storage` for CryFS on ext4. The suite formats a new 512 MiB image with the features supported by the native `fuse-ext2` driver. It checks the ext4 UUID, the original vnode, and the writable PUFFS mount. The login owns the private ciphertext directory.

Standing control `netbsd-ext4-backing-fixture.0MNoXG4N` used suite code from `6f7d6cd3`. The login moved and read the fixed data. The original volume and mount identities stayed the same. The suite unmounted the volume, detached the vnode, and released the host lock. The installed CryFS case still requires a native package run.

Stock directory pilot `pilot-20261211T052609Z-a74e6e6d` used product `29af1edf` and suite `2e7fe066`. Seven cases passed, two failed, and five were blocked. CryFS opened on ext4, then the script could not open a backing parent directory for the descriptor check. The mounted fixture prevented package restoration. The lab verified the original mounts, closed CryFS normally, retired the ext4 backing, restored the package and socket buffer limit, and released the host lock. Offline replay reproduced the seven report files. Suite `b7705253` fixes the parent directory access. The installed case still needs a repeat.

## V02 plain HAMMER2 backing

Use `--suite bsd-directory-storage` for the CryFS case on plain HAMMER2. Supply the writable NetBSD HAMMER2 driver and its native tools. The script checks for 1 GiB of free space before it creates an image. It formats only the vnode that holds that image. It checks the `DATA` filesystem and cluster UUIDs from the formatter against the mounted filesystem. The login owns the private ciphertext directory.

Standing control `netbsd-hammer2-backing-fixture.Wb7jGNLR` used suite code from `28741280`. The login moved and read the fixed data. The held mount descriptor and the native mount table reported the same writable HAMMER2 mount. The script unmounted the volume, detached the vnode, and found no live references to the image. It released the host lock. The installed CryFS case still requires a native package run.

Suite `b7705253` lets the login read the test mount's parent directory for the descriptor check. Control `bsd-directory-parent-control.R2Ugt8kB` verified that the login could open every parent. The administrator journal stayed private. The script released the mount, image, and host lock.

## V02 plain ZFS backing

Use `--suite bsd-directory-storage` for the CryFS case on plain ZFS. Supply the native ZFS module and tools. The script checks for 512 MiB of free space. It creates one pool on the vnode that holds the original image. The pool has one dataset, no persistent cache file, and a mountpoint set to `legacy`. The script checks the pool GUID, dataset GUID, and writable mount. It unmounts the dataset and exports the original pool before it detaches the vnode.

Standing control `netbsd-zfs-backing-fixture.9fZWucsk` used suite code from `2e7fe066`. The login moved and read the fixed data. The held descriptor and native mount table reported the same writable ZFS mount. The script exported the pool, detached the vnode, found no live references, and released the host lock. The installed CryFS case still requires a native package run.

## V02 plain NTFS backing

Use `--suite bsd-directory-storage` for the installed CryFS case on plain NTFS. Supply the [native NTFS prerequisites](../../ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-ntfs). The script checks the socket buffer limit before it allocates a fixture. It formats a private 512 MiB image and attaches it to one vnode disk. It verifies the image inode, writable perfuse mount, login ownership, and NTFS serial. The script runs the fixed payload and namespace sequence inside the CryFS vault. It checks access for both accounts. It closes the CryFS mount, unmounts NTFS, and verifies that the original vnode releases the image.

The standing NetBSD backing control verified the same mounted volume twice and retired the vnode with no live references. The lab restored the prior socket buffer limit and released the host lock. Standing pilot `pilot-20261211T033905Z-d3bca923` found 14,635,675,648 bytes available and required 14,763,950,080 bytes. B04 stopped before package creation. Three cases passed and eight stayed blocked. The host released the lock and the lab restored the socket buffer limit. The installed CryFS lifecycle requires a native package run.

Use `crates/lurker-core/src/bsd/netbsd/filesystems.rs` for the driver paths.
Use `DIRECTIVES/ENVIRONMENT_SETUP/native/netbsd/README.md` for the exact host prerequisites.
Never classify a missing sidecar, forced import or successful retry as a clean first open or close.
