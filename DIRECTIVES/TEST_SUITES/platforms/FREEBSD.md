# FreeBSD cases

Use the native amd64 package and the matching kernel modules. Use UFS2 for default backing tests.
Test installed GELI and PEFS system integrations. Test the private VeraCrypt, gocryptfs, CryFS and Cryptomator engines.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | GELI and VeraCrypt, each on a file and a guarded GEOM data partition | ext4, btrfs, xfs, ufs1, ufs2, hammer2, ntfs, exfat, zfs |
| V02 | gocryptfs, vanilla CryFS and Cryptomator on plain scratch filesystems | ext4, ufs1, ufs2, hammer2, ntfs, exfat, zfs |
| V02 | PEFS on plain scratch filesystems | ext4, ufs1, ufs2, hammer2, zfs |
| V03 | Existing VeraCrypt regular file, automatic reader | apfs |

VeraCrypt accepts AES, Serpent and Twofish. GELI and PEFS use fixed native profiles.
Test each with password and binary keyfile. The other directory engines use passwords only.
PEFS on HAMMER2 requires a compatible plaintext mountpoint. Exclude ZFS as its plaintext mountpoint.
Use the external HAMMER2 port and a private single-device disk-leaf ZFS pool for their respective cases.

The native GELI UFS1 control formatted a private memory disk with the FreeBSD `newfs` command. It verified the original 536,866,816-byte decrypted provider, 4,096-byte fragments, and one persistent filesystem ID. Normal detach removed the GELI and memory disk providers. This control verifies the observer.

Stock FreeBSD file pilot `pilot-20261210T233556Z-42d09929` used product `ff6bfb9f` and suite `f740de24`. All ten cases passed. The two V01 cases verified the original UFS2 filesystem in separate GELI and VeraCrypt files. Both completed the namespace actions and verified the five final file hashes. B06 restored the package state and the host released its lock. Offline replay reproduced all seven report files.

Stock FreeBSD file pilot `pilot-20261211T001706Z-70f87e6c` used the same product and suite `cdb02d67`. Nine cases passed, including GELI UFS1. The other three storage cases moved the file successfully, then failed before removal because the stored change time had advanced. The inode, modification time, ownership, mode and bytes matched. B06 restored the package state. The host released its lock, and offline replay reproduced all seven report files.

A stock host control reproduced the delay on plain UFS1 and UFS2 with soft updates. Each filesystem showed one delayed change in 100 moves. Suite `9f7d7ddc` checks the moved file again before removal if only its change time advances. It still requires a stable inode, modification time, permissions, link count and contents.

Stock FreeBSD repeat `pilot-20261211T010024Z-75b20ac4` used the same product and suite `9f7d7ddc`. Both UFS1 cases passed. Both UFS2 cases stopped before the cross-parent move. The change time from the preceding rename advanced after the suite recorded it. The other file fields and digest matched. B06 restored the package. All four fixtures closed, the host released its lock, and offline replay reproduced all seven report files. Suite `40706b2a` also checks for this advance before a second rename of the same file.

Stock FreeBSD repeat `pilot-20261211T014014Z-b2af1bee` used product `ff6bfb9f` and suite `40706b2a`. All twelve cases passed. GELI and VeraCrypt passed the complete file sequence on UFS1 and UFS2, including the rename checks and final hashes. B06 restored the package state and the host released its lock. Offline replay reproduced all seven report files.

## V01 ext4 file vaults

Use `--suite bsd-file-storage` for separate GELI and VeraCrypt files with ext4. Provide the native `mkfs.ext4` formatter and the FreeBSD `ext2fs` driver. The script reads the ext4 superblock at offset 1024 in an aligned 4096-byte read. It checks the original MD provider, the filesystem UUID and extent, and the writable mount. On each reopen it checks the original UUID before it permits a payload write. The test also checks both accounts, the namespace operations, and normal release.

Standing control `freebsd-geli-ext4-aligned.A7fqOZuI` used the product's native formatter command on a private GELI provider with 4096-byte sectors. The observer read a 536,866,816-byte filesystem inside the original provider. The native `ext2fs` mount opened read/write and used that provider. Normal close restored the native inventory and released the host lock. Both installed cases passed in the [stock file pilot](#stock-installed-file-pilot).

## V01 HAMMER2 file vaults

Use `--suite bsd-file-storage` for separate GELI and VeraCrypt files with HAMMER2. Supply the HAMMER2 port. The script checks the volume signature on the original provider. It requires one writable `@DATA` mount and checks both DATA UUIDs on each reopen. The script uses the same payload, account, namespace, and normal close checks as the other FreeBSD file cases.

Standing controls `freebsd-geli-hammer2-native.DLpsj0H3` and `freebsd-hammer2-autoload.nx2j4oVH` used the native commands from the product with a 512 MiB GELI image. The formatter and writable mount passed. The filesystem and cluster UUIDs matched the formatter output. In the second control, the mount command loaded the driver. Normal close restored the original inventory, and the host released its lock. Both installed cases passed in the [stock file pilot](#stock-installed-file-pilot).

## V01 ZFS file vaults

Use `--suite bsd-file-storage` for separate GELI and VeraCrypt files with ZFS. Provide the native ZFS utilities and driver. Each open must show one writable legacy dataset on the decrypted MD provider. The script checks the pool and dataset GUIDs before each payload phase. It checks both accounts and requires pool export as part of normal close.

Standing control `freebsd-geli-zfs-native.vxpMM56K` used the native commands from the product with a 512 MiB GELI image. It wrote a file, exported the pool, then imported and mounted the original dataset again. The pool GUID, dataset GUID, decrypted provider, and file data matched. The control restored the original pool and mount inventories and released the host lock. Both installed cases passed in the [stock file pilot](#stock-installed-file-pilot).

## V01 XFS and Btrfs file vaults

Use `--suite bsd-file-storage` for XFS and Btrfs on GELI and VeraCrypt files. Provide the [native guardian and formatters](../../ENVIRONMENT_SETUP/native/freebsd/lkl/README.md). The script creates a private image for each case. It checks the live guardian, decrypted provider, filesystem UUID, and the mount ID from the held directory before payload I/O. It checks both accounts and completes the namespace sequence. Each normal close must show the original guardian's successful terminal state and provider release. The four file cases require installed-package results.

Standing pilot `pilot-20261211T073301Z-6dbaadd7` used product `ff6bfb9f` and suite `b1561a7f`. B04 measured 12,838,727,680 free bytes on the build filesystem and required 13,690,208,256 bytes. It stopped before package creation. Three cases passed and 23 were blocked. The host released its lock, and offline replay reproduced all seven report files.

## Private GPT partitions for F02 and V01

If the site supplies no test disk, the suite makes a private disk for each of the four F02 and 18 V01 partition cases. The FreeBSD partition selector requires a GEOM `DISK` parent. A memory disk has an `MD` parent. The suite uses the local CAM SIM port of the FreeBSD CAM Target Layer (CTL) to supply a `DISK` provider.

The suite checks free space and uses `mkimg` to put a GPT in a new administrator-owned file. The partition starts at 1 MiB and has 512-byte sectors. It holds 4 GiB for Btrfs and 512 MiB for each other filesystem. The disk requires 2 MiB more than the partition. The CTL block backend uses only this file. The suite can load the installed `ctl.ko` for the current boot. It starts no service and uses no network port. A missing prerequisite, configured target, existing LUN, active CAM SIM port, external port or cluster blocks this fixture.

Keep the file identity, CTL port and LUN identity, disk serial, GPT UUID, partition geometry and device nodes with the case. The observer checks the machine lock and the original disk before create and before each mount. After close, the suite verifies release of all users and checks the disk again. It takes the local port offline and verifies that the providers are gone. It then removes the original LUN and file and checks the storage inventory. If ownership is uncertain, retain the fixture and the evidence.

To test a specific disposable disk, supply its kind, serial, byte length, transport and GPT partition UUID in the private site file. Use one idle GPT data partition with 512-byte sectors and at least the capacity above. If no supplied partition passes the checks, the suite blocks the partition case. It does not substitute a private disk.

## V01 XFS and Btrfs partitions

Use `--suite freebsd-device-storage` to run all 36 FreeBSD V01 cases in one package cycle. This selection includes 18 file cases and 18 partition cases. The observer checks the idle disk again before create and before each mount. It checks the original partition after each close and requires the VeraCrypt device-flush protocol for VeraCrypt. The administrator owns the traversable parent of each private guardian mountpoint. The login user owns only the mountpoint leaf and the case work directory.

Stock pilot `pilot-20261211T081247Z-8a558451` used product `ff6bfb9f` and suite `f12651e5`. Seven cases passed and nine failed. All eight XFS and Btrfs V01 cases reached the first mount command and reported exit 1. Each case released its fixture. B06 could not complete the native mapped-file inventory and kept the host lock. The lab rechecked the package and native references, restored the initial package state, and released the lock. Offline replay reproduced the report files. Suite `6a759655` corrects the guardian fixture ownership and provides a traversal file for the unrelated account. The installed-package repeat is open.

## V01 UFS1 and UFS2 partitions

Use `--suite freebsd-device-storage` for GELI and VeraCrypt on UFS1 and UFS2 partitions. The suite checks the disk serial, partition UUID, byte range, and idle GEOM topology immediately before it starts the installed create or mount command. GELI uses 4096-byte encrypted sectors. VeraCrypt uses a 512-byte MD provider.

On each open, verify the original decrypted provider, the UFS superblock, the filesystem ID, and the writable mount. Run the same payload, namespace, and access checks as the file cases. Close normally. Verify the original GPT partition and storage inventory before the next case starts. The installed-package results for the four UFS partition cases are open.

## V01 additional GELI partition filesystems

Use `--suite freebsd-device-storage` for GELI and VeraCrypt on ext4, HAMMER2, exFAT, NTFS, and ZFS data partitions. Use the same partition requirements as for UFS1 and UFS2. Supply the native formatter and driver for each filesystem. The suite verifies the original decrypted provider before it reads the filesystem identity. For VeraCrypt, it checks the private auxiliary volume, the kernel MD identity, and the AES profile. It records both original header digests and compares them after the final close.

For ext4, read the superblock and verify the UUID and filesystem size. For HAMMER2, verify the volume signature and both DATA UUIDs. For exFAT and NTFS, check the boot sector, volume serial, and size. For ZFS, verify one dataset, the pool and dataset GUIDs, and the sole decrypted device. Check that normal close exports the original pool. Each case runs the full payload, namespace, and access workload and checks the original partition again after close.

Stock pilot `pilot-20261211T085735Z-5f0b97bb` used product `ff6bfb9f` and suite `c98e4f9b`. It selected 44 cases, including all 36 V01 routes. Seven passed, four failed, and 33 stayed blocked. The GELI Btrfs file case failed at file rename. The GELI Btrfs and exFAT partition cases stopped at the native GELI profile check. The exFAT partition was still mounted when B06 started. Offline replay reproduced all 14 original report files.

The GELI profile checks had required one data key for every partition size. Suite `bef3e65d` calculates the expected count from the encrypted extent and sector size. The lab used the revised check on the original exFAT partition and verified normal close and fixture removal. A simultaneous process probe interrupted FreeBSD `fstat` during package restoration. Suite `e7ff626a` gives the native scan time to finish before it starts the process probe. Suite `9e398184` resumed the original restoration before its package mutation step. The lab verified that the original package state returned and released the host lock.

### Stock repeat after the GELI correction

Pilot `pilot-20261211T094502Z-1aae63fe` used product `ff6bfb9f` and suite `9e120b54`. Of the 44 cases, 41 passed and three failed. All 18 assigned partition cases passed. Each failed file case released its fixture. B06 restored the initial package state, and the host released its lock. Offline replay matched all seven native report files and all seven coordinator report files.

- GELI exFAT failed the protected metadata check after the namespace workload. The modification and change times of `page.txt` lost their fractional second. Its digest, length, inode, ownership, and mode matched.
- GELI XFS failed after a child directory rename. The child file's reported modification time moved from the current test time to near the start of 1970. Its digest, length, inode, ownership, and mode matched.
- VeraCrypt XFS failed after a file rename. The renamed path and the held file descriptor both reported a modification time near the start of 1970. The original digest, length, inode, ownership, and mode matched.

## V01 exFAT and NTFS file vaults

Use `--suite bsd-file-storage` for GELI and VeraCrypt on exFAT and NTFS. The GELI test checks the original image, MD backing and GELI mapping on every open. It reads the volume serial with the original 4096-byte provider sector size. The VeraCrypt test checks the installed session and its exact native provider before each boot sector read. It verifies both original VeraCrypt header digests after the final close. All four cases run the fixed file and namespace sequence and check both accounts. Both NTFS cases passed in the [stock file pilot](#stock-installed-file-pilot).

Stock pilot `pilot-20261211T035750Z-5db71531` used product `ff6bfb9f` and suite `92a200f9`. B04 built the package and B05 installed it. Seven cases passed, two failed, and seven stayed blocked. The first GELI exFAT open reached a writable mount. The suite's `fstyp` read then returned an alignment error, and the suite retained the fixture. Suite `0b365835` uses aligned provider reads and checks the exFAT logical sector size separately. The lab used that check to verify the original mounted volume. The volume used 512-byte logical sectors on the 4096-byte GELI provider. Normal close and retirement succeeded. The lab restored the original package state and released the host lock. Offline replay reproduced all seven report files.

### Stock installed file pilot

Pilot `pilot-20261211T072454Z-9b12bc4e` used product `ff6bfb9f` and suite `8e108655`. Twenty of twenty-two cases passed. GELI and VeraCrypt passed the full V01 sequence on ext4, HAMMER2, ZFS, and NTFS. Both exFAT cases stopped at the first file rename. The original file length, digest, inode, owner, mode, and link count matched. Before the rename, the driver reported a fractional second for the modification time. After the rename, it reported the start of the same second on the path and the held file descriptor. The suite recorded both failures and released both fixtures. B06 restored the initial package state, the host released the lock, and offline replay reproduced the report files.

A plain exFAT control reproduced the timestamp change in all eight trials. In eight trials with a fixed whole-second time, the driver preserved the time, file identity, and bytes after both renames. Suite `a2c51cc6` applies that fixed time to the two temporary namespace files on verified FreeBSD exFAT mounts. The complete write and namespace phases passed on a separate plain exFAT image. The fixture closed and the host released its lock. The GELI and VeraCrypt cases still require a repeat with the installed package.

## V02 ZFS backing

Use `--suite bsd-directory-storage` for CryFS, gocryptfs, Cryptomator, and PEFS on ZFS. The suite creates a separate pool with one owned memory disk and one legacy root dataset. It checks the pool GUID, dataset GUID, and original device. It keeps the pool out of the system cache file. Normal cleanup unmounts the dataset, exports the pool, and detaches the memory disk. For PEFS, use a work root on a compatible filesystem such as UFS2 for the plaintext mountpoint.

Standing control `freebsd-zfs-backing-fixture.Qy0Shfhm` used the fixture code from `497e6a01`. The login wrote, moved, and read the fixed file. The pool, dataset, and writable mount kept their original identities. Cleanup restored the original pool and mount inventories and released the host lock. Suite `a4ef3215` adds the four installed vault cases. These cases still require a native package run.

## V02 HAMMER2 backing

Use `--suite bsd-directory-storage` for CryFS, gocryptfs, Cryptomator, and PEFS on HAMMER2. The suite uses the HAMMER2 port to format a new 1 GiB memory disk. It records the DATA filesystem UUID and cluster UUID. It then compares both values with the live writable mount. For PEFS, use a work root on a compatible filesystem such as UFS2 for the plaintext mountpoint.

Standing control `freebsd-hammer2-backing-repeat.4YHFpK39` used the backing code from `e0dc218f`. The login moved and read the fixed file. The original volume UUIDs, memory disk, and native mount identity stayed the same. The suite released the image and host lock. The first control reached unmount and detach but stopped at the image-size check. Suite `a6a3535c` records the expected image size for this cleanup. Suite `0edf086f` adds the four installed vault cases. These cases still require a native package run.

## V02 ext4 backing

Use `--suite bsd-directory-storage` for CryFS, gocryptfs, Cryptomator, and PEFS on ext4. The suite formats a new 512 MiB memory disk with extents, 4096-byte blocks, and no journal. It uses the FreeBSD `ext2fs` driver to mount this private backing. The suite verifies the ext4 UUID and the original memory disk. The login owns the private ciphertext directory.

Standing control `freebsd-ext4-backing-fixture.rIXpnv6V` used the backing code from `3aad8119`. The login wrote, moved, and read fixed bytes. The original volume, memory disk, and writable mount stayed the same. The control released the image and host lock. The exFAT and NTFS controls also passed. A separate login descriptor check matched the live mount identity. Suite `150a30b5` adds the four installed vault cases. These cases still require a native package run.

## V02 exFAT and NTFS backing

Use `--suite bsd-directory-storage` for CryFS, gocryptfs, and Cryptomator on exFAT and NTFS. Provide the native formatter and FUSE mount tool for each filesystem. Each case creates a private 512 MiB memory-disk image. The script compares the GEOM backing identity, native mount and original volume serial on each open. It runs the fixed file and namespace sequence inside the directory vault. It checks access for both accounts and tests normal close before it releases the backing memory disk.

The stock FreeBSD backing control verified both volume serials, the login ownership and mode of the mounted directories, and the repeated native observations. Both memory disks retired normally. The installed directory vault cases require a native package run.

Stock pilot `pilot-20261211T033055Z-d8d2f369` measured 13,739,507,712 available bytes for the package build. It required 14,763,950,080 bytes. B04 stopped before package creation. The worker closed all 22 receipts, but native report publication failed during a frozen input read. The lab verified the original evidence, replayed the first report unchanged, published the second report, and released the lock. The second report has three passes and nineteen blocks. The administrator assigned a separate build volume through the private site file.

Stock pilot `pilot-20261211T050225Z-dc21d78f` used product `ff6bfb9f` and suite `0058ecd1`. It built and installed the package. CryFS opened on exFAT. The script could traverse the fixture parent but could not open it for the mount descriptor check. The script kept the mounted fixture. Seven cases passed, two failed, and twenty-one were blocked. The lab verified the original CryFS mount and exFAT image, closed the vault normally, retired the backing, restored the package, and released the host lock. Offline replay reproduced all seven report files. Suite `a9f3b32d` lets the login open the backing mount's parents. Control `bsd-directory-parent-control.R2Ugt8kB` verified access to the mount and confirmed that the administrator journal stayed private. The installed cases require a repeat.

Stock repeat `pilot-20261211T054907Z-e4e49b87` used product `ff6bfb9f` and suite `b7705253`. Twenty-one cases passed. The thirteen failures were in the CryFS and gocryptfs namespace checks. Their recorded file bytes, inode, owner, mode, and link count matched. The comparisons failed on timestamps. All Cryptomator and PEFS cases passed. B06 restored the package. Offline replay reproduced all seven report files. Suite `e3650e51` records the timestamps and compares file identity and bytes separately on these two FreeBSD mounts. The revised comparison matched all thirteen old observations.

Stock repeat `pilot-20261211T063946Z-f598e051` used product `ff6bfb9f` and suite `e3650e51`. Twenty-seven cases passed, including all gocryptfs, Cryptomator, and PEFS cases. All seven CryFS cases failed at the cross-parent file move. The rename returned success. The old name was absent, and the read at the new name returned `ENOENT`. B06 restored the package, and the next pilot verified that the host lock was free. Offline replay reproduced all seven report files.

## Platform cases

| ID | Procedure | Required result |
| --- | --- | --- |
| F01 | Inspect a new GELI provider for each of XFS, Btrfs and UFS2. | Require 512-byte sectors for XFS/Btrfs and 4096 for UFS2. Verify AES-XTS and the fixed password iteration count. |
| F02 | Close GELI and VeraCrypt XFS/Btrfs through guardian marker5. Test files before partitions. | The live guardian confirms release before outer detach. Partition identity and geometry match. VeraCrypt uses the device-flush protocol for a partition. |
| F03 | Check the CryFS package manifest. Initialize and reopen a vault on NTFS and exFAT. | The patch inventory is empty for FreeBSD CryFS. Installed-product payload and normal close succeed on each backing. |
| F04 | Use PEFS with a private UFS2 backing. Reopen with the original password or keyfile in separate runs. | Preserve `.pefs.db` and `.pefs.conf`. Verify the restored content and the matching kernel module. |
| F05 | Keep a Cryptomator mount busy, then release it and close normally. | Managed close retains the JVM on busy refusal. Native FSID and FUSE loop completion precede disposal. |
| F06 | On an assigned guest, run the configured shutdown cohort with a mounted GELI/XFS file. | Verify the enabled shutdown service and its watchdog budget before reboot. Require a new boot identity and five matching hashes. |

Run the F01–F05, R02, V03, and GELI V09 development selection with the private site file and supplied package. The suite verifies the bundled Bitcoin PDF against the [storage fixture table](../FIXTURES.md). Install the [sealed reader bundle](../FIXTURES.md#reader-fixtures) in the site fixture cache.

```sh
lurker-test pilot --config site.toml --packages ./packages --host freebsd --suite freebsd-profile
```

The selection verifies the supplied package, installs it when needed, and runs the smoke cases. F01 checks three new GELI images. It reads each original image after the installed CLI creates it. It checks the encrypted sector size and AES-XTS password profile. It confirms native release before it removes the image. The selection restores the initial package state after the cases.

The selection uses a 4 GiB image for Btrfs and a 512 MiB image for XFS or UFS2. The larger Btrfs image supplies room for the native NTFS-to-Btrfs converter. The capacity check covers the full fixture size before the script creates it.

F02 runs one file case and one partition case for each GELI and VeraCrypt combination with XFS and Btrfs. The matching file case must pass before the suite starts the partition case. Each case checks three normal closes and the restored payload. For a partition, the suite verifies the disk identity and geometry again after close. It also checks the installed VeraCrypt device-flush protocol.

V03 uses the APFS image from the sealed bundle. It opens the container with the installed VeraCrypt reader, checks both file hashes, and verifies write refusal. It checks the native mounts and memory disks after close.

V09 creates one UFS2 image with a password and a second image with a private binary keyfile. It checks the native GELI metadata, including the version, header checksum, keyslot count, provider extent, and credential profile. It verifies that the CLI kept the keyfile intact and removes it during cleanup.

F03 verifies that the installed CryFS package has an empty patch list. It runs separate cases on plain NTFS and exFAT memory disks. It checks the native backing type, the restored payload, and normal close. It verifies native release before it removes either fixture.

F04 uses a separate plain UFS2 memory disk for each PEFS credential. It verifies the native superblock and the matching PEFS kernel module. It checks the restored payload and both metadata files after each normal close. It compares the native inventory before it removes the fixture.

F05 uses a writable UFS2 work root and FUSE access for the assigned login. It holds a PDF open while the CLI tries to close the vault. It checks the refused close, the original JVM and supervisor, the native FSID, and the PDF digest. It then closes the file and checks that the managed close succeeded and both original processes exited. The suite compares the native inventory before it removes the fixture.

For F02, use an empty caller-owned 0700 mountpoint below protected traversable ancestors.
On uncertain close, preserve the mount, guardian and provider evidence. Never detach a physical provider as a vnode.
Verify the [guardian prerequisites](../../ENVIRONMENT_SETUP/native/freebsd/lkl/README.md) for the XFS/Btrfs disk cases. Use `scripts/test-freebsd-filesystem-imports.py` for readers and `scripts/test-filesystem-cli.py` for directory cases on prepared plain mounts.

For the F02 file cases, put `scripts/test-freebsd-guardian-close.py` in an administrator-owned directory with a protected `scratch` subdirectory. Give the test login separate private work and mount directories below `scratch`. Use the verified native package and the fixed PDF. Run this command as the assigned login.

```sh
python3 /absolute/path/to/test-filesystem-cli.py \
  --binary /usr/local/bin/lurker --commit "$product_commit" --sudo-cli \
  --backend "$backend" --filesystem "$filesystem" --size-gb "$size_gb" \
  --root "$work" --mountpoint "$mountpoint" --pdf "$bitcoin_pdf" \
  --freebsd-guardian-close /absolute/path/to/test-freebsd-guardian-close.py
```

Run GELI and VeraCrypt separately for each filesystem. Use `0.5` for XFS and `4` for Btrfs. For each close, the observer checks the live marker-5 guardian and its mapped provider. It holds the original status file open while the installed CLI closes the vault. It checks terminal state, worker exit zero, provider release, and session removal. Keep all three close results and the reopened payload hashes.

For a separate F02 check on an assigned disk, use a stable serial and an idle GPT data partition. Put its `kind`, `serial`, `bytes`, `transport`, and `partition_uuid` from the site file in a JSON object. Use an administrator-owned copy of `scripts/test-freebsd-partition-identity.py` to check the assignment before a partition test.

```sh
sudo -n /absolute/path/to/native-python /absolute/path/to/test-freebsd-partition-identity.py \
  --filesystem "$filesystem" < assigned-partition.json
```

Keep the returned disk, partition, and geometry record. If the observer refuses the assignment, stop the partition test. Ask the host administrator for an eligible disposable disk.

For the independent V03 reader, use an assigned FreeBSD guest with the verified native package and FUSE access. Put an administrator-owned copy of the import script beside its support scripts. Supply the raw APFS image and its receipt from the native formatter. Use a private scratch directory on the assigned host.

```sh
sudo -n /absolute/path/to/native-python /absolute/path/to/test-freebsd-filesystem-imports.py \
  --binary /usr/local/bin/lurker --root /absolute/path/to/scratch --commit "$product_commit" \
  --backends veracrypt --filesystems apfs --apfs-seed "$apfs_image" --apfs-receipt "$apfs_receipt"
```

The script checks the image extent and hash before it writes the seed to the test container. It checks the hashes of `bitcoin.pdf` and `page.txt` through the installed reader. It requires a read-only mount and a refused file creation. It compares the native mounts and memory disks after close. Keep the result and command logs with the package and restore records.

For F04, use the verified native package and an administrator-owned copy of `scripts/test-freebsd-ufs2-pefs.py` beside `test-filesystem-cli.py` and its support scripts. Use a protected scratch directory that the assigned SSH login can traverse.

```sh
sudo -n /absolute/path/to/native-python /absolute/path/to/test-freebsd-ufs2-pefs.py \
  --root /absolute/path/to/scratch --login "$login" --commit "$product_commit" --pdf "$bitcoin_pdf"
```

The script gives one private UFS2 memory disk to the assigned login. It runs the password and binary keyfile cases separately. It checks the package's PEFS kernel version, the payload hashes, and the two PEFS metadata files. It closes the original UFS2 backing and checks the native inventory. Keep the credential results and the cleanup receipt.

For F03, put `scripts/test-freebsd-cryfs-backing.py` beside the F04 script and its support scripts. Use the same scratch directory, test login, product revision, and fixed PDF. Install the native NTFS and exFAT tools before you start.

```sh
sudo -n /absolute/path/to/native-python /absolute/path/to/test-freebsd-cryfs-backing.py \
  --root /absolute/path/to/scratch --login "$login" --commit "$product_commit" --pdf "$bitcoin_pdf"
```

The script checks that the installed FreeBSD CryFS patch list is empty. It formats and mounts each plain backing in a separate memory disk. It runs installed CryFS as the test login. It retires the first native backing before it starts the second one. Keep the package provenance, payload results, and native cleanup evidence.

For F05, run `scripts/test-freebsd-cryptomator-busy.py` as the assigned login with the verified native package. Put `mount-probe.c` from `tools/lurker-lab/src/lurker_lab/_assets/` beside the script and its support scripts. Use a private scratch directory and the fixed PDF.

```sh
python3 /absolute/path/to/test-freebsd-cryptomator-busy.py \
  --root /absolute/path/to/scratch --commit "$product_commit" --pdf "$bitcoin_pdf"
```

The script holds an open PDF in the mounted vault. It verifies the busy refusal, the native FSID, both process identities, and the payload digest. It closes the file, then requires a successful managed close, the original unmounted directory, and natural exit of the JVM and supervisor. Keep the runtime result and the cleanup proof.

## F06 console run

To run F06 in the same round as V10 on one saved PKG, use the [FreeBSD reboot round](../ROUND.md#freebsd-geli-reboot-in-a-round).

Use a disposable FreeBSD guest with `allow_reboot = true` in the site file. Install the verified native package. Verify that the [shutdown service configuration](../../ENVIRONMENT_SETUP/native/freebsd/README.md) has one assigned entry. Use the `root` account and an assigned mountpoint below `/var/db/lurker-lab/freebsd-shutdown-fixture/`. The native GELI close requires root. Verify that the SSH login owns the empty `0700` mountpoint in an administrator-owned parent. Keep `vault.img` absent from that parent. Use the product commit and installed CLI digest from the package evidence. Supply the time needed by the other shutdown services.

Before F06, the coordinator reads the three bundled PDFs and creates `page.txt` from its fixed text. It verifies all four inputs against the [storage fixture table](../FIXTURES.md).

```sh
lurker-test freebsd-shutdown --config site.toml --mountpoint "$mountpoint" \
  --product-commit "$product_commit" --cli-sha256 "$cli_sha256" \
  --shutdown-reserve "$other_services_seconds"
```

The command creates a private test image, writes and appends the fixed payload, and measures the close. It mounts the image again and requests a normal reboot. It verifies the new boot on the original guest, reopens the image, checks all five files, and removes the image after a verified normal close. It saves the results under `freebsd-shutdown/` in the configured output root. If a step fails after image creation starts, the command preserves the image, the original lock, and the evidence for recovery.

### Individual F06 checks

For the individual preflight, put an administrator-owned copy of `scripts/test-freebsd-shutdown-cohort.py` on the guest.

```sh
sudo -n /absolute/path/to/native-python /absolute/path/to/test-freebsd-shutdown-cohort.py \
  --account "$account" --mountpoint "$mountpoint"
```

The check verifies the enabled service, its position in the native shutdown order, and the exact cohort. It reads the current boot identity and the configured watchdog timeout. Stop if the service is absent or the cohort differs from the assignment.

The `lurker_lab.suites.freebsd_shutdown_cli` module runs the installed `create`, `mount`, and `unmount` commands as the assigned login with noninteractive sudo. It uses `vault.img` next to the assigned empty mountpoint. Give it the installed CLI digest and the frozen suite archive with its digest. Use a new private work directory for each command. Supply the test credential on standard input for `create` and `mount`. For `unmount`, supply empty standard input. The module records the command result and keeps the credential outside its output.

With the assigned writable GELI/XFS file mounted, add `--measure --source "$image"` to the command. Use a 512 MiB private image below the same fixture directory. The script verifies that the mounted memory disk uses the assigned image. It runs the normal service stop and checks that the mount and its memory disk are released. Save the output in an administrator-owned file. Before a reboot, reopen the same image. Use `--rehearsal "$receipt" --source "$image"` to check the boot, cohort, and backing file against the saved result. Check that the remaining watchdog time also covers other shutdown services. If the measured close fails, preserve the fixture and stop. Complete F06 only after a normal reboot, a new boot identity, and a reopen with all five matching hashes.

Save the output of `--rehearsal` in a second administrator-owned file. After the assigned reboot and before you reopen the image, use `--after-reboot "$ready_receipt" --source "$image"`. The check requires a new boot on the original guest with the same kernel and installed Lurker CLI. It checks the original image and requires the mountpoint to be empty and unmounted. Keep this result with the five payload hashes and cleanup evidence.

Use the four fixed files from [the storage fixture specification](../FIXTURES.md). After each mount, run the cohort script with `--observe-mount --source "$image"` to record the native GELI provider. Use the installed suite's Python as the assigned login. Give each phase a new private work directory outside the mounted fixture.

```sh
"$suite_python" -m lurker_lab.suites.freebsd_shutdown_payload write \
  --inputs "$payload" --work "$write_work" < "$write_mount_receipt" > "$write_result"
"$suite_python" -m lurker_lab.suites.freebsd_shutdown_payload append \
  --inputs "$payload" --work "$append_work" < "$append_mount_receipt" > "$append_result"
"$suite_python" -m lurker_lab.suites.freebsd_shutdown_payload verify \
  --inputs "$payload" --work "$verify_work" --before "$append_result" \
  < "$reopened_mount_receipt" > "$verify_result"
```

Close normally after the write phase. Reopen before append. Use the service rehearsal and reopen before the assigned reboot. After the reboot check, mount the same image normally and run the verify phase. Require the five fixed lengths and hashes before and after reboot. After the final normal close, run the cohort script with `--closed --source "$image"`. It requires an empty underlay, no memory disk attached to the image, and no Lurker session for the image. Save the release record with the payload results.
