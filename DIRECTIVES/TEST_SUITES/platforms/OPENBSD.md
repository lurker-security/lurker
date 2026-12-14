# OpenBSD cases

Use the native amd64 package. Test softraid CRYPTO, RAID1C, private VeraCrypt and confined CryFS.
Use FFSv2 for default backing tests. Use passwords for CRYPTO, RAID1C and CryFS.
Use passwords and binary keyfiles for the three VeraCrypt ciphers.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | CRYPTO file or assigned whole disk | ufs1, ufs2, ntfs, exfat |
| V01 | RAID1C with two independent files or two assigned whole disks | ufs1, ufs2, ntfs, exfat |
| V01 | VeraCrypt file or assigned data partition | ufs1, ufs2, ntfs, exfat |
| V02 | CryFS on plain scratch filesystems | ufs1, ufs2, ntfs |
| V03 | Existing VeraCrypt file, automatic reader | ext4, xfs, apfs |

Use the [compatible ext4 seed](../FIXTURES.md) and ordinary mount.
Record the actual mapped partition or auxiliary file extent for each reader.
CryFS cannot publish safely on exFAT. Keep this backing limit separate from the writable disk case.
Btrfs, HAMMER2 and ZFS have no qualified product route.

| ID | Procedure | Required result |
| --- | --- | --- |
| O01 | Create a two-member RAID1C array. Reopen with both files. | Both distinct members and the published descriptor identify one array. The native status is healthy. Caller bytes survive a normal close. |
| O02 | On separate closed fixture copies, remove one member from each pair. Test ordinary and explicit degraded open. | Ordinary open refuses the incomplete pair. The explicit surviving member opens with native degraded status. Verify the payload in both directions. |
| O03 | Supply the same file as both RAID1C members. Supply a regular keyfile to CRYPTO. | Both requests refuse the inputs. Existing members and the native resource inventory remain intact. |
| O04 | Initialize CryFS through the authorized helper. Check the published vault and caller-visible list. | The configured native confinement applies. The invoking user owns the private vault. An unrelated account cannot read its plaintext. |
| O05 | Mount each V03 fixture through the ordinary CLI. Try creation with that inner filesystem on a new file. | Read and hash the imported bytes without an access-mode prompt. Creation fails. No new formatted target remains. |

Use `scripts/test-openbsd-raid1c.py` for the member and survivor controls.
Use `--suite bsd-file-storage` for the V01 RAID1C file pairs on FFSv1 and FFSv2. Create a new pair for each FFS version. Open by explicit type first. Use Auto and the original descriptor for the append and final verification phases. Verify both native member vnodes and the original FFS identity before each close. Check the namespace operations, all five final hashes, and access with both accounts. A successful native package installation is a prerequisite.

For O01–O03, run the pilot with `--suite openbsd`. O02 uses a separate closed pair for each surviving member. The worker checks the ordinary refusal, the sole native vnode, the original FFSv2 identity, and the payload hash. It restores the held member after normal close.
To run the O02 development control on a disposable guest, use `scripts/test-openbsd-raid1c.py` with `--degraded-recovery primary`. Repeat with `--degraded-recovery secondary`. Each invocation creates its own pair.
For O04, run `lurker-test pilot --config site.toml --packages ./packages --host openbsd --suite openbsd`. The worker checks the installed helper's SHA-256. It observes locked unveil in the native process state and checks plaintext access with the native `nobody` account. See https://man.openbsd.org/OpenBSD-8.0/ps.1.

Prepare the [sealed reader bundle](../FIXTURES.md#reader-fixtures) in the site cache. Run V03 and O05 with the same `--suite openbsd` pilot.
The worker runs `scripts/test-openbsd-filesystem-imports.py` with the installed CLI and private VeraCrypt backend. It records the mapped extent, read-only flags, payload hashes, refused write and normal unmount for each of the three readers.
O05 also tries creation on a fresh path. Each case uses its own fixture and verifies the native inventory before retirement.

## V01 CRYPTO on NTFS and exFAT

Use `--suite bsd-file-storage` for the two CRYPTO file cases. Verify the [native OpenBSD formatters and drivers](../../ENVIRONMENT_SETUP/HOSTS.md#host-customizations). The suite matches the live CRYPTO member to the original file. It checks the data partition boundaries and confirms that the native writer has that partition open for the assigned mount. After each reopen, it checks the original filesystem serial. After the last close, it checks that the mount, CRYPTO disk, writer, and vnode are gone.

Standing control `openbsd-exchange-partitions-repeat.LZBd4hSx` verified both formats on separate plain scratch partitions. The follow-up control `openbsd-crypto-exchange-release.Csj112nV` used live CRYPTO with release check `f3b17047`. On each filesystem, the login wrote and renamed a file. After a normal close, the control reopened the CRYPTO device and read the original bytes. The filesystem serial and partition boundaries matched. The control verified that the original mount, CRYPTO disk, vnode, and open device references were gone. It removed the scratch files and released the host lock. The installed CRYPTO cases require a successful native package installation.

## V01 VeraCrypt on NTFS and exFAT

Use `--suite bsd-file-storage` for the two VeraCrypt file cases. The suite identifies the original file in the private engine's native listing. It checks that the listed vnode covers the volume file in the new auxiliary mount. It checks the inner partition boundaries, filesystem serial, and native writer. Use an explicit VeraCrypt open for the first mount and Auto for the two reopens. After the final close, compare both original header digests and verify that the native inventory and session list match their initial state.

Standing control `openbsd-veracrypt-exchange.DSfuDuqc` tested the native observer on NTFS and exFAT scratch partitions. The partitions used a volume file in an auxiliary FUSE mount. The observer rejected an incorrect volume size on both routes. The login wrote and renamed a file and read back the same bytes. The control unmounted both levels, detached the vnodes, and released the host lock. The installed VeraCrypt cases require a successful native package installation.

## V01 RAID1C on NTFS and exFAT

Use `--suite bsd-file-storage` for the two RAID1C file cases. Use a new pair of files for each filesystem. The suite matches both original file identities to the two online array slots. It checks the inner partition boundaries, filesystem serial, and native writer. Use the explicit RAID1C mount first. Use Auto with the original descriptor for the append and verify phases. After each close, verify that the native inventory and session list match their initial state.

Stock control `openbsd-raid1c-exchange-repeat.mYEeCOhw` used a staged CLI from product `829a66f6`. For each filesystem, the login wrote and renamed a file. Auto reopened the original pair, and the login read back the same bytes. Both members, the partition boundaries, and the filesystem serial matched. Normal close restored the native inventory. The control removed the scratch files and released the host lock. The installed RAID1C cases require a successful native package installation.

## V01 device selection

The 12 device cases require disposable SCSI guest disks. Without an assignment, run the 12 file cases and omit the device cases. Keep the results separate.

The [OpenBSD device adapter](../../../crates/lurker-core/src/bsd/openbsd/physical.rs) requires a canonical `/dev/sdN` partition. It rejects `/dev/vndN` partitions and disks that the softraid controller supplies. A disklabel on a private vnode cannot meet this requirement. The native `vscsi` interface requires a user process to handle SCSI commands. The base `iscsid` initiator needs a separate target.

For a device pilot, select `--suite bsd-file-storage --suite openbsd-device-storage`. Each device case requires the corresponding file case to pass. CRYPTO uses the first assigned whole disk. RAID1C uses both assigned whole disks in order. VeraCrypt requires one separate GPT disk. If an assignment fails verification, block the affected case. Never substitute another disk.

## V01 CRYPTO on an assigned whole disk

Use `--suite openbsd-device-storage` for CRYPTO on FFSv1, FFSv2, NTFS, and exFAT. Supply the [OpenBSD SCSI assignment](../../ENVIRONMENT_SETUP/INVENTORY.md#assigned-resources). The suite finds the disk by serial and capacity. It checks the whole-disk node and refuses a mounted disk, swap disk, RAID member, or disk with an open descriptor. The create subcommand overwrites data on the assigned disk.

The suite checks the original disk before each payload phase. It checks the physical RAID member, the mapped partition, and the filesystem identity. Use an explicit CRYPTO open first and Auto for the append and verify phases. After each close, verify that the original disk is idle.

Stock control `openbsd-crypto-disks.jaJPudXP` used a staged CLI from product `829a66f6`. All four formats passed create, write, two reopens, append, and verify on the assigned disk. The SCSI serial and disklabel identifier matched across the reopens. Normal close released the mapping after every phase. The control restored the native mount, vnode, and softraid inventories and released the host lock. The installed cases require a successful native package installation.

## V01 RAID1C on two assigned whole disks

Use `--suite openbsd-device-storage` for RAID1C on FFSv1, FFSv2, NTFS, and exFAT. Supply [two OpenBSD SCSI assignments](../../ENVIRONMENT_SETUP/INVENTORY.md#assigned-resources). The create subcommand overwrites data on both disks. Before create, the suite verifies that both assigned disks are distinct and idle.

The suite checks both native RAID1C member headers and the new persistent descriptor. It uses an explicit RAID1C mount for the write phase and Auto for the append and verify phases. Both original disks must be online in the same array. After the final close, the suite removes the descriptor it verified for this test and checks that the initial descriptor inventory is restored.

Stock control `openbsd-raid1c-disks.Sd8Q6E4u` used a staged CLI from product `829a66f6`. All four filesystems passed create, write, append, verify, and both Auto reopens. Every close returned both disks to idle state. The control removed each test descriptor, restored the native inventory, and released the host lock. The installed cases require a successful native package installation.

## V01 VeraCrypt on an assigned data partition

Use `--suite openbsd-device-storage` for VeraCrypt on FFSv1, FFSv2, NTFS, and exFAT. Supply the [OpenBSD GPT assignment](../../ENVIRONMENT_SETUP/INVENTORY.md#assigned-resources). The create subcommand overwrites the assigned data partition. The suite verifies the SCSI disk, both GPT copies, and the exact disklabel partition before create.

The suite checks that the private engine's listing names the original partition. It matches the auxiliary volume's inode to the native vnode. It checks the filesystem on the inner partition before each close. After the final close, compare both original header digests and verify that the assigned partition is idle.

Stock control `openbsd-gpt-admission.9PwVVjVg` rejected the reserved GPT slice and rejected the assigned partition while a native descriptor was open. It read both header regions without changing the partition.

Stock control `openbsd-native-veracrypt-partition.qub935GY` ran the compiled private engine directly on the assigned partition. For each filesystem, the login wrote and renamed a file and read back the same bytes after reopen. Both encrypted header digests matched throughout the run. The control dismounted the volume, restored the native inventory, and released the host lock. The installed cases require a package that passes the native dependency check.

## V02 on plain NTFS

Use `--suite bsd-directory-storage` for CryFS on FFSv1, FFSv2, and NTFS. The NTFS case formats a new scratch image before it attaches a vnode. It checks the volume serial, the writable FUSE mount, and the process that holds the original device. The test login owns the ciphertext directory. The plaintext mount uses a separate directory.

Standing control `openbsd-plain-ntfs-fixture.EXfVhi2F` used fixture code from `83af6f58`. The login wrote and read fixed bytes. The volume serial, mount identity, and writer stayed the same. The control unmounted the image, detached the vnode, and released the host lock. Separate FFSv1 and FFSv2 controls verified the original image and mount before cleanup. Suite `b56b4089` adds the installed CryFS case. That case requires a successful native package installation.
