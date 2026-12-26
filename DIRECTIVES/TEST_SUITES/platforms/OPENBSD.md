# OpenBSD cases

Verify read-only access for [experimental XFS and APFS imports](../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths)
separately from compatible ext4 imports.

Use the native amd64 package. Test softraid CRYPTO, private VeraCrypt and confined CryFS.
Use FFSv2 for default backing tests. Use passwords for CRYPTO and CryFS.
Use passwords and binary keyfiles for the three VeraCrypt ciphers.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | CRYPTO file or assigned whole disk | ufs1, ufs2, ntfs, exfat |
| V01 | VeraCrypt file or assigned data partition | ufs1, ufs2, ntfs, exfat |
| V02 | CryFS on plain scratch filesystems | ufs1, ufs2, ntfs |
| V03 | Existing VeraCrypt file, automatic reader | ext4, xfs, apfs |

Use the [compatible ext4 seed](../FIXTURES.md) and ordinary mount.
Record the actual mapped partition or auxiliary file extent for each reader.
CryFS cannot publish safely on exFAT. Keep this backing limit separate from the writable disk case.
Btrfs, HAMMER2 and ZFS have no qualified product route.

| ID | Procedure | Required result |
| --- | --- | --- |
| O04 | Initialize CryFS through the authorized helper. Check the published vault and caller-visible list. | The configured native confinement applies. The invoking user owns the private vault. An unrelated account cannot read its plaintext. |
| O05 | Mount each V03 fixture through the ordinary CLI. Try creation with that inner filesystem on a new file. | Read and hash the imported bytes without an access-mode prompt. Creation fails. No new formatted target remains. |

For O04, run `lurker-test pilot --build BUILD_ID --host openbsd --suite openbsd`. The worker checks the installed helper's SHA-256. It observes locked unveil in the native process state and checks plaintext access with the native `nobody` account. See https://man.openbsd.org/OpenBSD-8.0/ps.1.

The suite supplies the [sealed reader bundle](../FIXTURES.md#reader-fixtures). Run V03 and O05 with the same `--suite openbsd` pilot.
The worker runs `tools/qa/cases/test-openbsd-filesystem-imports.py` with the installed CLI and private VeraCrypt backend. It records the mapped extent, read-only flags, payload hashes, refused write and normal unmount for each of the three readers.
O05 also tries creation on a fresh path. Each case uses its own fixture and verifies the native inventory before retirement.

## V01 CRYPTO on NTFS and exFAT

Use `--suite bsd-file-storage` for the two CRYPTO file cases. Verify the [native OpenBSD formatters and drivers](../../ENVIRONMENT_SETUP/HOSTS.md#host-customizations). The suite matches the live CRYPTO member to the original file. It checks the data partition boundaries and confirms that the native writer has that partition open for the assigned mount. After each reopen, it checks the original filesystem serial. After the last close, it checks that the mount, CRYPTO disk, writer, and vnode are gone.

## V01 VeraCrypt on NTFS and exFAT

Use `--suite bsd-file-storage` for the two VeraCrypt file cases. The suite identifies the original file in the private engine's native listing. It checks that the listed vnode covers the volume file in the new auxiliary mount. It checks the inner partition boundaries, filesystem serial, and native writer. Use an explicit VeraCrypt open for the first mount and Auto for the two reopens. After the final close, compare both original header digests. Verify that the native inventory and the session status for the test image match their initial state.

## V10 session check after restart

Check the session directory before VeraCrypt readback.
If the directory is absent, record no session for the test image. A CLI
query can create the temporary root with the login user's identity before
the privileged command starts. If the directory exists, use
`session status` for the test image only. An unsafe or unreadable directory
prevents readback. Compare the result with the saved status before opening
the vault.

## V01 device selection

The eight device cases require disposable SCSI guest disks. Without an assignment, run the eight file cases and omit the device cases. Keep the results separate.

The [OpenBSD device adapter](../../../lurker/crates/lurker-core/src/bsd/openbsd/physical.rs) requires a canonical `/dev/sdN` partition. It rejects `/dev/vndN` partitions and disks that the softraid controller supplies. A disklabel on a private vnode cannot meet this requirement. The native `vscsi` interface requires a user process to handle SCSI commands. The base `iscsid` initiator needs a separate target.

For a device pilot, select `--suite bsd-file-storage --suite openbsd-device-storage`. Each device case requires the corresponding file case to pass. CRYPTO uses the first assigned whole disk. VeraCrypt requires one separate GPT disk. If an assignment fails verification, block the affected case. Never substitute another disk.

## V01 CRYPTO on an assigned whole disk

Use `--suite openbsd-device-storage` for CRYPTO on FFSv1, FFSv2, NTFS, and exFAT. Supply the [OpenBSD SCSI assignment](../../ENVIRONMENT_SETUP/INVENTORY.md#assigned-resources). The suite finds the disk by serial and capacity. It checks the whole-disk node and refuses a mounted disk, swap disk, RAID member, or disk with an open descriptor. The create subcommand overwrites data on the assigned disk.

The suite checks the original disk before each payload phase. It checks the physical RAID member, the mapped partition, and the filesystem identity. Use an explicit CRYPTO open first and Auto for the append and verify phases. After each close, verify that the original disk is idle.

## V01 VeraCrypt on an assigned data partition

Use `--suite openbsd-device-storage` for VeraCrypt on FFSv1, FFSv2, NTFS, and exFAT. Supply the [OpenBSD GPT assignment](../../ENVIRONMENT_SETUP/INVENTORY.md#assigned-resources). The create subcommand overwrites the assigned data partition. The suite verifies the SCSI disk, both GPT copies, and the exact disklabel partition before create.

The suite checks that the private engine's listing names the original partition. It matches the auxiliary volume's inode to the native vnode. It checks the filesystem on the inner partition before each close. After the final close, compare both original header digests and verify that the assigned partition is idle.

## V02 on plain NTFS

Use `--suite bsd-directory-storage` for CryFS on FFSv1, FFSv2, and NTFS. The NTFS case formats a new scratch image before it attaches a vnode. It checks the volume serial, the writable FUSE mount, and the process that holds the original device. The test login owns the ciphertext directory. The plaintext mount uses a separate directory.
