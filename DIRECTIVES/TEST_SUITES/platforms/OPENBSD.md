# OpenBSD cases

Verify read-only access for [experimental XFS and APFS imports](../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths)
separately from compatible ext4 imports.

Use the native amd64 package. Test softraid CRYPTO, private VeraCrypt and confined CryFS.
Use FFSv2 for default backing tests. Use passwords for CRYPTO and CryFS.
Use passwords and binary keyfiles for the three VeraCrypt ciphers.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | CRYPTO file | ufs1, ufs2, ntfs, exfat |
| V01 | VeraCrypt file | ufs1, ufs2, ntfs, exfat |
| V02 | CryFS on plain scratch filesystems | ufs1, ufs2, ntfs |
| V03 | Existing VeraCrypt file, automatic reader | ext4, xfs, apfs |

Use the [compatible ext4 seed](../FIXTURES.md) and ordinary mount.
Record the actual mapped partition or auxiliary file extent for each reader.
CryFS cannot publish safely on exFAT. Keep this backing limit separate from the writable disk case.
Btrfs, HAMMER2 and ZFS have no qualified product route.

| ID | Procedure | Required result |
| --- | --- | --- |
| O05 | Mount each V03 fixture through the ordinary CLI. Try creation with that inner filesystem on a new file. | Read and hash the imported bytes without an access-mode prompt. Creation fails. No new formatted target remains. |

The suite supplies the [sealed reader bundle](../FIXTURES.md#reader-fixtures). Run V03 and O05 with the `--suite openbsd` pilot.
The worker runs the [reader](../../../tools/lurker-test-suites/src/lurker_lab/suites/native/openbsd_filesystem_imports.py) with the installed CLI and private VeraCrypt backend. It records the mapped extent, read-only flags, payload hashes, refused write and normal unmount for each of the three readers.
O05 also tries creation on a fresh path. Each case uses its own fixture and verifies the native inventory before retirement.

## V01 CRYPTO on NTFS and exFAT

Use `--suite bsd-file-storage` for the two CRYPTO file cases. Verify the [native OpenBSD formatters and drivers](../../ENVIRONMENT_SETUP/HOSTS.md#host-customizations). The suite matches the live CRYPTO member to the original file. It checks the data partition boundaries and confirms that the native writer has that partition open for the assigned mount. After each reopen, it checks the original filesystem serial. After the last close, it checks that the mount, CRYPTO disk, writer, and vnode are gone.

## V01 VeraCrypt on NTFS and exFAT

Use `--suite bsd-file-storage` for the two VeraCrypt file cases. The suite identifies the original file in the private engine's native listing. It checks that the listed vnode covers the volume file in the new auxiliary mount. It checks the inner partition boundaries, filesystem serial, and native writer. Use an explicit VeraCrypt open for the first mount and Auto for the two reopens. After the final close, compare both original header digests. Verify that the native inventory and the session status for the test image match their initial state.

## V02 on plain NTFS

Use `--suite bsd-directory-storage` for CryFS on FFSv1, FFSv2, and NTFS. The NTFS case formats a new scratch image before it attaches a vnode. It checks the volume serial, the writable FUSE mount, and the process that holds the original device. The test login owns the ciphertext directory. The plaintext mount uses a separate directory.

## Open files across rename

Keep the [namespace checks](../MOUNTED_NAMESPACE.md#namespace-actions) on
V01 exFAT and NTFS for both engines and V02 CryFS on NTFS. A successful
destination read followed by `ENOENT` from `fstat` on the original descriptor
fails the case. Reopening the destination cannot verify the original
descriptor. A mount failure leaves this check untested.

To isolate the [FUSE limitation](../../../docs/usage.md#renaming-open-files-on-openbsd),
compare the same rename on disposable plain exFAT and NTFS mounts with
native FFSv1 and FFSv2 controls. Record the mount type and failing operation.
Keep these controls separate from product results.

## CryFS startup diagnostics

Compare V02 on FFSv1 and FFSv2 with R02 on FFSv2 in both orders. Keep
the same login account, confinement and integrity history. Verify normal
mount and close, then check an intentional refusal with a disposable
fixture. A failed mount remains a failure. The private terminal observer
retains only the recognized OpenBSD stage, engine exit or signal and
numeric errno when available. Verify that the public report omits paths,
credentials and raw engine output.
