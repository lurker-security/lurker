# FreeBSD cases

[Experimental cases](../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths)
cover HAMMER2 writes on disposable images and read-only APFS imports.

Use the native amd64 package. Use UFS2 for default backing tests.
Test installed GELI and PEFS system integrations. Test the private VeraCrypt, gocryptfs, CryFS and Cryptomator engines.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | GELI and VeraCrypt on files | ext4, btrfs, xfs, ufs1, ufs2, ntfs, exfat, zfs |
| V01 | GELI and VeraCrypt on disposable images | hammer2 (experimental writes) |
| V02 | gocryptfs, vanilla CryFS and Cryptomator on plain scratch filesystems | ext4, ufs1, ufs2, hammer2, ntfs, exfat, zfs |
| V02 | PEFS on plain scratch filesystems | ext4, ufs1, ufs2, hammer2, zfs |
| V03 | Existing VeraCrypt regular file, automatic reader | apfs |

VeraCrypt accepts AES, Serpent and Twofish. GELI and PEFS use fixed native profiles.
Test each with password and binary keyfile. The other directory engines use passwords only.
PEFS on HAMMER2 requires a compatible plaintext mountpoint. Exclude ZFS as its plaintext mountpoint.
Use the external HAMMER2 port and a private single-device disk-leaf ZFS pool for their respective cases.

## V01 ext4 file vaults

Use `--suite bsd-file-storage` for separate GELI and VeraCrypt files with ext4. Provide the native `mkfs.ext4` formatter and the FreeBSD `ext2fs` driver. The script reads the ext4 superblock at offset 1024 in an aligned 4096-byte read. It checks the original MD provider, the filesystem UUID and extent, and the writable mount. On each reopen it checks the original UUID before it permits a payload write. The test also checks both accounts, the namespace operations, and normal release.

## V01 HAMMER2 file vaults

Use `--suite bsd-file-storage` for separate GELI and VeraCrypt files with HAMMER2. Supply the HAMMER2 port. The script checks the volume signature on the original provider. It requires one writable `@DATA` mount and checks both DATA UUIDs on each reopen. The script uses the same payload, account, namespace, and normal close checks as the other FreeBSD file cases.

## V01 ZFS file vaults

Use `--suite bsd-file-storage` for separate GELI and VeraCrypt files with ZFS. Provide the native ZFS utilities and driver. Each open must show one writable legacy dataset on the decrypted MD provider. The script checks the pool and dataset GUIDs before each payload phase. It checks both accounts and requires pool export as part of normal close.

## V01 XFS and Btrfs file vaults

Use `--suite bsd-file-storage` for XFS and Btrfs on GELI and VeraCrypt files. Provide the [native guardian and formatters](../../ENVIRONMENT_SETUP/native/freebsd/lkl/README.md). The script creates a private image for each case. It checks the live guardian, decrypted provider, filesystem UUID, and the mount ID from the held directory before payload I/O. It checks both accounts and completes the namespace sequence. Each normal close must show the original guardian's successful terminal state and provider release. The four file cases require installed-package results.

## V01 exFAT and NTFS file vaults

Use `--suite bsd-file-storage` for GELI and VeraCrypt on exFAT and NTFS. The GELI test checks the original image, MD backing and GELI mapping on every open. It reads the volume serial with the original 4096-byte provider sector size. The VeraCrypt test checks the installed session and its exact native provider before each boot sector read. It verifies both original VeraCrypt header digests after the final close. All four cases run the fixed file and namespace sequence and check both accounts.

## V02 CryFS moves

Check cross-parent moves with an open descriptor on exFAT, ext4, NTFS,
UFS1, UFS2 and ZFS. Keep destination access and the original descriptor
checks separate. Preserve [namespace failure evidence](../MOUNTED_NAMESPACE.md)
even when the move itself succeeds. Run the
[engine comparison](../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#cryfs-rename-qualification)
separately from V02.

## V02 ZFS backing

Use `--suite bsd-directory-storage` for CryFS, gocryptfs, Cryptomator, and PEFS on ZFS. The suite creates a separate pool with one owned memory disk and one legacy root dataset. It checks the pool GUID, dataset GUID, and original device. It keeps the pool out of the system cache file. Normal cleanup unmounts the dataset, exports the pool, and detaches the memory disk. For PEFS, use a work root on a compatible filesystem such as UFS2 for the plaintext mountpoint.

## V02 HAMMER2 backing

Use `--suite bsd-directory-storage` for CryFS, gocryptfs, Cryptomator, and PEFS on HAMMER2. The suite uses the HAMMER2 port to format a new 1 GiB memory disk. It records the DATA filesystem UUID and cluster UUID. It then compares both values with the live writable mount. For PEFS, use a work root on a compatible filesystem such as UFS2 for the plaintext mountpoint.

## V02 ext4 backing

Use `--suite bsd-directory-storage` for CryFS, gocryptfs, Cryptomator, and PEFS on ext4. The suite formats a new 512 MiB memory disk with extents, 4096-byte blocks, and no journal. It uses the FreeBSD `ext2fs` driver to mount this private backing. The suite verifies the ext4 UUID and the original memory disk. The login owns the private ciphertext directory.

## V02 exFAT and NTFS backing

Use `--suite bsd-directory-storage` for CryFS, gocryptfs, and Cryptomator on exFAT and NTFS. Provide the native formatter and FUSE mount tool for each filesystem. Each case creates a private 512 MiB memory-disk image. The script compares the GEOM backing identity, native mount and original volume serial on each open. It runs the fixed file and namespace sequence inside the directory vault. It checks access for both accounts and tests normal close before it releases the backing memory disk.

## Platform cases

| ID | Procedure | Required result |
| --- | --- | --- |
| F01 | Inspect a new GELI provider for each of XFS, Btrfs and UFS2. | Require 512-byte sectors for XFS/Btrfs and 4096 for UFS2. Verify AES-XTS and the fixed password iteration count. |
| F02 | Close GELI and VeraCrypt XFS/Btrfs through guardian marker5. | The live guardian confirms release before outer detach. |
| F03 | Check the CryFS package manifest. Initialize and reopen a vault on NTFS and exFAT. | The patch inventory is empty for FreeBSD CryFS. Installed-product payload and normal close succeed on each backing. |
| F04 | Use PEFS with a private UFS2 backing. Reopen with the original password or keyfile in separate runs. | Preserve `.pefs.db` and `.pefs.conf`. Verify the restored content. |
| F05 | Keep a Cryptomator mount busy, then release it and close normally. | Managed close retains the JVM on busy refusal. Native FSID and FUSE loop completion precede disposal. |

Run the F01–F05, R02, V03, and GELI V09 development selection with the private site file and supplied package. The suite verifies the bundled Bitcoin PDF against the [storage fixture table](../FIXTURES.md). The suite supplies the [sealed reader bundle](../FIXTURES.md#reader-fixtures).

```sh
./tools/lurker-test-suites/lurker_test.py pilot --build BUILD_ID --host freebsd --suite freebsd-profile
```

The selection verifies the supplied package, installs it when needed, and runs the smoke cases. F01 checks three new GELI images. It reads each original image after the installed CLI creates it. It checks the encrypted sector size and AES-XTS password profile. It confirms native release before it removes the image. The selection restores the initial package state after the cases.

The selection uses a 4 GiB image for Btrfs and a 512 MiB image for XFS or UFS2. The larger Btrfs image supplies room for the native NTFS-to-Btrfs converter. The capacity check covers the full fixture size before the script creates it.

F02 checks each combination of GELI or VeraCrypt with XFS or Btrfs in a private file.

V03 uses the APFS image from the sealed bundle. It opens the container with the installed VeraCrypt reader, checks both file hashes, and verifies write refusal. It checks the native mounts and memory disks after close.

V09 creates one UFS2 image with a password and a second image with a private binary keyfile. It checks the native GELI metadata, including the version, header checksum, keyslot count, provider extent, and credential profile. It verifies that the CLI kept the keyfile intact and removes it during cleanup.

F03 verifies that the installed CryFS package has an empty patch list. It runs separate cases on plain NTFS and exFAT memory disks. It checks the native backing type, the restored payload, and normal close. It verifies native release before it removes either fixture.

F04 uses a separate plain UFS2 memory disk for each PEFS credential.
Verify the superblock, payload hashes and both metadata files after each
normal close. Compare the native inventory before removing the fixture.

F05 uses a writable UFS2 work root and FUSE access for the assigned login. It holds a PDF open while the CLI tries to close the vault. It checks the refused close, the original JVM and supervisor, the native FSID, and the PDF digest. It then closes the file and checks that the managed close succeeded and both original processes exited. The suite compares the native inventory before it removes the fixture.

For F02, use an empty caller-owned 0700 mountpoint below protected traversable ancestors.
On uncertain close, preserve the mount, guardian and provider evidence.
Verify the [guardian prerequisites](../../ENVIRONMENT_SETUP/native/freebsd/lkl/README.md) for XFS and Btrfs. The executor stages the [guardian observer](../../../tools/lurker-test-suites/src/lurker_lab/suites/native/freebsd_guardian_close.py) and the filesystem worker in a protected directory.

Run GELI and VeraCrypt separately for each filesystem. Use `0.5` for XFS and `4` for Btrfs. For each close, the observer checks the live marker-5 guardian and its mapped provider. It holds the original status file open while the installed CLI closes the vault. It checks terminal state, worker exit zero, provider release, and session removal.

The executor supplies the test login, scratch directory and verified input
files for the [PEFS](../../../tools/lurker-test-suites/src/lurker_lab/suites/native/freebsd_ufs2_pefs.py)
and [Cryptomator](../../../tools/lurker-test-suites/src/lurker_lab/suites/native/freebsd_cryptomator_busy.py)
checks. The experimental APFS reader stays disabled.
