# DragonFly BSD cases

Use the installed native package and normal kernel storage settings.
On 6.4.2, leave cases requiring writable FUSE inactive, including directory
vaults. Preserve the case definitions below. Do not upgrade the OS or count
a result from a development kernel toward stable coverage. Assess each
native disk workflow independently.
Record the native kernel, private wrapper, private engine and patch digests.
Keep disk encryption, ciphertext backing and plaintext FUSE mount identities in separate fields.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | LUKS1 and private tcplay VeraCrypt on files and checked data partitions | ext4, ufs1, hammer2, ntfs, exfat |
| V01 | Private VeraCrypt file, exchange profile | fat32 |
| V02 | gocryptfs, CryFS and Cryptomator on file-backed native mounts | ext4, ufs1, hammer2, ntfs, exfat |
| V02 | Each directory engine on a private virtual disk or an assigned GPT partition | hammer2 |

Use UFS1 for default LUKS1 fixtures and HAMMER2 for default VeraCrypt and directory fixtures.
Test AES, Serpent and Twofish with passwords and binary keyfiles on both disk engines.
Test the fixed password profile for each directory engine. LUKS2 has no native adapter.
Btrfs, XFS, APFS, UFS2 and ZFS have no qualified disk workflow here.

| ID | Procedure | Required result |
| --- | --- | --- |
| Y01 | Inspect LUKS1 and VeraCrypt profiles after create. Open each by explicit type and by Auto. | LUKS1 uses PBKDF2/SHA-256. VeraCrypt uses the tcplay profile. Confirm the actual filesystem and five hashes after normal close. |
| Y02 | Create a default VeraCrypt HAMMER2 file. Use ordinary sync, rename, reopen and append. Repeat on a data partition if the guest has an assignment. | Verify the DATA label, owner, private root and native HAMMER2 mount. Preserve normal clustering settings. |
| Y03 | Build source validation only. Build the pinned gocryptfs and Go-FUSE with the active DragonFly patches. Run the named native adapter tests. | Match header layout, directory cookies, INIT size, padded writes, error replies and statfs units to native controls. Record each test name and exit. |
| Y04 | Mount the installed Go engine on each of the five backings. Compare statfs capacity with the backing capacity. | Observe page-rounded capacity, caller UID for engine I/O and authorized native mount/close. Verify file and directory sync and all five reopened hashes. |
| Y05 | Run the Go source/target replacement controls on disposable directories. | The held source and FSID still identify the original mount. The replacement sentinel remains intact. Refused startup creates no live mount. |
| Y06 | For each directory engine, observe the worker during an installed helper lifecycle. Then test worker loss and monitor loss on separate owned fixtures. | Go and Cryptomator use the login UID. CryFS uses its trusted root engine and upstream allocator. An abnormal exit retains its failure evidence. Recover committed bytes. |
| Y07 | Reboot a permitted guest with all three directory engines on one plain HAMMER2 partition. | Verify the new boot identity. Reopen each original vault and verify five hashes per engine. |
| Y08 | Create a FAT32 exchange file of at least 260 MiB. Reopen with the installed wrapper. | Verify the FAT capacity, cluster size of at least 4 KiB, aligned data region and caller ownership. |

See [Build source validation](../../BUILD_AND_PACKAGING/CHECKS.md#source-validation) for the Y03 controls. Exclude Y03 from all package selections.

The development mount pilot is `tools/standalone/dragonfly/pilot.py`.
It uses the job's `LURKER_NATIVE_CACHE_DIR`, `LURKER_TEST_JOB_DIR` and
`LURKER_TEST_SOURCE_COMMIT`. Give `--payload` a directory with `bitcoin.pdf`,
`ethereum.pdf`, `transformer.pdf` or `lamport.pdf` as the third PDF, and `page.txt`.
Y05 runs only `recovery.py` and `installed_product.py` against the installed
package. It does not run the pilot or stage a development build.

For the Y01 LUKS1 binary-keyfile development control, use the selected Python executable to run `tools/qa/cases/test-bsd-keyfiles.py` as root from an administrator-controlled test source. Supply `--backend luks1`, `--binary` with the installed CLI path, and `--commit` with its full product revision. Use `--root` to select a disposable fixture directory below `/tmp`. Run the case once for each specified `--cipher` value. Use `--payload` to select the directory with the [fixed payload files](../FIXTURES.md).
The `--suite bsd-file-storage` selection includes both Y01 file cases. It checks the LUKS1 PBKDF2 and SHA-256 fields before open. It authenticates both VeraCrypt headers with the tcplay profile before open. Each case uses one explicit mount and two Auto mounts. It checks the original filesystem and all five final hashes after normal close and reopen.

The `--suite dragonfly-platform` selection has five Y04 cases. They use gocryptfs on separate plain HAMMER2, UFS1, ext4, exFAT, and NTFS images. On each open, read the capacity through the held backing and mount descriptors. The mount reports capacity in system pages. Its total can be less than the backing total by less than one page. Compare the recorded engine PID and start time with the native process. All three process user IDs must match the login user. Check the file and directory sync steps, the final five hashes, and normal release through the authorized CLI.

The same selection has nine Y06 cases on plain HAMMER2. For each engine, run a normal installed helper lifecycle, a worker-loss case, and a monitor-loss case. Use a new fixture for each case. Match the original mount to the recorded processes. Check the three user IDs and the start time for each process. Check the CryFS allocator in the installed engine provenance.

In each loss case, write and sync the fixed files before the fault. Send SIGKILL only to the process that matches the planned role. Verify its native exit event and status. Ask the installed helper to close the same mount. Require an error, a successful native unmount record, and the original session archive. The worker-loss archive must record SIGKILL. The monitor-loss archive must show that the worker result is unavailable. Reopen the same vault, verify the committed bytes, append the fixed data, and verify all five hashes after the final reopen. Close normally and release the backing.

V01 also uses a separate LUKS1 file with HAMMER2. The script checks the original vnode and the native linear and encryption mappings. On each open it verifies the DATA filesystem and cluster IDs. It verifies the namespace changes, the five final file hashes, and access from both accounts. The stock `dragonfly-device` repeat below passed this case.

Test LUKS1 and VeraCrypt on ext4, exFAT and NTFS. Use `bsd-file-storage`
for files and `dragonfly-device` for assigned partitions. Supply the native
formatters and drivers. Verify the original partition where applicable,
encryption mapping, writable FUSE mount and UUID or volume serial on each
open. Check file and namespace operations. Verify that normal close removes
the original mapping and FUSE mount label.

### Private virtual disk

With no device assignment, the three V02 partition cases and Y07 use a private disk. Each case creates a 1026 MiB image under the protected fixture journal. The worker creates one 1 GiB GPT partition and uses `vnconfig` to attach the image to a new vnode. It checks the file identity, vnode binding, partition UUID, extent and native device numbers. It checks for other users before it formats the partition or removes the disk. After a normal unmount, it detaches the original vnode and removes only the verified image.

### Assigned data partition

The ten V01 encrypted partition cases and the Y02 partition case require an assigned disk. The installed CLI does not accept a vnode as the parent of an encrypted GPT partition. An assignment also selects that disk for the V02 partition cases and Y07. If the worker cannot verify the assignment, it stops the case. It does not create a substitute disk.

To assign a disk, supply one disposable ATA guest disk with 512-byte sectors. Give it one DragonFly HAMMER2 GPT data partition of at least 512 MiB. Use a GPT index from 1 to 127 as shown by DragonFly `gpt show`. The test overwrites the assigned partition.

In `tools/conf/site.toml`, add one `[[hosts.dragonflybsd.devices]]` entry. Set `kind` to `guest-disk` and `transport` to `ata`. Set `serial` to the disk serial shown in `/dev/serno`, `bytes` to the whole disk size, and `partition_uuid` to the partition GUID shown by `gpt show -g`. Supply a disk that the system does not use for mounts, swap, or dump storage.

Run `lurker-test pilot --build BUILD_ID --host dragonflybsd --suite dragonfly-device`. V01 runs LUKS1 and VeraCrypt on the assigned partition with HAMMER2, UFS1, ext4, exFAT, and NTFS. Y02 runs VeraCrypt with HAMMER2. Each V01 and Y02 partition case requires its matching file case to pass first. The suite checks the disk serial, GPT extent, kernel device number, and active use before it runs `create --force`. For LUKS1, it checks the metadata digest on the original partition and against the private native metadata copy. It also checks the two native mappings for that partition. For VeraCrypt, it checks both original header digests and the native encryption mapping. On each open it checks the DATA and cluster IDs for HAMMER2 and the live filesystem ID against the superblock for UFS1. After normal close it checks the original metadata and storage inventory.

The same package cycle runs eighteen V02 directory cases. It runs gocryptfs, CryFS, and Cryptomator on separate HAMMER2, UFS1, exFAT, ext4, and NTFS images and on a plain HAMMER2 partition. Each V02 partition case requires its matching HAMMER2 image case to pass first. The script verifies that the partition is idle and creates a plain DATA filesystem. It checks both accounts and the final hashes. It then closes the vault, unmounts DATA, and verifies that the partition is idle.

### Y07 combined directory reboot

Set `hosts.dragonflybsd.allow_reboot = true` only for a disposable guest that will accept SSH after a normal reboot. Use the [private virtual disk](#private-virtual-disk) or an [assigned data partition](#assigned-data-partition). **The test formats the partition once.** Select the saved PKG from the original build.

```sh
lurker-test pilot --build BUILD_ID \
  --host dragonflybsd --suite dragonfly-reboot --case Y07
```

Y07 creates three private vaults on one plain HAMMER2 DATA filesystem. It writes, closes, reopens and appends the payload for each engine. The worker checks that all three original append mounts are still open and requests one normal reboot. On the confirmed new boot, it verifies the installed files and the release of all old mounts and sessions.

For a virtual disk, the worker verifies the original image and the release of its old vnode. It attaches the same image once. The kernel can allocate a different vnode number. The worker verifies the original idle partition, remounts DATA without formatting and compares the filesystem and cluster IDs. It reopens each original ciphertext directory and verifies five hashes per engine. After the last close it unmounts DATA and checks that the partition is idle.

After an interruption, use `lurker-test collect` with the original site and round ID. The coordinator observes the original request under the same lock. The five V10 cases in this suite each use an independent fixture and reboot.

### Other controls

For the Y08 development control, set `control` to the absolute path of an administrator-controlled copy of `tools/qa/cases/test-backends.py`. Set `binary` and `python` to the absolute paths of the installed CLI and selected Python executable. Set `fixtures` to the directory assigned for disposable files. Run `sudo -n -- "$python" -I "$control" --binary "$binary" --root "$fixtures" --backend veracrypt --filesystem fat32`. The script uses a 260 MiB image by default. It records the FAT32 geometry and caller ownership after reopen.

The `--suite bsd-file-storage` selection includes Y08 on DragonFly BSD. It verifies the supplied native package and installs it when needed. The test login writes and synchronizes a fixed exchange file. The suite checks the FAT32 geometry and caller ownership before and after reopen. It verifies the original file hash and normal release. The suite reads the FAT32 boot sector through the verified mapper with administrator authority.

The same selection runs V01 on a separate 512 MiB VeraCrypt FAT32 file. Verify the FAT32 volume serial and geometry through the original writable mapper on each open. Run the namespace changes and check all five final hashes, the login user's access, and denial for an unrelated account. Verify the two original VeraCrypt header regions and the native inventory after normal close.

For the development CLI and helper component tests in `tools/standalone/dragonfly/product.py`, use `--fixture-root` to select the assigned plain filesystem for the ciphertext. Use `--mount-root` to select a separate parent directory for the plaintext mountpoints. Use `--payload` to select the directory of fixed payload files for both frontends.

For Y05, the worker runs the bundled copy of `tools/qa/cases/dragonfly/recovery.py` with `--product-prefix /usr/local` and `--fixture-root` set to the assigned directory for disposable files. The control verifies the installed package before it creates a fixture.

The `--suite bsd-directory-storage` selection runs gocryptfs, CryFS, and Cryptomator on separate HAMMER2, UFS1, exFAT, ext4, and NTFS images. For UFS1, verify the original superblock before attach and match its filesystem ID against the live mount. Keep the plain backing mounted for all three vault opens. Release it after the last close.

### V02 on plain ext4

The ext4 cases use a new 512 MiB image. The suite verifies the volume UUID, the 4096-byte block size, and the journal. The login owns the private ciphertext directory. The suite uses a separate directory for the plaintext mount.

### V02 on plain exFAT and NTFS

Match the volume serial, source vnode and native mount before and after writes on each plain backing. Verify normal unmount.

The same selection includes Y05. The worker uses the installed gocryptfs engine and helper with a private fixture. It verifies the same native FSID after each replacement attempt. It checks the replacement sentinel, the refused startup, and the original storage inventory after the last close.
Verify the private Java runtime and stock libfuse2 route for Cryptomator.
Exclude full-storage workloads and kernel-panic reproduction.
If ordinary I/O stalls, retain the fixture and report the interrupted phase.

For a separate CryFS block publication check, prepare the [native inputs](../../ENVIRONMENT_SETUP/HOSTS.md#dragonfly-native-go-component-inputs).
Set `LURKER_TEST_JOB_DIR` to a new private job directory with a unique name and `LURKER_TEST_SOURCE_COMMIT` to the checked-out commit.
As the login user, run `python tools/build/checks/test-dragonfly-cryfs-retained-fixes.py` from the repository root.
