# DragonFly BSD cases

Use the installed package and stock device mapper. Record the kernel,
private wrapper, engine and patch digests. Keep disk encryption, backing
filesystem and plaintext mount identities separate.

## Stable disk cases

| Case | Coverage | Required result |
| --- | --- | --- |
| V01 | LUKS1 and private tcplay VeraCrypt on UFS1 and HAMMER2 files and assigned partitions | Verify the original mapping, filesystem identity, namespace changes, access from both accounts and five final hashes. |
| V01 | VeraCrypt FAT32 file for exchange | Verify both header regions, volume serial, geometry and payload across reopen. |
| Y01 | Inspect LUKS1 and VeraCrypt profiles after create. Open each by explicit type and by Auto. | LUKS1 uses PBKDF2/SHA-256. VeraCrypt uses the tcplay profile. Confirm the actual filesystem and five hashes after normal close. |
| Y02 | Create a default VeraCrypt HAMMER2 file. Use ordinary sync, rename, reopen and append. Repeat on a data partition if the guest has an assignment. | Verify the DATA label, owner, private root and native HAMMER2 mount. Preserve normal clustering settings. |
| Y08 | Create a FAT32 exchange file of at least 260 MiB. Reopen with the installed wrapper. | Verify the FAT capacity, cluster size of at least 4 KiB, aligned data region and caller ownership. |

Use UFS1 for default LUKS1 fixtures and HAMMER2 for default VeraCrypt
fixtures. Test AES, Serpent and Twofish with passwords and binary keyfiles.
For LUKS1 on HAMMER2 check the original vnode, linear and encryption mappings,
DATA filesystem and cluster IDs on each open.

### File controls

For the Y01 LUKS1 binary-keyfile development control, use the selected Python executable to run `tools/qa/cases/test-bsd-keyfiles.py` as root from an administrator-controlled test source. Supply `--backend luks1`, `--binary` with the installed CLI path, and `--commit` with its full product revision. Use `--root` to select a disposable fixture directory below `/tmp`. Run the case once for each specified `--cipher` value. Use `--payload` to select the directory with the [fixed payload files](../FIXTURES.md).
The `--suite bsd-file-storage` selection includes both Y01 file cases. It checks the LUKS1 PBKDF2 and SHA-256 fields before open. It authenticates both VeraCrypt headers with the tcplay profile before open. Each case uses one explicit mount and two Auto mounts. It checks the original filesystem and all five final hashes after normal close and reopen.

For the Y08 development control, set `control` to the absolute path of an administrator-controlled copy of `tools/qa/cases/test-backends.py`. Set `binary` and `python` to the absolute paths of the installed CLI and selected Python executable. Set `fixtures` to the directory assigned for disposable files. Run `sudo -n -- "$python" -I "$control" --binary "$binary" --root "$fixtures" --backend veracrypt --filesystem fat32`. The script uses a 260 MiB image by default. It records the FAT32 geometry and caller ownership after reopen.

The `--suite bsd-file-storage` selection includes Y08 on DragonFly BSD. It verifies the supplied native package and installs it when needed. The test login writes and synchronizes a fixed exchange file. The suite checks the FAT32 geometry and caller ownership before and after reopen. It verifies the original file hash and normal release. The suite reads the FAT32 boot sector through the verified mapper with administrator authority.

The same selection runs V01 on a separate 512 MiB VeraCrypt FAT32 file. Verify the FAT32 volume serial and geometry through the original writable mapper on each open. Run the namespace changes and check all five final hashes, the login user's access, and denial for an unrelated account. Verify the two original VeraCrypt header regions and the native inventory after normal close.

### Assigned data partition

V01 and Y02 partition cases require an assigned disk. The CLI refuses
vnode parents for encrypted GPT partitions. Stop on an invalid assignment.
Never substitute another disk.

To assign a disk, supply one disposable ATA guest disk with 512-byte sectors. Give it one DragonFly HAMMER2 GPT data partition of at least 512 MiB. Use a GPT index from 1 to 127 as shown by DragonFly `gpt show`. The test overwrites the assigned partition.

In `tools/conf/site.toml`, add one `[[hosts.dragonflybsd.devices]]` entry. Set `kind` to `guest-disk` and `transport` to `ata`. Set `serial` to the disk serial shown in `/dev/serno`, `bytes` to the whole disk size, and `partition_uuid` to the partition GUID shown by `gpt show -g`. Supply a disk that the system does not use for mounts, swap, or dump storage.

The `dragonfly-device` selection includes four stable V01 partition cases
and Y02 with VeraCrypt on HAMMER2. Require the matching file case first.
Before `create --force`, check the serial, GPT extent, kernel device number
and active use.

- **LUKS1** — compare the partition metadata digest to the private copy
  and check both native mappings.
- **VeraCrypt** — verify both original header digests and the encryption mapping.
- **Each open** — verify the HAMMER2 DATA and cluster IDs or match the
  live UFS1 filesystem ID to its superblock. Check the original metadata
  and storage inventory after normal close.

## Inactive cases requiring writable FUSE

The [stable package](../../SPECS/CATALOGS/FOLDERS.md#experimental-dragonfly-bsd-paths)
omits directory engines. Keep these designs inactive until the stable
OS supplies writable FUSE and the release supplies the required engines
and drivers. This includes directory metadata, regression and reboot cases.

| Case | Retained design | Expected observation |
| --- | --- | --- |
| V01 | LUKS1 and VeraCrypt files and partitions with ext4, exFAT or NTFS | Match the original partition, encryption mapping, writable FUSE mount and UUID or serial. Verify release of the mapping and mount label. |
| V02 | gocryptfs, CryFS and Cryptomator on plain HAMMER2, UFS1, ext4, exFAT and NTFS | Check both accounts, the original backing and payload across three opens. |
| Y03 | Build source validation only. Build the pinned gocryptfs and Go-FUSE with the DragonFly patches. Run the named native adapter tests. | Match header layout, directory cookies, INIT size, padded writes, error replies and statfs units to native controls. Record each test name and exit. |
| Y04 | Mount the installed Go engine on each of the five backings. Compare statfs capacity with the backing capacity. | Observe page-rounded capacity, caller UID for engine I/O and authorized native mount/close. Verify file and directory sync and all five reopened hashes. |
| Y05 | Run the Go source/target replacement controls on disposable directories. | The held source and FSID still identify the original mount. The replacement sentinel remains intact. Refused startup creates no live mount. |
| Y06 | For each directory engine, observe the worker during an installed helper lifecycle. Then test worker loss and monitor loss on separate owned fixtures. | Go and Cryptomator use the login UID. CryFS uses its trusted root engine and upstream allocator. An abnormal exit retains its failure evidence. Recover committed bytes. |
| Y07 | Reboot a permitted guest with all three directory engines on one plain HAMMER2 partition. | Verify the new boot identity. Reopen each original vault and verify five hashes per engine. |

Y03 and the [CryFS block publication check](../../ENVIRONMENT_SETUP/HOSTS.md#dragonfly-native-go-component-inputs)
are source controls only. Exclude them from package selections.

The development mount pilot is `tools/standalone/dragonfly/pilot.py`.
It uses the job's `LURKER_NATIVE_CACHE_DIR`, `LURKER_TEST_JOB_DIR` and
`LURKER_TEST_SOURCE_COMMIT`. Give `--payload` a directory with `bitcoin.pdf`,
`ethereum.pdf`, `transformer.pdf` or `lamport.pdf` as the third PDF, and `page.txt`.
Y05 runs only `recovery.py` and `installed_product.py` against the installed
package. It does not run the pilot or stage a development build.

The `dragonfly-platform` selection retains five Y04 and nine Y06 cases.
For Y04, compare capacity through held backing and mount descriptors.
Allow a shortfall of less than one system page. Verify the engine PID,
start time, all three user IDs and normal release through the authorized CLI.

For Y06, use a fresh plain HAMMER2 image per engine and fault. Match the
worker and monitor identities and check the CryFS allocator provenance.
Sync files before stopping only the identified process. Verify its exit,
failed close, successful unmount and session archive. Worker loss records
SIGKILL. Monitor loss records an unavailable worker result. Verify committed
bytes and all five hashes after append and reopen.

R02 records the HAMMER2 DATA identity before the three login-user
preferences phases. R03 checks worker loss, CLI exit 1, the SIGKILL
diagnostic and the archived session. Auto reopen and append must preserve
all five hashes.

### Private virtual disk

With no device assignment, the three V02 partition cases and Y07 use a private disk. Each case creates a 1026 MiB image under the protected fixture journal. The worker creates one 1 GiB GPT partition and uses `vnconfig` to attach the image to a new vnode. It checks the file identity, vnode binding, partition UUID, extent and native device numbers. It checks for other users before it formats the partition or removes the disk. After a normal unmount, it detaches the original vnode and removes only the verified image.

The retained device selection includes eighteen V02 directory cases. It runs gocryptfs, CryFS, and Cryptomator on separate HAMMER2, UFS1, exFAT, ext4, and NTFS images and on a plain HAMMER2 partition. Each V02 partition case requires its matching HAMMER2 image case to pass first. The script verifies that the partition is idle and creates a plain DATA filesystem. It checks both accounts and the final hashes. It then closes the vault, unmounts DATA, and verifies that the partition is idle.

### Y07 combined directory reboot

This design requires reboot permission on a disposable guest and uses
the [virtual disk](#private-virtual-disk) or [assigned partition](#assigned-data-partition).
**It formats the partition once.** Keep the original package and round ID.

Y07 creates three private vaults on one plain HAMMER2 DATA filesystem. It writes, closes, reopens and appends the payload for each engine. The worker checks that all three original append mounts are still open and requests one normal reboot. On the confirmed new boot, it verifies the installed files and the release of all old mounts and sessions.

For a virtual disk, the worker verifies the original image and the release of its old vnode. It attaches the same image once. The kernel can allocate a different vnode number. The worker verifies the original idle partition, remounts DATA without formatting and compares the filesystem and cluster IDs. It reopens each original ciphertext directory and verifies five hashes per engine. After the last close it unmounts DATA and checks that the partition is idle.

### Other controls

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
