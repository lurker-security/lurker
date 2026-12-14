# DragonFly BSD cases

Use the installed native package. Use the normal kernel storage settings.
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

For Y03, [Build](../BUILD.md#what-needs-a-build) owns the nine named source controls in `native/folder/gocryptfs/dragonfly/adapter_test.go`. Exclude Y03 from all package selections.

For the Y01 LUKS1 binary-keyfile development control, use the selected Python executable to run `scripts/test-bsd-keyfiles.py` as root from an administrator-controlled test source. Supply `--backend luks1`, `--binary` with the installed CLI path, and `--commit` with its full product revision. Use `--root` to select a disposable fixture directory below `/tmp`. Run the case once for each specified `--cipher` value. Use `--payload` to select the directory with the [fixed payload files](../FIXTURES.md).
The `--suite bsd-file-storage` selection includes both Y01 file cases. It checks the LUKS1 PBKDF2 and SHA-256 fields before open. It authenticates both VeraCrypt headers with the tcplay profile before open. Each case uses one explicit mount and two Auto mounts. It checks the original filesystem and all five final hashes after normal close and reopen.

The `--suite dragonfly-platform` selection has five Y04 cases. They use gocryptfs on separate plain HAMMER2, UFS1, ext4, exFAT, and NTFS images. On each open, read the capacity through the held backing and mount descriptors. The mount reports capacity in system pages. Its total can be less than the backing total by less than one page. Compare the recorded engine PID and start time with the native process. All three process user IDs must match the login user. Check the file and directory sync steps, the final five hashes, and normal release through the authorized CLI. Native installed results remain open.

The same selection has nine Y06 cases on plain HAMMER2. For each engine, run a normal installed helper lifecycle, a worker-loss case, and a monitor-loss case. Use a new fixture for each case. Match the original mount to the recorded processes. Check the three user IDs and the start time for each process. Check the CryFS allocator in the installed engine provenance.

In each loss case, write and sync the fixed files before the fault. Send SIGKILL only to the process that matches the planned role. Verify its native exit event and status. Ask the installed helper to close the same mount. Require an error, a successful native unmount record, and the original session archive. The worker-loss archive must record SIGKILL. The monitor-loss archive must show that the worker result is unavailable. Reopen the same vault, verify the committed bytes, append the fixed data, and verify all five hashes after the final reopen. Close normally and release the backing. Native installed results remain open.

V01 also uses a separate LUKS1 file with HAMMER2. The script checks the original vnode and the native linear and encryption mappings. On each open it verifies the DATA filesystem and cluster IDs. It verifies the namespace changes, the five final file hashes, and access from both accounts. The stock `dragonfly-device` repeat below passed this case.

Stock pilot `pilot-20261211T043618Z-20689daa` used product `223bfa40` and suite `46ea885f`. The LUKS1 file opened on writable HAMMER2. The payload script required a field that only the Linux case supplies and stopped before it wrote the test data. The worker kept the fixture. Eight cases passed, two failed, and twenty-three were blocked. The lab verified the original mount and its devices, closed the vault normally, retired the fixture, restored the package state, and released the host lock. Offline replay reproduced all seven report files. Suite `ff8f70f2` limits the Linux field to Linux. The corrected script accepted the original DragonFly request on the stock host. The full lifecycle still requires a repeat.

Stock repeat `pilot-20261211T053139Z-46c785ca` used product `223bfa40` and suite `ff8f70f2`. Twenty-one cases passed, nine failed, and three were blocked. All six V01 cases passed, including the LUKS1 HAMMER2 file and the LUKS1 UFS1 and HAMMER2 partitions. For V02, gocryptfs returned an empty listing after file writes on UFS1 and both HAMMER2 backings. All three ext4 backing cases reached the installed CLI create command, which failed. The NTFS backing driver failed to start. The exFAT backing cases were blocked because the stock host lacked `mkexfatfs`. B06 restored the package. Offline replay reproduced all seven report files.

Suite `0bcdbd69` adds separate V01 LUKS1 files on ext4, exFAT, and NTFS to `bsd-file-storage` and `dragonfly-device`. The script checks the mapped device, its native FUSE mount, and the original UUID or volume serial on each open. It checks the file and namespace operations and confirms that normal close removes the original FUSE mount label. Supply the native filesystem tools. The stock host has the ext4 and NTFS formatters and drivers. The tested product expects `/usr/local/sbin/mkfs.exfat` for the exFAT file case. This executable was absent during the check.

Suite `46844b1a` adds LUKS1 assigned partition cases on ext4, exFAT, and NTFS. Suite `6eab3e20` adds VeraCrypt file and assigned partition cases for the same filesystems. The scripts check the original partition and encryption mapping, the writable native FUSE mount, and the filesystem identity. After normal close, they check that the original mapping and FUSE mount label are gone. The isolated observers ran on the stock host and refused invalid requests.

Stock pilot `pilot-20261211T063919Z-5e6d5c7c` used product `223bfa40` and suite `0bcdbd69`. B04 needed 12,616,466,432 bytes on the work filesystem. It measured 8,424,390,656 available bytes and stopped before the release build. Three cases passed and seventeen were blocked.

Stock pilot `pilot-20261211T070321Z-2658ed0e` used the same product and suite `6eab3e20`. The same filesystem had 8,195,670,016 available bytes when B01 and B02 checked capacity. They each needed 9,193,914,368 bytes. B04 needed 12,616,466,432 bytes and stopped before the release build. One case passed and forty-four were blocked. Both pilots released the host lock. Offline replay reproduced all seven report files for each pilot.

Stock pilot `pilot-20261211T071054Z-c2098949` used product `223bfa40` and suite `6eab3e20`. The lab administrator provided a separate build volume. B04 built the package, B05 installed it, and B06 restored the initial package state. Twenty-one cases passed, seventeen failed, and seven were blocked. All seven exFAT cases stopped because the expected `mkfs.exfat` executable was absent. The host released its fixtures and lock. Offline replay reproduced the report files.

For V01, the LUKS1 ext4 file reached a verified writable mount and failed at the first payload write. The LUKS1 ext4 partition, both VeraCrypt ext4 cases, and all four NTFS cases failed at vault creation. For V02, the three ext4 backings reached vault creation, which failed. The three NTFS backings could not start the native FUSE driver. The three gocryptfs cases on UFS1 and HAMMER2 failed their payload directory listing check.

### Private virtual disk

With no device assignment, the three V02 partition cases and Y07 use a private disk. Each case creates a 1026 MiB image under the protected fixture journal. The worker creates one 1 GiB GPT partition and uses `vnconfig` to attach the image to a new vnode. It checks the file identity, vnode binding, partition UUID, extent and native device numbers. It checks for other users before it formats the partition or removes the disk. After a normal unmount, it detaches the original vnode and removes only the verified image.

### Assigned data partition

The ten V01 encrypted partition cases and the Y02 partition case require an assigned disk. The installed CLI does not accept a vnode as the parent of an encrypted GPT partition. An assignment also selects that disk for the V02 partition cases and Y07. If the worker cannot verify the assignment, it stops the case. It does not create a substitute disk.

To assign a disk, supply one disposable ATA guest disk with 512-byte sectors. Give it one DragonFly HAMMER2 GPT data partition of at least 512 MiB. Use a GPT index from 1 to 127 as shown by DragonFly `gpt show`. The test overwrites the assigned partition.

In the external site file, add one `[[hosts.dragonflybsd.devices]]` entry. Set `kind` to `guest-disk` and `transport` to `ata`. Set `serial` to the disk serial shown in `/dev/serno`, `bytes` to the whole disk size, and `partition_uuid` to the partition GUID shown by `gpt show -g`. Supply a disk that the system does not use for mounts, swap, or dump storage.

Run `lurker-test pilot --config "$site" --packages ./packages --host dragonflybsd --suite dragonfly-device`. V01 runs LUKS1 and VeraCrypt on the assigned partition with HAMMER2, UFS1, ext4, exFAT, and NTFS. Y02 runs VeraCrypt with HAMMER2. Each V01 and Y02 partition case requires its matching file case to pass first. The suite checks the disk serial, GPT extent, kernel device number, and active use before it runs `create --force`. For LUKS1, it checks the metadata digest on the original partition and against the private native metadata copy. It also checks the two native mappings for that partition. For VeraCrypt, it checks both original header digests and the native encryption mapping. On each open it checks the DATA and cluster IDs for HAMMER2 and the live filesystem ID against the superblock for UFS1. After normal close it checks the original metadata and storage inventory.

The same package cycle runs eighteen V02 directory cases. It runs gocryptfs, CryFS, and Cryptomator on separate HAMMER2, UFS1, exFAT, ext4, and NTFS images and on a plain HAMMER2 partition. Each V02 partition case requires its matching HAMMER2 image case to pass first. The script verifies that the partition is idle and creates a plain DATA filesystem. It checks both accounts and the final hashes. It then closes the vault, unmounts DATA, and verifies that the partition is idle.

Stock pilot `pilot-20261211T004258Z-fcc6463d` used product `223bfa40` and suite `35fb445d`. B04 measured 9,968,877,568 available bytes on the build filesystem and needed 12,616,466,432 bytes. Three source cases passed and seven cases stayed blocked, including both assigned partition cases. The worker released the host lock. Offline replay reproduced all seven report files. The lab reclaimed free blocks on its private HAMMER2 work volume before the repeat.

Stock repeat `pilot-20261211T011043Z-518b6bbf` used the same product and suite `dc8f1346`. All ten cases passed. V01 and Y02 each verified the original assigned partition, the writable HAMMER2 DATA filesystem, the namespace changes and the five final hashes. Both cases released their fixture. B06 restored the package and the host released its lock. Offline replay reproduced all seven report files.

Stock pilot `pilot-20261211T025516Z-5322ac61` used product `223bfa40` and suite `fcd66327`. Eighteen of its 21 cases passed. VeraCrypt UFS1 passed on the file and assigned partition. CryFS and Cryptomator passed on all three directory backings. The first gocryptfs directory listing returned zero entries after the four file writes on each backing. All three cases failed that inventory check. The suite released the fixtures, restored the package, and released the lock. Offline replay reproduced all seven report files.

Stock pilot `pilot-20261211T035840Z-3154998d` used product `223bfa40` and suite `67f82be8`. B04 measured 11,807,948,800 available bytes on the work filesystem and needed 12,616,466,432 bytes. Three source cases passed and 21 cases stayed blocked. The host released the lock. Offline replay reproduced all seven report files.

### Y07 combined directory reboot

Set `hosts.dragonflybsd.allow_reboot = true` only for a disposable guest that will accept SSH after a normal reboot. Use the [private virtual disk](#private-virtual-disk) or an [assigned data partition](#assigned-data-partition). **The test formats the partition once.** Select the saved PKG from the original build.

```sh
lurker-test pilot --config "$site" --packages ./packages \
  --host dragonflybsd --suite dragonfly-reboot --case Y07
```

Y07 creates three private vaults on one plain HAMMER2 DATA filesystem. It writes, closes, reopens and appends the payload for each engine. The worker checks that all three original append mounts are still open and requests one normal reboot. On the confirmed new boot, it verifies the installed files and the release of all old mounts and sessions.

For a virtual disk, the worker verifies the original image and the release of its old vnode. It attaches the same image once. The kernel can allocate a different vnode number. The worker verifies the original idle partition, remounts DATA without formatting and compares the filesystem and cluster IDs. It reopens each original ciphertext directory and verifies five hashes per engine. After the last close it unmounts DATA and checks that the partition is idle.

After an interruption, use `lurker-test collect` with the original site and round ID. The coordinator observes the original request under the same lock. The five V10 cases in this suite each use an independent fixture and reboot.

### Other controls

For the Y08 development control, set `control` to the absolute path of an administrator-controlled copy of `scripts/test-backends.py`. Set `binary` and `python` to the absolute paths of the installed CLI and selected Python executable. Set `fixtures` to the directory assigned for disposable files. Run `sudo -n -- "$python" -I "$control" --binary "$binary" --root "$fixtures" --backend veracrypt --filesystem fat32`. The script uses a 260 MiB image by default. It records the FAT32 geometry and caller ownership after reopen.

The `--suite bsd-file-storage` selection includes Y08 on DragonFly BSD. It verifies the supplied native package and installs it when needed. The test login writes and synchronizes a fixed exchange file. The suite checks the FAT32 geometry and caller ownership before and after reopen. It verifies the original file hash and normal release. The suite reads the FAT32 boot sector through the verified mapper with administrator authority.

The same selection runs V01 on a separate 512 MiB VeraCrypt FAT32 file. Verify the FAT32 volume serial and geometry through the original writable mapper on each open. Run the namespace changes and check all five final hashes, the login user's access, and denial for an unrelated account. Verify the two original VeraCrypt header regions and the native inventory after normal close.

Stock pilot `pilot-20261211T020113Z-93f19311` used product `223bfa40` and suite `d6855fb7`. Fourteen cases passed, including Y08. The full V01 FAT32 case verified the original writable mount and wrote its initial files. The native filesystem returned `EINVAL` when the suite synchronized the mount root. The case stopped at that check. B06 restored the initial package state. The host released all test storage and its lock. Offline replay reproduced all seven report files.
For the development CLI and helper component tests in `product.py`, use `--fixture-root` to select the assigned plain filesystem for the ciphertext. Use `--mount-root` to select a separate parent directory for the plaintext mountpoints. Use `--payload` to select the directory of fixed payload files for both frontends.
For the source and target replacement controls in `recovery.py`, use `--fixture-root` to select the assigned directory for disposable files.
The `--suite bsd-directory-storage` selection runs gocryptfs, CryFS, and Cryptomator on separate HAMMER2, UFS1, exFAT, ext4, and NTFS images. For UFS1, verify the original superblock before attach and match its filesystem ID against the live mount. Keep the plain backing mounted for all three vault opens. Release it after the last close.

Standing host control `dragonfly-plain-ufs1-native.0veuHl` used the UFS1 backing code committed in `0274c763`. It matched the 512 MiB image and the writable native mount. The login account wrote and read the fixed test file. Normal unmount and detach restored the native inventory and released the host lock. The three installed directory cases still need native results.

### V02 on plain ext4

The ext4 cases use a new 512 MiB image. The suite verifies the volume UUID, the 4096-byte block size, and the journal. The login owns the private ciphertext directory. The suite uses a separate directory for the plaintext mount.

Standing control `dragonfly-ext4-backing-fixture.mqem8PDN` used suite `56f5354f`. The login wrote and read fixed bytes. The original volume, vnode, and native mount stayed the same. The control released the backing image and host lock. The exFAT and NTFS controls passed again. The three installed ext4 vault cases still require a native package run.

### V02 on plain exFAT and NTFS

Standing control `dragonfly-fuse-plain-fixture.K6TemEL7` used the fixture code from `90d2f4d1`. Each backing had the same volume serial, source vnode, and native mount before and after the login wrote and read fixed bytes. Each normal unmount released its image and the host lock. Separate controls verified the original HAMMER2 and UFS1 backings and their cleanup. Suite `7ae0f029` registers all six installed vault cases on exFAT and NTFS. These cases still require installed-package results.

The same selection includes Y05. The worker uses the installed gocryptfs engine and helper with a private fixture. It verifies the same native FSID after each replacement attempt. It checks the replacement sentinel, the refused startup, and the original storage inventory after the last close.
Use the [CryFS component recipe](../recipes/dragonfly-retained-fixes.json) for the block publication and workspace controls.
Verify the private Java runtime and stock libfuse2 route for Cryptomator.
Exclude full-storage workloads and kernel-panic reproduction.
If ordinary I/O stalls, retain the fixture and report the interrupted phase.


The remote harness accepts the [build controls](../recipes/dragonfly-build-recipe.json) as a component job recipe.
