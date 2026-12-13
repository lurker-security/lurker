# macOS cases

Use the installed arm64 app, CLI and helper from the same DMG.
Use macFUSE for VeraCrypt and local FUSE-T FSKit for directory engines. Verify the gocryptfs helper version 1.2.9.
Record the backing driver and the plaintext mount driver independently.

The current build host is a physical Mac with a happy-case-only restriction.
Do not execute intentional failure, missing-dependency, or destructive recovery cases there.
Keep their required case keys visible and record the policy block before native execution.
E10 uses the explicit `negative-policy-blocked` variant and the `physical-mac-happy-only` setup block.
A positive-only result cannot complete a case that also requires negative steps.
Do not report blocked coverage as a pass. Keep the full qualification scope visible.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | Apple encrypted image file | apfs, exfat, ext4, ntfs, zfs, fat32 |
| V01 | APFS encrypted data volume in an image or on an identified data partition | apfs |
| V01 | VeraCrypt file | apfs, exfat, ext4, ntfs, ufs2, zfs, btrfs, xfs, fat32 |
| V01 | VeraCrypt data partition | exfat |
| V02 | gocryptfs, CryFS and Cryptomator on file-backed native mounts | apfs, exfat, ext4, ntfs, ufs2, zfs |

Use APFS backing for the default directory cases. Apple images and APFS encryption use passwords only.
For VeraCrypt, test AES, Serpent and Twofish with password and binary keyfile.
Use an identified virtual partition for the SSH-only device tests. Label a separate assigned USB sample as physical.
Use an APFS-encrypted data partition and a VeraCrypt exFAT partition for the USB sample.
UFS1 and HAMMER2 have no qualified product route.

| ID | Procedure | Required result |
| --- | --- | --- |
| M01 | Inspect a new Apple image and a new native APFS vault. Lock each and reopen it. | The Apple image requires hdiutil authentication. The APFS data volume requires diskutil unlock. Check the volume UUID before lock and image detach. |
| M02 | Create VeraCrypt Btrfs and XFS regular files with the native guardian. Try an ineligible Apple image on each route. | Require native mount identity and normal guardian completion. Reject the Apple route. No VM or network mount supplies the result. |
| M03 | Run the gocryptfs ext4 namespace and AppleDouble checks. Run CryFS mkdir and chmod on exFAT. | Verify actual file names, bytes and reopen. Use native macFUSE for these ciphertext backings and local FSKit for plaintext. |
| M04 | Try a cross-parent directory move on UFS2. Perform a same-parent rename on a fresh fixture. | The first operation refuses the move and preserves contents. The second succeeds. Close and verify both fixtures. |
| M05 | Repeat the final normal close and reopen for each admitted backend. | Verify all five hashes and the same boot identity. Record the extra reopen as its own case. |
| M06 | Request a device create without force on the owned virtual partition. Test whole-disk and mounted-partition refusal with disposable images. | Each request fails before publication or formatting. The partition table and sentinel bytes match the baseline. |

For M02, allocate at least 2049 MiB for Btrfs and 513 MiB for XFS.
Use `scripts/test-macos-package.py`, `scripts/test-macos-gocryptfs-fuse-t.py` and the native guardian controls in `scripts/remote-test/`.
Keep app launch, helper/callback coverage and actual UI storage interaction distinct.
Exclude OS reboot and cross-host Linux/macOS interchange from this profile.

## Desktop lifecycle and CLI handoff

Use the installed DMG on an active native arm64 graphical login. Verify Accessibility, screen capture and the installed helper observer before input. Run on an owned Apple image with APFS. Use genuine input addressed to the verified Lurker window. Keep the passphrase and control image regions in memory. Preserve the happy-path restrictions above.

Use a [saved candidate](../ROUND.md#test-an-existing-candidate) with `--host macos --suite frontend --case S06` for desktop create, open, use, close and reopen. Use `--host macos --suite regression --case R06` for CLI create, desktop open and append, and CLI readback. Verify payloads, native mounts, installed helper executions, normal close and cleanup. Missing approval or observed capabilities can block the affected case. Native execution and repeat evidence are required.

## M01 console pilot

Use the assigned physical Mac. Check the current tools, drivers, permissions and product revision before this pilot.
Use the installed suite and the site's macOS SSH configuration.

```sh
lurker-test pilot --config "$SITE" --repo "$PRODUCT" --commit "$PRODUCT_COMMIT" --host macos --suite macos-images
```

The pilot builds the DMG, verifies the installed app, runs two M01 cases, and restores the initial package state.
Each M01 case uses a new 256 MiB image file in its private work directory.
Use the installed CLI as the login user.
Send the test passphrase through the private console channel.

- For the Apple route, verify that `hdiutil` reports an encrypted image. Verify that the inner APFS volume has no separate encryption. Write the small fixture and verify its digest after reopen.
- For the APFS route, verify that `hdiutil` reports a plain image. Attach it read-only without mounting the volume. Verify the locked volume with `diskutil` before the first open and after the first close. Record the mounted root permissions before close and after reopen. M05 checks the login user's write access.
- For both routes, identify the APFS store and volume from the case's image path. Record the volume UUID before each close. Verify the same UUID after reopen.
- Close only the verified case image. Check the initial disk and attachment inventories before removing the private files. Keep the original evidence and the machine lock if ownership is unresolved.

This selection covers the two file cases. The shared Mac policy excludes physical disks and deliberate failure cases.

## V01 file storage pilot

Use `--suite macos-storage` for the Apple encrypted image, the native encrypted APFS volume in an image, and the VeraCrypt files. Use the installed CLI as the login user. Use a separate file for each case.

- For the Apple and native APFS cases, check the layer that holds the encryption. Check the same volume UUID on each open. For Apple exFAT and FAT32, also match the mounted device to the original image attachment and record the native ownership policy.
- For VeraCrypt Btrfs and XFS, verify the original filesystem through the provider file and the native guardian mount. For UFS2, use the native UFS2 driver and check the original superblock.
- For VeraCrypt exFAT and FAT32, verify the native mount source, volume UUID, and mount ownership policy. Check both original VeraCrypt header regions after the final close.
- For ext4, provide `mkfs.ext4`, `fuse-ext2`, and local FUSE-T FSKit. Verify the Apple virtual disk or the private VeraCrypt provider file. Read the ext4 UUID and size from the original provider before each payload phase. Verify the FSKit mount and the original driver process. The VeraCrypt case also uses native macFUSE. Compare both VeraCrypt header regions after the final close.
- For Apple NTFS, provide `mkntfs` and enable the TT NTFS Native FSKit extension. Suite `c9b37ee4` checks the encrypted image, its virtual disk, and the writable native mount. It reads the NTFS boot sector and compares the volume serial, geometry, and UUID on each reopen. It checks access as an unrelated account and compares the disk, mount, and session inventories after close. The installed-package run remains open.
- VeraCrypt NTFS also requires native macFUSE. Suite `b973b9c7` matches the authenticated VeraCrypt session to its decrypted image and virtual disk. It verifies the native FSKit mount, volume serial, geometry, and UUID. It compares both encrypted header regions after the last close. The installed-package run remains open.
- For VeraCrypt APFS, suite `9e12df78` verifies the native APFS store, container, and unencrypted inner volume on the decrypted virtual disk. It checks the volume UUID on each reopen, verifies the held writable mount, and compares both encrypted header regions after the last close. The installed-package run remains open.
- For Apple and VeraCrypt ZFS, provide the native OpenZFS tools and driver. Suite `b1519af1` verifies the pool, dataset, and vdev GUIDs, the authenticated virtual disk, and the original writable mount. It checks that normal close removes the native session and exports the pool. The VeraCrypt case also compares both encrypted header regions. Both installed-package runs remain open.

Open the first time with the explicit backend. Write and sync the four initial files. Run the namespace operations. Close normally, then use Auto to reopen for the append and final verification phases. Check all five final hashes, the login user's ownership, and denial of payload access for an unrelated account. FAT32 requires the native FAT32 label on each open. The test records the observed FAT32 and exFAT modes and checks access with the two accounts. Confirm the original disk inventory after each close. Restore the package state.

Pilot `pilot-20261211T005649Z-78c800e8` used product `ff6bfb9f` and suite `e9a8ca92`. Eight cases passed, including package restore. Both image cases stopped before fixture creation when the suite applied a Linux prerequisite. The host released its lock. Offline replay reproduced all seven report files. Suite `1a3ac6d5` limits that prerequisite to Linux. The corrected V01 cases still need native results.

Pilot `pilot-20261211T013752Z-7356dec2` used the same product and suite `da681b85`. Seven cases passed. The encrypted APFS case attached its private image for read-only inspection. A suite error stopped the locked-volume check. The worker kept that attachment and the host lock. B06 failed its resource check, and 15 cases stayed blocked. The lab matched the original case image and locked APFS volume, detached it normally, verified the initial disk inventory, restored the package, and released the lock. Offline replay reproduced all seven original report files. Suite `5744293c` passes the lock state to the APFS observer. It also includes the VeraCrypt exFAT capacity correction from `8922f284`.

Pilot `pilot-20261211T020356Z-830993fc` used the same product and suite `5744293c`. Nine cases passed, including V01 Apple APFS and VeraCrypt Btrfs. Native encrypted APFS opened, but the login account could not create its payload directory. On both exFAT routes, the unrelated account could open the test page for reading and writing. The suite kept both access failures. On VeraCrypt exFAT, `diskutil` reported an empty partition scheme for the whole-device filesystem. The suite did not read that inventory, so it left the mount open. B06 failed and eleven later cases stayed blocked.

The lab verified the original VeraCrypt session, filesystem UUID, and device. It closed the vault normally, matched the original disk inventory, restored the package, and released the lock. Offline replay reproduced all seven original report files. Suite `dc028475` reads the empty partition scheme for an unpartitioned disk. The parser passed against the original native inventory.

Pilot `pilot-20261211T024149Z-221b6bf9` used the same product and suite `9eb4c4ec`. The unrelated account could open the test page for reading and writing on both Apple and VeraCrypt FAT32. Both exFAT routes repeated the same failure. The suite closed all four volumes and continued through the planned cases. Eleven cases passed and fifteen failed. B06 restored the package and the host released its lock. Offline replay reproduced all seven report files.

Pilot `pilot-20261211T083022Z-656b47b6` used the same product and suite `e90c165c`. The Apple and VeraCrypt ext4 cases created their fixtures. The installed CLI returned exit 1 at the first mount for each case. Both fixtures closed and left the original disk inventory in place. The pilot recorded a separate OpenZFS cleanup failure in V02.

## V01 virtual GPT partitions

The `macos-storage` selection has an encrypted APFS case and a VeraCrypt exFAT case. Each case creates a private 768 MiB disk image. Use the native writable format for a blank image. The case attaches the image without mounting it. It checks the original image, the virtual GPT disk, and the unmounted data partition before it runs the installed CLI. It checks the GPT identity, byte offset, and partition size. The VeraCrypt case requires native macFUSE.

Run the write, append, and verify phases on the same partition. Use the specified backend for the first open and Auto for both reopens. Check the encrypted APFS volume UUID or the authenticated VeraCrypt session and exFAT UUID. If ordinary APFS close detaches the original image, verify the initial disk inventory and the original mount directory. Attach the same image without mounting it. Verify the GPT partition and locked volume again before the next open. Require the same partition UUID and geometry if the disk number changes. Check both VeraCrypt header digests after the final close. Detach the original image only after the native checks confirm closure. Check that the disk inventory returns to its initial state.

Stock pilot `pilot-20261212T001525Z-cf19aaa2` used the saved DMG for product `ff6bfb9f`. Suite `25876c31` created and verified the virtual GPT fixture. The installed APFS CLI mounted the volume. The work account could not create the payload directory on its root-owned mount. Normal close detached the image. The suite expected the image to remain attached, retained the lock, and blocked the VeraCrypt case. The lab verified that the disk inventory matched the baseline, restored the app, and released the lock.

Stock pilot `pilot-20261212T002058Z-6b36c35d` used the same DMG and suite `619c9469`. APFS repeated the write failure and cleaned up. VeraCrypt then admitted its own partition and reached both passphrase prompts. Create exceeded its 90-second deadline. The suite retained the terminal and lock. The lab stopped the verified test processes, detached the owned image normally, restored the app, and released the lock. Both pilots used zero release builds and reproduced all seven report files offline. The native results for a complete read and write lifecycle remain open for both routes. Record the optional physical USB sample separately.

## V02 directory storage pilot

The `--suite macos-storage` selection runs gocryptfs, CryFS, and Cryptomator on APFS, ext4, exFAT, UFS2, NTFS, and ZFS. The suite creates a separate plain backing image for each case. It uses the native APFS tools, macFUSE for ext4, exFAT, and UFS2, TT NTFS FSKit for NTFS, and native OpenZFS for ZFS. Use local FUSE-T FSKit for the plaintext mount.

Run the write, namespace, append, final hash, and access checks in the installed vault. Close the plaintext vault between opens. Keep the plain backing mounted and verify its identity through every open and close. After the final close, detach the backing image or release its driver. Verify the original disk and mount inventories and restore the package state.

Pilot `pilot-20261211T011556Z-0f3ac910` used product `ff6bfb9f` and suite `b3cbf4d8`. All nine V02 cases opened the vault and wrote the initial payload. The table records each first failed check.

| Cases | Observation |
| --- | --- |
| CryFS on all three backings, Cryptomator on APFS, and gocryptfs on APFS | File rename changed the modification time. The file bytes and inode stayed the same. |
| gocryptfs on exFAT | Native removal of the child directory returned `ENOTEMPTY` after the directory listing was empty. |
| Cryptomator on ext4 | All five final hashes matched. The payload directory had mode `0755`. The test requires mode `0700`. |
| Cryptomator on exFAT and gocryptfs on ext4 | All five final hashes matched. The unrelated account could open the test page for reading and writing. |

The older suite also reproduced both V01 prerequisite errors described above. Eight cases passed, including package restore. All nine V02 cases released their storage and the host released its lock. Offline replay reproduced all seven report files.

Standing control `macos-plain-ufs2-control.EXW7KjVT` created a private 64 MiB image with `ufs2tool`. The login wrote a file, closed the mount, and read the original bytes after reopen. The UFS2 filesystem ID stayed the same. The driver exited after each normal close and the host released its lock. The standing pilot below ran all three installed UFS2 backing cases.

Standing control `macos-ntfs-adapter-control.wXpsrd0e` used the NTFS fixture code with a private 64 MiB image. The login wrote, renamed, and read a file. The boot sector serial, FSKit mount ID, and native volume UUID matched before and after the write. The driver's ownership policy reported mode `0755` for the backing data directory. The enclosing case directory was private. The control unmounted and detached the image, restored the disk and mount inventories, and released its lock. The standing pilot below reached the NTFS backing admission check.

For ZFS, supply the [native OpenZFS utilities and driver](../../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md). The suite creates one pool on a private 256 MiB regular file. It checks the pool GUID, dataset GUID, sole backing file, and writable legacy mount. The case uses a caller-owned data directory. After it closes the vault, it unmounts the backing and exports the original pool. The control matched the file, pool GUID, and dataset GUID. Disk Arbitration published a native ZFS dataset device for the mount. The first observer expected the pool name in the mount table and kept the fixture. The lab verified the same dataset, unmounted it through Disk Arbitration, exported its pool, and released the host lock. Suites `1c75485d` and `c395a321` bind the device alias to the pool and use the same native unmount. The three installed ZFS backing cases require native results.

Standing pilot `pilot-20261211T075154Z-832e100b` used product `ff6bfb9f` and suite `b5ec5afe`. Eleven cases passed and twenty-one failed. V01 passed on Apple APFS and VeraCrypt Btrfs and XFS. VeraCrypt UFS2 reached the unrelated-account access check and failed it. All three V02 UFS2 backings mounted and reached the namespace workload. CryFS and Cryptomator failed at file rename. gocryptfs failed at removal of the child directory.

All three NTFS backing cases stopped when `hdiutil` added a deprecation warning after its property list. Suite `9d65b483` reads the original property list with that trailing warning. It recovered the expected raw disk identity from each of the three saved output files. The pilot closed its fixtures, B06 restored the package, the host released the lock, and offline replay reproduced the report files.

In pilot `pilot-20261211T083022Z-656b47b6`, the CryFS case on NTFS admitted its original backing and stopped when the installed CLI returned a create error. The case released its NTFS disk. On ZFS, `zpool status` shortened the backing file path before the suite could verify it. The suite kept the pool and the host lock. The pilot recorded 10 passes, 15 failures, and 12 blocked cases.

Suite `5d4a0e54` reads the full path and vdev GUID from the original file label. It matches that GUID to the single live device in the pool. The lab verified the original unmounted dataset and virtual disk, exported the pool, matched the original disk and image inventories, restored the package, and released the lock. Offline replay reproduced all 14 original round and host report files.

Repeat `pilot-20261211T090739Z-32510feb` used suite `5d4a0e54` and the same product. It recorded 10 passes, 12 failures, and 15 blocked cases. CryFS on ext4 failed the file rename check. During cleanup, the CLI's native `umount` stayed active after the command deadline. The suite retained the process and host lock. All three ZFS backing cases stayed blocked. Offline replay reproduced all 14 original report files.

## M05 console pilot

Use `--suite macos-reopen` to run the six M05 cases. Run M01 for Apple and APFS, M03 for gocryptfs and CryFS, and the positive M04 case for VeraCrypt UFS2 first. After package installation, use a separate exFAT backing file for Cryptomator.
Use a new fixture for M05. Write and sync the first four files. Close and reopen the vault. Append to the page and add the fifth file.
Close and reopen the vault to verify all five files. Close it and reopen it again for the M05 check.
Compare the five hashes during the last open. For Apple and APFS, compare the volume UUID. For VeraCrypt UFS2 and the directory engines, verify the native mount identity during each open. Close the plaintext mount before you close a directory backing mount.
Check the kernel boot session UUID before the first open and after the final close. Compare it with the UUID recorded at host admission. Record the last reopen separately for each backend.

Stock pilot `pilot-20261212T000604Z-860692bb` used product `ff6bfb9f`, suite `03a2618a` and the saved DMG. Both M01 cases passed. Apple-image M05 preserved all five file hashes and the boot session UUID. Native encrypted APFS M05 failed the first write. Its writable mount had a root-owned directory with mode `0755`. The login user could read it and could not create the payload directory. Both fixtures closed and the worker restored the original installation. The pilot used zero release builds and reproduced all seven report files offline.

## Native platform console pilot

Use `--suite macos-platform` for M02 through M04 and the M06 policy record.
Use `--suite macos-directory` to run M03 with the usual build and package checks.
Use one private regular file for each backing. Verify the native Mac filesystem drivers during preflight. [Native macOS prerequisites](../../ENVIRONMENT_SETUP/README.md)

- M02 creates separate VeraCrypt files for Btrfs and XFS. It verifies the installed guard driver's protocol, the decrypted provider, and the native macFUSE mount. It checks that normal close releases the provider and process.
- M03 uses a plain macFUSE ext4 backing for gocryptfs and a plain macFUSE exFAT backing for CryFS. It verifies the local FSKit plaintext mounts. It checks the fixed namespace and AppleDouble files or the directory mode, then verifies the data after reopen. Close the plaintext mount before closing the backing mount.
- M04 uses a VeraCrypt file with UFS2. It verifies the native macFUSE driver and UFS2 signature. It renames a directory in the same parent and checks the names, inode, and bytes after reopen.
- The plan records the M02 Apple-image refusals, M04 cross-parent refusal, and M06 device refusals as blocked by the shared Mac policy. The optional USB check needs a separate hardware assignment.
