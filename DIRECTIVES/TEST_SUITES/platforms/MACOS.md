# macOS cases

Limit experimental ext4 and UFS2 writes to disposable images, including
directory backings. Preserve the physical Mac safeguards.
Apply the [installation and test requirements](../FILESYSTEMS.md) and
[operation limits](../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths).

Use the installed arm64 app, CLI and helper from the same DMG.
Use macFUSE for VeraCrypt and local FUSE-T FSKit for directory engines. Verify the [gocryptfs helper version](../../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes) selected for this release.
Record the backing driver and the plaintext mount driver independently.

Apply the [physical Mac safeguards](../SCOPE.md#protect-the-physical-mac) to all cases.
Include refusal, missing-dependency and worker recovery tests. Verify each expected
refusal and the preserved data.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | Apple encrypted image file | apfs, exfat, ext4, ntfs, zfs, fat32 |
| V01 | APFS encrypted data volume in an image or on an identified data partition | apfs |
| V01 | VeraCrypt file | apfs, exfat, ext4, ntfs, ufs2, zfs, btrfs, xfs, fat32 |
| V01 | VeraCrypt data partition | exfat |
| V02 | gocryptfs, CryFS and Cryptomator on file-backed native mounts | apfs, exfat, ext4, ntfs, ufs2, zfs |

Use APFS backing for the default directory cases. Apple images and APFS encryption use passwords only.
For VeraCrypt, test AES, Serpent and Twofish with password and binary keyfile.
Use a virtual partition in a private disk image. Keep physical USB tests deferred.
The separate USB sample covers APFS encryption on a data partition and VeraCrypt on an exFAT partition.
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
Use `tools/qa/cases/test-macos-package.py`, `tools/build/checks/test-macos-gocryptfs-fuse-t.py` and the native guardian controls in `tools/build/checks/macos-guardian-controls.py`.
Keep app launch, helper/callback coverage and actual UI storage interaction distinct.
Exclude OS reboot and cross-host Linux/macOS interchange from this profile.

## Desktop lifecycle and CLI handoff

Use the installed DMG on an active native arm64 graphical login.
Run the [read-only Mac session check](../DESKTOP_WINDOW.md#macos-window-lifecycle) in the worker launch context.
S05 requires Accessibility. S06, S07 and R06 also require posted input, Input Monitoring and native helper observation.
The input driver uses only the focused installed window. Keep test values in memory.

Use a [saved candidate](../ROUND.md#test-an-existing-candidate) with `--host macos --suite frontend`.
Select S06 for desktop create, open, use, close and reopen with the private Apple image.
Select S07 for [unequal confirmation](../DESKTOP_CREATE_MISMATCH.md#macos-create-refusal).
Use `--host macos --suite regression --case R06` for CLI create, desktop open and append, and CLI readback.
Verify the payloads, helper executions, mounts, normal close and cleanup in the native round.

## M01 console pilot

Use the assigned physical Mac. Check the current tools, drivers, permissions and product revision before this pilot.
Use the installed suite and the site's macOS SSH configuration.

```sh
lurker-test pilot --build BUILD_ID --host macos --suite macos-images --case M01
```

The pilot uses the supplied DMG, verifies the installed app, runs two M01 cases, and restores the initial package state.
Each M01 case uses a new 256 MiB image file in its private work directory.
Use the installed CLI as the login user.
Send the test passphrase through the private console channel.

- For the Apple route, verify that `hdiutil` reports an encrypted image. Verify that the inner APFS volume has no separate encryption. Write the small fixture and verify its digest after reopen.
- For the APFS route, verify that `hdiutil` reports a plain image. Attach it read-only without mounting the volume. Verify the locked volume with `diskutil` before the first open and after the first close. Record the mounted root permissions before close and after reopen. M05 checks the login user's write access.
- For both routes, identify the APFS store and volume from the case's image path. Record the volume UUID before each close. Verify the same UUID after reopen.
- Close only the verified case image. Check the initial disk and attachment inventories before removing the private files. Keep the original evidence and the machine lock if ownership is unresolved.

This selection covers the two file cases. Use private images only.

## V01 file storage pilot

Use `--suite macos-storage` for the Apple encrypted image, the native encrypted APFS volume in an image, and the VeraCrypt files. Use the installed CLI as the login user. Use a separate file for each case.

- For the Apple and native APFS cases, check the layer that holds the encryption. Check the same volume UUID on each open. For Apple exFAT and FAT32, also match the mounted device to the original image attachment and record the native ownership policy.
- For VeraCrypt Btrfs and XFS, verify the original filesystem through the provider file and the native guardian mount. For UFS2, use the native UFS2 driver and check the original superblock.
- For VeraCrypt exFAT and FAT32, verify the native mount source, volume UUID, and mount ownership policy. Check both original VeraCrypt header regions after the final close.
- For ext4, provide `mkfs.ext4`, `fuse-ext2`, and local FUSE-T FSKit. Verify the Apple virtual disk or the private VeraCrypt provider file. Read the ext4 UUID and size from the original provider before each payload phase. Verify the FSKit mount and the original driver process. The VeraCrypt case also uses native macFUSE. Compare both VeraCrypt header regions after the final close.
- For Apple NTFS, provide `mkntfs` and enable the TT NTFS Native FSKit extension. The suite checks the encrypted image, its virtual disk, and the writable native mount. It reads the NTFS boot sector and compares the volume serial, geometry, and UUID on each reopen. It checks access as an unrelated account and compares the disk, mount, and session inventories after close.
- VeraCrypt NTFS also requires native macFUSE. The suite matches the authenticated VeraCrypt session to its decrypted image and virtual disk. It verifies the native FSKit mount, volume serial, geometry, and UUID. It compares both encrypted header regions after the last close.
- For VeraCrypt APFS, the suite verifies the native APFS store, container, and unencrypted inner volume on the decrypted virtual disk. It checks the volume UUID on each reopen, verifies the held writable mount, and compares both encrypted header regions after the last close.
- For Apple and VeraCrypt ZFS, provide the native OpenZFS tools and driver. The suite verifies the pool, dataset, and vdev GUIDs, the authenticated virtual disk, and the original writable mount. It checks that normal close removes the native session and exports the pool. The VeraCrypt case also compares both encrypted header regions.

Open the first time with the explicit backend. Write and sync the four initial files. Run the namespace operations. Close normally, then use Auto to reopen for the append and final verification phases. Check all five final hashes, the login user's ownership, and denial of payload access for an unrelated account. FAT32 requires the native FAT32 label on each open. The test records the observed FAT32 and exFAT modes and checks access with the two accounts. Confirm the original disk inventory after each close. Restore the package state.

## V01 virtual GPT partitions

The `macos-storage` selection has an encrypted APFS case and a VeraCrypt exFAT case. Require the matching file case to pass before its partition case. Each case creates a private 768 MiB disk image. Use the native writable format for a blank image. The case attaches the image without mounting it. It checks the original image, the virtual GPT disk, and the unmounted data partition before it runs the installed CLI. It checks the GPT identity, byte offset, and partition size. The VeraCrypt case requires native macFUSE.

Run the write, append, and verify phases on the same partition. Use the specified backend for the first open and Auto for both reopens. Check the encrypted APFS volume UUID or the authenticated VeraCrypt session and exFAT UUID. If ordinary APFS close detaches the original image, verify the initial disk inventory and the original mount directory. Attach the same image without mounting it. Verify the GPT partition and locked volume again before the next open. Require the same partition UUID and geometry if the disk number changes. Check both VeraCrypt header digests after the final close. Detach the original image only after the native checks confirm closure. Check that the disk inventory returns to its initial state.

## V02 directory storage pilot

The `--suite macos-storage` selection runs gocryptfs, CryFS, and Cryptomator on APFS, ext4, exFAT, UFS2, NTFS, and ZFS. The suite creates a separate plain backing image for each case. It uses the native APFS tools, macFUSE for ext4, exFAT, and UFS2, TT NTFS FSKit for NTFS, and native OpenZFS for ZFS. Use local FUSE-T FSKit for the plaintext mount.

Run the write, namespace, append, final hash, and access checks in the installed vault. Close the plaintext vault between opens. Keep the plain backing mounted and verify its identity through every open and close. After the final close, detach the backing image or release its driver. Verify the original disk and mount inventories and restore the package state.

For ZFS, supply the [native OpenZFS utilities and driver](../../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md). The suite creates one pool on a private 256 MiB regular file. It checks the pool GUID, dataset GUID, sole backing file, and writable legacy mount. The case uses a caller-owned data directory. After it closes the vault, it unmounts the backing and exports the original pool. The control matched the file, pool GUID, and dataset GUID. Disk Arbitration published a native ZFS dataset device for the mount. The first observer expected the pool name in the mount table and kept the fixture. The lab verified the same dataset, unmounted it through Disk Arbitration, exported its pool, and released the host lock. Suites `1c75485d` and `c395a321` bind the device alias to the pool and use the same native unmount. The three installed ZFS backing cases require native results.

## M05 console pilot

Use `--suite macos-reopen` to run the six M05 cases. Run M01 for Apple and APFS, M03 for gocryptfs and CryFS, and the positive M04 case for VeraCrypt UFS2 first. After package installation, use a separate exFAT backing file for Cryptomator.
Use a new fixture for M05. Write and sync the first four files. Close and reopen the vault. Append to the page and add the fifth file.
Close and reopen the vault to verify all five files. Close it and reopen it again for the M05 check.
Compare the five hashes during the last open. For Apple and APFS, compare the volume UUID. For VeraCrypt UFS2 and the directory engines, verify the native mount identity during each open. Close the plaintext mount before you close a directory backing mount.
Check the kernel boot session UUID before the first open and after the final close. Compare it with the UUID recorded at host admission. Record the last reopen separately for each backend.

## Native platform console pilot

Use `--suite macos-platform` for M02 through M04 and M06.
Use `--suite macos-directory` to run M03 with the supplied package.
Use one private regular file for each backing. Verify the native Mac filesystem drivers during preflight. [Native macOS prerequisites](../../ENVIRONMENT_SETUP/README.md)

- M02 creates separate VeraCrypt files for Btrfs and XFS. It verifies the installed guard driver's protocol, the decrypted provider, and the native macFUSE mount. It checks that normal close releases the provider and process.
- M03 uses a plain macFUSE ext4 backing for gocryptfs and a plain macFUSE exFAT backing for CryFS. It verifies the local FSKit plaintext mounts. It checks the fixed namespace and AppleDouble files or the directory mode, then verifies the data after reopen. Close the plaintext mount before closing the backing mount.
- M04 uses a VeraCrypt file with UFS2. It verifies the native macFUSE driver and UFS2 signature. It renames a directory in the same parent and checks the names, inode, and bytes after reopen.
- Verify the M02 Apple image refusals and the M04 cross-parent refusal. For M06, prove that the whole disk and partition belong to the case image before each request. Verify that the partition table and test data remain intact.
