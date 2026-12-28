# macOS cases

Limit [experimental ext4 and UFS2 writes](../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths)
to disposable images, including directory backings.

Use the installed arm64 CLI from the published DMG.
Use [macFUSE for VeraCrypt and local FUSE-T FSKit for directory engines](../../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes).
Record the backing driver and the plaintext mount driver independently.

For V01 VeraCrypt Btrfs and XFS and both M02 variants, preflight checks the
[installed macFUSE 3 signature](../../ENVIRONMENT_SETUP/native/macos/lkl-macfuse.md#check-the-installed-library).
If verification fails, only those cases block on `macos.macfuse3-runtime`
before starting the guardian or requesting credentials.

Apply the [physical Mac safeguards](../SCOPE.md#protect-the-physical-mac) to all cases.
Include refusal, missing-dependency and worker recovery tests. Verify each expected
refusal and the preserved data.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | Apple Encryption on a vault file | apfs, exfat, ext4, ntfs, zfs, fat32 |
| V01 | VeraCrypt file | apfs, exfat, ext4, ntfs, ufs2, zfs, btrfs, xfs, fat32 |
| V02 | gocryptfs, CryFS and Cryptomator on file-backed native mounts | apfs, exfat, ext4, ntfs, ufs2, zfs |

Use APFS backing for the default directory cases. Apple Encryption accepts passwords only.
For VeraCrypt, test AES, Serpent and Twofish with password and binary keyfile.
UFS1 and HAMMER2 have no qualified product route.

| ID | Procedure | Required result |
| --- | --- | --- |
| M01 | Create, close and reopen an encrypted Apple disk image. | Check image authentication, the volume UUID and the payload digest. |
| M02 | Create VeraCrypt Btrfs and XFS regular files with the native guardian. Try an ineligible Apple image on each route. | Require native mount identity and normal guardian completion. Reject the Apple route. No VM or network mount supplies the result. |
| M03 | Run the gocryptfs ext4 namespace and AppleDouble checks. Run CryFS mkdir and chmod on exFAT. | Verify actual file names, bytes and reopen. Use native macFUSE for these ciphertext backings and local FSKit for plaintext. |
| M04 | Try a cross-parent directory move on UFS2. Perform a same-parent rename on a fresh fixture. | The first operation refuses the move and preserves contents. The second succeeds. Close and verify both fixtures. |
| M05 | Repeat the final normal close and reopen for each admitted backend. | Verify all five hashes and the same boot identity. Record the extra reopen as its own case. |

For M02, allocate at least 2049 MiB for Btrfs and 513 MiB for XFS.
Use `tools/lurker-build/src/standalone/test-macos-gocryptfs-fuse-t.py` and the native guardian controls in `tools/lurker-build/src/standalone/macos-guardian-controls.py`.

## M01 console pilot

Use the assigned physical Mac. Check the current tools, drivers, permissions and product revision before this pilot.
Use the QA checkout and the site's macOS SSH configuration.

```sh
./tools/lurker-test-suites/lurker_test.py pilot --build BUILD_ID --host macos --suite macos-images --case M01
```

The pilot uses the supplied DMG, verifies the installed app, runs two M01 cases, and restores the initial package state.
M01 uses a new 256 MiB image file in its private work directory.
Use the installed CLI as the login user.
Send the test passphrase through the private console channel.

- For the Apple route, verify that `hdiutil` reports an encrypted image. Verify that the inner APFS volume has no separate encryption. Write the small fixture and verify its digest after reopen.
- Identify the APFS store and volume from the case's image path. Record the volume UUID before each close. Verify the same UUID after reopen.
- Close only the verified case image. Check the initial disk and attachment inventories before removing the private files. Keep the original evidence and the machine lock if ownership is unresolved.

This selection covers the two file cases. Use private images only.

## V01 file storage pilot

Use `--suite macos-storage` for the Apple encrypted image and the VeraCrypt files. Use the installed CLI as the login user. Use a separate file for each case.

- For Apple images, check the layer that holds the encryption. Check the same volume UUID on each open. For Apple exFAT and FAT32, also match the mounted device to the original image attachment and record the native ownership policy.
- For VeraCrypt Btrfs and XFS, verify the original filesystem through the provider file and the native guardian mount. For UFS2, use the native UFS2 driver and check the original superblock.
- For VeraCrypt exFAT and FAT32, verify the native mount source, volume UUID, and mount ownership policy. Check both original VeraCrypt header regions after the final close.
- For ext4, provide `mkfs.ext4`, `fuse-ext2`, and local FUSE-T FSKit. Verify the Apple virtual disk or the private VeraCrypt provider file. Read the ext4 UUID and size from the original provider before each payload phase. Verify the FSKit mount and the original driver process. The VeraCrypt case also uses native macFUSE. Compare both VeraCrypt header regions after the final close.
- For Apple NTFS, provide `mkntfs` and enable the TT NTFS Native FSKit extension. The suite checks the encrypted image, its virtual disk, and the writable native mount. It reads the NTFS boot sector and compares the volume serial, geometry, and UUID on each reopen. It compares the disk, mount, and session inventories after close.
- VeraCrypt NTFS also requires native macFUSE. The suite matches the authenticated VeraCrypt session to its decrypted image and virtual disk. It verifies the native FSKit mount, volume serial, geometry, and UUID. It compares both encrypted header regions after the last close.
- For VeraCrypt APFS, the suite verifies the native APFS store, container, and unencrypted inner volume on the decrypted virtual disk. It checks the volume UUID on each reopen, verifies the held writable mount, and compares both encrypted header regions after the last close.
- For Apple and VeraCrypt ZFS, provide the [native OpenZFS tools, driver and signed creator](../../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md#creating-openzfs-pools). The suite checks the creator receipt, binary digest, Mach-O dependencies, signature and driver match before creation. The suite verifies the pool, dataset, and vdev GUIDs, the authenticated virtual disk, and the original writable mount. It checks that normal close removes the native session and exports the pool. The VeraCrypt case also compares both encrypted header regions.

Open the first time with the explicit backend. Write and sync the four initial files. Run the namespace operations. Close normally, then use Auto to reopen for the append and final verification phases. Check all five final hashes and the login user's ownership. FAT32 requires the native FAT32 label on each open. Record the observed FAT32 and exFAT modes. Confirm the original disk inventory after each close. Restore the package state.

## V02 directory storage pilot

The `--suite macos-storage` selection runs gocryptfs, CryFS, and Cryptomator on APFS, ext4, exFAT, UFS2, NTFS, and ZFS. The suite creates a separate plain backing image for each case. It uses the native APFS tools, macFUSE for ext4, exFAT, and UFS2, TT NTFS FSKit for NTFS, and native OpenZFS for ZFS. Use local FUSE-T FSKit for the plaintext mount.

Run the write, namespace, append, final hash, and owner checks in the mounted vault. Close the plaintext vault between opens. Keep the plain backing mounted and verify its identity through every open and close. After the final close, detach the backing image or release its driver. Verify the original disk and mount inventories and restore the package state.

For ZFS, supply the [native OpenZFS utilities, driver and signed creator](../../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md#creating-openzfs-pools). The suite uses the verified creator to make one pool on a private 256 MiB regular file. It queries, mounts and exports with the original host tools. It checks the pool GUID, dataset GUID, sole backing file, and writable legacy mount. The case uses a caller-owned data directory. After it closes the vault, it unmounts the backing and exports the original pool. The control matched the file, pool GUID, and dataset GUID. Disk Arbitration published a native ZFS dataset device for the mount. The first observer expected the pool name in the mount table and kept the fixture. The lab verified the same dataset, unmounted it through Disk Arbitration, exported its pool, and released the host lock. Suites `1c75485d` and `c395a321` bind the device alias to the pool and use the same native unmount. The three installed ZFS backing cases require native results.

## M05 console pilot

The active M05 cases use Apple Encryption on APFS and CryFS and Cryptomator on exFAT. Each case requires only the installed package. M01, M03 and M04 do not supply any resources to M05. The ext4 and UFS2 cases stay disabled.
Use a new fixture for M05. Write and sync the first four files. Close and reopen the vault. Append to the page and add the fifth file.
Close and reopen the vault to verify all five files. Close it and reopen it again for the M05 check.
Compare the five hashes during the last open. For Apple Encryption, compare the volume UUID. For VeraCrypt UFS2 and the directory engines, verify the native mount identity during each open. Close the plaintext mount before you close a directory backing mount.
Check the kernel boot session UUID before the first open and after the final close. Compare it with the UUID recorded at host admission. Record the last reopen separately for each backend.

## Native platform console pilot

Use `--suite macos-platform` for M02 through M04.
Use `--suite macos-directory` to run M03 with the supplied package.
Use one private regular file for each backing. Verify the native Mac filesystem drivers during preflight. [Native macOS prerequisites](../../ENVIRONMENT_SETUP/README.md)

- M02 creates separate VeraCrypt files for Btrfs and XFS. It verifies the installed guard driver's protocol, the decrypted provider, and the native macFUSE mount. It checks that normal close releases the provider and process.
- M03 uses a plain macFUSE ext4 backing for gocryptfs and a plain macFUSE exFAT backing for CryFS. It verifies the local FSKit plaintext mounts. It checks the fixed namespace and AppleDouble files or the directory mode, then verifies the data after reopen. Close the plaintext mount before closing the backing mount.
- M04 uses a VeraCrypt file with UFS2. It verifies the native macFUSE driver and UFS2 signature. It renames a directory in the same parent and checks the names, inode, and bytes after reopen.
- Verify the M02 Apple image refusals and the M04 cross-parent refusal.
