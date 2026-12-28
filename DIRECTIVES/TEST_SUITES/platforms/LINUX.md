# Linux cases

Apply this profile independently to Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap and Gentoo.
Use the installed distribution package. Use the actual login UID for payload I/O.

If FUSE permits mount points in the login home and rejects the output
root, set `test_in_home = true` in the host table. The Ubuntu example
uses this setting. The executor grants a private mount parent under
`~/.lurker-test/` only for login FUSE cases. It records the parent identity
for recovery. It removes only empty mount directories after release.
Keep jobs and backing files in `workspace/test/` and host evidence in
`workspace/results/`. Keep host policy and Lurker runtime paths unchanged.

Use the [stable distribution kernel](../../ENVIRONMENT_SETUP/LINUX.md#kernel-and-filesystem-preparation)
and stock drivers. Include ZFS where OpenZFS is available.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | Privileged LUKS2 (`luks`) and VeraCrypt on files | btrfs, ext4, xfs, ntfs, exfat, fat32, zfs |
| V01 | Login-user LUKS2 and VeraCrypt on regular files | btrfs, ext4, xfs, ntfs, exfat, fat32 |
| V02 | gocryptfs, CryFS and Cryptomator on plain scratch filesystems | ext4, btrfs, xfs, ntfs, exfat, zfs |

For privileged V01 files and plain V02 backings, select `ntfs3` first.
Use `ntfs` only if the module description confirms write support.
If neither kernel writer is available, use the distribution's NTFS-3G.
Record the driver and mount type. Accept `fuseblk` only for NTFS-3G.
Check the NTFS boot sector and the exact mapper or loop device.
For V01, check owner access and unrelated-user denial on each open.
Require mode 0700 for the root and payload directory. Require mode 0600
for the test page. NTFS-3G can also report mode 0700 for that file.

For V02 on NTFS-3G, wait up to two seconds after ordinary unmount for
the original autoclearing loop to release the image. Match the backing
device, inode and full loop identity on each poll. Never force a detach.
Check all loop and process references, then recheck the loop, machine
lock, image identity and original empty, unmounted directory before
removal. Retain the fixture on timeout, reuse or any uncertain result.
Resume retirement only when the saved ready observation matches the
protected mount record and the mount is absent. Recovery never unmounts
a replacement. A repeated request verifies the existing retirement receipt.

For [experimental writes](../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths),
use disposable file images. Apply V01 with the kernel
backends and V02 on plain backing only where the release enables UFS1,
UFS2 or HAMMER2. Keep APFS writes disabled.

Use Btrfs for the default fixtures. Test each LUKS2 and VeraCrypt cipher with a password and a binary keyfile.
Use a password and the fixed profile for each directory engine.

## Linux regressions

| ID | Procedure | Required result |
| --- | --- | --- |
| L01 | Run `metadataDump --json`, `addKey` and `removeKey` on LUKS2. Try an occupied slot, wrong survivor credential and last usable slot. | Only authorized changes occur. Each surviving slot opens the same data. A removed credential fails. Preserve the cipher and KDF profile. |
| L02 | Open one VeraCrypt file across privileged and login-user modes. Use `open --no-mount` as the login user. Check the raw mount and the absence of a filesystem mount. Close by source. Run the simultaneous-open control. Require exit 1 and a source conflict for the rejected open. Hide the kernel backing path in a root-only directory and try its hard link and an independent login-owned file on a filesystem with leases. | Only one owner obtains the source, including through the hard link. The independent file creates and mounts. Both modes reopen the original sequentially. Verify bytes and the loop backing device/inode before release. |
| L03 | Exercise `--force` on a closed test file and on an attached file. Test password and binary keyfile routes. | Replacement publishes only after successful creation. Refusal preserves the attached source and mount. |
| L05 | For experimental UFS2, run the namespace sequence separately through LUKS2 and each directory engine on plain UFS2. | Each unlink, rename, directory listing and normal close succeeds. The driver exits normally. All five reopened hashes match. |
| L06 | Open a tagged LUKS mapping. Inspect its native identity. Close it by its supported identifier. | The tag selects only the test mapping. A separate control mapping remains available. |
| L08 | Request VeraCrypt creation on each disabled filesystem. | The CLI refuses the request and leaves the file path empty. |

See the [file creation rules](../LINUX_CREATE_POLICY.md) for L08.
Check privileged and login-user support separately.

## Distribution checks

Always check the package. Run the experimental UFS workload only with
an eligible writer and formatter on the stable kernel.

| ID | Target | Package check | Experimental workload |
| --- | --- | --- | --- |
| D01 | Arch Linux | Verify the pacman package contents and installed hashes. | Write and reopen UFS1. |
| D03 | Ubuntu | Verify the installed DEB. | Check the booted UFS module and LUKS2/UFS1 root after close and reopen. |
| D04 | Fedora | Verify the installed RPM. | Rename, list and unlink on UFS2. Check sibling files and worker exit. |
| D05 | openSUSE | Verify the Leap RPM. | Check owner and unrelated UID/GID access after UFS2 reopen. |

Record package and boot identity, driver digest where used, receipt and cleanup.
