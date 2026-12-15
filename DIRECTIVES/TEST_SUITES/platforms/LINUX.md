# Linux cases

Apply this profile independently to Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap and Gentoo.
Use the installed distribution package. Use the actual login UID for payload I/O.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | Privileged LUKS2 (`luks`), LUKS1 and VeraCrypt. Test each file and each assigned device. | ext4, btrfs, xfs, apfs, ufs1, ufs2, hammer2, ntfs, exfat, zfs |
| V01 | Login-user VeraCrypt. Test regular files. | btrfs, ext4, xfs, ntfs, exfat, fat32 |
| V02 | gocryptfs, CryFS and Cryptomator on plain scratch filesystems. | The ten privileged filesystems above |

Use Btrfs for the default fixtures. Test each LUKS and VeraCrypt cipher with a password and a binary keyfile.
Use a password and the fixed profile for each directory engine.
Schedule different configured kernels as separate boot cohorts. Verify the running kernel and each module.
Use UFS1 with write support and 512-byte device geometry. Use the corrected userspace driver for UFS2.
Record HAMMER2 and OpenZFS module compatibility separately. A missing cohort blocks its rows.

## Linux regressions

| ID | Procedure | Required result |
| --- | --- | --- |
| L01 | List, add and remove credentials on LUKS1 and LUKS2. Try an occupied slot, wrong survivor credential and last usable slot. | Only authorized changes occur. Each surviving slot opens the same data. A removed credential fails. Preserve the cipher and KDF profile. |
| L02 | Open one VeraCrypt file across privileged and login-user modes. Run the simultaneous-open control. | Only one owner obtains the source. Both modes reopen it sequentially. Verify bytes and the loop backing device/inode before release. |
| L03 | Exercise `--force` on a closed test file and on an attached file. Test password and binary keyfile routes. | Replacement publishes only after successful creation. Refusal preserves the attached source and mount. |
| L04 | Create a fresh NTFS root through LUKS2. Test owner and unrelated-user access through both opens. | Owner access succeeds. Unrelated access fails at the mounted root. Existing metadata survives reopen. |
| L05 | Run the namespace sequence on UFS2 separately through LUKS2 and each directory engine on plain UFS2. | Each unlink, rename, directory listing and normal close succeeds. The driver exits normally. All five reopened hashes match. |
| L06 | Open a tagged LUKS mapping. Inspect its native identity. Close it by its supported identifier. | The tag selects only the test mapping. A separate control mapping remains available. |
| L07 | Run the installed desktop on a private Wayland display. | The expected login-user process maps a software-rendered window. Native input and normal window close succeed. |
| L08 | Request login-user VeraCrypt creation on APFS, UFS2, HAMMER2 and ZFS. Request login-user device creation. | Each request fails without a new session or a write to the device. |

Use `tools/lurker-lab/scripts/checks/test-linux-cross-mode.py`, `tools/lurker-lab/scripts/checks/test-linux-loop-lease.py`, `tools/lurker-lab/scripts/checks/test-credentials.py` and `tools/lurker-lab/scripts/checks/test-linux-force-package.py` for controls.
Use [the create policy contract](../LINUX_CREATE_POLICY.md) for the four L08 file variants and the owned-loop device refusal.
Verify unchanged device bytes and write counters independently from file refusals. Keep physical-device qualification separate.
The open path in `lurker/crates/lurker-core/src/userspace.rs` has no UFS1 signature decoder.
A privileged UFS1 pass gives no login-user UFS1 credit.

## Distribution checks

| ID | Target | Action and acceptance |
| --- | --- | --- |
| D01 | archlinux | Inspect the pacman package files. Verify installed hashes. Run the writable UFS1 payload on the matching configured kernel. |
| D02 | debian | Verify the installed DEB payload. Use the installed CLI and `makefs-freebsd` to create a LUKS2 vault with UFS2. Use the installed helper to open and close the vault. Verify the corrected UFS2 driver and the caller's file operations after each reopen. |
| D03 | ubuntu | Verify the installed DEB payload and booted UFS write module. Verify a LUKS2 UFS1 root after normal close and reopen. |
| D04 | fedora | Verify the installed RPM. Rename, list and unlink a file on corrected UFS2. Check the worker exit and preserved siblings. |
| D05 | opensuse | Verify the Leap RPM and UFS module selection. Check owner and unrelated UID/GID access on UFS2 after the vault reopens. |
| D06 | gentoo | Install the Portage artifact from its verified distfile. Record USE flags and kernel configuration. Run the UFS1 device payload. |

Record package identity, boot identity, driver digest, receipt and cleanup for each distribution.
