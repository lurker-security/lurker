# Mounted payload implementation contract

Use this contract with FIXTURES.md and STORAGE.md for S03, S04, V01, and V02.
Keep the payload, native mount, and product lifecycle observations separate.
An input check or a mount observation does not complete a storage case.

## Fixed inputs

Use `payload_spec.py` for the four input identities and five final identities.
Generate `page.txt` from the fixed UTF-8 block and six repetitions in FIXTURES.md.
Require its fixed length and digest before use. Use the fixed append bytes and `second.txt` bytes.
Do not derive an expected digest from a download or a mounted output.

Use `qualification_fixtures()` before dispatch to obtain the three PDFs independently.
Accept a verified offline cache entry with the same pinned digest.
A changed or unavailable PDF keeps its original expectation and the `pinned-input-unavailable` state.
Do not block unrelated cases or replace the pin with the bytes received.
The generated page is always required. A generator mismatch invalidates the fixture preparation.

Use a schema-1 qualification fixture lock with exactly these four input records.
Use the existing `url` field for the fixed HTTPS origins.
For the generated page only, use `builtin:storage-page-v1` as that field's generation identifier.
This identifier does not authorize a network request. Do not accept it for a pilot or another file.
Store available bytes at `fixtures/SHA256`. Reject missing, additional, or changed fixture metadata and archive entries.
Verify the complete input set again before a mounted write.

## Held mount identity

Open each absolute path component with a directory descriptor and no link following.
Require the exact mounted root. Reject an ordinary directory and the OS root as payload targets.
Run payload actions as the assigned login UID. Never run the payload code or its compiled observer as root.
Keep the root descriptor open for the phase. Freeze the expected record before an action.
Check it before and after each action. A changed source, filesystem, mount ID, descriptor, namespace, or root metadata must stop I/O.
Require write access for write and append. Permit a read-only identity only for verification.

On Linux, match the exact mountinfo row to the held descriptor's `mnt_id` and device.
Require the descriptor's `ino` field to match the held inode.
For Btrfs, preserve both devices: stat reports the subvolume device and mountinfo reports the superblock device.
Use the exact kernel descriptor mount ID to bind these observations. Keep device equality required for other filesystems.
Record the mount namespace. Decode each native path escape once.
Require an unambiguous access flag in both the mount options and superblock options.
Either read-only flag prevents a write. Do not infer access from the mountpoint mode.

On BSD and macOS, compile the fixed `mount-probe.c` against that host's native headers as the login user.
Use its read-only `fstatfs` or NetBSD `fstatvfs` observation and cached native mount table.
Keep the build directory private. Verify the library digest, owner, inode, mode, and source identity.
Recheck the library before use. Do not load a caller-supplied library as administrator.
Require a positive FSID from the held descriptor and matching cached table.
For DragonFly's hidden held FSID, require the positive cached FSID and the native device-number match.
Do not convert a hidden or zero FSID into an invented mount ID.

OpenBSD hides both login-user FSIDs. Obtain the positive FSID through the fixed read-only administrator program.
Use protected OS Python with `-I -S -B` and the original machine lock.
The program uses the already loaded OS libc and the supported 64-bit native statfs prefix.
It accepts only an observation path and lock. It has no mount, unmount, library path, or executable option.
Require its mount names, access, and root inode metadata to match the unprivileged held descriptor.
Refuse a foreign owner, unknown ABI, nonexact mount, or changed path.

## Controls and remaining integration

Run `test_payload_spec.py`, `test_storage_fixtures.py`, and the existing fixture controls.
Run `test_mount_paths.py`, `test_mount_probe.py`, and `test_mounted_identity.py` for path and identity refusals.
Run `test_mount_probe_native.py` only on an assigned BSD VM with its setup identity in `LURKER_LAB_ISOLATION_HOST`.
It compiles the native observer, reads an existing root mount, and refuses an ordinary directory.
It does not write to that root or supply storage qualification evidence.
Run `test_openbsd_mount_native.py` on the assigned OpenBSD VM for positive FSID and original-owner controls.
Keep native command journals. Retain the original process and lock if a query times out.

The fixed storage inputs, lock, read-only native probes, and mount guard are implemented.
Mounted file I/O, namespace operations, owned fixture creation, product container commands, and S03/S04 worker integration remain required.
Native Mac probe execution remains unverified. Keep the physical Mac on happy cases only.
Do not register a complete storage operation or dispatch full qualification until its required case recipe and adapter exist.

Native interface references:

- https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html
- https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html
- https://raw.githubusercontent.com/torvalds/linux/master/fs/btrfs/inode.c
- https://man.freebsd.org/cgi/man.cgi?query=statfs&sektion=2
- https://man.netbsd.org/statvfs.2
- https://man.openbsd.org/statfs.2
- https://raw.githubusercontent.com/openbsd/src/master/sys/sys/mount.h
- https://man.dragonflybsd.org/?command=getfsstat&section=2
