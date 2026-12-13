# Mounted payload implementation contract

Use this contract with FIXTURES.md and STORAGE.md for S03, S04, V01, and V02.
Keep the payload, native mount, and product lifecycle observations separate.
An input check or a mount observation does not complete a storage case.

## Fixed inputs

Use `payload_spec.py` for the four input identities and five final identities.
Generate `page.txt` from the fixed UTF-8 block and six repetitions in FIXTURES.md.
Require its fixed length and digest before use. Use the fixed append bytes and `second.txt` bytes.
Do not derive an expected digest from the input files or the mounted output.

Use `qualification_fixtures()` before dispatch to read and verify each PDF in the test package.
Do not use a network request or a cache as a fallback.
A changed or unavailable PDF keeps its original expectation and the `pinned-input-unavailable` state.
Do not block unrelated cases or replace the pin with the bytes received.
The generated page is always required. A generator mismatch invalidates the fixture preparation.

Use a schema-1 qualification fixture lock with exactly these four input records.
Keep each HTTPS source in the `url` field for identification only.
For the generated page only, use `builtin:storage-page-v1` as that field's generation identifier.
This identifier does not authorize a network request. Do not accept it for a pilot or another file.
Store available bytes at `fixtures/SHA256` in the round archive. Reject missing, additional, or changed fixture metadata and archive entries.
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
For Btrfs, record the device from stat for the subvolume and the device from mountinfo for the superblock. The mountinfo device can be anonymous. Use the independent native source-chain probe to verify the backing mapper.
For APFS, stat can report an anonymous volume device while mountinfo reports a block device. Record both device numbers.
Use the exact kernel descriptor mount ID to bind these observations. Require equal device numbers for other filesystems.
For HAMMER2, the descriptor and mountinfo can show the same anonymous superblock device. Use the independent native source-chain probe to verify the original mapper or whole loop device.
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

## Mounted file actions

Use `load_payload_inputs()` to read exactly the four pinned inputs as the login user.
Reject links, multiple links, special files, changed metadata, wrong lengths, and wrong digests.
Use `PayloadDirectory` for descriptor-based file operations below the held mount.
Create `Lurker test payload` exclusively. Request mode 0700 for the directory and 0600 for each file.
Record the actual native metadata. Do not require Unix mode semantics on a non-Unix filesystem.
Check each file descriptor against the same native mount before and after I/O.
Reject a replaced name, foreign mount, link, special file, or changed identity.
Open a fresh directory description for each bounded inventory after writes.
Match it to the held directory and mount. Preserve the held descriptor's directory cursor.
Do not reuse an earlier enumeration state that can omit new entries.
Report missing expected public names and the number of unexpected entries on an inventory failure.
Do not publish unexpected names or remove their entries to satisfy the inventory.

Use `run_payload_phase()` for the fixed ordered actions and durable JSON receipts.
The write phase has 14 actions. The append phase has 18 actions. The verify phase has 9 actions.
Before append, verify all four original files. Append the fixed page bytes and create `second.txt` exclusively.
Sync each changed file, the payload directory, and the mount root. Read and compare all required bytes.
Store the phase journal outside the tested mount, on a different filesystem.
Keep the first failed action and completed prefix. Refuse a repeated journal path.
Keep unexpected entries and failed payloads until an authorized, identity-checked retirement.

## Supervised encrypted Linux phases

Use `storage_payload_worker` for one write, namespace, append, or verify phase on the admitted encrypted mount.
Run this SDK worker directly as the assigned login user. Never run it as administrator.
Verify the frozen tool archive before importing its worker module.
Use a bounded regular manifest with the original fixture paths, source chain, caller IDs, and phase.
Reject a link, FIFO, writable manifest, memory filesystem, linear mapper, or different source.
Keep installed-product and independent native-control profiles separate.

Before and after each phase, use the frozen OS-Python authority to verify the full encrypted source chain.
Keep Btrfs allocation usage outside the stable identity comparison. Preserve its filesystem UUID and every source binding.
Keep the mounted action journal outside the tested filesystem.
Preserve the first payload failure if the later source observation also fails.
Record the later source error separately.

The worker must wait for all original inspection children before publishing terminal completion.
An observation deadline does not authorize a signal, restart, or unmount.
Use the case's original supervised worker handle after a timeout. Do not accept late output as a new passing result.

Use `storage_payload_case()` to import the result into S03 or S04.
Require the exact frozen assertion prefix before dispatch.
Match the worker PID and UTC birth to its original process claim and receipt digest.
Match the caller, mount, action order, completed prefix, and first failure.
Import each of the 55 mounted actions separately.
After each phase, require its separate source-chain-stable assertion.
Reject malformed or foreign protocol facts and retain the fixture.
Keep this worker's qualification flag false. Only the complete admitted case and round can establish product qualification.

## Native fixture control

Run `test_payload_control_native.py` only with an assigned VM identity and all four real pinned inputs.
Set `LURKER_LAB_ISOLATION_HOST` to the host identity file.
Set `LURKER_LAB_STORAGE_INPUTS` to the canonical input directory.
The control takes the common host lock and creates one bounded, private memory filesystem.
Linux, FreeBSD, NetBSD, and DragonFly use native tmpfs. OpenBSD uses native memory FFS.
The OpenBSD profile uses a fixed 32 MiB `mount_mfs` command.
Bind its positive native FSID, source PID, root metadata, and original provider birth before worker admission.
Require the same lease before normal unmount. Require the original provider to be absent after unmount.

The supervisor uses protected OS Python and frozen standard-library source.
It removes all administrator IDs and supplementary groups before it executes the SDK Python worker.
Check saved IDs where the native Python exposes them. Always prove that root cannot be regained.
A group-writable login-user SDK can run only after this permanent drop.
Never execute that SDK, load its modules, or load the compiled observer as administrator.
Keep the supplied toolkit and manifest hashes in the protected execution intent.
The worker uses a private home and temporary directory. It executes the three real payload phases.
It reports `native-harness-control` scope and no product qualification credit.
These phases use one memory mount. They do not prove product create, close, reopen, or persistence.

Require the original reaped worker and completed native inspection children before normal retirement.
For an empty failed execution with exit 125 and no worker output, also require complete native absence of fixture users.
Keep the mount and lock if completion, native observation, or ownership is uncertain.
Do not signal a process, force unmount, or release a lock because an observation deadline expires.
An absent transaction inspection must verify the protected parent and original host lock without creating a directory.
Keep all native command and recovery journals outside Git.

## Controls and remaining integration

Run `test_payload_spec.py`, `test_storage_fixtures.py`, and the existing fixture controls.
Run `test_mount_paths.py`, `test_mount_probe.py`, and `test_mounted_identity.py` for path and identity refusals.
Run `test_payload_inputs.py`, `test_payload_files.py`, and `test_mounted_payload.py` for input and file-phase controls.
Run `test_payload_fixture.py`, `test_payload_mfs.py`, and `test_payload_control_worker.py` for supervisor protocol controls.
Run `test_storage_payload_worker.py` and `test_storage_payload_case.py` for encrypted-worker admission and case receipt controls.
Run `test_linux_storage_native.py` on the six Linux VMs for the real encrypted worker phases and ordinary reopens.
Run `test_mount_probe_native.py` only on an assigned BSD VM with its verified current identity in `LURKER_LAB_ISOLATION_HOST`.
It compiles the native observer, reads an existing root mount, and refuses an ordinary directory.
It does not write to that root or supply storage qualification evidence.
Run `test_openbsd_mount_native.py` on the assigned OpenBSD VM for positive FSID and original-owner controls.
Keep native command journals. Retain the original process and lock if a query times out.

The fixed inputs, lock, native probes, mount guard, file phases, and VM fixture supervisor are implemented.
Use [the namespace contract](MOUNTED_NAMESPACE.md) for the implemented namespace actions and VM privacy controls.
Product command interfaces, the Linux fixture authority, and the supervised Linux payload case bridge are implemented.
Complete installed-product orchestration, original product lease admission, and other native encrypted source adapters remain required.
Native Mac probe execution remains unverified. Keep the physical Mac on happy cases only.
Use the independent encrypted Linux controls in STORAGE_FRONTENDS.md to test actual close and reopen persistence of these actions.
Do not register a complete storage operation or dispatch full qualification until its required case recipe and adapter exist.

Native interface references:

- https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html
- https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html
- https://raw.githubusercontent.com/torvalds/linux/master/fs/btrfs/inode.c
- https://man.freebsd.org/cgi/man.cgi?query=statfs&sektion=2
- https://man.netbsd.org/statvfs.2
- https://man.openbsd.org/statfs.2
- https://raw.githubusercontent.com/openbsd/src/master/sys/sys/mount.h
- https://man.openbsd.org/mount_mfs
- https://raw.githubusercontent.com/openbsd/src/master/sbin/newfs/newfs.c
- https://man.dragonflybsd.org/?command=getfsstat&section=2
