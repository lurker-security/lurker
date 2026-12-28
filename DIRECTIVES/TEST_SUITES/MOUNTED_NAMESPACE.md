# Mounted namespace and privacy contract

Use this contract with STORAGE.md, FIXTURES.md, and MOUNTED_PAYLOAD.md.
Use the held native mount and the assigned login user for namespace operations.
Keep the implementation in the independent tool package.

## Namespace actions

Use `NamespaceDirectory` for a directory below the held mount or another owned namespace directory.
Open each directory without link following. Keep its original device, inode, owner, group, and mode.
Before each operation, check every owned parent and the native mount of each held descriptor.
Refuse an existing rename destination. Refuse a changed source, multiple links, or a special file.
Keep the file descriptor open during file rename and removal.
Check that file rename preserves bytes, owner, group, mode, length and link count.
Require the held descriptor and the new path to identify the same file after each rename.
If a destination syscall fails after the old name disappears, record its
native errno and the `read_stage` under `read-renamed-file`. Distinguish
`lookup`, `open`, `fstat-opened`, `pread`, `stat-after-read`,
`fstat-after-read` and `close`. Keep `stat-held-file` separate for the
original descriptor. Omit the stage if the failing syscall is unknown.
Exclude native messages and paths.
Compare inode and modification time before and after rename with these two exceptions.

- On NetBSD and DragonFly BSD, `msdos` derives the file inode from the directory entry.
  Allow that change only during rename. The open descriptor must show the new inode.
- FreeBSD `fusefs.cryfs` and `fusefs.gocryptf` can refresh cached timestamps.
  Record both timestamps. Compare the other fields and the bytes. If metadata changes
  before the next mutation, read again and require a stable result.

Keep all other checks. Investigate a new difference on a separate native fixture.
Preserve the original result. Do not extend an exception from a single failure.
Record the actual change time after rename. Native rename can change that field.
On FreeBSD UFS, the new change time can appear during the first read after rename. Accept only an increase in this field while the held file and the new path still agree. Read the same file again. Require the same bytes and stable metadata on that read. Preserve the original checks for all other fields.
Sync each affected parent. A cross-parent move must sync both parents.
Remove only a verified owned file or an empty verified directory.
Keep an unexpected entry and stop the phase.

Use `run_namespace_phase()` for these 14 ordered actions:

1. Verify and record the protected payload.
2. Create and sync a unique test directory.
3. Create, sync, and read the first binary file.
4. Create and sync a child directory.
5. Create, sync, and read the reversed binary file in the child.
6. Rename the first file. Verify the old name is absent and all bytes match.
7. Rename the child directory. Verify its held identity and child file.
8. Move the first file into the child. Verify both parents and all bytes.
9. Remove the original child file and sync its parent.
10. Remove the moved file and sync its parent.
11. Remove the empty child directory and sync its parent.
12. Remove the empty test directory and sync the mount root.
13. Verify that protected payload bytes and recorded metadata are unchanged.
14. Record phase completion.

Use the fixed binary block from `namespace_bytes()` and its fixed reversed block.
Each block is 32,794 bytes. Verify its frozen digest before use.
Use the four initial payload files or five final payload files for protection, as selected by the caller.
Record all actual file metadata and hashes before and after the namespace actions.
On macOS, allow a `._NAME` AppleDouble sidecar only for an expected NAME.
Require the four initial bytes `00 05 16 07` and at most 1 MiB. Record each
accepted sidecar. Reject unexpected files.

On verified FreeBSD exFAT FUSE mounts, use a fixed whole-second modification
time for the two temporary namespace files. The driver discards fractional
seconds on rename. Preserve the checks on protected payload metadata.

Keep the journal outside the tested mount, on a different filesystem.
Store the native worker birth, fixed action order, current action, observations, and first failure.
Refuse a repeated journal path. Keep failed fixtures and their completed action prefix.
Close owned descriptors on failure. Do not infer worker death from an observation deadline.

## Unrelated-account access

Use `privacy-v1` for the VM memory-fixture privacy control.
The administrator program accepts only the original transaction and host lock.
Require the original live supervisor, original admitted payload worker, and unchanged memory mount.
Require a distinct existing `nobody` account with a positive UID and GID.
Do not create an account or change host account configuration for this control.

Use protected OS Python with frozen standard-library source.
Fork one fixed child. Remove supplementary groups and all administrator IDs before any access attempt.
Prove that root cannot be regained. Close every inherited descriptor except the private gate and proof pipe.
Record the child's actual UID, effective UID, GID, effective GID, groups, PID, and native birth.
Open the gate only after the parent has admitted that exact identity and unchanged fixture.

Require the child to traverse the real test parent with its actual credentials.
Check that each protected ancestor is traversable. Require a successful child `chdir` to the test parent.
This observation includes native ACL enforcement. Parent mode bits alone do not prove traversal.
Then attempt read-only access to the mount root, payload directory, and `bitcoin.pdf`.
Require an actual EACCES or EPERM error for each target.
An allowed read, missing path, wrong target, or different error fails the control.
Do not publish payload bytes from the access attempt.

Reap the original child. Check its successful exit and original process absence.
Recheck the mount and target metadata after the child exits.
Return the predefined `native-memory-fixture-privacy-control` receipt.
A repeated request reads the first completed result. It must not restart an uncertain child.
Keep the original fixture and lock while child or inspection completion is uncertain.

## Native controls and remaining work

Use `payload-v1` for the three data phases.
Use `namespace-v1` to add the namespace phase between write and append.
Use `privacy-v1` to add both namespace and unrelated-account observations before append.
Keep each profile explicit in the worker manifest and result.

Run `test_namespace_directory.py`, `test_mounted_namespace.py`, and `test_mount_privacy.py` for protocol controls.
Run `test_namespace_control_native.py` and `test_mount_privacy_native.py` only on assigned disposable VMs.
Use the real four pinned inputs, real native mount guard, and ordinary owned fixture retirement.
Exclude the physical Mac from these controls. For installed Mac cases, apply the [physical Mac safeguards](SCOPE.md#protect-the-physical-mac).

Memory-fixture controls do not complete S03, V01 or V02.
Product commands, backend and decrypted-device admission, close and reopen, and persistence remain required.
Directory cases also require a verified plain backing mount.
Record journal, copy-on-write, and ACL feature observations through their native adapters.
