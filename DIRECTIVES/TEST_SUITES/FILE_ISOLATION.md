# File dependency isolation

Use this contract for E11. Keep the required cases in FILE_CRYPTO.md.
Test missing GnuPG and missing OpenSSL in separate native configurations.
Require each declared dependency error. Require embedded age to restore the pinned PDF in each configuration.
Keep B05 admission and the physical Mac happy-case-only restriction.
Do not remove, rename, or replace host executables to create an absent dependency.

## Discovery observation

`file_discovery.py` freezes the product's GnuPG and OpenSSL discovery paths.
GnuPG tries both `gpg` and `gpg2`. Both backends try fixed paths after PATH.
Include the OpenSSL `eopenssl` name and versioned Homebrew paths in the observation.
An empty PATH does not prove dependency absence.

Inspect each candidate through directory descriptors without following symbolic links.
Reject a linked or non-directory ancestor. Count a dangling final link as present.
Require all candidate entries to be absent for the missing backend.
Record the frozen search path, candidate list, and present entries.
Keep this observation separate from the installed CLI's dependency-error assertion.

## Runtime inputs

`elf_runtime.py` observes version-one 64-bit ELF objects on Linux and the four BSDs.
Read the program interpreter from its bounded ELF field. Support both byte orders.
Reject duplicate interpreters, invalid paths, oversized tables, set-ID files, and truncated fields.
Run native `ldd` as the login user through the caller's recorded process operation.
Never use root to trace a candidate executable.

Accept only the defined Linux, FreeBSD, DragonFly, NetBSD, and OpenBSD loader formats.
Reject an unresolved dependency, an unknown diagnostic, stderr, or a nonzero loader exit.
Keep every resolved object and the ELF interpreter. Exclude only the known synthetic VDSO entries.
Record each required in-root path and its canonical host source.
Bind each source to its byte length, SHA-256, inode, owner, mode, link count, and modification times.
Require one machine ABI for the complete runtime. Recheck every source after loader observation.
Limit the runtime to 256 files and 512 MiB. Limit each file to 128 MiB.

## Runtime copies

`isolation_files.py` copies validated ELF files into an already owned root.
Check source identity and the ELF header before copying. Check the digest and identity after copying.
Require an ordinary readable source owned by root or the declared login user.
Reject source write access for group and other users. Reject set-ID source modes.
Keep source paths inside the declared ordinary executable roots.

Create destination parents through no-follow directory descriptors.
Require the current owner and no set-ID, group-write, or other-write mode on those directories.
Permit the native inherited group. Record its actual value.
Create each final file exclusively. Never replace an existing entry or follow a destination link.
Copy bytes only. Do not copy ACLs, capabilities, extended attributes, or set-ID modes.
Complete short writes, synchronize the file and its parent, and require one link and mode 0755.
Do not modify a source file, source permission, host package, or host search path.

A failed copy leaves a private partial file for the owned root's recovery procedure.
Do not admit that root for execution. Do not delete it while process ownership is uncertain.

## Protected runtime preparation

`isolation_spec.py` validates the complete root description before filesystem changes.
Require the admitted CLI path, one missing backend, and an explicit executable path for the other backend.
Require unique file paths, compatible machine ABIs, and every declared ELF interpreter.
Include interpreter aliases declared by shared objects even when `ldd` lists a different alias.
Reject a file path that conflicts with a parent directory or with a missing-backend candidate.

`isolation_authority.py` selects the native administrator Python and machine-owner checks.
`pkg_guard.py` supplies independent FreeBSD and DragonFly boot and owner checks.
Compare their native boot time fields through the public sysctl ABI.
Use the existing Linux, NetBSD, and OpenBSD guards for those hosts.
Reject macOS for these administrator operations.

`isolation_program.py` assembles fixed standard-library code for the selected OS.
Run it with the protected native Python and `-I -S -B`.
Do not import a user-controlled tool archive in the privileged process.
`isolation_root.py` implements these preparation operations:

| Operation | Required result |
| --- | --- |
| `prepare` | Validate the machine owner and complete description. Create and seal one protected, unstarted runtime root. |
| `inspect` | Verify the original claim and root tree. Report absence without creating a transaction. |
| `retire-unstarted` | Require unchanged ownership and tree, no execution marker, and an absent or replaced original preparer. Remove only that owned root. |

Use `/var/db/lurker-lab/file-roots/TRANSACTION` for the root-owned journal.
Require a private mode-0700 journal and an exclusive native file lock.
Keep the claim and specification digest unchanged across requests.
Record the original preparation PID and native process birth before copying runtime files.
Make successful repeat preparation and retirement return the original result.
Refuse a changed description, forged owner, uncertain preparation, or uncertain retirement.

Keep the runtime root below that private journal. Give its empty work directories to the login user with mode 0700.
Seal the complete unstarted tree with file digests, inode identities, owners, modes, and link counts.
Reject links, special files, unexpected filesystems, excessive depth, and oversized inventories.
Retirement requires the same complete tree and a native observation of the original preparer's termination.
An existing `runs` marker prohibits unstarted retirement. This operation cannot clean up an executed case.
Keep all journal records after retiring the runtime root. Keep the machine lock when ownership remains uncertain.

## Implementation boundary and required completion

Discovery observation, runtime inputs, bounded copies, and protected unstarted-root preparation and retirement are implemented.
These functions do not yet supply a native process runner or an executable E11 case.
A runtime manifest alone does not prove that a program starts in a new root.

Complete the native process runner and the lifecycle of executed roots.
Use established native isolation. Drop supplementary groups, GID, and UID before executing the candidate.
Verify native startup, required loader configuration, private terminal access, and cleanup on each VM.
Never execute a product or a copied backend as root.
Keep credentials out of arguments, environment values, configuration records, and public logs.
Retain the original process and root when a timeout leaves ownership uncertain.
Complete both E11 configurations and their predefined receipts before registering the operation.
Policy-block intentional dependency absence on the physical Mac before any mutation.

## Tool controls

Run `test_file_discovery.py`, `test_elf_runtime.py`, and `test_isolation_files.py` on native build hosts.
Run the optional native modules with the `LURKER_LAB_FILE_TOOLS` manifest specified in FILE_CRYPTO.md.
`test_elf_runtime_native.py` checks real loader closures without changing their sources.
`test_isolation_files_native.py` copies those closures into private login-owned control roots.
`test_isolation_spec.py`, `test_isolation_authority.py`, and `test_isolation_root.py` check admission and ownership rules.
`test_pkg_guard.py` checks the FreeBSD and DragonFly native boot fields and forged-owner rejection.
The native root control also requires `LURKER_LAB_ISOLATION_HOST`.
Set it to an absolute JSON file containing the current setup receipt's identity object.
Run `test_isolation_root_native.py` only on an assigned VM with noninteractive sudo.
It acquires the machine lock, prepares both dependency configurations, rejects changed requests,
verifies repeat inspection, retires both unstarted roots, and releases the lock only after cleanup.
Keep its persistent command journals and original ownership on a failure.
It uses an inert CLI boundary at the installed path. It does not start that CLI or a copied backend.
The controls do not enter a changed process root or qualify an installed Lurker artifact.
A missing manifest gives an explicit skip. A skip supplies no native evidence.

The native interface references are:

- https://raw.githubusercontent.com/freebsd/freebsd-src/main/sys/sys/elf64.h
- https://man7.org/linux/man-pages/man1/ldd.1.html
- https://man.freebsd.org/cgi/man.cgi?query=ldd&sektion=1
- https://man.netbsd.org/ldd.1
- https://man.openbsd.org/ldd.1
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/master/usr.bin/ldd/ldd.1
