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
| `startup` | Run the fixed CLI `--help` command after the native root, identity, and terminal checks. Record the original child and supervisor. |
| `retire-startup` | Require the original child terminal proof, an absent or replaced supervisor, no native process references, and an unchanged root tree. |
| `retire-unprepared` | Require the original created inode, a stopped preparer, no execution or device intent, and no native users. Remove only an ordinary incomplete tree. |
| `retire-device-preparation` | Apply the incomplete-tree checks. Require the saved native mount lease. Normally unmount that same device filesystem before removing the ordinary tree. |

Use `/var/db/lurker-lab/file-roots/TRANSACTION` for the root-owned journal.
Require a private mode-0700 journal and an exclusive native file lock.
Keep the claim and specification digest unchanged across requests.
Record the original preparation PID and native process birth before copying runtime files.
Record the created root device and inode before the first copy.
Make successful repeat preparation and retirement return the original result.
Refuse a changed description, forged owner, uncertain preparation, or uncertain retirement.

Keep the runtime root below that private journal. Give its work directories to the login user with mode 0700.
Seal the complete unstarted tree with file digests, inode identities, owners, modes, and link counts.
Reject links, special files, and additional filesystems except those in the fixed file I/O profile below.
Reject excessive depth and oversized inventories.
Retirement requires the same complete tree and a native observation of the original preparer's termination.
An existing `runs` marker prohibits unstarted retirement. This operation cannot clean up an executed case.
Keep all journal records after retiring the runtime root. Keep the machine lock when ownership remains uncertain.

## File I/O profile

Schema 1 keeps the existing runtime-only description.
Schema 2 requires `io_profile` with the value `file`. No request can select a device path or number.
`isolation_devices.py` observes the native null, terminal, random, and urandom devices.
Require root ownership and fixed native aliases. Keep their current device identities.
Do not change a host device or the host device configuration.

On Linux, NetBSD, and OpenBSD, create only those four character nodes inside the owned root.
Use mode 0666 for null and terminal access. Use mode 0444 for entropy input.
Bind each created node to its native source, inode, device number, mode, and owner.
Inspect nodes without opening them. Require the same complete selection during later tree checks.
Do not create storage, memory, or arbitrary character devices.

FreeBSD and DragonFly require native device filesystems.
`isolation_devfs.py` mounts one private `devfs` below the owned root.
Record the native mount row, mounted inode, underlying directory inode, rules, and visible device selection.
Hide devices outside the specified selection. Keep ordinary runtime traversal outside this leased filesystem.
Compare the same mount and rules before use and retirement.

FreeBSD uses a new, unused ruleset number. Keep the fixed null and entropy devices and the native terminal provider.
Its `/dev/tty` lookup uses `ctty` or the current controlling terminal.
Permit the native `pts` directory to appear when a terminal is allocated.
Require numeric terminal names and native device identities and permissions.
Do not use transient terminal counts or directory link counts as the mount identity.
Give the newly allocated slave descriptor to the login account with mode 0600.
Use a temporary rule for that exact terminal node in the private mount.
Retire that rule after the original child terminates and before closing the terminal master.

DragonFly applies a private rules file to this mount only.
Its required device-control node remains restricted to root with mode 0600.
The unprivileged control program must fail to open that node.

Retirement uses normal unmount. Never force an unmount.
Verify mount absence and the original empty underlying directory before root removal.
On FreeBSD, verify the owned rules before deleting them. Refuse deletion if another mount uses those rules.
Require the original ruleset inventory after retirement. Keep every journal and private rules file.

## Public PDF input

Schema 3 requires the file I/O profile and a `public_input` packet.
`isolation_input.py` accepts only the pinned Bitcoin PDF from the suite catalog.
Require 184292 bytes and SHA-256 `b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553`.
Require packet schema 1, name `bitcoin.pdf`, encoding `base64`, and canonical encoded data.
Check the exact encoded length before decoding. Reject unknown fields and changed bytes.
No packet can select a host source path, destination path, digest, or credential.
Validate the packet before creating an administrator transaction.

Seed `/work/payload/input.pdf` before device preparation and execution.
Open each parent through a no-follow directory descriptor on the root filesystem.
Require the login UID and primary GID, mode 0700, and an empty payload directory.
Create the file exclusively. Complete short writes. Set login ownership and mode 0600.
Synchronize the file and directory. Read the output again and verify its bytes and named inode.
Include its fixed public path, digest, and identity in the prepared receipt and complete tree seal.
Repeat preparation must return the original receipt. Never overwrite an existing input.
The packet and protected claim contain public bytes only. Private execution inputs need a separate channel.

## Incomplete preparation

The incomplete-tree actions require the same claim, created root inode, and original preparation process.
Require that process to be absent or replaced. Reject every execution marker and every completed preparation.
Permit only the declared runtime file paths and their ordinary parent directories.
Require bounded partial copies. Verify the digest of each complete copy.
For schema 3, also permit the fixed public input path with mode 0600 and one link.
Require root or login ownership and the exact digest of its bounded public prefix.
Reject an unexpected partial copy, another payload path, or changed complete input.
Require no native root or runtime-file users. Repeat the tree observation before removal.

The ordinary action refuses any device preparation intent.
The device action requires a recorded mounted identity and unchanged native lease.
It can retire an unexecuted mount whose visible-device check failed.
It must verify the ordinary tree again after normal unmount.
A device intent without a proven mounted identity remains unresolved.
Neither action can retire a started command or a root with private payload changes.

## Native startup and unchanged-tree retirement

`isolation_child.py` performs the fixed child transition after `fork`.
Create a new session and a private controlling terminal before changing the process root.
Close inherited descriptors. Retain only the private terminal and two anonymous control pipes during the transition.
Change the root and working directory. Compare the root device and inode with the sealed record.
Disable core dumps. Clear supplementary groups. Set the login account's primary GID and UID.
Verify real, effective, and available saved identities. Require refusal of a return to UID zero.
Permit a native group vector that contains only the primary GID. DragonFly reports this vector after `setgroups([])`.
Require no other group. Record the native vector and the empty supplementary group set separately.

`isolation_startup.py` accepts one ordered, bounded transition receipt from the child.
Record each transition phase in the protected journal. Require the complete identity receipt within ten seconds.
Observe the original child PID and native birth. Independently verify its process root before admitting execution.
Close both control pipes before `exec`. Only terminal descriptors 0, 1, and 2 can remain.
The fixed startup command has no credentials, payload, arbitrary arguments, or caller-selected environment values.

Record the supervisor, child, execution intent, terminal result, output digest, and child termination.
Limit captured startup output to 1 MiB. Keep it in the protected journal.
A deadline ends the observation. It does not authorize a signal, restart, or terminal closure.
Keep the terminal open and drain it until the original child terminates.
Repeat startup returns its original terminal result. An uncertain start cannot be repeated.

`isolation_references.py` checks process roots and mapped-file or descriptor references before removal.
Linux compares native process-root inode identities as well as the existing executable, map, and descriptor inventory.
The BSD checks include root vnodes and the existing native file and map inventories.
DragonFly's filtered `fstat` omits live root vnodes. Use its complete wide inventory and compare the exact root path and inode.
Permit its kernel PID-zero rows. Reject an empty global inventory, unknown header, malformed owner, or changed root inode.
Verify the unchanged sealed tree again after process observation. Remove only the owned runtime root.
Keep every journal. Refuse retirement while the original supervisor or another root user remains live.

Startup retirement accepts the unchanged runtime tree and its originally sealed device profile.
It cannot remove a root with payload changes or additional device nodes.
Do not use unstarted retirement for a startup transaction, including a refused or failed start.

## Private terminal observation

`terminal_protocol.py` supplies the shared prompt, echo, and diagnostic checks.
The existing terminal worker and isolated observer use these same checks.
Inspect every new output byte for authorization prompts before accepting a declared credential prompt.
Keep a bounded prompt look-behind after ordinary output. Preserve offsets when display escapes are present.
Require ECHO and ECHONL to stay disabled for at least 100 milliseconds before a credential write.
Refuse an unknown credential prompt, an authorization prompt, or an exposed credential.

`isolation_terminal.py` observes an already admitted child through its original private terminal.
Validate the prompt count, private ASCII input, diagnostic literals, and observation limit before `fork`.
The caller must retain the original child PID and native birth, supervisor, root, and terminal ownership.
The helper cannot admit execution, select a command, change identity, or remove a root.
Its standard-library implementation is included in the fixed administrator source.
It has no public administrator action. The E11 command supervisor remains incomplete.

Keep terminal output in memory with a 1 MiB bound. Complete short credential writes.
Emit only the predefined observation metadata and diagnostic Booleans.
Do not emit credentials, native output, or an output digest.
Freeze the observation on completion, protocol error, output limit, or deadline.
When the child remains live, keep the same terminal open and drain output until that child terminates.
Discard late bytes. Emit a separate terminal receipt without changing the frozen observation.
An internal observer error must also drain and reap that same child before returning control.
Never signal or restart the child. The caller can close the terminal only after the observer ends.

## Implementation boundary and required completion

Discovery observation, runtime inputs, bounded copies, and protected unstarted-root preparation and retirement are implemented.
The fixed credential-free startup runner and unchanged-tree startup retirement are also implemented.
The native file I/O profile and guarded incomplete-preparation retirement are implemented.
Fixed public PDF input seeding and its unchanged-tree retirement are implemented.
The shared private terminal observer is implemented. Its E11 supervisor integration remains incomplete.
These functions do not yet supply an executable E11 case.
A runtime manifest alone does not prove that a program starts in a new root.

Complete the typed E11 supervisor, private credential input, and the lifecycle of changed execution roots.
Generate the case credential inside that supervisor. Keep it in memory and reuse it for the fixed case commands.
Verify the copied optional backends, required loader configuration, and cleanup on each VM.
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
Run `test_isolation_startup_native.py` with the same two manifests to check native startup.
It compiles `tests/fixtures/isolation-startup.c` with the setup C compiler on the assigned VM.
Use this name-independent ELF fixture at the installed CLI boundary. Do not depend on a renamed multi-call host utility.
It enters each prepared root, removes privilege, verifies the controlling terminal and native root observation,
starts the inert fixture, checks repeat results, rejects unstarted retirement, and retires the unchanged root.
Run `test_isolation_child.py`, `test_isolation_references.py`, and `test_isolation_startup.py` for the transition and retirement guards.
Run `test_isolation_devices.py`, `test_isolation_devfs.py`, and `test_isolation_unprepared.py` for the device and incomplete-tree guards.
Run `test_isolation_file_io_native.py` with both native manifests on an assigned VM.
It compiles `tests/fixtures/isolation-file-io.c` on that VM and selects the schema-2 profile.
The unprivileged program reopens its controlling terminal, uses null input and output, reads entropy, and opens random input.
Run `test_isolation_input.py` for packet, byte-copy, existing-entry, and private-directory refusal checks.
Run `test_isolation_input_native.py` with both native manifests and `LURKER_LAB_PUBLIC_INPUT`.
Set that variable to a local copy of the pinned PDF. The control verifies its bytes before preparation.
It uses schema 3 in both dependency configurations. Its unprivileged C program reads the public input.
Require the private file identity, complete byte count, repeat inspection, and normal owned retirement.
This control does not download an input, execute a copied backend, or qualify the installed product.
It also checks denial of the DragonFly device-control node.
Require unchanged host device metadata and completed owned-root retirement in both missing-backend configurations.
These controls do not execute an installed Lurker artifact or a copied optional backend. They do not qualify E11.
Run `test_terminal_protocol.py` for prompt, echo interval, display escape, and diagnostic checks.
Run `test_isolation_terminal.py` on native VMs for real private-terminal control exchanges.
Check hidden input, credential exposure, authorization refusal, output overflow, deadline retention, and observer errors.
Require natural child termination and reaping, unchanged frozen matches, and no credential in emitted receipts.
These terminal controls run as the login user. They do not prove private input inside a changed execution root.
A missing manifest gives an explicit skip. A skip supplies no native evidence.

The native interface references are:

- https://raw.githubusercontent.com/freebsd/freebsd-src/main/sys/sys/elf64.h
- https://man7.org/linux/man-pages/man1/ldd.1.html
- https://man.freebsd.org/cgi/man.cgi?query=ldd&sektion=1
- https://man.netbsd.org/ldd.1
- https://man.openbsd.org/ldd.1
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/master/usr.bin/ldd/ldd.1
- https://docs.python.org/3/library/os.html
- https://man7.org/linux/man-pages/man2/chroot.2.html
- https://man.openbsd.org/fstat.1
- https://man.netbsd.org/fstat.1
- https://man.freebsd.org/cgi/man.cgi?query=fstat&sektion=1
- https://man.dragonflybsd.org/?command=fstat&section=1
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/master/sys/kern/kern_prot.c
- https://man7.org/linux/man-pages/man2/mknod.2.html
- https://man.netbsd.org/mknod.2
- https://man.openbsd.org/mknod.2
- https://man.freebsd.org/cgi/man.cgi?query=devfs&sektion=8
- https://man.freebsd.org/cgi/man.cgi?query=mknod&sektion=8
- https://raw.githubusercontent.com/freebsd/freebsd-src/main/sys/kern/tty_tty.c
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/master/sbin/devfsctl/devfsctl.8
