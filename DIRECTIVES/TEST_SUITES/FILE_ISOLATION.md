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

## Implementation boundary and required completion

Discovery observation, native runtime observation, and bounded file copying are implemented.
These functions do not yet supply a privileged root lifecycle or an executable E11 case.
A runtime manifest alone does not prove that a program starts in a new root.

Complete the administrator-controlled root, machine-lock binding, journal, and native process runner.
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
The controls do not enter a privileged root or qualify an installed Lurker artifact.
A missing manifest gives an explicit skip. A skip supplies no native evidence.

The native interface references are:

- https://raw.githubusercontent.com/freebsd/freebsd-src/main/sys/sys/elf64.h
- https://man7.org/linux/man-pages/man1/ldd.1.html
- https://man.freebsd.org/cgi/man.cgi?query=ldd&sektion=1
- https://man.netbsd.org/ldd.1
- https://man.openbsd.org/ldd.1
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/master/usr.bin/ldd/ldd.1
