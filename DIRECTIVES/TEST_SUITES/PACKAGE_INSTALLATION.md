# Package installation, reuse and restoration

Follow the [independent tools contract](SCOPE.md#independent-tools).
QA starts with a supplied package and records its own B05 result.

## What needs a build

[Source validation](../BUILD_AND_PACKAGING/CHECKS.md#source-validation)
covers B01–B03, R05 and Y03. [Release and package creation](../BUILD_AND_PACKAGING/CHECKS.md#release-and-package-creation)
covers B04 and the packaging part of B05. These checks run separately from QA.
A matching installation can establish in-place reuse. Record an installation
only if the suite actually installed the package.

| ID | Procedure | Required evidence |
| --- | --- | --- |
| B05 | Verify the supplied package. Install it if required or inspect the matching installation. | Check the digest, installation prefix, owners and installed files. Record the path taken. |
| B06 | Verify release of all resources. Restore the initial installation. | Check the original package state or the unchanged files of the existing installation. |

Verify the initial host state before installation. Use administrator-controlled
paths for elevated operations and clear build-time overrides. Close live
resources before B06. Record both operations outside the product counts.
If a resource is still in use, retain the lock and record the reason.
Do not run a removal and installation cycle as a product test.

## Test workspace

Use one short private workspace per host and round. Ship test utilities with the
suite. Run no product checkout, source checks, compilation of Lurker or package
creation in QA. A case may compile a native observation probe. Check the compiler
only for cases that need it.

For a normal vault case, create a vault, mount it, write data, close it, reopen it, and verify the data. For a worker loss case, start with a separate disposable fixture. Commit known data, apply the fault to that fixture, and verify the committed data after recovery. Keep the release fixed across these cases. Recover or retire a damaged fixture before reusing its resources. If a fault damages the installation, restore it from the same verified package. Stop affected cases when safe recovery or the installed file check fails.

## Candidate reuse across runs

Use the [Build manifest](../BUILD_AND_PACKAGING/packaging/package-interface.md)
for published packages. Pilots can also take [manual build files](COMMAND_CENTER.md#per-host-build-files).
See the [old archive format](EVIDENCE.md#evidence-for-a-saved-candidate) for historical runs.

For a manual assignment the coordinator snapshots a nonempty regular file
with a single link, the target's package suffix and a printable basename.
It checks that the file stays unchanged during the copy. The private copy
lives at `<test_root>/pilots/<pilot-id>/manual/<target>/<filename>`. The frozen
inventory identifies the manual targets. Their package records contain the
target, relative path, byte count and SHA-256. The native reader determines
the version and any embedded product revision. The coordinator leaves their
Build origins and undeclared revisions unset.

The coordinator verifies the saved bytes before sending each package to
its assigned host over SSH. The receiver checks the digest before publishing
the file in the private work directory for that pilot. The shared suite
archive excludes package contents. Reconnecting to a dispatched job uses
the original assignment. The same B05 and B06 controls apply to both sources.

1. Save each package path, byte count and SHA-256. For published packages,
   save the selected Build ID and each target's original Build ID.
   Leave the published packages in place.
2. Verify the local bytes and native package before changing the host.
   Derive the installed file inventory from the package and verify it against
   the fixed package rules. Never derive test expectations from the program
   under test.
3. Under the host lock, verify an existing installation against the verified package file inventory. Include the CLI, helper, private backends and any other files required by the package profile. Apply the native ownership, permissions and signature checks that protect execution. If installation is needed, use the verified package and the existing native install and restore procedure. Preserve a matching pre-existing installation. Restore any package state changed by the run after the cases release their resources.
4. Verify the target OS, distribution where applicable, architecture and
   native runtime requirements, including Arch metadata and dependencies.
   Record the current kernel release and the producer's release when known.
   A different kernel release alone does not prevent reuse. Verify the current
   boot and the capabilities required by each case. Stop dependent work if
   identity, compatibility or safe restoration cannot be verified.
5. Reuse the same bytes for any number of new rounds, case selections, script
   changes, retries and recovery checks. Record the package digest, suite
   revision and round ID separately. If the file is missing or changed, record
   the block. Never select a replacement, build a package or substitute a CLI.
   A different digest identifies a different release even at the same commit.
   See [native acceptance for reuse](ACCEPTANCE.md#native-acceptance-for-reuse).

## Test stages and capacity

In QA, measure the selected transfer, installation, test and cleanup operations.
Use the paths for each stage. Do not require a source or build volume for QA.
Add the additional allocations for paths on the same filesystem. Add one 256 MiB reserve per filesystem.
Do not reserve the full round before an independent case can run.

| Stage | Additional allocation estimate |
| --- | --- |
| B05 installation | Work 2 GiB; temporary files 256 MiB; results 256 MiB; installation 1 GiB; package records 64 MiB. Add 64 MiB for Linux desktop integration and 16 MiB for Linux launchers. |
| E11 | Work 2 GiB; temporary files 64 MiB; results 64 MiB. |
| Default for other cases | Work 256 MiB; temporary files 64 MiB; results 64 MiB. |
| B06 | Record the free-space observation. Do not block final restoration because of low space. |

Use the native installation prefix and the [case estimates](../../tools/lurker-test-suites/src/lurker_lab/suites/planning/capacity.py)
for each fixture. Keep [build allocations](../BUILD_AND_PACKAGING/CHECKS.md#build-stages-and-capacity)
out of the QA calculation.

Use one short, private `TMPDIR` per host and round, including saved-package runs.
Create `l-*` under the configured `temp_root` with mode `0700`.
Check the recorded path against the assigned parent before cleanup.
If the worker cannot allocate or verify the directory, block the affected work before execution.
Keep this path short to stay within the native Unix socket address limit.
Record its path, device, inode, and owner in the worker journal and host evidence.
Measure the temporary directory's actual filesystem before each case.
After all owned native resources close, remove only that same private directory and record the result.
Preserve it and retain the machine lock if its identity or removal is unverified.
If a case budget does not fit, block that case and continue independent cases.
Keep its capacity observation in the case evidence. Keep failed assertions as failures.
These are admission estimates. They do not establish measured peaks or replace runtime space limits.

## Mac installation controls

Use the [physical Mac safeguards](SCOPE.md#protect-the-physical-mac) for installed package tests.
Keep privileged installer controls that change ownership or use malformed packages on a disposable host.
Verify the administrator-owned app before installed product cases. Run B06 after those cases.
Preserve the shared Mac's existing application, global commands, drivers, settings, and boot session.

For B05, inspect the supplied DMG with `qa_install.py` and `portable_dmg.py`. Bind the protected reference to the verified DMG digest, complete file inventory and host lock.
Use the native Apple Python from an administrator-controlled path for privileged steps.
Do not run the user SDK interpreter or product code as root.

Install the candidate under `/opt/srv/build/lurker/protected/macos-apps/TRANSACTION/Lurker.app`.
Accept the inherited group on the shared path from `/opt` to the host
lock. Require root ownership, no group or other write access and no
extended ACL. Keep the active directory at `0700` and both files at `0600`.
Create private transaction directories as `root:wheel`. Verify the app
and its files with the same ownership.
This is the canonical path through the macOS build host's `/srv` alias.
Use the protected copy in `macos-app-inputs/TRANSACTION/` for installation.
Preserve existing app bundles and global CLI paths. Record their complete state before the first copy.
Verify all installed bytes, links, owners, modes, and signatures before publication.
Before each installed case, verify the complete app again and bind its CLI path to the active transaction.
Run the CLI as the login user with a private home and temporary directory.
Run the installed copy after detaching the DMG. Record signing status and signer identity.

For B06, check native executable, mapped-file, and open-file references before removal.
Remove only the app that the suite installed. Verify the initial state.
Record each action intent, child identity, and terminal result in the protected transaction journal.
Replay a completed attempt from its saved result. Retain the lock for an unresolved attempt.
Do not terminate a live process to remove an app.

For S01, verify CLI help and rejection of an unknown subcommand.
Compare native disk, APFS store, mounted snapshot, mount point, and image identities before and after execution.
Preserve physical geometry. Exclude APFS usage counters from this topology comparison.
Block before product execution if the initial native inventory is unavailable.
Fail a retained observer deadline or a changed final inventory through the predefined assertions.
For E01, verify the successful round trip and wrong-passphrase refusal, including absence of output and temporary files.

## Linux RPM controls

Use the fixed OS-Python program for administrator preparation.
Bind the transaction to the active machine lock, native distribution, boot, source commit, and artifact digest.
Use the native RPM database at `/usr/lib/sysimage/rpm` on these two profiles.
Allow up to 300 seconds for `rpm --verifydb`. If this check times out,
retain the lock. The recovery command can release it after the original
process exits. It verifies the recorded command and checks that package
preparation and installation did not start.
Require an absent candidate registration, absent candidate paths, and a valid native package database before preparation.
Preserve an existing installation until a verified export procedure can restore it.
Copy the candidate to the protected transaction reference and repeat the full header and payload audit as root.
Keep the candidate bytes outside the product checkout. Replay a completed preparation from its immutable claim and terminal record.
Retain the machine lock when a preparation child or its intent remains unresolved.

Before removal, inspect Linux executable paths, process maps, and open descriptors for candidate references.
Bind each process observation to its native start identity. Refuse an unreadable inventory.
Use normal process close. Do not terminate an active process to make a package removal pass.
Run installed cases only after the native checks verify the administrator-owned payload. B05 supplies this evidence for a fresh package. For a later run, follow [candidate reuse across runs](#candidate-reuse-across-runs).
Inert package controls give no product or backend qualification credit.

Use `rpm_install.py` for RPM installation and restoration.
Install only the protected local candidate after its administrator audit.
Use the signature exception on that command only. Keep native digest checks and the independent SHA-256 checks.
Do not change the host signature policy. Suppress package scripts and triggers for this controlled transaction.
Before removal, match the installed RPM header and complete payload to the admitted candidate.
An existing package with the same name and different files cannot satisfy this check.
Record the action request, native child, result, and lifecycle stage before the next action.
Replay a completed attempt from its saved result. Retain ownership of an unresolved attempt.
Restore the initial namespace absence before the worker releases the machine lock.

## Arch package controls

Use `arch_install.py` for B05 and B06.
Prepare a protected artifact under the active machine lock with the native OS Python.
Use a private pacman configuration for this transaction. Keep the host configuration unchanged.
Permit the unsigned local candidate only after its independent administrator audit.
Use the system package database. Check installed dependencies before installation.
Before removal, compare the local registration and complete native file list with the audited archive.
Reject unexpected install scripts, backup actions, or removal paths.
Check executable paths, process maps, and open descriptors before each change.
Restore the initial namespace absence before releasing the lock.

## Gentoo package controls

Use `gentoo_prepare.py` to make the protected candidate reference under the active machine lock.
Repeat the independent audit with the native OS Python.
Publish only the verified repository controls and distfile in that reference.
Set the repository list for each native Portage process. Preserve the host configuration and selected package lists.
Use `/srv/build/lurker/protected/gentoo-distfiles/TRANSACTION/` for downloads and
scratch files. The native Portage account owns this private directory.
Root keeps the lock and the transaction journal in `protected/lab/`.
Bind each preparation to its immutable claim. Replay its saved result only after checking the protected reference again.
Retain ownership when a native child or preparation intent remains unresolved.
After final restoration, verify the candidate directory, its contents and the
Portage lease. Remove both trees only when no mount remains. Keep the
transaction journal. A repeat request must confirm that both paths are absent.

Use `gentoo_database.py` to inspect registration data and its exact removal scope.
Check the saved ebuild, phase set, dependencies, file types, and link targets before native removal.
Portage can append a dependency on the installed glibc provider to the registration.
Verify that this dependency matches the native glibc registration. Keep all declared dependencies.
Accept absent unset metadata fields. Keep the declared IUSE empty and require selected USE flags to belong to the native effective set.
Compare native MD5 removal metadata with installed files. Use SHA-256 to bind the complete installed payload independently.
Record the complete protected registration, including its saved environment, before later removal can use it.

Use `gentoo_install.py` for B05 and B06 through the shared Linux receipt lifecycle.
Check each installed runtime dependency before installation. Install only the exact candidate with `--oneshot` and `--nodeps`.
Disable binary package substitution and automatic configuration changes for this command.
Remove only the exact registered candidate with native unmerge. Preserve the selected package lists.
Check executable paths, process maps, and open descriptors before a change. Refuse a busy or unreadable inventory.
Restore the initial namespace before releasing the machine lock.

Use `gentoo_reconcile.py` only for a pending installation with a successful saved native result.
Prove that its original administrator process and native installer are absent.
Verify the original command, output digests, protected candidate, selected package lists, and complete installed registration.
Record the proven completion without repeating the installer. Report the original observer failure.
Retain ownership if any required proof is missing. These inert controls give no product qualification credit.

## NetBSD package controls

Use `netbsd_inputs.py` and `netbsd_context.py` to observe the native package context.
Discover the package and reference-count databases. Check their administrator ownership.
Bind the native package tools and external runtime files to their observed digests.
Match every package dependency to its exact registered owner.
Use the fixed native checksum command to read the protected OS sudo digest when the login user cannot read that file.

Use `netbsd_prepare.py` to seal the candidate under the active machine lock.
Use an administrator-controlled native Python with isolated standard-library imports.
Check the machine identity and native boot timespec before an administrator action.
Repeat the complete archive audit on the protected copy.
Create a private package configuration for this transaction. Disable repository searches in that configuration.
Preserve the global package configuration. Bind preparation and exact replay to one immutable request.

Use `netbsd_install.py` for B05 and B06 through the shared package receipt lifecycle.
Use `netbsd_mutation.py` to journal installation, inspection and restoration.
Refuse a new action when its recorded stage differs from the observed installation.
Retain the original worker, native child, and machine lock when an action is unresolved.
Do not repeat an installer after an observation deadline.

Use `netbsd_database.py` and `netbsd_state.py` to check the complete installed registration.
Match the native removal list to the audited payload. Refuse scripts, changed controls, and dependent packages.
Bind later removal to the original registration and private directory identities.
Use native `pmap` device and inode values to find memory mappings.
Use native `fstat` to find open files and working directories. NetBSD `fstat` has no `-m` option.
Refuse removal while a candidate file or directory is in use.
After native removal, retire only recorded empty private directories with matching inode identities.
Restore the initial namespace before releasing the machine lock.

Use `netbsd_storage.py` for the S01 storage comparison.
Observe native mounts, disk names, modules, vnode disks, and CGD devices.
Inspect each device node separately. Preserve nested native-child ownership after a timeout.
Compare module configuration without live reference counters.
These controls do not complete the filesystem or recovery qualification cases.

## OpenBSD package controls

Use `openbsd_inputs.py` and `openbsd_context.py` to bind the native package context.
Check the protected package tools, Perl interpreter, and complete native Perl module trees.
Match each runtime dependency to its exact installed owner and package path.
For a saved release, check the original [OpenBSD link inputs](../BUILD_AND_PACKAGING/packaging/bsd-packaging.md).
Use the input record only for the assigned package, machine and OS release.
Verify its size and digest before saving it in the round inventory.
A boot can change the loader, libc or libcrypto. Accept a change only
when the protected object archive and native runtime checks pass.
Require an exact runtime digest for every file without a matching record.
Use `openbsd_prepare.py` to seal the package under the active machine lock.
Keep its native `lurker-VERSION.tgz` filename. Bind exact preparation replay to the original request.
Use an administrator-controlled native Python with isolated standard-library imports.

Use `openbsd_native.py` for fixed native installation and removal commands.
Use a private temporary directory and a local package path for each transaction.
Permit the unsigned local candidate only for its installation command. Preserve global trust and repository settings.
Do not install missing dependencies, update packages, or remove other packages in this lifecycle.

Use `openbsd_database.py` and `openbsd_state.py` to inspect the complete installed registration.
Bind the inserted native source URL to the protected candidate.
Match `+REQUIRING` to the exact dependency owners. Refuse packages with dependents or changed controls.
Require native payload modes `0555` and `0444`. Bind private directories to their original device and inode values.
Match the native removal file list to the complete audited payload.
An installer exit code of zero does not prove a valid installation.

Use `openbsd_mutation.py` to journal installation, inspection and restoration.
Use `openbsd_install.py` to connect B05 and B06 to the shared package receipt lifecycle.
Check each request, stage, action result, and replay against its immutable transaction.
Preserve the original manual package selection. Retain ownership when a native action is unresolved.
Use native `procmap` device and inode values to find mapped files, including files with no open descriptor.
Use native `fstat` to find open descriptors and working directories.
For package removal and fixture retirement, restart the full process scan
at most once if `procmap` exits 1 with the exact invalid-address read error.
Check the PID, start time and command again. Keep the original file identities
and every reference already found. Check all live processes, including new
ones, and finish the descriptor and file identity checks. Any unresolved
mapping or identity change blocks removal and retains the lock.
Verify the current memory-map settings against the [host requirements](../ENVIRONMENT_SETUP/HOSTS.md).
Refuse removal while a candidate file or directory is in use.
After native removal, retire only recorded empty private directories with matching inode identities.
Restore the initial namespace before releasing the machine lock.
Use `openbsd_storage.py` for the native storage snapshots in S01.
Observe mounts, disk names and DUIDs, every vnode device node, and the fixed softraid controller.
Use `openbsd_smoke.py` for the shared CLI sequence and the complete storage comparison.
Retain the original native child identity when an observer times out.
These development controls do not complete filesystem, recovery, or full qualification cases.

## Proof for patched native components

Check the installed components against the [release requirements](../SPECS/DEVELOPMENT.md#delivery-of-patches-and-extensions).
Use the files on the host directly. No separate installer record is required.

Check the Linux filesystem helper and NetBSD private providers after B05,
before the first dependent case on each boot. Record the result with that case.
On Linux, look for `lurker-fs` in `/usr/lib/lurker/libexec/lurker/filesystems`
first. Then check `/usr/local/libexec`, `/usr/local/bin`,
`/usr/libexec` and `/usr/bin`. Select the first trusted executable. Record its
resolved path and SHA-256. If its protocol differs from `lurker-userspace-5`,
block the dependent cases. Do not select a later copy to get a passing probe.

The following `linux-ufs2` checks apply to the [experimental writer](../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths)
when an installable build enables it.
They describe the retained driver at `/usr/local/bin/fuse-ufs`.
Check root ownership of the protected files and match the executable SHA-256.
Read the proof beside the resolved executable or in the component directory
under `/srv/build/lurker/protected/`. A packaged directory can use its manifest
digest as a subdirectory name. Verify all files in a supplied package manifest.
Compare `lab-inputs.json` with the verified package's component manifest.
Match `binary_sha256`, the upstream source and the digests of
`retained-prerequisites.patch` and `fragment-boundary.patch`.

The installed FreeBSD guardian cases check
`/usr/local/sbin/lklfuse-host-guardian` and its protocol directly.
They do not require the [B03 source files](../BUILD_AND_PACKAGING/CHECKS.md#source-validation).

If the evidence is missing or mismatched, block only the dependent work.
Do not build or install a replacement driver.
