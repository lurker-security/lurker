# Native build and installation cases

Select the work by its objective. A **release** under test is the exact native package and the verified files that it installs. Record the package SHA-256. Use one verified installation per target for the selected product cases.

## What needs a build

| Objective | Required work per target |
| --- | --- |
| Test an existing release, add cases, or repeat a test | Use the original verified native package. Verify a matching installation in place. If installation is necessary, install the saved bytes once before the first case. Run zero B01–B06 cases and zero Lurker builds. |
| Produce a new candidate or qualify the native build and installation process | Run B01–B03 for the source checks. Schedule one B04 release build and one B05 packaging and installation case per target in this build run. On macOS, B04 also makes the DMG. B05 verifies the DMG and installs the app. Use the verified installation for all selected product cases. After the cases, run B06 once to test removal and reinstallation with the same package bytes. Give each B-case its own receipt. |

Count B04 separately from other compilation. B01 and B02 can compile product source for tests. A product case can compile a native test probe to observe the host. The probe is a test tool.

### Test workspace

The developer who prepares the host can run the tests on that same host.
Require Git for each new test round, including a repeat with a saved package.
On each selected host, make one detached checkout of the recorded product commit
for the whole round. Use it for the verified scripts and other inputs.
Reuse the checkout across cases and when resuming the same round.
A saved-package run skips source tests and builds no Lurker executable or package.
Installing the saved bytes adds zero release builds.

For a normal vault case, create a vault, mount it, write data, close it, reopen it, and verify the data. For a full-storage or worker-crash case, start with a separate disposable fixture. Commit known data, apply the fault to that fixture, and verify the committed data after recovery. Keep the release fixed across these cases. Recover or retire a damaged fixture before reusing its resources. If a fault damages the installation, restore it from the same verified package. Stop affected cases when safe recovery or the installed file check fails.

## Candidate reuse across runs

Use one verified native package per candidate and target profile. Share its installation among all selected cases on that host. For later runs, keep the same package and use fresh fixtures for independent cases. A crash or a full fixture can require recovery of that fixture. A new case, a retry, or a change to a test script alone requires zero new Lurker builds.

Use the same package digest for all installed product cases in the producing run and all later runs of that release on a compatible target. A new suite revision, case selection, fixture, or test report leaves the package identity the same. Use the [saved-candidate command](ROUND.md#test-an-existing-candidate) for these later runs and the [native reuse acceptance checks](IMPLEMENTATION_PLAN.md#native-acceptance-for-reuse) to qualify the workflow on each target.

1. Keep the candidate manifest in the verified producing archive with the native package (or Mac DMG) and its build and installation records. Keep this archive outside temporary build and test directories. Record the product commit and tree, target OS release and architecture, build profile and inputs, package SHA-256, and the installed file manifest. Identify the producing run and host. Retain the package when B06 restores the initial installation.
2. For a later test run, select that package explicitly. Check its bytes against the trusted producing record and the requested product and target. Check the current host and the runtime prerequisites for the selected cases. Record the current suite revision independently. A version string, Git commit or matching CLI alone cannot identify the complete installed release.
3. Under the host lock, verify an existing installation against the recorded package manifest. Include the CLI, helper, private backends and any other files required by the package profile. Apply the native ownership, permissions and signature checks that protect execution. If installation is needed, use the verified package and the existing native install and restore procedure. Preserve a matching pre-existing installation. Restore any package state changed by the run after the cases release their resources.
4. If package identity, installed state or target compatibility cannot be verified, stop the affected cases and record the reason. Match the assigned platform, OS, Linux distribution where applicable, and architecture. Record the producing and current kernel releases. A release change between runs alone does not prevent package reuse. Keep the native package checks, including Arch metadata and runtime dependencies. Check the current boot and the kernel capabilities needed by each case. Never substitute a local executable, select a different package, or silently rebuild. Reserve disk space for the operations actually selected. Apply the release-build space estimate only when a release build will run.
5. Request a fresh build when you need a candidate for a new product revision, target or build configuration, or when you need to test the build process itself. If the original package is unavailable, stop the test of that release and recover the verified package. If you choose to build a replacement, record it as a new candidate. A rebuild of the same source can produce different files.

## Build stages and capacity

Measure free space before checkout and before each case. Use the paths for that stage.
Add the additional allocations for paths on the same filesystem. Add one 256 MiB reserve per filesystem.
Do not reserve the full round before an independent case can run.

| Stage | Additional allocation estimate |
| --- | --- |
| Checkout | Source 1 GiB; results 128 MiB. |
| B01, B02 | Cargo target up to 8 GiB total; Cargo downloads 1 GiB; other work 256 MiB; temporary files 64 MiB; results 64 MiB. |
| B03 | Work 512 MiB; temporary files 256 MiB; results 128 MiB. |
| B04 | Cargo target up to 4 GiB total; Cargo downloads 1 GiB; native cache growth 6 GiB; other work 1 GiB; temporary files 1 GiB; results 512 MiB. |
| B05 | Work 2 GiB; temporary files 256 MiB; results 256 MiB; installation 1 GiB; package records 64 MiB. Add 64 MiB for Linux desktop integration and 16 MiB for Linux launchers. |
| E11 | Work 2 GiB; temporary files 64 MiB; results 64 MiB. |
| X11 S05 | Work 256 MiB; private temporary files 64 MiB; native X11 global temporary files 64 MiB; results 64 MiB. |
| macOS V01 virtual GPT | Work 768 MiB for the fixture image; temporary files 64 MiB; results 64 MiB. |
| Other executable cases | Work 256 MiB; temporary files 64 MiB; results 64 MiB. |
| B06 | Record the free-space observation. Do not block final restoration because of low space. |

Count existing owned Cargo target blocks against the total target estimate.
Count a hard-linked file once. Do not follow symbolic links. Block the affected build if this count is unavailable.
Use the selected Cargo cache path and the native installation prefix.
Use one short, private `TMPDIR` per host and round, including saved-package runs.
Resolve `/var/tmp` before allocation. Accept `/var/tmp`, `/tmp` or `/private/var/tmp` as the resolved parent.
Create `ll-*` there as the test account with mode `0700`. Record its real path.
If the worker cannot allocate or verify the directory, block the host before checkout.
Keep this path short. A long round path can exceed the native Unix socket address limit in source tests.
Record its path, device, inode, and owner in the worker journal and host evidence.
Measure the temporary directory's actual filesystem before each case.
After all owned native resources close, remove only that same private directory and record the result.
Preserve it and retain the machine lock if its identity or removal is unverified.
For X11 S05, also measure global `/tmp`. Native X servers can write compiled keyboard files there despite `TMPDIR`.

If checkout space is unavailable, block execution before checkout and publish all planned receipts.
If a case budget does not fit, block that case and continue independent cases.
Keep its capacity observation in the case evidence. Keep failed assertions as failures.
These are admission estimates. They do not establish measured peaks or replace runtime space limits.

Before B04, remove the closed worker's source-test Cargo target. This prevents debug and release output from accumulating together.
Block B04 and retain the lock if removal cannot be verified. Do not repeat uncertain removal.
After verified removal, a failed capacity check can wait up to ten seconds for space reclamation.
Keep each capacity observation. Stop at the round deadline. Use the original allocation budget and reserve.
Do not repeat removal or wait after an absent, failed, or unverified removal. Block B04 if capacity remains insufficient.
Use `capacity_settling.py` and `test_capacity_settling.py` for this bounded observation.

For FreeBSD and OpenBSD B04 with VeraCrypt selected, use `bsd_build_prerequisites.py` before the product builder.
Check the required native tools and record their paths and digests. Use native `pkg-config` to check `fuse` and `libpcsclite`.
Block B04 for a missing prerequisite. Keep the probe log. A timed-out probe remains a failed operation and retains its process.
Do not install packages during this check. These observations give no product acceptance credit.
Run `test_bsd_build_prerequisites.py` for missing tools, missing libraries, successful probes, unrelated selections, and timeout handling.

After all cases finish, remove only that worker's remaining disposable `cargo-target` directory.
Require a private job directory and closed native resources before removal.
Keep the source checkout, case journals, staged artifacts, package evidence, and reports.
Do not follow a target symlink or remove a target with an unverified owner.
Write the retirement observation in the host evidence. Retain the machine lock if removal cannot be verified.

After Unix B04 verifies the full staging archive, publish a separate archive in
the case evidence. Use this published archive for native packaging. Then remove
only the duplicate builder output in that case's private work directory.
Verify that both archives have the recorded digest before removal. Accept only
an owned staging directory or the native publisher's private staging link and
container. Do not follow links in the payload. Keep the published archive,
source, logs, caches, case journals, and reports. Record the removal result in
the case evidence. Fail cleanup and retain the machine lock if removal cannot
be verified. This procedure does not apply to the macOS release adapter.

| ID | Procedure | Required evidence |
| --- | --- | --- |
| B01 | Run `cargo check --locked --workspace`. | All four workspace members compile on this host. Record the compiler, target triple and lockfile digest. |
| B02 | Run `cargo test --locked --workspace`. | Record each test binary and its passed, failed and ignored counts. An ignored test has no native execution credit. |
| B03 | Run `python -m unittest discover -s scripts/tests` with the recipe Python. | Record each test name and outcome. Compare skips with the frozen OS-specific skip list. Fail an unexpected skip or an empty selection. |
| B04 | Build the full release with all applicable private backends. | Record the CLI, helper, desktop, private engines, native dependencies, notices and source digests. Match each file against the build manifest. |
| B05 | Make the native distribution artifact from B04, or use the DMG that B04 made on macOS. Install it through the target profile. | Record the package identity, digest, installation prefix and file owners. Match the installed executable bytes to the candidate. |
| B06 | Remove the candidate after product tests. Install the same artifact again. | Verify that owned package files disappear on removal. Verify the reinstalled digests. Restore the initial installation state after the check. |

For B03, record each test affected by a `setUpClass` or `setUpModule` error or skip.
Keep the setup identifier and reason with each affected test. Do not count an unstarted test as executed.
Check each skipped test ID against the frozen skip list. Continue independent classes after a setup error.
The `complete` field describes the test records. An error still fails B03. Require at least one executed test.

On FreeBSD, use `script_test_environment()` to give B03 a private `patch` command.
Require the protected `/usr/local/bin/gpatch` executable and a completed GNU version probe.
Verify its digest again before creating the case-local alias. Record the path and digest in case evidence.
Prepend only that private alias directory to the source-test PATH. Keep the host configuration unchanged.
Block B03 if this prerequisite is missing, unsafe, changed, or incomplete. Do not substitute BSD patch for GNU-only options.
Keep unknown setup and teardown errors visible. Do not replace earlier test results with them.

Run OpenBSD GNU-toolchain, memory, and timer checks on OpenBSD only.
When the OpenBSD checkout contains the LKL source tests, use `openbsd_script_inputs.py` to prepare their input files in B03. Verify the pinned LKL archive, glibc ELF header, and GNU bc 1.08.2 source before use. Preserve the source archive's file times so that the GNU bc build can use its generated files. Build the calculator in the private case directory and record its digest. Give those three inputs to the Python source checks. If preparation fails, block B03 and continue independent cases.
Run retained FreeBSD Cryptomator ABI and source checks on FreeBSD only.
Freeze their individual skip IDs for the other hosts. Give skipped checks no execution credit.
Keep missing inputs and failed checks on their assigned host visible as failures or blocks.

Use the [environment and package specifications](../ENVIRONMENT_SETUP/README.md) to produce the native artifact. Verify the two public programs, helper, desktop integration, private engines, private Java runtime where applicable, manifests, dependencies and permissions. On macOS run the copied app after detaching the DMG. Record signing status and signer identity. Use administrator-controlled paths for elevated operations and clear build-time overrides.


## Unix staging controls

Run `python -m unittest discover -s scripts/tests -p test_stage_unix.py` on the target. Cover external symlinks, traversal, special files, internal runtime links, source/binary identity, missing runtimes, dependency failure and competing publication. Verify FreeBSD ships the dormant shutdown materials at their expected package paths.

For FreeBSD, admit `/libexec/ld-elf.so.1` as an external native dependency.
Require that exact original and resolved path. Check administrator ownership, parent permissions, and the recorded digest.
Do not admit a caller alias or the rest of `/libexec`. Run the native loader control in `test_unix_stage.py`.
Use the FreeBSD runtime linker specification:
https://man.freebsd.org/cgi/man.cgi?manpath=FreeBSD+15.0-RELEASE&query=rtld&sektion=1

For native FreeBSD and DragonFly PKG files, accept symlink modes 0700, 0755, and 0777 with zero payload bytes.
Require root/wheel ownership, the exact declared target, and matching checksums and manifest permissions.
Reject other modes, special bits, hard links, and targets outside the package.
Run `test_pkg_package.py` with a private 0077 umask. FreeBSD applies the umask when it creates a symlink:
https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/kern/vfs_syscalls.c

Verify native PKG shared-library declarations with `elf_library_names()`.
Read the AMD64 ELF bytes without loading or executing them. Bound each ELF file to 512 MiB, its program headers to 1024,
its dynamic entries to 65536, its string table to 16 MiB, and each library name to 255 bytes.
Require one file-backed string-table mapping. Reject missing terminators, duplicate string metadata, and path names.
Compute provided libraries from `DT_SONAME`. Compute required libraries from `DT_NEEDED`, excluding provided libraries.
Require exact `shlibs_provided` and `shlibs_required` sets after the payload digests match the independent staged files.
Reject missing, extra, duplicate, or invalid declarations. Keep both package manifests consistent.
Embed the same reader in the administrator verifier. Run `test_elf_libraries.py`, `test_pkg_package.py`, and `test_pkg_program.py`.

## Mac release controls

Use the native Mac adapter in `tools/lurker-lab/src/lurker_lab/suites/macos_release.py` for B04.
Freeze the license, icon source, DMG background, and native launcher source before SSH dispatch.
Check the installed `ds-store` and `mac-alias` versions and imports with the selected Python. Verify their file digests again before packaging. Missing DMG tools block the build only.
Keep Cargo output and backend caches outside the detached product checkout.

Record each native build command, child identity, exit status, and log digest.
Before packaging, record the three Rust products and all selected private backends.
Check source pins, patches, backend manifests, and license files without importing product build modules.
Seal this input manifest before the DMG builder starts.

Attach the candidate read-only at a private mount point.
Bind the image path, device inventory, mount point, and volume UUIDs to this operation.
Check the complete app inventory against the sealed inputs.
Compare native sections across stripping and signing.
Resolve private libraries within the app and reject developer library paths.
Check the app metadata, signatures, signer identity, and distribution resources.
Record Finder metadata bytes; this does not give interactive installer credit.

Copy the audited app, then detach only the identified virtual disk with the ordinary native command.
Verify the copied app signature after detach.
Confirm that the original attachment inventory is restored.
Publish the verified DMG without replacing earlier evidence.
Keep the machine lock if build ownership or attachment cleanup is uncertain.

Run positive integration controls only on the shared Mac.
Run malformed-input and ownership rejection controls on a disposable host.
Use inert compiler and image fixtures for tool controls.
These controls do not qualify Lurker or its encryption backends.
B05 and B06 must verify an administrator-owned app copy before installed product cases receive credit.
Preserve the shared Mac's existing application, global commands, drivers, settings, and boot session.

For B05, use `macos_install.py` to prepare a protected app reference from the detached B04 copy.
Bind the reference to the DMG digest, complete file inventory, source commit, and host lock.
Use the native Apple Python from an administrator-controlled path for privileged steps.
Do not run the user SDK interpreter or product code as root.

Install the candidate under `/usr/local/share/lurker-lab/macos-apps/TRANSACTION/Lurker.app`.
Keep the reference under the protected `macos-app-inputs/TRANSACTION/` directory.
Preserve existing app bundles and global CLI paths. Record their complete state before the first copy.
Verify all installed bytes, links, owners, modes, and signatures before publication.
Before each installed case, verify the complete app again and bind its CLI path to the active transaction.
Run the CLI as the login user with a private home and temporary directory.

For B06, check native executable, mapped-file, and open-file references before removal.
Remove only the owned candidate. Reinstall the same reference, verify it, and restore the initial absence of the candidate.
Record each action intent, child identity, and terminal result in the protected transaction journal.
Replay a completed attempt from its saved result. Retain the lock for an unresolved attempt.
Do not terminate a live process to remove an app. Keep the protected input reference as an audit artifact.

The Mac S01 recipe runs only `--help`. It does not run the unknown-subcommand check.
Compare native disk, APFS store, mounted snapshot, mount point, and image identities before and after execution.
Preserve physical geometry. Exclude APFS usage counters from this topology comparison.
Block before product execution if the initial native inventory is unavailable.
Fail a retained observer deadline or a changed final inventory through the predefined assertions.
The Mac E01 recipe uses the correct credential round trip only.

## Linux RPM controls

Use `rpm_build.py` for the Fedora and openSUSE build and audit stage of B05.
Compare the native RPM header and CPIO payload with the verified staging files and frozen integration assets.
Check the package identity, architecture, release, runtime dependencies, and compiled glibc floor.
Reject scriptlets, verification hooks, triggers, extra paths, special files, capabilities, and changed payload bytes.
Read the CPIO stream without extracting it. Resolve each symbolic link within the payload.

Use the fixed OS-Python program for administrator preparation.
Bind the transaction to the active machine lock, native distribution, boot, source commit, and artifact digest.
Use the native RPM database at `/usr/lib/sysimage/rpm` on these two profiles.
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

Use `rpm_install.py` for RPM installation and the B06 lifecycle.
Install only the protected local candidate after its administrator audit.
Use the signature exception on that command only. Keep native digest checks and the independent SHA-256 checks.
Do not change the host signature policy. Suppress package scripts and triggers for this controlled transaction.
Before removal, match the installed RPM header and complete payload to the admitted candidate.
An existing package with the same name and different files cannot satisfy this check.
Record the action request, native child, result, and lifecycle stage before the next action.
Replay a completed attempt from its saved result. Retain ownership of an unresolved attempt.
After removal, reinstall the same artifact and verify its bytes and administrator ownership.
Restore the initial namespace absence before the worker releases the machine lock.

## Arch package controls

Use `arch_build.py` for native Arch packaging. Run makepkg as the login user.
Read the package through the native zstd tool. Do not extract its members during inspection.
Match file bytes, links, permissions, metadata, dependencies, and mtree records to the verified stage and frozen assets.
Reject install scripts, extra files, special files, unsafe attributes, and inconsistent mtree records.

Use `arch_install.py` for B05 and B06.
Prepare a protected artifact under the active machine lock with the native OS Python.
Use a private pacman configuration for this transaction. Keep the host configuration unchanged.
Permit the unsigned local candidate only after its independent administrator audit.
Use the system package database. Check installed dependencies before installation.
Before removal, compare the local registration and complete native file list with the audited archive.
Reject unexpected install scripts, backup actions, or removal paths.
Check executable paths, process maps, and open descriptors before each change.
Preserve every action intent, child identity, terminal result, and replay record.
Restore the initial namespace absence before releasing the lock.

## Gentoo package controls

Use `gentoo_build.py` to build and audit the repository bundle as the login user.
Check both archive layers without executing the ebuild or extracting payload members.
Match the exact repository controls and ebuild to the fixed recipe.
Match the distfile length, BLAKE2B, SHA-512, file bytes, links, and permissions to the verified inputs.

Use `gentoo_prepare.py` to make the protected candidate reference under the active machine lock.
Repeat the independent audit with the native OS Python.
Publish only the verified repository controls and distfile in that reference.
Set the repository list for each native Portage process. Preserve the host configuration and selected package lists.
Use a private download and build directory for each transaction. Permit access through the native non-login Portage service account.
Bind each preparation to its immutable claim. Replay its saved result only after checking the protected reference again.
Retain ownership when a native child or preparation intent remains unresolved.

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
Reinstall the same artifact and restore the initial namespace before releasing the machine lock.

Use `gentoo_reconcile.py` only for a pending installation with a successful saved native result.
Prove that its original administrator process and native installer are absent.
Verify the original command, output digests, protected candidate, selected package lists, and complete installed registration.
Record the proven completion without repeating the installer. Preserve the original observer failure and its evidence.
Retain ownership if any required proof is missing. These inert controls give no product qualification credit.

## NetBSD package controls

Use `netbsd_build.py` to build the native package from the verified staging archive.
Use `netbsd_package.py` to inspect every archive member without extraction.
Match the complete file set, SHA-256 digests, permissions, internal links, and native MD5 metadata.
Check the complete compressed stream, including its end records.
Admit only the four fixed package controls. Refuse scripts and executable packing-list directives.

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
Use `netbsd_mutation.py` to journal installation, inspection, removal, reinstallation, and restoration.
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
Compare module configuration without live reference counters. Retain those counters in the raw journal.
These controls do not complete the filesystem, device, desktop, or recovery qualification cases.

## OpenBSD package controls

Use `openbsd_build.py` to build the native package from the verified staging archive.
Use `openbsd_package.py` to inspect the complete compressed stream without extraction.
Match every payload file, SHA-256 digest, native permission, internal link, and packing-list record.
Admit only `+CONTENTS` and `+DESC` in the archive. Refuse scripts and executable directives.

Use `openbsd_inputs.py` and `openbsd_context.py` to bind the native package context.
Check the protected package tools, Perl interpreter, and complete native Perl module trees.
Match each runtime dependency to its exact installed owner and package path.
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

Use `openbsd_mutation.py` to journal installation, inspection, removal, reinstallation, and restoration.
Use `openbsd_install.py` to connect B05 and B06 to the shared package receipt lifecycle.
Check each request, stage, action result, and replay against its immutable transaction.
Preserve the original manual package selection. Retain ownership when a native action is unresolved.
Use native `procmap` device and inode values to find mapped files, including files with no open descriptor.
Use native `fstat` to find open descriptors and working directories.
Verify the current memory-map settings against the [host requirements](../ENVIRONMENT_SETUP/HOSTS.md).
Refuse removal while a candidate file or directory is in use.
After native removal, retire only recorded empty private directories with matching inode identities.
Restore the initial namespace before releasing the machine lock.
Use `openbsd_storage.py` for the native storage snapshots in S01.
Observe mounts, disk names and DUIDs, every vnode device node, and the fixed softraid controller.
Use `openbsd_smoke.py` for the shared CLI sequence and the complete storage comparison.
Retain the original native child identity when an observer times out.
These development controls do not complete filesystem, device, desktop, recovery, or full qualification cases.

## Proof for patched native components

The same developer can prepare the host and run the suite. Check the files
on the host directly. Do not require a separate installer record.

For the Linux userspace filesystem helper, follow Lurker's installed search
order. Look for `lurker-fs` in `/usr/local/libexec`, `/usr/local/bin`,
`/usr/libexec` and `/usr/bin`. Select the first trusted executable. Record its
resolved path and SHA-256. If its protocol differs from `lurker-userspace-5`,
block the dependent cases. Do not select a later copy to get a passing probe.

Two checks need build inputs for a specific executable. Verify root ownership
of the protected files and match the executable SHA-256.
Read the proof beside the resolved executable or in the component directory
under `/usr/local/share/lurker-lab/`. A packaged directory can use its manifest
digest as a subdirectory name. Verify all files in a supplied package manifest.

- For `linux-ufs2`, verify the patched driver at `/usr/local/bin/fuse-ufs`.
  Check `lab-inputs.json` for `binary_sha256` and the pinned
  upstream input. Verify both `retained-prerequisites.patch` and
  `fragment-boundary.patch` against the reviewed digests.
- For the FreeBSD B03 guardian source checks, match `kernel-inputs.json` in
  `freebsd-guardian` to the executable and `host-tool.json`. Verify the source
  and generated headers before use. The installed guardian cases check
  `/usr/local/sbin/lklfuse-host-guardian` and its protocol directly. They
  do not require the B03 source files.

If the evidence is missing or mismatched, block only the dependent work.
Do not build or install a replacement driver.
