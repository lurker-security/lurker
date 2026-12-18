# Source, release and package checks

Use [Build](BUILD.md) for the checks below. Run source validation only
with `lurker-build validate`. A release uses `lurker-build all` or
`lurker-build retry` and ends with a verified
[package](packaging/package-interface.md). Test Suites owns
[installation and restoration](../TEST_SUITES/PACKAGE_INSTALLATION.md#what-needs-a-build).

## Source validation

| ID | Procedure | Required evidence |
| --- | --- | --- |
| B01 | Run `cargo check --manifest-path lurker/Cargo.toml --locked --workspace`. | All four workspace members compile on this host. Record the compiler, target triple and lockfile digest. |
| B02 | Run `cargo test --manifest-path lurker/Cargo.toml --locked --workspace`. | Record each test binary and its passed, failed and ignored counts. An ignored test has no native execution credit. |
| B03 | Run script unit tests from `tools/{build,environment,qa}/tests/scripts/` with the recipe Python. | Record each test name and outcome. Compare skips with the frozen OS-specific skip list. Fail an unexpected skip or an empty selection. |

On Linux and BSD, R05 runs `session_close::tests::timeout_leaves_worker_alive_to_complete`
in the checkout. Verify that the deadline expires while the worker is still
alive. Record the worker observation. The CLI reserves exit code 124 for
an unfinished close.

For B02 on DragonFly BSD, compile and verify the native process and mount
observer from the frozen source. Give only the workspace test command its
private observer directory. Keep the observer out of the stable package.
The stable DragonFly BSD profile excludes Y03 and the writable FUSE adapter.
For historical reference, the nine native adapter controls live in
`lurker/native/folder/gocryptfs/dragonfly/adapter_test.go`. Use the
[pinned Go inputs](../ENVIRONMENT_SETUP/HOSTS.md#dragonfly-native-go-component-inputs)
and [Y03 expectations](../TEST_SUITES/platforms/DRAGONFLYBSD.md).

For B03, record each test affected by a `setUpClass` or `setUpModule` error or skip.
Keep the setup identifier and reason with each affected test. Do not count an unstarted test as executed.
Check each skipped test ID against the frozen skip list. Continue independent classes after a setup error.
The `complete` field describes the test records. An error still fails B03. Require at least one executed test.

On macOS and the BSDs, use `script_test_environment()` to give B03 a private GNU `patch` command. Verify the native executable and its version as the build user. The macOS alias points to Homebrew and is never elevated.
Use `/opt/homebrew/bin/gpatch` on macOS, `/usr/pkg/bin/gpatch` on NetBSD and `/usr/local/bin/gpatch` on the other BSDs. Require administrator ownership on the BSDs and a completed GNU version probe on each host.
Verify its digest again before creating the case-local alias. Record the path and digest in case evidence.
Prepend only that private alias directory to the source-test PATH. Keep the host configuration unchanged.
Block B03 if this prerequisite is missing, unsafe, changed, or incomplete. Do not substitute BSD patch for GNU-only options.
Keep unknown setup and teardown errors visible. Do not replace earlier test results with them.

Run OpenBSD GNU-toolchain, memory, and timer checks on OpenBSD only.
When the OpenBSD checkout contains the LKL source tests, use `openbsd_script_inputs.py` to prepare their input files in B03. Verify the pinned LKL archive, glibc ELF header, and GNU bc 1.08.2 source before use. For each source, check the private host download cache by digest first. Copy an existing regular input into the case directory and verify its byte count and digest. Reject links, unsafe permissions and mismatches. Fetch missing inputs over HTTPS from the pinned origin.
Preserve the source archive's file times so that the GNU bc build can use its generated files. Build the calculator in the private case directory and record its digest. Give those three inputs to the Python source checks. If preparation fails, block B03 and continue independent cases.
Run retained FreeBSD Cryptomator ABI and source checks on FreeBSD only.
Freeze their individual skip IDs for the other hosts. Give skipped checks no execution credit.
Keep missing inputs and failed checks on their assigned host visible as failures or blocks.

For the FreeBSD B03 guardian source checks, match `kernel-inputs.json` in
`freebsd-guardian` to the executable and `host-tool.json`. Verify the source
and generated headers before use. Read the proof beside the resolved executable
or under `/usr/local/share/lurker-lab/freebsd-guardian/`. Check root ownership,
the executable SHA-256 and all files in a supplied package manifest. A packaged
directory can use its manifest digest as a subdirectory name. Block only the
dependent work if the proof is missing or mismatched. Leave the driver unchanged.

### Native development scripts

The inactive DragonFly Y03 recipe uses `freeze.py` and `build.py` in
`tools/build/backends/dragonfly/`. The native adapter, patches,
ABI probe and Go tests stay in `lurker/native/folder/gocryptfs/dragonfly/`.

The separate OpenBSD checks in `tools/environment/scripts/openbsd/`
use an unprivileged login. Give `run-controls.py` and `build-flush-host.py`
the adapted LKL source directory with `--baseline`, the expected SHA-256 of
`tools/lkl/liblkl.a` with `--library-sha256`, and a new `--output` directory.
For `run-controls.py`, select one or more of `caller,abi,credential,disk,shutdown`
with `--controls`. The credential check needs a supplementary group.
These checks run separately from B03 and installed package QA.

## Release and package creation

| ID | Procedure | Required evidence |
| --- | --- | --- |
| B04 | Build the full release with all applicable private backends. | Record the CLI, helper, desktop, private engines, native dependencies, notices and source digests. Match each file against the build manifest. |

Verify both public programs, the helper, desktop integration, private engines,
the private Java runtime where applicable, manifests, dependencies and permissions.
Record the signing status and signer identity on macOS.

For FreeBSD and OpenBSD B04 with VeraCrypt selected, use `build/prerequisites.py` before the product builder.
Check the required native tools and record their paths and digests. Use native `pkg-config` to check `fuse` and `libpcsclite`.
Block B04 for a missing prerequisite. Report a timed-out release probe as ERROR.
Stop its process group. Retain the host lock if you cannot confirm exit.
Do not install packages during this check. These observations give no product acceptance credit.
Run `tests/build/test_prerequisites.py` and `tests/build/test_build_worker.py` for missing tools, missing libraries, successful probes, unrelated selections, and timeout handling.

For B05 on Unix, create and audit the native package from the verified stage.
On macOS, B04 creates and audits the DMG. Publish the verified artifact and
record its identity and digest before installation. The QA B05 result is separate.

## Build stages and capacity

Use the paths for each stage in [the build worker](../../tools/build/src/lurker_lab/build/workspace.py).
Add the allocations on each filesystem and reserve another 256 MiB per filesystem.
These estimates control admission and do not establish measured peaks.

| Stage | Additional allocation estimate |
| --- | --- |
| Checkout | Source 1 GiB; results 128 MiB. |
| B01, B02, R05 | Cargo target up to 8 GiB total; Cargo downloads 1 GiB; other work 256 MiB; temporary files 64 MiB; results 64 MiB. |
| B03 | Work 512 MiB; temporary files 256 MiB; results 128 MiB. |
| Y03 | Work 1 GiB and temporary files 64 MiB. |
| B04 | Cargo target up to 4 GiB total; Cargo downloads 1 GiB; native cache growth 6 GiB; other work 1 GiB; temporary files 1 GiB; results 512 MiB. |
| B05 packaging | Work 2 GiB, temporary files 256 MiB and results 256 MiB. |

Source validation and release builds use separate jobs. Each job owns its Cargo target.
The independent builder budgets the full Cargo target estimate at each applicable stage. It does not subtract files already allocated in the target.
Use the selected Cargo cache path.
If checkout space is unavailable, block execution before checkout and publish all planned receipts.

## Build cleanup

After all cases finish, remove only that worker's remaining disposable `cargo-target` directory.
Require a private job directory and closed native resources before removal.
After a verified release transfer, remove the matching private Build checkout, duplicate package, staging files and private work directory. Keep the published package and logs.
Do not touch the developer's checkout or a checkout you cannot identify.
Do not follow a target symlink or remove a target with an unverified owner.
Write the retirement observation in the host evidence. Retain the machine lock if removal cannot be verified.

After Unix B04 verifies the full staging archive, publish a separate archive in
the case evidence. Use this published archive for native packaging. Then remove
only the duplicate builder output in that case's private work directory.
Verify that both archives have the recorded digest before removal. Accept only
an owned staging directory or the native publisher's private staging link and
container. Do not follow links in the payload. Record the removal result in
the case evidence. Fail cleanup and retain the machine lock if removal cannot
be verified. This procedure does not apply to the macOS release adapter.

## Unix staging controls

Run `python -m unittest discover -s tools/build/tests/scripts -p test_stage_unix.py` on the target. Cover external symlinks, traversal, special files, internal runtime links, source/binary identity, missing runtimes, dependency failure and competing publication. Verify FreeBSD ships the dormant shutdown materials at their expected package paths.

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

Use `tools/build/src/lurker_lab/build/macos_release.py` for B04.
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

Use inert compiler and image fixtures for tool controls.
These controls do not qualify Lurker or its encryption backends.

## Linux file-vault development checks

Run `tools/build/checks/test-linux-userspace.sh --luks1` and
`tools/build/checks/test-linux-userspace.sh --luks2` separately as the
assigned login user on disposable guests. Set `LURKER_USERSPACE_DIR`
to the private provider directory and `LURKER_FILESYSTEM_HELPER` to
the verified host worker. On guests without a login runtime directory,
set `XDG_RUNTIME_DIR` to the absolute path of an assigned private test
directory owned by the test account with permissions 0700. The script
rejects links and shared runtime directories. The development control uses a new
private test directory and Btrfs image. It runs all three ciphers with a
passphrase and a binary keyfile, and checks each published header with
stock cryptsetup after the final close. It checks
creation, raw open, source locking, mount, synced application writes,
clean close, persistence on a fresh mount and release of the test journal.
A failed test can retain a directory for inspection. Never remove it while
the authority or state of a mount is uncertain. The test supplies no
installed-package credit and has no product policy override.

## Linux RPM controls

Use `build/linux_build.py` and `common/rpm_package.py` for the Fedora and openSUSE build and audit stage of B05.
Compare the native RPM header and CPIO payload with the verified staging files and frozen integration assets.
Check the package identity, architecture, release, runtime dependencies, and compiled glibc floor.
Reject scriptlets, verification hooks, triggers, extra paths, special files, capabilities, and changed payload bytes.
Read the CPIO stream without extracting it. Resolve each symbolic link within the payload.

## Arch package controls

Use `build/linux_build.py` and `common/arch_package.py` for native Arch packaging. Run makepkg as the login user.
Read the package through the native zstd tool. Do not extract its members during inspection.
Match file bytes, links, permissions, metadata, dependencies, and mtree records to the verified stage and frozen assets.
Reject install scripts, extra files, special files, unsafe attributes, and inconsistent mtree records.

## Gentoo package controls

Use `build/linux_build.py` and `common/gentoo_package.py` to build and audit the repository bundle as the login user.
Check both archive layers without executing the ebuild or extracting payload members.
Match the exact repository controls and ebuild to the fixed recipe.
Match the distfile length, BLAKE2B, SHA-512, file bytes, links, and permissions to the verified inputs.

## NetBSD package controls

Use `netbsd_build.py` to build the native package from the verified staging archive.
Use `netbsd_package.py` to inspect every archive member without extraction.
Match the complete file set, SHA-256 digests, permissions, internal links, and native MD5 metadata.
Check the complete compressed stream, including its end records.
Admit only the four fixed package controls. Refuse scripts and executable packing-list directives.

## OpenBSD package controls

Use `openbsd_build.py` to build the native package from the verified staging archive.
Use `openbsd_package.py` to inspect the complete compressed stream without extraction.
Match every payload file, SHA-256 digest, native permission, internal link, and packing-list record.
Admit only `+CONTENTS` and `+DESC` in the archive. Refuse scripts and executable directives.
