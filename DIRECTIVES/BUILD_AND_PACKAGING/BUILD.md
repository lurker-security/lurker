# Build and packaging

## Outcome

[Prepare the coordinator](../../tools/lurker-build/README.md#first-use).
Use the [command center](COMMAND_CENTER.md) for a detached launch or interactive inspection.
Run these examples from the repository root. Build reads `tools/lurker-build/conf/site.toml`
by default. Set `--repo` to the checkout that contains the product commit.
With all [eleven targets](../ENVIRONMENT_SETUP/INVENTORY.md#target-profiles) configured, this command starts a fresh build on each one.

```sh
./tools/lurker-build/lurker_build.py all --repo . --commit PRODUCT_COMMIT
```

For a subset, pass `--host debian` or repeat the option, for example
`--host debian --host freebsd`. Both `all` and `validate` default to every
configured host. Empty, unknown and duplicate selections fail before SSH.
The plan freezes the selection. Reports, collection, verification and
operation retries cover those same targets. A partial release does not
qualify as an eleven-target release.

Supply the inventory, prepared hosts, source repository and revision. Start one worker per target. Build one release
per target. Return verified native package files, a manifest, results and
logs. Finish without installation of Lurker, product tests or an operator
decision. Never call Setup or Test Suites. QA uses the package on its original target. A Build result gives no QA credit.

The coordinator prints the operation ID before dispatch. Its terminal display
shows host checks, build and package steps, elapsed time and host completion.
It prints errors, warnings and useful notes. Full command output stays in
the [detailed logs](../ENVIRONMENT_SETUP/OUTPUT.md). The final summary names
every host and gives the result for the whole operation. It names the owning
operation when a host lock blocks dispatch. After two minutes without a host
result it lists outstanding targets. On SIGTERM it saves a partial summary
and prints a reminder to use `collect` with the same site, then exits by signal.
It writes results and logs under `OUTPUT_ROOT/build/OPERATION_ID`. Save that directory.
If the coordinator stops, collect the original operation by ID. To reproduce its
HTML offline, use the saved results file.

```sh
./tools/lurker-build/lurker_build.py collect --operation OPERATION_ID
./tools/lurker-build/lurker_build.py report --results OUTPUT_ROOT/build/OPERATION_ID/results.json
```

`all` and `retry` create `OUTPUT_ROOT/packages/OPERATION_ID/`.
Use `./tools/lurker-test-suites/lurker_test.py all --build OPERATION_ID` to test that release.
Each worker publishes its own package there. The coordinator collects the set.
Use the default destination for QA. An explicit `--output` creates a separate
export directly under the coordinator package root. Automatic expiry excludes exports.

After collection, remove disposable uploads. After a verified release, remove
the private checkout, duplicate package and staging workspace. Keep the logs.
Order completed release operations by creation time and ID. A retry counts
as one release set. Source validation has no package and does not count.
Keep the newest `keep_builds` sets. Expire older Build records and their
packages on the workers first and the coordinator last. Defer cleanup of
uncollected, active or locked operations. Retry unavailable hosts on the
next collection. Keep each original host package while a retained retry or
unfinished QA run uses it. Leave shared caches and development files alone.

Collection uses the original destination. It does not launch a replacement release.
If upload stopped before launch intent was recorded, collection checks the original
request and machine, releases only the matching operation’s lock and reports the
interrupted target for retry. Each target
has 45 minutes from dispatch. The queue does not use that time. An explicit
collection can retrieve completed output for up to five minutes per target.
Replay returns the recorded verdict. Exit 1 indicates a failure. Exit 2
indicates incomplete work. Exit 64 indicates invalid input.

## Requirements

| Read | Use it for |
| --- | --- |
| [Independent tools](../TEST_SUITES/SCOPE.md#independent-tools) and [deterministic execution](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution) | Inputs, operation boundaries, unattended execution and replay. No model or agent may participate from command start through exit or recovery. |
| [Coordinator requirements](../ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements), [inventory](../ENVIRONMENT_SETUP/INVENTORY.md#site-file) and [host profiles](../ENVIRONMENT_SETUP/HOSTS.md) | SSH, passwordless sudo, native identity, host assignments and tools. Record additional coordinator requirements there. |
| [Package interface](packaging/package-interface.md) | The complete file exchange with QA. Implement one writer and one reader against these examples. |
| [Build checks](CHECKS.md) and [capacity estimates](CHECKS.md#build-stages-and-capacity) | Preserve the existing source, release and package checks. Separate them from installation. |
| [Development policy](../SPECS/DEVELOPMENT.md) and [cross-platform policy](../SPECS/CATALOGS/PLATFORMS.md) | Approved native backends, platform boundaries and builder restrictions. |

Keep one assignment per supported target. Use the assigned physical Mac for macOS. Operate only
inside the supplied SSH hosts. Never install prerequisites, repair a machine,
create or manage a VM, resize storage or change persistent host configuration.

## Select release inputs

Build freezes the selected coordinator profiles from `tools/lurker-build/conf/profiles/`
in the plan. Copy and review the [profile examples](../../tools/lurker-build/conf/examples/profiles/)
during setup. Older product commits with tracked profiles retain those requirements. Declare the runtime dependencies in the package.

Read [bundled inputs](../SPECS/DEVELOPMENT.md#dependency-versions) from
the dependency manifest at the selected product commit. Reuse existing
lockfiles such as `lurker/Cargo.lock` and Cryptomator's `dependencies.lock.json`
without duplicating their entries. Verify source and patch checksums before
building or reusing cached components. Build bundled engines from source.
Embed age and stage private engines where needed.

Include the source, patches and binaries for [extensions Lurker supplies](../SPECS/DEVELOPMENT.md#delivery-of-patches-and-extensions),
including experimental drivers and helpers built during Setup.

Build verifies installed Linux and FreeBSD filesystem helpers against its own
[builder hashes and guardian headers](../../tools/lurker-build/src/lurker_build/common/dependencies/host-builders.json).
When a host builder changes, review and pin its exact recipe before using its output.
Keep the Linux builder and source helper digests together. The release includes
the verified sources and notices.

## Build procedure

Keep the normal path short. Check the target, prepare one checkout,
compile once, package, verify, transfer and clean up. The CLI and interactive
clients share one coordinator. Client dependencies stay outside the worker
archive. Every rebuild requires an explicit request.

Use [the Build engine](../../tools/lurker-build/src/lurker_build/engine/) for orchestration,
[common/](../../tools/lurker-build/src/lurker_build/common/) for Build file
checks and [backends/](../../tools/lurker-build/src/backends/) and [packaging/](../../tools/lurker-build/src/packaging/) for native builders. Keep installation
in QA and provisioning in Setup. Keep the existing CLI and manifest format.

Keep site data, notes and output outside Git. Scripts alone run the operation.

### Continue an incomplete qualification

For each PASS, check the saved receipt, target, revision, size
and SHA-256 against the package. Reuse the original bytes. Recover a missing
manifest from verified records. Never rebuild a passing target to complete
a report, repeat QA or retry another target.

Collect outstanding results first. Retry only failed, blocked or interrupted
targets that still need a package. Confirm that prior work has stopped.
Reuse a verified completed stage when possible. Record the actual revision for each package.

Fix the reported cause. Run this command with the latest operation ID. Retry assigns a fresh destination.

```sh
./tools/lurker-build/lurker_build.py retry --operation OPERATION_ID --repo . --commit PRODUCT_COMMIT
```

Use the same package version. The command checks the earlier receipts,
logs and package bytes. It copies verified packages to the new destination
and records their original operation IDs and revisions. Only unfinished
targets get a new worker. If a passing package fails verification, recover
the original evidence before retrying. Use the new operation ID for
collection, verification and any subsequent retry.

### Platform requirements

| Target | Requirement | Check |
| --- | --- | --- |
| Physical Mac | In `engine/workspace.py` and `engine/prerequisites.py`, honor explicit tool paths. Include Homebrew's Rustup bin directory in discovery. Use the same Cargo and Rust compiler for the checks and the build. | With a minimal SSH PATH, find both tools under `/opt/homebrew/opt/rustup/bin`. A missing tool must block only this target. Show the paths checked. |
| Fedora | In `tools/lurker-build/src/backends/linux_private_elf.py`, identify the `zlib-ng-compat` RPM that owns the bundled library. Match its architecture and verify the `zlib-ng` notice against its source and version. Do not assume a package name returns one row. | Accept a valid x86_64 library with both x86_64 and i686 packages installed. Reject an unrelated or absent notice. |
| NetBSD | In `tools/lurker-build/src/packaging/build-bsd-package.py`, set the public build information file to mode `0644` before `pkg_create`. Keep the worker’s private `077` umask. | Verify that `+BUILD_INFO` has mode `0644` in the package. The audit must still reject `0600`. Keep private logs private. |

For Fedora, also check the Go runtime notices if the compiler RPM omits
them from `GOROOT`. Match the source RPM and architecture. Check the
installed notice bytes against the RPM file digests.

For Linux host libraries, check the ELF class, architecture and OS ABI.
If a 32-bit provider comes first, continue the search for the native provider.
Apply this rule to direct dependencies and libraries in JAR files. Reject an
incompatible bundled library. Require a compatible host provider for each
dependency declared external. Apply the [filesystem packaging rules](packaging/unix-packaging.md#filesystem-components)
to private helpers and their libraries.

On the physical Mac, honor the selected LLVM path. Keep compiled VeraCrypt
and wxWidgets objects separate when the compiler, architecture or SDK changes.
If a compiler fails before the DMG command starts, record the failed command
and its log. Retain the lock if the build could have attached a disk image
and the cleanup result is uncertain. Stage the prebuilt Cryptomator launcher
with mode `0755` before signing. Keep its private source permissions unchanged.

### Target deadline

For `./tools/lurker-build/lurker_build.py all`, start the target's clock at dispatch. Save its
absolute deadline. A queued host gets its own 45 minutes. The worker must
enforce the same limit if the coordinator disconnects.

- In `engine/plan.py`, `dispatch.py` and `worker.py`, use the same deadline
  for that target across SSH, preparation, compilation, packaging, verification
  and normal transfer. Pass only the time left to each operation. A reconnect,
  restart or stage change must never reset the clock.
- Apply the deadline inside the native builders. Keep shorter command limits where needed.
- At expiry, stop new work. Stop and reap only the processes that belong to
  this build, including child compilers. Bound cleanup. Report the timed-out
  stage as ERROR and preserve any earlier FAIL. Release the lock only after
  confirmed exit. If ownership or exit is uncertain, retain the lock and
  report the reason. Do not change shared QA timeout behavior.

**Check.** Use a fixed clock and a local child process. Exercise a stalled
transfer, a compiler with a child, a disconnected coordinator and a queued
host. Verify the original deadline, termination of owned work and survival
of unrelated processes. Check that other hosts finish independently.

### Publication and failure handling

- In `engine/collect.py`, `coordinator.py` and `report.py`, check the length
  and digest of each transfer. Publish the verified file by atomic rename.
  After each success, have one writer atomically replace `manifest.json`
  from verified local receipts in target ID order. Never wait for the last
  host to publish earlier successes. Exclude failed and partial packages.
- Use [adaptive polling](../TEST_SUITES/ROUND.md#adaptive-ssh-polling)
  per host. Preserve the operation ID, token, machine identity and deadline.
  After an interruption, reconcile verified files and receipts. Allow bounded
  retrieval of completed output after the deadline. Never repeat an uncertain
  launch or restart compilation. Show unresolved work and retained locks.
- Return the original redacted compiler or package audit error with the
  stage, exit status and relevant log. Include the actual prerequisite that
  failed. For insufficient storage, show the path, required bytes and
  available bytes. Stop the affected target and report BLOCKED.
- In `engine/verify.py`, keep the original build result intact. Show a
  separate unsuccessful verification verdict and reason if the package,
  receipt or log fails verification. Never present that verification as PASS.
- Write `results.json`, `report.html` and per-target logs under the operation
  directory. Print their paths and the package directory. For each target
  show the source and tool revisions, identity, stages, durations, first
  problem, log links, package path, size, SHA-256, cleanup and retained
  resources. Exclude credentials and private site contents.
- Use PASS for verified success, FAIL for a failed build or package check,
  BLOCKED for an unmet prerequisite and ERROR for automation or evidence
  errors. Preserve a failure if cleanup also fails. Return 1 for any FAIL,
  otherwise 2 for blocked, unresolved or erroneous work, otherwise 0.
  Return 64 for invalid invocation or global input.

**Check.** Use the existing local SSH substitute. Complete two transfers
concurrently while a third host stalls. Interrupt the coordinator and check
that both packages remain selectable. Interrupt between file and manifest
publication. Resume collection twice and verify identical entries and one
build per target. Drop a launch reply and interrupt a copy. Reject corrupt
bytes. Verify a failed native audit has a useful log. Alter a relocated
package and require a nonzero verification exit. Replay unchanged results
twice offline and compare the HTML bytes.

### Inputs and resource ownership

- Resolve the source revision once. Freeze the commit, tree, bundle,
  dependency manifest and lockfile digests, tool version, controls, packaging inputs and
  target list. Permit a local commit. Exclude uncommitted edits. Reject
  invalid global input or a nonempty destination before dispatch. In
  `engine/plan.py`, isolate missing platform assets to the targets that use
  them. A missing Mac asset must leave Unix builds available.
- Keep one detached worker per target within `parallel_hosts`. Honor
  `build_jobs`. Verify SSH identity, native OS, distribution, architecture,
  login and required privileges. Reject duplicate machines. Keep the host
  lock. Check space on each volume before allocation. Sum allocations on
  shared volumes. Never resize storage.
- Check the isolated checkout against the frozen source and check for
  changes before packaging. Preserve the developer’s clone.
- Check only the capabilities the selected builder uses. Record versions.
  Do not require a Setup receipt, exact installer inventory, desktop session
  or test devices. Keep the Linux `pkg-config` checks for `fuse`, `fuse3`,
  `xkbcommon`, `xkbcommon-x11`, `wayland-client` and `fontconfig`.
- Check VeraCrypt tools and libraries on FreeBSD and OpenBSD. Accept
  `llvm-readelf` only where the builder supports it. Gentoo bundle creation
  does not require `emerge`. On openSUSE, use the selected Go installation
  and package metadata to locate its license.
- Validate each native package format independently.
- Transfer redacted logs together per host with their names, digests and
  report links. After verified collection, remove only owned temporary
  checkouts and redundant copies.

**Check.** Exercise missing tools, a missing platform asset, low space,
duplicate hosts and a changed source bundle separately. Verify that unrelated
targets finish. Check that log transfer count does not grow with log count.
Confirm that cleanup leaves shared files and recovery evidence intact.

## Native checks to retain

Keep B01–B03 and R05 in explicit source validation only.
Preserve their applicability, assertions, skip rules and logs. For `all`,
run B04 and the applicable package creation and audit part of B05 once.
Verify the staged inventory independently. Compare the native package with
the staged inputs and distribution rules. Record each command, exit status,
duration and log digest. Leave installation, B06 and product tests to QA.

| Targets | Current files in `engine/` or `common/formats/` | Native procedure and checks |
| --- | --- | --- |
| All Unix targets | `release.py`, `unix_stage.py`, `staging_cleanup.py` | [Unix staging](packaging/unix-packaging.md) and [staging controls](CHECKS.md#unix-staging-controls). Remove only owned duplicate output. |
| Debian, Ubuntu | `deb_build.py`, `deb_package.py` | [DEB](packaging/unix-packaging.md#debian-and-ubuntu-packages). Verify payload, control data and desktop integration. |
| Arch Linux, Fedora, openSUSE Leap | `linux_build.py`, `arch_package.py`, `rpm_package.py` | [Linux packages](packaging/linux-native-packaging.md), [Arch checks](CHECKS.md#arch-package-controls) and [RPM checks](CHECKS.md#linux-rpm-controls). |
| Gentoo | `linux_build.py`, `gentoo_package.py` | [Portage](packaging/linux-native-packaging.md#gentoo-portage) and [bundle audit](CHECKS.md#gentoo-package-controls). Publish the verified local repository and prebuilt payload together. |
| FreeBSD, DragonFly BSD | `pkg_build.py`, `pkg_package.py` | [BSD packaging](packaging/bsd-packaging.md) and [PKG checks](CHECKS.md#unix-staging-controls). |
| NetBSD, OpenBSD | `bsd_build.py`, `netbsd_build.py`, `openbsd_build.py` | [NetBSD checks](CHECKS.md#netbsd-package-controls) and [OpenBSD checks](CHECKS.md#openbsd-package-controls). Keep each system's native metadata and dependencies. |
| Physical Mac | `macos_release.py`, `macos_pipeline.py`, `macos_dmg.py` | [Mac packaging](packaging/macos-backends.md) and [DMG audit](CHECKS.md#mac-release-controls). B04 already makes the DMG. Verify the detached private copy and signatures. Leave installation and product launch to QA. |

Preserve the [private runtime requirements](packaging/cryptomator.md),
applicable [BSD VeraCrypt rules](packaging/bsd-veracrypt.md), license files
and signing checks. Do not request signing credentials
interactively. Record any missing required signing input.

## Run source checks separately

Use this optional command on the prepared hosts. Wait for other operations
on the same hosts to finish first.

```sh
./tools/lurker-build/lurker_build.py validate --repo . --commit PRODUCT_COMMIT
```

The command checks out the selected commit. It runs B01, B02 and B03 on
all selected targets. It runs R05 on Linux and BSD. The stable DragonFly profile
omits Y03. See the [source check requirements](CHECKS.md#source-validation)
for native tools and source inputs.

The command prints the paths to the JSON and HTML
reports. Use `./tools/lurker-build/lurker_build.py collect --operation OPERATION_ID`
to resume collection. These checks can compile test binaries. They do not
create a release or a package manifest. Neither the release command nor
Test Suites runs these source checks.

## Verify a closed operation offline

Before QA, verify the packages against the build operation directory.
If you move the packages, include `manifest.json` and use the same relative paths.

```sh
./tools/lurker-build/lurker_build.py verify --operation-dir OUTPUT_ROOT/build/OPERATION_ID --packages ./relocated-packages > verification.json
```

The verifier compares the saved HTML with a new render in memory. It checks
the command logs, the number of release commands, the successful native
receipts and the package bytes. Read each host status and any
`verification_error`. A successful replay alone does not prove that all
targets built successfully. The command does not rebuild or replace files.

## Acceptance

Run the build script by absolute path from outside the checkout. Verify all
commands and worker assets. Apply the [independent execution rules](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution).
Require one verified native package per target across the original and retry
operations. Verify that retries start no release commands on passing targets.
Record the actual revision, package digest, native audit and command trace
per target. Require zero Lurker installations and zero QA operations.
Verify the relocated directory against its manifest. QA separately verifies
[the selected release](../TEST_SUITES/ROUND.md#run-the-native-acceptance-sequence).
