# Build and Packaging implementation plan

## Outcome

Install [lurker-lab](../../tools/lurker-lab/) on the coordinator.
Use a new or empty package directory. The command is available for
verification. The command below starts a fresh build on all eleven targets.

```sh
lurker-build all --config site.toml --repo ./lurker --commit PRODUCT_COMMIT --output ./packages
```

The operator supplies the inventory, prepared hosts, source repository,
revision and output path. Start one worker per target. Build one release
per target. Return verified native package files, a manifest, results and
logs. Finish without installation of Lurker, product tests or an operator
decision. Never call Setup or Test Suites. A package can go to any compatible
QA installation. A Build result gives no QA credit.

The coordinator prints the operation ID before dispatch. It writes the
results and logs under `OUTPUT_ROOT/builds/OPERATION_ID`. Save that directory.
If the coordinator stops, collect the original operation by ID. To reproduce its
HTML offline, use the saved results file.

```sh
lurker-build collect --config site.toml --operation OPERATION_ID
lurker-build report --results OUTPUT_ROOT/builds/OPERATION_ID/results.json
```

Use a new `--output` directory for `all` and `retry`. Collection uses the
original destination. It does not launch a replacement release. Each target
has 45 minutes from dispatch. The queue does not use that time. An explicit
collection can retrieve completed output for up to five minutes per target.
Replay returns the recorded verdict. Exit 1 indicates a failure. Exit 2
indicates incomplete work. Exit 64 indicates invalid input.

## Read before implementation

| Read | Use it for |
| --- | --- |
| [Independent tools](../TEST_SUITES/SCOPE.md#independent-tools) and [deterministic execution](COMMON.md#deterministic-execution) | Inputs, operation boundaries, unattended execution and replay. No model or agent may participate from command start through exit or recovery. |
| [Coordinator requirements](COMMON.md#coordinator-requirements), [inventory](INVENTORY.md#site-file) and [host profiles](HOSTS.md) | SSH, passwordless sudo, native identity, host assignments and tools. Record additional coordinator requirements there. |
| [Package interface](packaging/package-interface.md) | The complete file exchange with QA. Implement one writer and one reader against these examples. |
| [Procedure ownership](../TEST_SUITES/BUILD.md#what-needs-a-build) and [capacity and assertions](../TEST_SUITES/BUILD.md#build-stages-and-capacity) | Preserve the existing source, release and package checks. Separate them from installation. |
| [Development policy](../LLM/DEVELOPMENT.md) and [cross-platform policy](../PLAN/CROSS_PLATFORMS.md) | Approved native backends, platform boundaries and builder restrictions. |
| [QA migration](../TEST_SUITES/IMPLEMENTATION_PLAN.md#migration-order) | Coordinate the shared files and removal of the old combined path. QA can start with independently supplied packages. |

Keep the eleven-host inventory. Use the assigned physical Mac. Operate only
inside the supplied SSH hosts. Never install prerequisites, repair a machine,
create or manage a VM, resize storage or change persistent host configuration.
Keep the Lurker application and its expected behavior unchanged. Do not add
product cases or extend platform support during this work.

## Implementation and verification

Keep the normal path short. Check the target, prepare one checkout,
compile once, package, verify, transfer and clean up. Do not add a framework, service or automatic rebuild.

Use [build/](../../tools/lurker-lab/src/lurker_lab/build/) for orchestration,
[common/](../../tools/lurker-lab/src/lurker_lab/common/) for shared file
checks and [scripts/](../../scripts/) for native builders. Keep installation
in QA and provisioning in Setup. Keep the existing CLI and manifest format.

Commit each small change with its direct [tests](../../tools/lurker-lab/tests/build/).
Use one owner for shared files. For parallel native development follow the
[host assignment rules](../TEST_SUITES/COMPLETION_CHECKLIST.md#work-assignments).
Give one development agent per host a complete private brief before launch.
Keep site data, notes and output outside Git. Scripts alone run the operation.

### Continue an incomplete qualification

Keep every verified PASS. Check the saved receipt, target, revision, size
and SHA-256 against the package. Reuse the original bytes. Recover a missing
manifest from verified records. Never rebuild a passing target to complete
a report, repeat QA or retry another target.

Collect outstanding results first. Retry only failed, blocked or interrupted
targets that still need a package. Confirm that prior work has stopped.
Reuse a verified completed stage when possible. Preserve all original
results and record the actual revision for each package.

After collection, keep the operation directory and its package directory
in place. Fix the reported cause. Run the following command with the latest
operation ID and a fresh destination.

```sh
lurker-build retry --config site.toml --operation OPERATION_ID --repo ./lurker --commit PRODUCT_COMMIT --output ./retry-packages
```

Use the same package version. The command checks the earlier receipts,
logs and package bytes. It copies verified packages to the new destination
and records their original operation IDs and revisions. Only unfinished
targets get a new worker. If a passing package fails verification, recover
the original evidence before retrying. Keep the new operation ID for
collection, verification and any subsequent retry.

### 1. Correct native build failures

| Target | Change | Check |
| --- | --- | --- |
| Physical Mac | In `build/workspace.py` and `build/prerequisites.py`, honor explicit tool paths. Include Homebrew's Rustup bin directory in discovery. Use the same Cargo and Rust compiler for the checks and the build. | With a minimal SSH PATH, find both tools under `/opt/homebrew/opt/rustup/bin`. A missing tool must block only this target. Show the paths checked. |
| Fedora | In `scripts/linux_private_elf.py`, identify the `zlib-ng-compat` RPM that owns the bundled library. Match its architecture and verify the `zlib-ng` notice against its source and version. Do not assume a package name returns one row. | Accept a valid x86_64 library with both x86_64 and i686 packages installed. Reject an unrelated or absent notice. |
| NetBSD | In `scripts/build-bsd-package.py`, set the public build information file to mode `0644` before `pkg_create`. Keep the worker’s private `077` umask. | Verify that `+BUILD_INFO` has mode `0644` in the package. The audit must still reject `0600`. Keep private logs private. |

For Fedora, also check the Go runtime notices if the compiler RPM omits
them from `GOROOT`. Match the source RPM and architecture. Check the
installed notice bytes against the RPM file digests.

For Linux host libraries, check the ELF class, architecture and OS ABI.
If a 32-bit provider comes first, continue the search for the native provider.
Apply this rule to direct dependencies and libraries in JAR files. Reject an
incompatible bundled library. Fail if no compatible host provider is available.

On the physical Mac, honor the selected LLVM path. Keep compiled VeraCrypt
and wxWidgets objects separate when the compiler, architecture or SDK changes.
If a compiler fails before the DMG command starts, record the failed command
and its log. Retain the lock if the build could have attached a disk image
and the cleanup result is uncertain. Stage the prebuilt Cryptomator launcher
with mode `0755` before signing. Keep its private source permissions unchanged.

### 2. Enforce one 45-minute limit per target

For `lurker-build all`, start the target's clock at dispatch. Save its
absolute deadline. A queued host gets its own 45 minutes. The worker must
enforce the same limit if the coordinator disconnects.

- In `build/plan.py`, `dispatch.py` and `worker.py`, use the same deadline
  for that target across SSH, preparation, compilation, packaging, verification
  and normal transfer. Pass only the time left to each operation. A reconnect,
  restart or stage change must never reset the clock.
- Remove the 24-hour allowances in `build/pipeline.py`, `release.py` and
  `macos_release.py` on this path. Apply the limit inside the native builders
  even if the coordinator disconnects. Keep shorter command limits where needed.
  Leave `validate`, Setup and QA time limits unchanged.
- At expiry, stop new work. Stop and reap only the processes that belong to
  this build, including child compilers. Bound cleanup. Report the timed-out
  stage as ERROR and preserve any earlier FAIL. Release the lock only after
  confirmed exit. If ownership or exit is uncertain, retain the lock and
  report the reason. Do not change shared QA timeout behavior.

**Check.** Use a fixed clock and a local child process. Exercise a stalled
transfer, a compiler with a child, a disconnected coordinator and a queued
host. Verify the original deadline, termination of owned work and survival
of unrelated processes. Check that other hosts finish independently.

### 3. Publish each verified package and preserve failures

- In `build/collect.py`, `coordinator.py` and `report.py`, check the length
  and digest of each transfer. Publish the verified file by atomic rename.
  After each success, have one writer atomically replace `manifest.json`
  from verified local receipts in target ID order. Never wait for the last
  host to publish earlier successes. Exclude failed and partial packages.
- Use [adaptive polling](../TEST_SUITES/IMPLEMENTATION_PLAN.md#adaptive-ssh-polling)
  per host. Preserve the operation ID, token, machine identity and deadline.
  After an interruption, reconcile verified files and receipts. Allow bounded
  retrieval of completed output after the deadline. Never repeat an uncertain
  launch or restart compilation. Show unresolved work and retained locks.
- Return the original redacted compiler or package audit error with the
  stage, exit status and relevant log. Include the actual prerequisite that
  failed. For insufficient storage, show the path, required bytes and
  available bytes. Stop the affected target and report BLOCKED.
- In `build/verify.py`, keep the original build result intact. Show a
  separate unsuccessful verification verdict and reason if the package,
  receipt or log fails verification. Never present that verification as PASS.
- Keep `results.json`, `report.html` and per-target logs under the operation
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

### 4. Remove duplicate work

- Resolve the source revision once. Freeze the commit, tree, bundle,
  `Cargo.lock` digest, tool version, selected controls, packaging inputs and
  target list. Permit a local commit. Exclude uncommitted edits. Reject
  invalid global input or a nonempty destination before dispatch. In
  `build/plan.py`, isolate missing platform assets to the targets that use
  them. A missing Mac asset must leave Unix builds available.
- Keep one detached worker per target within `parallel_hosts`. Honor
  `build_jobs`. Verify SSH identity, native OS, distribution, architecture,
  login and required privileges. Reject duplicate machines. Keep the host
  lock. Check space on each volume before allocation. Sum allocations on
  shared volumes. Never resize storage.
- Check the isolated checkout against the frozen source and check for
  changes before packaging. Remove repeated Git probes when no intervening
  step can change the checkout. Preserve the developer's clone.
- Check only the capabilities the selected builder uses. Record versions.
  Do not require a Setup receipt, exact installer inventory, desktop session
  or test devices. Keep the Linux `pkg-config` checks for `fuse`, `fuse3`,
  `xkbcommon`, `xkbcommon-x11`, `wayland-client` and `fontconfig`.
- On FreeBSD and OpenBSD, consolidate duplicate VeraCrypt tool and library
  probes. Keep standalone native checks. Accept `llvm-readelf` only where
  the builder can use it. On Gentoo, remove the unused `emerge` requirement
  for bundle creation. On openSUSE, use the selected Go installation and
  package metadata to find the license across supported directory layouts.
- In `build/pipeline.py`, call `build_linux` with the format directly.
  Use one dispatch table for Arch, RPM and Gentoo. Keep independent checks
  for each package format.
- Transfer redacted logs together per host. Keep individual log names,
  digests and report links. After verified collection, remove only owned
  temporary checkouts and redundant copies. Preserve required archives,
  logs, failure evidence, shared caches and files needed for recovery.

**Check.** Exercise missing tools, a missing platform asset, low space,
duplicate hosts and a changed source bundle separately. Verify that unrelated
targets finish. Check that log transfer count does not grow with log count.
Confirm that cleanup leaves shared files and recovery evidence intact.

## Native checks to retain

Keep B01–B03, R05 and DragonFly Y03 in explicit source validation only.
Preserve their applicability, assertions, skip rules and logs. For `all`,
run B04 and the applicable package creation and audit part of B05 once.
Verify the staged inventory independently. Compare the native package with
the staged inputs and distribution rules. Record each command, exit status,
duration and log digest. Leave installation, B06 and product tests to QA.

| Targets | Current files in `build/` or `common/` | Native procedure and checks |
| --- | --- | --- |
| All Unix targets | `release.py`, `unix_stage.py`, `staging_cleanup.py` | [Unix staging](packaging/unix-packaging.md) and [staging controls](../TEST_SUITES/BUILD.md#unix-staging-controls). Preserve the verified archive and clean only owned duplicate output. |
| Debian, Ubuntu | `deb_build.py`, `deb_package.py` | [DEB](packaging/unix-packaging.md#debian-and-ubuntu-packages). Verify payload, control data and desktop integration. |
| Arch Linux, Fedora, openSUSE Leap | `linux_build.py`, `arch_package.py`, `rpm_package.py` | [Linux packages](packaging/linux-native-packaging.md), [Arch checks](../TEST_SUITES/BUILD.md#arch-package-controls) and [RPM checks](../TEST_SUITES/BUILD.md#linux-rpm-controls). |
| Gentoo | `linux_build.py`, `gentoo_package.py` | [Portage](packaging/linux-native-packaging.md#gentoo-portage) and [bundle audit](../TEST_SUITES/BUILD.md#gentoo-package-controls). Publish the verified local repository and prebuilt payload together. |
| FreeBSD, DragonFly BSD | `pkg_build.py`, `pkg_package.py` | [BSD packaging](packaging/bsd-packaging.md) and [PKG checks](../TEST_SUITES/BUILD.md#unix-staging-controls). |
| NetBSD, OpenBSD | `bsd_build.py`, `netbsd_build.py`, `openbsd_build.py` | [NetBSD checks](../TEST_SUITES/BUILD.md#netbsd-package-controls) and [OpenBSD checks](../TEST_SUITES/BUILD.md#openbsd-package-controls). Keep each system's native metadata and dependencies. |
| Physical Mac | `macos_release.py`, `macos_pipeline.py`, `macos_dmg.py` | [Mac packaging](packaging/macos-backends.md) and [DMG audit](../TEST_SUITES/BUILD.md#mac-release-controls). B04 already makes the DMG. Verify the detached private copy and signatures. Leave installation and product launch to QA. |

Preserve the [private runtime requirements](packaging/cryptomator.md),
applicable [BSD VeraCrypt rules](packaging/bsd-veracrypt.md), source pins,
patches, license files and signing checks. Do not request signing credentials
interactively. Record any missing required signing input.

## Run source checks separately

Use this optional command on the prepared hosts. Wait for other operations
on the same hosts to finish first.

```sh
lurker-build validate --config site.toml --repo ./lurker --commit PRODUCT_COMMIT
```

The command checks out the selected commit. It runs B01, B02 and B03 on
all targets. It runs R05 on Linux and BSD. It runs Y03 only on DragonFly
BSD. Use the [source check requirements](../TEST_SUITES/BUILD.md) for
native tools and pinned inputs.

Keep the operation ID. The command prints the paths to the JSON and HTML
reports. Use `lurker-build collect --config site.toml --operation OPERATION_ID`
to resume collection. These checks can compile test binaries. They do not
create a release or a package manifest. Neither the release command nor
Test Suites runs these source checks.

## Verify a closed operation offline

Keep the original operation directory. Copy the entire output directory,
including `manifest.json`, to a new location. Keep the relative paths.
Run this check before you give the packages to QA.

```sh
lurker-build verify --operation-dir OUTPUT_ROOT/builds/OPERATION_ID --packages ./relocated-packages > verification.json
```

The verifier compares the saved HTML with a new render in memory. It checks
the command logs, the number of release commands, the successful native
receipts and the package bytes. Read each host status and any
`verification_error`. A successful replay alone does not prove that all
targets built successfully. The command does not rebuild or replace files.

## Definition of done

- [x] Pass the focused checks in steps 1–4. Verify one deadline per target,
  no surviving owned compiler after timeout, incremental publication,
  accurate errors, recovery without a rebuild and safe cleanup.
- [x] Install the wheel outside the source tree. Check entry points, imports
  and worker contents. Verify the portable mapping for all eleven targets
  without a previous operation directory.
- [x] Verify the [independent execution checks](COMMON.md#deterministic-execution)
  with closed standard input and no model, Setup or QA history required.
  Check that a retry starts zero release commands on passing targets.
- [x] Account for all eleven targets across the original and retry operations.
  Verify one accepted native package per target, zero Lurker installations
  and zero QA operations. Keep the revision, digest, native audit and command
  trace for each package. Leave unresolved targets open. Do not claim a
  single-revision build if the revisions differ.
- [x] Independently check the portable directory after relocation. Verify
  each file against the manifest. The [QA plan](../TEST_SUITES/IMPLEMENTATION_PLAN.md#native-acceptance-for-reuse)
  owns acceptance without the manifest. Build must finish independently.
- [x] Update the [operator index](README.md#build-and-packaging), CLI help
  and inventory guidance to match the delivered commands, inputs, exit
  codes and recovery procedure. Keep the Setup interface unchanged.
