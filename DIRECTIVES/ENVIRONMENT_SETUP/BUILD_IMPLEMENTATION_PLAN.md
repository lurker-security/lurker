# Build and Packaging implementation plan

## Outcome

Install [lurker-lab](../../tools/lurker-lab/) on the coordinator.
Use a new or empty package directory. The command is available for
verification. Native acceptance on all eleven targets is still open.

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
If the coordinator stops, resume the original operation. To reproduce its
HTML offline, use the saved results file.

```sh
lurker-build collect --config site.toml --operation OPERATION_ID
lurker-build report --results OUTPUT_ROOT/builds/OPERATION_ID/results.json
```

Use `--output` only with `all`. Collection uses the original destination.
Replay returns the recorded verdict. Exit 1 indicates a failure. Exit 2
indicates incomplete work. Exit 64 indicates invalid input.

## Read before implementation

| Read | Use it for |
| --- | --- |
| [Independent tools](../TEST_SUITES/SCOPE.md#independent-tools) and [deterministic execution](COMMON.md#deterministic-execution) | Inputs, operation boundaries, unattended execution and replay. No model or agent may participate from command start through exit or recovery. |
| [Coordinator requirements](COMMON.md#coordinator-requirements), [inventory](INVENTORY.md#site-file) and [host profiles](HOSTS.md) | SSH, passwordless sudo, native identity, host assignments and tools. Record additional coordinator requirements there. |
| [Package interface](packaging/package-interface.md) | The complete file exchange with QA. Implement one writer and one reader against these examples. |
| [Procedure ownership](../TEST_SUITES/BUILD.md#what-needs-a-build), [capacity and assertions](../TEST_SUITES/BUILD.md#build-stages-and-capacity) and [limits](../TEST_SUITES/PLAN.md#dependencies-and-limits) | Preserve the existing source, release and package checks. Separate them from installation. |
| [Development policy](../LLM/DEVELOPMENT.md) and [cross-platform policy](../PLAN/CROSS_PLATFORMS.md) | Approved native backends, platform boundaries and builder restrictions. |
| [QA migration](../TEST_SUITES/IMPLEMENTATION_PLAN.md#migration-order) | Coordinate the shared files and removal of the old combined path. QA can start with independently supplied packages. |

Keep the eleven-host inventory. Use the assigned physical Mac. Operate only
inside the supplied SSH hosts. Never install prerequisites, repair a machine,
create or manage a VM, resize storage or change persistent host configuration.
Keep the Lurker application and its expected behavior unchanged. Do not add
product cases or extend platform support during this work.

## Implementation order

Paths below are relative to [the Python package](../../tools/lurker-lab/src/lurker_lab/)
unless stated otherwise. Keep the existing distribution. Mirror new modules
in [the tool tests](../../tools/lurker-lab/tests/). Commit each small change
with its direct tests. Use one owner for shared files. For parallel native
development follow the [host assignment rules](../TEST_SUITES/COMPLETION_CHECKLIST.md#work-assignments).
Give each host one private brief. Keep site data, notes and output outside Git.

### 1. Separate the code and the file interface

- Add `build/` and the `lurker-build` entry point in
  [pyproject.toml](../../tools/lurker-lab/pyproject.toml). Give Build its own
  argument parser, coordinator, detached worker and results. Extend the
  explicit worker list in `common/jobs.py`. Keep worker input closed.
- Reuse `common/inventory.py`, `ssh.py`, `lock.py`, `source.py` and
  `records.py`. Share package identity, read-only native inspection and file
  checks with QA through `common/`. Keep creation in `build/` and changes to
  the installed product in `suites/`. Keep provisioning in `environment/`.
  Remove operational imports across these boundaries, including generated
  Python commands and worker archives. Preserve existing Setup behavior.
- Write the manifest from package observations before any installation.
  Replace the dependency on `suites/candidates.py`, which currently needs a
  producing round and successful B04 and B05 receipts. Do not change those
  historical readers. Use a shared file example to test both tools separately.

**Check.** Install the wheel outside the source tree. Supply no previous
operation directory. Check entry points, imports and worker contents. Verify
the package mapping for all eleven targets. Move a sample directory and
verify that the reader still finds the same files.

### 2. Prepare the run and dispatch

1. Validate the site, revision and output before SSH. Refuse a destination
   that would mix runs or replace files. Resolve the revision once. Freeze
   the commit, tree, source bundle, `Cargo.lock` digest, tool version,
   selected controls, packaging inputs, target list and deadlines. Support a
   local commit absent from the upstream repository. Exclude uncommitted edits.
2. Save the immutable request and print its operation ID before dispatch.
   Allow up to eleven concurrent targets within `parallel_hosts`. Use the
   target's `build_jobs` limit for native compilation. Isolate host failures.
3. Verify SSH identity, native OS, distribution, architecture, login and
   required privileges. Reject duplicate or wrong machines. Record actual
   versions. Check required capabilities and documented compatibility
   limits. Do not require a setup profile release, exact installer package
   inventory, desktop session or test devices for a release build.
4. Take the existing host lock. Use private paths. Check available space
   before checkout, compilation, packaging and transfer. Count allocations
   on a shared filesystem together. Report the path, required bytes and
   available bytes for a shortage. Stop affected work safely.
5. Transfer verified tools and inputs. Start one detached worker under a
   saved token. Check out the frozen commit in an isolated directory.
   Verify commit, tree, source cleanliness and lockfile. Preserve the
   editable development clone, including any local changes.

**Check.** Use a fixed clock and the existing local SSH substitute. Reject a
bad global input before dispatch. Simulate one unavailable host, a duplicate
identity, a wrong target and low space independently. Confirm that the
unaffected hosts complete. Check that the worker rejects a changed bundle.

### 3. Extract release creation and verification

Start at `suites/operations.py`, `worker.py`, `preflight.py` and `workspace.py`.
Move the Build operations and their tests in small steps. Reuse the native
[scripts](../../scripts/). Do not run a QA pilot to create a package.

- Check only the requirements of the selected build. Include the P10 Linux
  `pkg-config` probes for `fuse`, `fuse3`, `xkbcommon`, `xkbcommon-x11`,
  `wayland-client` and `fontconfig`. Keep `bsd_build_prerequisites.py` and
  the Mac DMG tool checks on their applicable targets. Report a missing
  tool or library before the affected build.
- Keep B01–B03, R05 and DragonFly Y03 under explicit Build source validation.
  Keep these checks out of default `all`. Preserve their target restrictions,
  individual results, skip rules and logs. A source check must never start
  a second release build. Report its result separately.
- Retain B04 and the package creation and audit part of B05. Remove all
  dependencies on B05 installation, B06 and product cases. Record each
  stage, command, exit status, duration and log digest. Verify the staged
  inventory independently of the package builder. Verify the final
  package against the staged inputs and native distribution rules.
- Review the adapters by native format. Share code across targets that
  use the same format.

| Targets | Existing modules under `suites/` | Native procedure and checks |
| --- | --- | --- |
| All Unix targets | `release.py`, `unix_stage.py`, `build_cleanup.py` | [Unix staging](packaging/unix-packaging.md) and [staging controls](../TEST_SUITES/BUILD.md#unix-staging-controls). Preserve the verified archive and clean only owned duplicate output. |
| Debian, Ubuntu | `deb_build.py`, `deb_package.py` | [DEB](packaging/unix-packaging.md#debian-and-ubuntu-packages). Verify payload, control data and desktop integration. |
| Arch Linux, Fedora, openSUSE Leap | `linux_build.py`, `arch_build.py`, `rpm_build.py` | [Linux packages](packaging/linux-native-packaging.md), [Arch checks](../TEST_SUITES/BUILD.md#arch-package-controls) and [RPM checks](../TEST_SUITES/BUILD.md#linux-rpm-controls). |
| Gentoo | `gentoo_build.py`, `gentoo_package.py` | [Portage](packaging/linux-native-packaging.md#gentoo-portage) and [bundle audit](../TEST_SUITES/BUILD.md#gentoo-package-controls). Publish the verified local repository and prebuilt payload together. |
| FreeBSD, DragonFly BSD | `pkg_build.py`, `pkg_package.py` | [BSD packaging](packaging/bsd-packaging.md) and [PKG checks](../TEST_SUITES/BUILD.md#unix-staging-controls). |
| NetBSD, OpenBSD | `bsd_build.py`, `netbsd_build.py`, `openbsd_build.py` | [NetBSD checks](../TEST_SUITES/BUILD.md#netbsd-package-controls) and [OpenBSD checks](../TEST_SUITES/BUILD.md#openbsd-package-controls). Keep each system's native metadata and dependencies. |
| Physical Mac | `macos_release.py`, `macos_pipeline.py`, `macos_dmg.py` | [Mac packaging](packaging/macos-backends.md) and [DMG audit](../TEST_SUITES/BUILD.md#mac-release-controls). B04 already makes the DMG. Verify the detached private copy and signatures. Leave installation and product launch to QA. |

Preserve the [private runtime requirements](packaging/cryptomator.md),
applicable [BSD VeraCrypt rules](packaging/bsd-veracrypt.md), source pins,
patches, license files and signing checks. Do not request signing credentials
interactively. Record any missing required signing input.

**Check.** Move or extend the relevant `test_*_build.py`, `test_*_package.py`,
`test_release.py`, `test_unix_stage.py`, `test_workspace.py` and Mac release
tests. Detect changed contents, wrong architecture or version, missing
components and a failed builder. Count release and package creation commands.
Check zero installs, removals, product tests and Setup calls.

### 4. Recover, collect and publish

- Use [adaptive polling](../TEST_SUITES/IMPLEMENTATION_PLAN.md#adaptive-ssh-polling)
  independently per host. Persist the original token, request, deadline and
  machine identity. On a lost reply or interrupted transfer, observe the
  same operation and retry collection. Never start another build to recover
  output. On restart resume the recorded operation by ID. Do not repeat an
  uncertain launch. Keep unresolved work and locks visible in the results.
- Transfer the package and redacted logs. Check length and digest at both
  ends. Publish a verified package by atomic rename. Write `manifest.json`
  in target order after collection. Keep rejected or partial bytes out of
  the package selection. Retain original evidence and prior results.
- Keep `results.json`, `report.html` and per-target logs under the Build
  operation in the site output root. Print the paths and package directory.
  Show one result per target with source and tool revisions, native identity,
  stages, first problem, logs, package path, size, SHA-256, cleanup and any
  retained resources. Link each stage to its available log. Keep credentials
  and private site contents out of published files.
- Use PASS for verified success, FAIL for a failed build or package check,
  BLOCKED for a known unmet prerequisite and ERROR for an automation or
  evidence failure. Preserve a verified failure if cleanup also fails.
  Return 1 for any FAIL, otherwise 2 for blocked, unresolved or erroneous
  work, otherwise 0. Return 64 for invalid invocation or global input.
  Report incomplete targets even if another target failed.

**Check.** Drop a launch reply and interrupt a package copy. Confirm one
release build per target and successful reconnection without a second
command. Stop the coordinator separately and resume the same operation.
Verify bounded exit for an unreachable host. Corrupt one transfer and check
that its file stays out of the published packages. Render the same saved
results twice offline and compare the report bytes.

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

- [ ] Run the installed command on all eleven prepared targets with no Setup
  or QA history. Close standard input and disable model access. Verify the
  [independent execution checks](COMMON.md#deterministic-execution) and the
  failure controls above. Keep one result for every target.
- [ ] For a complete successful run, verify eleven native packages from the
  selected revision, one release per target, zero Lurker installations and
  zero QA operations. Retain the digest, native audit and command trace for
  each. A blocked target leaves its native acceptance open.
- [ ] Independently check the portable directory after relocation. Verify
  each file against the manifest. The [QA plan](../TEST_SUITES/IMPLEMENTATION_PLAN.md#native-acceptance-for-reuse)
  owns acceptance without the manifest. Build must finish independently.
- [ ] Update the [operator index](README.md#build-and-packaging), CLI help
  and inventory guidance to match the delivered commands, inputs, exit
  codes and recovery procedure. Keep the Setup interface unchanged.
