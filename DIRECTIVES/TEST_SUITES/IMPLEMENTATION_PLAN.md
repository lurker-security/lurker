# Test Suites implementation plan

## Purpose

Follow the [Test Suites scope](SCOPE.md). Use the [completion checklist](COMPLETION_CHECKLIST.md#test-suites-acceptance) for test coverage and acceptance. Host provisioning and installer acceptance are separate work.

Implement `lurker-test` to test supplied packages on eleven native hosts.
A round is one execution of a fixed test plan. A receipt records the result of one case on one host.
Apply the [independent tools decision](SCOPE.md#independent-tools) to all entry points, including pilots, retries and campaigns.
The coordinator selects the cases before it contacts the hosts. The operator starts the script from the console. The worker executes the selected cases, and the coordinator collects the receipts and publishes a report. An operator can reproduce the report without a network connection.

Reuse the shared Python package, SSH transport and host lock. Check prerequisites directly on the assigned host. Do not require a Setup Apply receipt.
Install the tool outside the product checkout. Accept the package directory and site file as inputs.
Record the suite revision, the package SHA-256 and the product revision when known.

## Start here

The remaining work is to run the existing cases against supplied packages,
collect the evidence and publish the reports from one unattended command.
The current `run` command combines build and test. The saved-package pilot
still needs the original archive and a product checkout. Neither command
proves acceptance of the new interface.

| Read first | Decision |
| --- | --- |
| [Fixed scope and assignments](COMPLETION_CHECKLIST.md#work-assignments) and [independent tools](SCOPE.md#independent-tools) | Keep the approved cases, expectations and previous failures. Leave application code and Setup behavior unchanged. Use one private brief per host for parallel development. |
| [Deterministic execution](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution) | Scripts alone run the suite, classify observations, recover and report. No agent, model or manual result may take part. |
| [Package interface](../ENVIRONMENT_SETUP/packaging/package-interface.md) and [ownership](BUILD.md#what-needs-a-build) | Accept files directly. Keep installation and restoration in QA. The [Build plan](../ENVIRONMENT_SETUP/BUILD_IMPLEMENTATION_PLAN.md) owns source and package creation. |
| [Selection](PLAN.md), [recipes](RECIPES.md), [fixtures](FIXTURES.md) and [platform index](README.md) | Preserve exact keys, checks, fixture boundaries and platform restrictions. Defer OCR and optional physical USB. |
| [Controls](CONTROL_TESTS.md), [evidence](EVIDENCE.md) and [report contract](REPORT.md) | Implement the controls and the checks on each result. Existing runs and templates remain readable. |

Start with the [migration order](#migration-order). One developer owns shared
utilities, the package format and integration. Build and QA can proceed in
parallel against the same sample files. Assign one development subagent per
host for native work, with no overlapping host use. End development work on
each host before the unattended acceptance runs. Agents are never workers.

## Host administration boundary

Use the shared [coordinator requirements](../ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements). When a test needs a new capability on the coordinator, add it to that list. Identify the cases that need it and state what the administrator must provide. If it is missing, report the requirement and block the affected work.

Use the eleven SSH hosts and passwordless sudo accounts supplied by the administrator. Use the physical Mac for macOS product tests. Workers may install the Lurker package under test, use assigned fixtures and restore the initial package state. Leave prerequisite installation, OS configuration, VM operations and disk resizing to the administrator.

If a case needs more space, record the path, required space, and available space. Mark the affected case blocked. If a campaign needs an external event, such as a power cut, the administrator supplies the external control separately. Record the campaign as blocked if the event is unavailable.

## Code and command interfaces

Keep one Python distribution under `tools/lurker-lab/`. Use sibling modules
`environment/`, `build/`, `suites/` and `common/` under `src/lurker_lab/`.
Mirror them under `tests/`. Keep product unit tests with the product.
Each operational module can import common utilities. Prohibit direct imports
or calls between the three operational modules, including worker entry points.

| Component | Input | Output |
| --- | --- | --- |
| Catalog and planner | Versioned case definitions, host profiles, fixture lock, and site inventory | Ordered case keys, assertions, dependencies, and deadlines |
| Coordinator | Verified suite, fixed plan, target packages and selected case inputs | Round manifest, launch tokens and collection state |
| Worker | Verified host plan, assigned package, fixtures and current observations | Installation evidence, case receipts, logs and cleanup record |
| OS adapters | A typed operation and an assigned resource | Native observations of process, mount, device, boot, or display identity |
| Collector | Host manifests and case receipts | Verified host bundles and an immutable round snapshot |
| Reporter | One verified snapshot and the frozen plan | `results.json`, summary HTML, and detail HTML |
| All-host report | Installed catalog, archived rounds and pilots, optional standalone records | `full-report/index.html` with one row for each case key |

The following commands are the QA interface after migration. Only the first
command starts a full run. The remaining commands support collection and
offline access. See the [current console](ROUND.md#current-console-before-migration)
for the older interface.

```sh
lurker-test all --config site.toml --packages ./packages
lurker-test collect --config site.toml --round ROUND_ID
lurker-test report --round ROUND_ID --output-root OUTPUT_ROOT/rounds
lurker-test full-report --output-root OUTPUT_ROOT
```

Use all eleven host IDs for `all`. Print the round ID before dispatch and wait
for the final report. Label partial runs separately. An omitted package input
must never select a build. Retire or redirect old combined entry points to the
package-only interface. Reject old build requests with a clear usage error.
Use `collect` to resume after the coordinator stops or to retrieve late evidence. Use `report` to read a local snapshot.
Keep offline access to existing reports and safe recovery of open transactions.
Use a thin entry point for the installed [worker interface](ADAPTERS.md).
Keep the existing [SSH job runner](REMOTE.md) available for its current callers.

## Verify the all-host report

1. Install the wheel on a clean coordinator. Run `lurker-test full-report --destination ./preview` outside the checkout. Compare all keys with the [case inventory](TEST_CASES.html). Require eleven hosts and NOT RUN for each case.
2. Collect a partial round. Compare the selected keys and statuses with the published results. Check that all other keys remain visible. Deliver a late result. Check the updated row, the earlier revision and the unchanged original files.
3. Render the same [input records](REPORT.md#all-host-report) on a second system with the same tool version. Reverse the order of the site directories. Change the time zone and the Python hash seed. Require identical HTML bytes and valid internal links.
4. Supply conflicting copies of one run or damage a receipt. Require an error and the previous page. Keep the original test verdicts.

## Reuse an existing candidate

The current saved-candidate path is a migration starting point. Its archive
and checkout requirements do not apply to the target interface.

### Why earlier pilots compiled again

The first plan (`d950c039`) put native build, package installation, product tests, and restoration in one round. This let one report show that the selected source built on the native host, that the resulting package installed, and that its installed files passed the selected cases. The first pilot catalog (`ba81be3d`) scheduled one B04 and one B05 per host. S01 and E01 both required the same B05. B06 tested removal and reinstallation with the same package.

The first console (`1ced9df0`) accepted a source revision and host. It had no input for a saved package. Each new installed-product pilot scheduled a new B04 for each selected host. This included retries and, after the console added more selections, a new invocation for a different case group. `collect` could resume observation of the original worker and its fixed case list. The first console had no path to keep the installation proof from one round and supply it to a new case list. The vault cases needed that proof and the installed files. The new round scheduled the extra build.

Commit `ef3a3423` added plans that use a saved package, and `92607db9` added worker execution against it. Commits `4292213e` and `2e2d2254` added manifest export from verified reports and support for historical installation receipts. Verification of the original package and installed files now supplies the installation proof before the cases start. See the [build decision](BUILD.md#what-needs-a-build).

### Migration order

Use [the existing suite code](../../tools/lurker-lab/src/lurker_lab/suites/)
and [its tests](../../tools/lurker-lab/tests/suites/). Paths below refer to
those directories unless specified. Commit each change with its direct
controls. Test both the installed wheel and the transferred worker archive.

#### 1. Separate the QA inputs

- In `cli.py` and `planner.py`, add the package-only `all` command. Keep
  the eleven-host inventory. Apply the same input rules to existing
  selections, retries and campaigns. Reject a missing `--packages` option.
  Never fall back to `run`, a fresh pilot or the last installed CLI.
- Use the shared reader for the [package directory](../ENVIRONMENT_SETUP/packaging/package-interface.md).
  Retain `candidates.py` for historical evidence only. Do not call
  `publish_candidates()` when collecting a new QA round.
- In `planner.py`, `frozen.py` and `schema.py`, version the [package-only
  records](EVIDENCE.md#package-only-round-after-migration). Freeze one
  assignment or specific input problem per host. Remove `source.bundle`,
  `Cargo.lock`, product Git objects and producing receipts from required
  inputs. Preserve the original validation rules for earlier schemas.
- Inventory every script, probe, template and data file read from the
  checkout. Use `common/assets.py` and [the wheel hook](../../tools/lurker-lab/hatch_build.py)
  to ship them with the tool. Verify their digests. Keep the fixed PDFs
  local and the sealed reader seeds explicit. Do not fetch replacement data.

**Check.** Test direct files, relocated files with a manifest, an unknown
revision and all invalid inputs in the [reuse controls](CONTROL_TESTS.md#planned-controls-for-candidate-reuse).
Use `test_planner.py` and `test_candidate_catalog.py`. Supply no history.
Prove that a missing package affects only its dependents. Reject invalid
global input before SSH. Verify the frozen copy after the original file changes.

#### 2. Separate selection from Build and fix case order

- Use `qualification_candidates.py`, `candidate_catalog.py`, `catalog.py`,
  `qualification_requirements.py` and `qualification_scope.py` to compare
  the current keys with the [QA plan](PLAN.md). Update `operations.py` and
  `report_scope.py` together with the planner and worker. Reject B01–B04,
  R05, Y03 and the package creation part of B05 in every QA selection.
- At `cb229b2e` the ordinary combined catalog without optional USB had
  1,960 keys. The saved-package selection had 1,883 exercise keys. Its
  exclusion of B05 and B06 makes it insufficient for full QA. Preserve the
  installation checks from B05 and the real B06 cycle. Compare the exact
  keys, dependencies and assertion IDs. Counts alone cannot establish coverage.
- Apply the [execution order](PLAN.md#execution-order) in `execution_order.py`.
  Preserve dependencies, including file before device, and stable ordering
  within each phase. Keep reboot checkpoints and B06 at their specified
  positions. Use the same frozen order after recovery.

**Check.** Extend `test_qualification_scope.py`, `test_execution_order.py`
and `test_report_scope.py`. Compare all eleven host plans with the declared
scope. Reverse the input order and require the same schedule. On Debian
require S03 before R03. Test a retained fixture, a blocked prerequisite
and an independent case. No new product case or weaker assertion is allowed.

#### 3. Make the worker independent

- Replace checkout preparation in `worker.py` and `preflight.py` with
  [direct host and case checks](SCOPE.md#check-readiness-without-changing-the-host-configuration).
  Remove checkout capacity, product build tools, P10 header checks,
  `source_clean()` and post-reboot Git checks. Do not require source paths
  or build job settings in the QA inventory. Permit a compiler only where
  a selected test must build an observation probe.
- Extract shared observations from `environment/` into `common/`. Review
  `host_capabilities.py`, `component_proof.py`, native adapters and reboot
  helpers. Preserve [version rules](RECIPES.md#host-version-policy),
  [patch proof](BUILD.md#proof-for-patched-native-components) and
  [installed module rules](SCOPE.md#p11--load-installed-kernel-modules-when-required).
  Keep the 60-second clock check, private workspace and host lock. Verify
  capacity only on paths used by the selection.
- Check the assigned physical Mac before mutation. Verify machine identity
  and native hardware evidence. Block the Mac if it is virtual or its
  physical identity cannot be verified. Darwin and arm64 alone are
  insufficient. Test these branches with recorded observations. Do not
  launch a VM. Keep approvals specific to the cases that require them.
- Reuse `candidate_installation.py`, `installed_files.py`, the native
  `*_install.py` modules and `package_lifecycle.py`. Validate the supplied
  package and initial state before any change. Check a matching installation
  in place or install verified bytes once. Never replace an unverified
  installation. Record the actual mode. Verify the same installed files
  after reboot. Use those bytes again for B06 and restore the original
  state when safe. Follow the [native installation rules](BUILD.md#candidate-reuse-across-runs).

**Check.** Extend `test_worker.py`, `test_preflight.py`, `test_host_capabilities.py`
and `test_candidate_installation.py`. Exercise absent, matching and changed
installations. Check a missing driver and an unrelated package change.
Test safe restoration after a failure. Verify command traces without Git,
Cargo, product sources, installers for prerequisites or Setup records.

#### 4. Complete unattended coordination and reporting

- Follow the [round sequence](#execute-a-package-test-round), [adaptive SSH
  policy](#adaptive-ssh-polling) and [recovery after site changes](ROUND.md#recovery-after-site-changes).
  Keep one detached worker per host. Reconnect to the original request.
  Never rerun a case to fill a result.
- Apply the [evidence and report acceptance checks](#evidence-and-report-acceptance)
  to all paths, including preflight, interrupted transfers, late collection,
  separate campaigns and old snapshots. Automate the comparisons below.
- Complete [native acceptance](#implementation-and-native-acceptance).
  Update CLI help, [operator instructions](ROUND.md), the [index](README.md)
  and [checklist](COMPLETION_CHECKLIST.md) against the delivered commands.
  Record unresolved work explicitly.

### Repeat runs

1. Start a new round with the same package for each repeat. Give independent cases fresh fixtures. Retain the original fixture through fault injection and recovery. Preserve previous reports after a script change. Record the new suite revision.
2. Compare verdicts, ordered assertions, expected payload hashes and cleanup on the same hardware with the same inputs. Prove that an injected fault occurred. Keep timestamps, process IDs and durations separate from expected values.

### Native acceptance for reuse

1. Demonstrate that Setup can finish without a product build or QA run.
   Run Build independently without setup receipts or prior test output.
   Verify one native package per requested target and no automatic test launch.
2. Copy only the package files and their portable manifest to a coordinator
   with the installed suite and private inventory. Use prepared hosts without
   a product checkout. Make Git, product compilers and package builders
   unavailable to QA. Permit only case-specific test tools. Supply no setup,
   build or test history. Run the complete applicable suite three times
   against the same files on all eleven hosts, including the physical Mac.
3. Require three distinct round IDs and reports with identical package digests
   per host. Verify zero product checkouts, source tests, builds, package creation
   and prerequisite installations. Verify fresh fixtures, original assertions,
   cleanup, raw log links and deterministic offline replay for each run.
4. Repeat package admission with independently supplied files and no manifest.
   Verify unknown revisions, matching installations and clean installations.
   Check missing, damaged, ambiguous and wrong-target packages. Distinguish
   an unavailable prerequisite from a failed product installation. Continue
   independent hosts. Verify actual removal, reinstall and restoration in B06.
5. Repeat a selection with a newer suite. Resume an interrupted collection
   without executing a case twice. Run selected fault campaigns separately.
   Verify the same installed release after a reboot and before data recovery.
   Check fault controls with Python optimization enabled. Replay an older
   snapshot unchanged. Record the results in the [checklist](COMPLETION_CHECKLIST.md#build-install-and-restore).

## Prepare the catalog

1. Implement the types and fields in the [recipe contract](RECIPES.md). Store executable recipes in the tool package.
2. Give each case a catalog ID, input dimensions, fixture type, privilege, ordered assertions, deadlines, and cleanup requirements.
3. Implement the [selection rules](PLAN.md). Expand the OS profile once for each assigned host.
4. Apply the [QA ownership rules](BUILD.md#what-needs-a-build) to B05, B06, S01–S08, E01–E11, V01–V10, regression and native cases.
5. Retain the native platform cases and each Linux distribution case. Verify their existing assignments.
6. Generate the complete ordered keys and dependency graph before SSH. Reject missing recipes, duplicate keys, empty assertion lists, and cycles.
7. Compare the scope table with the [filesystem](FILESYSTEMS.md) and [encryption](ENCRYPTION.md) specifications. Check all ten filesystem cells per host.
8. Keep the expected result in the suite revision. A missing host capability can block a planned case.
9. Require a complete QA catalog before full dispatch. Reject Build operations in every QA selection.
10. Integrate the existing campaigns through explicit selection. Keep their results outside the ordinary round. See the [campaign specification](CAMPAIGNS.md).

Use three storage fixture types. Enforce the fixture type in the planner and in the native worker.

| Case | Required fixture | Required observation |
| --- | --- | --- |
| V01 | One encrypted file container or assigned device with an inner filesystem | Identify the decrypted device and the mounted inner filesystem. Verify writes after close and reopen. |
| V02 | One directory engine on a plain scratch filesystem | Verify the backing mount and its plain source before creating the vault. Reject encrypted backing. |
| V03 | A verified reader seed in the specified container | Check the native read-only mount flags and the expected file digests. |

Use the [fixture specification](FIXTURES.md) for payload bytes, seed images, and stable device identities.
Implement a reproducible native procedure for each reader seed. Record its formatter options, origin, byte length, and SHA-256 digest.
Verify the inputs before dispatch. If an input is unavailable, block only its dependent cases.
Test the V02 guard with synthetic topology records. The guard test requires no second encryption layer.

## Execute a package test round

1. Verify and freeze the supplied files and suite revision. Save the inventory, recipes, fixture lock, required capabilities and expected case list.
2. Write the round manifest before SSH. Use its digest to identify the plan in every host receipt.
3. Identify each reachable host. Check for duplicate identities and incorrect assignments before dispatch.
4. Acquire the shared host lock. Check the actual host configuration, permissions, required versions and patches against the plan.
5. Record the observed capabilities and unmet requirements. Block dependent work and continue independent cases where safe. Do not provision or repair the host.
6. Transfer the verified suite, assigned package and selected test inputs. Verify their digests and reserve space only for selected operations.
7. Persist the launch token and worker identity. Start one detached worker per host.
8. Check the initial package state and verify that restoration is possible.
9. Verify a matching installation or install the supplied bytes. Record each installed path and digest. Detach the DMG before Mac application checks.
10. Use the recorded paths and clear development overrides. Run normal use and functional regression before deliberate errors and recovery. Continue independent cases after unrelated failures.
11. Run one storage case at a time on each host. Check device identity before each device change.
12. For desktop cases, verify the graphical session and installed binary. Use actual input events for S06.
13. Record ordered observations and redacted logs. Use a private pipe or terminal for generated credentials.
14. Compare live resources with the initial inventory. Run B06 when selected after all live test resources close. Restore the original package state when safe.
15. Publish the host manifest by atomic rename. Collect the verified bundle. Release the lock after verified cleanup.

Use the six [native OS adapters](ADAPTERS.md) to inspect resources. Select the native package format from the assigned host profile.
Apply the deadlines in the [case plan](PLAN.md). If a storage operation times out, record the timeout and retain its lock.
If ownership is uncertain, preserve the worker and its fixture. Continue work on independent hosts.

## Adaptive SSH polling

Use this policy for qualification rounds and pilots. Each detached worker runs its tests and saves results and logs locally.
The worker must be able to continue ordinary tests without an SSH connection. Keep the separate checkpoint rules for planned reboots.

The coordinator uses short SSH connections. Schedule each host independently.

| Condition | Coordinator action |
| --- | --- |
| The worker is running. | Check its status again in 60 seconds. Use the same interval for builds and tests. |
| The SSH connection fails temporarily. | Retry automatically after 30, 60, 120, then 240 seconds. Wait 300 seconds for each subsequent retry. Reset the delay after a successful connection. |
| The worker has finished. | Collect and verify the results and logs. Stop polling that host after verification. |

Keep the last known worker state separate from the connection status. A lost reply does not change a test verdict.
If the launch reply is lost, check the saved launch token and worker state on reconnect. If a transfer stops, retry collection.
Do not repeat a build or test because SSH failed. A temporary interruption must not require a separate `collect` command.

Keep the original round deadline. At that deadline, stop automatic retries and publish a snapshot that includes every planned host.
Use the same round ID to collect late evidence and publish a new snapshot.

## Execute the normal reboot cases

Use the saved-package round procedures for [Linux vaults](ROUND.md#linux-vault-reboot-in-a-round), [NetBSD vaults](ROUND.md#netbsd-vault-reboot-in-a-round), [OpenBSD CRYPTO](ROUND.md#openbsd-crypto-reboot-in-a-round), [OpenBSD CryFS](ROUND.md#openbsd-cryfs-reboot-in-a-round), [DragonFly LUKS1](ROUND.md#dragonfly-bsd-luks1-reboot-in-a-round), [FreeBSD GELI](ROUND.md#freebsd-geli-reboot-in-a-round), and [FreeBSD and DragonFly directory vaults](ROUND.md#freebsd-and-dragonfly-directory-vault-reboot). Use the [standalone FreeBSD procedure](ROUND.md#standalone-freebsd-reboot) for separate native checks. The coordinator stays on the original machine while the assigned guest restarts. Share the host lock, native reboot request and new-boot checks through `common/`. Never invoke Setup.

1. Before dispatch, freeze the reboot assignment and the exact V10 or platform case. A host with no assignment gives a policy block. An assigned host requires an executable native case.
2. On the old boot, verify the installed candidate, the shutdown configuration, and the assigned fixture. Write and append the fixed payload. Save the five expected hashes and the original mount and backing identities outside the vault.
3. Record the original case, operation token, boot identity, and reboot request before the guest restarts. An interrupted coordinator observes that request under the same lock. It does not repeat the writes or send a second reboot.
4. Verify the same guest, a new boot, and the expected kernel. Verify the installed candidate again. Use the platform adapter to verify release of the original native resources before the ordinary reopen.
5. Verify the same backing fixture and five hashes. Close and retire the fixture. Save the case evidence. Release the host lock after the round finishes and verifies package and fixture cleanup.

When a host has more than one reboot case, run the cases in the frozen order under the same package installation and host lock. Give each case its own fixture, saved checkpoint, and reboot request. Start the next case only after the preceding case releases its resources and records its result. Carry the current confirmed boot into the next case. Keep all observed boot IDs in the host receipt. An uncertain fixture or unverified boot blocks further reboots on that host.

For normal reboot cases, keep the package transaction under the original lock while the guest restarts. The native reboot command records that lock and kernel in a root-owned directory. After the coordinator verifies the new boot, the native handoff records its identity under the same lock. Package checks and cleanup can then use that boot. A different kernel, a different lock, or a later unconfirmed boot must stop the package operation. Verify the installed bytes and the initial package state with the native package checks. Remove the handoff record when the original lock is released.

For Linux LUKS2, LUKS1, and VeraCrypt on Btrfs, save the append-phase fixture record while its mount is open. On the confirmed new boot, verify the original image and the release of its device mapper, loop device, and process references before reopening it. Use the current boot in the mount and loop observations. Apply this transition only to a reboot fixture. Use the registered V10 cases to verify the original payload and recovery on each host. Record the native outcome separately for each host and route.

For Linux CryFS, Cryptomator, and gocryptfs, keep the original plain Btrfs backing image across the reboot. Verify release of the original loop and the plaintext mount. Mount the same backing image without formatting it. Match both Btrfs UUIDs and the original ciphertext directory before the normal reopen and the five hash checks.

For NetBSD CGD on FFSv2, keep the original image and its CGD sidecar across the reboot. Verify release of the CGD device, the vnode device, and the old mount before reopen. Check the original FFSv2 filesystem identity on the new mount.

For NetBSD CryFS, keep the original plain FFSv2 image. Verify release of the old plaintext mount and vnode device. Mount the same image, check its FFSv2 identity and the original ciphertext directory, and open the vault.

For OpenBSD CRYPTO on FFSv2, verify that the old mount, vnode, and CRYPTO disk are gone. Use the original lock for administrator mount observations on the confirmed new boot. Verify the original image and FFSv2 filesystem on reopen.

For [OpenBSD RAID1C on FFSv2](ROUND.md#openbsd-raid1c-reboot-in-a-round), preserve the original file pair and descriptor. Check release of both vnodes and the softraid disk before reopening with Auto. Verify each original file in its online mirror slot and match the original FFSv2 identity.

For OpenBSD CryFS, verify that the plaintext mount and the root-owned CryFS session are gone. Attach the original backing image to its vnode. Check the original FFSv2 identity before mounting it. Match the ciphertext directory and verify the five file hashes after reopen.

For DragonFly LUKS1 on UFS1, load the stock device mapper on the confirmed new boot. Check the original image and LUKS1 parameters. Verify release of both old mappings, their vnodes, and the original mount before reopen.

For [BSD VeraCrypt file reboot cases](ROUND.md#bsd-veracrypt-file-reboot), keep the original image and empty mountpoint directory across the reboot. Compare the native mount, provider, and session observations with those from before vault creation. Use the confirmed new boot for the native mount observation. Reopen the same image and match its filesystem identity and original header digests. Use UFS2 on FreeBSD, FFSv2 on OpenBSD, and HAMMER2 on DragonFly BSD.

For FreeBSD and DragonFly directory vaults, keep the original plain backing image across the reboot. Verify release of the old plaintext mount, session, and backing device. Mount the same image and check the filesystem and ciphertext directory identities before reopen. FreeBSD uses UFS2 and DragonFly uses HAMMER2. If the original session remains, save the failure and retain the fixture under the original lock.

Verify a normal reboot and an interruption of the coordinator after the reboot request for each registered route. Preserve the original operation ID and count one native reboot and one readback. If an interruption leaves a live or uncertain operation, retain the lock and the fixture. A standalone result supplies native evidence for that route. The full console still requires each reboot case and its receipt in the frozen qualification round.

## Reuse existing code

| Existing component | Implementation task |
| --- | --- |
| `scripts/remote-test.py` and its worker | Reuse tested process observation and digest checks. Replace archive deployment and per-account locks with the shared SSH transport and host lock. |
| `scripts/build-unix.py`, `scripts/stage-unix.py` and native package builders | Use only in Build. QA receives the completed package. |
| `scripts/test-file-encryption-cli.py` | Map each observation to its E-series case. Add the missing recipient, output preservation, and damaged input assertions. |
| Mounted payload and filesystem import scripts | Supply pinned fixtures and explicit binary paths. Compare observed hashes with the fixture lock. |
| Desktop and recovery scripts | Record the actual frontend, native worker, and resource identities. Keep callback and installed desktop results distinct. |

Use the [harness map](HARNESS_MAP.md) to assign the remaining scripts.
For each retained assertion, record its original entry point, expected value, installed artifact, and native privilege.
Remove dependencies on lab usernames, fixed UIDs, dated caches and previous runs.
Test each adapter with a passing fixture and a deliberately failed assertion. A script exit alone cannot prove a case.

## Evidence and report acceptance

Implement the exact records in the [evidence specification](EVIDENCE.md).
Verify the host ID, plan digest, recipe digest, artifact digest, and ordered assertion IDs before accepting a receipt.
Reject unsafe paths and inconsistent terminal receipts. Store each verified bundle by its manifest digest.
Keep earlier snapshots available after a late transfer.

Implement the [six case statuses](REPORT.md#classify-each-planned-key) in the worker, collector and both report views.
Use NOT RUN and RUNNING for progress. Close each selected key with PASS, FAIL, BLOCKED or ERROR.
Keep a known preflight block when no worker starts. Preserve a verified failure if a later automation error occurs.
Verify that the coordinator records the cause of each unresolved result at the deadline. Test offline replay of older snapshots.
Return 0 for PASS, 1 for FAIL, 2 for INCOMPLETE, and 64 for invalid input.
Show the host counts and all planned cases. Preserve incomplete counts when another case fails.
Render host and round views from the same verified data. Repeated offline renders must produce identical bytes.
Package the specified report template with the tool. Keep report contracts and case specifications in this directory.

## Implementation and native acceptance

| Order | Work | Acceptance evidence |
| --- | --- | --- |
| 1 | Implement the shared inventory, planner, launch token, and collection state. | Pass T01–T07 with a fixed clock and a test SSH service. A repeated collection produces one terminal receipt. |
| 2 | Run the Debian pilot without an Apply receipt. | Supply a DEB and pass S01 and E01 with its installed CLI. Restore the initial package state. |
| 3 | Repeat the pilot on FreeBSD and arm64 macOS. | Verify the installed FreeBSD package and the copied Mac application. Record missing approvals or display access separately. |
| 4 | Test the other eight host profiles. | Verify supplied packages and installed smoke results. Repeat with different SSH aliases and package paths. |
| 5 | Implement candidate reuse and add file, filesystem, device, desktop, regression, and native cases in small groups. | Pass the [reuse acceptance checks](#native-acceptance-for-reuse). Run the groups against the same candidate on each target. Compare catalog coverage with the applicable specifications. |
| 6 | Complete the [coordinator acceptance tests](CONTROL_TESTS.md). | Pass T01–T19. Verify detection of corrupt evidence, timeout retention, report counts, offline replay, and operation without a model. |
| 7 | Verify the full eleven-host suite and repeat runs. | Publish each snapshot, both HTML views and the verdict for each package digest and suite revision. |

Run tool tests on an assigned build host. Keep the workstation as the SSH coordinator.
Use the private [site inventory](../ENVIRONMENT_SETUP/INVENTORY.md). Start each pilot with disposable fixtures.
For device cases, verify the serial number, geometry, mount state, and assignment before use.
Allow a reboot only on an assigned disposable guest. Never reboot the shared Mac.
Verify that a missing driver blocks only dependent work and that the suite leaves prerequisites unchanged.
Test installation of the tool outside the product tree against a different product revision.
Accept full qualification only when every planned case and the required cleanup pass.
Keep run output outside Git. Commit one case adapter, report rule, or shared operation with its required tests.
