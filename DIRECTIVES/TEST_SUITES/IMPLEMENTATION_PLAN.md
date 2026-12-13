# Implementation plan for the qualification tool

## Purpose

Follow the [Test Suites scope](SCOPE.md). Use the [completion checklist](COMPLETION_CHECKLIST.md#test-suites-acceptance) for test coverage and acceptance. Host provisioning and installer acceptance are separate work.

Implement `lurker-test` to qualify one product revision on eleven native hosts.
A round is one execution of a fixed test plan. A receipt records the result of one case on one host.
Use the exact installed release for routine product tests. Build one native release per target when the operator needs a new package or requests build qualification.
The coordinator selects the cases before it contacts the hosts. The operator starts the script from the console. The worker executes the selected cases, and the coordinator collects the receipts and publishes a report. An operator can reproduce the report without a network connection.

Reuse the shared Python package, SSH transport and host lock. Check prerequisites directly on the assigned host. Do not require a Setup Apply receipt.
Install the tool outside the product checkout. Accept the product repository as an explicit input.
Record the tools commit as the suite commit. Permit the product commit and the suite commit to differ.

## Host administration boundary

Use the shared [coordinator requirements](../ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements). When a test needs a new capability on the coordinator, add it to that list. Identify the cases that need it and state what the administrator must provide. If it is missing, report the requirement and block the affected work.

Use the eleven SSH hosts and passwordless sudo accounts supplied by the administrator. Use the physical Mac for macOS product tests. Workers may install the Lurker package under test, use assigned fixtures and restore the initial package state. Leave prerequisite installation, OS configuration, VM operations and disk resizing to the administrator.

If a case needs more space, record the path, required space, and available space. Mark the affected case blocked. If a campaign needs an external event, such as a power cut, the administrator supplies the external control separately. Record the campaign as blocked if the event is unavailable.

## Code and command interfaces

Put the implementation under `tools/lurker-lab/src/lurker_lab/suites/`.
Keep product unit tests with the product. Put tests for the qualification tool in `tools/lurker-lab/tests/suites/`.

| Component | Input | Output |
| --- | --- | --- |
| Catalog and planner | Versioned case definitions, host profiles, fixture lock, and site inventory | Ordered case keys, assertions, dependencies, and deadlines |
| Coordinator | Valid plan, verified suite, and either build inputs or a candidate manifest with the selected case inputs | Round manifest, host launch tokens, and collection state |
| Worker | Verified host plan, current prerequisite checks and build inputs or a verified candidate | Native package for a build, installation evidence, case receipts, and cleanup record |
| OS adapters | A typed operation and an assigned resource | Native observations of process, mount, device, boot, or display identity |
| Collector | Host manifests and case receipts | Verified host bundles and an immutable round snapshot |
| Reporter | One verified snapshot and the frozen plan | `results.json`, summary HTML, and detail HTML |
| All-host report | Installed catalog, archived rounds and pilots, optional standalone records | `full-report/index.html` with one row for each case key |

Use these console commands. The first command tests a saved release on one host. The second starts a fresh build pilot on that host.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host debian --candidate-manifest CANDIDATES_JSON --suite storage
lurker-test pilot --config site.toml --repo ./lurker --commit HEAD --host debian --suite storage
lurker-test run --config site.toml --repo ./lurker --commit HEAD
lurker-test collect --config site.toml --round ROUND_ID
lurker-test report --round ROUND_ID --output-root OUTPUT_ROOT/rounds
lurker-test full-report --output-root OUTPUT_ROOT
```

Label every pilot report as a development result. Store it separately from qualification results.
Use all eleven host IDs for `run`. Print the round ID before dispatch. Wait for the round report.
Use `collect` to resume after the coordinator stops or to retrieve late evidence. Use `report` to read a local snapshot.
Preserve the command behavior in the [round procedure](ROUND.md).
Implement its specified script path as a thin entry point to the installed package. Apply the same rule to the [worker interface](ADAPTERS.md).
Keep the existing [SSH job runner](REMOTE.md) available for its current callers.

## Verify the all-host report

1. Install the wheel on a clean coordinator. Run `lurker-test full-report --destination ./preview` outside the checkout. Compare all keys with the [case inventory](TEST_CASES.html). Require eleven hosts and NOT RUN for each case.
2. Collect a partial round. Compare the selected keys and statuses with the published results. Check that all other keys remain visible. Deliver a late result. Check the updated row, the earlier revision and the unchanged original files.
3. Render the same [input records](REPORT.md#all-host-report) on a second system with the same tool version. Reverse the order of the site directories. Change the time zone and the Python hash seed. Require identical HTML bytes and valid internal links.
4. Supply conflicting copies of one run or damage a receipt. Require an error and the previous page. Keep the original test verdicts.

## Reuse an existing candidate

The console implements the saved-candidate procedure below. Complete its native acceptance checks on each target. Keep the build qualification command available when the operator needs a new candidate or needs to test source, build, or packaging.

### Why earlier pilots compiled again

The first plan (`d950c039`) put native build, package installation, product tests, and restoration in one round. This let one report show that the selected source built on the native host, that the resulting package installed, and that its installed files passed the selected cases. The first pilot catalog (`ba81be3d`) scheduled one B04 and one B05 per host. S01 and E01 both required the same B05. B06 tested removal and reinstallation with the same package.

The first console (`1ced9df0`) accepted a source revision and host. It had no input for a saved package. Each new installed-product pilot scheduled a new B04 for each selected host. This included retries and, after the console added more selections, a new invocation for a different case group. `collect` could resume observation of the original worker and its fixed case list. The first console had no path to keep the installation proof from one round and supply it to a new case list. The vault cases needed that proof and the installed files. The new round scheduled the extra build.

Commit `ef3a3423` added plans that use a saved package, and `92607db9` added worker execution against it. Commits `4292213e` and `2e2d2254` added manifest export from verified reports and support for historical installation receipts. Verification of the original package and installed files now supplies the installation proof before the cases start. See the [build decision](BUILD.md#what-needs-a-build).

### Operating rules

1. **Save the build output.** After B04 and B05 succeed for a target, retain the package, installed file manifest and verified producing records outside the directories retired by cleanup. Publish a candidate manifest in the producing archive for the successful targets. Keep that archive available for later runs. An unrelated product-case failure does not change the package identity. Respect any active host or fixture lock.
2. **Accept a candidate as input.** Use `--candidate-manifest FILE` as described in the [round procedure](ROUND.md#test-an-existing-candidate). Bind each selected target to its original package and product commit. Accept a newer suite revision. Plan one case, a group, or a repeat against that package. Apply the [case dependencies](PLAN.md#dependencies-and-limits) and preserve full qualification coverage checks. If the manifest is valid but the package for a selected host is missing or fails verification, block the affected cases. Recover the original package to resume testing that release. If the operator separately requests a build, give the resulting package its own producing record and use it for a new qualification.
3. **Verify on the host.** Verify the detached product checkout for pinned case inputs. Reuse the native package and installed-file checks. Pass the verified installation to the same product-case executor used by a fresh build. On a matching pre-installed host, verify in place. When installing the saved package, record the initial package state, install once before the first case, and restore the initial state after the final case. Run zero B01–B06 cases. A case can require a compiler for its own native probe.
4. **Keep results independent.** Archive the [candidate evidence](EVIDENCE.md#evidence-for-a-saved-candidate) with the current plan. Issue fresh case receipts under a new round ID. Recover interrupted collection by the existing launch token. Display the producing run, digest and current verdict under the [report contract](REPORT.md#summary-view).
5. **Repeat the product tests.** Start each run from the console as the operator. The script prepares a new fixture for each independent case, runs the cases, verifies cleanup, and writes the report. Use the same fixture across the steps of one fault and recovery case. Keep the original package and report when you correct a test script. Run the corrected test with a new suite revision and a new fixture. Record application failures against the tested release.
6. **Compare repeat runs.** Use the same release, suite, hardware, runtime prerequisites, and fixture definitions. Compare the verdict, ordered assertions, expected payload hashes, and cleanup state. For a fault case, verify that the script caused the specified fault before checking the recovered data. Separate changing evidence such as timestamps, process IDs, and elapsed time from the expected result.

### Native acceptance for reuse

1. On a prepared Debian host, run one fresh build pilot with S03 and S04. Require one B04 release build and one B05 DEB from that build. Verify both installed lifecycles and the data after reopen. Check that B06 reinstalls the same bytes. Retain the producing manifest and record the release digest.
2. Use the original manifest with a later suite revision. Run an ordered list of product cases in one invocation. Verify that the host shares one installation and gives each independent case its own fixture. Retry one case in a new round with a new fixture. Compare the product commit, package digest, and installed file digests with the producing run. Require zero B01–B06 cases in the frozen plans and zero Lurker builds, package creation commands, or source-test commands in the recorded operations. Record any source checkout, installation of the saved bytes, and native test-probe compilation separately. Record a separate result for each case and each run.
3. Exercise both initial package states. With the matching package installed, verify it in place and preserve it. With no candidate installed, install the saved bytes and restore the prior state after the cases. Test refusal of a missing package, a changed digest, a wrong product or target, and an unsafe installation. Check that a failure blocks only dependent work. Reconnect to the original round and verify that collection does not execute a case again.
4. On a disposable fixture, run an applicable full-storage or worker-crash test with the same release. Verify the fault, the recovered committed data and cleanup. If a case restarts the host, verify the installed release again before the recovery check. Lost fixtures and reboots do not require another build. Verify that Linux fault scripts enforce the checks or stop before injection when Python optimization is enabled.
5. Repeat the handoff and reuse checks on the other ten native targets. Reuse a verified producing record if one exists. If the original package is unavailable, record the block. A separately requested fresh build starts qualification of a new candidate. Record site restrictions. Verify both HTML views, the case counts, and offline replay, including a prior version 1 report. Record passes, failures, and blocks separately for each target in the [completion checklist](COMPLETION_CHECKLIST.md#build-install-and-restore). Keep native qualification open while a required check has no passing evidence.

## Prepare the catalog

1. Implement the types and fields in the [recipe contract](RECIPES.md). Store executable recipes in the tool package.
2. Give each case a catalog ID, input dimensions, fixture type, privilege, ordered assertions, deadlines, and cleanup requirements.
3. Implement the [selection rules](PLAN.md). Expand the OS profile once for each assigned host.
4. Include B01–B06, S01–S08, E01–E11, V01–V10, and R01–R08 where the selection rules apply.
5. Add the native platform cases. For each Linux host, add its distribution case.
6. Generate the complete ordered keys and dependency graph before SSH. Reject missing recipes, duplicate keys, empty assertion lists, and cycles.
7. Compare the scope table with the [filesystem](FILESYSTEMS.md) and [encryption](ENCRYPTION.md) specifications. Check all ten filesystem cells per host.
8. Keep the expected result in the suite revision. A missing host capability can block a planned case.
9. Give the pilot a fixed development catalog. Require a complete qualification catalog before `run` can start.
10. Implement separate campaigns through explicit selection. Keep their results outside the ordinary round. See the [campaign specification](CAMPAIGNS.md).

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

## Execute a fresh build qualification round

1. Resolve the product and suite commits. Save the inventory, recipe catalog, fixture lock, required capabilities and expected case list.
2. Write the round manifest before SSH. Use its digest to identify the plan in every host receipt.
3. Identify each reachable host. Check for duplicate identities and incorrect assignments before dispatch.
4. Acquire the shared host lock. Check the actual host configuration, permissions, required versions and patches against the plan.
5. Record the observed capabilities and unmet requirements. Block dependent work and continue independent cases where safe. Do not provision or repair the host.
6. Transfer the verified suite and product sources. Use a separate detached product checkout under `source_root/ROUND_ID/`.
7. Compare the commit, tree ID, and clean worktree with the manifest. Reserve the space specified by the recipe.
8. Persist the launch token and worker identity before executing a case. Start one detached worker per host.
9. Execute B01–B03 against the selected source. Record unexpected skips and empty selections as failed assertions.
10. For B04, invoke the product's native builders as the login user. Use a fresh Cargo target for this build identity.
11. For B05, record the initial package state. Verify that the worker can restore it before installation.
12. Install the verified native artifact. Record each installed executable path and digest. On macOS, detach the DMG before application checks.
13. Run installed cases with the recorded paths. Clear development overrides. Run normal use and functional regression before deliberate errors and recovery. Continue independent cases after an unrelated failure.
14. Run one storage case at a time on each host. Check the device identity immediately before each device change.
15. For a desktop case, verify the native graphical session and the installed binary. Use actual input events for S06.
16. Write the ordered observations and redacted logs for each case. Use a private pipe or terminal for generated credentials.
17. After the final storage case, compare the live resource inventory with the initial inventory.
18. Run B06 after the worker closes its live test resources. Restore the initial package state.
19. Publish the host manifest by atomic rename. Collect the verified bundle. Release the lock after verified cleanup.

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

Use the saved-package round procedures for [Linux vaults](ROUND.md#linux-vault-reboot-in-a-round), [NetBSD vaults](ROUND.md#netbsd-vault-reboot-in-a-round), [OpenBSD CRYPTO](ROUND.md#openbsd-crypto-reboot-in-a-round), [OpenBSD CryFS](ROUND.md#openbsd-cryfs-reboot-in-a-round), [DragonFly LUKS1](ROUND.md#dragonfly-bsd-luks1-reboot-in-a-round), [FreeBSD GELI](ROUND.md#freebsd-geli-reboot-in-a-round), and [FreeBSD and DragonFly directory vaults](ROUND.md#freebsd-and-dragonfly-directory-vault-reboot). Use the [standalone FreeBSD procedure](ROUND.md#standalone-freebsd-reboot) for separate native checks. The coordinator stays on the original machine while the assigned guest restarts. Reuse the guest lock, native reboot request, and new-boot checks from the environment tool.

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
| `scripts/build-unix.py` and `scripts/stage-unix.py` | Invoke the selected revision's native builders. Verify source, engine manifests, and staged artifacts. |
| `scripts/build-linux-package.py`, `scripts/build-bsd-package.py`, and `scripts/build-macos-dmg.py` | Select the wrapper for that target. Verify the package digest and the installed payload for B05. |
| `scripts/test-file-encryption-cli.py` | Map each observation to its E-series case. Add the missing recipient, output preservation, and damaged input assertions. |
| Mounted payload and filesystem import scripts | Supply pinned fixtures and explicit binary paths. Compare observed hashes with the fixture lock. |
| Desktop and recovery scripts | Record the actual frontend, native worker, and resource identities. Keep callback and installed desktop results distinct. |

Use the [harness map](HARNESS_MAP.md) to assign the remaining scripts.
For each retained assertion, record its original entry point, expected value, installed artifact, and native privilege.
Remove dependencies on lab usernames, fixed UIDs, dated caches and implicit previous runs. Accept a verified producing run only through the explicit candidate input.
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
| 2 | Run the Debian pilot on an independently prepared host without an Apply receipt. | Build and install a full DEB. Pass S01 and E01 with its installed CLI. Restore the initial package state. |
| 3 | Repeat the pilot on FreeBSD and arm64 macOS. | Verify the installed FreeBSD package and the copied Mac application. Record missing approvals or display access separately. |
| 4 | Test the other eight host profiles in the site inventory. | Produce one native package and installed smoke result per host. Repeat with different SSH aliases and checkout paths. |
| 5 | Implement candidate reuse and add file, filesystem, device, desktop, regression, and native cases in small groups. | Pass the [reuse acceptance checks](#native-acceptance-for-reuse). Run the groups against the same candidate on each target. Compare catalog coverage with the applicable specifications. |
| 6 | Complete the [coordinator acceptance tests](CONTROL_TESTS.md). | Pass T01–T19. Verify detection of corrupt evidence, timeout retention, report counts, offline replay, and operation without a model. |
| 7 | Run the complete suite on the project build hosts. | Publish the eleven-host snapshot, both HTML views, and the verdict for the exact product and suite commits. |

Run tool tests on an assigned build host. Keep the workstation as the SSH coordinator.
Use the private [site inventory](../ENVIRONMENT_SETUP/INVENTORY.md). Start each pilot with disposable fixtures.
For device cases, verify the serial number, geometry, mount state, and assignment before use.
Allow a reboot only on an assigned disposable guest. Never reboot the shared Mac.
Verify that a missing driver blocks only dependent work and that the suite leaves prerequisites unchanged.
Test installation of the tool outside the product tree against a different product revision.
Accept full qualification only when every planned case and the required cleanup pass.
Keep run output outside Git. Commit one case adapter, report rule, or shared operation with its required tests.
