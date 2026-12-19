# Freeze the expected cases

Create the case plan before contacting the hosts. Use the suite revision for selection and expected values.
Never derive an expectation from the candidate, a tool probe, a previous pass or a model response.

The full inventory includes pending and experimental cases. Select by
the [support catalog](../SPECS/CATALOGS/README.md), target and documented
[delivery route](../SPECS/DEVELOPMENT.md#delivery-of-patches-and-extensions).
Test the ordinary driver where it already provides the operation. Include
experimental filesystem cases on the same stable target when the driver
and application support the operation through a user installation.
Report their scope separately. Preserve refusal checks for unavailable
operations.

The executable catalog still includes cases outside that scope. For
example, DragonFly directory cases require writable FUSE and engines
absent from the stable package. A scheduled case does not authorize
provisioning those dependencies. Preserve any recorded blocks or failures.
Never change an expected result after dispatch.

## Selection rules

1. For full QA, include the B05 installation checks, B06 lifecycle, S01–S08 and E01–E11 for each applicable host. Apply the [ownership rules](PACKAGE_INSTALLATION.md#what-needs-a-build).
2. Add V01 and V02 from every row in that host's storage table.
3. Expand each listed backend, source kind and filesystem. Keep one case per resulting tuple.
4. Add V03 only for eligible readers in the FreeBSD and OpenBSD profiles.
5. Add V04–V10 according to the selection in STORAGE.md. Omit V10 on macOS.
6. Add R01–R04 and R06–R08 using the selection in REGRESSION.md. Omit R04 on macOS.
7. Add the native platform cases. On Linux, add only the distribution row for that host. Reserve R05 for Build source validation. Keep DragonFly Y03 inactive in stable builds.
8. Keep the optional Mac USB sample as a separate hardware extension.
   Show its assignment status. Defer execution of this extension and OCR
   during this [phase](SCOPE.md#execute-and-report).
9. For the catalog and reports, sort hosts by ID and cases by case ID and
   ordered dimensions. Use the [execution order](#execution-order) on each host.

Use the default password and cipher profile for V01 and V02. V09 supplies the credential and cipher variations.
For V02, use one directory engine on a verified plain scratch filesystem. Format a disposable image or an assigned plain scratch disk for the native mount.
For V04–V07 and V09, use one file fixture per disk backend and one default backing per directory engine.
Use both privileged and login-user file routes for Linux VeraCrypt.
Use Auto on a qualified reopen. If the public API requires an explicit type, record that selection.
Record each subcheck in a case with multiple actions. All mandatory subchecks must pass.
Give a distinct tuple to each listed input when a row requires separate fixtures or privilege routes.
For other variations in the same fixture, use ordered step IDs within the case.
Never add a second case for a procedure already identified by an ID, such as the Linux Wayland check.

When both labels select the same operations, run the Linux UFS2 directory
checks under V02 instead of L05. Run the DragonFly LUKS1 file smoke check
under S03 instead of Y01. Keep L05 LUKS2 and Y01 VeraCrypt. Keep individually
selected aliases available for pilots. Compare the full recipes except for
key, ID and suite before removing a duplicate. Preserve separate runs if
any check differs. Never copy a result to the omitted key.

## Identity and exclusions

Use a stable case key with these ordered fields. Use lower-case ASCII slugs for dimension values.

```text
host/id/backend/filesystem/role/source/privilege/frontend/credential/cipher/variant
```

Use `none` for an unused dimension. Use `inner` or `backing` for the storage role.
Use `file`, `device`, `file-backed-dir`, `device-backed-dir` or `physical-sample` for a storage source.
Use the upper-case catalog ID unchanged. Use `default` as the ordinary variant.
Freeze alternative variants in the recipe. Examples include `direct`, `survivor-a` and `survivor-b`.
Use stable recipe labels for credentials. Never use credential values in a key.
Reject duplicate keys, unknown IDs, cycles, an empty assertion list or a missing recipe before dispatch.

Verify the required qualification keys, variants, dependencies and observations before SSH. Reject conflicting definitions for the same key. Apply the [desktop window checks](DESKTOP_WINDOW.md) to S05.

Publish a scope table for all ten benchmark filesystems on each of the eleven hosts.
Mark every cell as writable, reader-only or outside the profile. Show the applicable backend and source details.
List FAT32 exchange cases separately. Keep planned backends and known feature limits visible in the scope table.
An absent driver for a selected tuple blocks that case. It cannot change the scope table.
Use the [published capability scores](CAPABILITIES.md) when reporting capability separately from this round.

## Execution order

Freeze the order before SSH. Use the same rules in the planner and worker.
Keep the [case key](#identity-and-exclusions) independent of the execution order.

1. Verify the package and initial installation state. Complete the B05
   installation checks required for the selected product cases.
2. Run normal operations, feature checks and functional regressions.
3. Run deliberate refusals and error cases, then crash and recovery checks.
   Run authorized reboot cases last among the product tests.
4. After the live resources close, perform B06 when selected. Verify final
   cleanup and restore the initial package state on every safe exit.

Classify each existing recipe by the operation it exercises. A recovery
test can have a regression ID. For example, run S03 ordinary vault use
before [R03 folder worker recovery](REGRESSION.md#r03-folder-worker-recovery).
Keep the ordered steps within one case together. Use the full case key to
break ties between equally ready cases in the same phase.

Keep all declared dependencies. Reject a plan with a dependency on a later
phase before dispatch. Scheduling a case earlier does not make it a success
requirement for unrelated cases. Continue independent cases after a failure
when the resources are safe. Run [separate campaigns](CAMPAIGNS.md) only by
explicit selection. Never add them to the ordinary round.

## Dependencies and limits

Verify the [supplied package](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs) once per host.
Use the verified installation for all dependent cases. Resolve an old B05
dependency to this check. Keep the installation assertions and their evidence.
A matching installation permits product tests. An in-place check cannot prove
that removal or installation succeeded. Test the actual cycle separately in B06.

Merge shared prerequisites by case key. Preserve product case keys, assertions,
fixtures, dependencies and required observations. Reject B01–B04, package
creation, R05 and Y03 in the QA planner and worker. Apply the same rules to
full runs, selections, repeats and campaigns. Check QA completeness against
the QA catalog. Keep the Build checks in their own catalog and report.
Run file containers before the corresponding devices. Require a successful file lifecycle before its device case.
For RAID1C, require both assigned members before create. For V02, require proof of a live backing mount.
Use a fresh fixture for each independent case. Keep the original fixture through recovery and readback. Run B06 after closing the live test resources. On every run, verify cleanup and restore the initial package state even if B06 was outside the selection.
An earlier failure blocks only a case that needs its result or the same retained resource.
Build results cannot block an independently supplied compatible package.

Use these upper time limits per operation. Measure elapsed time with the monotonic clock.

| Operation | Limit |
| --- | ---: |
| SSH connection or native inventory probe | 30 s |
| Lurker installation | 2 h |
| Source validation stage (Build only) | 2 h |
| Complete source validation (`lurker-build validate`) | 4 h |
| Release build and packaging (`lurker-build all`), including pending hosts | 45 min |
| CLI action, payload phase or ordinary close | 10 min |
| Reboot and reconnect on an assigned guest | 15 min |
| Evidence copy per host | 1 h |
| Entire QA round, including pending hosts | 12 h |

Give each operation its own start time and deadline. Persist the absolute UTC round deadline for restart.
Close observation of a stalled operation at its deadline. Follow ROUND.md for retained resources.
Continue independent cases until the round deadline. Publish all unresolved keys in the partial report.

## Planner and worker boundaries

The Python project in `tools/` combines the `src/` directories of
`common/`, `environment/`, `build/` and `qa/` in one wheel.
Each directory has its own `tests/`. Product unit tests stay with the product.
Each operational module can import common utilities. Prohibit direct imports
or calls between the three operational modules, including worker entry points.

In [suites/](../../tools/qa/src/lurker_lab/suites/), the command, coordinator,
worker and operation registry are at the top level. Use `planning/` for catalogs
and selection, `packages/` for installation and `reports/` for publication.
Shared checks are in `file_crypto/`, `directories/`, `storage/`, `interfaces/`
and `desktop/`. Each OS has its own directory. The BSD adapters also share
`bsd/`. Separate campaigns use `campaigns/`.

Start local test discovery in [QA tests](../../tools/qa/tests/).
It includes the subject and OS directories. The fixed coordinator controls
keep their module names at the top level.

| Component | Input | Output |
| --- | --- | --- |
| Catalog and planner | Versioned case definitions, host profiles, fixture lock, and site inventory | Ordered case keys, assertions, dependencies, and deadlines |
| Coordinator | Verified suite, fixed plan, target packages and selected case inputs | Round manifest, launch tokens and collection state |
| Worker | Verified host plan, assigned package, fixtures and current observations | Installation evidence, case receipts, logs and cleanup record |
| OS adapters | A typed operation and an assigned resource | Native observations of process, mount, device, boot, or display identity |
| Collector | Host manifests and case receipts | Verified host bundles and an immutable round snapshot |
| Reporter | One verified snapshot and the frozen plan | `results.json`, summary HTML, and detail HTML |
| All-host report | Installed catalog, archived rounds and pilots, optional standalone records | `full-report/index.html` with one row for each case key |

Use three storage fixture types. Enforce the fixture type in the planner and in the native worker.

| Case | Required fixture | Required observation |
| --- | --- | --- |
| V01 | One encrypted file container or assigned device with an inner filesystem | Identify the decrypted device and the mounted inner filesystem. Verify writes after close and reopen. |
| V02 | One directory engine on a plain scratch filesystem | Verify the backing mount and its plain source before creating the vault. Reject encrypted backing. |
| V03 | A verified reader seed in the specified container | Check the native read-only mount flags and the expected file digests. |

Use the [fixture specification](FIXTURES.md) for payload bytes, seed images, and stable device identities.
Use a reproducible native procedure for each reader seed. Record its formatter options, origin, byte length, and SHA-256 digest.
Verify the inputs before dispatch. If an input is unavailable, block only its dependent cases.
Test the V02 guard with synthetic topology records. The guard test requires no second encryption layer.

## Execute a package test round

1. Verify the release and record its package digests and the suite revision. Save the inventory, recipes, fixture lock, required capabilities and expected case list.
2. Write the round manifest before SSH. Use its digest to identify the plan in every host receipt.
3. Identify each reachable host. Check for duplicate identities and incorrect assignments before dispatch.
4. Acquire the shared host lock. Check the actual host configuration, permissions, required versions and patches against the plan.
5. Record the observed capabilities and unmet requirements. Block dependent work and continue independent cases where safe. Do not provision or repair the host.
6. Transfer the verified suite and selected test inputs. Verify the local package against the manifest. Verify their digests and reserve space only for selected operations.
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
Apply the deadlines in the [case plan](CASE_SELECTION.md). If a storage operation times out, record the timeout and retain its lock.
If ownership is uncertain, preserve the worker and its fixture. Continue work on independent hosts.
