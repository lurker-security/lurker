# Freeze the expected cases

Create the case plan before contacting the hosts. Use the suite revision for selection and expected values.
Never derive an expectation from the candidate, a tool probe, a previous pass or a model response.

## Selection rules

1. For full build qualification, add B01–B06, S01–S08 and E01–E11 for each host.
2. Add V01 and V02 from every row in that host's storage table.
3. Expand each listed backend, source kind and filesystem. Keep one case per resulting tuple.
4. Add V03 only for the four reader tuples in the FreeBSD and OpenBSD profiles.
5. Add V04–V10 according to the selection in STORAGE.md. Omit V10 on macOS.
6. Add R01–R08 using the selection in REGRESSION.md. Omit R04 and R05 on macOS.
7. Add every numbered case in the host's OS profile. On Linux, add only the distribution row for that host.
8. Add the Mac USB sample as a distinct hardware extension when the site assigns a device. Always show the sample assignment status.
9. Sort the hosts by ID. Sort their cases by case ID and then by the ordered dimension values below.

Use the default password and cipher profile for V01 and V02. V09 supplies the credential and cipher variations.
For V02, use one directory engine on a verified plain scratch filesystem. Format a disposable image or an assigned plain scratch disk for the native mount.
For V04–V07 and V09, use one file fixture per disk backend and one default backing per directory engine.
Use both privileged and login-user file routes for Linux VeraCrypt.
Use Auto on a qualified reopen. If the public API requires an explicit type, record that selection.
Record each subcheck in a case with multiple actions. All mandatory subchecks must pass.
Give a distinct tuple to each listed input when a row requires separate fixtures or privilege routes.
For other variations in the same fixture, use ordered step IDs within the case.
Never add a second case for a procedure already identified by an ID, such as the Linux Wayland check.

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

Before SSH, compare the executable cases from all development selections with the required qualification scope. For a shared case key, require the same frozen recipe and dependencies in each selection. Report missing case keys and missing numbered procedures. For each procedure, also check its required variants and observations before full dispatch. The window-only S05 cases leave full S05 open.

Publish a scope table for all ten benchmark filesystems on each of the eleven hosts.
Mark every cell as writable, reader-only or outside the profile. Show the applicable backend and source details.
List FAT32 exchange cases separately. Keep planned backends and known feature limits visible in the scope table.
An absent driver for a selected tuple blocks that case. It cannot change the scope table.
Use the [published capability scores](CAPABILITIES.md) when reporting capability separately from this round.

## Dependencies and limits

For a fresh build, add one B04 and one B05 per target in the round. B04 requires a verified checkout and the native build prerequisites. B05 requires B04. Make all installed cases on the host share the verified installation from this one B05. Adding a product case, case variant, or fixture adds zero build or package creation steps.

For an [existing-candidate run](ROUND.md#test-an-existing-candidate), freeze the selected product cases and their product-case dependencies. Verify the installation against the operator's candidate manifest before the first dependent case. Use this verification to satisfy the installed-package prerequisite wherever a recipe names B05. Resolve this dependency in the execution plan. Preserve the canonical recipe bytes, case key, assertions, fixtures and required observations. A test that specifically exercises the build, packaging or installation procedure belongs in build qualification.

Allow one case, several groups or the complete applicable product-case list against the same candidate on each selected host. Merge shared prerequisites by case key. Reject an explicit request for a build or source-only case in this mode. Run source controls such as R05 in a source or build selection. Keep separately selected fault campaigns in their own reports.

Exclude B01–B06 from the existing-candidate plan. Run zero source-test, Lurker build, or package creation commands. An install from saved bytes and restoration of the initial host state earn zero build-case credit. A product-only selection cannot satisfy the full build qualification gate.
Run file containers before the corresponding devices. Require a successful file lifecycle before its device case.
For RAID1C, require both assigned members before create. For V02, require proof of a live backing mount.
Use a fresh fixture for each independent case. In a fault and recovery case, keep the original fixture through readback so the case can check its committed data. In build qualification, run B06 after all live test resources have closed. In a product-only run, verify fixture cleanup and restore any installation changes made by that run.
An earlier failure blocks only a case that needs its result or the same retained resource.
A workspace test failure still permits an independent release build and installed checks.

Use these upper time limits per operation. Measure elapsed time with the monotonic clock.

| Operation | Limit |
| --- | ---: |
| SSH connection or native inventory probe | 30 s |
| Lurker installation or a workspace test stage | 2 h |
| Full native build and packaging per target | 24 h |
| CLI action, payload phase or ordinary close | 10 min |
| Reboot and reconnect on an assigned guest | 15 min |
| Evidence copy per host | 1 h |
| Entire round, including pending hosts | 7 days |

Give each operation its own start time and deadline. Persist the absolute UTC round deadline for restart.
Close observation of a stalled operation at its deadline. Follow ROUND.md for retained resources.
Continue independent cases until the round deadline. Publish all unresolved keys in the partial report.
