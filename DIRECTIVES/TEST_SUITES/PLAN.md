# Freeze the expected cases

Create the case plan before contacting the hosts. Use the suite revision for selection and expected values.
Never derive an expectation from the candidate, a tool probe, a previous pass or a model response.

## Selection rules

1. For full QA, include the B05 installation checks, B06 lifecycle, S01–S08 and E01–E11 for each applicable host. Apply the [ownership rules](BUILD.md#what-needs-a-build).
2. Add V01 and V02 from every row in that host's storage table.
3. Expand each listed backend, source kind and filesystem. Keep one case per resulting tuple.
4. Add V03 only for the four reader tuples in the FreeBSD and OpenBSD profiles.
5. Add V04–V10 according to the selection in STORAGE.md. Omit V10 on macOS.
6. Add R01–R04 and R06–R08 using the selection in REGRESSION.md. Omit R04 on macOS.
7. Add the native platform cases. On Linux, add only the distribution row for that host. Reserve R05 and DragonFly Y03 for Build source validation.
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

Verify the [supplied package](BUILD.md#candidate-reuse-across-runs) once per host.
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
| Native build and packaging per target (Build only) | 24 h |
| CLI action, payload phase or ordinary close | 10 min |
| Reboot and reconnect on an assigned guest | 15 min |
| Evidence copy per host | 1 h |
| Entire round, including pending hosts | 7 days |

Give each operation its own start time and deadline. Persist the absolute UTC round deadline for restart.
Close observation of a stalled operation at its deadline. Follow ROUND.md for retained resources.
Continue independent cases until the round deadline. Publish all unresolved keys in the partial report.
