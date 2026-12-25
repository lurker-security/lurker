# Case selection

Use [the inventory](../../docs/qa/TEST_CASES.html) to find a procedure, variant
or complete key. The report uses the same groups.

## Selection rules

Use `lurker-test all --build BUILD_ID` for all eleven hosts.
The [module settings](../../tools/conf/test-modules.toml) disable desktop,
physical disk and experimental filesystem tests. The coordinator and workers
use the same settings from the tool package. Rebuild the tool after a change.
The default and `--suite cli` run all seven CLI groups with B05 and B06.
The inventory retains the disabled desktop groups for reference.
Use `lurker-test pilot --build BUILD_ID --host HOST --suite GROUP` for a group.
Use `all` as the host for all eleven. Select only enabled groups.
Repeat `--suite` to combine groups. Keep group selection separate from named
development suites. For an individual procedure, use `--case A02`. For one
variant, use its complete key on the applicable host. The CLI rejects an
unavailable selection. A pilot with no selection uses the smoke suite.

| Group | Checks |
| --- | --- |
| `cli-vault` | Reference vault files, vault refusals, busy close and metadata |
| `cli-filesystem` | Other supported formats for each vault method and read-only import |
| `cli-directory` | Plain backing filesystems, directory encryption, refusals and metadata |
| `cli-file` | File encryption and decryption, outputs, invalid input and optional tools |
| `cli-platform` | Native settings, compatibility and host-specific behavior |
| `cli-options` | Help, action names, arguments, options, diagnostics and generated credentials |
| `cli-recovery` | Persistence, worker loss, credentials, close and assigned reboots |
| `desktop-ui` | Window lifecycle, navigation, rendering, controls, themes, zoom and Wayland |
| `desktop-features` | Storage, mismatch, CLI exchange, file actions and private Shredder sample |
| `desktop-helper` | Installed helper protocol and storage operations |

Each product case has one group. For example, V01 uses the
[reference column](FILESYSTEMS.md) for `cli-vault` and the other writable
formats for `cli-filesystem`. R06 belongs to `desktop-features`.
Campaigns have separate plans and reports.

## CSV selection

The [example](../../tools/conf/test-selection.example.csv) selects all
eligible assignments. Edit `tools/conf/test-selection.csv` for a local
selection. Git ignores this file. Run the command from the repository root.

```bash
lurker-test all --build BUILD_ID --selection tools/conf/test-selection.csv
```

Each row identifies one variant. The `case` column gives the procedure ID.
The `variant` column gives the remaining key fields after the ID. The
`description` column is for reference. Each host has one column.

| Cell | Meaning |
| --- | --- |
| `X` | Select this variant on this host. |
| Empty | Do not select this assignment. |
| `-` | The catalog has no assignment for this host. |
| `excluded` | A host exclusion applies. |
| `disabled` | The module is disabled. |

Use the CSV option on its own. The coordinator reads the file once and
saves the selected keys in a pilot plan. It skips hosts with no marks.
It adds required cases and the installation and restoration operations.
An empty selection or an invalid mark stops planning before dispatch.
The normal host permissions, module settings and exclusions still apply.
Without `--selection`, the command ignores the CSV.

To select only failed cases on the affected hosts, use the report
directory that contains `index.html` and `results.json`. This command
verifies the report and replaces the local selection. It skips blocked
cases and host operations.

```bash
python tools/qa/generate_inventory.py --csv --failed-from /path/to/report \
  --output tools/conf/test-selection.csv
```

For one CLI cycle, give the full report first. Add each later pilot report
in order. Use a separate output file. Keep the site configuration and
the package fixed. A correction to the runner can unblock a case during a
cycle. If the suite revision changes, each pilot must show the same case
recipe and package digests as the full report. Keep the reports separate.

```bash
python tools/qa/generate_inventory.py --csv --config tools/conf/site.toml \
  --remaining-from FULL_REPORT --remaining-from PILOT_REPORT \
  --output /srv/build/lurker/workspace/remaining.csv
```

The generator verifies the unified reports. It marks `BLOCKED` and `NOT RUN` cases.
It also marks `DISPATCH_ERROR` and `KERNEL_CHANGED` errors without a case
receipt. Check the host before retry. All other results remove the exact
host and case key for the cycle. If there are no marks, stop. Verify host
release before dispatch. Keep the original reports for failure analysis.
Use the full CLI plan again only after the suite changes.

Run `python tools/qa/generate_inventory.py --csv` to update the example.
Add `--check` to compare the files without writing.

## Identity and exclusions

A procedure ID can have many cases. Each case key has eleven fields.

```text
host/id/backend/filesystem/role/source/privilege/frontend/credential/cipher/variant
```

A variant is the key without its host. Count each variant once for each
applicable host. The inventory puts a variant in exactly one section
according to its number of hosts. The sections are all eleven, two to ten,
and one. A site can omit cases that require an unassigned reboot.

The [scope check](../../tools/qa/src/planning/product_scope.py) excludes
retired procedures. The [disk module](../../tools/qa/src/planning/physical_disk.py)
and [experimental format module](../../tools/qa/src/planning/experimental_filesystems.py)
are disabled. A suite name, key, host permission or campaign cannot override
these exclusions. B05 and B06 are automatic operations. A user cannot select
them as product cases. Source validation and package creation belong to Build.

## Host exclusions

Use [test-exclusions.toml](../../tools/conf/test-exclusions.toml) next to
the site file. If you use `--config`, put the exclusion file in the same
directory as that site file. Review the rules after a change to the
packages or kernel. A new round reads the file once. The worker and report
use the saved rules. A change cannot alter an earlier round.

Each `[[exclusions]]` table needs `hosts`, `cases` and a short `reason`.
Select at least one field from `variant`, `filesystem` and `backend`.
All fields must match the key. Use exact values. The planner rejects
unknown hosts, duplicate matches and rules that match no case in the
full host plan. A rule can select only CLI product cases.

For example, select A02 with `variant = "gnupg-add"` to exclude only
recipient addition. A rule with V01 and V02 and a `filesystem` value
applies to all matching vault methods on the listed hosts.

A rule keeps the key in the plan. The worker skips the case before it
prepares the fixture. The [report](REPORT.md#classify-each-planned-key)
shows the reason. The planner does not query GnuPG for recipient support.
The other GnuPG cases still run. Keep product failures in the report.

For an old site with a GnuPG rule, move the rule to the new file and
remove the old setting. The planner accepts the old rule only if the
exclusion file is absent.

## Execution order

The coordinator fixes the case keys, recipes, required inputs, expected
observations, time limits and report template. A SHA-256 digest identifies
each recipe. The worker rebuilds the selection from the same inputs and
checks it before dispatch. It refuses a different plan.

The scheduler runs B05 first. It processes ready cases by phase and then
by key. The phases cover ordinary actions, refusals, recovery and assigned
reboots. The worker runs B06 after the product cases. One host lock protects
the complete run and each continuation after a restart.

## Dependencies and limits

- B05 uses the matching installation or installs the supplied release.
- Each case gets a private directory. Keep the same fixture through a
  restart or readback. Require a successful prerequisite before a dependent case.
- A failure can block dependent cases. An unresolved resource can prevent
  later work on the same host. Preserve the evidence and lock in this condition.
- B06 checks that there are no live test resources and restores the initial
  installation. The report shows its result separately.
- Use the deadline in the frozen recipe. The overall limit is 12 hours.
  Resuming collection does not extend the original deadline.

## Planner and worker boundaries

The [planner](../../tools/qa/src/qa_planner.py) reads the site and published
release. It verifies coverage against the [product matrix](FILESYSTEMS.md).
The [worker](../../tools/qa/src/worker.py) uses fixed [operations](../../tools/qa/src/operations.py).
The [report tools](../../tools/qa/src/reports/) use the saved receipts and
template. No operational tool reads specifications to determine a result.
