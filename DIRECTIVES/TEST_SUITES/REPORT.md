# Test report

Scripts classify each planned key and render the [product template](../../tools/qa/templates/product-report.html.j2).
Use the template, labels, recipes, inputs and host list from the frozen plan.
Use the times in the records. The same inputs and tool revision must produce
the same bytes. Do not use a model, an operator assessment or a Build verdict.

## All-host report

Open the file printed as `qualification_report`. Copy the complete `report`
directory to keep all the links. Keep the copy private.

| Location | Entry point |
| --- | --- |
| Build host | `RESULT_ROOT/ROUND_ID/HOST/bundle/report/index.html` |
| Coordinator | `OUTPUT_ROOT/test/rounds/ROUND_ID/reports/REVISION/report/index.html` |
| Host copy on the coordinator | `report/hosts/HOST/index.html` |

A pilot uses `pilots` in place of `rounds`. A host publishes its report with
its result bundle. The coordinator verifies the bundle and renders the same
report from its receipts. It compares every file and path before it accepts
the host report. It keeps each accepted report intact under `hosts/HOST/`.

If the host report is missing or invalid, the coordinator writes a status
report in its place. The host summary shows that no valid package arrived.
The planned cases stay in the totals. The script does not invent logs or
images for cases without receipts.

### Package contents

| Path | Content |
| --- | --- |
| `index.html` | Offline view with the verdict, host results, issues, case groups and installation operations |
| `results.json` | Run ID, product and suite commits, plan digest, totals, host summaries, case records and operations |
| `manifest.json` | Relative path, size and SHA-256 of every other file in this package |
| `logs/HASH.txt` | Case key, status, reason, times, cleanup, steps, exits and failure observations |
| `evidence/HASH.json` | Recorded step results, expected and observed values and available source log digests |
| `screenshots/HASH-LABEL.png` | Validated desktop image from a specified step |

`HASH` is the SHA-256 of the UTF-8 case key. The last three paths are relative
to a host report. The coordinator links to these same files. It also links to
the case in the host view. All links and image paths must resolve inside the
package. Use the [evidence rules](EVIDENCE.md). Keep raw command output,
private inputs, caches, working files and recovery records outside `report`.

## Classify each planned key

Use the [case selection](CASE_SELECTION.md) for the frozen plan. Count each
product key once. Show B05 and B06 separately as host operations.

| Status | Meaning |
| --- | --- |
| NOT RUN | The case has no result. A stop request can prevent it from starting. |
| NOT APPLICABLE | A saved host rule excludes this case. The report shows the reason. |
| RUNNING | The worker has started this case. |
| PASS | The required checks passed. |
| FAIL | A required check failed. |
| BLOCKED | A prerequisite or dependency prevented the check. |
| ERROR | The script, transfer, evidence or worker could not provide a valid result. |

The pass rate is the number of passes divided by the sum of passes and
failures. If that sum is zero, report no completed cases. An excluded
case stays in the planned count. It cannot prevent a `PASS` verdict.
If the host is offline or preflight stops the run, use the saved rule
for the excluded case. Do not add a start time, a step or a log.
Keep evidence errors visible.

An [abort](ROUND.md#stop-a-round) gives a partial report. The report
shows the round ID and sets `interrupted` to `true` in `results.json`.
Keep completed results. Use `NOT RUN` for cases that the stop request
prevented. Use `ERROR` for a case that started but lost its result.

If a test reboot changes the kernel, the coordinator stops that host.
It checks the original lock, checkpoint and completed receipts before
publication. The partial report keeps verified results. The active case
gets `ERROR` with `KERNEL_CHANGED` and both kernel versions. Later cases
get `NOT RUN`. The host keeps the lock for recovery.

Add the counts across the selected hosts. A product failure gives `FAIL`.
Otherwise, any unresolved case, failed host operation, missing cleanup or
empty product selection gives `INCOMPLETE`. All other completed runs give
`PASS`. The coordinator uses the most severe host verdict in that order.

## Check a copy

Run `lurker-test verify-report DIRECTORY` on either a host report or a
coordinator report. The command reads only the package. It checks the file
list, digests, counts, host and case links, evidence paths and images.
A zero exit code confirms the copy. Read the test verdict separately.
The manifest cannot establish who produced a copy.

## Replay an archived run

Use the original tool revision and the directory that contains the round.
For example, run this command from the coordinator.

```bash
lurker-test report --output-root OUTPUT_ROOT/test/rounds --round ROUND_ID --revision 1
```

The command regenerates the snapshot offline and compares each file with
the published revision. Use `--host HOST` to select a host result. Omit
`--revision` to check the latest revision. A new pilot or recovery does
not replace the original result.

## Separate campaigns and controls

[Campaigns](CAMPAIGNS.md) and [controls](CONTROL_TESTS.md) have their own
results. Keep them outside the ordinary product totals. Use `full-report`
only for a separate review across archives or for a catalog view. It does
not change a published run. Keep older reports with their original tools.
