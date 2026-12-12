# Report contract

Produce one report per round snapshot. Use two offline HTML views, `index.html` and `detail.html`.
Produce the same two views on each host for its own cases. Set the scope to the host ID or `round`.
Use the immutable snapshot cutoff as the report time. Repeated rendering from identical inputs must produce identical bytes.

## All-host report

Use [full-report.html.j2](full-report.html.j2) for the complete catalog. The installed tool includes the template and [report labels](report-labels.json). Use the same template before the first test, during collection, and after the last result. See the [console commands](ROUND.md#read-the-all-host-report).

1. Start with all eleven host profiles. Expand the registered cases from the suite catalog. Show each exact case key once. Keep the same host order and sort the keys within each host.
2. Show totals for all registered cases, each host and each suite. Count PASS and FAIL as executed. Keep BLOCKED, MISSING and INVALID separate. Use the definitions below.
3. For a case with no published result, show UNPUBLISHED if a supplied plan selected it. Otherwise show NOT RUN. An empty report has no test verdict.
4. Show planned, optional and pilot-only keys separately. Keep keys from older catalogs in the history section for cases outside the catalog. Exclude these four groups from registered totals.
5. For each key, use the latest numeric revision of the most recently started run that published a result. Compare the frozen creation times in UTC. For equal times, use the greater round ID in text order. A later plan without a snapshot cannot replace a published result.
6. Retain every revision and earlier failure. Show the product and suite commits, the run type, the cutoff and the verdict for each published run. Review the recipe and package digests before comparing attempts. Results from different products or pilots cannot establish a release verdict.

Read the plan and the presentation from the frozen input lock. Check the round and host results against the snapshot. Check the cited manifests and the receipts for PASS, FAIL and BLOCKED. Use `lurker-test report` to replay a single snapshot with the complete evidence checks and its original template.

For BLOCKED, show the capability and any missing check IDs from the verified probe. Use the general reason when the archive does not contain a probe.

Use one copy of each identical input. Reject conflicting copies, unknown round IDs and missing source directories. If rendering fails, keep the previous page. For a fixed suite version and the same input records, the output bytes must be identical. Do not use the current time, directory names of the site, file times, host discovery, network services or generated prose to make the page.

### Separate campaigns and controls

Keep each observation under `OUTPUT_ROOT/supplemental/CHECK/HOST/RUN.json`. Use a check ID from [report-labels.json](report-labels.json), a host ID or `coordinator`, and a different file name for each attempt. Supply the script result when it has a supported status. For a separate observation, use a record like this example for `supplemental/full-storage/debian/attempt-01.json`.

```json
{
  "status": "BLOCKED",
  "report_scope": "Installed package, gocryptfs, full backing store",
  "report_note": "The test fixture had less than the required free space."
}
```

Use PASS, FAIL, BLOCKED, MISSING, INVALID, PARTIAL, SKIPPED, ERROR or NOT RUN. The reader also accepts passed and failed. The optional `cases` or `steps` list can contain observations with `name` and `status`. Keep secrets and raw logs out of display fields. The report shows the source name and SHA-256 digest. Each status applies only to that observation. No record gives NO RESULT. These records cannot supply or replace a native case result.

## Classify each planned key

Use only one terminal status per planned key. Apply these rules in order.

| Input | Status | Reason code |
| --- | --- | --- |
| Invalid transfer or invalid receipt identity, schema, hash or assertion set | INVALID | integrity |
| No verified host input or no terminal receipt at cutoff | MISSING | no-host or no-receipt |
| A required prerequisite, device assignment, display or preceding case prevented execution | BLOCKED | setup, device, display or dependency |
| A product or build assertion failed | FAIL | assertion |
| An operation that started exceeded its deadline | FAIL | timeout |
| The test script stopped with an execution error | FAIL | script-error |
| Required cleanup failed or its ownership is uncertain after execution | FAIL | cleanup |
| All mandatory assertions and cleanup conditions match | PASS | ok |

The host writes PASS, FAIL or BLOCKED. The collector can also assign INVALID or MISSING.
Use PASS or FAIL for executed step assertions. A negative test passes only when the expected rejection and its preservation checks succeed.
An expected recovery case can retain its declared failed-session evidence and still pass.
An undeclared retained live resource fails cleanup. If a timeout caused retention, keep timeout as the primary reason.
A valid short FAIL receipt can end at its first failed step. A valid BLOCKED receipt can have zero steps.
For a script error, keep the observations already made and identify the code location and next assertion. Record any unresolved cleanup. If a script error occurs during cleanup after an assertion fails, keep that assertion as the primary failure.
A PASS with missing assertions is INVALID. An empty plan is invalid before launch. A displayed empty scope is INCOMPLETE. Record unexpected skips and zero discovered tests as failed build assertions.

A host with any FAIL is FAIL. Otherwise a host with INVALID, MISSING, BLOCKED or unresolved host cleanup is INCOMPLETE.
A host passes only when all its planned cases pass and its final inventory meets its declared cleanup contract.
Apply the same priority to the eleven host verdicts. Preserve incomplete counts on a failed round.
Use exit 0 for PASS, 1 for FAIL and 2 for INCOMPLETE. Use 64 for invalid invocation or an invalid site file.
An offline report command returns the verdict of its selected snapshot.

## Summary view

Show the round ID, product and suite commits, report revision, cutoff and verdict.
Show each host, OS release, architecture, build/package state, native package digest, cleanup and elapsed time.
For a run that uses a saved candidate, identify the producing run and package digest for each host. State whether this run verified the installed copy or installed the saved package. Count only the current plan's cases. A passing product-only report establishes the result of that selection. Build qualification requires its own B01–B06 results.
For a retry, keep the earlier report and publish the new attempt under its own round ID. Show whether the compared attempts used the same package digest.
For an absent host, show its ID, expected OS and planned count. Use an em dash for unavailable observations.
Show planned, PASS, FAIL, BLOCKED, MISSING and INVALID totals. Count case keys once.
Show all five outcome counts on each host row. Use a labeled bar for executed cases.
The numerator is PASS plus FAIL. The denominator is all planned keys. Label the bar “Cases executed”.
Show both counts as text. For a zero denominator show “No cases” and omit the bar.
Show at most the first 20 exceptions across the selected scope. Include the case key, status, reason and first failed assertion or dependency.
Give the omitted count and a link to the detailed report. Keep every exception in that view.
Use fixed text from the reason table for a missing input.
Sort exceptions by FAIL, INVALID, BLOCKED, MISSING, then by host and case key.
Include the ten-filesystem scope table with the source and role available in the detail view.
Display approved exclusions and known limits separately. Exclude them from execution counts.

## Detail view

Show every planned case, all dimensions, the actual artifact digest, ordered steps, expected and observed values.
Include start/end UTC, duration, operation exit, redacted command, cleanup and retained resource references.
Link the verified host manifest, full private text logs and evidence from their matching case.
Show the first 4096 UTF-8 bytes of each redacted step log, ending at a complete character.
For a longer log, show its byte count and a link to the complete file.
For missing evidence, show a text reason. Never create a link to an absent file.

Derive all tables and bars from the same classified keys.
Sum host totals to obtain round totals. Do not average host percentages.
A baseline comparison is optional evidence only when the site supplies a previous verified snapshot.
Compare the intersection of identical keys, recipe digests, fixture digests and host profiles.
Label PASS to FAIL as regression and FAIL to PASS as recovered. Label other transitions with their actual statuses.
Report added, removed and incomparable keys separately. Without a comparable baseline, use “No comparable baseline”.

Use UTF-8 HTML5, native tables, text status labels and local relative links.
Escape all display values. Build link destinations only from validated local manifests and published report paths.
Open both views without JavaScript, external fonts, network requests or a model service.
Never calculate a filesystem support score, cause or suggested fix from a log.


## Template inputs

Use `report.html.j2` with Jinja 3, automatic HTML escaping and strict undefined values.
Select `view=summary` or `view=detail`. Reject other values.
Supply immutable `scope`, `round_id`, `verdict`, `revision`, `cutoff`, `product_commit` and `suite_commit`.
Build the view data with these rules.

| Input | Mapping |
| --- | --- |
| `totals` | Ordered label/count pairs. Use Planned, PASS, FAIL, BLOCKED, MISSING and INVALID. |
| `hosts` | One row per selected host. Set ID, platform, verdict, executed, planned, build, digest, outcomes, cleanup, elapsed and manifest link. Format durations as integer milliseconds with the unit. |
| `cases` | Sort by host and case key. Use the key, status, reason, artifact, first observation, times, duration, cleanup and evidence links. Set the anchor to `case-` plus SHA-256 of the UTF-8 key. |
| `exceptions`, `omitted` | Take the first 20 sorted nonpass rows. Subtract the displayed count from the total nonpass count. |
| `steps` on each case | Show argv as a JSON array. Show expected and observed as compact JSON with sorted object keys. Include exit, duration, excerpt, log byte count and full log link. |
| `filesystems`, `matrix` | Use ext4, btrfs, xfs, apfs, ufs1, ufs2, hammer2, ntfs, exfat, zfs in this order. Each host row has ten scope cells. |
| `limits`, `comparison` | Use fixed profile limits and sorted baseline transition counts. Use the specified no-baseline text when applicable. |

Supply plain strings to the template. Never mark evidence as trusted HTML.
For a retained resource, include its ID and inventory link in the case evidence.
For a missing log, put the reason in the first observation or the step's observed value.
For host elapsed time, use the difference between its first and last measured phase times. Use an em dash if either is absent.
Use only the frozen inputs as links. Compute each URL relative to the selected view.
