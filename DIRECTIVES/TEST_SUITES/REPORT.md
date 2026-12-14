# Report contract

Apply the [deterministic execution rules](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution).
Only scripts may classify results and generate the report. Never use an LLM,
agent, manual result or Build verdict to fill a QA row. Apply the [QA catalog](PLAN.md)
to new reports. Retain original scopes and outcomes for older snapshots.

Produce one report per round snapshot. Use two offline HTML views, `index.html` and `detail.html`.
Produce the same two views on each host for its own cases. Set the scope to the host ID or `round`.
Use the immutable snapshot cutoff as the report time. Repeated rendering from identical inputs must produce identical bytes.

## All-host report

Use [full-report.html.j2](full-report.html.j2) for the complete catalog. The installed tool includes the template and [report labels](report-labels.json). Use the same template before the first test, during collection, and after the last result. See the [console commands](ROUND.md#read-the-all-host-report).

1. Start with all eleven host profiles. Expand the registered cases from the suite catalog. Show each exact case key once. Keep the same host order and sort the keys within each host.
2. Show all six [case statuses](#classify-each-planned-key) for the catalog, each host and each suite. Count PASS and FAIL as executed.
3. Show NOT RUN for an untested catalog key. A plan alone proves neither launch nor completion. An empty report has no test verdict.
4. Show planned, optional and pilot-only keys separately. Keep keys from older catalogs in the history section for cases outside the catalog. Exclude these groups from registered totals. For a published qualification, count only the registered keys in its frozen plan. List other registered keys under Other catalog entries. Mark their scope EXCLUDED. This label gives no test credit and does not change the case status or its history. Keep the full inventory for the empty template and pilot previews.
5. Use one snapshot for all keys. Select the latest numeric revision of the most recently started published qualification. If none exists, select the latest published pilot. Show NOT RUN for keys outside this snapshot. Compare the frozen creation times in UTC. For equal times, use the greater round ID in text order. A later plan without a snapshot cannot replace a published result.
6. Retain every revision and earlier failure. Show the package digests, product revision when known, suite revision, run type, cutoff and verdict. Compare recipe and package digests before comparing attempts. Results from different products or pilots cannot establish a release verdict.

Read the plan and the presentation from the frozen input lock. Check the round and host results against the snapshot. Verify the cited host receipts and coordinator records for each decision. Use `lurker-test report` to replay a single snapshot with the complete evidence checks and its original template.

For BLOCKED, show the capability and any missing check IDs from the verified probe. For a blocked dependency, show the required case key. For an older archive without a probe, show its recorded reason.

Use one copy of each identical input. Reject conflicting copies, unknown round IDs and missing source directories. If rendering fails, keep the previous page. For a fixed suite version and the same input records, the output bytes must be identical. Do not use the current time, directory names of the site, file times, host discovery, network services or generated prose to make the page.

### Separate campaigns and controls

Use the [campaign commands](CAMPAIGNS.md) and the coordinator control runner.
The scripts must save the evidence and generate the report. Do not create status files by hand.

For a package campaign, keep each plan and its immutable report revisions in
`OUTPUT_ROOT/campaigns/<round-id>/`. Show these results separately from the ordinary cases.
For a standalone control, the runner writes `OUTPUT_ROOT/supplemental/CHECK/HOST/RUN.json`.
Use a check ID from [report-labels.json](report-labels.json) and a unique run ID.
Verify the referenced evidence before the report uses the result.

Show old status files without a verified evidence format as historical observations only.
Keep their original labels, steps, source names and SHA-256 digests.
Reject unknown evidence formats. Exclude secrets and raw logs from display fields.
A separate observation cannot supply or replace a native case result.

## Classify each planned key

Use these statuses for [package rounds](EVIDENCE.md#package-only-round). Retain original statuses in historical archives.
Use exactly one status per key at each snapshot. Only NOT RUN and RUNNING are temporary for a selected key.

| Status | Meaning | Required evidence |
| --- | --- | --- |
| NOT RUN | The case has not started. | Catalog or plan with no recorded start. |
| RUNNING | The worker started the case. | Recorded case start without a terminal result. |
| PASS | All required assertions and cleanup checks passed. | Verified complete receipt. |
| FAIL | An installed product or package assertion failed. | First failed assertion, expected value and actual observation. |
| BLOCKED | A known prerequisite, device, display or dependency prevented execution. | Failed check or dependency, with the specific reason. |
| ERROR | The automation could not execute the test or establish its outcome. | Script, worker, transfer or verification error with the specific reason. |

### Recovery and final results

- Track connectivity separately. Show the last observed progress and its time during [automatic SSH recovery](IMPLEMENTATION_PLAN.md#adaptive-ssh-polling).
  A lost reply does not prove that a case started, stopped or failed. Retry an interrupted transfer before classifying it.
- Preserve verified outcomes. If preflight identified a missing prerequisite before worker launch, keep BLOCKED and the measured reason for affected keys even without a host receipt.
- For a completed worker with no required receipt, use ERROR with `RESULT_ABSENT`. For an invalid receipt, use ERROR with `RESULT_INTEGRITY_ERROR`.
  Reject a PASS with missing assertions. Reject an unverified bundle as a whole. Limit a bad receipt in a verified bundle to that key.
- At the collection deadline, give every unresolved selected key an ERROR with the recorded cause, such as `SSH_UNREACHABLE` or `COLLECTION_TIMEOUT`.
  Show the last successful contact if known, number of attempts and deadline. State that the product outcome is unknown.
  Keep unselected catalog keys outside round totals. Publish late verified results in a new revision. Preserve the earlier revision.
- Require a reason code and a clear explanation for every FAIL, BLOCKED and ERROR. Link available evidence.
  A worker crash or script exception is ERROR. A verified violation of a product time limit is FAIL. A monitor timeout alone is ERROR.
- Preserve the measured prefix of an interrupted test. A BLOCKED case can have zero steps.
  A negative case passes only if the expected rejection and preservation checks succeed. Allow only resources that the recovery case explicitly retains.
  A verified product cleanup failure is FAIL. A script cleanup failure or uncertain cleanup is ERROR. Record secondary errors without replacing an established FAIL.
- Reject an empty plan before launch. An empty presentation scope is INCOMPLETE. Keep unexpected skips and zero discovered tests as failed build assertions.

### Verdict and compatibility

A host with any FAIL is FAIL. Otherwise a host with any ERROR, BLOCKED, unfinished key or unresolved cleanup is INCOMPLETE.
A host passes only when all its planned cases pass and its final inventory meets its declared cleanup contract.
Apply the same priority to the eleven host verdicts. Preserve incomplete counts on a failed round.
Use exit 0 for PASS, 1 for FAIL and 2 for INCOMPLETE. Use 64 for invalid invocation or an invalid site file.
Show a separate `functional_verdict` for package QA. Only for a verified
matching installation, exclude the unexecuted B05 installation and B06
removal blocks from this second verdict. Require a nonempty selection and
clean final inventory. Keep both blocks in the qualification verdict,
counts and exit code. Never give credit for an installer that did not run.
An offline report command returns the verdict of its selected snapshot.

Replay archived reports with their original schema and template. In a new consolidated view, map legacy MISSING and INVALID to ERROR.
Show the original label, source and reason. Do not infer a cause that the archive does not record. Preserve every recorded FAIL.
Keep publication and transfer metadata separate from the six case statuses.

## Summary view

Show the round ID, suite revision, report revision, cutoff and verdict.
Show each host, OS release, architecture, package digest, installation state,
cleanup and elapsed time. Show the source revision as unknown if unavailable.
Do not require the producing run, a setup receipt or a build report.
Distinguish verification of an existing installation from installation of the
supplied package. Count only the current QA plan. Show an unmet prerequisite
as BLOCKED for affected cases. Record a failed product installation assertion
as FAIL. Record an automation fault as ERROR. Preserve earlier verified failures.
For a retry, keep the earlier report and publish the new attempt under its own round ID. Show whether the compared attempts used the same package digest.
For an absent host, show its ID, expected OS and planned count. Use an em dash for unavailable observations.
Show the planned total and all six status counts on each host row. Count each key once. Use a labeled bar for executed cases.
The numerator is PASS plus FAIL. The denominator is all planned keys. Label the bar “Cases executed”.
Show both counts as text. For a zero denominator show “No cases” and omit the bar.
Show at most the first 20 exceptions across the selected scope. Include the case key, status, reason and first failed assertion or dependency.
Give the omitted count and a link to the detailed report. Keep every exception in that view.
Use fixed text for each reason code. Include the recorded diagnostic.
Sort exceptions by FAIL, ERROR, BLOCKED, then by host and case key. Show progress separately.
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
| `totals` | Ordered label/count pairs. Use Planned, NOT RUN, RUNNING, PASS, FAIL, BLOCKED and ERROR. |
| `hosts` | One row per selected host. Set ID, platform, verdict, executed, planned, build, digest, outcomes, cleanup, elapsed and manifest link. Format durations as integer milliseconds with the unit. |
| `cases` | Sort by host and case key. Use the key, status, reason, artifact, first observation, times, duration, cleanup and evidence links. Set the anchor to `case-` plus SHA-256 of the UTF-8 key. |
| `exceptions`, `omitted` | Take the first 20 sorted exceptions. Subtract the displayed count from the total exception count. |
| `steps` on each case | Show argv as a JSON array. Show expected and observed as compact JSON with sorted object keys. Include exit, duration, excerpt, log byte count and full log link. |
| `filesystems`, `matrix` | Use ext4, btrfs, xfs, apfs, ufs1, ufs2, hammer2, ntfs, exfat, zfs in this order. Each host row has ten scope cells. |
| `limits`, `comparison` | Use fixed profile limits and sorted baseline transition counts. Use the specified no-baseline text when applicable. |

Supply plain strings to the template. Never mark evidence as trusted HTML.
For a retained resource, include its ID and inventory link in the case evidence.
For a missing log, put the reason in the first observation or the step's observed value.
For host elapsed time, use the difference between its first and last measured phase times. Use an em dash if either is absent.
Use only the frozen inputs as links. Compute each URL relative to the selected view.
