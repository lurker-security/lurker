# Evidence format

Use UTF-8 JSON for records. Reject duplicate object keys, unknown fields, nonfinite numbers and unknown versions.
Use UTC timestamps in RFC 3339 format with a final Z. Use nonnegative integer milliseconds for durations.
Use lowercase SHA-256 hex for file digests. Use full Git object IDs for revisions.
Use relative POSIX paths for evidence. Reject absolute paths, traversal, links and paths outside the evidence root.

## Package-only round

Use schema 3 of the round record for [independent QA](SCOPE.md#independent-tools).
Keep all existing integrity, host, assertion and log checks. Bind the plan to
the suite revision and to the [package inputs](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs)
for each host. Record the native file name, target, length and SHA-256, or the
explicit reason a required package is unavailable. Record installation mode
and installed file observations separately. Allow an unknown product commit
and tree. Never invent a revision. Do not require source inputs, a setup receipt,
a producing report or prior B04 and B05 receipts.

| Schema 3 round fields | Value |
| --- | --- |
| `schema`, `round`, `created`, `deadline` | Version 3, round ID, creation and deadline in UTC |
| `suite_commit` | Suite revision |
| `packages_sha256` | Digest of the frozen `packages.json` |
| `product_commit`, `product_tree` | Both null at round level. Use the revision for each target when supplied. |
| `inventory_sha256`, `fixtures_sha256` | Frozen inventory and fixture digests |
| `hosts`, `plan` | Host IDs and ordered plan rows |
| `baseline_sha256` | Optional digest of the frozen comparison baseline |

Use the schema 1 and 2 round definitions below only for archive replay.
Apply the original validation rules without changing the results.

## Record types

The fields below are required. A question mark permits JSON null. Brackets specify an array.
Use JSON strings unless a field has an explicit type. `id` in a plan row names its catalog case.

| File or type | Fields |
| --- | --- |
| `round.json` | `schema` (integer 1 for a build round or 2 for a saved-candidate round), `round`, `created`, `deadline`, `product_commit`, `product_tree`, `suite_commit`, `inventory_sha256`, `fixtures_sha256`, `hosts` [host ID], `plan` [Plan], `candidate_sha256` (required for schema 2) |
| Plan | `key`, `id`, `host`, `suite`, `recipe_sha256`, `requires` [case key], `assertions` [step ID]. The key contains the dimensions in CASE_SELECTION.md. |
| `host.json` | `schema`, `round`, `host`, `plan_sha256`, `os`, `release`, `arch`, `kernel`, `boot_ids` [ID], `login_uid` (integer), `started`, `ended`, `profile_sha256`, `setup_sha256`, `product_commit`, `suite_commit`, `tools` [Tool], `packages` [Artifact], `cleanup`, `retained` [resource ID] |
| Tool | `name`, `path`, `version`, `sha256`. Include external drivers and the running kernel in the host inventory. |
| Artifact | `name`, `kind`, `sha256`, `bytes` (integer). Use kinds `package`, `installed`, `staged`, `test` or `source`. |
| Case receipt | `schema`, `round`, `host`, `key`, `plan_sha256`, `recipe_sha256`, `artifact_sha256`?, `status`, `reason`, `started`?, `ended`, `duration_ms` (integer), `steps` [Step], `cleanup`, `evidence` [relative path] |
| Step | `id`, `argv` [redacted token], `exit` (integer or null), `duration_ms` (integer), `expected`, `observed`, `status`, `log`?. Expected and observed values accept JSON scalars, arrays or objects. |
| `manifest.json` | `schema`, `round`, `host`, `plan_sha256`, `files` [File]. Include every published file except this manifest. |
| File | `path`, `bytes` (integer), `sha256` |
| `snapshot.json` | `schema`, `round`, `revision` (positive integer), `plan_sha256`, `cutoff`, `inputs` [Input]. Include one Input per planned host. |
| Input | `host`, `manifest_sha256`?, `transfer`, `reason`. Use transfer values `verified`, `missing` or `invalid`. |

These are the original record layouts. Use schema 1 for unchanged records other than `round.json`. `plan_sha256` is the digest of the exact published bytes of `round.json`.
Use suite values `build`, `smoke`, `file`, `storage`, `regression` and `platform`.
Use cleanup values `clean`, `retained`, `unknown` or `not-needed`.
Record the artifact digest for the case. For a saved-candidate product case, use the package digest. Record the exact installed executable digests in the installed file evidence. Use null only before a relevant artifact exists.
Use ordered step IDs from the plan. A successful receipt requires every assertion, in order.
If the worker detects a missing prerequisite or failed dependency, write a BLOCKED receipt with the measured reason and dependency key or probe evidence.
A failed action keeps its measured steps, even if later steps cannot start.

### Evidence for a saved candidate

For archived schema 2 rounds, validate the saved `round.json`. Include `candidate_sha256`, the digest of the frozen `candidate-inputs.json` before dispatch. For each target, identify the producing host and run, product commit and tree, target profile, package digest, and verified producing manifest and installation receipt digests. Keep the selected records and package bytes in the new round archive so offline replay works without the producing host. A target with unavailable evidence has a recorded problem in place of its package.

Record whether this run verified an existing installation or installed the saved package. Bind each executed product case to the package SHA-256. Keep the exact executable and private component digests in the verified installed file inventory. Preserve the distinction between a package digest and an executable digest. Use the current host, preflight evidence, suite revision, case observations and cleanup for the new result. Use the producing run only to establish where the package came from.

Keep archived version 1 records readable. Version any record whose fields change and validate it by its declared version. A version 1 report remains valid evidence for its original scope. Use it for reuse only if the verified records and retained package establish the required identities.

## Round archive

Use the report presentation version saved with the round. Version 3 adds
details for failed mount checks, rename checks and session checks. Version 4
includes BSD VeraCrypt namespace receipts and distinguishes a failed
destination check from a successful read followed by a failed `fstat` on
the original descriptor. Name the destination operation only when the
receipt identifies it. Replay earlier versions with their original wording
and evidence selection so the host reports stay byte-identical.

Write the worker's current observations to `evidence/preflight.json`.
In the version 1 host record, `setup_sha256` now contains the digest of that file.
Keep the field so the collector can read older archives. A digest in a previous
report cannot establish current readiness.

Store `round.json`, the canonical merged inventory, host profiles, fixture lock and recipe catalog under the local round directory.
Verify their digests before dispatch and before replay. Give each host its own plan inputs before native execution.
Keep secret SSH credentials outside the archive. A public report can identify a host by its inventory ID.
Store `snapshot.json` beside each revision's HTML files. Resolve every host input by its recorded manifest digest.

Write `results.json` next to both HTML views on each host and on the coordinator.
Each worker renders only its own views. The coordinator renders all host views and the round views.
For new package rounds use schema 2 for the snapshot and results. Keep schema 1 readers for replay.
A pending snapshot input can include `current_key` and `updated` together. Verify the key belongs to that host in the plan.
Use the recorded UTC time for the RUNNING observation. A progress count cannot prove a terminal result.
Use the following fields for the [six case statuses](REPORT.md#classify-each-planned-key). The two views use the same data.
Version the changed results, receipt and snapshot records separately from the round plan. Retain the original readers for offline replay.
Keep transfer states such as `missing` and `invalid` internal. They do not determine a case status on their own.

For a decision without a worker receipt, save the coordinator observation with the snapshot.
Bind it to the round, host, plan digest and affected keys. Include the reason code, diagnostic, observation time and relevant probe.
For connection failures, also record the attempt count, last successful contact if known and deadline.
Verify the observation against the frozen plan before use. Replay it without a new probe.

| Field | Type and meaning |
| --- | --- |
| `schema`, `round`, `scope`, `revision` | Version 2, round ID, host ID or `round`, and positive integer revision |
| `plan_sha256`, `cutoff`, `verdict`, `functional_verdict` | Plan digest, evidence time, qualification verdict and functional verdict from REPORT.md |
| `counts` | Object with integer fields `planned`, `NOT RUN`, `RUNNING`, `PASS`, `FAIL`, `BLOCKED` and `ERROR` |
| `hosts` | Ordered array of host ID, verdict and counts objects. Use `host`, `verdict`, `functional_verdict` and `counts`. Include `installation` with value `verified-in-place` only for a verified matching installation. |
| `cases` | Ordered array with one object per planned key. Use `key`, `status`, `reason`, `receipt_sha256`? and `first_step`?. Include `detail` when available. Identify unsatisfied direct dependencies by key and status. |

Compute aggregates from verified evidence. The host's rendered totals cannot override a receipt.
For a missing receipt, use null for its digest. For a blocked dependency without an executed step, use null for its first step.
Verify that the six status counts sum to the planned count in each scope.
At final publication require zero NOT RUN and zero RUNNING for selected cases.
Require a reason and supporting evidence for every FAIL, BLOCKED and ERROR.

## Validate the observations

Resolve the planned host, key, suite, revision, recipe and expected artifact before reading a claimed status.
Use the plan's recipe for expected values. Compare each recorded expected value with that recipe.
Evaluate the assertion against its observed value. Reject a verdict that contradicts the comparison.
A FAIL receipt contains the required ordered prefix and its failing observation.
For a cleanup failure after the assertions, retain the full passing prefix and the failed cleanup inventory.
A BLOCKED receipt identifies the failed probe or planned dependency. It cannot erase an earlier failing observation.

Use the native mount evidence in this form for V01, V02 and V03.

| Record | Required fields |
| --- | --- |
| Mount observation | `phase`, `boot_id`, `mount_id`, `source_id`, `target`, `backend`, `filesystem`, `role`, `driver`, `access`, `uid` and `gid` |
| Payload observation | `phase`, `mount_id`, `name`, `bytes`, `expected_sha256`, `observed_sha256` |
| Resource observation | `kind`, `id`, `owner_case`, `before`, `after`, `disposition` |

Use integers for byte counts, offsets, UID and GID. Use `rw` or `ro` for access.
Store one record for each observed layer. Link these records from the receipt.
For V03, compare the reader's inner access flags. The encrypted outer provider can remain writable.
For an unavailable native observation, record the failed probe. Never fill a field from an earlier round.

Verify the bundle manifest before validating individual receipts.
Reject an invalid bundle. Record ERROR with `RESULT_INTEGRITY_ERROR` for each affected key without an earlier verified outcome.
A receipt error in an otherwise verified bundle affects only that case.
A changed terminal identity or an unplanned key invalidates the affected host input.

## Publication and collection

1. Write beneath `result_root/ROUND_ID/HOST/` on the host.
2. Put case receipts in `cases/<SHA-256 of UTF-8 case key>.json`. Put private redacted text logs in `logs/`.
3. Write case evidence, inventories and native mount observations to `evidence/`.
4. Generate the host views from the frozen plan and current host receipts. Add them to the manifest.
5. Sync each closed file. Publish the manifest by atomic rename after syncing its contents. Sync the parent directory.
6. Copy to a temporary directory under `output_root/ROUND_ID/hosts/HOST/`. Verify lengths, hashes and identities before use.
7. Write each verified host bundle under its manifest digest. Publish a numbered snapshot from those digests.
8. Write the round views under `output_root/ROUND_ID/reports/REVISION/`. Publish the completed directory atomically.

Use an authenticated SSH transfer. Keep files private to the assigned accounts.
A repeated identical bundle is one input. A later host manifest can add receipts. It cannot replace terminal case facts.
Allow a later snapshot to replace a missing transfer with newly verified evidence.
Quarantine a changed terminal receipt or an unexpected case key.
Retry an interrupted copy of the same bundle. Quarantine a complete bundle that fails verification. Never import partial files as verified case results.

Record safe argv tokens, stdout, stderr, exit status, signal, deadline and native identifiers for each executed operation.
Replace sensitive input tokens with a fixed redaction marker before persistence. Disable terminal input echo during secret capture.
Keep keys, test passwords, private application data and unfiltered environment dumps outside every evidence bundle.
For commands that read private key files or receive private terminal credentials,
withhold native output before persistence. Set the file creation mask to `077` in the private command before execution. This keeps new files and directories private when a native command uses the login account's default creation modes.
A declared terminal prompt can use the
private control pipe while output is withheld. Keep the echo and prompt checks.
Record only predefined diagnostic matches as Boolean observations.
Use a string for a literal substring match. Use `{"line": "literal"}` for exactly
one complete status line. Embedded or duplicate status text cannot satisfy that match.
For A01 and A02, compare the command status, exit code and public output
or diagnostic flags with the saved rule. For A02, keep only known header
fields. Record unknown GnuPG packet names as `other`. Keep the observed
packet classes in evidence. For the encrypted payload, accept the GnuPG
labels `encrypted data`, `aead encrypted` and `ocb encrypted`.

For E09, record the exit code and the prompt, refusal and signal flags
for each direction. Identify an attempt to read a passphrase for an
existing output file. For a failed command that exits before the first
reply, require a closed terminal and a verified exit. Keep the protocol
failure. Publish only the exit code and approved error terms.
Include the fixed format error when automatic directory detection fails.
For a failed directory mount check, report the OS error number from that
step and its approved error text. Omit the path and other exception text.

If the Linux source check fails, keep the observer function and line in
the private receipt. Omit the exception message. Keep any earlier payload
failure as the first failure.

If the terminal check detects authorization text, send no reply.
Keep the protocol failure. When the process exits and the terminal
closes, report the exit code and approved terms. Authorization text
alone does not prove that the command asked for a password.

OpenBSD sudo can report a terminal restoration warning after a refusal.
Identify the warning only after exit 1 and terminal closure. Require the
installed CLI under noninteractive sudo, no input and two complete lines.
The first line must match all specified refusal diagnostics. The second
must match the exact terminal restoration warning. Keep its fixed terms
in the evidence. Other sudo text still fails the terminal check.

If a Linux create command fails after two replies, keep the prompt count
and the failed step. Report the exit code and approved error terms only
after the executor confirms that the original formatter exited.

For a failed L02 open, record the mode, exit code and approved error terms.
For a failed refusal check, use the error terms from the same command.
Omit the private output. Keep the result of the original comparison.

For R03, report `SQLITE_CANTOPEN` if SQLite gives this code on readback.
Include the shared memory file sizes at commit and readback when both
measurements are available. For V04, report the removal of a stopped
session only if the executor records the removal. Keep the failed step.

The executor waits for a child observation for the command time limit
plus 15 seconds, up to the round deadline. It keeps completed observations
if the channel closes or the child stops responding. It checks the exit
status of its own child. It allows five seconds for normal exit after the
last message. On a broken channel or timeout it sends TERM to the direct
child if it still runs. After five more seconds it can send KILL. It waits
up to five seconds for the exit status. It never signals a saved process ID.
Record an incomplete case and protect resources of uncertain ownership.
Do not retry the product command or signal an unrelated process.

For a command without a terminal, the executor starts a new session.
At the time limit it verifies that its direct child still leads the
process group. It sends TERM to that group, waits two seconds and
sends KILL if necessary. It waits up to three seconds for the child
and verifies that the group is gone. Keep the timeout as a failure.
Keep the resources if the executor cannot verify exit.

For an executor terminal, the guardian keeps the prompt failure or
timeout. It allows the direct child 250 milliseconds to exit. It can
send TERM to that child, wait one second, then send KILL and wait one
more second. Each signal requires a direct child that has not exited.
The guardian discards late output. It verifies the exit status and the
end of terminal output. An open terminal or an unverified process keeps
the resource active.

The terminal guardian records command completion before syncing the log
and receipt. The observer allows publication up to nine seconds after the
command deadline. For a released terminal it then allows five seconds
from receipt discovery for the original guardian to exit zero. Both waits
stop at the round deadline. Neither extends command execution.

Match the launch intent, guardian and child UTC birth records, original
deadline, log path and digest. A completed command requires an on-time
end, valid protocol and verified child exit. Preserve a real timeout or
prompt failure. Missing or invalid receipts and unconfirmed guardian
exits are observation errors. Retain ownership and the original evidence
without repeating the command.

For Linux R03, record the original session and worker identities, the
SQLite commit sizes and the exit of the writer. Record the worker signal,
CLI close result and runtime removal separately. Keep the file digest,
database integrity result and row digest after reopen. Do not publish
the database or its write-ahead log.

For an oversized log, include its byte count and digest in the manifest.
