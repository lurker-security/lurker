# Audit of unattended test execution and reporting

13 December 2026 · Suite checkout `721b3740`

**Finding — The qualification workflow failed the unattended execution requirement.**
No step from test selection through the final report requires an AI agent.
An operator must be able to start one command, leave it unattended and return
to a complete report, even when several hosts fail.

## What went wrong

The [coordinator](../../tools/lurker-lab/src/lurker_lab/suites/coordinator.py)
already dispatches workers, collects results and writes an all-host report
for its output directory. The published qualification combined one full round,
155 pilots and 61 supplemental records. The 61 records covered 19 coordinator
controls, 22 repeat comparisons and 20 other observations.

| Audit finding | Effect |
|---|---|
| Agents selected follow-up tests, started retries and combined archives from multiple directories. | A clean installation could not repeat the same sequence from the original command. |
| One-off agent commands prepared 47 supplemental records. Private laboratory scripts prepared the other 14. | The [supplement reader](../../tools/lurker-lab/src/lurker_lab/suites/report_supplements.py) accepted supplied statuses and notes. It could not independently establish how the authors derived them. |
| The [report rule](../TEST_SUITES/REPORT.md#all-host-report) selected the newest published attempt. A [regression test](../../tools/lurker-lab/tests/suites/test_full_report_data.py) explicitly expected a later `MISSING` to displace a `FAIL` in the summary. | A duplicate Fedora launch was refused before execution. It hid 169 passes, one failure and nine blocks behind 179 missing results. The earlier records remained in history. |
| The macOS test target was a virtual machine. | Its results could not establish that the product worked on the assigned physical Mac. |

For example, after 145 automated checks passed, an agent mapped test names
to T01–T19 and wrote 19 `PASS` records. That mapping and the rules for failed
or missing checks must be in the suite before execution starts.

The audit found no evidence that an agent changed a native product failure
to a pass. Supplemental records are separate from native case totals.
Rendering identical HTML twice proved that the renderer was repeatable.
It did not prove that the suite could produce all its inputs unattended.

## Proposed operator workflow

Prepare the hosts with [Environment Setup](../ENVIRONMENT_SETUP/TOOL.md).
The administrator supplies the [coordinator prerequisites](../ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements),
eleven SSH accounts with passwordless sudo, storage and any required approvals.
The administrator controls the hardware and virtual machines. If space runs
out, stop work on the affected host and report the shortage. Never resize a
disk or substitute another host.

The proposed test command is `lurker-test all`. The
[current interface](../TEST_SUITES/ROUND.md) uses `run` for full qualification
and `pilot --suite all` with a saved package for product tests.
Set `PRODUCT_COMMIT` to the exact source revision. The first command exists.
The second command shows the proposed interface.

```sh
lurker-env apply --config site.toml --repo ./lurker --commit "$PRODUCT_COMMIT"
lurker-test all --config site.toml --repo ./lurker --commit "$PRODUCT_COMMIT"
```

1. Freeze the product revision, suite revision, host assignments, case keys,
   variants and repeat policy before dispatch. Give the run a unique ID.
2. Start eleven worker processes in parallel, one per assigned host. Cover
   Arch Linux, Debian, Fedora, Gentoo, openSUSE Leap, Ubuntu, DragonFly BSD,
   FreeBSD, NetBSD, OpenBSD and the physical Mac.
3. Each worker connects through SSH, verifies the host and checks out the
   exact revision in a private workspace. Clone the repository if necessary.
4. Build and install one native release per host. Record the package digest
   and installed files. Reuse the verified release for every applicable case,
   repeat and retry. Use a fresh fixture for each independent case.
5. Run the local suite. Check the expected observations in code. Save the
   actual observations, exit status, duration, logs and cleanup result.
   Stop a failed case at the first failed assertion. Continue independent
   cases when safe.
6. Write a report on each host. Transfer the report, structured results and all
   test logs to the coordinator. After an SSH interruption, reconnect to the original
   operation. Enforce a deadline. Never start a duplicate worker.
7. Validate the collected files against the frozen plan. Merge the structured
   results in a fixed order. Include every host and case, even if a host
   supplied no files. Write the final report and return the run verdict.

Keep [full storage, injected I/O errors and abrupt power loss](../TEST_SUITES/CAMPAIGNS.md)
as separate campaigns. Each campaign must produce its own machine-readable
results through the same collection procedure. Defer OCR and optional physical
USB tests. Never require an agent to interpret logs or prepare report inputs.

## Results and evidence

Use fixed rules to distinguish the following outcomes. These are proposed
display terms. Preserve the [existing receipt statuses](../TEST_SUITES/REPORT.md#classify-each-planned-key)
and the original evidence, including `MISSING` and `INVALID`.

| Outcome | Required observation |
|---|---|
| PASS | All required checks passed and cleanup met the case requirements. |
| FAIL | A product assertion failed. Show the failed step, expected value and actual value. |
| ERROR | The automation failed or rejected invalid evidence. Show the failing operation. |
| BLOCKED | A known prerequisite prevented execution. Identify the prerequisite. |
| UNKNOWN | The case started but no reliable terminal result arrived by the deadline. |
| NOT RUN | The case was never started. |
| SKIPPED | An explicit scope rule excluded the case. Show the rule. |

Show the launch or collection status separately from the case verdict.
If a duplicate launch is refused, retain the original verdict and show the
refusal in the attempt history. Never borrow a verdict from a different run,
host or release to fill a gap. Preserve every failure after a retry.

The report must work offline. Use relative links from the summary to the
host, case, failed step and corresponding raw logs. Keep credentials out of
captured output. Report absent logs explicitly.

```text
reports/RUN_ID/
├── index.html
├── results.json
├── inventory.json
└── HOST_ID/
    ├── index.html
    ├── results.json
    ├── build.log
    └── cases/CASE_KEY/
        ├── result.json
        ├── stdout.log
        └── stderr.log
```

## What to retain and how to verify completion

The difficult work is specific to each platform. It includes filesystem
operations, fault injection, restart recovery and safe removal of mounts.
Parallel SSH jobs, file transfer and merging structured results are standard
continuous integration tasks.

Retain the platform setup, package builders, native case procedures, cleanup
checks, evidence verification and HTML templates. Put the missing selection,
comparison, collection and reporting steps in the distributed tools. Keep
site-specific administration outside them.

- Start from a clean coordinator with the documented prerequisites. Use no
  private scripts, AI services, manual status entries or edits after launch.
- Confirm one release build per host for a fresh qualification and zero new
  release builds when repeating cases with a verified package.
- Test a product failure, an unreachable host, an interrupted transfer and
  a duplicate launch. Verify that the remaining hosts finish and the final
  report accounts for every planned key exactly once.
- Check that the console verdict agrees with the report. A successful HTML
  write cannot turn a failed or incomplete run into a pass.
- Open the report offline and follow links to the evidence. Render the same
  saved inputs twice with the same suite version and compare the output bytes.
- Investigate defects only after the run ends. If a test script needs a fix,
  keep the original expectations and results. Record the next run separately.
