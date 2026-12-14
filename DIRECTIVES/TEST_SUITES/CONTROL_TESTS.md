# Coordinator and report acceptance cases

Run these tests against the coordinator with a fixed clock, local SSH substitute and read-only fixture bundles.
Use the same planner, collector and renderer as a real round. Use no product storage, actual reboot or model service.
Record the exit, ordered event trace, case counts and digest of each output.

| ID | Change to a valid input | Required observation |
| --- | --- | --- |
| T01 | Parse the inventory example. Change every SSH alias and all four Mac tool paths. | Produce eleven host plans with the same case keys. Dispatch to the new aliases. Invoke the configured tool paths. |
| T02 | Remove one host, repeat an alias, overlap two roots or give an unknown key. Test each separately. | Exit 64 before SSH. Report the invalid field. No host changes. |
| T03 | Resolve two aliases to one native host identity. Then supply a Linux host with the wrong distribution. | Refuse work on the conflicting hosts before installation. Preserve the other hosts' evidence. |
| T04-preflight | Check the supplied package on prepared development hosts. Leave existing checkouts and build tools in place. Simulate missing worker Python and a missing case-specific tool separately. | With the supplied package and required runtime tools, run product cases. When Python is absent, report BLOCKED with the cause for that host even without a worker receipt. A missing case tool blocks only its cases. Never install prerequisites. Continue other hosts. |
| T05 | Disconnect after the host accepts a launch token but before the coordinator reads the reply. | Reconnect automatically in the original command. Collect 11 PASS. Count one launch per host, zero builds and one terminal receipt per case key. |
| T06 | Withhold one host at the collection deadline. Give the other ten one passing case each. | Show all eleven rows. Count 10 PASS and 1 ERROR. Show the collection deadline and cause. Return INCOMPLETE and exit 2. |
| T07 | Deliver the eleventh passing receipt later. Repeat the same transfer twice. | The new snapshot has 11 PASS and exit 0. Preserve the first snapshot. Count the new case once. |
| T08 | Change one evidence byte, swap host IDs, supply a duplicate JSON key or change the product revision. | Reject the affected input. Record ERROR with RESULT_INTEGRITY_ERROR. Preserve unrelated results. |
| T09 | Mark a partial assertion list PASS. Then use a valid FAIL prefix in a separate round. | The incomplete PASS gives ERROR with RESULT_INTEGRITY_ERROR. The second case is FAIL with its first failed assertion. |
| T10 | Block a required driver. Fail an independent product assertion on another host. | Keep both causes. Return FAIL and exit 1. Continue unrelated cases. |
| T11 | Exceed the storage action deadline while its native worker is still live. | For a verified product timeout, record FAIL. For loss of observation alone, record ERROR at the collection deadline. Retain the resource and lock. Never start a replacement worker. |
| T12 | Change a verified case receipt after terminal publication. Replay the earlier snapshot. | Detect the conflict. Preserve the original verified bytes. Rendering the original snapshot produces identical HTML. |
| T13 | Supply markup, Unicode, a long case key and a redacted multiline log larger than 4096 bytes. | Display literal text. End the excerpt on a complete character. Verify the full log length and link. |
| T14 | Supply a traversal path, absolute path, symbolic link or external URL in an evidence manifest. | Reject the bundle before copying or linking its contents. No reference leaves the evidence root. |
| T15 | Render 101 cases on each of eleven hosts. Assign three hosts PASS and two each FAIL, BLOCKED, MISSING and INVALID. | In the new view, count 303 PASS, 202 FAIL, 202 BLOCKED and 404 ERROR from the legacy inputs. Show 20 exceptions and 788 additional exceptions. Preserve 1111 detail rows. |
| T16 | Change only the baseline recipe digest for one formerly passing case. Fail that case. | The current case is FAIL. Mark the comparison incomparable. Never label it a new regression from that baseline. |
| T17 | Make host scratch space smaller than the recipe reserve. Leave adequate space on another host. | Refuse allocation on the first host. Record its measured bytes and required reserve. The other host continues. |
| T18 | Render an empty presentation scope, then a host with one BLOCKED case and no log. | Show “No cases” for the empty scope. Use no zero-denominator bar. The blocked case has a reason and no broken log link. |
| T19 | Run the fixed eleven-host round with no model credentials, model client, agent executable or inference endpoint. | All eleven workers finish the passing fixture. Compare the event trace to the fixed command list. Require zero model calls and the same report bytes on replay. |

T01, T03, T05–T10 and T19 use a reduced planner fixture with one required case per host.
T15 uses synthetic legacy inputs to test counting and compatibility. Also verify progress in the [six-status report](REPORT.md#classify-each-planned-key).
Give one key each status. Count six keys, two executed cases and three exceptions. Preserve the original archive on replay.
For each template test, render the host summary, host detail, round summary and round detail.
Open the output with the network disabled. Check local links and fragment targets.
Check a 375-pixel viewport and a desktop viewport. Keep wide tables inside their scroll area.
A renderer check provides report evidence only. It supplies no native build or product result.

## Module and recovery controls

- For [P11](SCOPE.md#p11--load-installed-kernel-modules-when-required),
  simulate an active module, an installed inactive module and an unavailable
  module. Check the native load when needed, including after an authorized
  reboot. Require zero installs and zero persistent configuration changes.
  Missing modules must block only the cases that need them.
- For [recovery after site changes](ROUND.md#recovery-after-site-changes),
  change another host's SSH alias before collection. Verify the original
  worker and receipt. Then change the connection alias for the recovering
  host. Verify the same machine, paths and request with no second launch.
  Refuse a different machine and reject damaged round evidence.

## Planned controls for candidate reuse

Use a recorded command trace and a distinct ID for each run. Start with supplied
package files without any producing archive. Test both supported [package inputs](BUILD.md#candidate-reuse-across-runs).
Apply these checks in addition to T01–T19. See [native acceptance for reuse](IMPLEMENTATION_PLAN.md#native-acceptance-for-reuse).

| Input or event | Required observation |
| --- | --- |
| Run the full selection once. Replay the reports offline. Additional runs with the same packages are optional. | Every run uses the same package digest per host. Verify zero checkouts, source tests, builds, package creation and prerequisite installs. Check installation or matching files in place. B06 removes and reinstalls the same bytes. Verify restoration. |
| Give each of the three tools only its own inputs. Disable model access and close standard input. | Apply the [unattended controls](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution). Check command traces for no calls to another tool or model. Verify each report, evidence and exit code. |
| Select two overlapping groups, then retry one case in a new run. | Each case key appears once per plan. Each executed case uses the original package digest and a fresh fixture. Subsequent runs execute zero Lurker source checks, product builds and package creation commands. |
| Run an ordinary vault case and an applicable fault and recovery case with one saved candidate. | Both cases use the original installation. Each verifies the committed data on its own fixture. Recovery or retirement applies to the affected fixture. There are no Lurker build commands. |
| Provide enough space for the installation and fixtures but less than the release-build estimate. | The product cases can run. A shortage on a path actually used stops its dependent work and reports required and available bytes. |
| Remove the saved package file, alter its bytes, change an installed helper, or select the wrong target. | Test each condition separately. The affected host reports the cause and starts no product case or fallback build. A valid second host can continue. A malformed manifest is invalid input before dispatch. |
| Select a saved candidate on an independently prepared host. Repeat with an unrelated package change and with a missing driver. | Reuse the same package with zero builds. The unrelated change has no effect. The missing driver blocks only the cases that need it. |
| Interrupt collection after a product case finishes. Replay the closed report offline. | Collection recovers the original receipt. Offline replay identifies the candidate and reproduces the report bytes. The later report counts only its own planned cases. |

## Run the local controls

Use the tool development environment with Python 3.11 or later, the
[tool dependencies](../../tools/lurker-lab/pyproject.toml) and Git for
the historical test fixtures. From the repository root, run the following
command with a private output directory.

```sh
PYTHONPATH=tools/lurker-lab/src python -B tools/lurker-lab/tests/suites/run_controls.py --output-root ./control-results </dev/null
```

The [selection](../../tools/lurker-lab/src/lurker_lab/suites/control_evidence.py)
maps each ID to specific checks. The command runs each unique check once.
It records the test source digest, counts and output under `control-evidence`.
Keep this directory with `supplemental`. The report reader checks the trace
digests and derives the outcomes. An earlier record without this evidence
is a historical observation. The command writes `full-report/index.html`,
renders it a second time and compares the bytes.

A PASS applies to the listed fixtures. These are local automation results.
They cannot establish native package or product acceptance. The historical
fixtures in the table still need the indicated package-round checks.

## Existing automated checks

Find the modules in [suite tests](../../tools/lurker-lab/tests/suites/). Use the full observations above for acceptance. Only `T04-preflight` and `prepared-host` apply to the new readiness checks. The historical controls `T04` and `stale-setup` cannot supply their results.

| IDs | Existing checks | Acceptance work open |
| --- | --- | --- |
| T01 | `test_console_collection.py` compares case keys from the default and alternate site files. The console collects through all eleven changed aliases. The tool probe invokes four local fixtures at the configured Mac paths. | — |
| T02 | `test_coordinator.py` checks the four invalid inputs through the console. Each exits 64 with the invalid field and leaves no output directory. | — |
| T03 | `test_console_collection.py` probes a duplicate native identity on two aliases and the wrong distribution on a third. These hosts get no launch. The console collects eight passing receipts from the other hosts. | — |
| T04-preflight | The package simulation checks the supplied package without a product checkout operation, build or prerequisite installation. One host lacks Python. Another lacks a case tool. Independent fixtures finish. | Verify the package digest and command trace during native package acceptance. |
| T05 | The package command loses an accepted launch reply. It recovers the original job with one launch and one command per host. The first evidence download stops after 32 bytes. The same command verifies the next transfer and keeps the partial file. Separate controls test backoff and independent progress. | — |
| T06–T07 | The package command records ten PASS and one collection timeout ERROR. Late and duplicate deliveries yield eleven PASS. The original snapshot stays unchanged. | — |
| T08–T10 | `test_console_collection.py` sends each damaged input through collection. Separate rounds distinguish a partial pass claim from a valid first failure. In the failure round, one host reports a missing driver and nine pass. The package simulation checks eight ERROR results for damaged input, a partial PASS, a stopped worker, a script exception and an absent receipt. Three independent hosts pass. | Preserve a verified FAIL if later cleanup also fails. |
| T11 | `test_storage_smoke.py` checks the storage timeout path. `test_coordinator.py` runs a live fixture command past its deadline. The worker reports FAIL with reason timeout, keeps the lock, and provides the same receipt on recollection with one launch. | Distinguish a verified action timeout from an observation timeout. |
| T12 | `test_publication.py` collects a changed terminal receipt and verifies quarantine. The original accepted pointer, receipt bytes, and replayed snapshot stay intact. | — |
| T13 | `test_report_data.py` checks the long key, escaped markup, Unicode, log excerpt boundary, byte count and full log link. The host and round views passed offline Chromium checks at 375 and 1,440 pixels. | — |
| T14 | `test_bundles.py` rejects traversal, absolute paths, symbolic links and external URLs. `test_report_data.py` requires evidence links to stay inside the archive. | — |
| T15 | Both report formats retain 1,111 detail rows and show 20 exceptions with 788 omitted. The package view maps the legacy inputs to 404 ERROR and verifies all six counts and both rendered views. | — |
| T16 | `test_publication.py` verifies that a changed recipe is incomparable and offline replay uses the frozen baseline. It also verifies one compatible regression and one recovery, with each change visible in the applicable host report. | — |
| T17 | The package fixture allocates one byte more than available after the reserve. It verifies the recorded free and required bytes. Independent hosts continue. | — |
| T18 | `test_report_data.py` checks the empty scope, missing log, and blocked result link. The empty and blocked host and round views passed offline Chromium checks at 375 and 1,440 pixels. | — |
| T19 | The package fixture invokes `lurker-test all` with a local SSH substitute. It restricts child commands and environment variables, rejects network calls and checks one fixture command per host. All eleven receipts replay offline. The control trace includes the input digest, launch counts, commands, results, exit and report file digests. | — |
