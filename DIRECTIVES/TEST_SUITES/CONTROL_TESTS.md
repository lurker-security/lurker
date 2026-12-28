# Coordinator and report acceptance cases

Run these tests against the coordinator with a fixed clock, local SSH substitute and read-only fixture bundles.
Use the same planner, collector and renderer as a real round. Use no product storage or model service.
Record the exit, ordered event trace, case counts and digest of each output.

| ID | Change to a valid input | Required observation |
| --- | --- | --- |
| T01 | Parse the inventory example. Change every SSH alias and all four Mac tool paths. | Produce eleven host plans with the same case keys. Dispatch to the new aliases. Invoke the configured tool paths. |
| T02 | Remove one host, repeat an alias, overlap two roots or give an unknown key. Test each separately. | Exit 64 before SSH. Report the invalid field. No host changes. |
| T03 | Resolve two aliases to one native host identity. Then supply a Linux host with the wrong distribution. | Refuse work on the conflicting hosts before installation. Verify that other hosts' results are unchanged. |
| T04-preflight | Check the supplied package on prepared development hosts. Leave existing checkouts and build tools in place. Simulate missing worker Python and a missing case-specific tool separately. | With the supplied package and required runtime tools, run product cases. When Python is absent, report BLOCKED with the cause for that host even without a worker receipt. A missing case tool blocks only its cases. Never install prerequisites. Continue other hosts. |
| T05 | Disconnect after the host accepts a launch token but before the coordinator reads the reply. | Reconnect automatically in the original command. Collect 11 PASS. Count one launch per host, zero builds and one terminal receipt per case key. |
| T06 | Withhold one host at the collection deadline. Give the other ten one passing case each. | Show all eleven rows. Count 10 PASS and 1 ERROR. Show the collection deadline and cause. Return INCOMPLETE and exit 2. |
| T07 | Deliver the eleventh passing receipt later. Repeat the same transfer twice. | The new snapshot has 11 PASS and exit 0. Count the new case once. |
| T08 | Change one evidence byte, swap host IDs, supply a duplicate JSON key or change the product revision. | Reject the affected input. Record ERROR with RESULT_INTEGRITY_ERROR. Preserve unrelated results. |
| T09 | Mark a partial assertion list PASS. Then use a valid FAIL prefix in a separate round. | The incomplete PASS gives ERROR with RESULT_INTEGRITY_ERROR. The second case is FAIL with its first failed assertion. |
| T10 | Block a required driver. Fail an independent product assertion on another host. | Keep both causes. Return FAIL and exit 1. Continue unrelated cases. |
| T11 | Exceed the storage action deadline while its native worker is still live. | For a verified product timeout, record FAIL. For loss of observation alone, record ERROR at the collection deadline. Retain the resource and lock. Never start a replacement worker. |
| T12 | Change a verified case receipt after terminal publication. Replay the earlier snapshot. | Detect the conflict. Replay the verified input and require identical HTML. |
| T13 | Replay a closed report and verify the host and coordinator copies offline. | The files and links match. The copy check needs no site or archive. |
| T14 | Change a file, add a link or replace evidence with a different case. | Reject missing, extra, unsafe, damaged or unrelated files and links. |
| T15 | Change a host summary or give an installation operation an incomplete result. | Reject false totals. Keep operations outside product counts. Require cleanup. |
| T16 | Change only the baseline recipe digest for one formerly passing case. Fail that case. | The current case is FAIL. Mark the comparison incomparable. Never label it a new regression from that baseline. |
| T17 | Make host scratch space smaller than the recipe reserve. Leave adequate space on another host. | Refuse allocation on the first host. Record its measured bytes and required reserve. The other host continues. |
| T18 | Omit a host or supply an invalid host report. | Report missing results without invented logs. Accept no passes or images from an invalid report. |
| T19 | Run the fixed eleven-host round with no model credentials, model client, agent executable or inference endpoint. | All eleven workers finish the passing fixture. Compare the event trace to the fixed command list. Require zero model calls and the same report bytes on replay. |

T01, T03, T05–T10 and T19 use a reduced planner fixture with one required case per host.
Use the [six case statuses](REPORT.md#classify-each-planned-key). Keep earlier control records with their own check lists.
Give one key each status. Count six keys, two executed cases and three exceptions. Replay must not modify its input.
For each template test, render the host summary, host detail, round summary and round detail.
Open the output with the network disabled. Check local links and fragment targets.
Check a 375-pixel viewport and a desktop viewport. Keep wide tables inside their scroll area.
A renderer check provides report evidence only. It supplies no native build or product result.

## Module and recovery controls

- For [installed modules](SCOPE.md#load-installed-kernel-modules-when-required),
  simulate an active module, an installed inactive module and an unavailable
  module. Check the native load when necessary. Confirm that the worker
  installs no software and makes no persistent configuration changes.
  Missing modules must block only the cases that need them.
- For [recovery after site changes](ROUND.md#recovery-after-site-changes),
  change another host's SSH alias before collection. Verify the original
  worker and receipt. Then change the connection alias for the recovering
  host. Verify the same machine, paths and request with no second launch.
  Refuse a different machine and reject damaged round evidence.

## Planned controls for candidate reuse

Use a recorded command trace and a distinct ID for each run. Select the [published release](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs) by ID. Check the original per-host packages after a retry.
Apply these checks in addition to T01–T19. See [native acceptance for reuse](ACCEPTANCE.md#native-acceptance-for-reuse).

| Input or event | Required observation |
| --- | --- |
| Run the full selection once. Replay the reports offline. Additional runs with the same packages are optional. | Every run uses the same package digest per host. Verify zero checkouts, source tests, builds, package creation and prerequisite installs. Verify the restored installation. For an installation kept in place, verify both file checks. Keep B05 and B06 outside the product counts. |
| Give each of the three tools only its own inputs. Disable model access and close standard input. | Apply the [unattended controls](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution). Check command traces for no calls to another tool or model. Verify each report, evidence and exit code. |
| Select two overlapping groups, then retry one case in a new run. | Each case key appears once per plan. Each executed case uses the original package digest and a fresh fixture. Subsequent runs execute zero Lurker source checks, product builds and package creation commands. |
| Run an ordinary vault case and an applicable fault and recovery case with one saved candidate. | Both cases use the original installation. Each verifies the committed data on its own fixture. Recovery or retirement applies to the affected fixture. There are no Lurker build commands. |
| Provide enough space for the installation and fixtures but less than the release-build estimate. | The product cases can run. A shortage on a path actually used stops its dependent work and reports required and available bytes. |
| Remove the saved package file, alter its bytes, change an installed helper, or select the wrong target. | Test each condition separately. The affected host reports the cause and starts no product case or fallback build. A valid second host can continue. A malformed manifest is invalid input before dispatch. |
| Select a saved candidate without reading Setup records. Repeat with an unrelated package change and with a missing driver. | Reuse the same package with zero builds. The unrelated change has no effect. The missing driver blocks only the cases that need it. |
| Interrupt collection after a product case finishes. Replay the closed report offline. | Collection recovers the original receipt. Offline replay identifies the candidate and reproduces the report bytes. The later report counts only its own planned cases. |

## Run the local controls

Use the tool development environment with Python 3.11 or later, the
[tool dependencies](../../tools/lurker-test-suites/pyproject.toml) and Git for
the historical test fixtures. From the repository root, run the following
command with a private output directory.

```sh
PYTHONPATH="$PWD/tools/lurker-test-suites/src" uv run --locked --project tools/lurker-test-suites \
  python -B tools/lurker-test-suites/tests/run_controls.py --output-root ./control-results </dev/null
```

The [selection](../../tools/lurker-test-suites/src/lurker_lab/suites/control_evidence.py)
maps each ID to specific checks. The command runs each unique check once.
It records the test source digest, counts and output under `control-evidence`.
The report reader checks the trace digests in `control-evidence` beside
`supplemental` and derives the outcomes. An earlier record without this evidence
is a historical observation. The command writes `full-report/index.html`,
renders it a second time and compares the bytes.

A PASS applies to the listed fixtures. These are local automation results.
They cannot establish native package or product acceptance.

Use the [control map](../../tools/lurker-test-suites/src/lurker_lab/suites/control_evidence.py)
for the exact automated checks. Focused tests outside that mapping supply
no direct control result. Verify failure precedence during cleanup and
distinguish a product deadline from a monitor timeout. Use `T04-preflight`
and `prepared-host` for current readiness checks.

## Command center checks

The [command center tests](../../tools/lurker-test-suites/tests/center) use temporary inventories, published-package fixtures, a local SSH substitute, a loopback server and headless terminal sessions. They check setup, case selection, controls, evidence and persistence. The [web tests](../../tools/lurker-test-suites/src/web/tests) exercise the React client with simulated API responses. These checks run separately from the numbered controls.

From the repository root, use the locked Python environment and Node.js LTS.

```sh
uv run --locked --project tools/lurker-test-suites python -m pytest -q \
  tools/lurker-test-suites/tests/center tools/lurker-test-suites/tests/test_project_layout.py
(cd tools/lurker-test-suites/src/web && npm ci && npm run check && npm test && npm run build)
```
