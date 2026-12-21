# Test Suites acceptance

## Required evidence

1. Check the [scripts](CONTROL_TESTS.md) with fixed inputs. Use disposable
   copies for missing files, mismatched digests and failure controls.
2. Run the [installed command](ROUND.md#package-console) on the coordinator.
   Use one published release. Keep Setup, Build, source checks and separate
   fault campaigns outside the product run.
3. Compare the planned product keys with the [case inventory](../../docs/qa/TEST_CASES.html).
   Include each applicable key once. Check that physical disks and experimental
   filesystems are absent. Reject a direct selection of a disabled case.
4. Require a receipt and the specified evidence for each completed case.
   Check the ordered steps, artifact digest, process results and cleanup.
   Keep a precise reason for each missing or incomplete result.
5. Verify the [report packages](REPORT.md). Record the run ID, suite revision,
   product commit, per-host package digests and report paths outside Git.

## Native acceptance for reuse

- Use the original release files. Start no Build or Setup command. Check
  only the prerequisites for the selected cases. Continue independent work.
- Require B05 and B06 for each host. Check the installed files or verify
  the installation of the selected package. Require the original installation
  after cleanup. Preserve a matching installation in place.
- Verify the [CLI and desktop](FRONTENDS.md), [file](FILE_CRYPTO.md),
  [storage](STORAGE.md), [regression](REGRESSION.md) and
  [platform](README.md#native-profiles) results against their own assertions.
  Check the original files and mounted data on each required reopen.
- Use the [Mac safeguards](SCOPE.md#protect-the-physical-mac).
  Require prior approval for each input and capture operation. Check the
  original window, helper, storage effects and application exit. A delivered
  event alone cannot prove an action.
- Reboot only a permitted guest. Verify the same machine, the new boot,
  the original package and the next case after each restart. Reject a
  changed or incomplete checkpoint.
- If a script needs a correction, run a fresh pilot or round. Retain all
  earlier reports. A repeat uses new fixtures and the same release files.

## Verify the all-host report

1. Compare all planned keys and counts with `results.json`. Check the two
   host operations separately. Check each host total and their sum.
2. Verify a separate copy of each host package and of the coordinator
   package with `lurker-test verify-report DIRECTORY`. Compare each accepted
   host directory with the original. Check the local links and screenshots.
3. Replay the snapshot from the archive with the original tool version.
   Require identical bytes. Check a missing log, a changed image, an extra
   file and a broken link on separate test copies. Reject each damaged copy.
4. Verify failures and incomplete cases in the summary and the affected
   host report. Keep the original result after recovery. A successful
   integrity check does not change a product verdict.

## Recovery checks

**Check.** Use `test_coordinator.py` and `test_console_collection.py` with a
fixed clock. Exercise [T03 through T12](CONTROL_TESTS.md) and the
[module and site recovery controls](CONTROL_TESTS.md#module-and-recovery-controls).
Check the delay sequence, reset, deadline and independent progress on a
second host. Complete all eleven transfers together to test contention.
Withhold one terminal bundle in a separate run. Require ten PASS and one
ERROR at the deadline. Deliver the last passing receipt twice. Require
eleven PASS in the new snapshot.

For a deadline error, check the reason, attempt count, last successful
contact if known and deadline using only the archived evidence. A terminal
snapshot containing only a reason cannot establish the full diagnostic.
Check missing Python and a clock difference over 60 seconds separately.

## Verdict

A verified product failure can demonstrate correct automation. It still fails
product qualification. A blocked requirement, automation error or unverified
cleanup leaves the affected acceptance work open. A product pass requires all
mandatory cases and cleanup to pass. After a script correction, record a new
suite revision and a separate result.
