# Package QA acceptance

Apply the [scope](SCOPE.md) and [independent execution rules](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution).
Keep reports, raw evidence, machine assignments and open defects outside the
specifications. Registration and fixture probes give no native product credit.
Never adjust assertions, time limits or cleanup to obtain a pass.

## Required evidence

Use existing selections for development checks. Each acceptance run must
finish from the specified command. No operator or agent may monitor a run
to decide which tests, retries or report inputs it needs. Use closed standard
input and disable access to model services. See [the unattended controls](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution).

| Order | Work | Acceptance evidence |
| --- | --- | --- |
| 1 | Pass [T01–T19](CONTROL_TESTS.md) and the package, module and recovery controls with the installed command. | Record the fixed inputs, command trace, counts, exit status and replay checks automatically. |
| 2 | Check direct package input and manifest input. | Compare the files offline. Verify S01, E01, installation, restoration and case-specific blocks during the single full round. |
| 3 | Verify [full reuse](#native-acceptance-for-reuse) on all eleven hosts. | Run `lurker-test all` once. Verify zero product builds and byte-identical offline replay. |
| 4 | Complete the applicable [separate campaigns](CAMPAIGNS.md) on their assigned resources. | Use the same verified package and a new fixture per campaign. Verify the fault, recovery, committed data and cleanup. Record a block when an external event or resource is unavailable. |
| 5 | Reconcile every planned key against the machine-readable results, both HTML views and the all-host inventory. | Preserve the original outcomes, evidence, logs, unresolved issues and retained resources. Verify the final exit status without a manual supplement. |

Run the coordinator controls offline during tool development. Product runs do not require these controls. Keep the workstation as the SSH
coordinator. Use the private [site inventory](../ENVIRONMENT_SETUP/INVENTORY.md).
Install the tool outside the product tree. Use a package from a different
product revision for the reuse control. Test changed aliases and package paths offline. Use
disposable fixtures for each pilot. Verify no change to prerequisites.
For device cases, verify the serial number, geometry, mount state and assignment
before use. Allow normal reboot only on an authorized disposable guest.
Never reboot the physical Mac. Keep hardware control outside the tools.
Keep run output outside Git.

## Native acceptance for reuse

1. Start with the supplied package files. The portable manifest is optional.
   Verify [package admission](CONTROL_TESTS.md#planned-controls-for-candidate-reuse) offline.
2. Use the existing coordinator, private inventory and development hosts.
   Leave checkouts, compilers and other tools available. Run the applicable
   suite once on all eleven hosts, including the physical Mac. Use the
   supplied package for each host. No prior Setup or Build report is required.
3. Record one round ID, its report and the verified package digest
   per host. Verify zero product checkouts, source tests, builds, package creation
   and prerequisite installations. Verify fresh fixtures, original assertions,
   cleanup, raw log links and deterministic offline replay for each run.
4. In the offline controls, also test admission without a manifest.
   Verify unknown revisions, matching installations and clean installations.
   Check missing, damaged, ambiguous and wrong-target packages. Distinguish
   an unavailable prerequisite from a failed product installation. Continue
   independent hosts. During the native round, verify removal, reinstall and restoration where B06 can run. Apply the [in-place rules](REPORT.md#classify-each-planned-key) elsewhere.
5. For optional repeats, record any suite change. Resume an interrupted collection
   without executing a case twice. Run selected fault campaigns separately.
   Verify the same installed release after a reboot and before data recovery.
   Check fault controls with Python optimization enabled. Replay an older
   snapshot unchanged. Keep the original receipts.

- Verify an independently prepared host without installer records. A missing
  prerequisite must block only dependent work. Require zero automatic repairs.
- Verify installed [frontend](FRONTENDS.md), [file](FILE_CRYPTO.md),
  [storage](STORAGE.md), [regression](REGRESSION.md) and
  [platform](README.md#native-profiles) assertions. Check both committed
  SQLite rows after reopen on each applicable host.
- Verify the [physical Mac](platforms/MACOS.md) with its hardware permissions
  off. Exercise normal operations, private fixture refusals and recovery.
  Check the console, Accessibility, applicable input permissions and helper
  observations. Use no OCR, pixel comparisons or screen capture.
- Verify the bundled reader images and member hashes for V03 and O05.
  Distinguish private virtual disks from routes requiring an assigned device.
  Run [C07](CAMPAIGNS.md#physical-mac-cryptomator-fence) separately.
  Block the fault if ownership of the worker cannot be proved.

## Optional repeat runs

1. Start a new round with the same package for each repeat. Give independent cases fresh fixtures. Retain the original fixture through fault injection and recovery. Preserve previous reports after a script change. Record the new suite revision.
2. Compare verdicts, ordered assertions, expected payload hashes and cleanup on the same hardware with the same inputs. Prove that an injected fault occurred. Keep timestamps, process IDs and durations separate from expected values.
## Verify the all-host report

1. Install the wheel on the coordinator. Run `lurker-test full-report --destination ./preview`. Compare all keys with the [case inventory](TEST_CASES.html). Require eleven hosts and NOT RUN for each case.
2. Collect a partial round. Compare the selected keys and statuses with the published results. Check that all other keys remain visible. Deliver a late result. Check the updated row, the earlier revision and the unchanged original files.
3. Render the same [input records](REPORT.md#all-host-report) on a second system with the same tool version. Reverse the order of the site directories. Change the time zone and the Python hash seed. Require identical HTML bytes and valid internal links.
4. Supply conflicting copies of one run or damage a receipt. Require an error and the previous page. Keep the original test verdicts.

## Recovery checks

**Check.** Use `test_coordinator.py` and `test_console_collection.py` with a
fixed clock. Exercise [T03 through T12](CONTROL_TESTS.md) and the
[module and site recovery controls](CONTROL_TESTS.md#module-and-recovery-controls).
Check the delay sequence, reset, deadline and independent progress on a
second host. Complete all eleven transfers together to test contention.
Withhold one terminal bundle in a separate run. Require ten PASS and one
ERROR at the deadline. Deliver the last passing receipt twice. Require
eleven PASS in a new snapshot and unchanged earlier report bytes.

For a deadline error, check the reason, attempt count, last successful
contact if known and deadline using only the archived evidence. A terminal
snapshot containing only a reason cannot establish the full diagnostic.
Check missing Python and a clock difference over 60 seconds separately.

## Verdict

A verified product failure can demonstrate correct automation. It still fails
product qualification. A blocked requirement, automation error or unverified
cleanup leaves the affected acceptance work open. A product pass requires all
mandatory cases and cleanup to pass. Preserve the original evidence after any
script correction. Record a new suite revision and a separate result.
