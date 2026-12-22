# Test Suites architecture revision

Read [the current request](QA_NOTES.md#current-request) and
[the feedback](USER_FEEDBACK.md) before each phase and after each context reset.
Development is paused at the user's request. The coordinator started
the third CLI round with revision `dcdd1d2bc`. Keep the original reports.
The round ID is `round-20261222T113812Z-7ed4c42187cfce45aec497ee48459ed3`.
At the pause, the coordinator had collected five host packages.
FreeBSD kept its lock. The six Linux hosts were still running.
On resumption, check the round state and verify the reports first.
The installed suite does not include the two latest FreeBSD changes.
Mark each item complete only after verification.
Record the check and its result.

## Responsibilities

| Component | Responsibility |
| --- | --- |
| Case specification | Define required resources, product actions, expected results and comparison rules before dispatch. |
| Test case process | Use the granted resources, run the product actions and return raw observations for each step. |
| Platform adapter | Read native OS state and perform operations that the executor authorizes. Return facts and errors. |
| Host Test Executor | Grant and release resources, collect observations, evaluate results and generate the host report. |
| Coordinator | Dispatch the plan, verify each host package and generate one combined report. |

Keep the existing CLI coverage, host exclusions and deterministic reports.
Use the installed CLI. Keep desktop, physical disk, experimental filesystem,
Setup, Build and packaging tests outside this work.

## 1. Centralize resource management in the Test Executor

- [x] Disable the desktop, physical disk and experimental filesystem modules.
  The 32 selection, report and package checks passed. The plan contains
  1,787 CLI cases and 22 host operations. Check the installed run below.
- [x] Use the existing [worker](../../tools/qa/src/worker.py) as the executor.
  Run all 11 hosts in parallel. Run one executor per host per round.
  Start one case at a time in a child process. Preserve the planned order
  and prerequisites. Skip excluded cases before allocation.
  The worker, process, receipt and terminal controls passed. The installed
  run in the acceptance checks must confirm all 11 hosts.
- [x] Identify who creates each resource and how to verify ownership and
  release. See the [ownership table](../TEST_SUITES/ROUND.md#host-sequence).
  The 22 controls for command and workload records passed.
- [x] Separate round resources from case resources. Keep the host lock,
  installation and report files for the round. Give each case private
  files, credentials, terminals, processes, images and mount points as needed.
  The executor records private grants in the case work area. The 55
  controls passed for A01, private files, process exit and receipts.
  The 129 controls passed for private directories, storage inputs and
  native cases. The executor kept inputs across a restart and removed
  them after readback. It preserved a replacement directory.
- [x] Define how to record the initial host state and the resources that
  Lurker creates. Include sessions, backend processes, mounts, mappings
  and virtual devices. Record intent before each change and identity after it.
  Keep credentials out of the records.
  The ownership table and the native controls cover these resources.
  Two installed host reports matched the original storage inventory,
  grant digest, package records and native mount observations.
- [x] Update the [round procedure](../TEST_SUITES/ROUND.md) and
  [evidence rules](../TEST_SUITES/EVIDENCE.md) for timeouts and aborts.
  The 55 controls passed. They include a direct child that ignores TERM,
  a late exit and a terminal held by a separate process. A further 52
  checks passed for ordinary commands, terminals and private grants.
  A stopped process group kept its timeout result.
- [x] Record each grant before the child uses it. Monitor the child and
  keep evidence if it stops responding. Check for changes through the
  platform adapter when the child exits. Handle a crash after
  Lurker creates a resource but before the child reports it. Verify
  ownership against the initial state and the case records.
  The shared Linux and BSD vault controls passed all 86 checks. The
  executor verified a lost create, open or close reply against the
  original command and native state. It kept a replaced mount and
  did not repeat a failed close.
- [x] Use one release procedure after success, failure, partial preparation,
  crash, timeout or abort. Verify ownership again before each operation.
  Close a vault before its backing filesystem. Verify release with the OS.
  Never detach a resource on the basis of a name or process ID alone.
  The 118 controls passed for BSD vault release and retained grants.
  A changed device chain prevented a close. The 197 checks passed for
  the shared release of active and saved grants. The installed recovery
  command restored the installation and released the lock on the four
  BSD hosts and macOS. A second call verified all 25 original records.
  The 11 retention and command checks passed. The coordinator removed
  the package claim after it verified the last release record.
- [x] Save the ownership records on the host. Use the same release procedure
  after interruption. Repeat recovery without releasing a resource twice.
  For a planned reboot, preserve the active case until readback finishes.
  Verify the host, boot and original case before resuming.
  The 106 process, recovery and restart controls passed. The original
  tool archive processed two recovery requests for one grant. The second
  call verified the saved release. A changed grant or a new directory
  blocked removal. The 26 process and resource controls passed again.
- [x] Check for resource conflicts before each case. Use the rules below
  to decide which cases can run.
  The 28 worker checks and 44 resource checks passed. A protected
  directory backing permits only independent private cases. Any other
  unresolved ownership stops new cases on that host.

| State after a case | Executor action |
| --- | --- |
| Release verified | Continue with the next eligible case. |
| Release incomplete and resource isolated | Protect the resource. Block only cases that depend on it or conflict with it. Record the reason. |
| Ownership or isolation uncertain | Stop new cases on this host. Keep the lock and evidence. Let the other hosts continue. |

## 2. Centralize OS observations and operations in shared platform adapters

- [x] Extend the [native storage observers](../../tools/qa/src/storage/storage_inventory.py).
  Use one Linux adapter for the six distributions. Use one adapter each
  for macOS, FreeBSD, NetBSD, OpenBSD and DragonFly BSD. Load the adapter
  as a library in the executor.
- [x] Give all adapters a common interface for mounts, filesystems, devices,
  mappings, sessions and processes. Keep native commands, paths and output
  parsing in the adapters. Preserve native identifiers for ownership checks.
- [x] Distinguish an absent resource from a failed observation. Return
  the observed state or the error. Leave the verdict to the executor.
- [x] Use the same adapter operations for preparation, cleanup and recovery.
  The executor selects the owned resource and authorizes the operation.
  The adapter checks its identity again before changing it.
  All 84 storage checks passed. The executor now assigns one sequence
  to the mount observations on OpenBSD and DragonFly BSD. The installed
  R01 pilot passed on both hosts. The 69 directory
  and executor checks passed. A verified BSD worker exit applies to the
  original mount only. A later mount needs a new identity check.
  The 109 session and recovery checks passed. The adapter selects the
  CLI runtime on all six systems. Only an absent system directory permits
  the temporary path on Linux and BSD.
- [x] Verify the interface with local samples from each OS. Include the
  Linux session path fallback, FreeBSD mount identity and the change in
  the OpenBSD `/tmp` server process ID after reboot. Check that a replaced
  mount still fails the identity check.
  The platform and recipe checks passed. Three native BSD checks require
  the assigned OS. Check the native results in the installed round.

## 3. Simplify test cases

- [x] Keep expected results and comparison rules in the case specification.
  Give the [case runner](../../tools/qa/src/cases.py) only the inputs and
  resources for its actions. Return the exit status, output and observed
  values for each step. Keep secrets out of logs and evidence.
  All 249 controls passed. The executor gives the child the step names
  and returns only the step status. A changed comparison failed the
  recipe check. The 36 A01 and A02 controls, 30 E09 controls and three
  inventory checks passed. The 75 terminal and report checks passed.
  An early exit keeps its original status and only known error terms.
- [x] Have the executor apply the rules to each step before the next
  action or cleanup. Preserve the first failure. Record cleanup separately.
  Ten process controls passed. They include a crash, an expired deadline,
  a restart and a cleanup error after a failed product step.
- [x] Check `lurker unmount` with a case that expects a successful unmount.
  The case returns the exit code. The adapter reports the mount state.
  If the command returns zero but the mount remains, the executor must
  record a failure. Successful cleanup must preserve that failure.
- [x] Start with the shared [directory cases](../../tools/qa/src/directories/directory_preferences.py)
  and [FreeBSD cleanup](../../tools/qa/src/freebsd/freebsd_preferences.py).
  Reuse the native checks and release functions in the adapters.
  The executor owns the shared directory backing, mount point and native
  close. The 44 controls passed. The 37 FreeBSD and directory controls
  passed after the removal of the case ID list. A failed startup requires
  the original backing, session and mount evidence for a close.
- [x] Migrate the remaining CLI cases. Verify each replacement before
  removing duplicate resource management, OS checks and recovery code.
  Keep tests of Lurker's own recovery behavior.
  A01, A02, S08 and E01 to E10 use the private payload grant. The 47
  recipient and action controls passed. The executor closed both GnuPG
  agents and removed the keyrings after a child exited without cleanup.
  The 45 supervisor and executor checks passed. An early agent exit
  stopped the supervisor without a shutdown request or a false pass.
  The Linux and BSD CLI vault, metadata and option cases now use one
  fixture interface. The 123 controls and four NetBSD NTFS checks passed.
  The executor also owns private Linux LUKS and VeraCrypt images and
  native BSD VeraCrypt images. The 59 controls passed. They included a
  live worker, a changed parent directory and a changed mount.
  E11 uses an executor grant for the isolated root. The 48 controls
  passed. The 19 destination and ownership controls passed for V07.
  For native operations with live handles, the executor keeps the handles
  and uses one child for the commands. The 51 restart and process checks
  and 35 macOS checks passed. A malformed OpenBSD mount record now
  prevents release.
  The second plan assigns 1,566 cases to action children and 192 to
  command children. It excludes 29 cases before allocation. The 113
  controls passed after the executor stopped accepting a released
  directory that returned with its original inode. The 146 release
  checks passed after removal of duplicate calls.
- [x] Move the Linux R03 directory case to the same executor grant.
  Keep its private plain directory, committed file, SQLite WAL and
  process exit checks. Give the executor the live SQLite process and
  the original backend identity. Verify the close, reopen and readback
  separately. Remove the separate case cleanup after verification.
  The 56 executor and directory checks passed. A different row failed
  the readback check. A missing session prevented the interruption.
  A changed mount or session prevented the writer start. A changed
  session also prevented a cleanup close. Arch Linux ran all three
  methods. The executor kept the Cryptomator SQLite failure and released
  each grant. The 120 controls and three inventory checks passed after
  removal of the old case loop and its separate recovery code.

## Acceptance checks

- [x] Use local controls to interrupt preparation, execution and cleanup.
  Check a late exit, a stale session, a busy mount and a changed resource
  identity. Verify that unrelated resources remain unchanged.
  The directory and file controls verified a partial grant, a crash before
  the mount report, a late exit, an open socket, a busy mount, a stale
  session, a changed identity and a failed removal.
- [x] Run the same case with two platform adapters using local controls.
  Verify that equivalent observations give the same verdict. Check that
  a failed mount query cannot count as a successful unmount.
  The Linux and FreeBSD controls passed. Each used the same four inputs.
  A zero exit required an absent mount and no session. A failed query
  gave a script error. Cleanup kept the first result.
- [x] Simulate an isolated CryFS failure. Verify that an independent GnuPG
  case runs and a conflicting case stays blocked. Repeat with uncertain
  ownership. Verify that only the affected host stops.
  The control admitted GnuPG after verified isolation. A changed session
  or an unavailable process query stopped work on the affected host.
- [x] Check `lurker-test abort --round ROUND_ID`, restart and repeated
  recovery. Verify that no completed case runs twice. Restore the installation
  and release the host lock only after the executor verifies resource release.
  The installed Debian abort pilot kept 25 passes and one exclusion.
  It marked 34 cases as not run. Both host operations passed. All 62
  receipts had distinct keys. The executor released the host lock.
  The first Linux run verified 33 boot changes. Each resume had one
  original case key and one final receipt.
- [x] Use a new round and a verified release.
  Check FreeBSD V04, OpenBSD V10, the DragonFly BSD terminal timeout and
  V05. Keep FAT32 sync and busy mount failures visible. Distinguish missing
  openSUSE NTFS support from a resource conflict.
  All six openSUSE NTFS blocks identified the missing kernel driver.
  The other cases continued. All six restart cases passed on this host.
  DragonFly BSD passed both V05 pilots. FreeBSD passed V01 with exFAT.
  The 89 release checks passed. The FreeBSD V04 pilot kept the failed
  Cryptomator result and removed its stopped session. The following
  gocryptfs case and both host operations passed. The replay matched
  all 59 steps. No package claim remained after the second recovery.
- [x] Check the DragonFly BSD cases in the second round.
  Both V05 cases, R01 and both V10 cases passed. All 95 cases finished
  without a timeout or a block. The report kept the FAT32 sync failure
  and the busy mount failure. Both host operations passed.
- [x] Verify the stopped FreeBSD CryFS profile command and its original
  read-only mount. The 62 local controls passed. The published record
  matched the grant and the native mount row.
- [ ] Repeat FreeBSD V09 and the blocked cases. Verify the original
  result, release of the private backing and the next case.
- [ ] Check the FreeBSD mount observer before the first resource grant.
  The third round stopped at V02 on gocryptfs and ext4. The library
  digest matched. The file status time changed after compilation.
  Verify the loaded file and keep the identity check for each observation.
  The 51 local controls passed. Check the loaded file on FreeBSD.
- [ ] Verify a directory grant if the command completed before the first
  mount observation failed. Use the original command, session, mount,
  backing and process records. Verify release and repeat the check.
  Keep the failure and the 69 blocked cases in the third report.
  The 75 local controls passed. The release check matched the original
  grant in each of the three FreeBSD reports. The stopped command
  record matched the session name and creation time.
- [x] Verify the OpenBSD V10 results in the second round. All four
  cases failed. The RAID1C check confirmed release after restart.
  All 117 cases finished without a block. Both host operations passed.
- [x] Check the OpenBSD refusal and restart diagnostics in a pilot.
  The 78 local checks passed. The terminal check kept the protocol
  failure and sent no input after it detected authorization text.
  The pilot kept four V07 refusals with a sudo diagnostic. Three V10
  actions failed during private runtime setup. The report showed the
  permission error. Replay matched all 113 steps. The host released its lock.
- [x] Check the OpenBSD V10 session observation in a second pilot.
  All 63 case and selection checks passed. All 35 restart, inventory
  and case checks passed. The observer checks for an absent session
  directory before a CLI query can create the login user's temporary root.
  RAID1C and VeraCrypt recorded an absent directory. Both passed.
  Softraid passed. CryFS failed to mount. Replay matched all 290 steps.
  Both host operations passed. The host released its lock.
- [x] Check the OpenBSD O03 credential diagnostic and the refusal cases.
  The second pilot stopped O03 at the duplicate member check. The
  38 local checks passed for the fixed terminal diagnostics.
  The next pilot confirmed the sudo terminal restoration warning.
  The 74 local checks passed for the exact warning and the refusal.
  Both O02 cases, O03 and all four V07 cases passed in the last pilot.
  Five refusals had the warning. Each had exit 1, terminal closure and
  no replies. Replay matched all 121 steps. The host released its lock.
- [x] Check both NetBSD E11 cases in the third round. The two earlier
  failures had the same short process row with no start time.
  The 42 local controls passed. The observer requires exit confirmation
  for this row. A live process with no verified start time prevents release.
  The installed pilot passed both cases and both host operations.
  Replay matched all 60 steps. The host released its lock.
  Both E11 cases passed in the full round. The host report passed
  verification. The audit matched 96 receipts and 1,989 steps. NetBSD
  released all grants. The two ZFS blocks had separate reasons.
  V01 required the loaded module. N06 required the shutdown hook.
- [x] Check the Ubuntu directory cases with `test_in_home = true`.
  AppArmor rejected mount points under the original job directory.
  The 40 layout and package checks passed. The setting changes only
  the host test job path. The 78 terminal and report checks passed.
  The installed Ubuntu pilot passed both gocryptfs cases and the
  Cryptomator preferences case. It reported four failures. The executor
  released each grant. The private runtime policy stayed the same.
- [x] Repeat E11 on openSUSE. The isolated root must copy the selected
  library with the name that the program requests. The 51 local tests
  passed. The parser identified six library names in the host records.
  Both installed cases and both host operations passed.
- [x] Run the CLI suite on all 11 hosts from the coordinator. Verify each
  case result and cleanup result, including exclusions and blocked cases.
  The first round returned all 1,809 receipts. The audit verified 63,778
  steps, 29 exclusions and 219 blocked cases. All six Linux hosts released
  their resources. The four BSD hosts and macOS kept their locks.
  All 1,351 local controls and the inventory check passed on revision
  `565b55cf5` after the R03 change.
- [x] Repeat the CLI round with the corrected suite and the same release.
  Compare results, resource release and the number of blocked cases.
  The two plans have identical package digests, case keys and order.
  The second round had 1,292 passes, 183 failures, 283 blocks and 29
  exclusions. It ran 150 cases that the first round blocked.
  It blocked 214 cases that the first round ran. Four hosts kept locks
  after the second round. The first round had five.
  All 11 host reports and the combined report passed verification.
  Replay matched 1,809 receipts and 60,627 steps.
- [x] Use the installed recovery command on all four retained hosts.
  It verified the retired Arch Linux vault, the empty openSUSE fixture,
  the macOS session and the FreeBSD read-only mount. The second call
  kept the same release records. The round released its package claim.
- [ ] Run the updated CLI suite on all 11 hosts with the same release.
  Compare all three rounds. Check every grant, exclusion and report.
- [x] Verify a Linux create failure after the second reply.
  The 128 terminal checks, 45 resource checks and 65 diagnostic checks
  passed. The read-only check matched the openSUSE grant and verified
  the exit of the original guardian, client and formatter.
- [ ] Repeat S03 on openSUSE and the blocked cases. Keep the failure and
  the 127 blocked cases in the second report.
- [x] Check the Linux inventory after systemd activates the original
  `binfmt_misc` automount. All 59 local checks passed. The executor and
  recovery checks matched the archived Arch Linux observations.
- [ ] Repeat the Arch Linux vault check and the 93 blocked cases.
- [x] Use the same macOS session checks for executor release and recovery.
  The 51 macOS checks and 38 report and session checks passed.
  A busy close kept its failure. A changed session or an active mount
  prevented release.
- [x] Check all three macOS R03 cases in the installed pilot.
  Each case reported a busy mount. The executor released each session
  once and continued. Both host operations passed. Replay matched all
  90 steps. The host released its lock.
- [x] Check the last directory release and report changes in installed
  CLI pilots. Check the original failure, the next case and host release.
  The 44 local controls passed. The report checks used the saved
  FreeBSD V04 and Arch Linux R03 observations.
  The FreeBSD pilot kept the CryFS profile and Cryptomator failures.
  It released both grants. The next gocryptfs case passed. Arch Linux
  passed the XFS case and two R03 cases. Its report kept the Cryptomator
  database error. The openSUSE S03 pilot passed. The three hosts
  released their locks. Replay matched 68, 201 and 122 steps respectively.
- [x] Use fixed templates for the host and combined reports. Verify that
  the same recorded observations and rules give the same results and totals.
  Check partial reports after abort. Keep each host package, logs and
  evidence in its own directory. Keep temporary data outside reports.
  The 34 executor and console checks passed. The published inventory
  contains the new mount and session checks. All three inventory checks
  passed. All 11 host packages and the combined report passed verification.
  An offline replay produced the same files and totals for the complete
  round and for the interrupted pilot.
- [x] Update the [Test Suites specifications](../TEST_SUITES/README.md)
  and operator instructions. Verify the links and report templates.
  The 297 local links in 44 documents passed the check. The 29 access
  and report controls passed. The report distinguishes read and write
  access to the test file.
  The 19 refusal checks and 64 cross-mode and report checks passed.
  Revision `20507803d` passed all 1,467 selected local checks and the
  inventory check. The installed command options matched the guide.
  Revision `eb833f1d6` passed the extended set of 1,478 local checks
  and the inventory check.
  Revision `ee4a266da` passed all 1,482 local checks and the inventory check.
  The third round uses revision `dcdd1d2bc`. All 1,505 selected local
  checks and the inventory check passed on this revision.
  Revision `1c9c4071c` includes the two FreeBSD changes. All 1,507
  selected local checks and the inventory check passed. The installed
  FreeBSD release and repeat run are still open.

## Deferred work

Keep the desktop controls, storage and mismatch forms, macOS screen capture
and OpenBSD S06 for a separate desktop task. Keep the open build and physical
disk control checks outside this revision.

Git revision `66727fc65` contains the previous plan and check results.
The previous cleanup removed the builds, test data and locks. Do not resume those rounds.
