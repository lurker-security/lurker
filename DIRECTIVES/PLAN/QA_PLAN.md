# Test Suites architecture revision

Read [the current request](QA_NOTES.md#current-request) and
[the feedback](USER_FEEDBACK.md) before each phase and after each context reset.
Implementation and test runs remain paused. Mark each item complete only
after verification. Record the check and its result.

## Objective

Make the host Test Executor responsible for all case resources.
A failed case must keep its result. An unrelated case must still run
when the executor can verify that its resources are independent.

Keep the existing CLI coverage, host exclusions and deterministic reports.
Use the installed CLI. Keep desktop, physical disk, experimental filesystem,
Setup, Build and packaging tests outside this work.

## 1. Define resource ownership

- [ ] Review the [worker](../../tools/qa/src/worker.py), [case runner](../../tools/qa/src/cases.py)
  and platform code. For each resource, identify who creates it, how to
  verify ownership, how to release it and how to verify release.
- [ ] Separate round resources from case resources. Keep the host lock,
  installation and report files for the round. Give each case private
  files, credentials, terminals, processes, images and mount points as needed.
- [ ] Define how to record the initial host state and the resources that
  Lurker creates. Include sessions, backend processes, mounts, mappings
  and virtual devices. Record intent before each change and identity after it.
  Keep credentials out of the records.
- [ ] Update the [round procedure](../TEST_SUITES/ROUND.md) and
  [evidence rules](../TEST_SUITES/EVIDENCE.md) for timeouts and aborts.
  The current rules prohibit stopping a live process after an observation
  timeout. Define the time limits and ownership checks before changing this rule.

## 2. Make the host worker the Test Executor

- [ ] Keep parallel dispatch to 11 hosts. Start one executor per host per
  round. Run one case at a time in a child process. Preserve the planned
  order, prerequisites and exclusions. Allocate nothing for excluded cases.
- [ ] Have each case declare the resources it needs. Keep the resource
  manager in the executor. It must record each grant before the child
  uses it. Monitor the child and keep evidence if it stops responding.
- [ ] Check the OS for changes when the child exits. Handle a crash after
  Lurker creates a resource but before the child reports it. Verify
  ownership against the initial state and the case records.
- [ ] Use one release procedure after success, failure, partial preparation,
  crash, timeout or abort. Verify ownership again before each operation.
  Close a vault before its backing filesystem. Verify release with the OS.
  Never detach a resource on the basis of a name or process ID alone.
- [ ] Save the ownership records on the host. Use the same release procedure
  after interruption. Repeat recovery without releasing a resource twice.
  For a planned reboot, preserve the active case until readback finishes.
  Verify the host, boot and original case before resuming.
- [ ] Check for resource conflicts before each case. Use the rules below
  to decide which cases can run.

| State after a case | Executor action |
| --- | --- |
| Release verified | Continue with the next eligible case. |
| Release incomplete and resource isolated | Protect the resource. Block only cases that depend on it or conflict with it. Record the reason. |
| Ownership or isolation uncertain | Stop new cases on this host. Keep the lock and evidence. Let the other hosts continue. |

## 3. Move cleanup out of the cases

- [ ] Start with the shared [directory cases](../../tools/qa/src/directories/directory_preferences.py)
  and [FreeBSD cleanup](../../tools/qa/src/freebsd/freebsd_preferences.py).
  Reuse the native ownership checks and release functions. Remove the need
  to reconstruct ownership from a particular failed assertion.
- [ ] Apply the same procedure to the remaining CLI cases on Linux, macOS
  and the four BSDs. Keep product actions and assertions in the cases.
  If Lurker fails to unmount a vault, a successful executor cleanup must
  leave the unmount failure in the report.
- [ ] Verify each replacement before removing duplicate preparation,
  tracking, cleanup, release and recovery code. Keep the platform functions
  that verify identities and operate on resources.

## 4. Verify the executor and reports

- [ ] Use local controls to interrupt preparation, execution and cleanup.
  Check a late exit, a stale session, a busy mount and a changed resource
  identity. Verify that unrelated resources remain unchanged.
- [ ] Simulate an isolated CryFS failure. Verify that an independent GnuPG
  case runs and a conflicting case stays blocked. Repeat with uncertain
  ownership. Verify that only the affected host stops.
- [ ] Check `lurker-test abort --round ROUND_ID`, restart and repeated
  recovery. Verify that no completed case runs twice. Restore the installation
  and release the host lock only after the executor verifies resource release.
- [ ] When testing resumes, use a new round and a verified release.
  Check FreeBSD V04, OpenBSD V10, the DragonFly BSD terminal timeout and
  V05. Keep FAT32 sync and busy mount failures visible. Distinguish missing
  openSUSE NTFS support from a resource conflict.
- [ ] Run the CLI suite on all 11 hosts from the coordinator. Verify each
  case result and cleanup result, including exclusions and blocked cases.
  Check partial reports after abort. Verify the logs and evidence in each
  host package and the combined report. Keep temporary data outside reports.
- [ ] Update the [Test Suites specifications](../TEST_SUITES/README.md)
  and operator instructions. Verify the links and report templates.

## Deferred work

Keep the desktop controls, storage and mismatch forms, macOS screen capture
and OpenBSD S06 for a separate desktop task. Keep the open build and physical
disk control checks outside this revision.

Git revision `66727fc65` contains the previous plan and check results.
The previous cleanup removed the builds, test data and locks. Do not resume those rounds.
