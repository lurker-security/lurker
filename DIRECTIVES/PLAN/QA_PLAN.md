# CLI Test Suites revision

Read [the current request](QA_NOTES.md#current-request) and
[the architecture goals](QA_RE_ARCH.md) before each phase and after each
context reset. Keep reports outside Git. Use the current published release
on the 11 hosts. The previous cleanup removed the old rounds and packages.
See revision `8db0ad243` for the earlier checks.

## CLI test scope

- [x] Remove the macOS check for access by a second account and the
  tests that apply only to that check. Update the catalog and verify
  the remaining storage checks on the coordinator.
- [x] Remove the four separate campaigns and their 65 case assignments.
- [x] Remove the command, private tests, report sections and instructions.
- [x] Verify the 1,521 main cases and 205 disabled experimental cases
  against the original definitions. Check the CLI and report tools.

## Tool layout

- [x] Remove the independent DragonFly pilots.
- [x] Move shared code, host builders and package builders into source
  directories. Keep independent Build and Environment checks separate.
- [x] Use one QA launcher. Move the inventory command and test data.
- [x] Keep the native components that the executor needs. Remove the
  standalone QA scripts and their private unit tests.
- [x] Verify the commands, worker archives, case selections and references.

## CLI scope reduction

- [x] Remove the power loss and Firefox cases. Keep SQLite checks.
- [x] Remove reboot cases and their execution steps.
- [x] Remove desktop and helper cases.
- [x] Remove the device cases, including loops and virtual disks.
- [x] Remove tests that only support the deleted cases. Check the
  remaining CLI and SQLite cases.
- [x] Update the specifications, catalog and selections. Check all hosts
  with the coordinator planner.

## Linux vault scope

- [x] Remove Linux LUKS1 cases from plans, the catalog and selections.
- [x] Remove their execution paths and standalone cases. Keep DragonFly BSD
  coverage and verify the remaining Linux cases on the coordinator.

## Case ownership and recovery

- [x] Check A02 with empty and populated session lists. Protect user data.
- [x] Record the case sessions, executor identity, times and release
  state in the host resource record.
- [x] Check for abandoned work at startup. Reuse the release procedure.
  Keep resources if work is active or ownership is uncertain.
- [x] Verify the changes with focused tests on the coordinator.

## Previous failure review

- [x] Check the first failure and release result for each selected case.
  Compare all 11 host reports with the combined report. Count B05 and B06
  separately. Keep the original reports.
- [x] Check destination refusal before a password prompt and GnuPG
  recipient changes. Test valid input and refusal paths.
- [x] Check Linux XFS creation, NTFS driver selection, Cryptomator
  recovery and occupied session lists. Preserve unrelated user sessions.
- [x] Check Mac helper discovery, OpenSSL loading, user access, failed
  opens, busy closes and alias refusal. Preserve code and path checks.
- [x] Check BSD CryFS, mount identity, rename and busy close failures.
- [x] Check the changed code with focused tests. Record which fixes need
  verification with a new package. Do not start a new full round.
- [ ] Verify the affected cases with updated packages. On macOS, install
  macFUSE after FUSE-T for the native Btrfs and XFS driver. Check A02
  session listing with other sessions present on Ubuntu and Fedora.
- [ ] Verify the retained FreeBSD and NetBSD resources before the next
  storage run. Check CGD release by the original image after mount loss.
- [ ] Verify removal of an open exFAT file on NetBSD and access to an
  open file after rename on OpenBSD. Keep the descriptor open in both tests.

## First round review

- [x] Check every failure against the original evidence and the case rules.
  Separate errors and blocked cases from product failures.
- [x] Fix confirmed suite defects. Check the original failure, the report
  and resource release separately. Keep unresolved causes explicit.
- [x] Run local controls. Replay the saved reports and verify that the
  original evidence and results are unchanged.

## Native OS defaults

- [x] Review and integrate the pending CLI work. Check the Gentoo worker
  and Mac recovery controls on the coordinator.
- [x] Check final Build and QA command environments before use. Cover all
  11 host profiles.
- [x] Align protected path checks. Verify Mac group inheritance during
  preparation, installation, use, restoration and recovery.
- [x] Limit system changes to required host capabilities. Check native
  BSD settings, Gentoo USE flags and optional graphical test settings.
- [x] Verify the changes with local controls and the packaged tools. Check
  the original Mac B05 evidence without releasing the live lock.
- [ ] Keep CLI runs paused. When work resumes, verify the retained
  resources on the hosts and check the changes in the next approved run.

## Development

- [x] Check that `tools/lurker-test-suites/conf/test-modules.toml` disables experimental
  filesystems.
- [x] Check CLI help, passphrase generation, Linux FAT32 in each mode,
  BSD mount path lengths and independent macOS M05 selection.
- [x] Compare the CLI cases with the current actions, options, storage
  lifecycle, authority, runtime paths and support catalog. Check the
  case matrix and host exclusions. Keep unrelated operator selections.
- [x] Move shared directory grants, native observations and release checks
  to the Test Executor and platform adapters. Check file grants, process
  exit, cleanup and first failure with local controls.
- [x] Check short BSD mount grants, Linux prompt ownership and release
  with local controls.
- [ ] Check the executor on all hosts. Review any remaining case-specific
  release work against the platform evidence. Check restoration and reports.
- [x] Select unexecuted host and case keys from verified reports. Keep
  completed results and exclusions. Check the selection with local controls.
- [x] Verify the CLI plan, inventory and local controls before dispatch.
  The plan has 1,495 eligible host and case pairs, 26 exclusions and 22
  installation and restoration operations. Each eligible case requires only B05.

## Validation

- [ ] Run the complete CLI plan on the 11 hosts. Verify each report, the
  combined report and all resource releases. Keep B05 and B06 separate.
- [x] Review the saved FreeBSD V02 and V09 evidence. Check the mount
  observations and release records. Review openSUSE S03 and Arch Linux V01.
- [ ] Run only remaining cases until all eligible keys have an outcome.
  Record any host prerequisite or unresolved resource that prevents a run.
- [ ] Classify every failure by its first failed step. Keep product
  failures. Fix suite defects together. Repeat the full cycle after fixes.
- [ ] Check that the final totals match the verified evidence. Check host
  release and report paths. Update the Test Suites specifications.
