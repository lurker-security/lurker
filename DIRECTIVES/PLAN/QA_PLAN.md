# Test Suites revision

Read [the request](QA_NOTES.md) before each phase and after each context reset.
Use scripts for all product tests, decisions, evidence and reports.
Do not change a host or a test in progress. Correct the suite and run it again.
Keep product failures in the report. Use Setup only for a critical prerequisite.

## Current CLI work

Use [the current request](QA_NOTES.md#current-request) and [the feedback](USER_FEEDBACK.md).
Defer all desktop work. Keep physical disks and experimental filesystems disabled.

- [x] Verify the latest release and its package origins. Identify the logs and locks for this work.
  All eleven files match the size and SHA-256 in the release manifest.
  The previous round held six locks across a restart.
- [x] Add the four host exclusion rules. Check selection, preflight and plan replay.
  The CLI plan has 1,787 product cases. The rules exclude 29. The plan has 22 installation steps.
- [x] Check the reported counts and reasons in the installed run.
  All 29 exclusions match the saved rules. No excluded action has a start
  time, a step or fixture evidence. All 121 A02 keys remain in the reports.
- [x] Add the abort command. Check the stop request, worker identity, cleanup and partial reports.
  The local checks cover a stop before launch, a stop during a case and a second collection.
  The worker completes the current case before it restores the installation.
- [x] Recover the previous interruption. Preserve unrelated work and the selected release.
  The installed abort and collection commands preserved all eleven reports.
  Revision 2 marks the interruption. The offline check verified 4,015 files.
  The recovery command released the six locks. All eleven hosts are free.
- [x] Remove old build and test output on the six Linux and four BSD hosts. Verify free space.
  The cleanup removed 32 build jobs, 57 pilot jobs and 20 round jobs.
  Each host has one verified package set. Free space increased by 59 GiB in total.
- [x] Add the complete CLI selection. Check the case order and scope on all eleven host plans.
- [x] Check the installed CLI selection on the coordinator. Exclude all desktop and helper cases.
  The installed planner checked all eleven assignments. All product rows use the CLI.
  The approved storage types are files and file-backed directories.
- [x] Start the CLI round by script. The coordinator started eleven workers.
- [x] Update the operator instructions. Check the command help and all 296 local links.
- [x] Fix evidence transfer retries after a stop. All 41 coordinator checks passed.
- [x] Check the saved OpenBSD link inputs and the 300-second RPM audit limit locally.
- [x] Remove the extra answer for link refusals. All 22 CLI action checks passed.
- [x] Check the CLI and report controls locally. Of 342 checks, 338 passed.
  Four checks require a native host. All 36 offline report checks passed.
  A host that cannot start retains the planned exclusions.
- [x] Resume collection after the coordinator stopped. Four host reports passed verification.
  The other workers continued with the same round ID.
- [x] Verify all 2,055 files in the first seven host reports.
  All 20 exclusions match the saved rules.
  The excluded cases have no start time, steps or fixture evidence.
- [x] Check the saved FreeBSD and Mac CryFS failures. The 40 FreeBSD checks
  and 21 Mac checks passed. Use only normal close for the recorded session.
- [x] Use the Linux fallback path for folder sessions. Verify the recorded
  openSUSE mount. All 59 Linux and related directory checks passed.
- [x] Verify the NetBSD V05 release check. Of 21 checks, 20 passed.
  One check requires a native host. Preserve the first failed check.
- [x] Check the combined CLI controls. Of 468 checks, 463 passed and five
  require native hosts. The inventory and all 296 document links passed.
- [x] Check the late helper exit on Debian. The original exit record matches.
  All 106 Linux checks passed. The first eight reports passed verification.
  They contain 2,454 files and 21 of the 29 planned exclusions.
- [x] Extend the CLI, report and recovery checks. Of 747 checks, 742 passed.
  Five require native hosts.
- [x] Verify the Ubuntu R03 failure before the first mount. All 55 checks passed.
  Verify the same two Linux session paths for R03. All 19 checks passed.
- [x] Run the installed recovery command after collection. Check Debian,
  Fedora, FreeBSD, the Mac, NetBSD, openSUSE and Ubuntu against the original records.
  All seven release records match the original round and host manifests.
  All 39 audit and recovery checks and all 23 Mac checks passed.
- [x] Verify the final reports and cleanup. The replay gave the same result.
  All 3,654 files passed verification. The suite reported 892 passes, 134 failures,
  732 blocked cases and 29 exclusions. The 22 installation steps are separate.
- [x] Check the DragonFly BSD terminal after the timeout. The CLI and its
  terminal process are still active. Keep the lock and the original evidence.
- [x] Stop the original DragonFly BSD command at the user request.
  The two signals did not clear the terminal wait. The stop procedure
  verified the private terminal and cleared eight bytes of pending echo.
  The CLI and guardian exited. The recovery command verified the original
  link and bytes, restored the installation and released the lock.
  The coordinator selected the other 59 cases. Keep the timeout result.
- [x] Check the OpenBSD and RPM changes with the installed suite.
  Both hosts installed and restored the selected release. Fedora passed
  with one exclusion. OpenBSD failed two GnuPG actions.
- [x] Verify Debian V01 and Ubuntu R03 with the corrected checks.
  Debian passed. Ubuntu kept the failure and proved the directory was idle.
  All five pilot reports passed the check for 102 files.
- [x] Select cases that the first round could not run. The five pilots
  checked 22 of 732 blocked keys. The DragonFly BSD lock protects 59.
  The coordinator started eight CLI pilots for the other 651 keys.
- [x] Verify the first four of the eight pilot reports. Check the three
  follow-up reports for Ubuntu and the Mac. All 444 files in the first
  twelve reports passed verification. All twelve locks are clear.
- [x] Verify the Mac Cryptomator command and the original fence monitor.
  The CLI restored access to the directory. All 34 local checks passed.
  Keep all three Mac R03 failures in their original reports.
- [x] Check the two empty GEOM classes after the FreeBSD GELI ZFS file
  test. All 47 checks passed. The recovery command confirmed retirement.
  The coordinator selected the 91 blocked cases for a separate pilot.
- [x] Check the NetBSD V08 private directory. The new directory uses
  the login group. All 14 local checks and the installed case passed.
- [x] Install the assigned NetBSD N06 shutdown hook with Setup.
  All 13 local checks passed. The pilot confirmed two boot identities,
  a normal restart and an import without force. N06 passed.
- [x] Check the FreeBSD V02 exFAT backing. The CLI closed the original
  CryFS session. The package and host are clear. All 64 local checks
  passed. The coordinator selected the other 82 cases.
- [x] Verify 662 files in the first 15 pilot reports. Each completed
  pilot has a clean host result or a verified release record.
- [x] Check the local CLI controls together. Of 850 checks, 845 passed.
  Five checks require a native host. The inventory, command help
  and all 296 document links passed.
- [x] Check the installed abort command during Ubuntu V01. The CLI
  completed V01. Both installation operations passed. The lock is clear.
  The partial report has two passes, one exclusion and two cases without
  a start time. Repeated abort and collection preserved the same 20 files.
  Both revisions passed the offline check. The other pilots continued.
- [x] Check the OpenBSD V01 exFAT session. The CLI reported the
  auxiliary path. The suite kept the failure and verified both mounts.
  Normal close and restoration passed. All 28 local checks passed.
  The coordinator selected the 53 cases that could not start.
- [x] Verify 884 files in 16 pilot reports. The NetBSD and Ubuntu
  cleanup checks verified the nine reports again after removal of
  temporary files. Keep the Ubuntu abort check separate.
- [x] Verify the FreeBSD V02 Cryptomator startup failure. The original
  CLI closed the managed session. All 65 local checks passed.
  The coordinator selected the remaining 75 cases. The 18 completed
  pilot reports contain 1,286 verified files. Each host was clean
  or had a verified release record.
- [x] Verify the OpenBSD V05 hard link refusal. The CLI closed the
  image. The program checked 43 completed queries and restored the
  package. All 43 local checks passed. Select the other 16 cases.
- [x] Check the read-only FreeBSD V09 CryFS mount. Normal close and
  restoration passed. All 71 local checks passed. Select the other 60 cases.
- [x] Check the openSUSE FUSE helper group. All 37 local checks passed.
  The coordinator selected the 18 login-user cases. Keep the six native
  NTFS cases blocked. The installed kernel has no writable NTFS driver.
- [x] Verify 1,960 files in 22 pilot reports. All completed pilots have
  a clean host or a verified release. The DragonFly BSD pilot has 53 passes,
  five failures and one blocked session check. Keep its tracking files.
- [x] Verify the terminal exit check. Of 902 local checks, 897 passed.
  Five require a native host. All 18 openSUSE login-user cases passed.
- [x] Verify the original OpenBSD V07 destination. All 45 local checks
  passed. The restoration command released the lock. The coordinator
  selected the eight cases that could not start.
- [x] Verify 2,048 files in 24 reports. Remove the temporary files on
  Debian and DragonFly BSD. All five host reports passed verification
  again. A separate job has the openSUSE lock.
- [x] Verify all 2,572 files in 27 pilot reports. Keep each report separate.
  Of the 732 cases that the first round blocked, 610 passed, 80 failed
  and 42 remain blocked. Keep the original results.
- [x] Check the OpenBSD restart comparison with the saved inventories.
  Only the process ID of the memory filesystem at `/tmp` changed.
  Of 18 local checks, 17 passed. One requires OpenBSD.
- [ ] Keep the FreeBSD and OpenBSD locks until the suite can verify release.
  FreeBSD V04 left a Cryptomator session record. Both processes exited.
  The mount is absent. The test backing store remains. This blocks 33 cases.
  OpenBSD V10 stopped after the restart check. Two cases remain blocked.
  Six openSUSE NTFS cases and one DragonFly BSD session case also remain blocked.
- [ ] Remove the remaining temporary copies after verification. Keep the
  reports and all files from other jobs. Fedora and openSUSE have build locks.

Work is paused at the user request. Both BSD pilots ended. No test is running.
Do not start another run until the user resumes work.

## Earlier work

- [x] Check the catalog and the installed product interface. Identify gaps and obsolete cases.
- [x] Isolate physical disk cases and experimental filesystem cases. Disable both modules for all commands.
- [x] Select installed product tests only. Remove obsolete cases. Separate CLI and desktop groups.
- [x] Verify the stable vault matrix, reference filesystems, directories, files and platform cases.
- [x] Check CLI help, subcommands, options, arguments and errors against fixed expectations.
- [x] Register desktop controls, forms, rendering and actions. Check the drivers with private test data.
- [ ] Verify the controls on the installed desktop. Check the storage and mismatch forms.
- [x] Save safe screenshots and test logs. Check the evidence and reject invalid files.
- [x] Generate a separate report package on each host. Use a fixed template.
- [x] Collect each package in its own directory. Generate one report on the coordinator.
- [x] Generate the case inventory from the product plan. Check each key, group and ordered result.
  All three checks passed. Check the filters at desktop and phone widths after a template change.
- [x] Update the Bash instructions and the suite index. Check links in 42 Markdown files.
- [x] Verify a report copy without the test archive. All 36 checks and the eight available host reports passed.
- [x] Update the detailed CLI specifications. Check the suite and report tools.
- [x] Install the current tool in the coordinator virtual environment. Check the installed command.
  The installed command reports the expected tool commit. Use the same check after each update.
- [x] Run the CLI on all 11 hosts with the supplied release. All eleven reports arrived.
- [ ] Check the reports and final status. Fix suite defects. Repeat the command as necessary.

## Verified selection

- The planner checks 179 writable host, vault method and filesystem combinations.
- OpenBSD also checks read-only VeraCrypt ext4 import.
- All six Linux profiles include 18 login-user combinations each.
- A01 has 30 action cases per host. Each case checks help, options and arguments.
- A02 has 11 CLI action cases per host. The cases use private files.
- S09 requires eight X11 form images, four appearance images and two recipient images. The Mac requires seven images.
- The suite checks each PNG when it saves and reads the image. The 59 evidence checks passed.
- The 103 driver and planning checks passed. The current plan has 1,891 product cases and 22 host operations.
- These checks validate the suite. The installed product run remains open.

## First pilot

- [x] Start one pilot on all 11 hosts from the coordinator. Select 67 product cases per host.
- [x] Check the file cases and screenshots with local controls. Keep the native result check open.
- [x] Correct the BSD tool lists, Mac engine records and Gentoo installation observation. Local controls passed.
- [x] Verify the BSD tools, Gentoo observation and Mac package records in the next pilots.
- [x] Identify the first Linux prompt failure. The CLI now pins the private vault with a file descriptor.
- [x] Check the descriptor, directory and source identity with four local controls.
- [x] Recover the incomplete Linux preparations from verified records. Keep the pilot failures.
  The recovery command verified release on all six Linux hosts. Each of the five R06 prompts received no input.
- [x] Check Linux create and open prompts against the current CLI and helper.
  The 172 local checks passed. S04 verified both native calls. The helper reported a create error.
- [x] Verify the failed helper source before release. The 114 controls passed. The command released Debian.
- [x] Check the worker report path and product counts. All 28 worker controls passed.
- [x] Supply and verify a signing key in the GnuPG fixture. The 34 local checks passed.
- [x] Verify S05, S06, S07 and R06 on DragonFly BSD. The original kernel settings stayed in use.
- [x] Verify S09 and the nine images on each Linux host in the second pilot.
- [x] Separate desktop cases after an early application exit on BSD. Keep the original exit code in the evidence.
  OpenBSD passed appearance. The credential menu closed with code 101. The 62 controls for three X11 cases passed.
- [x] Check the Mac files against the assigned manifest. The 18 local checks passed. The Mac pilot installed and restored the release.
- [x] Check the Linux vault changes on the installed CLI. The 95 controls passed. Debian passed S03 and R06.
- [x] Run 22 report and planner checks. Replay both host reports. All 22 Fedora files and 47 Mac files matched.
- [x] Generate a single report with eleven host directories. Replay the first report with its original wheel.
  All 2,654 files passed the copy check. Eight hosts supplied complete packages. Three had worker errors.
- [x] Verify all eleven host report packages in one complete CLI run.
- [x] Preserve the failed file. Verify the recorded owner and the absence of active references.
  The recovery command released Debian. All 24 local checks passed. The original report did not change.
- [x] Check S06 on Debian. The helper rejected creation. The suite verified cleanup and kept the failure.
- [x] Check both native VeraCrypt header formats. All 13 local checks and two Debian cases passed.
- [x] Check file identity on FreeBSD. All 62 local checks passed. The six installed file cases completed.
- [x] Run 61 local checks for separate X11 form and appearance cases. Verify the last frame on an early exit.
- [x] Check the Linux force replacement on the installed CLI. All 28 local checks passed.
  Both key file and passphrase replacement passed on Debian. The suite observed the rename and the final close.
- [x] Check the retained private Linux replacement before release. The nine controls and the recovery command passed.
- [x] Verify the file tool records after an early exit. The 75 checks passed. Only the encryption call reached GnuPG.
- [x] Verify GnuPG decryption on FreeBSD and Mac. Both hosts passed all five calls.
  The 43 worker checks passed. Both hosts restored mode 0700.
- [x] Check the failed DragonFly BSD cases. The pilot finished all 84 cases and released the host.
  The complete run confirmed the original V07 file record. The three BSD recovery checks accepted the records.
  V05 now checks the session refusal on the original file. All 52 local controls passed.
- [x] Remove L04, N04 and Y01 and the duplicate FreeBSD F01 procedure for UFS2.
  The 23 Linux, 36 NetBSD and worker, nine DragonFly BSD and six FreeBSD checks passed.
  All 1,935 active keys and their procedure digests matched the saved plan.
- [x] Remove Y05, the DragonFly BSD directory drivers and the combined reboot procedure.
  Keep both file vault reboot procedures. The 101 planner and 143 worker and driver checks passed.
  The final 20 storage and reboot checks passed. All 1,935 definitions match the saved plan.
- [x] Remove R05 and Y03 from QA. Keep source checks with Build. All 83 planner and 36 operation controls passed.
- [x] Start the product plan with B05. Use B06 only for restoration. All 182 local controls passed.
  All 1,935 keys and procedure digests match. The planner can read earlier source archives separately.
- [x] Add a desktop Shredder case. Use one private sample file on the private X11 display.
  The 21 X11 checks and 72 driver, planner and report checks passed. Check the installed application next.
  The new plan has 1,923 product cases, 60 common variants, 174 shared variants and 238 single-host variants.
  The 1,935 earlier entries still match. The ten new entries use the private file. The 22 host operations stay separate.
- [x] Check inventory selection at widths of 390 and 1,330 pixels. The Shredder filter gives ten assignments.
- [ ] Check V05 again. Keep the FAT32 sync and busy mount failures in the report.
- [x] Resolve the Mac system path for the job. The 27 controls passed. R06 verified the fixtures and CLI write.
- [x] Verify release after an incomplete Mac desktop open. The recovery command checked the original inventory.
- [x] Check process exit separately from a successful Mac action. The 34 controls passed.
- [x] Verify the Mac desktop input. S05, S06, S07, R06 and both S10 cases passed in the second round.
- [ ] Check Mac screen capture after the system permits it. S09 reports the missing permission.

## First complete run

- [x] Start the 1,891 product cases and 22 host operations on all 11 hosts.
- [x] Check the same ten groups in the planner and the report. The 18 report and two CLI checks passed.
- [x] Check the FreeBSD observer path and release procedure. The eight path checks and 26 recovery checks passed.
- [x] Correct the file identity check and group inheritance. The 36 refusal and seven V07 checks passed.
- [x] Supply the worker Python path for the NetBSD FUSE probe. All 39 local worker checks passed.
- [x] Fix the Linux login session path. The 50 case checks and 20 recovery checks passed.
  Both recorded L02 failures match the two original FUSE mounts.
- [x] Resolve the Mac cache path. The 43 case checks and 15 recovery checks passed.
  The original V08 failure occurred before the first product command.
- [x] Verify the initial BSD V07 failure against the saved records. All six local checks passed.
- [x] Verify the retained FreeBSD, NetBSD, OpenBSD, Mac, DragonFly BSD, Ubuntu, Fedora and openSUSE resources.
  The recovery command verified release on all eight. FreeBSD required the installed guardian path.
  All 27 FreeBSD controls passed. Keep the report from the first run.
- [x] Preserve the execution order in each reboot checkpoint. The 36 worker and reboot controls passed.
- [x] Verify the interrupted second reboot on Arch Linux, Debian and Gentoo. Restore each original installation.
  All 81 backing and reboot controls and 32 recovery checks passed. Each release record shows zero active references.
  All 11 host locks have release records. The first report retains its original results.
- [x] Check successive reboots on the next run. Arch Linux and Gentoo each
  recorded seven boot IDs. All twelve V10 cases passed.
- [x] Check the last S06 open and desktop close on OpenBSD. The display deadline expired during input.
  Verify the new time limit on the next run. The 49 display checks and eight recovery checks passed.
- [x] Record file tool errors with fixed labels. All 125 checks passed.
- [x] Add two desktop file cases per host. All 89 driver, planner and report checks passed.
  The plan has 1,913 product cases. It has 60 common variants, 173 shared variants and 238 single-host variants.
- [x] Check both S10 file cases on the installed desktops. All ten X11 hosts and the Mac passed.
- [ ] Check the next OpenBSD S06 result.
- [x] Check the Ubuntu V02 backing directory. The long path was incomplete with the ZFS link option.
  All 33 checks passed. The original lock and test file record match.
- [x] Verify Ubuntu V02 release after collection.
- [x] Check the next Ubuntu run with the complete path.
  All three V02 cases on ZFS reached the CLI and completed cleanup.
- [x] Check Mac FUSE-T file identity across a rename. All 46 namespace and payload controls passed.
- [x] Check Mac R08 after a change to the system status time. All 24 controls passed.
- [x] Limit private command errors to fixed terms. All 61 terminal, helper and report controls passed.
- [x] Check the NetBSD FUSE probe, Linux L02 and Mac OpenSSL against the installed release.
  NetBSD R02 passed. The four active CryFS V02 cases failed after rename.
  Debian passed L02. The openSUSE CLI failed to reopen the vault for the read.
  Mac CMS cases failed to load the library. Keep these cases active.
- [x] Check the Mac V02 rename and R08. Both R08 cases passed. V02 on
  gocryptfs and exFAT failed at child directory removal.
- [x] Check the NetBSD CGD errors and Ubuntu login vault errors in the next run.
  Both NetBSD NTFS cases reported a filesystem larger than its slice.
  Ubuntu passed all 18 mixed V01 cases. The 18 login cases failed at create.
  Keep the recorded worker and FUSE permission errors in the report.
- [x] Check S09 images on each host. FreeBSD passed the eight forms and four appearance checks.
  Its desktop closed with code 101 at the recipient menu. Mac S07 passed. The system blocked Mac capture.

## Second run on all hosts

- [x] Start the A02, S09 and S10 pilot on all hosts from the installed coordinator command.
- [x] Check the A02, S09 and S10 pilot. All 11 host reports matched. All 614 files passed verification.
  The pilot delivered 166 images and 184 case results. The ten X11 hosts passed both the file round trip
  and the private Shredder check. Four BSD apps closed at the credential menu. Mac capture remains blocked.
- [x] Select the key file field without a method selector. The 27 local checks passed.
- [x] Use the Mac window number for both mouse targets. Keep partial event counts. All 38 checks passed.
- [x] Verify all 30 X11 S10 cases on the ten hosts. All passed. All 174 report files matched.
  The Mac received all clicks. The outputs were absent. Check the preference file before entering private data.
- [x] Verify that a missing Mac preference change stops all further input. The 48 controls and Mac run confirmed this.
- [x] Check the Mac click in an inert window. Two native trials verified the press and release at the requested point.
  All 50 local checks passed. The installed app passed S07 and key file and identity generation.
- [x] Read only the published Mac preference. All 51 local checks passed. Check encryption and decryption again.
- [x] Verify the report directory in the acceptance script. All ten controls passed.
- [x] Update coordinator control selection. Use a product case and reject a report with a missing receipt.
  All 19 coordinator controls and 27 report and collection checks passed.
- [x] Correct the report, scope and installation instructions. The 42 Markdown files passed the link check.
- [x] Start all 1,923 product cases and 22 host operations on 11 hosts. Check the frozen plan.
- [x] Run the separate script checks on the coordinator. All 172 passed.
- [x] Check the three CMS diagnostics in the file catalog. All 12 controls passed.
- [x] Run the local unit tests on the coordinator. See the open failures below.
- [x] Check the four GnuPG capability records in the pilot. All four lack the add option.
- [x] Check the GnuPG rule, action, receipt and pass rate with 17 site, 69 report and 48 selection controls.
- [x] Verify the [GnuPG rule](USER_FEEDBACK.md) on the installed run.
  Each host has eleven A02 keys. Four hosts excluded only recipient addition.
- [x] Check the 30 CLI action names. All four Linux help controls passed.
- [x] Check that the NetBSD and OpenBSD disk cases stay disabled. All 22 controls passed.
- [x] Remove the unused interpreter selection from the OpenBSD fixed programs.
  The coordinator passed 23 checks. Eight controls require OpenBSD.
- [x] Check the Arch Linux L02 closure against the three payload records. All 13 controls passed.
- [x] Check the FreeBSD CryFS create time. The CLI completed after 192 seconds.
  The new time limit is 420 seconds for this action. All 14 controls passed.
- [x] Check the second Linux runtime path. All 100 controls passed. The read-only checks on Fedora
  and openSUSE identified the original CLI, helper, user, loop and source. Both prompts received no input.
- [x] Verify the FreeBSD CryFS record and release checks. All 20 local controls passed.
- [x] Verify each Linux reader without input. Both checks identified the original private source.
  All 146 local lease and recovery controls passed. The change is in commit `a0824f714`.
- [x] Verify that the recovery script restored and released Arch Linux, FreeBSD, Fedora and openSUSE.
- [x] Check the new L02, L03 and R02 procedures in the next run.
  Debian passed all six. Both L03 cases passed on openSUSE.
- [x] Check R02 again on openSUSE with the corrected session path. R02 and R03 passed.
- [x] Verify the six collected reports. All 2,176 files passed verification. The reports contain 1,059 case results.
  The user stopped the run before the coordinator could produce a complete report.

## Pause after the second run

- [x] Finish the current recovery change. Keep the original results.
- [x] Stop the second round at the user request. The coordinator stopped after 46 minutes and 10 seconds.
  Verify that the workers stopped on Debian, Ubuntu, Gentoo, OpenBSD and DragonFly BSD.
  All five stopped. No new round started.
- [x] Before another run, check the locks and installation state on the five interrupted hosts.
  Check the retained Mac R03 CryFS test image and lock. NetBSD completed cleanup.
- [x] Record the remaining local control failures. The first check ran 3,744 tests during source changes.
  It reported 12 failures, 40 errors and 147 skips. The separate script check passed all 172 tests.
  After the last code commit, the repeat of the affected controls ran 45 tests.
  Four failures and 17 errors remain. These controls are separate from the installed product results.
- [x] Correct the three CLI controls for BSD V07, NetBSD CGD and package preflight.
  All 36 checks passed. The 24 CLI command and abort checks passed.
- [ ] Defer the build and physical disk controls.
  - `packages.test_unix_stage` has 14 errors. The test manifests lack `bundled_artifacts`.
  - `test_physical_mac` has missing test inputs or references.
  - `test_release` has two failed checks. `test_workspace` expects a DragonFly BSD build step.
  Check the scope before changing a control. Keep build and setup cases out of the product suite.
- [x] Pause work at the user request.

The second run used test tool `f66e9dbbc` and the same release as the first run.
It did not use the later GnuPG rule or the new timeout and socket checks.
The site file did not change. Check the private site rule before the next run.

## Initial checks

- The 11 release records identify the same product source for the CLI and desktop.
- The catalog includes device cases, experimental formats and old DragonFly folder cases.
- Linux needs login-user LUKS1 and LUKS2 cases. The desktop needs control checks and screenshots.
- The CLI has 30 actions. Check their options against fixed expected values.
- FreeBSD V02 and V09 cover the old F03 and F04 cases. The selection check passed after removal.
- The worker must restore the original installation without a package test cycle.

## Acceptance

Verify the selected cases with code. Verify each link, log and screenshot in the report package.
Keep the report separate from scratch files, caches and internal logs.
Use the same release for each run. Keep evidence and site data outside Git.
Record each completed check here. Keep incomplete work open.
