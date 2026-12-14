# Create-form mismatch control

Use `linux_create_mismatch.py` with the owned workflow in DESKTOP_INPUT.md.
Run the installed desktop as the login user. Admit its native package and software renderer first.
This flow checks control states and a disabled submission attempt.
The Linux S07 recipe uses `desktop_mismatch.py` and `desktop_mismatch_driver.py` for the complete case.
The lower-level input flow alone leaves helper-action absence unverified.

## Fixed display profile

Require the Linux file-container create view at 1340 by 860 pixels, light theme, and 100% scale.
Use the native observer's `linux-create-state PID` action. Do not supply an image destination or arbitrary sample coordinates.
Require the original visible window and PID for every observation.
Reject another size, palette, ambiguous state, changed window, or expired observation.

The observer reads these fixed rectangles in memory. Coordinates are relative to the window.

| Purpose | Rectangle, in pixels | Required signal |
| --- | --- | --- |
| Light palette | x=1000, y=10, width=6, height=6 | All 36 pixels have red, green, and blue values of at least 245. |
| Create button fill | x=1040, y=780, width=6, height=16 | At least 90 red pixels indicate enabled. At least 90 neutral pixels and fewer than 12 white pixels indicate disabled. Require exactly one signal. |
| Confirmation indicator | x=1096, y=716, width=56, height=20 | At least eight red pixels and no green pixels indicate mismatch. At least eight green pixels and no red pixels indicate a match. No red or green pixels indicate an empty indicator. |

A red pixel has R>=100, R-G>=32, and R-B>=16.
A green pixel has G>=65, G-R>=15, and G-B>=5.
A neutral pixel has abs(R-G)<=12 and abs(G-B)<=12.
Keep the counts and RGB values in memory. Publish the fixed state facts only.

These rectangles exclude editable text in the selected layout.
The confirmation field reserves its rightmost 68 pixels when it contains text.
The sampled indicator starts beyond the editable text boundary.
Review these bounds against `apps/lurker-desktop/ui/views/create.slint` and `apps/lurker-desktop/ui/components/inputs.slint` when the layout changes.
Do not save another frame after private input starts. Do not use OCR, a model, or an AI agent.

## Input sequence

Require an absolute, empty, login-owned private target directory. Use mode 0700.
Use a printable ASCII path for this input profile. Refuse an existing target entry.
Generate two independent 32-character test values in memory. Require them to differ.
Send all typed text through the private input pipe.

| Field | Click point |
| --- | --- |
| Location | x=600, y=344 |
| Filename | x=550, y=416 |
| Passphrase | x=600, y=658 |
| Confirmation | x=600, y=725 |

For each field, click, select all, and type the complete value.
Set Location to the private target directory. Set Filename to `refused.luks`.
Keep the default Linux file-container format and size.
Require two consecutive matching observations at each phase. Separate the observations by at least 50 milliseconds.

| Phase | Confirmation state | Create button |
| --- | --- | --- |
| Initial empty form | Empty | Disabled |
| Enter unequal values | Mismatch | Disabled |
| Replace confirmation with the first value | Matches | Enabled |
| Restore the unequal confirmation | Mismatch | Disabled |
| Click Create at x=1090, y=788 | Mismatch | Disabled |

Do not click Create during the equal-confirmation control.
Require the complete target directory to remain empty after the disabled click.
Publish phase names and state facts. Do not publish typed values or their digests.

## Cancellation and acceptance boundary

After the flow returns, close the original window with its ordinary close event.
The current create form has no separate Cancel button. Normal window close cancels this unfinished form.
Require the original application to exit zero. Release the private display after the application exits.
Compare the private home with its state before input. Compare the complete native storage inventories.
Verify installed bytes and restore the initial native package state.
Preserve a failed observation and retain uncertain resources.

The flow returns `helper_action_absence=unverified` and `cancellation=normal-window-close-required`.
The caller must establish final cancellation, absent targets and sessions, and absence of a helper create action.
A missed process poll does not establish action absence. Control-state evidence alone does not complete S07.
The Linux and BSD S07 adapters check these conditions before they can pass.

## Linux helper execution observation

Use `HelperExecClient` for the complete input and cancellation interval.
Admit the installed helper from the native package inventory first.
The root observer must verify the current machine lock, caller, application birth, and native namespaces.
It must execute with the protected OS Python. Do not import the login user's suite archive as root.

Use the Linux fanotify execution permission event for the exact admitted helper inode.
Always send the allow response. Do not change an application request or deny an execution.
Read process identity and file metadata only. Do not read arguments, credentials, or application input.

1. Start the observer while the original application is alive.
2. Record a gated control child before its execution. Execute the helper's fixed `capabilities` command.
3. Require the kernel event for that original child and its zero exit. Start the input interval.
4. Run the mismatch flow. Keep the observer active through normal window close and application exit.
5. Record and execute a second control child. Require its kernel event and zero exit.
6. Remove the exact inode mark, read all remaining events, and close the original descriptors.
7. Require exactly the two control executions, zero other executions, unchanged helper bytes, and zero observer exit.

Queue overflow, a changed inode, a changed process, a missing control, an expired deadline, or an extra execution fails the check.
Retain the original process objects and drain their pipes until they end. Do not replace an uncertain observation with a new run.
Keep the first failure. A later cleanup result cannot change it to a pass.

Run `test_helper_exec_observer_native.py` on each assigned Linux VM.
Its private root-owned OS executable checks both successful observation and refusal after an extra execution.
This test checks the script mechanism only. It does not establish installed Lurker acceptance.

## FreeBSD default file form and helper trace

Use the stock GELI file-container form at the same window size, light theme, and scale. Send ten downward wheel steps at x=1000, y=610 before the initial empty-state observation. Use the same fixed observer rectangles after the scroll. Stop if the Create button or confirmation area cannot be identified.

Click Location at x=600, y=366 and Filename at x=550, y=436. Name the private target `refused.geli`. Click Passphrase at x=600, y=660 and Confirmation at x=600, y=726. Use the same unequal, equal, restored unequal, and disabled-click sequence. Require twenty input operations, including the scroll. Close the original window normally and verify the private home, target directory, installed bytes, and native storage inventory.

Use FreeBSD `ktrace` and `kdump` from the base system. Run the trace owner through the protected interpreter under the current machine lock. Verify the desktop and helper against the installed package. Bind tracing to the original desktop PID, parent, login account, native start signature, and executable. Trace system calls and pathname lookups. Keep argument contents, environment variables, and application I/O outside the trace.

Run the installed helper's `capabilities` query in a traced shell child before and after the desktop observation. For each inherited control, match the installed helper pathname and successful return to the same native execution thread. Stop tracing through the private trace file after the desktop exits. Require native desktop records through normal exit, no dropped events, and no execution attempts except the two control shells and their helper children. The second `ktrace` control can record the return from enabling its own trace immediately before it executes the shell. Assign that record to the second control only when the PID matches that shell's launcher. Retire only the private trace. Publish the bounded observation counts and fixed facts. Keep pathnames and raw trace output out of the report.

Use the FreeBSD native trace specification.
https://man.freebsd.org/cgi/man.cgi?manpath=FreeBSD+15.1-RELEASE&query=ktrace&sektion=1

## NetBSD default file form and helper trace

Use the stock CGD file form at 1340 × 860, with the light theme and 100 percent scale. Click Location at x=600, y=357 and Filename at x=550, y=442. Name the private target `refused.cgd`. Click Passphrase at x=600, y=644 and Confirmation at x=600, y=721. Use the fixed Create button and confirmation regions. Run the five form states in order and require 19 input operations. Close the original window normally.

Use the installed desktop and helper from the verified native package. Bind the desktop PID to its parent, login UID, native start time, and pathname from the NetBSD process sysctl. Check that the native `sudo` executable and its ancestors are administrator-controlled. The login account only needs execute access to `sudo`. Use the administrator-owned base `ktrace` and `kdump` tools. Record only system calls.

Use three private files for the first helper control, the desktop, and the second helper control. A later trace to the same NetBSD file can overwrite earlier records. Require one inherited helper execution and its exit in each control file. Require the original PID through normal exit in the desktop file. Reject dropped or unknown records, another process, or another execution attempt. Clear and remove the three owned trace files before package restoration. Publish the bounded results and verify the private home and target.

## DragonFly BSD default file form and helper trace

Use the stock LUKS1 file form at 1340 × 860, with the light theme and 100 percent scale. Click Location at x=600, y=344 and Filename at x=550, y=416. Name the private target `refused.luks`. Click Passphrase at x=600, y=658 and Confirmation at x=600, y=725. Use the fixed Create button and confirmation regions. Require 19 input operations and normal close.

Bind the installed desktop PID and executable with the native process sysctl. Verify the package bytes and use the base `ktrace` and `kdump` tools. Keep three private trace files, one for each helper control and one for the desktop. Parse DragonFly's combined process and thread field. Require the installed helper to record a successful execution and exit in each control. Require system call records through the desktop exit and reject every execution attempt in the desktop trace. Retire the private traces before package restoration.

## OpenBSD default file form and helper trace

Use the stock softraid file form at 1340 × 860, with the light theme and 100 percent scale. Click Location at x=600, y=357 and Filename at x=550, y=442. Name the private target `refused.softraid`. Click Passphrase at x=600, y=644 and Confirmation at x=600, y=721. Use the fixed Create button and confirmation regions. Require 19 input operations and normal close.

Match the desktop's PID, parent, login UID and start time. Use `fstat` with the installed executable path and require its exact text vnode. Use the administrator-owned `ktrace` and `kdump -H` commands. Keep separate private trace files for both helper controls and the desktop. Bind the OpenBSD process and thread field to the original PID. Require each control to record a successful installed helper execution and exit. Reject an additional execution or an unexpected process in the desktop trace. Verify the original normal exit, clear the traces, and verify cleanup before package restoration.

## Console selection

Select `lurker-test pilot --suite frontend` or `--suite implemented` on an assigned Linux or BSD host. To reuse a verified package, supply its manifest and add `--case S07`.
The planner includes S07 after its B05 install dependency. Keep the native package transaction active through the case.
The worker compiles the native display observer and runs the fixed driver from the frozen suite archive.
The recipe requires all 18 ordered assertions, unchanged installed bytes, and unchanged complete storage inventories.
Include empty directories when comparing the private home. A new empty session directory fails the check.
Verify the complete private target directory. Do not check only the expected filename.
Close the original helper observer and both control children before package restoration.
An eventual cleanup result can release proven resources. It cannot replace the first failed observation.

Run `test_linux_create_mismatch.py` for flow order, refusal before input, and target preservation.
Run the native X11 observer and owner controls for the fixed projection and process binding.
Use installed Lurker to verify the actual state transitions. Inert color controls provide separate script evidence only.

## macOS Create refusal

Select the Mac frontend S07 case after B05. Use the [Mac input checks](DESKTOP_INPUT.md#macos-input-and-helper-execution).
Use a private empty target directory and a private home. Record their initial identities and contents.
Generate two different 32-character values in memory. Enter both in the default Apple image form.
Replace the confirmation with the first value. Restore the second value before any submission.
Attempt the same Create button as S06. Then use Command-Return to invoke form validation.
Require delivery to the focused original desktop. Close that window normally. Require a zero exit.

Use `eslogger` for the installed desktop, helper and worker executable paths.
Run the helper's `capabilities` command before launch and after desktop exit.
Require both control executions and both zero exits. Match the worker, desktop and helper process IDs and versions.
Require zero other helper executions. Reject an incomplete observation.
Require unchanged installed bytes, native storage, private home and target directory.
Report delivery and the refusal effects. Do not infer widget state from the input sequence.
Preserve all unexpected entries and retain uncertain resources.

Run `test_macos_desktop_mismatch.py`, `test_macos_window_delivery.py`, `test_macos_storage_controls.py` and `test_macos_helper_events.py` for offline controls.
