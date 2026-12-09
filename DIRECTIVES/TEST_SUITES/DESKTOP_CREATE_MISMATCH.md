# Linux create-form mismatch control

Use `linux_create_mismatch.py` with the owned workflow in DESKTOP_INPUT.md.
Run the installed desktop as the login user. Admit its native package and software renderer first.
This flow checks control states and a disabled submission attempt. Full S07 remains unregistered.
Helper-action absence remains unverified by this flow.

## Fixed display profile

Require the Linux file-container create view at 1340 by 860 pixels, light theme, and 100% scale.
Use the native observer's `linux-create-state PID` action. Do not supply an image destination or arbitrary sample coordinates.
Require the original visible window and PID for every observation.
Reject another size, palette, ambiguous state, changed window, or expired observation.

The observer reads these fixed rectangles in memory. Coordinates are relative to the window.

| Purpose | Rectangle, in pixels | Required signal |
| --- | --- | --- |
| Light palette | x=1000, y=10, width=6, height=6 | All 36 pixels have red, green, and blue values of at least 245. |
| Create button fill | x=1040, y=780, width=6, height=16 | At least 90 red pixels indicate enabled. At least 90 neutral pixels indicate disabled. Require exactly one signal. |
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
Keep full S07 unavailable until all of its acceptance conditions have executable checks.

Run `test_linux_create_mismatch.py` for flow order, refusal before input, and target preservation.
Run the native X11 observer and owner controls for the fixed projection and process binding.
Use installed Lurker to verify the actual state transitions. Inert color controls provide separate script evidence only.
