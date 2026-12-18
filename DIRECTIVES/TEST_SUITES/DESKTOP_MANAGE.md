# X11 desktop vault controls

Use this procedure for S06 and the desktop part of R06 on Linux and BSD.
Use [the storage contract](DESKTOP_STORAGE.md) for the native source, payload and release checks.
Keep the original process, window, installed bytes and deadlines from DESKTOP_INPUT.md.
Require the same visible 1160 × 820 window at 100% scale. Verify its event loop before and after each action.
Do not sample colors, read screen text, or capture frames.

## Input and synchronization

Use `X11DesktopStorageInput` with the original native fixture claim and a private printable credential of 32 to 64 bytes.
S06 starts with an empty source directory. R06 starts with the original source that the CLI created.
Refuse a changed source or mount directory. Use the Vault tab throughout.
Use the fields in [the Create profile](DESKTOP_CREATE_MISMATCH.md#input-sequence)
with destination `source/image`, size `512MiB` and matching credentials.
Require the private image and verify its native encryption profile.

For each write, append and verification phase, select Mount at (75, 246).
Set the complete source, mount point and passphrase at x=600 with y=353,
411 and 468 respectively. Recheck the native mount and source chain before
writing. Select Unmount at (75, 283) and enter the verified mount point at
(600, 297). For each submission click (1004, 780) once. Wait for the expected
transition and dismiss the result with Escape.
Require the original empty mount directory, an empty native list and full resource release.

For each operation, wait up to 60 seconds for the expected file or mount change.
Require two consecutive observations at least 200 milliseconds apart with no remaining direct child of the desktop.
Use the original desktop process and a fresh protocol reply. Reject an absent or unresponsive window.
Never replay a failed or partial command. Release the script's credential reference when the caller ends the workflow.
The input module returns `native_storage_verified=false` for every phase.
Only the caller can verify the full native chain, helper activity, mounted bytes and release.

Run `test_x11_input_owner_native.py` for original process and window checks.
Run `test_x11_desktop_storage_input.py` for input order, file checks, private values and refusal before replay.
Run `test_desktop_volumes.py` and `test_desktop_storage.py` for volume and cleanup checks.
Use installed Lurker to qualify the actual mount, payload, unmount and reopen sequence.
