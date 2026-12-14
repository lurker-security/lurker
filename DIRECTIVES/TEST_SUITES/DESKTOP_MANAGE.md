# X11 desktop Manage controls

Use this procedure for S06 and the desktop part of R06 on Linux and BSD.
Use [the storage contract](DESKTOP_STORAGE.md) for the native source, payload and release checks.
Keep the original process, window, installed bytes and deadlines from DESKTOP_INPUT.md.
Require the same visible 1340 × 860 window at 100% scale. Verify its event loop before and after each action.
Do not sample colors, read screen text, or capture frames.

## Input and synchronization

Use `X11DesktopStorageInput` with the original native fixture claim and a private printable credential of 32 to 64 bytes.
S06 starts with an empty source directory. R06 starts with the original source that the CLI created.
Refuse a changed source or mount directory. In Create, fill Location, Filename `image`, Size `0.5`, passphrase and confirmation.
Send the same credential to both password fields. Click Create once.
Wait for the login user's private 512 MiB file. Verify its native encryption profile in the caller.

On FreeBSD S06, scroll down to use Create. Scroll up after the switch to Manage.
R06 starts without a prior Create scroll.
On OpenBSD, scroll down to use Unlock. Scroll up after submission.
On NetBSD and OpenBSD, scroll up before the Unmount click.

Switch to Manage for the first unlock. Activate the empty source field at x=600, y=530.
Fill these fields before each unlock:

| Field | Default click point | NetBSD | OpenBSD, scrolled |
| --- | --- | --- | --- |
| Source | x=600, y=492 | x=600, y=500 | x=600, y=422 |
| Passphrase | x=600, y=630 | x=600, y=602 | x=600, y=612 |
| Mount point | x=600, y=744 | x=600, y=722 | x=600, y=725 |

Click Unlock at x=1070, y=806 in the default profile or x=1070, y=788 on NetBSD and OpenBSD.
Wait for a different filesystem at the mount point. Verify the native source chain and one writable volume.
Check the payload. Check the mount identity and native list again before each lock.
Expand the first row at x=600, y=180 on the first lock only.
The desktop keeps the selected row index across volume refreshes. Click Unmount at x=1070, y=245.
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
Use installed Lurker to qualify the actual unlock, payload, lock and reopen sequence.
