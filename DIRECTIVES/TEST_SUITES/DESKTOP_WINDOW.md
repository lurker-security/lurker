# Installed desktop window check

Run the installed desktop as the assigned login user. Use the package inventory from B05.
Do not use a development binary or import a product test module.
Linux and BSD use the fixed X11 window and startup text checks. Full Mac S05 uses ScreenCaptureKit and two fixed text masks.

## Renderer declaration

For S05, S06, S07 and L07, use the declaration in the installed QA wheel.
The [wheel hook](../../tools/lurker-lab/hatch_build.py) reads the selected
product commit when it packages the test tool. It records the commit,
the SHA-256 of `Cargo.toml` and the Slint feature settings in
`desktop-features.json`. The tool inventory includes the digest of this file.

The worker compares the declaration commit with the package revision.
An unknown or different commit blocks the dependent renderer check.
Keep other checks eligible. The declaration proves the workspace settings.
Check the installed executable and its window separately.

## X11 prerequisites

Use `desktop_recipe.py`, `desktop_smoke.py`, and `x11_desktop.py` for the `x11-startup-text` variant.
Require a native C compiler, X11 headers and libraries, Xvfb, and xauth.
Record the executable digests. Verify these bytes before launch.
The scripts use no OCR or language data. No agent selects an outcome.

Require an available native X11 socket directory and at least 64 MiB free in global `/tmp`.
Some X servers write compiled keyboard data there even when `TMPDIR` selects a private directory.
Do not remove unrelated temporary files or change the system X server configuration.
Block S05 before application launch when a prerequisite is unavailable.

On Linux, run the frozen `linux_desktop_ready.py` command before the initial storage inventory.
If the native `systemd-1` autofs entry already exists at `/proc/sys/fs/binfmt_misc`, read its kernel status.
Require the resulting native `binfmt_misc` mount and an enabled or disabled status.
This read lets the existing OS automount settle before the baseline. Do not create a service or change its configuration.
Do not read another automount or enable a missing service. Keep strict comparison of all mounts and block devices after the desktop closes.
Run this preparation as a tracked command. Block the desktop case if its completion or observation is unavailable.

## Window and renderer

1. Verify the complete installed package and the desktop executable digest.
2. Verify that the frozen declaration selects only the Slint software renderer and disables default features.
3. Record the initial native storage inventory.
4. Compile the frozen `_assets/x11-probe.c` with the native X11 library. Record its source and executable digests.
5. Start a private Xvfb display. Disable TCP. Supply its private authorization cookie through xauth stdin.
6. Give the desktop a private home and temporary directory. Set `SLINT_BACKEND=winit-software` and select X11.
7. Retain the original application process handle. Record its PID and native start signature.
8. Find exactly one visible `Lurker` window whose `_NET_WM_PID` matches that PID.
9. Capture its native RGB pixels. Require a TrueColor frame between 300 and 4096 pixels in each dimension.
10. Capture a second frame after initial painting. Require the same window and PID.

Keep frames in private case work. Publish frame digests, dimensions, and fixed comparison results.

## Readable text

Use the second frame from the original visible window. Require a 1340 × 860 RGB image with the same SHA-256 digest as the native window observation.

Compare the shape and contrast of the two English startup lines. Use the fixed reference in `_assets/x11-start-text.json` from the frozen suite. The reference records the dark pixels in the reviewed startup heading and description. Generate a dark pixel only when all three color channels are at most 110. Require both observed shapes to match their reference exactly. The stock Fedora, NetBSD, OpenBSD, and DragonFly BSD reference frames agreed on each pixel in both shapes.

Record the frame digest, the reference name, and the result for each line. A missing or low-contrast line fails the text assertion. Keep the original native close and cleanup observations. Review and replace the fixed reference if a future release changes the intended startup text or its rendering.

## Normal close and cleanup

Send the standard `WM_DELETE_WINDOW` client event to the identified window.
Require the client to advertise that protocol. Never substitute `XDestroyWindow`, a kill request, or an application signal.
Require the original application process to exit with status zero.
After the application exits, stop the owned Xvfb process and reap it.
Remove the private authorization file only after all owned children close.
Require the selected X lock and socket to be absent. Do not remove them manually.

Try normal close after a failed window observation. Preserve that first failure.
If normal close fails, retain the application, display, private files, and machine lock.
Do not close its display to force the application to exit.
Recheck installed bytes and the native storage inventory after verified display cleanup.
Record any new native resource as a cleanup failure.

Use the X Consortium close protocol:
https://xorg.freedesktop.org/releases/current/doc/xorg-docs/icccm/icccm.html

## macOS window lifecycle

Use `macos-desktop-smoke` for the `macos-window-only` variant.
Use the protected copy of `Lurker.app` installed by B05 after the DMG is detached.
Verify the desktop binary against the app file inventory.

Provide an active graphical session for the test login and grant Accessibility approval for the suite Python that runs in that session.
The native worker checks the console user, WindowServer session, and Accessibility approval before launch.
If a check fails, block S05 and report the failed prerequisite. Approval is an operator action.

Run the desktop with a private home and temporary directory.
Set `SLINT_BACKEND=winit-software` and verify the software-renderer selection in the frozen build inputs.
Keep the original process handle and record its start signature.
Use the native window list to observe one visible window from that process.
Verify the executable path and observe the same window again after the first paint.
Record its window number and dimensions. Keep application output in private case work.

Recheck the original process and window identity before pressing its Accessibility close button.
Require the original process to exit with status zero.
If it remains active, retain its identity and the host lock. Do not send it a signal.
After a verified exit, compare the installed app bytes and the native storage inventory with their initial values.
Record font readability as unverified.

### Native macOS startup text acceptance

Use the `macos-startup-text` variant for full S05. Use the native Xcode or Command Line Tools Swift compiler with the macOS 14 SDK or later. The suite compiles its capture probe once in the private case directory.

Use an approved graphical session on the assigned Mac. The preflight checks Accessibility and Screen Recording approval for the selected suite Python. The test checks Screen Recording in both Python and the capture probe. If either approval or a reviewed reference is missing, the test reports a block before it starts the app. The preflight checks request no permission prompts.

The probe selects one window by the verified application PID and WindowServer number. It records the point size, pixel size, display scale, and SHA-256 digest of the RGB frame. The test checks that the same window remains visible and compares its two startup lines with the fixed pixel masks. The frame stays in private case work. The report records its digest and the result of each comparison. The app closes normally after capture. A failed text comparison remains a case failure after cleanup.

Review the two startup lines in a frame from the native capture probe on the assigned Mac. In the [reference catalog](recipes/macos-startup-text.json), add the point dimensions, pixel dimensions, and display scale. Add the dark-channel threshold and two rectangular pixel masks with the IDs `heading` and `description`. Use `#` for dark pixels and `.` for other pixels. Record each region's top-left pixel coordinates. Confirm that the same installed release matches both masks on a later run before you keep the reference. The catalog has no approved Mac reference yet.

Use these native interfaces:
https://developer.apple.com/documentation/coregraphics/cgwindowlistcopywindowinfo%28_%3A_%3A%29?changes=_9&language=objc
https://developer.apple.com/documentation/applicationservices/1460720-axisprocesstrusted
https://developer.apple.com/documentation/screencapturekit/capturing-screen-content-in-macos

## Script controls

Run `test_x11_probe_native.py` on the ten disposable Unix hosts.
Use inert windows to check native pixels, PID binding, ordinary close, missing close support, and evidence preservation.
Check `identity PID` for the same owned-window facts without pixel capture or a close event.
Reject a capture destination for that command. Reject a PID that does not own the window.
Run `test_x11_desktop_native.py` to check the window script's cleanup with an inert native window.
Those controls do not give installed Lurker acceptance credit.
Run `test_x11_start_text.py` to check missing text, low contrast, and a changed frame digest. Run `test_x11_desktop.py` and `test_desktop_smoke.py` for prerequisites and receipt behavior.
Run `test_macos_window_lifecycle.py`, `test_macos_start_text.py`, and `test_macos_desktop_smoke.py` for macOS process ownership, approval, text comparison, normal close, and receipts.
