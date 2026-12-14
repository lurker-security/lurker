# Installed desktop window check

Run the installed desktop as the assigned login user. Use the package inventory from B05.
Do not use a development binary or import a product test module.
Linux and BSD use the fixed X11 window and startup text checks. Mac S05 uses WindowServer and Accessibility.

## Renderer declaration

Check the Slint feature declaration in the [source control](../../tools/lurker-lab/tests/build/test_desktop_renderer.py).
Package QA uses the installed executable. It does not require the source
revision or a matching QA wheel revision.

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
2. Request the software backend and verify the observed startup result.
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

Use the `macos-accessible-window` variant for S05. The `macos-startup` selection uses the same case.
Use the assigned, unlocked graphical login. Run the following read-only check from the repository root.
Use the same SSH session type and Python interpreter as the worker.

```sh
PYTHONPATH=tools/lurker-lab/src python -B -m lurker_lab.suites.macos_desktop_probe
```

Check the console UID, graphical domain, completed login and active WindowServer session.
The probe reports the first session problem and each permission separately.
S05 requires Accessibility for the responsible process. Use the selected interpreter in that launch context.
S06, S07 and R06 also require posted input, Input Monitoring and a working process observer.
The observer needs non-interactive `sudo` and Full Disk Access for the responsible launch context.
The probe checks the exit event for its own `/usr/bin/true` child with `eslogger`.
A zero probe exit requires all these checks. A missing input permission alone does not block S05.
The probe does not request approvals, send input or launch Lurker.

Start the installed desktop as the login user with the software renderer.
Verify its process birth, executable, window number and dimensions.
Require one visible frontmost Lurker window with Accessibility focus and no sheet.
Recheck the same window before pressing its Accessibility close button.
Require zero exit, unchanged installed bytes and unchanged storage.
Retain an unresolved process and its host lock. Do not signal the application.
Do not capture the screen. S05 makes no claim about the appearance of text.

Native references

https://developer.apple.com/documentation/coregraphics/window-server-session-properties

https://developer.apple.com/documentation/applicationservices/1460720-axisprocesstrusted

https://developer.apple.com/documentation/coregraphics/quartz-event-services

https://developer.apple.com/videos/play/wwdc2022/110345/

## Script controls

Run `test_x11_probe_native.py` on the ten disposable Unix hosts.
Use inert windows to check native pixels, PID binding, ordinary close, missing close support, and evidence preservation.
Check `identity PID` for the same owned-window facts without pixel capture or a close event.
Reject a capture destination for that command. Reject a PID that does not own the window.
Run `test_x11_desktop_native.py` to check the window script's cleanup with an inert native window.
Those controls do not give installed Lurker acceptance credit.
Run `test_x11_start_text.py` to check missing text, low contrast, and a changed frame digest. Run `test_x11_desktop.py` and `test_desktop_smoke.py` for prerequisites and receipt behavior.
Run `test_macos_window_server.py`, `test_macos_window_lifecycle.py`, `test_macos_desktop_probe.py`, and `test_macos_desktop_smoke.py` for Mac approval, process identity, focus, normal close and receipts.
