# Installed desktop window check

Use `desktop_recipe.py`, `desktop_smoke.py`, and `x11_desktop.py` for Unix S05.
Run the installed desktop as the assigned login user. Use the package inventory from B05.
Do not use a development binary or import a product test module.
The native Mac window adapter remains required. Do not run its checks through X11.
The development recipe uses the `x11-window-only` variant. It does not complete full S05 acceptance.
Font readability remains required by S05 and unverified by this recipe. Do not treat a window-only pass as font evidence.

## Prerequisites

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
2. Require the frozen source to select only the Slint software renderer, with default features disabled.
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

The window-lifecycle script does not establish readable text.
Record `font_readability=unverified` in its observations and frozen recipe.
Keep this limit in the development report. Pixel variation alone does not satisfy the font requirement.
Full S05 acceptance still requires a suitable objective text-rendering check.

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

## Script controls

Run `test_x11_probe_native.py` on the ten disposable Unix hosts.
Use inert windows to check native pixels, PID binding, ordinary close, missing close support, and evidence preservation.
Check `identity PID` for the same owned-window facts without pixel capture or a close event.
Reject a capture destination for that command. Reject a PID that does not own the window.
Run `test_x11_desktop_native.py` to check the window script's cleanup with an inert native window.
Those controls do not give installed Lurker acceptance credit.
Run `test_x11_desktop.py` and `test_desktop_smoke.py` for prerequisites and receipt behavior.
