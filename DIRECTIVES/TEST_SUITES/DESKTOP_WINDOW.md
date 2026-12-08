# Installed desktop window check

Use `desktop_recipe.py`, `desktop_smoke.py`, and `x11_desktop.py` for Unix S05.
Run the installed desktop as the assigned login user. Use the package inventory from B05.
Do not use a development binary or import a product test module.
The native Mac window adapter remains required. Do not run its checks through X11.

## Prerequisites

Require a native C compiler, X11 headers and libraries, Xvfb, xauth, Tesseract, and English OCR data.
Record the executable and `eng.traineddata` digests. Verify these bytes before launch.
Keep OCR local. Use its fixed TSV output and the comparisons below. No agent selects an outcome.

Require an available native X11 socket directory and at least 64 MiB free in global `/tmp`.
Some X servers write compiled keyboard data there even when `TMPDIR` selects a private directory.
Do not remove unrelated temporary files or change the system X server configuration.
Block S05 before application launch when a prerequisite is unavailable.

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

Keep frames and raw OCR text in private case work. Publish frame digests, dimensions, and fixed comparison results.
Do not publish unrelated text from the window.

## Readable text

Run the local English OCR command with sparse-text segmentation and TSV output.
Keep diagnostic stderr separate from TSV stdout.
Require all four labels: `Location`, `Size`, `Passphrase`, and `Confirm`.
For each label, require confidence of at least 70 and glyph height of at least 10 pixels.
Require its observed bounds to fit inside the captured frame.
Ignore case and trailing label punctuation. Do not substitute another word.
Reject malformed TSV, missing labels, nonfinite confidence, and oversized output.

These comparisons check rendered text. Pixel variation alone does not satisfy the font assertion.

## Normal close and cleanup

Send the standard `WM_DELETE_WINDOW` client event to the identified window.
Require the client to advertise that protocol. Never substitute `XDestroyWindow`, a kill request, or an application signal.
Require the original application process to exit with status zero.
After the application exits, stop the owned Xvfb process and reap it.
Remove the private authorization file only after all owned children close.
Require the selected X lock and socket to be absent. Do not remove them manually.

Try normal close after a failed font assertion. Preserve that first failure.
If normal close fails, retain the application, display, private files, and machine lock.
Do not close its display to force the application to exit.
Recheck installed bytes and the native storage inventory after verified display cleanup.
Record any new native resource as a cleanup failure.

Use the X Consortium close protocol:
https://xorg.freedesktop.org/releases/current/doc/xorg-docs/icccm/icccm.html

Use the Tesseract TSV command contract:
https://tesseract-ocr.github.io/tessdoc/Command-Line-Usage.html

## Script controls

Run `test_x11_probe_native.py` on the ten disposable Unix hosts.
Use inert windows to check native pixels, PID binding, ordinary close, missing close support, and evidence preservation.
Run `test_x11_desktop_native.py` for the complete script with an inert application and fixed OCR output.
Those controls do not give installed Lurker or real font-recognition acceptance credit.
Run `test_desktop_font.py`, `test_x11_desktop.py`, and `test_desktop_smoke.py` for comparisons and receipt behavior.
