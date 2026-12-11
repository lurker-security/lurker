# X11 desktop Manage controls

Use these profiles for the Linux and BSD desktop storage cases.
Use [the installed S06 contract](DESKTOP_STORAGE.md) for full acceptance in the frontend and implemented selections.
Control observations alone do not prove create, unlock, lock, payload, or reopen acceptance.

Require the original visible desktop window at 1340 by 860 pixels, light theme, and 100% scale.
Use the native observer's `linux-manage-state PID` action on Linux, FreeBSD, and DragonFly BSD. Use `netbsd-manage-state PID` on NetBSD and `openbsd-manage-state PID` on OpenBSD. The input owner selects the native profile.
Keep the original application, display, window, installed bytes, and deadline checks from DESKTOP_INPUT.md.
Do not supply an image path or arbitrary sample coordinates.
Do not use OCR, a model, or an AI agent.

On FreeBSD S06, scroll the Manage view to the top after leaving the scrolled Create view. Then verify the empty Manage list before typing the source path. R06 starts in Manage without a prior Create scroll.

On NetBSD, the expanded row can put its writable badge at y=172. Check this second badge position only when the first icon is red and the Unmount fill is enabled. Apply the same green-pixel threshold as for the default position.

On OpenBSD, the RAID1C switch makes the file form taller. Scroll down to use its Unlock controls. Match the empty tile at the scrolled position. Scroll up to use the volume row and Unmount controls after submission.

## Fixed regions

Use the color definitions from DESKTOP_CREATE_MISMATCH.md.
Read these fixed window-relative rectangles in memory. Publish state facts only.

| Purpose | Rectangle, in pixels | Required signal |
| --- | --- | --- |
| Light palette | x=1000, y=10, width=6, height=6 | All 36 pixels are white. |
| Selected Manage item | x=15, y=154, width=3, height=10 | At least 20 red pixels. |
| First row icon or empty tile | x=412, y=174, width=12, height=18 | The empty tile has 216 neutral pixels and exactly 60 white pixels. A volume icon has at least 32 red pixels. |
| Read/write badge dot | x=1094, y=166, width=8, height=8 | A writable row has at least 20 green pixels. |
| Possible second row icon | x=412, y=236, width=12, height=18 | Require zero red pixels. |
| Unmount button fill | x=1008, y=234, width=6, height=16 | At least 90 red pixels and fewer than 90 neutral pixels indicate an enabled button. |
| Collapsed row background | x=1000, y=220, width=6, height=16 | Require all 96 pixels to be white for a collapsed row. |
| Empty-view Unlock button fill | x=986, y=798, width=6, height=16 | Read this region only after the empty tile profile matches. |

For NetBSD, the source selector can move the empty tile to y=176. Read the enabled or disabled Unlock fill at y=780. For OpenBSD, the scrolled profile moves the tile and row observations up by 69 pixels. Read its Unlock fill at y=780 only after the scrolled empty tile matches.

Check the palette and selected Manage item before reading row regions.
Check the exact empty-tile counts before reading the Unlock fill.
The same Unlock coordinates can belong to an editable field in another layout.
Never read that region for a populated or unknown layout.

## State rules

Return `volume_state=empty` only for the exact neutral/white tile profile, zero green badge pixels, and zero red Unmount pixels.
Return `one-rw-expanded` only for the red first icon, green writable badge, and enabled Unmount fill.
Return `one-rw-collapsed` only for the red first icon, green writable badge, white Unmount region, and white collapsed background.
Refuse a second red row icon. A read-only row does not match this profile.
Do not infer a volume name, source path, filesystem name, or row count from text.
Verify the owned source and mount with the native storage fixture.

In the empty profile, return `unlock_state=enabled` for at least 90 red pixels and fewer than 90 neutral pixels.
Return `disabled` for at least 90 neutral pixels and fewer than 12 white pixels.
Otherwise return `unavailable`. A button outside the viewport is unavailable.
Return `unlock_state=unavailable` for each populated profile.
Set `lock_enabled=true` only for `one-rw-expanded`.

Return an incomplete observation for an unknown profile.
The input owner must withhold further input until a fresh, complete profile matches.
A fixed script can poll for the required state within its deadline. An incomplete observation cannot authorize a click or typed text.
A changed window, invalid response, or expired ownership check stops the owner.
Do not save a frame after private input starts.

## Script checks and acceptance

Use `X11DesktopStorageInput` with the original native fixture claim and a private printable credential of 32 to 64 bytes. S06 starts with an empty source leaf. R06 starts with the original source made by the CLI.
Use the fixture's fixed `source/image` path and private mount leaf. Refuse changed or nonempty leaves before input.
The Create action fills Location, Filename `image`, Size `0.5` GB, passphrase, and confirmation.
Require matching confirmation and an enabled Create button before its only submission.
Require the empty, disabled form after the operation. The native caller must then verify the 512 MiB source and its [native encryption profile](DESKTOP_STORAGE.md#ordered-actions).

Switch to Manage for the first unlock. Activate the empty source field at x=600, y=530.
Fill these fields before each unlock:

| Field | Default click point | NetBSD | OpenBSD, scrolled |
| --- | --- | --- | --- |
| Source | x=600, y=492 | x=600, y=500 | x=600, y=422 |
| Passphrase | x=600, y=630 | x=600, y=602 | x=600, y=612 |
| Mount point | x=600, y=744 | x=600, y=722 | x=600, y=725 |

Require the empty profile and enabled Unlock button. Click Unlock at x=1070, y=806 in the default profile or x=1070, y=788 on NetBSD and OpenBSD.
Require one writable row. Verify the original native source chain and mounted payload before locking.
If the row is collapsed, expand it at x=600, y=180. Do not toggle an already expanded row.
Require the expanded row and enabled Unmount button. Click Unmount at x=1070, y=245.
Require the empty profile and disabled Unlock button. In the OpenBSD top position the Unlock button is outside the viewport. Verify native release independently.
Repeat unlock and lock for the append and verify phases. Use the seven helper observation phases in DESKTOP_INPUT.md.
Never replay a failed or partly completed action. Release the script's credential reference when the caller ends the workflow.

The input module returns `native_storage_verified=false` for every phase.
Its state facts do not replace the caller's native fixture, mounted payload, source identity, or cleanup checks.

Run `test_x11_probe_native.py` for fixed states, refusal of a second or read-only row, and absence of image output.
Run `test_x11_input_owner_native.py` for original process/window binding and withheld input after an incomplete observation.
Run `test_x11_desktop_storage_input.py` for action order, fixed fields, private values, and refusal before replay.
These checks use inert native control windows. They do not provide installed S06 acceptance.
Use installed Lurker to verify the actual row transitions, native source chain, mounted bytes, and final release.
