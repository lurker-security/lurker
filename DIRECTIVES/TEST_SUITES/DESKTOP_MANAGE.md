# Linux desktop Manage controls

Use this profile for the S06 input implementation. S06 remains unregistered.
Control observations alone do not prove create, unlock, lock, payload, or reopen acceptance.

Require the original visible Linux desktop window at 1340 by 860 pixels, light theme, and 100% scale.
Use the native observer's `linux-manage-state PID` action through `X11InputOwner.linux_manage_state()`.
Keep the original application, display, window, installed bytes, and deadline checks from DESKTOP_INPUT.md.
Do not supply an image path or arbitrary sample coordinates.
Do not use OCR, a model, or an AI agent.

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

Run `test_x11_probe_native.py` for fixed states, refusal of a second or read-only row, and absence of image output.
Run `test_x11_input_owner_native.py` for original process/window binding and withheld input after an incomplete observation.
These checks use inert native control windows. They do not provide installed S06 acceptance.
Use installed Lurker to verify the actual row transitions, native source chain, mounted bytes, and final release.
