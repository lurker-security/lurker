# Frontend smoke tests

Run these cases on each host with its installed package. Use a fresh login account or a private test home.
Use the OS default file container for the storage cases. Supply a test password through the normal input mechanism.

| ID | Action | Pass condition |
| --- | --- | --- |
| S01 | Run `lurker --help`. Run an unknown subcommand. | Help exits zero and lists create, mount, unmount, encrypt and decrypt. The unknown subcommand exits nonzero. Neither command changes storage. |
| S02 | Run `lurker-helper capabilities`. Send one invalid JSON request to `lurker-helper run`. | The capabilities match this OS. The invalid request returns an operation error. No resource appears. |
| S03 | Use the installed CLI to create, mount, write, close and reopen the default file container. | The native backend matches the OS default. The login user reads the original bytes after reopen. The final close releases only the test resources. |
| S04 | Send create, mount and unmount actions to the installed helper through JSON on stdin. Repeat the mount and close. | Decode each `OperationResponse`. Require `ok=true` for each valid action. Match the native mount, payload and final inventory. |
| S05 | Open the installed desktop in a native graphical session as the login user. | Observe a visible window from the expected PID and binary. Verify a readable font and the Slint software renderer. Close the window normally. |
| S06 | Use a fixed sequence of desktop input events to create, unlock and lock a vault. Reopen it in the desktop. | Verify each control state and the refreshed volume list. Verify mounted bytes before final close. Observe the installed helper and its path. |
| S07 | Enter unequal password confirmation values in the desktop create form. Then cancel. | The form prevents creation. No target, create action or new session appears. |
| S08 | Create a keyfile with `generate-keyfile`. Run `generate-passphrase` through a private capture. | Require a private 32-byte file and 43 unpadded URL-safe Base64 characters that decode to 32 bytes. A second keyfile create at the same path preserves the original. Discard secret output. |

Use [the installed helper contract](HELPER_SMOKE.md) for the frozen S02 responses and native inventories.
Use [the desktop window contract](DESKTOP_WINDOW.md) for S05 window observations, normal close, and current coverage limits.
Use [the scripted input contract](DESKTOP_INPUT.md) for native Unix input commands and private typed text.
The frontend and implemented selections register Linux S06 and S07, and S07 on FreeBSD, NetBSD, and DragonFly BSD. They record S07 as blocked on the shared Mac. The shared Mac policy permits positive cases only. S07 on OpenBSD remains open. S06 outside Linux remains open.
Use [the Linux desktop storage contract](DESKTOP_STORAGE.md) for the installed S06 lifecycle and native payload checks.
Use [the mismatch control](DESKTOP_CREATE_MISMATCH.md) for fixed control states, scripted unequal confirmation, and native helper execution evidence.
Use [the installed storage frontend contract](STORAGE_FRONTENDS.md) for S03/S04 recipes and private helper input.
On the physical Mac, use its explicit `happy-only` S02 recipe. Exclude the invalid request and record that policy in the plan.
Use the `happy-only` S08 recipe on that Mac. Omit the second keyfile create that must fail on a VM.
The scripted S08 capture checks the passphrase format in memory. Publish only the Boolean result.
Keep keyfile bytes in memory for the preservation check. Do not publish a credential value or its digest.

Use the default privileged LUKS2 route on Linux, Apple image on macOS, GELI on FreeBSD and CGD on NetBSD.
Use softraid CRYPTO on OpenBSD and LUKS1 on DragonFly BSD.
For S03 and S04, require a native mount identity before the first write.
For S06, supply events to the shipping UI. A callback test provides separate component evidence.
Never count a helper response or a window launch as a completed desktop storage case.
Use a private X11 display on Unix hosts with X11. Use a native window session on the Mac.
If the display or its automation permission is absent, mark the affected case blocked.

Use `crates/lurker-cli/src/main.rs`, `crates/lurker-helper/src/main.rs` and `apps/lurker-desktop/src/` for the entry points.
Use `scripts/test-desktop-window.py` for the X11 window observation.
Use `scripts/test-desktop-wayland.py` for an additional Linux Wayland window check on each distribution.
Record the display protocol, input sequence, binary hashes, helper response and storage observations. Omit credentials from evidence.


For changes to the published encryption table, inspect the rendered GitHub README at its supported width. Verify all OS headers fit on one line and the merged softraid label occupies the two intended lines.

## DragonFly CLI inventory

Use the native DragonFly storage observer for S01.
Record the mount table, kernel disk list, loaded kernel modules, each vnode lease, and device mapper availability.
Query every existing `vnN` device separately. Do not use a bulk vnode listing as proof of complete coverage.
Use `dmsetup ls` for names and device numbers. Never read a mapper table that can contain encryption keys.
Treat an absent mapper as observed only when its control node and driver are absent and the native query gives the exact missing-control result.
A loaded driver without an observable control node blocks the initial inventory check.
Compare the two complete inventories around the help and unknown-subcommand commands.
An absent mapper in this smoke check gives no encryption or filesystem capability credit.
