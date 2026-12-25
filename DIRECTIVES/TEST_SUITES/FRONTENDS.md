# Installed CLI and desktop

Run these cases on each host with its installed package. Use a fresh login account or a private test home.
Use the OS default file container for the storage cases. Supply a test password through the normal input mechanism.

| ID | Action | Pass condition |
| --- | --- | --- |
| S01 | Run `lurker --help`. Run an unknown subcommand. | Help exits zero and lists all 25 actions in the frozen CLI catalog. The unknown subcommand exits 1 and identifies the unknown action. Neither command changes storage. |
| S02 | Run `lurker-helper capabilities`. Send one invalid JSON request to `lurker-helper run`. | The capabilities match this OS. The invalid request returns an operation error. No resource appears. |
| S03 | Use the installed CLI to create, mount, write, close and reopen the default file container. | The native backend matches the OS default. The login user reads the original bytes after reopen. The final close releases only the test resources. |
| S04 | Send create, mount and unmount actions to the installed helper through JSON on stdin. Repeat the mount and close. | Decode each `OperationResponse`. Require `ok=true` for each valid action. Match the native mount, payload and final inventory. |
| S05 | Open the installed desktop in a native graphical session as the login user. | Observe a visible window from the expected PID and binary. Verify an X11 event loop reply or Mac Accessibility focus. Check the Slint software renderer. Close the window normally. |
| S06 | Use the Vault tab to create, open and close an image. Repeat Open and Close to verify persistence. | Verify each native storage transition and the volume list. Verify mounted bytes before final close. Observe the installed helper and its path. |
| S07 | Enter unequal password confirmation values in the desktop create form. Then cancel. | The form prevents creation. No target, create action or new session appears. |
| S08 | Create a keyfile with `generateKeyFile`. Run `generatePassphrase` through a private capture. | Require a private 32-byte file and 43 unpadded URL-safe Base64 characters that decode to 32 bytes. Check a single digit, 16 characters from all five sets and 4,096 URL-safe characters. A second create must report the existing keyfile, exit 1 and preserve the original. Discard secret output. |
| S09 | Select forms and options. Change appearance and zoom. Check refusal, reset and dialog controls. | Each control produces the expected change in the original window. Save the specified images. |
| S10 | Encrypt and decrypt a private file. Generate a key file and an age identity. On X11, use a separate sample for the Shredder. | Check the restored bytes, private file modes, original files, cancellation, overwrite and removal. |
| A01 | Use a separate case for each of the 25 CLI actions. Verify that `mount` and `unmount` follow the same argument rules as `open` and `close`. Check help, option syntax, required methods, missing operands, passphrase limits and refusal messages. | Match fixed text, exit codes and the absence of new files. Check the action list and version. |
| A02 | Check session output, age benchmark, recipients, key pairs, signatures, Scramble and Shred. | Check the returned data and file changes for each variant. Use only a private sample for each destructive action. |

See the [case inventory](../../docs/qa/TEST_CASES.html) for complete keys and applicable platforms.
Use [the installed helper contract](HELPER_SMOKE.md) for the frozen S02 responses and native inventories.
Use [the desktop window contract](DESKTOP_WINDOW.md) for S05 window observations, normal close, and current coverage limits.
Use [the scripted input contract](DESKTOP_INPUT.md) for native Unix input commands and private typed text.
Use S06 on all eleven hosts.
Use the [X11 desktop storage contract](DESKTOP_STORAGE.md) on Linux and BSD and the [macOS procedure](platforms/MACOS.md#desktop-lifecycle-and-cli-handoff) for the installed Apple image lifecycle.
Use [the mismatch control](DESKTOP_CREATE_MISMATCH.md) for verified form input, scripted unequal confirmation, and native helper execution evidence.
Use [the installed storage frontend contract](STORAGE_FRONTENDS.md) for S03/S04 recipes and private helper input.
On the physical Mac, include the S01, S02, S07 and S08 refusal checks. Use the [physical Mac safeguards](SCOPE.md#protect-the-physical-mac).
The scripted S08 capture checks the passphrase format in memory. Publish only the Boolean result.
Keep keyfile bytes in memory for the preservation check. Do not publish a credential value or its digest.

Use the default privileged LUKS2 route on Linux, Apple image on macOS, GELI on FreeBSD and CGD on NetBSD.
Use softraid CRYPTO on OpenBSD and LUKS1 on DragonFly BSD.
For S03 and S04, require a native mount identity before the first write.
For S06, supply events to the shipping UI. A callback test provides separate component evidence.
Never count a helper response or a window launch as a completed desktop storage case.
Use a private X11 display on Unix hosts with X11. Use a native window session on the Mac.
If the display or its automation permission is absent, mark the affected case blocked.

Use `lurker/crates/lurker-cli/src/main.rs`, `lurker/crates/lurker-helper/src/main.rs` and `lurker/crates/lurker-desktop/src/` for the entry points.
For a separate X11 window check, run `tools/qa/cases/test-desktop-window.py` from the source checkout.
It uses the same native observer as S05. Provide the C compiler, X11 development files, Xvfb, xauth and xdpyinfo.
Require the original window's protocol reply and exit zero after ordinary close.
Use `tools/qa/cases/test-desktop-wayland.py` for an additional Linux Wayland window check on each distribution.
For L07, verify a shared-memory buffer attachment and commit on the same application surface.
Check the complete Tab press and release against the virtual keyboard trace.
Require one normal close on that toplevel, exit zero, and release of the private compositor.
Record the display protocol, input sequence, binary hashes, helper response and storage observations. Omit credentials from evidence.

## DragonFly CLI inventory

Use the native DragonFly storage observer for S01.
Record the mount table, kernel disk list, loaded kernel modules, each vnode lease, and device mapper availability.
Query every existing `vnN` device separately. Do not use a bulk vnode listing as proof of complete coverage.
Use `dmsetup ls` for names and device numbers. Never read a mapper table that can contain encryption keys.
Treat an absent mapper as observed only when its control node and driver are absent and the native query gives the exact missing-control result.
A loaded driver without an observable control node blocks the initial inventory check.
Compare the two complete inventories around the help and unknown-subcommand commands.
An absent mapper in this smoke check gives no encryption or filesystem capability credit.
