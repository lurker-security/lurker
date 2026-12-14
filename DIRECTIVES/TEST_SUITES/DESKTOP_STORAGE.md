# X11 desktop storage lifecycle

Use this contract for S06 in the `frontend` and `implemented` selections.
The adapter has a native case for each Linux and BSD host. Qualify each host on that host.
Use the [macOS procedure](platforms/MACOS.md#desktop-lifecycle-and-cli-handoff) for the native macOS console and Apple image.

Run the installed Lurker desktop as the login user. Use its shipping UI for every storage action.
Do not replace an action with a CLI command, helper request, callback, or inert application.
Do not use OCR, a model service, or an AI agent during the test.

## Console command

Run this command from a console. The command waits for the result and report.

```sh
lurker-test pilot --config site.toml --packages ./packages --host archlinux --suite frontend
```

Replace `archlinux` with the assigned host ID.
Add `--case S06` for the create and reopen pilot with its required checks. Verify the supplied package and install it if necessary.
The worker restores the initial package state after the last case if resource release is proven.

## Admission

Require the original host identity, login UID, host lock, recipe, and installed package transaction.
Verify the installed desktop and helper against the admitted package bytes and administrator-owned paths.
Require the Slint software renderer, C compiler, Xvfb, xauth, and xdotool.
Require the native encryption and filesystem for the selected host. Check capacity for its private display and encrypted fixture.
Use the original frozen suite archive and all four pinned storage inputs.
If an input is unavailable, block the case before fixture preparation.
Use FIXTURES.md and STORAGE_FRONTENDS.md for the input and source checks.

Use a private authenticated X11 display with the light profile at 1340 by 860 pixels and 100% scale.
Use DESKTOP_INPUT.md and DESKTOP_MANAGE.md for the input events and control observations.
Read fixed control regions in memory. Publish state facts only.
After private input starts, do not capture window images or application output.
Keep the generated password in memory and send typed text through private stdin.
Do not publish password bytes or a password digest.

Before fixture preparation, require an empty native volume list. Block on a conflicting volume.
On Linux, check the `lurker_` entries in `/dev/mapper` and the caller's mount table.
On BSD, run the verified helper's read-only `list-native` command outside the desktop trace.
Do not count this query as a desktop helper action. Keep the native list in the private work directory.
After each unlock and before each Lock click, require only the original writable volume.
Match the mount and the mapper or source against the verified native chain.
Refuse the click on a changed mount, extra row, read-only volume, or uncertain ownership.
Require an empty native list after each lock.

## Ordered actions

Use the original owned fixture below the indicated directory in `/var/db/lurker-lab/`.

| Host | Fixture directory | Format |
| --- | --- | --- |
| Linux | `storage-fixtures` | LUKS2 with AES and Btrfs |
| FreeBSD | `freebsd-storage-fixtures` | GELI with AES and UFS2 |
| NetBSD | `netbsd-storage-fixtures` | CGD with AES and FFSv2 |
| OpenBSD | `openbsd-storage-fixtures` | CRYPTO with AES and FFSv2 |
| DragonFly BSD | `dfly-storage` | LUKS1 with AES and UFS1 |

Require empty caller-owned source and mount leaves with mode 0700 before input.
Create `source/image` with a size of 0.5 GiB. On NetBSD, keep its original CGD parameter file in the same private directory.
Verify the exact source inode, caller ownership, mode 0600, single link, and 536870912-byte size.
Verify the native encryption profile before the first unlock. On OpenBSD, verify CRYPTO at the first native open.

Run these seven actions in this order:

1. Create the image in the Create view. Require matching confirmation and an enabled Create button before submission.
2. Unlock in the Manage view. Require one writable volume row. Verify the original source, native loop or memory disk, encryption device, mount, caller, and writable root. Write the pinned payloads. Run the namespace checks.
3. Unmount through the expanded volume row. Require an empty list and native resource release.
4. Unlock the same image. Verify the source and mount again. Read the original payloads and append the fixed data.
5. Unmount through the original UI. Verify the empty list and native resource release again.
6. Unlock the same image. Verify the source and mount again. Read and verify the appended payloads.
7. Unmount through the original UI. Verify final source identity, empty list, and resource release.

Use the existing mounted payload worker for native payload and namespace checks.
Bind each result to its original process, mount, source chain, and frozen input bytes.
Do not substitute a plain directory for the encrypted mount.

## Helper and final release

Use the exact-inode helper execution observer from DESKTOP_INPUT.md on Linux. On BSD, trace system calls and pathname lookups for the original desktop and its descendants. Check the protected helper path and package digest. Use one native trace marker for each phase. Verify the helper execution and exit in that phase. Retire the private trace and publish only the observed counts and result.
Acknowledge each of the seven phases before its UI action.
Require helper executions from the original desktop ancestry in every phase.
Use the two fixed capability controls before input and after desktop exit.
Do not use a capability control as a storage action.

Close the original desktop normally. Require exit zero and private display release.
Require all original helper processes to exit. On Linux, verify that the execution mark and queue are closed.
Require the private home contents and installed package bytes to remain unchanged.
Retire only the original closed fixture. Compare the final native inventory with the initial inventory.
Require all ordered assertions for S06 to pass.

## Failure and cleanup

Keep the first failed assertion and its original evidence.
Never repeat a failed or timed-out input action.
If a payload check fails after a completed open, and all original ownership is certain, attempt the next ordinary UI close once in the same window.
Record that cleanup separately. Do not change the failed result.
If the desktop has already closed, observe only a late original close. Do not issue a replacement storage action.
Retain the fixture and host lock when an original process, input, source, or native resource is uncertain.
Do not restore the package while an original candidate process remains live.

Run `test_desktop_storage.py`, `test_desktop_storage_cleanup.py`, and `test_desktop_storage_recipe.py` for script checks.
These unit checks do not give installed product acceptance.
A complete native run must use the console command and its frozen receipts, evidence bundle, and report.
