# Linux create policy refusals

Use this contract for the file and device requests in L08 in platforms/LINUX.md.
Passing these refusal cases gives no filesystem support or physical-device qualification credit.

Use `linux_create_policy_recipe()` for APFS, UFS2, HAMMER2, and ZFS on each Linux host.
Each variant requires the exact installed package. Use B05 in a build pilot and the [installation verification](PLAN.md#dependencies-and-limits) in a run with a saved candidate.
Require the ready `host.linux-filesystem` capability from the current preflight. Check the private case filesystem space before dispatch.
Run as the login user. Use VeraCrypt, AES, the selected filesystem, and a new 0.5 GiB file target.
Use a private random 32-byte keyfile. Keep its bytes and digest out of evidence.
Do not supply force, a device path, or a development backend override.

Require the fixed unsupported-filesystem diagnostic and a nonzero exit.
A failed command alone is insufficient. Withhold command output through the private channel.
Require the target to remain absent. Preserve a separate sentinel and the original keyfile.
Inspect the private userspace registry. Permit an empty private operation lock only.
Refuse any session, socket, link, unknown entry, or changed owner.
Verify the installed package again. Compare the complete native inventories before and after the command.

Remove private files only after command completion, preserved fixtures, no session, and unchanged native inventory.
Keep an unexpected target, session, changed credential, or uncertain inventory for inspection.
Keep the first failed assertion and retain the host lock when cleanup is unverified.

Use `test_linux_create_policy.py` for script controls.
These controls mock the installed product and native inventory. They give no Lurker acceptance credit.
Native acceptance requires the installed command's ordered receipt and verified cleanup.

Run all four file variants with one console command:

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit HEAD --host archlinux --suite policy
```

Replace `archlinux` with the assigned Linux host ID. The selection contains thirteen cases.
The combined `implemented` selection includes the same five L08 variants on each Linux host.

## Device refusal

Use `linux_device_policy_recipe()` for one fresh 512 MiB loop device on each Linux host.
The fixed administrator fixture creates a plain backing file with public marker bytes.
Protect its directory from login-user access. Record its original source, loop, node, full byte digest, and write counters.
Do not accept a device path from the operator or use an existing user disk.
Use protected OS Python with isolated startup and frozen standard-library code for fixture operations.

Run the installed CLI as the login user with VeraCrypt, AES, a private random keyfile, and `--force`.
Use the owned loop as the creation target. Omit the size argument; a block-device request has no file-size argument.
Omit `--filesystem`. Filesystem selection rejects a login-user device before
the specific file-container-only policy can run. Use `none` for the filesystem
dimension of this device-policy case.
Force tests the device refusal with the normal destructive-create flag present.
Require a nonzero exit and the exact diagnostic: `Unprivileged mode supports file containers only. Use Privileged for disks and partitions.`
This policy runs before filesystem-helper discovery. Keep a missing filesystem helper independent from this device refusal.
Require unchanged source bytes, node identity, write counters, keyfile, sentinel, and private session state.
Include discard and flush counters when the kernel exposes them. Reject pending device I/O.
Verify the installed package again.

Compare native inventories while the owned fixture is still attached. Refuse cleanup after an unexpected resource change.
Verify the original device again before ordinary release. Require no backing-source process references after release.
Remove a kernel loop unit only if this fixture created it. Preserve pre-existing empty units.
Verify the initial native inventory before removing private files. Preserve the first failure and all uncertain resources.
Record the retirement intent before detach. Do not replay a failed retirement or force detach.

Run `test_linux_policy_device.py`, `test_policy_device_case.py`, and `test_linux_device_policy.py` for script controls.
Run `test_linux_policy_device_native.py` on an assigned Linux VM for actual fixture allocation and release.
That fixture check does not execute Lurker. Native L08 acceptance requires the installed command's receipt.
