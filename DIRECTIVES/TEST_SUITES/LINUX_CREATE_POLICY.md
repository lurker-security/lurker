# Linux create policy refusals

Use this contract for the file part of L08 in platforms/LINUX.md.
The device request remains a separate required part of L08.
Passing file variants gives no device protection or filesystem support credit.

Use `linux_create_policy_recipe()` for APFS, UFS2, HAMMER2, and ZFS on each Linux host.
Each variant requires B05 and the exact installed package.
Require the ready `host.linux-filesystem` setup capability. Check the private case filesystem space before dispatch.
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

Replace `archlinux` with the assigned Linux host ID. The selection contains twelve cases.
The combined `implemented` selection includes the same four file variants on each Linux host.
Neither selection completes the L08 device request.
