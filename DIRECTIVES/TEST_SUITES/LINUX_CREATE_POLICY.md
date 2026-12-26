# Linux create policy refusals

Use this contract for L08 in the [Linux profile](platforms/LINUX.md).

Use `linux_create_policy_recipe()` for disabled VeraCrypt file operations
among APFS, UFS1, UFS2 and HAMMER2. For an enabled experiment, apply
[the matching storage case](platforms/LINUX.md) instead. Fix the expected
outcome from the release scope before dispatch.
Each variant requires the [verified installation](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs) of the supplied package.
Require the ready `host.linux-filesystem` capability from the installed package check. Check the private case filesystem space before dispatch.
Run as the login user. Use VeraCrypt, AES, the selected filesystem, and a new 0.5 GiB file target.
Use `--method veracrypt --size=512MiB` with a private random 32-byte keyfile. Keep its bytes and digest out of evidence.
Do not supply force, a device path, or a development backend override.

Require a nonzero exit and a diagnostic identifying the requested
filesystem as unavailable on this target.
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

The experimental filesystem module controls this development profile.
