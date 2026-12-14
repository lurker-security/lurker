# Storage cases

Use the installed CLI for each row in the OS profile. Use [the fixed payload](FIXTURES.md).
A disk case tests an inner filesystem. A directory case uses only the directory engine on a plain scratch filesystem. Verify the fixture mount source before creating the vault.
Record the fixture mount identity again after each reopen.

## Writable lifecycle

Use case **V01** for each disk tuple. Use **V02** for each directory tuple.

1. Create the selected container or prepare the selected backing filesystem.
2. For V02, initialize the directory engine on the verified backing mount.
3. Open the vault through the CLI with its explicit type.
4. Match the native mount source, filesystem type, mount ID and access to the expected tuple.
5. As the login user, run the payload write phase. Record all four digests.
6. Run the mounted namespace test from `scripts/test-mounted-namespace.py`.
7. Verify file creation, rename, cross-parent file move, removal and parent directory sync.
8. Verify that protected files and the held mount identity survived the namespace test.
9. Close the vault normally. Keep the plain fixture mounted between directory vault opens.
10. Reopen the vault. Use Auto discovery where the profile supports it.
11. Run the append phase as the login user. Close the vault normally.
12. Reopen the vault again. Verify all five final digests.
13. Close the vault and release the fixture. Compare the final native inventory with the initial one.

Use the driver identity and superblock for ambiguous FUSE or UFS labels.
Record namespace actions individually. Check caller UID, GID and the private root on routes that provide them.
Attempt access as an unrelated unprivileged account. Record its effective IDs, groups and actual denial.
Use a traversable test parent to distinguish mount protection from a parent directory denial.
Record journal, copy-on-write and ACL observations as supported, unsupported, unknown or inapplicable.
Include the probe output. An unsupported optional feature does not excuse failed payload I/O.

## Other storage cases

| ID | Inputs and action | Pass condition |
| --- | --- | --- |
| V03 | Open each reader-only import by ordinary CLI mount. Use a sealed image with known files. | Read the expected hashes. Verify read-only native flags and a refused write. Close normally. Preserve the fixture content. |
| V04 | For each admitted file backend, open with a wrong credential. Then open with the original credential. | Wrong input creates no mount or additional session. Correct input restores the payload. |
| V05 | With a vault open, try a second open of the same source and its filesystem alias. | Both requests refuse duplicate ownership. The first mount retains its identity and data. |
| V06 | Keep a process in an owned mount. Request normal close. Release the process. Request normal close again. | Busy close preserves the mount and source. After release, normal close succeeds. No forced detach occurs. |
| V07 | Create at an existing protected destination without replacement permission. | Creation fails. The sentinel bytes, owner and mode remain intact. No new lease remains. |
| V08 | Request a user-selected read-only mount and an invalid filesystem selection. | Both requests fail. There is no format, new mount, new lease or added credential prompt. |
| V09 | For each admitted file backend, inspect its create profile on its default filesystem. | Match the native header, engine configuration or equivalent independent metadata to the frozen encryption directive. Record the actual fields. |
| V10 | On a disposable guest, reboot with a test vault open after the append phase. | Observe a new boot ID. Reopen normally and match five hashes. Record shutdown configuration and clean final resource inventory. |

Run V04 through V07 once per admitted backend on the default fixture, including directory backends.
Run V08 on one default file fixture per host. Use a directory backend with an inner filesystem option for the invalid selection.
Run V09 for each accepted cipher and credential class. Use separate cases for each combination.
Use the fixed directory profiles from `../LLM/ENCRYPTION.md`. Read existing metadata without changing ownership.
Run V10 once per admitted backend on its default fixture for each guest. Use one checkpoint and one reboot per case. Verify release before reusing a device or mountpoint. DragonFly Y07 checks three vaults together on a separate assigned HAMMER2 disk.
Exclude V10 when [disruptive tests](SCOPE.md#disruptive-tests) are disabled. Otherwise, record V10 as blocked if the guest has no reboot assignment. macOS has a separate reopen test.
Keep abrupt power loss, manual repair, force and recovery evidence separate from normal close and reboot.
