# DragonFly BSD cases

Use the installed CLI, helper and desktop. Use the native `cryptsetup`,
`tcplay`, vnode and device mapper tools. Work only on private file images.
Verify the original file, its mapping and the mounted filesystem separately.

## Vault files

| Procedure | Scope | Evidence |
| --- | --- | --- |
| V01 | LUKS1 and VeraCrypt on UFS1 and HAMMER2. VeraCrypt also supports FAT32. | Verify the [vault sequence](../STORAGE.md), both accounts, mounted data and release. |
| Y02 | VeraCrypt on HAMMER2 | Match the DATA cluster identity at write, append and verification. |
| Y08 | VeraCrypt FAT32 exchange on a 260 MiB file | Check the mapper, geometry and cluster size. Write, close, reopen, compare the payload and close again. |
| V04 to V09 | Refusal, replacement and key file cases from the [inventory](../../../docs/qa/TEST_CASES.html) | Check the specified refusal or operation. Verify file identities and native resources. |
| V10 | LUKS1 on UFS1 and VeraCrypt on HAMMER2 | Follow the [reboot procedure](../ROUND.md#execute-the-normal-reboot-cases). Require an assigned guest and an approved restart. |

Use the stock device mapper on the current boot. Keep failures from native
sync, rename, busy close and payload checks in the report. Do not replace
a failed filesystem with another format.

## Interfaces

Check the [CLI and desktop](../FRONTENDS.md), [file encryption](../FILE_CRYPTO.md)
and [regressions](../REGRESSION.md) for this host. R06 starts with the CLI
vault and verifies a desktop append and a final CLI read.

For desktop storage, select only the original process and its descendants
with `ps -R -p PID`. This excludes kernel threads with negative IDs. Keep
strict numeric checks. Follow the [native trace rules](../DESKTOP_STORAGE.md)
for the installed helper. Do not change `kern.ktrace_suid`.

## Exclusions

DragonFly BSD has no supported directory encryption cases. Leave physical
disk and experimental filesystem cases outside the plan. See the
[host matrix](../FILESYSTEMS.md) and [case selection](../CASE_SELECTION.md).
