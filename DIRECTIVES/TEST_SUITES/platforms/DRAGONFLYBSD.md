# DragonFly BSD cases

Use the installed CLI. Use the native `cryptsetup`,
`tcplay`, vnode and device mapper tools. Work only on private file images.
Verify the original file, its mapping and the mounted filesystem separately.

## Vault files

| Procedure | Scope | Evidence |
| --- | --- | --- |
| V01 | LUKS1 and VeraCrypt on UFS1 and HAMMER2. VeraCrypt also supports FAT32. | Verify the [vault sequence](../STORAGE.md), both accounts, mounted data and release. |
| Y02 | VeraCrypt on HAMMER2 | Match the DATA cluster identity at write, append and verification. |
| Y08 | VeraCrypt FAT32 exchange on a 260 MiB file | Check the mapper, geometry and cluster size. Write, close, reopen, compare the payload and close again. |
| V04 to V09 | Refusal, replacement and key file cases from the [inventory](../../../docs/qa/TEST_CASES.html) | Check the specified refusal or operation. Verify file identities and native resources. |

Use the stock device mapper on the current boot. Keep failures from native
sync, rename, busy close and payload checks in the report. Do not replace
a failed filesystem with another format.

## Interfaces

Check the [CLI](../FRONTENDS.md), [file encryption](../FILE_CRYPTO.md)
and [regressions](../REGRESSION.md) for this host.

## Exclusions

DragonFly BSD has no supported directory encryption cases. See the
[host matrix](../FILESYSTEMS.md) and [case selection](../CASE_SELECTION.md).
