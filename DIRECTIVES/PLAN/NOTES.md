# NetBSD implementation notes

Status — TODO

## Remaining NetBSD qualification

- [ ] Run the [NetBSD cases](../TEST_SUITES/platforms/NETBSD.md) on a clean
  11.1 GENERIC amd64 installation with the packaged providers and HAMMER2
  module. Cover V02 for CryFS and V01 for NTFS, exFAT and HAMMER2 on both
  file containers and checked GPT data partitions. Retain N03 and N04 for
  caller access and the first normal NTFS close after CryFS exits.

## CGD keyfile authentication

| CGD mode | Required to unlock the vault |
| --- | --- |
| Password (current) | The password **and** the original parameters file (`<image>.cgdparams` or `/var/db/lurker-cgd/<GPT-UUID>.cgdparams`). |
| Native `storedkey` (planned) | One `vault.key` file containing both the parameters and the encryption key. |

For [password vaults](../SPECS/CATALOGS/VAULTS.md#native-bsd-create-profiles),
back up the parameters file with the vault. It holds the random salt needed
to derive the key. Regenerating the file produces a different salt, so the
same password will no longer derive the original key.

- [ ] **Use one native CGD keyfile for images and GPT data partitions.**
  Generate a fresh `storedkey` parameters file per vault with `cgdconfig`.
  Let `--key-file vault.key` supply the AES-XTS settings, verifier and
  random 512-bit key together for creation and unlock. This mode needs no
  password, separate `.cgdparams` file, or lookup in `/etc/cgd` or
  `/var/db/lurker-cgd`.

Treat the entire file as a secret. Anyone with the vault and keyfile can
unlock it. Keep a protected backup separate from the vault. Never append
a plaintext password, overwrite a keyfile or record key material in logs
or session records. Validate the exact `storedkey` profile before privileged
use and reject executable directives such as `shell_cmd`.

Verify that Lurker and native `cgdconfig` can reopen the same vault with
the keyfile after a device number changes. Test missing, wrong and malformed
keys without writing to the vault. Preserve access to existing password
vaults. Verify that reopening fails with the correct password when the
parameters file is missing and succeeds after restoring the original file.
