# NetBSD implementation notes

Status — TODO

## Pending support on stock NetBSD

The [support catalog](../SPECS/CATALOGS/README.md) marks four entries as
pending. Qualify each through a normal package install on stable NetBSD.
For CryFS, NTFS and exFAT, use a compatible OS provider or package the
[FUSE access fixes](../ENVIRONMENT_SETUP/native/netbsd/README.md) privately.
Leave base libraries intact. Verify that the prerequisite check and the
running backend load the same trusted provider with puffs access ABI 1.

- [ ] **CryFS 1.x** — Require ReFUSE access policy 2. Check user mounts and
  scoped device access before creating a vault. Test folder operations as
  the login user on plain backing filesystems, including cross-directory
  rename and reopen. Keep exFAT backing and SQLite WAL out of scope.
- [ ] **HAMMER2** — Supply a writable module matching the installed kernel
  through a package or automatic package build. Verify the mounted `@DATA`
  filesystem and cluster UUIDs across CGD close and reopen.
- [ ] **NTFS** — Require perfuse access-cache version 1 and check the socket
  buffer limit before creation. Verify fixed caller ownership and modes,
  denial of named ACL changes, and clean first close after CryFS exits.
- [ ] **exFAT** — Require ReFUSE access policy 2. Verify the filesystem fits
  the CGD data slice before writing. Check the serial, caller access and
  saved data after reopening.

Use the [NetBSD cases](../TEST_SUITES/platforms/NETBSD.md) for acceptance.
Run V02 for CryFS and V01 for each filesystem on both a CGD image and a
checked GPT data partition. Create, write, close normally, reopen, verify,
append and verify again after another reopen.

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
