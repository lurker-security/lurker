# Native encryption integrations

Status — TODO

## Desired outcome

Each selected backend works on its target OS through the native package.
The [support catalog](../SPECS/CATALOGS/README.md) distinguishes stable
and experimental paths. A target stays unqualified until the packaged
implementation passes the applicable [native cases](../TEST_SUITES/README.md).

Apply the [file vault privilege plan](VAULT_PRIVILEGE_MODES/README.md)
to Linux LUKS1 and LUKS2 and to each VeraCrypt integration, including
NetBSD and the DragonFly tcplay subset. Verify crypto authority separately
from any authorization for filesystem work.

## Integration order

1. Integrate securefs on Linux, macOS and FreeBSD.
2. Integrate VeraCrypt on NetBSD.
3. Complete the following target groups.
   - LUKS1 and LUKS2 on macOS, FreeBSD, OpenBSD and NetBSD. LUKS2 on
     DragonFly BSD. Start with file-backed AES profiles. Qualify Btrfs
     access separately for existing Linux Lurker vaults.
   - gocryptfs, securefs and Cryptomator on OpenBSD and NetBSD.

The [effort assessment](../../docs/research/os-encryption-effort.md) describes reusable
engines and missing adapters. The [native LUKS study](../../docs/research/native-luks-feasibility.md)
recommends investigating FreeBSD LUKS1 first, then NetBSD, before LUKS2.
The QEMU/local-FUSE and CGD proposals remain unverified. Linux retains its
LUKS2 default.

## Windows and BitLocker

- Package and qualify the [planned Windows targets](../SPECS/CATALOGS/PLATFORMS.md#planned-integrations). Use `cppcryptfs`
  for the gocryptfs format.
- Integrate BitLocker, including BitLocker To Go, and EFS on Windows.
- Support opening existing BitLocker volumes on Linux, macOS and FreeBSD.
  Qualify writable access separately for each inner filesystem.
