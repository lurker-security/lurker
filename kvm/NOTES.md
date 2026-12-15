# KVM lab notes

## Arch Linux VeraCrypt

The [Linux userspace study](../docs/research/linux-userspace.md) recorded
cross-mode tests on an Arch Linux KVM guest. They verified read and write
access in both directions between the privileged and unprivileged routes
with passwords and binary keyfiles. The comparison covered three write
workloads on each route.

## DragonFly BSD LUKS1

The [DragonFly release study](../docs/research/encryption-methods-matrix.md#dragonfly-luks1-release-provenance)
used a KVM guest running `v6.4.2-RELEASE`. Its base `/sbin/cryptsetup`
reported version `1.1.2`.

| Installed file | SHA-256 on the guest |
| --- | --- |
| `/sbin/cryptsetup` | `93c3c006d15f2ed8ec446f303e1c3908c87c65ca07425f59755e24811b101f45` |
| `dm_target_crypt.ko` | `056672e4c5865edb45e87012d0b00c5c869dc13cf4eaea69979377c3dd0d99b3` |

The original run used `target/dragonfly-native-review/` for source records
and installed hashes and `target/dragonfly-stock-ca3c845/headers.json` for
the guest header observations.

### Private metadata mapping

An isolated DragonFly 6.4.2 KVM guest verified a native alternative on an
ordinary AES vault created with the `ca3c845` package. The base `dm-linear`
target mapped a root-private copy of the 4,040-sector metadata prefix and
the original payload tail at their existing sector addresses. The stock
cryptsetup unlocked the composite device. The test confirmed both native
dependencies, wrote and synced 128 KiB, and recovered the exact bytes
through the composite device and an ordinary Lurker reopen. The original
header bytes, inode, ownership and mode matched. Reverse teardown restored
the initial mount, mapper, vnode and module state.

The prototype showed that the stock kernel could supply a stable metadata
copy to the base parser for one AES fixture. The run used
`target/dragonfly-linear-feasibility/` for its artifacts and guest transcript.
