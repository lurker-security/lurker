# Future macOS and Linux interoperability work

Lurker's cross-platform value is that the same encrypted data can be used on
macOS and Linux. Two improvements remain worth investigating with established
facilities: better gocryptfs metadata handling on ext4 backing storage, and
VeraCrypt Btrfs/XFS on identified physical partitions. Neither current limitation
establishes an unavoidable upstream ceiling.

The user deferred these improvements on 2026-11-29. This directory also records
two related follow-ups: a macOS VeraCrypt flush-forwarding question and explicit
round-trip qualification between the two operating systems. No job is active
for these items. Desktop interaction testing remains outside the agreed scope.

## Work items

| Item | Current fact | Future work | Status |
| --- | --- | --- | --- |
| [gocryptfs on ext4](GOCRYPTFS_EXT4_METADATA.md) | The recorded fresh backing configuration with `noapplexattr` passes namespace and persistence checks | Evaluate an established driver with complete native attribute handling; preserve existing vaults | Deferred improvement |
| [Physical Btrfs and XFS](BTRFS_XFS_PHYSICAL.md) | The macOS native guardian route is qualified for writable VeraCrypt file containers; the physical route accepts exFAT | Assess reuse of VeraCrypt's existing decrypted-file interface for an external GPT partition | Deferred integration and qualification |
| [VeraCrypt flush forwarding](VERACRYPT_MACOS_FLUSH.md) | The reviewed pinned source registers its FUSE `fsync` callback only for Linux | Establish actual macOS forwarding, native synchronization and error propagation | Open source-review question; no runtime failure established |
| [Round-trip qualification](CROSS_PLATFORM_QUALIFICATION.md) | The completed Mac tests demonstrate the recorded local workflows | Exercise the same encrypted storage on both OSes, including ownership, attributes and filesystem features | Proposed qualification, not executed in this future-work batch |

The flush question also concerns existing VeraCrypt file containers. It should
not be treated solely as an optional physical-device feature. Investigate it
before strengthening durability claims or admitting a new physical route.


Future work is outside the active [test catalog](../../TEST_SUITES/README.md).
