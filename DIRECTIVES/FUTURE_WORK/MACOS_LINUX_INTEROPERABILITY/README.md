# Future macOS and Linux interoperability work

These deferred items cover the use of the same encrypted data on macOS
and Linux. They do not authorize native testing, physical device use or
changes to current support claims. Desktop interaction is outside these
interoperability investigations.

## Work items

| Item | Current fact | Future work | Status |
| --- | --- | --- | --- |
| [gocryptfs on ext4](GOCRYPTFS_EXT4_METADATA.md) | The suite uses `noapplexattr` for fresh ext4 backing images | Evaluate an established driver with complete native attribute handling; preserve existing vaults | Deferred improvement |
| [Physical Btrfs and XFS](BTRFS_XFS_PHYSICAL.md) | The macOS native guardian route is qualified for writable VeraCrypt file containers; the physical route accepts exFAT | Assess reuse of VeraCrypt's existing decrypted-file interface for an external GPT partition | Deferred integration and qualification |
| [VeraCrypt flush forwarding](VERACRYPT_MACOS_FLUSH.md) | The reviewed pinned source registers its FUSE `fsync` callback only for Linux | Establish actual macOS forwarding, native synchronization and error propagation | Open source-review question; no runtime failure established |
| Round-trip interoperability | Local checks alone cannot verify portability | Exercise the same encrypted storage on both OSes, including ownership, attributes and filesystem features | Deferred qualification |

The flush question also concerns existing VeraCrypt file containers. It should
not be treated solely as an optional physical-device feature. Investigate it
before strengthening durability claims or admitting a new physical route.

Future work is outside the active [test catalog](../../TEST_SUITES/README.md).
